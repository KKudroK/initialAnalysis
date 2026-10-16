"""Volatility worker; each invocation owns its symbol paths and cache."""

import argparse
import json
import logging
import os
import re
import traceback
import uuid
from pathlib import Path

from .io import AnalysisError, write_json


def read_boot_identity(kernel, layer):
    """Optional correlation evidence; never invent a boot ID when its symbol is missing."""
    candidates = [name for name in kernel.symbols if re.fullmatch(r"sysctl_bootid(?:\.\d+)?", name)]
    values, issues = {}, []
    for name in candidates[:8]:
        try:
            address = kernel.get_absolute_symbol_address(name)
            raw = layer.read(address, 16)
            value = uuid.UUID(bytes=raw)
            if value.version != 4 or value.variant != uuid.RFC_4122:
                raise ValueError("Boot UUID is uninitialized or not a valid UUIDv4")
            values[name] = {"boot_id": str(value), "address": hex(address)}
        except Exception as exc:
            issues.append({"symbol": name, "message": str(exc)})
    distinct = {entry["boot_id"] for entry in values.values()}
    if len(distinct) != 1 or len(candidates) > 8 or issues:
        return {
            "status": "unavailable",
            "boot_id": None,
            "issues": issues,
            "reason": "No unique readable sysctl_bootid symbol",
        }
    return {
        "status": "recovered",
        "boot_id": next(iter(distinct)),
        "symbols": values,
        "issues": issues,
    }


def make_collector(context, kernel_name, scan_tasks=False):
    from ._vendor.docker import docker_artifacts
    from ._vendor.docker.inspect_networks import Collector

    class KubernetesCollector(Collector):
        def cgroups(self, task):
            memberships, issues = docker_artifacts.DockerArtifacts.read_cgroup_memberships(
                self.context,
                self.kernel.name,
                int(task.vol.offset),
                layer_name=task.vol.layer_name,
                native_layer_name=task.vol.native_layer_name,
            )
            for issue in issues:
                self.issue("task.cgroup_membership", task, ValueError(issue))
            return sorted({member["path"] for member in memberships})

        def discover_tasks(self):
            if scan_tasks:
                return super().discover_tasks()
            seen = set()
            leaders = docker_artifacts.DockerArtifacts.list_tasks(
                self.context,
                self.kernel.name,
                include_threads=False,
            )
            self.read("tasks.list", "PsList.list_tasks", self.append_tasks, args=(leaders, seen))
            for leader in list(self.tasks):
                if self.task_references_allowed(leader):
                    self.read(
                        "tasks.threads", leader, self.append_thread_tasks, args=(leader, seen)
                    )

    return KubernetesCollector(context, kernel_name)


def inspect_capabilities(kernel):
    """Minimum gates, not a claim that all fields/pages are readable."""
    requirements = {
        "processes": (["task_struct", "list_head"], ["init_task"]),
        "sockets": (
            ["files_struct", "file", "socket_alloc", "socket", "sock"],
            ["socket_file_ops"],
        ),
        "namespaces": (["net", "nsproxy"], []),
    }
    result = {}
    for feature, (types, symbols) in requirements.items():
        missing = ["type:" + name for name in types if not kernel.has_type(name)]
        missing += ["symbol:" + name for name in symbols if not kernel.has_symbol(name)]
        result[feature] = {"minimum_symbols_available": not missing, "missing": missing}
    return result


def collect(dump: Path, output: Path, features: set[str], scan_tasks=False, limit=100000):
    # Set this before importing Volatility: its cache path is fixed at import time.
    os.environ["XDG_CACHE_HOME"] = str(output / "cache")
    import volatility3.symbols
    from volatility3.framework import automagic, constants, contexts, exceptions, plugins
    from volatility3.framework.automagic import stacker

    # Volatility 2.28 registers network type extensions during Linux ISF loading.
    # Its CLI preloads plugins; this isolated worker must load the module explicitly.
    from volatility3.framework.symbols.linux.extensions import network  # noqa: F401
    from volatility3.plugins.linux import pslist

    constants.OFFLINE = True
    constants.CACHE_PATH = str(output / "cache" / "volatility3")
    Path(constants.CACHE_PATH).mkdir(parents=True, exist_ok=True)
    # Keep bundled format definitions (e.g. ELF headers), exclude user symbol directories.
    builtin_symbols = Path(constants.__file__).resolve().parent.parent / "symbols"
    volatility3.symbols.__path__ = [str(output / "symbols"), str(builtin_symbols)]
    context = contexts.Context()
    context.config["automagic.LayerStacker.single_location"] = dump.as_uri()
    # available() imports LinuxIntelStacker; choosing stackers before it omits virtual translation.
    automagics = automagic.choose_automagic(automagic.available(context), pslist.PsList)
    context.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(pslist.PsList)
    try:
        plugin = plugins.construct_plugin(
            context,
            automagics,
            pslist.PsList,
            "plugins",
            None,
            None,
        )
    except exceptions.UnsatisfiedException as exc:
        missing = ", ".join(sorted(exc.unsatisfied))
        raise AnalysisError(
            "backend",
            "kernel_initialization_failed",
            f"Unsatisfied requirements: {missing}",
        ) from exc
    except Exception as exc:
        raise AnalysisError("backend", "kernel_initialization_failed", str(exc)) from exc
    kernel_name = plugin.config["kernel"]
    kernel = context.modules[kernel_name]
    table = context.symbol_space[kernel.symbol_table_name]
    expected = (output / "symbols" / "linux" / "kernel.json").as_uri()
    if table.config.get("isf_url") != expected:
        raise AnalysisError("backend", "wrong_isf_selected", "Generated ISF was not selected")
    capabilities = inspect_capabilities(kernel)
    if not capabilities["processes"]["minimum_symbols_available"]:
        raise AnalysisError("backend", "process_symbols_missing", json.dumps(capabilities))
    enabled = set(features)
    if not capabilities["sockets"]["minimum_symbols_available"]:
        enabled.discard("sockets")
    collector = make_collector(context, kernel_name, scan_tasks)
    collector.limit = limit
    raw = collector.collect(features=enabled)
    raw["capabilities"] = capabilities
    for feature, capability in capabilities.items():
        if capability["missing"]:
            raw["errors"].append(
                {
                    "stage": "preflight",
                    "feature": feature,
                    "missing": capability["missing"],
                    "detail": "Required symbol/type information is missing",
                }
            )
    raw["metadata"].update(
        boot_identity=read_boot_identity(kernel, context.layers[kernel.layer_name]),
        requested_features=sorted(features),
        enabled_features=sorted(enabled),
        scan_tasks=scan_tasks,
        isf_url=expected,
        identity_policy="own v1/v2 cgroup membership only; no runtime argv or ancestry inference",
    )
    if not raw["tasks"]:
        raw["errors"].append({"stage": "tasks", "detail": "No task objects recovered"})
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    args = parser.parse_args()
    request = json.loads(args.request.read_text())
    output = Path(request["output"])
    logging.basicConfig(level=logging.INFO)
    try:
        raw = collect(
            Path(request["dump"]),
            output,
            set(request["features"]),
            request["scan_tasks"],
            request["limit"],
        )
        write_json(output / "kernel-evidence.json", raw)
        return 0
    except Exception as exc:
        traceback.print_exc()
        error = (
            exc.as_dict()
            if isinstance(exc, AnalysisError)
            else {
                "stage": "backend",
                "code": "collection_failed",
                "message": str(exc),
            }
        )
        write_json(output / "backend-error.json", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
