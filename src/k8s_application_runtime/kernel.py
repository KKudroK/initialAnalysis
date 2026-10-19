"""Isolated, offline Volatility kernel-context provider for PodDump processes."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import struct
import uuid
from pathlib import Path

from .io import AnalysisError, write_json


def core_ticks(path):
    from elftools.elf.elffile import ELFFile

    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 64 or not elf.little_endian:
            return None
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_NOTE" or segment["p_filesz"] > 16 * 1024 * 1024:
                continue
            for note in segment.iter_notes():
                if note["n_type"] == "NT_AUXV":
                    data = note["n_desc"]
                    if not isinstance(data, bytes) or len(data) % 16:
                        continue
                    for key, value in struct.iter_unpack("<QQ", data):
                        if key == 17 and 0 < value <= 1000000:
                            return value
    return None


def collect(dump, manifest, output):
    os.environ["XDG_CACHE_HOME"] = str(output / "cache")
    import volatility3.symbols
    from volatility3.framework import (
        automagic,
        constants,
        contexts,
        exceptions,
        plugins,
    )
    from volatility3.framework.automagic import stacker
    from volatility3.framework.objects import utility

    # Linux ISF loading in 2.28 requires this registration outside the Volatility CLI.
    from volatility3.framework.symbols.linux.extensions import network  # noqa: F401
    from volatility3.plugins.linux import pslist

    from ._vendor.cgroups import read_link_memberships

    constants.OFFLINE = True
    constants.CACHE_PATH = str(output / "cache/volatility3")
    Path(constants.CACHE_PATH).mkdir(parents=True, exist_ok=True)
    builtin = Path(constants.__file__).resolve().parent.parent / "symbols"
    volatility3.symbols.__path__ = [str(output / "symbols"), str(builtin)]
    context = contexts.Context()
    context.config["automagic.LayerStacker.single_location"] = dump.resolve().as_uri()
    automagics = automagic.choose_automagic(automagic.available(context), pslist.PsList)
    context.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(
        pslist.PsList
    )
    try:
        plugin = plugins.construct_plugin(
            context, automagics, pslist.PsList, "plugins", None, None
        )
    except exceptions.UnsatisfiedException as exc:
        raise AnalysisError(
            "kernel",
            "initialization_failed",
            f"Unsatisfied requirements: {', '.join(sorted(exc.unsatisfied))}",
        ) from exc
    kernel = context.modules[plugin.config["kernel"]]
    table = context.symbol_space[kernel.symbol_table_name]
    if (
        table.config.get("isf_url")
        != (output / "symbols/linux/kernel.json").resolve().as_uri()
    ):
        raise AnalysisError(
            "kernel", "wrong_symbols", "Dump-specific generated ISF was not selected"
        )
    doc = json.loads(manifest.read_text())
    wanted = {}
    for row in doc.get("processes", []):
        name = row.get("file") or row.get("partial_file")
        if not isinstance(name, str) or Path(name).name != name:
            continue
        core = (manifest.parent / name).resolve()
        if core.parent != manifest.parent.resolve():
            continue
        pid = (row.get("identity") or {}).get("pid")
        try:
            wanted[pid] = core_ticks(core)
        except Exception:
            wanted[pid] = None
    result = {"boot_id": None, "processes": [], "issues": []}
    boots = set()
    for name in kernel.symbols:
        if not re.fullmatch(r"sysctl_bootid(?:\.\d+)?", name):
            continue
        try:
            raw = context.layers[kernel.layer_name].read(
                kernel.get_absolute_symbol_address(name), 16
            )
            value = uuid.UUID(bytes=raw)
            if value.version == 4:
                boots.add(str(value))
        except Exception as exc:
            result["issues"].append({"code": "boot_id_read", "detail": str(exc)})
    if len(boots) == 1:
        result["boot_id"] = next(iter(boots))
    else:
        result["issues"].append({"code": "boot_id_unavailable"})
    pid_filter = pslist.PsList.create_pid_filter(list(wanted))
    for task in pslist.PsList.list_tasks(context, kernel.name, filter_func=pid_filter):
        pid = int(task.pid)
        row = {
            "pid": pid,
            "name": utility.array_to_string(task.comm),
            "starttime": None,
            "container_id": None,
            "pod_uid": None,
            "env_start": None,
            "env_end": None,
            "cgroup_paths": [],
            "issues": [],
        }
        try:
            warnings = set()
            memberships = read_link_memberships(task, warnings)
            paths = [m.path for m in memberships]
            row["cgroup_paths"] = paths
            pods = set()
            containers = set()
            for path in paths:
                for part in path.split("/"):
                    pod = re.search(
                        r"pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})(?:\.slice)?$",
                        part,
                        re.IGNORECASE,
                    )
                    if pod:
                        pods.add(pod.group(1).replace("_", "-").lower())
                    cid = re.fullmatch(
                        r"(?:(?:cri-containerd|containerd|crio|docker|libpod)-)?([0-9a-f]{64})(?:\.scope)?",
                        part,
                        re.IGNORECASE,
                    )
                    if cid:
                        containers.add(cid.group(1).lower())
            if len(pods) == len(containers) == 1 and not warnings:
                row["pod_uid"] = next(iter(pods))
                row["container_id"] = next(iter(containers))
            row["issues"].extend(sorted(warnings))
            ticks = wanted.get(pid)
            if ticks and task.has_member("start_boottime"):
                ns = int(task.start_boottime)
                row["starttime"] = ns * ticks // 1000000000
            if task.mm:
                row["env_start"] = int(task.mm.env_start)
                row["env_end"] = int(task.mm.env_end)
                row["mm_address"] = hex(int(task.mm))
        except Exception as exc:
            row["issues"].append(str(exc))
        result["processes"].append(row)
    if not result["processes"]:
        result["issues"].append({"code": "no_target_tasks"})
    return result


def main():
    logging.basicConfig(level=logging.INFO)
    p = argparse.ArgumentParser()
    p.add_argument("--request", required=True)
    args = p.parse_args()
    request = json.loads(Path(args.request).read_text())
    result = collect(
        Path(request["dump"]), Path(request["manifest"]), Path(request["output"])
    )
    write_json(Path(request["output"]) / "kernel-context.json", result)


if __name__ == "__main__":
    main()
