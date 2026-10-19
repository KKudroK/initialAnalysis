"""Application/runtime analysis entry point; acquisition is external."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from .io import fingerprint, sha256, write_json
from .symbols import generate_symbols

DEFAULT_LIMITS = {
    "max_bytes_per_core": 268435456,
    "max_findings_per_core": 5000,
    "max_string_bytes": 65536,
    "deadline_seconds": 120,
}


def kernel_context(dump, manifest, output):
    start = time.monotonic()
    symbols = generate_symbols(dump, output, 600)
    symbol_seconds = time.monotonic() - start
    request = output / "kernel-request.json"
    write_json(
        request, {"dump": str(dump), "manifest": str(manifest), "output": str(output)}
    )
    start = time.monotonic()
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    with (output / "kernel.log").open("x") as log:
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "k8s_application_runtime.kernel",
                "--request",
                str(request),
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env,
            timeout=600,
            check=False,
        )
    if completed.returncode:
        raise RuntimeError("Kernel worker failed; see kernel.log")
    result = json.loads((output / "kernel-context.json").read_text())
    result["symbols"] = symbols
    result["timings"] = {
        "symbols_seconds": symbol_seconds,
        "kernel_seconds": time.monotonic() - start,
    }
    return result


EXECUTION_ENVIRONMENT_KEYS = {
    "PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "LD_LIBRARY_PATH",
    "JAVA_HOME",
    "JRE_HOME",
    "NODE_PATH",
    "GOROOT",
    "GOPATH",
    "HOME",
    "PWD",
    "OLDPWD",
}


def reference_context(finding):
    key = str(finding.get("key") or "").upper()
    if key in EXECUTION_ENVIRONMENT_KEYS:
        return "execution_environment"
    if re.fullmatch(
        r"KUBERNETES_(?:SERVICE_HOST|SERVICE_PORT(?:_[A-Z0-9_]+)?|"
        r"PORT(?:_[0-9]+_(?:TCP|UDP)(?:_(?:ADDR|PORT|PROTO))?)?)",
        key,
    ):
        # Match known discovery forms, preserving custom KUBERNETES_* app settings.
        return "orchestrator_environment"
    if finding.get("source") == "environment":
        if key == "HOSTNAME":
            return "self_identity"
    return "application_reference"


def triage(report):
    result = {
        "target_pod": {k: report["target_pod"].get(k) for k in ("uid", "name")},
        "processes": [],
    }
    for process in report.get("processes", []):
        endpoints = []
        for finding in process.get("references", []):
            if (
                finding.get("kind") != "endpoint"
                or reference_context(finding) != "application_reference"
            ):
                continue
            row = {
                "value": finding.get("value"),
                "key": finding.get("key"),
                "source": finding.get("source"),
                "endpoint": {
                    k: finding.get("endpoint", {}).get(k)
                    for k in ("scheme", "host", "port")
                },
            }
            if row not in endpoints:
                endpoints.append(row)
        if endpoints:
            result["processes"].append(
                {
                    "container_id": process.get("container_id"),
                    "pid": process.get("pid"),
                    "process_name": process.get("process_name"),
                    "runtimes": [
                        {"name": r["name"], "version": r.get("version")}
                        for r in process.get("runtimes", [])
                    ],
                    "endpoints": endpoints,
                }
            )
    return result


def analyze(dump: Path, manifest: Path, output: Path):
    from .analyzer import analyze as analyze_user

    dump = dump.expanduser().resolve()
    manifest = manifest.expanduser().resolve()
    output = output.expanduser().resolve()
    for path in (dump, manifest):
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"Input must be a nonempty file: {path}")
    # Validate the manifest before the expensive ISF step.
    document = json.loads(manifest.read_text())
    if document.get("tool") != "PodDump" or document.get("schema") != 2:
        raise ValueError("Expected PodDump schema-2 manifest")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    started = time.monotonic()
    input_fingerprints = {path: fingerprint(path) for path in (dump, manifest)}
    kernel = {"boot_id": None, "processes": [], "issues": []}
    try:
        kernel = kernel_context(dump, manifest, output)
    except Exception as exc:
        kernel["issues"].append(
            {"code": "kernel_context_unavailable", "detail": str(exc)}
        )
    before = time.monotonic()
    report = analyze_user(str(manifest), kernel, dict(DEFAULT_LIMITS))
    user_seconds = time.monotonic() - before
    for process in report.get("processes", []):
        for finding in process.get("references", []):
            finding["context"] = reference_context(finding)
    report["kernel_context"] = kernel
    before = time.monotonic()
    report["input"] = {
        "kernel_dump": {"path": str(dump), "sha256": sha256(dump)},
        "poddump_manifest": {"path": str(manifest), "sha256": sha256(manifest)},
    }
    if any(fingerprint(path) != stamp for path, stamp in input_fingerprints.items()):
        raise ValueError("An input changed during analysis; reports were not published")
    hashing_seconds = time.monotonic() - before
    report["limits"] = DEFAULT_LIMITS
    report["timings"] = {
        **kernel.get("timings", {}),
        "user_seconds": user_seconds,
        "input_hashing_seconds": hashing_seconds,
        "total_seconds": time.monotonic() - started,
    }
    write_json(output / "report.json", report)
    write_json(output / "triage.json", triage(report))
    return report
