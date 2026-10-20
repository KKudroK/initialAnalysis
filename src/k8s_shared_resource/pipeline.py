"""Independent kernel/user readers joined after evidence identity verification."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .correlate import correlate, triage
from .io import fingerprint, sha256, write_json
from .symbols import generate_symbols
from .user_memory import analyze as analyze_user
from .user_memory import bind_identities, load_manifest


def kernel_stage(dump, output):
    start = time.monotonic()
    symbols = generate_symbols(dump, output, 600)
    symbols_time = time.monotonic() - start
    request = output / "kernel-request.json"
    write_json(request, {"dump": str(dump), "output": str(output)})
    start = time.monotonic()
    with (output / "kernel.log").open("x") as log:
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "k8s_shared_resource.backend",
                "--request",
                str(request),
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
            timeout=660,
            env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache")),
        )
    if completed.returncode:
        raise RuntimeError("Kernel worker failed; see kernel.log")
    result = json.loads((output / "kernel-evidence.json").read_text())
    result["symbols"] = symbols
    result["timings"] = {
        "symbols_seconds": symbols_time,
        "kernel_seconds": time.monotonic() - start,
    }
    return result


def analyze(dump: Path, manifest: Path, output: Path):
    dump, manifest, output = (
        p.expanduser().resolve() for p in (dump, manifest, output)
    )
    for path in (dump, manifest):
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"Input must be a nonempty file: {path}")
    stamps = {p: fingerprint(p) for p in (dump, manifest)}
    doc = load_manifest(manifest)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    started = time.monotonic()

    def user_stage():
        start = time.monotonic()
        data = analyze_user(manifest, doc)
        return data, time.monotonic() - start

    with ThreadPoolExecutor(max_workers=2) as pool:
        kernel_future = pool.submit(kernel_stage, dump, output)
        user_future = pool.submit(user_stage)
        try:
            kernel = kernel_future.result()
        except Exception as exc:
            kernel = {
                "boot_id": None,
                "processes": [],
                "objects": [],
                "mounts": [],
                "references": [],
                "issues": [{"code": "kernel_unavailable", "detail": str(exc)}],
            }
        user, user_time = user_future.result()
    if kernel.get("boot_id") and kernel["boot_id"] != doc["boot_id"]:
        raise ValueError(
            "Kernel and PodDump boot IDs differ; reports were not published"
        )
    before = time.monotonic()
    bind_identities(user, kernel)
    resources = correlate(kernel, doc["pod_uid"])
    correlation_time = time.monotonic() - before
    if not any(p.get("pod_uid") == doc["pod_uid"] for p in kernel["processes"]):
        kernel["issues"].append({"code": "target_pod_not_observed"})
    before = time.monotonic()
    inputs = {
        "kernel_dump": {"path": str(dump), "sha256": sha256(dump)},
        "poddump_manifest": {"path": str(manifest), "sha256": sha256(manifest)},
    }
    if any(fingerprint(p) != stamp for p, stamp in stamps.items()):
        raise ValueError("Input changed during analysis; reports were not published")
    report = {
        "target_pod": {"uid": doc["pod_uid"], "name": None},
        "input": inputs,
        "kernel": kernel,
        "user": user,
        "resources": resources,
        "limitations": [
            "A live acquisition is not atomic; missing references do not prove absence.",
            "Object identities are scoped to this node dump; paths and inode numbers alone are not identities.",
            "File/mapping references and access modes do not prove reads, writes, data exchange, or impact.",
            "Mounted-root relationships describe accessible resources, not observed file access.",
            "PV/PVC mapping and Kubernetes volume graph construction belong to the downstream selection module.",
            "Only Pod-attributed tasks are correlated; other nodes and unobserved processes are not enumerated.",
            "No content reconstruction, rootfs comparison, anonymous private-page matching, or kernel integrity validation.",
        ],
        "timings": {
            **kernel.get("timings", {}),
            "user_seconds": user_time,
            "correlation_seconds": correlation_time,
            "input_hashing_seconds": time.monotonic() - before,
            "total_seconds": time.monotonic() - started,
        },
    }
    write_json(output / "report.json", report)
    write_json(output / "triage.json", triage(report))
    return report
