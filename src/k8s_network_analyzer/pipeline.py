"""One-shot, dump-bound extraction and analysis with persistent failure reports."""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

from .correlate import correlate
from .identity import K8sContext
from .io import AnalysisError, fingerprint, sha256, write_json
from .nat import correlate_nat
from .normalize import normalize
from .reporting import build_report
from .socket_peers import match_socket_peers
from .symbols import generate_symbols
from .triage import build_triage_report
from .user_memory import analyze_inputs


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def run_backend(dump, output, features, scan_tasks, limit, timeout):
    request = output / "backend-request.json"
    write_json(
        request,
        {
            "dump": str(dump),
            "output": str(output),
            "features": sorted(features),
            "scan_tasks": scan_tasks,
            "limit": limit,
        },
    )
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    try:
        with (output / "backend.log").open("x") as log:
            completed = subprocess.run(
                [sys.executable, "-m", "k8s_network_analyzer.backend", "--request", str(request)],
                stdout=log,
                stderr=subprocess.STDOUT,
                env=env,
                timeout=timeout,
                check=False,
            )
    except subprocess.TimeoutExpired as exc:
        raise AnalysisError("backend", "timeout", f"Volatility exceeded {timeout:g}s") from exc
    if completed.returncode != 0:
        error_path = output / "backend-error.json"
        if error_path.is_file():
            error = json.loads(error_path.read_text())
            raise AnalysisError(error["stage"], error["code"], error["message"])
        raise AnalysisError("backend", "worker_failed", "See backend.log for worker diagnostics")
    return json.loads((output / "kernel-evidence.json").read_text())


def analyze(
    dump: Path | None,
    output: Path,
    *,
    context_path=None,
    symbol_timeout=600,
    backend_timeout=900,
    interfaces=True,
    conntrack=True,
    scan_tasks=False,
    limit=100000,
    user_cores=(),
    poddump_manifests=(),
    user_max_bytes=1024**3,
    user_max_findings=10000,
    progress=lambda message: None,
):
    dump = dump.expanduser().resolve() if dump is not None else None
    output = output.expanduser().resolve()
    has_user = bool(user_cores or poddump_manifests)
    if dump is None and not has_user:
        raise AnalysisError(
            "input", "missing_input", "Provide a kernel dump, user core, or manifest"
        )
    if dump is not None and not has_user and (not dump.is_file() or dump.stat().st_size == 0):
        raise AnalysisError("input", "invalid_dump", "Kernel dump must be a nonempty regular file")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {
        "schema_version": "1.1",
        "status": "running",
        "started_at": utc_now(),
        "input": {"path": str(dump)} if dump is not None else None,
        "tools": {
            name: version(name) for name in ("k8s-network-analyzer", "pakunoda", "volatility3")
        },
        "errors": [],
        "kernel_status": "not_supplied" if dump is None else "pending",
        "user_memory": {
            "status": "pending" if has_user else "not_supplied",
            "cores": [],
            "issues": [],
        },
    }
    initial, raw, exit_code = None, None, 1
    user_executor, user_future = None, None
    stage = "input"

    def record_error(exc):
        report["errors"].append(
            exc.as_dict()
            if isinstance(exc, AnalysisError)
            else {
                "stage": stage,
                "code": type(exc).__name__,
                "message": str(exc),
            }
        )

    try:
        evidence = normalize({}, "unavailable", K8sContext())
        if has_user:
            stage = "user_memory"
            progress("User Memory 분석을 시작합니다. 커널 입력은 별도 분기에서 병렬 처리합니다.")
            # Kernel-heavy work runs in Pakunoda/Volatility subprocesses. The user
            # worker only returns evidence; report mutation and output stay here.
            user_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="user-memory")
            user_future = user_executor.submit(
                analyze_inputs,
                user_cores,
                poddump_manifests,
                max_bytes=user_max_bytes,
                max_findings=user_max_findings,
            )
        stage = "input"
        if dump is not None:
            try:
                if not dump.is_file() or dump.stat().st_size == 0:
                    raise AnalysisError("input", "invalid_dump", "Kernel dump must be nonempty")
                initial = fingerprint(dump)
                report["input"]["size"] = initial[2]
                context = K8sContext()
                if context_path is not None:
                    context_path = Path(context_path).expanduser().resolve()
                    context_bytes = context_path.read_bytes()
                    import hashlib

                    report["k8s_context"] = {
                        "path": str(context_path),
                        "sha256": hashlib.sha256(context_bytes).hexdigest(),
                        "semantics": "optional external snapshot; capture time not inferred",
                    }
                    context = K8sContext(json.loads(context_bytes))
                progress("입력 덤프의 SHA256을 계산합니다.")
                report["input"]["sha256"] = sha256(dump)
                stage = "symbols"
                progress("Pakunoda로 덤프 전용 ISF를 생성·검증합니다.")
                report["symbols"] = generate_symbols(dump, output, symbol_timeout)
                stage = "backend"
                progress("Volatility로 프로세스·소켓·네트워크 네임스페이스·conntrack을 복원합니다.")
                features = {"sockets"}
                if interfaces:
                    features.add("interfaces")
                if conntrack:
                    features.add("conntrack")
                raw = run_backend(dump, output, features, scan_tasks, limit, backend_timeout)
                stage = "normalize"
                evidence = normalize(raw, report["input"]["sha256"], context)
                stage = "socket_peers"
                progress("복원된 양쪽 소켓의 주소·프로토콜과 프로세스 귀속을 대조합니다.")
                evidence["socket_peers"] = match_socket_peers(evidence)
                stage = "nat"
                progress("conntrack의 NAT 전후 흐름을 소켓·Pod 귀속 정보와 연결합니다.")
                evidence["nat"] = correlate_nat(evidence, evidence["socket_peers"])
                report["backend"] = {
                    "artifact": "kernel-evidence.json",
                    "metadata": raw.get("metadata", {}),
                    "capabilities": raw.get("capabilities", {}),
                    "unsupported": raw.get("unsupported", []),
                    "candidate_observations": raw.get("candidate_observations", []),
                }
                report["errors"].extend(raw.get("errors", []))
                attribution_issues = any(p["attribution"]["issues"] for p in evidence["processes"])
                unsupported = [
                    item
                    for item in raw.get("unsupported", [])
                    if item.get("feature") != "socket_coverage"
                ]
                partial = bool(
                    report["errors"]
                    or evidence["issues"]
                    or attribution_issues
                    or unsupported
                    or raw.get("namespace_candidates")
                    or not evidence["processes"]
                )
                report["kernel_status"] = "partial" if partial else "complete"
            except Exception as exc:
                report["kernel_status"] = "failed"
                record_error(exc)
        report["evidence"] = evidence
        stage = "user_memory"
        progress(
            "User Memory 분석 결과를 기다린 뒤 커널 증거와 연결합니다."
            if has_user
            else "User Memory 입력이 없어 커널 증거만 분석합니다."
        )
        if has_user:
            try:
                report["user_memory"] = user_future.result()
            except Exception as exc:
                report["user_memory"] = {
                    "status": "failed",
                    "cores": [],
                    "manifests": [],
                    "issues": [{"code": "analysis_failed", "message": str(exc)}],
                }
                record_error(exc)
            else:
                if report["user_memory"]["status"] == "failed":
                    report["errors"].append(
                        {
                            "stage": stage,
                            "code": "no_readable_cores",
                            "message": "See user_memory.issues for capture failures",
                        }
                    )
            write_json(output / "user-evidence.json", report["user_memory"])
        else:
            report["user_memory"] = analyze_inputs()
        stage = "correlation"
        links = correlate(report["user_memory"], evidence, raw.get("metadata", {}) if raw else {})
        attempted = has_user and report["kernel_status"] in {"complete", "partial"}
        correlation_partial = attempted and (
            links["issues"]
            or any(row["status"] != "matched_identity" for row in links["associations"])
        )
        links["status"] = (
            ("partial" if correlation_partial else "complete") if attempted else "not_run"
        )
        evidence["user_kernel"] = links
        evidence["scope"]["user_memory"] = report["user_memory"]["status"]
        report["evidence"] = evidence
        report["summary"] = {
            key: len(evidence[key])
            for key in (
                "processes",
                "sockets",
                "network_namespaces",
                "conntrack_flows",
                "fd_references",
                "observations",
                "pods",
            )
        }
        report["summary"].update(
            user_cores=len(report["user_memory"]["cores"]),
            user_findings=sum(len(core["findings"]) for core in report["user_memory"]["cores"]),
            matched_user_processes=len(links["process_links"]),
            user_kernel_endpoint_matches=len(links["endpoint_matches"]),
        )
        report["summary"]["attribution_statuses"] = {}
        for process in evidence["processes"]:
            status = process["attribution"]["status"]
            counts = report["summary"]["attribution_statuses"]
            counts[status] = counts.get(status, 0) + 1
        states = [
            state
            for state in (report["kernel_status"], report["user_memory"]["status"])
            if state != "not_supplied"
        ]
        if not any(state in {"complete", "partial"} for state in states):
            report["status"] = "failed"
        else:
            partial = any(state != "complete" for state in states) or correlation_partial
            report["status"] = "partial" if partial else "complete"
        exit_code = {"complete": 0, "partial": 2, "failed": 1}[report["status"]]
    except KeyboardInterrupt:
        report["status"] = "interrupted"
        report["errors"].append({"stage": stage, "code": "interrupted", "message": "Interrupted"})
        exit_code = 130
    except Exception as exc:
        report["status"] = "failed"
        record_error(exc)
    finally:
        if user_executor is not None:
            # Also join on interruption/failure, before hashing and publishing
            # artifacts, so no worker survives this analysis invocation.
            user_executor.shutdown(wait=True, cancel_futures=True)
        if initial is not None:
            try:
                unchanged = fingerprint(dump) == initial
            except OSError:
                unchanged = False
            report["input"]["stat_unchanged_during_analysis"] = unchanged
            if not unchanged:
                report["status"] = "failed"
                report["errors"].append(
                    {
                        "stage": "input",
                        "code": "dump_changed",
                        "message": "Input changed; derived kernel evidence is invalid",
                    }
                )
                exit_code = 1
        report["finished_at"] = utc_now()
        report["artifacts"] = {
            str(path.relative_to(output)): {"sha256": sha256(path), "size": path.stat().st_size}
            for path in sorted(output.rglob("*"))
            if path.is_file() and "cache" not in path.relative_to(output).parts
        }
        # Keep complete evidence and the internal API result; report.json is the Pod view.
        details_path = output / "analysis-details.json"
        write_json(details_path, report)
        focused = build_report(report)
        focused["artifacts"] = {
            name: metadata
            for name, metadata in report["artifacts"].items()
            if name in {"kernel-evidence.json", "user-evidence.json"}
        }
        focused["artifacts"][details_path.name] = {
            "sha256": sha256(details_path),
            "size": details_path.stat().st_size,
        }
        write_json(output / "report.json", focused)
        write_json(output / "triage.json", build_triage_report(focused, report))
    return report, exit_code
