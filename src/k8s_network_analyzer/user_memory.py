"""Analyze standalone ELF cores and PodDump schema-2 capture sets independently."""

import hashlib
import json
import re
import struct
import uuid
from pathlib import Path

from .clues import extract
from .elf_core import read_layout, strings
from .identity import HEX_ID, UUID_PATTERN, cgroup_identity
from .io import fingerprint, sha256


def manifest_sources(path: Path):
    path = path.expanduser().resolve()
    initial = fingerprint(path)
    if initial[2] > 64 * 1024 * 1024:
        raise ValueError("PodDump manifest exceeds the 64 MiB limit")
    data = path.read_bytes()
    if fingerprint(path) != initial:
        raise ValueError("PodDump manifest changed while it was read")
    document = json.loads(data)
    if (
        not isinstance(document, dict)
        or document.get("tool") != "PodDump"
        or document.get("schema") != 2
    ):
        raise ValueError("Expected a PodDump schema-2 manifest")
    if not isinstance(document.get("processes"), list):
        raise ValueError("PodDump processes must be a list")
    metadata = {
        "path": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "process_count": len(document["processes"]),
        **{
            key: document.get(key)
            for key in (
                "pod_uid",
                "boot_id",
                "node",
                "status",
                "wall_time_unix_ns",
                "clock_correlation",
                "atomicity",
                "request_id",
            )
        },
    }
    sources, issues = [], []
    for index, row in enumerate(document["processes"]):
        try:
            if not isinstance(row, dict):
                raise ValueError("Process record must be an object")
            name = row.get("file") or row.get("partial_file")
            if not isinstance(name, str) or not name or Path(name).name != name:
                raise ValueError(
                    "Process file must be a single filename within the manifest directory"
                )
            core = (path.parent / name).resolve()
            if not core.is_relative_to(path.parent):
                raise ValueError("Core resolves outside the capture directory")
            details = row.get("details") or {}
            coverage = details.get("coverage") or {}
            source = {
                "kind": "poddump",
                "manifest_sha256": metadata["sha256"],
                "manifest_path": str(path),
                "record_index": index,
                "identity": row.get("identity") or {},
                "pod_uid": metadata["pod_uid"],
                "boot_id": metadata["boot_id"],
                "capture_status": row.get("status"),
                "begin_ns": row.get("begin_ns"),
                "end_ns": row.get("end_ns"),
                "coverage": {
                    key: coverage.get(key)
                    for key in (
                        "complete",
                        "requested_bytes",
                        "captured_bytes",
                        "failed_bytes",
                        "unattempted_bytes",
                        "excluded_bytes",
                    )
                },
            }
            sources.append((core, source))
        except (ValueError, TypeError, AttributeError) as exc:
            issues.append(
                {
                    "code": "invalid_manifest_record",
                    "record_index": index,
                    "manifest_path": str(path),
                    "message": str(exc),
                }
            )
    if metadata["status"] != "complete":
        issues.append(
            {
                "code": "partial_acquisition",
                "manifest_path": str(path),
                "capture_status": metadata["status"],
            }
        )
    if not document["processes"]:
        issues.append({"code": "empty_manifest", "manifest_path": str(path)})
    return metadata, sources, issues


def validate_identity(source, notes):
    """Return manifest identity consistency checks, not a kernel identity assertion."""
    if source["kind"] != "poddump":
        return ["no_capture_manifest"]
    identity = source.get("identity")
    if not isinstance(identity, dict):
        return ["invalid_manifest_identity"]
    reasons = []
    boot_id = source.get("boot_id")
    if boot_id is not None:
        try:
            if not isinstance(boot_id, str) or str(uuid.UUID(boot_id)) != boot_id.lower():
                raise ValueError("Boot ID must be a canonical UUID")
        except ValueError:
            reasons.append("invalid_boot_id")
    pid, start = identity.get("pid"), identity.get("starttime")
    if type(pid) is not int or pid <= 0 or type(start) is not int or start < 0:
        reasons.append("invalid_pid_or_starttime")
    if notes.get("process_ids") != [pid]:
        reasons.append("core_pid_missing_or_conflicting")
    uid, cid = source.get("pod_uid"), identity.get("container_id")
    if not isinstance(uid, str) or not re.fullmatch(UUID_PATTERN, uid):
        reasons.append("invalid_pod_uid")
    if not isinstance(cid, str) or not HEX_ID.fullmatch(cid):
        reasons.append("invalid_container_id")
    cgroup = identity.get("cgroup")
    if not isinstance(cgroup, str):
        reasons.append("missing_cgroup_membership")
    else:
        parsed = cgroup_identity([cgroup])
        if parsed["pod_uids"] != [uid] or parsed["container_ids"] != [cid]:
            reasons.append("manifest_cgroup_identity_conflict")
    if source.get("capture_status") not in {"complete", "partial"}:
        reasons.append("capture_not_finalized")
    return reasons


def analyze_core(path: Path, sources, *, max_bytes, max_findings):
    initial = fingerprint(path)
    digest = sha256(path)
    identifier = f"core:{digest}:{hashlib.sha256(str(path).encode()).hexdigest()[:16]}"
    with path.open("rb") as stream:
        layout = read_layout(stream, path.stat().st_size)
        issues = layout["issues"]
        findings, scanned = [], 0
        capped = False
        for segment in layout["segments"]:
            remaining = max_bytes - scanned
            if remaining <= 0:
                issues.append({"code": "scan_byte_limit", "limit": max_bytes})
                break
            size = min(segment["available_bytes"], remaining)
            for offset, data in strings(stream, segment, size, issues):
                for clue in extract(data):
                    if len(findings) >= max_findings:
                        issues.append({"code": "finding_limit", "limit": max_findings})
                        capped = True
                        break
                    delta = offset + clue.pop("string_offset")
                    file_offset = segment["file_offset"] + delta
                    findings.append(
                        {
                            "id": f"{identifier}:clue:{len(findings)}",
                            "core_id": identifier,
                            "file_offset": file_offset,
                            "virtual_address": hex(segment["virtual_address"] + delta),
                            "segment_index": segment["index"],
                            **clue,
                        }
                    )
                if capped:
                    break
            # Count completed segments only; a finding limit may stop this segment early.
            if capped:
                break
            scanned += size
            if size < segment["available_bytes"]:
                issues.append({"code": "scan_byte_limit", "limit": max_bytes})
                break
    unchanged = fingerprint(path) == initial
    if not unchanged:
        findings = []
        issues.append(
            {"code": "core_changed", "message": "Input changed; extracted clues discarded"}
        )
    for source in sources:
        source["identity_issues"] = validate_identity(source, layout["notes"])
        if source["kind"] == "poddump" and source["identity_issues"]:
            issues.append(
                {
                    "code": "manifest_identity_inconsistent",
                    "source": source["manifest_path"],
                    "reasons": source["identity_issues"],
                }
            )
        if source["kind"] == "poddump" and (
            source.get("capture_status") != "complete"
            or source.get("coverage", {}).get("complete") is False
        ):
            issues.append({"code": "partial_core_acquisition", "source": source["manifest_path"]})
    return {
        "id": identifier,
        "path": str(path),
        "sha256": digest,
        "size": initial[2],
        "status": "failed" if not unchanged else "partial" if issues else "complete",
        "stat_unchanged_during_analysis": unchanged,
        "sources": sources,
        "architecture": layout["architecture"],
        "notes": layout["notes"],
        "segments": layout["segments"],
        "scanned_complete_segment_bytes": scanned,
        "findings": findings,
        "issues": issues,
    }


def analyze_inputs(cores=(), manifests=(), *, max_bytes=1024**3, max_findings=10000):
    if not cores and not manifests:
        return {
            "status": "not_supplied",
            "cores": [],
            "manifests": [],
            "issues": [],
            "reason": "No ELF Core or PodDump manifest was supplied",
        }
    sources, metadata, issues = {}, [], []
    for manifest in manifests:
        try:
            document, entries, errors = manifest_sources(Path(manifest))
            metadata.append(document)
            issues.extend(errors)
            for path, source in entries:
                if source not in sources.setdefault(path, []):
                    sources[path].append(source)
        except (OSError, ValueError, TypeError) as exc:
            issues.append(
                {"code": "manifest_unreadable", "path": str(manifest), "message": str(exc)}
            )
    for core in cores:
        path = Path(core).expanduser().resolve()
        if path not in sources:
            sources[path] = [{"kind": "standalone"}]
    results = []
    for path, origin in sources.items():
        try:
            if not path.is_file():
                raise ValueError("Core must be a regular file")
            results.append(
                analyze_core(path, origin, max_bytes=max_bytes, max_findings=max_findings)
            )
        except (OSError, ValueError, struct.error) as exc:
            issues.append({"code": "core_unreadable", "path": str(path), "message": str(exc)})
    useful = any(core["status"] != "failed" for core in results)
    partial = bool(issues or any(core["status"] != "complete" for core in results))
    return {
        "status": "failed" if not useful else "partial" if partial else "complete",
        "cores": results,
        "manifests": metadata,
        "issues": issues,
        "scope": {
            "memory": "captured PT_LOAD file bytes only; no zero filling/backing files",
            "strings": "ASCII network tokens in printable runs (also in UTF-8 text)",
            "max_bytes_per_core": max_bytes,
            "max_findings_per_core": max_findings,
            "meaning": "string/configuration candidates; not proof of communication",
        },
    }
