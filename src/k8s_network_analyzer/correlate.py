"""Join capture identities before relating user clues to kernel socket evidence."""

import ipaddress
from collections import defaultdict

from .identity import CURRENT_TASKS


def match_process(core, processes, kernel_metadata):
    base = {
        "core_id": core["id"],
        "status": "unresolved",
        "process_id": None,
        "candidate_process_ids": [],
        "reasons": [],
        "checks": {},
    }
    sources = [source for source in core["sources"] if source["kind"] == "poddump"]
    if not sources:
        base["reasons"] = ["capture_manifest_required; core PID namespace is unknown"]
        return base
    if core["status"] == "failed" or any(source["identity_issues"] for source in sources):
        base["status"] = "conflict"
        base["reasons"] = ["core_or_manifest_identity_not_consistent"]
        return base
    identities = {
        (
            source["identity"]["pid"],
            source["identity"]["starttime"],
            source["identity"]["container_id"],
            source["pod_uid"],
            source.get("boot_id"),
        )
        for source in sources
    }
    if len(identities) != 1:
        base.update(status="conflict", reasons=["conflicting_capture_identities"])
        return base
    pid, ticks, cid, uid, boot_id = next(iter(identities))
    candidates = [
        process
        for process in processes
        if process["pid"] == pid
        and process["tid"] == pid
        and process.get("task_status") in CURRENT_TASKS
    ]
    base["candidate_process_ids"] = [process["id"] for process in candidates]
    if len(candidates) != 1:
        base["reasons"] = ["no_unique_current_process_leader"]
        return base
    process = candidates[0]
    attribution = process["attribution"]
    checks = base["checks"]
    checks["pid"] = pid
    checks["container_id"] = attribution.get("container_id") == cid
    checks["pod_uid"] = attribution.get("pod_uid") == uid
    if (
        process.get("pid_conflict")
        or attribution["status"] != "resolved"
        or not checks["container_id"]
        or not checks["pod_uid"]
    ):
        base.update(status="conflict", reasons=["kernel_container_or_pod_identity_mismatch"])
        return base
    kernel_boot = kernel_metadata.get("boot_identity", {}).get("boot_id")
    if boot_id and kernel_boot:
        checks["boot_id"] = boot_id.lower() == kernel_boot.lower()
        if not checks["boot_id"]:
            base.update(status="conflict", reasons=["different_boot_id"])
            return base
    else:
        checks["boot_id"] = None
        base["reasons"].append("boot_identity_unavailable")
    hz = core["notes"].get("clock_ticks_per_second")
    start = process.get("start_boottime")
    # PodDump reads host /proc/PID/stat; don't substitute start_time (excludes suspend).
    # AT_CLKTCK is a target value, never the analysis host's os.sysconf().
    if type(start) is int and start >= 0 and hz == 100:
        kernel_ticks = start // (1_000_000_000 // hz)
        checks.update(
            starttime_ticks=(kernel_ticks == ticks),
            manifest_starttime_ticks=ticks,
            kernel_starttime_ticks=kernel_ticks,
            clock_ticks_per_second=hz,
        )
        if kernel_ticks != ticks:
            base.update(status="conflict", reasons=["starttime_mismatch_or_time_namespace_offset"])
            return base
    else:
        checks["starttime_ticks"] = None
        base["reasons"].append("comparable_start_boottime_or_AT_CLKTCK_unavailable")
    if base["reasons"]:
        base["status"] = "candidate"
    else:
        base.update(status="matched_identity", process_id=process["id"])
    return base


def correlate(user, evidence, metadata, *, limit=100000):
    associations, process_links, endpoint_matches, issues = [], [], [], []
    processes = evidence.get("processes", [])
    by_id = {process["id"]: process for process in processes}
    sockets = {socket["id"]: socket for socket in evidence.get("sockets", [])}
    for core in user["cores"]:
        match = match_process(core, processes, metadata)
        associations.append(match)
        if match["status"] != "matched_identity":
            continue
        leader = by_id[match["process_id"]]
        task_ids = {leader["id"]}
        task_ids.update(
            process["id"]
            for process in processes
            if process["pid"] == leader["pid"]
            and process.get("group_leader") == leader["address"]
            and process.get("layer_name") == leader.get("layer_name")
            and process.get("task_status") in CURRENT_TASKS
            and not process.get("pid_conflict")
        )
        socket_ids = sorted(
            {
                ref["socket_id"]
                for ref in evidence.get("fd_references", [])
                if ref["process_id"] in task_ids and ref["ownership_status"] == "resolved"
            }
        )
        process_links.append(
            {
                "core_id": core["id"],
                "process_id": leader["id"],
                "task_ids": sorted(task_ids),
                "socket_ids": socket_ids,
                "user_evidence_ids": [f["id"] for f in core["findings"]],
                "basis": "PID + Pod UID + Container ID + boot ID + start_boottime/AT_CLKTCK",
                "semantics": "process identity across captures; no simultaneity or causal claim",
            }
        )
        by_ip = defaultdict(list)
        for sid in socket_ids:
            remote = sockets[sid]["remote_endpoint"]
            try:
                address = ipaddress.ip_address(remote["ip"])
                if not address.is_unspecified:
                    by_ip[str(address)].append(sid)
            except (ValueError, TypeError):
                continue
        for clue in core["findings"]:
            if clue.get("host_kind") != "ip":
                continue
            for sid in by_ip.get(clue["host"], []):
                port = clue.get("port")
                if port is not None and port != sockets[sid]["remote_endpoint"]["port"]:
                    continue
                if len(endpoint_matches) >= limit:
                    issues.append({"code": "correlation_limit", "limit": limit})
                    return {
                        "associations": associations,
                        "process_links": process_links,
                        "endpoint_matches": endpoint_matches,
                        "issues": issues,
                    }
                endpoint_matches.append(
                    {
                        "core_id": core["id"],
                        "user_evidence_id": clue["id"],
                        "process_id": leader["id"],
                        "socket_id": sid,
                        "basis": "remote_ip_and_port" if port is not None else "remote_ip_only",
                        "port_source": clue.get("port_source", "explicit" if port else None),
                        "semantics": "literal endpoint agreement; does not prove string usage",
                    }
                )
    return {
        "associations": associations,
        "process_links": process_links,
        "endpoint_matches": endpoint_matches,
        "issues": issues,
    }
