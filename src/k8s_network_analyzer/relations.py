"""Schema 4: compact relationships and qualified memory clues for triage."""

from collections import defaultdict
from copy import deepcopy

from .reporting import CLUE_FIELDS


def evidence_paths(details):
    """Short JSON pointers into analysis-details.json, without duplicating evidence."""
    paths = {}
    for kind in ("processes", "sockets", "conntrack_flows"):
        for index, row in enumerate(details.get("evidence", {}).get(kind, [])):
            paths[row["id"]] = f"/evidence/{kind}/{index}"
    for index, core in enumerate(details.get("user_memory", {}).get("cores", [])):
        paths[core["id"]] = f"/user_memory/cores/{index}"
        for offset, finding in enumerate(core.get("findings", [])):
            paths[finding["id"]] = f"/user_memory/cores/{index}/findings/{offset}"
    return paths


def peer_matches(peer, tasks, by_address, paths):
    matches = []
    for candidate in peer.get("candidates", []):
        groups = {}
        for holder in candidate["holders"]:
            task = tasks.get(holder["evidence_id"], {})
            leader = (
                task
                if task.get("pid") == task.get("tid")
                else by_address.get((task.get("layer_name"), task.get("group_leader")), {})
            )
            verified = bool(
                leader
                and leader.get("pid") == task.get("pid")
                and leader.get("attribution", {}).get("container_id") == holder.get("container_id")
            )
            key = (
                holder.get("pod_uid"),
                holder.get("container_id"),
                leader.get("id") if verified else holder["evidence_id"],
            )
            if key not in groups:
                groups[key] = {
                    "kind": "Pod" if key[0] else None,
                    "name": None,
                    "uid": key[0],
                    "container": {"name": None, "container_id": key[1]},
                    "process": {
                        "pid": holder["pid"],
                        "name": leader.get("comm") if verified else None,
                    },
                    "ownership_status": holder["attribution_status"],
                }
        if not groups:
            groups[None] = {
                "kind": None,
                "name": None,
                "uid": None,
                "container": {"name": None, "container_id": None},
                "process": None,
                "ownership_status": "unresolved",
            }
        for group in groups.values():
            group.update(
                basis=[b for b in candidate.get("match_basis") or [peer.get("basis")] if b],
                # Connection-wide reasons are in peer.reasons, not repeated for every holder.
                reasons=sorted(
                    set(candidate.get("match_reasons", []) + candidate.get("ownership_reasons", []))
                    - set(peer.get("reasons", []))
                ),
                socket_endpoint=candidate["local_endpoint"],
                network_namespace_inode=candidate["network_namespace"]["inode"],
                holders_omitted=candidate["holders_omitted"],
                evidence_path=paths.get(candidate["socket_evidence_id"]),
            )
            matches.append(group)
    return matches


def connection(sock, refs, tasks, ns, by_address, paths):
    nat, peer = sock["nat"], sock["peer"]
    flows = []
    for candidate in nat.get("flow_candidates", []):
        other = (
            candidate["reply"]
            if candidate["socket_direction"] == "original"
            else candidate["original"]
        )
        quality = candidate.get("assessment", {})
        residual = candidate.get("dying") or quality.get("expiry") == "expired"
        flows.append(
            {
                "peer_endpoint": {"ip": other.get("source_ip"), "port": other.get("source_port")},
                "seen_reply": candidate["seen_reply"],
                "lifecycle": "residual"
                if residual
                else "active"
                if quality.get("expiry") == "active"
                else "unverified",
                "nat": {
                    "dnat": candidate["dnat"],
                    "snat": candidate["snat"],
                    "frontend_endpoint": candidate["frontend_endpoint"],
                    "backend_endpoint": candidate["translated_destination"],
                }
                if candidate["dnat"] or candidate["snat"]
                else None,
                "evidence_path": paths.get(candidate["flow_evidence_id"]),
            }
        )
    peer_status = peer.get("status", "not_run")
    if peer_status in {"candidate", "unmatched"} and not peer.get("candidate_count"):
        peer_status = "unresolved"
    return {
        "socket_id": sock["id"],
        "fds": sorted({r["fd"] for r in refs if r["fd"] is not None}),
        "protocol": sock["protocol"],
        "family": sock["family"],
        "state": sock["state"],
        "local_endpoint": sock["local_endpoint"],
        "remote_endpoint": sock["remote_endpoint"],
        "network_namespace_inode": ns.get(sock["network_namespace_id"], {}).get("inode"),
        "flow": {
            "status": nat.get("status", "not_run"),
            "candidate_count": nat.get("candidate_count", 0),
            "candidates_truncated": nat.get("candidates_truncated", False),
            "reasons": nat.get("reasons", []),
            "matches": flows,
        },
        "peer": {
            "status": peer_status,
            "candidate_socket_count": peer.get("candidate_count", 0),
            "candidate_count_is_lower_bound": peer.get("candidate_count_is_lower_bound", False),
            "candidates_truncated": peer.get("candidates_truncated", False),
            "reasons": peer.get("reasons", []),
            "matches": peer_matches(peer, tasks, by_address, paths),
        },
        "evidence_path": paths.get(sock["evidence_id"]),
    }


def user_clues(view, paths, sockets_by_process):
    """Assign clues only through verified identities; never join on PID alone."""
    by_core = defaultdict(list)
    for clue in view["socket_clues"] + view["process_candidates"]:
        by_core[clue["core_id"]].append(clue)
    by_process, unlinked = defaultdict(list), []
    for core in view["cores"]:
        linked = (
            core["network_process_ids"] if core["identity_status"] == "matched_identity" else []
        )
        clues = []
        for clue in by_core[core["id"]]:
            matches = clue.get("socket_matches", []) if linked else []
            item = {key: deepcopy(clue[key]) for key in CLUE_FIELDS if key in clue}
            item.update(
                scope="socket_endpoint"
                if matches
                else "process_context"
                if linked
                else "unlinked_core",
                socket_matches=deepcopy(matches),
                evidence_path=paths.get(clue["evidence_id"]),
            )
            if clue.get("truncated_fields"):
                item["truncated_fields"] = clue["truncated_fields"]
            clues.append(item)
        for pid in linked:
            socket_ids = {s["socket_id"] for s in sockets_by_process[pid]}
            for clue in clues:
                item = deepcopy(clue)
                item["socket_matches"] = [
                    m for m in item["socket_matches"] if m["socket_id"] in socket_ids
                ]
                item["scope"] = "socket_endpoint" if item["socket_matches"] else "process_context"
                by_process[pid].append(item)
        if not linked:
            unlinked.append(
                {
                    "manifest_pids": core["manifest_pids"],
                    "container_ids": core["manifest_container_ids"],
                    "identity_status": core["identity_status"],
                    "identity_reasons": core["identity_reasons"],
                    "clues": clues,
                    "evidence_path": paths.get(core["evidence_id"]),
                }
            )
    return by_process, unlinked


def build_relation_report(view, details):
    """Project only the selected view. Keep diagnostic objects in the details artifact."""
    tasks = {t["id"]: t for t in details.get("evidence", {}).get("processes", [])}
    ns = {n["id"]: n for n in view["network_namespaces"]}
    by_address = {(t.get("layer_name"), t.get("address")): t for t in tasks.values()}
    paths = evidence_paths(details)
    sockets = defaultdict(list)
    for sock in view["sockets"]:
        refs = defaultdict(list)
        for ref in sock["references"]:
            refs[ref["process_id"]].append(ref)
        for pid, references in refs.items():
            sockets[pid].append(connection(sock, references, tasks, ns, by_address, paths))
    clues_by_process, unlinked = user_clues(view["user_memory"], paths, sockets)
    containers = {}
    for process in view["processes"]:
        cid = process["container_id"]
        if cid not in containers:
            containers[cid] = {"name": None, "container_id": cid, "processes": []}
        containers[cid]["processes"].append(
            {
                "pid": process["pid"],
                "name": process["comm"] if process["grouping"] == "process_leader" else None,
                "network_namespace_inode": ns.get(process["network_namespace_id"], {}).get("inode"),
                "connections": sorted(
                    sockets[process["id"]], key=lambda c: (c["fds"], c["socket_id"])
                ),
                "user_clues": clues_by_process[process["id"]],
                "evidence_path": paths.get(process["evidence_id"]),
            }
        )
    presentation = view["user_memory"]["presentation"]
    return {
        "schema_version": "4.0",
        "report_type": "pod_network_relations",
        "status": view["status"],
        "coverage": {
            "evidence_scope": "memory_snapshot",
            "target_selection": view["target"]["selection_status"],
            "kernel": view["stages"]["kernel"],
            "user_kernel_correlation": view["stages"]["correlation"],
            "kernel_input_unchanged": (details.get("input") or {}).get(
                "stat_unchanged_during_analysis"
            ),
            "uncertain_target_tasks": view["summary"]["uncertain_target_tasks"],
        },
        "target_pod": {
            "name": None,
            "uid": view["target"]["pod_uid"],
            "containers": [containers[c] for c in sorted(containers, key=lambda c: c or "")],
        },
        "user_memory": {
            "status": view["user_memory"]["status"],
            "core_count": len(view["user_memory"]["cores"]),
            "matched_core_count": view["summary"]["matched_user_processes"],
            "omitted_clue_occurrences": presentation["standalone_token_occurrences_in_details_only"]
            + presentation["candidate_occurrences_over_display_limit"],
            "unlinked_cores": unlinked,
        },
    }
