"""Schema 3: self-contained, per-process network relations for triage consumers."""

from collections import Counter, defaultdict
from copy import deepcopy


def peer_matches(peer, tasks, by_address):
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
                    "container_id": key[1],
                    "container_name": None,
                    "ownership_status": holder["attribution_status"],
                    "process": {
                        "pid": holder["pid"],
                        "name": leader.get("comm") if verified else None,
                        "grouping": "process_leader"
                        if verified
                        else "task_without_verified_leader",
                        "tasks": [],
                    },
                    "evidence_refs": [candidate["socket_evidence_id"]],
                }
            group = groups[key]
            group["process"]["tasks"].append({"tid": holder["tid"], "name": holder.get("comm")})
            group["evidence_refs"].append(holder["evidence_id"])
        if not groups:
            groups[None] = {
                "kind": None,
                "name": None,
                "uid": None,
                "container_id": None,
                "container_name": None,
                "ownership_status": "unresolved",
                "process": None,
                "evidence_refs": [candidate["socket_evidence_id"]],
            }
        for group in groups.values():
            group.update(
                status="matched" if peer.get("status") == "matched" else "candidate",
                basis=candidate.get("match_basis") or [peer.get("basis")],
                reasons=sorted(
                    set(
                        peer.get("reasons", [])
                        + candidate.get("match_reasons", [])
                        + candidate.get("ownership_reasons", [])
                    )
                ),
                socket_endpoint=candidate["local_endpoint"],
                network_namespace_inode=candidate["network_namespace"]["inode"],
                holders_omitted=candidate["holders_omitted"],
            )
            if candidate.get("interface_evidence_id"):
                group["evidence_refs"].append(candidate["interface_evidence_id"])
            group["evidence_refs"] = sorted(set(group["evidence_refs"]))
            matches.append(group)
    return matches


def connection(sock, refs, user_clues, tasks, ns, by_address):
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
                "evidence_ref": candidate["flow_evidence_id"],
                "direction": candidate["socket_direction"],
                "peer_endpoint": {"ip": other.get("source_ip"), "port": other.get("source_port")},
                "seen_reply": candidate["seen_reply"],
                "lifecycle": "residual"
                if residual
                else "active"
                if quality.get("expiry") == "active"
                else "unverified",
                "integrity": quality.get("integrity", "unavailable"),
                "expiry": quality.get("expiry", "unavailable"),
                "collection_impact": quality.get("collection_impact", "unknown"),
                "reasons": candidate.get("reasons", []),
                "nat": {
                    "dnat": candidate["dnat"],
                    "snat": candidate["snat"],
                    "frontend_endpoint": candidate["frontend_endpoint"],
                    "backend_endpoint": candidate["translated_destination"],
                }
                if candidate["dnat"] or candidate["snat"]
                else None,
            }
        )
    reply = {f["seen_reply"] for f in flows}
    peer_status = peer.get("status", "not_run")
    if peer_status in {"candidate", "unmatched"} and not peer.get("candidate_count"):
        peer_status = "unresolved"
    return {
        "socket_id": sock["id"],
        "fds": sorted({r["fd"] for r in refs if r["fd"] is not None}),
        "holder_tids": sorted({r["tid"] for r in refs}),
        "protocol": sock["protocol"],
        "family": sock["family"],
        "state": sock["state"],
        "local_endpoint": sock["local_endpoint"],
        "remote_endpoint": sock["remote_endpoint"],
        "network_namespace_inode": ns.get(sock["network_namespace_id"], {}).get("inode"),
        "observations": {
            "socket_present": True,
            "conntrack_present": bool(flows),
            "conntrack_seen_reply": next(iter(reply)) if len(reply) == 1 else None,
        },
        "flow_matching": {
            "status": nat.get("status", "not_run"),
            "candidate_count": nat.get("candidate_count", 0),
            "candidates_truncated": nat.get("candidates_truncated", False),
            "reasons": nat.get("reasons", []),
        },
        "flow_matches": flows,
        "peer_matching": {
            "status": peer_status,
            "candidate_socket_count": peer.get("candidate_count", 0),
            "candidate_count_is_lower_bound": peer.get("candidate_count_is_lower_bound", False),
            "candidates_truncated": peer.get("candidates_truncated", False),
            "reasons": peer.get("reasons", []),
        },
        "peer_matches": peer_matches(peer, tasks, by_address),
        "user_clues": deepcopy(user_clues),
        "evidence_refs": [sock["evidence_id"]],
    }


def build_relation_report(view, details):
    """Project the selected view only; never widen target scope or alter evidence."""
    tasks = {t["id"]: t for t in details.get("evidence", {}).get("processes", [])}
    ns = {n["id"]: n for n in view["network_namespaces"]}
    by_address = {(t.get("layer_name"), t.get("address")): t for t in tasks.values()}
    clues_by_socket = defaultdict(list)
    for clue in view["user_memory"]["socket_clues"]:
        for sid in {m["socket_id"] for m in clue.get("socket_matches", [])}:
            clues_by_socket[sid].append(clue)
    sockets = defaultdict(list)
    for sock in view["sockets"]:
        refs = defaultdict(list)
        for ref in sock["references"]:
            refs[ref["process_id"]].append(ref)
        for pid, references in refs.items():
            sockets[pid].append(
                connection(sock, references, clues_by_socket[sock["id"]], tasks, ns, by_address)
            )
    containers = {}
    for process in view["processes"]:
        cid = process["container_id"]
        if cid not in containers:
            containers[cid] = {"name": None, "container_id": cid, "processes": []}
        containers[cid]["processes"].append(
            {
                "pid": process["pid"],
                "name": process["comm"],
                "grouping": process["grouping"],
                "attribution_status": process["attribution_status"],
                "network_namespace_inode": ns.get(process["network_namespace_id"], {}).get("inode"),
                "connections": sorted(
                    sockets[process["id"]], key=lambda c: (c["fds"], c["socket_id"])
                ),
                "evidence_refs": [process["evidence_id"]],
            }
        )
    connections = [c for rows in sockets.values() for c in rows]
    peer_uids = defaultdict(set)
    for conn in connections:
        for peer in conn["peer_matches"]:
            if peer["uid"] and peer["uid"] != view["target"]["pod_uid"]:
                peer_uids[peer["status"]].add(peer["uid"])
    counts = Counter(c["peer_matching"]["status"] for c in connections)
    summary = {
        k: v
        for k, v in view["summary"].items()
        if k not in {"socket_peer_statuses", "nat_statuses", "matched_other_pods"}
    }
    summary.update(
        connection_records=len(connections),
        peer_matching_statuses=dict(sorted(counts.items())),
        matched_other_pods=len(peer_uids["matched"]),
        candidate_other_pods=len(peer_uids["candidate"]),
        connections_with_conntrack=sum(c["observations"]["conntrack_present"] for c in connections),
    )
    user_memory = deepcopy(view["user_memory"])
    processes = {p["id"]: p for p in view["processes"]}
    for core in user_memory["cores"]:
        core["network_processes"] = [
            {
                "pid": processes[pid]["pid"],
                "container_id": processes[pid]["container_id"],
                "evidence_ref": processes[pid]["evidence_id"],
            }
            for pid in core.pop("network_process_ids", [])
            if pid in processes
        ]
    return {
        "schema_version": "3.0",
        "report_type": "pod_network_relations",
        "status": view["status"],
        "analysis_started_at": view.get("started_at"),
        "analysis_finished_at": view.get("finished_at"),
        "kernel_dump_sha256": (details.get("input") or {}).get("sha256"),
        "target_pod": {
            "name": None,
            "uid": view["target"]["pod_uid"],
            "node": view["target"].get("node"),
            "selection_status": view["target"]["selection_status"],
            "selection_basis": view["target"]["selection_basis"],
            "manifest_process_count": view["target"]["manifest_process_count"],
            "network_namespace_inodes": sorted(
                {n["inode"] for n in ns.values() if n.get("inode") is not None}
            ),
            "containers": [containers[c] for c in sorted(containers, key=lambda c: c or "")],
        },
        "summary": summary,
        "stages": view["stages"],
        "issues": view["issues"],
        "user_memory": user_memory,
        "scope": {
            **view["scope"],
            "relations": (
                "snapshot evidence; connection records are not packet/event counts; "
                "candidates are not confirmed delivery"
            ),
            "peer_matching": (
                "per-connection attribution, independent of whole-analysis status; "
                "inline resource identities"
            ),
            "user_clues": (
                "literal endpoint agreement and process context only; "
                "not proof of traffic or Service identity"
            ),
            "analysis_times": "processing timestamps, not communication times",
        },
    }
