"""Project full evidence into a compact report for the manifest's target Pod."""

import json
import uuid
from collections import Counter, defaultdict
from pathlib import Path

from .identity import CURRENT_TASKS

CANDIDATES_PER_CORE = 20
CLUE_FIELDS = ("kind", "key", "value", "host", "host_kind", "port", "port_source", "service_name")
PEER_HOLDERS_PER_SOCKET = 20


def target_uid(manifests):
    """Never fall back to all recovered Pods when the requested scope is unknown."""
    values = set()
    for manifest in manifests:
        value = manifest.get("pod_uid")
        try:
            if not isinstance(value, str) or str(uuid.UUID(value)) != value.lower():
                return None
        except ValueError:
            return None
        values.add(value.lower())
    return next(iter(values)) if len(values) == 1 else None


def issue_summary(details):
    evidence = details.get("evidence", {})
    user = details.get("user_memory", {})
    counts = Counter()
    for scope, issues in (
        ("analysis", details.get("errors", [])),
        ("kernel", evidence.get("issues", [])),
        ("user_memory", user.get("issues", [])),
        ("correlation", evidence.get("user_kernel", {}).get("issues", [])),
    ):
        for issue in issues:
            counts[
                (scope, issue.get("stage", scope), issue.get("code", issue.get("error", "issue")))
            ] += 1
    for core in user.get("cores", []):
        for issue in core.get("issues", []):
            counts[("user_memory", "core", issue.get("code", "issue"))] += 1
    return [
        {"scope": scope, "stage": stage, "code": code, "count": count}
        for (scope, stage, code), count in sorted(counts.items())
    ]


def summarize_user(user, links, uid, process_ids, socket_ids):
    associations = {row["core_id"]: row for row in links.get("associations", [])}
    process_links = {row["core_id"]: row for row in links.get("process_links", [])}
    matches = defaultdict(list)
    for match in links.get("endpoint_matches", []):
        # Require the verified association, never infer a join from PID or a string alone.
        association = associations.get(match["core_id"], {})
        if (
            association.get("status") == "matched_identity"
            and association.get("process_id") == match["process_id"]
            and match["process_id"] in process_ids
            and match["socket_id"] in socket_ids
        ):
            matches[(match["core_id"], match["user_evidence_id"])].append(match)

    cores, socket_clues, candidates = [], [], []
    omitted_tokens, omitted_limit, raw_findings = 0, 0, 0
    for core in user.get("cores", []):
        sources = [
            source
            for source in core["sources"]
            if uid
            and source.get("kind") == "poddump"
            and isinstance(source.get("pod_uid"), str)
            and source["pod_uid"].lower() == uid
        ]
        if not sources:
            continue
        cid = f"core-{len(cores) + 1}"
        association = associations.get(core["id"], {})
        linked_tasks = (
            process_links.get(core["id"], {}).get("task_ids", [])
            if association.get("status") == "matched_identity"
            else []
        )
        network_processes = sorted({process_ids[t] for t in linked_tasks if t in process_ids})
        identities = [
            source["identity"] for source in sources if isinstance(source.get("identity"), dict)
        ]
        cores.append(
            {
                "id": cid,
                "file": Path(core["path"]).name,
                "status": core["status"],
                "manifest_pids": sorted(
                    {i["pid"] for i in identities if type(i.get("pid")) is int}
                ),
                "manifest_container_ids": sorted(
                    {
                        i["container_id"]
                        for i in identities
                        if isinstance(i.get("container_id"), str)
                    }
                ),
                "core_pids": core.get("notes", {}).get("process_ids", []),
                "identity_status": association.get("status", "unresolved"),
                "identity_reasons": association.get("reasons", []),
                "network_process_ids": network_processes,
                "finding_occurrences": len(core["findings"]),
                "issue_count": len(core.get("issues", [])),
                "evidence_id": core["id"],
            }
        )
        groups = {}
        for finding in core["findings"]:
            raw_findings += 1
            values = {key: finding[key] for key in CLUE_FIELDS if key in finding}
            key = json.dumps(values, sort_keys=True)
            if key not in groups:
                groups[key] = {
                    **values,
                    "core_id": cid,
                    "occurrences": 0,
                    "evidence_id": finding["id"],
                    "socket_matches": set(),
                }
            group = groups[key]
            group["occurrences"] += 1
            for match in matches.get((core["id"], finding["id"]), []):
                group["socket_matches"].add((socket_ids[match["socket_id"]], match["basis"]))

        unlinked = []
        for group in groups.values():
            group["socket_matches"] = [
                {"socket_id": sid, "basis": basis} for sid, basis in sorted(group["socket_matches"])
            ]
            if group["socket_matches"]:
                group["interpretation"] = "literal_endpoint_agreement_not_proof_of_use"
                socket_clues.append(group)
            elif group.get("kind") in {"config", "url"}:
                group.pop("socket_matches")
                group["interpretation"] = "unverified_memory_candidate"
                unlinked.append(group)
            else:
                # Standalone domain/IP tokens are noisy; preserve them in user-evidence.json.
                omitted_tokens += group["occurrences"]

        unlinked.sort(
            key=lambda row: (
                0 if row.get("service_name") else 1 if row["kind"] == "config" else 2,
                -row["occurrences"],
                json.dumps({k: row[k] for k in CLUE_FIELDS if k in row}, sort_keys=True),
            )
        )
        candidates.extend(unlinked[:CANDIDATES_PER_CORE])
        omitted_limit += sum(row["occurrences"] for row in unlinked[CANDIDATES_PER_CORE:])

    for index, clue in enumerate(socket_clues + candidates, 1):
        clue["id"] = f"clue-{index}"
        # Long URLs/config values remain intact at the referenced evidence location.
        truncated = []
        for field in CLUE_FIELDS:
            if isinstance(clue.get(field), str) and len(clue[field]) > 512:
                clue[field] = clue[field][:512]
                truncated.append(field)
        if truncated:
            clue["truncated_fields"] = truncated
    return {
        "status": user.get("status", "not_supplied"),
        "cores": cores,
        "socket_clues": socket_clues,
        "process_candidates": candidates,
        "presentation": {
            "candidate_limit_per_core": CANDIDATES_PER_CORE,
            "standalone_token_occurrences_in_details_only": omitted_tokens,
            "candidate_occurrences_over_display_limit": omitted_limit,
            "total_finding_occurrences": raw_findings,
            "evidence_id_semantics": "first occurrence; all occurrences in user-evidence.json",
            "candidate_policy": (
                "deduplicated configs and URLs; service names, configs, then URLs; "
                "standalone tokens shown only when correlated with a target socket"
            ),
        },
    }


def summarize_peers(evidence, selected_sockets):
    """Show only peers of target sockets; keep all other node evidence in details."""
    if not selected_sockets:
        return {}
    peers = evidence.get("socket_peers", {})
    sockets = {s["id"]: s for s in evidence.get("sockets", [])}
    tasks = {p["id"]: p for p in evidence.get("processes", [])}
    namespaces = {n["id"]: n for n in evidence.get("network_namespaces", [])}
    views, candidates = {}, {}
    for sid in selected_sockets:
        result = peers.get("by_socket", {}).get(sid, {})
        view = {
            "status": result.get("status", "not_run"),
            "basis": result.get("basis", peers.get("basis")),
            "pod_uid": result.get("peer_pod_uid"),
            "socket_evidence_id": result.get("peer_socket_id"),
            "reasons": result.get("reasons", []),
            "candidate_count": result.get("candidate_count", 0),
            "candidate_count_is_lower_bound": result.get("candidate_count_is_lower_bound", False),
            "candidates_truncated": result.get("candidates_truncated", False),
            "candidates": [],
        }
        for peer in result.get("candidate_socket_ids", []):
            if peer not in candidates:
                socket = sockets[peer]
                owner = peers["owners"][peer]
                holders = []
                for pid in owner["process_ids"][:PEER_HOLDERS_PER_SOCKET]:
                    task = tasks[pid]
                    attr = task.get("attribution", {})
                    holders.append(
                        {
                            "pid": task["pid"],
                            "tid": task["tid"],
                            "comm": task.get("comm"),
                            "container_id": attr.get("container_id"),
                            "pod_uid": attr.get("pod_uid"),
                            "attribution_status": attr.get("status"),
                            "process_network_namespace_evidence_id": task.get(
                                "network_namespace_id"
                            ),
                            "evidence_id": pid,
                        }
                    )
                ns_id = socket.get("network_namespace_id")
                candidates[peer] = {
                    "socket_evidence_id": peer,
                    "protocol": socket.get("protocol"),
                    "state": socket.get("state_name"),
                    "local_endpoint": socket.get("local_endpoint"),
                    "remote_endpoint": socket.get("remote_endpoint"),
                    "network_namespace": {
                        "inode": namespaces.get(ns_id, {}).get("inode"),
                        "evidence_id": ns_id,
                    },
                    "pod_uid": owner["pod_uid"],
                    "ownership_reasons": owner["reasons"],
                    "holders": holders,
                    "holders_omitted": len(owner["process_ids"]) - len(holders),
                    "unresolved_reference_count": owner["unresolved_reference_count"],
                }
            info = result.get("candidate_details", {}).get(peer, {})
            view["candidates"].append(
                {
                    **candidates[peer],
                    "match_basis": info.get("basis", [view["basis"]]),
                    "match_reasons": info.get("reasons", []),
                    "interface_evidence_id": info.get("interface_evidence_id"),
                }
            )
        views[sid] = view
    return views


def summarize_nat(evidence, selected_sockets):
    """Expose only flow evidence associated with target sockets, with raw tuples retained."""
    nat = evidence.get("nat", {})
    flows = {f["id"]: f for f in evidence.get("conntrack_flows", [])}
    namespaces = {n["id"]: n for n in evidence.get("network_namespaces", [])}
    views = {}
    for sid in selected_sockets:
        result = nat.get("by_socket", {}).get(sid, {"status": "not_run"})
        view = {**result, "flow_candidates": []}
        for candidate in result.get("flow_candidates", []):
            flow = flows[candidate["flow_evidence_id"]]
            flags = flow.get("status")

            def flag(bit):
                return bool(flags & (1 << bit)) if type(flags) is int else None

            ns_id = flow.get("network_namespace_id")
            reply = flow.get("reply", {})
            original = flow.get("original", {})
            view["flow_candidates"].append(
                {
                    **candidate,
                    "original": original,
                    "reply": reply,
                    "frontend_endpoint": {
                        "ip": original.get("destination_ip"),
                        "port": original.get("destination_port"),
                    },
                    "translated_destination": {
                        "ip": reply.get("source_ip"),
                        "port": reply.get("source_port"),
                    },
                    "network_namespace": {
                        "inode": namespaces.get(ns_id, {}).get("inode"),
                        "is_host": namespaces.get(ns_id, {}).get("is_initial"),
                        "evidence_id": ns_id,
                    },
                    "zone": flow.get("zone"),
                    "dnat": flag(5),
                    "snat": flag(4),
                    "seen_reply": flag(1),
                    "confirmed": flag(3),
                    "dying": flag(9),
                    "status_bits": flags,
                    "service_identity": "unresolved",
                }
            )
        views[sid] = view
    return views


def build_socket_report(details):
    """Read-only presentation: restoration, attribution and correlation are not repeated."""
    evidence = details.get("evidence", {})
    user = details.get("user_memory", {})
    manifests = user.get("manifests", [])
    uid = target_uid(manifests)
    valid_kernel_input = (details.get("input") or {}).get(
        "stat_unchanged_during_analysis"
    ) is not False
    tasks = {
        row["id"]: row
        for row in evidence.get("processes", [])
        if valid_kernel_input
        and uid
        and row.get("attribution", {}).get("pod_uid") == uid
        and row["attribution"].get("status") in {"resolved", "pod_only"}
        and row.get("task_status") in CURRENT_TASKS
        and not row.get("pid_conflict")
    }
    all_sockets = {row["id"]: row for row in evidence.get("sockets", [])}
    references = [
        row
        for row in evidence.get("fd_references", [])
        if row.get("process_id") in tasks
        and row.get("ownership_status") == "resolved"
        and row.get("socket_id") in all_sockets
    ]
    active_tasks = {row["process_id"] for row in references}
    leaders = {
        (row.get("layer_name"), row["address"]): row
        for row in tasks.values()
        if row["pid"] == row["tid"]
    }

    def owner(task):
        leader = leaders.get((task.get("layer_name"), task.get("group_leader")))
        if (
            leader
            and leader["pid"] == task["pid"]
            and leader["attribution"].get("container_id") == task["attribution"].get("container_id")
        ):
            return leader
        return task

    owners = {owner(tasks[tid])["id"]: owner(tasks[tid]) for tid in active_tasks}
    process_ids = {key: f"process-{index}" for index, key in enumerate(sorted(owners), 1)}
    task_process_ids = {
        key: process_ids[owner(task)["id"]]
        for key, task in tasks.items()
        if owner(task)["id"] in process_ids
    }
    selected_sockets = {row["socket_id"] for row in references}
    peer_views = summarize_peers(evidence, selected_sockets)
    nat_views = summarize_nat(evidence, selected_sockets)
    socket_ids = {key: f"socket-{index}" for index, key in enumerate(sorted(selected_sockets), 1)}
    selected_ns = {tasks[key].get("network_namespace_id") for key in active_tasks}
    selected_ns.update(row.get("network_namespace_id") for row in owners.values())
    selected_ns.update(all_sockets[key].get("network_namespace_id") for key in selected_sockets)
    ns_rows = {
        row["id"]: row for row in evidence.get("network_namespaces", []) if row["id"] in selected_ns
    }
    ns_ids = {key: f"netns-{index}" for index, key in enumerate(sorted(ns_rows), 1)}
    processes = [
        {
            "id": process_ids[key],
            "pid": row["pid"],
            "comm": row.get("comm"),
            "container_id": row["attribution"].get("container_id"),
            "attribution_status": row["attribution"]["status"],
            "grouping": "process_leader"
            if row["pid"] == row["tid"]
            else "task_without_verified_leader",
            "network_namespace_id": ns_ids.get(row.get("network_namespace_id")),
            "evidence_id": key,
        }
        for key, row in sorted(owners.items())
    ]
    sockets = []
    refs_by_socket = defaultdict(list)
    for ref in references:
        task = tasks[ref["process_id"]]
        refs_by_socket[ref["socket_id"]].append(
            {
                "process_id": task_process_ids[task["id"]],
                "tid": task["tid"],
                "fd": ref.get("fd"),
                "process_network_namespace_id": ns_ids.get(task.get("network_namespace_id")),
            }
        )
    for key in sorted(selected_sockets):
        row = all_sockets[key]
        item = {
            "id": socket_ids[key],
            "family": {1: "UNIX", 2: "IPv4", 10: "IPv6"}.get(row.get("family"), row.get("family")),
            "protocol": row.get("protocol"),
            "protocol_number": row.get("protocol_number"),
            "state": row.get("state_name"),
            "state_code": row.get("state"),
            "local_endpoint": row.get("local_endpoint"),
            "remote_endpoint": row.get("remote_endpoint"),
            "network_namespace_id": ns_ids.get(row.get("network_namespace_id")),
            "references": refs_by_socket[key],
            "peer": peer_views[key],
            "nat": nat_views[key],
            "evidence_id": key,
        }
        if row.get("family") == 1:
            item.update(path=row.get("path"), abstract=row.get("abstract"))
        sockets.append(item)

    links = evidence.get("user_kernel", {})
    user_view = summarize_user(user, links, uid, task_process_ids, socket_ids)
    uncertain = sum(
        uid in row.get("attribution", {}).get("candidates", {}).get("pod_uids", [])
        for row in evidence.get("processes", [])
        if uid and row["id"] not in tasks
    )
    return {
        "schema_version": "2.0",
        "report_type": "pod_network",
        "status": details["status"],
        "started_at": details.get("started_at"),
        "finished_at": details.get("finished_at"),
        "target": {
            "pod_uid": uid,
            "selection_status": "selected" if uid else "unavailable",
            "selection_basis": "poddump_manifest_pod_uid",
            "node": manifests[0].get("node") if uid and manifests else None,
            "manifest_process_count": sum(m["process_count"] for m in manifests)
            if manifests and all(type(m.get("process_count")) is int for m in manifests)
            else None,
        },
        "stages": {
            "kernel": details.get("kernel_status", "pending"),
            "user_memory": user.get("status", "pending"),
            "correlation": links.get("status", "not_run"),
            "socket_peers": evidence.get("socket_peers", {}).get("status", "not_run"),
            "nat": evidence.get("nat", {}).get("status", "not_run"),
        },
        "summary": {
            "containers_with_sockets": len(
                {p["container_id"] for p in processes if p["container_id"]}
            ),
            "processes_with_sockets": len(processes),
            "tasks_with_sockets": len(active_tasks),
            "sockets": len(sockets),
            "fd_references": len(references),
            "network_namespaces": len(ns_rows),
            "user_cores": len(user_view["cores"]),
            "matched_user_processes": sum(
                c["identity_status"] == "matched_identity" for c in user_view["cores"]
            ),
            "socket_clues": len(user_view["socket_clues"]),
            "process_candidates": len(user_view["process_candidates"]),
            "uncertain_target_tasks": uncertain,
            "socket_peer_statuses": dict(
                sorted(Counter(p["status"] for p in peer_views.values()).items())
            ),
            "nat_statuses": dict(sorted(Counter(n["status"] for n in nat_views.values()).items())),
            "matched_other_pods": len(
                {
                    p["pod_uid"]
                    for p in peer_views.values()
                    if p["status"] == "matched" and p["pod_uid"] and p["pod_uid"] != uid
                }
            ),
        },
        "processes": processes,
        "sockets": sockets,
        "network_namespaces": [
            {"id": ns_ids[key], "inode": row.get("inode"), "evidence_id": key}
            for key, row in sorted(ns_rows.items())
        ],
        "user_memory": user_view,
        "issues": issue_summary(details),
        "scope": {
            "kernel_selection": (
                "own-cgroup Pod attribution and resolved FD holders; "
                "namespace sharing or PID alone does not establish membership"
            ),
            "sockets": (
                "target-Pod FD-reachable sockets; one object with all target holders; "
                "no orphan/TIME_WAIT inventory"
            ),
            "names": "only observed UID/ID; service clues do not establish Pod or Container names",
            "status": "overall pipeline status retained, including acquisition/analysis failures",
            "user_clues": (
                "memory candidates and literal endpoint agreement; "
                "not proof of use or simultaneous communication"
            ),
            "socket_peers": evidence.get("socket_peers", {}).get("scope", "not_run"),
            "nat": evidence.get("nat", {}).get("scope", "not_run"),
            "evidence_ids": (
                "socket/task/netns/conntrack IDs resolve in analysis-details.json; "
                "core/clue IDs in user-evidence.json"
            ),
        },
    }


def build_report(details):
    """Public schema 3 relation contract, based on the same selected evidence."""
    from .relations import build_relation_report

    return build_relation_report(build_socket_report(details), details)
