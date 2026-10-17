"""Snapshot-scoped entities and reusable FD/socket evidence for downstream analysis."""

from collections import defaultdict

from .identity import CURRENT_TASKS, K8sContext

TCP_STATES = {
    1: "ESTABLISHED",
    2: "SYN_SENT",
    3: "SYN_RECV",
    4: "FIN_WAIT1",
    5: "FIN_WAIT2",
    6: "TIME_WAIT",
    7: "CLOSE",
    8: "CLOSE_WAIT",
    9: "LAST_ACK",
    10: "LISTEN",
    11: "CLOSING",
    12: "NEW_SYN_RECV",
}


def normalize(raw: dict, snapshot: str, context: K8sContext) -> dict:
    layer = raw.get("metadata", {}).get("kernel_layer", "kernel")

    def object_id(kind, address, object_layer=layer):
        return f"{snapshot}:{kind}:{object_layer}:{address}" if address else None

    namespaces = [
        dict(
            row,
            id=object_id("netns", row["address"]),
        )
        for row in raw.get("namespaces", [])
    ]
    known_ns = {row["address"]: row["id"] for row in namespaces}
    processes, by_object, by_tid = [], {}, defaultdict(list)
    for task in raw.get("tasks", []):
        task_layer = task.get("layer_name", layer)
        identifier = object_id("task", task["address"], task_layer)
        process = dict(
            task,
            id=identifier,
            pid=task.get("tgid"),
            tid=task.get("pid"),
            network_namespace_id=known_ns.get(task.get("namespace")),
            attribution=context.attribute(task),
        )
        processes.append(process)
        by_object[(task_layer, task["address"])] = process
        if task.get("task_status") in CURRENT_TASKS:
            by_tid[task.get("pid")].append(process)

    sockets, references, observations, issues = [], [], [], []
    seen_sockets, seen_refs = set(), set()
    for source in raw.get("sockets", []):
        sid = object_id("sock", source["socket"])
        if sid in seen_sockets:
            raise ValueError(f"Backend emitted duplicate socket object {source['socket']}")
        seen_sockets.add(sid)
        socket = {k: v for k, v in source.items() if k != "holders"}
        socket.update(
            id=sid,
            network_namespace_id=known_ns.get(source.get("namespace")),
            local_endpoint={"ip": source.get("source_ip"), "port": source.get("source_port")},
            remote_endpoint={
                "ip": source.get("destination_ip"),
                "port": source.get("destination_port"),
            },
            state_name=(
                TCP_STATES.get(source.get("state"))
                if source.get("protocol_number") == 6 and source.get("family") in (2, 10)
                else source.get("state_name")
            ),
        )
        sockets.append(socket)
        for holder in source.get("holders", []):
            owner = by_object.get(
                (holder.get("task_layer_name", layer), holder.get("task_address"))
            )
            candidates = by_tid.get(holder.get("pid"), [])
            # Legacy reports have only TIDs: resolve only a unique current task.
            if not holder.get("task_address") and len(candidates) == 1:
                owner = candidates[0]
                if owner.get("pid_conflict"):
                    owner = None
            if owner and (
                owner.get("task_status") not in CURRENT_TASKS or owner["tid"] != holder.get("pid")
            ):
                owner = None
            owner_id = owner["id"] if owner else None
            key = (
                sid,
                owner_id,
                holder.get("task_address"),
                holder.get("pid"),
                holder.get("fd"),
                holder.get("file"),
            )
            if key in seen_refs:
                continue
            seen_refs.add(key)
            ref = dict(
                holder,
                socket_id=sid,
                process_id=owner_id,
                ownership_status="resolved" if owner else "unresolved",
            )
            references.append(ref)
            if owner is None:
                issues.append(
                    {
                        "code": "ambiguous_fd_holder",
                        "holder": holder,
                        "socket_id": sid,
                        "candidate_process_ids": [p["id"] for p in candidates],
                    }
                )
            observations.append(
                {
                    "process_id": owner_id,
                    "pid": owner["pid"] if owner else None,
                    "tid": holder.get("pid"),
                    "comm": owner.get("comm") if owner else None,
                    "attribution": owner["attribution"] if owner else {"status": "unresolved"},
                    "fd": holder.get("fd"),
                    "socket_id": sid,
                    "socket_network_namespace_id": socket["network_namespace_id"],
                    "process_network_namespace_id": owner["network_namespace_id"]
                    if owner
                    else None,
                    "local_endpoint": socket["local_endpoint"],
                    "remote_endpoint": socket["remote_endpoint"],
                    "protocol": socket.get("protocol"),
                    "state": socket["state_name"],
                    "evidence_kind": "fd_socket_reference",
                }
            )
    pods = defaultdict(lambda: {"process_ids": set(), "socket_ids": set()})
    for process in processes:
        uid = process["attribution"].get("pod_uid")
        if uid:
            pods[uid]["process_ids"].add(process["id"])
    for observation in observations:
        uid = observation["attribution"].get("pod_uid")
        if uid:
            pods[uid]["socket_ids"].add(observation["socket_id"])
    return {
        "processes": processes,
        "sockets": sockets,
        "network_namespaces": namespaces,
        "interfaces": [
            dict(
                row,
                id=object_id("interface", row["address"]),
                network_namespace_id=known_ns.get(row.get("namespace")),
            )
            for row in raw.get("interfaces", [])
        ],
        "conntrack_audit": raw.get("conntrack_audit", {}),
        "conntrack_flows": [
            dict(
                row,
                id=object_id("conntrack", row["address"]),
                network_namespace_id=known_ns.get(row.get("namespace")),
            )
            for row in raw.get("conntrack", [])
        ],
        "conntrack_status": (
            "unavailable"
            if any(u.get("feature") == "conntrack" for u in raw.get("unsupported", []))
            else "partial"
            if any(e.get("stage", "").startswith("conntrack.") for e in raw.get("errors", []))
            else "complete"
            if "conntrack" in raw.get("metadata", {}).get("enabled_features", [])
            else "not_run"
        ),
        "fd_references": references,
        "observations": observations,
        "issues": issues,
        "pods": [
            {"pod_uid": uid, **{key: sorted(value) for key, value in values.items()}}
            for uid, values in sorted(pods.items())
        ],
        "scope": {
            "process_identity": "task address + address layer + dump SHA256; pid=TGID, tid=PID",
            "socket_identity": "struct sock address + kernel layer + dump SHA256",
            "coverage": "FD-reachable sockets and bounded reciprocal UNIX peers",
            "endpoint_semantics": "stored socket endpoint; not proof of a completed exchange",
            "user_memory": "not_analyzed",
        },
    }
