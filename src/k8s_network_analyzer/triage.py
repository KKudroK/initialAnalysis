"""Small per-process communication summaries, projected from the full Pod report."""

import ipaddress
import json
from collections import defaultdict

MAX_HINTS = 3


def endpoint(value):
    """Keep specified endpoints, never turn a binding into a remote peer."""
    if not isinstance(value, dict) or type(value.get("port")) is not int:
        return None
    try:
        address = ipaddress.ip_address(value.get("ip"))
    except (ValueError, TypeError):
        return None
    if not 0 < value["port"] <= 65535 or getattr(address, "scope_id", None):
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_unspecified:
        return None
    return {"ip": str(address), "port": value["port"]}


def communication(connection):
    """Condense only unambiguous endpoints; retain the upstream attribution status."""
    remote = endpoint(connection.get("remote_endpoint"))
    if (
        connection.get("protocol") not in {"TCP", "UDP"}
        or connection.get("family") not in {"IPv4", "IPv6"}
        or not remote
        or not endpoint(connection.get("local_endpoint"))
        or connection.get("state") in {"LISTEN", "CLOSE"}
    ):
        return None

    flow, peer = connection["flow"], connection["peer"]
    flows, peers = flow["matches"], peer["matches"]
    selected_flow = (
        flows[0]
        if flow["status"] == "matched"
        and flow["candidate_count"] == 1
        and not flow["candidates_truncated"]
        and len(flows) == 1
        and flows[0]["lifecycle"] == "active"
        else None
    )
    translated = endpoint(selected_flow["peer_endpoint"]) if selected_flow else None
    # A candidate flow cannot establish which backend belongs to a VIP.
    ambiguous_flow = bool(flows or flow["candidate_count"]) and not (selected_flow and translated)
    remote_peer = translated if selected_flow and selected_flow["nat"] and translated else remote
    uids = {p["uid"] for p in peers}
    complete_peers = bool(peers) and not (
        peer["candidates_truncated"]
        or peer["candidate_count_is_lower_bound"]
        or any(p["holders_omitted"] or p["ownership_status"] != "resolved" for p in peers)
    )
    uid = (
        next(iter(uids))
        if complete_peers and len(uids) == 1 and None not in uids and not ambiguous_flow
        else None
    )
    status = (
        "matched"
        if peer["status"] == "matched" and uid
        else "candidate"
        if peers or peer["candidate_socket_count"] or ambiguous_flow
        else "unresolved"
    )
    item = {
        "protocol": connection["protocol"],
        "peer": {"pod_uid": uid, **remote_peer},
        "status": status,
    }
    if remote_peer != remote:
        item["via"] = remote
    return item


def linked_hints(process):
    """Strings remain optional hints, never resource identities or new edges."""
    hints = defaultdict(set)
    for clue in process.get("user_clues", []):
        if clue.get("scope") != "socket_endpoint" or clue.get("truncated_fields"):
            continue
        values = []
        if clue.get("kind") == "url" and clue.get("value"):
            values.append(("url", clue["value"]))
        if clue.get("host_kind") == "domain" and clue.get("host"):
            values.append(("domain", clue["host"]))
        if clue.get("service_name"):
            values.append(("service_name", clue["service_name"]))
        for match in clue.get("socket_matches", []):
            hints[match["socket_id"]].update(values)
    return hints


def build_triage_report(report):
    """Read-only projection. Do not restore objects or repeat evidence correlation."""
    target = report["target_pod"]
    processes = []
    valid = (
        report["coverage"]["target_selection"] == "selected"
        and target["uid"]
        and report["coverage"]["kernel_input_unchanged"] is not False
    )
    for container in target["containers"] if valid else []:
        for process in container["processes"]:
            hints = linked_hints(process)
            rows, row_hints = {}, defaultdict(set)
            for connection in process["connections"]:
                row = communication(connection)
                if row is None:
                    continue
                key = json.dumps(row, sort_keys=True)
                rows[key] = row
                row_hints[key].update(hints[connection["socket_id"]])
            communications = []
            for key in sorted(rows):
                row = rows[key]
                if row_hints[key]:
                    row["user_memory_hints"] = [
                        {"kind": kind, "value": value}
                        for kind, value in sorted(row_hints[key])[:MAX_HINTS]
                    ]
                communications.append(row)
            if communications:
                processes.append(
                    {
                        "container_id": container["container_id"],
                        "pid": process["pid"],
                        "process_name": process["name"],
                        "communications": communications,
                    }
                )
    return {
        "schema_version": "1.0",
        "report_type": "pod_communications",
        "status": report["status"],
        "target_pod": {"name": target["name"], "uid": target["uid"]},
        "processes": processes,
    }
