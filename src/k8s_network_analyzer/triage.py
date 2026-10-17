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


def binding_endpoints(details):
    """Reuse the endpoint already recorded for each source/UDP-binding candidate."""
    evidence = (details or {}).get("evidence", {})
    paths = {
        socket["id"]: f"/evidence/sockets/{index}"
        for index, socket in enumerate(evidence.get("sockets", []))
    }
    bindings = defaultdict(dict)
    for source, result in evidence.get("socket_peers", {}).get("by_socket", {}).items():
        if source not in paths:
            continue
        for peer, info in result.get("candidate_details", {}).items():
            address = endpoint(info.get("endpoint"))
            if peer in paths and address and "udp_bound_socket" in info.get("basis", []):
                bindings[paths[source]][paths[peer]] = address
    return bindings


def peer_address(peer, flow_endpoints, remote, bindings, complete_flows):
    """Pair each UID with its own socket/binding address, never a Cartesian product."""
    address = endpoint(peer.get("socket_endpoint"))
    if address:
        return address
    if "udp_bound_socket" in peer.get("basis", []):
        recorded = bindings.get(peer.get("evidence_path"))
        if recorded:
            return recorded
        # A report-only export can still resolve a unique translated endpoint.
        if "nat_backend_endpoint" in peer["basis"]:
            if len(flow_endpoints) == 1 and complete_flows:
                return next(iter(flow_endpoints.values()))
        else:
            return remote
    # Preserve the Pod candidate even when its concrete address cannot be paired.
    return {"ip": None, "port": (peer.get("socket_endpoint") or {}).get("port")}


def communication(connection, bindings):
    """Retain every displayed resource/address candidate and upstream uncertainty."""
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
    flows, matches = flow["matches"], peer["matches"]
    flow_endpoints = {
        (address["ip"], address["port"]): address
        for candidate in flows
        if (address := endpoint(candidate.get("peer_endpoint")))
    }
    complete_flows = not flow["candidates_truncated"] and len(flows) == flow["candidate_count"]
    complete_flows &= all(endpoint(f.get("peer_endpoint")) is not None for f in flows)
    rows = {}

    def add(uid, address):
        rows[(uid, address["ip"], address["port"])] = {"pod_uid": uid, **address}

    for match in matches:
        address = peer_address(match, flow_endpoints, remote, bindings, complete_flows)
        if match["uid"] or address["ip"]:
            add(match["uid"], address)
    covered = {(r["ip"], r["port"]) for r in rows.values()}
    for key, address in flow_endpoints.items():
        if key not in covered:
            add(None, address)
    if not rows:
        add(None, remote)
    peers = sorted(rows.values(), key=lambda r: (r["ip"] or "", r["port"] or 0, r["pod_uid"] or ""))
    truncated = bool(
        flow["candidates_truncated"]
        or peer["candidates_truncated"]
        or peer["candidate_count_is_lower_bound"]
        or any(p["holders_omitted"] for p in matches)
    )
    ambiguous_flow = bool(flows or flow["candidate_count"]) and not (
        flow["status"] == "matched"
        and flow["candidate_count"] == 1
        and len(flows) == 1
        and len(flow_endpoints) == 1
        and flows[0]["lifecycle"] == "active"
        and not flow["candidates_truncated"]
    )
    matched = (
        peer["status"] == "matched"
        and len(peers) == 1
        and peers[0]["pod_uid"] is not None
        and peers[0]["ip"] is not None
        and all(p["ownership_status"] == "resolved" for p in matches)
        and not truncated
        and not ambiguous_flow
    )
    status = (
        "matched"
        if matched
        else "candidate"
        if matches or peer["candidate_socket_count"] or ambiguous_flow or truncated
        else "unresolved"
    )
    item = {"protocol": connection["protocol"], "peers": peers, "status": status}
    if any({"ip": p["ip"], "port": p["port"]} != remote for p in peers):
        item["via"] = remote
    if truncated:
        item["peers_truncated"] = True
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


def build_triage_report(report, details=None):
    """Read-only projection. Do not restore objects or repeat evidence correlation."""
    bindings = binding_endpoints(details)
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
                row = communication(connection, bindings.get(connection.get("evidence_path"), {}))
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
        "schema_version": "2.0",
        "report_type": "pod_communications",
        "status": report["status"],
        "target_pod": {"name": target["name"], "uid": target["uid"]},
        "processes": processes,
    }
