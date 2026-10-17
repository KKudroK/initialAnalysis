"""Correlate recovered socket endpoints without rereading memory or inferring NAT."""

import ipaddress
from collections import defaultdict
from itertools import islice

from .identity import CURRENT_TASKS
from .udp_peers import UdpBindings

MAX_CANDIDATES = 20
TCP_ACTIVE_STATES = {1, 2, 3, 4, 5, 8, 9, 11, 12}


def endpoint_key(socket):
    """Return a canonical directed tuple and address-scope properties."""
    family, protocol = socket.get("family"), socket.get("protocol_number")
    if family not in (2, 10) or protocol not in (6, 17):
        return None, "unsupported_family_or_protocol", False
    if protocol == 6 and socket.get("state") not in TCP_ACTIVE_STATES:
        return None, "tcp_not_active_connection", False
    addresses, ports = [], []
    for name in ("local_endpoint", "remote_endpoint"):
        endpoint = socket.get(name) or {}
        if not isinstance(endpoint.get("ip"), str):
            return None, "invalid_or_missing_endpoint", False
        try:
            address = ipaddress.ip_address(endpoint.get("ip"))
        except (ValueError, TypeError):
            return None, "invalid_or_missing_endpoint", False
        port = endpoint.get("port")
        if type(port) is not int or not 0 < port <= 65535:
            return None, "invalid_or_missing_port", False
        if address.version != {2: 4, 10: 6}[family] or getattr(address, "scope_id", None):
            return None, "unsupported_address_scope_or_family", False
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if address.is_unspecified or address.is_multicast or str(address) == "255.255.255.255":
            return None, "non_unicast_or_unspecified_endpoint", False
        addresses.append(address)
        ports.append(port)
    if addresses[0].version != addresses[1].version:
        return None, "mixed_endpoint_address_families", False
    # Loopback addresses only identify endpoints within the same socket netns.
    scope = socket.get("network_namespace_id") if any(a.is_loopback for a in addresses) else None
    key = (protocol, str(addresses[0]), ports[0], str(addresses[1]), ports[1], scope)
    return key, None, any(a.is_link_local for a in addresses)


def socket_owners(evidence):
    """Require every holder to have a current, unambiguous process and cgroup identity."""
    tasks = {p["id"]: p for p in evidence.get("processes", [])}
    holders = defaultdict(set)
    unresolved = defaultdict(int)
    for ref in evidence.get("fd_references", []):
        sid = ref["socket_id"]
        task = tasks.get(ref.get("process_id"))
        if (
            ref.get("ownership_status") != "resolved"
            or not task
            or task.get("task_status") not in CURRENT_TASKS
            or task.get("pid_conflict")
            or task.get("identity_conflict")
        ):
            unresolved[sid] += 1
        else:
            holders[sid].add(task["id"])
    owners = {}
    for socket in evidence.get("sockets", []):
        sid = socket["id"]
        process_ids = sorted(holders[sid])
        reasons, uids = [], set()
        if not process_ids or unresolved[sid]:
            reasons.append("unresolved_fd_holder")
        for pid in process_ids:
            attr = tasks[pid].get("attribution", {})
            if attr.get("status") != "resolved" or not all(
                attr.get(k) for k in ("pod_uid", "container_id")
            ):
                reasons.append("unresolved_container_or_pod")
            else:
                uids.add(attr["pod_uid"])
        if len(uids) > 1:
            reasons.append("socket_shared_across_pods")
        owners[sid] = {
            "process_ids": process_ids,
            "pod_uid": next(iter(uids)) if len(uids) == 1 and not reasons else None,
            "reasons": sorted(set(reasons)),
            "unresolved_reference_count": unresolved[sid],
        }
    return owners


def match_socket_peers(evidence):
    """Index once, then look up reversed tuples; bound duplicate candidate expansion.

    `matched` denotes a unique observed endpoint pair with known Pod holders, not
    verified routing, packet exchange, connection initiation, or capture simultaneity.
    """
    sockets = {s["id"]: s for s in evidence.get("sockets", [])}
    namespaces = {n["id"] for n in evidence.get("network_namespaces", [])}
    owners = socket_owners(evidence)
    index, keys, ineligible, concerns = defaultdict(list), {}, {}, {}
    for sid, socket in sorted(sockets.items()):
        key, reason, link_local = endpoint_key(socket)
        if key is None:
            ineligible[sid] = reason
            continue
        keys[sid] = key
        index[key].append(sid)
        concerns[sid] = list(owners[sid]["reasons"])
        if socket.get("network_namespace_id") not in namespaces:
            concerns[sid].append("socket_namespace_unavailable")
        if link_local:
            concerns[sid].append("link_local_interface_scope_unverified")
        if socket.get("state") != 1:
            concerns[sid].append(
                "tcp_not_established" if key[0] == 6 else "udp_connected_state_unverified"
            )

    bindings = UdpBindings(evidence)
    bucket_cache = {}
    results = {}
    for sid in sorted(sockets):
        row = {
            "status": "not_applicable" if sid in ineligible else "unmatched",
            "peer_socket_id": None,
            "peer_pod_uid": None,
            "candidate_socket_ids": [],
            "candidate_count": 0,
            "candidates_truncated": False,
            "reasons": [ineligible[sid]] if sid in ineligible else [],
        }
        results[sid] = row
        if sid in ineligible:
            continue
        key = keys[sid]
        reverse = (key[0], key[3], key[4], key[1], key[2], key[5])
        bound = bindings.lookup(reverse, sockets[sid].get("network_namespace_id"))
        scope_key = (reverse, sockets[sid].get("network_namespace_id"))
        if scope_key not in bucket_cache:
            exact = index.get(reverse, ())
            bucket_cache[scope_key] = sorted(set(exact) | set(bound)) if bound else exact
        bucket = bucket_cache[scope_key]
        count = len(bucket) - (1 if key == reverse else 0)
        if not count:
            row["reasons"] = ["no_reverse_socket_observed"]
            continue
        candidates = list(islice((peer for peer in bucket if peer != sid), MAX_CANDIDATES))
        row["candidate_details"] = {peer: bound[peer] for peer in candidates if peer in bound}
        reasons = [f"source_{reason}" for reason in concerns[sid]]
        if len(index[key]) > 1:
            reasons.append("multiple_forward_sockets")
        if count > 1:
            reasons.append("multiple_reverse_sockets")
        for peer in candidates:
            if peer in bound:
                reasons.extend(bound[peer]["reasons"])
                reasons.extend(f"peer_{reason}" for reason in owners[peer]["reasons"])
            else:
                reasons.extend(f"peer_{reason}" for reason in concerns[peer])
        row.update(
            status="candidate" if reasons else "matched",
            candidate_socket_ids=candidates,
            candidate_count=count,
            candidates_truncated=count > len(candidates),
            reasons=sorted(set(reasons)),
        )
        if row["status"] == "matched":
            row.update(peer_socket_id=candidates[0], peer_pod_uid=owners[candidates[0]]["pod_uid"])
    return {
        "status": "complete",
        "basis": "reverse_socket_tuple_and_fd_cgroup_ownership",
        "by_socket": results,
        "owners": owners,
        "candidate_limit_per_socket": MAX_CANDIDATES,
        "scope": (
            "same-dump TCP/connected-UDP endpoint agreement and UDP binding candidates; "
            "duplicate tuples and uncertain "
            "holders remain candidates; not proof of traffic, routing or historical communication; "
            "no NAT/Service translation; missing peers do not establish absence or externality"
        ),
    }
