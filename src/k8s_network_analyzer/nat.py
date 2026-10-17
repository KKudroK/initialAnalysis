"""Associate Netfilter NAT flows with existing socket and FD/cgroup evidence."""

from collections import defaultdict
from itertools import islice

from .socket_peers import MAX_CANDIDATES, endpoint_key

BASIS = "conntrack_original_reply_tuple_and_fd_cgroup_ownership"
SCOPE = (
    "same-dump Netfilter original/reply tuples including host netns; DNAT/SNAT mappings, "
    "not Kubernetes Service object identity; reply tuple alone is not proof of reply traffic; "
    "expired flows, IPVS/eBPF-specific tables and multi-hop NAT chains are not reconstructed"
)


def tuple_key(value):
    """Use the same address/protocol validation as the socket index."""
    key, reason, _ = endpoint_key(
        {
            "family": value.get("family"),
            "protocol_number": value.get("protocol"),
            "state": 1,
            "local_endpoint": {"ip": value.get("source_ip"), "port": value.get("source_port")},
            "remote_endpoint": {
                "ip": value.get("destination_ip"),
                "port": value.get("destination_port"),
            },
        }
    )
    return (key[:5] if key else None), reason


def flow_keys(flow):
    """Validate NAT flags against the two tuples, preserving questionable flows as candidates."""
    original, o_error = tuple_key(flow.get("original", {}))
    reply, r_error = tuple_key(flow.get("reply", {}))
    reasons = [e for e in (o_error, r_error) if e]
    status = flow.get("status")
    if type(status) is not int or status < 0:
        return original, reply, [*reasons, "conntrack_status_unavailable"]
    if not status & (1 << 3):
        reasons.append("conntrack_unconfirmed")
    if status & ((1 << 9) | (1 << 11) | (1 << 12)):
        reasons.append("conntrack_dying_template_or_clash")
    zone = flow.get("zone") or {}
    if (
        type(zone.get("id")) is not int
        or not 0 <= zone["id"] <= 65535
        or zone.get("direction") not in (1, 2, 3)
        or zone.get("flags") not in (0, 1)
    ):
        reasons.append("conntrack_zone_unavailable_or_invalid")
    if original and reply:
        if original[0] != reply[0] or flow["original"].get("family") != flow["reply"].get("family"):
            reasons.append("conntrack_tuple_protocol_or_family_mismatch")
        for bit, changed, name in (
            (4, original[1:3] != reply[3:5], "snat"),
            (5, original[3:5] != reply[1:3], "dnat"),
        ):
            if bool(status & (1 << bit)) != changed:
                reasons.append(f"{name}_flag_tuple_mismatch")
            if status & (1 << bit) and not status & (1 << (bit + 3)):
                reasons.append(f"{name}_not_initialized")
        if original == reply:
            reasons.append("conntrack_direction_ambiguous")
    return original, reply, sorted(set(reasons))


def namespace_reasons(flow, socket, namespaces):
    """Only a known host netns or the socket's own netns can establish flow context."""
    fid, sid = flow.get("network_namespace_id"), socket.get("network_namespace_id")
    if fid not in namespaces or sid not in namespaces:
        return ["flow_or_socket_namespace_unavailable"]
    _, _, link_local = endpoint_key(socket)
    if link_local:
        return ["link_local_interface_scope_unverified"]
    key, _, _ = endpoint_key(socket)
    if key and key[5] is not None and fid != sid:
        return ["loopback_namespace_mismatch"]
    ns = namespaces[fid]
    if fid != sid and not (ns.get("is_initial") and ns.get("initial_identity_known")):
        return ["flow_namespace_path_unverified"]
    return []


def merge_peer_result(direct, candidates, count, reasons, owners, incomplete=False):
    """Keep competing direct and NAT evidence ambiguous, including hidden candidates."""
    previous = set(direct.get("candidate_socket_ids", []))
    if previous and (previous != set(candidates) or direct.get("candidates_truncated")):
        reasons.append("competing_direct_socket_evidence")
        incomplete |= bool(direct.get("candidates_truncated")) or count > len(candidates)
        candidates = sorted(previous | set(candidates))
        count = max(count, direct["candidate_count"], len(candidates))
    if count > 1:
        reasons.append("multiple_translated_peer_sockets")
    selection_uncertain = bool(reasons)
    if not count:
        reasons.append("no_translated_reverse_socket_observed")
    result = {
        "status": "candidate" if selection_uncertain else "matched" if count == 1 else "unmatched",
        "basis": BASIS,
        "peer_socket_id": None,
        "peer_pod_uid": None,
        "candidate_socket_ids": candidates[:MAX_CANDIDATES],
        "candidate_count": count,
        "candidate_count_is_lower_bound": incomplete,
        "candidates_truncated": incomplete or count > min(len(candidates), MAX_CANDIDATES),
        "reasons": sorted(set(reasons)),
        "direct_match": direct,
    }
    if result["status"] == "matched":
        result.update(peer_socket_id=candidates[0], peer_pod_uid=owners[candidates[0]]["pod_uid"])
    return result


def correlate_nat(evidence, peers):
    """Index once and enrich peer results in place; never reread or change source sockets.

    Flow selection and peer ownership are separate outcomes. A known DNAT backend
    does not establish which unconnected/wildcard UDP socket received a datagram.
    """
    status = evidence.get("conntrack_status", "not_run")
    sockets = {s["id"]: s for s in evidence.get("sockets", [])}
    namespaces = {n["id"]: n for n in evidence.get("network_namespaces", [])}
    owners = peers["owners"]
    socket_index, socket_keys = defaultdict(list), {}
    for sid, socket in sorted(sockets.items()):
        key, _, _ = endpoint_key(socket)
        if key:
            socket_keys[sid] = key[:5]
            socket_index[key[:5]].append(sid)

    flows, keys, flow_concerns, flow_index = {}, {}, {}, defaultdict(list)
    for flow in evidence.get("conntrack_flows", []):
        original, reply, reasons = flow_keys(flow)
        flags = flow.get("status")
        nat_flag = type(flags) is int and flags & ((1 << 4) | (1 << 5))
        changed = (
            original and reply and original != (reply[0], reply[3], reply[4], reply[1], reply[2])
        )
        if not nat_flag and not changed:
            continue
        fid = flow["id"]
        flows[fid], keys[fid], flow_concerns[fid] = flow, (original, reply), reasons
        for direction, key in enumerate((original, reply)):
            if key:
                flow_index[key].append((fid, direction))

    results = {}
    for sid, socket in sorted(sockets.items()):
        result = {
            "status": "not_applicable" if sid not in socket_keys else "unmatched",
            "flow_evidence_id": None,
            "socket_direction": None,
            "selected_peer_endpoint": None,
            "flow_candidates": [],
            "candidate_count": 0,
            "candidates_truncated": False,
            "reasons": [],
        }
        results[sid] = result
        if status in {"not_run", "unavailable"}:
            result.update(status=status, reasons=["conntrack_" + status])
            continue
        if sid not in socket_keys:
            continue
        key = socket_keys[sid]
        bucket = flow_index.get(key, ())
        result.update(
            candidate_count=len(bucket), candidates_truncated=len(bucket) > MAX_CANDIDATES
        )
        if not bucket:
            result["reasons"] = ["no_nat_flow_observed"]
            continue
        reasons = [f"source_{r}" for r in owners[sid]["reasons"]]
        if status != "complete":
            reasons.append("conntrack_collection_incomplete")
        if len(bucket) != 1:
            reasons.append("multiple_conntrack_flows_or_directions")
        if len(socket_index[key]) != 1:
            reasons.append("multiple_source_sockets")
        candidates, peer_reasons, counted_keys = set(), [], set()
        candidate_count = 0
        for fid, direction in islice(bucket, MAX_CANDIDATES):
            flow = flows[fid]
            concerns = flow_concerns[fid] + namespace_reasons(flow, socket, namespaces)
            reasons.extend(concerns)
            result["flow_candidates"].append(
                {
                    "flow_evidence_id": fid,
                    "socket_direction": "original" if direction == 0 else "reply",
                    "reasons": sorted(set(concerns)),
                }
            )
            other = keys[fid][1 - direction]
            peer_bucket = socket_index.get(other, ())
            count = len(peer_bucket) - (1 if other == key else 0)
            if other not in counted_keys:
                candidate_count += count
                counted_keys.add(other)
            for peer in islice((p for p in peer_bucket if p != sid), MAX_CANDIDATES):
                candidates.add(peer)
                peer_reasons.extend(f"peer_{r}" for r in owners[peer]["reasons"])
                peer_reasons.extend(namespace_reasons(flow, sockets[peer], namespaces))
                if sockets[peer].get("state") != 1:
                    peer_reasons.append("peer_socket_not_established_or_connected")
        result.update(status="candidate" if reasons else "matched", reasons=sorted(set(reasons)))
        if result["status"] == "matched":
            fid, direction = bucket[0]
            other = keys[fid][1 - direction]
            result.update(
                flow_evidence_id=fid,
                socket_direction="original" if direction == 0 else "reply",
                selected_peer_endpoint={"ip": other[1], "port": other[2]},
            )
        if socket.get("state") != 1:
            peer_reasons.append("source_socket_not_established_or_connected")
        # Each distinct tuple bucket is counted once, even across zones/namespaces.
        peers["by_socket"][sid] = merge_peer_result(
            peers["by_socket"][sid],
            sorted(candidates),
            candidate_count,
            reasons + peer_reasons,
            owners,
            incomplete=result["candidates_truncated"],
        )
    if flows:
        peers["scope"] = (
            "same-dump direct or Netfilter NAT tuple association with FD/cgroup owners; "
            "duplicates, incomplete conntrack scans and uncertain holders remain candidates; "
            "not proof of traffic by a particular process or complete historical communication; "
            "flow state and original direct-match evidence are retained separately"
        )
    return {
        "status": status,
        "basis": BASIS,
        "by_socket": results,
        "flow_issues": {fid: reasons for fid, reasons in flow_concerns.items() if reasons},
        "nat_flow_count": len(flows),
        "candidate_limit_per_socket": MAX_CANDIDATES,
        "scope": SCOPE,
    }
