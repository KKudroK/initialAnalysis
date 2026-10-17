"""Index UDP bindings as candidates, never as proof of datagram delivery."""

import ipaddress
from collections import defaultdict


def address(value):
    try:
        if not isinstance(value, str):
            return None
        ip = ipaddress.ip_address(value)
        if getattr(ip, "scope_id", None):
            return None
        return ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped else ip
    except (ValueError, TypeError):
        return None


class UdpBindings:
    def __init__(self, evidence):
        self.index = defaultdict(dict)
        self.cache = {}
        namespaces = {n["id"] for n in evidence.get("network_namespaces", [])}
        interfaces = defaultdict(list)
        for interface in evidence.get("interfaces", []):
            ns = interface.get("network_namespace_id")
            if ns not in namespaces:
                continue
            for row in interface.get("addresses", []):
                ip = address(row.get("ip"))
                if ip and not ip.is_unspecified and not ip.is_multicast:
                    interfaces[ns].append((ip, interface))
        for sock in evidence.get("sockets", []):
            if sock.get("protocol_number") != 17 or sock.get("family") not in (2, 10):
                continue
            local, remote = sock.get("local_endpoint") or {}, sock.get("remote_endpoint") or {}
            try:
                expected_version = {2: 4, 10: 6}[sock["family"]]
                if any(
                    ipaddress.ip_address(e.get("ip")).version != expected_version
                    for e in (local, remote)
                ):
                    continue
            except (ValueError, TypeError):
                continue
            lip, rip = address(local.get("ip")), address(remote.get("ip"))
            port = local.get("port")
            if (
                lip is None
                or rip is None
                or not rip.is_unspecified
                or remote.get("port") != 0
                or type(port) is not int
                or not 0 < port <= 65535
                or lip.is_multicast
                or sock.get("state") != 7
            ):
                continue
            ns = sock.get("network_namespace_id")
            for ip, interface in interfaces[ns]:
                if not lip.is_unspecified and lip != ip:
                    continue
                if sock["family"] == 2 and ip.version != 4:
                    continue
                if sock["family"] == 10 and ip.version == 4 and sock.get("ipv6_only") != 0:
                    continue
                bound = sock.get("bound_device_if")
                if bound and bound != interface.get("ifindex"):
                    continue
                reasons = ["udp_binding_candidate_not_packet_delivery", "udp_inventory_fd_only"]
                if bound is None:
                    reasons.append("bound_device_unavailable")
                if sock.get("reuse_port") != 0:
                    reasons.append("reuseport_enabled_or_unavailable")
                if ip.is_link_local:
                    reasons.append("link_local_interface_scope_unverified")
                key = (str(ip), port)
                self.index[key][sock["id"]] = {
                    "basis": [
                        "namespace_interface_address",
                        "udp_bound_socket",
                        "fd_cgroup_ownership",
                    ],
                    "reasons": reasons,
                    "network_namespace_id": ns,
                    "interface_evidence_id": interface["id"],
                    "endpoint": {"ip": str(ip), "port": port},
                }

    def lookup(self, reverse_tuple, source_namespace):
        """The tuple is expressed from the prospective receiver's perspective."""
        if not reverse_tuple or reverse_tuple[0] != 17:
            return {}
        ip = address(reverse_tuple[1])
        if ip is None:
            return {}
        key = (str(ip), reverse_tuple[2], source_namespace if ip.is_loopback else None)
        if key not in self.cache:
            self.cache[key] = {
                sid: info
                for sid, info in self.index.get((str(ip), reverse_tuple[2]), {}).items()
                if not ip.is_loopback or info["network_namespace_id"] == source_namespace
            }
        return self.cache[key]
