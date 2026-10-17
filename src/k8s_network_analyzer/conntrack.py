"""Collect conntrack with per-object hash integrity and bounded error scope."""

from collections import defaultdict


def expiry(timeout, now, confirmed=True):
    if not confirmed or type(timeout) is not int or type(now) is not int:
        return {"status": "unavailable"}
    delta = ((timeout - now + 2**31) % 2**32) - 2**31
    return {"status": "active" if delta > 0 else "expired", "remaining_ticks": delta}


def collect_hash(c, found, names, tuple_reader):
    rows, by_address, sightings = [], {}, defaultdict(list)
    audit = {"buckets_expected": 0, "buckets_visited": 0, "errors": [], "unknown_scope": False}
    c.conntrack_audit = audit
    mask = c.layer.address_mask

    def error(stage, obj, message):
        def fail():
            raise ValueError(message)

        c.read(stage, obj, fail)

    now = None
    clock_issues = []
    for symbol in ("jiffies", "jiffies_64"):
        try:
            # Respect the ISF's base type spelling and target width.
            now = int(c.kernel.object_from_symbol(symbol)) & 0xFFFFFFFF
            audit["clock_symbol"] = symbol
            break
        except Exception as exc:
            clock_issues.append({"symbol": symbol, "error": type(exc).__name__, "detail": str(exc)})
    audit["jiffies32"] = now
    audit["clock_issues"] = clock_issues if now is None else []

    def record(ct):
        namespace = c.net_pointer(ct.ct_net)
        status = int(ct.status)
        if not namespace:
            raise ValueError("NULL conntrack namespace")
        if tuple(int(t.tuple.dst.dir) for t in ct.tuplehash) != (0, 1):
            raise ValueError("conntrack tuple direction pair mismatch")
        original, reply = (tuple_reader(c, t.tuple) for t in ct.tuplehash)
        if (original.get("family"), original.get("protocol")) != (
            reply.get("family"),
            reply.get("protocol"),
        ):
            raise ValueError("conntrack tuple family/protocol mismatch")
        zone = {"id": 0, "direction": 3, "flags": 0}
        if ct.has_member("zone"):
            zone = {
                "id": int(ct.zone.id),
                "direction": int(ct.zone.dir),
                "flags": int(ct.zone.flags),
            }
        try:
            timeout = int(ct.timeout)
        except Exception:
            timeout = None
        return {
            "address": hex(ct.vol.offset),
            "namespace": hex(namespace),
            "original": original,
            "reply": reply,
            "status": status,
            "zone": zone,
            "seen_reply": bool(status & 2),
            "confirmed": bool(status & 8),
            "dying": bool(status & (1 << 9)),
            "snat": bool(status & 16),
            "dnat": bool(status & 32),
            "timeout": timeout,
            "expiry": expiry(timeout, now, bool(status & 8)),
            "source": "nf_conntrack_hash -> tuplehash -> nf_conn",
            "confidence": "hashed_flow_object",
            "limitation": "non-atomic snapshot; no historical packet inventory",
        }

    all_links, bad_buckets = set(), set()
    try:
        address = int(c.obj("pointer", found[names[0]])) & mask
        count = int(c.obj("unsigned int", found[names[1]]))
        if not address or not 0 < count <= 1048576:
            raise ValueError("NULL conntrack hash or invalid/excessive bucket count")
        audit["buckets_expected"] = count
        head_size = c.kernel.get_type("hlist_nulls_head").size
        entry_offset = c.kernel.get_type("nf_conntrack_tuple_hash").relative_child_offset("hnnode")
        tuple_offset = c.kernel.get_type("nf_conn").relative_child_offset("tuplehash")
        tuple_size = c.kernel.get_type("nf_conntrack_tuple_hash").size
        stop = False
        for start in range(0, count, min(c.limit, 4096)):
            heads = c.array(
                address + start * head_size, "hlist_nulls_head", min(c.limit, 4096, count - start)
            )
            for index, head in enumerate(heads, start):
                audit["buckets_visited"] += 1
                visited, issues, terminal = [], [], None
                failed = False
                try:
                    link, expected = int(head.first) & mask, int(head.vol.offset)
                    while link and not link & 1:
                        if link in all_links:
                            raise ValueError("conntrack cycle or node shared across buckets")
                        all_links.add(link)
                        entry = c.obj("nf_conntrack_tuple_hash", link - entry_offset)
                        direction = int(entry.tuple.dst.dir)
                        if direction not in (0, 1):
                            raise ValueError("invalid conntrack direction")
                        ct = c.obj(
                            "nf_conn", entry.vol.offset - tuple_offset - direction * tuple_size
                        )
                        addr = hex(ct.vol.offset)
                        valid_backlink = int(entry.hnnode.pprev) & mask == expected
                        sight = {
                            "bucket": index,
                            "direction": direction,
                            "backlink_valid": valid_backlink,
                        }
                        sightings[addr].append(sight)
                        visited.append(addr)
                        if not valid_backlink:
                            issues.append("hash backlink mismatch")
                        if addr not in by_address:
                            if len(by_address) >= c.limit:
                                stop = True
                                raise ValueError("conntrack object limit")
                            row = record(ct)
                            by_address[addr] = row
                            rows.append(row)
                        expected = entry.hnnode.vol.offset
                        link = int(entry.hnnode.next) & mask
                    terminal = link
                    if not link or link >> 1 != index:
                        issues.append(
                            f"conntrack hash terminator mismatch: bucket={index}, "
                            f"marker={hex(link)}"
                        )
                except Exception as exc:
                    failed = True
                    issues.append(f"{type(exc).__name__}: {exc}")
                if issues:
                    bad_buckets.add(index)
                    audit["errors"].append(
                        {
                            "bucket": index,
                            "flow_addresses": sorted(set(visited)),
                            "issues": issues,
                            "bounded": False,
                            "detached_leaf": bool(
                                not failed
                                and terminal
                                and terminal & 1
                                and len(visited) == 1
                                and by_address[visited[0]]["dying"]
                                and not sightings[visited[0]][-1]["backlink_valid"]
                            ),
                        }
                    )
                    error("conntrack.bucket", head, "; ".join(issues))
                if stop:
                    break
            if stop:
                break
    except Exception as exc:
        audit["unknown_scope"] = True
        error("conntrack.hash", found, str(exc))
    if audit["buckets_visited"] != audit["buckets_expected"] or not audit["buckets_expected"]:
        audit["unknown_scope"] = True
    for problem in audit["errors"]:
        # Only a fully read singleton dying object, observed in both directions,
        # bounds the damage. Unread pages, cycles, truncation and live nodes do not.
        addresses = problem["flow_addresses"]
        problem["bounded"] = bool(
            problem["detached_leaf"]
            and len(addresses) == 1
            and sorted(s["direction"] for s in sightings[addresses[0]]) == [0, 1]
        )
        if not problem["bounded"]:
            audit["unknown_scope"] = True
    for row in rows:
        seen = sightings[row["address"]]
        reasons = []
        if sorted(s["direction"] for s in seen) != [0, 1]:
            reasons.append("hash_direction_pair_missing_or_duplicate")
        if any(not s["backlink_valid"] for s in seen):
            reasons.append("hash_backlink_mismatch")
        if any(s["bucket"] in bad_buckets for s in seen):
            reasons.append("hash_bucket_damaged")
        if "hash_direction_pair_missing_or_duplicate" in reasons:
            audit["unknown_scope"] = True
            error("conntrack.integrity", row["address"], reasons[0])
        row["integrity"] = {
            "status": "invalid" if reasons else "valid",
            "reasons": reasons,
            "sightings": seen,
        }
    audit["status"] = "partial" if audit["unknown_scope"] or audit["errors"] else "complete"
    return rows
