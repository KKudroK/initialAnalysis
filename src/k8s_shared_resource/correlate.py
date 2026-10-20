"""Snapshot-scoped object joins. Paths and namespace IDs are never join keys."""

from collections import defaultdict

SYSTEM_FS = {
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "devtmpfs",
    "sockfs",
    "pipefs",
    "anon_inodefs",
    "mqueue",
    "securityfs",
    "debugfs",
    "tracefs",
    "bpf",
    "pstore",
    "configfs",
    "nsfs",
    "overlay",
}


def process_index(kernel):
    # Threads can have distinct file tables; ownership is still the host TGID.
    result = {}
    for p in kernel.get("processes", []):
        if p["pid"] not in result or p.get("tid") == p["pid"]:
            result[p["pid"]] = p
    return result


def holder(ref, process, basis):
    return {
        "pod_uid": process.get("pod_uid"),
        "container_id": process.get("container_id"),
        "pid": process["pid"],
        "process_name": process.get("name"),
        "tid": ref.get("tid", process["pid"]),
        # Mount.source is a filesystem source (e.g. /dev/vda1), not evidence type.
        "source": "mount" if "mountpoint" in ref else ref["source"],
        "path": ref.get("path", ref.get("mountpoint")),
        "access": ref.get("access"),
        "basis": basis,
        **{
            k: ref[k]
            for k in ("fd", "start", "end", "offset", "length", "shared", "mount_id")
            if k in ref
        },
    }


def unique(rows):
    result = []
    for row in rows:
        if row not in result:
            result.append(row)
    return result


def overlap(a, b):
    lo = max(a["offset"], b["offset"])
    hi = min(a["offset"] + a["length"], b["offset"] + b["length"])
    return (lo, hi) if hi > lo else None


def correlate(kernel, target_uid):
    processes = process_index(kernel)
    objects = {o["id"]: o for o in kernel.get("objects", [])}
    refs = defaultdict(list)
    mounts = {m["id"]: m for m in kernel.get("mounts", [])}
    for ref in kernel.get("references", []):
        if ref.get("object_id") in objects and ref["pid"] in processes:
            refs[ref["object_id"]].append(ref)
    resources = []
    for key, rows in sorted(refs.items()):
        obj = objects[key]
        targets = [r for r in rows if processes[r["pid"]].get("pod_uid") == target_uid]
        if not targets:
            continue
        peers = [
            r
            for r in rows
            if processes[r["pid"]].get("pod_uid") not in (None, target_uid)
        ]
        file_targets = [r for r in targets if r["source"] == "fd"]
        if file_targets:
            resource = {
                "object_id": key,
                "kind": "file",
                "identity": obj,
                "target_holders": unique(
                    [
                        holder(r, processes[r["pid"]], "open_file_reference")
                        for r in file_targets
                    ]
                ),
                "peer_candidates": unique(
                    [holder(r, processes[r["pid"]], "same_file_object") for r in peers]
                ),
            }
            resources.append(resource)
        shared_targets = [
            r for r in targets if r["source"] == "vma" and r.get("shared")
        ]
        if shared_targets:
            candidates = []
            for peer in peers:
                if peer["source"] != "vma" or not peer.get("shared"):
                    continue
                for target in shared_targets:
                    common = overlap(target, peer)
                    if common:
                        candidates.append(
                            {
                                **holder(
                                    peer,
                                    processes[peer["pid"]],
                                    "same_shared_object_overlapping_range",
                                ),
                                "target_pid": target["pid"],
                                "target_start": target.get("start"),
                                "overlap_offset": common[0],
                                "overlap_length": common[1] - common[0],
                            }
                        )
            resources.append(
                {
                    "object_id": key,
                    "kind": "shared_memory",
                    "identity": obj,
                    "target_holders": unique(
                        [
                            holder(r, processes[r["pid"]], "shared_mapping")
                            for r in shared_targets
                        ]
                    ),
                    "peer_candidates": unique(candidates),
                }
            )
    mounted = defaultdict(list)
    for mount in mounts.values():
        if (
            mount.get("root_object_id") in objects
            and mount.get("mountpoint") != "/"
            and mount.get("filesystem") not in SYSTEM_FS
        ):
            mounted[mount["root_object_id"]].append(mount)
    for key, rows in sorted(mounted.items()):
        targets, peers = [], []
        for mount in rows:
            for pid in mount["processes"]:
                process = processes.get(pid, {})
                uid = process.get("pod_uid")
                if not uid:
                    continue
                row = holder(mount, process, "same_mounted_root_object")
                row["mount_id"] = mount["id"]
                (targets if uid == target_uid else peers).append(row)
        # Unmatched explicit mounts remain useful resource lookup hints.
        if targets:
            resources.append(
                {
                    "object_id": key,
                    "kind": "mounted_directory"
                    if objects[key].get("kind") == "directory"
                    else "mounted_file",
                    "identity": objects[key],
                    "target_holders": unique(targets),
                    "peer_candidates": unique(peers),
                }
            )
    return resources


def triage(report):
    target = report["target_pod"]
    out = {"target_pod": {"uid": target["uid"]}, "processes": []}
    processes = process_index(report["kernel"])
    rows = {}
    for p in processes.values():
        if p.get("pod_uid") == target["uid"]:
            rows[(p["pid"], p.get("container_id"))] = {
                "container_id": p.get("container_id"),
                "pid": p["pid"],
                "resources": [],
            }
    for resource in report["resources"]:
        identity = resource["identity"]
        for target_ref in resource["target_holders"]:
            key = (target_ref["pid"], target_ref["container_id"])
            if key not in rows:
                continue
            # Keep object/range evidence in report. Preserve all candidate identities.
            candidates = []
            for p in resource["peer_candidates"]:
                if p.get("target_pid", target_ref["pid"]) != target_ref["pid"]:
                    continue
                if "target_start" in p and p["target_start"] != target_ref.get("start"):
                    continue
                candidates.append(
                    {
                        k: p[k]
                        for k in (
                            "pod_uid",
                            "container_id",
                            "pid",
                            "path",
                            "access",
                            "basis",
                        )
                        if k in p
                    }
                )
            # Only emit resources with peers for this process and mapping.
            if not candidates:
                continue
            row = {
                "kind": resource["kind"],
                "path": target_ref["path"],
                "source": target_ref["source"],
                "access": target_ref["access"],
                "peer_candidates": unique(candidates),
            }
            # Common read-only system files are detailed evidence, not triage candidates.
            path = row["path"] or ""
            noise = identity.get("filesystem") in SYSTEM_FS or path in (
                "/etc/hosts",
                "/etc/hostname",
                "/etc/resolv.conf",
            )
            if row["source"] == "mount" and (
                path in ("/dev", "/proc", "/sys")
                or path.startswith(("/proc/", "/sys/"))
            ):
                noise = True
            if noise and resource["kind"] != "shared_memory":
                continue
            if (
                resource["kind"] == "shared_memory"
                and path.startswith(("/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"))
                and row["access"] == "read"
                and all(p.get("access") == "read" for p in candidates)
            ):
                continue
            if row not in rows[key]["resources"]:
                rows[key]["resources"].append(row)
    out["processes"] = sorted(
        [r for r in rows.values() if r["resources"]],
        key=lambda p: (p["container_id"] or "", p["pid"]),
    )
    return out
