"""One isolated Volatility context, one object inventory, no user-page reads."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import time
import uuid
from pathlib import Path

from .io import AnalysisError, write_json

LIMITS = {
    "tasks": 20000,
    "fds": 16384,
    "vmas": 32768,
    "mounts": 8192,
    "references": 1000000,
    "seconds": 600,
    "issues": 1000,
}
POD = re.compile(
    r"pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})(?:\.slice)?$",
    re.I,
)
CID = re.compile(
    r"(?:(?:cri-containerd|containerd|crio|docker|libpod)-)?([0-9a-f]{64})(?:\.scope)?$",
    re.I,
)


def is_shared_mapping(flags):
    # Linux /proc maps uses VM_MAYSHARE. VM_SHARED can be cleared for read-only FDs.
    # https://github.com/torvalds/linux/blob/v6.8/fs/proc/task_mmu.c#L238
    return bool(flags & 0x80)


def read_file_inode(file, *, allow_zero=False):
    """Volatility's inode.is_valid rejects inode 0, which is valid for SysV ID 0."""
    # Linux v6.8 ipc/shm.c:newseg assigns shm_perm.id to file_inode(file)->i_ino.
    pointers = []
    if file.has_member("f_inode"):
        pointers.append(file.f_inode)
    dentry = file.get_dentry()
    if dentry:
        pointers.append(dentry.d_inode)
    for pointer in pointers:
        if not pointer or not pointer.is_readable():
            continue
        inode = pointer.dereference()
        if (
            int(inode.i_ino) >= (0 if allow_zero else 1)
            and int(inode.i_count.counter) >= 0
        ):
            return inode
    return None


def initialize(dump, output):
    os.environ["XDG_CACHE_HOME"] = str(output / "cache")
    import volatility3.symbols
    from volatility3.framework import (
        automagic,
        constants,
        contexts,
        exceptions,
        plugins,
    )
    from volatility3.framework.automagic import stacker
    from volatility3.framework.symbols.linux.extensions import network  # noqa: F401
    from volatility3.plugins.linux import pslist

    constants.OFFLINE = True
    constants.CACHE_PATH = str(output / "cache/volatility3")
    Path(constants.CACHE_PATH).mkdir(parents=True, exist_ok=True)
    builtin = Path(constants.__file__).resolve().parent.parent / "symbols"
    volatility3.symbols.__path__ = [str(output / "symbols"), str(builtin)]
    context = contexts.Context()
    context.config["automagic.LayerStacker.single_location"] = dump.resolve().as_uri()
    autos = automagic.choose_automagic(automagic.available(context), pslist.PsList)
    context.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(
        pslist.PsList
    )
    try:
        plugin = plugins.construct_plugin(
            context, autos, pslist.PsList, "plugins", None, None
        )
    except exceptions.UnsatisfiedException as exc:
        raise AnalysisError(
            "kernel", "initialization_failed", str(exc.unsatisfied)
        ) from exc
    kernel = context.modules[plugin.config["kernel"]]
    table = context.symbol_space[kernel.symbol_table_name]
    if (
        table.config.get("isf_url")
        != (output / "symbols/linux/kernel.json").resolve().as_uri()
    ):
        raise AnalysisError(
            "kernel", "wrong_symbols", "Generated dump-specific ISF was not selected"
        )
    return context, kernel


def collect(dump, output):
    from volatility3.framework.objects import utility
    from volatility3.framework.symbols import linux
    from volatility3.plugins.linux import pslist

    from ._vendor.cgroups import read_link_memberships

    context, kernel = initialize(dump, output)
    linuxutils = linux.LinuxUtilities
    result = {
        "boot_id": None,
        "processes": [],
        "objects": [],
        "mounts": [],
        "references": [],
        "issues": [],
        "limits": LIMITS,
        "coverage": {
            "tasks_seen": 0,
            "pod_tasks": 0,
            "unattributed_tasks": 0,
            "scope": "pod-attributed tasks in this node snapshot",
        },
    }
    objects, mount_cache, fd_tables, mm_tables = {}, {}, set(), set()
    started = time.monotonic()

    def issue(code, detail="", **where):
        if len(result["issues"]) < LIMITS["issues"]:
            result["issues"].append(
                {"code": code, "detail": str(detail)[:1000], **where}
            )
        else:
            result["coverage"]["issues_truncated"] = True

    def budget():
        if time.monotonic() - started > LIMITS["seconds"]:
            raise TimeoutError("kernel traversal deadline")
        if len(result["references"]) >= LIMITS["references"]:
            raise TimeoutError("reference limit")

    def inode_object(inode):
        if not inode or not inode.i_sb or not inode.i_sb.is_readable():
            return None
        if hasattr(inode, "dereference"):
            inode = inode.dereference()
        inode_addr, sb_addr, number = (
            inode.vol.offset,
            int(inode.i_sb),
            int(inode.i_ino),
        )
        mode = int(inode.i_mode) & 0o170000
        if mode not in (0o100000, 0o040000):
            return None
        key = f"inode:{sb_addr:x}:{inode_addr:x}:{number}"
        if key not in objects:
            objects[key] = {
                "id": key,
                "scope": "this_kernel_dump",
                "kind": "file" if mode == 0o100000 else "directory",
                "inode_address": hex(inode_addr),
                "superblock_address": hex(sb_addr),
                "inode": number,
                "filesystem": str(inode.i_sb.get_type()),
                "device": f"{inode.i_sb.major}:{inode.i_sb.minor}",
                "size": int(inode.i_size),
                "mode": oct(int(inode.i_mode)),
            }
        return key

    shm_ops = set()
    for name in ("shm_file_operations", "shm_file_operations_huge"):
        if kernel.has_symbol(name):
            shm_ops.add(kernel.get_absolute_symbol_address(name))

    def file_object(file):
        info = {}
        if int(file.f_op) in shm_ops:
            # Use BTF/ISF layout, never an inferred private_data offset.
            if not kernel.has_type("shm_file_data"):
                raise ValueError("SysV shm_file_data layout is unavailable")
            sfd = kernel.object(
                "shm_file_data", offset=int(file.private_data), absolute=True
            )
            if not sfd.file or not sfd.file.is_readable() or int(sfd.file) == int(file):
                raise ValueError("SysV backing file is unavailable")
            if not sfd.ns or not sfd.ns.is_readable() or int(sfd.id) < 0:
                raise ValueError("SysV namespace/ID is unavailable")
            info = {
                "kind": "sysv_shm",
                "shmid": int(sfd.id),
                "ipc_namespace_address": hex(int(sfd.ns)),
                "ipc_namespace_inode": int(sfd.ns.ns.inum),
                "backing_file_address": hex(int(sfd.file)),
                "name": sfd.file.get_dentry().d_name.name_as_str(),
            }
            file = sfd.file
        inode = read_file_inode(file, allow_zero=bool(info))
        if info and (not inode or int(inode.i_ino) != info["shmid"]):
            raise ValueError("SysV inode/ID mismatch")
        key = inode_object(inode)
        if key and info:
            objects[key]["shared_object"] = info
        return key

    def reference_path(task, file, key):
        shm = objects[key].get("shared_object")
        if shm:
            # simple_dname in /proc maps; a pseudo-name, not a filesystem path.
            return "/" + shm["name"] + " (deleted)"
        return linuxutils.path_for_file(context, task, file)

    def mounts_for(task, row):
        namespace = task.nsproxy.mnt_ns
        cache_key = (int(namespace), int(task.fs.root.mnt), int(task.fs.root.dentry))
        if cache_key in mount_cache:
            for m in mount_cache[cache_key].values():
                if row["pid"] not in m["processes"]:
                    m["processes"].append(row["pid"])
            return mount_cache[cache_key]
        found = {}
        mount_cache[cache_key] = found
        seen = set()
        for count, mnt in enumerate(namespace.get_mount_points()):
            budget()
            if count >= LIMITS["mounts"]:
                issue("mount_limit", pid=row["pid"])
                break
            address = mnt.vol.offset
            if address in seen:
                issue("mount_cycle", pid=row["pid"])
                break
            seen.add(address)
            try:
                sb = mnt.get_mnt_sb()
                root = mnt.get_mnt_root()
                if not sb or not root:
                    continue
                mountpoint = linuxutils.get_path_mnt(task, mnt)
                if not mountpoint:
                    continue
                root_path = root.path()
                key = inode_object(root.d_inode)
                vf_addr = int(mnt.get_vfsmnt_current().vol.offset)
                ident = (
                    f"mount:{int(namespace):x}:{address:x}:{int(task.fs.root.dentry):x}"
                )
                data = {
                    "id": ident,
                    "namespace_inode": row.get("mount_namespace_inode"),
                    "namespace_address": hex(int(namespace)),
                    "mount_address": hex(address),
                    "vfsmount_address": hex(vf_addr),
                    "mount_id": int(mnt.mnt_id),
                    "parent_mount_id": int(mnt.mnt_parent.mnt_id),
                    "root_object_id": key,
                    "root_path": root_path,
                    "mountpoint": mountpoint,
                    "filesystem": str(sb.get_type()),
                    "superblock_address": hex(int(sb)),
                    "device": f"{sb.major}:{sb.minor}",
                    "source": str(mnt.get_devname() or ""),
                    "access": mnt.get_flags_access(),
                    "processes": [row["pid"]],
                }
                found[vf_addr] = data
                result["mounts"].append(data)
            except Exception as exc:
                issue("mount_unreadable", exc, pid=row["pid"], address=hex(address))
        return found

    boots = set()
    for name in kernel.symbols:
        if re.fullmatch(r"sysctl_bootid(?:\.\d+)?", name):
            try:
                raw = context.layers[kernel.layer_name].read(
                    kernel.get_absolute_symbol_address(name), 16
                )
                value = uuid.UUID(bytes=raw)
                if value.version == 4:
                    boots.add(str(value))
            except Exception as exc:
                issue("boot_id_read", exc)
    if len(boots) == 1:
        result["boot_id"] = next(iter(boots))
    else:
        issue("boot_id_unavailable")

    try:
        for count, task in enumerate(
            pslist.PsList.list_tasks(context, kernel.name, include_threads=True)
        ):
            budget()
            if count >= LIMITS["tasks"]:
                issue("task_limit")
                break
            result["coverage"]["tasks_seen"] += 1
            try:
                pid, tid = int(task.tgid), int(task.pid)
                warnings = set()
                paths = [m.path for m in read_link_memberships(task, warnings)]
                pods, containers = set(), set()
                for path in paths:
                    for part in path.split("/"):
                        if match := POD.search(part):
                            pods.add(match[1].replace("_", "-").lower())
                        if match := CID.fullmatch(part):
                            containers.add(match[1].lower())
                if warnings:
                    issue(
                        "cgroup_incomplete",
                        "; ".join(sorted(warnings)),
                        pid=pid,
                        tid=tid,
                    )
                if len(pods) != 1 or len(containers) != 1 or warnings:
                    result["coverage"]["unattributed_tasks"] += 1
                    continue
                row = {
                    "pid": pid,
                    "tid": tid,
                    "name": utility.array_to_string(task.comm),
                    "pod_uid": next(iter(pods)),
                    "container_id": next(iter(containers)),
                    "task_address": hex(task.vol.offset),
                    "cgroup_paths": paths,
                    "start_boottime_ns": int(task.start_boottime)
                    if task.has_member("start_boottime")
                    else None,
                    "mount_namespace_inode": int(task.nsproxy.mnt_ns.get_inode()),
                    "ipc_namespace_inode": int(task.nsproxy.ipc_ns.ns.inum),
                }
                if task.mm:
                    row.update(
                        env_start=int(task.mm.env_start), env_end=int(task.mm.env_end)
                    )
                result["processes"].append(row)
                result["coverage"]["pod_tasks"] += 1
            except Exception as exc:
                issue("task_unreadable", exc, address=hex(task.vol.offset))
                continue
            try:
                mount_map = mounts_for(task, row)
            except Exception as exc:
                issue("mounts_unavailable", exc, pid=pid)
                mount_map = {}
            table_key = (pid, int(task.files))
            if table_key not in fd_tables:
                fd_tables.add(table_key)
                try:
                    # Same source as lsof; a tighter bound is applied before enumeration.
                    if task.files and task.files.get_max_fds() > LIMITS["fds"]:
                        issue("fd_limit", pid=pid, tid=tid)
                    elif task.files:
                        for fd, file, path in linuxutils.files_descriptors_for_process(
                            context, kernel.symbol_table_name, task
                        ):
                            budget()
                            try:
                                key = file_object(file)
                                if not key:
                                    continue
                                fm = int(file.f_mode)
                                access = {
                                    0: "path_only",
                                    1: "read",
                                    2: "write",
                                    3: "read_write",
                                }[fm & 3]
                                mnt = mount_map.get(int(file.f_path.mnt))
                                result["references"].append(
                                    {
                                        "pid": pid,
                                        "tid": tid,
                                        "object_id": key,
                                        "source": "fd",
                                        "fd": int(fd),
                                        "path": path,
                                        "access": access,
                                        "file_address": hex(int(file)),
                                        "flags": int(file.f_flags),
                                        "mount_id": mnt["id"] if mnt else None,
                                    }
                                )
                            except Exception as exc:
                                issue("file_unreadable", exc, pid=pid, fd=int(fd))
                except Exception as exc:
                    issue("fds_unavailable", exc, pid=pid, tid=tid)
            mm_key = (pid, int(task.mm))
            if task.mm and mm_key not in mm_tables:
                mm_tables.add(mm_key)
                try:
                    seen_vmas = set()
                    # Pinned Volatility 2.28 raw traversal retains valid SysV ID-0 VMAs.
                    # get_vma_iter() calls is_valid(), whose inode heuristic rejects 0
                    # and raises before later VMAs. Validate each range here instead.
                    for n, vma in enumerate(task.mm._do_get_vma_iter()):
                        budget()
                        if n >= LIMITS["vmas"] or vma.vol.offset in seen_vmas:
                            issue("vma_limit_or_cycle", pid=pid)
                            break
                        seen_vmas.add(vma.vol.offset)
                        try:
                            if not vma.vm_file:
                                continue
                            start, end, flags = (
                                int(vma.vm_start),
                                int(vma.vm_end),
                                int(vma.vm_flags),
                            )
                            page_size = context.layers[kernel.layer_name].page_size
                            if (
                                end <= start
                                or end - start > 2**63
                                or start % page_size
                                or end % page_size
                                or int(vma.vm_mm) != int(task.mm)
                            ):
                                raise ValueError("invalid VMA range")
                            key = file_object(vma.vm_file)
                            if not key:
                                continue
                            mnt = mount_map.get(int(vma.vm_file.f_path.mnt))
                            result["references"].append(
                                {
                                    "pid": pid,
                                    "tid": tid,
                                    "object_id": key,
                                    "source": "vma",
                                    "path": reference_path(task, vma.vm_file, key),
                                    "access": {
                                        0: "none",
                                        1: "read",
                                        2: "write",
                                        3: "read_write",
                                    }[flags & 3],
                                    "shared": is_shared_mapping(flags),
                                    "executable": bool(flags & 4),
                                    "start": hex(start),
                                    "end": hex(end),
                                    "offset": int(vma.get_page_offset()),
                                    "length": end - start,
                                    "vma_address": hex(vma.vol.offset),
                                    "file_address": hex(int(vma.vm_file)),
                                    "mount_id": mnt["id"] if mnt else None,
                                }
                            )
                        except Exception as exc:
                            issue(
                                "vma_unreadable",
                                exc,
                                pid=pid,
                                address=hex(vma.vol.offset),
                            )
                except Exception as exc:
                    issue("vmas_unavailable", exc, pid=pid)
    except Exception as exc:
        issue("enumeration_incomplete", exc)
    result["objects"] = list(objects.values())
    return result


def main():
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True, type=Path)
    request = json.loads(parser.parse_args().request.read_text())
    output = Path(request["output"])
    result = collect(Path(request["dump"]), output)
    write_json(output / "kernel-evidence.json", result)


if __name__ == "__main__":
    main()
