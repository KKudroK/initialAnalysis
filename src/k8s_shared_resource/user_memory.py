"""Bounded ELF Core reader and conservative storage-reference extraction."""

from __future__ import annotations

import bisect
import json
import mmap
import re
import struct
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from .io import fingerprint, sha256

MAX_SCAN = 128 * 1024 * 1024
MAX_FINDINGS = 2000
STORAGE_KEYS = re.compile(
    r"(?:FILE|PATH|DIR|VOLUME|MOUNT|STORAGE|SHM|SHARED|SOCKET|BUCKET|NFS|SMB|PVC|PV|CSI|RESOURCE)",
    re.I,
)
SKIP_KEYS = {
    "PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "LD_LIBRARY_PATH",
    "JAVA_HOME",
    "GOPATH",
    "GOROOT",
    "HOME",
    "PWD",
    "OLDPWD",
    "NODE_PATH",
}
ASSIGNMENT = re.compile(
    rb"(?<![A-Za-z0-9_])(?P<key>[A-Za-z_][A-Za-z0-9_.-]{1,95})"
    rb'["\']?\s*(?:=|:)\s*["\']?(?P<value>[^\x00\r\n"\',;{}<> ]{1,2048})'
)


def load_manifest(path):
    if path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("manifest exceeds 64 MiB")
    doc = json.loads(path.read_text())
    if doc.get("tool") != "PodDump" or doc.get("schema") != 2:
        raise ValueError("Expected PodDump schema-2 manifest")
    for field in ("boot_id", "pod_uid"):
        doc[field] = str(uuid.UUID(doc[field]))
    if not isinstance(doc.get("processes"), list) or len(doc["processes"]) > 10000:
        raise ValueError("Invalid manifest process list")
    seen = set()
    for entry in doc["processes"]:
        identity = entry.get("identity", {})
        pid, ticks, cid = (
            identity.get("pid"),
            identity.get("starttime"),
            identity.get("container_id"),
        )
        if (
            not isinstance(pid, int)
            or pid <= 0
            or not isinstance(ticks, int)
            or ticks < 0
            or not isinstance(cid, str)
            or not re.fullmatch("[a-f0-9]{64}", cid)
        ):
            raise ValueError("Invalid manifest process identity")
        if pid in seen:
            raise ValueError("Duplicate manifest PID")
        seen.add(pid)
        name = entry.get("file") or entry.get("partial_file")
        if name is None:
            continue
        if not isinstance(name, str) or Path(name).name != name or name in (".", ".."):
            raise ValueError("Core filename must be a single basename")
        core = (path.parent / name).resolve()
        if core.parent != path.parent.resolve():
            raise ValueError("Core file escapes manifest directory")
        cgroup = identity.get("cgroup", "")
        pods = re.findall(r"pod([0-9a-f_-]{36})(?:[./]|$)", cgroup, re.I)
        if pods and {p.replace("_", "-").lower() for p in pods} != {doc["pod_uid"]}:
            raise ValueError("Manifest cgroup/Pod mismatch")
        if cgroup and cid not in cgroup:
            raise ValueError("Manifest cgroup/Container mismatch")
    return doc


class Core:
    def __init__(self, path):
        self.path = path
        self.stream = path.open("rb")
        self.data = None
        self.loads, self.mappings, self.prstatus = [], [], set()
        self.pid, self.name, self.clock_ticks = None, None, None
        try:
            if path.stat().st_size < 64:
                raise ValueError("ELF header truncated")
            self.data = mmap.mmap(self.stream.fileno(), 0, access=mmap.ACCESS_READ)
            self._parse()
        except Exception:
            self.close()
            raise

    def close(self):
        if self.data is not None:
            self.data.close()
        self.stream.close()

    def _parse(self):
        d = self.data
        ident, kind, machine, version, _, phoff, _, _, eh, phsize, count, *_ = (
            struct.unpack_from("<16sHHIQQQIHHHHHH", d)
        )
        if (
            ident[:7] != b"\x7fELF\x02\x01\x01"
            or kind != 4
            or machine != 62
            or version != 1
        ):
            raise ValueError("Expected Linux x86_64 little-endian ELF Core")
        if (
            eh != 64
            or phsize != 56
            or not 0 < count < 65535
            or phoff < 64
            or phoff + count * phsize > len(d)
        ):
            raise ValueError("Invalid ELF program headers")
        for i in range(count):
            typ, flags, offset, address, _, size, memsize, _ = struct.unpack_from(
                "<IIQQQQQQ", d, phoff + i * phsize
            )
            if typ not in (1, 4):
                continue
            if offset + size > len(d):
                raise ValueError("Segment outside file")
            if typ == 1:
                if size > memsize or address + memsize > 2**64:
                    raise ValueError("Invalid PT_LOAD range")
                if size:
                    self.loads.append(
                        {
                            "start": address,
                            "end": address + size,
                            "file_offset": offset,
                            "flags": flags,
                        }
                    )
            else:
                if size > 16 * 1024 * 1024:
                    raise ValueError("ELF Note limit")
                self._notes(offset, offset + size)
        self.loads.sort(key=lambda s: s["start"])
        for a, b in zip(self.loads, self.loads[1:]):
            if a["end"] > b["start"]:
                raise ValueError("Overlapping PT_LOAD virtual ranges")
        ranges = sorted(
            (s["file_offset"], s["file_offset"] + s["end"] - s["start"])
            for s in self.loads
        )
        if any(a[1] > b[0] for a, b in zip(ranges, ranges[1:])):
            raise ValueError("Overlapping PT_LOAD file ranges")
        if self.pid is None or self.pid not in self.prstatus:
            raise ValueError("Missing consistent process notes")
        self.addresses = [s["start"] for s in self.loads]

    def _notes(self, cursor, end):
        d = self.data
        while cursor < end:
            if end - cursor < 12:
                if any(d[cursor:end]):
                    raise ValueError("Truncated note")
                return
            namesz, size, kind = struct.unpack_from("<III", d, cursor)
            nameoff = cursor + 12
            off = nameoff + ((namesz + 3) & ~3)
            stop = off + ((size + 3) & ~3)
            if stop > end or namesz > 256:
                raise ValueError("Truncated note data")
            if d[nameoff : nameoff + namesz].rstrip(b"\0") == b"CORE":
                if kind == 3 and size >= 136:
                    pid = struct.unpack_from("<i", d, off + 24)[0]
                    if self.pid is not None and self.pid != pid:
                        raise ValueError("Conflicting PID notes")
                    self.pid = pid
                    self.name = (
                        d[off + 40 : off + 56]
                        .split(b"\0")[0]
                        .decode("utf-8", "replace")
                    )
                elif kind == 1 and size >= 48:
                    self.prstatus.add(struct.unpack_from("<i", d, off + 32)[0])
                elif kind == 6 and size % 16 == 0:
                    for k, v in struct.iter_unpack("<QQ", d[off : off + size]):
                        if k == 17 and 0 < v <= 1000000:
                            self.clock_ticks = v
                elif kind == 0x46494C45:
                    if size < 16:
                        raise ValueError("Truncated NT_FILE")
                    count, page = struct.unpack_from("<QQ", d, off)
                    if (
                        count > 100000
                        or 16 + 24 * count > size
                        or not page
                        or page & (page - 1)
                    ):
                        raise ValueError("Invalid NT_FILE")
                    name = off + 16 + count * 24
                    for i in range(count):
                        start, stop_addr, pg = struct.unpack_from(
                            "<QQQ", d, off + 16 + i * 24
                        )
                        nul = d.find(b"\0", name, off + size)
                        if nul < 0 or start >= stop_addr:
                            raise ValueError("Invalid NT_FILE mapping")
                        self.mappings.append(
                            {
                                "start": hex(start),
                                "end": hex(stop_addr),
                                "offset": pg * page,
                                "path": d[name:nul].decode("utf-8", "replace"),
                            }
                        )
                        name = nul + 1
            cursor = stop

    def read(self, address, length):
        i = bisect.bisect_right(self.addresses, address) - 1
        if i < 0 or length < 0 or address + length > self.loads[i]["end"]:
            return None
        s = self.loads[i]
        off = s["file_offset"] + address - s["start"]
        return self.data[off : off + length]


def reference_kind(key, value):
    if key.upper() in SKIP_KEYS or not STORAGE_KEYS.search(key):
        return None
    if value.startswith("/") and not value.startswith("//"):
        return "path"
    try:
        url = urlsplit(value)
        if url.scheme.lower() in {
            "nfs",
            "smb",
            "cifs",
            "s3",
            "gs",
            "azure",
            "file",
            "unix",
        }:
            # Do not disclose credentials embedded in storage URLs.
            if url.username is None and url.password is None:
                return "storage_uri"
    except ValueError:
        return None
    if re.search(
        r"(?:PVC|PV|VOLUME|BUCKET|SHM|RESOURCE)(?:_?(?:NAME|ID))?$", key, re.I
    ):
        if not value.isdecimal() and re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}", value
        ):
            return "resource_name"
    return None


def analyze(manifest, doc):
    result = {
        "boot_id": doc["boot_id"],
        "processes": [],
        "issues": [],
        "limits": {"bytes_per_core": MAX_SCAN, "findings_per_core": MAX_FINDINGS},
    }
    for entry in doc["processes"]:
        ident = entry["identity"]
        row = {
            "pid": ident["pid"],
            "container_id": ident["container_id"],
            "pod_uid": doc["pod_uid"],
            "starttime": ident["starttime"],
            "process_name": None,
            "clock_ticks": None,
            "references": [],
            "mappings": [],
            "issues": [],
            "kernel_identity_match": False,
        }
        result["processes"].append(row)
        filename = entry.get("file") or entry.get("partial_file")
        if not filename:
            row["issues"].append("core_not_collected")
            continue
        path = manifest.parent / filename
        core = None
        try:
            before = fingerprint(path)
            core = Core(path)
            if core.pid != ident["pid"]:
                raise ValueError("Manifest/Core PID mismatch")
            row.update(
                process_name=core.name,
                clock_ticks=core.clock_ticks,
                mappings=core.mappings,
            )
            coverage = entry.get("details", {}).get("coverage", {})
            expected = sorted(
                (r["start"], r["end"], r["file_offset"], r["flags"])
                for r in coverage.get("captured_runs", [])
            )
            actual = sorted(
                (r["start"], r["end"], r["file_offset"], r["flags"]) for r in core.loads
            )
            if expected != actual:
                raise ValueError("PT_LOAD does not match PodDump captured_runs")
            if not coverage.get("complete"):
                row["issues"].append("capture_incomplete")
            scanned, seen = 0, set()
            # Initial stack/environment first; then every captured load in address order.
            loads = sorted(
                core.loads, key=lambda s: (s["start"] < 0x700000000000, s["start"])
            )
            for segment in loads:
                cursor = segment["file_offset"]
                end = cursor + segment["end"] - segment["start"]
                while (
                    cursor < end
                    and scanned < MAX_SCAN
                    and len(row["references"]) < MAX_FINDINGS
                ):
                    take = min(1024 * 1024, end - cursor, MAX_SCAN - scanned)
                    data = core.data[cursor : min(cursor + take + 4096, end)]
                    for match in ASSIGNMENT.finditer(data):
                        if match.start() >= take:
                            break
                        key = match["key"].decode("ascii")
                        value = match["value"].decode("utf-8", "replace")
                        kind = reference_kind(key, value)
                        if not kind:
                            continue
                        off = cursor + match.start()
                        if (off, key, value) in seen:
                            continue
                        seen.add((off, key, value))
                        address = segment["start"] + off - segment["file_offset"]
                        row["references"].append(
                            {
                                "kind": kind,
                                "key": key,
                                "value": value,
                                "source": "memory_key_value",
                                "evidence": {
                                    "core_file": filename,
                                    "file_offset": off,
                                    "virtual_address": hex(address),
                                    "length": len(match[0]),
                                    "nul_terminated_assignment": (
                                        match[0] == match["key"] + b"=" + match["value"]
                                        and core.read(address + len(match[0]), 1)
                                        == b"\0"
                                    ),
                                    "preceded_by_nul": core.read(address - 1, 1)
                                    == b"\0",
                                },
                            }
                        )
                        if len(row["references"]) == MAX_FINDINGS:
                            break
                    cursor += take
                    scanned += take
            total = sum(s["end"] - s["start"] for s in core.loads)
            row["scanned_bytes"] = scanned
            if scanned < total:
                row["issues"].append("scan_limit_reached")
            row["input"] = {
                "file": filename,
                "sha256": sha256(path),
                "bytes": before[2],
            }
            if fingerprint(path) != before:
                raise ValueError("Core changed during analysis")
        except Exception as exc:
            row["references"], row["mappings"] = [], []
            row["issues"].append(str(exc))
        finally:
            if core:
                core.close()
    return result


def bind_identities(user, kernel):
    leaders = {
        p["pid"]: p for p in kernel.get("processes", []) if p["pid"] == p.get("tid")
    }
    for process in user["processes"]:
        p = leaders.get(process["pid"])
        ticks = process.get("clock_ticks")
        valid = (
            p
            and kernel.get("boot_id")
            and user["boot_id"] == kernel["boot_id"]
            and p.get("container_id") == process["container_id"]
            and p.get("pod_uid") == process["pod_uid"]
            and ticks
            and p.get("start_boottime_ns") is not None
            and p["start_boottime_ns"] * ticks // 1000000000 == process["starttime"]
        )
        process["kernel_identity_match"] = bool(valid)
        if not valid:
            process["issues"].append("kernel_identity_not_verified")
            continue
        lo, hi = p.get("env_start"), p.get("env_end")
        if lo is not None and hi is not None:
            for r in process["references"]:
                address = int(r["evidence"]["virtual_address"], 16)
                if (
                    lo <= address
                    and address + r["evidence"]["length"] < hi
                    and r["evidence"].get("nul_terminated_assignment")
                    and (address == lo or r["evidence"].get("preceded_by_nul"))
                ):
                    r["source"] = "environment"
