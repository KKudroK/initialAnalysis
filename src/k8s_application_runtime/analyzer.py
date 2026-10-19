"""Bounded application configuration triage using only Python's standard library.

ELF structures and stack provenance are validated before settings are attributed.
No target binaries are executed, external files opened, or heap graphs traversed.
"""

from __future__ import annotations

import bisect
import ipaddress
import json
import math
import mmap
import os
import re
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

DEFAULTS = {
    "max_bytes_per_core": 268435456,
    "max_findings_per_core": 5000,
    "max_string_bytes": 65536,
    "deadline_seconds": 120,
}
PRINTABLE = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]+")
KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,255}\Z")
SOURCE_CODE = re.compile(
    r"(?m)^\s*(?:def |class |import |from \w+ import |function |const |let |var |"
    r"#include|//|>>>|Traceback|Example(?:s)?:|Usage:)"
)
URI_SCHEMES = {
    "http",
    "https",
    "ws",
    "wss",
    "grpc",
    "grpcs",
    "tcp",
    "udp",
    "redis",
    "rediss",
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "mongodb",
    "mongodb+srv",
    "amqp",
    "amqps",
    "kafka",
    "nats",
    "s3",
    "gs",
    "azure",
    "ftp",
    "sftp",
    "ldap",
    "ldaps",
    "memcached",
    "mqtt",
    "mqtts",
}
DB_SCHEMES = {"postgres", "postgresql", "mysql", "mariadb", "mongodb", "mongodb+srv"}
RESOURCE_WORDS = {
    "bucket",
    "topic",
    "queue",
    "resource",
    "collection",
    "table",
    "volume",
    "share",
}
PATH_WORDS = {
    "path",
    "dir",
    "directory",
    "file",
    "mount",
    "mountpoint",
    "root",
    "socket",
}
ENDPOINT_WORDS = {
    "url",
    "uri",
    "endpoint",
    "host",
    "hostname",
    "server",
    "address",
    "addr",
    "dsn",
    "brokers",
    "bootstrap",
    "connection",
}


class InvalidCore(ValueError):
    pass


class LimitReached(Exception):
    pass


@dataclass(frozen=True)
class Segment:
    offset: int
    address: int
    size: int
    flags: int


class Core:
    """Strict ELF64 little-endian Core reader; missing memory is never synthesized."""

    def __init__(self, path: Path, filename: str, limits: dict, deadline: float):
        self.filename = filename
        self.path = path
        self.handle = path.open("rb")
        self.fingerprint = self._fingerprint(os.fstat(self.handle.fileno()))
        self.data = None
        self.limits = limits
        self.deadline = deadline
        self.scanned = 0
        self.read_ranges: list[tuple[int, int]] = []
        self.issues: list[str] = []
        self.loads: list[Segment] = []
        self.mappings: list[dict] = []
        self.pid = None
        self.name = None
        self.auxv = b""
        self.aux: dict[int, int] = {}
        self.prstatus_pids: set[int] = set()
        try:
            if path.stat().st_size < 64:
                raise InvalidCore("truncated_elf_header")
            self.data = mmap.mmap(self.handle.fileno(), 0, access=mmap.ACCESS_READ)
            self._parse()
        except Exception:
            self.close()
            raise

    def close(self):
        if self.data is not None:
            self.data.close()
        self.handle.close()

    @staticmethod
    def _fingerprint(stat):
        return (
            stat.st_dev,
            stat.st_ino,
            stat.st_size,
            stat.st_mtime_ns,
            stat.st_ctime_ns,
        )

    def unchanged(self):
        try:
            return (
                self.fingerprint
                == self._fingerprint(self.path.stat())
                == self._fingerprint(os.fstat(self.handle.fileno()))
            )
        except OSError:
            return False

    def check(self):
        if time.monotonic() >= self.deadline:
            raise LimitReached("deadline_reached")

    def _parse(self):
        self.check()
        ident, typ, machine, version, _, phoff, _, _, hsize, psize, count, *_ = (
            struct.unpack_from("<16sHHIQQQIHHHHHH", self.data)
        )
        if ident[:7] != b"\x7fELF\x02\x01\x01" or typ != 4 or machine not in (62, 183):
            raise InvalidCore("unsupported_elf_core_format")
        if version != 1 or hsize != 64 or psize != 56 or count == 65535:
            raise InvalidCore("invalid_or_extended_program_headers")
        if not count or phoff < 64 or phoff + count * psize > len(self.data):
            raise InvalidCore("invalid_program_headers")
        self.machine = machine
        for i in range(count):
            self.check()
            ptype, flags, off, addr, _, size, memsize, _ = struct.unpack_from(
                "<IIQQQQQQ", self.data, phoff + i * psize
            )
            if ptype not in (1, 4):
                continue
            if off + size > len(self.data):
                raise InvalidCore("truncated_segment")
            if ptype == 1:
                if size > memsize or addr + memsize > 2**64:
                    raise InvalidCore("invalid_load_range")
                if size:
                    self.loads.append(Segment(off, addr, size, flags))
                if size < memsize:
                    self.issues.append("uncaptured_load_tail")
            else:
                if size > 16 * 1024 * 1024:
                    raise InvalidCore("note_size_limit")
                self._notes(off, size)
        self.loads.sort(key=lambda s: s.address)
        for left, right in zip(self.loads, self.loads[1:]):
            if left.address + left.size > right.address:
                raise InvalidCore("overlapping_load_addresses")
        file_ranges = sorted((s.offset, s.offset + s.size) for s in self.loads)
        for left, right in zip(file_ranges, file_ranges[1:]):
            if left[1] > right[0]:
                raise InvalidCore("overlapping_load_file_ranges")
        self.addresses = [s.address for s in self.loads]
        if self.pid is None or self.pid not in self.prstatus_pids:
            raise InvalidCore("missing_consistent_process_notes")

    def _notes(self, offset: int, size: int):
        cursor, end = offset, offset + size
        while cursor < end:
            self.check()
            if end - cursor < 12:
                if any(self.data[cursor:end]):
                    raise InvalidCore("truncated_note_header")
                return
            namesize, descsize, kind = struct.unpack_from("<III", self.data, cursor)
            nameoff = cursor + 12
            descoff = nameoff + ((namesize + 3) & ~3)
            nextoff = descoff + ((descsize + 3) & ~3)
            if nextoff > end or namesize > 256:
                raise InvalidCore("truncated_note")
            owner = self.data[nameoff : nameoff + namesize].rstrip(b"\0")
            if owner == b"CORE":
                if kind == 3 and descsize >= 136:
                    pid = struct.unpack_from("<i", self.data, descoff + 24)[0]
                    if self.pid is not None and self.pid != pid:
                        raise InvalidCore("conflicting_process_notes")
                    self.pid = pid
                    self.name = (
                        self.data[descoff + 40 : descoff + 56]
                        .split(b"\0", 1)[0]
                        .decode("utf-8", "replace")
                    )
                elif kind == 1 and descsize >= 48:
                    self.prstatus_pids.add(
                        struct.unpack_from("<i", self.data, descoff + 32)[0]
                    )
                elif kind == 6 and descsize % 16 == 0 and descsize <= 65536:
                    raw = self.data[descoff : descoff + descsize]
                    entries = list(struct.iter_unpack("<QQ", raw))
                    if (
                        entries
                        and entries[-1] == (0, 0)
                        and all(k for k, _ in entries[:-1])
                    ):
                        self.auxv = raw
                        self.aux = dict(entries)
                elif kind == 0x46494C45:
                    self._file_note(descoff, descsize)
            cursor = nextoff

    def _file_note(self, off: int, size: int):
        if size < 16:
            raise InvalidCore("truncated_file_note")
        count, pagesize = struct.unpack_from("<QQ", self.data, off)
        if (
            count > 100000
            or 16 + count * 24 > size
            or not pagesize
            or pagesize & (pagesize - 1)
        ):
            raise InvalidCore("invalid_file_note")
        cursor, end = off + 16 + count * 24, off + size
        for i in range(count):
            start, stop, pageoff = struct.unpack_from(
                "<QQQ", self.data, off + 16 + i * 24
            )
            terminator = self.data.find(b"\0", cursor, end)
            if start >= stop or terminator < 0:
                raise InvalidCore("invalid_file_mapping")
            self.mappings.append(
                {
                    "start": start,
                    "end": stop,
                    "offset": pageoff * pagesize,
                    "path": self.data[cursor:terminator].decode("utf-8", "replace"),
                    "evidence": {
                        "core_file": self.filename,
                        "file_offset": cursor,
                        "virtual_address": hex(start),
                        "length": terminator - cursor,
                        "basis": "NT_FILE_mapping_name",
                    },
                }
            )
            cursor = terminator + 1

    def segment(self, address: int, size=1):
        i = bisect.bisect_right(self.addresses, address) - 1
        if i >= 0:
            segment = self.loads[i]
            if size >= 0 and address + size <= segment.address + segment.size:
                return segment
        return None

    def _account(self, start, end):
        """Charge unique PT_LOAD bytes, so environment verification isn't double counted."""
        self.check()
        extra = end - start
        for lo, hi in self.read_ranges:
            extra -= max(0, min(end, hi) - max(start, lo))
        if self.scanned + extra > self.limits["max_bytes_per_core"]:
            raise LimitReached("byte_limit_reached")
        merged = []
        for lo, hi in self.read_ranges:
            if hi < start or end < lo:
                merged.append((lo, hi))
            else:
                start, end = min(start, lo), max(end, hi)
        merged.append((start, end))
        self.read_ranges = sorted(merged)
        self.scanned += extra

    def read(self, address: int, size: int) -> bytes | None:
        s = self.segment(address, size)
        if s is None:
            return None
        off = s.offset + address - s.address
        self._account(off, off + size)
        return self.data[off : off + size]

    def cstring(self, address: int, maximum=None):
        s = self.segment(address)
        if not s:
            return None
        maximum = maximum or self.limits["max_string_bytes"]
        off = s.offset + address - s.address
        end = min(off + maximum + 1, s.offset + s.size)
        self._account(off, end)
        nul = self.data.find(b"\0", off, end)
        if nul < 0:
            return None
        return self.data[off:nul]

    def evidence(self, address, length):
        s = self.segment(address, length)
        if not s or not length:
            raise InvalidCore("invalid_evidence_range")
        return {
            "core_file": self.filename,
            "file_offset": s.offset + address - s.address,
            "virtual_address": hex(address),
            "length": length,
        }


def _words(key: str) -> list[str]:
    key = re.sub(r"([a-z])([A-Z])", r"\1_\2", key)
    return [p.lower() for p in re.split(r"[^A-Za-z0-9]+", key) if p]


def _host(value):
    value = value.strip().rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        if len(value) <= 253 and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p)
            for p in value.split(".")
        ):
            return value
    return None


def _endpoint(value: str):
    """Return a canonical, credential-free endpoint, never perform DNS resolution."""
    value = value.strip()
    if value.startswith("jdbc:"):
        value = value[5:]
    if any(c in value for c in "\r\n\t <>\"'"):
        return None
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        scheme = parsed.scheme.lower() or None
        if scheme and scheme not in URI_SCHEMES:
            return None
        host = _host(parsed.hostname or "")
        if not host:
            return None
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            return None
        netloc = "[" + host + "]" if ":" in host else host
        if port is not None:
            netloc += ":" + str(port)
        if scheme:
            canonical = urlunsplit((scheme, netloc, parsed.path, "", ""))
        else:
            if parsed.path and parsed.path != "/":
                return None
            canonical = netloc
        return canonical, {"scheme": scheme, "host": host, "port": port}
    except (ValueError, UnicodeError):
        return None


class Collector:
    def __init__(self, core):
        self.core = core
        self.refs = {}

    def add(self, kind, value, key, source, evidence, **extra):
        if not value or not evidence:
            return
        ident = (kind, value, key)
        old = self.refs.get(ident)
        if old:
            if source == "environment" and old["source"] != "environment":
                old["source"] = source
                old["evidence"] = evidence[:4]
            else:
                for item in evidence:
                    if item not in old["evidence"] and len(old["evidence"]) < 4:
                        old["evidence"].append(item)
            return
        if len(self.refs) >= self.core.limits["max_findings_per_core"]:
            raise LimitReached("finding_limit_reached")
        self.refs[ident] = {
            "kind": kind,
            "value": value,
            "key": key,
            "source": source,
            "evidence": evidence[:4],
            **extra,
        }

    def settings(self, items, source):
        """Items form one verified environment or complete config object, never a heap-wide bag."""
        by_key = {key.lower(): (str(value), evidence) for key, value, evidence in items}
        for key, rawvalue, evidence in items:
            self.core.check()
            value = str(rawvalue).strip()
            words = _words(key)
            if (
                not value
                or not words
                or any(
                    w in words for w in ("password", "secret", "token", "credential")
                )
            ):
                continue
            wordset = set(words)
            last = words[-1]
            if wordset & ENDPOINT_WORDS:
                # Associate a host with a port only within this same settings group.
                endpoint_value = value
                combined_evidence = list(evidence)
                if last in {"host", "hostname", "server", "address", "addr"} and _host(
                    value
                ):
                    for portkey in (
                        re.sub(
                            r"(?i)(host|hostname|server|address|addr)$", "port", key
                        ),
                    ):
                        other = by_key.get(portkey.lower())
                        if other and other[0].isdigit() and 1 <= int(other[0]) <= 65535:
                            host = _host(value)
                            endpoint_value = (
                                ("[" + host + "]" if ":" in host else host)
                                + ":"
                                + other[0]
                            )
                            combined_evidence += other[1]
                            break
                # Broker lists are independent endpoints sharing the same setting provenance.
                values = (
                    endpoint_value.split(",")
                    if "brokers" in wordset or "bootstrap" in wordset
                    else [endpoint_value]
                )
                for val in values[:64]:
                    endpoint = _endpoint(val)
                    if endpoint:
                        canonical, properties = endpoint
                        self.add(
                            "endpoint",
                            canonical,
                            key,
                            source,
                            combined_evidence,
                            endpoint=properties,
                        )
                        if properties["scheme"] in DB_SCHEMES:
                            db = urlsplit(canonical).path.lstrip("/")
                            if db and "/" not in db:
                                self.add(
                                    "database",
                                    db,
                                    key,
                                    source,
                                    evidence,
                                    namespace=properties["host"],
                                )
                if last == "dsn" or "connection" in wordset:
                    self._dsn(key, value, source, evidence)
            if (
                last == "service" or ("service" in wordset and last == "name")
            ) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}", value):
                self.add("service", value.lower(), key, source, evidence)
            if (
                last in {"database", "dbname"}
                or key.upper() == "PGDATABASE"
                or (
                    last == "db"
                    and wordset & {"postgres", "postgresql", "mysql", "mongo", "redis"}
                )
                or (("db" in wordset or "database" in wordset) and last == "name")
            ):
                if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}", value):
                    self.add("database", value, key, source, evidence)
            resource_word = next((w for w in words if w in RESOURCE_WORDS), None)
            if resource_word and last not in {
                "host",
                "port",
                "url",
                "uri",
                "endpoint",
                "path",
                "dir",
            }:
                if re.fullmatch(r"[A-Za-z0-9/][A-Za-z0-9_.:/@+-]{0,1023}", value):
                    self.add(
                        "resource",
                        value,
                        key,
                        source,
                        evidence,
                        resource_type=resource_word,
                    )
            if wordset & PATH_WORDS or key.upper() == "PATH":
                if (
                    source != "environment"
                    and key.upper() == "PATH"
                    and re.search(r"[A-Z_][A-Z0-9_]{1,}=", value)
                ):
                    continue  # Adjacent heap strings do not establish one PATH value.
                paths = value.split(":") if key.upper() == "PATH" else [value]
                for path in paths[:64]:
                    if path.startswith("file://"):
                        try:
                            parsed = urlsplit(path)
                            if (
                                parsed.path.startswith("/")
                                and not parsed.username
                                and not parsed.password
                            ):
                                uri = urlunsplit(
                                    ("file", parsed.netloc.lower(), parsed.path, "", "")
                                )
                                self.add("path", uri, key, source, evidence)
                        except ValueError:
                            pass
                        continue
                    if (
                        path.startswith(("/", "./", "../"))
                        and "\n" not in path
                        and "://" not in path
                        and len(path) <= 4096
                        and not any(c in path for c in "<>\x00")
                    ):
                        self.add("path", path, key, source, evidence)

    def _dsn(self, key, value, source, evidence):
        # A single DSN string supplies its own host/port/database scope.
        parts = re.findall(r"(?:^|[;\s])([A-Za-z_][\w ]{0,30})\s*=\s*([^;\s]+)", value)
        fields = {k.strip().lower(): v.strip("\"'") for k, v in parts}
        host = fields.get("host") or fields.get("server") or fields.get("data source")
        port = fields.get("port")
        if host:
            if port and port.isdigit():
                host += ":" + port
            endpoint = _endpoint(host)
            if endpoint:
                self.add(
                    "endpoint", endpoint[0], key, source, evidence, endpoint=endpoint[1]
                )
        db = (
            fields.get("dbname")
            or fields.get("database")
            or fields.get("initial catalog")
        )
        if db and re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", db):
            self.add("database", db, key, source, evidence)


def _parse_env(core, pairs, collector, method):
    settings = []
    for address, raw in pairs:
        if len(raw) > core.limits["max_string_bytes"]:
            core.issues.append("environment_value_size_limit")
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        key, equals, value = text.partition("=")
        if equals and KEY.fullmatch(key):
            span = core.evidence(address, len(raw))
            span["basis"] = method
            settings.append((key, value, [span]))
    collector.settings(settings, "environment")


def _kernel_environment(core, manifest, identity, context, collector):
    if not manifest.get("boot_id") or manifest.get("boot_id") != context.get("boot_id"):
        return False
    required = {
        "pid": identity.get("pid"),
        "starttime": identity.get("starttime"),
        "container_id": identity.get("container_id"),
        "pod_uid": manifest.get("pod_uid"),
    }
    if any(v is None or v == "" for v in required.values()):
        return False
    matches = [
        p
        for p in context.get("processes", [])
        if isinstance(p, dict) and all(p.get(k) == v for k, v in required.items())
    ]
    if len(matches) != 1:
        return False
    process = matches[0]
    start, end = process.get("env_start"), process.get("env_end")
    if (
        not isinstance(start, int)
        or not isinstance(end, int)
        or start <= 0
        or end <= start
    ):
        return False
    if end - start > core.limits["max_bytes_per_core"]:
        core.issues.append("environment_area_exceeds_byte_limit")
        return False
    raw = core.read(start, end - start)
    if raw is None or not raw.endswith(b"\0"):
        core.issues.append("kernel_environment_bounds_not_readable")
        return False
    pairs, position = [], 0
    for entry in raw.split(b"\0")[:-1]:
        key, equals, _ = entry.partition(b"=")
        if entry and (
            not equals or not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_.-]{0,255}", key)
        ):
            core.issues.append("kernel_environment_structure_invalid")
            return False
        if entry:
            pairs.append((start + position, entry))
        position += len(entry) + 1
    _parse_env(core, pairs, collector, "identity_matched_kernel_env_bounds")
    core.issues.append("initial_environment_may_not_include_runtime_changes")
    return True


def _stack_environment(core, collector):
    """Require an exact AUXV copy, NULL terminated envp, argv and matching argc."""
    if (
        len(core.auxv) < 48
        or 31 not in core.aux
        or core.aux.get(6) not in (4096, 16384, 65536)
    ):
        return False
    exec_segment = core.segment(core.aux[31])
    if not exec_segment or not exec_segment.flags & 2:
        return False
    # The initial stack and AT_EXECFN must share captured memory, bounded to 4 MiB.
    lower = max(exec_segment.address, core.aux[31] - 4 * 1024 * 1024)
    data = core.read(
        lower, min(exec_segment.address + exec_segment.size - lower, 4 * 1024 * 1024)
    )
    if data is None:
        return False
    pos = data.find(core.auxv)
    while pos >= 0:
        core.check()
        aux_address = lower + pos
        if aux_address % 8 == 0 and pos >= 16 and data[pos - 8 : pos] == b"\0" * 8:
            cursor = pos - 16
            pairs = []
            valid = True
            while cursor >= 0 and len(pairs) <= 4096:
                pointer = struct.unpack_from("<Q", data, cursor)[0]
                cursor -= 8
                if pointer == 0:
                    break
                if not aux_address + len(core.auxv) <= pointer < core.aux[31]:
                    valid = False
                    break
                raw = core.cstring(pointer)
                if raw is None or not re.match(
                    rb"[A-Za-z_][A-Za-z0-9_.-]{0,255}=", raw
                ):
                    valid = False
                    break
                pairs.append((pointer, raw))
            else:
                valid = False
            if valid and pairs:
                argv_count = 0
                while cursor >= 0 and argv_count <= 4096:
                    pointer = struct.unpack_from("<Q", data, cursor)[0]
                    cursor -= 8
                    if pointer == argv_count and argv_count > 0:
                        ordered = list(reversed(pairs))
                        if all(
                            a + len(v) + 1 == b
                            for (a, v), (b, _) in zip(ordered, ordered[1:])
                        ):
                            _parse_env(
                                core, ordered, collector, "validated_initial_stack_envp"
                            )
                            core.issues.append(
                                "initial_environment_may_not_include_runtime_changes"
                            )
                            return True
                        break
                    if (
                        not aux_address < pointer < core.aux[31]
                        or core.cstring(pointer) is None
                    ):
                        break
                    argv_count += 1
        pos = data.find(core.auxv, pos + 1)
    return False


def _json_settings(text, core, address):
    """Small bounded JSON walker retaining exact leaf token positions and object scope."""
    decoder = json.JSONDecoder()
    groups = []
    cursor = 0

    def whitespace():
        nonlocal cursor
        while cursor < len(text) and text[cursor].isspace():
            cursor += 1

    def walk(prefix, depth):
        nonlocal cursor
        if depth > 16:
            raise ValueError("json_depth_limit")
        whitespace()
        if cursor >= len(text):
            raise ValueError("incomplete_json")
        if text[cursor] == "{":
            cursor += 1
            group = []
            whitespace()
            if cursor < len(text) and text[cursor] == "}":
                cursor += 1
                return
            while True:
                whitespace()
                key, stop = decoder.raw_decode(text, cursor)
                if not isinstance(key, str) or not KEY.fullmatch(key):
                    raise ValueError("invalid_setting_key")
                cursor = stop
                whitespace()
                if cursor >= len(text) or text[cursor] != ":":
                    raise ValueError("invalid_json")
                cursor += 1
                whitespace()
                path = prefix + key
                if cursor < len(text) and text[cursor] in "[{":
                    walk(path + ".", depth + 1)
                else:
                    begin = cursor
                    val, cursor = decoder.raw_decode(text, cursor)
                    if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                        group.append(
                            (
                                path,
                                str(val),
                                [core.evidence(address + begin, cursor - begin)],
                            )
                        )
                whitespace()
                if cursor >= len(text):
                    raise ValueError("invalid_json")
                if text[cursor] == "}":
                    cursor += 1
                    groups.append(group)
                    return
                if text[cursor] != ",":
                    raise ValueError("invalid_json")
                cursor += 1
        elif text[cursor] == "[":
            cursor += 1
            whitespace()
            if cursor < len(text) and text[cursor] == "]":
                cursor += 1
                return
            count = 0
            while count < 4096:
                walk(prefix, depth + 1)
                count += 1
                whitespace()
                if cursor >= len(text):
                    raise ValueError("invalid_json")
                if text[cursor] == "]":
                    cursor += 1
                    return
                if text[cursor] != ",":
                    raise ValueError("invalid_json")
                cursor += 1
            raise ValueError("json_items_limit")
        else:
            _, cursor = decoder.raw_decode(text, cursor)

    walk("", 0)
    whitespace()
    if cursor != len(text):
        raise ValueError("trailing_json_data")
    return groups


def _scan_text(core, collector, raw, address):
    if len(raw) < 4 or len(raw) > core.limits["max_string_bytes"]:
        return
    # ASCII byte scanning gives exact character-to-file position correspondence.
    text = raw.decode("ascii")
    stripped = text.strip()
    lead = len(text) - len(text.lstrip())
    if not stripped or SOURCE_CODE.search(text):
        return
    if stripped.startswith(("{", "[")):
        try:
            groups = _json_settings(stripped, core, address + lead)
        except (ValueError, RecursionError):
            return
        for group in groups:
            collector.settings(group, "config")
        return
    items, offset = [], 0
    for line in text.splitlines(keepends=True):
        content = line.strip()
        if (
            not content
            or content.startswith(("#", ";"))
            or (content.startswith("[") and content.endswith("]"))
        ):
            offset += len(line)
            continue
        if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", content):
            return  # A bare URI is not a key:value setting (notably file:///...).
        scheme, separator, suffix = content.partition(":")
        if (
            separator
            and scheme.lower() in URI_SCHEMES | {"file", "jar", "jrt"}
            and suffix.startswith("/")
        ):
            return  # Java also retains single-slash file:/path URI forms.
        match = re.fullmatch(
            r"\s*([A-Za-z_][A-Za-z0-9_.-]{0,255})\s*(?:=|:)\s*(.*?)\s*", line
        )
        if not match:
            return  # Never extract an assignment from a source/docstring paragraph.
        key, value = match.group(1), match.group(2)
        if not value or any(c in key for c in "()"):
            return
        if value[:1] in ('"', "'"):
            if len(value) < 2 or value[-1] != value[0]:
                return
            value = value[1:-1]
        span = core.evidence(
            address + offset + match.start(1), match.end(2) - match.start(1)
        )
        items.append((key, value, [span]))
        offset += len(line)
    if items:
        collector.settings(items, "config")


def _runtime_identification(core):
    runtimes = {}
    for mapping in core.mappings:
        path = mapping["path"].removesuffix(" (deleted)")
        base = path.rsplit("/", 1)[-1]
        name, version = None, None
        python = re.fullmatch(
            r"(?:lib)?python(?:(\d+\.\d+)|\d+)?(?:\.so(?:\.\d+)*)?", base
        )
        if python:
            name, version = "python", python.group(1)
        elif base in {"node", "nodejs"} or re.fullmatch(r"libnode\.so(?:\.\d+)*", base):
            name = "nodejs"
        elif base in {"java", "libjvm.so"}:
            name = "java"
        if name:
            item = runtimes.setdefault(
                name, {"name": name, "version": version, "evidence": []}
            )
            if item["version"] is None and version:
                item["version"] = version
            if (
                mapping["evidence"] not in item["evidence"]
                and len(item["evidence"]) < 4
            ):
                item["evidence"].append(mapping["evidence"])
    # Go's build-info magic is accepted only in mapped executable data, with validated header.
    for segment in core.loads:
        if not segment.flags & 2:
            continue
        mapped = any(m["start"] <= segment.address < m["end"] for m in core.mappings)
        if not mapped:
            continue
        size = min(segment.size, 2 * 1024 * 1024)
        raw = core.read(segment.address, size)
        if raw is None:
            continue
        pos = raw.find(b"\xff Go buildinf:")
        if (
            pos < 0
            or pos + 32 >= len(raw)
            or (segment.address + pos) % 16
            or raw[pos + 14] != 8
        ):
            continue
        flags = raw[pos + 15]
        version = None
        version_span = None
        if flags == 2:
            cursor, length, shift = pos + 32, 0, 0
            while cursor < len(raw) and shift < 35:
                byte = raw[cursor]
                cursor += 1
                length |= (byte & 127) << shift
                if byte < 128:
                    break
                shift += 7
            if 0 < length < 100 and cursor + length <= len(raw):
                value = raw[cursor : cursor + length]
                if re.fullmatch(rb"go\d+\.\d+(?:\.\d+)?(?:[a-z0-9.-]*)", value):
                    version = value.decode("ascii")
                    version_span = core.evidence(segment.address + cursor, length)
        elif flags == 0:
            pointer = struct.unpack_from("<Q", raw, pos + 16)[0]
            header = core.read(pointer, 16)
            if header:
                address, length = struct.unpack("<QQ", header)
                value = core.read(address, length) if 0 < length < 100 else None
                if value and re.fullmatch(
                    rb"go\d+\.\d+(?:\.\d+)?(?:[a-z0-9.-]*)", value
                ):
                    version = value.decode("ascii")
                    version_span = core.evidence(address, length)
        if version:
            runtimes["go"] = {
                "name": "go",
                "version": version,
                "evidence": [core.evidence(segment.address + pos, 32), version_span],
            }
    return list(runtimes.values())


def _scan(core, collector):
    for segment in core.loads:
        # Read-only file images contain library examples and source constants, not config proof.
        if not segment.flags & 2 and any(
            m["start"] <= segment.address < m["end"] for m in core.mappings
        ):
            continue
        position, carry, skipping = 0, b"", False
        while position < segment.size:
            core.check()
            size = min(1024 * 1024, segment.size - position)
            raw = core.read(segment.address + position, size)
            data = carry + raw
            base = segment.address + position - len(carry)
            carry = b""
            for match in PRINTABLE.finditer(data):
                start, end = match.span()
                # A run continuing from a discarded overlong run is still discarded.
                if skipping and start == 0:
                    if end < len(data):
                        skipping = False
                    continue
                skipping = False
                if end == len(data):
                    if position + size < segment.size:
                        if end - start <= core.limits["max_string_bytes"]:
                            carry = data[start:end]
                        else:
                            skipping = True
                    else:
                        core.issues.append("unterminated_string_at_segment_boundary")
                    continue
                _scan_text(core, collector, data[start:end], base + start)
            position += size


def _verify_coverage(core, entry):
    details = entry.get("details")
    coverage = details.get("coverage") if isinstance(details, dict) else None
    if coverage is None:
        core.issues.append("coverage_ledger_unavailable")
        return
    if not isinstance(coverage, dict) or not isinstance(
        coverage.get("captured_runs"), list
    ):
        raise InvalidCore("invalid_coverage_ledger")
    observed = []
    for run in coverage["captured_runs"]:
        if not isinstance(run, dict) or any(
            type(run.get(k)) is not int
            for k in ("start", "end", "file_offset", "flags")
        ):
            raise InvalidCore("invalid_coverage_run")
        if run["start"] < 0 or run["end"] <= run["start"] or run["file_offset"] < 0:
            raise InvalidCore("invalid_coverage_run")
        observed.append(
            (run["start"], run["end"] - run["start"], run["file_offset"], run["flags"])
        )
    expected = [(s.address, s.size, s.offset, s.flags) for s in core.loads]
    if sorted(observed) != sorted(expected):
        raise InvalidCore("coverage_elf_mismatch")
    if coverage.get("captured_bytes") != sum(s.size for s in core.loads):
        raise InvalidCore("coverage_byte_count_mismatch")
    if coverage.get("complete") is not True:
        core.issues.append("capture_coverage_incomplete")


def analyze(manifest_path: str, kernel_context: dict, limits: dict) -> dict:
    """Analyze PodDump schema 2 without making claims of actual service communication."""
    config = {**DEFAULTS, **(limits or {})}
    for key in DEFAULTS:
        if (
            not isinstance(config[key], (int, float))
            or isinstance(config[key], bool)
            or not math.isfinite(config[key])
            or config[key] <= 0
        ):
            raise ValueError("invalid_limit:" + key)
    for key in ("max_bytes_per_core", "max_findings_per_core", "max_string_bytes"):
        config[key] = int(config[key])
        if config[key] < 1:
            raise ValueError("invalid_limit:" + key)
    deadline = time.monotonic() + config["deadline_seconds"]
    manifest_file = Path(manifest_path).resolve()
    manifest = json.loads(manifest_file.read_text())
    if not isinstance(manifest, dict):
        raise ValueError("manifest_must_be_object")
    result = {
        "target_pod": {
            "uid": manifest.get("pod_uid"),
            "name": manifest.get("pod_name"),
        },
        "processes": [],
        "issues": [],
    }
    if manifest.get("schema") != 2 or not isinstance(manifest.get("processes"), list):
        result["issues"].append("unsupported_manifest_schema")
        return result
    if manifest.get("status") != "complete":
        result["issues"].append("capture_not_complete")
    seen = set()
    for entry in manifest["processes"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("identity"), dict):
            result["issues"].append("invalid_manifest_process_record")
            continue
        identity = entry.get("identity", {})
        pid, filename = identity.get("pid"), entry.get("file")
        if (
            type(pid) is not int
            or pid <= 0
            or not isinstance(filename, str)
            or not filename
        ):
            result["issues"].append("manifest_process_missing_identity_or_core")
            continue
        if (
            type(identity.get("starttime")) is not int
            or identity["starttime"] < 0
            or not isinstance(identity.get("container_id"), str)
            or not identity["container_id"]
        ):
            result["issues"].append("invalid_manifest_process_identity")
            continue
        token = (pid, identity.get("starttime"), filename)
        if token in seen:
            continue
        seen.add(token)
        process = {
            "pid": pid,
            "container_id": identity.get("container_id"),
            "process_name": None,
            "core_file": filename,
            "runtimes": [],
            "references": [],
            "issues": [],
            "scanned_bytes": 0,
        }
        result["processes"].append(process)
        cgroup = identity.get("cgroup", "")
        if not isinstance(cgroup, str):
            process["issues"].append("invalid_manifest_cgroup")
            continue
        pod_match = re.search(r"(?:^|[/_-])pod([0-9a-fA-F_-]{36})(?:[./]|$)", cgroup)
        if (
            pod_match
            and pod_match.group(1).replace("_", "-").lower()
            != str(manifest.get("pod_uid", "")).lower()
        ):
            process["issues"].append("manifest_process_pod_mismatch")
            continue
        cid_match = re.search(
            r"(?:cri-containerd-|crio-|docker-)?([a-f0-9]{64})(?:\.scope)?$", cgroup
        )
        if cid_match and identity.get("container_id") != cid_match.group(1):
            process["issues"].append("manifest_process_container_mismatch")
            continue
        path = (manifest_file.parent / filename).resolve()
        if not path.is_relative_to(manifest_file.parent):
            process["issues"].append("core_path_outside_evidence_directory")
            continue
        core = None
        collector = None
        try:
            core = Core(path, filename, config, deadline)
            if core.pid != pid:
                process["issues"].append("manifest_core_pid_mismatch")
                continue
            _verify_coverage(core, entry)
            process["process_name"] = core.name
            if entry.get("status") != "complete":
                core.issues.append("process_capture_not_complete")
            collector = Collector(core)
            if not _kernel_environment(
                core, manifest, identity, kernel_context or {}, collector
            ):
                if not _stack_environment(core, collector):
                    core.issues.append("environment_structure_not_recovered")
            process["runtimes"] = _runtime_identification(core)
            if process["runtimes"]:
                core.issues.append("runtime_object_decoding_unsupported")
            _scan(core, collector)
        except (InvalidCore, LimitReached, OSError, ValueError, struct.error) as error:
            process["issues"].append(str(error))
        finally:
            if core:
                if not core.unchanged():
                    process["issues"].append("core_changed_during_analysis")
                    process["runtimes"] = []
                    collector = None
                process["scanned_bytes"] = core.scanned
                process["issues"] = list(dict.fromkeys(process["issues"] + core.issues))
                core.close()
            if collector:
                process["references"] = list(collector.refs.values())
    return result
