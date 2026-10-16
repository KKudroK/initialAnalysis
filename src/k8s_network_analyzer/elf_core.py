"""Bounded Linux x86-64 ELF core reader; never fills gaps or loads backing files."""

import struct
from pathlib import Path


class CoreFormatError(ValueError):
    pass


def read_layout(stream, size):
    header = stream.read(64)
    if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
        raise CoreFormatError("Expected a little-endian ELF64 core")
    fields = struct.unpack("<HHIQQQIHHHHHH", header[16:])
    kind, machine, version, _, phoff, _, _, ehsize, phsize, count, *_ = fields
    if (kind, machine, version, ehsize, phsize) != (4, 62, 1, 64, 56):
        raise CoreFormatError(
            "Only Linux x86-64 ET_CORE with standard program headers is supported"
        )
    if not 0 < count < 65535 or phoff < 64 or phoff + count * 56 > size:
        raise CoreFormatError("Missing, truncated, or unsupported extended program header table")
    loads, notes, issues = [], [], []
    stream.seek(phoff)
    for index in range(count):
        kind, flags, offset, address, _, filesz, memsz, _ = struct.unpack(
            "<IIQQQQQQ", stream.read(56)
        )
        if kind not in (1, 4):
            continue
        if filesz and offset < phoff + count * 56:
            raise CoreFormatError("Segment overlaps the ELF/program header table")
        available = min(filesz, max(0, size - offset))
        if available != filesz:
            issues.append(
                {
                    "code": "truncated_segment",
                    "segment_index": index,
                    "missing_bytes": filesz - available,
                }
            )
        if kind == 4:
            notes.append((offset, available))
            continue
        if filesz > memsz or address + memsz > 2**64:
            raise CoreFormatError("Invalid PT_LOAD virtual range or file size")
        loads.append(
            {
                "index": index,
                "file_offset": offset,
                "virtual_address": address,
                "file_size": filesz,
                "memory_size": memsz,
                "available_bytes": available,
                "flags": flags,
            }
        )
        if memsz > filesz:
            issues.append(
                {
                    "code": "uncaptured_load_tail",
                    "segment_index": index,
                    "missing_bytes": memsz - filesz,
                }
            )
    if not loads:
        raise CoreFormatError("Core has no PT_LOAD memory segments")
    ordered = sorted(loads, key=lambda row: row["virtual_address"])
    for left, right in zip(ordered, ordered[1:]):
        if left["virtual_address"] + left["memory_size"] > right["virtual_address"]:
            raise CoreFormatError("Overlapping PT_LOAD virtual ranges")
    info = read_notes(stream, notes, issues)
    return {"architecture": "x86_64", "segments": loads, "notes": info, "issues": issues}


def read_notes(stream, ranges, issues):
    info = {"process_ids": [], "thread_ids": [], "clock_ticks_per_second": None}
    # Register and XSAVE blobs are skipped without allocating their descriptors.
    note_count = 0
    for offset, length in ranges:
        end = offset + length
        while offset + 12 <= end:
            note_count += 1
            if note_count > 200000:
                issues.append({"code": "note_limit"})
                return info
            stream.seek(offset)
            namesz, descsz, kind = struct.unpack("<III", stream.read(12))
            desc = offset + 12 + ((namesz + 3) & ~3)
            next_offset = desc + ((descsz + 3) & ~3)
            if namesz > 128 or next_offset > end or next_offset <= offset:
                issues.append({"code": "malformed_note", "file_offset": offset})
                break
            owner = stream.read(namesz).rstrip(b"\x00")
            if owner == b"CORE":
                if kind == 3 and descsz >= 136:  # elf_prpsinfo (64-bit Linux)
                    stream.seek(desc + 24)
                    pid = struct.unpack("<i", stream.read(4))[0]
                    if pid > 0 and pid not in info["process_ids"]:
                        info["process_ids"].append(pid)
                elif kind == 1 and descsz >= 112:  # elf_prstatus
                    stream.seek(desc + 32)
                    tid = struct.unpack("<i", stream.read(4))[0]
                    if tid > 0 and tid not in info["thread_ids"]:
                        info["thread_ids"].append(tid)
                elif kind == 6 and descsz <= 65536 and descsz % 16 == 0:  # NT_AUXV
                    stream.seek(desc)
                    for key, value in struct.iter_unpack("<QQ", stream.read(descsz)):
                        if key == 0:
                            break
                        if key == 17 and value > 0:  # AT_CLKTCK
                            old = info["clock_ticks_per_second"]
                            if old is not None and old != value:
                                issues.append({"code": "conflicting_clock_ticks"})
                                info["clock_ticks_per_second"] = None
                                return info
                            info["clock_ticks_per_second"] = value
            offset = next_offset
    return info


def strings(stream, segment, byte_limit, issues, *, chunk_size=1024 * 1024, max_length=65536):
    """Yield (offset within segment, ASCII bytes); preserve real delimiter boundaries.

    A very long printable run is omitted and reported instead of fabricating token ends.
    Separate segments are never concatenated, even when their addresses are adjacent.
    """
    import re

    runs = re.compile(rb"[\x20-\x7e]+")
    size = min(segment["available_bytes"], byte_limit)
    stream.seek(segment["file_offset"])
    carry, carry_start, discard = b"", 0, False
    position = 0
    while position < size:
        chunk = stream.read(min(chunk_size, size - position))
        if not chunk:
            issues.append({"code": "short_read", "segment_index": segment["index"]})
            return
        for match in runs.finditer(chunk):
            start, end = match.span()
            if start != 0:
                if carry and len(carry) >= 4:
                    yield carry_start, carry
                carry, discard = b"", False
            if discard:
                if end < len(chunk):
                    discard = False
                continue
            if not carry:
                carry_start = position + start
            carry += match.group()
            if len(carry) > max_length:
                issues.append(
                    {
                        "code": "string_length_limit",
                        "segment_index": segment["index"],
                        "segment_offset": carry_start,
                    }
                )
                carry, discard = b"", end == len(chunk)
            elif end < len(chunk):
                if len(carry) >= 4:
                    yield carry_start, carry
                carry = b""
        # No printable prefix means a pending run ended at the chunk boundary.
        if not chunk or not 32 <= chunk[-1] <= 126:
            if len(carry) >= 4:
                yield carry_start, carry
            carry, discard = b"", False
        position += len(chunk)
    if len(carry) >= 4:
        issues.append(
            {"code": "incomplete_string_at_scan_boundary", "segment_index": segment["index"]}
        )


def open_core(path: Path):
    """Convenience layout inspection without trusting the extension."""
    with path.open("rb") as stream:
        return read_layout(stream, path.stat().st_size)
