#!/usr/bin/env python3
"""Writes AppleSingle and AppleDouble files for the header annotation analyzers.

Usage: make-applesingle.py CASE OUT

Cases, each laid out as Ghidra's ghidra.app.util.bin.format.macos readers read them:
  single     AppleSingle: a real name, a data fork, then a resource fork (last, as the name list
             is read to the file's end) with a named 'STR ' resource, two 'ICN#', a type that
             isn't ASCII, and a 'cfrg' resource whose two code fragments name their usage and
             where they are
  double     AppleDouble: Finder info, a comment, an entry id Ghidra doesn't name, and a
             resource fork with 'STR#' resources, one named, one not
  noforks    AppleDouble with Finder info only
  trailing   AppleSingle whose data fork follows its resource fork: the name list runs on into
             it and off the file's end, which Ghidra's reader throws for
  badcfrg    AppleSingle whose 'cfrg' fragment's usage is past CFragUsage's values
Only the standard library is used; the output is the same on every run.
"""

from __future__ import annotations

import struct
import sys

SINGLE, DOUBLE = 0x00051600, 0x00051607
DATA_FORK, RESOURCE_FORK, REAL_NAME, COMMENT, FINDER_INFO = 1, 2, 3, 4, 8


def pascal(text: bytes) -> bytes:
    return bytes([len(text)]) + text


def cfrg(members: list[dict]) -> bytes:
    """A 'cfrg' resource: CFragResource's header, then its members, each padded to 4 bytes."""
    out = struct.pack(">8i", 0, 0, 1, 0, 0, 0, 0, len(members))
    for m in members:
        name = m["name"]
        size = (42 + 1 + len(name) + 3) & ~3
        body = (m["arch"] + struct.pack(">hbbiiihbbiiihhh", 0, 0, m.get("update", 0), m.get("current", 0x01008000),
                                        m.get("old", 0x01000000), 0, 0, m["usage"], m["where"], m.get("offset", 0),
                                        m.get("length", 0), 0, 0, 0, size) + pascal(name))
        out += body + bytes(size - len(body))
    return out


def resource_fork(types: list[tuple[bytes, list[dict]]]) -> bytes:
    """A resource fork: its header, the data at 256, then the map (type list, reference lists, names)."""
    data = b""
    names = b""
    entries = []  # per type, (id, name offset, data offset)
    for _, resources in types:
        refs = []
        for r in resources:
            offset = len(data)
            data += struct.pack(">I", len(r["data"])) + r["data"]
            name_offset = -1
            if r.get("name") is not None:
                name_offset = len(names)
                names += pascal(r["name"])
            refs.append((r["id"], name_offset, offset, r.get("attributes", 0)))
        entries.append(refs)
    data_offset = 256
    map_offset = data_offset + len(data)
    type_list = 28  # from the map's start: the count of types less one, then 8 bytes a type
    ref_lists = 2 + 8 * len(types)  # from the type list's start
    type_bytes = struct.pack(">h", len(types) - 1)
    ref_bytes = b""
    for (code, resources), refs in zip(types, entries):
        type_bytes += code + struct.pack(">hh", len(resources) - 1, ref_lists + len(ref_bytes))
        for rid, name_offset, offset, attributes in refs:
            ref_bytes += struct.pack(">hhB", rid, name_offset, attributes) + offset.to_bytes(3, "big") + struct.pack(">I", 0)
    name_list = type_list + len(type_bytes) + len(ref_bytes)
    body = struct.pack(">IhhHH", 0, 0, 0, type_list, name_list) + type_bytes + ref_bytes + names
    map_length = 16 + len(body)
    header = struct.pack(">IIII", data_offset, map_offset, len(data), map_length)
    return header + bytes(data_offset - 16) + data + header + body


def container(magic: int, entries: list[tuple[int, bytes]]) -> bytes:
    """The header, the descriptors, then each entry's bytes in order."""
    at = 26 + 12 * len(entries)
    descriptors, body = b"", b""
    for entry_id, content in entries:
        descriptors += struct.pack(">III", entry_id, at + len(body), len(content))
        body += content
    return struct.pack(">II16sH", magic, 0x00020000, bytes(16), len(entries)) + descriptors + body


def fork(cfrg_usage: int = 1) -> bytes:
    return resource_fork([
        (b"STR ", [{"id": 128, "name": b"Greeting", "data": pascal(b"Hello from the data")}]),
        (b"ICN#", [{"id": 128, "data": bytes(range(64))}, {"id": 129, "name": b"Small", "data": bytes(32), "attributes": 0x20}]),
        (b"\x00\x01\x02\x03", [{"id": 1, "data": b"\xde\xad\xbe\xef"}]),
        (b"cfrg", [{"id": 0, "data": cfrg([{"arch": b"pwpc", "usage": cfrg_usage, "where": 1, "length": 0x200, "name": b"main"},
                                          {"arch": b"m68k", "usage": 0, "where": 0, "offset": 0x40, "name": b"library code"}])}]),
    ])


def make(case: str) -> bytes:
    if case == "single":
        return container(SINGLE, [(REAL_NAME, b"Sample App"), (DATA_FORK, b"data fork bytes\0" * 4), (RESOURCE_FORK, fork())])
    if case == "double":
        strs = resource_fork([(b"STR#", [{"id": 128, "name": b"Messages", "data": struct.pack(">h", 2) + pascal(b"one") + pascal(b"two")},
                                         {"id": 129, "data": struct.pack(">h", 1) + pascal(b"three")}])])
        return container(DOUBLE, [(FINDER_INFO, b"APPLMACS" + bytes(24)), (COMMENT, b"a comment"), (0x10, b"\x01\x02\x03\x04"),
                                  (RESOURCE_FORK, strs)])
    if case == "noforks":
        return container(DOUBLE, [(FINDER_INFO, b"TEXTttxt" + bytes(24))])
    if case == "trailing":
        return container(SINGLE, [(RESOURCE_FORK, fork()), (DATA_FORK, b"\xff" * 40)])
    if case == "badcfrg":
        return container(SINGLE, [(REAL_NAME, b"Bad"), (RESOURCE_FORK, fork(cfrg_usage=9))])
    raise SystemExit(f"unknown case {case!r}")


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(sys.argv[2], "wb") as f:
        f.write(make(sys.argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
