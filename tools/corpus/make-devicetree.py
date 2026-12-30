#!/usr/bin/env python3
"""Device-tree samples dtc doesn't make in one step: FDTs back to back, as the Flattened
Device Tree analyzer walks them, and an Android DT table image (dtbo.img: a DT table header and
its entries, then each FDT), as the Device Tree (DTB/DTBO) analyzer reads it."""
import argparse
import pathlib
import struct
import sys

DT_TABLE_MAGIC = 0xD7B7AB1E
HEADER_SIZE = 32
ENTRY_SIZE = 32


def table(blobs: list[bytes], page_size: int) -> bytes:
    """mkdtboimg's layout: the header, the entries, then each blob (id and rev from its index)."""
    offset = HEADER_SIZE + ENTRY_SIZE * len(blobs)
    entries, data = b"", b""
    for i, blob in enumerate(blobs):
        entries += struct.pack(">8I", len(blob), offset + len(data), 0x100 + i, i, 0xC0FFEE, i, 0, 0xFFFFFFFF)
        data += blob
    total = offset + len(data)
    header = struct.pack(">8I", DT_TABLE_MAGIC, total, HEADER_SIZE, ENTRY_SIZE, len(blobs), HEADER_SIZE, page_size, 0)
    return header + entries + data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("kind", choices=["concat", "table"])
    ap.add_argument("out")
    ap.add_argument("blobs", nargs="+")
    args = ap.parse_args()
    blobs = [pathlib.Path(b).read_bytes() for b in args.blobs]
    out = b"".join(blobs) if args.kind == "concat" else table(blobs, 2048)
    pathlib.Path(args.out).write_bytes(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
