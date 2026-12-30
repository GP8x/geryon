#!/usr/bin/env python3
"""Writes a cabinet (MS-CAB) holding one file, as symstore /compress makes a symbol store's `.pd_`
(a compressed PDB): one folder, stored ("none") or MSZIP, its data blocks of up to 32 KiB.
MSZIP compresses each block on its own as a deflate stream that may refer back into the 32 KiB
before it, "CK" first. The checksums are left 0 ("not computed").

Usage: cab.py SOURCE DEST [--name NAME] [--method none|mszip]
Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import pathlib
import struct
import zlib

BLOCK = 32768


def cab_bytes(data: bytes, name: str, method: str = "mszip") -> bytes:
    """A cabinet of one folder and one file `name` holding `data`."""
    blocks = []
    for at in range(0, max(len(data), 1), BLOCK):
        chunk = data[at:at + BLOCK]
        if method == "mszip":
            history = data[max(0, at - BLOCK):at]
            z = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=history) if history else zlib.compressobj(9, zlib.DEFLATED, -15)
            packed = b"CK" + z.compress(chunk) + z.flush(zlib.Z_FINISH)
        else:
            packed = chunk
        blocks.append(struct.pack("<IHH", 0, len(packed), len(chunk)) + packed)
    encoded = name.encode("utf-8") + b"\0"
    header_size, folder_size = 36, 8
    files_at = header_size + folder_size
    data_at = files_at + 16 + len(encoded)
    total = data_at + sum(len(b) for b in blocks)
    attribs = 0x20 | (0x80 if any(c > 0x7f for c in encoded) else 0)  # _A_ARCH, _A_NAME_IS_UTF
    out = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, files_at, 0, 3, 1, 1, 1, 0, 0x1234, 0)
    out += struct.pack("<IHH", data_at, len(blocks), 1 if method == "mszip" else 0)
    out += struct.pack("<IIHHHH", len(data), 0, 0, 0x5821, 0x6000, attribs) + encoded
    return out + b"".join(blocks)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("source")
    ap.add_argument("dest")
    ap.add_argument("--name", help="the name the cabinet gives the file (the source's by default)")
    ap.add_argument("--method", choices=["none", "mszip"], default="mszip")
    args = ap.parse_args()
    source = pathlib.Path(args.source)
    pathlib.Path(args.dest).write_bytes(cab_bytes(source.read_bytes(), args.name or source.name, args.method))


if __name__ == "__main__":
    main()
