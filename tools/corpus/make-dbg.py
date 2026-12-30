#!/usr/bin/env python3
"""Separate debug (.dbg) files for the DBG loader's Add To Program check: an
IMAGE_SEPARATE_DEBUG_HEADER, the parent's section headers, exported names, and debug directories
whose data is in the .dbg, as old Microsoft linkers' splitsym wrote them.

    make-dbg.py PARENT OUT CASE [--machine N]

PARENT is the PE the .dbg is for (its sections and image base are copied); CASE one of
  full        Misc, COFF (symbols with an auxiliary record, line numbers) and CodeView NB09
              (S_PUB32 globals in sstGlobalPub), each directory's data in the .dbg
  coff        the COFF directory alone
  codeview    the CodeView directory alone
  manysect    more sections than NTHeader.MAX_SANE_COUNT: no parser, nothing done
  negsect     a negative section count: a RuntimeException, so the loader isn't offered
  names       exported names running to the file's end: an IOException, not offered
  badsig      the Mac signature "ID": not offered
  header      the header alone, for --machine (the opinions' machine lookups)
Nothing is downloaded.
"""

import argparse
import struct
import sys


def pe_sections(data: bytes):
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    machine, nsec = struct.unpack_from("<HH", data, lfanew + 4)
    opt_size = struct.unpack_from("<H", data, lfanew + 20)[0]
    opt = lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    image_base = struct.unpack_from("<Q" if magic == 0x20B else "<I", data, opt + (24 if magic == 0x20B else 28))[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    sec_at = opt + opt_size
    sections = [data[sec_at + 40 * i:sec_at + 40 * (i + 1)] for i in range(nsec)]
    return machine, image_base, size_of_image, sections


def coff_blob(text_va: int) -> bytes:
    """DebugCOFFSymbolsHeader, its line numbers and a symbol table with an auxiliary record."""
    def sym(name: bytes, value, section, type_=0x20, cls=2, naux=0):
        return name.ljust(8, b"\0") + struct.pack("<IhHBB", value, section, type_, cls, naux)
    records = [sym(b"dbg_add", 0x10, 1, naux=1), struct.pack("<IIIIH", 3, 0x20, 0, 0, 0),
               sym(b".text", 0, 1, 0, 3), sym(b"dbg_data", 0x4, 2, 0), sym(b"dbg_lbl", 0x20, 1, 0, 6)]
    lines = [(text_va + 0x10, 7), (text_va + 0x14, 8)]
    header_size = 32
    first_line = header_size
    first_sym = first_line + 6 * len(lines)
    head = struct.pack("<iiii", len(records), first_sym, len(lines), first_line) + struct.pack("<IIII", text_va, text_va + 0x100, 0, 0)
    body = head + b"".join(struct.pack("<iH", a, n) for a, n in lines) + b"".join(records)
    return body + struct.pack("<I", 4)  # an empty string table


def codeview_blob(base_offset: int) -> bytes:
    """An NB09 CodeView table: an OMF directory with an sstGlobalPub of S_PUB32 records."""
    def rec(type_, body):
        return struct.pack("<hh", len(body) + 2, type_) + body
    pubs = [rec(0x0203, struct.pack("<ihhB", off, 1, 0x74, len(n)) + n + b"\0") for off, n in ((0x10, b"cv_add"), (0x20, b"cv_entry"))]
    pubs.append(rec(0x0203, struct.pack("<ihhB", 4, 2, 0x74, 7) + b"cv_data\0"))
    stream = b"".join(pubs)
    global_pub = struct.pack("<hhiii", 0, 0, len(stream), 0, 0) + stream
    blob = bytearray(b"NB09" + struct.pack("<i", 8))
    blob += struct.pack("<hhiii", 16, 12, 1, 0, 0)  # the directory header: one entry
    dir_at = len(blob)
    blob += bytes(12)
    sub = len(blob)
    blob += global_pub + bytes(-len(global_pub) & 3)
    struct.pack_into("<hhii", blob, dir_at, 0x12a, 1, sub, 0)
    return bytes(blob)


def misc_blob() -> bytes:
    text = b"app.exe\0"
    return struct.pack("<iiB", 1, 12 + len(text), 0) + bytes(3) + text


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("parent")
    ap.add_argument("out")
    ap.add_argument("case")
    ap.add_argument("--machine", type=lambda s: int(s, 0))
    args = ap.parse_args()
    machine, image_base, size_of_image, sections = pe_sections(open(args.parent, "rb").read())
    if args.machine is not None:
        machine = args.machine
    signature = 0x4449 if args.case == "badsig" else 0x4944
    nsec = {"manysect": 0x10001, "negsect": -1}.get(args.case, len(sections))
    if args.case in ("header", "badsig", "manysect", "negsect"):
        head = struct.pack("<HHHHiiiiiiii", signature, 0, machine, 0, 0, 0, image_base & 0xFFFFFFFF, size_of_image, nsec, 0, 0, 0x1000)
        out = head + bytes(8)
        open(args.out, "wb").write(out + (b"".join(sections) if args.case == "header" else b"") + b"\0")
        return 0
    names = b"" if args.case == "names" else b"add\0entry\0\0"
    text_va = struct.unpack_from("<I", sections[0], 12)[0]
    kinds = {"full": ("misc", "coff", "codeview"), "coff": ("coff",), "codeview": ("codeview",), "names": ("misc",)}[args.case]
    n_dirs = len(kinds)
    after_headers = 48 + 40 * len(sections)
    dirs_at = after_headers + len(names)
    data_at = dirs_at + 28 * n_dirs
    blobs, directories = b"", []
    for kind in kinds:
        blob = {"misc": misc_blob, "coff": lambda: coff_blob(text_va), "codeview": lambda: codeview_blob(data_at)}[kind]()
        offset = data_at + len(blobs)
        type_ = {"coff": 1, "codeview": 2, "misc": 4}[kind]
        directories.append(struct.pack("<IIHHIIII", 0, 0, 0, 0, type_, len(blob), 0, offset))
        blobs += blob + bytes(-len(blob) & 3)
    head = struct.pack("<HHHHiiiiiiii", signature, 0, machine, 0, 0, 0, image_base & 0xFFFFFFFF, size_of_image, len(sections),
                       len(names), 28 * n_dirs, 0x1000) + bytes(8)
    out = head + b"".join(sections) + names + b"".join(directories) + blobs
    if args.case == "names":
        out = head + b"".join(sections) + b"unterminated"  # the names' read runs off the end
    open(args.out, "wb").write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
