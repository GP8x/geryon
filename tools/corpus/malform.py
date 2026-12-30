#!/usr/bin/env python3
"""Writes malformed-but-loadable variants of an ELF or PE file (benign stand-ins, not malware).

Usage: malform.py <input> <out-dir> [--stamp <file>]

Each variant breaks one header field in a way hostile files do, so the loaders (Ghidra's
and Geryon's) can be compared on how they cope. Output names are <input-name>.<variant>.
"""

import argparse
import pathlib
import struct
import sys


def elf_variants(data: bytes):
    is64 = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    if is64:
        fmt = end + "16sHHIQQQIHHHHHH"
    else:
        fmt = end + "16sHHIIIIIHHHHHH"
    hdr = list(struct.unpack_from(fmt, data, 0))
    # indices: 0 ident,1 type,2 machine,3 version,4 entry,5 phoff,6 shoff,7 flags,8 ehsize,
    #          9 phentsize,10 phnum,11 shentsize,12 shnum,13 shstrndx
    def with_header(**changes):
        h = list(hdr)
        names = {"shoff": 6, "phoff": 5, "shnum": 12, "shstrndx": 13, "entry": 4}
        for k, v in changes.items():
            h[names[k]] = v
        return struct.pack(fmt, *h) + data[struct.calcsize(fmt):]

    yield "shoff-past-eof", with_header(shoff=len(data) + 0x1000)
    yield "shnum-huge", with_header(shnum=0xFFFF)
    yield "shstrndx-bad", with_header(shstrndx=hdr[12] + 5)
    yield "entry-unmapped", with_header(entry=0xDEAD0000)

    # Make the second PT_LOAD overlap the first.
    phoff, phentsize, phnum = hdr[5], hdr[9], hdr[10]
    pfmt = end + ("IIQQQQQQ" if is64 else "IIIIIIII")
    loads = []
    for i in range(phnum):
        off = phoff + i * phentsize
        ph = list(struct.unpack_from(pfmt, data, off))
        if ph[0] == 1:  # PT_LOAD
            loads.append((off, ph))
    if len(loads) >= 2:
        (off1, ph1), (off2, ph2) = loads[0], loads[1]
        vaddr_i = 3 if is64 else 2  # Elf64_Phdr has p_flags before p_offset
        ph2[vaddr_i] = ph1[vaddr_i] + 0x10
        out = bytearray(data)
        struct.pack_into(pfmt, out, off2, *ph2)
        yield "phdr-overlap", bytes(out)

    yield "truncated", data[: len(data) * 6 // 10]


def pe_variants(data: bytes):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        return
    coff = pe + 4
    nsect, = struct.unpack_from("<H", data, coff + 2)
    opt_size, = struct.unpack_from("<H", data, coff + 16)
    opt = coff + 20
    sect_table = opt + opt_size

    out = bytearray(data)
    struct.pack_into("<H", out, coff + 2, 96)
    yield "numsections-huge", bytes(out)

    out = bytearray(data)
    struct.pack_into("<I", out, opt + 56, 0x1000)  # SizeOfImage (same offset in PE32 and PE32+)
    yield "sizeofimage-small", bytes(out)

    out = bytearray(data)
    last = sect_table + (nsect - 1) * 40
    struct.pack_into("<I", out, last + 20, len(data) + 0x10000)  # PointerToRawData
    yield "section-past-eof", bytes(out)

    yield "truncated", data[: len(data) * 6 // 10]

    # The ARCHITECTURE entry, reserved and zero in a real file, and IA-64's GLOBALPTR, both
    # pointing into .data: a copyright string, one too long to read, and a global pointer.
    magic, = struct.unpack_from("<H", data, opt)
    dirs = opt + (112 if magic == 0x20B else 96)
    data_va = data_raw = None
    for i in range(nsect):
        h = sect_table + 40 * i
        if data[h:h + 8].rstrip(b"\0") == b".data":
            data_va, data_raw = struct.unpack_from("<I", data, h + 12)[0], struct.unpack_from("<I", data, h + 20)[0]
            break
    if data_va is None or struct.unpack_from("<I", data, dirs - 4)[0] < 9:
        return
    text = b"Copyright (C) 2026 Geryon tests\0"
    out = bytearray(data)
    out[data_raw + 0x80:data_raw + 0x80 + len(text)] = text
    struct.pack_into("<II", out, dirs + 7 * 8, data_va + 0x80, len(text))
    yield "architecture", bytes(out)
    struct.pack_into("<II", out, dirs + 7 * 8, data_va + 0x80, 1001)
    yield "architecture-big", bytes(out)

    out = bytearray(data)
    struct.pack_into("<II", out, dirs + 8 * 8, data_va + 0x40, 0)
    yield "globalptr", bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("out_dir")
    ap.add_argument("--stamp")
    args = ap.parse_args()
    src = pathlib.Path(args.input)
    data = src.read_bytes()
    if data[:4] == b"\x7fELF":
        variants = elf_variants(data)
    elif data[:2] == b"MZ":
        variants = pe_variants(data)
    else:
        print(f"{src}: neither ELF nor PE", file=sys.stderr)
        return 1
    out_dir = pathlib.Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    names = []
    for name, blob in variants:
        (out_dir / f"{src.name}.{name}").write_bytes(blob)
        names.append(name)
    if args.stamp:
        pathlib.Path(args.stamp).write_text("\n".join(names) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
