#!/usr/bin/env python3
"""Synthetic dyld shared caches, for the dyld cache as a library search path, from dylibs
ld64.lld built. Each dylib's segments go into the cache's mappings; its load commands, symbols and
rebased pointers are rewritten to say where; there's an image record for each (and an alias, and
one no mapping holds); and slide info chains the data mappings' pointers. No dyld, no Apple tools.

    make-dyld.py OUT SHAPE DYLIB=INSTALL_NAME...

OUT is the cache's path; a split cache's other files go beside it (OUT.1, OUT.2, OUT.symbols).
SHAPE:
  v1       x86_64, one file, a header that ends at its slide info (no UUID), version 1 slide info
  v2       x86_64, one file, a header to 0x140, version 2 slide info with page extras
  split    arm64, a base and a subcache with a dylib each, a subcache holding both __LINKEDITs,
           and a .symbols file the dylibs' local symbols move to; a full header, version 3 slide
           info in the base and version 5 in the subcache
  refused  arm64, one file with a full header and no subcaches, which Ghidra takes for a subcache
"""

import argparse
import hashlib
import struct
import sys

LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB = 0x19, 0x2, 0xb
LC_DYLD_INFO, LC_DYLD_INFO_ONLY = 0x22, 0x80000022
LINKEDIT_DATA = {0x1d, 0x1e, 0x26, 0x29, 0x2b, 0x2e, 0x80000033, 0x80000034}
MH_DYLIB_IN_CACHE = 0x80000000
ARCH = {"x86_64": ("dyld_v1  x86_64", 0x7FF800000000, 0x1000), "arm64": ("dyld_v1   arm64", 0x180000000, 0x4000)}
TABLES = 0x4000  # the header and its tables, before the first dylib


def align(v, a):
    return (v + a - 1) // a * a


def uleb(data, at):
    value, shift = 0, 0
    while True:
        b = data[at]
        at += 1
        value |= (b & 0x7f) << shift
        shift += 7
        if not b & 0x80:
            return value, at


class Dylib:
    """A 64-bit little-endian Mach-O dylib, as far as moving it into a cache needs."""

    def __init__(self, path, install):
        self.install = install
        self.data = bytearray(open(path, "rb").read())
        magic, _, _, _, ncmds, self.sizeofcmds, _, _ = struct.unpack_from("<IiiiIIII", self.data, 0)
        if magic != 0xfeedfacf:
            raise SystemExit(f"{path}: not a 64-bit little-endian Mach-O")
        self.segments, self.commands = [], []
        at = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", self.data, at)
            self.commands.append((at, cmd))
            if cmd == LC_SEGMENT_64:
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", self.data, at + 24)
                self.segments.append({"name": self.data[at + 8:at + 24].rstrip(b"\0").decode(), "at": at, "vmaddr": vmaddr,
                                      "vmsize": vmsize, "fileoff": fileoff, "filesize": filesize,
                                      "nsects": struct.unpack_from("<I", self.data, at + 64)[0]})
            at += size

    def segment(self, name):
        return next(s for s in self.segments if s["name"] == name)

    def command(self, cmds):
        return next((at for at, c in self.commands if c in cmds), None)

    def rebases(self):
        """The pointers its dyld info rebases, as (segment, offset in it)."""
        at = self.command((LC_DYLD_INFO, LC_DYLD_INFO_ONLY))
        if at is None:
            return []
        off, size = struct.unpack_from("<II", self.data, at + 8)
        out, p, seg, offset = [], off, 0, 0
        while p < off + size:
            b = self.data[p]
            p += 1
            op, imm = b & 0xf0, b & 0x0f
            if op == 0x00:
                break
            if op == 0x20:
                seg = imm
                offset, p = uleb(self.data, p)
            elif op == 0x30:
                n, p = uleb(self.data, p)
                offset += n
            elif op == 0x40:
                offset += imm * 8
            elif op in (0x50, 0x60):
                count = imm
                if op == 0x60:
                    count, p = uleb(self.data, p)
                for _ in range(count):
                    out.append((self.segments[seg], offset))
                    offset += 8
            elif op == 0x70:
                out.append((self.segments[seg], offset))
                n, p = uleb(self.data, p)
                offset += n + 8
            elif op == 0x80:
                count, p = uleb(self.data, p)
                skip, p = uleb(self.data, p)
                for _ in range(count):
                    out.append((self.segments[seg], offset))
                    offset += skip + 8
        return out


class Mapping:
    def __init__(self, address, size, offset, prot, flags=0):
        self.address, self.size, self.offset, self.prot, self.flags = address, size, offset, prot, flags
        self.slide = (0, 0)
        self.pointers = {}  # offset in the mapping -> slid value


class CacheFile:
    def __init__(self, arch, seed):
        self.magic, _, self.page = ARCH[arch]
        self.out = bytearray()
        self.mappings = []
        self.images = []  # (address, path)
        self.uuid = hashlib.md5(seed.encode()).digest()
        self.local_symbols = None

    def place(self, data, at):
        if len(self.out) < at + len(data):
            self.out += bytes(at + len(data) - len(self.out))
        self.out[at:at + len(data)] = data

    def mapping_at(self, address):
        return next(m for m in self.mappings if m.address <= address < m.address + m.size)


def lay_out(arch, groups, linkedit_apart, data_flags, seed):
    """Places each group's dylibs in a cache file of its own (their __LINKEDITs in one more, if
    apart), with a page of data no dylib holds; returns the files and where each segment went,
    where[(dylib, segment name)] = (file, address, file offset)."""
    _, address, page = ARCH[arch]
    files, where = [], {}
    for g, group in enumerate(groups):
        f = CacheFile(arch, f"{seed}:{g}")
        start, cursor = address, TABLES
        for d in group:
            t = d.segment("__TEXT")
            where[(d, "__TEXT")] = (f, start + cursor, cursor)
            cursor = align(cursor + max(t["vmsize"], t["filesize"]), page)
        f.mappings.append(Mapping(start, cursor, 0, 5))
        data_vm, data_off, dcur = start + cursor, cursor, 0
        for d in group:
            for s in d.segments:
                if s["name"] not in ("__TEXT", "__LINKEDIT"):
                    where[(d, s["name"])] = (f, data_vm + dcur, data_off + dcur)
                    dcur = align(dcur + max(s["vmsize"], s["filesize"]), page)
        dcur += page
        f.mappings.append(Mapping(data_vm, dcur, data_off, 3, data_flags[g]))
        end_vm, end_off = data_vm + dcur, data_off + dcur
        if not linkedit_apart:
            lcur = 0
            for d in group:
                where[(d, "__LINKEDIT")] = (f, end_vm + lcur, end_off + lcur)
                lcur = align(lcur + d.segment("__LINKEDIT")["filesize"], 8)
            f.mappings.append(Mapping(end_vm, align(lcur, page), end_off, 1))
            end_vm += align(lcur, page)
        files.append(f)
        address = align(end_vm, 0x100000)
    if linkedit_apart:
        f = CacheFile(arch, f"{seed}:linkedit")
        lcur = TABLES
        for d in (d for group in groups for d in group):
            where[(d, "__LINKEDIT")] = (f, address + lcur, lcur)
            lcur = align(lcur + d.segment("__LINKEDIT")["filesize"], 8)
        f.mappings.append(Mapping(address, align(lcur, page), 0, 1))
        files.append(f)
    return files, where


def move(d, where, strip_locals):
    """Copies a dylib's segments to where they're placed, its load commands, symbols and rebased
    pointers rewritten to say so; returns its local symbols, as (name, address), if stripped."""
    data = bytearray(d.data)
    le = d.segment("__LINKEDIT")
    le_off = where[(d, "__LINKEDIT")][2]

    def moved(off):
        return off - le["fileoff"] + le_off if off else 0

    def address(value):
        for s in d.segments:
            if s["vmaddr"] <= value < s["vmaddr"] + s["vmsize"]:
                return value - s["vmaddr"] + where[(d, s["name"])][1]
        return value

    for at, cmd in d.commands:
        if cmd == LC_SEGMENT_64:
            seg = next(s for s in d.segments if s["at"] == at)
            _, vm, fo = where[(d, seg["name"])]
            struct.pack_into("<QQQ", data, at + 24, vm, seg["vmsize"], fo)
            p = at + 72
            for _ in range(seg["nsects"]):
                addr, _, offset = struct.unpack_from("<QQI", data, p + 32)
                struct.pack_into("<Q", data, p + 32, addr - seg["vmaddr"] + vm)
                if offset:
                    struct.pack_into("<I", data, p + 48, offset - seg["fileoff"] + fo)
                p += 80
        elif cmd == LC_SYMTAB:
            symoff, nsyms, stroff = struct.unpack_from("<III", data, at + 8)
            for i in range(nsyms):
                p = symoff + 16 * i
                if data[p + 4] & 0x0e == 0x0e:  # N_SECT: moved with its section
                    struct.pack_into("<Q", data, p + 8, address(struct.unpack_from("<Q", data, p + 8)[0]))
            struct.pack_into("<II", data, at + 8, moved(symoff), nsyms)
            struct.pack_into("<I", data, at + 16, moved(stroff))
        elif cmd == LC_DYSYMTAB:
            for field in (0x20, 0x28, 0x30, 0x38, 0x40, 0x48):
                struct.pack_into("<I", data, at + field, moved(struct.unpack_from("<I", data, at + field)[0]))
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            for field in (0x8, 0x10, 0x18, 0x20, 0x28):
                struct.pack_into("<I", data, at + field, moved(struct.unpack_from("<I", data, at + field)[0]))
        elif cmd in LINKEDIT_DATA:
            struct.pack_into("<I", data, at + 8, moved(struct.unpack_from("<I", data, at + 8)[0]))
    locals_ = strip(d, data) if strip_locals else []
    struct.pack_into("<I", data, 24, struct.unpack_from("<I", data, 24)[0] | MH_DYLIB_IN_CACHE)
    # The rebased pointers, slid to their targets' places, for the slide info to chain.
    for seg, offset in d.rebases():
        _, vm, _ = where[(d, seg["name"])]
        value = address(struct.unpack_from("<Q", d.data, seg["fileoff"] + offset)[0])
        struct.pack_into("<Q", data, seg["fileoff"] + offset, value)
        m = where[(d, seg["name"])][0].mapping_at(vm + offset)
        m.pointers[vm + offset - m.address] = value
    for s in d.segments:
        f, _, fo = where[(d, s["name"])]
        f.place(bytes(data[s["fileoff"]:s["fileoff"] + s["filesize"]]), fo)
    return locals_


def strip(d, data):
    """Takes a dylib's local symbols out of its symbol table, as the cache builder moves them to
    the .symbols file, and renumbers what refers to the rest."""
    st, dy = d.command((LC_SYMTAB,)), d.command((LC_DYSYMTAB,))
    symoff, nsyms, stroff = struct.unpack_from("<III", d.data, st + 8)
    ilocal, nlocal = struct.unpack_from("<II", d.data, dy + 8)
    if ilocal != 0 or not nlocal:
        return []
    out = []
    for i in range(nlocal):
        strx = struct.unpack_from("<I", d.data, symoff + 16 * i)[0]
        end = d.data.index(b"\0", stroff + strx)
        out.append((d.data[stroff + strx:end].decode(), struct.unpack_from("<Q", data, symoff + 16 * i + 8)[0]))
        data[stroff + strx:end] = bytes(end - stroff - strx)  # its name gone from the strings too
    # The rest move up over them; the table keeps its size, its tail zeroed.
    rest = bytes(data[symoff + 16 * nlocal:symoff + 16 * nsyms])
    data[symoff:symoff + 16 * nsyms] = rest + bytes(16 * nlocal)
    struct.pack_into("<I", data, st + 12, nsyms - nlocal)
    iext, next_, iundef, nundef = struct.unpack_from("<IIII", d.data, dy + 16)
    struct.pack_into("<IIIIII", data, dy + 8, 0, 0, iext - nlocal, next_, iundef - nlocal, nundef)
    indirect, nindirect = struct.unpack_from("<II", d.data, dy + 0x38)
    for i in range(nindirect):
        v = struct.unpack_from("<I", d.data, indirect + 4 * i)[0]
        if not v & 0xC0000000:  # INDIRECT_SYMBOL_LOCAL and _ABS name no symbol
            struct.pack_into("<I", data, indirect + 4 * i, v - nlocal)
    return out


def slide_info(f, m, version, base):
    """Writes the pointers of mapping m as `version`'s slide info chains them, and returns the
    slide info."""
    page = 4096 if version == 1 else f.page
    by_page = [[] for _ in range(m.size // page)]
    for off in sorted(m.pointers):
        by_page[off // page].append(off % page)

    def put(at, value):
        f.place(struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF), m.offset + at)

    if version == 1:
        toc, entries = [], []
        for p, offs in enumerate(by_page):
            bits = bytearray(128)
            for o in offs:
                bits[o // 32] |= 1 << ((o % 32) // 4)
                put(p * page + o, m.pointers[p * page + o])
            # Pages with the same bitmap share an entry.
            if bytes(bits) not in entries:
                entries.append(bytes(bits))
            toc.append(entries.index(bytes(bits)))
        head = struct.pack("<iiiiii", 1, 24, len(toc), 24 + 2 * len(toc), len(entries), 128)
        return head + b"".join(struct.pack("<H", t) for t in toc) + b"".join(entries)
    if version == 2:
        starts, extras = [], []
        for p, offs in enumerate(by_page):
            if not offs:
                starts.append(0x4000)
                continue
            # A page of four or more starts two chains, from the page extras.
            runs = [offs[:len(offs) // 2], offs[len(offs) // 2:]] if len(offs) >= 4 else [offs]
            if len(runs) == 1:
                starts.append(offs[0] // 4)
            else:
                starts.append(0x8000 | len(extras))
                extras += [runs[0][0] // 4, (runs[1][0] // 4) | 0x8000]
            for run in runs:
                for k, o in enumerate(run):
                    delta = (run[k + 1] - o) // 4 if k + 1 < len(run) else 0
                    put(p * page + o, (m.pointers[p * page + o] - base) | (delta << 40))
        head = struct.pack("<iiiiiiqq", 2, page, 0x28, len(starts), 0x28 + 2 * len(starts), len(extras), 0x00FFFF0000000000, base)
        return head + b"".join(struct.pack("<H", s) for s in starts) + b"".join(struct.pack("<H", e) for e in extras)
    starts = []
    for p, offs in enumerate(by_page):
        if not offs:
            starts.append(0xFFFF)
            continue
        starts.append(offs[0])
        for k, o in enumerate(offs):
            delta = (offs[k + 1] - o) // 8 if k + 1 < len(offs) else 0
            value = m.pointers[p * page + o]
            auth = k % 2 == 1  # every other one, as if it were a function pointer
            if version == 3 and auth:
                put(p * page + o, (1 << 63) | (delta << 51) | (1 << 49) | (0x1234 << 32) | ((value - base) & 0xFFFFFFFF))
            elif version == 3:
                put(p * page + o, (delta << 51) | (((value >> 56) & 0xFF) << 43) | (value & 0x7FFFFFFFFFF))
            elif auth:
                put(p * page + o, (1 << 63) | (delta << 52) | (0x1234 << 34) | ((value - base) & 0x3FFFFFFFF))
            else:
                put(p * page + o, (delta << 52) | (((value >> 56) & 0xFF) << 34) | ((value - base) & 0x3FFFFFFFF))
    head = struct.pack("<iiiiq", version, page, len(starts), 0, base)
    return head + b"".join(struct.pack("<H", s) for s in starts)


def header(f, mapping_offset, subcaches=(), symbol_uuid=None, old_slide=None):
    """The header and its tables, over the start of the file's first mapping (or the file); the
    header's fields up to mapping_offset, as Ghidra reads them."""
    new = mapping_offset == 0x228
    out = bytearray(mapping_offset)
    out[0:16] = f.magic.encode().ljust(16, b"\0")
    at = mapping_offset
    at += 32 * len(f.mappings)
    slides_at = at
    if new:
        at += 56 * len(f.mappings)
    images_at = at
    at += 32 * len(f.images)
    subs_at = at
    at += 56 * len(subcaches)
    paths, path_at = bytearray(), []
    for _, path in f.images:
        path_at.append(at + len(paths))
        paths += path.encode() + b"\0"
    images = (images_at, len(f.images)) if f.images else (0, 0)
    struct.pack_into("<iiii", out, 0x10, mapping_offset, len(f.mappings), *((0, 0) if new else images))
    if old_slide and mapping_offset > 0x38:
        struct.pack_into("<qq", out, 0x38, *old_slide)
    if f.local_symbols and mapping_offset > 0x48:
        struct.pack_into("<qq", out, 0x48, *f.local_symbols)
    if mapping_offset > 0x58:
        out[0x58:0x68] = f.uuid
    if mapping_offset > 0x138:
        struct.pack_into("<ii", out, 0x138, slides_at if new else 0, len(f.mappings) if new else 0)
    if new:
        struct.pack_into("<ii", out, 0x188, subs_at if subcaches else 0, len(subcaches))
        if symbol_uuid:
            out[0x190:0x1A0] = symbol_uuid
        struct.pack_into("<ii", out, 0x1C0, *images)
    blob = bytes(out)
    blob += b"".join(struct.pack("<qqqii", m.address, m.size, m.offset, m.prot, m.prot) for m in f.mappings)
    if new:
        blob += b"".join(struct.pack("<qqqqqqii", m.address, m.size, m.offset, *m.slide, m.flags, m.prot, m.prot) for m in f.mappings)
    for (address, _), p in zip(f.images, path_at):
        blob += struct.pack("<qqqii", address, 0, 0, p, 0)
    for uuid, vm_offset, suffix in subcaches:
        blob += uuid + struct.pack("<q", vm_offset) + suffix.encode().ljust(32, b"\0")
    blob += paths
    if len(blob) > TABLES:
        raise SystemExit("the cache's tables outgrew the space before its first dylib")
    f.place(blob, 0)


def symbols_file(seed, base, dylib_locals):
    """A .symbols file: its own header, no mappings, and each dylib's local symbols, by the offset
    of its __TEXT from the cache's base."""
    f = CacheFile("arm64", seed)
    names, nlists, entries = bytearray(b"\0"), bytearray(), bytearray()
    for text, symbols in dylib_locals:
        entries += struct.pack("<qii", text - base, len(nlists) // 16, len(symbols))
        for name, value in symbols:
            nlists += struct.pack("<IBBHQ", len(names), 0x0e, 1, 0, value)
            names += name.encode() + b"\0"
    strings = 24 + len(nlists)
    info = struct.pack("<iiiiii", 24, len(nlists) // 16, strings, len(names), strings + len(names), len(entries) // 16)
    f.local_symbols = (0x400, len(info) + len(nlists) + len(names) + len(entries))
    f.place(info + nlists + names + entries, 0x400)
    header(f, 0x228)
    return f


def pad(f):
    """Makes the file reach its mappings' ends."""
    f.place(b"", max(m.offset + m.size for m in f.mappings))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out")
    ap.add_argument("shape", choices=["v1", "v2", "split", "refused"])
    ap.add_argument("dylibs", nargs="+", help="PATH=INSTALL_NAME")
    args = ap.parse_args()
    dylibs = [Dylib(*spec.split("=", 1)) for spec in args.dylibs]
    seed = f"{args.shape}:{','.join(d.install for d in dylibs)}"
    arch = "x86_64" if args.shape in ("v1", "v2") else "arm64"
    base = ARCH[arch][1]
    split = args.shape == "split"
    groups = [dylibs[:1], dylibs[1:]] if split else [dylibs]
    files, where = lay_out(arch, groups, split, [0x1, 0x2] if split else [0], seed)
    dylib_locals = [(where[(d, "__TEXT")][1], move(d, where, split)) for d in dylibs]
    images = [(where[(d, "__TEXT")][1], d.install) for d in dylibs]
    # An alias at the first's address, which Ghidra drops, and an image no mapping holds.
    files[0].images = images + [(images[0][0], images[0][1].replace(".dylib", ".A.dylib")), (0x1000, "/usr/lib/libnowhere.dylib")]
    versions = {"v1": [1], "v2": [2], "refused": [3], "split": [3, 5]}[args.shape]
    slides = []
    for f, version in zip(files, versions):
        data = f.mappings[1]
        # Pointers in the page no dylib holds, to the start of the first mapping.
        for k in range(6):
            data.pointers[data.size - f.page + 16 * k + 8] = f.mappings[0].address + 0x100 * (k + 1)
        pad(f)
        blob = slide_info(f, data, version, base)
        at = align(len(f.out), 8)
        f.place(blob, at)
        data.slide = (at, len(blob))
        slides.append(data.slide)
    for f in files:
        pad(f)
    out = [(args.out, files[0])]
    if args.shape == "v1":
        header(files[0], 0x48, old_slide=slides[0])
    elif args.shape == "v2":
        header(files[0], 0x140, old_slide=slides[0])
    elif args.shape == "refused":
        header(files[0], 0x228)
    else:
        symbols = symbols_file(seed + ":symbols", base, [(t, s) for t, s in dylib_locals if s])
        subs = [(f.uuid, f.mappings[0].address - base, f".{i}") for i, f in enumerate(files[1:], 1)]
        header(files[0], 0x228, subs, symbols.uuid)
        for f in files[1:]:
            header(f, 0x228)
        out += [(f"{args.out}.{i}", f) for i, f in enumerate(files[1:], 1)] + [(f"{args.out}.symbols", symbols)]
    for path, f in out:
        with open(path, "wb") as w:
            w.write(bytes(f.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
