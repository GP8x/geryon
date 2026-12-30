#!/usr/bin/env python3
"""Writes an ELF relocatable object holding every relocation type one of Ghidra's ELF relocation
handlers knows, to compare the native port of each handler with Ghidra's.

    make-relocs.py --variant x86-64 --flavor got OUT

Each type is applied twice, in .text and in .data, at a 32-byte slot of its own filled with a
pattern, so the handler reads and patches bytes that aren't all zero. The symbols rotate through
a local function, global data and functions, undefined ones, a section and none, and the addends
through small and larger values, so the same type meets each kind. A "got" object also defines
the symbols and sections that GOT, small-data and TOC relocations look for
(_GLOBAL_OFFSET_TABLE_, _SDA_BASE_, _SDA2_BASE_, .TOC., __global_pointer$); a "plain" one
doesn't, for their failures. One number past the handler's types tests the undefined-type path.

The types come from Ghidra 12.2's *_ElfRelocationType enums; the variants pick e_machine, class,
endianness and e_flags so that Ghidra's opinions choose the handler's usual language.
"""

import argparse
import hashlib
import pathlib
import struct
import sys


def R(*parts) -> list[int]:
    out: list[int] = []
    for p in parts:
        out += list(range(p[0], p[1] + 1)) if isinstance(p, tuple) else [p]
    return out


# Each handler's type numbers, and one it doesn't define.
TYPES = {
    "AVR8": (R((0, 36)), 37),
    "AVR32": (R((0, 44)), 45),
    "MSP430": (R((0, 12)), 13),
    "MSP430X": (R((0, 23)), 24),
    "PIC30": (R((0, 65)), 66),
    "Hexagon": (R((0, 99)), 100),
    "eBPF": (R((0, 4), 10, 256), 5),
    "NDS32": (R((1, 113), (115, 123), (192, 221), 255), 114),
    "Tricore": (R((0, 80)), 81),
    "Xtensa": (R((0, 6), (8, 12), (14, 62)), 7),
    "MIPS": (R((0, 51), (60, 65), (100, 113), (126, 127), (133, 142), (145, 157), (162, 166), (169, 170), (172, 173), (248, 250),
               (253, 254)), 52),
    "PowerPC": (R((0, 37), (48, 51), (67, 96), (101, 116), (119, 120), (216, 232), 246, (248, 255)), 38),
    "PowerPC64": (R((0, 17), (19, 22), (24, 31), (33, 124), (128, 151), (240, 254)), 18),
    "SPARC": (R((0, 88), (248, 252)), 89),
    "SPARC64": (R((0, 88), (248, 252)), 89),
    "SH": (R((0, 11), (22, 51), 53, (144, 151), (160, 196), (201, 208), (242, 255)), 12),
    "X86_32": (R((0, 11), (14, 19), (24, 37), (39, 43), 200, (250, 251)), 12),
    "X86_64": (R((0, 51), (250, 251)), 52),
    "AARCH64": (R((0, 21), (25, 28), (80, 85), (87, 92), (103, 119), (122, 127), (180, 188), (256, 280), (282, 293), (299, 313),
                  (512, 573), (1024, 1032)), 22),
    "ARM": (R((0, 130), (132, 138), (160, 167), (249, 255)), 131),
    "RISCV": (R((0, 12), (16, 58), (60, 65)), 13),
    "Loongarch": (R((0, 14), (20, 58), (64, 126)), 15),
}

# name: (handler, e_machine, 64-bit, big-endian, e_flags, .text table, .data table)
VARIANTS = {
    "x86-32": ("X86_32", 3, False, False, 0, "rel", "rela"),
    "x86-64": ("X86_64", 62, True, False, 0, "rela", "rela"),
    "aarch64": ("AARCH64", 183, True, False, 0, "rela", "rela"),
    "aarch64-be": ("AARCH64", 183, True, True, 0, "rela", "rela"),
    "aarch64-ilp32": ("AARCH64", 183, False, False, 0, "rela", "rela"),
    "arm": ("ARM", 40, False, False, 0x05000000, "rel", "rela"),
    "arm-be8": ("ARM", 40, False, True, 0x05800000, "rel", "rela"),
    "mips": ("MIPS", 8, False, True, 0x70001000, "rel", "rela"),
    "mipsel": ("MIPS", 8, False, False, 0x70001000, "rel", "rela"),
    "mips64": ("MIPS", 8, True, True, 0x80000000, "rela", "rel"),
    "mips64el": ("MIPS", 8, True, False, 0x80000000, "rela", "rel"),
    "ppc": ("PowerPC", 20, False, True, 0, "rela", "rela"),
    "ppcle": ("PowerPC", 20, False, False, 0, "rela", "rela"),
    "ppc64": ("PowerPC64", 21, True, True, 2, "rela", "rela"),
    "ppc64le": ("PowerPC64", 21, True, False, 2, "rela", "rela"),
    "ppc64-elfv1": ("PowerPC64", 21, True, True, 1, "rela", "rela"),
    "sparc": ("SPARC", 2, False, True, 0, "rela", "rela"),
    "sparc64": ("SPARC64", 43, True, True, 0, "rela", "rela"),
    "sh": ("SH", 42, False, False, 0, "rela", "rel"),
    "sh-be": ("SH", 42, False, True, 0, "rela", "rel"),
    "avr8": ("AVR8", 83, False, False, 31, "rela", "rela"),
    "avr32": ("AVR32", 185, False, True, 0, "rela", "rela"),
    "msp430": ("MSP430", 105, False, False, 0, "rela", "rela"),
    "msp430x": ("MSP430X", 105, False, False, 45, "rela", "rela"),
    "pic30-33f": ("PIC30", 118, False, False, 0x4, "rela", "rel"),   # EF_PIC30's P33F and P33E: the bytes differ
    "pic30-33e": ("PIC30", 118, False, False, 0x40, "rela", "rel"),
    "hexagon": ("Hexagon", 164, False, False, 0x73, "rela", "rela"),
    "ebpf": ("eBPF", 247, True, False, 0, "rel", "rel"),
    "ebpf-be": ("eBPF", 247, True, True, 0, "rel", "rela"),
    "nds32": ("NDS32", 167, False, False, 0, "rela", "rela"),
    "nds32-be": ("NDS32", 167, False, True, 0, "rela", "rela"),
    "tricore": ("Tricore", 44, False, False, 0, "rela", "rel"),
    "xtensa": ("Xtensa", 94, False, False, 0, "rela", "rela"),
    "xtensa-be": ("Xtensa", 94, False, True, 0, "rela", "rela"),
    "riscv64": ("RISCV", 243, True, False, 5, "rela", "rela"),
    "riscv32": ("RISCV", 243, False, False, 5, "rela", "rel"),
    "loongarch64": ("Loongarch", 258, True, False, 0x43, "rela", "rela"),
    "loongarch32": ("Loongarch", 258, False, False, 0x43, "rela", "rel"),
}

# Types Ghidra 12.2 can't take without a symbol: its JUMP_SLOT cases look up the block of a null
# address, and the import dies.
NEEDS_SYMBOL = {"ARM": {22}, "AARCH64": {182, 1026}}

SLOT = 32
ADDENDS = [4, 0, -8, 0x100, 0x7FF0, 2, -0x1000, 0x12345]
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA, SHT_REL = 1, 2, 3, 4, 9
STB_LOCAL, STB_GLOBAL = 0, 1
STT_NOTYPE, STT_OBJECT, STT_FUNC, STT_SECTION = 0, 1, 2, 3


class Strings:
    def __init__(self) -> None:
        self.data = b"\0"
        self.at: dict[str, int] = {"": 0}

    def add(self, s: str) -> int:
        if s not in self.at:
            self.at[s] = len(self.data)
            self.data += s.encode() + b"\0"
        return self.at[s]


def pattern(seed: str, n: int, padded: bool = False) -> bytes:
    out = b""
    while len(out) < n:
        out += hashlib.sha256((seed + str(len(out))).encode()).digest()
    out = out[:n]
    # PIC30's data space holds a byte and a zero pad byte in turn (PIC30FilteredDataInputStream).
    return bytes(b if i % 2 == 0 else 0 for i, b in enumerate(out)) if padded else out


def build(variant: str, flavor: str) -> bytes:
    handler, machine, is64, big, flags, text_table, data_table = VARIANTS[variant]
    types, undefined = TYPES[handler]
    # An ELF32 r_info has 8 bits of type.
    numbers = [t for t in types if is64 or t < 256] + [undefined]
    e = ">" if big else "<"
    got = flavor == "got"
    mips64 = handler == "MIPS" and is64

    # Sections: what's relocated, then the tables, the small-data ones and the symbol table.
    size = len(numbers) * SLOT
    sections: list[dict] = [{"name": ""}]
    sections.append({"name": ".text", "type": SHT_PROGBITS, "flags": SHF_ALLOC | SHF_EXECINSTR, "data": pattern(variant + ".text", size), "align": 16})
    padded = handler == "PIC30"
    sections.append({"name": ".data", "type": SHT_PROGBITS, "flags": SHF_ALLOC | SHF_WRITE, "data": pattern(variant + ".data", size, padded), "align": 16})
    extra = {}
    if got:
        for name, flags_ in ((".got", SHF_ALLOC | SHF_WRITE), (".sdata", SHF_ALLOC | SHF_WRITE), (".sdata2", SHF_ALLOC), (".toc", SHF_ALLOC | SHF_WRITE)):
            extra[name] = len(sections)
            sections.append({"name": name, "type": SHT_PROGBITS, "flags": flags_, "data": pattern(variant + name, 64, padded), "align": 8})

    # Symbols: locals first (the null one, the sections, a function), then globals.
    syms: list[tuple[str, int, int, int, int, int]] = [("", 0, 0, 0, 0, 0)]  # name, value, size, bind, type, shndx
    syms.append(("", 0, 0, STB_LOCAL, STT_SECTION, 1))
    syms.append(("", 0, 0, STB_LOCAL, STT_SECTION, 2))
    syms.append(("fn_local", 0, SLOT, STB_LOCAL, STT_FUNC, 1))
    first_global = len(syms)
    syms.append(("obj_global", 2 * SLOT, 8, STB_GLOBAL, STT_OBJECT, 2))
    syms.append(("fn_global", 3 * SLOT, SLOT, STB_GLOBAL, STT_FUNC, 1))
    syms.append(("ext_func", 0, 0, STB_GLOBAL, STT_NOTYPE, 0))
    syms.append(("ext_data", 0, 0, STB_GLOBAL, STT_OBJECT, 0))
    if got:
        syms.append(("_GLOBAL_OFFSET_TABLE_", 0, 0, STB_GLOBAL, STT_OBJECT, extra[".got"]))
        syms.append(("_SDA_BASE_", 0, 0, STB_GLOBAL, STT_NOTYPE, extra[".sdata"]))
        syms.append(("_SDA2_BASE_", 0, 0, STB_GLOBAL, STT_NOTYPE, extra[".sdata2"]))
        syms.append((".TOC.", 0, 0, STB_GLOBAL, STT_NOTYPE, extra[".toc"]))
        syms.append(("__global_pointer$", 0x20, 0, STB_GLOBAL, STT_NOTYPE, extra[".sdata"]))
        syms.append(("sdata_obj", 8, 4, STB_GLOBAL, STT_OBJECT, extra[".sdata"]))
    # Which each relocation names, in turn: the GOT's own symbol and small data only where defined.
    by_name = {s[0]: i for i, s in enumerate(syms) if s[0]}
    rotation = [by_name["obj_global"], by_name["fn_local"], by_name["ext_func"], 2, 0, by_name["fn_global"], by_name["ext_data"]]
    if got:
        rotation += [by_name["sdata_obj"], by_name["_GLOBAL_OFFSET_TABLE_"]]

    def table(target: int, kind: str, start: int) -> bytes:
        rela = kind == "rela"
        out = b""
        for i, t in enumerate(numbers):
            k = start + i
            sym = rotation[k % len(rotation)]
            if sym == 0 and t in NEEDS_SYMBOL.get(handler, set()):
                sym = rotation[(k + 1) % len(rotation)]
            offset = i * SLOT
            if mips64:
                # MIPS64's r_info: the symbol, then r_ssym, r_type3, r_type2 and r_type a byte each.
                info = struct.pack(e + "I", sym) + bytes([0, 0, 0, t & 0xFF])
                out += struct.pack(e + "Q", offset) + info
            elif is64:
                out += struct.pack(e + "QQ", offset, (sym << 32) | t)
            else:
                out += struct.pack(e + "II", offset, (sym << 8) | (t & 0xFF))
            if rela:
                out += struct.pack(e + ("q" if is64 else "i"), ADDENDS[k % len(ADDENDS)])
        return out

    symtab_index = len(sections) + 2  # after the two tables
    for target, kind, start in ((1, text_table, 0), (2, data_table, len(numbers))):
        rela = kind == "rela"
        entsize = (24 if rela else 16) if is64 else (12 if rela else 8)
        name = (".rela" if rela else ".rel") + sections[target]["name"]
        sections.append({"name": name, "type": SHT_RELA if rela else SHT_REL, "flags": 0, "data": table(target, kind, start),
                         "align": 8 if is64 else 4, "link": symtab_index, "info": target, "entsize": entsize})

    strtab = Strings()
    sym_bytes = b""
    for name, value, sz, bind, typ, shndx in syms:
        n = strtab.add(name)
        info = (bind << 4) | typ
        if is64:
            sym_bytes += struct.pack(e + "IBBHQQ", n, info, 0, shndx, value, sz)
        else:
            sym_bytes += struct.pack(e + "IIIBBH", n, value, sz, info, 0, shndx)
    assert len(sections) == symtab_index
    sections.append({"name": ".symtab", "type": SHT_SYMTAB, "flags": 0, "data": sym_bytes, "align": 8 if is64 else 4,
                     "link": symtab_index + 1, "info": first_global, "entsize": 24 if is64 else 16})
    sections.append({"name": ".strtab", "type": SHT_STRTAB, "flags": 0, "data": strtab.data, "align": 1})
    shstr = Strings()
    for s in sections:
        s["name_at"] = shstr.add(s["name"])
    shstrndx = len(sections)
    sections.append({"name": ".shstrtab", "type": SHT_STRTAB, "flags": 0, "data": b"", "align": 1})
    sections[-1]["name_at"] = shstr.add(".shstrtab")
    sections[-1]["data"] = shstr.data

    # The file: the header, each section's bytes aligned, then the section headers.
    ehsize = 64 if is64 else 52
    shentsize = 64 if is64 else 40
    body = bytearray(ehsize)
    for s in sections[1:]:
        align = s.get("align", 1)
        while len(body) % align:
            body.append(0)
        s["offset"] = len(body)
        body += s["data"]
    while len(body) % 8:
        body.append(0)
    shoff = len(body)
    for s in sections:
        if not s["name"] and "type" not in s:
            body += bytes(shentsize)
            continue
        fields = (s["name_at"], s["type"], s["flags"], 0, s["offset"], len(s["data"]), s.get("link", 0), s.get("info", 0),
                  s.get("align", 1), s.get("entsize", 0))
        body += struct.pack(e + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII"), *fields)
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 2 if big else 1, 1, 0]) + bytes(8)
    header = ident + struct.pack(e + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH"), 1, machine, 1, 0, 0, shoff, flags, ehsize, 0, 0,
                                 shentsize, len(sections), shstrndx)
    body[:ehsize] = header
    return bytes(body)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--variant", required=True, choices=sorted(VARIANTS))
    ap.add_argument("--flavor", choices=["plain", "got"], default="plain")
    ap.add_argument("out")
    args = ap.parse_args()
    pathlib.Path(args.out).write_bytes(build(args.variant, args.flavor))
    return 0


if __name__ == "__main__":
    sys.exit(main())
