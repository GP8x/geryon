#!/usr/bin/env python3
"""Embedded ELF samples no packaged toolchain makes: NDS32 code reading small data through
gp, for NDS32 Constant Reference; and PIC-24/dsPIC programs with a .dinit table, for the DInit
Analyzer.

The NDS32 instructions are Ghidra's assembler's encodings (`geryon-cli asm line`, checked against
Ghidra's own), written here as bytes so the corpus doesn't need a built CLI."""
import argparse
import pathlib
import struct
import sys

SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 1, 2, 3, 8
STB_LOCAL, STB_GLOBAL = 0, 1
STT_NOTYPE, STT_OBJECT, STT_FUNC = 0, 1, 2
PT_LOAD, PF_X, PF_W, PF_R = 1, 1, 2, 4


class Strings:
    def __init__(self) -> None:
        self.data = b"\0"
        self.at: dict[str, int] = {"": 0}

    def add(self, s: str) -> int:
        if s not in self.at:
            self.at[s] = len(self.data)
            self.data += s.encode() + b"\0"
        return self.at[s]


def elf32(machine: int, big: bool, flags: int, entry: int, sections: list[dict], symbols: list[tuple], segments: bool) -> bytes:
    """An ELF32 executable: `sections` (name, type, flags, addr, data or size, align), each loaded
    by a PT_LOAD of its own when `segments`; `symbols` (name, value, size, bind, type, section
    name) with the locals first."""
    e = ">" if big else "<"
    secs = [{"name": ""}] + sections
    index = {s["name"]: i for i, s in enumerate(secs) if s["name"]}
    strtab = Strings()
    sym_bytes = bytes(16)
    first_global = 1
    for i, (name, value, size, bind, typ, section) in enumerate(symbols):
        if bind == STB_LOCAL:
            first_global = i + 2
        sym_bytes += struct.pack(e + "IIIBBH", strtab.add(name), value, size, (bind << 4) | typ, 0, index[section] if section else 0)
    symtab = len(secs)
    secs.append({"name": ".symtab", "type": SHT_SYMTAB, "flags": 0, "addr": 0, "data": sym_bytes, "align": 4, "link": symtab + 1,
                 "info": first_global, "entsize": 16})
    secs.append({"name": ".strtab", "type": SHT_STRTAB, "flags": 0, "addr": 0, "data": strtab.data, "align": 1})
    shstr = Strings()
    for s in secs:
        s["name_at"] = shstr.add(s["name"])
    secs.append({"name": ".shstrtab", "type": SHT_STRTAB, "flags": 0, "addr": 0, "data": b"", "align": 1})
    secs[-1]["name_at"] = shstr.add(".shstrtab")
    secs[-1]["data"] = shstr.data

    loads = [s for s in secs[1:] if segments and s["flags"] & SHF_ALLOC]
    ehsize, phentsize, shentsize = 52, 32, 40
    body = bytearray(ehsize + phentsize * len(loads))
    for s in secs[1:]:
        align = s.get("align", 1)
        while len(body) % align:
            body.append(0)
        s["offset"] = len(body)
        if s["type"] != SHT_NOBITS:
            body += s["data"]
    phdrs = b""
    for s in loads:
        filesz = 0 if s["type"] == SHT_NOBITS else len(s["data"])
        memsz = s.get("size", len(s.get("data", b"")))
        pflags = PF_R | (PF_W if s["flags"] & SHF_WRITE else 0) | (PF_X if s["flags"] & SHF_EXECINSTR else 0)
        phdrs += struct.pack(e + "IIIIIIII", PT_LOAD, s["offset"], s["addr"], s["addr"], filesz, memsz, pflags, s.get("align", 1))
    body[ehsize:ehsize + len(phdrs)] = phdrs
    while len(body) % 4:
        body.append(0)
    shoff = len(body)
    for s in secs:
        if not s["name"]:
            body += bytes(shentsize)
            continue
        size = s.get("size", len(s.get("data", b"")))
        body += struct.pack(e + "IIIIIIIIII", s["name_at"], s["type"], s["flags"], s["addr"], s["offset"], size, s.get("link", 0),
                            s.get("info", 0), s.get("align", 1), s.get("entsize", 0))
    ident = b"\x7fELF" + bytes([1, 2 if big else 1, 1, 0]) + bytes(8)
    header = ident + struct.pack(e + "HHIIIIIHHHHHH", 2, machine, 1, entry, ehsize if loads else 0, shoff, flags, ehsize,
                                 phentsize if loads else 0, len(loads), shentsize, len(secs), len(secs) - 1)
    body[:ehsize] = header
    return bytes(body)


# NDS32 (little-endian data; the instructions are big-endian halfword streams either way):
# main reads and writes small data through gp, calls helper, which builds an address by hand.
NDS32_TEXT = 0x8000
NDS32_SDATA = 0x10000
NDS32_CODE = [
    (0x8000, "movi a1,0x5", "44 10 00 05"),
    (0x8004, "lwi.gp a0,[+0x10]", "3c 0c 00 04"),
    (0x8008, "swi.gp a1,[+0x14]", "3c 1e 00 05"),
    (0x800c, "jal 0x8020", "49 00 00 0a"),
    (0x8010, "beqz a0,0x8018", "4e 02 00 04"),
    (0x8014, "lhi.gp a2,[+0x18]", "3c 20 00 0c"),
    (0x8018, "ret lp", "4a 00 78 20"),
    (0x801c, "nop", "40 00 00 09"),
    (0x8020, "sethi a4,0x10", "46 40 00 10"),
    (0x8024, "ori a4,a4,0x20", "58 42 00 20"),
    (0x8028, "lwi a5,[a4+0x0]", "04 52 00 00"),
    (0x802c, "lwi.gp a2,[+0x1c]", "3c 2c 00 07"),
    (0x8030, "ret lp", "4a 00 78 20"),
]


def nds32() -> bytes:
    text = b"".join(bytes.fromhex(h) for _, _, h in NDS32_CODE)
    sdata = struct.pack("<8I", *range(0x11, 0x19))
    sections = [
        {"name": ".text", "type": SHT_PROGBITS, "flags": SHF_ALLOC | SHF_EXECINSTR, "addr": NDS32_TEXT, "data": text, "align": 4},
        {"name": ".sdata", "type": SHT_PROGBITS, "flags": SHF_ALLOC | SHF_WRITE, "addr": NDS32_SDATA, "data": sdata, "align": 4},
    ]
    symbols = [
        ("main", 0x8000, 0x20, STB_GLOBAL, STT_FUNC, ".text"),
        ("helper", 0x8020, 0x14, STB_GLOBAL, STT_FUNC, ".text"),
        ("_SDA_BASE_", NDS32_SDATA, 0, STB_GLOBAL, STT_NOTYPE, ".sdata"),
        ("counter", NDS32_SDATA + 0x10, 4, STB_GLOBAL, STT_OBJECT, ".sdata"),
    ]
    return elf32(167, False, 0, NDS32_TEXT, sections, symbols, True)


def pic24(case: str) -> bytes:
    """XC16's .dinit records, one ROM word (four bytes, the last a phantom) per field: the
    destination in data memory, the length, the format (0 zeroes, 1 two bytes a word, 2 three)
    and page; the data words follow; a zero destination ends the table. `case` moves the RAM so
    each case is a file of its own."""
    ram = {"pic24f": 0x0800, "dspic33f": 0x1000}[case]

    def word(v: int) -> bytes:
        return struct.pack("<I", v & 0xFFFFFF)

    dinit = b""
    dinit += word(ram) + word(4) + word(1 | (0 << 7)) + word(0x1234) + word(0x5678)
    dinit += word(ram + 0x10) + word(6) + word(2) + word(0x112233) + word(0x445566)
    dinit += word(ram + 0x20) + word(8) + word(0)
    dinit += word(ram + 0x30) + word(3) + word(1) + word(0x00AB) + word(0x00CD)
    dinit += word(0)
    # code: a RETURN (0x060000), then NOPs
    text = word(0x060000) + word(0x000000) * 3
    data = bytes(b if i % 2 == 0 else 0 for i, b in enumerate(bytes(range(0x40)) * 2))
    sections = [
        {"name": ".text", "type": SHT_PROGBITS, "flags": SHF_ALLOC | SHF_EXECINSTR, "addr": 0x200, "data": text, "align": 2},
        {"name": ".dinit", "type": SHT_PROGBITS, "flags": SHF_ALLOC | SHF_EXECINSTR, "addr": 0x400, "data": dinit, "align": 2},
        {"name": ".data", "type": SHT_PROGBITS, "flags": SHF_ALLOC | SHF_WRITE, "addr": ram, "data": data, "align": 2},
    ]
    symbols = [("_main", 0x200, 4, STB_GLOBAL, STT_FUNC, ".text")]
    return elf32(118, False, 0, 0x200, sections, symbols, False)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("case", choices=["nds32", "pic24f", "dspic33f"])
    ap.add_argument("out")
    args = ap.parse_args()
    out = nds32() if args.case == "nds32" else pic24(args.case)
    pathlib.Path(args.out).write_bytes(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
