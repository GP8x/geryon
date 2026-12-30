#!/usr/bin/env python3
"""Module Definition (.def) and Program Mapfile (.map) files for the Add To Program family,
each for a case of DefLoader/DefExportLine or MapLoader.

    make-addto.py def CASE OUT
    make-addto.py map CASE OUT --base HEX [--bits 32|64]

DEF ordinals are tests/corpus/src/addto/lib.def's: 1 to 3 and 5 labelled, 4 NONAME, 99 nothing's.
MAP addresses are offsets from the base given, the app's image base. The cases are listed in
DEF_CASES and MAP_CASES; nothing is downloaded.
"""

import argparse
import pathlib
import sys

DEF_CASES = {
    # Every form an export line takes, around comments, blank and LIBRARY lines.
    "full": ("; a comment\nLIBRARY addto.dll\n\nEXPORTS the rest of this line is ignored\n  def_one @1\n  def_two @ 2\n"
             "\tdef_three\t@3\tNONAME\n  def_four=lib_add @4 PRIVATE\n  def_five=KERNEL32.#7 @5 DATA\n  def_none @99\n"
             "  def_unnumbered\n  LIBRARY_skipped @1\n; another\n", "\n"),
    "crlf": ("LIBRARY addto.dll\nEXPORTS\n  crlf_one @1\n  crlf_two @2\n", "\r\n"),
    "cr": ("EXPORTS\n  cr_one @1\n  cr_two @2\n", "\r"),
    # An ordinal in another script's digits, which Integer.parseInt takes, and a sign.
    "digits": ("EXPORTS\n  arabic_three @٣\n  fullwidth_two @２\n  plus_one @+1\n", "\n"),
    # The same ordinal twice, and a name the export already has.
    "twice": ("EXPORTS\n  twice_a @1\n  twice_b @1\n  lib_add @1\n", "\n"),
    # Names createLabel refuses: too long, and empty after the '=' split.
    "badname": ("EXPORTS\n  " + "n" * 2100 + " @1\n  =lib_add @2\n  good_three @3\n", "\n"),
    # Files the loader isn't offered: each throws in parseExports.
    "type": ("EXPORTS\n  alias = lib_add\n", "\n"),
    "number": ("EXPORTS\n  bad @x1\n", "\n"),
    "overflow": ("EXPORTS\n  big @2147483648\n", "\n"),
    "blank": ("EXPORTS\n  ok_one @1\n   \t \n", "\n"),
    "noexports": ("LIBRARY addto.dll\n  lib_add @1\n", "\n"),
    "twoat": ("EXPORTS\n  two @1 @2\n", "\n"),
    # A last "@" with nothing after it: no ordinal, nothing done.
    "trailing": ("EXPORTS\n  last @\n", "\n"),
}


def map_cases(base: int, bits: int) -> dict:
    """The MAP cases at the app's addresses: .text at base+0x1000, .data at base+0x3000."""
    w = 16 if bits == 64 else 8
    a = lambda off: f"{base + off:0{w}x}"  # noqa: E731
    cases = {
        # Comments, blank lines before a section's first symbol (which don't end it), short lines and
        # bad addresses (logged), a name already there, a duplicate, an address in no block, a line
        # with more columns, and Static symbols after.
        "edge": ("; a comment\n  Address         Publics by Value              Rva+Base               Lib:Object\n\n; inside\n"
                 f" 0001:00000000       edge_add                   {a(0x1000)}     m.obj\n short line\n"
                 f" 0001:00000040       edge_bad                   zz{a(0x1040)}        m.obj\n"
                 f" 0001:00000000       add                        {a(0x1000)}     m.obj\n"
                 f" 0001:00000040       edge_twice                 {a(0x1040)}     m.obj\n"
                 f" 0001:00000040       edge_twice                 {a(0x1040)}     m.obj\n"
                 f" 0001:00000040       edge_offmem                {a(0x100000)}     m.obj\n"
                 f" 0001:00000040       edge_space   \t\x0b     {a(0x1040)}   rest of the line  here\n\n"
                 " entry point at         0001:00000040\n\n Static symbols\n\n"
                 f" 0001:00000020       edge_static                {a(0x1020)}     m.obj\n", "\n"),
        "crlf": (f"  Address  Publics by Value  Rva+Base\n\n 0001:0 crlf_add {a(0x1000)} m.obj\n", "\r\n"),
        # A section where nothing parses swallows the lines after it, as Java's does.
        "swallow": ("  Address  Publics by Value\nnot a symbol\n entry point at 0001:00000040\n\n Static symbols\n"
                    f" 0001:00000020       swallowed_static           {a(0x1020)}     m.obj\n", "\n"),
        "long": (f"Publics by Value\n 0001:0 {'n' * 2100} {a(0x1000)} m.obj\n 0001:0 after_long {a(0x1040)} m.obj\n", "\n"),
        # Not offered: nothing in a section, and no section.
        "empty": (" Publics by Value\n\n entry point at 0001:00000040\n", "\n"),
        "nosection": (f" 0001:00000000       add                        {a(0x1000)}     m.obj\n", "\n"),
    }
    if bits == 32:
        # A negative address (an accidental sign extension, recovered), and alone in its file one
        # past the space, whose AddressOutOfBoundsException ends the load.
        cases["neg"] = (f"Publics by Value\n 0001:0 neg_top -1 m.obj\n 0001:0 neg_add {a(0x1000)} m.obj\n", "\n")
        cases["over"] = (f"Publics by Value\n 0001:0 over_ok {a(0x1000)} m.obj\n 0001:0 over_far 1{a(0x1000)} m.obj\n", "\n")
    return cases


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("kind", choices=["def", "map"])
    ap.add_argument("case")
    ap.add_argument("out")
    ap.add_argument("--base", type=lambda s: int(s, 16), default=0)
    ap.add_argument("--bits", type=int, default=64)
    args = ap.parse_args()
    cases = DEF_CASES if args.kind == "def" else map_cases(args.base, args.bits)
    if args.case not in cases:
        ap.error(f"no {args.kind} case {args.case}: {', '.join(sorted(cases))}")
    text, newline = cases[args.case]
    pathlib.Path(args.out).write_bytes(text.replace("\n", newline).encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
