"""Writes the linker script i686 ld uses for a program with v1 pseudo-relocations, with a dword
before the list: as ld lays it out the list starts .rdata, and Ghidra's PE loader leaves out COFF
symbols of value 0, so the list's labels would be lost and a v1 list has no other way to be found
(the pseudoreloc family). Usage: v1_script.py LD OUT"""

import subprocess
import sys

ld, out = sys.argv[1], sys.argv[2]
verbose = subprocess.run([ld, "--enable-auto-import", "--enable-runtime-pseudo-reloc-v1", "--verbose"],
                         capture_output=True, text=True, check=True).stdout
script = verbose.split("=" * 50)[1].strip("=\n") + "\n"
anchor = "    __rt_psrelocs_start = .;\n"
if script.count(anchor) != 1:
    raise SystemExit(f"{ld}: no single '{anchor.strip()}' in its default script")
with open(out, "w") as f:
    f.write(script.replace(anchor, "    LONG(0x31767370)\n" + anchor))
