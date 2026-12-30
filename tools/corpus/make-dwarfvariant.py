#!/usr/bin/env python3
"""A program built with one DWARF variant, for the `dwarf-variants` family.

    make-dwarfvariant.py VARIANT OUT --cc CC --tools PREFIX [--flag F ...] SRC...

CC is the target's compiler (for `names`, clang with --target in the flags); PREFIX its binutils'
("x86_64-linux-gnu-", "" for the host's). VARIANT is one of
  dwarf2 dwarf3 dwarf4   -gdwarf-N
  dwarf64                DWARF 5 in the 64-bit format
  macros5 macros4        -g3: .debug_macro, and DWARF 4 strict's .debug_macinfo
  types4 types5          type units (-fdebug-types-section): .debug_types, and DW_UT_type units
  split                  -gsplit-dwarf, the .dwo files packed by llvm-dwp into OUT.dwp
  zlib zstd              compressed sections (SHF_COMPRESSED)
  zdebug                 GNU-style .zdebug_* sections (objcopy --compress-debug-sections=zlib-gnu)
  names                  clang's .debug_names (-gpubnames)
Each source is compiled on its own in a scratch directory, then linked. Nothing is downloaded.
"""

import argparse
import pathlib
import subprocess
import sys
import tempfile

FLAGS = {
    "dwarf2": ["-gdwarf-2"],
    "dwarf3": ["-gdwarf-3"],
    "dwarf4": ["-gdwarf-4"],
    "dwarf64": ["-gdwarf-5", "-gdwarf64"],
    "macros5": ["-g3"],
    "macros4": ["-g3", "-gdwarf-4", "-gstrict-dwarf"],
    "types4": ["-gdwarf-4", "-fdebug-types-section"],
    "types5": ["-gdwarf-5", "-fdebug-types-section"],
    "split": ["-gsplit-dwarf"],
    "zlib": ["-gz=zlib"],
    "zstd": ["-gz=zstd"],
    "zdebug": [],
    "names": ["-gdwarf-5", "-gpubnames"],
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("variant", choices=sorted(FLAGS))
    ap.add_argument("out")
    ap.add_argument("--cc", required=True)
    ap.add_argument("--tools", default="")
    ap.add_argument("--flag", action="append", default=[], help="a compiler flag (repeatable)")
    ap.add_argument("sources", nargs="+")
    a = ap.parse_args()
    out = pathlib.Path(a.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    flags = ["-O2", "-g", *FLAGS[a.variant], *a.flag]
    with tempfile.TemporaryDirectory() as tmp:
        flags.append(f"-ffile-prefix-map={tmp}=.")  # the scratch directory is no part of the program
        objects = []
        for i, src in enumerate(a.sources):
            obj = pathlib.Path(tmp) / f"part{i}.o"
            # Compiled in the scratch directory, so a split unit's .dwo is beside its object.
            subprocess.run([a.cc, *flags, "-c", str(pathlib.Path(src).resolve()), "-o", obj.name], check=True, cwd=tmp)
            objects.append(obj.name)
        linked = pathlib.Path(tmp) / "linked"
        subprocess.run([a.cc, *flags, *objects, "-o", linked.name], check=True, cwd=tmp)
        if a.variant == "split":
            subprocess.run(["llvm-dwp", "-e", linked.name, "-o", str(out) + ".dwp"], check=True, cwd=tmp, timeout=300)
        if a.variant == "zdebug":
            subprocess.run([a.tools + "objcopy", "--compress-debug-sections=zlib-gnu", str(linked), str(out)], check=True)
        else:
            out.write_bytes(linked.read_bytes())
            out.chmod(0o755)
    return 0


if __name__ == "__main__":
    sys.exit(main())
