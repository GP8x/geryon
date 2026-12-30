#!/usr/bin/env python3
"""A program whose DWARF is in an external debug file, for the `extdebug` family: built
from the corpus sources with -O2 -g and a fixed build-id, then split as distributions split it.

    make-extdebug.py CASE OUT DEBUG --cc CC --tools PREFIX --build-id HEX [--cxx] SRC...

OUT is the program; DEBUG where its debug file goes (a debug-link or build-id tree, which the
oracle points both Ghidra and Geryon at). PREFIX names the target's binutils ("x86_64-linux-gnu-",
or "" for the host's). CASE is one of
  debuglink   stripped, with a .gnu_debuglink to the debug file (no build-id)
  badcrc      the same, but the debug file is changed after the link took its CRC
  buildid     stripped, no debug link; the debug file is found by its build-id
  shortid     the same with an 8-byte build-id, which Ghidra doesn't look up (fewer than 20)
  both        a build-id and a debug link; the build-id is looked up first
  kept        the DWARF left in, with a debug link too: the program's own sections win
  debugdata   stripped with a .gnu_debugdata (an xz-compressed ELF of the function symbols,
              MiniDebugInfo); DEBUG is the full debug file, beside the rest, unlinked
Nothing is downloaded.
"""

import argparse
import pathlib
import subprocess
import sys
import tempfile


def run(cmd: list[str]) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case", choices=["debuglink", "badcrc", "buildid", "shortid", "both", "kept", "debugdata"])
    ap.add_argument("out")
    ap.add_argument("debug")
    ap.add_argument("--cc", required=True)
    ap.add_argument("--tools", default="")
    ap.add_argument("--build-id", required=True, help="40 hex digits")
    ap.add_argument("--flag", action="append", default=[], help="a compiler flag (repeatable)")
    ap.add_argument("sources", nargs="+")
    a = ap.parse_args()
    objcopy, nm = a.tools + "objcopy", a.tools + "nm"
    out, debug = pathlib.Path(a.out), pathlib.Path(a.debug)
    out.parent.mkdir(parents=True, exist_ok=True)
    debug.parent.mkdir(parents=True, exist_ok=True)
    build_id = {"debuglink": None, "badcrc": None, "shortid": a.build_id[:16]}.get(a.case, a.build_id)
    with tempfile.TemporaryDirectory() as tmp:
        full = pathlib.Path(tmp) / "full"
        link_id = f"-Wl,--build-id=0x{build_id}" if build_id else "-Wl,--build-id=none"
        run([a.cc, "-O2", "-g", *a.flag, link_id, *a.sources, "-o", str(full)])
        run([objcopy, "--only-keep-debug", str(full), str(debug)])
        if a.case in ("debuglink", "badcrc", "both"):
            run([objcopy, "--strip-all", f"--add-gnu-debuglink={debug}", str(full), str(out)])
        elif a.case == "kept":
            run([objcopy, f"--add-gnu-debuglink={debug}", str(full), str(out)])
        elif a.case in ("buildid", "shortid"):
            run([objcopy, "--strip-all", str(full), str(out)])
        else:
            # MiniDebugInfo, as Fedora's find-debuginfo makes it: the function symbols the
            # dynamic table doesn't have, in an ELF with nothing else, xz-compressed.
            dynamic = set(run([nm, "-D", "--format=posix", "--defined-only", str(full)]).split("\n"))
            dyn_names = {line.split()[0] for line in dynamic if line.strip()}
            keep = sorted({line.split()[0] for line in run([nm, "--format=posix", "--defined-only", str(full)]).splitlines()
                           if len(line.split()) > 1 and line.split()[1] in ("T", "t", "D") and line.split()[0] not in dyn_names})
            (pathlib.Path(tmp) / "keep").write_text("\n".join(keep) + "\n")
            mini = pathlib.Path(tmp) / "mini"
            run([objcopy, "-S", "--remove-section", ".gdb_index", "--remove-section", ".comment",
                 f"--keep-symbols={pathlib.Path(tmp) / 'keep'}", str(debug), str(mini)])
            run(["xz", "--format=xz", "--check=crc64", "-e", str(mini)])
            stripped = pathlib.Path(tmp) / "stripped"
            run([objcopy, "--strip-all", str(full), str(stripped)])
            run([objcopy, "--add-section", f".gnu_debugdata={mini}.xz", str(stripped), str(out)])
        if a.case == "badcrc":
            # The link holds the CRC of the file as it was; a section added after makes it another.
            note = pathlib.Path(tmp) / "note"
            note.write_bytes(b"changed after linking\0")
            run([objcopy, "--add-section", f".corpus_note={note}", str(debug)])
    return 0


if __name__ == "__main__":
    sys.exit(main())
