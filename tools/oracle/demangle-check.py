#!/usr/bin/env python3
"""Ghidra's demanglers against Geryon's over a list of names: what each one parses to.

Names come from files, one to a line, and from the dynamic symbols of shared libraries,
which hold far harder C++ than the corpus does:

    tools/oracle/demangle-check.py --names names.txt --library /usr/lib/x/libstdc++.so.6

With --microsoft BITS it's the Microsoft demangler: --fid adds the names of every function in
Ghidra's Function ID databases, --mutate N that many damaged copies of the names, and
--as-function reads plain C names as functions'.

With --rust FORMAT (AUTO, LEGACY or V0) it's Demangler Rust's: the legacy and v0 demanglers' own
text and what RustDemangler.demangle makes of each name, with --rust-all for names that aren't
known patterns too.
"""

import argparse
import json
import os
import pathlib
import random
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parent / "java"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--names", action="append", default=[], help="a file of names, one to a line")
    ap.add_argument("--library", action="append", default=[], help="a shared library, whose dynamic symbols are the names")
    ap.add_argument("--cli")
    ap.add_argument("--corpus")
    ap.add_argument("--ghidra")
    ap.add_argument("--work")
    ap.add_argument("--heap", default="2G")
    ap.add_argument("--examples", type=int, default=5)
    ap.add_argument("--microsoft", type=int, default=0, metavar="BITS")
    ap.add_argument("--as-function", action="store_true")
    ap.add_argument("--fid", action="store_true")
    ap.add_argument("--rust", metavar="FORMAT")
    ap.add_argument("--rust-all", action="store_true")
    ap.add_argument("--mutate", type=int, default=0)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    corpus = corpus_dir(args.corpus)
    install = ghidra_install(args.ghidra)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    work = work_root(args.work, "demangle-check")

    names: set[str] = set()
    for path in args.names:
        names.update(line for line in pathlib.Path(path).read_text(errors="replace").splitlines() if line)
    for library in args.library:
        output = subprocess.run(["nm", "-D", "--defined-only", library], capture_output=True, text=True, check=True).stdout
        names.update(line.split()[-1].split("@")[0] for line in output.splitlines() if line.strip())
    project = sorted((corpus / "projects").glob("*/programs-x86_64-linux-gnu-96217183.gpr"))[0]
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)
    if args.fid:
        fid = work / "fid.txt"
        if not fid.exists():
            subprocess.run([str(install / "support" / "analyzeHeadless"), str(project.parent), f"{project.stem}/{project.stem}/O2g",
                            "-process", "hello", "-readOnly", "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript",
                            "OracleFidNames.java", f"out={fid}", "-log", str(work / "fid.log"), "-scriptlog", str(work / "fid.script.log")],
                           stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, env=env, check=True)
        names.update(line for line in fid.read_text(errors="replace").splitlines() if line)
    if args.mutate:
        rng = random.Random(args.seed)
        base = sorted(n for n in names if n.startswith("?"))
        for _ in range(args.mutate):
            name = list(rng.choice(base))
            for _ in range(rng.choice((1, 1, 1, 2, 3))):
                at = rng.randrange(len(name))
                kind = rng.randrange(3)
                c = rng.choice("?@$_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
                if kind == 0:
                    name[at] = c
                elif kind == 1:
                    name.insert(at, c)
                elif len(name) > 1:
                    del name[at]
            names.add("".join(name))
    ordered = sorted(names)
    listing = work / "names.txt"
    listing.write_text("".join(n + "\n" for n in ordered))
    print(f"{len(ordered)} names", flush=True)

    golden = work / "ghidra.jsonl"
    microsoft = [f"microsoft={args.microsoft}", f"function={str(args.as_function).lower()}"] if args.microsoft else []
    if args.rust:
        microsoft = [f"rust={args.rust}"] + (["rustall=true"] if args.rust_all else [])
    code = subprocess.run([str(install / "support" / "analyzeHeadless"), str(project.parent), f"{project.stem}/{project.stem}/O2g", "-process", "hello",
                           "-readOnly", "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleDemangle.java",
                           f"names={listing}", f"out={golden}", *microsoft, "-log", str(work / "ghidra.log"), "-scriptlog", str(work / "script.log")],
                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, env=env).returncode
    if code != 0:
        print(f"ghidra exited {code}")
        return 1
    flags = ["--microsoft", str(args.microsoft)] + (["--as-function"] if args.as_function else []) if args.microsoft else []
    if args.rust:
        flags = ["--rust", args.rust] + (["--rust-all"] if args.rust_all else [])
    mine = subprocess.run([str(cli), "demangle", "--json", "--file", str(listing), *flags], capture_output=True, text=True, errors="replace")
    if mine.returncode != 0:
        print(mine.stderr[-300:])
        return 1
    # Lines end at '\n' only: a demangled name can hold U+0085 or U+2028, which neither side escapes.
    theirs = [json.loads(line) for line in golden.read_text(errors="replace").split("\n") if line]
    ours = [json.loads(line) for line in mine.stdout.split("\n") if line]
    if len(theirs) != len(ours):
        print(f"{len(theirs)} answers from Ghidra, {len(ours)} from Geryon")
        return 1
    fields: dict[str, int] = {}
    shown = 0
    bad = 0
    demangled = sum(1 for t in theirs if "k" in t)
    if args.rust:
        for key in ("legacy", "v0", "e", "legacy_x", "v0_x"):
            print(f"  Ghidra's {key}: {sum(1 for t in theirs if t.get(key) is not None)}")
    for t, o in zip(theirs, ours):
        if t == o:
            continue
        bad += 1
        for key in sorted(set(t) | set(o)):
            if t.get(key) != o.get(key):
                fields[key] = fields.get(key, 0) + 1
                if shown < args.examples:
                    shown += 1
                    print(f"  {t['m'][:200]}\n    {key}: ghidra {str(t.get(key))[:300]}\n    {key}: geryon {str(o.get(key))[:300]}")
    print(f"{len(ours) - bad}/{len(ours)} equal ({demangled} demangled by Ghidra)")
    for key, count in sorted(fields.items(), key=lambda kv: -kv[1]):
        print(f"  {key}: {count}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
