#!/usr/bin/env python3
"""Checks Geryon's Nested Code layout against Ghidra's DecompilerNestedLayout.

Usage:
  nested-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                  [--work DIR] [--max N] [--examples N]

For a sample of corpus programs, tools/oracle/java/OracleNestedLayout.java runs Ghidra's own
layout code on each function: the block graph it gives the decompiler (in its order), the
decompiler's structureGraph, the grid it assigns each block and the labels it gives the edges.
`geryon-cli graph --all --format nested` gives Geryon's. Every function must have the same
structure, the same cells and the same labels, or fail in both. Ghidra runs once per project,
read-only. Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import pathlib
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parents[1] / "java"
# Loops, switches and gotos of every kind; delay slots and packets change the blocks.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O2g/*", "programs/mips-elf/O2g/*",
          "programs/sparcv9-elf/O2g/*", "programs/hexagon-elf/O2g/*", "programs/arm-linux-gnueabihf/O2g/*",
          "programs/i686-w64-mingw32/O2g/*", "programs/x86_64-linux-gnu/O0g/*", "graphs/*",
          "system/aarch64-linux-gnu/*/bash"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", help="glob over corpus ids, instead of the sample")
    ap.add_argument("--heap", default="2G")
    ap.add_argument("--work")
    ap.add_argument("--max", type=int, default=400, help="functions per program at most (every Nth)")
    ap.add_argument("--examples", type=int, default=5)
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    install = ghidra_install(args.ghidra)
    golden_root = sorted((corpus / "golden").glob("ghidra-*"))[-1]
    index = json.loads((golden_root / "index.json").read_text())["binaries"]
    globs = [args.only] if args.only else SAMPLE
    picked = {sha: e for sha, e in index.items() if e.get("status") == "ok"
              and any(fnmatch.fnmatch(e["ids"][0], g) for g in globs) and not e["ids"][0].startswith("bench/")}
    by_project: dict[str, dict] = {}
    for sha, e in picked.items():
        by_project.setdefault(e["project"], {})[sha] = e
    work = work_root(args.work, "nested-check")
    print(f"{len(picked)} programs in {len(by_project)} projects")

    for done, (project, entries) in enumerate(sorted(by_project.items()), 1):
        path = corpus / project
        name = path.stem
        missing = [sha for sha in entries if not (work / f"{sha}.nested.jsonl").is_file()]
        if not missing:
            continue
        listing = work / f"{name}.list"
        listing.write_text("".join(sha + "\n" for sha in missing))
        cmd = [str(install / "support" / "analyzeHeadless"), str(path.parent), name, "-process", "-recursive", "-readOnly",
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleNestedLayout.java", f"out={work}",
               f"list={listing}", f"max={args.max}", "-log", str(work / f"{name}.log"), "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    functions = differ = programs = failed_both = 0
    by_field: dict[str, int] = {}
    examples = []
    for sha, e in sorted(picked.items(), key=lambda t: t[1]["ids"][0]):
        golden = work / f"{sha}.nested.jsonl"
        if not golden.is_file():
            print(f"  no oracle results for {e['ids'][0]}")
            differ += 1
            continue
        mine = work / f"{sha}.geryon.nested.jsonl"
        project = corpus / e["project"]
        for program in ("/" + project.stem + e["program"], e["program"]):
            proc = subprocess.run([str(cli), "graph", str(project), program, "--all", "--format", "nested", "-o", str(mine)],
                                  capture_output=True, text=True)
            if proc.returncode == 0 or "not found" not in proc.stderr:
                break
        if proc.returncode != 0:
            print(f"  geryon-cli graph failed on {e['ids'][0]}: {proc.stderr.strip()[-300:]}")
            differ += 1
            continue
        programs += 1
        ours = {}
        with mine.open() as m:
            for line in m:
                rec = json.loads(line)
                ours[rec["f"]] = rec
        with golden.open() as g:
            for line in g:
                theirs = json.loads(line)
                functions += 1
                o = ours.get(theirs["f"])
                if o is None:
                    wrong = ["missing"]
                elif "error" in theirs or "error" in o:
                    if "error" in theirs and "error" in o:
                        failed_both += 1
                        continue
                    wrong = ["error"]
                else:
                    wrong = [k for k in ("tree", "cells", "labels") if theirs[k] != o[k]]
                if not wrong:
                    continue
                differ += 1
                for k in wrong:
                    by_field[k] = by_field.get(k, 0) + 1
                if len(examples) < args.examples:
                    k = wrong[0]
                    if k in ("missing", "error"):
                        detail = f"ghidra {theirs.get('error', 'ok')!r}, geryon {o.get('error', 'ok') if o else 'nothing'!r}"
                    elif k == "tree":
                        first = next((i for i, (x, y) in enumerate(zip(theirs[k], o[k])) if x != y), min(len(theirs[k]), len(o[k])))
                        detail = f"at {first}: ghidra …{theirs[k][max(0, first - 40):first + 40]}… geryon …{o[k][max(0, first - 40):first + 40]}…"
                    elif k == "cells":
                        first = next((i for i, (x, y) in enumerate(zip(theirs[k], o[k])) if x != y), 0)
                        detail = f"block {first}: ghidra {theirs[k][first] if first < len(theirs[k]) else '-'}, geryon {o[k][first] if first < len(o[k]) else '-'}"
                    else:
                        only_g = {x: v for x, v in theirs[k].items() if o[k].get(x) != v}
                        only_o = {x: v for x, v in o[k].items() if theirs[k].get(x) != v}
                        detail = f"ghidra {dict(list(only_g.items())[:3])}, geryon {dict(list(only_o.items())[:3])}"
                    examples.append(f"{e['ids'][0]} {theirs['f']} {k}: {detail}")
        mine.unlink()
    print(f"\n{programs} programs ran, {functions} functions, {differ} differ ({failed_both} without a structure in both)")
    for field, count in sorted(by_field.items()):
        print(f"  {field:8} {count}")
    for ex in examples:
        print(f"  {ex}")
    return 0 if functions and not differ else 1


if __name__ == "__main__":
    sys.exit(main())
