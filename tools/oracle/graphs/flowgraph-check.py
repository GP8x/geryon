#!/usr/bin/env python3
"""Checks Geryon's function flow graphs against Ghidra's Function Graph's.

Usage:
  flowgraph-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                     [--work DIR] [--max N] [--examples N]

For a sample of corpus programs, tools/oracle/java/OracleFlowGraph.java builds each function's
graph as FunctionGraphFactory does (BasicBlockModel's blocks over the body in order, each block's
flow type, entry and exit marks, and the edges to blocks in the function with their flow types),
and `geryon-cli graph --all --format blocks` gives Geryon's. Every function Ghidra lists must be
equal in all of them. Ghidra runs once per project, read-only. Run with `python3 -I`; only the
standard library is used.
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
# Every kind of flow: delay slots (MIPS, SPARC, SH4, HPPA), packets (Hexagon), Thumb, switches,
# PE and Mach-O, and the graph benchmark's big functions.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O2g/*", "programs/mips-elf/O2g/*",
          "programs/sparcv9-elf/O2g/*", "programs/sh4-linux-gnu/O2g/*", "programs/hppa-linux-gnu/O2g/*",
          "programs/hexagon-elf/O2g/*", "programs/arm-linux-gnueabihf/O2g/*", "programs/powerpc-elf/O2g/*",
          "programs/i686-w64-mingw32/O2g/*", "programs/riscv64-linux-gnu/O2g/*", "programs/x86_64-linux-gnu/O0g/*",
          "graphs/*", "system/aarch64-linux-gnu/*/bash", "macho/*"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", help="glob over corpus ids, instead of the sample")
    ap.add_argument("--heap", default="2G")
    ap.add_argument("--work")
    ap.add_argument("--max", type=int, default=2000, help="functions per program at most (every Nth)")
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
    work = work_root(args.work, "flowgraph-check")
    print(f"{len(picked)} programs in {len(by_project)} projects")

    for done, (project, entries) in enumerate(sorted(by_project.items()), 1):
        path = corpus / project
        name = path.stem
        missing = [sha for sha in entries if not (work / f"{sha}.jsonl").is_file()]
        if not missing:
            continue
        listing = work / f"{name}.list"
        listing.write_text("".join(sha + "\n" for sha in missing))
        cmd = [str(install / "support" / "analyzeHeadless"), str(path.parent), name, "-process", "-recursive", "-readOnly",
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleFlowGraph.java", f"out={work}",
               f"list={listing}", f"max={args.max}", "-log", str(work / f"{name}.log"), "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    functions = differ = programs = blocks = edges = 0
    by_field: dict[str, int] = {}
    examples = []
    for sha, e in sorted(picked.items(), key=lambda t: t[1]["ids"][0]):
        golden = work / f"{sha}.jsonl"
        if not golden.is_file():
            print(f"  no oracle results for {e['ids'][0]}")
            differ += 1
            continue
        mine = work / f"{sha}.geryon.jsonl"
        project = corpus / e["project"]
        for program in ("/" + project.stem + e["program"], e["program"]):
            proc = subprocess.run([str(cli), "graph", str(project), program, "--all", "--format", "blocks", "-o", str(mine)],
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
                blocks += len(theirs["blocks"])
                edges += len(theirs["edges"])
                o = ours.get(theirs["f"])
                if o is None:
                    by_field["missing"] = by_field.get("missing", 0) + 1
                    differ += 1
                    if len(examples) < args.examples:
                        examples.append(f"{e['ids'][0]} {theirs['f']}: no graph from Geryon")
                    continue
                wrong = [k for k in ("blocks", "flows", "entries", "exits", "edges") if theirs[k] != o[k]]
                if not wrong:
                    continue
                differ += 1
                for k in wrong:
                    by_field[k] = by_field.get(k, 0) + 1
                if len(examples) < args.examples:
                    k = wrong[0]
                    if k == "edges":
                        detail = f"ghidra only {sorted(set(theirs[k]) - set(o[k]))[:4]}, geryon only {sorted(set(o[k]) - set(theirs[k]))[:4]}"
                    else:
                        first = next((i for i, (a, b) in enumerate(zip(theirs[k], o[k])) if a != b), min(len(theirs[k]), len(o[k])))
                        detail = (f"#{first}: ghidra {theirs[k][first] if first < len(theirs[k]) else '-'}, "
                                  f"geryon {o[k][first] if first < len(o[k]) else '-'} ({len(theirs[k])} vs {len(o[k])})")
                    examples.append(f"{e['ids'][0]} {theirs['f']} {k}: {detail}")
        mine.unlink()
    print(f"\n{programs} programs ran, {functions} functions ({blocks} blocks, {edges} edges), {differ} differ")
    for field, count in sorted(by_field.items()):
        print(f"  {field:8} {count}")
    for ex in examples:
        print(f"  {ex}")
    return 0 if functions and not differ else 1


if __name__ == "__main__":
    sys.exit(main())
