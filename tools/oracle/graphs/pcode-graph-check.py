#!/usr/bin/env python3
"""Checks Geryon's p-code graphs against Ghidra's.

Usage:
  pcode-graph-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                       [--work DIR] [--selected N] [--stages N] [--max N] [--cli-memory SIZE]
                       [--examples N] [--jobs N]

For a sample of corpus programs, tools/oracle/java/OraclePcodeGraphs.java builds the decompiler's
p-code graphs with Ghidra's own task code, for every function: Graph Control Flow
(PCodeCfgGraphTask) with its focus, Graph Data Flow (PCodeDfgGraphTask), the scripts' Combined
(PCodeCombinedGraphTask) and Selected (SelectedPCodeDfgGraphTask) at a few of each function's
addresses, and for a few functions the control flow graph under each other simplification style;
each function decompiled as GraphASTScript does. `geryon-cli pcode-graph --cases --ghidra-options`
builds Geryon's for the same cases, as Ghidra's are (no additions). Each graph's title, type,
vertices and edges (ids, ends and attributes, all in order) and focus must be equal, but for
Combined's Between Blocks edges, which Ghidra makes walking a HashMap of blocks keyed by identity
(their order and numbers differ from run to run there): those are compared as a set. Where Ghidra's
decompile fails, Geryon's must too.

Two more checks, of what Ghidra hasn't: the control flow graph's true and false edges
against each CBRANCH's destination, its instruction's flows and fall-through, as Ghidra's listing
has them; and where a stage graph's focus goes, stepping from the style before it, op by op.
Ghidra runs once per project, read-only. Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
import fnmatch
import json
import os
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parents[1] / "java"
# Across architectures: x86 both widths (and joins on i686), delay slots (MIPS, SPARC, SH4,
# HPPA), packets (Hexagon), Thumb, 8- and 16-bit ones (joins everywhere), PE, -O0.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O2g/*", "programs/mips-elf/O2g/*",
          "programs/sparcv9-elf/O2g/*", "programs/sh4-linux-gnu/O2g/*", "programs/hppa-linux-gnu/O2g/*",
          "programs/hexagon-elf/O2g/*", "programs/arm-linux-gnueabihf/O2g/*", "programs/powerpc-elf/O2g/*",
          "programs/i686-w64-mingw32/O2g/*", "programs/i686-linux-gnu/O2g/*", "programs/riscv64-linux-gnu/O2g/*",
          "programs/avr-elf/O2g/*", "programs/msp430-elf/O2g/*", "programs/x86_64-linux-gnu/O0g/*"]
COMPARED = ("title", "type", "vertices", "edges", "focus")


def first_difference(a: list, b: list) -> str:
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return f"#{i}: ghidra {str(a[i])[:300] if i < len(a) else '-'}, geryon {str(b[i])[:300] if i < len(b) else '-'} ({len(a)} vs {len(b)})"


def between_as_set(rec: dict, graph: str) -> None:
    """Combined's Between Blocks edges, in no order and without their numbers."""
    if graph != "combined" or "edges" not in rec:
        return
    kept, between = [], []
    for e in rec["edges"]:
        if any(kv[0] == "EdgeType" and kv[1] == "Between Blocks" for kv in e[3]):
            between.append(e)
        else:
            kept.append(e)
    rec["edges"] = kept
    rec["between"] = sorted(json.dumps([e[1], e[2], e[3]]) for e in between)
    rec["between_ids"] = sorted(e[0] for e in between)


def describe_case(rec: dict) -> str:
    where = f" at {rec['at']}" if "at" in rec else f" from {rec.get('location')}" if rec.get("graph") == "cfg" else ""
    return f"#{rec['case']} {rec['graph']} {rec.get('name')} ({rec.get('function')}) {rec.get('style')}{where}"


def run_cli(cli: pathlib.Path, memory: str, project: pathlib.Path, program: str, args: list[str]) -> subprocess.CompletedProcess:
    prefix = []
    if memory and shutil.which("systemd-run"):
        prefix = ["systemd-run", "--user", "--scope", "-q", "-p", f"MemoryMax={memory}", "-p", "MemorySwapMax=0"]
    for name in ("/" + project.stem + program, program):
        proc = subprocess.run([*prefix, str(cli), "pcode-graph", str(project), name, *args], capture_output=True, text=True)
        if proc.returncode == 0 or "not found" not in proc.stderr:
            break
    return proc


class Branches:
    """Geryon's true and false edges against what Ghidra's listing says of each CBRANCH."""

    def __init__(self) -> None:
        self.c = collections.Counter()
        self.examples: list[str] = []

    def check(self, what: str, theirs: dict, ours: dict) -> None:
        labels: dict[str, list] = collections.defaultdict(list)
        for source, target, label in ours.get("branch_edges", []):
            labels[source].append((target, label))
        for index, dest, outs, flows, fall in theirs.get("cbranches", []):
            block = str(index)
            self.c["cbranch blocks"] += 1
            got = labels.get(block, [])
            if len(outs) != 2:
                self.c["not two out-edges"] += 1
                continue
            if not got:
                self.c["unlabeled"] += 1
                starts = [o[1] for o in outs]
                if dest is not None and dest.startswith("const:"):
                    self.c["unlabeled: a relative destination, within the instruction"] += 1
                elif starts.count(dest) == 2 and outs[0][0] != outs[1][0]:
                    self.c["unlabeled: both start at the destination"] += 1
                elif dest not in starts:
                    self.c["unlabeled: neither starts at the destination"] += 1
                elif len(self.examples) < 5:
                    self.examples.append(f"{what} block {block}: unlabeled, destination {dest}, successors {outs}")
                continue
            self.c["labeled"] += 1
            start_of = {o[0]: o[1] for o in outs}
            holds = {o[0]: o[2] for o in outs if len(o) > 2}
            true = [t for t, l in got if "true" in l.split("/")]
            false = [t for t, l in got if "false" in l.split("/")]
            if len(true) == 1 and start_of.get(true[0]) == dest:
                self.c["true edge to the block starting at the destination"] += 1
            elif len(true) == 1 and holds.get(true[0]):
                self.c["true edge to the block holding it (none starts there)"] += 1
            elif len(self.examples) < 5:
                self.examples.append(f"{what} block {block}: true {true}, destination {dest}, successors {outs}")
            if dest in flows:
                self.c["destination among the instruction's flows"] += 1
            if len(false) == 1 and fall is not None and start_of.get(false[0]) == fall:
                self.c["false edge to the fall-through"] += 1
            if outs[0][0] == outs[1][0]:
                self.c["both to one block"] += 1
            if not (len(true) == 1 and len(false) == 1) and outs[0][0] != outs[1][0]:
                self.c["not one true and one false edge"] += 1

    def report(self) -> None:
        if not self.c:
            return
        print("  true/false edges, against Ghidra's CBRANCH blocks:")
        for k, v in self.c.items():
            print(f"    {k:52} {v}")
        for ex in self.examples:
            print(f"    {ex}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", action="append", help="globs over corpus ids, instead of the sample")
    ap.add_argument("--heap", default="3G")
    ap.add_argument("--work")
    ap.add_argument("--selected", type=int, default=2, help="addresses per function for Selected")
    ap.add_argument("--stages", type=int, default=3, help="functions per program graphed under every style")
    ap.add_argument("--max", type=int, default=0, help="functions per program at most (spread); 0: all")
    ap.add_argument("--cli-memory", default="4G", help="geryon-cli's memory cap (systemd-run); empty for none")
    ap.add_argument("--jobs", type=int, default=2, help="geryon-cli's decompiler processes")
    ap.add_argument("--examples", type=int, default=12)
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    install = ghidra_install(args.ghidra)
    golden_root = sorted((corpus / "golden").glob("ghidra-*"))[-1]
    index = json.loads((golden_root / "index.json").read_text())["binaries"]
    globs = args.only or SAMPLE
    picked = {sha: e for sha, e in index.items() if e.get("status") == "ok"
              and any(fnmatch.fnmatch(e["ids"][0], g) for g in globs) and not e["ids"][0].startswith("bench/")}
    by_project: dict[str, dict] = {}
    for sha, e in picked.items():
        by_project.setdefault(e["project"], {})[sha] = e
    work = work_root(args.work, "pcode-graph-check")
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
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OraclePcodeGraphs.java", f"out={work}",
               f"list={listing}", f"selected={args.selected}", f"stages={args.stages}", f"max={args.max}",
               "-log", str(work / f"{name}.log"), "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap,
                                           JAVA_TOOL_OPTIONS="-XX:-OmitStackTraceInFastThrow")).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    programs = cases = differ = vertices = edges = both_failed = 0
    by_kind: dict[str, list[int]] = {}
    by_field: collections.Counter = collections.Counter()
    ghidra_quirks: collections.Counter = collections.Counter()
    stages: dict[str, collections.Counter] = {}
    branches = Branches()
    examples = []

    def note(text: str) -> None:
        if len(examples) < args.examples:
            examples.append(text)

    for sha, e in sorted(picked.items(), key=lambda t: t[1]["ids"][0]):
        ident = e["ids"][0]
        golden = work / f"{sha}.jsonl"
        if not golden.is_file():
            print(f"  no oracle results for {ident}")
            differ += 1
            continue
        mine = work / f"{sha}.geryon.jsonl"
        proc = run_cli(cli, args.cli_memory, corpus / e["project"], e["program"],
                       ["--cases", str(golden), "--ghidra-options", "--jobs", str(args.jobs), "-o", str(mine)])
        if proc.returncode != 0:
            print(f"  geryon-cli pcode-graph failed on {ident}: {proc.stderr.strip()[-300:]}")
            differ += 1
            continue
        programs += 1
        ours_by_case = {}
        with mine.open() as m:
            for line in m:
                rec = json.loads(line)
                ours_by_case[rec["case"]] = rec
        with golden.open() as g:
            for line in g:
                theirs = json.loads(line)
                cases += 1
                kind = theirs["graph"] + ("" if theirs.get("style", "decompile") == "decompile" else " " + theirs["style"])
                stats = by_kind.setdefault(kind, [0, 0])
                stats[0] += 1
                ours = ours_by_case.get(theirs["case"], {})
                what = f"{ident} {describe_case(theirs)}"
                if not ours:
                    differ += 1
                    by_field["missing"] += 1
                    note(f"{what}: none from Geryon")
                    continue
                if "error" in theirs:
                    if theirs["error"].startswith("decompile:") and ours.get("error", "").startswith("decompile:"):
                        stats[1] += 1
                        both_failed += 1
                        continue
                    differ += 1
                    by_field["ghidra error"] += 1
                    note(f"{what}: Ghidra failed ({theirs['error'][:200]}), Geryon {ours.get('error', 'made it')[:120]}")
                    continue
                if "error" in ours:
                    differ += 1
                    by_field["geryon error"] += 1
                    note(f"{what}: Geryon failed: {ours['error'][:200]}")
                    continue
                if "focus_error" in theirs:
                    ghidra_quirks["setGraphLocation throws: " + theirs["focus_error"][:80]] += 1
                if theirs["graph"] == "cfg":
                    branches.check(what, theirs, ours)
                    if "stage_focus" in ours:
                        sf = ours["stage_focus"]
                        c = stages.setdefault(f"{sf['from']} -> {theirs['style']}", collections.Counter())
                        for k in ("exact", "nearest", "block", "lost"):
                            c[k] += sf[k]
                between_as_set(theirs, theirs["graph"])
                between_as_set(ours, theirs["graph"])
                vertices += len(theirs["vertices"])
                edges += len(theirs["edges"]) + len(theirs.get("between", []))
                wrong = [k for k in (*COMPARED, "between", "between_ids") if theirs.get(k) != ours.get(k)]
                if not wrong:
                    stats[1] += 1
                    continue
                differ += 1
                for k in wrong:
                    by_field[f"{theirs['graph']}.{k}"] += 1
                k = wrong[0]
                if isinstance(theirs.get(k), list) and isinstance(ours.get(k), list):
                    detail = first_difference(theirs[k], ours[k])
                else:
                    detail = f"ghidra {str(theirs.get(k))[:200]}, geryon {str(ours.get(k))[:200]}"
                note(f"{what} {k}: {detail}")
        mine.unlink()
    print(f"\n{programs} programs ran, {cases} graphs ({vertices} vertices, {edges} edges), {differ} differ"
          f" ({both_failed} where both decompiles failed)")
    for kind, (total, equal) in sorted(by_kind.items()):
        print(f"  {kind:24} {equal}/{total}")
    for field, count in sorted(by_field.items()):
        print(f"  differ: {field:24} {count}")
    for quirk, count in sorted(ghidra_quirks.items()):
        print(f"  Ghidra: {quirk} ({count})")
    branches.report()
    if stages:
        print("  stage graphs' focus, stepping from the style before, ops:")
        for step, c in sorted(stages.items()):
            total = sum(c.values())
            print(f"    {step:24} {total} ops: {c['exact']} the same op, {c['nearest']} one at its address, {c['block']} its block, {c['lost']} lost")
    for ex in examples:
        print(f"  {ex}")
    return 0 if cases and not differ else 1


if __name__ == "__main__":
    sys.exit(main())
