#!/usr/bin/env python3
"""Checks Geryon's Graph menu graphs against Ghidra's.

Usage:
  program-graph-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                         [--work DIR] [--functions N] [--no-whole] [--cli-memory SIZE] [--examples N]

For a sample of corpus programs, tools/oracle/java/OracleProgramGraphs.java builds each of the
Graph menu's graphs with Ghidra's own code (Block Flow, Code Flow, Calls Using Model with each
subroutine model, Data References both ways, to and from) over the whole program, over a function
from a location in it, over a selection of one function and over a range across functions, with
the default Program Graph options and with each changed; `geryon-cli program-graph --cases`
builds Geryon's for the same cases. Each graph's title, type, vertices and edges (ids, ends and
attributes, all in order), focused vertex and selected vertices must be equal, once Ghidra's
three display bugs that Geryon does as Ghidra means are put right in Ghidra's: edges with no
type (the flow types ProgramGraphType leaves unmapped) get their flow type's name, the Entry
Points vertex's edges are typed "Entry", and a data graph's start vertices are all colored.
Where Ghidra's task fails (a data graph following a reference to an address with no code unit),
Geryon must say it would, and why. Ghidra runs once per project, read-only. Run with
`python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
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
# As blockmodel-check.py's: delay slots (MIPS, SPARC, SH4, HPPA), packets (Hexagon), Thumb,
# switches, PE and Mach-O, and the graph benchmark's big functions.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O2g/*", "programs/mips-elf/O2g/*",
          "programs/sparcv9-elf/O2g/*", "programs/sh4-linux-gnu/O2g/*", "programs/hppa-linux-gnu/O2g/*",
          "programs/hexagon-elf/O2g/*", "programs/arm-linux-gnueabihf/O2g/*", "programs/powerpc-elf/O2g/*",
          "programs/i686-w64-mingw32/O2g/*", "programs/riscv64-linux-gnu/O2g/*", "programs/x86_64-linux-gnu/O0g/*",
          "graphs/*", "system/aarch64-linux-gnu/*/bash", "macho/*"]
COMPARED = ("title", "type", "vertices", "edges", "focus", "selected")


def java_hash(s: str) -> int:
    """String.hashCode, over UTF-16 code units."""
    data = s.encode("utf-16-be")
    h = 0
    for i in range(0, len(data), 2):
        h = (31 * h + int.from_bytes(data[i:i + 2], "big")) & 0xFFFFFFFF
    return h


def java_order(attrs: list) -> list:
    """The order a Java HashMap of these keys iterates in, ties in the list's order."""
    buckets = 16
    while len(attrs) > buckets * 3 // 4:
        buckets *= 2

    def bucket(kv: list) -> int:
        h = java_hash(kv[0])
        return (h ^ (h >> 16)) & (buckets - 1)
    return sorted(attrs, key=bucket)


def edge_type(flow: str) -> str:
    """ProgramGraphType.fixup: the RefType's name, '_' as ' ', each word capitalized."""
    return " ".join(w.capitalize() for w in flow.replace("_", " ").split(" "))


def put_right(rec: dict) -> None:
    """Ghidra's graph with its three display bugs put right: what Geryon gives."""
    flows = rec.get("flows") or {}
    types = {v[0]: dict(v[1]).get("VertexType") for v in rec.get("vertices", [])}
    for e in rec.get("edges", []):
        for kv in e[3]:
            if kv[0] != "EdgeType":
                continue
            if kv[1] is None and e[0] in flows:
                kv[1] = edge_type(flows[e[0]])
            elif kv[1] == "Entry-Nexus" and types.get(e[1]) == "Entry-Nexus":
                kv[1] = "Entry"
    centers = set(rec.get("centers") or [])
    for v in rec.get("vertices", []):
        if v[0] in centers and not any(kv[0] == "Color" for kv in v[1]):
            v[1] = java_order([*v[1], ["Color", "Orange"]])


def ghidra_fails(error: str) -> str:
    if "NullPointerException" in error and "getCodeUnitContaining" in error:
        return "no code unit"
    if "NullPointerException" in error and "getSymbol" in error:
        return "no symbol"
    return "other: " + error


def first_difference(a: list, b: list) -> str:
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return f"#{i}: ghidra {str(a[i])[:300] if i < len(a) else '-'}, geryon {str(b[i])[:300] if i < len(b) else '-'} ({len(a)} vs {len(b)})"


def describe_case(rec: dict) -> str:
    what = rec["graph"] + (" " + rec["model"] if "model" in rec else "")
    where = "whole" if not rec.get("selection") else "selection " + ",".join(f"{a}-{b}" for a, b in rec["selection"])
    opts = [f"at {rec.get('location')}"]
    for k in ("nexus", "lines", "depth", "direction"):
        if k in rec:
            opts.append(f"{k}={rec[k]}")
    return f"#{rec['case']} {what} {where} {' '.join(opts)}"


def run_cli(cli: pathlib.Path, memory: str, project: pathlib.Path, program: str, args: list[str]) -> subprocess.CompletedProcess:
    prefix = []
    if memory and shutil.which("systemd-run"):
        prefix = ["systemd-run", "--user", "--scope", "-q", "-p", f"MemoryMax={memory}", "-p", "MemorySwapMax=0"]
    for name in ("/" + project.stem + program, program):
        proc = subprocess.run([*prefix, str(cli), "program-graph", str(project), name, *args], capture_output=True, text=True)
        if proc.returncode == 0 or "not found" not in proc.stderr:
            break
    return proc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", help="glob over corpus ids, instead of the sample")
    ap.add_argument("--heap", default="2G")
    ap.add_argument("--work")
    ap.add_argument("--functions", type=int, default=6, help="functions graphed from per program")
    ap.add_argument("--no-whole", action="store_true", help="leave out the whole program's graphs")
    ap.add_argument("--cli-memory", default="4G", help="geryon-cli's memory cap (systemd-run); empty for none")
    ap.add_argument("--examples", type=int, default=10)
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
    work = work_root(args.work, "program-graph-check")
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
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleProgramGraphs.java", f"out={work}",
               f"list={listing}", f"functions={args.functions}", f"whole={'false' if args.no_whole else 'true'}",
               "-log", str(work / f"{name}.log"), "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  # Every NullPointerException with its message, which says
                                  # where it was: HotSpot drops it once one site throws often.
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap,
                                           JAVA_TOOL_OPTIONS="-XX:-OmitStackTraceInFastThrow")).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    programs = cases = differ = vertices = edges = 0
    by_kind: dict[str, list[int]] = {}
    by_field: dict[str, int] = {}
    predicted: dict[str, int] = {}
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
        proc = run_cli(cli, args.cli_memory, corpus / e["project"], e["program"], ["--cases", str(golden), "-o", str(mine)])
        if proc.returncode != 0:
            print(f"  geryon-cli program-graph failed on {ident}: {proc.stderr.strip()[-300:]}")
            differ += 1
            continue
        programs += 1
        with golden.open() as g, mine.open() as m:
            for line in g:
                theirs = json.loads(line)
                cases += 1
                group = theirs["graph"] + (" " + theirs["model"] if "model" in theirs else "")
                stats = by_kind.setdefault(group, [0, 0])
                stats[0] += 1
                ours_line = m.readline()
                ours = json.loads(ours_line) if ours_line else {}
                what = f"{ident} {describe_case(theirs)}"
                if ours.get("case") != theirs["case"]:
                    differ += 1
                    by_field["missing"] = by_field.get("missing", 0) + 1
                    note(f"{what}: none from Geryon")
                    continue
                if "error" in ours:
                    differ += 1
                    by_field["geryon error"] = by_field.get("geryon error", 0) + 1
                    note(f"{what}: Geryon failed: {ours['error'][:200]}")
                    continue
                if "error" in theirs:
                    want = ghidra_fails(theirs["error"])
                    said = ours.get("ghidra_fails", "")
                    if not want.startswith("other") and said.startswith(want):
                        stats[1] += 1
                        predicted[want] = predicted.get(want, 0) + 1
                        continue
                    differ += 1
                    by_field["ghidra fails"] = by_field.get("ghidra fails", 0) + 1
                    note(f"{what}: Ghidra failed ({theirs['error'][:200]}), Geryon says {said or 'nothing'}")
                    continue
                put_right(theirs)
                ours["selected"] = sorted(ours.get("selected", []))
                vertices += len(theirs["vertices"])
                edges += len(theirs["edges"])
                wrong = [k for k in COMPARED if theirs.get(k) != ours.get(k)]
                if "ghidra_fails" in ours:
                    wrong.append("ghidra_fails")
                if not wrong:
                    stats[1] += 1
                    continue
                differ += 1
                for k in wrong:
                    by_field[f"{theirs['graph']}.{k}"] = by_field.get(f"{theirs['graph']}.{k}", 0) + 1
                k = wrong[0]
                if isinstance(theirs.get(k), list) and isinstance(ours.get(k), list):
                    detail = first_difference(theirs[k], ours[k])
                else:
                    detail = f"ghidra {str(theirs.get(k))[:200]}, geryon {str(ours.get(k))[:200]}"
                note(f"{what} {k}: {detail}")
        mine.unlink()
    print(f"\n{programs} programs ran, {cases} graphs ({vertices} vertices, {edges} edges), {differ} differ")
    for group, (total, equal) in sorted(by_kind.items()):
        print(f"  {group:24} {equal}/{total}")
    if predicted:
        print("  where Ghidra's task fails, as Geryon said: " + ", ".join(f"{k} {v}" for k, v in sorted(predicted.items())))
    for field, count in sorted(by_field.items()):
        print(f"  differ: {field:24} {count}")
    for ex in examples:
        print(f"  {ex}")
    return 0 if cases and not differ else 1


if __name__ == "__main__":
    sys.exit(main())
