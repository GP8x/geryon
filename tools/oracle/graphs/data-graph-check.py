#!/usr/bin/env python3
"""Checks Geryon's type graphs and Data Graph against Ghidra's.

Usage:
  data-graph-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                      [--work DIR] [--types N] [--starts N] [--cli-memory SIZE] [--examples N]

For a sample of corpus programs, tools/oracle/java/OracleDataGraphs.java runs Display as Graph's
TypeGraphTask on the types it's offered on (under their typedefs, composites and pointers; --types
spread over them, 0 for all) and the Data Graph's exploration (DegController's, as a stand-in, as
Ghidra means it: no 50 at a time, a reference no code unit holds left out) from a sample of data
(pointers, strings, structures and one of their members, unions, arrays, other data and
undefined bytes something refers to), each with Add All Outgoing, Add All Incoming, one row's
pointer, both, and two levels of each; `geryon-cli data-graph --cases` makes Geryon's. A type
graph's title, type, vertices and edges (ids, ends and attributes, all in order) and a data
graph's vertices and edges (by address and kind) must be equal; where Ghidra's own exploration
throws (a NullPointerException on a reference from no code unit), Geryon must say it would. How
often Ghidra's own stopped at 50 is counted. Ghidra runs once per project, read-only. Run with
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
# As program-graph-check.py's: DWARF types on every architecture, PE and Mach-O, and bash.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O2g/*", "programs/mips-elf/O2g/*",
          "programs/sparcv9-elf/O2g/*", "programs/sh4-linux-gnu/O2g/*", "programs/hppa-linux-gnu/O2g/*",
          "programs/hexagon-elf/O2g/*", "programs/arm-linux-gnueabihf/O2g/*", "programs/powerpc-elf/O2g/*",
          "programs/i686-w64-mingw32/O2g/*", "programs/riscv64-linux-gnu/O2g/*", "programs/x86_64-linux-gnu/O0g/*",
          "graphs/*", "system/aarch64-linux-gnu/*/bash", "macho/*"]
TYPE_FIELDS = ("title", "type", "vertices", "edges")
DATA_FIELDS = ("vertices", "edges")


def put_right(rec: dict) -> None:
    """Headless Ghidra has no theme loaded, so a tooltip's GColors (Messages.ERROR, Palette.GRAY)
    come out as the missing color's cyan; Geryon writes the default theme's, as the tool shows."""
    for v in rec.get("vertices", []):
        for kv in v[1]:
            if kv[0] == "Description" and kv[1]:
                kv[1] = kv[1].replace('<font color="#00ffff">WARNING!', '<font color="#ff0000">WARNING!').replace(
                    '<FONT COLOR="#00ffff">', '<FONT COLOR="#808080">')


def first_difference(a: list, b: list) -> str:
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return f"#{i}: ghidra {str(a[i])[:400] if i < len(a) else '-'}, geryon {str(b[i])[:400] if i < len(b) else '-'} ({len(a)} vs {len(b)})"


def run_cli(cli: pathlib.Path, memory: str, project: pathlib.Path, program: str, args: list[str]) -> subprocess.CompletedProcess:
    prefix = []
    if memory and shutil.which("systemd-run"):
        prefix = ["systemd-run", "--user", "--scope", "-q", "-p", f"MemoryMax={memory}", "-p", "MemorySwapMax=0"]
    for name in ("/" + project.stem + program, program):
        proc = subprocess.run([*prefix, str(cli), "data-graph", str(project), name, *args], capture_output=True, text=True)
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
    ap.add_argument("--types", type=int, default=200, help="types graphed per program, spread over those offered (0: all)")
    ap.add_argument("--starts", type=int, default=12, help="data items explored from per program, about")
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
    work = work_root(args.work, "data-graph-check")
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
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleDataGraphs.java", f"out={work}",
               f"list={listing}", f"types={args.types}", f"starts={args.starts}",
               "-log", str(work / f"{name}.log"), "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap,
                                           JAVA_TOOL_OPTIONS="-XX:-OmitStackTraceInFastThrow")).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    programs = cases = differ = 0
    counts = {"type graphs": 0, "type vertices": 0, "type edges": 0, "data graphs": 0, "data vertices": 0, "data edges": 0}
    ghidra_own = {"stopped at 50": 0, "throws (no code unit)": 0, "throws (other)": 0}
    by_field: dict[str, int] = {}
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
            print(f"  geryon-cli data-graph failed on {ident}: {proc.stderr.strip()[-300:]}")
            differ += 1
            continue
        programs += 1
        with golden.open() as g, mine.open() as m:
            for line in g:
                theirs = json.loads(line)
                cases += 1
                ours_line = m.readline()
                ours = json.loads(ours_line) if ours_line else {}
                kind = theirs.get("kind")
                what = f"{ident} #{theirs['case']} " + (theirs.get("path", "") if kind == "type" else f"{theirs.get('start')} {'+'.join(theirs.get('ops', []))}")
                if ours.get("case") != theirs["case"]:
                    differ += 1
                    by_field["missing"] = by_field.get("missing", 0) + 1
                    note(f"{what}: none from Geryon")
                    continue
                if "error" in theirs or "error" in ours:
                    if theirs.get("error") and ours.get("error"):
                        continue  # both refuse it: no data there
                    differ += 1
                    key = "ghidra error" if "error" in theirs else "geryon error"
                    by_field[key] = by_field.get(key, 0) + 1
                    note(f"{what}: {key}: {(theirs.get('error') or ours.get('error'))[:300]}")
                    continue
                fields = TYPE_FIELDS if kind == "type" else DATA_FIELDS
                if kind == "type":
                    put_right(theirs)
                    counts["type graphs"] += 1
                    counts["type vertices"] += len(theirs["vertices"])
                    counts["type edges"] += len(theirs["edges"])
                else:
                    counts["data graphs"] += 1
                    counts["data vertices"] += len(theirs["vertices"])
                    counts["data edges"] += len(theirs["edges"])
                    if theirs.get("capped"):
                        ghidra_own["stopped at 50"] += 1
                    error = theirs.get("ghidra_error")
                    if error:
                        ghidra_own["throws (no code unit)" if "no code unit" in error else "throws (other)"] += 1
                wrong = [k for k in fields if theirs.get(k) != ours.get(k)]
                if kind == "data":
                    error = theirs.get("ghidra_error") or ""
                    said = ours.get("ghidra_fails", "")
                    if "no code unit" in error and not said.startswith("no code unit"):
                        wrong.append("ghidra_fails")
                    elif said and not error and not theirs.get("capped"):
                        wrong.append("ghidra_fails")
                if not wrong:
                    continue
                differ += 1
                for k in wrong:
                    by_field[f"{kind}.{k}"] = by_field.get(f"{kind}.{k}", 0) + 1
                k = wrong[0]
                if isinstance(theirs.get(k), list) and isinstance(ours.get(k), list):
                    detail = first_difference(theirs[k], ours[k])
                else:
                    detail = f"ghidra {str(theirs.get(k) or theirs.get('ghidra_error'))[:300]}, geryon {str(ours.get(k))[:300]}"
                note(f"{what} {k}: {detail}")
        mine.unlink()
    print(f"\n{programs} programs ran, {cases} cases, {differ} differ")
    for k, v in counts.items():
        print(f"  {k:16} {v}")
    print("  Ghidra's own exploration: " + ", ".join(f"{k} {v}" for k, v in ghidra_own.items()))
    for field, count in sorted(by_field.items()):
        print(f"  differ: {field:24} {count}")
    for ex in examples:
        print(f"  {ex}")
    return 0 if cases and not differ else 1


if __name__ == "__main__":
    sys.exit(main())
