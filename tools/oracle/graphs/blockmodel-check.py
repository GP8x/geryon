#!/usr/bin/env python3
"""Checks Geryon's code block models and the selections made with them against Ghidra's.

Usage:
  blockmodel-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                      [--work DIR] [--max N] [--cli-memory SIZE] [--examples N]

For a sample of corpus programs, tools/oracle/java/OracleBlockModels.java asks each of Ghidra's
models (Simple Block, Basic Block, Multiple Entry, Overlapped Code, Isolated Entry, Partitioned
Code), without externals and with them, for its blocks over the program in order, and describes
every Nth (name, starts, ranges, flow type, sources and destinations) and, with externals, the
blocks of external addresses; then, from a sample of addresses, each model's getCodeBlockAt,
getFirstCodeBlockContaining and getCodeBlocksContaining, Select Subroutine and Select Dead
Subroutines with each subroutine model, and Forward and Reverse Scoped Flow. `geryon-cli blocks`
gives Geryon's, asking its models in the same order. Every record must be equal; where Ghidra's
Scoped Flow throws (a UI bug Geryon fixes), Geryon must say it would, and why. Ghidra runs once per
project, read-only. Run with `python3 -I`; only the standard library is used.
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
# As flowgraph-check.py's: delay slots (MIPS, SPARC, SH4, HPPA), packets (Hexagon), Thumb,
# switches, PE and Mach-O, and the graph benchmark's big functions.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O2g/*", "programs/mips-elf/O2g/*",
          "programs/sparcv9-elf/O2g/*", "programs/sh4-linux-gnu/O2g/*", "programs/hppa-linux-gnu/O2g/*",
          "programs/hexagon-elf/O2g/*", "programs/arm-linux-gnueabihf/O2g/*", "programs/powerpc-elf/O2g/*",
          "programs/i686-w64-mingw32/O2g/*", "programs/riscv64-linux-gnu/O2g/*", "programs/x86_64-linux-gnu/O0g/*",
          "graphs/*", "system/aarch64-linux-gnu/*/bash", "macho/*"]

# What Ghidra's Scoped Flow throws, as Geryon names it (ScopedFlow::ghidra_fails), by direction.
FAILS = {("forward", "source node"): "no source", ("forward", "sink node"): "no sink",
         ("reverse", "source node"): "no sink", ("reverse", "sink node"): "no source"}


def key(rec: dict) -> tuple:
    kind = rec["kind"]
    if kind in ("order", "error"):
        return (kind, rec["model"], rec["ext"])
    if kind == "block":
        return (kind, rec["model"], rec["ext"], rec["i"])
    if kind == "scoped":
        return (kind, rec["dir"], rec["a"])
    return (kind, rec["model"], rec["a"])


def ghidra_fails(rec: dict) -> str:
    error = rec["error"]
    if error.startswith("AssertException") and "No processed predecessors" in error:
        return "unreachable"
    if "not within supplied function" in error:
        return "no block"
    for (direction, words), name in FAILS.items():
        if direction == rec["dir"] and error.startswith("IllegalArgumentException") and words in error:
            return name
    return "other: " + error


def first_difference(a: list, b: list) -> str:
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return f"#{i}: ghidra {a[i] if i < len(a) else '-'}, geryon {b[i] if i < len(b) else '-'} ({len(a)} vs {len(b)})"


def run_cli(cli: pathlib.Path, memory: str, project: pathlib.Path, program: str, args: list[str]) -> subprocess.CompletedProcess:
    prefix = []
    if memory and shutil.which("systemd-run"):
        prefix = ["systemd-run", "--user", "--scope", "-q", "-p", f"MemoryMax={memory}", "-p", "MemorySwapMax=0"]
    for name in ("/" + project.stem + program, program):
        proc = subprocess.run([*prefix, str(cli), "blocks", str(project), name, *args], capture_output=True, text=True)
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
    ap.add_argument("--max", type=int, default=400, help="blocks described per model at most (every Nth)")
    ap.add_argument("--cli-memory", default="4G", help="geryon-cli's memory cap (systemd-run); empty for none")
    ap.add_argument("--examples", type=int, default=8)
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
    work = work_root(args.work, "blockmodel-check")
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
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleBlockModels.java", f"out={work}",
               f"list={listing}", f"max={args.max}", "-log", str(work / f"{name}.log"), "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    programs = records = differ = blocks = 0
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
        project = corpus / e["project"]
        # A sample address may come twice (an entry that's a jump's target too): the Nth record
        # of a key is the Nth on each side.
        ours: dict[tuple, dict] = {}
        seen: dict[tuple, int] = {}

        def numbered(rec: dict) -> tuple:
            k = key(rec)
            seen[k] = seen.get(k, 0) + 1
            return (*k, seen[k])
        failed = False
        for label, extra in (("list", ["--externals", "--max", str(args.max)]), ("cases", ["--cases", str(golden)])):
            mine = work / f"{sha}.geryon.{label}.jsonl"
            proc = run_cli(cli, args.cli_memory, project, e["program"], [*extra, "-o", str(mine)])
            if proc.returncode != 0:
                print(f"  geryon-cli blocks ({label}) failed on {ident}: {proc.stderr.strip()[-300:]}")
                failed = True
                break
            with mine.open() as m:
                for line in m:
                    rec = json.loads(line)
                    ours[numbered(rec)] = rec
            mine.unlink()
        if failed:
            differ += 1
            continue
        programs += 1
        seen.clear()
        with golden.open() as g:
            for line in g:
                theirs = json.loads(line)
                kind = theirs["kind"]
                group = kind + ("" if kind == "scoped" else " " + theirs.get("model", ""))
                stats = by_kind.setdefault(group, [0, 0])
                stats[0] += 1
                records += 1
                if kind == "order":
                    blocks += theirs.get("count", 0)
                if kind == "error":
                    differ += 1
                    by_field["ghidra error"] = by_field.get("ghidra error", 0) + 1
                    note(f"{ident} {theirs['model']} ext={theirs['ext']}: Ghidra failed: {theirs['error'][:200]}")
                    continue
                o = ours.get(numbered(theirs))
                if o is None:
                    differ += 1
                    by_field["missing"] = by_field.get("missing", 0) + 1
                    note(f"{ident} {key(theirs)}: none from Geryon")
                    continue
                if kind == "scoped" and "error" in theirs:
                    want = ghidra_fails(theirs)
                    if o.get("ghidra_fails") == want:
                        stats[1] += 1
                        predicted[want] = predicted.get(want, 0) + 1
                        continue
                    differ += 1
                    by_field["scoped fails"] = by_field.get("scoped fails", 0) + 1
                    note(f"{ident} scoped {theirs['dir']} from {theirs['a']}: Ghidra throws ({want}), Geryon says {o.get('ghidra_fails')}")
                    continue
                if "error" in theirs:
                    differ += 1
                    by_field["ghidra error"] = by_field.get("ghidra error", 0) + 1
                    note(f"{ident} {key(theirs)}: Ghidra failed: {theirs['error'][:200]}")
                    continue
                fields = [k for k in theirs if k != "kind"]
                wrong = [k for k in fields if theirs[k] != o.get(k)]
                if kind == "scoped" and "ghidra_fails" in o:
                    wrong.append("ghidra_fails")
                if not wrong:
                    stats[1] += 1
                    continue
                differ += 1
                for k in wrong:
                    by_field[f"{kind}.{k}"] = by_field.get(f"{kind}.{k}", 0) + 1
                k = wrong[0]
                if isinstance(theirs.get(k), list) and isinstance(o.get(k), list):
                    detail = first_difference(theirs[k], o[k])
                else:
                    detail = f"ghidra {str(theirs.get(k))[:200]}, geryon {str(o.get(k))[:200]}"
                note(f"{ident} {key(theirs)} {k}: {detail}")
    print(f"\n{programs} programs ran, {records} records ({blocks} blocks listed), {differ} differ")
    for group, (total, equal) in sorted(by_kind.items()):
        print(f"  {group:28} {equal}/{total}")
    if predicted:
        print("  where Ghidra's Scoped Flow throws, as Geryon said: " + ", ".join(f"{k} {v}" for k, v in sorted(predicted.items())))
    for field, count in sorted(by_field.items()):
        print(f"  differ: {field:24} {count}")
    for ex in examples:
        print(f"  {ex}")
    return 0 if records and not differ else 1


if __name__ == "__main__":
    sys.exit(main())
