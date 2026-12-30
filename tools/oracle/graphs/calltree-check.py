#!/usr/bin/env python3
"""Checks Geryon's Function Call Trees and Function Call Graph sets against Ghidra's.

Usage:
  calltree-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                    [--work DIR] [--max N] [--depth N] [--cli-memory SIZE] [--examples N]

For the sample of corpus programs blockmodel-check.py takes, tools/oracle/java/OracleCallTrees.java
gives every function's getCallingFunctions and getCalledFunctions (the Function Call Graph's
sets), then the Call Trees' incoming and outgoing children, from Ghidra's own nodes, of every Nth
function and of what they show: to --depth levels with Ghidra's default options (Filter Non-calls
on, as Ghidra means it), and to two levels with non-calls shown and with every option the other
way. `geryon-cli calls` gives Geryon's. Each set must be equal, and each node's children equal in
order, save that nodes for different functions from one address and of one kind come in Ghidra's
HashMap's order, which is by identity hash and so no order: those are compared as sets. Where
Ghidra's generateChildren throws, Geryon must say it would. Ghidra runs once per project,
read-only. Run with `python3 -I`; only the standard library is used.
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
# blockmodel-check.py's.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O2g/*", "programs/mips-elf/O2g/*",
          "programs/sparcv9-elf/O2g/*", "programs/sh4-linux-gnu/O2g/*", "programs/hppa-linux-gnu/O2g/*",
          "programs/hexagon-elf/O2g/*", "programs/arm-linux-gnueabihf/O2g/*", "programs/powerpc-elf/O2g/*",
          "programs/i686-w64-mingw32/O2g/*", "programs/riscv64-linux-gnu/O2g/*", "programs/x86_64-linux-gnu/O0g/*",
          "graphs/*", "system/aarch64-linux-gnu/*/bash", "macho/*"]


def key(rec: dict) -> tuple:
    if rec["kind"] == "fcg":
        return ("fcg", rec["f"])
    return ("tree", rec["dir"], rec["opts"], rec["f"])


def canonical(children: list) -> list:
    """Each run of nodes from one source and of one kind (call or not) sorted, the rest kept."""
    out, run = [], []
    for child in children:
        if run and (run[0][3], run[0][4]) != (child[3], child[4]):
            out.extend(sorted(run, key=json.dumps))
            run = []
        run.append(child)
    out.extend(sorted(run, key=json.dumps))
    return out


def first_difference(a: list, b: list) -> str:
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return f"#{i}: ghidra {a[i] if i < len(a) else '-'}, geryon {b[i] if i < len(b) else '-'} ({len(a)} vs {len(b)})"


def run_cli(cli: pathlib.Path, memory: str, project: pathlib.Path, program: str, args: list[str]) -> subprocess.CompletedProcess:
    prefix = []
    if memory and shutil.which("systemd-run"):
        prefix = ["systemd-run", "--user", "--scope", "-q", "-p", f"MemoryMax={memory}", "-p", "MemorySwapMax=0"]
    for name in ("/" + project.stem + program, program):
        proc = subprocess.run([*prefix, str(cli), "calls", str(project), name, *args], capture_output=True, text=True)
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
    ap.add_argument("--max", type=int, default=60, help="functions the trees start from at most (every Nth)")
    ap.add_argument("--depth", type=int, default=3, help="levels of children with Ghidra's default options")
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
    work = work_root(args.work, "calltree-check")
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
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleCallTrees.java", f"out={work}",
               f"list={listing}", f"max={args.max}", f"depth={args.depth}", "-log", str(work / f"{name}.log"),
               "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    programs = records = differ = nodes = 0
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
        mine = work / f"{sha}.geryon.jsonl"
        proc = run_cli(cli, args.cli_memory, project, e["program"], ["--max", str(args.max), "--depth", str(args.depth), "-o", str(mine)])
        if proc.returncode != 0:
            print(f"  geryon-cli calls failed on {ident}: {proc.stderr.strip()[-300:]}")
            differ += 1
            continue
        ours: dict[tuple, dict] = {}
        with mine.open() as m:
            for line in m:
                rec = json.loads(line)
                ours[key(rec)] = rec
        mine.unlink()
        programs += 1
        theirs_keys = set()
        with golden.open() as g:
            for line in g:
                theirs = json.loads(line)
                k = key(theirs)
                theirs_keys.add(k)
                group = "fcg" if theirs["kind"] == "fcg" else f"tree {theirs['dir']} {theirs['opts']}"
                stats = by_kind.setdefault(group, [0, 0])
                stats[0] += 1
                records += 1
                o = ours.get(k)
                if o is None:
                    differ += 1
                    by_field[f"{group} missing"] = by_field.get(f"{group} missing", 0) + 1
                    note(f"{ident} {k}: none from Geryon")
                    continue
                if theirs["kind"] == "fcg":
                    wrong = [f for f in ("calling", "called") if sorted(theirs[f]) != sorted(o[f])]
                    if not wrong:
                        stats[1] += 1
                        continue
                    differ += 1
                    for f in wrong:
                        by_field[f"fcg.{f}"] = by_field.get(f"fcg.{f}", 0) + 1
                    f = wrong[0]
                    note(f"{ident} {k} {f}: {first_difference(sorted(theirs[f]), sorted(o[f]))}")
                    continue
                if "error" in theirs:
                    if o.get("fails") and theirs["error"].startswith("java.lang.NullPointerException"):
                        stats[1] += 1
                        predicted["NullPointerException"] = predicted.get("NullPointerException", 0) + 1
                        continue
                    differ += 1
                    by_field[f"{group} error"] = by_field.get(f"{group} error", 0) + 1
                    note(f"{ident} {k}: Ghidra threw {theirs['error'][:200]}, Geryon says {o.get('fails')}")
                    continue
                nodes += len(theirs["children"])
                a, b = canonical(theirs["children"]), canonical(o["children"])
                if a == b and not o.get("fails"):
                    stats[1] += 1
                    continue
                differ += 1
                field = "fails" if a == b else "children"
                by_field[f"{group} {field}"] = by_field.get(f"{group} {field}", 0) + 1
                note(f"{ident} {k}: {'Geryon says Ghidra throws: ' + o['fails'] if a == b else first_difference(a, b)}")
        extra = [k for k in ours if k not in theirs_keys]
        if extra:
            differ += len(extra)
            by_field["extra from Geryon"] = by_field.get("extra from Geryon", 0) + len(extra)
            note(f"{ident} {extra[0]}: from Geryon only")
    print(f"\n{programs} programs ran, {records} records ({nodes} nodes), {differ} differ")
    for group, (total, equal) in sorted(by_kind.items()):
        print(f"  {group:28} {equal}/{total}")
    if predicted:
        print("  where Ghidra's generateChildren throws, as Geryon said: " + ", ".join(f"{k} {v}" for k, v in sorted(predicted.items())))
    for field, count in sorted(by_field.items()):
        print(f"  differ: {field:28} {count}")
    for ex in examples:
        print(f"  {ex}")
    return 0 if records and not differ else 1


if __name__ == "__main__":
    sys.exit(main())
