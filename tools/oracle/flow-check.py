#!/usr/bin/env python3
"""Checks Geryon's flow selections against Ghidra's FollowFlow.

Usage:
  flow-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                [--work DIR] [--examples N]

For a sample of corpus programs, tools/oracle/java/OracleFlow.java runs Ghidra's FollowFlow (and
Select Forward Refs and Back Refs) from a sample of function entries, jumps, delay slots and
pointers, and `geryon-cli check-flows` gives the same selections from the same addresses. The
address sets must be equal. Runs one headless Ghidra per project, in turn, with its results on
disk (the corpus projects are only read). Run with `python3 -I`; only the standard library is used.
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
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parent / "java"
# Each kind of flow: delay slots (MIPS, SPARC, SH4, HPPA), packets (Hexagon), Thumb, and the usual.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O2g/*", "programs/mips-elf/O2g/*",
          "programs/sparcv9-elf/O2g/*", "programs/sh4-linux-gnu/O2g/*", "programs/hppa-linux-gnu/O2g/*",
          "programs/hexagon-elf/O2g/*", "programs/arm-linux-gnueabihf/O2g/*", "programs/powerpc-elf/O2g/*",
          "programs/i686-w64-mingw32/O2g/*", "programs/riscv64-linux-gnu/O2g/*"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", help="glob over corpus ids, instead of the sample")
    ap.add_argument("--heap", default="2G")
    ap.add_argument("--work")
    ap.add_argument("--examples", type=int, default=3)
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
    work = work_root(args.work, "flow-check")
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
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleFlow.java", f"out={work}",
               f"list={listing}", "-log", str(work / f"{name}.log"), "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    cases = differ = programs = 0
    by_kind: dict[str, list[int]] = {}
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
            proc = subprocess.run([str(cli), "check-flows", str(project), program, str(golden), "-o", str(mine)],
                                  capture_output=True, text=True)
            if proc.returncode == 0 or "folder not found" not in proc.stderr:
                break
        if proc.returncode != 0:
            print(f"  check-flows failed on {e['ids'][0]}: {proc.stderr.strip()[-300:]}")
            differ += 1
            continue
        programs += 1
        with golden.open() as g, mine.open() as m:
            for theirs, ours in zip(g, m):
                t, o = json.loads(theirs), json.loads(ours)
                stats = by_kind.setdefault(t["kind"], [0, 0])
                stats[0] += 1
                cases += 1
                if t["ranges"] == o["ranges"]:
                    stats[1] += 1
                    continue
                differ += 1
                if len(examples) < args.examples:
                    only_g = [r for r in t["ranges"] if r not in o["ranges"]][:4]
                    only_m = [r for r in o["ranges"] if r not in t["ranges"]][:4]
                    examples.append(f"{e['ids'][0]} {t['kind']} from {t['a']}: ghidra only {only_g}, geryon only {only_m}")
        mine.unlink()
    print(f"\n{programs} programs, {cases} selections, {differ} differ")
    for kind, (total, equal) in sorted(by_kind.items()):
        print(f"  {kind:14} {equal}/{total}")
    for ex in examples:
        print(f"  {ex}")
    return 0 if cases and not differ else 1


if __name__ == "__main__":
    sys.exit(main())
