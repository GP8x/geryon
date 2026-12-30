#!/usr/bin/env python3
"""Checks Geryon's instruction correlation against Ghidra's.

Usage:
  correlate-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
                     [--seed N] [--pair LEFT:RIGHT ...] [--show N]

For each corpus project --only picks (a random --count of those that have the folders), and each pair of its build
folders (O0g:O2g and O2g:Osg by default), Ghidra's HashedFunctionAddressCorrelation runs over
every function the two programs of a name share (checks/CorrelatePairs.java, its results cached in
<corpus>/work/correlate-check), then `geryon-cli compare correlate` over the same function pairs,
and the matched instruction pairs are compared. Exits 1 when any pair differs. Run with
`python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import pathlib
import random
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import REPO, corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

CHECKS = REPO / "tools" / "oracle" / "checks"


def run(cmd: list[str], what: str) -> str:
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if res.returncode != 0:
        sys.stderr.write(res.stdout[-4000:])
        raise SystemExit(f"error: {what} failed")
    return res.stdout


def folders_of(cli: pathlib.Path, project: pathlib.Path) -> dict[str, list[str]]:
    """The project's folders and the programs in each."""
    out: dict[str, list[str]] = {}
    folder = "/"
    for line in run([str(cli), "project", "ls", str(project)], "project ls").splitlines():
        if line.startswith("/"):
            folder = line.strip()
            out.setdefault(folder, [])
        elif line.strip().endswith("Program"):
            out.setdefault(folder, []).append(line.split()[0])
    return out


def ghidra_side(install: pathlib.Path, project: pathlib.Path, left: str, right: str, out: pathlib.Path) -> None:
    if (out / "done").exists():
        return
    out.mkdir(parents=True, exist_ok=True)
    run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
         str(install / "support" / "analyzeHeadless"), str(project.parent), project.stem + left,
         "-process", "-noanalysis", "-readOnly", "-scriptPath", str(CHECKS),
         "-postScript", "CorrelatePairs.java", f"other={right}", f"out={out}", "-log", str(out / "ghidra.log")],
        "Ghidra's correlation")
    (out / "done").write_text("")


def read_lines(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", default="programs-x86_64-linux-gnu-*")
    ap.add_argument("--count", type=int, default=2)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--pair", action="append", help="LEFT:RIGHT build folders (O0g:O2g, O2g:Osg by default)")
    ap.add_argument("--show", type=int, default=3)
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    pairs = [tuple(p.split(":", 1)) for p in (args.pair or ["O0g:O2g", "O2g:Osg"])]
    work = corpus / "work" / "correlate-check"
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{ghidra_version(install)}-*") for p in d.glob("*.gpr")
                      if fnmatch.fnmatch(p.stem, args.only))
    random.Random(args.seed).shuffle(projects)
    functions = same = instructions = differing = shown = 0
    checked = 0
    for project in projects:
        if checked == args.count:
            break
        folders = folders_of(cli, project)
        if not any(any(f.endswith("/" + x) for f in folders) and any(f.endswith("/" + y) for f in folders) for x, y in pairs):
            continue  # a project of other build folders
        checked += 1
        for left_name, right_name in pairs:
            left = next((f for f in folders if f.endswith("/" + left_name)), None)
            right = next((f for f in folders if f.endswith("/" + right_name)), None)
            if left is None or right is None:
                continue
            out = work / project.stem / f"{left_name}__{right_name}"
            print(f"{project.stem} {left_name} against {right_name}", flush=True)
            ghidra_side(install, project, left, right, out)
            for program in sorted(set(folders[left]) & set(folders[right])):
                golden = read_lines(out / f"{program}.jsonl")
                if not golden:
                    continue
                pairs_file = out / f"{program}.pairs"
                pairs_file.write_text("".join(f"{g['a']} {g['b']}\n" for g in golden))
                ours_file = out / f"{program}.geryon.jsonl"
                run([str(cli), "compare", "correlate", str(project), f"{left}/{program}", f"{right}/{program}",
                     "--pairs", str(pairs_file), "-o", str(ours_file)], "geryon-cli compare correlate")
                ours = {(o["a"], o["b"]): o for o in read_lines(ours_file)}
                for g in golden:
                    functions += 1
                    instructions += len(g["pairs"])
                    o = ours.get((g["a"], g["b"]))
                    gp = {tuple(p) for p in g["pairs"]}
                    op = {tuple(p) for p in o["pairs"]} if o else set()
                    totals = o is not None and (o["total_a"], o["total_b"]) == (g["total_a"], g["total_b"])
                    if gp == op and totals:
                        same += 1
                        continue
                    differing += 1
                    if shown < args.show:
                        shown += 1
                        print(f"  {program} {g['name']} ({g['a']} / {g['b']}): Ghidra {len(gp)} pairs of {g['total_a']}/{g['total_b']}, "
                              f"Geryon {len(op)}" + (f" of {o['total_a']}/{o['total_b']}" if o else " (none)"))
                        print(f"    only Ghidra's: {sorted(gp - op)[:5]}")
                        print(f"    only Geryon's: {sorted(op - gp)[:5]}")
    print(f"{same} of {functions} function pairs correlate as Ghidra's ({instructions} instruction pairs in Ghidra's)")
    return 0 if differing == 0 and functions > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
