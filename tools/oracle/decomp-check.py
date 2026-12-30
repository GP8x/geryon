#!/usr/bin/env python3
"""Checks Geryon's decompile of the corpus against the golden C.

Usage:
  decomp-check.py [--corpus-dir DIR] [--cli PATH] [--only GLOB ...] [--limit N] [--jobs N]
                  [--work DIR] [--examples N] [--require PERCENT] [--tree]

Runs `geryon-cli decompile --json` on each program picked and compares it with decomp.jsonl.gz,
function by function: C is normalized as OracleDecompile normalizes it. Programs are only read.
Results go to --work, on disk, with each differing function's two texts under diffs/, so a
difference can be looked at again without running anything. Prints the commonest differences by
their first differing line, with digits and generated names folded. Run with `python3 -I`; only
the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import difflib
import fnmatch
import gzip
import json
import pathlib
import re
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, work_root  # noqa: E402

# A program's whole run, including one decompile that takes the 60 s allowed many times.
PROGRAM_TIMEOUT = 3600


def normal(c: str) -> str:
    lines = [line.rstrip() for line in c.replace("\r\n", "\n").split("\n")]
    return "\n".join(lines).rstrip() + "\n"


def fold(line: str) -> str:
    """A line with what varies by function taken out, so alike differences count together."""
    line = re.sub(r"\b(?:FUN|LAB|DAT|PTR|s|u|code|switchD|caseD|thunk|local|uStack|iStack|puStack)_[0-9a-fA-F_]+\b", "@", line)
    line = re.sub(r"\b[a-z]*(?:Var|Stack|Ram|Reg)[0-9a-fA-F_]*\b", "v", line)
    line = re.sub(r"\b0x[0-9a-f]+\b|\b\d+\b", "#", line)
    return line.strip()[:110]


def run_one(cli: pathlib.Path, root: pathlib.Path, work: pathlib.Path, sha: str, e: dict, tree: bool) -> dict:
    mine = work / f"{sha}.jsonl"
    out = {"sha": sha, "id": e["ids"][0], "total": 0, "equal": 0, "missing": 0, "status": 0, "diffs": [], "note": ""}
    project = root.parent.parent / e["project"]
    # Batch imports land in a folder named after the project; explicit ones at the program's path.
    for path in (f"/{project.stem}{e['program']}", e["program"]):
        # One process each: the check itself runs programs side by side. 60 s, as the oracle had.
        cmd = [str(cli), "decompile", str(project), path, "--json", "--ghidra-comments", "-o", str(mine), "--jobs", "1", "--timeout", "60"]
        if tree:
            cmd.append("--tree")
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=PROGRAM_TIMEOUT)
        except subprocess.TimeoutExpired:
            out["note"] = "timed out"
            return out
        if r.returncode == 0 or "folder not found" not in r.stderr:
            break
    if r.returncode != 0:
        out["note"] = f"exit {r.returncode}: {r.stderr.strip()[-300:]}"
    got = {}
    if mine.exists():
        with mine.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                got[rec["entry"]] = rec
    with gzip.open(root / sha / "decomp.jsonl.gz", "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            want = json.loads(line)
            if want.get("t") != "decomp":
                continue
            out["total"] += 1
            have = got.get(want["entry"])
            if have is None:
                out["missing"] += 1
                continue
            if want["status"] != have["status"]:
                out["status"] += 1
                out["diffs"].append((want["entry"], want["name"], f'status {want["status"]} vs {have["status"]}: {have.get("error", "")[:90]}', want.get("c", want.get("error", "")), have.get("c", have.get("error", ""))))
            elif want["status"] != "ok":
                out["equal"] += 1
            elif normal(want["c"]) == normal(have["c"]):
                out["equal"] += 1
            else:
                a, b = normal(want["c"]).split("\n"), normal(have["c"]).split("\n")
                first = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
                wa, wb = a[first] if first < len(a) else "<end>", b[first] if first < len(b) else "<end>"
                out["diffs"].append((want["entry"], want["name"], f"{fold(wa)}  <>  {fold(wb)}", want["c"], have["c"]))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--cli")
    ap.add_argument("--only", action="append", help="globs over corpus ids (default: all)")
    ap.add_argument("--limit", type=int, help="at most this many programs")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--work")
    ap.add_argument("--examples", type=int, default=25)
    ap.add_argument("--require", type=float, help="fail below this percentage of equal functions")
    ap.add_argument("--tree", action="store_true", help="read each function's syntax tree too")
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    root = sorted((corpus / "golden").glob("ghidra-*"))[-1]
    index = json.loads((root / "index.json").read_text())["binaries"]
    globs = args.only or ["*"]
    picked = [(sha, e) for sha, e in sorted(index.items(), key=lambda i: i[1]["ids"][0])
              if e.get("status") == "ok" and (root / sha / "decomp.jsonl.gz").exists()
              and any(fnmatch.fnmatch(e["ids"][0], g) for g in globs)]
    if args.limit:
        picked = picked[:args.limit]
    work = work_root(args.work, "decomp-check")
    diffs_dir = work / "diffs"
    diffs_dir.mkdir(parents=True, exist_ok=True)
    for old in diffs_dir.iterdir():
        old.unlink()

    totals = collections.Counter()
    shapes: collections.Counter = collections.Counter()
    first_of: dict[str, tuple[str, str, str]] = {}
    failed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(run_one, cli, root, work, sha, e, args.tree) for sha, e in picked]
        for n, future in enumerate(concurrent.futures.as_completed(futures), 1):
            r = future.result()
            for k in ("total", "equal", "missing", "status"):
                totals[k] += r[k]
            if r["note"]:
                failed.append((r["id"], r["note"]))
            for entry, name, shape, want, have in r["diffs"]:
                shapes[shape] += 1
                first_of.setdefault(shape, (r["id"], entry, name))
                stem = re.sub(r"\W+", "_", f'{r["id"]}_{entry}')
                (diffs_dir / f"{stem}.diff").write_text("".join(difflib.unified_diff(
                    normal(want).splitlines(True), normal(have).splitlines(True), f"ghidra {r['id']} {name}", "geryon")))
            print(f"{n}/{len(picked)} {r['id']}: {r['equal']}/{r['total']} equal", flush=True)

    print()
    for shape, count in shapes.most_common(args.examples):
        print(f"{count:7d}  {shape}\n         {' '.join(first_of[shape])}")
    for name, note in failed:
        print(f"FAILED {name}: {note}")
    equal, total = totals["equal"], max(totals["total"], 1)
    print(f"\n{len(picked)} programs, {totals['total']} functions: {equal} equal ({100 * equal / total:.2f} %), "
          f"{totals['total'] - equal - totals['missing'] - totals['status']} differ, {totals['status']} other status, {totals['missing']} missing")
    if args.require is not None:
        return 0 if 100 * equal / total >= args.require and not failed else 1
    return 0 if equal == totals["total"] and not failed else 1


if __name__ == "__main__":
    sys.exit(main())
