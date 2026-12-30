#!/usr/bin/env python3
"""Checks the structured layout of every corpus function's flow graph.

Usage:
  layout-check.py [--corpus-dir DIR] [--cli PATH] [--only GLOB ...] [--limit N] [--jobs N]
                  [--work DIR] [--layout NAME] [--largest N]

Runs `geryon-cli graph --all --format stats` on each corpus program picked (the golden index's
that Ghidra analyzed) and reads its line of measures per function. The check: no edge
passes through a block (`through`) and no two blocks overlap, in any function. It also prints
the layout times and the largest functions by blocks, which the speed target is measured on
(`geryon --bench-graph`). Programs are only read; each program's measures are kept under --work.
Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import json
import pathlib
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import corpus_dir, default_cli, work_root  # noqa: E402

PROGRAM_TIMEOUT = 3600


def run_one(cli: pathlib.Path, root: pathlib.Path, work: pathlib.Path, sha: str, e: dict, layout: str) -> dict:
    out = {"sha": sha, "id": e["ids"][0], "project": e["project"], "program": e["program"], "functions": [], "note": ""}
    project = root.parent.parent / e["project"]
    mine = work / f"{sha}.jsonl"
    errors = []
    for path in (f"/{project.stem}{e['program']}", e["program"]):
        cmd = [str(cli), "graph", str(project), path, "--all", "--format", "stats", "--layout", layout, "-o", str(mine)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=PROGRAM_TIMEOUT)
        except subprocess.TimeoutExpired:
            out["note"] = "timed out"
            return out
        if r.returncode == 0:
            break
        # A program with no function (raw bytes nothing analyzed, a hex file) has nothing to lay out.
        if "no function chosen" in r.stderr:
            out["empty"] = True
            return out
        errors.append(f"{path}: exit {r.returncode}: {r.stderr.strip()[-200:]}")
    if r.returncode != 0:
        out["note"] = "; ".join(errors)
        return out
    for line in mine.read_text(errors="replace").splitlines():
        try:
            out["functions"].append(json.loads(line))
        except json.JSONDecodeError:
            out["note"] = f"a line that isn't JSON: {line[:80]}"
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus-dir")
    ap.add_argument("--cli")
    ap.add_argument("--only", action="append", help="globs over corpus ids (default: all)")
    ap.add_argument("--limit", type=int, help="at most this many programs")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--work")
    ap.add_argument("--layout", default="structured")
    ap.add_argument("--largest", type=int, default=10, help="list this many of the largest functions")
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    root = sorted((corpus / "golden").glob("ghidra-*"))[-1]
    index = json.loads((root / "index.json").read_text())["binaries"]
    globs = args.only or ["*"]
    picked = [(sha, e) for sha, e in sorted(index.items(), key=lambda i: i[1]["ids"][0])
              if e.get("status") == "ok" and (root / sha / "analyzed.jsonl.gz").exists()
              and any(fnmatch.fnmatch(e["ids"][0], g) for g in globs)]
    if args.limit:
        picked = picked[:args.limit]
    work = work_root(args.work, "layout-check")

    functions = through = overlaps = empty = 0
    bad: list[tuple[str, dict]] = []
    largest: list[tuple[int, str, dict]] = []
    slowest: list[tuple[float, str, dict]] = []
    failed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(run_one, cli, root, work, sha, e, args.layout) for sha, e in picked]
        for n, future in enumerate(concurrent.futures.as_completed(futures), 1):
            r = future.result()
            empty += 1 if r.get("empty") else 0
            if r["note"]:
                failed.append((r["id"], r["note"]))
            for f in r["functions"]:
                functions += 1
                if f.get("through", 0):
                    through += 1
                if f.get("overlaps", 0):
                    overlaps += 1
                if f.get("through", 0) or f.get("overlaps", 0):
                    bad.append((r["id"], f))
                largest.append((f.get("blocks", 0), r["id"], f))
                slowest.append((f.get("ms", 0.0), r["id"], f))
            largest = sorted(largest, key=lambda t: -t[0])[:args.largest]
            slowest = sorted(slowest, key=lambda t: -t[0])[:args.largest]
            print(f"{n}/{len(picked)} {r['id']}: {len(r['functions'])} functions{'  ' + r['note'] if r['note'] else ''}", flush=True)

    print(f"\nLargest functions by blocks:")
    for blocks, pid, f in largest:
        print(f"  {blocks:6d} blocks  {f.get('edges', 0):6d} edges  {f.get('ms', 0):8.1f} ms  {pid} {f.get('function')} {f.get('entry')}")
    print(f"Slowest layouts:")
    for ms, pid, f in slowest:
        print(f"  {ms:8.1f} ms  {f.get('blocks', 0):6d} blocks  {pid} {f.get('function')} {f.get('entry')}")
    for pid, f in bad[:25]:
        print(f"  THROUGH/OVERLAP {pid} {f.get('function')} {f.get('entry')}: through {f.get('through')}, overlaps {f.get('overlaps')}")
    for pid, note in failed:
        print(f"FAILED {pid}: {note}")
    print(f"\n{len(picked) - len(failed)} of {len(picked)} programs ran ({empty} with no function), {functions} functions: "
          f"{through} with an edge through a block, {overlaps} with blocks overlapping")
    return 0 if not bad and not failed else 1


if __name__ == "__main__":
    sys.exit(main())
