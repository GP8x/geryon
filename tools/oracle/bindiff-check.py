#!/usr/bin/env python3
"""Checks Geryon's BinDiff result files, `.BinDiff`.

Usage:
  bindiff-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
                   [--seed N] [--keep]

No Google tool runs here, so a file is checked against BinDiff's own schema, as
DatabaseWriter::PrepareDatabase in BinDiff's database_writer.cc makes it (github.com/google/bindiff,
SHA-256 be227fc2…a5323), each way it can be. Two builds of a program at different levels (one
project's `O<x>g` folders) are matched and written with `geryon-cli match --fresh --bindiff`;
`geryon-cli bindiff read` reads it back and checks its rules; Python's own sqlite3, another reader,
finds the tables with BinDiff's columns and types, the file whole (integrity_check), each reference
there, and the same rows Geryon read; and what it holds must be the match: the pairs
`geryon-cli match --json` gives, by address, each at a function of its program.

Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
import fnmatch
import json
import pathlib
import random
import re
import shutil
import sqlite3
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

# BinDiff's tables: each column's name and declared type, in order (database_writer.cc).
SCHEMA = {
    "basicblockalgorithm": [("id", "SMALLINT"), ("name", "TEXT")],
    "functionalgorithm": [("id", "SMALLINT"), ("name", "TEXT")],
    "file": [("id", "INT"), ("filename", "TEXT"), ("exefilename", "TEXT"), ("hash", "CHARACTER(40)"), ("functions", "INT"),
             ("libfunctions", "INT"), ("calls", "INT"), ("basicblocks", "INT"), ("libbasicblocks", "INT"), ("edges", "INT"),
             ("libedges", "INT"), ("instructions", "INT"), ("libinstructions", "INT")],
    "metadata": [("version", "TEXT"), ("file1", "INT"), ("file2", "INT"), ("description", "TEXT"), ("created", "DATE"),
                 ("modified", "DATE"), ("similarity", "DOUBLE PRECISION"), ("confidence", "DOUBLE PRECISION")],
    "function": [("id", "INT"), ("address1", "BIGINT"), ("name1", "TEXT"), ("address2", "BIGINT"), ("name2", "TEXT"),
                 ("similarity", "DOUBLE PRECISION"), ("confidence", "DOUBLE PRECISION"), ("flags", "INTEGER"), ("algorithm", "SMALLINT"),
                 ("evaluate", "BOOLEAN"), ("commentsported", "BOOLEAN"), ("basicblocks", "INTEGER"), ("edges", "INTEGER"),
                 ("instructions", "INTEGER")],
    "basicblock": [("id", "INT"), ("functionid", "INT"), ("address1", "BIGINT"), ("address2", "BIGINT"), ("algorithm", "SMALLINT"),
                   ("evaluate", "BOOLEAN")],
    "instruction": [("basicblockid", "INT"), ("address1", "BIGINT"), ("address2", "BIGINT")],
}


def run(cmd: list[str]) -> str:
    done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(str(c) for c in cmd[:3])} failed ({done.returncode}): {done.stderr[-1500:]}")
    return done.stdout


def folders_of(cli: pathlib.Path, project: pathlib.Path) -> dict[str, set[str]]:
    out, folder = collections.defaultdict(set), "/"
    for line in run([str(cli), "project", "ls", str(project)]).splitlines():
        if line.startswith("/"):
            folder = line.strip()
        elif line.strip().endswith("Program"):
            out[folder].add(line.split()[0])
    return out


def pairs_of(cli: pathlib.Path, project: pathlib.Path):
    """(a, b): one program built with names at two levels, in one project."""
    folders = {f: p for f, p in folders_of(cli, project).items() if re.search(r"/O[0-9sz]g$", f)}
    names = sorted(folders)
    for i, x in enumerate(names):
        for y in names[i + 1:]:
            for program in sorted(folders[x] & folders[y]):
                yield f"{x}/{program}", f"{y}/{program}"


def entries(cli: pathlib.Path, project: pathlib.Path, program: str) -> set[int]:
    out = set()
    for line in run([str(cli), "dump", str(project), program, "--kind", "function"]).splitlines():
        if line.startswith("{"):
            f = json.loads(line)
            space, _, offset = f["entry"].rpartition(":")
            if f.get("external") or space in ("EXTERNAL", "OTHER"):
                continue
            try:
                out.add(int(offset, 16))
            except ValueError:
                pass
    return out


def check(cli: pathlib.Path, project: pathlib.Path, a: str, b: str, work: pathlib.Path) -> list[str]:
    problems = []
    out = work / "result.BinDiff"
    out.unlink(missing_ok=True)
    listed = run([str(cli), "match", str(project), a, b, "--fresh", "--json", "--bindiff", str(out)])
    matched = set()
    for line in listed.splitlines():
        p = json.loads(line)
        if p["t"] == "pair" and p.get("state") != "rejected":
            matched.add((int(p["a"].rpartition(":")[2], 16), int(p["b"].rpartition(":")[2], 16)))
    # Geryon's reader, and the schema's rules.
    done = subprocess.run([str(cli), "bindiff", "read", str(out), "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    read = json.loads(done.stdout) if done.stdout.startswith("{") else None
    if read is None:
        return [f"geryon-cli bindiff read failed: {done.stderr[-500:]}"]
    problems += [f"rule: {p}" for p in read["problems"]]
    # SQLite's: the tables, their columns and types, the file whole, every reference there.
    db = sqlite3.connect(f"file:{out}?mode=ro", uri=True)
    try:
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            problems.append("SQLite's integrity_check fails")
        for table, columns in SCHEMA.items():
            have = [(r[1], r[2]) for r in db.execute(f"PRAGMA table_info({table})")]
            if have != columns:
                problems.append(f"the table {table} is {have}, not BinDiff's {columns}")
        for what, query in [
            ("a function match's algorithm", "SELECT COUNT(*) FROM function WHERE algorithm NOT IN (SELECT id FROM functionalgorithm)"),
            ("a basic block match's function", "SELECT COUNT(*) FROM basicblock WHERE functionid NOT IN (SELECT id FROM function)"),
            ("a basic block match's algorithm", "SELECT COUNT(*) FROM basicblock WHERE algorithm NOT IN (SELECT id FROM basicblockalgorithm)"),
            ("an instruction match's block", "SELECT COUNT(*) FROM instruction WHERE basicblockid NOT IN (SELECT id FROM basicblock)"),
            ("a metadata file", "SELECT COUNT(*) FROM metadata WHERE file1 NOT IN (SELECT id FROM file) OR file2 NOT IN (SELECT id FROM file)"),
            ("a function's block count", "SELECT COUNT(*) FROM function f WHERE basicblocks != (SELECT COUNT(*) FROM basicblock b WHERE b.functionid = f.id)"),
            ("a function's instruction count",
             "SELECT COUNT(*) FROM function f WHERE instructions != (SELECT COUNT(*) FROM instruction i JOIN basicblock b ON i.basicblockid = b.id WHERE b.functionid = f.id)"),
            ("a primary function matched twice", "SELECT COUNT(*) FROM (SELECT address1 FROM function GROUP BY address1 HAVING COUNT(*) > 1)"),
            ("a secondary function matched twice", "SELECT COUNT(*) FROM (SELECT address2 FROM function GROUP BY address2 HAVING COUNT(*) > 1)"),
        ]:
            n = db.execute(query).fetchone()[0]
            if n:
                problems.append(f"SQLite finds {n} rows breaking {what}")
        rows = {(r[0], r[1]) for r in db.execute("SELECT address1, address2 FROM function")}
        if db.execute("SELECT COUNT(*) FROM metadata").fetchone()[0] != 1:
            problems.append("the metadata isn't one row")
        bb = db.execute("SELECT COUNT(*) FROM basicblock").fetchone()[0]
        ins = db.execute("SELECT COUNT(*) FROM instruction").fetchone()[0]
    finally:
        db.close()
    # The two readers agree, and what's there is the match.
    if (bb, ins) != (read["basic_block_matches"], read["instruction_matches"]):
        problems.append(f"SQLite reads {bb} block and {ins} instruction matches, Geryon {read['basic_block_matches']} and {read['instruction_matches']}")
    if {(f["address1"], f["address2"]) for f in read["functions"]} != rows:
        problems.append("Geryon's reader and SQLite's read other function matches")
    if rows != matched:
        problems.append(f"the file has {len(rows)} function matches, the match {len(matched)}; {sorted(rows ^ matched)[:4]}")
    ea, eb = entries(cli, project, a), entries(cli, project, b)
    stray = [(x, y) for x, y in rows if x not in ea or y not in eb]
    if stray:
        problems.append(f"{len(stray)} function matches aren't at functions of their programs: {[(hex(x), hex(y)) for x, y in stray[:3]]}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-dir")
    parser.add_argument("--ghidra")
    parser.add_argument("--cli")
    parser.add_argument("--only", default="programs-*")
    parser.add_argument("--count", type=int, default=40)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    work = corpus / "work" / "bindiff-check"
    work.mkdir(parents=True, exist_ok=True)
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{ghidra_version(install)}-*") for p in d.glob("*.gpr") if fnmatch.fnmatch(p.stem, args.only))
    picked = [(p, a, b) for p in projects for a, b in pairs_of(cli, p)]
    random.Random(args.seed).shuffle(picked)
    failed = done = 0
    for project, a, b in picked[: args.count]:
        try:
            problems = check(cli, project, a, b, work)
        except RuntimeError as e:
            problems = [str(e)]
        done += 1
        if problems:
            failed += 1
            print(f"{project.stem} {a} {b}:")
            for p in problems[:6]:
                print(f"  {p[:400]}")
        else:
            print(f"{project.stem} {a} {b}: good", flush=True)
    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)
    print(f"{done} pairs, {failed} with problems" + ("" if failed else ": every .BinDiff file is good"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
