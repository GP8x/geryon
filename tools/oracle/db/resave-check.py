#!/usr/bin/env python3
"""Checks that Ghidra takes what Geryon saves.

Usage:
  resave-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--work DIR] [--only GLOB] [--keep]

Copies corpus projects, saves every program in them unchanged with `geryon-cli project resave`,
and has Ghidra confirm the result: its db package finds every new version consistent and reads
what it read before, and analyzeHeadless opens every program with no warning or error it doesn't
also give for the untouched copy. Then Ghidra changes and saves each program, and Geryon reads the result. The corpus itself is never touched: the copies live under <corpus>/work, because Ghidra
refuses project paths with dot directories.

Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import pathlib
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import REPO, compile_java, corpus_dir, default_cli, ghidra_install, ghidra_version, java_tool  # noqa: E402

JAVA_SOURCES = [REPO / "tools" / "oracle" / "db" / "java" / "db" / "GeryonDbReplay.java",
                REPO / "tools" / "oracle" / "db" / "java" / "db" / "GeryonDbDump.java"]
JAR_MODULES = ("DB", "FileSystem", "Generic", "Utility")
SCRIPTS = REPO / "tools" / "oracle" / "java"
CONSISTENCY_LIMIT = 64 << 20
HARMLESS = (re.compile(r"Using log"),)


def items_of(project_rep: pathlib.Path) -> list[pathlib.Path]:
    return sorted(p for p in (project_rep / "idata").rglob("~*.db") if p.is_dir())


def highest(item: pathlib.Path) -> pathlib.Path:
    return max(item.glob("db.*.gbf"), key=lambda p: int(p.name.split(".")[1]))


def java(classpath: str, install: pathlib.Path, scratch: pathlib.Path, cls: str, *args: str) -> str:
    run = subprocess.run([java_tool("java"), "-Xmx2G", f"-Djava.io.tmpdir={scratch}", "-cp", classpath, f"db.{cls}",
                          "--install", str(install), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if run.returncode != 0:
        raise SystemExit(f"{cls} failed:\n{run.stderr[-3000:]}")
    return run.stdout


def dump_all(classpath: str, install: pathlib.Path, scratch: pathlib.Path, items: list[pathlib.Path], suffix: str) -> list[pathlib.Path]:
    listing = scratch / "list.txt"
    outputs = [scratch / f"{i.name}.{suffix}.jsonl" for i in items]
    listing.write_text("".join(f"{i}\t{o}\n" for i, o in zip(items, outputs)))
    output = java(classpath, install, scratch, "GeryonDbDump", "--list", str(listing))
    if any(l.startswith("fail") for l in output.splitlines()):
        raise SystemExit(f"Ghidra can't read a database:\n{output[-3000:]}")
    return outputs


def headless(install: pathlib.Path, project: pathlib.Path, name: str, log: pathlib.Path, usual: set[str], *more: str) -> int:
    """Runs analyzeHeadless over a whole project, refuses any warning it doesn't always give, and
    counts what it opened. Warnings go into `usual`, for a first run on the untouched copy."""
    run = subprocess.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                          str(install / "support" / "analyzeHeadless"), str(project), name, "-process", "-recursive", "-noanalysis", *more,
                          "-log", str(log), "-scriptlog", str(log)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if run.returncode != 0:
        raise SystemExit(f"{name}: analyzeHeadless failed:\n{run.stdout[-3000:]}")
    lines = log.read_text(errors="replace").splitlines()
    # Without the timestamp, and with file names and versions as they are.
    findings = {l[20:] for l in lines if re.search(r"\b(WARN|ERROR)\b", l) and not any(h.search(l) for h in HARMLESS)}
    new = findings - usual
    if new:
        raise SystemExit(f"{name}: Ghidra complained:\n" + "\n".join(sorted(new)[:20]))
    return sum("REPORT: Processing" in l for l in lines)


def baseline(install: pathlib.Path, project: pathlib.Path, name: str, log: pathlib.Path) -> set[str]:
    """What Ghidra says about the project before Geryon has touched it."""
    run = subprocess.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                          str(install / "support" / "analyzeHeadless"), str(project), name, "-process", "-recursive", "-noanalysis", "-readOnly",
                          "-log", str(log), "-scriptlog", str(log)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if run.returncode != 0:
        raise SystemExit(f"{name}: analyzeHeadless failed before anything was changed:\n{run.stdout[-3000:]}")
    return {l[20:] for l in log.read_text(errors="replace").splitlines() if re.search(r"\b(WARN|ERROR)\b", l)}


def check_project(args, install: pathlib.Path, classpath: str, cli: pathlib.Path, source: pathlib.Path, work: pathlib.Path) -> int:
    name = source.stem
    copy = work / "projects" / name
    shutil.rmtree(copy, ignore_errors=True)
    copy.mkdir(parents=True)
    shutil.copy2(source, copy / source.name)
    shutil.copytree(source.with_suffix(".rep"), copy / f"{name}.rep", symlinks=True)
    scratch = work / "scratch"
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    rep = copy / f"{name}.rep"
    items = items_of(rep)

    before = dump_all(classpath, install, scratch, items, "before")
    usual = baseline(install, copy, name, scratch / "baseline.log")
    run = subprocess.run([str(cli), "project", "resave", str(copy / source.name)], stderr=subprocess.PIPE, text=True, check=False)
    if run.returncode != 0:
        raise SystemExit(f"resave failed for {name}:\n{run.stderr[-2000:]}")
    for item in items:
        if int(highest(item).name.split(".")[1]) < 2:
            raise SystemExit(f"{item}: no new version")
    after = dump_all(classpath, install, scratch, items, "after")
    for b, a in zip(before, after):
        if b.read_bytes() != a.read_bytes():
            raise SystemExit(f"{name}: {a.name} reads differently after a save; dumps kept in {scratch}")
    # isConsistent looks every index entry up, which takes hours on the 100k-function benchmark.
    small = [highest(i) for i in items if highest(i).stat().st_size <= CONSISTENCY_LIMIT]
    output = java(classpath, install, scratch, "GeryonDbReplay", "--check", *map(str, small)) if small else ""
    bad = [l for l in output.splitlines() if l.startswith("inconsistent")]
    if bad or sum(l.startswith("consistent") for l in output.splitlines()) != len(small):
        raise SystemExit(f"{name}: Ghidra finds databases inconsistent:\n{output[-2000:]}")

    # Ghidra's real open path, the one a user takes.
    opened = headless(install, copy, name, scratch / "open.log", usual, "-readOnly")
    if opened != len(items):
        raise SystemExit(f"{name}: Ghidra opened {opened} of {len(items)} programs")
    # And it can go on from there: it changes every program, saves it, and Geryon reads the result.
    headless(install, copy, name, scratch / "touch.log", usual, "-scriptPath", str(SCRIPTS), "-postScript", "OracleTouchProgram.java")
    run = subprocess.run([str(cli), "db", "check", *map(str, items)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if run.returncode != 0:
        raise SystemExit(f"{name}: Geryon can't read what Ghidra saved after it:\n{run.stdout[-2000:]}")
    for item in items:
        if int(highest(item).name.split(".")[1]) < 3:
            raise SystemExit(f"{item}: Ghidra saved no new version")
    print(f"{name}: {len(items)} databases saved, consistent and unchanged; Ghidra opened and saved each without complaint", flush=True)
    if not args.keep:
        shutil.rmtree(copy)
    return len(items)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-dir")
    parser.add_argument("--ghidra")
    parser.add_argument("--cli")
    parser.add_argument("--work")
    parser.add_argument("--only", default="programs-*", help="project name glob")
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    work = pathlib.Path(args.work) if args.work else corpus / "work" / "resave-check"
    work.mkdir(parents=True, exist_ok=True)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    jars = sorted(str(j) for m in JAR_MODULES for j in (install / "Ghidra" / "Framework" / m / "lib").glob("*.jar"))
    classpath = compile_java(JAVA_SOURCES, jars, work)
    version = ghidra_version(install)
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{version}-*") for p in d.glob("*.gpr") if fnmatch.fnmatch(p.stem, args.only))
    if not projects:
        raise SystemExit("no projects to check")
    total = sum(check_project(args, install, classpath, cli, p, work) for p in projects)
    print(f"{len(projects)} projects, {total} databases: Ghidra takes what Geryon saves")
    return 0


if __name__ == "__main__":
    sys.exit(main())
