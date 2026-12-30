#!/usr/bin/env python3
"""Checks Geryon's DB reader against Ghidra's own.

Usage:
  parity.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--jobs N] [--batch N]
            [--only GLOB] [--no-corpus] [--no-shipped] [--work DIR] [--keep DIR] [--report FILE]
            [PATH ...]

Dumps every database twice, with `geryon-cli db dump` and with java/db/GeryonDbDump.java
(Ghidra's db package), and requires the two JSON-lines dumps to be byte-identical and free
of "error" lines. Inputs: every project item database of the corpus
(<corpus>/projects/ghidra-<version>-*/), the packed programs make-gzf.py exported
(<corpus>/packed/ghidra-<version>-*/*.gzf), every .gdt, .gzf and .fidbf shipped with the
Ghidra install, and any PATHs given. Dumps are written in batches to a work directory
(default $XDG_CACHE_HOME/geryon/db-parity, on disk: a batch can take a few hundred MB) and
deleted once compared; --keep DIR keeps the differing ones. Run with `python3 -I`; only the
standard library is used.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import hashlib
import json
import mmap
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import (REPO, corpus_dir, default_cli, first_difference, ghidra_install,  # noqa: E402
                    ghidra_version, java_tool, same_file, work_root)

JAVA_SRC = REPO / "tools" / "oracle" / "db" / "java" / "db" / "GeryonDbDump.java"
JAR_MODULES = ("DB", "FileSystem", "Generic", "Utility")
SHIPPED_SUFFIXES = (".gdt", ".gzf", ".fidbf")


def compile_oracle(install: pathlib.Path, work: pathlib.Path) -> str:
    """Compiles the oracle once per (source, Ghidra install); returns the classpath."""
    jars = sorted(str(j) for m in JAR_MODULES for j in (install / "Ghidra" / "Framework" / m / "lib").glob("*.jar"))
    key = hashlib.sha256(JAVA_SRC.read_bytes() + str(install).encode()).hexdigest()[:16]
    classes = work / f"classes-{key}"
    if not (classes / "db" / "GeryonDbDump.class").exists():
        tmp = work / f"classes-{key}.tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True)
        subprocess.run([java_tool("javac"), "-nowarn", "-d", str(tmp), "-cp", ":".join(jars), str(JAVA_SRC)],
                       check=True)
        tmp.rename(classes)
    return ":".join([str(classes), *jars])


def find_inputs(args, install: pathlib.Path, version: str) -> list[pathlib.Path]:
    inputs: list[pathlib.Path] = []
    if not args.no_corpus:
        corpus = corpus_dir(args.corpus_dir)
        for projects in sorted((corpus / "projects").glob(f"ghidra-{version}-*")):
            inputs += sorted(p for p in projects.glob("*.rep/idata/*/~*.db") if p.is_dir())
        # Packed programs exported by make-gzf.py.
        for packed in sorted((corpus / "packed").glob(f"ghidra-{version}-*")):
            inputs += sorted(packed.glob("*.gzf"))
    if not args.no_shipped:
        inputs += sorted(p for p in (install / "Ghidra").rglob("*") if p.suffix in SHIPPED_SUFFIXES and p.is_file())
    inputs += [pathlib.Path(p).resolve() for p in args.paths]
    if args.only:
        inputs = [p for p in inputs if fnmatch.fnmatch(str(p), args.only)]
    return inputs


def run_java(classpath: str, install: pathlib.Path, jobs: list[tuple[pathlib.Path, pathlib.Path]],
             threads: int, scratch: pathlib.Path) -> dict[str, str]:
    listing = scratch / "list.txt"
    listing.write_text("".join(f"{i}\t{o}\n" for i, o in jobs))
    proc = subprocess.run([java_tool("java"), "-Xmx2G", f"-Djava.io.tmpdir={scratch}", "-cp", classpath,
                           "db.GeryonDbDump", "--install", str(install), "--list", str(listing),
                           "--threads", str(threads)], capture_output=True, text=True)
    status = {}
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] in ("ok", "fail"):
            status[parts[1]] = "ok" if parts[0] == "ok" else "fail: " + (parts[2] if len(parts) > 2 else "")
    if proc.returncode != 0 and not status:
        raise SystemExit(f"the Java oracle failed:\n{proc.stderr[-4000:]}")
    return status


def run_cli(cli: pathlib.Path, src: pathlib.Path, out: pathlib.Path) -> tuple[str, float]:
    start = time.monotonic()
    proc = subprocess.run([str(cli), "db", "dump", str(src), "-o", str(out)], capture_output=True, text=True)
    elapsed = time.monotonic() - start
    if not out.exists():
        return "fail: " + (proc.stderr.strip().splitlines() or ["no output"])[-1], elapsed
    return "ok", elapsed


def error_lines(path: pathlib.Path) -> int:
    if path.stat().st_size == 0:
        return 0
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        count, pos = 0, 0
        while (pos := m.find(b'{"t":"error"', pos)) != -1:
            count += 1
            pos += 1
        return count




def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--batch", type=int, default=40)
    ap.add_argument("--only", help="glob over input paths")
    ap.add_argument("--no-corpus", action="store_true")
    ap.add_argument("--no-shipped", action="store_true")
    ap.add_argument("--work", help="scratch directory for the dumps")
    ap.add_argument("--keep", help="copy the dumps of differing inputs here")
    ap.add_argument("--report", help="write a JSON report here")
    ap.add_argument("paths", nargs="*")
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    version = ghidra_version(install)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    inputs = find_inputs(args, install, version)
    if not inputs:
        raise SystemExit("no databases to check")
    print(f"checking {len(inputs)} databases against Ghidra {version} with {cli}")

    results: list[dict] = []
    start = time.monotonic()
    work = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=work_root(args.work, "db-parity")))
    try:
        classpath = compile_oracle(install, work)
        for b in range(0, len(inputs), args.batch):
            batch = inputs[b:b + args.batch]
            scratch = work / "batch"
            shutil.rmtree(scratch, ignore_errors=True)
            scratch.mkdir()
            jobs = [(p, scratch / f"{i}.java.jsonl") for i, p in enumerate(batch)]
            java = run_java(classpath, install, jobs, args.jobs, scratch)
            with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
                cpp = list(pool.map(lambda ij: run_cli(cli, ij[1], scratch / f"{ij[0]}.geryon.jsonl"),
                                    enumerate(batch)))
            for i, p in enumerate(batch):
                jo, go = scratch / f"{i}.java.jsonl", scratch / f"{i}.geryon.jsonl"
                r = {"input": str(p), "java": java.get(str(p), "fail: no status"), "geryon": cpp[i][0],
                     "geryon_seconds": round(cpp[i][1], 3)}
                if r["java"] == "ok" and r["geryon"] == "ok":
                    r["bytes"] = go.stat().st_size
                    r["errors"] = error_lines(go)
                    r["identical"] = same_file(jo, go)
                    if not r["identical"]:
                        r["difference"] = first_difference(jo, go)
                        if args.keep:
                            keep = pathlib.Path(args.keep)
                            keep.mkdir(parents=True, exist_ok=True)
                            stem = hashlib.sha256(str(p).encode()).hexdigest()[:12]
                            shutil.copy(jo, keep / f"{stem}.java.jsonl")
                            shutil.copy(go, keep / f"{stem}.geryon.jsonl")
                ok = r.get("identical") and not r.get("errors")
                if not ok:
                    print(f"  MISMATCH {p}: {json.dumps({k: v for k, v in r.items() if k != 'input'})}")
                results.append(r)
            done = len(results)
            print(f"  {done}/{len(inputs)} checked ({time.monotonic() - start:.0f}s)", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    good = [r for r in results if r.get("identical") and not r.get("errors")]
    summary = {
        "ghidra": version,
        "inputs": len(results),
        "identical": len(good),
        "different": sum(1 for r in results if r.get("identical") is False),
        "with_errors": sum(1 for r in results if r.get("errors")),
        "java_failed": sum(1 for r in results if r["java"] != "ok"),
        "geryon_failed": sum(1 for r in results if r["geryon"] != "ok"),
        "dump_bytes": sum(r.get("bytes", 0) for r in results),
        "geryon_seconds": round(sum(r["geryon_seconds"] for r in results), 1),
        "seconds": round(time.monotonic() - start, 1),
    }
    print(json.dumps(summary, indent=2))
    if args.report:
        pathlib.Path(args.report).write_text(json.dumps({"summary": summary, "results": results}, indent=1) + "\n")
    return 0 if len(good) == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
