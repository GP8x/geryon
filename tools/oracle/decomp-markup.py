#!/usr/bin/env python3
"""Checks Geryon's decompile of programs given markup the corpus has next to none of.

Usage:
  decomp-markup.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--work DIR] [--fresh]

The corpus has next to none of these: of 1,457 programs one has equates, four of them, and none
has stack depth changes, compiler spec extensions or union facets. All of them change what the
decompiler is told. So this imports a few
corpus binaries into a project of its own, has OracleDecompileMarkup.java place them, and compares
Geryon's decompile of that project with OracleDecompile's. The project stays in --work (the
corpus's work directory: Ghidra refuses a project under a dot directory) and is made again only
when the script or the binaries change. Run with `python3 -I`.
"""

from __future__ import annotations

import argparse
import difflib
import gzip
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402

JAVA = pathlib.Path(__file__).resolve().parent / "java"
# Each program: what must have been placed on it, and what its C must show of that.
PROGRAMS = {
    "programs/x86_64-linux-gnu/O0g/unions_bitfields": ({"named", "hex", "dec", "oct", "bin", "enum", "missing enum", "hashed",
                                                        "stack depth", "facet", "no-return fixup", "fixup", "prototype"},
                                                       {"MARK_HASH_", "__markcall"}),
    "programs/x86_64-linux-gnu/O0g/syscalls": ({"named", "hashed", "callother"}, {"MARK_HASH_"}),
    "programs/x86_64-linux-gnu/O0g/switch_table": ({"named", "enum", "hashed"}, {"MARK_EQ_", "MARK_HASH_"}),
    "programs/aarch64-linux-gnu/O0g/bitops": ({"named", "enum", "hashed", "stack depth"}, {"MARK_EQ_", "MARK_HASH_"}),
    "programs/i686-linux-gnu/O0g/control_flow": ({"named", "hashed", "stack depth"}, {"MARK_EQ_", "MARK_E_", "MARK_HASH_"}),
}


def normal(c: str) -> str:
    lines = [line.rstrip() for line in c.replace("\r\n", "\n").split("\n")]
    return "\n".join(lines).rstrip() + "\n"


def make_project(install: pathlib.Path, work: pathlib.Path, binaries: list[pathlib.Path]) -> None:
    shutil.rmtree(work / "project", ignore_errors=True)
    shutil.rmtree(work / "oracle", ignore_errors=True)
    (work / "project").mkdir()
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM="2G")
    cmd = ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
           str(install / "support" / "analyzeHeadless"), str(work / "project"), "markup"]
    for binary in binaries:
        cmd += ["-import", str(binary)]
    cmd += ["-scriptPath", str(JAVA), "-postScript", "OracleDecompileMarkup.java", f"out={work / 'oracle'}",
            "-postScript", "OracleDecompile.java", f"out={work / 'oracle'}",
            "-log", str(work / "headless.log"), "-scriptlog", str(work / "script.log")]
    subprocess.run(cmd, check=True, env=env, stdout=subprocess.DEVNULL)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--work")
    ap.add_argument("--fresh", action="store_true", help="make the project again")
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    install = ghidra_install(args.ghidra)
    work = work_root(args.work or str(corpus / "work" / "decomp-markup"), "decomp-markup")
    binaries = {program: corpus / "bin" / program for program in PROGRAMS}
    stamp = hashlib.sha256()
    for script in ("OracleDecompileMarkup.java", "OracleDecompile.java"):
        stamp.update((JAVA / script).read_bytes())
    for binary in binaries.values():
        stamp.update(binary.read_bytes())
    stamp_file = work / "stamp"
    if args.fresh or not stamp_file.exists() or stamp_file.read_text() != stamp.hexdigest():
        make_project(install, work, list(binaries.values()))
        stamp_file.write_text(stamp.hexdigest())

    failed = 0
    diffs = work / "diffs"
    shutil.rmtree(diffs, ignore_errors=True)
    diffs.mkdir()
    for program, (wanted, shown) in PROGRAMS.items():
        binary = binaries[program]
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        placed = json.loads((work / "oracle" / sha / "markup.json").read_text())
        for missing in sorted(wanted - set(placed)):
            print(f"{program}: no {missing} placed")
            failed += 1
        mine = work / f"{sha}.jsonl"
        r = subprocess.run([str(cli), "decompile", str(work / "project" / "markup.gpr"), "/" + binary.name, "--json", "--ghidra-comments", "-o", str(mine),
                            "--jobs", "2", "--timeout", "60", "--tree"], capture_output=True, text=True, errors="replace", timeout=900)
        if r.returncode != 0:
            print(f"{program}: exit {r.returncode}: {r.stderr.strip()[-300:]}")
            failed += 1
            continue
        got = {}
        with mine.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                rec = json.loads(line)
                got[rec["entry"]] = rec
        total = equal = 0
        text = ""
        with gzip.open(work / "oracle" / sha / "decomp.jsonl.gz", "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                want = json.loads(line)
                if want.get("t") != "decomp":
                    continue
                total += 1
                text += want.get("c", "")
                have = got.get(want["entry"], {"status": "missing"})
                a = normal(want.get("c", want.get("error", "")))
                b = normal(have.get("c", have.get("error", "")))
                if want["status"] == have["status"] and (want["status"] != "ok" or a == b):
                    equal += 1
                    continue
                (diffs / f"{binary.name}_{want['entry'].replace(':', '_')}.diff").write_text("".join(difflib.unified_diff(
                    a.splitlines(True), b.splitlines(True), f"ghidra {want['name']} {want['status']}", f"geryon {have['status']}")))
        for missing in sorted(token for token in shown if token not in text):
            print(f"{program}: Ghidra's C shows no {missing}")
            failed += 1
        print(f"{program}: {equal}/{total} equal, placed {placed}")
        failed += total - equal
    print(f"{failed} failed; differences in {diffs}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
