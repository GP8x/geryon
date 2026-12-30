#!/usr/bin/env python3
"""Checks the Strings panel's candidates against Ghidra's String Search.

Usage:
  strings-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                   [--work DIR] [--examples N]

For a sample of corpus programs, tools/oracle/java/OracleStrings.java runs Ghidra's StringSearcher
(all char sizes) and PascalStringSearcher over the loaded blocks under a few option sets, and
`geryon-cli search ... strings` does the same with each status included. Every string found, its
start, length, type and Is Word (StringModel.sng), must be found by both. Encoded Strings' cases
(UndefinedStringIterator and its filters, in five charsets) compare each string's text too, and
how many strings each filter left out. Runs one headless Ghidra
per project, in turn, with its results on disk (the corpus's projects are only read). Run with
`python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import pathlib
import re
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parent / "java"
# Both byte orders, wchar_t of 2 bytes (Windows) and 4, and 1- to 4-byte alignments.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O0/*", "programs/mips-elf/O2g/*",
          "programs/powerpc-elf/O2g/*", "programs/sparcv9-elf/O2g/*", "programs/i686-w64-mingw32/O2g/*",
          "programs/x86_64-w64-mingw32/O0/*", "programs/arm-linux-gnueabihf/O2g/*", "programs/sh4-linux-gnu/O2g/*"]
# OracleStrings.java's CASES: name -> geryon-cli search options.
CASES = {
    "c5a1n": ["--min-length", "5", "--align", "1"],
    "c4a1": ["--min-length", "4", "--align", "1", "--no-null"],
    "c5a2n": ["--min-length", "5", "--align", "2"],
    "c6a4": ["--min-length", "6", "--align", "4", "--no-null"],
    "p5a1": ["--min-length", "5", "--align", "1", "--pascal"],
    "p4a2": ["--min-length", "4", "--align", "2", "--pascal"],
}
# Encoded Strings' cases, the dialog's defaults; ASCII off, so a charset's ASCII runs are its own.
for charset in ("Shift_JIS", "UTF-16", "windows-1251", "GBK", "UTF-8"):
    CASES["e-" + charset] = ["--min-length", "5", "--no-ascii", "--charsets", charset]
CASES["ev-Shift_JIS"] = ["--min-length", "5", "--no-ascii", "--charsets", "Shift_JIS", "--require-valid"]
# Decoded through the system's iconv, whose tables aren't Java's (GBK's user-defined areas,
# which Shift_JIS rows have characters): reported, not failed on.
ICONV = {"e-Shift_JIS", "e-GBK", "ev-Shift_JIS"}
STATS = re.compile(r"charsets: (\d+) strings, left out: (\d+) too short, (\d+) codec errors, (\d+) control characters, \d+ without the script, "
                   r"\d+ other scripts, \d+ Latin, \d+ Common, (\d+) invalid")


def key(r: dict) -> tuple:
    return (r["a"], r["length"], r["type"], r["word"], r.get("text"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", help="glob over corpus ids, instead of the sample")
    ap.add_argument("--heap", default="2G")
    ap.add_argument("--work")
    ap.add_argument("--examples", type=int, default=4)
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
    work = work_root(args.work, "strings-check")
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
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleStrings.java", f"out={work}",
               f"list={listing}", "-log", str(work / f"{name}.log"), "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    programs = failed = 0
    stats = {c: [0, 0, 0] for c in CASES}  # Ghidra's, equal, differ
    examples = []
    for sha, e in sorted(picked.items(), key=lambda t: t[1]["ids"][0]):
        golden = work / f"{sha}.jsonl"
        if not golden.is_file():
            print(f"  no oracle results for {e['ids'][0]}")
            failed += 1
            continue
        theirs: dict[str, set] = {c: set() for c in CASES}
        their_stats: dict[str, tuple] = {}
        with golden.open() as g:
            for line in g:
                r = json.loads(line)
                if "stats" in r:
                    st = r["stats"]
                    their_stats[r["case"]] = (st["total"], st["length"], st["codec_errors"], st["control"], st["invalid"])
                    continue
                theirs[r["case"]].add(key(r))
        project = corpus / e["project"]
        ok = True
        for case, options in CASES.items():
            mine = work / f"{sha}.{case}.geryon.jsonl"
            for program in ("/" + project.stem + e["program"], e["program"]):
                proc = subprocess.run([str(cli), "search", str(project), program, "strings", "", *options, "--defined",
                                       "--word-model", "StringModel.sng", "--max", "100000000", "-o", str(mine)],
                                      capture_output=True, text=True)
                if proc.returncode == 0 or "folder not found" not in proc.stderr:
                    break
            if proc.returncode != 0:
                print(f"  search failed on {e['ids'][0]} {case}: {proc.stderr.strip()[-300:]}")
                ok = False
                break
            encoded = case.startswith("e")
            ours = set()
            with mine.open() as m:
                for line in m:
                    r = json.loads(line)
                    # Encoded Strings has no Is Word: the charsets' are compared without it.
                    ours.add((r["address"], r["length"], r["field"], False if encoded else r.get("word", False), r.get("text") if encoded else None))
            mine.unlink()
            t = theirs[case]
            if encoded:
                found = STATS.search(proc.stderr)
                our_stats = tuple(int(x) for x in found.groups()) if found else (0, 0, 0, 0, 0)
                if our_stats != their_stats.get(case, (0, 0, 0, 0, 0)):
                    stats[case][2] += 1
                    if len(examples) < args.examples:
                        examples.append(f"{e['ids'][0]} {case}: stats ghidra {their_stats.get(case)} geryon {our_stats}")
            stats[case][0] += len(t)
            stats[case][1] += len(t & ours)
            only_g, only_m = sorted(t - ours), sorted(ours - t)
            stats[case][2] += len(only_g) + len(only_m)
            if (only_g or only_m) and len(examples) < args.examples:
                examples.append(f"{e['ids'][0]} {case}: ghidra only {only_g[:3]} ({len(only_g)}), geryon only {only_m[:3]} ({len(only_m)})")
        if ok:
            programs += 1
        else:
            failed += 1
    print(f"\n{programs} programs ran, {failed} failed")
    differ = sum(s[2] for c, s in stats.items() if c not in ICONV)
    for case, (total, equal, d) in stats.items():
        print(f"  {case:6} {equal}/{total} equal, {d} differ{' (iconv: not counted)' if case in ICONV and d else ''}")
    for ex in examples:
        print(f"  {ex}")
    return 0 if programs and not failed and not differ else 1


if __name__ == "__main__":
    sys.exit(main())
