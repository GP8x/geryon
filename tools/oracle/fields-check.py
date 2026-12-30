#!/usr/bin/env python3
"""Checks what the golden listing can't: every field, and open data.

Usage:
  fields-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--heap SIZE]
                  [--work DIR] [--examples N] [--option NAME=VALUE ...]

The golden listing holds Ghidra's default formats with data closed. For a sample of corpus
programs, tools/oracle/java/OracleListing.java with extended=1 lays them out with every field in
every format (Add All), all data open and a divider at gaps, recording getAddressBefore too, and
`geryon-cli dump --extended-layouts` does the same. Layouts must have the same fields with the
same text, at the same addresses; positions aren't compared, since the formats differ in which
order Add All put the new fields. What each format offers must be the same too.
With --option (repeatable) both sides lay out with that Listing Fields option set over the
default, by Ghidra's name ("Operands Field.Show Block Names=true"), or one entry of a custom option
("Address Field.Address Display Options/ShowBlockName=true"): a variant of its own, its results kept
apart in the work directory by the options. Runs one headless
Ghidra per project, in turn, with its results on disk (the corpus projects are only read). Run with
`python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import gzip
import json
import os
import pathlib
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402
from compare import compare_layouts  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parent / "java"
# Instruction sets and object formats, for the fields that depend on them.
SAMPLE = ["programs/x86_64-linux-gnu/O2g/*", "programs/aarch64-linux-gnu/O2g/*", "programs/mips-elf/O2g/*",
          "programs/sparcv9-elf/O2g/*", "programs/hexagon-elf/O2g/*", "programs/arm-linux-gnueabihf/O2g/*",
          "programs/powerpc-elf/O2g/*", "programs/i686-w64-mingw32/O2g/*"]
PENDING = frozenset()


def palettes(path: pathlib.Path, opener) -> dict[str, list[str]]:
    out = {}
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            r = json.loads(line)
            if r.get("t") != "palette":
                break
            out[r["m"]] = sorted(set(r["n"]) - PENDING - {"Spacer"})  # Add Spacer is its own action
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", help="glob over corpus ids, instead of the sample")
    ap.add_argument("--heap", default="2G")
    ap.add_argument("--work")
    ap.add_argument("--examples", type=int, default=3)
    ap.add_argument("--option", action="append", default=[], help="a listing option over the default, NAME=VALUE or NAME/ENTRY=VALUE")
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
    work = work_root(args.work, "fields-check")
    if args.option:
        # Each set of options a variant of its own.
        key = hashlib.sha256("\n".join(sorted(args.option)).encode()).hexdigest()[:12]
        work = work / f"options-{key}"
        work.mkdir(parents=True, exist_ok=True)
        (work / "options.txt").write_text("\n".join(args.option) + "\n")
    print(f"{len(picked)} programs in {len(by_project)} projects", flush=True)

    for done, (project, entries) in enumerate(sorted(by_project.items()), 1):
        path = corpus / project
        name = path.stem
        missing = [sha for sha in entries if not (work / sha / "fields.jsonl.gz").is_file()]
        if not missing:
            continue
        listing = work / f"{name}.list"
        listing.write_text("".join(sha + "\n" for sha in missing))
        cmd = [str(install / "support" / "analyzeHeadless"), str(path.parent), name, "-process", "-recursive", "-readOnly",
               "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleListing.java", f"out={work}",
               "extended=1", f"list={listing}", *[f"option={o}" for o in args.option], "-log", str(work / f"{name}.log"), "-scriptlog", str(work / f"{name}.script.log")]
        with open(work / f"{name}.out", "w") as out:
            code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)).returncode
        print(f"  [{done}/{len(by_project)}] {name}: {len(missing)} programs, exit {code}", flush=True)

    totals: dict[str, dict] = {}
    programs = layouts = differ = 0
    missing_layouts = extra_layouts = 0
    palette_problems: list[str] = []
    examples: list[str] = []
    for sha, e in sorted(picked.items(), key=lambda t: t[1]["ids"][0]):
        golden = work / sha / "fields.jsonl.gz"
        if not golden.is_file():
            print(f"  no oracle results for {e['ids'][0]}")
            differ += 1
            continue
        mine = work / sha / "geryon.jsonl"
        project = corpus / e["project"]
        for program in ("/" + project.stem + e["program"], e["program"]):
            proc = subprocess.run([str(cli), "dump", str(project), program, "-o", str(mine), "--kind", "layout", "--extended-layouts",
                                   *[f"--listing-option={o}" for o in args.option]],
                                  capture_output=True, text=True)
            if proc.returncode == 0 or "folder not found" not in proc.stderr:
                break
        if proc.returncode != 0:
            print(f"  dump failed on {e['ids'][0]}: {proc.stderr.strip()[-300:]}")
            differ += 1
            continue
        programs += 1
        theirs, ours = palettes(golden, gzip.open), palettes(mine, open)
        if theirs != ours and not palette_problems:
            for model in theirs:
                for name in sorted(set(theirs[model]) ^ set(ours.get(model, []))):
                    side = "ghidra" if name in theirs[model] else "geryon"
                    palette_problems.append(f"{model}: {name} only in {side}")
        k, truncated, errors = compare_layouts(mine, golden, args.examples, text_only=True, skip=PENDING)
        if truncated or errors:
            print(f"  {e['ids'][0]}: truncated {truncated}, errors {errors[:2]}")
            differ += 1
        layouts += k["golden"]
        missing_layouts += k["missing"]
        extra_layouts += k["extra"]
        for field, s in k["fields"].items():
            t = totals.setdefault(field, {"golden": 0, "equal": 0, "extra": 0})
            t["golden"] += s["golden"]
            t["equal"] += s["equal"]
            t["extra"] += s["extra"]
            if field not in PENDING:
                for x in s["examples"][:1]:
                    if len(examples) < args.examples * 12 and not any(ex.startswith(field + " ") for ex in examples[-args.examples:]):
                        examples.append(f"{field} {e['ids'][0]} at {x['a']}: ghidra {json.dumps(x['golden'])[:160]} geryon {json.dumps(x['geryon'])[:160]}")
        if k["example_missing"] and len(examples) < 4:
            examples.append(f"missing {e['ids'][0]}: {k['example_missing'][:200]}")
        if k["example_extra"] and len(examples) < 4:
            examples.append(f"extra {e['ids'][0]}: {k['example_extra'][:200]}")
        mine.unlink()

    bad = differ + len(palette_problems)
    print(f"\n{programs} programs, {layouts} layouts ({missing_layouts} differ or are missing, {extra_layouts} extra)")
    for field, t in sorted(totals.items()):
        same = t["equal"] == t["golden"] and t["extra"] == 0
        if not same and field not in PENDING:
            bad += 1
        print(f"  {field:28} {t['equal']}/{t['golden']}" + (f" +{t['extra']}" if t["extra"] else "") + ("" if same else "  <<<"))
    for p in palette_problems:
        print(f"  palette: {p}")
    for ex in examples:
        print(f"  {ex}")
    return 0 if programs and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
