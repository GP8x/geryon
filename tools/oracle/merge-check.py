#!/usr/bin/env python3
"""Checks Geryon's Program Diff Apply against Ghidra's.

Usage:
  merge-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
                 [--pairs builds|edited|both] [--edits N] [--settings default|random]
                 [--within all|some] [--seed N] [--keep] [--keep-going] [--program PATH]
                 [--copies NAME]

Takes pairs of programs as diff-check.py does (two builds of one program in a project, or a
program and a copy of it given a random list of edits, packed as a GZF), and applies the second's
differences to the first in two copies of its project: `geryon-cli edit` runs a diff_apply item,
and Ghidra (OracleMerge.java) finds every kind of difference and runs ProgramMergeManager.merge
with the same settings over the same addresses. Ghidra then dumps the first program in both
copies (OracleDump.java), and the dumps must be equal. --settings random picks each kind's
setting at random (the defaults are Ghidra's); --within some applies a few of the differences
rather than all. The corpus itself is never touched: the copies live under <corpus>/work.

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
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent


def load(name: str, file: str):
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ec = load("edit_check", "edit-check.py")
dc = load("diff_check", "diff-check.py")

# Each setting's choices, as the diff_apply op takes them.
SETTINGS = {
    "program_context": ("ignore", "replace"), "bytes": ("ignore", "replace"), "code_units": ("ignore", "replace"),
    "references": ("ignore", "replace"), "plate_comments": ("ignore", "replace", "merge"), "pre_comments": ("ignore", "replace", "merge"),
    "eol_comments": ("ignore", "replace", "merge"), "repeatable_comments": ("ignore", "replace", "merge"),
    "post_comments": ("ignore", "replace", "merge"), "labels": ("ignore", "replace", "merge", "merge_primary"),
    "bookmarks": ("ignore", "replace"), "properties": ("ignore", "replace"), "functions": ("ignore", "replace"),
    "function_tags": ("ignore", "replace", "merge"), "source_map": ("ignore", "replace"),
}


def some_ranges(rng: random.Random, diffs: dict, count: int) -> list[dict]:
    """A few of the differences' ranges, of any kind."""
    every = sorted({tuple(r) for ranges in diffs["kinds"].values() for r in ranges})
    picked = rng.sample(every, min(count, len(every)))
    return [{"address": a, "end": b} for a, b in sorted(picked)]


def check_pair(args, install, cli, project: pathlib.Path, a: str, b: str | None, rng: random.Random, work: pathlib.Path) -> bool:
    base = work / args.copies
    shutil.rmtree(base, ignore_errors=True)
    copies = {side: dc.copy_project(project, base / side / project.stem) for side in ("geryon", "ghidra")}
    if b is None:
        edited = dc.copy_project(project, base / "edited" / project.stem)
        dump = ec.records(cli, edited, a)
        ops = ec.edit_list(rng, dump, args.edits)
        ops_file = base / "edits.jsonl"
        ops_file.write_text("".join(json.dumps(o) + "\n" for o in ops))
        (base / "edit.out").write_text(ec.run([str(cli), "edit", "--keep-going", str(edited), a, str(ops_file)], "geryon-cli edit"))
        stem = a.rsplit("/", 1)[1]
        gzf = base / f"{stem}.gzf"
        ec.run([str(cli), "export", str(edited), a, "--format", "gzf", "-o", str(gzf)], "geryon-cli export")
        ec.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                str(install / "support" / "analyzeHeadless"), str(copies["ghidra"].parent), project.stem + "/xsrc", "-import", str(gzf), "-noanalysis",
                "-log", str(base / "import.log")], "the GZF import")
        geryon_from, ghidra_other, name = [str(gzf)], f"/xsrc/{stem}", str(gzf)
        diff_cmd = [str(cli), "diff", str(copies["geryon"]), a, "", "--b-target", str(gzf), "--json"]
        label = f"{a} from itself after {len(ops)} edits"
    else:
        geryon_from, ghidra_other, name = [str(copies["geryon"]), b], b, b
        diff_cmd = [str(cli), "diff", str(copies["geryon"]), a, b, "--json"]
        label = f"{a} from {b}"
    op = {"n": 1, "op": "diff_apply", "from": name}
    if args.settings == "random":
        for key, choices in SETTINGS.items():
            op[key] = rng.choice(choices)
    if args.within == "some":
        done = ec.subprocess.run(diff_cmd, stdout=ec.subprocess.PIPE, stderr=ec.subprocess.PIPE, text=True, check=False)
        if done.returncode not in (0, 1):
            raise SystemExit(f"geryon-cli diff failed: {done.stderr[-2000:]}")
        diffs = json.loads(done.stdout)
        op["within"] = some_ranges(rng, diffs, rng.randrange(1, 12))
    ops_file = base / "apply.jsonl"
    ops_file.write_text(json.dumps(op) + "\n")
    (base / "op.json").write_text(json.dumps({k: v for k, v in op.items() if k != "n"} | {"from": ghidra_other}) + "\n")
    print(f"{project.stem}: {label}: {json.dumps({k: v for k, v in op.items() if k not in ('n', 'op', 'from', 'within')})}"
          + (f", {len(op['within'])} ranges" if "within" in op else ""), flush=True)
    native_out = ec.run([str(cli), "edit", "--keep-going", "--check-model", "--from-program", *geryon_from, str(copies["geryon"]), a, str(ops_file)], "geryon-cli edit")
    (base / "geryon.out").write_text(native_out)
    folder, program = a.rsplit("/", 1)
    ghidra_out = ec.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                         str(install / "support" / "analyzeHeadless"), str(copies["ghidra"].parent), project.stem + folder, "-process", program,
                         "-noanalysis", "-scriptPath", str(ec.SCRIPTS), "-postScript", "OracleMerge.java", f"op={base / 'op.json'}", f"other={ghidra_other}",
                         "-log", str(base / "merge.log")], "OracleMerge")
    (base / "ghidra.out").write_text(ghidra_out)
    failed = re.findall(r"failed (\d+) (.*)", native_out)
    # ProgramMergeManager.merge can throw part way (a MemoryAccessException where a range ends
    # inside an instruction whose bytes run on over one it didn't clear), leaving what it did;
    # Geryon's item refuses whole. Both refusing for the same reason is agreement.
    thrown = re.search(r"SCRIPT ERROR:.*?Exception: (.*?)\s*$", ghidra_out, re.M)
    if thrown and "MERGED" not in ghidra_out:
        if failed and failed[0][1].strip() == thrown.group(1).strip():
            print(f"  refused by both: {thrown.group(1)[:200]}", flush=True)
            args.refused += 1
            return True
        args.keep = True
        raise SystemExit(f"OracleMerge threw ({thrown.group(1)[:200]}) where Geryon {'failed: ' + failed[0][1][:200] if failed else 'applied'}; see {base}")
    if "SCRIPT ERROR" in ghidra_out or "ERROR REPORT" in ghidra_out or "MERGED" not in ghidra_out:
        args.keep = True
        raise SystemExit("OracleMerge didn't run: see ghidra.out in " + str(base))
    if failed:
        args.keep = True
        args.failed += 1
        print(f"  Geryon's apply failed: {failed[0][1][:300]}")
        return False
    dumps = {}
    for side, copy in copies.items():
        out = base / f"dump-{side}"
        out.mkdir()
        ec.dump_with_ghidra(install, copy.parent, project.stem, a, out)
        dumps[side] = ec.load_dump(out)
    x, y = dumps["geryon"], dumps["ghidra"]
    if x != y:
        # The records only one side has, by kind, and the first few that differ.
        sx = collections.Counter(json.dumps(r, sort_keys=True) for r in x)
        sy = collections.Counter(json.dumps(r, sort_keys=True) for r in y)
        only_x, only_y = list((sx - sy).elements()), list((sy - sx).elements())
        kinds = collections.Counter(json.loads(r).get("t") for r in only_x + only_y)
        print(f"  the two copies differ: {len(only_x)} records only Geryon's, {len(only_y)} only Ghidra's, by kind {dict(kinds)}")
        for r in only_x[:4]:
            print(f"    geryon: {r[:400]}")
        for r in only_y[:4]:
            print(f"    ghidra: {r[:400]}")
        args.keep = True
        args.failed += 1
        return False
    messages = re.findall(r"> MSG (.*?)\s*(?:\(GhidraScript\))?\s*$", ghidra_out, re.M)
    print(f"  the same: {len(x)} records" + (f"; Ghidra's messages: {messages[:3]}" if messages else ""), flush=True)
    return True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-dir")
    parser.add_argument("--ghidra")
    parser.add_argument("--cli")
    parser.add_argument("--only", default="programs-x86_64-*")
    parser.add_argument("--count", type=int, default=4, help="pairs")
    parser.add_argument("--pairs", choices=("builds", "edited", "both"), default="both")
    parser.add_argument("--edits", type=int, default=150, help="an edited pair's edits")
    parser.add_argument("--settings", choices=("default", "random"), default="default")
    parser.add_argument("--within", choices=("all", "some"), default="all")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--keep-going", action="store_true", help="go on to the next pair after one that differs")
    parser.add_argument("--program", help="only this first program")
    parser.add_argument("--copies", default="copies", help="the working folder's name, so runs needn't wait for each other")
    args = parser.parse_args()
    args.failed = 0
    args.refused = 0
    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    ec.load_archives(cli, install)
    work = corpus / "work" / "merge-check"
    work.mkdir(parents=True, exist_ok=True)
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{ghidra_version(install)}-*") for p in d.glob("*.gpr") if fnmatch.fnmatch(p.stem, args.only))
    if not projects:
        raise SystemExit("no projects")
    rng = random.Random(args.seed)
    rng.shuffle(projects)
    done = 0
    for project in projects:
        if done == args.count:
            break
        programs = dc.programs_of(cli, project)
        targets = [p for p in programs if p == args.program] if args.program else list(programs)
        rng.shuffle(targets)
        for a in targets[:1]:
            stem = a.rsplit("/", 1)[1]
            builds = [p for p in programs if p != a and p.rsplit("/", 1)[1] == stem]
            edited = args.pairs == "edited" or (args.pairs == "both" and (not builds or rng.random() < 0.5))
            if not edited and not builds:
                continue
            ok = check_pair(args, install, cli, project, a, None if edited else rng.choice(builds), rng, work)
            done += 1
            if not ok and not args.keep_going:
                raise SystemExit(f"files kept in {work / args.copies}")
    if not args.keep:
        shutil.rmtree(work / args.copies, ignore_errors=True)
    print(f"{done} programs ran, {args.failed} differ, {args.refused} refused by both" + ("" if args.failed else ": Geryon's Apply is Ghidra's"))
    return 1 if args.failed else 0


if __name__ == "__main__":
    sys.exit(main())
