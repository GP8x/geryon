#!/usr/bin/env python3
"""Checks Geryon's Program Diff against Ghidra's.

Usage:
  diff-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
                [--pairs builds|edited|both] [--edits N] [--seed N] [--keep] [--program PATH]
                [--copies NAME]

Takes pairs of corpus programs and has `geryon-cli diff --json` and Ghidra's ProgramDiff
(OracleProgramDiff.java, getDifferences with a ProgramDiffFilter of each kind alone) say where
they differ; each kind's ranges must be the same, and so must the memory the two find in common
and in one program alone. A pair is either two builds of one program in a project (O0 and O2,
say), or a program and a copy of it given a random list of edits by `geryon-cli edit`
(edit-check.py's), packed as a GZF: Geryon reads the GZF as it is and Ghidra imports it into its
copy of the project, unanalyzed. Only Ghidra's own alignment, the same addresses, is checked:
Ghidra has no other. The corpus itself is never touched: the copies live under <corpus>/work.

Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import pathlib
import random
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

EDIT_CHECK = pathlib.Path(__file__).resolve().parent / "edit-check.py"
# ProgramDiffFilter's primary types in bit order, as `geryon-cli diff` names them.
KINDS = ("program_context", "bytes", "code_units", "eol_comments", "pre_comments", "post_comments", "plate_comments", "repeatable_comments",
         "references", "equates", "labels", "functions", "bookmarks", "properties", "function_tags", "source_map")


def load_edit_check():
    """edit-check.py's helpers: run, records, edit_list, load_archives, SCRIPTS."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("edit_check", EDIT_CHECK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ec = load_edit_check()


def programs_of(cli: pathlib.Path, project: pathlib.Path) -> list[str]:
    listing = ec.run([str(cli), "project", "ls", str(project)], "project ls")
    programs, folder = [], "/"
    for line in listing.splitlines():
        if line.startswith("/"):
            folder = line.strip()
        elif line.strip().endswith("Program"):
            programs.append(folder.rstrip("/") + "/" + line.split()[0])
    return programs


def ranges(text: str) -> list[list[str]]:
    return [r.split("-", 1) for r in text.split(",")] if text else []


def copy_project(project: pathlib.Path, where: pathlib.Path) -> pathlib.Path:
    where.mkdir(parents=True)
    shutil.copy2(project, where / project.name)
    shutil.copytree(project.with_suffix(".rep"), where / f"{project.stem}.rep", symlinks=True)
    return where / project.name


def ghidra_diff(install: pathlib.Path, gpr: pathlib.Path, a: str, b: str, log: pathlib.Path) -> tuple[dict, str]:
    folder, program = a.rsplit("/", 1)
    out = ec.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                  str(install / "support" / "analyzeHeadless"), str(gpr.parent), gpr.stem + folder, "-process", program,
                  "-noanalysis", "-readOnly", "-scriptPath", str(ec.SCRIPTS), "-postScript", "OracleProgramDiff.java", f"other={b}",
                  "-log", str(log)], "OracleProgramDiff")
    if "SCRIPT ERROR" in out or "ERROR REPORT" in out or not re.search(r"MEM only_b", out):
        raise SystemExit(f"OracleProgramDiff didn't run: see {log}\n{out[-2000:]}")
    found = {"kinds": {}, "time": {}, "warning": ""}
    # Each line as analyzeHeadless logs it: "INFO  OracleProgramDiff.java> DIFF 1 … (GhidraScript)".
    for m in re.finditer(r"> (DIFF|TIME|MEM|WARN) (\S+)(?: (.*?))?\s*(?:\(GhidraScript\))?\s*$", out, re.M):
        what, key, rest = m.group(1), m.group(2), m.group(3) or ""
        if what == "DIFF":
            found["kinds"][KINDS[int(key)]] = ranges(rest.strip())
        elif what == "TIME":
            found["time"][KINDS[int(key)]] = int(rest)
        elif what == "MEM":
            found[key] = ranges(rest.strip())
        else:
            found["warning"] = (key + " " + rest).strip()
    return found, out


def compare(pair: str, geryon: dict, ghidra: dict) -> list[str]:
    problems = []
    for key in ("in_common", "only_a", "only_b"):
        if geryon[key] != ghidra[key]:
            problems.append(f"memory {key}: geryon {geryon[key][:6]} ghidra {ghidra[key][:6]}")
    if bool(geryon["warning"]) != bool(ghidra["warning"]):
        problems.append(f"warning: geryon {geryon['warning']!r} ghidra {ghidra['warning']!r}")
    for kind in KINDS:
        x, y = geryon["kinds"].get(kind, []), ghidra["kinds"].get(kind, [])
        if x != y:
            sx, sy = {tuple(r) for r in x}, {tuple(r) for r in y}
            only_x = sorted(sx - sy)[:8]
            only_y = sorted(sy - sx)[:8]
            problems.append(f"{kind}: {len(x)} ranges and {len(y)}; only Geryon's {only_x}; only Ghidra's {only_y}")
    return problems


def check_pair(args, install, cli, project: pathlib.Path, a: str, b: str | None, rng: random.Random, work: pathlib.Path) -> bool:
    """b is another program of the project, or None: a's own copy, edited."""
    base = work / args.copies
    shutil.rmtree(base, ignore_errors=True)
    gpr = copy_project(project, base / "ghidra" / project.stem)
    if b is None:
        # The edited copy: Geryon edits a copy of the project, packs the program as a GZF, and
        # Ghidra imports that into its own copy as /xsrc/<name>.
        edited = copy_project(project, base / "edited" / project.stem)
        dump = ec.records(cli, edited, a)
        ops = ec.edit_list(rng, dump, args.edits)
        ops_file = base / "edits.jsonl"
        ops_file.write_text("".join(json.dumps(o) + "\n" for o in ops))
        out = ec.run([str(cli), "edit", "--keep-going", str(edited), a, str(ops_file)], "geryon-cli edit")
        (base / "edit.out").write_text(out)
        stem = a.rsplit("/", 1)[1]
        gzf = base / f"{stem}.gzf"
        ec.run([str(cli), "export", str(edited), a, "--format", "gzf", "-o", str(gzf)], "geryon-cli export")
        ec.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                str(install / "support" / "analyzeHeadless"), str(gpr.parent), gpr.stem + "/xsrc", "-import", str(gzf), "-noanalysis",
                "-log", str(base / "import.log")], "the GZF import")
        geryon_cmd = [str(cli), "diff", str(gpr), a, "", "--b-target", str(gzf), "--json"]
        other, label = f"/xsrc/{stem}", f"{a} and itself after {len(ops)} edits"
    else:
        geryon_cmd = [str(cli), "diff", str(gpr), a, b, "--json"]
        other, label = b, f"{a} and {b}"
    started = time.monotonic()
    done = subprocess.run(geryon_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    took = time.monotonic() - started
    if done.returncode not in (0, 1) or not done.stdout.startswith("{"):
        raise SystemExit(f"geryon-cli diff failed ({done.returncode}): {done.stderr[-2000:]}")
    geryon = json.loads(done.stdout)
    ghidra, out = ghidra_diff(install, gpr, a, other, base / "diff.log")
    (base / "geryon.json").write_text(done.stdout)
    (base / "ghidra.out").write_text(out)
    problems = compare(label, geryon, ghidra)
    counts = {k: len(v) for k, v in geryon["kinds"].items() if v}
    if problems:
        print(f"{project.stem}: {label} differ:")
        for p in problems:
            print("  " + p[:1500])
        args.keep = True
        args.failed += 1
        return False
    print(f"{project.stem}: {label}: the same ({took:.1f}s against {sum(ghidra['time'].values()) / 1000:.1f}s), ranges {counts}", flush=True)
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
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--keep-going", action="store_true", help="go on to the next pair after one that differs")
    parser.add_argument("--program", help="only this first program")
    parser.add_argument("--copies", default="copies", help="the working folder's name, so runs needn't wait for each other")
    args = parser.parse_args()
    args.failed = 0
    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    ec.load_archives(cli, install)
    work = corpus / "work" / "diff-check"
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
        programs = programs_of(cli, project)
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
    print(f"{done} programs ran, {args.failed} differ" + ("" if args.failed else ": Geryon's Program Diff is Ghidra's"))
    return 1 if args.failed else 0


if __name__ == "__main__":
    sys.exit(main())
