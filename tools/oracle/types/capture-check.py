#!/usr/bin/env python3
"""The Capture Function Data Types check: a program's functions captured into an archive.

For each corpus program, a new archive (`geryon-cli types new`) gets its functions' signatures
twice: once through `geryon-cli types apply` with a function_capture item whose `from` is the
program (--from-program), once through Ghidra's CaptureFunctionDataTypesCmd over the program's
memory (OracleTypes.java's capture mode). Ghidra then dumps both archives and the dumps must be
equal. The corpus is never opened in place: each project is copied to the work directory first.

    python3 -I tools/oracle/types/capture-check.py
    python3 -I tools/oracle/types/capture-check.py --projects 'pe-pdb-*' --count 4

Headless Ghidra runs with private configuration and cache folders under the work directory.
Standard library only.
"""

import argparse
import fnmatch
import json
import os
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import REPO, corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = REPO / "tools" / "oracle" / "java"

# Projects with functions of many kinds: DWARF and PDB signatures, conventions, varargs, classes.
DEFAULT_PROJECTS = ["programs-x86_64-linux-gnu-*", "programs-i686-linux-gnu-*", "programs-i686-w64-mingw32-*", "programs-aarch64-linux-gnu-*",
                    "pe-pdb-*", "dwarf-variants-*", "variadic-*", "objc-x86_64-*", "macho-arm64-*", "programs-mips-elf-*", "programs-powerpc-elf-*"]


def programs_in(rep: pathlib.Path) -> list[str]:
    """The paths of the files a project holds, from its idata index ("/folder" lines, then "  id:name:…")."""
    out, folder = [], "/"
    for line in (rep / "idata" / "~index.dat").read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("/"):
            folder = line
        elif line.startswith("  ") and ":" in line:
            name = line.strip().split(":")[1]
            out.append(folder.rstrip("/") + "/" + name)
    return out


def lines(path: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def records(path: pathlib.Path, own: str) -> dict:
    out = {}
    for r in lines(path):
        if r.get("source_archive") == own:
            r["source_archive"] = "<this archive>"
        out[(r["t"], r.get("path"))] = r
    return out


def check(args, install: pathlib.Path, cli: pathlib.Path, work: pathlib.Path, gpr: pathlib.Path, program: str) -> int:
    """Both capture `program` (of the copied project `gpr`) into new archives; the number of differences."""
    base = work / "base.gdt"
    base.unlink(missing_ok=True)
    subprocess.run([str(cli), "types", "new", str(base)], check=True)
    theirs, ours = work / "ghidra.gdt", work / "geryon.gdt"
    shutil.copyfile(base, theirs)
    shutil.copyfile(base, ours)
    changes = work / "changes.jsonl"
    changes.write_text(json.dumps({"op": "function_capture", "from": program}) + "\n")
    run = subprocess.run([str(cli), "types", "apply", str(ours), str(changes), "-o", str(ours), "--from-program", str(gpr), program],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ours_ok = run.returncode == 0
    out = work / "ghidra-out"
    shutil.rmtree(out, ignore_errors=True)
    (work / "capture.txt").write_text(f"{theirs}\n")
    (work / "files.txt").write_text(f"{theirs}\n{ours}\n")
    folder, name = program.rsplit("/", 1)
    env = dict(os.environ, XDG_CONFIG_HOME=str(work / "xdg" / "config"), XDG_CACHE_HOME=str(work / "xdg" / "cache"))
    cmd = [str(install / "support" / "analyzeHeadless"), str(gpr.parent), gpr.stem + folder, "-process", name, "-readOnly", "-noanalysis",
           "-scriptPath", str(ORACLE_JAVA), "-preScript", "OracleTypes.java", f"capture={work / 'capture.txt'}", f"files={work / 'files.txt'}",
           f"out={out}", "-log", str(work / "ghidra.log")]
    g = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    if g.returncode != 0 or not (out / "ghidra.jsonl").is_file():
        print(f"{program}: Ghidra failed:\n{g.stdout[-3000:]}")
        return 1
    if not ours_ok:
        print(f"{program}: geryon-cli types apply failed ({run.returncode}):\n{run.stdout[-2000:]}")
        return 1
    gr, yr = records(out / "ghidra.jsonl", "ghidra"), records(out / "geryon.jsonl", "geryon")
    gr.pop(("archive", None), None)
    yr.pop(("archive", None), None)
    only_g, only_y = sorted(gr.keys() - yr.keys(), key=str), sorted(yr.keys() - gr.keys(), key=str)
    differing = sorted((k for k in gr.keys() & yr.keys() if gr[k] != yr[k]), key=str)
    for k in only_g[:args.show]:
        print(f"  only Ghidra's: {k}")
    for k in only_y[:args.show]:
        print(f"  only Geryon's: {k}")
    for k in differing[:args.show]:
        print(f"  differs: {k}\n    Ghidra: {json.dumps(gr[k])[:600]}\n    Geryon: {json.dumps(yr[k])[:600]}")
    problems = len(only_g) + len(only_y) + len(differing)
    captured = sum(1 for k in gr if k[0] == "type" and k[1].startswith("/_CAPTURED_FROM_"))
    print(f"{gpr.stem} {program}: {captured} captured, {len(gr)} records; {'equal' if problems == 0 else f'{problems} differences'}", flush=True)
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--projects", nargs="+", default=DEFAULT_PROJECTS, help="Corpus project name globs (default: a mix of formats)")
    ap.add_argument("--count", type=int, default=24, help="Programs at most (default 24)")
    ap.add_argument("--only", default="*", help="Program path glob within each project (default: every program)")
    ap.add_argument("--per-project", type=int, default=3, help="Programs at most from each project (default 3)")
    ap.add_argument("--corpus-dir", help="The corpus (default: GERYON_CORPUS_DIR or ~/geryon-corpus)")
    ap.add_argument("--ghidra", help="Ghidra install (default: GHIDRA_INSTALL_DIR or the newest /opt/ghidra_*)")
    ap.add_argument("--cli", type=pathlib.Path, help="geryon-cli (default: the newest build)")
    ap.add_argument("--work", help="Scratch directory (default: ~/.cache/geryon/types-capture-check)")
    ap.add_argument("--show", type=int, default=5, help="Differences shown a program (default 5)")
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    cli = args.cli or default_cli()
    work = work_root(args.work, "types-capture-check")
    projects_dir = next((corpus_dir(args.corpus_dir) / "projects").glob("ghidra-*"))
    chosen: list[pathlib.Path] = []
    for pattern in args.projects:
        chosen += sorted(p for p in projects_dir.glob("*.gpr") if fnmatch.fnmatch(p.stem, pattern) and p not in chosen)
    ran, failed = 0, []
    for gpr in chosen:
        if ran >= args.count:
            break
        copy = work / "projects"
        shutil.rmtree(copy, ignore_errors=True)
        copy.mkdir(parents=True)
        shutil.copyfile(gpr, copy / gpr.name)
        shutil.copytree(gpr.with_suffix(".rep"), copy / (gpr.stem + ".rep"))
        programs = [p for p in programs_in(copy / (gpr.stem + ".rep")) if fnmatch.fnmatch(p, args.only)]
        for program in programs[:args.per_project]:
            if ran >= args.count:
                break
            ran += 1
            if check(args, install, cli, work, copy / gpr.name, program):
                failed.append(f"{gpr.stem}:{program}")
        shutil.rmtree(copy, ignore_errors=True)
    print(f"{ran} programs ran; {'all equal' if not failed else 'differ: ' + ' '.join(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
