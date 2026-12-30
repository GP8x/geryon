#!/usr/bin/env python3
"""Checks that a GZF goes between Ghidra and Geryon both ways unchanged.

Usage:
  gzf-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
               [--program PATH] [--show N]

For each program taken from the corpus projects:
  - Geryon to Ghidra: `geryon-cli export --format gzf`, imported by Ghidra (analyzeHeadless -import,
    GzfLoader) into a project of its own;
  - Ghidra to Geryon: Ghidra's GZF exporter (checks/GzfExportAll.java), imported by
    `geryon-cli import` into a project Geryon makes;
and each import is dumped by Ghidra (OracleDump.java, the program reopened read-only) and compared
with the dump of the program it came from. Then Ghidra's GZF is copied under another name and
imported by both: each names the program for the file, less ".gzf" (GzfLoader.getPreferredFileName). Comment history dates are left out, as edit-check.py
leaves them out. Exits 1 when anything differs. Run with `python3 -I`; only the standard library is
used.
"""

from __future__ import annotations

import argparse
import fnmatch
import gzip
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import REPO, corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

SCRIPTS = REPO / "tools" / "oracle" / "java"
CHECKS = REPO / "tools" / "oracle" / "checks"


def run(cmd: list[str], what: str) -> str:
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if res.returncode != 0:
        sys.stderr.write(res.stdout[-4000:])
        raise SystemExit(f"error: {what} failed")
    return res.stdout


def headless(install: pathlib.Path, project_dir: pathlib.Path, project_name: str, args: list[str], log: pathlib.Path, what: str) -> str:
    return run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                str(install / "support" / "analyzeHeadless"), str(project_dir), project_name, *args, "-log", str(log)], what)


def dump(install: pathlib.Path, project_dir: pathlib.Path, project_name: str, program: str, out: pathlib.Path) -> list[dict]:
    """OracleDump of a program, reopened read-only; comment history dates left out."""
    out.mkdir(parents=True, exist_ok=True)
    folder, name = program.rsplit("/", 1)
    headless(install, project_dir, project_name + folder, ["-process", name, "-noanalysis", "-readOnly", "-scriptPath", str(SCRIPTS),
                                                            "-postScript", "OracleDump.java", "phase=reopen", f"out={out}", "settings=1"],
             out.with_suffix(".log"), "OracleDump")
    files = list(out.rglob("reopen.jsonl.gz"))
    if len(files) != 1:
        raise SystemExit(f"no dump in {out}")
    rows = []
    with gzip.open(files[0], "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("t") == "comhist":
                r.pop("date", None)
            rows.append(r)
    return rows


def programs_of(cli: pathlib.Path, project: pathlib.Path) -> list[str]:
    out, folder = [], "/"
    for line in run([str(cli), "project", "ls", str(project)], "project ls").splitlines():
        if line.startswith("/"):
            folder = line.strip()
        elif line.strip().endswith("Program"):
            out.append(folder.rstrip("/") + "/" + line.split()[0])
    return out


def compare(what: str, a: list[dict], b: list[dict], show: int) -> bool:
    if a == b:
        return True
    shown = 0
    for x, y in zip(a, b):
        if x != y:
            print(f"    original: {json.dumps(x)[:300]}")
            print(f"    {what}: {json.dumps(y)[:300]}")
            shown += 1
            if shown == show:
                break
    print(f"    records: {len(a)} and {len(b)}")
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", default="programs-x86_64-*")
    ap.add_argument("--count", type=int, default=3)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--program", help="only this program (its project path)")
    ap.add_argument("--show", type=int, default=3)
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    work = corpus / "work" / "gzf-check"
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{ghidra_version(install)}-*") for p in d.glob("*.gpr")
                      if fnmatch.fnmatch(p.stem, args.only))
    rng = random.Random(args.seed)
    rng.shuffle(projects)
    checked = equal = 0
    for project in projects:
        if checked == args.count:
            break
        programs = programs_of(cli, project)
        if args.program:
            programs = [p for p in programs if p == args.program]
        if not programs:
            continue
        program = rng.choice(programs)
        name = program.rsplit("/", 1)[1]
        base = work / "run"
        shutil.rmtree(base, ignore_errors=True)
        base.mkdir(parents=True)
        print(f"{project.stem}{program}", flush=True)
        original = dump(install, project.parent, project.stem, program, base / "dump-original")

        # Geryon's GZF, imported by Ghidra.
        ours = base / f"{name}.gzf"
        run([str(cli), "export", str(project), program, "--format", "gzf", "-o", str(ours)], "geryon-cli export")
        (base / "ghidra-side").mkdir()
        headless(install, base / "ghidra-side", "fromgeryon", ["-import", str(ours), "-noanalysis"], base / "import.log", "Ghidra's import")
        a = dump(install, base / "ghidra-side", "fromgeryon", "/" + name, base / "dump-ghidra-import")
        ok_a = compare("Ghidra's import of Geryon's GZF", original, a, args.show)

        # Ghidra's GZF, imported by Geryon.
        packed = base / "packed"
        folder = program.rsplit("/", 1)[0]
        headless(install, project.parent, project.stem + folder, ["-process", name, "-noanalysis", "-readOnly", "-scriptPath", str(CHECKS),
                                                                  "-postScript", "GzfExportAll.java", f"out={packed}"], base / "export.log", "Ghidra's export")
        theirs = next(packed.glob("*.gzf"))
        (base / "geryon-side").mkdir()
        run([str(cli), "project", "create", str(base / "geryon-side"), "fromghidra"], "geryon-cli project create")
        run([str(cli), "import", str(base / "geryon-side" / "fromghidra.gpr"), str(theirs), "--name", name], "geryon-cli import")
        b = dump(install, base / "geryon-side", "fromghidra", "/" + name, base / "dump-geryon-import")
        ok_b = compare("Geryon's import of Ghidra's GZF", original, b, args.show)

        # Named for the file, not as it's packed.
        renamed = base / f"renamed-{name}.gzf"
        shutil.copy2(theirs, renamed)
        headless(install, base / "ghidra-side", "fromgeryon", ["-import", str(renamed), "-noanalysis"], base / "import-renamed.log", "Ghidra's import of a renamed GZF")
        run([str(cli), "import", str(base / "geryon-side" / "fromghidra.gpr"), str(renamed)], "geryon-cli import of a renamed GZF")
        want = f"/renamed-{name}"
        ok_c = want in programs_of(cli, base / "ghidra-side" / "fromgeryon.gpr") and want in programs_of(cli, base / "geryon-side" / "fromghidra.gpr")
        if not ok_c:
            print(f"  a renamed GZF isn't {want} on both sides", flush=True)

        checked += 1
        if ok_a and ok_b and ok_c:
            equal += 1
            print(f"  both ways the same ({len(original)} records)", flush=True)
        else:
            print(f"  differs: Geryon to Ghidra {'same' if ok_a else 'DIFFERS'}; Ghidra to Geryon {'same' if ok_b else 'DIFFERS'}; "
                  f"a renamed GZF's name {'same' if ok_c else 'DIFFERS'}; files in {base}")
            return 1
    print(f"{equal} of {checked} programs go both ways unchanged")
    return 0 if equal == checked else 1


if __name__ == "__main__":
    sys.exit(main())
