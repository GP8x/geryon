#!/usr/bin/env python3
"""Checks Geryon's XML export against Ghidra's, byte for byte.

Usage:
  xml-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
               [--program PATH] [--sections A,B] [--show N] [--heap SIZE]

Takes the corpus projects' programs, exports each to Ghidra's XML with Ghidra (checks/
XmlExportAll.java, one read-only headless run per project, cached) and with `geryon-cli export
--format xml`, and compares the two files section by section (DATATYPES, MEMORY_MAP, CODE, ...)
and their .bytes files. INFO_SOURCE is left out: it names who wrote the file, with what and when.
`--sections` compares only those (while sections are being ported). Exits 1 when anything
differs. Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
import fnmatch
import hashlib
import os
import pathlib
import re
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

CHECKS = pathlib.Path(__file__).resolve().parent / "checks"


def run(cmd: list[str], what: str) -> str:
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if res.returncode != 0:
        sys.stderr.write(res.stdout[-4000:])
        raise SystemExit(f"error: {what} failed")
    return res.stdout


def programs_of(cli: pathlib.Path, project: pathlib.Path) -> list[str]:
    out, folder = [], "/"
    for line in run([str(cli), "project", "ls", str(project)], "project ls").splitlines():
        if line.startswith("/"):
            folder = line.strip()
        elif line.strip().endswith("Program"):
            out.append(folder.rstrip("/") + "/" + line.split()[0])
    return out


def ghidra_exports(install: pathlib.Path, project: pathlib.Path, out: pathlib.Path, heap: str) -> None:
    """Every program of a project, exported once; kept while the project and the script are as they were."""
    key = hashlib.sha256((CHECKS / "XmlExportAll.java").read_bytes() + str(project).encode() +
                         str(sorted((p.name, p.stat().st_mtime_ns) for p in project.with_suffix(".rep").rglob("*.gbf"))).encode()).hexdigest()
    stamp = out / "ghidra.key"
    if stamp.exists() and stamp.read_text() == key:
        return
    out.mkdir(parents=True, exist_ok=True)
    for f in out.glob("*.xml"):
        f.unlink()
    print(f"exporting {project.stem} with Ghidra...", flush=True)
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=heap)
    cmd = ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=5G", "-p", "MemorySwapMax=0",
           str(install / "support" / "analyzeHeadless"), str(project.parent), project.stem, "-process", "-recursive", "-readOnly",
           "-noanalysis", "-scriptPath", str(CHECKS), "-postScript", "XmlExportAll.java", f"out={out}", "-log", str(out / "headless.log")]
    res = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if res.returncode != 0:
        sys.stderr.write(res.stdout[-3000:])
        raise SystemExit("error: analyzeHeadless failed")
    stamp.write_text(key)


SECTION = re.compile(r"^    <([A-Z_]+)[ />]")


def sections(text: str) -> collections.OrderedDict[str, list[str]]:
    """The file split at PROGRAM's children; the DTD and PROGRAM's own line are "HEAD"."""
    out: collections.OrderedDict[str, list[str]] = collections.OrderedDict()
    name = "HEAD"
    out[name] = []
    for line in text.split("\n"):
        m = SECTION.match(line)
        if m:
            name = m.group(1)
            out.setdefault(name, [])
        out[name].append(line)
    out.pop("INFO_SOURCE", None)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", default="*", help="projects whose names match")
    ap.add_argument("--count", type=int, default=0, help="programs at most (0: all)")
    ap.add_argument("--program", help="only this program (its project path)")
    ap.add_argument("--sections", help="compare only these sections, comma-separated (HEAD for the DTD and PROGRAM line)")
    ap.add_argument("--show", type=int, default=3, help="differing lines shown per section")
    ap.add_argument("--heap", default="3G")
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    work = corpus / "work" / "xml-check"
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{ghidra_version(install)}-*") for p in d.glob("*.gpr")
                      if fnmatch.fnmatch(p.stem, args.only))
    wanted = set(args.sections.split(",")) if args.sections else None
    checked = equal = 0
    kinds: collections.Counter[str] = collections.Counter()
    for project in projects:
        programs = programs_of(cli, project)
        if args.program:
            programs = [p for p in programs if p == args.program]
        if not programs:
            continue
        java_dir = work / project.stem / "ghidra"
        ghidra_exports(install, project, java_dir, args.heap)
        mine_dir = work / project.stem / "geryon"
        mine_dir.mkdir(parents=True, exist_ok=True)
        for program in programs:
            if args.count and checked == args.count:
                break
            name = program[1:].replace("/", "__")
            theirs = java_dir / (name + ".xml")
            if not theirs.exists():
                print(f"{project.stem}{program}: Ghidra wrote no XML")
                kinds["no ghidra export"] += 1
                continue
            mine = mine_dir / (name + ".xml")
            res = subprocess.run([str(cli), "export", str(project), program, "--format", "xml", "-o", str(mine)],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
            checked += 1
            if res.returncode != 0:
                print(f"{project.stem}{program}: geryon-cli export failed: {res.stdout.strip()[-300:]}")
                kinds["export failed"] += 1
                continue
            a = sections(theirs.read_text(encoding="utf-8", errors="replace"))
            b = sections(mine.read_text(encoding="utf-8", errors="replace"))
            bad = []
            for sec in list(a) + [s for s in b if s not in a]:
                if wanted is not None and sec not in wanted:
                    continue
                x, y = a.get(sec, []), b.get(sec, [])
                if x == y:
                    continue
                bad.append(sec)
                kinds[sec] += 1
                first = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
                print(f"{project.stem}{program}: {sec} differs at its line {first + 1} ({len(x)} lines and {len(y)})")
                for i in range(first, min(first + args.show, max(len(x), len(y)))):
                    print(f"    ghidra: {x[i] if i < len(x) else '(none)'}"[:300])
                    print(f"    geryon: {y[i] if i < len(y) else '(none)'}"[:300])
            if wanted is None or "BYTES" in wanted:
                tb, mb = theirs.with_suffix(".bytes"), mine.with_suffix(".bytes")
                if tb.exists() != mb.exists() or (tb.exists() and tb.read_bytes() != mb.read_bytes()):
                    bad.append("BYTES")
                    kinds["BYTES"] += 1
                    print(f"{project.stem}{program}: the .bytes files differ")
            if not bad:
                equal += 1
        if args.count and checked == args.count:
            break
    for sec, n in kinds.most_common():
        print(f"{n:5d}  {sec}")
    print(f"{equal} of {checked} programs' XML equal" + (f" in {args.sections}" if args.sections else ""))
    return 0 if equal == checked else 1


if __name__ == "__main__":
    sys.exit(main())
