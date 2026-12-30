#!/usr/bin/env python3
"""Builds the fixture projects the project parity check uses besides the corpus.

Usage: make-fixtures.py [--corpus-dir DIR] [--ghidra DIR] [--force]

Writes <corpus>/fixtures/ghidra-<version>-<rev8>/:
  fixture.gpr            headless Ghidra imports a corpus program, then
                         java/MakeFixtureProject.java adds unusual names, links, an
                         archive, user data, moves, copies and a deletion
  v0/fixture.gpr         the same project with an IndexedV0 index (no file ids)
  journal/fixture.gpr    an older index plus a ~journal.dat that replays to the same tree
  mangled/fixture.gpr    the pre-index layout: directories and mangled item names
  damaged/fixture.gpr    an unreadable property file and a hidden temporary item
  fixture.gar            the first project archived by Ghidra's own ArchiveTask
Ghidra must read every variant; parity.py compares Geryon's listings with Ghidra's.
Run with `python3 -I`; only the standard library is used.
"""

import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(HERE.parent))
from common import corpus_dir, ghidra_install, ghidra_version  # noqa: E402

NAME = "fixture"


def revision(install: pathlib.Path) -> str:
    for line in (install / "Ghidra" / "application.properties").read_text().splitlines():
        if line.startswith("application.revision.ghidra="):
            return line.split("=", 1)[1].strip()[:8]
    return "unknown"


def mangle(name: str) -> str:
    out = []
    for c in name:
        if c == "_":
            out.append("__")
        elif c.isupper():
            out.append("_" + c.lower())
        else:
            out.append(c)
    return "".join(out)


def escape_hidden(name: str) -> str:
    n = len(name) - len(name.lstrip("~"))
    return "~" * n + name


def read_index(idata: pathlib.Path):
    """[(folder, [(storage, name, file_id)])] in index order, plus the trailer lines."""
    folders, trailer = [], []
    for line in (idata / "~index.dat").read_text(encoding="utf-8").splitlines():
        if line.startswith("VERSION="):
            continue
        if line.startswith(("NEXT-ID:", "MD5:")):
            trailer.append(line)
        elif line.startswith("/"):
            folders.append((line, []))
        else:
            storage, rest = line[2:].split(":", 1)
            name, _, file_id = rest.partition(":")
            folders[-1][1].append((storage, name, file_id))
    return folders, trailer


def write_index(idata: pathlib.Path, folders, trailer, version: int | None):
    lines = [] if version is None else [f"VERSION={version}"]
    for path, items in folders:
        lines.append(path)
        for storage, name, file_id in items:
            lines.append(f"  {storage}:{name}" + (f":{file_id}" if version == 1 and file_id else ""))
    (idata / "~index.dat").write_text("\n".join(lines + trailer) + "\n", encoding="utf-8")


def copy_project(src: pathlib.Path, dst_dir: pathlib.Path) -> pathlib.Path:
    dst_dir.mkdir(parents=True)
    shutil.copy2(src / f"{NAME}.gpr", dst_dir / f"{NAME}.gpr")
    shutil.copytree(src / f"{NAME}.rep", dst_dir / f"{NAME}.rep")
    return dst_dir / f"{NAME}.rep" / "idata"


def make_v0(base: pathlib.Path, out: pathlib.Path):
    idata = copy_project(base, out / "v0")
    folders, trailer = read_index(idata)
    write_index(idata, folders, trailer, None)


def make_journal(base: pathlib.Path, out: pathlib.Path):
    """Moves the Links folder, one item and a file id out of the index into the journal."""
    idata = copy_project(base, out / "journal")
    folders, trailer = read_index(idata)
    journal = []
    kept = []
    for path, items in folders:
        if path == "/Links" or path.startswith("/Links/"):
            journal.append(f"FADD:{path}")
            for storage, name, _ in items:
                journal.append(f"IADD:{storage}:{path}/{name}")
            continue
        kept.append((path, items))
    # A folder added then renamed, an item moved through it and back, a file id set.
    journal += ["FADD:/scratch", "FMV:/scratch:/scratch2", "FDEL:/scratch2"]
    for path, items in kept:
        if items and path != "/":
            storage, name, file_id = items[0]
            journal += [f"FADD:/tmp-move", f"IMV:{path}/{name}:/tmp-move/{name}",
                        f"IMV:/tmp-move/{name}:{path}/{name}", "FDEL:/tmp-move"]
            items[0] = (storage, name, "")
            journal.append(f"IDSET:{path}/{name}:{file_id}")
            break
    write_index(idata, kept, trailer, 1)
    (idata / "~journal.dat").write_text("\n".join(journal) + "\n", encoding="utf-8")


def make_mangled(base: pathlib.Path, out: pathlib.Path):
    """The layout Ghidra used before the index: one directory per folder."""
    idata = copy_project(base, out / "mangled")
    folders, _ = read_index(idata)
    staging = idata.parent / "idata.mangled"
    staging.mkdir()
    for path, items in folders:
        rel = "/".join(escape_hidden(e) for e in path.split("/")[1:]) if path != "/" else ""
        d = staging / mangle(rel) if rel else staging
        d.mkdir(parents=True, exist_ok=True)
        for storage, name, _ in items:
            src_dir = idata / storage[-3:-1]
            stem = mangle(escape_hidden(name))
            shutil.move(src_dir / f"{storage}.prp", d / f"{stem}.prp")
            data = src_dir / f"~{storage}.db"
            if data.exists():
                shutil.move(data, d / f"~{escape_hidden(stem)}.db")
    shutil.rmtree(idata)
    staging.rename(idata)


def make_damaged(base: pathlib.Path, out: pathlib.Path):
    idata = copy_project(base, out / "damaged")
    folders, trailer = read_index(idata)
    # (A missing property file isn't here: Ghidra's read-only view fails on one, because it
    # tries to remove the item. Geryon skips it; db_test-style unit tests cover that.)
    bad_storage = next(it for p, its in folders for it in its if p.startswith("/Names/"))[0]
    (idata / bad_storage[-3:-1] / f"{bad_storage}.prp").write_text("<FILE_INFO><BASIC_INFO>", encoding="utf-8")
    # A temporary item, as Ghidra names them while saving: hidden from listings.
    root_items = next(its for p, its in folders if p == "/")
    storage, name, file_id = next(it for p, its in folders for it in its)
    root_items.append((storage, ".ghidra.tmp-save", file_id))
    write_index(idata, folders, trailer, 1)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    install = ghidra_install(args.ghidra)
    version = ghidra_version(install)
    corpus = corpus_dir(args.corpus_dir)
    out = corpus / "fixtures" / f"ghidra-{version}-{revision(install)}"
    if out.exists():
        if not args.force:
            print(f"{out} exists (use --force to rebuild)")
            return 0
        shutil.rmtree(out)
    manifest = json.loads((corpus / "manifest.json").read_text())
    binary = next(corpus / "bin" / b["path"] for b in manifest["binaries"]
                  if b["path"] == "programs/x86_64-linux-gnu/O2g/hello")
    out.mkdir(parents=True)
    # Import first, so the script runs on a stored program it can copy, move and link.
    headless = [str(install / "support" / "analyzeHeadless"), str(out), NAME]
    for step in (["-import", str(binary), "-noanalysis"],
                 ["-process", binary.name, "-noanalysis", "-scriptPath", str(HERE / "java"),
                  "-postScript", "MakeFixtureProject.java"],
                 ["-process", binary.name, "-noanalysis", "-readOnly", "-scriptPath", str(HERE / "java"),
                  "-postScript", "ArchiveFixture.java", str(out / f"{NAME}.gar")]):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(headless + step + ["-log", str(pathlib.Path(tmp) / "headless.log")],
                                  capture_output=True, text=True)
        if proc.returncode != 0 or "SCRIPT ERROR" in proc.stdout or "ERROR" in proc.stdout.split("REPORT")[-1]:
            print(proc.stdout[-4000:], file=sys.stderr)
            shutil.rmtree(out, ignore_errors=True)
            return 1
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        base = pathlib.Path(tmp) / "base"
        base.mkdir()
        shutil.copy2(out / f"{NAME}.gpr", base)
        shutil.copytree(out / f"{NAME}.rep", base / f"{NAME}.rep")
        for make in (make_v0, make_journal, make_mangled, make_damaged):
            make(base, out)
    print(f"fixture projects in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
