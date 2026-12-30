#!/usr/bin/env python3
"""Checks the common containers against the standard tools.

Every container in the samples is listed and read by `geryon-cli fs --json`, and the same by the
standard tool for its format: Python's zipfile, tarfile, gzip, bz2, lzma and compression.zstd, and
`cpio -i` for cpio. Each file's path (made relative and normalized, a repeated path keeping its last
entry, as extracting it does) and the SHA-256 of its bytes are compared, a link's being its target's;
a device, FIFO or socket is listed with no bytes. 7z has no standard tool here: containers_test
checks it against archives made from known files.

The samples: ones made here from benign files (zip methods; tar formats, compressed, with links,
long names and a sparse file; cpio newc and odc with hard links; multi-member gzip; each
compression alone), the Ghidra install's zips and jars, and host files given by path (referenced,
never copied).

Usage:
  container-check.py [--cli PATH] [--ghidra DIR] [--host GLOB ...] [--limit N] [--keep]
"""
from __future__ import annotations

import argparse
import bz2
import compression.zstd as zstd
import glob
import gzip
import hashlib
import io
import json
import lzma
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install  # noqa: E402

DIR = "dir"
NO_BYTES = "no bytes"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def normalize(path: str) -> str:
    parts: list[str] = []
    for p in path.split("/"):
        if p == "..":
            if parts:
                parts.pop()
        elif p and p != ".":
            parts.append(p)
    return "/" + "/".join(parts) if parts else ""


def with_parents(files: dict[str, str]) -> dict[str, str]:
    out = dict(files)
    for path in files:
        d = path.rsplit("/", 1)[0]
        while d:
            out.setdefault(d, DIR)
            d = d.rsplit("/", 1)[0]
    return out


# --- the standard tools' view -------------------------------------------------------------

def zip_view(path: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            p = normalize(info.filename)
            if not p:
                continue
            out[p] = DIR if info.is_dir() else sha(z.read(info))
    return with_parents(out)


def tar_view(path: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    with tarfile.open(path) as t:
        members = t.getmembers()
        by_path = {normalize(m.name): m for m in members}
        for m in members:
            p = normalize(m.name)
            if not p:
                continue
            if m.isdir():
                out[p] = DIR
            elif m.issym():
                target = normalize(m.linkname if m.linkname.startswith("/") else p.rsplit("/", 1)[0] + "/" + m.linkname)
                hops = 0
                while target in by_path and by_path[target].issym() and hops < 40:
                    t2 = by_path[target]
                    target = normalize(t2.linkname if t2.linkname.startswith("/") else target.rsplit("/", 1)[0] + "/" + t2.linkname)
                    hops += 1
                out[p] = sha(t.extractfile(by_path[target]).read()) if target in by_path and by_path[target].isfile() else NO_BYTES
            elif m.isfile() or m.islnk():
                f = t.extractfile(m)
                out[p] = sha(f.read()) if f is not None else NO_BYTES
            else:
                out[p] = NO_BYTES
    return with_parents(out)


def cpio_view(path: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as d:
        with open(path, "rb") as f:
            subprocess.run(["cpio", "-idm", "--no-absolute-filenames", "--quiet"], stdin=f, cwd=d, check=True, capture_output=True)
        root = pathlib.Path(d)
        for p in sorted(root.rglob("*")):
            rel = "/" + p.relative_to(root).as_posix()
            if p.is_symlink():
                target = p.resolve()
                out[rel] = sha(target.read_bytes()) if target.is_file() and root in target.parents else NO_BYTES
            elif p.is_dir():
                out[rel] = DIR
            elif p.is_file():
                out[rel] = sha(p.read_bytes())
            else:
                out[rel] = NO_BYTES
    return out


SINGLE = {".gz": (gzip.decompress, ""), ".tgz": (gzip.decompress, ".tar"), ".bz2": (bz2.decompress, ""), ".xz": (lzma.decompress, ""),
          ".zst": (zstd.decompress, "")}


def single_view(path: pathlib.Path) -> dict[str, str]:
    for suffix, (decompress, replacement) in SINGLE.items():
        if path.name.lower().endswith(suffix):
            name = path.name[: -len(suffix)] + replacement
            return {"/" + name: sha(decompress(path.read_bytes()))}
    raise ValueError(f"no decompressor for {path.name}")


def reference(path: pathlib.Path, kind: str) -> dict[str, str]:
    return {"zip": zip_view, "tar": tar_view, "cpio": cpio_view, "single": single_view}[kind](path)


# --- Geryon's view --------------------------------------------------------------------------

def geryon_view(cli: pathlib.Path, path: pathlib.Path) -> tuple[str | None, dict[str, str]]:
    run = subprocess.run([str(cli), "fs", "--json", str(path)], capture_output=True, text=True)
    if run.returncode != 0 or not run.stdout.strip():
        return None, {}
    r = json.loads(run.stdout.splitlines()[0])
    out = {}
    for e in r["entries"]:
        if e["directory"]:
            out[e["path"]] = DIR
        elif "sha256" in e:
            out[e["path"]] = e["sha256"]
        else:
            out[e["path"]] = NO_BYTES
    return r["type"], out


# --- samples --------------------------------------------------------------------------------

def make_samples(work: pathlib.Path) -> list[tuple[pathlib.Path, str]]:
    src = work / "src"
    (src / "dir" / "sub").mkdir(parents=True)
    (src / "a.txt").write_bytes(b"hello\n")
    (src / "dir" / "b.txt").write_bytes(b"second\n" * 100)
    shutil.copyfile("/usr/bin/true", src / "dir" / "sub" / "true")
    os.symlink("../a.txt", src / "dir" / "link.txt")
    os.link(src / "a.txt", src / "dir" / "hard.txt")
    (src / ("long-" + "n" * 120 + ".txt")).write_bytes(b"a long name\n")
    sparse = src / "sparse.bin"
    with open(sparse, "wb") as f:
        f.write(b"start")
        f.seek(3 << 20)
        f.write(b"end")
    out: list[tuple[pathlib.Path, str]] = []
    s = work / "samples"
    s.mkdir()
    for method, name in [(zipfile.ZIP_STORED, "stored"), (zipfile.ZIP_DEFLATED, "deflate"), (zipfile.ZIP_BZIP2, "bzip2"), (zipfile.ZIP_LZMA, "lzma")]:
        p = s / f"{name}.zip"
        with zipfile.ZipFile(p, "w", compression=method) as z:
            for f in sorted(src.rglob("*")):
                if f.is_symlink() or f.name == "sparse.bin":
                    continue
                z.write(f, f.relative_to(src).as_posix())
            z.writestr("dir/../top.txt", b"climbed\n")
        out.append((p, "zip"))
    for fmt, fname in [(tarfile.USTAR_FORMAT, "ustar"), (tarfile.GNU_FORMAT, "gnu"), (tarfile.PAX_FORMAT, "pax")]:
        for mode, ext in [("w", ".tar"), ("w:gz", ".tar.gz"), ("w:bz2", ".tar.bz2"), ("w:xz", ".tar.xz"), ("w:zst", ".tar.zst")]:
            p = s / f"{fname}{ext}"
            with tarfile.open(p, mode, format=fmt) as t:
                for f in sorted(src.rglob("*")):
                    if fmt == tarfile.USTAR_FORMAT and len(f.relative_to(src).as_posix()) > 100:
                        continue  # ustar can't hold it
                    t.add(f, arcname="./" + f.relative_to(src).as_posix(), recursive=False)
            out.append((p, "tar"))
    p = s / "sparse.tar"
    subprocess.run(["tar", "--sparse", "-cf", str(p), "-C", str(src), "sparse.bin", "a.txt"], check=True)
    out.append((p, "tar"))
    for fmt in ("newc", "odc"):
        p = s / f"{fmt}.cpio"
        names = "\n".join(sorted(f.relative_to(src).as_posix() for f in src.rglob("*"))) + "\n"
        with open(p, "wb") as f:
            subprocess.run(["cpio", "-o", "-H", fmt, "--quiet"], input=names.encode(), stdout=f, cwd=src, check=True)
        out.append((p, "cpio"))
    data = (src / "dir" / "sub" / "true").read_bytes()
    for ext, compress in [(".gz", gzip.compress), (".bz2", bz2.compress), (".xz", lzma.compress), (".zst", zstd.compress)]:
        p = s / f"true{ext}"
        p.write_bytes(compress(data))
        out.append((p, "single"))
    p = s / "members.gz"  # two gzip members, as `cat a.gz b.gz` makes: gunzip gives both
    p.write_bytes(gzip.compress(b"first member\n") + gzip.compress(b"second member\n"))
    out.append((p, "single"))
    return out


def install_samples(install: pathlib.Path, limit: int) -> list[tuple[pathlib.Path, str]]:
    found = sorted(install.rglob("*.zip")) + sorted(install.rglob("*.jar"))
    found = [f for f in found if f.stat().st_size <= 64 << 20]
    return [(f, "zip") for f in found[:limit]]


def host_samples(patterns: list[str], limit: int) -> list[tuple[pathlib.Path, str]]:
    out = []
    for pattern in patterns:
        for f in sorted(glob.glob(pattern))[:limit]:
            p = pathlib.Path(f)
            name = p.name.lower()
            kind = "zip" if name.endswith((".zip", ".jar")) else "tar" if ".tar" in name or name.endswith((".tgz",)) else \
                "cpio" if name.endswith(".cpio") else "single" if any(name.endswith(s) for s in SINGLE) else None
            if kind and p.is_file():
                out.append((p, kind))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cli")
    ap.add_argument("--ghidra")
    ap.add_argument("--corpus-dir")
    ap.add_argument("--host", action="append", default=[], help="a glob of host files to check too (referenced, not copied)")
    ap.add_argument("--limit", type=int, default=400, help="the most install or host files of each glob")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    work = corpus_dir(args.corpus_dir) / "work" / "container-check"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    samples = make_samples(work) + install_samples(ghidra_install(args.ghidra), args.limit) + host_samples(args.host, args.limit)
    equal = differ = 0
    for path, kind in samples:
        try:
            theirs = reference(path, kind)
        except Exception as e:  # noqa: BLE001 - the standard tool can't read it: not a sample
            print(f"skipped {path}: {type(e).__name__}: {e}")
            continue
        typ, mine = geryon_view(cli, path)
        if mine == theirs:
            equal += 1
            continue
        differ += 1
        print(f"DIFFERS {path} ({typ or 'not opened'}):")
        for p in sorted(set(mine) | set(theirs)):
            if mine.get(p) != theirs.get(p):
                print(f"  {p}: geryon {mine.get(p)}  standard {theirs.get(p)}")
    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)
    print(f"{equal + differ} containers: {equal} equal, {differ} differ")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
