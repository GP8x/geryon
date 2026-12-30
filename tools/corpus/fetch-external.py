#!/usr/bin/env python3
"""Fetches user-approved external sample sets into the corpus.

Usage: fetch-external.py [--corpus-dir DIR] [--list] [ID ...]

Reads tests/corpus/external/manifest.toml. Only entries with status = "approved", an
approval date and a pinned sha256 are fetched; anything else is refused. Each set is
downloaded into a fresh directory (<corpus>/external/<id>/), its SHA-256 verified before
anything is unpacked, and archives are extracted safely: absolute paths, '..' components,
links and device files are rejected. Nothing is ever executed. Run with `python3 -I`.
"""

import argparse
import hashlib
import os
import pathlib
import shutil
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
import zipfile

REPO = pathlib.Path(__file__).resolve().parents[2]
MANIFEST = REPO / "tests" / "corpus" / "external" / "manifest.toml"


def corpus_dir(arg):
    path = pathlib.Path(arg or os.environ.get("GERYON_CORPUS_DIR") or pathlib.Path.home() / "geryon-corpus")
    path = path.expanduser().resolve()
    if any(p.startswith(".") for p in path.parts):
        raise SystemExit(f"{path}: Ghidra rejects project paths with '.'-prefixed elements")
    return path


def approved(entry: dict) -> str | None:
    """None if the entry may be fetched, else why not."""
    if entry.get("status") != "approved":
        return f"status is {entry.get('status')!r}, not 'approved'"
    if not entry.get("approved_on"):
        return "no approval date"
    if len(entry.get("sha256", "")) != 64:
        return "no pinned sha256"
    if not str(entry.get("url", "")).startswith("https://"):
        return "url must be https"
    return None


def safe_members_tar(tf: tarfile.TarFile, dest: pathlib.Path):
    for m in tf.getmembers():
        target = (dest / m.name).resolve()
        if m.name.startswith("/") or ".." in pathlib.PurePosixPath(m.name).parts:
            raise ValueError(f"unsafe path in archive: {m.name}")
        if not target.is_relative_to(dest):
            raise ValueError(f"path escapes the destination: {m.name}")
        if not (m.isfile() or m.isdir()):
            raise ValueError(f"links and special files are not extracted: {m.name}")
        yield m


def extract(archive: pathlib.Path, dest: pathlib.Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                name = info.filename
                target = (dest / name).resolve()
                mode = info.external_attr >> 16
                if name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts or not target.is_relative_to(dest):
                    raise ValueError(f"unsafe path in archive: {name}")
                if mode and (mode & 0o170000) not in (0o100000, 0o040000, 0):
                    raise ValueError(f"links and special files are not extracted: {name}")
            zf.extractall(dest)
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as tf:
            tf.extractall(dest, members=list(safe_members_tar(tf, dest)), filter="data")
    else:
        shutil.copy2(archive, dest / archive.name)


def fetch(entry: dict, root: pathlib.Path) -> None:
    dest = root / "external" / entry["id"]
    if dest.exists():
        print(f"{entry['id']}: already fetched ({dest})")
        return
    with tempfile.TemporaryDirectory(prefix="geryon-fetch-") as tmp:
        download = pathlib.Path(tmp) / pathlib.PurePosixPath(entry["url"]).name
        h = hashlib.sha256()
        with urllib.request.urlopen(entry["url"], timeout=60) as resp, open(download, "wb") as out:
            while chunk := resp.read(1 << 20):
                h.update(chunk)
                out.write(chunk)
        if h.hexdigest() != entry["sha256"]:
            raise SystemExit(f"{entry['id']}: sha256 mismatch ({h.hexdigest()}); nothing was unpacked")
        staging = pathlib.Path(tmp) / "unpacked"
        extract(download, staging)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(staging), dest)
    print(f"{entry['id']}: fetched into {dest}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("ids", nargs="*")
    args = ap.parse_args()
    with open(MANIFEST, "rb") as f:
        entries = tomllib.load(f).get("sample", [])
    if args.list or not entries:
        if not entries:
            print("no external sample sets are listed (tests/corpus/external/manifest.toml)")
        for e in entries:
            why = approved(e)
            print(f"{e.get('id', '?'):<24} {'fetchable' if not why else 'not fetchable: ' + why}")
        return 0
    root = corpus_dir(args.corpus_dir)
    wanted = [e for e in entries if not args.ids or e.get("id") in args.ids]
    status = 0
    for e in wanted:
        if why := approved(e):
            print(f"{e.get('id', '?')}: refused: {why}", file=sys.stderr)
            status = 1
            continue
        fetch(e, root)
    return status


if __name__ == "__main__":
    sys.exit(main())
