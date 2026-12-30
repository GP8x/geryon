#!/usr/bin/env python3
"""Checks Geryon's project reader against Ghidra's own.

Usage:
  parity.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--work DIR]
            [--keep DIR] [--report FILE] [PROJECT.gpr ...]

Lists every project twice, with `geryon-cli project ls --dump` and with
java/GeryonProjectDump.java (Ghidra's LocalFileSystem and DefaultProjectData), and requires
the two JSON-lines listings to be byte-identical and free of "error" lines. Inputs: every
corpus project (<corpus>/projects/ghidra-<version>-*/*.gpr), the fixture projects
make-fixtures.py built (<corpus>/fixtures/ghidra-<version>-*/**/*.gpr) and any projects
given. Archives (.gar) among the fixtures are restored by `geryon-cli project restore`;
Ghidra lists the restored project, which must equal Geryon's in-place listing of the
archive. Archives Geryon wrote (`geryon-cli project archive`), of the fixture and of
the edited copies, with sidecar data under save/, are restored by Ghidra's own RestoreTask
(java/GeryonRestore.java), and Ghidra's listing of what it restored must equal Geryon's
in-place listing of the archive. Projects Geryon wrote are checked the same way: a project `geryon-cli project
create` made, and copies of the IndexedV1 fixtures after a series of `geryon-cli project`
edits (folders created, renamed and moved, files renamed, moved and deleted with their user
data, folders deleted with their contents), and the damaged fixture after `geryon-cli project
rebuild-index`. Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import (REPO, compile_java, corpus_dir, default_cli, first_difference,  # noqa: E402
                    ghidra_install, ghidra_version, java_tool, same_file)

JAVA_SRC = REPO / "tools" / "oracle" / "project" / "java" / "GeryonProjectDump.java"
RESTORE_SRC = REPO / "tools" / "oracle" / "project" / "java" / "GeryonRestore.java"


def find_inputs(args, version: str) -> list[pathlib.Path]:
    corpus = corpus_dir(args.corpus_dir)
    inputs: list[pathlib.Path] = []
    for root in sorted((corpus / "projects").glob(f"ghidra-{version}-*")):
        inputs += sorted(root.glob("*.gpr"))
    for root in sorted((corpus / "fixtures").glob(f"ghidra-{version}-*")):
        inputs += sorted(root.rglob("*.gpr")) + sorted(root.rglob("*.gar"))
    inputs += [pathlib.Path(p).resolve() for p in args.projects]
    if args.only:
        inputs = [p for p in inputs if fnmatch.fnmatch(str(p), args.only)]
    return inputs


def run_cli(cli: pathlib.Path, *args: str) -> None:
    r = subprocess.run([str(cli), *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"geryon-cli {' '.join(args)} failed: {r.stderr.strip()}")


def geryon_written(cli: pathlib.Path, version: str, corpus: pathlib.Path, dest: pathlib.Path) -> list[pathlib.Path]:
    """Projects Geryon created or edited, for Ghidra to read back."""
    out = []
    fresh = dest / "created"
    fresh.mkdir(parents=True)
    run_cli(cli, "project", "create", str(fresh), "Made")
    made = fresh / "Made.gpr"
    run_cli(cli, "project", "mkdir", str(made), "/a/b/c")
    run_cli(cli, "project", "mkdir", str(made), "/x")
    run_cli(cli, "project", "move", str(made), "/a/b", "/x")
    run_cli(cli, "project", "rename", str(made), "/x/b", "renamed")
    out.append(made)
    for root in sorted((corpus / "fixtures").glob(f"ghidra-{version}-*")):
        for i, src in enumerate(p for p in [root / "fixture.gpr", root / "journal" / "fixture.gpr"] if p.exists()):
            copy = dest / f"edited-{i}"
            shutil.copytree(src.parent, copy, ignore=shutil.ignore_patterns("*.gar", "journal", "mangled", "v0", "damaged"))
            gpr = copy / "fixture.gpr"
            listing = subprocess.run([str(cli), "project", "ls", "--dump", str(gpr)], capture_output=True, text=True,
                                     check=True).stdout
            records = [json.loads(line) for line in listing.splitlines() if line]
            items = [r["path"] for r in records if r.get("t") == "item" and r.get("fs") == "idata"]
            folders = [r["path"] for r in records if r.get("t") == "fsfolder" and r.get("fs") == "idata" and r["path"] != "/"]
            run_cli(cli, "project", "mkdir", str(gpr), "/Geryon/new/deep")
            top = [f for f in folders if f.count("/") == 1]
            # A file renamed, then moved; a folder renamed, another moved, another deleted
            # with everything in it; then the first remaining file deleted.
            if items:
                first = items[0]
                renamed = first.rsplit("/", 1)[0] + "/" + first.rsplit("/", 1)[1] + "-renamed"
                run_cli(cli, "project", "rename", str(gpr), first, renamed.rsplit("/", 1)[1])
                run_cli(cli, "project", "move", str(gpr), renamed if renamed.startswith("/") else "/" + renamed, "/Geryon")
            if len(top) >= 1:
                run_cli(cli, "project", "rename", str(gpr), top[0], top[0][1:] + "-renamed")
            if len(top) >= 2:
                run_cli(cli, "project", "move", str(gpr), top[1], "/Geryon/new")
            if len(top) >= 3:
                run_cli(cli, "project", "rm", str(gpr), top[2])
            after = subprocess.run([str(cli), "project", "ls", "--dump", str(gpr)], capture_output=True, text=True,
                                   check=True).stdout
            remaining = [json.loads(line)["path"] for line in after.splitlines()
                         if '"t":"item"' in line and '"fs":"idata"' in line]
            if remaining:
                run_cli(cli, "project", "rm", str(gpr), remaining[-1])
            out.append(gpr)
        # A damaged index, rebuilt by Geryon from the files as Ghidra would.
        damaged = root / "damaged" / "fixture.gpr"
        if damaged.exists():
            copy = dest / "rebuilt"
            shutil.copytree(damaged.parent, copy)
            run_cli(cli, "project", "rebuild-index", str(copy / "fixture.gpr"))
            out.append(copy / "fixture.gpr")
    # Geryon's archives of a plain copy of the fixture and of the edited copies, the copies with
    # something of the sidecar's under save/ for Ghidra's restore to skip. The archive's
    # name carries the project's, for Ghidra to restore it under.
    sources = [p for p in out if p.name == "fixture.gpr"]
    for root in sorted((corpus / "fixtures").glob(f"ghidra-{version}-*")):
        if (root / "fixture.gpr").exists():
            plain = dest / f"plain-{root.name}"
            shutil.copytree(root, plain, ignore=shutil.ignore_patterns("*.gar", "journal", "mangled", "v0", "damaged"))
            sources.append(plain / "fixture.gpr")
    for i, gpr in enumerate(sources):
        if not gpr.parent.name.startswith("plain-"):
            side = gpr.with_suffix(".geryon")
            (side / "provenance").mkdir(parents=True, exist_ok=True)
            (side / "provenance" / "0.json").write_text('{"names": {}}\n')
        gar = dest / f"geryon-{i}-{gpr.stem}.gar"
        run_cli(cli, "project", "archive", str(gpr), str(gar))
        out.append(gar)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--only", help="glob over project paths")
    ap.add_argument("--work", help="scratch directory for the listings")
    ap.add_argument("--keep", help="copy the listings of differing projects here")
    ap.add_argument("--report", help="write a JSON report here")
    ap.add_argument("--no-writes", action="store_true", help="skip the projects Geryon writes")
    ap.add_argument("projects", nargs="*")
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    version = ghidra_version(install)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    inputs = find_inputs(args, version)
    if not inputs:
        raise SystemExit("no projects to check")
    print(f"checking {len(inputs)} projects against Ghidra {version} with {cli}")
    start = time.monotonic()
    # Restored projects must sit where Ghidra accepts them (no '.'-prefixed elements),
    # so the default scratch space is in the corpus rather than ~/.cache.
    scratch = pathlib.Path(args.work) if args.work else corpus_dir(args.corpus_dir) / "work" / "project-parity"
    scratch.mkdir(parents=True, exist_ok=True)
    work = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=scratch))
    results = []
    try:
        if not args.no_writes and not args.only:
            inputs += geryon_written(cli, version, corpus_dir(args.corpus_dir), work / "written")
        jars = sorted(str(j) for j in (install / "Ghidra").rglob("lib/*.jar"))
        classpath = compile_java([JAVA_SRC, RESTORE_SRC], jars, scratch)
        # Ghidra can't read a .gar in place: it lists the copy Geryon restores, or, for the
        # archives Geryon wrote, the copy its own RestoreTask restores.
        java_view = {}
        ghidra_restores = []
        for i, p in enumerate(inputs):
            if p.suffix == ".gar":
                dest = work / f"restored-{i}"
                if p.name.startswith("geryon-"):
                    dest.mkdir()
                    name = p.stem.split("-", 2)[2]
                    ghidra_restores.append((p, dest, name))
                    java_view[p] = dest / f"{name}.gpr"
                    continue
                r = subprocess.run([str(cli), "project", "restore", str(p), str(dest)], capture_output=True, text=True)
                if r.returncode != 0:
                    raise SystemExit(f"restoring {p} failed: {r.stderr.strip()}")
                java_view[p] = next(dest.glob("*.gpr"))
        if ghidra_restores:
            jobs_file = work / "restore.txt"
            jobs_file.write_text("".join(f"{g}\t{d}\t{n}\n" for g, d, n in ghidra_restores))
            proc = subprocess.run([java_tool("java"), "-Xmx2G", f"-Djava.io.tmpdir={work}", "-cp", classpath,
                                   "GeryonRestore", "--install", str(install), "--list", str(jobs_file)],
                                  capture_output=True, text=True)
            restored = [line.split("\t") for line in proc.stdout.splitlines() if line.startswith(("ok\t", "fail\t"))]
            bad = [r for r in restored if r[0] != "ok"]
            if bad or len(restored) != len(ghidra_restores):
                raise SystemExit(f"Ghidra's restore of Geryon's archives failed: {bad or proc.stderr[-4000:]}")
            print(f"Ghidra restored {len(restored)} archives Geryon wrote")
        jobs = [(p, work / f"{i}.java.jsonl") for i, p in enumerate(inputs)]
        listing = work / "list.txt"
        listing.write_text("".join(f"{java_view.get(p, p).parent}\t{java_view.get(p, p).stem}\t{o}\n"
                                   for p, o in jobs))
        proc = subprocess.run([java_tool("java"), "-Xmx2G", f"-Djava.io.tmpdir={work}", "-cp", classpath,
                               "GeryonProjectDump", "--install", str(install), "--list", str(listing)],
                              capture_output=True, text=True)
        java = {}
        for line in proc.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and parts[0] in ("ok", "fail"):
                java[parts[1]] = "ok" if parts[0] == "ok" else "fail: " + (parts[2] if len(parts) > 2 else "")
        if proc.returncode != 0 and not java:
            raise SystemExit(f"the Java oracle failed:\n{proc.stderr[-4000:]}")
        for i, (p, jo) in enumerate(jobs):
            go = work / f"{i}.geryon.jsonl"
            g = subprocess.run([str(cli), "project", "ls", "--dump", str(p), "-o", str(go)],
                               capture_output=True, text=True)
            jp = java_view.get(p, p)
            r = {"project": str(p), "java": java.get(f"{jp.parent}/{jp.stem}", "fail: no status"),
                 "geryon": "ok" if g.returncode == 0 or go.exists() else "fail: " + g.stderr.strip()[-300:]}
            if r["java"] == "ok" and go.exists():
                r["errors"] = go.read_text(errors="replace").count('{"t":"error"')
                r["identical"] = same_file(jo, go)
                if not r["identical"]:
                    r["difference"] = first_difference(jo, go)
                    if args.keep:
                        keep = pathlib.Path(args.keep)
                        keep.mkdir(parents=True, exist_ok=True)
                        stem = hashlib.sha256(str(p).encode()).hexdigest()[:12]
                        shutil.copy(jo, keep / f"{stem}.java.jsonl")
                        shutil.copy(go, keep / f"{stem}.geryon.jsonl")
            if not (r.get("identical") and not r.get("errors")):
                print(f"  MISMATCH {p}: {json.dumps({k: v for k, v in r.items() if k != 'project'})}")
            results.append(r)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    good = [r for r in results if r.get("identical") and not r.get("errors")]
    summary = {"ghidra": version, "projects": len(results), "identical": len(good),
               "different": sum(1 for r in results if r.get("identical") is False),
               "with_errors": sum(1 for r in results if r.get("errors")),
               "java_failed": sum(1 for r in results if r["java"] != "ok"),
               "seconds": round(time.monotonic() - start, 1)}
    print(json.dumps(summary, indent=2))
    if args.report:
        pathlib.Path(args.report).write_text(json.dumps({"summary": summary, "results": results}, indent=1) + "\n")
    return 0 if len(good) == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
