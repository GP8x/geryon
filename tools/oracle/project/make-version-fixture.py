#!/usr/bin/env python3
"""Builds the versioned fixture project the version reader's tests use.

Usage: make-version-fixture.py [--corpus-dir DIR] [--ghidra DIR] [--project NAME] [--program PATH]
                               [--checkins N] [--force]

Writes <corpus>/fixtures/ghidra-<version>-<rev8>/versioned/: a copy of a small corpus project in
which headless Ghidra copies a program beside itself as <name>_versioned, adds the copy to the
project's own version control (version 1) and checks in a change at a time
(../java/OracleVersions.java: a function renamed versioned_<n> and a plate comment at its entry,
versions 2 …); then saves each version as Ghidra reads it (getReadOnlyDomainObject) as a private
program <name>_versioned_v<n> beside it (../java/OracleVersionCopy.java). A version Geryon reads
must have the same records as Ghidra's copy of it. The corpus itself is never touched.

Run with `python3 -I`; only the standard library is used.
"""

import argparse
import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(HERE.parent))
from common import corpus_dir, ghidra_install, ghidra_version  # noqa: E402

SCRIPTS = HERE.parent / "java"


def revision(install: pathlib.Path) -> str:
    for line in (install / "Ghidra" / "application.properties").read_text().splitlines():
        if line.startswith("application.revision.ghidra="):
            return line.split("=", 1)[1].strip()[:8]
    return "unknown"


def headless(install: pathlib.Path, project_dir: pathlib.Path, project: str, folder: str, program: str, script: str, args: list[str], log: pathlib.Path) -> str:
    done = subprocess.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=3G", "-p", "MemorySwapMax=0",
                           str(install / "support" / "analyzeHeadless"), str(project_dir), project + folder, "-process", program, "-noanalysis",
                           "-readOnly", "-scriptPath", str(SCRIPTS), "-postScript", script, *args, "-log", str(log)],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if done.returncode != 0 or "SCRIPT ERROR" in done.stdout or "ERROR REPORT" in done.stdout:
        raise SystemExit(f"{script} failed:\n{done.stdout[-3000:]}")
    return done.stdout


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-dir")
    parser.add_argument("--ghidra")
    parser.add_argument("--project", default="programs-x86_64-linux-gnu-96217183", help="a small corpus project")
    parser.add_argument("--program", default="/programs-x86_64-linux-gnu-96217183/O2g/hello")
    parser.add_argument("--checkins", type=int, default=2)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    source = corpus / "projects" / f"ghidra-{ghidra_version(install)}-{revision(install)}" / f"{args.project}.gpr"
    if not source.exists():
        raise SystemExit(f"no {source}")
    out = corpus / "fixtures" / f"ghidra-{ghidra_version(install)}-{revision(install)}" / "versioned"
    if out.exists():
        if not args.force:
            print(f"{out} exists (--force to make it again)")
            return 0
        shutil.rmtree(out)
    out.mkdir(parents=True)
    shutil.copy2(source, out / source.name)
    shutil.copytree(source.with_suffix(".rep"), out / f"{source.stem}.rep", symlinks=True)
    folder, program = args.program.rsplit("/", 1)
    name = f"{program}_versioned"
    made = headless(install, out, source.stem, folder, program, "OracleVersions.java", [f"checkins={args.checkins}", f"name={name}"], out / "versions.log")
    versions = [int(v) for v in re.findall(r"> VERSION (\d+) ", made)]
    if versions != list(range(1, args.checkins + 2)):
        raise SystemExit(f"OracleVersions made versions {versions}:\n{made[-2000:]}")
    copied = headless(install, out, source.stem, folder, program, "OracleVersionCopy.java",
                      [f"file={folder}/{name}", "versions=" + ",".join(str(v) for v in versions)], out / "copies.log")
    if len(re.findall(r"> COPIED \d+ ", copied)) != len(versions):
        raise SystemExit(f"OracleVersionCopy didn't copy every version:\n{copied[-2000:]}")
    print(f"{out}: {folder}/{name} at versions {versions[0]} to {versions[-1]}, and Ghidra's copy of each as {name}_v<n>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
