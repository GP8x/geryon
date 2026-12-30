#!/usr/bin/env python3
"""Exports corpus programs as Ghidra zip files (.gzf) for the DB parity check.

Usage: make-gzf.py [--corpus-dir DIR] [--ghidra DIR] [--projects GLOB]

Runs headless Ghidra read-only (and recursively) over the matching corpus projects (default: a few
representative ones) and writes <corpus>/packed/ghidra-<version>-<rev8>/<sha256>.gzf with
Ghidra's own packing (DomainFile.packFile, as its .gzf exporter does; java/ExportGzf.java). parity.py checks every .gzf found there.
Existing files are kept. Run with `python3 -I`; only the standard library is used.
"""

import argparse
import os
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(HERE.parent))
import common as parity  # noqa: E402  (install and corpus discovery)

DEFAULT_PROJECTS = ("programs-x86_64-linux-gnu-*", "pe-pdb-x86_64-pc-windows-msvc-*", "macho-universal-*",
                    "java-jvm-*", "dos-x86-16-*")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--projects", action="append", help="project name glob (repeatable)")
    args = ap.parse_args()
    install = parity.ghidra_install(args.ghidra)
    version = parity.ghidra_version(install)
    corpus = parity.corpus_dir(args.corpus_dir)
    roots = sorted((corpus / "projects").glob(f"ghidra-{version}-*"))
    if not roots:
        raise SystemExit(f"no corpus projects for Ghidra {version}; run tools/oracle/make-golden.py first")
    root = roots[-1]
    out = corpus / "packed" / root.name
    out.mkdir(parents=True, exist_ok=True)
    globs = args.projects or DEFAULT_PROJECTS
    projects = sorted({p.with_suffix("") for g in globs for p in root.glob(g + ".gpr")})
    for project in projects:
        with tempfile.TemporaryDirectory() as tmp:
            cmd = [str(install / "support" / "analyzeHeadless"), str(project.parent), project.name, "-process", "-recursive",
                   "-readOnly", "-noanalysis", "-scriptPath", str(HERE / "java"),
                   "-postScript", "ExportGzf.java", str(out), "-log", str(pathlib.Path(tmp) / "headless.log")]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            status = "ok" if proc.returncode == 0 else f"failed ({proc.returncode})"
            print(f"{project.name}: {status}")
            if proc.returncode != 0:
                print(proc.stdout[-2000:], file=sys.stderr)
                return 1
    print(f"{len(list(out.glob('*.gzf')))} .gzf files in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
