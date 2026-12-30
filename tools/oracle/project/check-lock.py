#!/usr/bin/env python3
"""Checks that Geryon sees Ghidra's project lock on a live Ghidra.

Usage: check-lock.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH]

Copies the fixture project, opens it in headless Ghidra (java/HoldProject.java keeps it
open), and requires `geryon-cli project info` to report it "locked by" while Ghidra holds
it, `project.locked_open = refuse` to make `project ls` fail, and the lock to be gone
(or stale) once Ghidra exits. Run with `python3 -I`; only the standard library is used.
"""

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent))
from common import corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402


def info(cli, project, env=None):
    return subprocess.run([str(cli), "project", "info", str(project)], capture_output=True, text=True, env=env)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    args = ap.parse_args()
    install = ghidra_install(args.ghidra)
    version = ghidra_version(install)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    corpus = corpus_dir(args.corpus_dir)
    fixtures = sorted((corpus / "fixtures").glob(f"ghidra-{version}-*"))
    if not fixtures:
        raise SystemExit("no fixture project; run tools/oracle/project/make-fixtures.py first")
    scratch = corpus / "work" / "check-lock"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        work = pathlib.Path(tmp)
        shutil.copy2(fixtures[-1] / "fixture.gpr", work / "fixture.gpr")
        shutil.copytree(fixtures[-1] / "fixture.rep", work / "fixture.rep")
        project = work / "fixture.gpr"
        release = work / "release"
        before = info(cli, project).stdout
        cmd = [str(install / "support" / "analyzeHeadless"), str(work), "fixture", "-process", "hello",
               "-noanalysis", "-readOnly", "-scriptPath", str(HERE / "java"),
               "-postScript", "HoldProject.java", str(release), "120", "-log", str(work / "headless.log")]
        ghidra = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            for line in ghidra.stdout:
                if "HOLDING" in line:
                    break
            held = info(cli, project).stdout
            env = dict(os.environ, XDG_CONFIG_HOME=str(work / "config"))
            (work / "config" / "geryon").mkdir(parents=True)
            (work / "config" / "geryon" / "settings.toml").write_text('[project]\nlocked_open = "refuse"\n')
            refused = subprocess.run([str(cli), "project", "ls", str(project)], capture_output=True, text=True, env=env)
        finally:
            release.touch()
            ghidra.wait(timeout=120)
        after = info(cli, project).stdout
    checks = {
        "not locked before Ghidra opens it": "lock   not locked" in before,
        "locked while Ghidra holds it": "lock   locked by " in held,
        "refused with project.locked_open = refuse": refused.returncode != 0 and "refuse" in refused.stderr,
        "released after Ghidra exits": "lock   not locked" in after or "stale lock" in after,
    }
    for name, ok in checks.items():
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
    if not checks["locked while Ghidra holds it"]:
        print(held)
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
