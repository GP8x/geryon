"""The Auto Create Structure check: Geryon's FillOutStructureHelper against Ghidra's.

For each program named, on two copies of its project, every pointer-sized parameter of its
functions has Auto Create Structure run on it, each from the program as it was: by
`geryon-cli auto-struct` (each undone) and by Ghidra's own helper (OracleAutoStruct.java through
analyzeHeadless, the program opened afresh for each). The structures made or extended (path,
length, defined components), and the functions' names and parameter types after each, must be
equal.

    python3 -I tools/oracle/types/autostruct-check.py --program programs-x86_64-linux-gnu-96217183:/programs-x86_64-linux-gnu-96217183/O2g/hello

A program is PROJECT:PATH, the project a .gpr stem in the corpus's ghidra-12.2 projects folder.
Headless Ghidra runs with private configuration and cache folders under the work directory.
Standard library only.
"""

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parents[1] / "java"


def corpus_projects() -> pathlib.Path:
    root = os.environ.get("GERYON_CORPUS_DIR") or str(pathlib.Path.home() / "geryon-corpus")
    return pathlib.Path(root) / "projects" / "ghidra-12.2-8ca90770"


def copy_project(stem: str, to: pathlib.Path) -> pathlib.Path:
    source = corpus_projects() / f"{stem}.gpr"
    if not source.exists():
        raise SystemExit(f"no project {source}")
    shutil.rmtree(to, ignore_errors=True)
    to.mkdir(parents=True)
    shutil.copy2(source, to / source.name)
    shutil.copytree(source.with_suffix(".rep"), to / f"{stem}.rep", symlinks=True)
    return to / source.name


def read(path: pathlib.Path) -> dict:
    out = {}
    for line in path.read_text().splitlines():
        if line.strip():
            o = json.loads(line)
            out[(o["entry"], o["param"])] = o
    return out


def same(a: dict, b: dict) -> bool:
    keys = ("result", "structure", "length", "fields", "class", "params", "name")
    return all(a.get(k) == b.get(k) for k in keys)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--program", nargs="+", required=True, help="PROJECT:PATH, a corpus project's program")
    ap.add_argument("--limit", type=int, default=0, help="At most this many parameters of each program")
    ap.add_argument("--ghidra", help="Ghidra install (default: GHIDRA_INSTALL_DIR or the newest /opt/ghidra_*)")
    ap.add_argument("--cli", type=pathlib.Path, help="geryon-cli (default: the newest build)")
    ap.add_argument("--work", help="Scratch directory (default: ~/.cache/geryon/types-autostruct-check)")
    ap.add_argument("--show", type=int, default=5, help="Differences shown for each program (default 5)")
    ap.add_argument("--keep", action="store_true", help="Keep the project copies")
    args = ap.parse_args()
    install = ghidra_install(args.ghidra)
    cli = args.cli or default_cli()
    work = work_root(args.work, "types-autostruct-check")
    total = differ = 0
    for spec in args.program:
        stem, path = spec.split(":", 1)
        tag = path.strip("/").replace("/", "_")
        base = work / tag
        base.mkdir(parents=True, exist_ok=True)
        geryon_gpr = copy_project(stem, base / "geryon")
        ghidra_gpr = copy_project(stem, base / "ghidra")
        ours, theirs = base / "geryon.jsonl", base / "ghidra.jsonl"
        ours.unlink(missing_ok=True)
        theirs.unlink(missing_ok=True)
        cmd = [str(cli), "auto-struct", str(geryon_gpr), path, "-o", str(ours)]
        if args.limit:
            cmd += ["--limit", str(args.limit)]
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if run.returncode != 0:
            raise SystemExit(f"geryon-cli failed:\n{run.stdout[-3000:]}")
        print(f"{spec}: geryon {run.stdout.strip().splitlines()[-1] if run.stdout.strip() else ''}")
        folder, name = path.rsplit("/", 1)
        env = dict(os.environ, XDG_CONFIG_HOME=str(base / "xdg" / "config"), XDG_CACHE_HOME=str(base / "xdg" / "cache"))
        script_args = [f"out={theirs}"] + ([f"limit={args.limit}"] if args.limit else [])
        java = subprocess.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                               str(install / "support" / "analyzeHeadless"), str(ghidra_gpr.parent), stem + folder, "-process", name, "-noanalysis",
                               "-readOnly", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleAutoStruct.java", *script_args,
                               "-log", str(base / "ghidra.log")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        (base / "ghidra.out").write_text(java.stdout)
        if java.returncode != 0 or not theirs.exists() or "SCRIPT ERROR" in java.stdout:
            raise SystemExit(f"OracleAutoStruct didn't run: see {base / 'ghidra.out'}")
        a, b = read(theirs), read(ours)
        shown = 0
        for key in sorted(set(a) | set(b)):
            total += 1
            x, y = a.get(key), b.get(key)
            if x is not None and y is not None and same(x, y):
                continue
            differ += 1
            if shown < args.show:
                shown += 1
                print(f"  {hex(key[0])} param {key[1]}:")
                print(f"    Ghidra: {json.dumps(x)[:600]}")
                print(f"    Geryon: {json.dumps(y)[:600]}")
        oks = sum(1 for o in a.values() if o.get("result") == "ok")
        print(f"{spec}: {len(a)} parameters ({oks} structures), {differ} differ so far")
        if not args.keep:
            shutil.rmtree(base / "geryon", ignore_errors=True)
            shutil.rmtree(base / "ghidra", ignore_errors=True)
    print(f"{total} parameters, {differ} differ")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
