#!/usr/bin/env python3
"""Compares Geryon's Export Data Types (ISF) with Ghidra's IsfDataTypeWriter.

Usage:
  isf-check.py --project P.gpr --program /path [--program /path …] [--ghidra DIR] [--cli PATH] [--work DIR] [--types PATH,…]

For each program of the project (a copy is used: Ghidra opens it read-only), Ghidra writes its
types with IsfDataTypeWriter over the program's manager (OracleIsf.java) and Geryon with
`geryon-cli types export-isf`. The two JSON documents are compared section by section (metadata,
base_types, user_types, enums, symbols), entry by entry, as parsed JSON (key order aside: Gson's
is its classes' field order, Geryon's the same, but a HashMap's order of symbols isn't kept).
Exit 1 on a difference. Run with the private XDG directories and `python3 -I`.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import default_cli, ghidra_install, work_root  # noqa: E402

JAVA = pathlib.Path(__file__).resolve().parent / "java"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", required=True, type=pathlib.Path)
    ap.add_argument("--program", action="append", required=True)
    ap.add_argument("--types", default="")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli", type=pathlib.Path)
    ap.add_argument("--work")
    ap.add_argument("--examples", type=int, default=4)
    args = ap.parse_args()
    install = ghidra_install(args.ghidra)
    cli = args.cli or default_cli()
    work = work_root(args.work, "isf-check")
    name = args.project.stem
    copy = work / "project"
    if not (copy / (name + ".gpr")).exists():
        shutil.rmtree(copy, ignore_errors=True)
        copy.mkdir(parents=True)
        shutil.copy(args.project, copy / (name + ".gpr"))
        shutil.copytree(args.project.with_suffix(".rep"), copy / (name + ".rep"))
    failed = False
    for program in args.program:
        folder, _, leaf = program.rpartition("/")
        key = program.strip("/").replace("/", "_")
        ghidra_out = work / f"{key}.ghidra.json"
        geryon_out = work / f"{key}.geryon.json"
        ghidra_out.unlink(missing_ok=True)
        extra = [f"types={args.types}"] if args.types else []
        with open(work / f"{key}.ghidra.log", "w") as log:
            rc = subprocess.run([str(install / "support" / "analyzeHeadless"), str(copy), name + folder, "-process", leaf, "-readOnly", "-noanalysis",
                                 "-scriptPath", str(JAVA), "-postScript", "OracleIsf.java", f"out={ghidra_out}", *extra],
                                stdout=log, stderr=subprocess.STDOUT, env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM="2G")).returncode
        if rc != 0 or not ghidra_out.exists():
            raise SystemExit(f"Ghidra's export of {program} failed: see {work / (key + '.ghidra.log')}")
        err = ghidra_out.with_name(ghidra_out.name + ".err")
        cmd = [str(cli), "types", "export-isf", str(copy / (name + ".gpr")), program, "-o", str(geryon_out)]
        if args.types:
            cmd += ["--types", args.types]
        mine = subprocess.run(cmd, capture_output=True, text=True)
        if mine.returncode != 0:
            raise SystemExit(f"geryon-cli types export-isf {program}: {mine.stderr}")
        if err.exists():
            print(f"{program}: Ghidra's writer threw: {err.read_text().splitlines()[0]}", flush=True)
        try:
            ghidra = json.loads(ghidra_out.read_text() or "{}")
        except json.JSONDecodeError as e:
            print(f"{program}: Ghidra's output isn't whole JSON ({e})", flush=True)
            failed = True
            continue
        geryon = json.loads(geryon_out.read_text())
        differ = 0
        for section in ("metadata", "base_types", "user_types", "enums", "symbols"):
            a, b = ghidra.get(section, {}), geryon.get(section, {})
            if section == "metadata":
                a, b = dict(a), dict(b)
            only_a = sorted(set(a) - set(b))
            only_b = sorted(set(b) - set(a))
            changed = sorted(k for k in set(a) & set(b) if a[k] != b[k])
            n = len(only_a) + len(only_b) + len(changed)
            differ += n
            print(f"{program} {section}: Ghidra {len(a)}, Geryon {len(b)}; {n} differ", flush=True)
            for k in only_a[: args.examples]:
                print(f"    only Ghidra: {k}: {json.dumps(a[k])[:300]}", flush=True)
            for k in only_b[: args.examples]:
                print(f"    only Geryon: {k}: {json.dumps(b[k])[:300]}", flush=True)
            for k in changed[: args.examples]:
                print(f"    {k}:\n      Ghidra {json.dumps(a[k])[:400]}\n      Geryon {json.dumps(b[k])[:400]}", flush=True)
        failed |= differ != 0
    print("ISF differences" if failed else "all equal", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
