#!/usr/bin/env python3
"""Checks Geryon's import of a data type archive (.gdt) against Ghidra's GdtLoader.

Usage:
  gdt-check.py [--ghidra DIR] [--cli PATH] [--only GLOB] [--show N] [--keep] [GDT ...]

Each .gdt (every one shipped with the Ghidra install, or those given) is imported into a project of
Ghidra's (analyzeHeadless -import, GdtLoader: a project archive, upgraded as DataTypeArchiveDB opens
it) and into one of Geryon's (geryon-cli import), and the two project archives' databases are dumped
by `geryon-cli db dump` (whose reader db/parity.py checks against Ghidra's) and compared table by
table, record by record. Exits 1 when anything differs. Run with `python3 -I`; only the standard
library is used.

Two differences are expected and taken out: the new item's database id (random, as Ghidra makes it),
and the "Data Type Archive Name" metadata, which Ghidra writes as "Untitled" (DataTypeArchiveDB's name
before the item is named, a slip Geryon fixes) and Geryon as the archive's own name.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import default_cli, ghidra_install, work_root  # noqa: E402


def run(cmd: list[str], what: str) -> str:
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if res.returncode != 0:
        sys.stderr.write(res.stdout[-4000:])
        raise SystemExit(f"error: {what} failed")
    return res.stdout


def normalized(lines: list[str], side: str, name: str) -> list[str]:
    out = []
    for line in lines:
        if line.startswith('{"t":"db"'):
            r = json.loads(line)
            r.pop("database_id", None)
            r.pop("db_params", None)
            line = json.dumps(r, separators=(",", ":"))
        elif '"Data Type Archive Name"' in line:
            r = json.loads(line)
            v = r.get("v", [])
            if len(v) == 2 and v[0] == "Data Type Archive Name":
                expected = name if side == "geryon" else "Untitled"
                v[1] = "<name>" if v[1] == expected else v[1]
                line = json.dumps(r, separators=(",", ":"))
        out.append(line)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--ghidra")
    parser.add_argument("--cli")
    parser.add_argument("--only", default="*")
    parser.add_argument("--show", type=int, default=10)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("gdt", nargs="*")
    args = parser.parse_args()
    install = ghidra_install(args.ghidra)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    files = [pathlib.Path(g) for g in args.gdt] or sorted(install.rglob("*.gdt"))
    files = [f for f in files if fnmatch.fnmatch(f.name, args.only)]
    work = work_root(None, "gdt-check")
    failed = 0
    for gdt in files:
        name = gdt.name[:-4] if gdt.name.endswith(".gdt") else gdt.name
        base = work / name
        shutil.rmtree(base, ignore_errors=True)
        (base / "ghidra").mkdir(parents=True)
        (base / "geryon").mkdir(parents=True)
        run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
             str(install / "support" / "analyzeHeadless"), str(base / "ghidra"), "Gdt", "-import", str(gdt), "-noanalysis",
             "-log", str(base / "ghidra.log")], "Ghidra's import")
        run([str(cli), "import", str(base / "geryon" / "Gdt.gpr"), str(gdt), "--create"], "Geryon's import")
        dumps = {}
        for side in ("ghidra", "geryon"):
            dumps[side] = normalized(run([str(cli), "db", "dump", str(base / side / "Gdt.gpr"), "/" + name], f"{side}'s dump").splitlines(), side, name)
        a, b = dumps["geryon"], dumps["ghidra"]
        if a == b:
            print(f"{gdt.name}: equal ({len(a)} lines)")
        else:
            failed += 1
            print(f"{gdt.name}: differs ({len(a)} and {len(b)} lines)")
            shown = 0
            for x, y in zip(a, b):
                if x != y and shown < args.show:
                    print("  geryon:", x[:300])
                    print("  ghidra:", y[:300])
                    shown += 1
        if not args.keep and a == b:
            shutil.rmtree(base, ignore_errors=True)
    print(f"{len(files)} archives: {len(files) - failed} equal, {failed} differ")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
