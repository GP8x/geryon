#!/usr/bin/env python3
"""Compares where Geryon places SARIF results in a program with where Ghidra's SarifUtils does.

Usage:
  sarif-check.py --program FILE[=LOG,LOG…] … [--ghidra DIR] [--cli PATH] [--work DIR] [--report FILE]

Each program is imported and analyzed by Ghidra into a project of its own (kept), and exported
by Ghidra's SARIF exporter (OracleSarif.java mode=export): a log of every listing feature at its
address. That log and the logs given after the program are placed by both: Ghidra's
SarifUtils.locationToAddress over the project's program (OracleSarif.java mode=place), and
`geryon-cli sarif --no-source-lines` over the same stored program, which places only as Ghidra
does. Each result's locations are compared address by address; a location Ghidra would need a new
overlay space for ("error" there) must be unplaced on Geryon's side. Exit 1 on a difference.

Ghidra runs with the environment given (the private XDG directories). Run with `python3 -I`.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import default_cli, ghidra_install, work_root  # noqa: E402

JAVA = pathlib.Path(__file__).resolve().parent / "java"


def headless(install: pathlib.Path, where: pathlib.Path, project: str, *args: str, log: pathlib.Path) -> None:
    cmd = [str(install / "support" / "analyzeHeadless"), str(where), project, *args, "-scriptPath", str(JAVA), "-max-cpu", "2",
           "-log", str(log.with_suffix(".log")), "-scriptlog", str(log.with_suffix(".script.log"))]
    with open(log.with_suffix(".out"), "w") as out:
        rc = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT, env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM="2G")).returncode
    if rc != 0:
        raise SystemExit(f"analyzeHeadless {project}: exit {rc}, see {log.with_suffix('.out')}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program", action="append", required=True, help="a program file, and SARIF logs for it after '=' (comma-separated)")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli", type=pathlib.Path)
    ap.add_argument("--work")
    ap.add_argument("--report", type=pathlib.Path)
    args = ap.parse_args()
    install = ghidra_install(args.ghidra)
    cli = args.cli or default_cli()
    root = work_root(args.work, "sarif-check")
    failed = False
    report = {}
    for spec in args.program:
        path_text, _, logs_text = spec.partition("=")
        program = pathlib.Path(path_text).resolve()
        logs = [pathlib.Path(l).resolve() for l in logs_text.split(",") if l]
        key = program.parent.name + "-" + program.name
        work = root / key
        work.mkdir(parents=True, exist_ok=True)
        if not (work / "imported").exists():
            headless(install, work, "s", "-import", str(program), "-overwrite", log=work / "import")
            (work / "imported").write_text("ok\n")
        exported = work / "ghidra-export.sarif"
        if not exported.exists():
            headless(install, work, "s", "-process", program.name, "-readOnly", "-noanalysis", "-postScript", "OracleSarif.java", "mode=export",
                     f"out={exported}", log=work / "export")
        entry = {}
        for log in [exported, *logs]:
            ghidra_out = work / (log.stem + ".ghidra.jsonl")
            headless(install, work, "s", "-process", program.name, "-readOnly", "-noanalysis", "-postScript", "OracleSarif.java", "mode=place",
                     f"log={log}", f"out={ghidra_out}", log=work / ("place-" + log.stem))
            mine = subprocess.run([str(cli), "sarif", str(work / "s.gpr"), "/" + program.name, "--log", str(log), "--json", "--no-source-lines"],
                                  capture_output=True, text=True)
            if mine.returncode != 0:
                raise SystemExit(f"geryon-cli sarif {log}: {mine.stderr}")
            ghidra = [json.loads(l) for l in ghidra_out.read_text().splitlines() if l.strip()]
            geryon = [json.loads(l) for l in mine.stdout.splitlines() if l.strip()]
            same = differ = needs_overlay = ghidra_fails = 0
            examples = []
            if len(ghidra) != len(geryon):
                examples.append(f"{len(ghidra)} results in Ghidra's, {len(geryon)} in Geryon's")
            for g, y in zip(ghidra, geryon):
                ours = [l["address"] for l in y["locations"]]
                for a, b in zip(g["addresses"], ours):
                    if a == "npe":
                        # Ghidra dereferences a physical location's missing address: Geryon
                        # places it as the rest of the location says.
                        ghidra_fails += 1
                        continue
                    if a == "error":
                        needs_overlay += 1
                        ok = b is None
                    else:
                        ok = a == b
                    same += ok
                    if not ok:
                        differ += 1
                        if len(examples) < 8:
                            examples.append({"run": g["run"], "index": g["index"], "ghidra": a, "geryon": b, "problem": y.get("problem", "")})
            entry[log.name] = {"locations": same + differ, "same": same, "differ": differ, "overlay_needed": needs_overlay, "ghidra_fails": ghidra_fails,
                               "examples": examples}
            print(f"{key} {log.name}: {same + differ} locations, {differ} differ ({needs_overlay} would need a new overlay space; "
                  f"{ghidra_fails} Ghidra can't read)", flush=True)
            for e in examples:
                print(f"    {e}", flush=True)
            failed |= differ != 0 or len(ghidra) != len(geryon)
        report[key] = entry
    if args.report:
        args.report.write_text(json.dumps(report, indent=1) + "\n")
    print("SARIF differences" if failed else "all equal", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
