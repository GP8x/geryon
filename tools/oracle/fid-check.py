#!/usr/bin/env python3
"""Compares Function ID databases Geryon populates with those Ghidra populates.

Usage:
  fid-check.py [--lib PATH=LANGUAGE ...] [--ghidra DIR] [--cli PATH] [--work DIR] [--report FILE]
               [--examples N] [--skip-files]

For each static library (default: MinGW's x86-64 libgcc.a), Ghidra imports its members into a
project as a batch import does (-import LIB -recursive), analyzed with FunctionIDHeadlessPrescript
(Function ID, Library Identification and the demanglers off, Scalar Operand References on). Then:

  ghidra        Ghidra populates a new database from the project folder (OracleFid.java, as
                IngestTask does);
  project       Geryon populates one from the same folder, reading Ghidra's stored programs: the
                ingest and the hasher alone;
  files         Geryon populates one straight from the library, its members imported and analyzed
                in memory: its import and analysis too (--skip-files leaves it out). It analyzes
                with Ghidra's defaults (--default-off ""), since analysis.default_off's (the
                Non-Returning Functions analyzers off) give other bodies where Ghidra takes a
                call for non-returning; --geryon-defaults analyzes as the settings say.

Each database is dumped by content (keys resolved, since they're random): Geryon's by
`geryon-cli fid dump`, and each of Geryon's by Ghidra too (OracleFid.java mode=dump), which must
read what Geryon wrote and see the same. Libraries, function records and relations are compared
as multisets against Ghidra's, with and without entry points and domain paths: within a program
Ghidra keeps a duplicate in an order that changes from run to run, Geryon the first by address.
The populate results' counts are compared too. Exit 1 on any difference.

Ghidra runs with the environment given (run it with the private XDG directories). Run with
`python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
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
HEADLESS_HEAP = "2G"
DEFAULT_LIBS = ["/usr/lib/gcc/x86_64-w64-mingw32/13-posix/libgcc.a=x86:LE:64:default"]


def headless(install: pathlib.Path, where: pathlib.Path, project: str, *args: str, log: pathlib.Path) -> None:
    cmd = [str(install / "support" / "analyzeHeadless"), str(where), project, *args,
           "-scriptPath", str(JAVA), "-max-cpu", "2", "-log", str(log.with_suffix(".log")),
           "-scriptlog", str(log.with_suffix(".script.log"))]
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=HEADLESS_HEAP)
    with open(log.with_suffix(".out"), "w") as out:
        rc = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT, env=env).returncode
    if rc != 0:
        raise SystemExit(f"analyzeHeadless {project}: exit {rc}, see {log.with_suffix('.out')}")


def cli_run(cli: pathlib.Path, *args: str, out: pathlib.Path | None = None, log: pathlib.Path | None = None) -> None:
    with open(out, "w") if out else open(os.devnull, "w") as stdout, open(log, "w") if log else open(os.devnull, "w") as stderr:
        rc = subprocess.run([str(cli), *args], stdout=stdout, stderr=stderr).returncode
    if rc != 0:
        raise SystemExit(f"geryon-cli {' '.join(args[:2])}: exit {rc}" + (f", see {log}" if log else ""))


def load(path: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


FUNCTION_KEYS = ("library", "name", "code_units", "full_hash", "specific_additional", "specific_hash", "flags")
PLACE_KEYS = ("path", "entry")
RELATION_KEYS = ("kind", "library", "name", "full_hash", "other_full_hash")


def records(dump: list[dict], placed: bool) -> dict[str, collections.Counter]:
    out = {"library": collections.Counter(), "function": collections.Counter(), "relation": collections.Counter()}
    for r in dump:
        kind = r["kind"]
        if kind == "library":
            out["library"][json.dumps({k: v for k, v in r.items() if k != "ghidra_version"}, sort_keys=True)] += 1
        elif kind == "function":
            keys = FUNCTION_KEYS + (PLACE_KEYS if placed else ())
            out["function"][json.dumps({k: r.get(k) for k in keys}, sort_keys=True)] += 1
        else:
            keys = RELATION_KEYS + (PLACE_KEYS if placed else ())
            out["relation"][json.dumps({k: r.get(k) for k in keys} if "unresolved" not in r else {"kind": kind, "unresolved": True}, sort_keys=True)] += 1
    return out


def compare(ghidra: list[dict], geryon: list[dict], examples: int) -> dict:
    result = {}
    for placed in (False, True):
        a, b = records(ghidra, placed), records(geryon, placed)
        for kind in a:
            only_ghidra = a[kind] - b[kind]
            only_geryon = b[kind] - a[kind]
            name = kind + ("+place" if placed else "")
            result[name] = {"ghidra": sum(a[kind].values()), "geryon": sum(b[kind].values()),
                            "only_ghidra": sum(only_ghidra.values()), "only_geryon": sum(only_geryon.values()),
                            "examples_ghidra": [json.loads(k) for k in list(only_ghidra)[:examples]],
                            "examples_geryon": [json.loads(k) for k in list(only_geryon)[:examples]]}
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lib", action="append", help="a static library and its language: PATH=LANGUAGE (repeatable)")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli", type=pathlib.Path)
    ap.add_argument("--work")
    ap.add_argument("--report", type=pathlib.Path)
    ap.add_argument("--examples", type=int, default=5)
    ap.add_argument("--skip-files", action="store_true", help="leave out Geryon's populate from the files")
    ap.add_argument("--geryon-defaults", action="store_true", help="analyze the files with analysis.default_off, not Ghidra's defaults")
    args = ap.parse_args()
    install = ghidra_install(args.ghidra)
    cli = args.cli or default_cli()
    root = work_root(args.work, "fid-check")
    report: dict = {}
    failed = False
    for spec in args.lib or DEFAULT_LIBS:
        path_text, _, language = spec.partition("=")
        lib = pathlib.Path(path_text)
        # A name for the run: the target's directory and the library ("x86_64-w64-mingw32-libgcc").
        target = next((p.name for p in lib.parents if "mingw32" in p.name or "linux" in p.name), lib.parent.name)
        key = f"{target}-{lib.stem}"
        work = root / key
        print(f"{key}: {lib} ({language})", flush=True)
        work.mkdir(parents=True, exist_ok=True)
        folder = "/" + lib.name
        library = ["family=" + lib.stem, "version=1", "variant=" + key, "language=" + language]

        # Ghidra's project: the members imported and analyzed as Ghidra's FID documentation says.
        project = work / "fid.gpr"
        if not (work / "imported").exists():
            shutil.rmtree(work / "fid.rep", ignore_errors=True)
            project.unlink(missing_ok=True)
            headless(install, work, "fid", "-import", str(lib), "-recursive", "-preScript", "FunctionIDHeadlessPrescript.java", log=work / "import")
            (work / "imported").write_text("ok\n")
        listing = subprocess.run([str(cli), "project", "ls", str(project), "--dump"], capture_output=True, text=True, check=True).stdout
        rows = [json.loads(line) for line in listing.splitlines() if line.strip()]
        names = sorted(r["path"] for r in rows if r.get("t") == "file" and r.get("content_type") == "Program" and r["path"].startswith(folder + "/"))
        if not names:
            raise SystemExit(f"{key}: no programs in {project}{folder}")
        first = names[0].rsplit("/", 1)[1]

        def oracle(*script_args: str, log: str) -> None:
            headless(install, work, "fid" + folder, "-process", first, "-readOnly", "-noanalysis", "-postScript", "OracleFid.java", *script_args,
                     log=work / log)

        dumps: dict[str, pathlib.Path] = {}
        # Ghidra's populate, and its dump.
        ghidra_fidb = work / "ghidra.fidb"
        ghidra_fidb.unlink(missing_ok=True)
        oracle("mode=populate", f"fidb={ghidra_fidb}", f"folder={folder}", *library, f"out={work / 'ghidra-result.json'}", log="ghidra-populate")
        oracle("mode=dump", f"fidb={ghidra_fidb}", f"out={work / 'ghidra.jsonl'}", log="ghidra-dump")
        dumps["ghidra"] = work / "ghidra.jsonl"

        # Geryon's, from the project and from the files.
        family, version, variant, lang = (a.split("=", 1)[1] for a in library)
        populate = ["--family", family, "--version", version, "--variant", variant, "--language", lang]
        sides = [("project", ["--project", str(project), "--folder", folder])]
        if not args.skip_files:
            sides.append(("files", ([] if args.geryon_defaults else ["--default-off", ""]) + [str(lib)]))
        results = {"ghidra": json.loads((work / "ghidra-result.json").read_text())}
        for side, source in sides:
            fidb = work / f"{side}.fidb"
            fidb.unlink(missing_ok=True)
            cli_run(cli, "fid", "create", str(fidb))
            cli_run(cli, "fid", "populate", str(fidb), *populate, "--report", str(work / f"{side}-result.json"), *source,
                    out=work / f"{side}-populate.txt", log=work / f"{side}-populate.err")
            results[side] = json.loads((work / f"{side}-result.json").read_text())
            cli_run(cli, "fid", "dump", str(fidb), out=work / f"{side}.jsonl")
            oracle("mode=dump", f"fidb={fidb}", f"out={work / (side + '-by-ghidra.jsonl')}", log=f"{side}-dump")
            dumps[side] = work / f"{side}.jsonl"
            dumps[side + "-by-ghidra"] = work / f"{side}-by-ghidra.jsonl"

        ghidra = load(dumps["ghidra"])
        entry = {"library": str(lib), "language": language, "programs": len(names), "results": {}}
        for side, _ in sides:
            mine = load(dumps[side])
            # What Ghidra reads of Geryon's database is what Geryon wrote.
            read_back = compare(load(dumps[side + "-by-ghidra"]), mine, args.examples)
            same_read = all(v["only_ghidra"] == 0 and v["only_geryon"] == 0 for v in read_back.values())
            versus = compare(ghidra, mine, args.examples)
            counts = {"ghidra": results["ghidra"].get("counts"), side: results[side].get("counts")}
            entry["results"][side] = {"read_back_equal": same_read, "read_back": read_back if not same_read else None, "versus_ghidra": versus, "counts": counts}
            differ = {k: (v["only_ghidra"], v["only_geryon"]) for k, v in versus.items() if v["only_ghidra"] or v["only_geryon"]}
            print(f"  {side}: Ghidra reads it back {'equal' if same_read else 'DIFFERENT'}; "
                  f"functions {versus['function']['geryon']} (Ghidra {versus['function']['ghidra']}), "
                  f"relations {versus['relation']['geryon']} (Ghidra {versus['relation']['ghidra']}); "
                  + ("equal" if not differ else "differ: " + ", ".join(f"{k} -{a}/+{b}" for k, (a, b) in differ.items())), flush=True)
            if counts["ghidra"] != counts[side]:
                print(f"    counts: Ghidra {counts['ghidra']}\n            Geryon {counts[side]}", flush=True)
            if not same_read or differ or counts["ghidra"] != counts[side]:
                failed = True
        report[key] = entry
    if args.report:
        args.report.write_text(json.dumps(report, indent=1) + "\n")
    print("FID differences" if failed else "all equal", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
