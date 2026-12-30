#!/usr/bin/env python3
"""Compares Geryon's PDB reader with Ghidra's (PDB Universal).

Usage:
  pdb-check.py [--file PDB ...] [--corpus DIR] [--cli PATH] [--ghidra DIR] [--examples N]

Each .pdb (--file, else every one under <corpus>/bin) is read by OraclePdb.java in one
analyzeHeadless run and by `geryon-cli pdb`. The header, each type stream's bounds, and every type
and item record's class and text (Java's toString) are compared, then the symbols: each record of
the symbol records stream and the modules' streams (class and text), MsSymbolIterator's walk of
each, the global and public hash records' symbol offsets and the publics' address, thunk and
section maps, then each module's line information: its C11 lines, each C13 section (class, toString
and dump; the file checksums' offsets), how the walk over them ended, and how many sections each
kind's filtered iterator finds. Differences are counted by the record's class (or the line's kind),
with examples.
"""

import argparse
import json
import os
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parent / "java"


def records(path: pathlib.Path) -> dict[str, dict]:
    """The lines worth comparing, by a key: the header, the streams, each type record, each symbol
    record (by stream and offset), each iterator walk (by module), the hash records' offsets and the
    address map (by tag and place, so the order counts) and the publics' maps."""
    out: dict[str, dict] = {}
    places: dict[str, int] = {}
    for line in path.read_text(errors="replace").splitlines():
        j = json.loads(line)
        t = j.get("t")
        if t == "header":
            out["header"] = {k: j[k] for k in ("version", "signature", "age", "guid") if k in j}
        elif t in ("tpi", "ipi"):
            out[t] = {"min": j["min"], "max": j["max"]}
        elif t == "type":
            out[j["n"]] = {k: v for k, v in j.items() if k in ("class", "text", "error")}
        elif t == "symbol":
            out[f"symbol {j['stream']}:{j['offset']}"] = {k: v for k, v in j.items() if k in ("class", "text", "error")}
        elif t == "symbol_error":
            out[f"symbol_error {j['stream']}"] = {"error": j["error"]}
        elif t == "iter":
            out[f"iter {j['module']}"] = {k: v for k, v in j.items() if k in ("offsets", "classes", "error")}
        elif t in ("global", "public", "address"):
            place = places.get(t, 0)
            places[t] = place + 1
            out[f"{t} {place}"] = {"offset": j["offset"]}
        elif t in ("global_error", "public_error", "address_error"):
            out[t] = {"error": j["error"]}
        elif t == "psi":
            out["psi"] = {k: v for k, v in j.items() if k != "t"}
        elif t == "c11":
            out[f"c11 {j['module']}"] = {k: v for k, v in j.items() if k in ("class", "text", "dump", "error")}
        elif t == "c13":
            out[f"c13 {j['module']}:{j['n']}"] = {k: v for k, v in j.items() if k in ("class", "text", "text_error", "dump", "offsets")}
        elif t == "c13_end":
            out[f"c13_end {j['module']}"] = {k: v for k, v in j.items() if k in ("count", "error")}
        elif t == "c13_filter":
            out[f"c13_filter {j['module']} {j['class']}"] = {k: v for k, v in j.items() if k in ("count", "error")}
        elif t == "error":
            out["error"] = {"error": j["error"]}
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--corpus")
    ap.add_argument("--cli")
    ap.add_argument("--ghidra")
    ap.add_argument("--work")
    ap.add_argument("--heap", default="2G")
    ap.add_argument("--examples", type=int, default=5)
    args = ap.parse_args()
    corpus = corpus_dir(args.corpus)
    install = ghidra_install(args.ghidra)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    work = work_root(args.work, "pdb-check")

    files = [pathlib.Path(f).resolve() for f in args.file] or sorted((corpus / "bin").rglob("*.pdb"))
    listing = work / "pdbs.txt"
    listing.write_text("".join(f"{f}\n" for f in files))
    print(f"{len(files)} PDBs", flush=True)
    golden = work / "ghidra"
    golden.mkdir(exist_ok=True)
    for old in golden.glob("*.jsonl"):
        old.unlink()
    project = sorted((corpus / "projects").glob("*/programs-x86_64-linux-gnu-96217183.gpr"))[0]
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)
    code = subprocess.run([str(install / "support" / "analyzeHeadless"), str(project.parent), f"{project.stem}/{project.stem}/O2g", "-process", "hello",
                           "-readOnly", "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OraclePdb.java", f"pdbs={listing}",
                           f"out={golden}", "-log", str(work / "ghidra.log"), "-scriptlog", str(work / "script.log")],
                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, env=env).returncode
    if code != 0:
        print(f"ghidra exited {code}")
        return 1

    by_class: dict[str, int] = {}
    shown = 0
    total = equal = 0
    ran = 0
    symbols = {"ghidra": 0, "geryon": 0}
    c11 = {"ghidra": 0, "geryon": 0}
    c13 = {"ghidra": 0, "geryon": 0}
    c13_classes: dict[str, int] = {}
    for i, f in enumerate(files):
        theirs_path = golden / f"{i}.jsonl"
        if not theirs_path.exists():
            print(f"  {f}: no output from Ghidra")
            continue
        ours_path = work / f"geryon-{i}.jsonl"
        mine = subprocess.run([str(cli), "pdb", str(f), "-o", str(ours_path)], capture_output=True, text=True, errors="replace")
        ours = records(ours_path) if ours_path.exists() else {}
        if mine.returncode != 0:
            ours["error"] = {"error": mine.stderr.strip().removeprefix("error: ")}
        theirs = records(theirs_path)
        ran += 1
        symbols["ghidra"] += sum(1 for k in theirs if k.startswith("symbol "))
        symbols["geryon"] += sum(1 for k in ours if k.startswith("symbol "))
        for side, recs in (("ghidra", theirs), ("geryon", ours)):
            c11[side] += sum(1 for k in recs if k.startswith("c11 "))
            c13[side] += sum(1 for k in recs if k.startswith("c13 "))
        for k, v in theirs.items():
            if k.startswith("c13 "):
                c13_classes[v["class"]] = c13_classes.get(v["class"], 0) + 1
        for key in sorted(set(theirs) | set(ours)):
            if key in ("ipi", "tpi", "header", "error") and key not in theirs:
                # Ghidra's probe writes fewer header fields; only what it has is compared.
                continue
            t, o = theirs.get(key), ours.get(key)
            if key == "header" and o is not None:
                o = {k: o[k] for k in t if k in o}
            if key in ("tpi", "ipi") and o is not None:
                o = {k: o[k] for k in t if k in o}
            total += 1
            if t == o:
                equal += 1
                continue
            cls = (t or o or {}).get("class", key.split(" ")[0])
            by_class[cls] = by_class.get(cls, 0) + 1
            if shown < args.examples:
                shown += 1
                print(f"  {f.name} {key}\n    ghidra {json.dumps(t)[:400]}\n    geryon {json.dumps(o)[:400]}")
    print(f"{ran} programs ran")
    print(f"{symbols['ghidra']} symbol records from Ghidra, {symbols['geryon']} from Geryon")
    print(f"{c11['ghidra']} C11 line records from Ghidra, {c11['geryon']} from Geryon")
    print(f"{c13['ghidra']} C13 sections from Ghidra, {c13['geryon']} from Geryon")
    for cls, count in sorted(c13_classes.items(), key=lambda kv: -kv[1]):
        print(f"  {count:6d} {cls}")
    print(f"{equal}/{total} equal")
    for cls, count in sorted(by_class.items(), key=lambda kv: -kv[1]):
        print(f"  {count:6d} {cls}")
    return 0 if equal == total else 1


if __name__ == "__main__":
    sys.exit(main())
