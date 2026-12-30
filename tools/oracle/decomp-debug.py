#!/usr/bin/env python3
"""Checks Geryon's Debug Function Decompilation file against Ghidra's own.

Usage: decomp-debug.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--work DIR] [--verbose]

For a few functions of the decomp-markup project, which has equates, overrides and extensions on
it, has Ghidra and Geryon each write the debug XML and compares them part by part: the image's
bytes, the data types, the symbols, the context, comments, strings, constants, options, overrides
and injections. Order within a part only matters where the file's meaning depends on it. Run
decomp-markup.py first; it makes the project. Run with `python3 -I`.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, work_root  # noqa: E402

JAVA = pathlib.Path(__file__).resolve().parent / "java"
FUNCTIONS = 6  # of each program: those with the most to say


def canon(e: ET.Element) -> str:
    """An element as text: attributes in a fixed order, children in theirs, space normal."""
    attrs = " ".join(f"{k}={v}" for k, v in sorted(e.attrib.items()))
    text = " ".join((e.text or "").split())
    return f"<{e.tag} {attrs}>{text}" + "".join(canon(c) for c in e) + f"</{e.tag}>"


def parts(path: pathlib.Path) -> dict[str, collections.Counter]:
    """Each part of the file, as what's in it. Symbols go by scope."""
    root = ET.parse(path).getroot()
    out: dict[str, collections.Counter] = {}
    image = root.find("binaryimage")
    out["arch"] = collections.Counter([image.get("arch")])
    # Bytes byte by byte: where a chunk breaks doesn't change what it holds.
    data: collections.Counter = collections.Counter()
    for chunk in image.findall("bytechunk"):
        offset = int(chunk.get("offset"), 16)
        for line in (chunk.text or "").split("\n"):
            hexes = line.replace(" ", "")
            for i in range(0, len(hexes), 2):
                data[(chunk.get("space"), offset, hexes[i:i + 2], chunk.get("readonly", "false"))] += 1
                offset += 1
    out["bytes"] = collections.Counter(data.keys())
    state = root.find("save_state")
    types = state.find("typegrp")
    out["types"] = collections.Counter({canon(t): 1 for t in types})
    symbols: collections.Counter = collections.Counter()
    scopes: collections.Counter = collections.Counter()
    for scope in state.find("db").findall("scope"):
        parent = scope.find("parent")
        scopes[(scope.get("name"), scope.get("id"), parent.get("id") if parent is not None else None)] = 1
        for symbol in scope.find("symbollist"):
            symbols[(scope.get("id"), canon(symbol))] = 1
    out["scopes"] = scopes
    out["symbols"] = symbols
    context = state.find("context_points")
    out["context"] = collections.Counter({canon(c): 1 for c in context})
    for name in ("commentdb", "stringmanage", "constantpool", "optionslist", "flowoverridelist", "injectdebug"):
        part = state.find(name)
        out[name] = collections.Counter({canon(c): 1 for c in part}) if part is not None else collections.Counter()
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--cli")
    ap.add_argument("--work")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    install = ghidra_install(args.ghidra)
    fixture = corpus / "work" / "decomp-markup"
    if not (fixture / "project" / "markup.gpr").exists() or not (fixture / "stamp").exists():
        raise SystemExit("no decomp-markup project: run decomp-markup.py first")
    # Ghidra's files go with the project they're of: remade, it has other symbol ids.
    work = work_root(args.work or str(corpus / "work" / "decomp-debug" / (fixture / "stamp").read_text()[:16]), "decomp-debug")
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM="2G")

    failed = 0
    compared = 0
    for program in ("unions_bitfields", "syscalls", "control_flow"):
        # The largest functions, by how much C they take.
        subprocess.run([str(cli), "decompile", "--ghidra-comments", str(fixture / "project" / "markup.gpr"), "/" + program, "--json", "-o", str(work / "c.jsonl"), "--jobs", "2"],
                       capture_output=True, text=True)
        entries = []
        with (work / "c.jsonl").open(encoding="utf-8", errors="replace") as f:
            for line in f:
                rec = json.loads(line)
                if rec.get("status") == "ok":
                    entries.append((len(rec.get("c", "")), rec["entry"]))
        entries.sort(reverse=True)
        for _, entry in entries[:FUNCTIONS]:
            stem = f"{program}_{entry.replace(':', '_')}"
            theirs, mine = work / f"{stem}.ghidra.xml", work / f"{stem}.geryon.xml"
            if not theirs.exists():
                subprocess.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                                str(install / "support" / "analyzeHeadless"), str(fixture / "project"), "markup", "-process", program,
                                "-readOnly", "-noanalysis", "-scriptPath", str(JAVA), "-postScript", "OracleDecompileDebug.java",
                                f"entry={entry}", f"out={theirs}", "-log", str(work / "headless.log"), "-scriptlog", str(work / "script.log")],
                               check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            r = subprocess.run([str(cli), "decompile", "--ghidra-comments", str(fixture / "project" / "markup.gpr"), "/" + program, "--function", entry,
                                "--debug-xml", str(mine), "--jobs", "1", "--timeout", "60"], capture_output=True, text=True, errors="replace")
            if r.returncode != 0:
                print(f"{stem}: exit {r.returncode}: {r.stderr.strip()[-200:]}")
                failed += 1
                continue
            a, b = parts(theirs), parts(mine)
            compared += 1
            for part in a:
                missing = a[part] - b[part]
                # More types than Ghidra's is harmless: it lists only those of some symbols.
                extra = collections.Counter() if part == "types" else b[part] - a[part]
                if not missing and not extra:
                    continue
                failed += 1
                print(f"{stem} {part}: {sum(missing.values())} missing, {sum(extra.values())} extra")
                if args.verbose:
                    for item in list(missing)[:3]:
                        print(f"  - {str(item)[:300]}")
                    for item in list(extra)[:3]:
                        print(f"  + {str(item)[:300]}")
    print(f"{compared} functions compared, {failed} differences")
    return 0 if failed == 0 and compared > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
