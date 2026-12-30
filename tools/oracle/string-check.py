#!/usr/bin/env python3
"""Cross-checks Geryon's string rendering against Ghidra's StringDataInstance.

Usage:
  string-check.py [--ghidra DIR] [--cli PATH] [--cases N] [--seed N] [--heap SIZE] [--work DIR]
                  [--show N]

Generates N seeded random byte strings in every charset and string layout Geryon decodes
(printable text, control characters, nulls, quotes, non-Latin scripts, surrogates, byte-order
marks, malformed sequences, odd lengths, wrong Pascal lengths), renders each with Ghidra
(checks/StringRender.java, one headless run over a tiny raw import) and with
`geryon-cli check-strings`, and compares the representation, the value and the s_ label.
Exits 1 when anything differs. Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import pathlib
import random
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import default_cli, ghidra_install, work_root  # noqa: E402

CHECKS = pathlib.Path(__file__).resolve().parent / "checks"
CHARSETS = ["US-ASCII", "ISO-8859-1", "UTF-8", "UTF-16", "UTF-16LE", "UTF-16BE", "UTF-32", "UTF-32LE", "UTF-32BE"]
LAYOUTS = ["FIXED_LEN", "NULL_TERMINATED_UNBOUNDED", "PASCAL_255", "PASCAL_64k"]

# Code points worth rendering: escapes, quotes, other scripts (for the label's prefixes),
# marks, format and private-use characters, unassigned ones, and supplementary planes.
SPECIAL = [0x00, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1B, 0x1F, 0x20, 0x22, 0x27, 0x5C, 0x7F,
           0x80, 0x85, 0x9F, 0xA0, 0xAD, 0xFF, 0x100, 0x2028, 0x200B, 0x200D, 0x202E, 0xFEFF, 0xFFFD,
           0xFFFE, 0xFFFF, 0xE000, 0xF8FF, 0x0378, 0x0301, 0x0410, 0x0436, 0x05D0, 0x0627, 0x0915,
           0x0E01, 0x10A0, 0x1100, 0x3042, 0x30A2, 0x4E2D, 0xAC00, 0x1F600, 0x10000, 0x1D11E,
           0x20000, 0xE0001, 0x10FFFF]
RANGES = [(0x20, 0x7E), (0x00, 0x1F), (0x80, 0xFF), (0x370, 0x3FF), (0x400, 0x4FF), (0x590, 0x6FF),
          (0x900, 0x97F), (0x3040, 0x30FF), (0x4E00, 0x9FFF), (0xAC00, 0xD7A3), (0x1F300, 0x1F6FF)]


def random_code_point(rng: random.Random, limit: int) -> int:
    while True:
        roll = rng.random()
        if roll < 0.45:
            cp = rng.randint(0x20, 0x7E)
        elif roll < 0.65:
            cp = rng.choice(SPECIAL)
        else:
            lo, hi = rng.choice(RANGES)
            cp = rng.randint(lo, hi)
        if cp <= limit and not 0xD800 <= cp <= 0xDFFF:
            return cp


def encode_units(rng: random.Random, charset: str, big: bool) -> bytes:
    """Mostly well-formed text in `charset`, with some deliberate damage."""
    out = bytearray()
    width = 4 if charset.startswith("UTF-32") else 2 if charset.startswith("UTF-16") else 1
    order = "big" if big else "little"
    if charset.endswith("LE"):
        order = "little"
    elif charset.endswith("BE"):
        order = "big"
    if width > 1 and rng.random() < 0.15:  # a byte-order mark, either way round
        bom_order = order if rng.random() < 0.6 else ("big" if order == "little" else "little")
        out += (0xFEFF).to_bytes(width, bom_order)
    limit = 0x7F if charset == "US-ASCII" else 0xFF if charset == "ISO-8859-1" else 0x10FFFF
    words = rng.choice([1, 2, 4, 8, 16, 24, 40])
    for _ in range(words):
        roll = rng.random()
        if roll < 0.05:
            out += bytes(rng.randint(0, 255) for _ in range(rng.randint(1, 3)))  # garbage
        elif roll < 0.08 and width == 2:
            out += rng.choice([0xD800, 0xDBFF, 0xDC00, 0xDFFF]).to_bytes(2, order)  # lone surrogate
        elif roll < 0.10 and width == 4:
            out += rng.choice([0xD800, 0xDFFF, 0x110000, 0xFFFFFFFF, 0x80000000]).to_bytes(4, order)
        elif roll < 0.13 and charset == "UTF-8":
            out += rng.choice([b"\xC0\xAF", b"\xE0\x80", b"\xED\xA0\x80", b"\xF4\x90\x80\x80", b"\x80",
                               b"\xFE", b"\xF0\x9F\x98"])  # overlong, truncated, surrogate, too big
        elif roll < 0.16:
            out += bytes(width)  # an embedded null
        else:
            cp = random_code_point(rng, limit if charset != "US-ASCII" or rng.random() < 0.9 else 0xFF)
            if charset in ("US-ASCII", "ISO-8859-1"):
                out.append(cp & 0xFF)
            elif charset == "UTF-8":
                out += chr(cp).encode("utf-8")
            elif width == 2:
                out += chr(cp).encode("utf-16-be" if order == "big" else "utf-16-le")
            else:
                out += cp.to_bytes(4, order)
    if rng.random() < 0.3:
        out += bytes(width * rng.randint(1, 3))  # trailing nulls
    if rng.random() < 0.1 and out:
        del out[-rng.randint(1, min(3, len(out))):]  # cut mid-character
    return bytes(out)


def make_case(rng: random.Random, i: int) -> dict:
    charset = rng.choice(CHARSETS)
    layout = rng.choice(LAYOUTS)
    big = rng.random() < 0.3
    body = b"" if rng.random() < 0.03 else encode_units(rng, charset, big)
    if layout.startswith("PASCAL"):
        width = 4 if charset.startswith("UTF-32") else 2 if charset.startswith("UTF-16") else 1
        prefix = 1 if layout == "PASCAL_255" else 2
        count = len(body) // width
        roll = rng.random()
        if roll < 0.15:
            count = rng.randint(0, 255 if prefix == 1 else 0xFFFF)  # longer than the bytes
        elif roll < 0.25:
            count = max(0, count - rng.randint(1, 3))  # shorter
        elif roll < 0.30:
            count = 0
        count &= 0xFF if prefix == 1 else 0xFFFF
        body = count.to_bytes(prefix, "big" if big else "little") + body
    return {"id": i, "charset": charset, "layout": layout, "hex": body.hex(), "big_endian": big}


def run_ghidra(install: pathlib.Path, cases: pathlib.Path, out: pathlib.Path, work: pathlib.Path, heap: str) -> None:
    tiny = work / "tiny.bin"
    tiny.write_bytes(b"\x90" * 16)
    log = work / "headless.log"
    # A throwaway project; not under work, which may be hidden (~/.cache) and Ghidra refuses
    # project paths with elements starting with '.'.
    with tempfile.TemporaryDirectory(prefix="geryon-strings-") as project:
        run_headless(install, project, tiny, cases, out, log, heap)


def run_headless(install: pathlib.Path, project: str, tiny: pathlib.Path, cases: pathlib.Path, out: pathlib.Path,
                 log: pathlib.Path, heap: str) -> None:
    cmd = [str(install / "support" / "analyzeHeadless"), project, "geryon_strings",
           "-import", str(tiny), "-loader", "BinaryLoader", "-processor", "x86:LE:64:default",
           "-noanalysis", "-scriptPath", str(CHECKS),
           "-postScript", "StringRender.java", f"in={cases}", f"out={out}",
           "-deleteProject", "-log", str(log)]
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=heap)
    res = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0 or not out.exists():
        sys.stderr.write("\n".join(res.stdout.splitlines()[-30:]) + "\n")
        raise SystemExit("error: analyzeHeadless failed (see above)")


def load(path: pathlib.Path) -> dict[int, dict]:
    with path.open(encoding="utf-8") as f:
        return {r["id"]: r for r in map(json.loads, f) if r}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ghidra")
    ap.add_argument("--cli", type=pathlib.Path)
    ap.add_argument("--cases", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--heap", default="1G", help="headless JVM heap (one JVM; default 1G)")
    ap.add_argument("--work")
    ap.add_argument("--show", type=int, default=3, help="examples per kind of difference")
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    cli = args.cli or default_cli()
    work = work_root(args.work, "string-check")
    rng = random.Random(args.seed)
    cases_path = work / "cases.jsonl"
    cases = [make_case(rng, i) for i in range(args.cases)]
    with cases_path.open("w", encoding="utf-8") as f:
        for c in cases:
            f.write(json.dumps(c) + "\n")

    java_out, geryon_out = work / "ghidra.jsonl", work / "geryon.jsonl"
    geryon_out.unlink(missing_ok=True)
    # Ghidra's results depend only on the cases, the script and the install: reuse them.
    key = hashlib.sha256(cases_path.read_bytes() + (CHECKS / "StringRender.java").read_bytes() +
                         str(install).encode()).hexdigest()
    key_path = work / "ghidra.key"
    if not (java_out.exists() and key_path.exists() and key_path.read_text() == key):
        java_out.unlink(missing_ok=True)
        print(f"rendering {len(cases)} strings with Ghidra (one headless run)...", flush=True)
        run_ghidra(install, cases_path, java_out, work, args.heap)
        key_path.write_text(key)
    subprocess.run([str(cli), "check-strings", str(cases_path), "-o", str(geryon_out)], check=True)

    java, geryon = load(java_out), load(geryon_out)
    kinds: collections.Counter[tuple] = collections.Counter()
    examples: dict[tuple, list] = collections.defaultdict(list)
    for c in cases:
        j, g = java.get(c["id"]), geryon.get(c["id"])
        if j is None or g is None:
            key = ("missing", "ghidra" if j is None else "geryon", c["charset"], c["layout"])
            kinds[key] += 1
            if len(examples[key]) < args.show:
                examples[key].append((c, j, g))
            continue
        for field in ("repr", "value", "label"):
            if j.get(field) != g.get(field) or "error" in g:
                key = (field, c["charset"], c["layout"])
                kinds[key] += 1
                if len(examples[key]) < args.show:
                    examples[key].append((c, j, g))
                break
    bad = sum(kinds.values())
    for key, n in sorted(kinds.items(), key=lambda kv: -kv[1]):
        print(f"{n:6d}  {' '.join(key)}")
        for c, j, g in examples[key][:args.show]:
            print(f"        hex {c['hex'] or '(empty)'} big_endian={c['big_endian']}")
            for name, r in (("ghidra", j), ("geryon", g)):
                if r is not None:
                    shown = {k: r.get(k) for k in ("repr", "value", "label", "error") if k in r}
                    print(f"        {name}: {json.dumps(shown, ensure_ascii=False)}")
    print(f"{len(cases) - bad} of {len(cases)} strings render the same")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
