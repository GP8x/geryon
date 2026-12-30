#!/usr/bin/env python3
"""Cross-checks Geryon's value encoding against Ghidra's DataType.encodeRepresentation.

Usage:
  value-check.py [--ghidra DIR] [--cli PATH] [--cases N] [--seed N] [--heap SIZE] [--work DIR]
                 [--show N]

Generates N seeded cases: a built-in type (integers in each format, booleans, colors, chars,
floats, strings in each layout), the settings made on it (format, charset, endian, padding), the
memory the data starts with, and texts to encode (valid and broken numbers, chars and strings,
escapes, other scripts' digits, values at and past each type's range). Ghidra encodes each text,
and its own representation of the data, with checks/ValueEncode.java (one headless run over a tiny
raw import); Geryon encodes the same with `geryon-cli check-values`. Edit Value must accept what
Patch Data accepts and give the same bytes; the messages differ by design. Encodings Geryon
doesn't do yet (2-, 10- and 16-byte floats) are counted apart. Exits 1 when anything differs.
Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import pathlib
import random
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import default_cli, ghidra_install, work_root  # noqa: E402

CHECKS = pathlib.Path(__file__).resolve().parent / "checks"

INTEGERS = ["byte", "sbyte", "word", "sword", "dword", "sdword", "qword", "sqword", "int", "uint", "short", "ushort",
            "long", "ulong", "longlong", "ulonglong", "int3", "uint3", "int5", "uint5", "int6", "uint6", "int7", "uint7",
            "int16", "uint16", "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t",
            "uint64_t", "intptr_t", "uintptr_t", "bool", "RGB16", "RGB32"]
CHARS = ["char", "schar", "uchar", "wchar_t", "wchar16", "wchar32"]
FLOATS = ["float", "double", "float4", "float8", "float2", "float10", "float16", "longdouble"]
STRINGS = ["string", "TerminatedCString", "unicode", "TerminatedUnicode", "unicode32", "TerminatedUnicode32",
           "PascalString255", "PascalString", "PascalUnicode", "string-utf8"]
OTHERS = ["pointer", "MacTime", "RepString", "undefined4"]
CHARSETS = ["US-ASCII", "ISO-8859-1", "UTF-8", "UTF-16", "UTF-16LE", "UTF-16BE", "UTF-32", "UTF-32LE", "UTF-32BE",
            "windows-1252"]

INT_TEXTS = ["", "0", "1", "-1", "-0", "+0", "0h", "1h", "-1h", "FFh", "ffh", "7Fh", "80h", "FFFFh", "7FFFh",
             "8000h", "7FFFFFFFh", "80000000h", "FFFFFFFFh", "100000000h", "7FFFFFFFFFFFFFFFh",
             "8000000000000000h", "FFFFFFFFFFFFFFFFh", "10000000000000000h", "h", "-h", "+1h", "+-1h", "1-h",
             "0x10", "10", "255", "256", "-128", "-129", "127", "128", "65535", "65536", "-32768", "-32769",
             "4294967295", "4294967296", "-2147483648", "-2147483649", "18446744073709551615",
             "18446744073709551616", "-9223372036854775808", "-9223372036854775809", "101b", "2b", "-1b", "1b",
             "777o", "8o", "17o", "-1o", " 1", "1 ", "1h ", " 1h", "\u0661\u0662\u0663", "\uff11\uff12",
             "\uff11h", "Ah", "\uff41h", "'A'", "\"A\"", "'\\x41'", "41h", "'AB'", "'\u00e9'", "TRUE", "FALSE",
             "1.5", "0b1", "1_0", "00000000000000000000000000000001h", "-0h", "+FFh", "ah", "AH", "1H"]
CHAR_TEXTS = ["'A'", "'\\n'", "'\\0'", "'\\x41'", "'\\u00e9'", "'\\U0001F600'", "'\u00e9'", "'\U0001F600'", "41h",
              "'A',00h", "'AB'", "\"A\"", "u'A'", "U'A'", "u8'A'", "''", "'", "'A", "A", "", "41", "4h",
              "41h,", "'\\q'", "'\\x4'", "'\\'", "'\\x41\\x42'", "'\\u0041'", "'\\uD800'", "'\\uDC00'",
              "'\\U00110000'", "'\\UFFFFFFFF'", "'\\\\'", "'\\''", "'\"'", "u'\u4e2d'", "'\u4e2d'", "FFh",
              "41h,42h", "'A','B'", "'a'h", "\u00e9", "u8'\u00e9'", "'\\a\\b\\t\\v\\f\\r'"]
FLOAT_TEXTS = ["1.5", "-0", "0", "-0.0", "NaN", "-NaN", "Infinity", "-Infinity", "+Infinity", "inf", "1e40",
               "-1e40", "1e-50", "1.4E-45", "1.0E-45", "7.0E-46", "7.1E-46", "0x1.8p1", "0x1p-1074", "0X1P3",
               "0x1.8", "1.5f", "1.5d", "1.5F", " 2.5 ", "abc", "", "1e", ".5", "5.", ".", "+.5e-3",
               "3.4028235E38", "3.4028236E38", "3.40282357E38", "3.4028234664E38", "3.4028235677973366E38",
               "1.17549435E-38", "1.1754942E-38", "2.5e-324", "2.4e-324", "4.9e-324", "1.7976931348623157E308",
               "1.7976931348623159E308", "1e309", "1e-400", "0.1", "123456789012345678901234567890", "1_0",
               "1,5", "\u0661", "0x", "0x1p", "1e+", "0x.8p1", "0x8.p1", "0x.p1", "1e5d", "1.5ff", "\t3\n",
               "0x1.fffffep127", "0x1.ffffffp127", "0x1.fffffefffffffp127", "1.0E10", "100000000000000000000000",
               "0.000000000000000000000000000000000000000000001", "1e1000000000000", "-1e-1000000000000"]


def string_texts(rng: random.Random, length: int) -> list[str]:
    fixed = ["\"\"", "\"hello\"", "\"hello\",00h", "\"hi\",0Ah,\"there\"", "u8\"x\"", "u\"x\"", "U\"x\"",
             "\"\\x41\\x42\"", "\"\u00e9\"", "\"\U0001F600\"", "\"\\U0001F600\"", "\"\\u00e9\"", "\"a\\tb\\n\"",
             "'x'", "x", "\"abc", "\"abc\"x", "41h,42h", "00h", "\"a\",", "\"\u4e2d\u6587\"", "\"\\uFEFF\"",
             "\"\\0\\0\"", "\"\\\\\"", "\"\\\"\"", "\"'\"", "u\"\u00e9\"", "\"\\q\"", "\"\\x4\"", "FEh,FFh,\"x\""]
    out = rng.sample(fixed, 8)
    for n in (max(0, length - 2), max(0, length - 1), length, length + 1, length + 3):
        out.append("\"" + "".join(rng.choice("abcxyz09 ") for _ in range(n)) + "\"")
    for _ in range(3):
        n = rng.randint(0, length + 2)
        parts = []
        for _ in range(n):
            roll = rng.random()
            if roll < 0.7:
                parts.append(rng.choice("abcdefghijklmnopqrstuvwxyzABC0123456789 .,!?"))
            elif roll < 0.8:
                parts.append(rng.choice(["\\n", "\\t", "\\0", "\\\\", "\\\"", "\\'", "\\x7f", "\\u00e9"]))
            else:
                parts.append(chr(rng.choice([0xe9, 0xfc, 0x4e2d, 0x3042, 0x416, 0x1F600 - 0x10000 + 0x10000])))
        out.append("\"" + "".join(parts) + "\"")
    return out


def int_texts(rng: random.Random) -> list[str]:
    out = rng.sample(INT_TEXTS, 12)
    for _ in range(4):
        width = rng.choice([1, 2, 3, 4, 5, 6, 7, 8, 16])
        v = rng.randint(-(1 << (8 * width - 1)) - 2, (1 << (8 * width)) + 2)
        fmt = rng.choice(["h", "", "b", "o", "x"])
        if fmt == "h":
            s = ("-" if v < 0 else "") + format(abs(v), rng.choice(["X", "x"])) + "h"
        elif fmt == "b":
            s = ("-" if v < 0 else "") + format(abs(v), "b") + "b"
        elif fmt == "o":
            s = ("-" if v < 0 else "") + format(abs(v), "o") + "o"
        elif fmt == "x":
            s = hex(v)
        else:
            s = str(v)
        out.append(s)
    return out


FLOAT_SIZES = {"float": 4, "float4": 4, "double": 8, "float8": 8, "float2": 2, "float10": 10, "float16": 16}
# Past a double's reach: half's, x87's and quad's limits, and digits a double can't hold.
BIG_FLOAT_TEXTS = ["65504", "65520", "6.1035156E-5", "5.9604645E-8", "2.98e-8", "1e4932", "1.18973149535723176502E+4932",
                   "1.1897314953572317650857593266280070162E+4932", "3.36210314311209350626E-4932", "3.6451995318824746025E-4951",
                   "6.4751751194380251109244389582276465525E-4966", "1e-5000", "1.00000000000000000001",
                   "0.1000000000000000000000000000000000001", "123456789012345678901234567890.123456789", "-0.0",
                   "3.14159265358979323846264338327950288", "1e-4940", "1E+4933", "65519.99"]


def float_bits(rng: random.Random, size: int, t: str) -> bytes:
    """A float's bytes: zero, infinity, NaN, a subnormal, the smallest and largest normal, or random,
    little-endian; x87's integer bit set or not."""
    exp_bits = {2: 5, 4: 8, 8: 11, 10: 15, 16: 15}[size]
    frac_bits = {2: 10, 4: 23, 8: 52, 10: 64, 16: 112}[size]
    top = (1 << exp_bits) - 1
    kind = rng.choice(["zero", "inf", "nan", "sub", "min", "max", "rand", "rand", "rand"])
    exp = {"zero": 0, "inf": top, "nan": top, "sub": 0, "min": 1, "max": top - 1}.get(kind, rng.randint(1, top - 1))
    frac = {"zero": 0, "inf": 0, "min": 0, "max": (1 << frac_bits) - 1}.get(kind, rng.getrandbits(frac_bits) | (1 if kind in ("nan", "sub") else 0))
    if size == 10 and kind not in ("zero", "sub") and rng.random() < 0.85:
        frac |= 1 << 63  # the explicit integer bit
    value = (rng.getrandbits(1) << (exp_bits + frac_bits)) | (exp << frac_bits) | frac
    return value.to_bytes(size, "little")


def float_texts(rng: random.Random) -> list[str]:
    out = rng.sample(FLOAT_TEXTS, 12)
    for _ in range(4):
        roll = rng.random()
        if roll < 0.4:
            bits = rng.getrandbits(32)
            f = struct.unpack("<f", struct.pack("<I", bits))[0]
            out.append(rng.choice([repr(f), f"{f:.9g}", f"{f:.7g}", f"{f:.17g}"]))
        elif roll < 0.8:
            bits = rng.getrandbits(64)
            d = struct.unpack("<d", struct.pack("<Q", bits))[0]
            out.append(rng.choice([repr(d), f"{d:.17g}", d.hex()]))
        else:
            out.append(f"{rng.uniform(-1e6, 1e6):.{rng.randint(0, 12)}f}")
    return [t.replace("inf", "Infinity").replace("nan", "NaN") if t in ("inf", "-inf", "nan") else t for t in out]


def make_case(rng: random.Random, i: int) -> dict:
    roll = rng.random()
    settings: dict = {}
    length = -1
    hexed = bytes(rng.getrandbits(8) for _ in range(16))
    if roll < 0.40:
        t = rng.choice(INTEGERS)
        if rng.random() < 0.8:
            settings["format"] = rng.choice([0, 1, 2, 3, 4, 4, 7])
        if rng.random() < 0.3:
            settings["endian"] = rng.choice([0, 1, 2])
        if rng.random() < 0.2:
            settings["padded"] = rng.choice([0, 1])
        if settings.get("format") == 4 and rng.random() < 0.5:
            settings["charset"] = rng.choice(CHARSETS)
        if rng.random() < 0.3:
            hexed = bytes([rng.choice([0x41, 0x7a, 0x00, 0xe9])]) + bytes(15)
        texts = int_texts(rng)
        if settings.get("format") == 4:
            texts += rng.sample(CHAR_TEXTS, 5)
    elif roll < 0.60:
        t = rng.choice(CHARS)
        if t in ("char", "schar", "uchar") and rng.random() < 0.5:
            settings["charset"] = rng.choice(CHARSETS)
        if rng.random() < 0.3:
            settings["endian"] = rng.choice([0, 1, 2])
        if rng.random() < 0.2:
            hexed = rng.choice([b"\xfe\xff", b"\xff\xfe", b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00"]) + bytes(14)
        texts = rng.sample(CHAR_TEXTS, 14)
    elif roll < 0.75:
        t = rng.choice(FLOATS)
        texts = float_texts(rng)
        size = FLOAT_SIZES.get(t)
        if size and rng.random() < 0.5:
            hexed = float_bits(rng, size, t) + bytes(16 - size)
        if size in (2, 10, 16):
            texts += rng.sample(BIG_FLOAT_TEXTS, 6)
    elif roll < 0.97:
        t = rng.choice(STRINGS)
        if t in ("string", "TerminatedCString", "PascalString255", "PascalString") and rng.random() < 0.6:
            settings["charset"] = rng.choice(CHARSETS)
        if rng.random() < 0.3:
            settings["endian"] = rng.choice([0, 1, 2])
        length = rng.randint(1, 40)
        body = bytearray(rng.getrandbits(8) for _ in range(length))
        if rng.random() < 0.3:
            body[:4] = rng.choice([b"\xfe\xff\x00A", b"\xff\xfeA\x00", b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00"])
            body = body[:length]
        if rng.random() < 0.4:
            body = bytearray(b"hello world, this is text\x00" * 2)[:length]
        hexed = bytes(body) + (bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 8))) if rng.random() < 0.5 else b"")
        texts = string_texts(rng, length)
    else:
        t = rng.choice(OTHERS)
        texts = ["0", "1h", "\"x\""]
    return {"id": i, "type": t, "settings": settings, "hex": hexed.hex(), "big_endian": rng.random() < 0.3,
            "length": length, "texts": texts}


def run_ghidra(install: pathlib.Path, cases: pathlib.Path, out: pathlib.Path, work: pathlib.Path, heap: str) -> None:
    tiny = work / "tiny.bin"
    tiny.write_bytes(b"\x90" * 16)
    log = work / "headless.log"
    with tempfile.TemporaryDirectory(prefix="geryon-values-") as project:
        cmd = [str(install / "support" / "analyzeHeadless"), project, "geryon_values",
               "-import", str(tiny), "-loader", "BinaryLoader", "-processor", "x86:LE:64:default",
               "-noanalysis", "-scriptPath", str(CHECKS),
               "-postScript", "ValueEncode.java", f"in={cases}", f"out={out}",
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
    ap.add_argument("--cases", type=int, default=4000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--heap", default="1G", help="headless JVM heap (one JVM; default 1G)")
    ap.add_argument("--work")
    ap.add_argument("--show", type=int, default=4, help="examples per kind of difference")
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    cli = args.cli or default_cli()
    work = work_root(args.work, "value-check")
    rng = random.Random(args.seed)
    cases_path = work / "cases.jsonl"
    cases = [make_case(rng, i) for i in range(args.cases)]
    with cases_path.open("w", encoding="utf-8") as f:
        for c in cases:
            f.write(json.dumps(c) + "\n")

    java_out = work / "ghidra.jsonl"
    key = hashlib.sha256(cases_path.read_bytes() + (CHECKS / "ValueEncode.java").read_bytes() +
                         str(install).encode()).hexdigest()
    key_path = work / "ghidra.key"
    if not (java_out.exists() and key_path.exists() and key_path.read_text() == key):
        java_out.unlink(missing_ok=True)
        print(f"encoding {len(cases)} cases with Ghidra (one headless run)...", flush=True)
        run_ghidra(install, cases_path, java_out, work, args.heap)
        key_path.write_text(key)
    java = load(java_out)

    # Geryon gets what Java worked out about each case: the type's length, the data's, the char
    # size, and Java's own representation as a last text.
    geryon_cases, geryon_out = work / "geryon-cases.jsonl", work / "geryon.jsonl"
    geryon_out.unlink(missing_ok=True)
    with geryon_cases.open("w", encoding="utf-8") as f:
        for c in cases:
            j = java.get(c["id"])
            if j is None or j.get("missing"):
                continue
            g = dict(c, type_length=j["type_length"], length=j["length"], char_size=j["char_size"],
                     texts=c["texts"] + ([j["repr"]] if j.get("repr") is not None else []))
            f.write(json.dumps(g) + "\n")
    subprocess.run([str(cli), "check-values", str(geryon_cases), "-o", str(geryon_out)], check=True)
    geryon = load(geryon_out)

    kinds: collections.Counter[tuple] = collections.Counter()
    examples: dict[tuple, list] = collections.defaultdict(list)
    compared = equal = unsupported = 0
    for c in cases:
        j, g = java.get(c["id"]), geryon.get(c["id"])
        if j is None or j.get("missing"):
            kinds[("missing in Ghidra", c["type"])] += 1
            continue
        if g is None:
            kinds[("missing in Geryon", c["type"])] += 1
            continue
        texts = c["texts"] + ([j["repr"]] if j.get("repr") is not None else [])
        for n, text in enumerate(texts):
            jr, gr = j["results"][n], g["results"][n]
            compared += 1
            if not j["encodable"] or (gr.get("unsupported") and "hex" in jr):
                if gr.get("unsupported"):
                    unsupported += 1
                    continue
                key = ("Geryon encodes what Ghidra can't", c["type"])
            elif "hex" in jr and "hex" in gr:
                if jr["hex"].lower() == gr["hex"]:
                    equal += 1
                    continue
                key = ("bytes differ", c["type"], "repr" if n == len(c["texts"]) else "text")
            elif "error" in jr and "error" in gr:
                equal += 1
                continue
            elif "hex" in jr:
                key = ("Geryon refuses what Ghidra takes", c["type"], "repr" if n == len(c["texts"]) else "text")
            else:
                key = ("Geryon takes what Ghidra refuses", c["type"], "repr" if n == len(c["texts"]) else "text")
            kinds[key] += 1
            if len(examples[key]) < args.show:
                examples[key].append((c, text, jr, gr, j))
        # A float's representation, Geryon's against Java's.
        if j.get("repr") is not None and "repr" in g:
            compared += 1
            if g["repr"] == j["repr"]:
                equal += 1
            else:
                key = ("representation differs", c["type"])
                kinds[key] += 1
                if len(examples[key]) < args.show:
                    examples[key].append((c, j["repr"], {"repr": j["repr"]}, {"repr": g["repr"]}, j))
    bad = sum(kinds.values())
    for key, n in sorted(kinds.items(), key=lambda kv: -kv[1]):
        print(f"{n:6d}  {' / '.join(key)}")
        for c, text, jr, gr, j in examples[key]:
            print(f"        text {json.dumps(text, ensure_ascii=False)} settings {json.dumps(c['settings'])} "
                  f"hex {c['hex'][:48]} big_endian={c['big_endian']} length={j['length']}")
            print(f"        ghidra: {json.dumps(jr, ensure_ascii=False)}")
            print(f"        geryon: {json.dumps(gr, ensure_ascii=False)}")
    print(f"{equal} of {compared} encodings agree; {unsupported} not done by Geryon yet; {bad} differ")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
