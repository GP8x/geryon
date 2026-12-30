#!/usr/bin/env python3
"""The two parser modes' archives compared: the same job parsed by `geryon-cli types parse`
in Ghidra's mode and in the standards mode (or two type dumps given), each archive dumped, and the
type sets compared, every difference to be put down to a known quirk of Ghidra's parser or found
to be a bug in one mode.

    python3 -I tools/oracle/types/mode-compare.py --prf clib --map U:\\linux_include=/headers/linux
    python3 -I tools/oracle/types/mode-compare.py --dumps ghidra.jsonl standard.jsonl

Anonymous types (_struct_N, _union_N, enum_N, _func_N) are numbered by counters the two modes
advance differently (Ghidra's parser reads headers again where the standards mode doesn't),
so each is named by what it holds before the sets are compared. The differences are grouped by
what they are (a type only one mode made, its kind, a structure's layout, a member's type, an
enum's values, a function's parameters) with a few of each shown. Standard library only.
"""

import argparse
import collections
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import default_cli  # noqa: E402

ANONYMOUS = re.compile(r"^(_struct_|_union_|enum_|_func_)\d+$")


def load(path: pathlib.Path) -> dict[str, dict]:
    out = {}
    for line in path.read_text(errors="replace").splitlines():
        d = json.loads(line)
        if d.get("t") == "type":
            d.pop("source_archive", None)
            out[d["path"]] = d
    return out


def canonical(types: dict[str, dict]) -> dict[str, dict]:
    """The dump with each anonymous type named by a hash of what it holds (its references to other
    anonymous types by their kind alone), the names it's referred to by rewritten with it."""
    def leaf(path: str) -> str:
        return path.rsplit("/", 1)[-1]

    def base(path: str) -> str:
        # "/a.h/_struct_3 *[4]" -> "/a.h/_struct_3"
        return re.sub(r"( \*|\[\d+\])+$", "", path)

    anonymous = [p for p in types if ANONYMOUS.match(leaf(p))]
    names = {}
    for p in anonymous:
        rec = dict(types[p])
        rec.pop("path", None)
        text = json.dumps(rec, sort_keys=True)
        # Other anonymous types it names stand for their kind.
        text = re.sub(r"/(?:[^\"/]*/)*(_struct_|_union_|enum_|_func_)\d+", lambda m: "<" + m.group(1) + ">", text)
        digest = hashlib.sha1(text.encode()).hexdigest()[:10]
        stem = re.sub(r"\d+$", "", leaf(p))
        names[p] = p.rsplit("/", 1)[0] + "/" + stem + digest
    # Two of the same content in one category: numbered in the dump's order.
    seen = collections.Counter()
    for p in sorted(anonymous):
        seen[names[p]] += 1
        if seen[names[p]] > 1:
            names[p] += f"~{seen[names[p]]}"
    if not names:
        return types
    pattern = re.compile("|".join(re.escape(p) for p in sorted(names, key=len, reverse=True)) + r"(?=[ \[\"]|$)")

    def rename(text: str) -> str:
        return pattern.sub(lambda m: names[m.group(0)], text)
    out = {}
    for p, rec in types.items():
        new = json.loads(rename(json.dumps(rec)))
        out[new["path"]] = new
    return out


def what_differs(a: dict, b: dict) -> str:
    """The first thing two records of one path differ in, as a group's name."""
    if a.get("kind") != b.get("kind"):
        return f"kind: {a.get('kind')} vs {b.get('kind')}"
    kind = a.get("kind")
    if kind in ("struct", "union"):
        for key in ("packing", "pack", "min_align", "min_align_value"):
            if a.get(key) != b.get(key):
                return f"{kind} {key}"
        ca, cb = a.get("components", []), b.get("components", [])
        if len(ca) != len(cb):
            return f"{kind} member count"
        for x, y in zip(ca, cb):
            if x.get("name") != y.get("name"):
                return f"{kind} member names"
            if x.get("type") != y.get("type"):
                return f"{kind} member type"
            if x.get("offset") != y.get("offset") or x.get("len") != y.get("len") or x.get("bit_offset") != y.get("bit_offset"):
                return f"{kind} member layout"
        if a.get("len") != b.get("len") or a.get("align") != b.get("align"):
            return f"{kind} length or alignment"
    if kind == "enum":
        if a.get("values") != b.get("values"):
            return "enum values"
        if a.get("len") != b.get("len"):
            return "enum length"
    if kind == "function":
        for key in ("return", "params", "varargs", "noreturn", "convention"):
            if a.get(key) != b.get(key):
                return f"function {key}"
    if kind == "typedef" and a.get("base") != b.get("base"):
        return "typedef base"
    if kind in ("pointer", "array"):
        return f"{kind} {'target' if kind == 'pointer' else 'element'}"
    for key in sorted(set(a) | set(b)):
        if a.get(key) != b.get(key):
            return f"{kind} {key}"
    return "?"


def run(cli: str, args, mode: str, work: pathlib.Path) -> pathlib.Path:
    gdt = work / f"{mode}.gdt"
    cmd = [cli, "types", "parse", str(gdt), "--mode", mode, "--cwd", str(work), "--error-limit", "0"]
    if args.prf:
        prf = pathlib.Path(args.prf)
        if not prf.exists():
            installs = sorted(pathlib.Path("/opt").glob("ghidra_*"))
            prf = installs[-1] / "Ghidra/Features/Base/data/parserprofiles" / (args.prf + ".prf")
        cmd += ["--prf", str(prf)]
    cmd += [f"--map={m}" for m in args.map] + [f"--file={f}" for f in args.file] + [f"--include={i}" for i in args.include]
    cmd += [f"--option={o}" for o in args.option]
    if mode == "standard":
        cmd += args.standard
    done = subprocess.run(cmd, capture_output=True, text=True)
    (work / f"{mode}.err").write_text(done.stdout + done.stderr)
    dump = work / f"{mode}.jsonl"
    if not gdt.exists():
        raise SystemExit(f"{mode} mode made no archive: {(done.stderr.strip().splitlines() or ['?'])[-1]}")
    with dump.open("w") as out:
        subprocess.run([cli, "types", "dump", str(gdt)], stdout=out, check=True)
    return dump


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dumps", nargs=2, metavar=("GHIDRA", "STANDARD"), help="two type dumps to compare, no parse")
    ap.add_argument("--prf", help="a parser profile's name or path")
    ap.add_argument("--map", action="append", default=[], help="FROM=TO over the profile's paths")
    ap.add_argument("--file", action="append", default=[], help="a header after the profile's")
    ap.add_argument("--include", action="append", default=[], help="an include path after the profile's")
    ap.add_argument("--option", action="append", default=[], help="an option line after the profile's")
    ap.add_argument("--standard", action="append", default=[], help="an argument for the standards mode's parse alone (--sizes=archive …)")
    ap.add_argument("--cli", help="geryon-cli")
    ap.add_argument("--show", type=int, default=4, help="types shown of each group")
    ap.add_argument("--keep", help="keep both archives, dumps and messages here")
    args = ap.parse_args()
    if args.dumps:
        ghidra, standard = load(pathlib.Path(args.dumps[0])), load(pathlib.Path(args.dumps[1]))
    else:
        cli = args.cli or str(default_cli())
        work = pathlib.Path(args.keep) if args.keep else pathlib.Path(tempfile.mkdtemp(prefix="mode-compare-"))
        work.mkdir(parents=True, exist_ok=True)
        ghidra = load(run(cli, args, "ghidra", work))
        standard = load(run(cli, args, "standard", work))
    a, b = canonical(ghidra), canonical(standard)
    groups = collections.defaultdict(list)
    for p in sorted(set(a) | set(b)):
        if p not in b:
            groups[f"only Ghidra's mode: {a[p].get('kind')}"].append(p)
        elif p not in a:
            groups[f"only the standards mode: {b[p].get('kind')}"].append(p)
        elif a[p] != b[p]:
            groups[what_differs(a[p], b[p])].append(p)
    same = sum(1 for p in a if p in b and a[p] == b[p])
    print(f"Ghidra's mode {len(a)} types, the standards mode {len(b)}: {same} the same")
    for name, paths in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        print(f"{len(paths):6d}  {name}")
        for p in paths[:args.show]:
            if p in a and p in b:
                x, y = json.dumps(a[p], sort_keys=True), json.dumps(b[p], sort_keys=True)
                print(f"          {p}\n            ghidra:   {x[:240]}\n            standard: {y[:240]}")
            else:
                print(f"          {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
