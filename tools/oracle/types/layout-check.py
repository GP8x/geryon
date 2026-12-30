#!/usr/bin/env python3
"""The standards mode's layout oracle: an archive's structures and unions laid out by a
compiler on this machine, compared with the archive.

The archive is read as a type dump (`geryon-cli types dump`). Each structure and union in it
that C can name (by its tag or by a typedef of it) is measured by a compiler for the archive's
target, compiled and never run (the host needn't be the target): a probe file includes the headers
that were parsed and holds, in sections of its own, the constants a compiler works out (`sizeof`,
`_Alignof`, `offsetof` and each member's `sizeof`) and, for each bit-field, an instance with that
bit-field alone set to all ones. The object file's bytes are read back and compared with each
type's length and alignment and each component's offset, length and bits. Members of anonymous
structures and unions are reached through them, as C reaches them.

    python3 -I tools/oracle/types/layout-check.py --dump a.dump --file a.h [--include DIR] [--define X=1]
    python3 -I tools/oracle/types/layout-check.py --gdt a.gdt --file a.h --target i686-windows-msvc

Targets: GCC's layouts from x86_64-linux-gnu-gcc and i686-linux-gnu-gcc, MSVC's from clang
targeting *-pc-windows-msvc and from mingw-w64's GCC with -mms-bitfields. The default is the
archive's architecture (x86 gcc or windows). Standard library only, besides the compilers and
llvm-objcopy and llvm-nm.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import default_cli  # noqa: E402

# Each target: the compiler command, the flags it always gets.
TARGETS = {
    "x86_64-linux-gnu": ["x86_64-linux-gnu-gcc"],
    "i686-linux-gnu": ["i686-linux-gnu-gcc"],
    "x86_64-windows-msvc": ["clang", "--target=x86_64-pc-windows-msvc", "-ferror-limit=0"],
    "i686-windows-msvc": ["clang", "--target=i686-pc-windows-msvc", "-ferror-limit=0"],
    "x86_64-mingw": ["x86_64-w64-mingw32-gcc", "-mms-bitfields"],
    "i686-mingw": ["i686-w64-mingw32-gcc", "-mms-bitfields"],
}
ANONYMOUS = re.compile(r"^_(struct|union)_\d+$")
ERROR_LINE = re.compile(r"^(.*?):(\d+):(?:\d+:)? (?:fatal )?error:")


def default_target(archive: dict) -> str:
    lang = archive.get("language") or ""
    windows = (archive.get("compiler") or "") == "windows"
    if lang.startswith("x86:LE:64"):
        return "x86_64-windows-msvc" if windows else "x86_64-linux-gnu"
    if lang.startswith("x86:LE:32"):
        return "i686-windows-msvc" if windows else "i686-linux-gnu"
    raise SystemExit(f"no default target for {lang!r} {archive.get('compiler')!r}; pass --target")


def read_dump(lines) -> tuple[dict, dict]:
    archive, types = {}, {}
    for line in lines:
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("t") == "archive":
            archive = rec
        elif rec.get("t") == "type":
            types[rec["path"]] = rec
    return archive, types


def base_name(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def nameable(rec: dict) -> bool:
    name = base_name(rec["path"])
    return ".conflict" not in name and not ANONYMOUS.match(name)


class Checks:
    """The constants and bit-field instances a type's probe holds, and what each should be."""

    def __init__(self):
        self.values = []    # (C expression, type path, what, expected)
        self.bitfields = []  # (C type, designator, type path, member, expected first bit, size)
        self.names = set()  # the member names the probe uses, which a header may have as macros

    def composite(self, types: dict, c_name: str, rec: dict):
        path = rec["path"]
        self.values.append((f"sizeof({c_name})", path, "length", rec["len"]))
        self.values.append((f"_Alignof({c_name})", path, "alignment", rec["align"]))
        self.members(types, c_name, rec, "", 0, path)

    def members(self, types: dict, c_name: str, rec: dict, prefix: str, base: int, path: str):
        for comp in rec.get("components", []):
            name, ctype = comp.get("name"), comp.get("type", "")
            inner = types.get(ctype)
            if "bit_size" in comp:
                if not name or comp["bit_size"] == 0:
                    continue  # C can't name it: what follows shows where it went
                first = (base + comp["offset"]) * 8 + comp["bit_offset"]
                self.names.add(name)
                self.bitfields.append((c_name, f".{prefix}{name}", path, prefix + name, first, comp["bit_size"]))
                continue
            if not name:
                # An anonymous structure or union: C reaches its members through it.
                if inner and inner.get("kind") in ("struct", "union"):
                    self.members(types, c_name, inner, prefix, base + comp["offset"], path)
                continue
            member = prefix + name
            self.names.add(name)
            self.values.append((f"__builtin_offsetof({c_name}, {member})", path, f"{member} offset", base + comp["offset"]))
            if not re.search(r"\[0\]", ctype):  # a flexible array has no size
                self.values.append((f"sizeof((({c_name} *)0)->{member})", path, f"{member} length", comp["len"]))
            # What an unnamed type holds is only reached through this member.
            if inner and inner.get("kind") in ("struct", "union") and not nameable(inner):
                self.members(types, c_name, inner, member + ".", base + comp["offset"], path)
            elif ctype.endswith("]") and not ctype.endswith("[0]"):
                element = types.get(re.sub(r"\[\d+\]$", "", ctype))
                while element is None and re.search(r"\[\d+\]$", ctype):
                    ctype = re.sub(r"\[\d+\]$", "", ctype)
                    element = types.get(ctype)
                if element and element.get("kind") in ("struct", "union") and not nameable(element):
                    dims = len(re.findall(r"\[\d+\]", comp["type"]))
                    self.members(types, c_name, element, member + "[0]" * dims + ".", base + comp["offset"], path)


def compile_errors(cmd: list[str], source: pathlib.Path, work: pathlib.Path) -> tuple[set[int], str]:
    """The lines of `source` a compile reports errors on, and its output."""
    run = subprocess.run(cmd + ["-fsyntax-only", "-w", str(source)], cwd=work, capture_output=True, text=True)
    lines = set()
    for line in run.stderr.splitlines():
        m = ERROR_LINE.match(line)
        if m:
            # An error in a header is one before the first line that's the probe's own.
            lines.add(int(m.group(2)) if pathlib.Path(m.group(1)).name == source.name else 0)
    return lines, run.stderr


def section_bytes(obj: pathlib.Path, section: str, work: pathlib.Path) -> bytes:
    out = work / (section.strip(".") + ".bin")
    out.unlink(missing_ok=True)
    subprocess.run(["llvm-objcopy", f"--dump-section={section}={out}", str(obj), str(work / "discard.o")],
                   check=True, capture_output=True)
    return out.read_bytes()


def symbols(obj: pathlib.Path) -> dict[str, int]:
    run = subprocess.run(["llvm-nm", "--defined-only", str(obj)], check=True, capture_output=True, text=True)
    out = {}
    for line in run.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3:
            out[parts[2].lstrip("_")] = int(parts[0], 16)
    return out


def check(types: dict, headers: list[str], includes: list[str], defines: list[str], target: str,
          work: pathlib.Path, only: set[str] | None) -> dict:
    cmd = TARGETS[target] + ["-std=gnu17"] + [f"-I{i}" for i in includes] + [f"-D{d}" for d in defines]
    prelude = "".join(f'#include "{pathlib.Path(h).resolve()}"\n' for h in headers)
    composites = [r for r in types.values() if r.get("kind") in ("struct", "union") and nameable(r)
                  and (only is None or r["path"] in only)]

    # Which C name each has: its tag, else a typedef of it (checked by its first member).
    cands = []
    for rec in composites:
        name, keyword = base_name(rec["path"]), "struct" if rec["kind"] == "struct" else "union"
        first = next((c["name"] for c in rec.get("components", []) if c.get("name") and "bit_size" not in c), None)
        for c_name in (f"{keyword} {name}", name):
            test = f"sizeof({c_name})" + (f" + __builtin_offsetof({c_name}, {first})" if first else "")
            cands.append((rec["path"], c_name, f"typedef char gy_name_{len(cands)}[({test}) ? 1 : 1];"))
    names_src = work / "names.c"
    names_src.write_text(prelude + "".join(c[2] + "\n" for c in cands))
    head = prelude.count("\n")
    bad, stderr = compile_errors(cmd, names_src, work)
    if any(line <= head for line in bad):
        raise SystemExit(f"the headers don't compile for {target}:\n{stderr[:4000]}")
    c_names = {}
    for i, (path, c_name, _) in enumerate(cands):
        if head + i + 1 not in bad and path not in c_names:
            c_names[path] = c_name
    unnamed = sorted(r["path"] for r in composites if r["path"] not in c_names)

    checks = Checks()
    for rec in composites:
        if rec["path"] in c_names:
            checks.composite(types, c_names[rec["path"]], rec)

    # The probe: every constant in one array, each type's bit-field instances in one array of it.
    # A member name a header has as a macro (glibc's sa_handler, si_pid) is the member here.
    undefs = "".join(f"#undef {n}\n" for n in sorted(checks.names))
    probe = [prelude, undefs, '__attribute__((section(".gyv"), used)) const unsigned long long gyv[] = {\n']
    probe += [f"  {expr},\n" for expr, *_ in checks.values] or ["  0,\n"]
    probe.append("};\n")
    by_type = {}
    for i, bf in enumerate(checks.bitfields):
        by_type.setdefault(bf[0], []).append((i, bf))
    for n, (c_name, items) in enumerate(by_type.items()):
        inits = "".join(f"  {{{bf[1]} = -1}},\n" for _, bf in items)
        probe.append(f'__attribute__((section(".gyb"), used)) const {c_name} gyb_{n}[] = {{\n{inits}}};\n')
    src = work / "probe.c"
    src.write_text("".join(probe))
    obj = work / "probe.o"
    run = subprocess.run(cmd + ["-c", "-O0", "-w", str(src), "-o", str(obj)], cwd=work, capture_output=True, text=True)
    if run.returncode != 0:
        raise SystemExit(f"the probe doesn't compile for {target}:\n{run.stderr[:4000]}")

    diffs = {}
    values = section_bytes(obj, ".gyv", work)
    sizes = {}  # each type's size as the compiler has it: its bit-field array's stride
    for i, (expr, path, what, expected) in enumerate(checks.values):
        got = int.from_bytes(values[i * 8:i * 8 + 8], "little")
        if what == "length":
            sizes[path] = got
        if got != expected:
            diffs.setdefault(path, []).append(f"{what}: archive {expected}, {target} {got}")
    if by_type:
        raw = section_bytes(obj, ".gyb", work)
        syms = symbols(obj)
        for n, (c_name, items) in enumerate(by_type.items()):
            start = syms[f"gyb_{n}"]
            path = items[0][1][2]
            stride = sizes[path]
            for k, (_, (_, desig, _, member, first, size)) in enumerate(items):
                data = raw[start + k * stride:start + (k + 1) * stride]
                bits = int.from_bytes(data, "little")
                if bits == 0:
                    diffs.setdefault(path, []).append(f"{member}: no bits set by {target}")
                    continue
                lo = (bits & -bits).bit_length() - 1
                hi = bits.bit_length() - 1
                if bits != ((1 << (hi + 1)) - (1 << lo)):
                    diffs.setdefault(path, []).append(f"{member}: bits not contiguous under {target}")
                elif (lo, hi - lo + 1) != (first, size):
                    diffs.setdefault(path, []).append(
                        f"{member} bits: archive {first}+{size}, {target} {lo}+{hi - lo + 1}")
    return {"target": target, "checked": len(c_names), "unnamed": unnamed, "values": len(checks.values),
            "bitfields": len(checks.bitfields), "differ": diffs}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--dump", help="a type dump (geryon-cli types dump)")
    src.add_argument("--gdt", help="an archive, dumped with --cli")
    ap.add_argument("--cli", default=None, help="geryon-cli (default: the dev build)")
    ap.add_argument("--file", action="append", default=[], help="a header the archive was parsed from, in order")
    ap.add_argument("--include", "-I", action="append", default=[], help="an include path")
    ap.add_argument("--define", "-D", action="append", default=[], help="NAME[=VALUE]")
    ap.add_argument("--target", action="append", choices=sorted(TARGETS), help="default: the archive's own")
    ap.add_argument("--type", action="append", help="check only this type path (repeatable)")
    ap.add_argument("--json", help="write the results here")
    args = ap.parse_args()
    if args.dump:
        lines = pathlib.Path(args.dump).read_text().splitlines()
    else:
        cli = args.cli or str(default_cli())
        lines = subprocess.run([cli, "types", "dump", args.gdt], check=True, capture_output=True, text=True).stdout.splitlines()
    archive, types = read_dump(lines)
    targets = args.target or [default_target(archive)]
    results = []
    failed = False
    for target in targets:
        with tempfile.TemporaryDirectory(prefix="layout-check-") as tmp:
            r = check(types, args.file, args.include, args.define, target, pathlib.Path(tmp),
                      set(args.type) if args.type else None)
        results.append(r)
        print(f"{target}: {r['checked']} types checked ({r['values']} constants, {r['bitfields']} bit-fields), "
              f"{len(r['differ'])} differ, {len(r['unnamed'])} not named in C")
        for path, ds in sorted(r["differ"].items()):
            print(f"  {path}")
            for d in ds:
                print(f"    {d}")
        failed |= bool(r["differ"])
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(results, indent=1) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
