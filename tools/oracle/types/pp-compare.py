#!/usr/bin/env python3
"""The standards mode's preprocessor against GCC's: the same headers, include paths and
options preprocessed by `geryon-cli types parse --mode standard --preprocess-only` and by a GCC
for the target (`-E -nostdinc`, its own predefined macros being the set Geryon is given), and
the two outputs compared token by token, line markers and #pragma lines left out.

    python3 -I tools/oracle/types/pp-compare.py --prf linux_64 --map U:\\linux_include=/headers/linux --predefined gcc-x86_64-linux
    python3 -I tools/oracle/types/pp-compare.py --file a.h --include dir --option -DX=1

The first difference is shown with the tokens around it in each. Standard library only.
"""

import argparse
import os
import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import default_cli  # noqa: E402
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from cc_common import COMPILERS, compiler_args, found, profile_path, read_profile  # noqa: E402

TOKEN = re.compile(r"""
    (?:L|u8|u|U)?"(?:[^"\\\n]|\\.)*"      # strings
  | (?:L|u8|u|U)?'(?:[^'\\\n]|\\.)*'      # characters
  | \.?[0-9](?:[eEpP][+-]|[0-9A-Za-z_.])* # pp-numbers
  | [A-Za-z_$][A-Za-z0-9_$]*              # identifiers
  | \.\.\.|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[*/%+\-&^|]=|\#\#
  | \S
""", re.VERBOSE)


def tokens(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        out.extend(TOKEN.findall(line))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--prf", help="a parser profile's name or path")
    ap.add_argument("--map", action="append", default=[], help="FROM=TO over the profile's paths")
    ap.add_argument("--file", action="append", default=[], help="a header after the profile's")
    ap.add_argument("--include", action="append", default=[], help="an include path after the profile's")
    ap.add_argument("--option", action="append", default=[], help="an option line after the profile's (-D, -U, -I)")
    ap.add_argument("--predefined", default="gcc-x86_64-linux", choices=sorted(COMPILERS))
    ap.add_argument("--cli", help="geryon-cli")
    ap.add_argument("--show", type=int, default=12, help="tokens to show either side of the first difference")
    ap.add_argument("--keep", help="write both outputs here (geryon.i, compiler.i)")
    args = ap.parse_args()
    maps = [tuple(m.split("=", 1)) for m in args.map]
    files, options, includes = [], [], []
    if args.prf:
        files, options, includes = read_profile(profile_path(args.prf), maps)
    files += args.file
    includes += args.include
    options += args.option
    files = [f for f in files if not f.startswith("#")]

    # A listed file neither finds is left out of both: GCC would stop at it.
    missing = [f for f in files if not found(f, includes)]
    files = [f for f in files if found(f, includes)]
    if missing:
        print(f"{len(missing)} listed files aren't there, left out: {' '.join(missing[:6])}{' …' if len(missing) > 6 else ''}")
    cli = args.cli or str(default_cli())
    with tempfile.TemporaryDirectory(prefix="pp-compare-") as tmp:
        work = pathlib.Path(tmp)
        cmd = [cli, "types", "parse", str(work / "g.gdt"), "--mode", "standard", "--preprocess-only", "--predefined", args.predefined,
               "--cwd", str(work), "--messages", str(work / "g.messages"), "--error-limit", "0"]
        # The same files, include paths and options, given directly.
        cmd += [f"--file={f}" for f in files] + [f"--include={i}" for i in includes] + [f"--option={o}" for o in options]
        env = dict(os.environ, GERYON_PP_TRACE="1") if args.keep else None
        mine = subprocess.run(cmd, capture_output=True, text=True, env=env)
        ours = (work / "g.gdt_CParser.out").read_text(errors="replace")
        # GCC: one file including each of the headers in turn, as the profile's files are read.
        (work / "all.c").write_text("".join(f'#include "{pathlib.Path(f).resolve() if pathlib.Path(f).is_absolute() else f}"\n' for f in files))
        gcc = COMPILERS[args.predefined] + ["-E", "-nostdinc", "-w"] + compiler_args(options)
        gcc += [f"-I{i}" for i in includes] + [str(work / "all.c")] + (["-H"] if args.keep else [])
        run = subprocess.run(gcc, capture_output=True, text=True, cwd=work)
        theirs = run.stdout
        if args.keep:
            keep = pathlib.Path(args.keep)
            keep.mkdir(parents=True, exist_ok=True)
            (keep / "geryon.i").write_text(ours)
            (keep / "compiler.i").write_text(theirs)
            # The files each opened, as -H writes them.
            (keep / "geryon.H").write_text("".join(l + "\n" for l in mine.stderr.splitlines() if l.startswith(".")))
            (keep / "compiler.H").write_text("".join(l + "\n" for l in run.stderr.splitlines() if l.startswith(".")))
        errors = sum(1 for line in (work / "g.messages").read_text(errors="replace").splitlines() if ": error: " in line)
    a, b = tokens(ours), tokens(theirs)
    print(f"geryon: {len(a)} tokens, {errors} errors; {args.predefined}'s compiler: {len(b)} tokens, exit {run.returncode}")
    fatal = [line for line in run.stderr.splitlines() if "fatal error" in line or ": error:" in line]
    if fatal:
        print("  its first errors: " + " | ".join(fatal[:3]))
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            print(f"first difference at token {i}:")
            print("  geryon: " + " ".join(a[max(0, i - args.show):i + args.show]))
            print("  gcc:    " + " ".join(b[max(0, i - args.show):i + args.show]))
            return 1
    if len(a) != len(b):
        print("one ends early:", "geryon" if len(a) < len(b) else "gcc")
        return 1
    print("equal")
    return 0


if __name__ == "__main__":
    sys.exit(main())
