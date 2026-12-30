#!/usr/bin/env python3
"""The standards mode's parser against the compilers: the same headers, include paths and
options read by `geryon-cli types parse --mode standard --syntax-only` and by the predefined
set's compiler with `-fsyntax-only -nostdinc`, and the lines each reports an error at compared.
An error only one of them reports is either a parser bug or a check the other doesn't make.

    python3 -I tools/oracle/types/syntax-compare.py --prf generic_clib_64 --map U:\\linux_include=/headers/linux --predefined gcc-x86_64-linux
    python3 -I tools/oracle/types/syntax-compare.py --file a.h --include dir --predefined msvc-x86_64

The compiler stops at a fatal error (an #include it can't find), so the lines after one aren't
compared. Standard library only.
"""

import argparse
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

# "file:line:col: error: …", or "<command-line>: error: …" for one in a -D macro's expansion.
ERROR = re.compile(r"^(.*?)(?::(\d+))?(?::\d+)?: (fatal error|error): (.*)$")
# A header not found: clang's "'x.h' file not found", GCC's "x.h: No such file or directory".
MISSING = re.compile(r"fatal error: (?:'([^']+)' file not found|([^:\s]+): No such file or directory)")
EXPANSION = re.compile(r"^(.*?):(\d+):(?:\d+:)? note: in expansion of macro")


def errors(text: str, work: pathlib.Path) -> tuple[dict[tuple[str, int], str], tuple[str, int] | None]:
    """Each (file, line) an error is at, with its first message, and where a fatal error stopped.
    GCC puts an error in a macro's expansion where the macro is defined, its notes going out to
    where it was used: the outermost use is taken (where Geryon, and Clang, put it)."""
    out, fatal = {}, None

    def where(file: str, line: str | None) -> tuple[str, int]:
        if line is None:
            return (file, 0)
        path = pathlib.Path(file)
        if not path.is_absolute():
            path = work / path
        return (str(path.resolve()), int(line))

    current = None  # [key, message, fatal]

    def commit():
        nonlocal fatal
        if current is None:
            return
        out.setdefault(current[0], current[1])
        if current[2] and fatal is None:
            fatal = current[0]
    for line in text.splitlines():
        m = ERROR.match(line)
        if m:
            commit()
            current = [where(m.group(1), m.group(2)), m.group(4), m.group(3) == "fatal error"]
            continue
        e = EXPANSION.match(line)
        if e and current is not None:
            current[0] = where(e.group(1), e.group(2))
    commit()
    return out, fatal


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--prf", help="a parser profile's name or path")
    ap.add_argument("--map", action="append", default=[], help="FROM=TO over the profile's paths")
    ap.add_argument("--file", action="append", default=[], help="a header after the profile's")
    ap.add_argument("--include", action="append", default=[], help="an include path after the profile's")
    ap.add_argument("--option", action="append", default=[], help="an option line after the profile's (-D, -U, -I)")
    ap.add_argument("--predefined", default="gcc-x86_64-linux", choices=sorted(COMPILERS))
    ap.add_argument("--cli", help="geryon-cli")
    ap.add_argument("--show", type=int, default=20, help="differences to show of each side")
    ap.add_argument("--stub-missing", type=int, default=0, metavar="N",
                    help="where the compiler stops at a header it can't find, give both an empty one in a stub folder "
                         "(searched last) and run again, up to N times")
    ap.add_argument("--near", type=int, default=2,
                    help="an error counts as the other's where it has one in the same file this many lines away (where a "
                         "declaration over several lines is reported differs)")
    ap.add_argument("--keep", help="write both sets of messages here (geryon.txt, compiler.txt)")
    args = ap.parse_args()
    maps = [tuple(m.split("=", 1)) for m in args.map]
    files, options, includes = [], [], []
    if args.prf:
        files, options, includes = read_profile(profile_path(args.prf), maps)
    files += args.file
    includes += args.include
    options += args.option
    files = [f for f in files if not f.startswith("#")]
    # A listed file neither finds is left out of both: the compiler would stop at it.
    missing = [f for f in files if not found(f, includes)]
    files = [f for f in files if found(f, includes)]
    if missing:
        print(f"{len(missing)} listed files aren't there, left out: {' '.join(missing[:6])}{' …' if len(missing) > 6 else ''}")
    cli = args.cli or str(default_cli())
    with tempfile.TemporaryDirectory(prefix="syntax-compare-") as tmp:
        work = pathlib.Path(tmp)
        cmd = [cli, "types", "parse", str(work / "g.gdt"), "--mode", "standard", "--syntax-only", "--predefined", args.predefined,
               "--cwd", str(work), "--messages", str(work / "g.messages"), "--error-limit", "0"]
        cmd += [f"--file={f}" for f in files] + [f"--include={i}" for i in includes] + [f"--option={o}" for o in options]
        (work / "all.c").write_text("".join(f'#include "{pathlib.Path(f).resolve() if pathlib.Path(f).is_absolute() else f}"\n' for f in files))
        limit = ["-ferror-limit=0"] if COMPILERS[args.predefined][0] == "clang" else ["-fmax-errors=0"]
        stubs = work / "stubs"
        stubbed = []
        for _ in range(args.stub_missing + 1):
            cc = COMPILERS[args.predefined] + ["-fsyntax-only", "-nostdinc", "-w"] + limit + compiler_args(options)
            cc += [f"-I{i}" for i in includes] + ([f"-I{stubs}"] if stubbed else []) + [str(work / "all.c")]
            run = subprocess.run(cc, capture_output=True, text=True, cwd=work)
            missing = MISSING.search(run.stderr)
            if not missing or len(stubbed) >= args.stub_missing:
                break
            name = (missing.group(1) or missing.group(2)).replace("\\", "/")
            if name in stubbed or name.startswith("/"):
                break
            (stubs / name).parent.mkdir(parents=True, exist_ok=True)
            (stubs / name).write_text("")
            stubbed.append(name)
        if stubbed:
            print(f"{len(stubbed)} headers stubbed: {' '.join(stubbed[:8])}{' …' if len(stubbed) > 8 else ''}")
            cmd.append(f"--include={stubs}")
        mine = subprocess.run(cmd, capture_output=True, text=True)
        ours_text = (work / "g.messages").read_text(errors="replace") if (work / "g.messages").exists() else mine.stderr
        if args.keep:
            keep = pathlib.Path(args.keep)
            keep.mkdir(parents=True, exist_ok=True)
            (keep / "geryon.txt").write_text(ours_text)
            (keep / "compiler.txt").write_text(run.stderr)
        ours, _ = errors(ours_text, work)
        theirs, fatal = errors(run.stderr, work)
    summary = mine.stderr.strip().splitlines()[-2:] if mine.stderr.strip() else []
    print(f"geryon: errors at {len(ours)} lines ({' '.join(summary)})")
    print(f"{args.predefined}'s compiler: errors at {len(theirs)} lines, exit {run.returncode}" +
          (f", stopped by a fatal error at {fatal[0]}:{fatal[1]}" if fatal else ""))
    if fatal:
        # Only what comes before the fatal error in the compiler's reading is compared: ours are in
        # reading order, cut at the first in the fatal error's file at or after its line.
        keys = list(ours)
        cut = next((i for i, k in enumerate(keys) if k[0] == fatal[0] and k[1] >= fatal[1]), len(keys))
        ours = {k: ours[k] for k in keys[:cut]}
    def unmatched(a: dict, b: dict) -> list:
        lines: dict[str, set[int]] = {}
        for f, n in b:
            lines.setdefault(f, set()).add(n)
        return sorted(k for k in a if not any(k[1] + d in lines.get(k[0], ()) for d in range(-args.near, args.near + 1)))
    only_ours = unmatched(ours, theirs)
    only_theirs = unmatched(theirs, ours)
    for title, keys, msgs in (("only geryon", only_ours, ours), ("only the compiler", only_theirs, theirs)):
        if keys:
            print(f"{title}: {len(keys)} lines")
            for k in keys[:args.show]:
                print(f"  {k[0]}:{k[1]}: {msgs[k]}")
    if not only_ours and not only_theirs:
        print("the same lines")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
