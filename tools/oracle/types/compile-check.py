"""The compilable header check: archives exported as a header a compiler takes.

Each archive is exported by `geryon-cli types export-c --compilable` laid out as a program of each
architecture lays it out, and that header compiled for the architecture (clang, freestanding, C11,
syntax only): it must compile, and its static assertions of each type's size and each member's
offset hold. With --gcc, the x86-64 gcc header is compiled again by that gcc, hosted (glibc's
<stdint.h>, whose names the implementation's are renamed from) and -pedantic-errors.

The archives: the ones named, and for each seed a random one the type edit check's generator
makes (as export-check.py makes them).

    python3 -I tools/oracle/types/compile-check.py --seed 1 2 3
    python3 -I tools/oracle/types/compile-check.py --archive /opt/ghidra_12.2_PUBLIC/Ghidra/Features/Base/data/typeinfo/win32/windows_vs12_64.gdt --gcc x86_64-linux-gnu-gcc

Standard library only.
"""

import argparse
import importlib.util
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import default_cli, ghidra_install, work_root  # noqa: E402

# Each architecture: Ghidra's processor and compiler spec ids, and clang's target of that ABI.
ARCHITECTURES = [("x86:LE:64:default", "gcc", "x86_64-pc-linux-gnu"), ("x86:LE:32:default", "gcc", "i686-pc-linux-gnu"),
                 ("x86:LE:64:default", "windows", "x86_64-pc-windows-msvc"), ("x86:LE:32:default", "windows", "i686-pc-windows-msvc")]


def export_check():
    spec = importlib.util.spec_from_file_location("export_check", pathlib.Path(__file__).with_name("export-check.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def errors(run: subprocess.CompletedProcess, show: int) -> int:
    lines = run.stdout.splitlines()
    found = [i for i, line in enumerate(lines) if "error:" in line or "error " in line]
    for i in found[:show]:
        print("    " + "\n    ".join(lines[i:i + 3]))
    return len(found) if found else (1 if run.returncode != 0 else 0)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, nargs="*", default=[], help="Random archives, a ChangeSet of the type edit check each")
    ap.add_argument("--count", type=int, default=300, help="Items in each seed's ChangeSet (default 300)")
    ap.add_argument("--archive", type=pathlib.Path, nargs="*", default=[], help="Archives to export")
    ap.add_argument("--ghidra", help="Ghidra install, for the seeds' generator (default: GHIDRA_INSTALL_DIR or the newest /opt/ghidra_*)")
    ap.add_argument("--cli", type=pathlib.Path, help="geryon-cli (default: the newest build)")
    ap.add_argument("--clang", default="clang", help="clang (default: clang on PATH)")
    ap.add_argument("--gcc", help="An x86-64 gcc to compile the x86-64 gcc header with too, hosted and pedantic")
    ap.add_argument("--work", help="Scratch directory (default: ~/.cache/geryon/types-compile-check)")
    ap.add_argument("--show", type=int, default=4, help="Errors shown for each header (default 4)")
    ap.add_argument("--keep", action="store_true", help="Keep the headers that compile too")
    args = ap.parse_args()
    if shutil.which(args.clang) is None:
        raise SystemExit(f"no {args.clang}")
    cli = args.cli or default_cli()
    work = work_root(args.work, "types-compile-check")
    archives = [p.resolve() for p in args.archive]
    if args.seed:
        install = ghidra_install(args.ghidra)
        ec = export_check()
        for seed in args.seed:
            archives.append(ec.seed_archive(cli, install, work, seed, args.count))
    if not archives:
        raise SystemExit("nothing to export: give --seed or --archive")
    failed = 0
    runs = 0
    for language, cspec, target in ARCHITECTURES:
        for a in archives:
            header = work / f"{a.stem}.{target}.h"
            label = f"{a.name} ({language} {cspec}, {target})"
            runs += 1
            run = subprocess.run([str(cli), "types", "export-c", str(a), "--language", language, "--compiler", cspec, "--compilable", "-o", str(header)],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if run.returncode != 0:
                print(f"{label}: geryon-cli failed: {run.stdout[-1000:]}")
                failed += 1
                continue
            compilers = [[args.clang, f"--target={target}", "-std=c11", "-ffreestanding", "-fsyntax-only", "-ferror-limit=0", "-Wno-pragma-pack", "-x", "c"]]
            if args.gcc and target == "x86_64-pc-linux-gnu":
                compilers.append([args.gcc, "-std=c11", "-pedantic-errors", "-Wno-pragmas", "-fsyntax-only", "-x", "c"])
            bad = 0
            for cc in compilers:
                compiled = subprocess.run(cc + [str(header)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                n = errors(compiled, args.show)
                if n:
                    print(f"{label}: {pathlib.Path(cc[0]).name}: {n} errors")
                bad += n
            if bad:
                failed += 1
            else:
                print(f"{label}: compiles")
                if not args.keep:
                    header.unlink(missing_ok=True)
    print(f"{runs} headers, {failed} don't compile")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
