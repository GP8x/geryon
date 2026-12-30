"""The Export C Header check: archives exported by Geryon and by Ghidra.

Each archive is exported to a header twice: by `geryon-cli types export-c` and by Ghidra's own
DataTypeWriter over a program's manager (OracleExport.java, as the Data Types panel's Export C
Header runs it on the archive's root), the program of each architecture given, with the built-ins
given resolved into it first so the preamble has them. The headers must be equal byte for byte.

The archives: the ones named, and for each seed a random one the type edit check's generator
makes (geryon-cli types apply), which both tools then read.

    python3 -I tools/oracle/types/export-check.py --seed 1 2 3
    python3 -I tools/oracle/types/export-check.py --archive /opt/ghidra_12.2_PUBLIC/Ghidra/Features/Base/data/typeinfo/generic/generic_clib_64.gdt

Headless Ghidra runs with private configuration and cache folders under the work directory.
Standard library only.
"""

import argparse
import importlib.util
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parents[1] / "java"
# Each architecture: Ghidra's processor and compiler spec ids, as both take them.
ARCHITECTURES = [("x86:LE:64:default", "gcc"), ("x86:LE:32:default", "windows")]
# The built-ins the program has, for the preamble (each architecture's run has them all).
BUILTINS = ("byte,word,dword,qword,uint,ushort,ulong,longlong,ulonglong,bool,float4,float10,wchar_t,wchar16,wchar32,uchar,schar,sbyte,"
            "undefined1,undefined4,undefined8,int3,uint3,GUID,longdouble,string,char,int,short,long,float,double,void,ImageBaseOffset32,"
            "int16_t,uint64_t,sdword,sqword,uint16")


def edit_check():
    spec = importlib.util.spec_from_file_location("edit_check", pathlib.Path(__file__).with_name("edit-check.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def seed_archive(cli: pathlib.Path, install: pathlib.Path, work: pathlib.Path, seed: int, count: int) -> pathlib.Path:
    """A random archive: the type edit check's ChangeSet of that seed, applied by geryon-cli."""
    ec = edit_check()
    shipped = install / "Ghidra" / "Features" / "Base" / "data" / "typeinfo" / "generic" / "generic_clib_64.gdt"
    ec.FROM = str(shipped) if shipped.exists() else ""
    items = ec.change_set(random.Random(seed), count)
    changes = work / f"seed{seed}.jsonl"
    changes.write_text("".join(json.dumps(i) + "\n" for i in items))
    archive = work / f"seed{seed}.gdt"
    archive.unlink(missing_ok=True)
    subprocess.run([str(cli), "types", "new", str(archive)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([str(cli), "types", "apply", str(archive), str(changes), "-o", str(archive), "--each", "--keep-going"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return archive


def ghidra(install: pathlib.Path, work: pathlib.Path, jobs: list[tuple[pathlib.Path, pathlib.Path]], language: str, cspec: str) -> None:
    project = work / "project"
    shutil.rmtree(project, ignore_errors=True)
    project.mkdir(parents=True)
    listing = work / "export.txt"
    listing.write_text("".join(f"{a} {o} {BUILTINS}\n" for a, o in jobs))
    host = work / "host.bin"
    host.write_bytes(bytes(16))
    env = dict(os.environ, XDG_CONFIG_HOME=str(work / "xdg" / "config"), XDG_CACHE_HOME=str(work / "xdg" / "cache"))
    cmd = [str(install / "support" / "analyzeHeadless"), str(project), "export", "-import", str(host), "-noanalysis", "-loader", "BinaryLoader",
           "-processor", language, "-cspec", cspec, "-scriptPath", str(ORACLE_JAVA), "-preScript", "OracleExport.java", f"export={listing}",
           "-deleteProject", "-log", str(work / "ghidra.log")]
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    shutil.rmtree(project, ignore_errors=True)
    if run.returncode != 0 or any(not o.is_file() for _, o in jobs):
        raise SystemExit(f"Ghidra failed:\n{run.stdout[-3000:]}")


def compare(a: pathlib.Path, b: pathlib.Path, show: int) -> bool:
    x, y = a.read_bytes(), b.read_bytes()
    if x == y:
        return True
    xl, yl = x.decode("utf-8", "replace").split("\n"), y.decode("utf-8", "replace").split("\n")
    for i in range(min(len(xl), len(yl))):
        if xl[i] != yl[i]:
            lo = max(0, i - 2)
            print(f"  first difference at line {i + 1}:")
            for j in range(lo, min(i + show, len(xl))):
                print(f"    Ghidra {j + 1}: {xl[j]!r}")
            for j in range(lo, min(i + show, len(yl))):
                print(f"    Geryon {j + 1}: {yl[j]!r}")
            return False
    print(f"  one ends first: Ghidra {len(xl)} lines, Geryon {len(yl)}")
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, nargs="*", default=[], help="Random archives, a ChangeSet of the type edit check each")
    ap.add_argument("--count", type=int, default=300, help="Items in each seed's ChangeSet (default 300)")
    ap.add_argument("--archive", type=pathlib.Path, nargs="*", default=[], help="Archives to export")
    ap.add_argument("--ghidra", help="Ghidra install (default: GHIDRA_INSTALL_DIR or the newest /opt/ghidra_*)")
    ap.add_argument("--cli", type=pathlib.Path, help="geryon-cli (default: the newest build)")
    ap.add_argument("--work", help="Scratch directory (default: ~/.cache/geryon/types-export-check)")
    ap.add_argument("--show", type=int, default=6, help="Lines shown around a difference (default 6)")
    args = ap.parse_args()
    install = ghidra_install(args.ghidra)
    cli = args.cli or default_cli()
    work = work_root(args.work, "types-export-check")
    archives = [p.resolve() for p in args.archive]
    for seed in args.seed:
        archives.append(seed_archive(cli, install, work, seed, args.count))
    if not archives:
        raise SystemExit("nothing to export: give --seed or --archive")
    failed = 0
    for language, cspec in ARCHITECTURES:
        tag = language.replace(":", "_") + "_" + cspec
        jobs = [(a, work / f"{a.stem}.{tag}.ghidra.h") for a in archives]
        for _, o in jobs:
            o.unlink(missing_ok=True)
        ghidra(install, work, jobs, language, cspec)
        for a, theirs in jobs:
            ours = work / f"{a.stem}.{tag}.geryon.h"
            run = subprocess.run([str(cli), "types", "export-c", str(a), "--language", language, "--compiler", cspec, "--builtins", BUILTINS, "-o", str(ours)],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if run.returncode != 0:
                print(f"{a.name} ({language} {cspec}): geryon-cli failed: {run.stdout[-1000:]}")
                failed += 1
                continue
            same = compare(theirs, ours, args.show)
            print(f"{a.name} ({language} {cspec}): {'equal' if same else 'differs'}")
            failed += 0 if same else 1
    print(f"{len(archives) * len(ARCHITECTURES)} exports, {failed} differ")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
