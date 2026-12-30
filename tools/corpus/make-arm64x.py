#!/usr/bin/env python3
"""An ARM64X or ARM64EC DLL as lld-link makes one (for the check of CHPE metadata and the dynamic
value relocation table): native and ARM64EC C halves, each view's load config, the EC one's CHPE
metadata naming what lld-link makes for it.

    make-arm64x.py KIND OUT SRCDIR --work DIR [--flag F ...]

KIND is arm64x (both halves, lld-link writing the ARM64X dynamic relocations) or arm64ec (the EC
half alone). SRCDIR holds native.c, ec.c, lc-arm64.s and lc-arm64ec.s. Built with /Brepro in DIR.
Nothing is downloaded.
"""

import argparse
import pathlib
import subprocess
import sys


def run(cmd: list[str], cwd: pathlib.Path) -> None:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0 or "warning" in proc.stderr:
        sys.stderr.write(f"{' '.join(cmd)}\n{proc.stdout}{proc.stderr}")
        sys.exit(1)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("kind", choices=["arm64x", "arm64ec"])
    ap.add_argument("out")
    ap.add_argument("src")
    ap.add_argument("--work", required=True)
    ap.add_argument("--flag", action="append", default=[])
    args = ap.parse_args()
    out = pathlib.Path(args.out).resolve()
    src = pathlib.Path(args.src).resolve()
    work = pathlib.Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    common = ["-ffreestanding", "-fno-builtin", "-fno-stack-protector", *args.flag]
    run(["clang", "--target=arm64ec-pc-windows-msvc", *common, "-c", str(src / "ec.c"), "-o", "ec.obj"], work)
    run(["llvm-mc", "-filetype=obj", "-triple=arm64ec-windows", str(src / "lc-arm64ec.s"), "-o", "lc-arm64ec.obj"], work)
    objects = ["ec.obj", "lc-arm64ec.obj"]
    if args.kind == "arm64x":
        run(["clang", "--target=aarch64-pc-windows-msvc", *common, "-c", str(src / "native.c"), "-o", "native.obj"], work)
        run(["llvm-mc", "-filetype=obj", "-triple=aarch64-windows", str(src / "lc-arm64.s"), "-o", "lc-arm64.obj"], work)
        objects = ["native.obj", "lc-arm64.obj", *objects]
    run(["lld-link", f"-machine:{args.kind}", "-dll", "-noentry", "-noimplib", "-nodefaultlib", "-Brepro", *objects, f"-out:{out}"], work)
    return 0


if __name__ == "__main__":
    sys.exit(main())
