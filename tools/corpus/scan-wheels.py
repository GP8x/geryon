#!/usr/bin/env python3
"""Lists the PE files inside the Ghidra install's Python wheels as hostpe entries, each by the
wheel it's in, its member path and its sha256, the first of identical bytes kept: the list
tests/corpus/hostpe-wheels.toml that build.py adds to [hostpe]'s files.

    scan-wheels.py [--install DIR] > tests/corpus/hostpe-wheels.toml

Nothing is downloaded; the wheels are read where they're installed.
"""

import argparse
import hashlib
import pathlib
import re
import zipfile


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--install", default="/opt/ghidra_12.2_PUBLIC")
    args = ap.parse_args()
    root = pathlib.Path(args.install)
    seen: set[str] = set()
    ids: set[str] = set()
    out = ["# The PE files in the Ghidra install's Python wheels, from tools/corpus/scan-wheels.py:",
           "# each pinned by sha256 as [hostpe]'s files are, taken out of its wheel by pin.py.", ""]
    for wheel in sorted(root.rglob("*.whl")):
        with zipfile.ZipFile(wheel) as z:
            for info in sorted(z.infolist(), key=lambda i: i.filename):
                if info.is_dir() or info.file_size < 64:
                    continue
                data = z.read(info)
                lfanew = int.from_bytes(data[0x3C:0x40], "little")
                if data[:2] != b"MZ" or lfanew + 4 > len(data) or data[lfanew:lfanew + 4] != b"PE\0\0":
                    continue
                sha = hashlib.sha256(data).hexdigest()
                if sha in seen:
                    continue
                seen.add(sha)
                member = pathlib.PurePosixPath(info.filename)
                stem = re.sub(r"[^A-Za-z0-9_.+-]", "_", wheel.name.removesuffix(".whl"))
                folder = re.sub(r"[^A-Za-z0-9_.+-]", "_", str(member.parent).replace("/", "."))
                variant = f"{stem}.{folder}" if folder != "." else stem
                name = re.sub(r"[^A-Za-z0-9_.+-]", "_", member.name)
                entry = f"wheels/{variant}/{name}"
                assert entry not in ids, entry
                ids.add(entry)
                out += ["[[hostpe.file]]", f'id = "{entry}"', f'path = "{wheel.relative_to(root)}"', f'member = "{info.filename}"', f'sha256 = "{sha}"', ""]
    print("\n".join(out).rstrip("\n"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
