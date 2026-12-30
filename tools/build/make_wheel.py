#!/usr/bin/env python3
"""Makes the `geryon` wheel: the bindings' extension module, built against Python's stable ABI,
with the package's Python half and its type stubs.

    make_wheel.py --module build/dev/wheel/stage/_geryon.abi3.so --package python/geryon \
        --stubgen third_party/nanobind/3.1.0/stubgen.py --version 0.1.0 --out build/dev/wheel

It needs nothing but the standard library: a wheel is a zip file with three files of metadata
(PEP 427). The file it writes says in its name what it runs on: any CPython from 3.12
(`cp312-abi3`), on this platform.
"""
import argparse
import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from geryon_stub import make_stub  # noqa: E402  (beside this file)

# The package's files that are for the application's own interpreter alone.
EMBEDDED_ONLY = {"_host.py"}
# A wheel's files are of no particular time.
EPOCH = (1980, 1, 1, 0, 0, 0)


def record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{name},sha256={digest},{len(data)}"


def license_text(path: str) -> str:
    """A license file's text; of a C++ header, the comment it opens with, where robin-map has its."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if not path.endswith(".h"):
        return text
    comment = text.split("*/", 1)[0].splitlines()
    return "\n".join(re.sub(r"^\s*/?\*+ ?", "", line) for line in comment).strip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--module", required=True, help="the built _geryon.abi3.so")
    ap.add_argument("--package", required=True, help="the package's directory: python/geryon")
    ap.add_argument("--stubgen", required=True, help="nanobind's stubgen.py")
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", required=True, help="the directory to write the wheel in")
    ap.add_argument("--strip", default=shutil.which("strip"), help="strips the module's debug information; none keeps it")
    ap.add_argument("--license", action="append", default=[],
                    help="a license file to carry, as name=path; of a C++ header, the comment it opens with")
    ap.add_argument("--stubs-out", help="also writes the package's Python files and stub here, as geryon/: what an editor reads")
    args = ap.parse_args()

    platform = re.sub(r"[-.]", "_", sysconfig.get_platform())
    tag = f"cp312-abi3-{platform}"
    name = f"geryon-{args.version}"
    info = f"{name}.dist-info"
    files: list[tuple[str, bytes, int]] = []  # name, bytes, mode

    # The module, without its debug information: that stays with the build.
    with tempfile.TemporaryDirectory() as scratch:
        module = os.path.join(scratch, os.path.basename(args.module))
        if args.strip:
            subprocess.run([args.strip, "--strip-debug", "-o", module, args.module], check=True)
        else:
            shutil.copyfile(args.module, module)
        with open(module, "rb") as f:
            files.append((os.path.basename(args.module), f.read(), 0o755))

    for entry in sorted(os.listdir(args.package)):
        if not entry.endswith(".py") or entry in EMBEDDED_ONLY:
            continue
        with open(os.path.join(args.package, entry), "rb") as f:
            files.append((f"geryon/{entry}", f.read(), 0o644))
    stub = make_stub(args.stubgen, os.path.dirname(os.path.abspath(args.module)), os.path.dirname(os.path.abspath(args.package)))
    files.append(("geryon/__init__.pyi", stub.encode("utf-8"), 0o644))
    files.append(("geryon/py.typed", b"", 0o644))

    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: geryon\n"
        f"Version: {args.version}\n"
        "Summary: Geryon's scripting API: read, change and analyze Ghidra programs from Python.\n"
        "License: Apache-2.0\n"
        "Requires-Python: >=3.12\n"
        "\n"
        "Geryon's scripting API, as the application's own Python console has it: `import geryon as gy`.\n"
        "It needs a Ghidra install for the processors' languages and the decompiler, found as Geryon\n"
        "finds it (the `ghidra.install_dir` setting, or GHIDRA_INSTALL_DIR).\n"
    )
    files.append((f"{info}/METADATA", metadata.encode("utf-8"), 0o644))
    wheel = f"Wheel-Version: 1.0\nGenerator: geryon make_wheel\nRoot-Is-Purelib: false\nTag: {tag}\n"
    files.append((f"{info}/WHEEL", wheel.encode("utf-8"), 0o644))
    for given in args.license:
        label, _, path = given.partition("=")
        files.append((f"{info}/licenses/{label}", license_text(path).encode("utf-8"), 0o644))
    record = "\n".join([record_line(n, d) for n, d, _ in files] + [f"{info}/RECORD,,"]) + "\n"
    files.append((f"{info}/RECORD", record.encode("utf-8"), 0o644))

    if args.stubs_out:
        # The package as an editor reads it: its stub, its Python half, py.typed; not the module.
        stubs = os.path.join(args.stubs_out, "geryon")
        os.makedirs(stubs, exist_ok=True)
        for stale in os.listdir(stubs):
            os.remove(os.path.join(stubs, stale))
        for n, data, _ in files:
            if n.startswith("geryon/"):
                with open(os.path.join(args.stubs_out, n), "wb") as f:
                    f.write(data)
        with open(os.path.join(args.stubs_out, "VERSION"), "w", encoding="utf-8") as f:
            f.write(args.version + "\n")

    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, f"{name}-{tag}.whl")
    scratch = path + ".part"
    with zipfile.ZipFile(scratch, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for n, data, mode in files:
            entry = zipfile.ZipInfo(n, date_time=EPOCH)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (0o100000 | mode) << 16
            z.writestr(entry, data)
    os.replace(scratch, path)
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
