#!/usr/bin/env python3
"""Checks Geryon's BinExport files.

Usage:
  binexport-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
                     [--seed N] [--keep]

No Google tool runs here, so a file is checked against binexport2.proto itself, each way
it can be: `geryon-cli bindiff export` writes it; `geryon-cli bindiff read` reads it back and
checks the format's rules (indices in range, vertices and each flow graph's blocks by address, an
operand's expressions one tree …); protobuf's own protoc decodes it to text and encodes that
again, which must give the same bytes; and what it holds must be what the program has: a call
graph vertex for each function in memory, by address, with the same names as Geryon's dump.

Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import pathlib
import random
import shutil
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[2]
PROTO_DIR = REPO / "third_party" / "binexport" / "2026-11-27"


def run(cmd: list[str], data: bytes | None = None) -> bytes:
    done = subprocess.run(cmd, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(str(c) for c in cmd[:3])} failed ({done.returncode}): {done.stderr.decode(errors='replace')[-1500:]}")
    return done.stdout


def programs_of(cli: pathlib.Path, project: pathlib.Path) -> list[str]:
    out, folder = [], "/"
    for line in run([str(cli), "project", "ls", str(project)]).decode().splitlines():
        if line.startswith("/"):
            folder = line.strip()
        elif line.strip().endswith("Program"):
            out.append(folder.rstrip("/") + "/" + line.split()[0])
    return out


def check(cli: pathlib.Path, project: pathlib.Path, program: str, work: pathlib.Path) -> list[str]:
    problems = []
    out = work / "program.BinExport"
    run([str(cli), "bindiff", "export", str(project), program, "-o", str(out)])
    data = out.read_bytes()
    # Geryon's reader and the format's rules.
    done = subprocess.run([str(cli), "bindiff", "read", str(out), "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    read = json.loads(done.stdout) if done.stdout.startswith("{") else None
    if read is None:
        return [f"geryon-cli bindiff read failed: {done.stderr[-500:]}"]
    problems += [f"rule: {p}" for p in read["problems"]]
    # protoc's: decode to text, encode it again, the same bytes.
    proto = ["-I", str(PROTO_DIR), str(PROTO_DIR / "binexport2.proto")]
    text = run(["protoc", "--decode=BinExport2", *proto], data)
    again = run(["protoc", "--encode=BinExport2", *proto], text)
    if again != data:
        problems.append(f"protoc's encoding of its own decoding differs: {len(again)} bytes against {len(data)}")
    # What the program has: a vertex for each function in memory, by address, of the same name.
    # BinExport's addresses are offsets alone: where two spaces' functions share one, the first
    # (loaded memory's) stands.
    functions = {}
    for line in run([str(cli), "dump", str(project), program, "--kind", "function"]).decode().splitlines():
        if line.startswith("{"):
            f = json.loads(line)
            space, _, offset = f["entry"].rpartition(":")
            if f.get("external") or not space or space in ("EXTERNAL", "OTHER") or not offset:
                continue
            try:
                functions.setdefault(int(offset, 16), f["name"])
            except ValueError:
                continue
    vertices = {v["address"]: v for v in read["functions"]}
    if set(vertices) != set(functions):
        missing, extra = sorted(set(functions) - set(vertices))[:5], sorted(set(vertices) - set(functions))[:5]
        problems.append(f"vertices: {len(vertices)} against {len(functions)} functions; missing {[hex(a) for a in missing]}, extra {[hex(a) for a in extra]}")
    for address, name in functions.items():
        v = vertices.get(address)
        if v is None:
            continue
        default = name.startswith(("FUN_", "thunk_FUN_"))
        if (v["name"] or None) != (None if default else name):
            problems.append(f"the vertex at {address:#x} is named {v['name']!r}, the function {name!r}")
            break
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-dir")
    parser.add_argument("--ghidra")
    parser.add_argument("--cli")
    parser.add_argument("--only", default="programs-*")
    parser.add_argument("--count", type=int, default=40)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    if shutil.which("protoc") is None:
        raise SystemExit("protoc isn't installed (protobuf-compiler)")
    work = corpus / "work" / "binexport-check"
    work.mkdir(parents=True, exist_ok=True)
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{ghidra_version(install)}-*") for p in d.glob("*.gpr") if fnmatch.fnmatch(p.stem, args.only))
    rng = random.Random(args.seed)
    picked = [(p, prog) for p in projects for prog in programs_of(cli, p)]
    rng.shuffle(picked)
    failed = done = 0
    for project, program in picked[: args.count]:
        try:
            problems = check(cli, project, program, work)
        except RuntimeError as e:
            problems = [str(e)]
        done += 1
        if problems:
            failed += 1
            print(f"{project.stem}{program}:")
            for p in problems[:6]:
                print(f"  {p[:400]}")
        else:
            print(f"{project.stem}{program}: good", flush=True)
    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)
    print(f"{done} programs, {failed} with problems" + ("" if failed else ": every BinExport file is good"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
