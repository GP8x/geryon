#!/usr/bin/env python3
"""A PE and its PDB as the `pe-pdb` family's variants have them.

    make-pdbvariant.py VARIANT OUT SRC --target TRIPLE --entry NAME --work DIR [--flag F ...]

OUT is the program; its PDB is written beside it, with the same stem. VARIANT is one of
  dll             a DLL (lld-link /dll), its exports from the source's dllexport
  mismatch-age    the program's CodeView record's age one more than its PDB's
  mismatch-guid   the CodeView record's GUID's last byte flipped
  yaml            the PDB round-tripped through llvm-pdbutil pdb2yaml and yaml2pdb (no globals or
                  publics streams: what a PDB from another writer can lack)
  regrel          each local's S_LOCAL and S_DEFRANGE_FRAMEPOINTER_REL rewritten in place as one
                  S_REGREL32 on the stack pointer, as MSVC writes them (every third on the frame
                  pointer, and one function's second local named as its first), for PDB Universal's
                  Apply Function Variables
  mingw           clang for the MinGW target with CodeView, linked by lld with --pdb
TRIPLE is the MSVC triple (x86_64-pc-windows-msvc, i686-pc-windows-msvc); `mingw` takes the
w64-mingw32 one. Each build is lld's /Brepro build in DIR (build.py's work directory for the job,
whose path is fixed, as the PDB records the object's path), so the GUIDs are fixed. Nothing is
downloaded.
"""

import argparse
import pathlib
import struct
import subprocess
import sys


def run(cmd: list[str], cwd: pathlib.Path) -> None:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(f"{' '.join(cmd)}\n{proc.stdout}{proc.stderr}")
        sys.exit(1)


def patch_codeview(exe: pathlib.Path, age_delta: int, flip_guid: bool) -> None:
    """The debug directory's RSDS record: its GUID (16 bytes after the magic), then its age."""
    data = bytearray(exe.read_bytes())
    at = data.find(b"RSDS")
    if at < 0 or data.find(b"RSDS", at + 4) >= 0:
        sys.exit(f"{exe}: expected one RSDS record")
    if flip_guid:
        data[at + 19] ^= 0xFF
    age = int.from_bytes(data[at + 20 : at + 24], "little") + age_delta
    data[at + 20 : at + 24] = age.to_bytes(4, "little")
    exe.write_bytes(bytes(data))


def msf_streams(data: bytes) -> tuple[int, list[tuple[int, list[int]]]]:
    """An MSF 7.0 file's block size, and each stream's size and blocks."""
    if not data.startswith(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"):
        sys.exit("not an MSF 7.0 PDB")
    block, _, _, directory_bytes, _, map_at = struct.unpack_from("<6I", data, 32)
    directory_blocks = [struct.unpack_from("<I", data, map_at * block + 4 * i)[0] for i in range(-(-directory_bytes // block))]
    directory = b"".join(data[b * block:(b + 1) * block] for b in directory_blocks)[:directory_bytes]
    count = struct.unpack_from("<I", directory, 0)[0]
    sizes = list(struct.unpack_from(f"<{count}I", directory, 4))
    at, streams = 4 + 4 * count, []
    for size in sizes:
        n = 0 if size == 0xFFFFFFFF else -(-size // block)
        streams.append((0 if size == 0xFFFFFFFF else size, list(struct.unpack_from(f"<{n}I", directory, at))))
        at += 4 * n
    return block, streams


def regrel(pdb: pathlib.Path, wide: bool) -> int:
    """Rewrites each S_LOCAL followed by one S_DEFRANGE_FRAMEPOINTER_REL as one S_REGREL32 of their
    length (padded with LF_PADn), so nothing after it moves: on RSP/ESP, every third on RBP/EBP,
    and in each module's first function with two such locals the second named as the first. The
    count rewritten."""
    data = bytearray(pdb.read_bytes())
    block, streams = msf_streams(bytes(data))

    def stream_bytes(index: int) -> bytearray:
        size, blocks = streams[index]
        return bytearray(b"".join(data[b * block:(b + 1) * block] for b in blocks)[:size])

    def put_stream(index: int, contents: bytes) -> None:
        for i, b in enumerate(streams[index][1]):
            chunk = contents[i * block:(i + 1) * block]
            data[b * block:b * block + len(chunk)] = chunk

    sp, fp = (335, 334) if wide else (21, 22)  # CV_AMD64_RSP, CV_AMD64_RBP; CV_REG_ESP, CV_REG_EBP
    dbi = stream_bytes(3)
    mod_info_size = struct.unpack_from("<i", dbi, 24)[0]
    at, end, rewritten = 64, 64 + mod_info_size, 0
    while at + 64 <= end:
        sym_stream, sym_size = struct.unpack_from("<HI", dbi, at + 34)
        names_at = at + 64
        for _ in range(2):
            names_at = dbi.index(0, names_at) + 1
        at = (names_at + 3) & ~3
        if sym_stream == 0xFFFF or sym_size <= 4:
            continue
        syms = stream_bytes(sym_stream)
        pos, renamed, first_name, in_function = 4, False, None, 0
        while pos + 4 <= sym_size:
            length, kind = struct.unpack_from("<HH", syms, pos)
            nxt = pos + 2 + length
            if kind in (0x1110, 0x110F):  # S_GPROC32, S_LPROC32: a function's locals start
                first_name, in_function = None, 0
            if kind == 0x113E and nxt + 4 <= sym_size and struct.unpack_from("<H", syms, nxt + 2)[0] == 0x1142:
                after = nxt + 2 + struct.unpack_from("<H", syms, nxt)[0]
                typind = struct.unpack_from("<I", syms, pos + 4)[0]
                name = bytes(syms[pos + 10:syms.index(0, pos + 10)])
                offset = struct.unpack_from("<i", syms, nxt + 4)[0]
                in_function += 1
                if first_name is None:
                    first_name = name
                elif not renamed and in_function == 2:
                    name, renamed = first_name, True
                reg = fp if rewritten % 3 == 2 else sp
                record = struct.pack("<HiIH", 0x1111, offset, typind, reg) + name + b"\0"
                room = after - pos - 2
                if len(record) <= room:
                    pad = room - len(record)
                    record += bytes(0xF0 + k for k in range(pad, 0, -1))
                    syms[pos:after] = struct.pack("<H", room) + record
                    rewritten += 1
                    nxt = after
            pos = nxt
        put_stream(sym_stream, bytes(syms))
    pdb.write_bytes(bytes(data))
    return rewritten


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("variant", choices=["dll", "mismatch-age", "mismatch-guid", "yaml", "regrel", "mingw"])
    ap.add_argument("out")
    ap.add_argument("source")
    ap.add_argument("--target", required=True)
    ap.add_argument("--entry", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--flag", action="append", default=[])
    args = ap.parse_args()
    out = pathlib.Path(args.out).resolve()
    pdb = out.with_suffix(".pdb")
    source = pathlib.Path(args.source).resolve()
    machine = {"i686": "x86", "x86_64": "x64", "aarch64": "arm64"}[args.target.split("-")[0]]
    common = ["-gcodeview", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe", *args.flag]
    tmp = pathlib.Path(args.work).resolve()
    tmp.mkdir(parents=True, exist_ok=True)
    obj = tmp / "prog.obj"
    run(["clang", f"--target={args.target}", *common, "-c", str(source), "-o", str(obj)], tmp)
    if args.variant == "mingw":
        # lld as the MinGW driver: -e takes the undecorated name, --pdb writes the PDB.
        run(["clang", f"--target={args.target}", "-nostdlib", "-fuse-ld=lld", f"-Wl,-e,{args.entry}", f"-Wl,--pdb={pdb}",
             "-Wl,--build-id=none", "-o", str(out), str(obj)], tmp)
        return 0
    link = ["lld-link", f"/machine:{machine}", f"/entry:{args.entry}", "/nodefaultlib", "/debug", "/Brepro", f"/pdb:{pdb}", f"/out:{out}"]
    link += ["/dll", "/noimplib"] if args.variant == "dll" else ["/subsystem:console"]
    run([*link, str(obj)], tmp)
    if args.variant == "mismatch-age":
        patch_codeview(out, 1, False)
    elif args.variant == "mismatch-guid":
        patch_codeview(out, 0, True)
    elif args.variant == "yaml":
        yaml = tmp / "prog.yaml"
        with yaml.open("w") as f:
            proc = subprocess.run(["llvm-pdbutil", "pdb2yaml", "-all", str(pdb)], stdout=f, stderr=subprocess.PIPE, text=True)
        if proc.returncode != 0:
            sys.exit(proc.stderr)
        pdb.unlink()
        run(["llvm-pdbutil", "yaml2pdb", f"-pdb={pdb}", str(yaml)], tmp)
    elif args.variant == "regrel":
        if regrel(pdb, machine == "x64") == 0:
            sys.exit(f"{pdb}: no locals to rewrite")
    return 0


if __name__ == "__main__":
    sys.exit(main())
