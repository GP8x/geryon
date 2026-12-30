#!/usr/bin/env python3
"""Go PE samples for the PE loader's Go detection and properties: a MinGW program given
the Go build id at the start of .text and Go build info in .data, where Go's linker puts them, as
CompilerOpinion.isGolang and PeLoader.processGolangProperties read them. No Go toolchain is
used and nothing is downloaded.

    make-gope.py PARENT OUT CASE

PARENT is a MinGW PE (its DOS stub and e_lfanew 0x80 are what lead the opinion to isGolang); its
.data section's virtual size grows to its raw size, so the block holds what's written. CASE is:
  buildid     the build id alone
  inline      Go 1.18's build info alone: inline strings, a path, the main module, dependencies
              and build settings (dotted keys too)
  both        the build id, and the build info 0x40 into .data
  pointers    the older build info: pointers to Go strings in .data
  replace     inline, the main module replaced (the "=>" line after it) and a dependency's
              replace line, which is read and dropped
  badsentinel inline, the module text without its sentinels: Go, but no properties
  bigflag     inline, its flags saying big endian, which a little-endian program reads anyway
  edge        the build info magic 504 bytes in, running past .data's 512: not Go at all
"""

import argparse
import struct
import sys

BUILD_ID = "/".join(c * 20 for c in "ABCD").encode()  # 83 characters, as Go's are
INFO_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
INFO_END = bytes.fromhex("f932433186182072008242104116d8f2")
MODULE = ("path\texample.com/gope\nmod\texample.com/gope\t(devel)\t\n"
          "dep\tgolang.org/x/sys\tv0.15.0\th1:abcdef=\ndep\tgolang.org/x/text\tv0.14.0\n"
          "build\t-compiler=gc\nbuild\tCGO_ENABLED=1\nbuild\tvcs.revision=0123456789abcdef\n")
REPLACED = ("path\texample.com/gope\nmod\texample.com/gope\tv1.2.3\th1:mainsum=\n=>\t../gope\t(devel)\t\n"
            "dep\tgolang.org/x/sys\tv0.15.0\th1:abcdef=\n=>\tgolang.org/x/sys\tv0.16.0\th1:other=\n")


def uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def inline_info(ptr: int, version: str, module: str, flags: int = 2, sentinels: bool = True) -> bytes:
    text = module.encode()
    mod = INFO_START + text + INFO_END if sentinels else text
    head = b"\xff Go buildinf:" + bytes([ptr, flags]) + bytes(16)
    return head + uleb(len(version)) + version.encode() + uleb(len(mod)) + mod


def pointer_info(base: int, ptr: int, version: str, module: str) -> bytes:
    """Before Go 1.18: versionofs and moduleofs point at Go strings ({data, len}) laid out after."""
    word = "<Q" if ptr == 8 else "<I"
    mod = INFO_START + module.encode() + INFO_END
    headers = 0x40
    data = headers + 4 * ptr
    blob = bytearray(b"\xff Go buildinf:" + bytes([ptr, 0]))
    blob += struct.pack(word, base + headers) + struct.pack(word, base + headers + 2 * ptr)
    blob += bytes(headers - len(blob))
    blob += struct.pack(word, base + data) + struct.pack(word, len(version))
    blob += struct.pack(word, base + data + len(version)) + struct.pack(word, len(mod))
    return bytes(blob) + version.encode() + mod


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("parent")
    ap.add_argument("out")
    ap.add_argument("case")
    args = ap.parse_args()
    pe = bytearray(open(args.parent, "rb").read())
    lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe, lfanew + 6)[0]
    opt = lfanew + 24
    magic = struct.unpack_from("<H", pe, opt)[0]
    ptr = 8 if magic == 0x20B else 4
    image_base = struct.unpack_from("<Q" if ptr == 8 else "<I", pe, opt + (24 if ptr == 8 else 28))[0]
    sections = {}
    at = opt + struct.unpack_from("<H", pe, lfanew + 20)[0]
    for i in range(nsec):
        h = at + 40 * i
        name = pe[h:h + 8].rstrip(b"\0").decode()
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", pe, h + 8)
        sections.setdefault(name, (h, vsize, va, rsize, rptr))
    th, _, _, trsize, trptr = sections[".text"]
    dh, dvsize, dva, drsize, drptr = sections[".data"]
    if drsize < 512:
        raise SystemExit(f"{args.parent}: .data's raw data is {drsize} bytes, short of 512")
    # The block covers all of .data's raw data.
    struct.pack_into("<I", pe, dh + 8, max(dvsize, drsize))

    def put(offset: int, blob: bytes) -> None:
        if offset + len(blob) > drsize:
            raise SystemExit(f"{args.case}: {len(blob)} bytes at 0x{offset:x} don't fit .data")
        pe[drptr + offset:drptr + offset + len(blob)] = blob

    def build_id() -> None:
        blob = b"\xff Go build ID: \"" + BUILD_ID + b"\"\n \xff"
        pe[trptr:trptr + len(blob)] = blob

    case = args.case
    if case == "buildid":
        build_id()
    elif case == "inline":
        put(0, inline_info(ptr, "go1.21.5", MODULE))
    elif case == "both":
        build_id()
        put(0x40, inline_info(ptr, "go1.22.0", MODULE))
    elif case == "pointers":
        put(0, pointer_info(image_base + dva, ptr, "go1.16.15", MODULE))
    elif case == "replace":
        put(0, inline_info(ptr, "go1.20", REPLACED))
    elif case == "badsentinel":
        put(0, inline_info(ptr, "go1.21.5", MODULE, sentinels=False))
    elif case == "bigflag":
        put(0, inline_info(ptr, "go1.21.5", MODULE, flags=3))
    elif case == "edge":
        put(504, b"\xff Go bu")
    else:
        raise SystemExit(f"no case {case}")
    open(args.out, "wb").write(pe)
    return 0


if __name__ == "__main__":
    sys.exit(main())
