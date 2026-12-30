#!/usr/bin/env python3
"""The JNI corpus's containers.

Usage:
  make-jni.py dex <out.dex>                      the classes of Natives.java, as a DEX file
  make-jni.py zip <out> <path>=<file> ...        a zip of those files at those paths

There's no Android toolchain to build a DEX with, so this writes one: the classes of
tests/corpus/src/jni/Natives.java with their native methods and nothing else (no code, no fields),
which is what the JNI helper reads of one. The zip stands in for an APK (classes.dex at its root,
libraries under lib/<abi>/). Both are deterministic. Run with `python3 -I`; only the standard
library is used.
"""

from __future__ import annotations

import hashlib
import pathlib
import struct
import sys
import zipfile
import zlib

OBJECT = "Ljava/lang/Object;"
STRING = "Ljava/lang/String;"
NATIVES = "Lcorpus/Natives;"
INNER = "Lcorpus/Natives$Inner;"
ACC_PUBLIC, ACC_STATIC, ACC_NATIVE = 0x1, 0x8, 0x100

# (class, name, return, parameters, static), as Natives.java declares them.
METHODS_DECLARED = [
    (NATIVES, "add", "I", ["I", "I"], False),
    (NATIVES, "greet", STRING, [STRING], True),
    (NATIVES, "scale", "J", ["J"], False),
    (NATIVES, "scale", "D", ["D", "[I"], False),
    (NATIVES, "digest", "[B", ["[B"], False),
    (NATIVES, "under_score", "I", ["I"], False),
    (NATIVES, "registered", "Z", [OBJECT, STRING], True),
    (NATIVES, "reset", "V", [], False),
    (INNER, "value", "I", [], False),
]


def shorty_of(t: str) -> str:
    return "L" if t[0] in "L[" else t


def uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7f
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def mutf8_key(s: str) -> list[int]:
    # DEX sorts strings by their UTF-16 code units; ASCII here.
    return [ord(c) for c in s]


def build_dex() -> bytes:
    protos_wanted = {(r, tuple(p)) for _, _, r, p, _ in METHODS_DECLARED}
    shorties = {shorty_of(r) + "".join(shorty_of(t) for t in p) for r, p in protos_wanted}
    types_wanted = {OBJECT, NATIVES, INNER} | {r for r, _ in protos_wanted} | {t for _, p in protos_wanted for t in p}
    strings = sorted(types_wanted | shorties | {m[1] for m in METHODS_DECLARED} | {"Natives.java"}, key=mutf8_key)
    s = {text: i for i, text in enumerate(strings)}
    types = sorted(types_wanted, key=lambda d: s[d])
    t = {d: i for i, d in enumerate(types)}
    protos = sorted(protos_wanted, key=lambda p: (t[p[0]], [t[x] for x in p[1]]))
    p_index = {p: i for i, p in enumerate(protos)}
    methods = sorted(((c, n, (r, tuple(ps))) for c, n, r, ps, _ in METHODS_DECLARED), key=lambda m: (t[m[0]], s[m[1]], p_index[m[2]]))
    m_index = {m: i for i, m in enumerate(methods)}
    static = {(c, n, (r, tuple(ps))): st for c, n, r, ps, st in METHODS_DECLARED}
    classes = sorted({NATIVES, INNER}, key=lambda c: t[c])

    header_size = 0x70
    string_ids = header_size
    type_ids = string_ids + 4 * len(strings)
    proto_ids = type_ids + 4 * len(types)
    method_ids = proto_ids + 12 * len(protos)
    class_defs = method_ids + 8 * len(methods)
    data_start = class_defs + 32 * len(classes)

    data = bytearray()

    def at() -> int:
        return data_start + len(data)

    def align() -> None:
        data.extend(b"\0" * (-len(data) % 4))

    type_lists: dict[tuple, int] = {}
    for _, params in protos:
        if params and params not in type_lists:
            align()
            type_lists[params] = at()
            data.extend(struct.pack("<I", len(params)) + b"".join(struct.pack("<H", t[x]) for x in params))
    string_at = []
    for text in strings:
        string_at.append(at())
        data.extend(uleb(len(text)) + text.encode() + b"\0")
    class_data_at = {}
    for c in classes:
        class_data_at[c] = at()
        own = [m for m in methods if m[0] == c]
        direct = [m for m in own if static[m]]
        virtual = [m for m in own if not static[m]]
        data.extend(uleb(0) + uleb(0) + uleb(len(direct)) + uleb(len(virtual)))
        for group in (direct, virtual):
            previous = 0
            for m in group:
                index = m_index[m]
                data.extend(uleb(index - previous) + uleb(ACC_PUBLIC | ACC_NATIVE | (ACC_STATIC if static[m] else 0)) + uleb(0))
                previous = index
    align()
    map_at = at()
    entries = [(0x0000, 1, 0), (0x0001, len(strings), string_ids), (0x0002, len(types), type_ids), (0x0003, len(protos), proto_ids),
               (0x0005, len(methods), method_ids), (0x0006, len(classes), class_defs), (0x1000, 1, map_at),
               (0x2002, len(strings), string_at[0]), (0x2000, len(classes), min(class_data_at.values())),
               (0x1001, len(type_lists), min(type_lists.values()))]
    entries.sort(key=lambda e: e[2])
    data.extend(struct.pack("<I", len(entries)) + b"".join(struct.pack("<HHII", kind, 0, count, offset) for kind, count, offset in entries))

    body = bytearray()
    for offset in string_at:
        body += struct.pack("<I", offset)
    for d in types:
        body += struct.pack("<I", s[d])
    for ret, params in protos:
        shorty = shorty_of(ret) + "".join(shorty_of(x) for x in params)
        body += struct.pack("<III", s[shorty], t[ret], type_lists[params] if params else 0)
    for c, n, proto in methods:
        body += struct.pack("<HHI", t[c], p_index[proto], s[n])
    for c in classes:
        body += struct.pack("<IIIIIIII", t[c], ACC_PUBLIC, t[OBJECT], 0, s["Natives.java"], 0, class_data_at[c], 0)
    body += data

    size = header_size + len(body)
    fields = struct.pack("<IIIIIIIIIIIIIIIIIIII", size, header_size, 0x12345678, 0, 0, map_at, len(strings), string_ids, len(types), type_ids,
                         len(protos), proto_ids, 0, 0, len(methods), method_ids, len(classes), class_defs, len(data), data_start)
    signed = fields + bytes(body)
    signature = hashlib.sha1(signed).digest()
    checksum = zlib.adler32(signature + signed)
    return b"dex\n035\0" + struct.pack("<I", checksum) + signature + signed


def build_zip(out: pathlib.Path, members: list[str]) -> None:
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for member in members:
            path, _, source = member.partition("=")
            info = zipfile.ZipInfo(path, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, pathlib.Path(source).read_bytes())


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "dex":
        pathlib.Path(sys.argv[2]).write_bytes(build_dex())
    elif len(sys.argv) >= 4 and sys.argv[1] == "zip":
        build_zip(pathlib.Path(sys.argv[2]), sys.argv[3:])
    else:
        sys.exit(__doc__)
