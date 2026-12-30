#!/usr/bin/env python3
"""Writes a small Dalvik executable, for the corpus.

Usage: make-dex.py <out.dex>

There's no Android toolchain to build one with, and the format is simple, so this assembles a
class by hand. It uses what the decompiler needs a language's own help for: parameters moved on
entry, invoke-static/range, fields, strings, classes, instance-of and array-length. The output
is deterministic. Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import hashlib
import pathlib
import struct
import sys
import zlib

THIS = "Lcorpus/Hello;"
OBJECT = "Ljava/lang/Object;"
STRING = "Ljava/lang/String;"
SYSTEM = "Ljava/lang/System;"
STREAM = "Ljava/io/PrintStream;"
ACC_PUBLIC, ACC_STATIC, ACC_CONSTRUCTOR = 0x1, 0x8, 0x10000

STRINGS = sorted({THIS, OBJECT, STRING, SYSTEM, STREAM, "I", "J", "D", "V", "Z", "[Ljava/lang/String;", "III", "IIIIII", "JJD", "LL", "VL",
                  "<init>", "add", "wide", "sum5", "main", "greet", "println", "count", "name", "out", "total", "hello", "Hello.java"}, key=lambda s: s.encode())
TYPES = sorted({"I", "J", "D", "V", "Z", THIS, OBJECT, STRING, SYSTEM, STREAM, "[Ljava/lang/String;"}, key=STRINGS.index)
# shorty, return, parameters, sorted as dex wants them: by return, then parameters.
PROTOS = sorted([("III", "I", ["I", "I"]), ("IIIIII", "I", ["I"] * 5), ("JJD", "J", ["J", "D"]), ("LL", STRING, [STRING]),
                 ("V", "V", []), ("VL", "V", [STRING]), ("VL", "V", ["[Ljava/lang/String;"])],
                key=lambda p: (TYPES.index(p[1]), [TYPES.index(t) for t in p[2]]))
FIELDS = sorted([(STREAM, SYSTEM, "out"), ("I", THIS, "count"), (STRING, THIS, "name"), ("J", THIS, "total")],
                key=lambda f: (TYPES.index(f[1]), STRINGS.index(f[2]), TYPES.index(f[0])))
METHODS = sorted([(THIS, "<init>", ("V", [])), (THIS, "add", ("I", ["I", "I"])), (THIS, "wide", ("J", ["J", "D"])), (THIS, "sum5", ("I", ["I"] * 5)),
                  (THIS, "main", ("V", ["[Ljava/lang/String;"])), (THIS, "greet", (STRING, [STRING])), (OBJECT, "<init>", ("V", [])),
                  (STREAM, "println", ("V", [STRING]))],
                 key=lambda m: (TYPES.index(m[0]), STRINGS.index(m[1])))


def s(text: str) -> int:
    return STRINGS.index(text)


def t(descriptor: str) -> int:
    return TYPES.index(descriptor)


def proto(ret: str, params: list[str]) -> int:
    for i, p in enumerate(PROTOS):
        if p[1] == ret and p[2] == params:
            return i
    raise KeyError((ret, params))


def field(owner: str, name: str) -> int:
    return next(i for i, f in enumerate(FIELDS) if f[1] == owner and f[2] == name)


def method(owner: str, name: str) -> int:
    return next(i for i, m in enumerate(METHODS) if m[0] == owner and m[1] == name)


def uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7f
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


# Dalvik instructions, by format.
def op10x(op: int) -> bytes: return bytes([op, 0])
def op11x(op: int, a: int) -> bytes: return bytes([op, a])
def op11n(op: int, a: int, lit: int) -> bytes: return bytes([op, ((lit & 0xf) << 4) | a])
def op12x(op: int, a: int, b: int) -> bytes: return bytes([op, (b << 4) | a])
def op21c(op: int, a: int, idx: int) -> bytes: return struct.pack("<BBH", op, a, idx)
def op22c(op: int, a: int, b: int, idx: int) -> bytes: return struct.pack("<BBH", op, (b << 4) | a, idx)
def op23x(op: int, a: int, b: int, c: int) -> bytes: return bytes([op, a, b, c])


def invoke(op: int, idx: int, regs: list[int]) -> bytes:
    a = len(regs)
    regs = regs + [0] * (5 - len(regs))
    return struct.pack("<BBHBB", op, (a << 4) | regs[4], idx, (regs[1] << 4) | regs[0], (regs[3] << 4) | regs[2])


def invoke_range(op: int, idx: int, first: int, count: int) -> bytes:
    return struct.pack("<BBHH", op, count, idx, first)


RETURN_VOID, RETURN, RETURN_WIDE, RETURN_OBJECT = 0x0e, 0x0f, 0x10, 0x11
MOVE_RESULT, MOVE_RESULT_OBJECT, CONST_4, CONST_STRING, CONST_CLASS = 0x0a, 0x0c, 0x12, 0x1a, 0x1c
INSTANCE_OF, ARRAY_LENGTH, NEW_INSTANCE = 0x20, 0x21, 0x22
IGET, IPUT, SGET_OBJECT = 0x52, 0x59, 0x62
INVOKE_VIRTUAL, INVOKE_DIRECT, INVOKE_STATIC, INVOKE_STATIC_RANGE = 0x6e, 0x70, 0x71, 0x77
ADD_INT, ADD_LONG = 0x90, 0x9b

# (owner method, access, registers, ins, outs, code)
CODE = {
    "<init>": (ACC_PUBLIC | ACC_CONSTRUCTOR, 1, 1, 1, [invoke(INVOKE_DIRECT, method(OBJECT, "<init>"), [0]), op10x(RETURN_VOID)]),
    "add": (ACC_PUBLIC | ACC_STATIC, 3, 2, 0, [op23x(ADD_INT, 0, 1, 2), op11x(RETURN, 0)]),
    "sum5": (ACC_PUBLIC | ACC_STATIC, 6, 5, 0, [op23x(ADD_INT, 0, 1, 2), op23x(ADD_INT, 0, 0, 3), op23x(ADD_INT, 0, 0, 4), op23x(ADD_INT, 0, 0, 5), op11x(RETURN, 0)]),
    "wide": (ACC_PUBLIC | ACC_STATIC, 6, 4, 0, [op23x(ADD_LONG, 0, 2, 2), op11x(RETURN_WIDE, 0)]),
    "main": (ACC_PUBLIC | ACC_STATIC, 10, 1, 5, [
        op21c(NEW_INSTANCE, 0, t(THIS)), invoke(INVOKE_DIRECT, method(THIS, "<init>"), [0]),
        op11n(CONST_4, 1, 3), op11n(CONST_4, 2, 4), invoke(INVOKE_STATIC, method(THIS, "add"), [1, 2]), op11x(MOVE_RESULT, 3),
        op22c(IPUT, 3, 0, field(THIS, "count")),
        op21c(CONST_STRING, 1, s("hello")), invoke(INVOKE_VIRTUAL, method(THIS, "greet"), [0, 1]), op11x(MOVE_RESULT_OBJECT, 1),
        op12x(ARRAY_LENGTH, 2, 9),
        op11n(CONST_4, 4, 1), op11n(CONST_4, 5, 2), op11n(CONST_4, 6, 3), op11n(CONST_4, 7, 4), op11n(CONST_4, 8, 5),
        invoke_range(INVOKE_STATIC_RANGE, method(THIS, "sum5"), 4, 5), op11x(MOVE_RESULT, 3),
        op21c(SGET_OBJECT, 2, field(SYSTEM, "out")), invoke(INVOKE_VIRTUAL, method(STREAM, "println"), [2, 1]),
        op10x(RETURN_VOID)]),
    "greet": (ACC_PUBLIC, 4, 2, 0, [
        op22c(IGET, 0, 2, field(THIS, "count")),
        op22c(INSTANCE_OF, 1, 3, t(STRING)),
        op21c(CONST_CLASS, 0, t(THIS)),
        op11x(RETURN_OBJECT, 3)]),
}
DIRECT = sorted(["<init>", "add", "sum5", "wide", "main"], key=lambda n: method(THIS, n))
VIRTUAL = ["greet"]
INSTANCE_FIELDS = sorted(["count", "total"], key=lambda n: field(THIS, n))
STATIC_FIELDS = ["name"]


def align(out: bytearray, n: int) -> None:
    out.extend(b"\0" * (-len(out) % n))


def build() -> bytes:
    header_size = 0x70
    string_ids = header_size
    type_ids = string_ids + 4 * len(STRINGS)
    proto_ids = type_ids + 4 * len(TYPES)
    field_ids = proto_ids + 12 * len(PROTOS)
    method_ids = field_ids + 8 * len(FIELDS)
    class_defs = method_ids + 8 * len(METHODS)
    data_start = class_defs + 32

    data = bytearray()
    at = lambda: data_start + len(data)
    # Type lists.
    type_lists: dict[tuple, int] = {}
    for p in PROTOS:
        if p[2] and tuple(p[2]) not in type_lists:
            align(data, 4)
            type_lists[tuple(p[2])] = at()
            data += struct.pack("<I", len(p[2])) + b"".join(struct.pack("<H", t(x)) for x in p[2])
    # Code.
    code_at: dict[str, int] = {}
    for name in DIRECT + VIRTUAL:
        _, registers, ins, outs, insns = CODE[name]
        align(data, 4)
        code_at[name] = at()
        body = b"".join(insns)
        data += struct.pack("<HHHHII", registers, ins, outs, 0, 0, len(body) // 2) + body
    # Strings.
    string_at = []
    for text in STRINGS:
        string_at.append(at())
        raw = text.encode()
        data += uleb(len(text)) + raw + b"\0"
    # The class.
    class_data_at = at()
    data += uleb(len(STATIC_FIELDS)) + uleb(len(INSTANCE_FIELDS)) + uleb(len(DIRECT)) + uleb(len(VIRTUAL))
    previous = 0
    for name in STATIC_FIELDS:
        index = field(THIS, name)
        data += uleb(index - previous) + uleb(ACC_PUBLIC | ACC_STATIC)
        previous = index
    previous = 0
    for name in INSTANCE_FIELDS:
        index = field(THIS, name)
        data += uleb(index - previous) + uleb(ACC_PUBLIC)
        previous = index
    for group in (DIRECT, VIRTUAL):
        previous = 0
        for name in group:
            index = method(THIS, name)
            data += uleb(index - previous) + uleb(CODE[name][0]) + uleb(code_at[name])
            previous = index
    # The map.
    align(data, 4)
    map_at = at()
    entries = [(0x0000, 1, 0), (0x0001, len(STRINGS), string_ids), (0x0002, len(TYPES), type_ids), (0x0003, len(PROTOS), proto_ids),
               (0x0004, len(FIELDS), field_ids), (0x0005, len(METHODS), method_ids), (0x0006, 1, class_defs),
               (0x1000, 1, map_at), (0x2001, len(code_at), min(code_at.values())), (0x2002, len(STRINGS), string_at[0]),
               (0x2000, 1, class_data_at), (0x1001, len(type_lists), min(type_lists.values()))]
    entries.sort(key=lambda e: e[2])
    data += struct.pack("<I", len(entries)) + b"".join(struct.pack("<HHII", kind, 0, count, offset) for kind, count, offset in entries)

    body = bytearray()
    for offset in string_at:
        body += struct.pack("<I", offset)
    for descriptor in TYPES:
        body += struct.pack("<I", s(descriptor))
    for shorty, ret, params in PROTOS:
        body += struct.pack("<III", s(shorty), t(ret), type_lists[tuple(params)] if params else 0)
    for ftype, owner, name in FIELDS:
        body += struct.pack("<HHI", t(owner), t(ftype), s(name))
    for owner, name, (ret, params) in METHODS:
        body += struct.pack("<HHI", t(owner), proto(ret, params), s(name))
    body += struct.pack("<IIIIIIII", t(THIS), ACC_PUBLIC, t(OBJECT), 0, s("Hello.java"), 0, class_data_at, 0)
    body += data

    size = header_size + len(body)
    fields = struct.pack("<IIIIIIIIIIIIIIIIIIII", size, header_size, 0x12345678, 0, 0, map_at, len(STRINGS), string_ids, len(TYPES), type_ids,
                         len(PROTOS), proto_ids, len(FIELDS), field_ids, len(METHODS), method_ids, 1, class_defs, len(data), data_start)
    signed = fields + bytes(body)
    signature = hashlib.sha1(signed).digest()
    checksum = zlib.adler32(signature + signed)
    return b"dex\n035\0" + struct.pack("<I", checksum) + signature + signed


if __name__ == "__main__":
    pathlib.Path(sys.argv[1]).write_bytes(build())
