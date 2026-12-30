#!/usr/bin/env python3
""".NET assemblies for the PE loader's CLI port, written from ECMA-335 by hand since no
CLI toolchain is installed: a CLI header, a metadata root with #~, #Strings, #US, #GUID and #Blob,
the tables a small program needs, and three methods (Main, tiny, a string literal and a call;
.ctor, tiny; Count, fat, with locals and a finally clause). The native entry point jumps through
mscoree's _CorExeMain. Nothing is downloaded.

    make-dotnet.py OUT CASE

CASE is one of
  base          IL-only PE32 for i386, the tables above
  pe32plus      the same as PE32+ for AMD64
  alltables     every one of the 38 tables Ghidra reads, each with a row or more, and the
                resources a ManifestResource row points into
  wide          4-byte #Strings, #GUID and #Blob indexes (HeapSizes 7)
  bigcoded      16384 TypeRefs and 65536 Params: 4-byte coded indexes and a 4-byte Param index
  unknown       the seven tables Ghidra doesn't read (the Ptr tables, EncLog and EncMap), each with
                its row count, which Ghidra skips, so what comes after is read out of place
  uncompressed  the tables in a "#-" stream rather than "#~"
  mixed         not IL-only: 32-bit required and a native entry point
  r2r           a ReadyToRun header behind the managed native header
  strongname    strong-name signed: a public key and the signature's directory
"""

import argparse
import struct
import sys

FILE_ALIGN = 0x200
TEXT_RVA = 0x2000


def u8(v):
    return struct.pack("<B", v)


def u16(v):
    return struct.pack("<H", v)


def u32(v):
    return struct.pack("<I", v)


def align(b, n):
    return b + bytes(-len(b) % n)


def compressed(n):
    if n < 0x80:
        return u8(n)
    if n < 0x4000:
        return struct.pack(">H", 0x8000 | n)
    return struct.pack(">I", 0xC0000000 | n)


class Heap:
    """#Strings and #Blob: a leading empty entry, then each item once, by offset."""

    def __init__(self, blob):
        self.data, self.blob, self.index = b"\0", blob, {}

    def add(self, item):
        if item in self.index:
            return self.index[item]
        at = len(self.data)
        self.data += (compressed(len(item)) + item) if self.blob else (item.encode() + b"\0")
        self.index[item] = at
        return at


# Coded indexes (II.24.2.6): their tables in tag order (None for unused tags), and tag bits.
CODED = {
    "TypeDefOrRef": [0x02, 0x01, 0x1B],
    "HasConstant": [0x04, 0x08, 0x17],
    "HasCustomAttribute": [0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23,
                           0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B],
    "HasFieldMarshal": [0x04, 0x08],
    "HasDeclSecurity": [0x02, 0x06, 0x20],
    "MemberRefParent": [0x02, 0x01, 0x1A, 0x06, 0x1B],
    "HasSemantics": [0x14, 0x17],
    "MethodDefOrRef": [0x06, 0x0A],
    "MemberForwarded": [0x04, 0x06],
    "Implementation": [0x26, 0x23, 0x27],
    "CustomAttributeType": [None, None, 0x06, 0x0A, None],
    "ResolutionScope": [0x00, 0x1A, 0x23, 0x01],
    "TypeOrMethodDef": [0x02, 0x06],
}
TAG_BITS = {name: max(1, (len(tables) - 1).bit_length()) for name, tables in CODED.items()}

# Each table's columns (II.22): "u8", "u16", "u32", "str", "guid", "blob", a table id (a simple
# index), or a coded index's name.
SCHEMA = {
    0x00: ["u16", "str", "guid", "guid", "guid"],                   # Module
    0x01: ["ResolutionScope", "str", "str"],                        # TypeRef
    0x02: ["u32", "str", "str", "TypeDefOrRef", 0x04, 0x06],        # TypeDef
    0x03: [0x04],                                                   # FieldPtr
    0x04: ["u16", "str", "blob"],                                   # Field
    0x05: [0x06],                                                   # MethodPtr
    0x06: ["u32", "u16", "u16", "str", "blob", 0x08],               # MethodDef
    0x07: [0x08],                                                   # ParamPtr
    0x08: ["u16", "u16", "str"],                                    # Param
    0x09: [0x02, "TypeDefOrRef"],                                   # InterfaceImpl
    0x0A: ["MemberRefParent", "str", "blob"],                       # MemberRef
    0x0B: ["u8", "u8", "HasConstant", "blob"],                      # Constant
    0x0C: ["HasCustomAttribute", "CustomAttributeType", "blob"],    # CustomAttribute
    0x0D: ["HasFieldMarshal", "blob"],                              # FieldMarshal
    0x0E: ["u16", "HasDeclSecurity", "blob"],                       # DeclSecurity
    0x0F: ["u16", "u32", 0x02],                                     # ClassLayout
    0x10: ["u32", 0x04],                                            # FieldLayout
    0x11: ["blob"],                                                 # StandAloneSig
    0x12: [0x02, 0x14],                                             # EventMap
    0x13: [0x14],                                                   # EventPtr
    0x14: ["u16", "str", "TypeDefOrRef"],                           # Event
    0x15: [0x02, 0x17],                                             # PropertyMap
    0x16: [0x17],                                                   # PropertyPtr
    0x17: ["u16", "str", "blob"],                                   # Property
    0x18: ["u16", 0x06, "HasSemantics"],                            # MethodSemantics
    0x19: [0x02, "MethodDefOrRef", "MethodDefOrRef"],               # MethodImpl
    0x1A: ["str"],                                                  # ModuleRef
    0x1B: ["blob"],                                                 # TypeSpec
    0x1C: ["u16", "MemberForwarded", "str", 0x1A],                  # ImplMap
    0x1D: ["u32", 0x04],                                            # FieldRVA
    0x1E: ["u32", "u32"],                                           # EncLog
    0x1F: ["u32"],                                                  # EncMap
    0x20: ["u32", "u16", "u16", "u16", "u16", "u32", "blob", "str", "str"],          # Assembly
    0x21: ["u32"],                                                  # AssemblyProcessor
    0x22: ["u32", "u32", "u32"],                                    # AssemblyOS
    0x23: ["u16", "u16", "u16", "u16", "u32", "blob", "str", "str", "blob"],         # AssemblyRef
    0x24: ["u32", 0x23],                                            # AssemblyRefProcessor
    0x25: ["u32", "u32", "u32", 0x23],                              # AssemblyRefOS
    0x26: ["u32", "str", "blob"],                                   # File
    0x27: ["u32", "u32", "str", "str", "Implementation"],           # ExportedType
    0x28: ["u32", "u32", "str", "Implementation"],                  # ManifestResource
    0x29: [0x02, 0x02],                                             # NestedClass
    0x2A: ["u16", "u16", "TypeOrMethodDef", "str"],                 # GenericParam
    0x2B: ["MethodDefOrRef", "blob"],                               # MethodSpec
    0x2C: [0x2A, "TypeDefOrRef"],                                   # GenericParamConstraint
}


def coded(name, table, row):
    return (row << TAG_BITS[name]) | CODED[name].index(table)


def tables_stream(rows, heap_sizes, strings, blobs):
    """The #~ stream: its header, the row counts, then each table's rows in id order."""
    counts = {t: len(r) for t, r in rows.items()}

    def width(col):
        if col == "u8":
            return 1
        if col == "u16":
            return 2
        if col == "u32":
            return 4
        if col == "str":
            return 4 if heap_sizes & 1 else 2
        if col == "guid":
            return 4 if heap_sizes & 2 else 2
        if col == "blob":
            return 4 if heap_sizes & 4 else 2
        if isinstance(col, int):
            return 4 if counts.get(col, 0) > 0xFFFF else 2
        most = max(counts.get(t, 0) for t in CODED[col] if t is not None)
        return 4 if most >= 1 << (16 - TAG_BITS[col]) else 2

    def cell(col, value):
        if col == "str":
            value = strings.add(value)
        elif col == "blob":
            value = blobs.add(value)
        return value.to_bytes(width(col), "little")

    valid = sum(1 << t for t in rows)
    out = u32(0) + u8(2) + u8(0) + u8(heap_sizes) + u8(1) + struct.pack("<QQ", valid, 0x000016003301FA00)
    for t in sorted(rows):
        out += u32(counts[t])
    for t in sorted(rows):
        for row in rows[t]:
            out += b"".join(cell(col, v) for col, v in zip(SCHEMA[t], row))
    return align(out, 4)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out")
    ap.add_argument("case")
    args = ap.parse_args()
    case = args.case
    cases = ("base", "pe32plus", "alltables", "wide", "bigcoded", "unknown", "uncompressed", "mixed", "r2r", "strongname")
    if case not in cases:
        ap.error(f"no case {case}: {', '.join(cases)}")
    wide64 = case == "pe32plus"
    image_base = 0x140000000 if wide64 else 0x400000

    strings, blobs = Heap(False), Heap(True)
    user_strings = b"\0"
    hello_at = len(user_strings)
    hello = "Hello".encode("utf-16-le")
    user_strings += compressed(len(hello) + 1) + hello + b"\0"
    guids = bytes(range(0x10, 0x20))

    # Method bodies, laid out from the start of the bodies area.
    main_code = bytes([0x72]) + u32(0x70000000 | hello_at) + bytes([0x28]) + u32(0x0A000001) + bytes([0x2A])
    ctor = bytes([0x02, 0x28]) + u32(0x0A000002) + bytes([0x2A])
    count_code = bytes([0x02, 0x0A, 0x00, 0xDE, 0x01, 0xDC, 0x06, 0x2A])
    bodies, body_at = b"", []
    body_at.append(len(bodies))
    bodies += u8((len(main_code) << 2) | 2) + main_code
    body_at.append(len(bodies))
    bodies += u8((len(ctor) << 2) | 2) + ctor
    bodies = align(bodies, 4)
    body_at.append(len(bodies))
    bodies += u16(0x301B) + u16(2) + u32(len(count_code)) + u32(0x11000001) + count_code
    bodies = align(bodies, 4)
    bodies += bytes([0x01, 16]) + u16(0) + u16(2) + u16(2) + u8(3) + u16(5) + u8(1) + u32(0)
    field_data_at = len(bodies)  # FieldRVA's data: an int32 after the bodies
    bodies += u32(0x12345678)

    # The .text layout: IAT, CLI header, method bodies, metadata, then the rest.
    iat_size = 16 if wide64 else 8
    iat_rva = TEXT_RVA
    cli_rva = iat_rva + iat_size
    bodies_rva = cli_rva + 72
    metadata_rva = (bodies_rva + len(bodies) + 3) & ~3
    method_rvas = [bodies_rva + a for a in body_at]

    public_key = bytes([0x00, 0x24, 0x00, 0x00, 0x04, 0x80, 0x00, 0x00, 0x94, 0x00, 0x00, 0x00]) + b"RSA1" + bytes(range(144))[:144]
    rows = {
        0x00: [(0, "demo.exe", 1, 0, 0)],
        0x01: [(coded("ResolutionScope", 0x23, 1), n, ns)
               for n, ns in (("Object", "System"), ("Console", "System"), ("ObsoleteAttribute", "System"))],
        0x02: [(0, "<Module>", "", 0, 1, 1),
               (0x00100001, "Program", "Demo", coded("TypeDefOrRef", 0x01, 1), 1, 1)],
        0x04: [(0x8056, "Answer", bytes([0x06, 0x08]))],
        0x06: [(method_rvas[0], 0, 0x0096, "Main", bytes([0x00, 0x01, 0x01, 0x1D, 0x0E]), 1),
               (method_rvas[1], 0, 0x1886, ".ctor", bytes([0x20, 0x00, 0x01]), 2),
               (method_rvas[2], 0, 0x0096, "Count", bytes([0x00, 0x01, 0x08, 0x08]), 2)],
        0x08: [(0, 1, "args"), (0, 1, "n")],
        0x0A: [(coded("MemberRefParent", 0x01, 2), "WriteLine", bytes([0x00, 0x01, 0x01, 0x0E])),
               (coded("MemberRefParent", 0x01, 1), ".ctor", bytes([0x20, 0x00, 0x01])),
               (coded("MemberRefParent", 0x01, 3), ".ctor", bytes([0x20, 0x01, 0x01, 0x0E]))],
        0x0B: [(0x08, 0, coded("HasConstant", 0x04, 1), u32(42))],
        0x0C: [(coded("HasCustomAttribute", 0x02, 2), coded("CustomAttributeType", 0x0A, 3), bytes([1, 0, 3]) + b"old" + bytes([0, 0]))],
        0x11: [(bytes([0x07, 0x01, 0x08]),)],
        0x20: [(0x8004, 1, 0, 0, 0, 0, b"", "demo", "")],
        0x23: [(4, 0, 0, 0, 0, bytes.fromhex("b77a5c561934e089"), "mscorlib", "", b"")],
    }
    resources = b""
    if case == "alltables":
        # A nested class, for NestedClass and GenericParam to name.
        rows[0x02].append((0x00100002, "Inner", "", coded("TypeDefOrRef", 0x01, 1), 2, 4))
        rows.update({
            0x09: [(2, coded("TypeDefOrRef", 0x01, 1))],
            0x0D: [(coded("HasFieldMarshal", 0x04, 1), bytes([0x14]))],
            0x0E: [(2, coded("HasDeclSecurity", 0x02, 2),
                    b"." + compressed(1) + compressed(len(b"System.Security.Permissions.SecurityPermissionAttribute, mscorlib"))
                    + b"System.Security.Permissions.SecurityPermissionAttribute, mscorlib" + compressed(1) + compressed(0))],
            0x0F: [(8, 16, 2)],
            0x10: [(0, 1)],
            0x12: [(2, 1)],
            0x14: [(0, "Changed", coded("TypeDefOrRef", 0x01, 1))],
            0x15: [(2, 1)],
            0x17: [(0, "Value", bytes([0x28, 0x00, 0x08]))],
            0x18: [(0x0002, 3, coded("HasSemantics", 0x17, 1))],
            0x19: [(2, coded("MethodDefOrRef", 0x06, 3), coded("MethodDefOrRef", 0x0A, 1))],
            0x1A: [("kernel32.dll",)],
            0x1B: [(bytes([0x1D, 0x08]),)],
            0x1C: [(0x0100, coded("MemberForwarded", 0x06, 3), "GetTickCount", 1)],
            0x1D: [(bodies_rva + field_data_at, 1)],
            0x21: [(0x14C,)],
            0x22: [(2, 6, 1)],
            0x24: [(0x14C, 1)],
            0x25: [(2, 6, 1, 1)],
            0x26: [(0, "other.netmodule", bytes(range(20)))],
            0x27: [(0x00200000, 0, "Forwarded", "Demo", coded("Implementation", 0x23, 1))],
            0x28: [(0, 1, "demo.resources", 0)],
            0x29: [(3, 2)],
            0x2A: [(0, 0, coded("TypeOrMethodDef", 0x02, 3), "T")],
            0x2B: [(coded("MethodDefOrRef", 0x06, 3), bytes([0x0A, 0x01, 0x08]))],
            0x2C: [(1, coded("TypeDefOrRef", 0x01, 1))],
        })
        resources = u32(12) + b"demo payload"
    if case == "unknown":
        rows.update({0x03: [(1,)], 0x05: [(1,)], 0x07: [(1,)], 0x13: [(1,)], 0x16: [(1,)], 0x1E: [(0x06000001, 0)], 0x1F: [(0x06000001,)]})
    if case == "bigcoded":
        rows[0x01] += [(coded("ResolutionScope", 0x23, 1), "Object", "System")] * (16384 - len(rows[0x01]))
        rows[0x08] += [(0, 1, "p")] * (65536 - len(rows[0x08]))
    if case == "strongname":
        rows[0x20] = [(0x8004, 1, 0, 0, 0, 0x0001, public_key, "demo", "")]
    heap_sizes = 7 if case == "wide" else 0
    tables = tables_stream(rows, heap_sizes, strings, blobs)
    streams = [("#-" if case == "uncompressed" else "#~", tables), ("#Strings", align(strings.data, 4)), ("#US", align(user_strings, 4)),
               ("#GUID", guids), ("#Blob", align(blobs.data, 4))]
    version = align(b"v4.0.30319\0", 4)
    header = u32(0x424A5342) + u16(1) + u16(1) + u32(0) + u32(len(version)) + version + u16(0) + u16(len(streams))
    headers_size = len(header) + sum(8 + len(align(n.encode() + b"\0", 4)) for n, _ in streams)
    root, offset = header, headers_size
    for name, data in streams:
        root += u32(offset) + u32(len(data)) + align(name.encode() + b"\0", 4)
        offset += len(data)
    root += b"".join(d for _, d in streams)

    # After the metadata: resources, the strong-name signature, the ReadyToRun header, imports
    # and the entry stub.
    after = metadata_rva + len(root)
    resources_rva = after
    after = (after + len(resources) + 3) & ~3
    signature_rva, signature = (after, bytes(range(128))) if case == "strongname" else (0, b"")
    after += len(signature)
    r2r = b""
    if case == "r2r":
        # READYTORUN_HEADER: "RTR", version 9.2, no flags, one section (the compiler identifier).
        ident = b"Crossgen2 8.0\0\0\0"
        r2r = u32(0x00525452) + u16(9) + u16(2) + u32(0) + u32(1)
        r2r += u32(100) + u32(after + len(r2r) + 12) + u32(len(ident)) + ident
    r2r_rva = after if r2r else 0
    after = (after + len(r2r) + 3) & ~3
    imports_rva = after
    thunk = 8 if wide64 else 4
    ilt_rva = imports_rva + 40
    hint_rva = ilt_rva + 2 * thunk
    dll_rva = hint_rva + 2 + len(b"_CorExeMain\0")
    stub_rva = (dll_rva + len(b"mscoree.dll\0") + 3) & ~3
    word = (lambda v: struct.pack("<Q", v)) if wide64 else u32
    imports = u32(ilt_rva) + u32(0) + u32(0) + u32(dll_rva) + u32(iat_rva) + bytes(20)
    imports += word(hint_rva) + word(0) + u16(0) + b"_CorExeMain\0" + b"mscoree.dll\0"
    # jmp [_CorExeMain]: absolute on i386, RIP-relative on AMD64.
    stub = bytes([0xFF, 0x25]) + (struct.pack("<i", iat_rva - (stub_rva + 6)) if wide64 else u32(image_base + iat_rva))

    flags = {"mixed": 0x00000012, "strongname": 0x00000009}.get(case, 0x00000001)
    entry = stub_rva if case == "mixed" else 0x06000001
    directories = [(metadata_rva, len(root)), (resources_rva if resources else 0, len(resources)), (signature_rva, len(signature)),
                   (0, 0), (0, 0), (0, 0), (r2r_rva, len(r2r))]
    cli = u32(72) + u16(2) + u16(5) + u32(directories[0][0]) + u32(directories[0][1]) + u32(flags) + u32(entry)
    cli += b"".join(u32(a) + u32(b) for a, b in directories[1:])
    assert len(cli) == 72
    text = word(hint_rva) + word(0) + cli + bodies
    text += bytes(metadata_rva - TEXT_RVA - len(text)) + root
    text += bytes(resources_rva - TEXT_RVA - len(text)) + resources
    if signature:
        text += bytes(signature_rva - TEXT_RVA - len(text)) + signature
    if r2r:
        text += bytes(r2r_rva - TEXT_RVA - len(text)) + r2r
    text += bytes(imports_rva - TEXT_RVA - len(text)) + imports
    text += bytes(stub_rva - TEXT_RVA - len(text)) + stub
    raw = align(text, FILE_ALIGN)
    size_of_image = TEXT_RVA + ((len(text) + 0xFFF) & ~0xFFF)

    dos = b"MZ" + bytes(0x3A) + u32(0x80)
    dos += bytes(0x80 - len(dos))
    optional_size = 0xF0 if wide64 else 0xE0
    characteristics = 0x0022 if wide64 else 0x0102
    file_header = u16(0x8664 if wide64 else 0x14C) + u16(1) + u32(0) + u32(0) + u32(0) + u16(optional_size) + u16(characteristics)
    dirs = [(0, 0)] * 16
    dirs[1] = (imports_rva, 40)
    dirs[12] = (iat_rva, iat_size)
    dirs[14] = (cli_rva, 72)
    if wide64:
        optional = u16(0x20B) + u8(8) + u8(0) + u32(len(raw)) + u32(0) + u32(0) + u32(stub_rva) + u32(TEXT_RVA)
        optional += struct.pack("<Q", image_base) + u32(0x2000) + u32(FILE_ALIGN) + u16(6) + u16(0) + u16(0) + u16(0) + u16(6) + u16(0) + u32(0)
        optional += u32(size_of_image) + u32(FILE_ALIGN) + u32(0) + u16(3) + u16(0x8160)
        optional += struct.pack("<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000) + u32(0) + u32(16)
    else:
        optional = u16(0x10B) + u8(8) + u8(0) + u32(len(raw)) + u32(0) + u32(0) + u32(stub_rva) + u32(TEXT_RVA) + u32(0)
        optional += u32(image_base) + u32(0x2000) + u32(FILE_ALIGN) + u16(4) + u16(0) + u16(0) + u16(0) + u16(4) + u16(0) + u32(0)
        optional += u32(size_of_image) + u32(FILE_ALIGN) + u32(0) + u16(3) + u16(0x8500)
        optional += u32(0x100000) + u32(0x1000) + u32(0x100000) + u32(0x1000) + u32(0) + u32(16)
    optional += b"".join(u32(a) + u32(b) for a, b in dirs)
    section = b".text\0\0\0" + u32(len(text)) + u32(TEXT_RVA) + u32(len(raw)) + u32(FILE_ALIGN) + u32(0) + u32(0) + u16(0) + u16(0) + u32(0x60000020)
    headers = align(dos + b"PE\0\0" + file_header + optional + section, FILE_ALIGN)
    assert len(headers) == FILE_ALIGN
    with open(args.out, "wb") as f:
        f.write(headers + raw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
