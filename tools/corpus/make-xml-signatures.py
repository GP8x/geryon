#!/usr/bin/env python3
"""The xml corpus family's generated samples: what Ghidra's exporter never writes, for the
TYPEINFO_CMT signatures CParser parses and ApplyFunctionSignatureCmd applies.

    make-xml-signatures.py OUT_DIR

Each sample is one program in Ghidra's XML Input Format: a code block (its .bytes beside it), a
DATATYPES section of types the signatures look up (one of each kind, the same name in several
categories, in two cases, with .conflict, a typedef of void, function definitions by name), and one
FUNCTION per case of data/xml-signatures.json, in order, with that case's setup. The same cases go
to an x86 Windows program and an x86-64 gcc one, whose calling conventions and data organizations
differ.
"""

import json
import pathlib
import sys
from xml.sax.saxutils import escape, quoteattr

HERE = pathlib.Path(__file__).resolve().parent
CASES = HERE / "data" / "xml-signatures.json"

TARGETS = [
    {"name": "signatures__x86-32-windows", "language": "x86:LE:32:default:windows", "processor": "x86", "base": 0x400000, "pointer": 4},
    {"name": "signatures__x86-64-gcc", "language": "x86:LE:64:default:gcc", "processor": "x86", "base": 0x100000, "pointer": 8},
]

SLOT = 0x10  # bytes per function


def member(offset: int, dtype: str, name: str, size: int, ns: str = "/") -> str:
    return f'<MEMBER OFFSET="{offset:#x}" DATATYPE={quoteattr(dtype)} DATATYPE_NAMESPACE={quoteattr(ns)} NAME={quoteattr(name)} SIZE="{size:#x}" />'


def structure(name: str, ns: str, size: int, members=(), union=False) -> str:
    tag = "UNION" if union else "STRUCTURE"
    inner = "".join("\n            " + m for m in members)
    if not inner:
        return f'<{tag} NAME={quoteattr(name)} NAMESPACE={quoteattr(ns)} SIZE="{size:#x}" />'
    return f'<{tag} NAME={quoteattr(name)} NAMESPACE={quoteattr(ns)} SIZE="{size:#x}">{inner}\n        </{tag}>'


def typedef(name: str, ns: str, dtype: str, dns: str = "/") -> str:
    return f'<TYPE_DEF NAME={quoteattr(name)} NAMESPACE={quoteattr(ns)} DATATYPE={quoteattr(dtype)} DATATYPE_NAMESPACE={quoteattr(dns)} />'


def function_def(name: str, ns: str, ret: tuple[str, int] | None, params=()) -> str:
    """A function definition with no comment and the unknown convention; params are (type, size, name)."""
    lines = []
    if ret is not None:
        lines.append(f'<RETURN_TYPE DATATYPE={quoteattr(ret[0])} DATATYPE_NAMESPACE="/" SIZE="{ret[1]:#x}" />')
    for i, (dtype, size, pname) in enumerate(params):
        named = f" NAME={quoteattr(pname)}" if pname else ""
        lines.append(f'<PARAMETER ORDINAL="{i:#x}" DATATYPE={quoteattr(dtype)} DATATYPE_NAMESPACE="/"{named} SIZE="{size:#x}" />')
    inner = "".join("\n            " + line for line in lines)
    return f'<FUNCTION_DEF NAME={quoteattr(name)} NAMESPACE={quoteattr(ns)}>{inner}\n        </FUNCTION_DEF>'


def enum(name: str, ns: str, size: int, values) -> str:
    inner = "".join(f'\n            <ENUM_ENTRY NAME={quoteattr(n)} VALUE="{v:#x}" COMMENT="" />' for n, v in values)
    return f'<ENUM NAME={quoteattr(name)} NAMESPACE={quoteattr(ns)} SIZE="{size:#x}">{inner}\n        </ENUM>'


def fixtures() -> list[str]:
    """The types the cases look up."""
    return [
        structure("Foo", "/", 8, [member(0, "int", "a", 4), member(4, "int", "b", 4)]),
        structure("foo", "/", 4, [member(0, "int", "x", 4)]),
        typedef("Bar", "/", "uint"),
        typedef("Bar", "/a", "int"),
        typedef("Baz", "/b", "short"),
        typedef("Baz", "/c", "char"),
        typedef("Qux.conflict", "/", "int"),
        typedef("VOID", "/", "void"),
        typedef("PVOID", "/", "VOID *"),
        function_def("fnptr", "/", ("int", 4), [("int", 4, "x")]),
        typedef("fn_t", "/", "fnptr"),
        typedef("pfn_t", "/", "fnptr *"),
        typedef("fn2_t", "/", "fn_t"),
        enum("E", "/", 4, [("E_A", 0), ("E_B", 1)]),
        structure("U", "/", 4, [member(0, "int", "i", 4), member(0, "char", "c", 1)], union=True),
        structure("Empty", "/", 0),
        typedef("size_t", "/", "uint"),
        typedef("ttt", "/", "int"),
        function_def("tttt", "/functions", ("int", 4), [("int", 4, "")]),
        structure("S2", "/cat", 4, [member(0, "int", "v", 4)]),
        structure("Dup", "/x", 4, [member(0, "int", "m", 4)]),
        enum("Dup", "/y", 4, [("D_A", 0)]),
        function_def("cb", "/other", ("int", 4), [("int", 4, "")]),
        function_def("word", "/fdx", ("int", 4), [("int", 4, "")]),
        function_def("cbq.conflict", "/q", ("int", 4), [("int", 4, "")]),
        typedef("kk", "/", "int"),
        typedef("kkP", "/", "kk *"),
        function_def("kk.conflict", "/q", ("int", 4), [("int", 4, "")]),
        typedef("Wz", "/", "int"),
        typedef("WzP", "/", "Wz *"),
        structure("Wz.conflict", "/w", 4, [member(0, "int", "q", 4)]),
        typedef("Vz", "/", "int"),
        structure("Vz.conflict", "/w", 4, [member(0, "int", "q", 4)]),
        function_def("Mix", "/a", ("void", 0)),
        typedef("Mix", "/b", "int"),
        typedef("Mix2", "/a", "int"),
        function_def("Mix2", "/b", ("void", 0)),
        typedef("sdword", "/win", "short"),
        typedef("Pth", "/a/b", "char"),
        typedef("Pth", "/a-b", "short"),
        typedef("arr16", "/", "char[16]"),
        structure("Big12", "/", 12, [member(0, "int", "a", 4), member(4, "int", "b", 4), member(8, "int", "c", 4)]),
        structure("B500", "/", 500, [member(0, "char[500]", "d", 500)]),
    ]


def signature_name(text: str) -> str | None:
    """CParserUtils.splitFunctionSignature's name."""
    i = text.rfind(")")
    if i < 0:
        return None
    closure = 1
    i -= 1
    while i > 0:
        c = text[i]
        if c == ")":
            closure += 1
        elif c == "(":
            closure -= 1
        elif c != " " and closure <= 0:
            break
        i -= 1
    if closure != 0:
        return None
    head = text[:i + 1]
    space = head.rfind(" ")
    return head[space + 1:] if space > 0 else None


def address(value: int, digits: int) -> str:
    return f"{value:0{digits}x}"


def program(target: dict, cases: list[dict]) -> tuple[str, bytes]:
    digits = 8 if target["pointer"] == 4 else 16
    text_start = target["base"] + 0x1000
    extras = [c for c in cases if c["setup"] == "taken" and signature_name(c["text"])]
    slots = len(cases) + len(extras)
    length = (slots * SLOT + 0xfff) & ~0xfff
    at = lambda n: address(text_start + n * SLOT, digits)  # noqa: E731
    symbols, functions = [], []
    # The functions already named what a "taken" case's signature names, first.
    for n, c in enumerate(extras, start=len(cases)):
        name = signature_name(c["text"])
        functions.append(f'<FUNCTION ENTRY_POINT="{at(n)}" NAME={quoteattr(name)} LIBRARY_FUNCTION="n">\n'
                         f'            <ADDRESS_RANGE START="{at(n)}" END="{address(text_start + n * SLOT + SLOT - 1, digits)}" />\n'
                         f'        </FUNCTION>')
    for n, c in enumerate(cases):
        entry = at(n)
        name = f"user_named_{n}" if c["setup"] == "user" else f"FUN_{entry}"
        if c["setup"] == "label" and signature_name(c["text"]):
            symbols.append(f'<SYMBOL ADDRESS="{entry}" NAME={quoteattr(signature_name(c["text"]))} NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y" />')
        body = [f'<ADDRESS_RANGE START="{entry}" END="{address(text_start + n * SLOT + SLOT - 1, digits)}" />',
                f"<TYPEINFO_CMT>{escape(c['text']).replace(chr(13), '&#13;')}</TYPEINFO_CMT>"]
        if c["setup"] == "purged":
            body.append(f'<STACK_FRAME LOCAL_VAR_SIZE="0x0" PARAM_OFFSET="{target["pointer"]:#x}" RETURN_ADDR_SIZE="0x0" BYTES_PURGED="8" />')
        elif c["setup"] == "stackvars":
            body.append(f'<STACK_FRAME LOCAL_VAR_SIZE="0x8" PARAM_OFFSET="{target["pointer"]:#x}" RETURN_ADDR_SIZE="0x0">')
            for v in c.get("stack", []):
                body.append(f'    <STACK_VAR STACK_PTR_OFFSET={quoteattr(v["offset"])} NAME={quoteattr(v["name"])} DATATYPE={quoteattr(v["type"])} '
                            f'DATATYPE_NAMESPACE="/" SIZE="{int(v["size"], 0):#x}" />')
            body.append("</STACK_FRAME>")
        inner = "".join("\n            " + b for b in body)
        functions.append(f'<FUNCTION ENTRY_POINT="{entry}" NAME={quoteattr(name)} LIBRARY_FUNCTION="n">{inner}\n        </FUNCTION>')
    bytes_name = target["name"] + ".bytes"
    out = ['<?xml version="1.0" standalone="yes"?>', '<?program_dtd version="1"?>',
           f'<PROGRAM NAME={quoteattr(target["name"])} EXE_PATH="/corpus/xml/generated/{target["name"]}" EXE_FORMAT="Raw Binary" '
           f'IMAGE_BASE="{address(target["base"], digits)}">',
           '    <INFO_SOURCE USER="geryon" TOOL="Ghidra 12.2" TIMESTAMP="Thu Jan 01 00:00:00 GMT 2026" />',
           f'    <PROCESSOR NAME={quoteattr(target["processor"])} LANGUAGE_PROVIDER={quoteattr(target["language"])} ENDIAN="little" />',
           "    <DATATYPES>", *("        " + f for f in fixtures()), "    </DATATYPES>",
           "    <MEMORY_MAP>",
           f'        <MEMORY_SECTION NAME=".text" START_ADDR="{address(text_start, digits)}" LENGTH="{length:#x}" PERMISSIONS="rx" COMMENT="">',
           f'            <MEMORY_CONTENTS FILE_NAME={quoteattr(bytes_name)} FILE_OFFSET="0x0" />',
           "        </MEMORY_SECTION>", "    </MEMORY_MAP>"]
    if symbols:
        out += ["    <SYMBOL_TABLE>", *("        " + s for s in symbols), "    </SYMBOL_TABLE>"]
    out += ["    <FUNCTIONS>", *("        " + f for f in functions), "    </FUNCTIONS>", "</PROGRAM>", ""]
    return "\n".join(out), b"\xc3" * length


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    cases = json.loads(CASES.read_text())["cases"]
    for target in TARGETS:
        xml, data = program(target, cases)
        (out / (target["name"] + ".xml")).write_text(xml, encoding="utf-8")
        (out / (target["name"] + ".bytes")).write_bytes(data)
    print(f"{len(TARGETS)} programs of {len(cases)} signatures in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
