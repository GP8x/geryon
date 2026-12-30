#!/usr/bin/env python3
"""Checks Geryon's program edits against Ghidra's.

Usage:
  edit-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
                [--edits N] [--seed N] [--keep] [--program PATH] [--replay FILE] [--upto N]

Takes corpus programs, makes a random list of edits for each, and applies it to one copy with
`geryon-cli edit` and to another with Ghidra's own API (OracleEdit.java). Ghidra then dumps both
copies (OracleDump.java), and the dumps must be equal, apart from the dates of comment history.
The native list has undo and redo in it; Ghidra gets what they leave. The corpus itself is never
touched: the copies live under <corpus>/work.

With --language, Set Language to another language comes half way (last, with --language-last), the
native side's by `geryon-cli project set-language`. With --upgrade, each program's stored
language minor version is first lowered on both copies (OracleLowerVersion.java, by Ghidra): Ghidra
upgrades it as OracleEdit opens it, Geryon natively as its first edit (set-language to its own
language, as the window does when a program needs the upgrade).

To find where a run went wrong, --replay takes a saved list and --upto stops it at an edit's number,
one program at a time with --program. GERYON_TRACE_HIGH=1 has both sides print the decompiler's C
and symbols before each edit that picks from them, and GERYON_WATCH_TYPE=/path has Ghidra's side
stop at the edit that brings a data type in.

Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import fnmatch
import gzip
import json
import pathlib
import random
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import REPO, corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

SCRIPTS = REPO / "tools" / "oracle" / "java"
COMMENTS = ("EOL", "PRE", "POST", "PLATE", "REPEATABLE")
BOOKMARKS = ("Note", "Info", "Warning", "Custom")
WORDS = "alpha beta gamma delta epsilon zeta eta theta iota kappa".split()


def run(cmd: list[str], what: str) -> str:
    done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f"{what} failed:\n{done.stdout[-3000:]}")
    return done.stdout


def records(cli: pathlib.Path, project: pathlib.Path, program: str) -> list[dict]:
    out = run([str(cli), "dump", str(project), program, "--kind", "program", "--kind", "insn", "--kind", "data", "--kind", "block", "--kind", "symbol", "--kind", "function", "--kind", "ref", "--kind", "type", "--kind", "fragment"], "dump")
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


def long_comment(rng: random.Random) -> str:
    lines = [" ".join(rng.choices(WORDS, k=rng.randrange(1, 8))) for _ in range(rng.randrange(1, 30))]
    return "\n".join(lines)


def edit_list(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    # Only where code is: other spaces can have words wider than a byte, which addresses count.
    code_space = collections.Counter(str(r["a"]).split(":")[0] for r in dump if r.get("t") == "insn").most_common(1)
    space = code_space[0][0] + ":" if code_space else ""
    blocks = [r for r in dump if r.get("t") == "block" and r.get("init") and not r.get("overlay") and str(r["start"]).startswith(space)]
    if not blocks:
        raise SystemExit("no memory blocks")
    addresses: list[str] = []
    for b in blocks:
        start = int(str(b["start"]).split(":")[-1], 16)
        length = int(b["size"])
        prefix = str(b["start"]).rsplit(":", 1)[0] + ":" if ":" in str(b["start"]) else ""
        for _ in range(40):
            addresses.append(f"{prefix}{start + rng.randrange(max(length, 1)):x}")
    labels: list[tuple[str, str]] = []
    functions: list[tuple[str, str]] = []
    reserved: set[str] = set()
    for r in dump:
        if r.get("t") == "symbol" and r.get("kind") in ("Label", "Function") and not r.get("external") and str(r["a"]).startswith(space):
            # A default thunk goes by what it thunks, and renaming that would change it here.
            if r["source"] == "DEFAULT" and not r["name"].startswith("FUN_"):
                reserved.add(r["a"])
                continue
            (functions if r["kind"] == "Function" else labels).append((r["a"], r["name"]))
    addresses += [a for a, _ in labels] * 2  # some more labels where labels are
    namespaces: list[str] = [""]
    comments: dict[tuple[str, str], str] = {}
    bookmarks: list[tuple[str, str, str]] = []
    made = 0
    ops: list[dict] = []
    for _ in range(count):
        roll = rng.random()
        if roll < 0.28:
            address = rng.choice(addresses)
            if address in reserved or any(a == address for a, _ in functions):
                continue  # a function named by default would take the label's name
            made += 1
            name = f"label_{made}" + ("?" if rng.random() < 0.2 else "")  # a guess
            op = {"op": "create_label", "address": address, "name": name}
            if len(namespaces) > 1 and rng.random() < 0.3:
                op["namespace"] = rng.choice(namespaces)
            ops.append(op)
            labels.append((address, name))
        elif roll < 0.40 and labels:
            i = rng.randrange(len(labels))
            made += 1
            address, name = labels[i]
            new_name = f"renamed_{made}" + ("?" if rng.random() < 0.2 else "")
            ops.append({"op": "rename", "address": address, "name": name, "new_name": new_name})
            labels[i] = (address, new_name)
        elif roll < 0.46 and functions:
            i = rng.randrange(len(functions))
            made += 1
            address, name = functions[i]
            new_name = f"function_{made}" + ("?" if rng.random() < 0.2 else "")
            ops.append({"op": "rename", "address": address, "name": name, "new_name": new_name})
            functions[i] = (address, new_name)
        elif roll < 0.54 and labels:
            address, name = labels.pop(rng.randrange(len(labels)))
            ops.append({"op": "delete", "address": address, "name": name})
        elif roll < 0.58 and labels:
            address, name = rng.choice(labels)
            ops.append({"op": "set_primary", "address": address, "name": name})
        elif roll < 0.62:
            made += 1
            parent = rng.choice(namespaces)
            ops.append({"op": "create_namespace", "name": f"space_{made}", "parent": parent})
            namespaces.append(f"{parent}::space_{made}" if parent else f"space_{made}")
        elif roll < 0.66 and labels and len(namespaces) > 1:
            address, name = rng.choice(labels)
            ops.append({"op": "move", "address": address, "name": name, "namespace": rng.choice(namespaces)})
        elif roll < 0.84:
            address = rng.choice(addresses) if rng.random() < 0.7 or not comments else rng.choice(sorted(comments))[0]
            kind = rng.choice(COMMENTS)
            old = comments.get((address, kind))
            if old is not None and rng.random() < 0.3:
                ops.append({"op": "comment", "address": address, "kind": kind, "text": None})
                del comments[(address, kind)]
            else:
                # Long ones keep most of their lines, for the history's line differences.
                if old is not None and len(old) > 100 and rng.random() < 0.8:
                    lines = old.split("\n")
                    lines[rng.randrange(len(lines))] = " ".join(rng.choices(WORDS, k=3))
                    if rng.random() < 0.5:
                        lines.insert(rng.randrange(len(lines) + 1), "another line")
                    text = "\n".join(lines)
                else:
                    text = long_comment(rng) if rng.random() < 0.5 else " ".join(rng.choices(WORDS, k=4))
                ops.append({"op": "comment", "address": address, "kind": kind, "text": text})
                comments[(address, kind)] = text
        elif roll < 0.95:
            address = rng.choice(addresses)
            entry = (address, rng.choice(BOOKMARKS), rng.choice(("", "first", "second")))
            ops.append({"op": "bookmark", "address": address, "type": entry[1], "category": entry[2], "comment": " ".join(rng.choices(WORDS, k=3))})
            if entry not in bookmarks:
                bookmarks.append(entry)
        elif bookmarks:
            address, kind, category = bookmarks.pop(rng.randrange(len(bookmarks)))
            ops.append({"op": "remove_bookmark", "address": address, "type": kind, "category": category})
    ops += reference_edits(rng, dump, addresses, count // 4)
    ops += high_edits(rng, dump, count // 16)
    ops += equate_edits(rng, addresses, count // 10)
    ops += code_edits(rng, dump, addresses, count // 8)
    ops += memory_edits(rng, dump, addresses, count // 8)
    ops += tree_edits(rng, dump, addresses, count // 8)
    ops += source_edits(rng, dump, addresses, count // 16)
    ops += archive_edits(rng, count // 16)
    ops += function_type_edits(rng, count // 48)
    ops += override_edits(rng, dump, count // 16)
    ops += annotation_edits(rng, dump, addresses, count // 8)
    ops += translation_edits(rng, dump, count // 16)
    # By the names the edits above leave: labels and functions renamed, namespaces made.
    ops += comment_link_edits(rng, dump, count // 16, [n for _, n in labels + functions] + [n for n in namespaces if n])
    ops += structure_data_edits(rng, dump, count // 16)
    ops += create_structure_edits(rng, dump, count // 16)
    ops += value_edits(rng, dump, count // 12)
    ops += table_edits(rng, dump, count // 24)
    ops += string_edits(rng, dump, count // 16)
    ops += markup_edits(rng, dump, addresses, count // 16)
    ops += call_edits(rng, dump, count // 16)
    ops += function_edits(rng, dump, addresses, count // 2)
    ops += high_edits(rng, dump, count // 16)
    ops += namespace_edits(rng, dump, addresses, count // 16)
    ops += operand_label_edits(rng, dump, count // 24)
    ops += expand_edits(rng, dump, addresses, count // 24)
    ops += enum_edits(rng, dump, count // 24)
    ops += flow_edits(rng, dump, addresses, count // 24)
    ops += facet_edits(rng, dump, count // 24)
    ops += merge_edits(rng, dump, count // 32)
    # Last, since every address moves with it; the program's own relocations follow.
    info = next((r for r in dump if r.get("t") == "program"), None)
    if info is not None and rng.random() < 0.5:
        base = int(str(info["image_base"]).split(":")[-1], 16)
        moved = f"{str(info['image_base']).rsplit(':', 1)[0]}:{base + 0x100000:x}"
        ops.append({"op": "image_base", "address": moved})
        ops.append({"op": "relocation_fixup", "old": info["image_base"], "new": moved})
    for n, op in enumerate(ops):
        op["n"] = n
    return ops


def flow_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """Disassemble Static, Clear Flow and Repair, Create Multiple Functions and Re-create Function
   ."""
    entries = [f["entry"] for f in dump if f.get("t") == "function" and not f.get("external") and f.get("body")]
    insns = [r["a"] for r in dump if r.get("t") == "insn"]
    ops: list[dict] = []
    for _ in range(count):
        roll = rng.random()
        if roll < 0.3:
            start = rng.choice(addresses)
            space, offset = start.rsplit(":", 1)
            ops.append({"op": "disassemble", "address": start, "end": f"{space}:{int(offset, 16) + rng.randrange(1, 0x40):x}", "follow": False, "sweep": True})
        elif roll < 0.5 and insns:
            op = {"op": "clear_flow", "address": rng.choice(insns), "data": rng.random() < 0.7, "labels": rng.random() < 0.3, "repair": rng.random() < 0.7}
            ops.append(op)
        elif roll < 0.75:
            start = rng.choice(addresses)
            space, offset = start.rsplit(":", 1)
            ops.append({"op": "function_create_multiple", "address": start, "end": f"{space}:{int(offset, 16) + rng.randrange(1, 0x80):x}"})
        elif entries:
            ops.append({"op": "function_create_at", "entry": rng.choice(entries), "recreate": True})
    return ops


def facet_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Force Union Field: union facets at a few addresses of a few functions, by address or
    by hash, so a later one finds an earlier one there, or one of its name."""
    functions = [f for f in dump if f.get("t") == "function" and not f.get("external") and f.get("body")]
    unions = [r["path"] for r in dump if r.get("t") == "type" and r.get("kind") == "union"]
    ops: list[dict] = []
    if not functions or count == 0:
        return ops
    if not unions or rng.random() < 0.3:
        # One of the C library's unions, as the oracle has no type_define.
        archive = next((a for a in sorted(ARCHIVES) if "generic_clib_64" in a), None)
        # Named ones: Ghidra's DataTypeParser doesn't find the anonymous /x.h/_union_N by its path.
        shipped = [p for p, k in ARCHIVES.get(archive, []) if k == "union" and "/_union_" not in p] if archive else []
        if shipped:
            path = rng.choice(shipped)
            ops.append({"op": "type_from_archive", "archive": archive, "type": path})
            unions.append(path)
    if not unions:
        return ops
    chosen = [rng.choice(functions) for _ in range(3)]
    spots = []
    for f in chosen:
        first, last = rng.choice(f["body"])
        space, low = first.rsplit(":", 1) if ":" in first else ("", first)
        high = int(last.rsplit(":", 1)[-1], 16)
        for _ in range(2):
            at = rng.randrange(int(low, 16), high + 1)
            spots.append((f["entry"], f"{space}:{at:x}" if space else f"{at:x}"))
    hashes = [rng.getrandbits(40) | (rng.randrange(4, 7) << 44) for _ in range(3)]
    for _ in range(count):
        entry, at = rng.choice(spots)
        ops.append({"op": "union_facet", "entry": entry, "type": rng.choice(unions) + (" *" if rng.random() < 0.3 else ""),
                    "field": rng.randrange(-1, 3), "address": at, "hash": rng.choice(hashes), "address_based": rng.random() < 0.6})
    return ops


def merge_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Merge Data Types: two of the program's enums, unions or structures of a kind, the
    second merged into the first; now and then two of different kinds, or one with itself."""
    by_kind: dict[str, list[str]] = {}
    for r in dump:
        if r.get("t") == "type" and r.get("kind") in ("struct", "union", "enum"):
            by_kind.setdefault(r["kind"], []).append(r["path"])
    kinds = sorted(k for k, paths in by_kind.items() if len(paths) >= 2)
    ops: list[dict] = []
    if not kinds:
        return ops
    for _ in range(count):
        kind = rng.choice(kinds)
        to, source = rng.sample(by_kind[kind], 2)
        roll = rng.random()
        if roll < 0.1:
            source = to
        elif roll < 0.2:
            source = rng.choice(by_kind[rng.choice(sorted(by_kind))])
        ops.append({"op": "type_merge", "type": to, "from": source})
    return ops


def enum_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Apply Enum: an enum of the program over a function's body, sub-operands sometimes."""
    enums = [r["path"] for r in dump if r.get("t") == "type" and r.get("kind") == "enum"]
    bodies = [f["body"] for f in dump if f.get("t") == "function" and not f.get("external") and f.get("body")]
    ops: list[dict] = []
    if not enums or not bodies:
        return ops
    for _ in range(count):
        first, last = rng.choice(rng.choice(bodies))
        op = {"op": "equate_apply_enum", "address": first, "end": last, "type": rng.choice(enums)}
        if rng.random() < 0.4:
            op["sub_operands"] = True
        ops.append(op)
    return ops


def expand_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """Expand Block Up and Down on blocks made for it far from the rest, and Rename Overlay Space
   ."""
    blocks = [r for r in dump if r.get("t") == "block" and not r.get("overlay") and str(r.get("start", "")).startswith("ram:")]
    if not blocks:
        return []
    top = max(int(str(b["end"]).split(":")[-1], 16) for b in blocks) + 0x800000
    grown: list[list] = []  # name, start, end
    ops: list[dict] = []
    for n in range(count):
        roll = rng.random()
        if roll < 0.35 or not grown:
            name = f"grow_{n}"
            op = {"op": "block_create", "name": name, "address": f"ram:{top:x}", "length": 0x100}
            if rng.random() < 0.6:
                op["fill"] = rng.randrange(256)
            ops.append(op)
            grown.append([name, top, top + 0xff])
            top += 0x4000
        elif roll < 0.8:
            block = rng.choice(grown)
            if rng.random() < 0.5:
                start = block[1] - rng.randrange(1, 0x400)
                ops.append({"op": "block_expand", "address": f"ram:{block[1]:x}", "start": f"ram:{start:x}"})
                block[1] = start
            else:
                end = block[2] + rng.randrange(1, 0x400)
                ops.append({"op": "block_expand", "address": f"ram:{block[1]:x}", "end": f"ram:{end:x}"})
                block[2] = end
        else:
            name = f"ovl_{n}"
            ops.append({"op": "block_create", "name": name, "address": rng.choice(addresses), "length": 0x40, "fill": 0, "overlay": True})
            ops.append({"op": "overlay_rename", "name": name, "new_name": f"{name}_r"})
    return ops


def operand_label_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Set Operand Label: a second label at a memory reference's target, shown by the
    reference in place of the primary; sometimes the primary again."""
    refs = [r for r in dump if r.get("t") == "ref" and r.get("kind") == "memory" and int(r.get("op", -1)) >= 0]
    if not refs:
        return []
    ops: list[dict] = []
    tied: list[dict] = []
    for made in range(count):
        if tied and rng.random() < 0.25:
            ref = tied.pop(rng.randrange(len(tied)))
            ops.append({"op": "ref_symbol", "from": ref["from"], "to": ref["to"], "op_index": ref["op"]})
            continue
        ref = rng.choice(refs)
        name = f"shown_{made}"
        ops.append({"op": "create_label", "address": ref["to"], "name": name})
        ops.append({"op": "ref_symbol", "from": ref["from"], "to": ref["to"], "op_index": ref["op"], "name": name})
        tied.append(ref)
    return ops


def namespace_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """The Symbol Tree's: namespaces and classes, Convert to Class with what's in them, Delete,
    Pin and Clear Pinned, Create Library, Set External Program and Edit External Location."""
    externals = [(r["a"], r["name"], r["path"].split("::")[0]) for r in dump
                 if r.get("t") == "symbol" and r.get("external") and r.get("kind") in ("Label", "Function")]
    libraries = sorted({r["name"] for r in dump if r.get("t") == "symbol" and r.get("kind") == "Library"})
    # The program's own that hold functions (a name with a :: of its own has no path to be found by).
    owners = sorted({r["path"].rsplit("::", 1)[0] for r in dump
                     if r.get("t") == "symbol" and r.get("kind") == "Function" and "::" in r["path"] and "<" not in r["path"]})
    spaces: list[str] = []  # namespaces made here, not classes yet
    labels: list[tuple[str, str]] = []
    made = 0
    ops: list[dict] = []
    for _ in range(count):
        roll = rng.random()
        made += 1
        if roll < 0.15:
            parent = rng.choice([""] + spaces)
            name = f"ns_{made}"
            op = {"op": "create_namespace", "name": name, "parent": parent}
            if rng.random() < 0.4:
                op["class"] = True
            else:
                spaces.append(f"{parent}::{name}" if parent else name)
            ops.append(op)
        elif roll < 0.32 and spaces:
            # Labels in a namespace, which then becomes a class (of the same path).
            path = rng.choice(spaces)
            for _ in range(rng.randrange(1, 4)):
                made += 1
                label = (rng.choice(addresses), f"member_{made}")
                ops.append({"op": "create_label", "address": label[0], "name": label[1], "namespace": path})
                labels.append(label)
            if rng.random() < 0.6:
                ops.append({"op": "namespace_convert_class", "path": path})
                spaces.remove(path)
        elif roll < 0.35 and (owners or spaces or externals):
            # Delete, of one with functions, labels, namespaces or external locations in it.
            path = rng.choice(owners + spaces + sorted({library for _, _, library in externals}))
            ops.append({"op": "namespace_delete", "path": path})
            owners = [p for p in owners if p != path and not p.startswith(path + "::")]
            spaces = [p for p in spaces if p != path and not p.startswith(path + "::")]
            externals = [e for e in externals if e[2] != path]
            libraries = [name for name in libraries if name != path]
        elif roll < 0.45 and labels:
            address, name = rng.choice(labels)
            ops.append({"op": "symbol_pin", "address": address, "name": name, "pinned": rng.random() < 0.7})
        elif roll < 0.50 and libraries:
            # Move Library Up and Down, and Delete External Program Name (refused while it holds locations).
            if rng.random() < 0.75:
                ops.append({"op": "library_order", "name": rng.choice(libraries), "ordinal": rng.randrange(0, len(libraries) + 2)})
            else:
                ops.append({"op": "library_remove", "name": libraries.pop(rng.randrange(len(libraries)))})
        elif roll < 0.58:
            if rng.random() < 0.5 or not libraries:
                libraries.append(f"lib_{made}")
                ops.append({"op": "external_library", "name": libraries[-1]})
            else:
                ops.append({"op": "external_library", "name": rng.choice(libraries), "path": f"/libs/lib_{made}.so"})
        elif externals:
            address, name, _ = rng.choice(externals)
            library = rng.choice(libraries) if libraries and rng.random() < 0.7 else f"newlib_{made}"
            op = {"op": "external_location_edit", "address": address, "library": library}
            which = rng.random()
            if which < 0.4:
                op["label"] = f"ext_{made}"
            elif which < 0.55:
                op["label"] = f"outer_{made}::ext_{made}"
            elif which < 0.7:
                op["label"] = name
            elif which < 0.8:
                op["label"] = ""
            if rng.random() < 0.5:
                op["location"] = rng.choice(addresses)
            if rng.random() < 0.2:
                op["path"] = f"/libs/x_{made}.so"
            ops.append(op)
            if library not in libraries:
                libraries.append(library)
    return ops


TYPES = ("int", "uint", "char *", "undefined4", "byte", "short", "void *", "int[4]", "float", "double", "longlong", "uint *", "char **", "bool", "undefined8")
REF_TYPES = ("DATA", "READ", "WRITE", "READ_WRITE", "UNCONDITIONAL_CALL", "CONDITIONAL_JUMP", "DATA_IND", "PARAM")


def reference_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """References, added to code that has them and to memory that doesn't."""
    existing = [(r["from"], r["to"], r.get("op", -1)) for r in dump if r.get("t") == "ref" and ":" not in str(r["to"]).replace("ram:", "")]
    made: list[tuple[str, str, int]] = []
    ops: list[dict] = []
    for _ in range(count):
        roll = rng.random()
        if roll < 0.55:
            ref = (rng.choice(addresses), rng.choice(addresses), rng.choice((-1, 0, 1)))
            ops.append({"op": "ref_memory", "from": ref[0], "to": ref[1], "op_index": ref[2], "type": rng.choice(REF_TYPES)})
            made.append(ref)
        elif roll < 0.70 and (made or existing):
            pool = made if made and rng.random() < 0.7 else existing or made
            ref = rng.choice(pool)
            ops.append({"op": "ref_remove", "from": ref[0], "to": ref[1], "op_index": ref[2]})
            if ref in made:
                made.remove(ref)
        elif roll < 0.85 and (made or existing):
            ref = rng.choice(made or existing)
            ops.append({"op": "ref_primary", "from": ref[0], "to": ref[1], "op_index": ref[2], "primary": rng.random() < 0.8})
        elif made or existing:
            ops.append({"op": "ref_clear_from", "from": rng.choice(made or existing)[0]})
    return ops


def equate_edits(rng: random.Random, addresses: list[str], count: int) -> list[dict]:
    """Equates on any address and operand: the tables care for nothing else."""
    ops: list[dict] = []
    names: list[str] = []
    placed: list[tuple[str, int]] = []
    for made in range(count):
        roll = rng.random()
        if roll < 0.55 or not names:
            name = f"EQUATE_{made % 7}"
            at = rng.choice(addresses)
            index = rng.randrange(3)
            ops.append({"op": "equate_set", "address": at, "op_index": index, "value": made % 7, "name": name})
            names.append(name)
            placed.append((at, index))
        elif roll < 0.7 and placed:
            at, index = rng.choice(placed)
            ops.append({"op": "equate_clear", "address": at, "op_index": index})
        elif roll < 0.85:
            old = rng.choice(names)
            ops.append({"op": "equate_rename", "name": old, "new_name": old + "_r"})
            names = [n + "_r" if n == old else n for n in names]
        else:
            ops.append({"op": "equate_remove", "name": rng.choice(names)})
    return ops


def code_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """Code cleared and made again, and data where there's room."""
    functions = [f for f in dump if f.get("t") == "function" and not f.get("external") and f.get("body")]
    ops: list[dict] = []
    if not functions:
        return ops
    undone: list[tuple[str, str, str]] = []
    for made in range(count):
        roll = rng.random()
        if roll < 0.35:
            f = rng.choice(functions)
            first, last = f["body"][0]
            undone.append((first, last, f["entry"]))
            ops.append({"op": "clear", "address": first, "end": last})
        elif roll < 0.8 and undone:
            first, last, entry = undone.pop(rng.randrange(len(undone)))
            ops.append({"op": "disassemble", "address": entry})
        else:
            ops.append({"op": "create_data", "address": rng.choice(addresses), "type": rng.choice(("byte", "word", "dword", "qword", "int", "char", "float", "pointer", "char *", "int[4]", "string", "unicode"))})
    for first, last, entry in undone:
        ops.append({"op": "disassemble", "address": entry})
    return ops


def structure_data_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Types applied to members of structure and union data (CreateDataInStructureCmd), one
    member or a range of a structure's, which change the structure or union itself. (Built-ins only:
    Ghidra's DataTypeParser, which the oracle parses with, takes no category paths.)"""
    composites = {r["path"]: r for r in dump if r.get("t") == "type" and r.get("kind") in ("struct", "union")}
    data = [(r["a"], r["type"]) for r in dump if r.get("t") == "data" and r.get("type") in composites]
    ops: list[dict] = []
    if not data:
        return ops
    for _ in range(count):
        at, path = rng.choice(data)
        members = max(1, len(composites[path].get("components", [])) + 4)
        op = {"op": "create_data_in_structure", "address": at, "path": [rng.randrange(members)],
              "type": rng.choice(("byte", "word", "dword", "qword", "char", "int", "float", "pointer", "char *", "int[2]", "undefined", "undefined4",
                                  "string", "unicode", "char[3]", "pointer32"))}
        if rng.random() < 0.3:
            op["length"] = rng.randrange(1, 12)
        if rng.random() < 0.3:
            op["stack_pointers"] = True
        ops.append(op)
    return ops


def create_structure_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Create Structure (CreateStructureCmd) over runs of data: from a data item's start to a
    later one's end, undefined bytes between them, never over an instruction; named, unnamed (its
    "struct" made unique, so the names count on), or an existing structure of the program applied
    where it ends on a code unit's end. (Ghidra's command keeps the clearing it did before a
    failure, which Geryon's refuses up front: the runs end where code units end.)"""
    def parse(a: str) -> tuple[str, int]:
        space, offset = str(a).rsplit(":", 1)
        return space, int(offset, 16)
    data = sorted((*parse(r["a"]), int(r.get("len") or 1)) for r in dump if r.get("t") == "data" and ":" in str(r.get("a")))
    insns = {}
    for r in dump:
        if r.get("t") == "insn" and ":" in str(r.get("a")):
            space, offset = parse(r["a"])
            insns.setdefault(space, []).append(offset)
    for v in insns.values():
        v.sort()
    ends = {(space, offset + length - 1) for space, offset, length in data}
    structs = [(r["path"], int(r.get("len") or 0)) for r in dump if r.get("t") == "type" and r.get("kind") == "struct" and int(r.get("len") or 0) > 0]
    ops: list[dict] = []
    if not data:
        return ops
    for _ in range(count * 4):
        if len(ops) >= count:
            break
        i = rng.randrange(len(data))
        space, start, _ = data[i]
        j = min(len(data) - 1, i + rng.choice((0, 0, 1, 2, 3)))
        if data[j][0] != space:
            continue
        end = data[j][1] + data[j][2] - 1
        if end - start >= 0x200:
            continue
        starts = insns.get(space, [])
        k = bisect.bisect_left(starts, start)
        if k < len(starts) and starts[k] <= end:
            continue
        op = {"op": "structure_create", "address": f"{space}:{start:x}"}
        fitting = [(p, n) for p, n in structs if (space, start + n - 1) in ends and not (k < len(starts) and starts[k] <= start + n - 1)]
        if fitting and rng.random() < 0.15:
            op["existing"] = rng.choice(fitting)[0]
        else:
            op["length"] = end - start + 1
            name = rng.choice((None, None, "struct", "pair_t", "header"))
            if name:
                op["name"] = name
        ops.append(op)
    return ops


def table_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Make Table and Disassemble (Search > For Address Tables) over the tables the search finds: a
    few at a time, with the search's settings or others, from the first entry or the second."""
    tops = [r["a"] for r in dump if r.get("t") == "table"]
    ops: list[dict] = []
    for _ in range(count if tops else 0):
        make = rng.random() < 0.7
        op = {"op": "address_table_make" if make else "address_table_disassemble",
              "tops": [{"address": a} for a in rng.sample(tops, min(len(tops), rng.randint(1, 3)))], "offset": rng.choice([0, 0, 1])}
        if make:
            op["auto_label"] = rng.random() < 0.7
        if rng.random() < 0.3:
            op["minimum_length"] = rng.choice([2, 3, 4, 8])
        if rng.random() < 0.3:
            op["skip"] = rng.choice([0, 4, 8])
        if rng.random() < 0.2:
            op["shifted"] = False
        op["alignment"] = rng.choice([1, 2, 4])
        ops.append(op)
    return ops


def markup_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """Copy Special's Labels and Comments (and Labels, and Comments) of a range, pasted elsewhere in
    the program (CodeUnitInfoPasteCmd): from where labels, functions and comments are, onto code
    units and into them."""
    marked = [r["a"] for r in dump if r.get("t") in ("symbol", "comment") and str(r.get("a", "")).split(":")[0] == "ram"]
    places = [a for a in addresses if a.split(":")[0] == "ram"]
    ops: list[dict] = []
    if not marked or not places:
        return ops
    for _ in range(count):
        space, start = rng.choice(marked).rsplit(":", 1)
        first = int(start, 16) - rng.choice([0, 0, 0x10, 0x40])
        end = first + rng.choice([0, 0x10, 0x40, 0x100, 0x300])
        kind = rng.choice(["both", "both", "labels", "comments"])
        op = {"op": "markup_paste", "address": rng.choice(places), "from": f"{space}:{max(first, 0):x}", "end": f"{space}:{end:x}"}
        if kind != "both":
            op["labels"] = kind == "labels"
            op["comments"] = kind == "comments"
        ops.append(op)
    return ops


def string_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Make String and Make Char Array on the string candidates the search finds, Pascal
    ones among them, with MakeStringsTask's options: a character offset, the search's alignment,
    Auto Label, Include Alignment Nulls and Truncate If Needed."""
    found = [r for r in dump if r.get("t") == "string_candidate"]
    ops: list[dict] = []
    for _ in range(count if found else 0):
        c = rng.choice(found)
        op = {"op": "make_string", "address": c["a"], "length": c["length"], "type": c["type"], "alignment": rng.choice([1, 1, 2, 4, 8])}
        width = 2 if "nicode" in c["type"] and c["type"] != "unicode32" else 4 if c["type"] == "unicode32" else 1
        chars = (c["length"] - (2 if c["type"] in ("PascalString", "PascalUnicode") else 1 if c["type"] == "PascalString255" else 0)) // width
        if rng.random() < 0.25 and chars > 1:
            op["offset"] = rng.randint(1, chars - 1)
        elif rng.random() < 0.03:
            op["offset"] = chars + rng.randint(0, 2)  # past its end: refused, as Java's NullPointerException is
        for key, odds in (("auto_label", 0.4), ("alignment_nulls", 0.4), ("truncate", 0.5), ("char_array", 0.2)):
            if rng.random() < odds:
                op[key] = True
        ops.append(op)
    return ops


VALUE_TYPES = {"/byte", "/sbyte", "/word", "/sword", "/dword", "/sdword", "/qword", "/sqword", "/char", "/uchar", "/schar", "/int", "/uint",
               "/short", "/ushort", "/long", "/ulong", "/longlong", "/ulonglong", "/bool", "/float", "/double", "/string",
               "/TerminatedCString", "/unicode", "/TerminatedUnicode", "/wchar_t", "/wchar16", "/pointer", "/undefined4"}


def value_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Edit Value on data of the types it writes, texts valid and not (Ghidra refuses as
    Geryon does), strings that grow and shrink; and Patch Instruction's patchProgram over code. No
    records: Ghidra keeps none."""
    data = [r for r in dump if r.get("t") == "data" and r.get("type") in VALUE_TYPES]
    composites = {r["path"]: r for r in dump if r.get("t") == "type" and r.get("kind") in ("struct", "union")}
    members = [(r["a"], r["type"]) for r in dump if r.get("t") == "data" and r.get("type") in composites]
    insns = [r["a"] for r in dump if r.get("t") == "insn"]
    ops: list[dict] = []
    for _ in range(count):
        roll = rng.random()
        if roll < 0.2 and insns:
            ops.append({"op": "patch", "address": rng.choice(insns), "hex": bytes(rng.randrange(256) for _ in range(rng.randrange(1, 7))).hex(),
                        "code": "assembler", "record": False})
            continue
        if roll < 0.3 and members:
            at, path = rng.choice(members)
            n = max(1, len(composites[path].get("components", [])))
            ops.append({"op": "value_set", "address": at, "path": [rng.randrange(n)], "text": rng.choice(["0", "1h", "'A'", "\"ab\"", "2.5"]), "record": False})
            continue
        if not data:
            continue
        r = rng.choice(data)
        t, length, value = r["type"], int(r.get("len", 1)), str(r.get("value", ""))
        if t in ("/string", "/TerminatedCString", "/unicode", "/TerminatedUnicode"):
            prefix = "u" if "nicode" in t else ""
            n = rng.choice([0, 1, max(0, length // 2 - 1), length - 1, length, length + 3])
            text = rng.choice([prefix + '"' + "".join(rng.choice("abcxyz 09") for _ in range(max(n, 0))) + '"', value, value[:-1], prefix + '"a",00h,"b"'])
        elif t in ("/float", "/double"):
            text = rng.choice([f"{rng.uniform(-1e6, 1e6):.6g}", "NaN", "-Infinity", "1.5", "abc", value])
        elif t in ("/char", "/uchar", "/schar", "/wchar_t", "/wchar16"):
            text = rng.choice(["'A'", "41h", "'\\n'", "'ab'", "u'x'", value])
        else:
            text = rng.choice([f"{rng.randrange(1 << (8 * min(length, 8))):X}h", f"{rng.randrange(1 << 70):X}h", str(rng.randrange(1000)), "-1h", value, "zz"])
        ops.append({"op": "value_set", "address": r["a"], "text": text, "record": False})
    return ops


SETTINGS = [("format", lambda r: r.randrange(6)), ("endian", lambda r: r.randrange(3)), ("padded", lambda r: r.randrange(2)),
            ("mnemonic", lambda r: r.randrange(3)), ("mutability", lambda r: r.randrange(4)),
            ("charset", lambda r: r.choice(("UTF-8", "windows-1252", "US-ASCII", "Shift_JIS"))), ("renderUnicode", lambda r: r.randrange(3)),
            ("translated", lambda r: r.randrange(2)), ("ptr_type", lambda r: r.randrange(3)), ("no_such_setting", lambda r: 1)]

CLEAR_KINDS = ("instructions", "data", "symbols", "comments", "properties", "functions", "registers", "equates", "user_references",
               "analysis_references", "import_references", "default_references", "bookmarks")


def annotation_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """Clears by kind, colors, property maps and data's format."""
    ops: list[dict] = []
    functions = [f for f in dump if f.get("t") == "function" and not f.get("external") and f.get("body")]
    data = [r["a"] for r in dump if r.get("t") == "data"]
    builtins = [r["path"] for r in dump if r.get("t") == "type" and r.get("kind") == "builtin"]
    composites = [r["path"] for r in dump if r.get("t") == "type" and r.get("kind") in ("struct", "union") and r.get("components")]
    for made in range(count):
        roll = rng.random()
        if rng.random() < 0.5 and data:
            # Settings: a data item's or component's, or a built-in's or member's default.
            name, value = rng.choice(SETTINGS)
            if rng.random() < 0.6 or not (builtins or composites):
                op = {"op": "data_setting", "address": rng.choice(data), "name": name}
                if rng.random() < 0.3:
                    op["path"] = [rng.randrange(3)] + ([rng.randrange(2)] if rng.random() < 0.3 else [])
            elif composites and rng.random() < 0.5:
                op = {"op": "type_setting", "type": rng.choice(composites), "ordinal": rng.randrange(3), "name": name}
            else:
                op = {"op": "type_setting", "type": rng.choice(builtins or composites), "name": name}
            if rng.random() < 0.85:
                op["value"] = value(rng)
            ops.append(op)
            continue
        if roll < 0.25 and functions:
            first, last = rng.choice(functions)["body"][0]
            ops.append({"op": "clear_options", "address": first, "end": last, "options": {k: rng.random() < 0.5 for k in CLEAR_KINDS}})
        elif roll < 0.45:
            a = rng.choice(addresses)
            end = f"{a.rsplit(':', 1)[0]}:{int(a.rsplit(':', 1)[1], 16) + rng.randrange(0, 40):x}"
            op = {"op": "color_set", "address": a, "end": end}
            if rng.random() < 0.8:
                op["rgba"] = rng.choice((-65536, -16711936, -256, -8355712))
            ops.append(op)
        elif roll < 0.75:
            kind = rng.choice(("int", "long", "string", "void"))
            op = {"op": "prop_set", "address": rng.choice(addresses), "map": f"edit_{kind}", "kind": kind}
            if kind != "void":
                op["value"] = f"text {made}" if kind == "string" else made
            ops.append(op)
        elif roll < 0.82:
            ops.append({"op": "prop_remove", "address": rng.choice(addresses), "map": "edit_" + rng.choice(("int", "long", "string", "void"))})
        elif roll < 0.85:
            # A map's values in a range, or the whole map.
            kind = rng.choice(("int", "long", "string", "void"))
            if rng.random() < 0.7:
                a = rng.choice(addresses)
                end = f"{a.rsplit(':', 1)[0]}:{int(a.rsplit(':', 1)[1], 16) + rng.randrange(0, 4000):x}"
                ops.append({"op": "prop_remove_range", "map": f"edit_{kind}", "address": a, "end": end})
            else:
                ops.append({"op": "prop_map_remove", "map": f"edit_{kind}"})
        elif data:
            op = {"op": "data_format", "address": rng.choice(data)}
            if rng.random() < 0.8:
                op["format"] = rng.randrange(5)
            ops.append(op)
    return ops


def comment_link_edits(rng: random.Random, dump: list[dict], count: int, current: list[str]) -> list[dict]:
    """Comments set as Ghidra's Comments dialog sets them (SetCommentsCmd): annotations naming
    one symbol or a variable written as their addresses (CommentUtils.fixupAnnotations), the rest as
    written, NULs dropped. At code units' own addresses: function entries and data."""
    ops: list[dict] = []
    functions = [f for f in dump if f.get("t") == "function" and not f.get("external") and not f.get("thunk_of")]
    names = [r["name"] for r in dump if r.get("t") == "symbol" and r.get("kind") in ("Label", "Function") and not r.get("external")] + current * 2
    data = [r["a"] for r in dump if r.get("t") == "data"]
    if not functions or not names:
        return ops
    for made in range(count):
        f = rng.choice(functions)
        variables = [p["name"] for p in f.get("params", []) + f.get("locals", []) if p.get("name")]
        address = f["entry"] if rng.random() < 0.7 or not data else rng.choice(data)
        pieces: list[str] = []
        for _ in range(rng.randrange(1, 4)):
            roll = rng.random()
            if roll < 0.3:
                pieces.append(f"{{@{rng.choice(('symbol', 'sym'))} {rng.choice(names)}}}")
            elif roll < 0.38:
                pieces.append(f"{{@symbol no_such_{made}}}")
            elif roll < 0.45:
                spaces = [n for n in current if n.startswith("space_") or "::space_" in n]
                pieces.append(f"{{@symbol {rng.choice(spaces) if spaces else 'space_1'}}}")  # a namespace's symbol: NO ADDRESS
            elif roll < 0.6 and variables:
                pieces.append(f"{{@variable {rng.choice(variables)}}}")
            elif roll < 0.67:
                pieces.append(f"{{@var {rng.choice(variables) if variables else 'x'} {rng.choice(names)}}}")
            elif roll < 0.73:
                pieces.append(f"{{@address {address}}}")
            elif roll < 0.8:
                pieces.append("{@url https://example.com/a docs}")
            elif roll < 0.87:
                pieces.append(f"\\{{@symbol {rng.choice(names)}}}")  # escaped: no annotation
            elif roll < 0.94:
                pieces.append(f'{{@symbol  "{rng.choice(names)}"  }}')
            else:
                pieces.append("a\u0000b")
        pieces.append(" ".join(rng.choices(WORDS, k=2)))
        op: dict = {"op": "comments_set", "address": address}
        for kind in rng.sample(("eol", "pre", "post", "plate", "repeatable"), rng.randrange(1, 3)):
            op[kind] = None if rng.random() < 0.1 else " ".join(pieces)
        ops.append(op)
    return ops


TRANSLATIONS = ("hello", "Bonjour le monde", "\u00bfQu\u00e9 tal?", "\u4f60\u597d", "a \U0001F600 grin", "", "  ")


def translation_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Translate Strings: translations set, cleared and shown or not, mostly on strings."""
    ops: list[dict] = []
    strings = [r["a"] for r in dump if r.get("t") == "data" and "string" in str(r.get("type", "")).lower()]
    others = [r["a"] for r in dump if r.get("t") == "data" and "string" not in str(r.get("type", "")).lower()]
    if not strings:
        return ops
    for made in range(count):
        address = rng.choice(others) if others and rng.random() < 0.05 else rng.choice(strings)  # a non-string is refused
        roll = rng.random()
        if roll < 0.55:
            text = rng.choice(TRANSLATIONS)
            ops.append({"op": "string_translate", "address": address, "translation": f"{text} {made}" if text.strip() else text})
        elif roll < 0.75:
            ops.append({"op": "string_translate", "address": address})
        else:
            op = {"op": "string_translation_shown", "address": address}
            if rng.random() < 0.8:
                op["shown"] = rng.random() < 0.5
            ops.append(op)
    return ops


def call_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Signatures overridden at calls."""
    calls = [r for r in dump if r.get("t") == "ref" and "CALL" in r.get("type", "") and r.get("kind") == "memory"]
    entries = [(f["entry"], f["body"]) for f in dump if f.get("t") == "function" and not f.get("external") and f.get("body")]
    ops: list[dict] = []
    for made in range(count):
        if not calls:
            break
        at = rng.choice(calls)["from"]
        space, offset = at.rsplit(":", 1)
        value = int(offset, 16)
        owner = next((entry for entry, body in entries if any(int(a.rsplit(":", 1)[1], 16) <= value <= int(b.rsplit(":", 1)[1], 16) for a, b in body)), None)
        if owner is None:
            continue
        if rng.random() < 0.25:
            ops.append({"op": "call_override_remove", "entry": owner, "callsite": at})
            continue
        params = ", ".join(f"{rng.choice(TYPES)} a{i}" for i in range(rng.randrange(0, 4)))
        ops.append({"op": "call_override", "entry": owner, "callsite": at, "text": f"{rng.choice(TYPES)} called({params})"})
    return ops


def override_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """Flow overrides and fall-throughs, on instructions that flow."""
    flows = [r["a"] for r in dump if r.get("t") == "insn"]
    ops: list[dict] = []
    if not flows:
        return ops
    for _ in range(count):
        at = rng.choice(flows)
        roll = rng.random()
        if roll < 0.5:
            ops.append({"op": "flow_override", "address": at, "override": rng.randrange(5)})
        elif roll < 0.65:
            ops.append({"op": "fall_through", "address": at, "to": rng.choice(flows)})
        elif roll < 0.8:
            ops.append({"op": "fall_through", "address": at})
        elif roll < 0.9:
            ops.append({"op": "length_override", "address": at, "length": rng.randrange(0, 5)})
        else:
            ops.append({"op": "ref_memory", "from": at, "to": rng.choice(flows), "op_index": -1, "type": "FALL_THROUGH"})
    return ops


def memory_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """Bytes and the memory map. New blocks go well away from what's there."""
    blocks = [r for r in dump if r.get("t") == "block" and not r.get("overlay") and str(r.get("start", "")).startswith("ram:")]
    # The .dex tables are in these bytes: Ghidra keeps what it first read of them until the program
    # is opened again, and Geryon reads them for each decompiler.
    dex = any(r.get("t") == "program" and str(r.get("language", "")).startswith("Dalvik") for r in dump)
    ops: list[dict] = []
    if not blocks:
        return ops
    top = max(int(str(b["end"]).split(":")[-1], 16) for b in blocks) + 0x10000
    names: list[str] = []
    starts: dict[str, int] = {}
    parts: list[str] = []
    for made in range(count):
        roll = rng.random()
        if roll < 0.3:
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
            if not dex:
                ops.append({"op": "write_bytes", "address": rng.choice(addresses), "hex": data.hex()})
        elif roll < 0.36 and names:
            name = rng.choice(names)
            ops.append({"op": "block_move", "name": name, "to": f"ram:{top:x}"})
            starts[name] = top
            top += 0x2000
        elif roll < 0.4:
            ops.append({"op": "block_create", "name": f"overlay_{made}", "address": rng.choice(addresses), "length": 0x100, "overlay": True})
        elif roll < 0.45:
            name = f"mapped_{made}"
            ops.append({"op": "block_create_mapped", "name": name, "address": f"ram:{top:x}", "length": 0x100, "mapped": rng.choice(addresses), "bits": rng.random() < 0.3})
            names.append(name)
            starts[name] = top
            top += 0x2000
        elif roll < 0.5 and names:
            name = rng.choice(names)
            ops.append({"op": "block_split", "name": name, "address": f"ram:{starts[name] + 0x80:x}"})
            parts.append(name)
        elif roll < 0.54 and parts:
            name = parts.pop(rng.randrange(len(parts)))
            ops.append({"op": "block_join", "name": name, "other": name + ".split"})
        elif roll < 0.65:
            name = f"made_block_{made}"
            op = {"op": "block_create", "name": name, "address": f"ram:{top:x}", "length": 0x1000}
            if rng.random() < 0.6:
                op["fill"] = rng.randrange(256)
            ops.append(op)
            names.append(name)
            starts[name] = top
            top += 0x2000
        elif roll < 0.78:
            b = rng.choice(blocks)
            ops.append({"op": "block_set", "name": b["name"], "flags": rng.choice((4, 5, 6, 7, 12))})
        elif roll < 0.88 and names:
            ops.append({"op": "block_set", "name": rng.choice(names), "comment": f"note {made}"})
        elif names:
            name = names.pop(rng.randrange(len(names)))
            ops.append({"op": "block_remove", "name": name})
    return ops


def tree_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """Folders and fragments of a program tree: made, filled, commented, renamed, reordered, linked,
    moved, removed and merged, and whole trees made, renamed and removed. What's made here is
    tracked so most edits are possible; those that aren't must be refused by both sides. Modules
    are moved only to the root, since neither side stops a module going under its own descendant."""
    frags = [r for r in dump if r.get("t") == "fragment"]
    trees = sorted({r["tree"] for r in frags})
    ops: list[dict] = []
    if not trees or not addresses:
        return ops
    tree = "Program Tree" if "Program Tree" in trees else trees[0]
    # Each group's parents (None for the root) and each module's children, in order.
    parents: dict[str, list] = {}
    children: dict = {None: []}
    for r in frags:
        if r["tree"] != tree:
            continue
        parts = r["path"].strip("/").split("/")
        for depth, part in enumerate(parts):
            parent = parts[depth - 1] if depth else None
            if part not in parents:
                parents[part] = []
            if parent not in parents[part]:
                parents[part].append(parent)
                children.setdefault(parent, []).append(part)
            if depth < len(parts) - 1:
                children.setdefault(part, [])
    modules = [m for m in children if m is not None]
    made: list[str] = []
    for i in range(count):
        roll = rng.random()
        groups = list(parents)
        if roll < 0.14:
            name, parent = f"folder_{i}", rng.choice([None] + modules)
            op = {"op": "module_create", "name": name, "tree": tree}
            if parent:
                op["parent"] = parent
            ops.append(op)
            parents[name], children[name] = [parent], []
            children.setdefault(parent, []).append(name)
            modules.append(name)
            made.append(name)
        elif roll < 0.28:
            name, parent = f"frag_{i}", rng.choice([None] + modules)
            op = {"op": "fragment_create", "name": name, "tree": tree}
            if parent:
                op["module"] = parent
            ops.append(op)
            parents[name] = [parent]
            children.setdefault(parent, []).append(name)
            made.append(name)
        elif roll < 0.38:
            fragments = [g for g in groups if g not in children]
            if fragments:
                start = rng.choice(addresses)
                prefix, offset = (start.rsplit(":", 1) if ":" in start else ("", start))
                end = f"{prefix + ':' if prefix else ''}{int(offset, 16) + rng.randrange(16):x}"
                ops.append({"op": "fragment_move_into", "name": rng.choice(fragments), "address": start, "end": end, "tree": tree})
        elif roll < 0.48 and groups:
            op = {"op": "group_comment", "name": rng.choice(groups), "tree": tree}
            if rng.random() < 0.8:
                op["comment"] = rng.choice(("", f"note {i}", "two\nlines"))
            ops.append(op)
        elif roll < 0.55 and made:
            old = rng.choice(made)
            new = f"renamed_{i}"
            ops.append({"op": "group_rename", "name": old, "new_name": new, "tree": tree})
            parents[new] = parents.pop(old)
            for p in parents[new]:
                children[p] = [new if c == old else c for c in children[p]]
            if old in children:
                children[new] = children.pop(old)
                for c in children[new]:
                    parents[c] = [new if p == old else p for p in parents[c]]
                modules[modules.index(old)] = new
            made[made.index(old)] = new
        elif roll < 0.64:
            parent = rng.choice([None] + modules)
            kids = children.get(parent, [])
            if kids:
                name = rng.choice(kids)
                index = rng.randrange(len(kids) + 1)  # len(kids) is past the end, refused by both
                op = {"op": "group_move", "name": name, "index": index, "tree": tree}
                if parent:
                    op["parent"] = parent
                ops.append(op)
                if index < len(kids):
                    kids.remove(name)
                    kids.insert(index, name)
        elif roll < 0.7 and made and modules:
            name, parent = rng.choice(made), rng.choice(modules)
            if name not in children and parent not in parents[name]:
                ops.append({"op": "group_link", "name": name, "parent": parent, "tree": tree})
                parents[name].append(parent)
                children[parent].append(name)
        elif roll < 0.78 and made:
            name = rng.choice(made)
            old = rng.choice(parents[name])
            to = None if name in children else rng.choice([None] + modules)
            if to != old and to not in parents[name]:
                op = {"op": "group_reparent", "name": name, "tree": tree}
                if old:
                    op["from"] = old
                if to:
                    op["to"] = to
                ops.append(op)
                parents[name] = [to if p == old else p for p in parents[name]]
                children[old].remove(name)
                children.setdefault(to, []).append(name)
        elif roll < 0.86 and made:
            # Refused for a last parent of a fragment with addresses or of a folder with children.
            name = rng.choice(made)
            parent = rng.choice(parents[name])
            op = {"op": "group_remove", "name": name, "tree": tree}
            if parent:
                op["parent"] = parent
            ops.append(op)
            if len(parents[name]) > 1:
                parents[name].remove(parent)
                children[parent].remove(name)
        elif roll < 0.93:
            folders = [m for m in modules if m in made]
            if folders:
                name = rng.choice(folders)
                parent = rng.choice(parents[name])
                op = {"op": "group_merge", "name": name, "tree": tree}
                if parent:
                    op["parent"] = parent
                ops.append(op)
                for c in children.pop(name):
                    if c in children.get(parent, []):
                        parents[c].remove(name)
                    else:
                        parents[c] = [parent if p == name else p for p in parents[c]]
                        children.setdefault(parent, []).append(c)
                for p in parents.pop(name):
                    children[p].remove(name)
                modules.remove(name)
                made.remove(name)
        else:
            other = f"Tree {i}"
            ops.append({"op": "tree_create", "name": other})
            if rng.random() < 0.5:
                ops.append({"op": "tree_rename", "name": other, "new_name": other + " renamed"})
                other += " renamed"
            if rng.random() < 0.5:
                ops.append({"op": "tree_remove", "name": other})
    return ops


# The shipped data type archives archive_edits takes types from: path -> [(type path, kind)].
ARCHIVES: dict[str, list[tuple[str, str]]] = {}


def load_archives(cli: pathlib.Path, install: pathlib.Path) -> None:
    for name in ("generic/generic_clib.gdt", "generic/generic_clib_64.gdt", "win32/windows_vs12_32.gdt", "win32/windows_vs12_64.gdt", "mac_10.9/mac_osx.gdt"):
        path = install / "Ghidra" / "Features" / "Base" / "data" / "typeinfo" / name
        out = run([str(cli), "db", "types", str(path)], "db types")
        ARCHIVES[str(path)] = [(r["path"], r["kind"]) for r in map(json.loads, out.splitlines()) if r["kind"] != "builtin"]


def archive_edits(rng: random.Random, count: int) -> list[dict]:
    """Types of the shipped archives resolved in under each conflict handler: mostly the C
    library's 32- and 64-bit archives over each other, whose layouts differ, now and then Windows'
    and macOS's."""
    ops: list[dict] = []
    if not ARCHIVES:
        return ops
    c_libs = sorted(a for a in ARCHIVES if "generic_clib" in a)
    others = sorted(a for a in ARCHIVES if a not in c_libs)
    picked: list[str] = []
    for _ in range(count):
        archive = rng.choice(c_libs) if rng.random() < 0.8 else rng.choice(others)
        if picked and rng.random() < 0.35:
            path = rng.choice(picked)  # again, perhaps from the other archive
        else:
            kinds = sorted({k for _, k in ARCHIVES[archive]})
            kind = rng.choice(kinds)
            path = rng.choice([p for p, k in ARCHIVES[archive] if k == kind])
            picked.append(path)
        handler = rng.choices(("default", "keep", "replace", "replace_empty", "dwarf"), weights=(6, 1.5, 1.5, 1, 3))[0]
        op = {"op": "type_from_archive", "archive": archive, "type": path}
        if handler != "default":
            op["handler"] = handler
        ops.append(op)
    return ops


def function_type_edits(rng: random.Random, count: int) -> list[dict]:
    """The Data Types panel's Apply Function Data Types: a shipped archive's function
    definitions, all of them or a category's, applied to every symbol of their names as the user,
    always replacing or not, bookmarking names defined twice or not."""
    ops: list[dict] = []
    if not ARCHIVES:
        return ops
    for _ in range(count):
        archive = rng.choice(sorted(ARCHIVES))
        categories = sorted({p.rsplit("/", 1)[0] or "/" for p, k in ARCHIVES[archive] if k == "function"})
        op = {"op": "apply_function_types", "from": [{"archive": archive, "category": rng.choice(["/"] + categories)}]}
        if rng.random() < 0.3:
            op["always_replace"] = False
        if rng.random() < 0.3:
            op["bookmarks"] = False
        ops.append(op)
    return ops


def source_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """Source files and the source map: entries where code is, and over two blocks of their own
    side by side, one of which then moves and the other goes, cutting what spans them."""
    files = [{"path": "/src/main.c"}, {"path": "/src/util/../lib.c", "id_type": "md5", "identifier": rng.randbytes(16).hex()},
             {"path": "/src/x.h", "id_type": "timestamp_64", "identifier": rng.randbytes(8).hex()},
             {"path": "//build-host/src/./a.c", "id_type": "unknown", "identifier": rng.randbytes(rng.randrange(1, 9)).hex()},
             {"path": "/src/main.c", "id_type": "sha1", "identifier": rng.randbytes(20).hex()}]
    refused = [{"path": "relative.c"}, {"path": "/src/"}, {"path": "/../up.c"}, {"path": "/a.c", "id_type": "md5", "identifier": "00"}]
    ops: list[dict] = [{"op": "source_file_add", **f} for f in files[:3]]
    blocks = [r for r in dump if r.get("t") == "block" and not r.get("overlay") and str(r.get("start", "")).startswith("ram:")]
    own: list[str] = []
    if blocks:
        top = max(int(str(b["end"]).split(":")[-1], 16) for b in blocks) + 0x1000000
        for side in ("a", "b"):
            ops.append({"op": "block_create", "name": f"source_block_{side}", "address": f"ram:{top:x}", "length": 0x1000, "fill": 0x90})
            top += 0x1000
        own = [f"ram:{top - 0x2000 + rng.randrange(0x2000):x}" for _ in range(30)] + [f"ram:{top - 0x1000 - rng.choice((1, 4, 0x10)):x}" for _ in range(6)]
    entries: list[tuple[dict, int, str, int]] = []
    for made in range(count):
        roll = rng.random()
        if roll < 0.08:
            ops.append({"op": "source_file_add", **rng.choice(files + refused)})
        elif roll < 0.55:
            f = rng.choice(files) if rng.random() < 0.95 else rng.choice(refused)
            if entries and rng.random() < 0.15:  # again, or at the same base at another length
                f, line, address, length = rng.choice(entries)
                if rng.random() < 0.5:
                    length += 1
            else:
                address = rng.choice(own) if own and rng.random() < 0.5 else rng.choice(addresses)
                line = rng.randrange(1, 400) if rng.random() < 0.98 else -1
                length = rng.choice((0, 0, 1, 2, 4, 8, 0x10, 0x40, 0x200))
            ops.append({"op": "source_map_add", **f, "line": line, "address": address, "length": length})
            entries.append((f, line, address, length))
        elif roll < 0.7 and entries:
            f, line, address, length = rng.choice(entries)
            if rng.random() < 0.2:
                line += 1  # none of its own: Java looks on, at later addresses
            ops.append({"op": "source_map_remove", **f, "line": line, "address": address, "length": length})
        elif roll < 0.78:
            a, b = rng.sample(files, 2)
            ops.append({"op": "source_map_transfer", **a, **{f"to_{k}": v for k, v in b.items()}})
        elif roll < 0.82:
            ops.append({"op": "source_file_remove", **rng.choice(files)})
    if own:
        ops.append({"op": "block_move", "name": "source_block_b", "to": f"ram:{top + 0x10000:x}"})
        ops.append({"op": "block_remove", "name": "source_block_a"})
    return ops


def high_edits(rng: random.Random, dump: list[dict], count: int) -> list[dict]:
    """What the decompiler's commands write back: what's picked is by place in its sorted symbols."""
    entries = sorted(r["entry"] for r in dump if r.get("t") == "function" and not r.get("external") and not r.get("thunk_of"))
    ops: list[dict] = []
    if not entries:
        return ops
    for made in range(count):
        entry = rng.choice(entries)
        roll = rng.random()
        pick = rng.randrange(64)
        if roll < 0.08:
            ops.append({"op": "high_isolate", "entry": entry, "pick": pick, "new_name": f"isolated_{made}"})
        elif roll < 0.5:
            name = f"high_name_{made}" + ("?" if rng.random() < 0.2 else "")
            ops.append({"op": "high_rename", "entry": entry, "pick": pick, "new_name": name})
        elif roll < 0.8:
            ops.append({"op": "high_retype", "entry": entry, "pick": pick, "type": rng.choice(TYPES)})
        elif roll < 0.9:
            ops.append({"op": "high_commit_params", "entry": entry})
        else:
            ops.append({"op": "high_commit_locals", "entry": entry})
    return ops


def function_edits(rng: random.Random, dump: list[dict], addresses: list[str], count: int) -> list[dict]:
    """Functions as a person changes them: signatures, variables, flags, and making and deleting."""
    functions = [r for r in dump if r.get("t") == "function" and not r.get("external") and not r.get("thunk_of")]
    names: dict[str, list[str]] = {f["entry"]: [p["name"] for p in f.get("params", []) if p["name"] not in ("this", "__return_storage_ptr__")] for f in functions}
    locals_of: dict[str, list[str]] = {f["entry"]: [v["name"] for v in f.get("locals", [])] for f in functions}
    entries = sorted(names)
    removed: list[str] = []
    made = 0
    ops: list[dict] = []
    if not entries:
        return ops
    for _ in range(count):
        entry = rng.choice(entries)
        made += 1
        roll = rng.random()
        if rng.random() < 0.02:
            op = {"op": "function_thunk", "entry": entry}
            if rng.random() < 0.7:
                op["to"] = rng.choice(entries)
            ops.append(op)
        elif rng.random() < 0.08:
            params = [(rng.choice(TYPES), f"sig_param_{made}_{i}" + ("?" if rng.random() < 0.2 else "")) for i in range(rng.randrange(5))]
            if rng.random() < 0.2 and params:
                params[0] = (params[0][0], "param_1")
            keep = names[entry][:rng.randrange(len(names[entry]) + 1)]
            params = [(rng.choice(TYPES), n) for n in keep] + params
            text = ", ".join(f"{t} {n}" for t, n in params) or "void"
            roll = rng.random()
            if roll < 0.2:
                text = text.replace("void", "") + (", ..." if params else "")
            elif roll < 0.25:
                # hasVarArgs wants a comma before it: a lone "..." gives none.
                text = "..."
            elif roll < 0.3 and params:
                # String.split drops a trailing empty argument.
                text += ","
            ops.append({"op": "signature", "entry": entry, "text": f"{rng.choice(TYPES + ('void',))} sig_{made} ({text})"})
            names[entry] = [n for _, n in params if n != "param_1"]
        elif roll < 0.10:
            ops.append({"op": "function_return", "entry": entry, "type": rng.choice(TYPES + ("void",))})
        elif roll < 0.25:
            name = f"param_name_{made}" + ("?" if rng.random() < 0.2 else "")
            ops.append({"op": "param_add", "entry": entry, "name": name, "type": rng.choice(TYPES)})
            names[entry].append(name)
        elif roll < 0.33 and names[entry]:
            ordinal = rng.randrange(len(names[entry]))
            ops.append({"op": "param_remove", "entry": entry, "ordinal": ordinal})
            del names[entry][ordinal]
        elif roll < 0.38 and len(names[entry]) > 1:
            a, b = rng.sample(range(len(names[entry])), 2)
            ops.append({"op": "param_move", "entry": entry, "from": a, "to": b})
            names[entry].insert(b, names[entry].pop(a))
        elif roll < 0.50 and names[entry]:
            i = rng.randrange(len(names[entry]))
            new_name = f"renamed_var_{made}" + ("?" if rng.random() < 0.2 else "")
            if rng.random() < 0.1:
                new_name = rng.choice(["param_1", "param_9", "param_-1", "local_10", "local_res8", "local_1c_4", "local_w0", "local_xyz"])
            ops.append({"op": "variable_rename", "entry": entry, "name": names[entry][i], "new_name": new_name})
            names[entry][i] = new_name
        elif roll < 0.58 and names[entry]:
            ops.append({"op": "variable_retype", "entry": entry, "name": rng.choice(names[entry]), "type": rng.choice(TYPES)})
        elif roll < 0.62 and names[entry]:
            ops.append({"op": "variable_comment", "entry": entry, "name": rng.choice(names[entry]), "comment": " ".join(rng.choices(WORDS, k=3))})
        elif roll < 0.72:
            name = f"local_name_{made}"
            ops.append({"op": "local_add", "entry": entry, "name": name, "type": rng.choice(("int", "uint", "char *", "short", "undefined4")), "stack": -0x100 - 0x10 * made})
            locals_of[entry].append(name)
        elif roll < 0.76 and locals_of[entry]:
            i = rng.randrange(len(locals_of[entry]))
            ops.append({"op": "variable_remove", "entry": entry, "name": locals_of[entry].pop(i)})
        elif roll < 0.82:
            ops.append({"op": "function_flag", "entry": entry, "flag": rng.choice(("varargs", "inline", "noreturn")), "on": rng.random() < 0.6})
        elif roll < 0.86:
            ops.append({"op": "function_convention", "entry": entry, "name": rng.choice(("__stdcall", "__cdecl", "default", "unknown"))})
        elif roll < 0.89:
            ops.append({"op": "function_purge", "entry": entry, "purge": rng.choice((0, 4, 8, 16))})
        elif roll < 0.90:
            ops.append({"op": "function_tag", "entry": entry, "tag": rng.choice(("LIBRARY", "reviewed", "crypto", "made_tag")), "on": rng.random() < 0.7})
        elif roll < 0.92:
            # The tag manager's own: made, commented, renamed (onto a taken name: refused, or merged), deleted.
            tag = rng.choice(("LIBRARY", "reviewed", "crypto", "made_tag", "nothing_yet"))
            pick = rng.random()
            if pick < 0.25:
                op = {"op": "tag_create", "tag": rng.choice(("made_tag", "reviewed", f"new_tag_{made}"))}
                if rng.random() < 0.5:
                    op["comment"] = f"about {made}"
                ops.append(op)
            elif pick < 0.45:
                ops.append({"op": "tag_comment", "tag": tag, "comment": rng.choice(("", f"note {made}"))})
            elif pick < 0.8:
                op = {"op": "tag_rename", "tag": tag, "new_name": rng.choice(("reviewed", "crypto", f"renamed_tag_{made}"))}
                if rng.random() < 0.6:
                    op["merge"] = True
                ops.append(op)
            else:
                ops.append({"op": "tag_delete", "tag": tag})
        elif roll < 0.96:
            params = [{"name": f"updated_{made}_{i}", "type": rng.choice(TYPES)} for i in range(rng.randrange(4))]
            op = {"op": "function_update", "entry": entry, "params": params}
            if rng.random() < 0.5:
                op["return"] = rng.choice(TYPES + ("void",))
            ops.append(op)
            names[entry] = [p["name"] for p in params]
        elif roll < 0.965 and len(entries) > 1:
            ops.append({"op": "function_remove", "entry": entry})
            entries.remove(entry)
            removed.append(entry)
        elif roll < 0.97 and removed:
            back = removed.pop(rng.randrange(len(removed)))
            ops.append({"op": "function_create_at", "entry": back})
            entries.append(back)
            names[back] = []
            locals_of[back] = []
        elif roll < 0.975 and removed:
            back = removed.pop(rng.randrange(len(removed)))
            prefix, offset = back.rsplit(":", 1) if ":" in back else ("", back)
            last = int(offset, 16) + rng.randrange(1, 0x20)
            name = rng.choice(("", f"made_{made}", f"made_{made}?"))
            ops.append({"op": "function_create", "entry": back, "last": f"{prefix}:{last:x}" if prefix else f"{last:x}", "name": name})
            entries.append(back)
            names[back], locals_of[back] = [], []
        elif roll < 0.98:
            ops.append({"op": "function_flag", "entry": entry, "flag": "custom", "on": rng.random() < 0.6})
        elif roll < 0.99:
            offset = -0x200 - 0x10 * made if rng.random() < 0.7 else 0x8 + 8 * rng.randrange(8)
            ops.append({"op": "stack_variable", "entry": entry, "name": rng.choice(("", f"stack_{made}")), "offset": offset, "type": rng.choice(("int", "uint", "char *", "undefined4"))})
        elif roll < 0.995:
            ops.append({"op": "stack_clear", "entry": entry, "offset": rng.choice((-0x18, -0x10, -0x8, 0x8, 0x10))})
        else:
            ops.append({"op": "ref_stack", "from": entry, "op_index": rng.choice((0, 1)), "offset": rng.choice((-0x18, -0x10, -0x8, 0x8)), "type": rng.choice(("READ", "WRITE", "DATA"))})
    return ops


def compiler_specs(install: pathlib.Path, language: str) -> list[str]:
    """The compiler spec ids the installed language has, as its .ldefs lists them."""
    for ldefs in sorted((install / "Ghidra" / "Processors").glob("*/data/languages/*.ldefs")):
        text = ldefs.read_text(errors="replace")
        for m in re.finditer(r"<language\b(.*?)</language>", text, re.S):
            if re.search(r'\bid="' + re.escape(language) + '"', m.group(1).split(">", 1)[0]):
                return re.findall(r'<compiler\b[^>]*\bid="([^"]+)"', m.group(1))
    return []


def with_compiler_spec(rng: random.Random, ops: list[dict], dump: list[dict], install: pathlib.Path) -> list[dict]:
    """Set Compiler Spec half way, after a stored Decompiler option it puts back to its
    default: the edits after it are made on the program opened again under the new spec."""
    program = next((r for r in dump if r.get("t") == "program"), None)
    if program is None:
        raise SystemExit("no program record")
    others = [c for c in compiler_specs(install, program["language"]) if c != program["compiler"]]
    if not others:
        return ops
    at = len(ops) // 2
    change = [{"op": "option_set", "list": "Decompiler", "name": "Prototype Evaluation", "type": "string", "value": "__stdcall"},
              {"op": "compiler_spec", "compiler": rng.choice(others)}]
    return ops[:at] + change + ops[at:]


def with_undo(rng: random.Random, ops: list[dict]) -> tuple[list[dict], list[dict]]:
    """The native list, with undo and redo in it, and what Ghidra should do to end up the same.
    Only undos that are redone are put in, so that the list stays valid against the state it
    was made for: what they test is getting back to exactly where they started. None reaches back
    over a program opened again (an image base, a compiler spec)."""
    native: list[dict] = []
    done = 0
    since_reopen = 99
    for op in ops:
        native.append(op)
        done += 1
        since_reopen = 0 if op["op"] in ("image_base", "relocation_fixup", "compiler_spec", "language") else since_reopen + 1
        if done >= 4 and rng.random() < 0.08 and since_reopen > 3:
            n = rng.randrange(1, 4)
            native += [{"op": "undo"}] * n + [{"op": "redo"}] * n
    return native, ops


def dump_with_ghidra(install: pathlib.Path, project: pathlib.Path, name: str, program: str, out: pathlib.Path, extra: tuple[str, ...] = ()) -> None:
    folder = program.rsplit("/", 1)[0]
    run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
         str(install / "support" / "analyzeHeadless"), str(project), name + folder, "-process", program.rsplit("/", 1)[1],
         "-noanalysis", "-readOnly", "-scriptPath", str(SCRIPTS), "-postScript", "OracleDump.java", "phase=reopen", f"out={out}", "settings=1", "treedetail=1", "symdetail=1",
         *extra, "-log", str(out.with_suffix(".log"))], "OracleDump")


def load_dump(root: pathlib.Path) -> list[dict]:
    files = list(root.rglob("reopen.jsonl.gz"))
    if len(files) != 1:
        raise SystemExit(f"no dump in {root}")
    rows = []
    with gzip.open(files[0], "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("t") == "comhist":
                r.pop("date", None)
            rows.append(r)
    return rows


def check_program(args, install, cli, source: pathlib.Path, program: str, rng: random.Random, work: pathlib.Path) -> int:
    name = source.stem
    base = work / args.copies
    shutil.rmtree(base, ignore_errors=True)
    copies = {}
    for side in ("geryon", "ghidra"):
        copy = base / side / name
        copy.mkdir(parents=True)
        shutil.copy2(source, copy / source.name)
        shutil.copytree(source.with_suffix(".rep"), copy / f"{name}.rep", symlinks=True)
        copies[side] = copy
    folder_of = program.rsplit("/", 1)[0]
    if args.upgrade:
        # The program as an older Ghidra 12 saved it: its language's minor version one lower.
        for side, copy in copies.items():
            said = run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                        str(install / "support" / "analyzeHeadless"), str(copy), name + folder_of, "-process", program.rsplit("/", 1)[1],
                        "-noanalysis", "-scriptPath", str(SCRIPTS), "-postScript", "OracleLowerVersion.java",
                        "-log", str(base / f"lower-{side}.log")], "OracleLowerVersion")
            if "upgrade-check: Language Version" not in said:
                print(f"{program}: {'its language has no older minor version' if 'no older minor version' in said else 'the version was not lowered'}; skipped", flush=True)
                if not args.keep:
                    shutil.rmtree(base, ignore_errors=True)
                return 0
    if args.replay:
        native = [json.loads(line) for line in pathlib.Path(args.replay).read_text().splitlines()]
        native = native[:next((i for i, o in enumerate(native) if o.get("n", 0) >= args.upto), len(native))] if args.upto else native
        ops = plain = [o for o in native if o["op"] not in ("undo", "redo", "upgrade")]
        args.keep = True
    else:
        dump = records(cli, copies["geryon"] / source.name, program)
        # The address tables the search finds, for Make Table.
        found = subprocess.run([str(cli), "search", str(copies["geryon"] / source.name), program, "tables", "--max", "200"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        dump += [{"t": "table", "a": json.loads(line)["address"]} for line in found.stdout.splitlines() if line.startswith("{")]
        # The string candidates, Pascal ones too, for Make String.
        for extra in ([], ["--pascal"]):
            found = subprocess.run([str(cli), "search", str(copies["geryon"] / source.name), program, "strings", "", "--defined", "--no-null",
                                    "--min-length", "4", "--max", "300", *extra], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            dump += [{"t": "string_candidate", "a": r["address"], "length": r["length"], "type": r["field"]}
                     for r in (json.loads(line) for line in found.stdout.splitlines() if line.startswith("{"))]
        ops = edit_list(rng, dump, args.edits)
        if args.compiler_spec:
            ops = with_compiler_spec(rng, ops, dump, install)
        if args.language:
            # Set Language to another language half way: the edits after it are made
            # on the program opened again under the new language.
            change = {"op": "language", "language": args.language}
            if args.compiler:
                change["compiler"] = args.compiler
            at = len(ops) if args.language_last else len(ops) // 2
            ops = ops[:at] + [change] + ops[at:]
            for i, o in enumerate(ops):
                o["n"] = i
        native, plain = with_undo(rng, ops)
        if args.upgrade:
            # The native upgrade first; Ghidra's happens as it opens the program.
            native = [{"op": "upgrade", "n": -1}] + native
    native_file, plain_file = base / "native.jsonl", base / "plain.jsonl"
    native_file.write_text("".join(json.dumps(o) + "\n" for o in native))
    plain_file.write_text("".join(json.dumps(o) + "\n" for o in plain))

    print(f"{program}: {len(native)} edits", flush=True)
    # Another language is set on the closed program (geryon-cli project set-language), the edits
    # before and after it in runs of their own.
    native_ops = [json.loads(line) for line in native_file.read_text().splitlines()]
    native_parts: list[list[dict]] = [[]]
    for o in native_ops:
        if o["op"] in ("language", "upgrade"):
            native_parts.append(o)
            native_parts.append([])
        else:
            native_parts[-1].append(o)
    native_out = ""
    for i, part in enumerate(native_parts):
        if isinstance(part, dict):
            command = [str(cli), "project", "set-language", str(copies["geryon"] / source.name), program]
            if part["op"] == "language":
                command.append(part["language"])
            if "compiler" in part:
                command += ["--compiler", part["compiler"]]
            native_out += run(command, "geryon-cli project set-language")
            continue
        if not part:
            continue
        part_file = base / f"native-{i}.jsonl"
        part_file.write_text("".join(json.dumps(o) + "\n" for o in part))
        native_out += run([str(cli), "edit", "--keep-going", "--check-model", str(copies["geryon"] / source.name), program, str(part_file)], "geryon-cli edit")
    # An auto-parameter in a stack slot that isn't for parameters can't go to custom storage, a
    # stack variable can't start part way through, and a resize can run into the next variable.
    # Java finds out half way through an edit, and keeps that half, so it's told not to start.
    stranded = {int(n) for n in re.findall(r"failed (\d+) (?:Variable contains invalid stack parameter offset|Stack-based variable must have|Variable storage conflict)", native_out)}
    # A transfer that can't add one of the entries keeps, in Java, those it moved before it.
    transfers = {int(n) for n in re.findall(r"failed (\d+) new entry (?:would overlap|must have the same length)", native_out)}
    plain_file.write_text("".join(json.dumps({**o, "refused": "stack variable"} if o.get("n") in stranded and o["op"].startswith("high_") or o.get("n") in stranded and o["op"] == "function_flag"
                                             else {**o, "refused": "transfer"} if o.get("n") in transfers and o["op"] == "source_map_transfer" else o) + "\n" for o in plain))
    folder = program.rsplit("/", 1)[0]
    # Ghidra's Set Language works on a closed program, which is opened afresh after it (as Geryon's
    # does): what comes after a compiler spec change is edited in a run of its own.
    plain_ops = [json.loads(line) for line in plain_file.read_text().splitlines()]
    cut = next((i + 1 for i, o in enumerate(plain_ops) if o["op"] in ("compiler_spec", "language")), len(plain_ops))
    parts = [plain_ops[:cut], plain_ops[cut:]] if cut < len(plain_ops) else [plain_ops]
    ghidra_out = ""
    for i, part in enumerate(parts):
        part_file = base / f"plain-{i}.jsonl"
        part_file.write_text("".join(json.dumps(o) + "\n" for o in part))
        ghidra_out += run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
             str(install / "support" / "analyzeHeadless"), str(copies["ghidra"]), name + folder, "-process", program.rsplit("/", 1)[1],
             "-noanalysis", "-scriptPath", str(SCRIPTS), "-postScript", "OracleEdit.java", f"ops={part_file}",
             "-log", str(base / f"edit-{i}.log")], "OracleEdit")
    (base / "ghidra.out").write_text(ghidra_out)
    if "SCRIPT ERROR" in ghidra_out:
        raise SystemExit("OracleEdit didn't run: see ghidra.out in " + str(base))
    failed = {side: set(re.findall(r"failed (\d+) ", text)) for side, text in (("geryon", native_out), ("ghidra", ghidra_out))}
    if failed["geryon"] != failed["ghidra"]:
        only = sorted((failed["geryon"] ^ failed["ghidra"]), key=int)[:5]
        for n in only:
            side = "geryon" if n in failed["geryon"] else "ghidra"
            text = native_out if side == "geryon" else ghidra_out
            message = next((line for line in text.splitlines() if f"failed {n} " in line), "")
            print(f"edit {n} failed only on {side}: {message[:200]}\n  {json.dumps(ops[int(n)])[:300]}")
        args.keep = True
    dumps = {}
    for side, copy in copies.items():
        out = base / f"dump-{side}"
        out.mkdir()
        dump_with_ghidra(install, copy, name, program, out, ("optionlists=1",) if args.compiler_spec or args.language else ())
        dumps[side] = load_dump(out)
    if failed["geryon"] != failed["ghidra"]:
        raise SystemExit(f"{program}: different edits failed; files kept in {base}")
    a, b = dumps["geryon"], dumps["ghidra"]
    if a != b:
        for x, y in zip(a, b):
            if x != y:
                print("geryon:", json.dumps(x)[:400])
                print("ghidra:", json.dumps(y)[:400])
                break
        print(f"records: {len(a)} and {len(b)}")
        if not args.keep:
            args.keep = True
        raise SystemExit(f"{program}: the two copies differ; files kept in {base}")
    print(f"{name}{program}: {len(ops)} edits equal ({len(failed['geryon'])} refused by both), {len(a)} records", flush=True)
    if failed["geryon"]:
        kinds = collections.Counter(ops[int(n)]["op"] for n in failed["geryon"])
        reasons = collections.Counter(re.sub(r"[0-9a-fx]{4,}", "#", line.split(" ", 2)[2])[:60] for line in native_out.splitlines() if line.startswith("failed "))
        print("  refused:", dict(kinds), reasons.most_common(4), flush=True)
    return len(ops)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-dir")
    parser.add_argument("--ghidra")
    parser.add_argument("--cli")
    parser.add_argument("--only", default="programs-x86_64-*")
    parser.add_argument("--count", type=int, default=4)
    parser.add_argument("--edits", type=int, default=300)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--program", help="only this program")
    parser.add_argument("--copies", default="copies", help="the working folder's name, so runs needn't wait for each other")
    parser.add_argument("--replay", help="edits from an earlier run's native.jsonl, in place of new ones")
    parser.add_argument("--upto", type=int, help="with --replay, stop before this edit")
    parser.add_argument("--compiler-spec", action="store_true", help="put Set Compiler Spec half way, and dump every option list")
    parser.add_argument("--language", help="put Set Language to this language half way, and dump every option list")
    parser.add_argument("--compiler", help="with --language: the compiler spec (default: the translator's pick)")
    parser.add_argument("--language-last", action="store_true",
                        help="with --language: set it after every edit, checking how an edited program is translated, rather than half way")
    parser.add_argument("--upgrade", action="store_true",
                        help="lower each program's stored language minor version first: Ghidra upgrades it as it opens it, Geryon natively as its first edit")
    args = parser.parse_args()
    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    load_archives(cli, install)
    work = corpus / "work" / "edit-check"
    work.mkdir(parents=True, exist_ok=True)
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{ghidra_version(install)}-*") for p in d.glob("*.gpr") if fnmatch.fnmatch(p.stem, args.only))
    if not projects:
        raise SystemExit("no projects")
    rng = random.Random(args.seed)
    total = 0
    done = 0
    for source in projects:
        listing = run([str(cli), "project", "ls", str(source)], "project ls")
        programs = []
        folder = "/"
        for line in listing.splitlines():
            if line.startswith("/"):
                folder = line.strip()
            elif line.strip().endswith("Program"):
                programs.append(folder.rstrip("/") + "/" + line.split()[0])
        rng.shuffle(programs)
        if args.program:
            programs = [p for p in programs if p == args.program]
        for program in programs:
            if done == args.count:
                break
            total += check_program(args, install, cli, source, program, rng, work)
            done += 1
    if not args.keep:
        shutil.rmtree(work / "copies", ignore_errors=True)
    print(f"{done} programs, {total} edits: Geryon's edits are Ghidra's")
    return 0


if __name__ == "__main__":
    sys.exit(main())
