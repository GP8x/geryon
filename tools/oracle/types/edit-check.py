#!/usr/bin/env python3
"""The type edit check: random type ops on an archive, applied by Geryon and by Ghidra.

A new archive (`geryon-cli types new`, which the types_new_oracle shows equal to Ghidra's) gets a
random ChangeSet: types defined first (structures, unions, enums, typedefs, pointers and arrays of
them), then edits of them drawn from the op table below. Two copies take it, an item at a time:
one through `geryon-cli types apply --each --keep-going`, one through Ghidra's own API
(OracleTypes.java's apply mode), each item in a transaction of its own; after an item Ghidra
refuses, it saves the archive and opens it again, so that only what's stored carries over.
Then Ghidra reads both and dumps them (OracleTypes), and each item's outcome (applied, or refused)
and the two dumps must be equal. Exits 1 if anything differs; the seed reproduces a run, and
--bisect finds the first item that makes it differ.

    python3 -I tools/oracle/types/edit-check.py --seed 7 --count 300
    python3 -I tools/oracle/types/edit-check.py --seed 4242 4 6 11 --count 300
    python3 -I tools/oracle/types/edit-check.py --seed 33 --count 300 --bisect

Headless Ghidra runs with private configuration and cache folders under the work directory.
Standard library only.
"""

import argparse
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import REPO, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = REPO / "tools" / "oracle" / "java"

BUILTINS = ["char", "uchar", "short", "ushort", "int", "uint", "long", "ulong", "longlong", "byte", "word", "dword", "qword", "float", "double",
            "bool", "undefined4", "pointer"]
NAMES = ["alpha", "beta", "gamma", "delta", "node", "entry", "header", "packet", "state", "item", "record", "slot"]
CATEGORIES = ["/", "/net/", "/net/ip/", "/fs/", "/misc/"]


class Model:
    """What the ops so far should have made, roughly: enough to aim the next ones at real types."""

    def __init__(self) -> None:
        self.structs: list[str] = []
        self.unions: list[str] = []
        self.enums: list[str] = []
        self.typedefs: list[str] = []
        self.functions: list[str] = []
        self.categories: set[str] = {c.rstrip("/") for c in CATEGORIES if c != "/"}

    def all(self) -> list[str]:
        return self.structs + self.unions + self.enums + self.typedefs

    def rename(self, old: str, new: str) -> None:
        """What a rename or a move should do: guessed, so later ops aim at real types."""
        for kinds in (self.structs, self.unions, self.enums, self.typedefs, self.functions):
            if new in kinds:
                return
        for kinds in (self.structs, self.unions, self.enums, self.typedefs, self.functions):
            if old in kinds:
                kinds[kinds.index(old)] = new

    def move_category(self, old: str, new: str) -> None:
        for kinds in (self.structs, self.unions, self.enums, self.typedefs, self.functions):
            for i, path in enumerate(kinds):
                if path.startswith(old + "/"):
                    kinds[i] = new + path[len(old):]
        self.categories = {new + c[len(old):] if c == old or c.startswith(old + "/") else c for c in self.categories}

    def any_type(self, rng: random.Random) -> str:
        made = self.structs + self.unions + self.enums + self.typedefs
        if made and rng.random() < 0.35:
            t = rng.choice(made)
            return t + "*" if rng.random() < 0.3 else t
        t = rng.choice(BUILTINS)
        roll = rng.random()
        return t + "*" if roll < 0.15 else f"{t}[{rng.randint(1, 4)}]" if roll < 0.25 else t


def fresh_path(rng: random.Random, taken: set[str]) -> str:
    while True:
        path = rng.choice(CATEGORIES) + rng.choice(NAMES) + ("" if rng.random() < 0.5 else f"_{rng.randint(1, 9)}")
        if path not in taken or rng.random() < 0.1:  # now and then a clash, for .conflict names
            taken.add(path)
            return path


def define(rng: random.Random, model: Model, taken: set[str]) -> dict:
    kind = rng.choices(["struct", "union", "enum", "typedef"], [5, 2, 2, 1])[0]
    path = fresh_path(rng, taken)
    item = {"op": "type_define", "kind": kind, "path": path}
    if rng.random() < 0.3:
        item["description"] = rng.choice(["", "a test type", "made by edit-check"])
    if kind == "enum":
        item["length"] = rng.choice([1, 2, 4, 8])
        names = rng.sample(["A", "B", "C", "D", "E", "F"], rng.randint(0, 5))
        item["values"] = [{"name": n, "value": rng.randint(-3, 40), **({"comment": "c"} if rng.random() < 0.2 else {})} for n in names]
        model.enums.append(path)
    elif kind == "typedef":
        item["type"] = model.any_type(rng)
        model.typedefs.append(path)
    else:
        if kind == "struct" and rng.random() < 0.3:
            item["packing"] = rng.choice([0, 0, 1, 2, 4])
        members = []
        for _ in range(rng.randint(0, 6)):
            m = {"type": model.any_type(rng)}
            if rng.random() < 0.8:
                m["name"] = rng.choice(["a", "b", "count", "flags", "next", "data", "len"]) + str(rng.randint(0, 9))
            if rng.random() < 0.15:
                m["comment"] = "field comment"
            if "packing" in item and rng.random() < 0.25 and m["type"] in ("int", "uint", "short", "char", "uchar"):
                m["bits"] = rng.randint(0, 12)
            members.append(m)
        item["members"] = members
        (model.structs if kind == "struct" else model.unions).append(path)
    return item


def member_add(rng: random.Random, model: Model) -> dict | None:
    owners = model.structs + model.unions
    if not owners:
        return None
    return {"op": "type_member_add", "type": rng.choice(owners), "member": model.any_type(rng), "name": f"m{rng.randint(0, 99)}"}


def member_replace(rng: random.Random, model: Model) -> dict | None:
    if not model.structs:
        return None
    item = {"op": "type_member_replace", "type": rng.choice(model.structs), "member": model.any_type(rng), "name": f"r{rng.randint(0, 99)}"}
    # Structure.replace by ordinal (the editors'), or replaceAtOffset.
    if rng.random() < 0.4:
        item["ordinal"] = rng.randint(0, 10)
        if rng.random() < 0.3:
            item["length"] = rng.choice([0, 1, 2, 4, 8])
    else:
        item["offset"] = rng.randint(0, 16)
    return item


def member_insert(rng: random.Random, model: Model) -> dict | None:
    owners = model.structs + model.unions
    if not owners:
        return None
    owner = rng.choice(owners)
    item = {"op": "type_member_insert", "type": owner, "member": model.any_type(rng)}
    # Structure.insertAtOffset (the editors' unpackage), or Composite.insert.
    if owner in model.structs and rng.random() < 0.3:
        item["offset"] = rng.randint(0, 20)
    else:
        item["ordinal"] = rng.randint(0, 8)
    if rng.random() < 0.7:
        item["name"] = f"i{rng.randint(0, 99)}"
    return item


def member_delete(rng: random.Random, model: Model) -> dict | None:
    owners = model.structs + model.unions
    if not owners:
        return None
    return {"op": "type_member_delete", "type": rng.choice(owners), "ordinals": sorted({rng.randint(0, 10) for _ in range(rng.randint(1, 3))})}


def member_edit(rng: random.Random, model: Model) -> dict | None:
    # DataTypeComponent.setFieldName and setComment: names trimmed and with spaces, blank, null, taken.
    owners = model.structs + model.unions
    if not owners:
        return None
    item = {"op": "type_member_edit", "type": rng.choice(owners), "ordinal": rng.randint(0, 8)}
    if rng.random() < 0.7:
        item["name"] = rng.choice([f"e{rng.randint(0, 9)}", f" t {rng.randint(0, 9)} ", "", "  ", None, "a\tb", "m1", "field_0x4"])
    if "name" not in item or rng.random() < 0.5:
        item["comment"] = rng.choice(["note", "", " ", None, "two\nlines"])
    return item


def member_fit(rng: random.Random, model: Model) -> dict | None:
    # StructureDB.dataTypeSizeChanged of one structure, as the editors call it.
    if not model.structs:
        return None
    # A stored type: dataTypeSizeChanged matches by identity, so a type made as it's read matches nothing.
    stored = model.structs + model.unions + model.enums + model.typedefs
    return {"op": "type_member_fit", "type": rng.choice(model.structs), "member": rng.choice(stored)}


def member_clear(rng: random.Random, model: Model) -> dict | None:
    if not model.structs:
        return None
    return {"op": "type_member_clear", "type": rng.choice(model.structs), "ordinal": rng.randint(0, 10)}


def bitfield_insert(rng: random.Random, model: Model) -> dict | None:
    owners = model.structs + model.unions
    if not owners:
        return None
    base = rng.choice(["int", "uint", "short", "char", "uchar", "long", "longlong", "byte"] + model.enums + model.typedefs[:2] + ["float"])
    item = {"op": "type_bitfield_insert", "type": rng.choice(owners), "base": base, "bits": rng.choice([0, 1, 3, 5, 8, 12, 17, 40])}
    roll = rng.random()
    if roll < 0.3:
        item.update(offset=rng.randint(0, 12), byte_width=rng.randint(1, 4), bit_offset=rng.randint(0, 7))
    elif roll < 0.7:
        item.update(ordinal=rng.randint(0, 6), byte_width=rng.randint(1, 4), bit_offset=rng.randint(0, 7))
    if rng.random() < 0.6:
        item["name"] = f"bf{rng.randint(0, 9)}"
    return item


def packing(rng: random.Random, model: Model) -> dict | None:
    owners = model.structs + model.unions
    if not owners:
        return None
    return {"op": "type_packing", "type": rng.choice(owners), "packing": rng.choice(["disabled", "default", 1, 2, 4, 8, 0])}


def alignment(rng: random.Random, model: Model) -> dict | None:
    owners = model.structs + model.unions
    if not owners:
        return None
    return {"op": "type_alignment", "type": rng.choice(owners), "alignment": rng.choice(["default", "machine", 1, 2, 4, 8, 16, 0])}


def length(rng: random.Random, model: Model) -> dict | None:
    if not model.structs:
        return None
    return {"op": "type_length", "type": rng.choice(model.structs), "length": rng.randint(0, 40)}


def enum_add(rng: random.Random, model: Model) -> dict | None:
    if not model.enums:
        return None
    item = {"op": "type_enum_add", "type": rng.choice(model.enums), "name": rng.choice(["A", "B", "C", "G", "H", "K"]),
            "value": rng.choice([0, 1, 7, 200, 255, 256, 40000, 70000, -1, -129, 2**31, -(2**31) - 1])}
    if rng.random() < 0.3:
        item["comment"] = rng.choice(["", "  ", "a value"])
    return item


def enum_remove(rng: random.Random, model: Model) -> dict | None:
    if not model.enums:
        return None
    return {"op": "type_enum_remove", "type": rng.choice(model.enums), "name": rng.choice(["A", "B", "C", "D", "G", "Z"])}


def setting(rng: random.Random, model: Model) -> dict | None:
    if model.typedefs and rng.random() < 0.6:
        target = rng.choice(model.typedefs)
    elif model.all():
        target = rng.choice(model.all())
    else:
        return None
    name = rng.choice(["ptr_type", "offset_mask", "offset_shift", "component_offset", "addr_space_name", "format", "endian"])
    item = {"op": "type_setting", "type": target, "name": name}
    if target in model.structs + model.unions and rng.random() < 0.5:
        item["ordinal"] = rng.randint(0, 4)
    roll = rng.random()
    if roll < 0.2:
        pass  # cleared
    elif name == "addr_space_name":
        item["value"] = rng.choice(["ram", "data", "  ", " code "])
    else:
        item["value"] = rng.choice([0, 1, 2, 3, -1, 8, 0xff00, -16])
    return item


def replace_definition(rng: random.Random, model: Model) -> dict | None:
    targets = model.all()
    if not targets:
        return None
    path = rng.choice(targets)
    kind = "struct" if path in model.structs else "union" if path in model.unions else "enum" if path in model.enums else "typedef"
    # A definition as type_define makes one, of the same kind but now and then another; made on a
    # copy of the model, so that nothing new seems to be there.
    scratch = Model()
    scratch.structs, scratch.unions, scratch.enums, scratch.typedefs = list(model.structs), list(model.unions), list(model.enums), list(model.typedefs)
    for _ in range(30):
        definition = define(rng, scratch, set())
        if definition["kind"] == kind or rng.random() < 0.03:
            break
    definition.pop("op")
    return {"op": "type_replace_definition", "type": path, "define": definition}


def resolve(rng: random.Random, model: Model) -> dict | None:
    t = model.any_type(rng)
    return {"op": "type_resolve", "type": t + rng.choice(["*", "[2]", ""])}


def new_name(rng: random.Random) -> str:
    roll = rng.random()
    if roll < 0.04:
        return ""
    if roll < 0.07:
        return "  "
    if roll < 0.09:
        return "bad\x01name"
    return rng.choice(NAMES) + ("" if rng.random() < 0.4 else f"_{rng.randint(1, 9)}")


def rename(rng: random.Random, model: Model) -> dict | None:
    if not model.all():
        return None
    path = rng.choice(model.all())
    name = new_name(rng)
    if name.strip() and "\x01" not in name:
        model.rename(path, path.rsplit("/", 1)[0] + "/" + name)
    return {"op": "type_rename", "type": path, "name": name}


def move(rng: random.Random, model: Model) -> dict | None:
    if not model.all():
        return None
    path = rng.choice(model.all())
    to = rng.choice(sorted(model.categories) + ["/", "/new/place"])
    if to == "/new/place":
        model.categories.add(to)
    model.rename(path, (to if to != "/" else "") + "/" + path.rsplit("/", 1)[1])
    return {"op": "type_move", "type": path, "category": to}


def describe(rng: random.Random, model: Model) -> dict | None:
    targets = model.all() + ["/int"]
    item = {"op": "type_description", "type": rng.choice(targets)}
    if rng.random() < 0.8:
        item["description"] = rng.choice(["", "about it", "changed by edit-check"])
    return item


def category_create(rng: random.Random, model: Model) -> dict | None:
    base = rng.choice(sorted(model.categories) + [""])
    path = f"{base}/{rng.choice(['sub', 'more', 'deep', 'x'])}{rng.randint(0, 3)}"
    if rng.random() < 0.05:
        path = rng.choice(["noslash", "/trailing/", "/a//b"])
    else:
        model.categories.add(path)
    return {"op": "category_create", "path": path}


def category_rename(rng: random.Random, model: Model) -> dict | None:
    if not model.categories:
        return None
    path = rng.choice(sorted(model.categories))
    name = rng.choice(["renamed", "net", "fs", "ip", "other"]) + ("" if rng.random() < 0.5 else str(rng.randint(0, 3)))
    if rng.random() < 0.05:
        name = ""
    new = path.rsplit("/", 1)[0] + "/" + name
    if name and new not in model.categories:
        model.move_category(path, new)
    return {"op": "category_rename", "path": path, "name": name}


def category_move(rng: random.Random, model: Model) -> dict | None:
    if not model.categories:
        return None
    path = rng.choice(sorted(model.categories))
    to = rng.choice(sorted(model.categories) + ["/"])
    new = (to if to != "/" else "") + "/" + path.rsplit("/", 1)[1]
    if not (to == path or to.startswith(path + "/")) and new not in model.categories:
        model.move_category(path, new)
    return {"op": "category_move", "path": path, "to": to}


def delete(rng: random.Random, model: Model) -> dict | None:
    targets = model.all()
    if not targets:
        return None
    path = rng.choice(targets) if rng.random() < 0.9 else rng.choice(["/int", "/uint", "/char"])
    for kinds in (model.structs, model.unions, model.enums, model.typedefs):
        if path in kinds:
            kinds.remove(path)
    return {"op": "type_delete", "type": path + ("*" if rng.random() < 0.1 else "")}


def replace(rng: random.Random, model: Model) -> dict | None:
    targets = model.all()
    if not targets:
        return None
    path = rng.choice(targets)
    with_ = model.any_type(rng) if rng.random() < 0.8 else rng.choice(["void", "string", "/" + path.rsplit("/", 1)[1] + "*"])
    item = {"op": "type_replace", "type": path, "with": with_}
    if rng.random() < 0.5:
        item["update_category"] = rng.random() < 0.5
    for kinds in (model.structs, model.unions, model.enums, model.typedefs):
        if path in kinds:
            kinds.remove(path)
    return item


def category_delete(rng: random.Random, model: Model) -> dict | None:
    if not model.categories or rng.random() < 0.5:  # rarer: it takes a lot with it
        return None
    path = rng.choice(sorted(model.categories))
    for kinds in (model.structs, model.unions, model.enums, model.typedefs):
        kinds[:] = [k for k in kinds if not k.startswith(path + "/")]
    model.categories = {c for c in model.categories if c != path and not c.startswith(path + "/")}
    return {"op": "category_delete", "path": path}


HANDLERS = ["default", "replace", "keep", "replace_empty"]
# What copies take from another manager: the install's generic_clib_64.gdt (set in main).
FROM = ""
FROM_TYPES = ["/if_ether.h/ethhdr", "/if_ether.h/ether_arp", "/inotify.h/inotify_event", "/time.h/timespec", "/time.h/timeval",
              "/time.h/itimerspec", "/time.h/clock_t", "/cmac.h/CMAC_CTX", "/time.h/__itimer_which", "/time.h/timespec *"]
FROM_CATEGORIES = ["/cmac.h", "/hmac.h", "/if_ether.h", "/inotify.h"]


def move_handled(rng: random.Random, model: Model) -> dict | None:
    """The Data Types panel's move: often where a type of its name is, the handler deciding."""
    if not model.all():
        return None
    path = rng.choice(model.all())
    name = path.rsplit("/", 1)[1]
    same_name = [p for p in model.all() if p != path and p.rsplit("/", 1)[1] == name]
    if same_name and rng.random() < 0.7:
        to = same_name[0].rsplit("/", 1)[0] or "/"
        for kinds in (model.structs, model.unions, model.enums, model.typedefs):
            if path in kinds:
                kinds.remove(path)  # how it ends depends on the handler
    else:
        to = rng.choice(sorted(model.categories) + ["/"])
        model.rename(path, (to if to != "/" else "") + "/" + name)
    return {"op": "type_move", "type": path, "category": to, "handler": rng.choice(HANDLERS)}


def copy(rng: random.Random, model: Model) -> dict | None:
    """The panel's paste of a copy: within the archive (into its own category as Copy_N_of_), or
    from another."""
    to = rng.choice(sorted(model.categories) + ["/"])
    if FROM and rng.random() < 0.3:
        return {"op": "type_copy", "type": rng.choice(FROM_TYPES), "category": to, "from": FROM, "handler": rng.choice(HANDLERS)}
    if not model.all():
        return None
    path = rng.choice(model.all() + ["/int"])
    if rng.random() < 0.4:
        to = path.rsplit("/", 1)[0] or "/"
    return {"op": "type_copy", "type": path, "category": to, "handler": rng.choice(HANDLERS)}


def sync(rng: random.Random, model: Model) -> dict | None:
    """Sync with the archive types were copied from: update or revert, times, disassociate,
    associate and the client's side of a commit, and marking the archive synchronized."""
    if not FROM:
        return None
    taken = rng.choice(FROM_TYPES)
    roll = rng.random()
    if roll < 0.35:
        return {"op": "type_update", "type": taken, "from": FROM}
    if roll < 0.45:
        return {"op": "type_sync_times", "type": taken, "from": FROM}
    if roll < 0.55:
        return {"op": "type_disassociate", "type": taken}
    if roll < 0.72 and model.structs + model.unions:
        item = {"op": "type_associate", "type": rng.choice(model.structs + model.unions), "archive": FROM}
        if rng.random() < 0.4:
            item["commit"] = True  # as a commit associates it: this archive's record of FROM
        return item
    if roll < 0.82:
        return {"op": "type_sync_mark", "type": rng.choice([taken] + model.structs[:3])}
    if roll < 0.86:
        return {"op": "archive_mark_synchronized", "from": FROM}
    # The sync dialog's clean-up and Refresh, and removing or renaming the archive's record.
    if roll < 0.92:
        return {"op": "archive_sync_clean", "from": FROM}
    if roll < 0.97:
        return {"op": "archive_refresh_sync", "from": FROM}
    if roll < 0.99:
        return {"op": "archive_source_name", "from": FROM}
    return {"op": "archive_remove_source", "from": FROM}


def category_copy(rng: random.Random, model: Model) -> dict | None:
    to = rng.choice(sorted(model.categories) + ["/"])
    if FROM and rng.random() < 0.3:
        return {"op": "category_copy", "path": rng.choice(FROM_CATEGORIES), "to": to, "from": FROM, "handler": rng.choice(HANDLERS)}
    if not model.categories:
        return None
    path = rng.choice(sorted(model.categories))
    if path != to:
        model.categories.add((to if to != "/" else "") + "/" + path.rsplit("/", 1)[1])
    return {"op": "category_copy", "path": path, "to": to, "handler": rng.choice(HANDLERS)}


# The edits drawn after the definitions, by weight.
# Architectures Set Architecture picks among: two processors at two sizes, and two compilers of one.
ARCHITECTURES = [("x86:LE:64:default", "gcc"), ("x86:LE:32:default", "windows"), ("x86:LE:32:default", "gcc"), ("x86:LE:64:default", "windows"),
                 ("AARCH64:LE:64:v8A", "default"), ("ARM:LE:32:v8", "default")]


def architecture(rng: random.Random, model: Model) -> dict | None:
    """Set Architecture (TRANSLATE, or now and then CLEAR) or Clear Architecture: every composite laid
    out again under the new data organization."""
    if rng.random() < 0.25:
        return {"op": "archive_architecture"}
    language, compiler = rng.choice(ARCHITECTURES)
    op = {"op": "archive_architecture", "language": language, "compiler": compiler}
    if rng.random() < 0.3:
        op["update"] = "clear"
    return op


def type_edit(rng: random.Random, model: Model) -> dict | None:
    """A type editor's Apply: a few edits on a copy of a structure or union, or of a new one,
    then applied back. The copy's own path names it; other types are the archive's, cloned in."""
    owners = model.structs + model.unions
    fresh = not owners or rng.random() < 0.2
    if fresh:
        kind = rng.choice(["struct", "struct", "union"])
        path = rng.choice(CATEGORIES) + "edited" + str(rng.randint(0, 9))
        item = {"op": "type_edit", "new": {"kind": kind, "path": path}}
    else:
        path = rng.choice(owners)
        kind = "struct" if path in model.structs else "union"
        item = {"op": "type_edit", "type": path}
    view = Model()
    view.enums, view.typedefs = model.enums, model.typedefs
    (view.structs if kind == "struct" else view.unions).append(path)
    edits = []
    # Nested types edited in place: the archive's structures and unions, held by the copy
    # (or pointed to), then edited by their paths like the copy itself.
    others = [t for t in model.structs + model.unions if t != path]
    if others and rng.random() < 0.4:
        for nested in rng.sample(others, min(len(others), rng.randint(1, 2))):
            (view.structs if nested in model.structs else view.unions).append(nested)
            if rng.random() < 0.75:
                edits.append({"op": "type_member_add", "type": path, "member": nested + ("*" if rng.random() < 0.15 else ""), "name": f"n{rng.randint(0, 99)}"})
    makers = [(member_add, 3), (member_replace, 2), (member_insert, 3), (member_delete, 2), (member_clear, 1), (member_edit, 2), (member_fit, 1),
              (bitfield_insert, 1), (packing, 1), (alignment, 1), (length, 1)]
    for _ in range(rng.randint(0, 5) + (2 if len(view.structs) + len(view.unions) > 1 else 0)):
        e = rng.choices([m for m, _ in makers], [w for _, w in makers])[0](rng, view)
        if e is None:
            continue
        # Members of the archive's types, by their paths; the copy's own name is its path.
        if e.get("member") is not None and rng.random() < 0.4 and model.structs + model.unions:
            e["member"] = rng.choice(model.structs + model.unions + model.enums)
        edits.append(e)
    roll = rng.random()
    if roll < 0.15:
        name = new_name(rng)
        edits.append({"op": "type_rename", "type": path, "name": name})
        if name.strip():
            path = path.rsplit("/", 1)[0] + "/" + name
    elif roll < 0.3:
        edits.append({"op": "type_description", "type": path, "description": rng.choice(["", "edited", "a new description"])})
    elif roll < 0.35 and model.categories:
        edits.append({"op": "type_move", "type": path, "category": rng.choice(sorted(model.categories))})
    item["edits"] = edits
    if fresh:
        (model.structs if kind == "struct" else model.unions).append(path)
    return item


CONVENTIONS = ["unknown", "unknown", "default", "__stdcall", "__cdecl", "__fastcall", "__thiscall", "stdcall", "__CDECL", "__bogus", ""]


def function_signature(rng: random.Random, model: Model) -> dict | None:
    """Edit Function Signature's OK (DTMEditFunctionSignatureDialog): what FunctionSignatureParser made
    of the text, applied to a definition (its name first, then all its arguments), or made new in a
    category with REPLACE_HANDLER."""
    params = []
    for i in range(rng.randrange(5)):
        p = {"type": "void" if rng.random() < 0.03 else model.any_type(rng)}
        roll = rng.random()
        if roll < 0.6:
            p["name"] = f"a{i}"
        elif roll < 0.7:
            p["name"] = f"param_{i + 1}"
        params.append(p)
    item = {"op": "type_function_signature", "return": "void" if rng.random() < 0.2 else model.any_type(rng), "params": params}
    if rng.random() < 0.3:
        item["varargs"] = True
    if rng.random() < 0.2:
        item["noreturn"] = True
    convention = rng.choice(CONVENTIONS)
    if convention:
        item["convention"] = convention
    if model.functions and rng.random() < 0.7:
        path = rng.choice(model.functions)
        category, name = path.rsplit("/", 1)
        item["type"] = path
        roll = rng.random()
        if roll < 0.2:
            name = rng.choice(NAMES) + "_fn" + str(rng.randint(0, 5))
        elif roll < 0.25:
            # A name another type there has: setName refuses it, and nothing else changes.
            there = [t for t in model.all() + model.functions if t.rsplit("/", 1)[0] == category and t != path]
            if there:
                name = rng.choice(there).rsplit("/", 1)[1]
        item["name"] = name
        model.rename(path, category + "/" + name)
        return item
    category = rng.choice(CATEGORIES).rstrip("/")
    name = "fn" + str(rng.randint(0, 9))
    if rng.random() < 0.1:
        # One of a name taken there: REPLACE_HANDLER replaces it.
        there = [t for t in model.all() if t.rsplit("/", 1)[0] == category]
        if there:
            name = rng.choice(there).rsplit("/", 1)[1]
    item["category"] = category or "/"
    item["name"] = name
    path = category + "/" + name
    for kinds in (model.structs, model.unions, model.enums, model.typedefs):
        if path in kinds:
            kinds.remove(path)
    if path not in model.functions:
        model.functions.append(path)
    return item


EDITS = [(member_add, 3), (member_replace, 3), (resolve, 1), (rename, 2), (move, 2), (describe, 1), (category_create, 1), (category_rename, 1),
         (category_move, 1), (delete, 1), (category_delete, 1), (replace, 2), (member_insert, 2), (member_delete, 2), (member_clear, 1),
         (bitfield_insert, 2), (packing, 1), (alignment, 1), (length, 1), (enum_add, 2), (enum_remove, 1), (setting, 2), (replace_definition, 2),
         (move_handled, 2), (copy, 2), (category_copy, 1), (architecture, 1), (member_edit, 2), (member_fit, 1), (type_edit, 4), (sync, 3),
         (function_signature, 3)]


def change_set(rng: random.Random, count: int) -> list[dict]:
    model, taken, items = Model(), set(), []
    for _ in range(max(1, count // 3)):
        items.append(define(rng, model, taken))
    makers = [m for m, _ in EDITS]
    weights = [w for _, w in EDITS]
    while len(items) < count:
        item = rng.choices(makers, weights)[0](rng, model)
        if item is not None:
            items.append(item)
    return items


def ghidra(install: pathlib.Path, work: pathlib.Path, archive: pathlib.Path, changes: pathlib.Path, dumped: list[pathlib.Path]) -> pathlib.Path:
    out = work / "ghidra-out"
    shutil.rmtree(out, ignore_errors=True)
    project = work / "project"
    shutil.rmtree(project, ignore_errors=True)
    project.mkdir(parents=True)
    (work / "apply.txt").write_text(f"{archive} {changes}\n")
    (work / "files.txt").write_text("".join(f"{d}\n" for d in dumped))
    host = work / "host.bin"
    host.write_bytes(bytes(16))
    env = dict(os.environ, XDG_CONFIG_HOME=str(work / "xdg" / "config"), XDG_CACHE_HOME=str(work / "xdg" / "cache"))
    cmd = [str(install / "support" / "analyzeHeadless"), str(project), "types", "-import", str(host), "-noanalysis", "-loader", "BinaryLoader",
           "-processor", "x86:LE:32:default", "-scriptPath", str(ORACLE_JAVA), "-preScript", "OracleTypes.java", f"apply={work / 'apply.txt'}",
           f"files={work / 'files.txt'}", f"out={out}", "-deleteProject", "-log", str(work / "ghidra.log")]
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    shutil.rmtree(project, ignore_errors=True)
    if run.returncode != 0:
        raise SystemExit(f"Ghidra failed:\n{run.stdout[-3000:]}")
    return out


def lines(path: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def records(path: pathlib.Path, own: str) -> dict:
    """A dump by kind and path, the archive's own name as source written the same for both."""
    out = {}
    for r in lines(path):
        if r.get("source_archive") == own:
            r["source_archive"] = "<this archive>"
        out[(r["t"], r.get("path"))] = r
    return out


def check(args, install: pathlib.Path, cli: pathlib.Path, work: pathlib.Path, items: list[dict], quiet: bool = False) -> int:
    """Both apply `items` to copies of a new archive; the number of differences."""
    changes = work / "changes.jsonl"
    changes.write_text("".join(json.dumps(i) + "\n" for i in items))
    base = work / "base.gdt"
    base.unlink(missing_ok=True)
    subprocess.run([str(cli), "types", "new", str(base)], check=True)
    theirs, ours = work / "ghidra.gdt", work / "geryon.gdt"
    shutil.copyfile(base, theirs)
    shutil.copyfile(base, ours)
    report = work / "geryon.applied.jsonl"
    report.unlink(missing_ok=True)
    run = subprocess.run([str(cli), "types", "apply", str(ours), str(changes), "-o", str(ours), "--each", "--keep-going", "--report", str(report)],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if run.returncode not in (0, 1) or not report.is_file():
        raise SystemExit(f"geryon-cli types apply failed ({run.returncode}):\n{run.stdout[-2000:]}")
    out = ghidra(install, work, theirs, changes, [theirs, ours])
    show = 0 if quiet else args.show
    problems = 0
    g_outcome, y_outcome = lines(out / "ghidra.applied.jsonl"), lines(report)
    for g, y in zip(g_outcome, y_outcome):
        if g["ok"] != y["ok"]:
            problems += 1
            if problems <= show:
                print(f"item {g['i']} {json.dumps(items[g['i']])[:200]}\n  Ghidra: {g}\n  Geryon: {y}")
    g, y = records(out / "ghidra.jsonl", "ghidra"), records(out / "geryon.jsonl", "geryon")
    g.pop(("archive", None), None)
    y.pop(("archive", None), None)
    only_g, only_y = sorted(g.keys() - y.keys(), key=str), sorted(y.keys() - g.keys(), key=str)
    differing = sorted((k for k in g.keys() & y.keys() if g[k] != y[k]), key=str)
    for k in only_g[:show]:
        print(f"only Ghidra's: {k}")
    for k in only_y[:show]:
        print(f"only Geryon's: {k}")
    for k in differing[:show]:
        print(f"differs: {k}\n  Ghidra: {json.dumps(g[k])[:600]}\n  Geryon: {json.dumps(y[k])[:600]}")
    problems += len(only_g) + len(only_y) + len(differing)
    if not quiet:
        applied = sum(1 for o in g_outcome if o["ok"])
        types = sum(1 for k in g if k[0] == "type")
        print(f"{len(items)} items, {applied} applied by Ghidra, {types} types; {'equal' if problems == 0 else f'{problems} differences'}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, nargs="+", default=[4242], help="One or more seeds, each its own ChangeSet (default 4242)")
    ap.add_argument("--count", type=int, default=200, help="Items in the ChangeSet (default 200)")
    ap.add_argument("--ghidra", help="Ghidra install (default: GHIDRA_INSTALL_DIR or the newest /opt/ghidra_*)")
    ap.add_argument("--cli", type=pathlib.Path, help="geryon-cli (default: the newest build)")
    ap.add_argument("--work", help="Scratch directory (default: ~/.cache/geryon/types-edit-check)")
    ap.add_argument("--show", type=int, default=5, help="Differences shown (default 5)")
    ap.add_argument("--changes", type=pathlib.Path, help="Apply this ChangeSet instead of a random one")
    ap.add_argument("--bisect", action="store_true", help="Find the shortest run of items, from the first, whose results differ")
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    global FROM
    shipped = install / "Ghidra" / "Features" / "Base" / "data" / "typeinfo" / "generic" / "generic_clib_64.gdt"
    FROM = str(shipped) if shipped.exists() else ""
    cli = args.cli or default_cli()
    work = work_root(args.work, "types-edit-check")
    if len(args.seed) > 1:
        if args.changes or args.bisect:
            raise SystemExit("--changes and --bisect take one seed")
        failed = []
        for seed in args.seed:
            print(f"seed {seed}:", end=" ", flush=True)
            if check(args, install, cli, work, change_set(random.Random(seed), args.count)):
                failed.append(seed)
        if failed:
            print(f"seeds that differ: {' '.join(map(str, failed))}")
        return 1 if failed else 0
    args.seed = args.seed[0]
    if args.changes:
        items = lines(args.changes)
    else:
        items = change_set(random.Random(args.seed), args.count)
    if args.bisect:
        # The shortest run of items from the first whose results differ.
        if check(args, install, cli, work, items, quiet=True) == 0:
            print("equal: nothing to bisect")
            return 0
        lo, hi = 0, len(items)
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if check(args, install, cli, work, items[:mid], quiet=True):
                hi = mid
            else:
                lo = mid
        print(f"the first {hi} items differ, the first {lo} don't: item {hi - 1} is {json.dumps(items[hi - 1])}")
        (work / "bisected.jsonl").write_text("".join(json.dumps(i) + "\n" for i in items[:hi]))
        check(args, install, cli, work, items[:hi])
        return 1
    print(f"{args.changes.name}:" if args.changes else f"seed {args.seed}:", end=" ")
    return 1 if check(args, install, cli, work, items) else 0


if __name__ == "__main__":
    sys.exit(main())
