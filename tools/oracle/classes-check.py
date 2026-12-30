#!/usr/bin/env python3
"""Compares two class recovery traces: the reference's and Geryon's.

Usage:
  classes-check.py REFERENCE.jsonl GERYON.jsonl [--fields a,b,...] [--examples N] [--sorted-roles]

Each file is a JSON line a class, as tools/oracle/recover-classes-script.py's GERYON_CLASS_TRACE
writes it for Ghidra and C++ Class Recovery writes it for Geryon. Classes are matched by name; each
field is compared as written (a list's order counts), or, with --sorted-roles, the role lists
(constructors ... cd_functions) as sets. Prints per field how many classes are equal, and the first
differences. Exit 0 when every field asked for is equal in every class.
Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import json
import sys

ROLES = ("constructors", "inlined_constructors", "destructors", "inlined_destructors", "nonthis_destructors", "deleting_destructors",
         "clones", "indeterminate", "indeterminate_inline", "cd_functions")


def load(path: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                out.setdefault(r["class"], r)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("reference")
    ap.add_argument("geryon")
    ap.add_argument("--fields", help="the fields compared (default: all the reference has)")
    ap.add_argument("--examples", type=int, default=3)
    ap.add_argument("--sorted-roles", action="store_true")
    args = ap.parse_args()
    ref, ours = load(args.reference), load(args.geryon)
    fields = args.fields.split(",") if args.fields else [k for k in next(iter(ref.values()), {}) if k != "class"]
    missing = sorted(set(ref) - set(ours))
    extra = sorted(set(ours) - set(ref))
    print(f"classes: reference {len(ref)}, geryon {len(ours)}, missing {len(missing)}, extra {len(extra)}")
    for name in missing[: args.examples]:
        print(f"  missing {name}")
    for name in extra[: args.examples]:
        print(f"  extra {name}")
    ok = not missing and not extra
    both = sorted(set(ref) & set(ours))
    for field in fields:
        equal, shown = 0, 0
        for name in both:
            a, b = ref[name].get(field), ours[name].get(field)
            if args.sorted_roles and field in ROLES and isinstance(a, list) and isinstance(b, list):
                a, b = sorted(a, key=str), sorted(b, key=str)
            if a == b:
                equal += 1
            elif shown < args.examples:
                shown += 1
                print(f"  {field} {name}:\n    reference {json.dumps(a)[:400]}\n    geryon    {json.dumps(b)[:400]}")
        print(f"{field:22} {equal}/{len(both)}")
        ok = ok and equal == len(both)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
