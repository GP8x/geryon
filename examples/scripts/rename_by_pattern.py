"""Rename functions by a pattern.

Renames every function whose name matches a regular expression, by `re.sub`'s rules: by default
Ghidra's `FUN_00401000` becomes `sub_00401000`. A dry run makes the changes without keeping them
and leaves them as a ChangeSet, which is shown before it is applied: all of it, as one step of
undo.
"""
import re
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]
pattern, replacement = sys.argv[3:5] if len(sys.argv) > 4 else (r"^FUN_([0-9a-f]+)$", r"sub_\1")

with p.dry_run(f"Rename {pattern}") as plan:
    for fn in p.functions:
        new_name = re.sub(pattern, replacement, fn.name)
        if new_name != fn.name:
            fn.name = new_name
print(plan)
if len(plan):
    plan.apply()
print(f"renamed: {len(plan)}")

if gy.program is None:
    p.save()
