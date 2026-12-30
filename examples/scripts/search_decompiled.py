"""Search the decompiled C of every function.

Decompiles every function that has code of its own, on every decompiler process, and prints the
lines that match a regular expression: by default, calls to a few functions that are easy to
misuse. Functions the decompiler fails on are reported and skipped.
"""
import re
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]
pattern = re.compile(sys.argv[3] if len(sys.argv) > 3 else r"\b(strcpy|strcat|sprintf|gets)\s*\(")

found = 0
for d in p.decompile_many(fn for fn in p.functions if not fn.is_external and not fn.is_thunk):
    if not d.ok:
        print(f"{d.function.name}: {d.error}", file=sys.stderr)
        continue
    for number, line in enumerate(d.c.splitlines(), 1):
        if pattern.search(line):
            print(f"{d.function.name}:{number}: {line.strip()}")
            found += 1
print(f"{found} lines match")
