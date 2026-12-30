"""Find a byte pattern.

Searches initialized memory for bytes given as hex, where `?` stands for any half of a byte, and
says which function each match is in. The default is the usual start of an x86-64 function, so
matches outside any function are code that isn't one yet. The pattern follows the program on
the command line; quote it if it has spaces.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]
pattern = sys.argv[3] if len(sys.argv) > 3 else "55 48 89 e5"   # PUSH RBP / MOV RBP,RSP

found = 0
for address in p.memory.search(pattern):
    fn = p.functions.containing(address)
    where = f"{fn.name}+{address - fn.address:#x}" if fn is not None else "(no function)"
    print(f"{address}  {where}")
    found += 1
print(f"{found} matches of {pattern}")
