"""Strings, and what uses them.

Every defined string with the functions that refer to it: the quickest way to find the code that
prints an error message, or reads a configuration key.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]

for s in p.strings:
    users = sorted({ref.caller.name if ref.caller else str(ref.from_) for ref in p.refs.to(s)})
    print(f"{s.address}  {s.string!r:32}  {', '.join(users) or '-'}")
