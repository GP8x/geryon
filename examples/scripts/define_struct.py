"""Define a structure and apply it.

Defines a structure by its members and applies it to data at an address, clearing what was defined
there, as one step of undo. Defining it again the same gives the one already there, so the script
can be run twice. The address is the cursor's in the application, or given after the program on
the command line.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]
where = sys.argv[3] if len(sys.argv) > 3 else gy.here
if where is None:
    raise SystemExit("put the cursor where the structure goes, or give an address after the program")

with p.transaction("Define pair and apply it"):
    pair = p.types.struct(
        "/recipes/pair",
        [("dword", "first"), ("dword", "second", "the one after it")],
        description="Two numbers, as an example of a structure",
    )
    data = p.data.create(where, pair, clear="all")
print(f"{data.address}: {data.type}, {data.length} bytes")
for member in pair.members:
    print(f"  +{member.offset}  {member.type:8} {member.name}")

if gy.program is None:
    p.save()
