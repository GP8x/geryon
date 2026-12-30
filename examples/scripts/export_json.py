"""Export a program's functions and strings as JSON.

What another tool usually wants of a program: its functions with their addresses, sizes,
signatures and callees, and its strings. Addresses are written as Ghidra shows them, which says
which address space one is in where that isn't the program's own. It goes to standard output, so
on the command line `geryon-cli run export_json.py project.gpr /program > program.json` keeps it.
"""
import json
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]

exported = {
    "program": p.name,
    "language": p.language,
    "image_base": str(p.image_base),
    "functions": [
        {
            "name": fn.full_name,
            "address": str(fn.address),
            "size": fn.size,
            "signature": fn.signature,
            "calls": [callee.full_name for callee in fn.callees],
        }
        for fn in p.functions
        if not fn.is_external
    ],
    "strings": [{"address": str(s.address), "text": s.string} for s in p.strings],
}
json.dump(exported, sys.stdout, indent=2)
print()
