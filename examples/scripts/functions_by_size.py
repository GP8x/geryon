"""Functions, biggest first.

A first look at a program: every function with its size, how many places call it and how many
functions it calls. External functions and thunks have no code of their own, and are left out.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]

functions = [fn for fn in p.functions if not fn.is_external and not fn.is_thunk]
for fn in sorted(functions, key=lambda fn: -fn.size):
    print(f"{fn.address}  {fn.size:6} bytes  {len(fn.call_sites):3} calls in  {len(fn.callees):3} out  {fn.full_name}")
print(f"{len(functions)} functions")
