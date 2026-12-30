"""Who calls a function.

Every call to one function: the caller, where the call is and the instruction there. A call to a
thunk of the function counts as a call to it, so an imported function is asked about by its name
alone, though its thunks have that name too. In the application the function is the one the
cursor is in; on the command line it is named after the program.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]


def itself(fn):
    """The function a thunk goes on to in the end; any other function is itself."""
    while fn.thunked is not None:
        fn = fn.thunked
    return fn


if len(sys.argv) > 3:
    found = p.functions.named(sys.argv[3])
else:
    found = [p.functions.containing(gy.here)] if gy.here is not None else []
targets = {itself(fn) for fn in found if fn is not None}
if not targets:
    raise SystemExit("put the cursor in a function, or name one after the program")

for target in targets:
    for site in target.call_sites:
        caller = site.caller.name if site.caller else "(no function)"
        print(f"{site.address}  {caller:24}  {p.instructions.at(site.address)}")
    print(f"{len(target.call_sites)} calls to {target.full_name}")
