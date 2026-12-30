"""Functions that return a constant.

Reads each function's high p-code, the decompiler's own form of it, and reports those whose every
return gives the same constant: stubs, feature flags, version numbers. High p-code says this
directly, where the instructions would need each processor's conventions: a value is followed
back through the op that defines it, whatever register it was in.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]


def constant(value):
    """The constant a varnode holds, looking back through copies of it; None if it isn't one."""
    while not value.is_constant:
        if value.defn is None or value.defn.opcode != "COPY":
            return None
        value = value.defn.inputs[0]
    return value.offset


for fn in p.functions:
    if fn.is_external or fn.is_thunk:
        continue
    try:
        high = fn.high_pcode()
    except gy.DecompileError as failed:
        print(failed, file=sys.stderr)
        continue
    # A RETURN's first input is where it returns to; the value, if it gives one, is the second.
    returned = {constant(op.inputs[1]) for op in high.ops if op.opcode == "RETURN" and len(op.inputs) > 1}
    if len(returned) == 1 and None not in returned:
        print(f"{fn.address}  {fn.full_name} returns {returned.pop():#x}")
