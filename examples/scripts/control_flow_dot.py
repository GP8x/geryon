"""A function's control flow as a graph.

Writes a function's basic blocks and the ways between them as Graphviz DOT, each block with its
instructions: `dot -Tsvg` draws it. A call doesn't end a block, so the graph is the function's own
flow. In the application the function is the one the cursor is in; on the command line it is
named after the program.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]
where = sys.argv[3] if len(sys.argv) > 3 else gy.here
fn = p.functions.containing(where) if where is not None else None
if fn is None:
    raise SystemExit("put the cursor in a function, or name one after the program")

# How each kind of flow is drawn; what isn't here is a plain edge.
styles = {"CONDITIONAL_JUMP": "color=darkgreen", "FALL_THROUGH": "color=firebrick", "UNCONDITIONAL_JUMP": "color=steelblue"}

print(f'digraph "{fn.name}" {{')
print('  node [shape=box, fontname="monospace", fontsize=10];')
for block in fn.blocks:
    text = "\\l".join(f"{insn.address}  {insn}" for insn in block.instructions).replace('"', '\\"')
    print(f'  "{block.start}" [label="{text}\\l"];')
    for flow, target in block.flows:
        to = next((b for b in block.successors if target in b), None)
        if to is not None:
            print(f'  "{block.start}" -> "{to.start}" [{styles.get(flow, "")}];')
print("}")
