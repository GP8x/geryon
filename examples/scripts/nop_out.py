"""Replace an instruction with NOPs (x86).

Patches an instruction away: its bytes become x86's one-byte NOP and are disassembled again, in
one transaction. The instruction is the one at the cursor in the application, or at an address
given after the program on the command line. Other processors have other NOPs: change the byte.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]
where = sys.argv[3] if len(sys.argv) > 3 else gy.here
insn = p.instructions.at(where) if where is not None else None
if insn is None:
    raise SystemExit("put the cursor on an instruction, or give its address after the program")

start, length, was = insn.address, insn.length, str(insn)
with p.transaction(f"NOP out {was}"):
    p.clear(start, start + length - 1)
    p.memory.write(start, b"\x90" * length)
    p.disassemble(start)
print(f"{start}: {was} -> {length} NOP")

if gy.program is None:
    p.save()
