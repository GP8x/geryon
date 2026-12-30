`op-hashes.txt`: Ghidra 12.2's `new DynamicHash(op, slot, highFunction)` for every op and slot (-1
for the output) of every function of two corpus programs, decompiled with `new DecompileOptions()`
and the syntax tree on: what Force Union Field stores. Each `program` line names the corpus
project and the program; each line after it is the function's entry, the op's address and time,
its opcode, the slot, the hash in hex and the address the hash hangs on. decomp_test computes
`decomp::op_hash` for the same ops and checks it gives the same.
