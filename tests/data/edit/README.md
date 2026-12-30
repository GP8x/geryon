`avr-register-reference.jsonl`: the first 394 edits of an edit-check run (`tools/oracle/edit-check.py
--compiler-spec`, seed 5) on the corpus program `binary-avr-elf-ea271c24/O2g-exe/globals_data.bin`,
as `geryon-cli edit` reads them: random edits, Set Compiler Spec to iarV1 at edit 200, and
last a decompiler rename that commits a local in R21R20, a register AVR maps into memory at mem:14.
Ghidra adds a WRITE reference to it from code:111c (HighFunctionDBUtil.createLocalVariable);
changeset_test replays them and checks Geryon does too.
