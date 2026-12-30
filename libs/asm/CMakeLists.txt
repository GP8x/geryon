# Ghidra's assembler, ported: a line of assembly to an instruction's bytes for
# any SLEIGH language, as Ghidra's SleighAssembler gives them.
add_library(geryon_asm
  src/assembler.cc
  src/context_graph.cc
  src/grammar.cc
  src/java.cc
  src/masked_long.cc
  src/model.cc
  src/model_from_sla.cc
  src/oracle.cc
  src/parser.cc
  src/pattern_block.cc
  src/records.cc
  src/resolver.cc
  src/solver.cc)
add_library(geryon::asm ALIAS geryon_asm)
target_include_directories(geryon_asm PUBLIC include PRIVATE src)
target_link_libraries(geryon_asm PUBLIC geryon::base geryon::lang geryon::program PRIVATE geryon::ghidra_sla)
geryon_target_defaults(geryon_asm)
