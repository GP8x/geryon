# Program Diff: where two programs differ, kind by kind, as Ghidra's ProgramDiff
# finds it, Qt-free; below the editor, whose Apply (ProgramMerge) works from it.
add_library(geryon_diff
  src/program_diff.cc
  src/type_equivalence.cc)
add_library(geryon::diff ALIAS geryon_diff)
target_include_directories(geryon_diff PUBLIC include PRIVATE src)
target_link_libraries(geryon_diff PUBLIC geryon::base geryon::listing geryon::program)
geryon_target_defaults(geryon_diff)
