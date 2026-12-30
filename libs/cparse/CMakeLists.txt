# C preprocessing and parsing: Ghidra's PreProcessor and CParser for the
# Ghidra-compatible mode, their lexers translated from the generated Java (gen/,
# tools/ghidra-compat/javacc.py), the parsers ported; types built through geryon::edit.
add_library(geryon_cparse
  src/c17/builder.cc
  src/c17/lexer.cc
  src/c17/preprocessor.cc
  src/c17/standard.cc
  src/c17/parser.cc
  src/c17/types.cc
  src/c_parser.cc
  src/define_table.cc
  src/expression_evaluator.cc
  src/gen/cp_token_manager.cc
  src/gen/pp_token_manager.cc
  src/ghidra_preprocessor.cc
  src/javacc.cc
  src/jlang.cc
  src/parse_front.cc
  src/parse_job.cc
  src/parser_profiles.cc
  src/predefines.cc)
add_library(geryon::cparse ALIAS geryon_cparse)
target_include_directories(geryon_cparse PUBLIC include PRIVATE src)
target_link_libraries(geryon_cparse PUBLIC geryon::base PRIVATE geryon::edit)
geryon_target_defaults(geryon_cparse)
