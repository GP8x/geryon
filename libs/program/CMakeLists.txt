add_library(geryon_program
  src/address.cc
  src/java_hash_set.cc
  src/address_set.cc
  src/code_units.cc
  src/context_flow.cc
  src/big_float.cc
  src/data.cc
  src/data_types.cc
  src/dynamic_types.cc
  src/dump.cc
  src/type_dump.cc
  src/type_text.cc
  src/functions.cc
  src/instructions.cc
  src/pending_bytes.cc
  src/markup.cc
  src/prototype.cc
  src/pseudo_disassembler.cc
  src/language_change.cc
  src/program.cc
  src/program_context.cc
  src/provenance_records.cc
  src/records.cc
  src/references.cc
  src/resource_types.cc
  src/search.cc
  src/settings.cc
  src/source_languages.cc
  src/registers.cc
  src/symbols.cc)
add_library(geryon::program ALIAS geryon_program)
target_include_directories(geryon_program PUBLIC include PRIVATE src)
target_link_libraries(geryon_program PUBLIC geryon::base geryon::compat geryon::db geryon::lang PRIVATE nlohmann_json::nlohmann_json OpenSSL::Crypto)
geryon_target_defaults(geryon_program)
