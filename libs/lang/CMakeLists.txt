add_library(geryon_lang
  src/language.cc
  src/sleigh.cc)
add_library(geryon::lang ALIAS geryon_lang)
target_include_directories(geryon_lang PUBLIC include PRIVATE src)
target_link_libraries(geryon_lang PUBLIC geryon::base PRIVATE geryon::ghidra_sla)
geryon_target_defaults(geryon_lang)
