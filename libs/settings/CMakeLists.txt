add_library(geryon_settings
  src/builtin.cc
  src/changes.cc
  src/files.cc
  src/history.cc
  src/profile.cc
  src/reference.cc
  src/registry.cc
  src/sections.cc
  src/sections_map.cc
  src/synonyms.cc
  src/spec.cc
  src/store.cc
  src/toml_util.cc
  src/value_words.cc
  src/watch.cc)
add_library(geryon::settings ALIAS geryon_settings)
target_include_directories(geryon_settings PUBLIC include PRIVATE src)
target_link_libraries(geryon_settings PUBLIC geryon::base PRIVATE geryon::tomlplusplus)
geryon_target_defaults(geryon_settings)
