# Comparison: functions and programs side by side, Qt-free, for the window,
# scripts and the CLI: the instruction correlation (HashedFunctionAddressCorrelation), Pinning, the
# CFG diff's union graph, the program match, and what Apply writes, as ChangeSet items.
add_library(geryon_compare
  src/apply.cc
  src/compare_settings.cc
  src/correlation.cc
  src/function_diff.cc
  src/graph_diff.cc
  src/match_store.cc
  src/pinning.cc
  src/port.cc
  src/program_match.cc)
add_library(geryon::compare ALIAS geryon_compare)
target_include_directories(geryon_compare PUBLIC include PRIVATE src)
target_link_libraries(geryon_compare PUBLIC geryon::analysis geryon::base geryon::changeset geryon::graph geryon::program geryon::settings PRIVATE geryon::decomp geryon::diff geryon::edit geryon::listing nlohmann_json::nlohmann_json)
geryon_target_defaults(geryon_compare)
