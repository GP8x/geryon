# The graph engine: the model, the analyses, the layouts, edge routing and the export
# writers, with no Qt, so geryon-cli, scripts and tests use it as the view does.
add_library(geryon_graph
  src/analysis.cc
  src/arrange.cc
  src/attributed.cc
  src/digraph.cc
  src/export.cc
  src/flowchart.cc
  src/labels.cc
  src/layered.cc
  src/nested.cc
  src/quality.cc
  src/regions.cc
  src/tiers.cc)
add_library(geryon::graph ALIAS geryon_graph)
target_include_directories(geryon_graph PUBLIC include PRIVATE src)
target_link_libraries(geryon_graph PUBLIC geryon::base)
geryon_target_defaults(geryon_graph)
