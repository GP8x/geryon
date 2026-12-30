add_library(geryon_listing
  src/annotations.cc
  src/context.cc
  src/dump.cc
  src/fields_comments.cc
  src/fields_function.cc
  src/fields_labels.cc
  src/fields.cc
  src/format.cc
  src/layout.cc
  src/model.cc
  src/pcode.cc
  src/patches.cc
  src/provenance.cc
  src/selection.cc
  src/text.cc)
add_library(geryon::listing ALIAS geryon_listing)
target_include_directories(geryon_listing PUBLIC include PRIVATE src)
target_link_libraries(geryon_listing PUBLIC geryon::base geryon::compat geryon::program PRIVATE geryon::demangle geryon::tomlplusplus)
geryon_target_defaults(geryon_listing)
