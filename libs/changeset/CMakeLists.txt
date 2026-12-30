add_library(geryon_changeset
  src/apply.cc
  src/diff_apply.cc
  src/replace.cc
  src/strings.cc
  src/offset_table.cc
  src/organize.cc
  src/patches.cc
  src/type_session.cc
  src/type_c.cc
  src/enum_session.cc
  src/binary.cc
  src/describe.cc
  src/json.cc
  src/schema.cc
  src/validate.cc
  src/value.cc)
add_library(geryon::changeset ALIAS geryon_changeset)
target_include_directories(geryon_changeset PUBLIC include PRIVATE src)
target_link_libraries(geryon_changeset PUBLIC geryon::base geryon::listing geryon::program geryon::search PRIVATE geryon::analysis geryon::copy geryon::cparse geryon::decomp geryon::diff geryon::edit nlohmann_json::nlohmann_json)
geryon_target_defaults(geryon_changeset)
