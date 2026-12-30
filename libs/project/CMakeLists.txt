add_library(geryon_project
  src/archive.cc
  src/dump.cc
  src/filesystem.cc
  src/ghidra_preferences.cc
  src/lock.cc
  src/naming.cc
  src/project.cc
  src/project_state.cc
  src/project_settings.cc
  src/properties.cc
  src/recent.cc
  src/user_data.cc
  src/zip.cc
  src/zip_writer.cc)
add_library(geryon::project ALIAS geryon_project)
target_include_directories(geryon_project PUBLIC include PRIVATE src)
target_link_libraries(geryon_project PUBLIC geryon::base geryon::settings PRIVATE geryon::db EXPAT::EXPAT ZLIB::ZLIB nlohmann_json::nlohmann_json)
geryon_target_defaults(geryon_project)
