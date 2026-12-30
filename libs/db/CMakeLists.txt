add_library(geryon_db
  src/btree.cc
  src/buffer_file.cc
  src/chained.cc
  src/database.cc
  src/db_settings.cc
  src/dump.cc
  src/layout.cc
  src/packed.cc
  src/schema.cc
  src/store.cc
  src/tree.cc
  src/versions.cc
  src/writer.cc)
add_library(geryon::db ALIAS geryon_db)
target_include_directories(geryon_db PUBLIC include PRIVATE src)
target_link_libraries(geryon_db PUBLIC geryon::base geryon::compat geryon::settings PRIVATE ZLIB::ZLIB)
geryon_target_defaults(geryon_db)
