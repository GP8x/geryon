add_library(geryon_importer src/batch.cc src/fid_populate.cc src/importer.cc src/importer_settings.cc src/ordinals.cc src/packed.cc src/plan.cc src/set_language.cc)
add_library(geryon::importer ALIAS geryon_importer)
target_include_directories(geryon_importer PUBLIC include PRIVATE src)
target_link_libraries(geryon_importer
  PUBLIC geryon::base geryon::compat geryon::db geryon::lang geryon::loaders geryon::project geryon::settings
  PRIVATE geryon::analysis geryon::changeset geryon::edit geryon::listing geryon::program)
geryon_target_defaults(geryon_importer)
