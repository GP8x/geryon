# Code shared by every Geryon executable.
add_library(geryon_app_common doctor.cc ghidra_preferences.cc recent_projects.cc sandbox_probe.cc settings_registry.cc)
add_library(geryon::app_common ALIAS geryon_app_common)
target_include_directories(geryon_app_common PUBLIC include PRIVATE .)
target_link_libraries(geryon_app_common PUBLIC geryon::settings geryon::project PRIVATE geryon::ai geryon::analysis geryon::compare geryon::compat geryon::db geryon::decomp geryon::fallback geryon::ghidra_env geryon::importer geryon::lang geryon::ui_core)
geryon_target_defaults(geryon_app_common)
