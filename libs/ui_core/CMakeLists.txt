# The GUI's model without Qt (themes, keymaps, fuzzy matching, setting specs), so geryon-cli
# and tests use it too.
add_library(geryon_ui_core
  src/ai_surfaces.cc
  src/design.cc
  src/fuzzy.cc
  src/keymap.cc
  src/listing_options.cc
  src/looks.cc
  src/overlay_settings.cc
  src/plurals.cc
  src/runs.cc
  src/tasks.cc
  src/theme.cc
  src/ui_settings.cc)
add_library(geryon::ui_core ALIAS geryon_ui_core)
target_include_directories(geryon_ui_core PUBLIC include PRIVATE src)
target_link_libraries(geryon_ui_core PUBLIC geryon::base geryon::settings PRIVATE geryon::tomlplusplus)
geryon_target_defaults(geryon_ui_core)
