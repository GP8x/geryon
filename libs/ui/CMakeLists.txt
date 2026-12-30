# The GUI's Qt widgets: themes applied, icons, fonts, the window shell.

# Lucide icons compiled in; the rest of resources/icons/lucide stays out of the build.
set(GERYON_ICONS
  arrow-up-from-line file-clock layout-dashboard package-open package-search percent picture-in-picture-2
  archive arrow-down arrow-left arrow-up arrow-up-left case-sensitive external-link import minus pin arrow-right at-sign binary bookmark braces chevron-down chevron-right
  command database equal file file-code folder folder-closed folder-open folder-tree link list list-tree
  package panel-left flask-conical quote regex replace search settings shapes sparkles square-function table tag swatch-book tags text-quote text-search variable x
  app-window bookmark-plus columns-2 columns-3 copy message-square plus redo-2 rotate-ccw rows-2 save square undo-2 zoom-in zoom-out
  circle-stop eraser terminal puzzle scroll-text list-checks plug
  layers list-ordered brackets asterisk type book book-open book-lock file-x folder-plus file-plus chevrons-down-up chevrons-up-down funnel merge
  check circle-check between-horizontal-start copy-plus ungroup group pencil square-pen hash chevron-up corner-down-right refresh-cw sliders-horizontal
  git-pull-request-arrow library phone-incoming phone-outgoing rows-3 superscript rotate-ccw-clock shield-check globe lasso-select text-cursor-input message-square-text box user bot shield-alert notebook-text wrench loader brain hand message-square-plus messages-square zap key-round circle-alert plug
  download upload lock chevron-left files split stamp scan-eye microscope lightbulb triangle-alert octagon-alert list-plus workflow diff git-compare palette network route boxes
  info circle-question-mark circle-x trash maximize-2 minimize-2 house hard-drive monitor folder-up layout-grid chevrons-right chevrons-down
  clock brain git-fork square-arrow-down-left bandage notebook-pen file-output file-input crosshair archive-restore cpu keyboard languages
  save-all arrow-up-to-line arrow-down-to-line pin-off scissors clipboard-paste unlink scan map
  link-2 square-plus combine message-square-x clipboard-copy highlighter code
  list-x remove-formatting check-check pi git-branch pencil-line rotate-ccw star badge-check arrow-left-right corner-up-right scan-search
  ellipsis file-text scale corner-down-left arrow-up-right activity circle-dashed circle-dot circle-slash pause play file-down file-up fingerprint-pattern server map-pin square-dashed-mouse-pointer file-digit grip-vertical eye eye-off
  arrow-down-right arrow-down-wide-narrow brush-cleaning bug circle-minus circle-play fold-vertical forward image-down layers-2 locate move-horizontal
  power rotate-cw ruler settings-2 signature square-minus table-2 unfold-vertical wand message-circle-question-mark)

add_library(geryon_ui STATIC
  src/ai_batch_dialog.cc
  src/ai_changes_panel.cc
  src/ai_commands.cc
  src/ai_facts.cc
  src/ai_graph_work.cc
  src/ai_host.cc
  src/ai_surface.cc
  src/assistant.cc
  src/review_list.cc
  src/review_rows.cc
  src/chat_tools.cc
  src/chat_transcript.cc
  src/answer_blocks.cc
  src/answer_view.cc
  src/change_text.cc
  src/name_chip.cc
  src/answer_cards.cc
  src/brief_tab.cc
  src/answer_objects.hh
  src/assistant_pill.cc
  src/ai_setup_card.cc
  src/ai_trust_card.cc
  src/runs_view.cc
  src/ai_panels.cc
  src/ai_work.cc
  src/archive_document.cc
  src/archive_registry.cc
  src/charset_picker.cc
  src/script_tool_host.cc
  src/mcp_service.cc
  src/component_gallery.cc
  src/components.cc
  src/messages.cc
  src/view_rows.cc
  src/rows.cc
  src/panel_keys.cc
  src/rows_filter.cc
  src/bar_fit.cc
  src/compare/compare_commands.cc
  src/compare/compare_parts.cc
  src/compare/compare_tab.cc
  src/compare/matches_tab.cc
  src/compare/program_diff_view.cc
  src/decompiler/decompiler_compare.cc
  src/decompiler/decompiler_review.cc
  src/decompiler/decompiler_tab.cc
  src/graph/call_graph_tab.cc
  src/graph/graph_bar.cc
  src/graph/data_graph_commands.cc
  src/graph/data_graph_tab.cc
  src/graph/function_graph_tab.cc
  src/graph/graph_ai_commands.cc
  src/graph/graph_tab.cc
  src/graph/pcode_graph_commands.cc
  src/graph/pcode_graph_tab.cc
  src/panels/call_trees_panel.cc
  src/graph/graph_view.cc
  src/listing/row_painter.cc
  src/decompiler/decompiler_view.cc
  src/decompiler/code_export.cc
  src/edit_box.cc
  src/background_copy.cc
  src/form_dialog.cc
  src/in_place_edit.cc
  src/refusal.cc
  src/edit_commands.cc
  src/function_dialog.cc
  src/function_stack_tab.cc
  src/editor_area.cc
  src/editor_tab.cc
  src/analysis_commands.cc
  src/class_recovery.cc
  src/analysis_run.cc
  src/fallback_jobs.cc
  src/fid_commands.cc
  src/fid_dialogs.cc
  src/fid_tab.cc
  src/fonts.cc
  src/indicators.cc
  src/finder_rows.cc
  src/go_to.cc
  src/icons.cc
  src/drop_down.cc
  src/item_menu.cc
  src/import_dialog.cc
  src/keymap/commands.cc
  src/keymap/ghidra_keys.cc
  src/keymap/keymap_manager.cc
  src/listing/field_header.cc
  src/function_strip.cc
  src/value_hints.cc
  src/listing/find_bar.cc
  src/floating_card.cc
  src/listing/hover_popup.cc
  src/listing/hover_cards.cc
  src/listing/layout_manager.cc
  src/listing/listing_view.cc
  src/main_window.cc
  src/rail_fold.cc
  src/native_import_dialog.cc
  src/option_editors.cc
  src/overlays/overlay_paint.cc
  src/overlays/overlays.cc
  src/overlays/overlays_panel.cc
  include/geryon/ui/overlays.hh
  include/geryon/ui/overlays_panel.hh
  src/parse_c_dialog.cc
  src/plurals.cc
  src/signature.cc
  src/words.cc
  src/review_bar.cc
  src/review_tab.cc
  src/notes_tab.cc
  src/proposed_edit.cc
  src/thread_list.cc
  src/run_changes.cc
  src/run_follow.cc
  src/code_ai.cc
  src/command_needs.cc
  src/context_chips.cc
  src/context_chips.hh
  src/new_project_dialog.cc
  src/panels/pcode_panel.cc
  src/panels/instruction_panel.cc
  src/panels/program_panels.cc
  src/panels/symbol_tree_commands.cc
  src/panels/classes_panel.cc
  src/panels/libraries_panel.cc
  src/decompiler_commands.cc
  src/label_commands.cc
  src/panels/program_trees_panel.cc
  src/panels/comments_panel.cc
  src/panels/source_files_panel.cc
  src/panels/property_maps_panel.cc
  src/panels/tags_panel.cc
  src/panels/registers_panel.cc
  src/program_summary_tab.cc
  src/load_libraries_dialog.cc
  src/load_pdb_dialog.cc
  src/set_language_dialog.cc
  src/panels/sarif_panel.cc
  src/panels/search_panel.cc
  src/panels/selection_tables.cc
  src/panels/string_candidates.cc
  src/panels/patches_panel.cc
  src/panels/checksums_panel.cc
  src/offset_table_dialog.cc
  src/export_dialog.cc
  src/listing_pdf.cc
  src/hex/hex_format.cc
  src/hex/hex_view.cc
  src/hex/hex_tab.cc
  src/panels/symbol_tree_panel.cc
  src/panels/data_types_actions.cc
  src/panels/data_types_model.cc
  src/panels/data_types_panel.cc
  src/panels/value_preview_panel.cc
  src/panels/type_preview.cc
  src/panels/type_compare.cc
  src/panels/duplicates_tab.cc
  src/panels/sync_dialog.cc
  src/panels/data_types_sync.cc
  src/panels/data_types_export.cc
  src/panels/table_panel.cc
  src/docks/panel_bar.cc
  src/docks/left_pane.cc
  src/docks/panel_docks.cc
  src/docks/table_footer.cc
  include/geryon/ui/panel_bar.hh
  include/geryon/ui/table_footer.hh
  src/table_export.cc
  src/help_dialogs.cc
  src/data_image.cc
  src/program_document.cc
  src/program_settings.cc
  src/program_tab.cc
  src/project_panel.cc
  src/project_session.cc
  src/resource_files.cc
  src/settings_ai.cc
  src/settings_families.cc
  src/settings_home.cc
  src/card_frame.cc
  src/setting_links.cc
  src/first_run.cc
  src/view_options.cc
  src/settings_editors.cc
  src/settings_keymap.cc
  src/settings_lists.cc
  src/settings_rows.cc
  src/settings_window.cc
  src/system_appearance.cc
  src/task_feeds.cc
  src/task_views.cc
  src/tasks_panel.cc
  src/text_file_tab.cc
  src/container_tab.cc
  src/ghidra_script_dialog.cc
  src/code_editor_tab.cc
  src/type_editor/type_editor_tab.cc
  src/type_editor/evidence_pane.cc
  src/type_editor/evidence_pane.hh
  src/type_editor/evidence_search.cc
  src/type_editor/evidence_search.hh
  src/type_editor/layout_map.cc
  src/type_editor/layout_map.hh
  src/type_editor/bitfield_dialog.cc
  src/type_editor/bitfield_dialog.hh
  src/type_editor/before_after.cc
  src/type_editor/c_view.cc
  src/type_editor/enum_editor_tab.cc
  src/type_editor/function_definition_dialog.cc
  src/type_editor/settings_dialog.cc
  src/type_editor/typedef_dialog.cc
  src/type_editor/before_after.hh
  src/type_editor/c_view.hh
  src/type_editor/copies_bar.cc
  src/c_highlighter.hh
  src/theme/focus.cc
  src/theme/looks.cc
  src/theme/shadow.cc
  src/theme/wordmark.cc
  src/theme/tips.cc
  src/theme/sheet.cc
  src/theme/shell_style.cc
  src/theme_manager.cc
  src/welcome_page.cc
  src/window_chrome.cc
  src/workspace.cc
  include/geryon/ui/ai_batch_dialog.hh
  include/geryon/ui/components.hh
  include/geryon/ui/rows.hh
  include/geryon/ui/wordmark.hh
  include/geryon/ui/call_graph_tab.hh
  include/geryon/ui/data_graph_tab.hh
  include/geryon/ui/function_graph_tab.hh
  include/geryon/ui/hex_tab.hh
  include/geryon/ui/call_trees_panel.hh
  include/geryon/ui/graph_tab.hh
  include/geryon/ui/pcode_graph_tab.hh
  include/geryon/ui/graph_view.hh
  include/geryon/ui/row_painter.hh
  include/geryon/ui/ai_changes_panel.hh
  include/geryon/ui/ai_commands.hh
  include/geryon/ui/ai_host.hh
  include/geryon/ui/ai_surface.hh
  include/geryon/ui/assistant.hh
  include/geryon/ui/review_list.hh
  include/geryon/ui/review_rows.hh
  include/geryon/ui/chat_transcript.hh
  include/geryon/ui/answer_blocks.hh
  include/geryon/ui/answer_view.hh
  include/geryon/ui/answer_cards.hh
  include/geryon/ui/brief_tab.hh
  include/geryon/ui/ai_facts.hh
  include/geryon/ui/code_ai.hh
  include/geryon/ui/plurals.hh
  include/geryon/ui/review_bar.hh
  include/geryon/ui/review_tab.hh
  include/geryon/ui/notes_tab.hh
  include/geryon/ui/proposed_edit.hh
  include/geryon/ui/thread_list.hh
  include/geryon/ui/run_changes.hh
  include/geryon/ui/run_follow.hh
  include/geryon/ui/assistant_pill.hh
  include/geryon/ui/ai_setup_card.hh
  include/geryon/ui/ai_trust_card.hh
  include/geryon/ui/runs_view.hh
  include/geryon/ui/ai_panels.hh
  include/geryon/ui/ai_work.hh
  include/geryon/ui/mcp_service.hh
  include/geryon/ui/script_tool_host.hh
  include/geryon/ui/commands.hh
  include/geryon/ui/decompiler_compare.hh
  include/geryon/ui/decompiler_tab.hh
  include/geryon/ui/decompiler_view.hh
  include/geryon/ui/edit_box.hh
  include/geryon/ui/background_copy.hh
  include/geryon/ui/bar_fit.hh
  include/geryon/ui/form_dialog.hh
  include/geryon/ui/in_place_edit.hh
  include/geryon/ui/edit_commands.hh
  include/geryon/ui/function_dialog.hh
  include/geryon/ui/function_stack_tab.hh
  include/geryon/ui/type_preview.hh
  include/geryon/ui/type_compare.hh
  include/geryon/ui/compare_tab.hh
  include/geryon/ui/matches_tab.hh
  include/geryon/ui/program_diff_view.hh
  include/geryon/ui/duplicates_tab.hh
  include/geryon/ui/copies_bar.hh
  include/geryon/ui/sync_dialog.hh
  include/geryon/ui/editor_area.hh
  include/geryon/ui/editor_tab.hh
  include/geryon/ui/fid_commands.hh
  include/geryon/ui/fid_dialogs.hh
  include/geryon/ui/fid_tab.hh
  include/geryon/ui/analysis_commands.hh
  include/geryon/ui/analysis_run.hh
  include/geryon/ui/fallback_jobs.hh
  include/geryon/ui/field_header.hh
  include/geryon/ui/function_strip.hh
  include/geryon/ui/value_hints.hh
  include/geryon/ui/fonts.hh
  include/geryon/ui/find_bar.hh
  include/geryon/ui/indicators.hh
  include/geryon/ui/finder_rows.hh
  include/geryon/ui/go_to.hh
  include/geryon/ui/floating_card.hh
  include/geryon/ui/hover_cards.hh
  include/geryon/ui/drop_down.hh
  include/geryon/ui/item_menu.hh
  include/geryon/ui/hover_popup.hh
  include/geryon/ui/import_dialog.hh
  include/geryon/ui/keymap_manager.hh
  include/geryon/ui/layout_manager.hh
  include/geryon/ui/listing_view.hh
  include/geryon/ui/main_window.hh
  include/geryon/ui/native_import_dialog.hh
  include/geryon/ui/new_project_dialog.hh
  include/geryon/ui/pcode_panel.hh
  include/geryon/ui/instruction_panel.hh
  include/geryon/ui/program_panels.hh
  include/geryon/ui/sarif_panel.hh
  include/geryon/ui/search_panel.hh
  include/geryon/ui/symbol_tree_panel.hh
  include/geryon/ui/symbol_tree_commands.hh
  include/geryon/ui/program_trees_panel.hh
  include/geryon/ui/classes_panel.hh
  include/geryon/ui/class_recovery.hh
  include/geryon/ui/program_summary_tab.hh
  include/geryon/ui/load_libraries_dialog.hh
  include/geryon/ui/load_pdb_dialog.hh
  include/geryon/ui/set_language_dialog.hh
  include/geryon/ui/table_panel.hh
  include/geryon/ui/parse_c_dialog.hh
  include/geryon/ui/archive_document.hh
  include/geryon/ui/archive_registry.hh
  include/geryon/ui/data_types_panel.hh
  include/geryon/ui/program_document.hh
  include/geryon/ui/program_tab.hh
  include/geryon/ui/project_panel.hh
  include/geryon/ui/project_session.hh
  include/geryon/ui/settings_window.hh
  include/geryon/ui/shell_style.hh
  include/geryon/ui/system_appearance.hh
  include/geryon/ui/task_views.hh
  include/geryon/ui/tasks_panel.hh
  include/geryon/ui/text_file_tab.hh
  include/geryon/ui/container_tab.hh
  include/geryon/ui/code_editor_tab.hh
  include/geryon/ui/ghidra_script_dialog.hh
  include/geryon/ui/help_dialogs.hh
  include/geryon/ui/data_image.hh
  include/geryon/ui/table_export.hh
  include/geryon/ui/type_editor_tab.hh
  include/geryon/ui/enum_editor_tab.hh
  include/geryon/ui/theme_manager.hh
  include/geryon/ui/value_preview_panel.hh
  include/geryon/ui/welcome_page.hh
  include/geryon/ui/window_chrome.hh
  include/geryon/ui/workspace.hh)
add_library(geryon::ui ALIAS geryon_ui)
set_target_properties(geryon_ui PROPERTIES AUTOMOC ON)
target_include_directories(geryon_ui PUBLIC include PRIVATE src)
target_link_libraries(geryon_ui
  PUBLIC geryon::ai geryon::ai_actions geryon::asm geryon::graph geryon::mcp geryon::ui_core geryon::settings geryon::project geryon::fallback geryon::importer geryon::listing geryon::decomp geryon::edit geryon::analysis geryon::compare geryon::diff geryon::search geryon::copy geryon::export geryon::cparse Qt6::Widgets ads::qtadvanceddocking-qt6
  PRIVATE geryon::base geryon::changeset geryon::compat geryon::db geryon::lang geryon::ghidra_env geryon::program Qt6::Svg Qt6::DBus)
geryon_target_defaults(geryon_ui)
# Python in the application: the interpreter's thread and the console.
if(GERYON_BUILD_SCRIPTING)
  target_sources(geryon_ui PRIVATE
    src/extensions.cc
    src/python_analyzer.cc
    src/panels/python_panel.cc
    src/panels/script_manager_panel.cc
    src/panels/script_output_panel.cc
    src/script_dialogs.cc
    src/script_editor.cc
    src/script_environment.cc
    src/script_host.cc
    src/overlays/script_overlays.cc
    include/geryon/ui/extensions.hh
    include/geryon/ui/python_analyzer.hh
    include/geryon/ui/python_panel.hh
    include/geryon/ui/script_dialogs.hh
    include/geryon/ui/script_editor.hh
    include/geryon/ui/script_environment.hh
    include/geryon/ui/script_host.hh
    include/geryon/ui/script_manager_panel.hh
    include/geryon/ui/script_output_panel.hh)
  target_link_libraries(geryon_ui PUBLIC geryon::script geryon::changeset)
  target_compile_definitions(geryon_ui PUBLIC GERYON_SCRIPTING)
  # The bundled example scripts and the stubs an editor reads, where a build from the tree finds them: only
  # in the two files that read them, so that all the others compile the same wherever the tree lies.
  set_source_files_properties(src/panels/script_manager_panel.cc PROPERTIES COMPILE_DEFINITIONS
    "GERYON_SOURCE_EXAMPLE_SCRIPTS=\"${PROJECT_SOURCE_DIR}/examples/scripts\"")
  set_source_files_properties(src/script_editor.cc PROPERTIES COMPILE_DEFINITIONS "GERYON_BUILD_STUBS_DIR=\"${GERYON_STUBS}\"")
  # The Python the stubs are for.
  target_compile_definitions(geryon_ui PRIVATE GERYON_PYTHON_MAJOR_MINOR="${Python_VERSION_MAJOR}.${Python_VERSION_MINOR}")
  add_dependencies(geryon_ui geryon_wheel)
endif()

set(_res "${PROJECT_SOURCE_DIR}/resources")
file(GLOB _data_files RELATIVE "${_res}" "${_res}/themes/*.toml" "${_res}/keymaps/*.toml" "${_res}/starting-points/*.toml")
set(_icon_files "")
foreach(name IN LISTS GERYON_ICONS)
  set(_svg "${_res}/icons/lucide/icons/${name}.svg")
  if(NOT EXISTS "${_svg}")
    message(FATAL_ERROR "GERYON_ICONS: no Lucide icon named ${name}")
  endif()
  set_source_files_properties("${_svg}" PROPERTIES QT_RESOURCE_ALIAS "icons/lucide/${name}.svg")
  list(APPEND _icon_files "${_svg}")
endforeach()
# Geryon's own icons for its views (icon("view-listing") and so on).
foreach(name listing decompiler function-graph bytes references memory-map)
  set_source_files_properties("${_res}/icons/views/${name}.svg" PROPERTIES QT_RESOURCE_ALIAS "icons/views/${name}.svg")
  list(APPEND _icon_files "${_res}/icons/views/${name}.svg")
endforeach()
# Geryon's own icon for its windows, as PNGs: at 16 and 22 a simpler drawing (the lens over two or
# three blocks) that stays sharp that small; from 24 up drawn from icons/geryon.svg, since Qt's SVG
# renderer before 6.7 leaves out the icon's blur.
foreach(size 16 22 24 32 48 64 128 256)
  set_source_files_properties("${_res}/icons/geryon/${size}.png" PROPERTIES QT_RESOURCE_ALIAS "icons/geryon-${size}.png")
  list(APPEND _icon_files "${_res}/icons/geryon/${size}.png")
endforeach()
set(_font_files "")
foreach(f JetBrainsMono-Variable.ttf JetBrainsMono-Italic-Variable.ttf OFL.txt)
  set(_file "${_res}/fonts/JetBrainsMono/${f}")
  set_source_files_properties("${_file}" PROPERTIES QT_RESOURCE_ALIAS "fonts/${f}")
  list(APPEND _font_files "${_file}")
endforeach()
# gy's scripting reference, shown by help.scripting (Ghidra's Ghidra API Help).
file(GLOB _scripting_docs "${PROJECT_SOURCE_DIR}/docs/reference/scripting/*.md")
foreach(_doc IN LISTS _scripting_docs)
  get_filename_component(_doc_name "${_doc}" NAME)
  set_source_files_properties("${_doc}" PROPERTIES QT_RESOURCE_ALIAS "docs/scripting/${_doc_name}")
endforeach()
list(TRANSFORM _data_files PREPEND "${_res}/")
qt_add_resources(geryon_ui geryon_resources
  PREFIX "/geryon"
  BASE "${_res}"
  FILES ${_data_files} ${_icon_files} ${_font_files} ${_scripting_docs})
