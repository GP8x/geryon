#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::ui {

namespace keys {
/// "system" follows the system's light/dark preference (theme_dark / theme_light);
/// anything else is a theme id.
inline constexpr settings::Key<std::string> theme{"appearance.theme"};
inline constexpr settings::Key<std::string> theme_dark{"appearance.theme_dark"};
inline constexpr settings::Key<std::string> theme_light{"appearance.theme_light"};
/// "system", "theme" (the theme's own ui.accent) or #RRGGBB.
inline constexpr settings::Key<std::string> accent{"appearance.accent"};
inline constexpr settings::Key<settings::StringList> theme_dirs{"appearance.theme_dirs"};
/// "bundled" (JetBrains Mono), "system" (fontconfig's monospace) or "custom".
inline constexpr settings::Key<std::string> code_font_source{"appearance.code_font.source"};
inline constexpr settings::Key<std::string> code_font_family{"appearance.code_font.family"};
inline constexpr settings::Key<double> code_font_size{"appearance.code_font.size"};
inline constexpr settings::Key<std::int64_t> code_font_weight{"appearance.code_font.weight"};
inline constexpr settings::Key<double> code_font_line_spacing{"appearance.code_font.line_spacing"};
inline constexpr settings::Key<bool> code_font_ligatures{"appearance.code_font.ligatures"};
/// Points; 0 keeps the system's UI font size.
inline constexpr settings::Key<double> ui_font_size{"appearance.ui_font.size"};
/// The rounding of panels, tabs, rows and fields, in pixels.
inline constexpr settings::Key<std::int64_t> corner_radius{"appearance.corner_radius"};
/// Whether Alt's letters are underlined in menus, buttons and labels (off).
inline constexpr settings::Key<bool> mnemonic_underlines{"appearance.mnemonic_underlines"};
inline constexpr settings::Key<std::string> motion{"appearance.motion"};
inline constexpr settings::Key<std::string> density{"appearance.density"};
/// The keymap preset (ghidra, ida, binary-ninja, or a user keymap's id).
inline constexpr settings::Key<std::string> keymap{"input.keymap"};
inline constexpr settings::Key<settings::StringList> keymap_dirs{"input.keymap_dirs"};
/// Reopen the last project at start-up (session restore).
inline constexpr settings::Key<bool> reopen_project{"session.reopen_project"};
/// "standard" or "ghidra", the mode headers that aren't one of Ghidra's shipped profiles parse in.
inline constexpr settings::Key<std::string> parser_mode{"parser.mode"};
/// Parse C Source's remembered choices: the profile (its name, "user:" or "shipped:" before it)
/// and the target ("program", "file" or "project").
inline constexpr settings::Key<std::string> parser_last_profile{"parser.last_profile"};
inline constexpr settings::Key<std::string> parser_target{"parser.target"};
/// Flag a profile's files and include paths that aren't there before a parse.
inline constexpr settings::Key<bool> parser_check_paths{"parser.check_paths"};
/// The standards mode's, as cparse::StandardSettings has them.
inline constexpr settings::Key<std::string> parser_predefined{"parser.standard.predefined"};
inline constexpr settings::Key<std::string> parser_sizes{"parser.standard.sizes"};
inline constexpr settings::Key<std::int64_t> parser_error_limit{"parser.standard.error_limit"};
inline constexpr settings::Key<bool> parser_apply_with_errors{"parser.standard.apply_with_errors"};
inline constexpr settings::Key<bool> parser_compiler_layouts{"parser.standard.compiler_layouts"};
inline constexpr settings::Key<bool> parser_categories{"parser.standard.categories_by_header"};
inline constexpr settings::Key<bool> parser_functions_category{"parser.standard.functions_category"};
inline constexpr settings::Key<bool> parser_defines{"parser.standard.defines"};
inline constexpr settings::Key<bool> parser_name_function_objects{"parser.standard.name_function_objects"};
inline constexpr settings::Key<bool> parser_rename_typedef_enums{"parser.standard.rename_typedef_enums"};
inline constexpr settings::Key<bool> parser_write_output{"parser.standard.write_output"};
inline constexpr settings::Key<std::string> parser_includes_case{"parser.standard.includes_case"};
/// The Container tab's.
inline constexpr settings::Key<bool> container_preview_images{"container.preview.images"};
inline constexpr settings::Key<std::int64_t> container_preview_whole_mb{"container.preview.whole_mb"};
/// The Data Types panel's.
inline constexpr settings::Key<settings::StringList> data_types_archive_paths{"data_types.archive_paths"};
inline constexpr settings::Key<std::int64_t> data_types_recent_count{"data_types.recent_count"};
inline constexpr settings::Key<bool> data_types_open_referenced{"data_types.open_referenced"};
inline constexpr settings::Key<bool> data_types_sync_refresh_on_open{"data_types.sync.refresh_on_open"};
inline constexpr settings::Key<bool> data_types_preview{"data_types.preview.show"};
inline constexpr settings::Key<bool> data_types_preview_offsets{"data_types.preview.offsets"};
inline constexpr settings::Key<bool> data_types_preview_sizes{"data_types.preview.sizes"};
inline constexpr settings::Key<bool> data_types_preview_hex{"data_types.preview.hex"};
inline constexpr settings::Key<std::string> data_types_filter_mode{"data_types.filter.mode"};
inline constexpr settings::Key<bool> data_types_filter_case{"data_types.filter.case"};
inline constexpr settings::Key<bool> data_types_filter_name_only{"data_types.filter.name_only"};
inline constexpr settings::Key<bool> data_types_filter_members{"data_types.filter.members"};
inline constexpr settings::Key<settings::StringList> data_types_kinds{"data_types.filter.kinds"};
inline constexpr settings::Key<settings::StringList> data_types_typedef_kinds{"data_types.filter.typedef_kinds"};
inline constexpr settings::Key<bool> data_types_counts{"data_types.category_counts"};
inline constexpr settings::Key<settings::StringList> data_types_favorites{"data_types.favorites"};
inline constexpr settings::Key<std::string> data_types_conflict_mode{"data_types.conflict_mode"};
/// Export C Header's.
inline constexpr settings::Key<bool> data_types_export_compilable{"data_types.export.compilable"};
inline constexpr settings::Key<std::string> data_types_export_reserved_prefix{"data_types.export.reserved_prefix"};
inline constexpr settings::Key<bool> data_types_export_one_file{"data_types.export.one_file"};
inline constexpr settings::Key<std::string> data_types_export_directory{"data_types.export.directory"};
/// The Data Type Preview's.
inline constexpr settings::Key<bool> value_preview_hover{"data_type_preview.hover"};
inline constexpr settings::Key<std::int64_t> value_preview_hover_rows{"data_type_preview.hover_rows"};
inline constexpr settings::Key<std::int64_t> value_preview_max_length{"data_type_preview.max_length"};
inline constexpr settings::Key<std::int64_t> value_preview_array_elements{"data_type_preview.array_elements"};
inline constexpr settings::Key<bool> value_preview_offsets{"data_type_preview.offset_column"};
inline constexpr settings::Key<bool> value_preview_bytes{"data_type_preview.bytes_column"};
/// Its "As code" groups (Ghidra's Disassembled View): how many instructions they decode, 0 for
/// none, and whether the hover shows them too.
inline constexpr settings::Key<std::int64_t> value_preview_code_lines{"data_type_preview.code_lines"};
inline constexpr settings::Key<bool> value_preview_hover_code{"data_type_preview.hover_code"};
/// Auto Create Structure's.
inline constexpr settings::Key<std::int64_t> auto_structure_call_depth{"data_types.auto_structure.call_depth"};
inline constexpr settings::Key<std::int64_t> auto_structure_cut_off{"data_types.auto_structure.cut_off"};
inline constexpr settings::Key<std::string> auto_structure_category{"data_types.auto_structure.category"};
inline constexpr settings::Key<std::string> auto_structure_name{"data_types.auto_structure.name"};
inline constexpr settings::Key<bool> auto_structure_class_for_this{"data_types.auto_structure.class_for_this"};
/// The evidence view's.
inline constexpr settings::Key<std::int64_t> evidence_functions{"data_types.evidence.functions"};
inline constexpr settings::Key<std::int64_t> evidence_call_depth{"data_types.evidence.call_depth"};
inline constexpr settings::Key<std::int64_t> evidence_cut_off{"data_types.evidence.cut_off"};
inline constexpr settings::Key<std::int64_t> evidence_instances{"data_types.evidence.instances"};
inline constexpr settings::Key<bool> evidence_straddling{"data_types.evidence.conflicts.straddling"};
inline constexpr settings::Key<bool> evidence_past_end{"data_types.evidence.conflicts.past_end"};
inline constexpr settings::Key<bool> evidence_kind{"data_types.evidence.conflicts.kind"};
inline constexpr settings::Key<bool> evidence_in_table{"data_types.evidence.in_table"};
inline constexpr settings::Key<bool> evidence_in_map{"data_types.evidence.in_map"};
/// The Duplicates view's.
inline constexpr settings::Key<bool> duplicates_across_categories{"data_types.duplicates.across_categories"};
inline constexpr settings::Key<bool> duplicates_fill_names{"data_types.duplicates.fill_names"};
inline constexpr settings::Key<bool> duplicates_plain_name{"data_types.duplicates.plain_name"};
/// A field renamed in a type with copies: ask (the bar), always or never.
inline constexpr settings::Key<std::string> rename_in_copies{"data_types.rename_in_copies"};
inline constexpr settings::Key<std::string> data_types_capture_category{"data_types.capture.category"};
inline constexpr settings::Key<std::string> data_types_apply_source{"data_types.apply_functions.source"};
inline constexpr settings::Key<bool> data_types_apply_always_replace{"data_types.apply_functions.always_replace"};
inline constexpr settings::Key<bool> data_types_apply_bookmarks{"data_types.apply_functions.bookmarks"};
// The type editors.
inline constexpr settings::Key<bool> type_editor_hex{"data_types.editor.hex"};
inline constexpr settings::Key<bool> type_editor_gaps{"data_types.editor.gaps"};
inline constexpr settings::Key<bool> type_editor_colors{"data_types.editor.colors"};
inline constexpr settings::Key<bool> type_editor_apply_as_you_type{"data_types.editor.apply_as_you_type"};
inline constexpr settings::Key<bool> type_editor_review{"data_types.editor.review_apply"};
inline constexpr settings::Key<bool> type_editor_map{"data_types.editor.map"};
inline constexpr settings::Key<bool> type_editor_c_view{"data_types.editor.c_view"};
inline constexpr settings::Key<bool> type_editor_evidence{"data_types.editor.evidence"};
inline constexpr settings::Key<std::int64_t> type_editor_array_rows{"data_types.editor.array_rows"};
/// A text file bigger than this many megabytes shows the lines around the one asked for.
inline constexpr settings::Key<std::int64_t> text_view_whole_mb{"ui.text_view.whole_mb"};
/// What comes back of a project's programs: lazy, all or none.
inline constexpr settings::Key<std::string> restore_programs{"session.restore_programs"};
/// Where programs open (tab or window), whether a program's views share their cursor, and a new
/// window's first layout (copy or default).
inline constexpr settings::Key<std::string> open_programs_in{"windows.open_programs_in"};
inline constexpr settings::Key<bool> link_cursors{"windows.link_cursors"};
/// A window's decompiler opens beside the first program it shows.
inline constexpr settings::Key<bool> decompiler_beside{"windows.decompiler_beside_listing"};
inline constexpr settings::Key<bool> tab_kind_prefix{"ui.tabs.kind_prefix"};
inline constexpr settings::Key<bool> custom_title_bar{"windows.custom_title_bar"};
inline constexpr settings::Key<std::string> new_window_layout{"windows.new_window_layout"};
/// The shell's customizable parts, as command ids ("-" separates menu groups).
inline constexpr settings::Key<settings::StringList> menu_project{"ui.menu.project"};
inline constexpr settings::Key<settings::StringList> menu_edit{"ui.menu.edit"};
inline constexpr settings::Key<settings::StringList> menu_view{"ui.menu.view"};
inline constexpr settings::Key<settings::StringList> menu_select{"ui.menu.select"};
inline constexpr settings::Key<settings::StringList> menu_search{"ui.menu.search"};
inline constexpr settings::Key<settings::StringList> menu_tools{"ui.menu.tools"};
inline constexpr settings::Key<settings::StringList> menu_analysis{"ui.menu.analysis"};
inline constexpr settings::Key<settings::StringList> menu_help{"ui.menu.help"};
inline constexpr settings::Key<bool> analysis_ask_on_open{"analysis.ask_on_open"};
inline constexpr settings::Key<bool> analysis_ghidra_gaps{"analysis.ghidra_gaps"};
inline constexpr settings::Key<bool> analysis_save_before_ghidra{"analysis.save_before_ghidra"};
inline constexpr settings::Key<bool> analysis_after_edits{"analysis.after_edits"};
/// The context menus, and the listing's mouse gestures on top of the keymap's. The code views'
/// are one per kind of thing clicked, each ending with ui.menu.item.all.
inline constexpr settings::Key<settings::StringList> menu_item_function{"ui.menu.item.function"};
inline constexpr settings::Key<settings::StringList> menu_item_reference{"ui.menu.item.reference"};
inline constexpr settings::Key<settings::StringList> menu_item_label{"ui.menu.item.label"};
inline constexpr settings::Key<settings::StringList> menu_item_variable{"ui.menu.item.variable"};
inline constexpr settings::Key<settings::StringList> menu_item_constant{"ui.menu.item.constant"};
inline constexpr settings::Key<settings::StringList> menu_item_instruction{"ui.menu.item.instruction"};
inline constexpr settings::Key<settings::StringList> menu_item_data{"ui.menu.item.data"};
inline constexpr settings::Key<settings::StringList> menu_item_undefined{"ui.menu.item.undefined"};
inline constexpr settings::Key<settings::StringList> menu_item_type{"ui.menu.item.type"};
inline constexpr settings::Key<settings::StringList> menu_item_field{"ui.menu.item.field"};
inline constexpr settings::Key<settings::StringList> menu_item_comment{"ui.menu.item.comment"};
inline constexpr settings::Key<settings::StringList> menu_item_selection{"ui.menu.item.selection"};
inline constexpr settings::Key<settings::StringList> menu_item_line{"ui.menu.item.line"};
inline constexpr settings::Key<settings::StringList> menu_item_all{"ui.menu.item.all"};
inline constexpr settings::Key<settings::StringList> menu_panel{"ui.menu.panel"};
inline constexpr settings::Key<std::int64_t> go_to_width{"ui.go_to_width"};
inline constexpr settings::Key<std::int64_t> flow_arrow_width{"listing.flow_arrow_width"};
inline constexpr settings::Key<settings::StringList> rail_tools{"ui.rail.tools"};
inline constexpr settings::Key<bool> panel_single_click{"panels.single_click"};
inline constexpr settings::Key<bool> panel_symbol_colors{"panels.symbol_colors"};
/// Export Table…: its format, which rows, the header line, and the folder it starts in.
inline constexpr settings::Key<std::string> export_format{"panels.export.format"};
inline constexpr settings::Key<std::string> export_rows{"panels.export.rows"};
inline constexpr settings::Key<bool> export_header{"panels.export.header"};
inline constexpr settings::Key<std::string> export_directory{"panels.export.directory"};
inline constexpr settings::Key<settings::StringList> menu_tab{"ui.menu.tab"};
inline constexpr settings::Key<settings::StringList> mouse_listing{"input.mouse.listing"};
inline constexpr settings::Key<settings::StringList> header_commands{"ui.header.commands"};
/// Panel ids, in rail order; panels left out have no rail button (the View menu still has them).
inline constexpr settings::Key<settings::StringList> rail_panels{"ui.rail.panels"};
/// What a panel's command does: focus_then_hide opens and focuses it, hiding it only
/// when it has the focus already; toggle opens or hides it.
inline constexpr settings::Key<std::string> panel_command{"ui.panel_command"};
/// Status bar items: project, tasks, location.
inline constexpr settings::Key<settings::StringList> statusbar_items{"ui.statusbar.items"};
/// What the status bar's location item says of the cursor: address, symbol_offset (the
/// function or label and the offset from it), file_offset (the imported file's), field.
inline constexpr settings::Key<settings::StringList> statusbar_location{"ui.statusbar.location"};
/// What a code view's options (the sliders button on its tab row) show: settings, by key, in order.
inline constexpr settings::Key<settings::StringList> view_options_listing{"ui.view_options.listing"};
inline constexpr settings::Key<settings::StringList> view_options_decompiler{"ui.view_options.decompiler"};
inline constexpr settings::Key<settings::StringList> view_options_function_graph{"ui.view_options.function_graph"};
inline constexpr settings::Key<settings::StringList> view_options_call_graph{"ui.view_options.call_graph"};
inline constexpr settings::Key<settings::StringList> view_options_hex{"ui.view_options.hex"};
/// Hovers in the listing: previews of links' targets and scalars' forms.
inline constexpr settings::Key<bool> hover_enabled{"listing.hover.enabled"};
inline constexpr settings::Key<std::chrono::milliseconds> hover_delay{"listing.hover.delay"};
inline constexpr settings::Key<std::int64_t> hover_lines{"listing.hover.lines"};
/// Ghidra's Source Map hover (Browser Popups): a Source Map entry's full path and line.
inline constexpr settings::Key<bool> hover_source_map{"listing.hover.source_map"};
/// Each hover kind on its own (Ghidra's Listing Popups): the Address field's facts, a link's
/// preview, a scalar's forms, a data type's C and values.
inline constexpr settings::Key<bool> hover_address{"listing.hover.address"};
inline constexpr settings::Key<bool> hover_references{"listing.hover.references"};
inline constexpr settings::Key<bool> hover_scalars{"listing.hover.scalars"};
inline constexpr settings::Key<bool> hover_types{"listing.hover.types"};
/// Limited flow selections: which flows they follow (Ghidra's Selection by Flow).
inline constexpr settings::Key<bool> flow_computed_call{"select.flow.computed_call"};
inline constexpr settings::Key<bool> flow_conditional_call{"select.flow.conditional_call"};
inline constexpr settings::Key<bool> flow_unconditional_call{"select.flow.unconditional_call"};
inline constexpr settings::Key<bool> flow_computed_jump{"select.flow.computed_jump"};
inline constexpr settings::Key<bool> flow_conditional_jump{"select.flow.conditional_jump"};
inline constexpr settings::Key<bool> flow_unconditional_jump{"select.flow.unconditional_jump"};
inline constexpr settings::Key<bool> flow_pointers{"select.flow.pointers"};
/// Highlights: the cursor's token everywhere it shows, and pinned ones.
inline constexpr settings::Key<bool> highlight_auto{"listing.highlight.auto"};
inline constexpr settings::Key<bool> highlight_scoped_registers{"listing.highlight.scoped_registers"};
inline constexpr settings::Key<std::string> highlight_pin_click{"listing.highlight.pin_click"};
/// Field layouts: the one in use, and the header strip that edits it.
inline constexpr settings::Key<std::string> layout_preset{"listing.layout.preset"};
inline constexpr settings::Key<bool> field_header_show{"listing.field_header.show"};
/// The address column as wide as the program's addresses.
inline constexpr settings::Key<bool> fit_address_column{"listing.layout.fit_address"};
/// Raw p-code: the listing's PCode field and the P-code panel.
inline constexpr settings::Key<bool> pcode_show{"listing.pcode.show"};
/// Functions show their variables unless this is off (Show Function Variables by Default).
inline constexpr settings::Key<bool> listing_variables_shown{"listing.variables.shown"};
/// The decompiler's cursor moves the listing's (Ghidra's Decompiler Outgoing Events).
inline constexpr settings::Key<bool> decompiler_follow_out{"decompiler.follow_out"};
/// The decompiler's map of a function taller than the view, down its right edge.
inline constexpr settings::Key<bool> decompiler_minimap{"decompiler.minimap"};
inline constexpr settings::Key<bool> pcode_raw{"listing.pcode.raw"};
inline constexpr settings::Key<std::int64_t> pcode_max_lines{"listing.pcode.max_lines"};
inline constexpr settings::Key<std::string> pcode_panel_variant{"panels.pcode.variant"};
inline constexpr settings::Key<bool> pcode_panel_raw{"panels.pcode.raw"};
/// The Search panel's most matches.
inline constexpr settings::Key<std::int64_t> search_max_results{"search.max_results"};
inline constexpr settings::Key<std::int64_t> search_tabs_max{"search.tabs.max"};
inline constexpr settings::Key<std::int64_t> strings_min_length{"strings.candidates.min_length"};
inline constexpr settings::Key<std::int64_t> strings_alignment{"strings.candidates.alignment"};
inline constexpr settings::Key<bool> strings_null_terminated{"strings.candidates.null_terminated"};
inline constexpr settings::Key<bool> strings_ascii{"strings.candidates.ascii"};
inline constexpr settings::Key<settings::StringList> strings_charsets{"strings.candidates.charsets"};
inline constexpr settings::Key<bool> strings_pascal{"strings.candidates.pascal"};
inline constexpr settings::Key<std::string> strings_word_model{"strings.candidates.word_model"};
inline constexpr settings::Key<bool> strings_words_only{"strings.candidates.words_only"};
/// Encoded Strings' options, for the candidates' charsets.
inline constexpr settings::Key<bool> strings_encoded_align_start{"strings.candidates.encoded.align_start"};
inline constexpr settings::Key<bool> strings_encoded_break_on_ref{"strings.candidates.encoded.break_on_ref"};
inline constexpr settings::Key<bool> strings_encoded_exclude_codec_errors{"strings.candidates.encoded.exclude_codec_errors"};
inline constexpr settings::Key<bool> strings_encoded_exclude_control{"strings.candidates.encoded.exclude_control"};
inline constexpr settings::Key<std::string> strings_encoded_required_script{"strings.candidates.encoded.required_script"};
inline constexpr settings::Key<bool> strings_encoded_allow_latin{"strings.candidates.encoded.allow_latin"};
inline constexpr settings::Key<bool> strings_encoded_allow_common{"strings.candidates.encoded.allow_common"};
inline constexpr settings::Key<bool> strings_encoded_allow_other{"strings.candidates.encoded.allow_other"};
inline constexpr settings::Key<bool> strings_encoded_require_valid{"strings.candidates.encoded.require_valid"};
/// The charset picker: how many bytes it reads where no string or data item bounds them.
inline constexpr settings::Key<std::int64_t> strings_charset_picker_bytes{"strings.charset_picker.bytes"};
/// Make String's options (MakeStringsTask's).
inline constexpr settings::Key<bool> strings_make_auto_label{"strings.make.auto_label"};
inline constexpr settings::Key<bool> strings_make_alignment_nulls{"strings.make.alignment_nulls"};
inline constexpr settings::Key<bool> strings_make_truncate{"strings.make.truncate"};
/// The Patches panel: changes no record explains shown beside the recorded patches, and
/// how a .1337 file numbers its bytes.
inline constexpr settings::Key<bool> patches_unrecorded{"patches.unrecorded"};
/// Source files: directory maps ("/from/=/to/"), Ghidra's Use Existing Path as Default,
/// where Open Source shows a file (builtin: Geryon's source tab, linked to the listing; external:
/// sources.editor.command, else scripting.editor.command), whether that tab follows the
/// listing's cursor, and the folders Find in Sources looks in.
inline constexpr settings::Key<settings::StringList> sources_path_map{"sources.path_map"};
inline constexpr settings::Key<bool> sources_use_existing_path{"sources.use_existing_path"};
inline constexpr settings::Key<std::string> sources_viewer{"sources.viewer"};
inline constexpr settings::Key<bool> sources_follow{"sources.follow_cursor"};
inline constexpr settings::Key<std::string> sources_editor{"sources.editor.command"};
inline constexpr settings::Key<settings::StringList> sources_roots{"sources.roots"};
/// Property maps and function tags: a known map's loss said before it's deleted; tags'
/// colors ("tag=#rrggbb", as layers draw them), and Ghidra's predefined tags.
inline constexpr settings::Key<bool> property_maps_confirm_known{"property_maps.confirm_known"};
inline constexpr settings::Key<settings::StringList> tags_colors{"functions.tags.colors"};
inline constexpr settings::Key<settings::StringList> tags_predefined{"functions.tags.predefined"};
/// Where a program opens (ProgramStartingLocationPlugin's options): last (where it was
/// closed, Ghidra's last location read where Geryon kept none), symbol (the first of
/// navigation.start.symbols there is, with "_" and "__" before it by .underscores), code (the
/// lowest executable block's start) or lowest; and after its first analysis, move (to the start
/// symbol, if the cursor hasn't moved), ask or never.
inline constexpr settings::Key<std::string> start_at{"navigation.start.at"};
inline constexpr settings::Key<settings::StringList> start_symbols{"navigation.start.symbols"};
inline constexpr settings::Key<bool> start_underscores{"navigation.start.underscores"};
inline constexpr settings::Key<std::string> start_after_analysis{"navigation.start.after_analysis"};
/// Range stepping: where in a range it stops (start, or start_and_end as Ghidra's "Top and
/// Bottom of Range"), and whether it wraps at the end of the set.
inline constexpr settings::Key<std::string> range_ends{"navigation.range_ends"};
inline constexpr settings::Key<bool> range_wrap{"navigation.wrap"};
/// Following an external: ask (a menu of its linkage here and its library's program),
/// linkage (Ghidra's: to the pointer or thunk, into the library on a second follow) or library.
inline constexpr settings::Key<std::string> navigation_external{"navigation.external"};
/// Go to anything: other open programs' matches offered below this one's, or never.
inline constexpr settings::Key<std::string> go_to_other_programs{"navigation.go_to.other_programs"};
/// Following a link to a pointer goes on to what it points at (Ghidra's Follow Indirection);
/// listing.follow_through does the other.
inline constexpr settings::Key<bool> follow_indirection{"navigation.follow_indirection"};
/// Following a comment's {@url …} asks first, showing the URL.
inline constexpr settings::Key<bool> annotations_confirm_urls{"navigation.annotations.confirm_urls"};
/// Restore Selection's memory and the selection tables: how many selections a view keeps,
/// the most rows a table of code units or ranges makes, and the shortest range a ranges table lists.
inline constexpr settings::Key<std::int64_t> selection_history{"selection.history"};
inline constexpr settings::Key<std::int64_t> selection_table_rows{"selection.table_max_rows"};
inline constexpr settings::Key<std::int64_t> selection_range_min{"selection.ranges_min_length"};
/// Processor Manual: the viewer's command ({file}, {page}; auto finds one) and where
/// else to look for the PDFs.
inline constexpr settings::Key<std::string> instruction_manual_viewer{"instruction.manual.viewer"};
inline constexpr settings::Key<settings::StringList> instruction_manual_dirs{"instruction.manual.dirs"};
/// The Program Summary's checks: run after analysis too, and the share of executable
/// memory below which "analyzed" warns (Ghidra's PercentAnalyzedValidator's 75%).
inline constexpr settings::Key<bool> checks_after_analysis{"checks.after_analysis"};
inline constexpr settings::Key<double> checks_analyzed_threshold{"checks.analyzed_threshold"};
/// The Comments panel's kinds.
inline constexpr settings::Key<settings::StringList> comments_kinds{"panels.comments.kinds"};
inline constexpr settings::Key<std::string> patches_1337_offsets{"patches.x64dbg_offsets"};
/// The Program Trees panel: what a node does for the listing (scope: Geryon's scope chip,
/// ghidra: Ghidra's view), and whether a double-click scopes (or sets the view) rather than goes.
inline constexpr settings::Key<std::string> program_trees_view{"program_trees.view"};
inline constexpr settings::Key<bool> program_trees_double_click{"program_trees.double_click_scopes"};
/// The panel selects the fragment the listing's cursor is in, as it moves.
inline constexpr settings::Key<bool> program_trees_follow{"program_trees.follow_cursor"};
/// Organize: in place under the node, as Ghidra modularizes, instead of a new tree; and
/// Ghidra's "name   [N]" folder names.
inline constexpr settings::Key<bool> program_trees_organize_in_place{"program_trees.organize.in_place"};
inline constexpr settings::Key<bool> program_trees_organize_counts{"program_trees.organize.counts_in_names"};
/// Auto Rename gives a fragment its function's name where its first label is a default one.
inline constexpr settings::Key<bool> program_trees_rename_function{"program_trees.auto_rename.prefer_function"};
/// Show Children as Layers: the most children of a folder made layers at once.
inline constexpr settings::Key<std::int64_t> program_trees_layer_children{"program_trees.layers.children_max"};
/// With a scope set, the listing shows only what's in it, the rest folded to a line at each gap.
inline constexpr settings::Key<bool> listing_only_scope{"listing.only_scope"};
/// Copy As's YARA and Search Pattern formats: what's masked (operands, scalars, addresses, data).
inline constexpr settings::Key<settings::StringList> copy_mask{"copy.mask"};
/// The Checksums panel.
inline constexpr settings::Key<settings::StringList> checksums_algorithms{"checksums.algorithms"};
inline constexpr settings::Key<std::string> checksums_source{"checksums.source"};
inline constexpr settings::Key<bool> checksums_hex{"checksums.hex"};
inline constexpr settings::Key<bool> checksums_xor{"checksums.xor"};
inline constexpr settings::Key<bool> checksums_carry{"checksums.carry"};
inline constexpr settings::Key<bool> checksums_ones{"checksums.ones_complement"};
inline constexpr settings::Key<bool> checksums_twos{"checksums.twos_complement"};
inline constexpr settings::Key<std::string> checksums_word_order{"checksums.word_order"};
inline constexpr settings::Key<std::int64_t> checksums_auto_limit{"checksums.auto_limit"};
/// Export: each format's options, and the last format chosen.
inline constexpr settings::Key<std::string> export_last_format{"export.last_format"};
inline constexpr settings::Key<std::string> export_last_folder{"export.last_folder"};
inline constexpr settings::Key<bool> export_original_modified{"export.original.modified"};
inline constexpr settings::Key<bool> export_original_directory{"export.original.directory"};
inline constexpr settings::Key<bool> export_raw_loaded_only{"export.raw.loaded_only"};
inline constexpr settings::Key<std::int64_t> export_ihex_record_size{"export.ihex.record_size"};
inline constexpr settings::Key<bool> export_ihex_align{"export.ihex.align"};
inline constexpr settings::Key<std::int64_t> export_srec_record_size{"export.srec.record_size"};
inline constexpr settings::Key<std::string> export_html_theme{"export.html.theme"};
inline constexpr settings::Key<bool> export_html_links{"export.html.links"};
inline constexpr settings::Key<std::string> export_pdf_theme{"export.pdf.theme"};
inline constexpr settings::Key<std::string> export_pdf_page{"export.pdf.page"};
inline constexpr settings::Key<bool> export_pdf_landscape{"export.pdf.landscape"};
/// XML: Ghidra's XmlProgramOptions, a section each, and the user's name.
inline constexpr settings::Key<bool> export_xml_user{"export.xml.user"};
struct XmlExportOption {
  std::string_view option;  ///< the exporter's option ("memory_blocks" …)
  settings::Key<bool> key;
  std::string_view ghidra;  ///< XmlProgramOptions' name
  std::string_view about;
};
inline constexpr XmlExportOption kXmlExportOptions[] = {
    {"memory_blocks", {"export.xml.memory_blocks"}, "Memory Blocks", "the memory map"},
    {"memory_contents", {"export.xml.memory_contents"}, "Memory Contents", "the memory's bytes, in a .bytes file beside the XML"},
    {"instructions", {"export.xml.instructions"}, "Instructions", "where the code is"},
    {"comments", {"export.xml.comments"}, "Comments", "the comments"},
    {"entry_points", {"export.xml.entry_points"}, "Entry Points", "the entry points"},
    {"symbols", {"export.xml.symbols"}, "Symbols", "the labels and function names"},
    {"functions", {"export.xml.functions"}, "Functions", "the functions, their signatures and stack frames"},
    {"references", {"export.xml.references"}, "References", "the user's references, external references and equate uses"},
    {"equates", {"export.xml.equates"}, "Equates", "the equates"},
    {"data", {"export.xml.data"}, "Data", "the data types and the data"},
    {"registers", {"export.xml.registers"}, "Registers", "the register values"},
    {"relocations", {"export.xml.relocations"}, "Relocation Table", "the relocations"},
    {"external_libraries", {"export.xml.external_libraries"}, "External Libraries", "the external libraries"},
    {"properties", {"export.xml.properties"}, "Properties", "the property maps and program options"},
    {"bookmarks", {"export.xml.bookmarks"}, "Bookmarks", "the bookmarks"},
    {"trees", {"export.xml.trees"}, "Trees", "the program trees"},
};
/// C: every function decompiled, a header beside it.
inline constexpr settings::Key<bool> export_c_header{"export.c.header"};
inline constexpr settings::Key<bool> export_c_types{"export.c.types"};
inline constexpr settings::Key<bool> export_c_globals{"export.c.globals"};
inline constexpr settings::Key<bool> export_c_helpers{"export.c.helpers"};
inline constexpr settings::Key<bool> export_c_addresses{"export.c.addresses"};
inline constexpr settings::Key<bool> export_c_compilable{"export.c.compilable"};
inline constexpr settings::Key<std::string> export_c_comment_style{"export.c.comment_style"};
inline constexpr settings::Key<std::string> export_c_tags{"export.c.tags"};
inline constexpr settings::Key<bool> export_c_exclude_tags{"export.c.exclude_tags"};
inline constexpr settings::Key<bool> export_c_skip_library{"export.c.skip_library"};
/// The Compare tab.
inline constexpr settings::Key<bool> compare_ignore_bytes{"compare.listing.ignore_bytes"};
inline constexpr settings::Key<bool> compare_ignore_constants{"compare.listing.ignore_constants"};
inline constexpr settings::Key<bool> compare_ignore_registers{"compare.listing.ignore_registers"};
inline constexpr settings::Key<bool> compare_exact_constants{"compare.decompiler.exact_constants"};
inline constexpr settings::Key<std::string> compare_view{"compare.view"};
inline constexpr settings::Key<settings::StringList> compare_apply_comment_kinds{"compare.apply.comment_kinds"};
inline constexpr settings::Key<bool> compare_apply_keep_comments{"compare.apply.keep_comments"};
/// The Compare tab's Graph view, the CFG diff.
inline constexpr settings::Key<std::string> compare_graph_mode{"compare.graph.mode"};
inline constexpr settings::Key<bool> compare_graph_structural_match{"compare.graph.structural_match"};
inline constexpr settings::Key<std::int64_t> compare_graph_fold_min_blocks{"compare.graph.fold_min_blocks"};
/// The Hex tab.
inline constexpr settings::Key<std::int64_t> hex_bytes_per_line{"hex.bytes_per_line"};
inline constexpr settings::Key<settings::StringList> hex_columns{"hex.columns"};
inline constexpr settings::Key<std::string> hex_address_mode{"hex.address_mode"};
inline constexpr settings::Key<bool> hex_tint_units{"hex.tint_units"};
inline constexpr settings::Key<bool> hex_highlight_line{"hex.highlight_line"};
/// The Hex tab's markings: values equal to the cursor's, pointers into memory, defined data's
/// outline.
inline constexpr settings::Key<bool> hex_highlight_equal{"hex.highlight_equal"};
inline constexpr settings::Key<bool> hex_pointers{"hex.pointers"};
inline constexpr settings::Key<bool> hex_outline_data{"hex.outline_data"};
inline constexpr settings::Key<std::string> hex_edit_code{"hex.edit_code"};
inline constexpr settings::Key<std::int64_t> hex_commit_idle{"hex.commit_idle"};
inline constexpr settings::Key<bool> hex_edit_default{"hex.edit_default"};
// The Python console.
inline constexpr settings::Key<std::int64_t> console_scrollback{"scripting.console.scrollback"};
inline constexpr settings::Key<std::int64_t> console_history_size{"scripting.console.history_size"};
/// The script manager's folders besides the user's own, and the projects whose own
/// scripts the user trusts: kept with the user, never in a project.
inline constexpr settings::Key<settings::StringList> script_directories{"scripting.directories"};
/// Legacy Ghidra scripts: the user's Ghidra script folders, and whether the install's own
/// are listed (read-only).
inline constexpr settings::Key<settings::StringList> ghidra_script_directories{"scripting.ghidra_directories"};
inline constexpr settings::Key<bool> ghidra_install_scripts{"scripting.ghidra_install_scripts"};
/// Debug Script: where debugpy listens for a debugger (VS Code's, or any DAP client),
/// whether a run waits for one, and whether a launch.json is written for VS Code.
inline constexpr settings::Key<std::string> debug_host{"scripting.debug.host"};
inline constexpr settings::Key<std::int64_t> debug_port{"scripting.debug.port"};
inline constexpr settings::Key<bool> debug_wait{"scripting.debug.wait_for_client"};
inline constexpr settings::Key<bool> debug_launch_json{"scripting.debug.launch_json"};
inline constexpr settings::Key<settings::StringList> trusted_projects{"scripting.trusted_projects"};
inline constexpr settings::Key<std::int64_t> script_history_size{"scripting.history_size"};
/// Extensions: imported at start from the user's, these folders, and a trusted project's;
/// all of them off, or some by name.
inline constexpr settings::Key<settings::StringList> extension_directories{"scripting.extension_directories"};
inline constexpr settings::Key<bool> extensions_enabled{"scripting.extensions.enabled"};
inline constexpr settings::Key<settings::StringList> extensions_disabled{"scripting.extensions.disabled"};
/// How long a run of cursor moves or of changes to a program is waited out before the hooks on
/// it are called with the latest.
inline constexpr settings::Key<std::chrono::milliseconds> hooks_delay{"scripting.hooks.delay"};
/// Extensions' table columns: how many cells are computed at a time, and those hidden.
inline constexpr settings::Key<std::int64_t> column_batch_size{"scripting.columns.batch_size"};
inline constexpr settings::Key<settings::StringList> columns_hidden{"scripting.columns.hidden"};
/// Extensions' annotations of the listing and the decompiler: all of them, or those hidden.
inline constexpr settings::Key<bool> annotations_enabled{"scripting.annotations.enabled"};
inline constexpr settings::Key<settings::StringList> annotations_hidden{"scripting.annotations.hidden"};
/// The command a script is edited with: "auto", or one with {file}, {line} and {dir} in it.
inline constexpr settings::Key<std::string> editor_command{"scripting.editor.command"};
/// The script environment: where scripts' own packages are installed and imported from.
inline constexpr settings::Key<std::string> script_environment{"scripting.environment"};
inline constexpr settings::Key<std::string> script_venv{"scripting.venv"};
/// How many script runs the Script Output panel keeps a tab of.
inline constexpr settings::Key<std::int64_t> output_runs_kept{"scripting.output.runs_kept"};
/// How many of a table's rows the Script Output panel shows before the table scrolls.
inline constexpr settings::Key<std::int64_t> output_table_rows{"scripting.output.table_rows"};
/// Where gy.load keeps the project it makes for a file while a script looks at it.
inline constexpr settings::Key<std::string> load_directory{"scripting.load.directory"};
/// The panels: how their filters match, and the Symbol Tree's grouping.
inline constexpr settings::Key<std::string> panel_filter_mode{"panels.filter.mode"};
inline constexpr settings::Key<bool> panel_filter_case{"panels.filter.case_sensitive"};
inline constexpr settings::Key<bool> references_follow{"panels.references.follow_cursor"};
/// The Symbol Tree's context menu, and its following the listing's cursor.
inline constexpr settings::Key<settings::StringList> menu_symbol_tree{"ui.menu.symbol_tree"};
inline constexpr settings::Key<bool> symbol_tree_follow{"panels.symbol_tree.follow_cursor"};
/// The Functions, Symbol Table and Memory Map panels following the listing's cursor.
inline constexpr settings::Key<bool> functions_follow{"panels.functions.follow_cursor"};
inline constexpr settings::Key<bool> symbol_table_follow{"panels.symbol_table.follow_cursor"};
inline constexpr settings::Key<bool> memory_map_follow{"panels.memory_map.follow_cursor"};
inline constexpr settings::Key<std::int64_t> symbol_tree_group{"panels.symbol_tree.group_threshold"};
inline constexpr settings::Key<std::string> editing_style{"editing.style"};
inline constexpr settings::Key<bool> editing_guess_shorthand{"editing.guess_shorthand"};
inline constexpr settings::Key<bool> editing_confirm_deletes{"editing.confirm_deletes"};
inline constexpr settings::Key<bool> listing_show_colors{"listing.show_colors"};
inline constexpr settings::Key<settings::StringList> editing_clear_kinds{"editing.clear_kinds"};
/// Every channel of one provenance state.
struct IndicatorKeys {
  settings::Key<std::string> underline, symbol, glyph;
  settings::Key<bool> margin, overview, tree_badge, tint, background, status_count;
};
inline constexpr settings::Key<bool> indicators_show{"indicators.show"};
inline constexpr IndicatorKeys indicators_guess{
    {"indicators.guess.underline"}, {"indicators.guess.symbol"}, {"indicators.guess.glyph"}, {"indicators.guess.margin"}, {"indicators.guess.overview"},
    {"indicators.guess.tree_badge"}, {"indicators.guess.tint"}, {"indicators.guess.background"}, {"indicators.guess.status_count"}};
inline constexpr IndicatorKeys indicators_ai_unreviewed{
    {"indicators.ai_unreviewed.underline"}, {"indicators.ai_unreviewed.symbol"}, {"indicators.ai_unreviewed.glyph"}, {"indicators.ai_unreviewed.margin"},
    {"indicators.ai_unreviewed.overview"}, {"indicators.ai_unreviewed.tree_badge"}, {"indicators.ai_unreviewed.tint"},
    {"indicators.ai_unreviewed.background"}, {"indicators.ai_unreviewed.status_count"}};
inline constexpr IndicatorKeys indicators_ai_reviewed{
    {"indicators.ai_reviewed.underline"}, {"indicators.ai_reviewed.symbol"}, {"indicators.ai_reviewed.glyph"}, {"indicators.ai_reviewed.margin"},
    {"indicators.ai_reviewed.overview"}, {"indicators.ai_reviewed.tree_badge"}, {"indicators.ai_reviewed.tint"},
    {"indicators.ai_reviewed.background"}, {"indicators.ai_reviewed.status_count"}};
// Graphs.
inline constexpr settings::Key<bool> graph_animation{"graph.view.animation"};
inline constexpr settings::Key<bool> graph_mouse_relative_zoom{"graph.view.mouse_relative_zoom"};
inline constexpr settings::Key<bool> graph_scroll_wheel_pans{"graph.view.scroll_wheel_pans"};
inline constexpr settings::Key<std::string> graph_on_open{"graph.view.on_open"};
inline constexpr settings::Key<double> graph_readable_px{"graph.view.readable_px"};
inline constexpr settings::Key<double> graph_greek_px{"graph.view.greek_px"};
inline constexpr settings::Key<double> graph_label_px{"graph.view.label_px"};
inline constexpr settings::Key<std::int64_t> graph_card_px{"graph.view.card_px"};
inline constexpr settings::Key<double> graph_max_zoom{"graph.view.max_zoom"};
inline constexpr settings::Key<double> graph_edge_width{"graph.view.edge_width"};
inline constexpr settings::Key<bool> graph_satellite{"graph.view.satellite"};
inline constexpr settings::Key<std::string> graph_satellite_corner{"graph.view.satellite_corner"};
inline constexpr settings::Key<std::int64_t> graph_satellite_size{"graph.view.satellite_size"};
inline constexpr settings::Key<bool> graph_tools{"graph.view.tools"};
inline constexpr settings::Key<bool> graph_popups{"graph.view.popups"};
inline constexpr settings::Key<std::int64_t> graph_cache_mb{"graph.view.cache_mb"};
inline constexpr settings::Key<double> graph_node_gap{"graph.layout.node_gap"};
inline constexpr settings::Key<double> graph_layer_gap{"graph.layout.layer_gap"};
inline constexpr settings::Key<double> graph_track_gap{"graph.layout.track_gap"};
inline constexpr settings::Key<bool> graph_concentrate{"graph.layout.concentrate"};
inline constexpr settings::Key<std::string> graph_taken_side{"graph.layout.taken_side"};
inline constexpr settings::Key<std::int64_t> graph_sweeps{"graph.layout.sweeps"};
inline constexpr settings::Key<bool> graph_regions{"graph.layout.regions"};
inline constexpr settings::Key<std::string> subroutine_model{"blocks.subroutine_model"};
inline constexpr settings::Key<std::string> graph_generic_arrangement{"graph.display.arrangement"};
inline constexpr settings::Key<std::int64_t> call_trees_depth{"calls.trees.depth"};
inline constexpr settings::Key<bool> call_trees_unify{"calls.trees.unify"};
inline constexpr settings::Key<bool> call_trees_filter_non_calls{"calls.trees.filter_non_calls"};
inline constexpr settings::Key<bool> call_trees_filter_thunks{"calls.trees.filter_thunks"};
inline constexpr settings::Key<bool> call_trees_show_namespace{"calls.trees.show_namespace"};
inline constexpr settings::Key<bool> call_trees_navigate{"calls.trees.navigate"};
inline constexpr settings::Key<std::string> graph_display_reuse{"graph.display.reuse"};
inline constexpr settings::Key<bool> graph_sliding{"graph.layout.sliding"};
inline constexpr settings::Key<std::string> graph_function_layout{"graph.function.layout"};
/// The listing fields a function graph's blocks show (Ghidra's Edit Code Block Fields).
inline constexpr settings::Key<settings::StringList> graph_function_fields{"graph.function.fields"};
inline constexpr settings::Key<bool> graph_function_edge_labels{"graph.function.edge_labels"};
inline constexpr settings::Key<bool> graph_function_not_taken_dotted{"graph.function.not_taken_dotted"};
inline constexpr settings::Key<bool> graph_function_repeated_rows{"graph.function.repeated_rows"};
/// A block's header buttons: on the block under the mouse or focused, on every block, or none.
inline constexpr settings::Key<std::string> graph_function_header_buttons{"graph.function.header_buttons"};
inline constexpr settings::Key<std::string> graph_function_hover_highlight{"graph.function.hover_highlight"};
inline constexpr settings::Key<std::string> graph_function_view{"graph.function.view"};
inline constexpr settings::Key<bool> graph_function_condensed{"graph.function.condensed"};
inline constexpr settings::Key<bool> graph_function_nested_route_around{"graph.function.nested.route_around"};
inline constexpr settings::Key<bool> graph_function_nested_dim_returns{"graph.function.nested.dim_returns"};
inline constexpr settings::Key<double> graph_function_nested_dim_alpha{"graph.function.nested.dim_alpha"};
inline constexpr settings::Key<std::string> graph_function_nested_edge_labels{"graph.function.nested.edge_labels"};
inline constexpr settings::Key<settings::StringList> menu_graph{"ui.menu.graph"};
inline constexpr settings::Key<settings::StringList> menu_graph_bar{"ui.menu.graph_bar"};
inline constexpr settings::Key<std::int64_t> program_graph_code_lines{"graph.program.max_code_lines"};
inline constexpr settings::Key<bool> program_graph_entry_nexus{"graph.program.entry_nexus"};
inline constexpr settings::Key<std::int64_t> program_graph_reference_depth{"graph.program.max_reference_depth"};
/// Processor Options: the context fields the disassembler starts from, FIELD=value each.
inline constexpr settings::Key<settings::StringList> processor_options{"disassembly.processor_options"};
inline constexpr settings::Key<bool> program_graph_force_visible{"graph.program.force_location_visible"};
inline constexpr settings::Key<std::string> graph_function_focus_highlight{"graph.function.focus_highlight"};
// The call graph explorer and the program's call graph.
inline constexpr settings::Key<std::int64_t> graph_calls_caller_depth{"graph.calls.caller_depth"};
inline constexpr settings::Key<std::int64_t> graph_calls_callee_depth{"graph.calls.callee_depth"};
inline constexpr settings::Key<std::int64_t> graph_calls_per_vertex{"graph.calls.per_vertex"};
inline constexpr settings::Key<std::int64_t> graph_calls_more_step{"graph.calls.more_step"};
inline constexpr settings::Key<bool> graph_calls_fold_thunks{"graph.calls.fold_thunks"};
inline constexpr settings::Key<bool> graph_calls_externals{"graph.calls.externals"};
inline constexpr settings::Key<bool> graph_calls_group_externals{"graph.calls.group_externals"};
inline constexpr settings::Key<bool> graph_calls_computed{"graph.calls.computed"};
inline constexpr settings::Key<bool> graph_calls_tail_jumps{"graph.calls.tail_jumps"};
inline constexpr settings::Key<bool> graph_calls_address_taken{"graph.calls.address_taken"};
inline constexpr settings::Key<bool> graph_calls_hide_library{"graph.calls.hide_library"};
inline constexpr settings::Key<std::int64_t> graph_calls_hide_degree{"graph.calls.hide_degree"};
inline constexpr settings::Key<bool> graph_calls_data{"graph.calls.data"};
inline constexpr settings::Key<bool> graph_calls_strings_only{"graph.calls.strings_only"};
inline constexpr settings::Key<bool> graph_calls_fold_recursion{"graph.calls.fold_recursion"};
inline constexpr settings::Key<bool> graph_calls_indirect_edges{"graph.calls.indirect_edges"};
inline constexpr settings::Key<std::string> graph_calls_edge_labels{"graph.calls.edge_labels"};
inline constexpr settings::Key<std::string> graph_calls_double_click{"graph.calls.double_click"};
inline constexpr settings::Key<bool> graph_calls_namespaces{"graph.calls.namespaces"};
inline constexpr settings::Key<bool> graph_calls_card_details{"graph.calls.card_details"};
inline constexpr settings::Key<settings::StringList> graph_calls_menu{"graph.calls.menu"};
inline constexpr settings::Key<std::int64_t> graph_calls_path_depth{"graph.calls.paths.max_depth"};
inline constexpr settings::Key<std::int64_t> graph_calls_path_count{"graph.calls.paths.max_paths"};
inline constexpr settings::Key<std::int64_t> graph_calls_path_steps{"graph.calls.paths.max_steps"};
inline constexpr settings::Key<bool> graph_calls_path_shortest{"graph.calls.paths.shortest"};
inline constexpr settings::Key<std::string> graph_calls_program_cluster_by{"graph.calls.program.cluster_by"};
inline constexpr settings::Key<std::int64_t> graph_calls_program_cluster_size{"graph.calls.program.cluster_size"};
inline constexpr settings::Key<double> graph_calls_program_memory_mb{"graph.calls.program.memory_mb"};
// The Data Graph: Ghidra's four saved options, read as Ghidra means them, and the rest.
inline constexpr settings::Key<bool> graph_data_navigate_in{"graph.data.navigate_in"};
inline constexpr settings::Key<bool> graph_data_navigate_out{"graph.data.navigate_out"};
inline constexpr settings::Key<bool> graph_data_compact{"graph.data.compact"};
inline constexpr settings::Key<bool> graph_data_popups{"graph.data.popups"};
inline constexpr settings::Key<std::int64_t> graph_data_depth{"graph.data.depth"};
inline constexpr settings::Key<std::int64_t> graph_data_rows{"graph.data.rows"};
inline constexpr settings::Key<bool> graph_data_edge_labels{"graph.data.edge_labels"};
inline constexpr settings::Key<settings::StringList> graph_data_menu{"graph.data.menu"};
// The type graph (Display as Graph): Geryon's additions to Ghidra's.
inline constexpr settings::Key<bool> graph_types_ghidra{"graph.types.ghidra"};
inline constexpr settings::Key<bool> graph_types_by_category{"graph.types.by_category"};
inline constexpr settings::Key<bool> graph_types_arrays{"graph.types.arrays"};
inline constexpr settings::Key<bool> graph_types_typedefs{"graph.types.typedefs"};
inline constexpr settings::Key<bool> graph_types_function_pointers{"graph.types.function_pointers"};
inline constexpr settings::Key<bool> graph_types_field_names{"graph.types.field_names"};
inline constexpr settings::Key<bool> graph_types_class_hierarchy{"graph.types.class_hierarchy"};
inline constexpr settings::Key<std::int64_t> graph_types_max_depth{"graph.types.max_depth"};
// The p-code graphs: Ghidra's four with Geryon's additions, and the new views.
inline constexpr settings::Key<bool> graph_pcode_branches{"graph.pcode.branches"};
inline constexpr settings::Key<bool> graph_pcode_slots{"graph.pcode.slots"};
inline constexpr settings::Key<bool> graph_pcode_variables{"graph.pcode.variables"};
inline constexpr settings::Key<bool> graph_pcode_link{"graph.pcode.link"};
inline constexpr settings::Key<settings::StringList> graph_pcode_stages{"graph.pcode.stages"};
inline constexpr settings::Key<settings::StringList> graph_pcode_menu{"graph.pcode.menu"};
}  // namespace keys

/// A table panel's columns, each with an id for `panels.<panel>.columns`.
struct PanelColumns {
  std::string_view panel;                  ///< the panel's id, e.g. "functions"
  std::string_view title;                  ///< e.g. "Functions"
  std::vector<std::string_view> all;       ///< every column, in their default order
  std::vector<std::string_view> defaults;  ///< those shown by default
};
/// The table panels and their columns.
[[nodiscard]] const std::vector<PanelColumns>& panel_columns();
/// The setting listing a table panel's shown columns, in order: "panels.<panel>.columns".
[[nodiscard]] std::string panel_columns_key(std::string_view panel);

/// Of two switches only one of which may be on (the checksums' complements), the other; none
/// for every other setting.
[[nodiscard]] std::optional<std::string_view> exclusive_with(std::string_view key);
/// Sets `key` as Store::set does, and a switch of such a pair turned on turns the other off.
[[nodiscard]] Result<void> set_setting(settings::Store& store, std::string_view key, const settings::Value& value, settings::Scope scope,
                                       std::string_view context_id = {});

/// Settings of the GUI's look (themes, accent, fonts) and keyboard. Qt-free, so geryon-cli
/// lists and edits them too.
[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

}  // namespace geryon::ui
