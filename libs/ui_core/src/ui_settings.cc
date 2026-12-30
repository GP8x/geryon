#include "geryon/ui_core/ui_settings.hh"

#include "geryon/settings/changes.hh"
#include "geryon/ui_core/change_setting.hh"
#include "geryon/ui_core/listing_options.hh"
#include "geryon/ui_core/overlay_settings.hh"

#include <string>
#include <utility>

namespace geryon::ui {

const std::vector<PanelColumns>& panel_columns() {
  // Ghidra's tables' default columns are the defaults, but for Functions and Strings, whose
  // defaults fit their panels; the rest can be shown.
  static const std::vector<PanelColumns> all = {
      {"functions", "Functions",
       {"name", "source", "location", "signature", "size", "convention", "namespace", "references", "tags", "thunk", "summary", "ai_state"},
       {"name", "location", "size"}},
      {"strings", "Strings", {"location", "value", "translation", "representation", "type", "length", "encoding", "references"},
       {"location", "value", "length", "encoding", "references"}},
      {"data", "Data", {"location", "label", "value", "type", "size"}, {"location", "value", "type", "size"}},
      {"bookmarks", "Bookmarks", {"type", "category", "comment", "location", "label", "code_unit"},
       {"type", "category", "comment", "location", "label"}},
      // Each row is the reference's other end: where it comes from, or where it goes.
      {"references", "References", {"direction", "location", "label", "function", "code_unit", "type", "operand", "primary"},
       {"direction", "location", "function", "code_unit", "type"}},
      {"memory_map", "Memory Map",
       {"name", "start", "end", "length", "permissions", "volatile", "artificial", "overlay", "type", "initialized",
        "byte_source", "source", "comment"},
       {"name", "start", "end", "length", "permissions", "volatile", "overlay", "type", "initialized", "source",
        "comment"}},
      {"equates", "Equates", {"name", "value", "decimal", "references"}, {"name", "value", "decimal", "references"}},
      {"relocations", "Relocations", {"location", "status", "type", "values", "original_bytes", "name"},
       {"location", "status", "type", "values", "original_bytes", "name"}},
      // The Libraries panel.
      {"libraries", "Libraries", {"order", "name", "program", "locations"}, {"order", "name", "program", "locations"}},
      // The Patches panel.
      {"patches", "Patches", {"location", "file_offset", "length", "original", "current", "before", "after", "function", "in", "source", "note", "time"},
       {"location", "length", "original", "current", "before", "after", "source", "note"}},
      {"checksums", "Checksums", {"algorithm", "value"}, {"algorithm", "value"}},
      // The Source Files panel.
      {"source_files", "Source Files", {"path", "name", "resolved", "found", "id_type", "identifier", "entries", "bytes", "functions"},
       {"path", "resolved", "entries", "functions"}},
      // The Registers panel.
      {"registers", "Registers", {"register", "start", "end", "value", "default", "function"}, {"register", "start", "end", "value", "default", "function"}},
      // The Property Maps and Function Tags panels.
      {"property_maps", "Property Maps", {"name", "kind", "count", "owner", "about"}, {"name", "kind", "count", "owner", "about"}},
      {"function_tags", "Function Tags", {"name", "count", "comment", "color", "stored"}, {"name", "count", "comment", "color", "stored"}},
      // The Comments panel.
      {"comments", "Comments", {"location", "kind", "comment", "function", "made_by", "shown", "author", "date"},
       {"location", "kind", "comment", "function", "made_by", "shown"}},
      {"search", "Search", {"location", "label", "match", "code_unit"}, {"location", "label", "match", "code_unit"}},
      {"symbol_table", "Symbol Table", {"name", "location", "type", "namespace", "source", "references", "primary"},
       {"name", "location", "type", "namespace", "source", "references"}},
      // The Results panel, and Label History.
      {"sarif", "Results", {"level", "rule", "message", "location", "function", "placed_by", "tool", "not_placed"},
       {"level", "rule", "message", "location", "function", "placed_by", "tool", "not_placed"}},
      {"label_history", "Label History", {"location", "action", "label", "user", "date"}, {"location", "action", "label", "user", "date"}},
      // The Container tab.
      {"container", "Container", {"name", "kind", "size", "mode", "project", "fsrl"}, {"name", "kind", "size", "mode", "project"}},
      // A Function ID database's tab: its libraries, and their functions.
      {"fid_libraries", "Function ID Libraries", {"library", "language", "compiler", "source", "ghidra", "functions"},
       {"library", "language", "compiler", "source", "ghidra", "functions"}},
      {"fid_functions", "Function ID Functions", {"name", "library", "path", "entry", "units", "full_hash", "specific_hash", "flags", "id"},
       {"name", "library", "path", "units", "full_hash", "specific_hash", "flags"}},
  };
  return all;
}

std::string panel_columns_key(std::string_view panel) { return "panels." + std::string(panel) + ".columns"; }

std::optional<std::string_view> exclusive_with(std::string_view key) {
  static constexpr std::pair<std::string_view, std::string_view> kPairs[] = {{keys::checksums_ones.name, keys::checksums_twos.name}};
  for (const auto& [a, b] : kPairs) {
    if (key == a) return b;
    if (key == b) return a;
  }
  return std::nullopt;
}

namespace {

/// `key` was set to `value`: of a pair only one of which may be on, the other goes off.
Result<void> turn_other_off(settings::Store& store, std::string_view key, const settings::Value& value, settings::Scope scope, std::string_view context_id) {
  const std::optional<std::string_view> other = exclusive_with(key);
  if (!other || value != settings::Value(true)) return {};
  const auto on = [&store, other] {
    const auto now = store.resolve(*other);
    return now && now->value == settings::Value(true);
  };
  if (!on()) return {};
  // Its own value gone where this one was set, else off there.
  if (auto r = store.reset(*other, scope, context_id); !r) return r;
  return on() ? store.set(*other, settings::Value(false), scope, context_id) : Result<void>{};
}

}  // namespace

Result<void> set_setting(settings::Store& store, std::string_view key, const settings::Value& value, settings::Scope scope, std::string_view context_id) {
  if (auto r = store.set(key, value, scope, context_id); !r) return r;
  return turn_other_off(store, key, value, scope, context_id);
}

Result<void> change_setting(settings::Store& store, std::string_view key, const settings::Value& value, settings::Scope scope, const settings::Context& context) {
  if (auto r = settings::set_or_reset(store, key, value, scope, context); !r) return r;
  return turn_other_off(store, key, value, scope, settings::context_id(scope, context));
}

Result<void> register_settings(settings::Registry& registry) {
  using settings::Spec;
  using settings::Type;
  const auto add = [&](Spec s) { return registry.add(std::move(s)); };
  // The listing's field options, each a setting at user, project and program scope.
  if (auto r = register_listing_options(registry); !r) return r;
  const auto spec = [](std::string_view key, Type type, settings::Value def, std::string doc) {
    Spec s;
    s.key = std::string(key);
    s.type = type;
    s.default_value = std::move(def);
    s.category = "Appearance";
    s.doc = std::move(doc);
    s.scopes = settings::kSystemAndUser;
    return s;
  };
  {
    Spec s = spec(keys::theme.name, Type::String, std::string("system"),
                  "The windows' theme: system follows the desktop's light or dark preference (using "
                  "appearance.theme_dark or appearance.theme_light); otherwise a theme's id.");
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::theme_dark.name, Type::String, std::string("graphite"),
                  "Theme used when appearance.theme is system and the desktop prefers dark.");
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::theme_light.name, Type::String, std::string("paper"),
                  "Theme used when appearance.theme is system and the desktop prefers light.");
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::accent.name, Type::Color, std::string("theme"),
                  "The windows' accent: theme uses the theme's own, system the desktop's accent when "
                  "it has one, or a color as #RRGGBB.");
    s.enum_values = {"theme", "system"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::theme_dirs.name, Type::List, settings::StringList{},
                  "Extra directories searched for theme files (*.toml), after the themes "
                  "directory in Geryon's configuration directory.");
    s.level = settings::Level::Advanced;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::code_font_source.name, Type::Enum, std::string("bundled"),
                  "Font of code views: the bundled JetBrains Mono, the system's monospace font, "
                  "or appearance.code_font.family.");
    s.enum_values = {"bundled", "system", "custom"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::code_font_family.name, Type::Font, std::string(),
                  "Monospace font family used when appearance.code_font.source is custom.");
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::code_font_size.name, Type::Float, 10.0, "Size of the code font, in points.");
    s.min = 4;
    s.max = 72;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::code_font_weight.name, Type::Int, std::int64_t{400},
                  "Weight of the code font, from 100 (thin) to 900 (black); 400 is regular.");
    s.min = 100;
    s.max = 900;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::code_font_line_spacing.name, Type::Float, 1.0,
                  "How far apart the lines of the listing, the C, the bytes and the function graph are, as a multiple of the font's own height.");
    s.min = 0.8;
    s.max = 3;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::code_font_ligatures.name, Type::Bool, false,
                  "Code views draw ligatures such as -> and != as one glyph, which can mislead "
                  "when reading decompiled code.");
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::corner_radius.name, Type::Int, std::int64_t{10},
                  "Rounding of cards, panels and menus, in pixels; buttons, fields, rows and dialogs are "
                  "rounded in proportion (4, 7, 10 and 14 at 10). 0 squares them.");
    s.min = 0;
    s.max = 16;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::motion.name, Type::Enum, std::string("flash"),
                  "What moves: none, nothing; flash, the line a jump lands on flashes once; all, "
                  "menus, panels and the graph's zoom move too. Nothing moves while typing or "
                  "scrolling.");
    s.enum_values = {"none", "flash", "all"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::density.name, Type::Enum, std::string("compact"),
                  "How tall the rows of tables, trees and lists are: compact (22 px), regular (25) "
                  "or comfortable (28). A larger interface font makes them taller still.");
    s.enum_values = {"compact", "regular", "comfortable"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::mnemonic_underlines.name, Type::Bool, false,
                  "Menus, buttons and labels underline the letter Alt goes with (their mnemonic). "
                  "The keys work either way.");
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::ui_font_size.name, Type::Float, 0.0,
                  "Size of the interface font, in points; 0 keeps the system's.");
    s.min = 0;
    s.max = 72;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::keymap.name, Type::String, std::string("ghidra"),
                  "The keys to start from: ghidra (Ghidra's default keys), ida, binary-ninja, or the id of a "
                  "keymap file of your own. Your own bindings (keybindings.toml in Geryon's "
                  "configuration directory) apply on top.");
    s.category = "Keyboard";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::keymap_dirs.name, Type::List, settings::StringList{},
                  "Extra directories searched for keymap files (*.toml), after the keymaps "
                  "directory in Geryon's configuration directory.");
    s.category = "Keyboard";
    s.level = settings::Level::Advanced;
    if (auto r = add(std::move(s)); !r) return r;
  }
  // The shell's parts. Unknown ids (a script's command that isn't loaded) are skipped.
  const auto list = [&](std::string_view key, settings::StringList def, std::string doc) {
    Spec s = spec(key, Type::List, std::move(def), std::move(doc));
    s.category = "Customization";
    return add(std::move(s));
  };
  if (auto r = list(keys::menu_project.name,
                    {"project.new", "project.open", "project.close", "-", "project.save", "project.save_as", "project.save_all", "program.revert_saved", "-", "program.go_to", "program.close_all", "-", "program.summary", "program.set_language", "-", "project.import", "project.open_container", "project.clear_container_passwords", "project.add_to_program", "import.load_libraries", "project.extract_import", "project.export", "project.parse_c", "overlays.import_coverage", "-", "project.rename_project",
                     "project.move_project", "project.archive", "project.restore", "-", "app.quit"},
                    "The Project menu's commands, by id: \"-\" a separator, \"Submenu/id\" a command in a submenu of that name, \"Submenu/-\" a separator within it."); !r) return r;
  if (auto r = list(keys::menu_edit.name,
                    {"edit.undo", "edit.redo", "-", "edit.label", "edit.comment", "edit.retype", "edit.signature", "-", "Labels/edit.toggle_guess", "Labels/edit.add_label", "Labels/edit.operand_label", "Labels/edit.label_history", "Labels/edit.label_history_all",
                     "Labels/edit.remove_label", "Labels/edit.set_primary", "Function/edit.function", "Function/edit.stack_frame", "Function/-",
                     "Function/edit.create_function", "Function/edit.delete_function", "Function/-", "Function/edit.set_thunk", "Function/edit.revert_thunk",
                     "Data/edit.array", "Data/edit.string", "Data/edit.unicode", "Data/edit.cycle_integer", "Data/-", "Data/edit.auto_structure", "Data/edit.make_field",
                     "Code/edit.disassemble", "Code/edit.clear", "Code/edit.clear_options", "Code/-", "Code/edit.flow_override", "Code/edit.fall_through",
                     "Code/edit.length_override", "Code/-", "Code/edit.patch_instruction", "Code/edit.edit_value", "Code/edit.patch_bytes", "Code/edit.paste", "Code/edit.register_value", "References/edit.add_reference",
                     "References/edit.edit_reference", "References/edit.remove_reference", "References/edit.offset_table", "Equates/edit.equate", "Equates/edit.remove_equate", "Equates/-",
                     "Equates/edit.convert_hex", "Equates/edit.convert_signed_hex", "Equates/edit.convert_decimal", "Equates/edit.convert_signed_decimal",
                     "Equates/edit.convert_octal", "Equates/edit.convert_binary", "Equates/edit.convert_char", "Equates/edit.convert_float",
                     "Equates/edit.convert_double", "Decompiler/edit.isolate", "Decompiler/edit.commit_params", "Decompiler/edit.commit_locals", "Decompiler/-",
                     "Decompiler/edit.override_signature", "Decompiler/edit.remove_override", "Bookmarks/edit.bookmark", "Bookmarks/edit.remove_bookmark",
                     "Background Color/edit.set_color", "Background Color/edit.clear_color", "Memory Blocks/memory.add_block", "Memory Blocks/memory.block",
                     "Memory Blocks/memory.permissions", "Memory Blocks/memory.move", "Memory Blocks/memory.image_base", "Memory Blocks/memory.split",
                     "Memory Blocks/memory.join", "Memory Blocks/memory.remove", "Memory Blocks/-", "Memory Blocks/memory.save_bytes", "Memory Blocks/data.save_image",
                     "Memory Blocks/memory.save_original_bytes", "Memory Blocks/project.extract_import", "Copy As/copy.again", "Copy As/-", "Copy As/copy.as.bytes", "Copy As/copy.as.bytes_no_spaces",
                     "Copy As/copy.as.python_bytes", "Copy As/copy.as.python_list", "Copy As/copy.as.c_array", "Copy As/copy.as.rust", "Copy As/copy.as.go",
                     "Copy As/copy.as.java", "Copy As/copy.as.csharp", "Copy As/copy.as.escaped", "Copy As/copy.as.base64", "Copy As/-", "Copy As/copy.as.yara",
                     "Copy As/copy.as.pattern", "Copy As/copy.as.pattern_commented", "Copy As/-", "Copy As/copy.as.address", "Copy As/copy.as.address_offset", "Copy As/copy.as.file_offset",
                     "Copy As/copy.as.function_offset", "Copy As/copy.as.imagebase_offset", "Copy As/copy.as.block_offset", "Copy As/-",
                     "Copy As/copy.as.code", "Copy As/copy.as.assembly"},
                    "The Edit menu's commands, by id: \"-\" a separator, \"Submenu/id\" a command in a submenu of that name, \"Submenu/-\" a separator within it."); !r) return r;
  if (auto r = list(keys::menu_view.name,
                    {"app.command_palette", "app.go_to", "-", "@panels", "view.panel.decompiler", "view.hex", "-", "view.dock_all", "view.reset_layout", "-",
                     "view.show_provenance", "listing.toggle_field_header", "-", "tab.split_right", "tab.split_down", "tab.new_window", "tab.pin", "-",
                     "view.zoom_in", "view.zoom_out", "view.zoom_reset"},
                    "The View menu's commands, by id: \"-\" a separator, \"@panels\" a submenu of every panel, \"Submenu/id\" a command in a submenu of that name, \"Submenu/-\" a separator within it."); !r) return r;
  if (auto r = list(keys::menu_select.name,
                    {"select.all", "select.complement", "select.clear", "-", "select.function", "select.subroutine",
                     "select.dead_subroutines", "select.all_flows_from", "select.all_flows_to", "select.limited_flows_from",
                     "select.limited_flows_to", "select.scoped_flow_forward", "select.scoped_flow_reverse", "-",
                     "select.forward_refs", "select.back_refs", "-", "select.restore", "select.restore_next", "select.mark", "select.table", "select.ranges_table", "-", "select.instructions", "select.data",
                     "select.undefined", "-", "select.bytes", "-", "select.highlight_set", "select.highlight_add", "select.highlight_subtract", "select.highlight_clear",
                     "select.from_highlight"},
                    "The Select menu's commands, by id: \"-\" a separator, \"Submenu/id\" a command in a submenu of that name, \"Submenu/-\" a separator within it."); !r) return r;
  if (auto r = list(keys::menu_search.name,
                    {"search.memory", "search.text", "search.instructions", "search.scalars", "search.address_tables", "search.decompiled", "-",
                     "search.similar_code", "search.scalar_at_cursor", "search.references_to", "-", "search.next_result", "search.previous_result", "-",
                     "edit.find", "edit.find_next", "edit.find_previous"},
                    "The Search menu's commands, by id: \"-\" a separator, \"Submenu/id\" a command in a submenu of that name, \"Submenu/-\" a separator within it."); !r) return r;
  if (auto r = list(keys::menu_tools.name, {"app.settings", "app.keymap", "app.customize", "-", "scripting.install_package", "scripting.reload_extensions", "-", "ai.batch", "ai.profiles", "-", "compare.with", "compare.match_programs"},
                    "The Tools menu's commands, by id: \"-\" a separator, \"Submenu/id\" a command in a submenu of that name, \"Submenu/-\" a separator within it."); !r) return r;
  if (auto r = list(keys::menu_help.name, {"help.shortcuts", "help.scripting", "-", "app.setup", "app.welcome", "help.welcome", "-", "help.log", "help.processors", "-", "help.about"},
                    "The Help menu's commands, by id: \"-\" a separator, \"Submenu/id\" a command in a submenu of that name, \"Submenu/-\" a separator within it."); !r) return r;
  if (auto r = list(keys::menu_analysis.name, {"analysis.auto", "analysis.again", "analysis.one_shot", "analysis.all_open", "-", "analysis.load_pdb", "analysis.recover_classes", "-", "analysis.cancel", "-", "analysis.overwritten"},
                    "The Analysis menu's commands, by id: \"-\" a separator, \"Submenu/id\" a command in a submenu of that name, \"Submenu/-\" a separator within it."); !r) return r;
  {
    Spec s = spec(keys::analysis_ask_on_open.name, Type::Bool, true, "A program that opens without having been analyzed asks whether to analyze it.");
    s.category = "Analysis";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::analysis_after_edits.name, Type::Bool, true, "The analyzers run on what Disassemble and Create Function bring.");
    s.category = "Analysis";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::analysis_ghidra_gaps.name, Type::Bool, false,
                  "Analyze also runs Ghidra's analyzers that aren't native (Swift's and Apple's among them): its format "
                  "analyzers before the native ones, the rest after, each in a job that saves the program and opens it again. Off (the "
                  "default), Analyze is native only and needs no Java.");
    s.category = "Analysis";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::analysis_save_before_ghidra.name, Type::Bool, false,
                  "With analysis.ghidra_gaps on, Analyze saves a program with unsaved changes without asking first. Ghidra's analyzers "
                  "read the saved program, and its undo history is cleared.");
    s.category = "Analysis";
    if (auto r = add(std::move(s)); !r) return r;
  }
  if (auto r = list(keys::menu_item_function.name,
                    {"Quick/edit.label", "Quick/edit.signature", "Quick/edit.comment", "Quick/nav.show_references",
                     "Quick/graph.function.open", "Quick/ai.actions", "edit.label", "edit.signature", "edit.function", "edit.toggle_guess", "-", "edit.comment",
                     "edit.bookmark", "-", "nav.show_references", "graph.call_graph.open", "graph.function.open", "-", "edit.commit_params",
                     "edit.commit_locals", "More/edit.delete_function", "More/edit.recreate_function", "More/edit.set_thunk", "More/edit.revert_thunk", "More/-",
                     "More/edit.override_signature", "More/edit.remove_override", "More/edit.stack_frame", "More/edit.toggle_thumb", "More/-", "More/edit.label_history",
                     "More/search.similar_code", "More/compare.with", "More/decompiler.compare", "More/decompiler.function_options", "More/decompiler.which_rule",
                     "More/decompiler.debug_dump", "More/-", "More/edit.set_color"},
                    "A function's context menu (its title row, its name in the C's signature), by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_reference.name,
                    {"Quick/code.follow", "Quick/nav.show_references", "Quick/edit.label", "Quick/edit.edit_reference",
                     "Quick/copy.target_address", "Quick/ai.actions", "code.follow", "listing.follow_through", "-", "edit.add_reference",
                     "edit.edit_reference", "edit.remove_reference", "edit.operand_label", "-", "code.pin_highlight",
                     "More/nav.show_references", "More/edit.label", "More/copy.target_address", "More/-", "More/edit.default_reference",
                     "More/search.references_to", "More/edit.bookmark"},
                    "The context menu on a reference: an operand or a C token that leads elsewhere, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_label.name,
                    {"Quick/edit.label", "Quick/nav.show_references", "Quick/edit.comment", "Quick/edit.bookmark", "Quick/edit.remove_label",
                     "Quick/ai.actions", "edit.label", "edit.add_label", "edit.set_primary", "edit.toggle_guess", "-", "nav.show_references",
                     "edit.label_history", "-", "edit.create_function", "More/edit.comment", "More/edit.bookmark", "More/edit.remove_label", "More/-",
                     "More/edit.label_history_all", "More/edit.set_color"},
                    "A label's context menu, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_variable.name,
                    {"Quick/edit.label", "Quick/edit.retype", "Quick/edit.comment", "Quick/nav.show_references",
                     "Quick/code.copy", "Quick/ai.actions", "edit.label", "edit.retype", "edit.retype_last", "edit.isolate", "-",
                     "nav.show_references", "-", "edit.auto_structure", "edit.variable_structure", "More/edit.comment", "More/-",
                     "More/edit.commit_locals", "More/edit.commit_params", "More/-", "More/graph.pcode.slice_forward", "More/graph.pcode.slice_backward", "More/-",
                     "More/edit.toggle_guess", "More/edit.relative_pointer", "More/edit.make_field"},
                    "A variable's context menu: a listing variable row, a local, parameter or global in the C, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_constant.name,
                    {"Quick/edit.equate", "Quick/edit.convert_signed_decimal", "Quick/edit.convert_char", "Quick/search.scalar_at_cursor", "Quick/edit.add_reference",
                     "Quick/ai.actions", "edit.equate", "edit.apply_enum", "edit.remove_equate", "-", "Convert/edit.convert_hex", "Convert/edit.convert_signed_hex",
                     "Convert/edit.convert_decimal", "Convert/edit.convert_signed_decimal", "Convert/edit.convert_octal", "Convert/edit.convert_binary",
                     "Convert/edit.convert_char", "Convert/edit.convert_float", "Convert/edit.convert_double", "-", "search.scalar_at_cursor", "search.scalars",
                     "More/edit.add_reference", "More/edit.default_reference"},
                    "A constant's context menu: a scalar operand, a constant in the C, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_instruction.name,
                    {"Quick/edit.comment", "Quick/edit.bookmark", "Quick/edit.patch_instruction", "Quick/listing.toggle_pcode_line", "Quick/code.copy",
                     "Quick/ai.actions", "edit.comment", "edit.bookmark", "edit.set_color", "-", "edit.patch_instruction", "edit.patch_bytes", "edit.clear", "-",
                     "edit.flow_override", "edit.fall_through", "edit.register_value", "-", "listing.toggle_pcode_line", "instruction.info", "instruction.manual",
                     "More/edit.clear_flow", "More/edit.clear_options", "More/-", "More/edit.length_override", "More/edit.stack_depth", "More/edit.remove_stack_depth",
                     "More/edit.auto_fallthroughs", "More/-", "More/edit.create_function", "More/search.similar_code"},
                    "An instruction's context menu, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_data.name,
                    {"Quick/edit.retype", "Quick/edit.label", "Quick/edit.comment", "Quick/nav.show_references", "Quick/edit.edit_value", "Quick/ai.actions",
                     "code.follow", "nav.show_references", "code.copy_text", "-",
                     "edit.retype", "edit.cycle_integer", "edit.cycle_float", "edit.array", "edit.create_structure", "-", "edit.data_settings",
                     "edit.data_default_settings", "-", "code.show_type", "graph.data_graph.open", "graph.type_graph.open", "-", "Translate/edit.translate",
                     "Translate/edit.translate_ai", "Translate/edit.toggle_translation", "Translate/edit.clear_translation", "More/edit.label", "More/edit.comment",
                     "More/edit.edit_value", "More/-", "More/edit.clear", "More/edit.choose_charset", "More/data.save_image", "More/-", "More/listing.expand_all_data",
                     "More/listing.collapse_all_data", "More/-", "More/edit.set_color"},
                    "Defined data's context menu, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_undefined.name,
                    {"Quick/edit.disassemble", "Quick/edit.create_function", "Quick/Define", "Quick/edit.string", "Quick/edit.bookmark", "Quick/ai.actions",
                     "edit.disassemble", "edit.disassemble_static", "edit.create_function", "edit.create_functions", "-", "Define/edit.cycle_integer", "Define/-",
                     "Define/data.define.byte", "Define/data.define.word", "Define/data.define.dword", "Define/data.define.qword", "Define/-", "Define/data.define.char",
                     "Define/data.define.float", "Define/data.define.double", "Define/data.define.pointer", "Define/data.define.string", "edit.string", "edit.array",
                     "edit.unicode", "-", "edit.comment", "edit.bookmark", "More/edit.patch_bytes", "More/edit.offset_table", "More/edit.set_color"},
                    "The context menu on undefined bytes, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_type.name,
                    {"Quick/edit.edit_type", "Quick/code.show_type", "Quick/edit.retype", "Quick/graph.type_graph.open",
                     "Quick/code.copy", "Quick/ai.actions", "edit.edit_type", "code.show_type", "-", "edit.retype",
                     "edit.retype_last", "-", "graph.type_graph.open"},
                    "A type's context menu: a type's name in the C, data's type in the listing, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_field.name,
                    {"Quick/edit.label", "Quick/edit.retype", "Quick/edit.variable_structure", "Quick/nav.show_references",
                     "Quick/edit.force_union_field", "Quick/ai.actions", "edit.label", "edit.retype", "-", "edit.variable_structure", "edit.force_union_field",
                     "edit.make_field", "-", "nav.show_references", "More/edit.relative_pointer"},
                    "A structure field's context menu: a field in the C, a member's name in the listing, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_comment.name,
                    {"Quick/edit.comment", "Quick/edit.delete_comment", "Quick/code.copy", "Quick/edit.bookmark", "Quick/code.follow",
                     "Quick/ai.actions", "edit.comment", "edit.delete_comment", "-", "edit.translate", "edit.translate_ai", "edit.toggle_translation",
                     "edit.clear_translation", "More/edit.bookmark", "More/code.follow", "More/-", "More/Copy As/copy.as.comments",
                     "More/Copy As/copy.as.labels_comments"},
                    "A comment's context menu, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_selection.name,
                    {"Quick/code.copy", "Quick/Copy As", "Quick/edit.bookmark", "Quick/edit.disassemble", "Quick/edit.clear", "Quick/ai.actions",
                     "code.copy", "Copy As/copy.as.bytes", "Copy As/copy.as.python_bytes", "Copy As/copy.as.c_array", "Copy As/copy.as.yara",
                     "Copy As/copy.as.address_offset", "Copy As/copy.as.file_offset", "Copy As/copy.as.assembly", "copy.again", "-", "edit.disassemble", "edit.clear",
                     "edit.clear_options", "-", "edit.create_function", "edit.create_functions", "edit.bookmark", "-", "Program Highlight/select.highlight_set",
                     "Program Highlight/select.highlight_add", "Program Highlight/select.highlight_subtract", "Program Highlight/select.highlight_clear",
                     "Program Highlight/select.from_highlight", "More/edit.set_color", "More/edit.patch_bytes"},
                    "The context menu on a selection, when the click is inside it, by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, \"Name/id\" in a submenu, \"-\" a "
                    "separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_line.name,
                    {"Quick/edit.comment", "Quick/edit.bookmark", "Quick/nav.show_references", "Quick/code.copy_address", "Quick/code.copy", "Quick/ai.actions",
                     "edit.comment", "edit.bookmark", "-", "nav.show_references", "code.copy_address"},
                    "The context menu on a line of the C where nothing is named (a keyword, a brace), by command id: \"Quick/id\" an icon in the row on top, \"More/id\" under More, "
                    "\"Name/id\" in a submenu, \"-\" a separator, \"a|b\" the first that is the view's. It ends with ui.menu.item.all.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_item_all.name,
                    {"-", "Highlight/code.pin_highlight", "Highlight/decompiler.slice_forward",
                     "Highlight/decompiler.slice_backward", "Highlight/decompiler.def_use", "Highlight/-", "Highlight/code.clear_highlights", "Copy/code.copy", "Copy/code.copy_address", "Copy/copy.again",
                     "Copy/Copy As/copy.as.bytes", "Copy/Copy As/copy.as.python_bytes", "Copy/Copy As/copy.as.c_array", "Copy/Copy As/copy.as.yara",
                     "Copy/Copy As/copy.as.address_offset", "Copy/Copy As/copy.as.file_offset", "Copy/Copy As/copy.as.assembly", "Copy/-", "Copy/edit.paste",
                     "Select/select.function", "Select/select.limited_flows_from", "Select/select.all_flows_from", "Select/select.all_flows_to", "Select/-",
                     "Select/select.forward_refs", "Select/select.back_refs", "Select/-", "Select/select.complement", "Select/select.clear",
                     "More/Program Highlight/select.highlight_set", "More/Program Highlight/select.highlight_add", "More/Program Highlight/select.highlight_subtract",
                     "More/Program Highlight/select.highlight_clear", "More/Program Highlight/select.from_highlight", "More/Open and Close/listing.expand_all_data",
                     "More/Open and Close/listing.collapse_all_data", "More/Open and Close/-", "More/Open and Close/listing.open_all_functions",
                     "More/Open and Close/listing.close_all_functions", "More/Open and Close/listing.toggle_variables_shown",
                     "More/P-code Graphs/graph.pcode.control_flow", "More/P-code Graphs/graph.pcode.data_flow", "More/P-code Graphs/graph.pcode.stages",
                     "More/P-code Graphs/-", "More/P-code Graphs/graph.pcode.slice_forward", "More/P-code Graphs/graph.pcode.slice_backward", "More/-",
                     "More/decompiler.export", "More/decompiler.function_options", "More/compare.with", "More/decompiler.compare", "More/decompiler.which_rule",
                     "More/decompiler.debug_dump", "More/-", "More/listing.field_settings"},
                    "What the code views' context menus end with, whatever was clicked; written as ui.menu.item.function is. A command already in "
                    "the menu isn't shown again.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_panel.name, {"panel.go_to", "panel.show_references", "panel.select", "-", "panel.copy", "panel.copy_column", "panel.copy_address", "panel.select_all", "-", "panel.compare", "panel.export"},
                    "A panel table's context menu, by command id; \"-\" a separator."); !r) return r;
  if (auto r = list(keys::menu_symbol_tree.name,
                    {"symbol_tree.go_to", "symbol_tree.rename", "symbol_tree.delete", "-", "symbol_tree.create_namespace", "symbol_tree.create_class",
                     "symbol_tree.create_library", "symbol_tree.create_external_location", "symbol_tree.create_external_function", "-", "symbol_tree.convert_to_class", "symbol_tree.pin",
                     "symbol_tree.unpin", "-", "symbol_tree.cut", "symbol_tree.paste", "-", "symbol_tree.edit_external_location",
                     "symbol_tree.set_external_program", "view.panel.libraries", "-", "symbol_tree.toggle_follow_cursor"},
                    "The Symbol Tree's context menu, by command id; \"-\" a separator. A command that doesn't apply to the rows isn't shown.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_graph_bar.name,
                    {"graph.function.open", "graph.call_graph.open", "graph.program_calls", "graph.call_graph.paths", "-", "graph.data_graph.open", "graph.type_graph.open", "-", "graph.block_flow", "graph.code_flow", "graph.calls", "graph.calls_multiple_entry",
                     "graph.calls_overlapped_code", "graph.calls_isolated_entry", "graph.calls_partitioned_code", "-", "graph.data_references",
                     "graph.data_references_to", "graph.data_references_from", "-", "graph.pcode.control_flow", "graph.pcode.data_flow",
                     "graph.pcode.combined", "graph.pcode.selected", "graph.pcode.stages"},
                    "The Graph menu's commands, by id: \"-\" a separator, \"Submenu/id\" a command in a submenu of that name, \"Submenu/-\" a separator within it.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_graph.name,
                    {"graph.fold", "graph.unfold", "graph.regroup", "graph.fold_others", "graph.unfold_all", "-", "graph.group", "graph.add_to_group", "-",
                     "graph.show_reaching", "graph.show_reachable", "graph.show_paths", "graph.show_region", "graph.show_all", "-", "graph.block_color",
                     "graph.clear_block_color", "-", "graph.view.disassembly", "graph.view.c", "graph.view.raw_pcode", "graph.view.high_pcode",
                     "graph.view.summary", "-", "graph.ai.summarize", "graph.ai.comment", "graph.ai.explain_path", "graph.ai.ask", "-", "graph.fit", "graph.export_image",
                     "graph.export"},
                    "A function graph's context menu, by command id; \"-\" a separator.");
      !r) {
    return r;
  }
  if (auto r = list(keys::menu_tab.name,
                    {"tab.close", "tab.close_others", "tab.close_right", "-", "tab.copy_path", "-", "tab.split_right", "tab.split_down", "tab.new_window", "-", "tab.pin"},
                    "A program tab's context menu, by command id; \"-\" a separator."); !r) return r;
  if (auto r = list(keys::mouse_listing.name, {},
                    "Your mouse gestures in the listing, on top of the keymap's: \"Gesture=command.id\", such as "
                    "\"Ctrl+Alt+LeftClick=nav.show_references\"; \"Gesture=\" unbinds one."); !r) return r;
  if (auto r = list(keys::header_commands.name, {"app.settings"},
                    "Commands with a button on the right of the header bar, by id. Undo, Redo and Save are in the Edit and Project menus, "
                    "on their keys; the status bar counts the unsaved changes."); !r) return r;
  {
    Spec s = spec(keys::editing_style.name, Type::Enum, std::string("cursor"),
                  "Edits open in a small box at the listing's cursor (\"cursor\") or in a window of their own (\"dialog\").");
    s.category = "Editing";
    s.enum_values = {"cursor", "dialog"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::editing_guess_shorthand.name, Type::Bool, true,
                  "A name typed ending in ? is a guess, as Shift+Enter makes it. Off, the ? is just part of the name.");
    s.category = "Editing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::listing_show_colors.name, Type::Bool, true, "The listing shows the background colors set on it (Set Background Color).");
    s.category = "Listing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::editing_clear_kinds.name, Type::List,
                  settings::StringList{"instructions", "data", "symbols", "comments", "properties", "functions", "registers", "equates", "user_references",
                                           "analysis_references", "import_references", "default_references", "bookmarks"},
                  "What Clear with Options has ticked, as it was last used.");
    s.enum_values = std::get<settings::StringList>(s.default_value);
    s.category = "Editing";
    s.remembered = true;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::editing_confirm_deletes.name, Type::Bool, false,
                  "Deleting functions and clearing code, which undo can bring back, ask first. Deleting a memory block always asks.");
    s.category = "Editing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::indicators_show.name, Type::Bool, true,
                  "Guesses and AI work show with indicators. Off, a guess shows its stored name, with its ?; nothing in the program changes.");
    s.category = "Indicators";
    if (auto r = add(std::move(s)); !r) return r;
  }
  struct State {
    const keys::IndicatorKeys& keys;
    const char* who;
    const char* symbol;
    bool status_count;
  };
  for (const State& state : {State{keys::indicators_guess, "guesses", "?", true},
                             State{keys::indicators_ai_unreviewed, "unreviewed AI work", "\xe2\x9c\xa6", true},
                             State{keys::indicators_ai_reviewed, "reviewed AI work", "\xe2\x9c\xa7", false}}) {
    const std::string who = state.who;
    const auto channel = [&](Spec s, std::initializer_list<const char*> values = {}) {
      s.category = "Indicators";
      for (const char* v : values) s.enum_values.emplace_back(v);
      return add(std::move(s));
    };
    if (auto r = channel(spec(state.keys.underline.name, Type::Enum, std::string("none"), "How names of " + who + " are underlined."),
                         {"none", "dotted", "dashed", "solid", "wavy"}); !r) return r;
    if (auto r = channel(spec(state.keys.symbol.name, Type::String, std::string(state.symbol),
                              "The character that stands for " + who + ", in badges, the status bar and any mark.")); !r) return r;
    if (auto r = channel(spec(state.keys.margin.name, Type::Bool, false,
                              "Lines holding " + who + " are marked in the code margins, which then take more width.")); !r) return r;
    if (auto r = channel(spec(state.keys.glyph.name, Type::Enum, std::string("superscript"),
                              "The symbol just after names of " + who + ": raised, taking no width, or inline, taking a little."),
                         {"none", "superscript", "inline"}); !r) return r;
    if (auto r = channel(spec(state.keys.overview.name, Type::Bool, true, "The overview bar shows " + who + ".")); !r) return r;
    if (auto r = channel(spec(state.keys.tree_badge.name, Type::Bool, true, "The symbol tree badges " + who + ".")); !r) return r;
    if (auto r = channel(spec(state.keys.tint.name, Type::Bool, false, "Names of " + who + " take the indicator's color instead of their usual one.")); !r) return r;
    if (auto r = channel(spec(state.keys.background.name, Type::Bool, false, "Names of " + who + " have a tinted background.")); !r) return r;
    if (auto r = channel(spec(state.keys.status_count.name, Type::Bool, state.status_count, "The status bar counts " + who + ".")); !r) return r;
  }
  {
    Spec s = spec(keys::flow_arrow_width.name, Type::Int, std::int64_t{5}, "How wide the listing's margin for flow arrows is, in characters.");
    s.category = "Listing";
    s.min = 2;
    s.max = 30;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::go_to_width.name, Type::Int, std::int64_t{420}, "The widest Go to anything gets, in pixels; it takes what room the top bar has up to that.");
    s.min = 260;
    s.max = 4000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  // The rail is for what's used every session; the rest are a right-click on the rail away.
  if (auto r = list(keys::rail_panels.name,
                    {"decompiler", "project", "functions", "symbol_tree", "data_types", "strings", "-", "search", "references", "bookmarks", "call_trees", "-",
                     "symbol_table", "memory_map", "data"},
                    "The icon rail's buttons, top down: panels by id, and \"-\" for a line between two groups. A left pane panel shows there, one "
                    "at a time; the others open and close on their own. Right-click the rail to choose."); !r) return r;
  if (auto r = list(keys::rail_tools.name, {"scripts", "python"},
                    "The buttons at the foot of the icon rail, in order, written as ui.rail.panels is. Right-click the rail to choose."); !r) return r;
  {
    Spec s = spec(keys::panel_command.name, Type::Enum, std::string("focus_then_hide"),
                  "What a panel's command (its rail button, its key, View > Panels) does: focus_then_hide opens it and puts the keyboard there, hiding it only when it has the keyboard already; toggle opens it or hides it.");
    s.enum_values = {"focus_then_hide", "toggle"};
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::panel_single_click.name, Type::Bool, true, "One click on a row of a panel goes there, keeping the keyboard in the panel; otherwise it takes a double click.");
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::export_format.name, Type::Enum, std::string("csv"),
                  "What Export Table… writes a table as: csv (RFC 4180's quoting), tsv (tab-separated), jsonl (an object a row, keyed "
                  "by the columns' titles) or markdown (a Markdown table). The one picked in its dialog is kept here.");
    s.enum_values = {"csv", "tsv", "jsonl", "markdown"};
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::export_rows.name, Type::Enum, std::string("auto"),
                  "Which rows Export Table… writes: all, every row shown (those the filter leaves); selected, the selected rows; auto, the "
                  "selected rows when more than one is, else every row shown. Columns are those shown, in their order.");
    s.enum_values = {"auto", "all", "selected"};
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::export_header.name, Type::Bool, true, "Export Table… writes the columns' titles first (a Markdown table always has them).");
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::export_directory.name, Type::String, std::string(),
                  "The folder Export Table… starts in; empty is the home folder. The folder of each export is kept here.");
    s.category = "Panels";
    s.remembered = true;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::panel_symbol_colors.name, Type::Bool, true, "The panels' tables and trees show what each symbol is: a chip before its name (a function, a thunk, an import, a label …).");
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  if (auto r = list(keys::statusbar_location.name, {"address", "symbol_offset", "file_offset"},
                    "What the status bar's location says of the cursor, a segment each, in order: address (click to go to another), symbol_offset "
                    "(the function, else the label, and the offset from it: main +0x24; click to go to its start), file_offset (the memory block "
                    "and the imported file's offset of its byte; click for Memory Map), field (the listing field it's in)."); !r) return r;
  {
    // A view's options: about ten of its settings, the ones changed most.
    const auto options = [&](std::string_view key, settings::StringList def, std::string_view view) {
      return list(key, std::move(def),
                  "What the " + std::string(view) + " tab's options show (the sliders button on its tab row): its settings, by key, in order.");
    };
    if (auto r = options(keys::view_options_listing.name,
                         {"listing.layout.preset", "listing.field_header.show", "listing.bytes.group_size", "listing.bytes.upper_case", "listing.format.function_plates",
                          "listing.variables.shown", "listing.pcode.show", "listing.hover.enabled", "listing.highlight.auto", "listing.show_colors"},
                         "Listing");
        !r) return r;
    if (auto r = options(keys::view_options_decompiler.name,
                         {"decompiler.display.integer_format", "decompiler.display.namespaces", "decompiler.display.disable_casts", "decompiler.display.print_null",
                          "decompiler.display.inplace_operators", "decompiler.display.comments.plate", "decompiler.display.comments.warning",
                          "decompiler.display.braces.function", "decompiler.follow_out", "decompiler.minimap"},
                         "Decompiler");
        !r) return r;
    if (auto r = options(keys::view_options_function_graph.name,
                         {"graph.function.view", "graph.function.layout", "graph.function.edge_labels", "graph.function.not_taken_dotted", "graph.function.focus_highlight",
                          "graph.function.header_buttons", "graph.view.satellite", "graph.view.tools", "graph.view.scroll_wheel_pans", "graph.view.animation"},
                         "Function Graph");
        !r) return r;
    if (auto r = options(keys::view_options_call_graph.name,
                         {"graph.calls.caller_depth", "graph.calls.callee_depth", "graph.calls.externals", "graph.calls.hide_library", "graph.calls.fold_thunks",
                          "graph.calls.namespaces", "graph.calls.card_details", "graph.calls.tail_jumps", "graph.calls.edge_labels", "graph.view.satellite"},
                         "Call Graph");
        !r) return r;
    if (auto r = options(keys::view_options_hex.name,
                         {"hex.bytes_per_line", "hex.address_mode", "hex.highlight_line", "hex.highlight_equal", "hex.tint_units", "hex.outline_data", "hex.pointers"}, "Hex");
        !r) return r;
  }
  if (auto r = list(keys::statusbar_items.name, {"location", "selection", "marked", "tasks", "language", "keymap", "unsaved"},
                    "What the status bar shows, in order. At the left, where the cursor is: location (its place), function (the function it is "
                    "in; click to go to its entry), instruction (its instruction as SLEIGH prints it), fragment (the program tree fragment it is "
                    "in, from the Program Trees panel's tree), selection (how many addresses are selected; click for the Select menu), marked "
                    "(how many guesses and AI names the program has; click to list them). At the right, the state of things: tasks (what runs, "
                    "and what came of it; click for the list), language (the program's language and compiler; click for its summary), keymap "
                    "(click to change it), unsaved (how many changes Save would write; click to save, undo or redo), project (its name and "
                    "whether it is writable), analysis (the analyzer running, in words; the top bar's pill shows it too)."); !r) return r;
  // Hovers.
  {
    Spec s = spec(keys::hover_enabled.name, Type::Bool, true,
                  "Resting the mouse on a label, address or reference in the listing previews the listing "
                  "there; on a scalar, its other forms. Ctrl pins the preview; Esc closes it.");
    s.category = "Listing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::hover_delay.name, Type::Duration, std::int64_t{500},
                  "How long the mouse rests before a hover preview shows.");
    s.category = "Listing";
    s.min = 0;
    s.max = 10'000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::hover_lines.name, Type::Int, std::int64_t{14}, "How many lines of listing a hover preview shows.");
    s.category = "Listing";
    s.min = 3;
    s.max = 80;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::hover_source_map.name, Type::Bool, true,
                  "Resting the mouse on a Source Map field's entry shows the source file's full path and the line.");
    s.category = "Listing";
    if (auto r = add(std::move(s)); !r) return r;
    struct Kind {
      const settings::Key<bool>& key;
      const char* doc;
      const char* ghidra;
    };
    const Kind kinds[] = {
        {keys::hover_address, "Resting the mouse on the Address field shows where the address is: from the image base, in its block, in its function, its data's path, the imported file's offset, its source lines and the layers over it, each to copy (Ctrl, then click).", "Listing Popups.Address Display"},
        {keys::hover_references, "Resting the mouse on a reference, label or function name previews the listing at its target.", "Listing Popups.Reference Code Viewer"},
        {keys::hover_scalars, "Resting the mouse on a scalar shows it in hex, decimal, signed and its other forms.", "Listing Popups.Scalar Operand Display"},
        {keys::hover_types, "Resting the mouse on a data type's name shows the type as C.", "Listing Popups.Data Type Display"},
    };
    for (const Kind& k : kinds) {
      Spec h = spec(k.key.name, Type::Bool, true, k.doc);
      h.category = "Listing";
      h.ghidra_option = k.ghidra;
      if (auto r = add(std::move(h)); !r) return r;
    }
  }
  // Windows.
  {
    Spec s = spec(keys::open_programs_in.name, Type::Enum, std::string("tab"),
                  "Where programs open from the project: tab, in the current window, or window, in a new one. "
                  "Shift+Enter does the other, and the project tree's menu has both.");
    s.category = "Windows";
    s.enum_values = {"tab", "window"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::link_cursors.name, Type::Bool, true,
                  "Views of a program follow each other's cursor, in any window, until they're pinned from "
                  "their tab's menu.");
    s.category = "Windows";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::custom_title_bar.name, Type::Bool, true,
                  "Geryon draws its own window controls in the top bar instead of the system's title bar. Drag the top "
                  "bar to move the window, double-click it to maximize, and drag the edges to resize.");
    s.category = "Windows";
    s.apply = settings::Apply::Restart;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::tab_kind_prefix.name, Type::Bool, false,
                  "A view's tab says what kind of view it is before its name (Decompile: main, Graph: main). Off, its icon and color say it, and the tab's tooltip.");
    s.category = "Windows";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::decompiler_beside.name, Type::Bool, true,
                  "A window's decompiler opens to the right of the first program it shows, and follows "
                  "whichever listing is in front.");
    s.category = "Windows";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::new_window_layout.name, Type::Enum, std::string("copy"),
                  "The panels a new window starts with: copy, as the window it came from has them, or default.");
    s.category = "Windows";
    s.enum_values = {"copy", "default"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::restore_programs.name, Type::Enum, std::string("lazy"),
                  "What comes back of a project's open programs: lazy, every tab, each program loading when it's "
                  "first shown; all, every tab, loading at once; or none, the windows only.");
    s.category = "Windows";
    s.enum_values = {"lazy", "all", "none"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  // Field layouts.
  {
    Spec s = spec(keys::layout_preset.name, Type::String, std::string("tight"),
                  "The listing's field layout: tight (Ghidra's with the spare margin on the left taken out), ghidra (Ghidra's default), "
                  "compact, ida, or the id of a layout of your own (a file in the layouts directory of Geryon's configuration directory).");
    s.category = "Listing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::fit_address_column.name, Type::Bool, true,
                  "The listing's address column is as wide as the program's addresses (a 32-bit program's "
                  "are 8 digits), moving the rest in by as much; off, it is as wide as the layout has it. "
                  "With the field header shown, the layout's own widths show, to be edited.");
    s.category = "Listing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::field_header_show.name, Type::Bool, false,
                  "Shows the field header above the listing, where the layout's fields are moved, resized, "
                  "added and removed.");
    s.category = "Listing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  // Limited flow selections, with Ghidra's defaults.
  {
    const struct {
      std::string_view key;
      bool value;
      const char* what;
      const char* option;
    } flows[] = {
        {keys::flow_computed_call.name, false, "computed calls", "Follow computed call"},
        {keys::flow_conditional_call.name, false, "conditional calls", "Follow conditional call"},
        {keys::flow_unconditional_call.name, false, "unconditional calls", "Follow unconditional call"},
        {keys::flow_computed_jump.name, false, "computed jumps", "Follow computed jump"},
        {keys::flow_conditional_jump.name, true, "conditional jumps", "Follow conditional jump"},
        {keys::flow_unconditional_jump.name, true, "unconditional jumps", "Follow unconditional jump"},
        {keys::flow_pointers.name, false, "pointers", "Follow pointers"},
    };
    for (const auto& f : flows) {
      Spec s = spec(f.key, Type::Bool, f.value, std::string("Limited flow selections follow ") + f.what + ".");
      s.category = "Selection";
      s.ghidra_option = std::string("Selection by Flow.") + f.option;
      if (auto r = add(std::move(s)); !r) return r;
    }
  }
  // Highlights.
  {
    Spec s = spec(keys::highlight_auto.name, Type::Bool, true,
                  "The token at the cursor (a register, label, scalar, address …) is highlighted everywhere "
                  "it shows in the listing.");
    s.category = "Listing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::highlight_scoped_registers.name, Type::Bool, true,
                  "A register at the cursor is highlighted only where its value there is in use: back to the instructions that set it and "
                  "on until it's set again, the sets in listing.highlight_scoped_write, the uses in listing.highlight_scoped_read.");
    s.category = "Listing";
    s.ghidra_option = "Cursor Text Highlight.Scope Register Operand";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::highlight_pin_click.name, Type::Enum, std::string("alt_click"),
                  "The click that pins (or unpins) a highlight on the token under the mouse: alt_click, "
                  "middle_click (as Ghidra), ctrl_alt_click or none. Pin Highlight (Ctrl+Shift+F7, and "
                  "Ctrl+Shift+H outside the Ghidra keymap) pins the cursor's token; Esc or Clear Highlights unpins them all.");
    s.category = "Listing";
    s.enum_values = {"alt_click", "middle_click", "ctrl_alt_click", "none"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  // Ghidra's Decompiler Outgoing Events.
  {
    Spec s = spec(keys::decompiler_follow_out.name, Type::Bool, true,
                  "Moving the cursor in a decompiler tab moves the listing's to the same address (Ghidra's Decompiler Outgoing "
                  "Events); off, the listing stays where it is, and the decompiler still follows the listing.");
    s.category = "Decompiler";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::decompiler_minimap.name, Type::Bool, true,
                  "A function taller than the decompiler's view gets a narrow map down its right edge: its lines "
                  "as blocks in their colors, the part in view framed. A click or a drag there scrolls to that "
                  "part.");
    s.category = "Decompiler";
    if (auto r = add(std::move(s)); !r) return r;
  }
  // Ghidra's Show Function Variables by Default.
  {
    Spec s = spec(keys::listing_variables_shown.name, Type::Bool, false,
                  "Functions show their variables (the return, parameters and locals) in the listing; off, they "
                  "fold into the function's title row, which says how many locals it has. Space on the title, or "
                  "a click on its count, shows or hides one function's; changing this resets those (Ghidra's "
                  "Show Function Variables by Default). Copy keeps them either way.");
    s.category = "Listing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  // Raw p-code.
  {
    Spec s = spec(keys::pcode_show.name, Type::Bool, false,
                  "The listing shows every instruction's p-code (Ghidra's PCode field); Alt+Shift+P shows one "
                  "instruction's.");
    s.category = "Listing";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::pcode_raw.name, Type::Bool, false,
                  "The listing's p-code shows varnodes raw, as (space, offset, size), instead of by register "
                  "and address.");
    s.category = "Listing";
    s.ghidra_option = "Pcode Field.Display Raw Pcode";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::pcode_max_lines.name, Type::Int, std::int64_t{30},
                  "The most p-code lines the listing shows under an instruction (0: all).");
    s.category = "Listing";
    s.min = 0;
    s.max = 10'000;
    s.ghidra_option = "Pcode Field.Maximum Lines To Display";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::pcode_panel_variant.name, Type::Enum, std::string("listing"),
                  "Which p-code the P-code panel shows: listing (with the program's overrides, as the PCode "
                  "field), sleigh (the language's alone), decompiler (with the injections a decompile sees), "
                  "or the high p-code of a simplification style.");
    s.category = "Panels";
    s.enum_values = {"listing", "sleigh", "decompiler", "high-decompile", "high-normalize", "high-paramid", "high-register", "high-firstpass"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::pcode_panel_raw.name, Type::Bool, false,
                  "The P-code panel shows varnodes raw, as (space, offset, size).");
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::search_max_results.name, Type::Int, std::int64_t{5000},
                  "The Search panel stops after this many matches.");
    s.category = "Search";
    s.min = 1;
    s.max = 10'000'000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    // The Strings panel's candidates: Ghidra's String Search options, and Encoded Strings'
    // charsets.
    const auto strings = [&](Spec s) {
      s.category = "Strings";
      return add(std::move(s));
    };
    Spec min = spec(keys::strings_min_length.name, Type::Int, std::int64_t{5}, "The Strings panel's candidates: the fewest characters a string has.");
    min.min = 2;
    min.max = 1000;
    if (auto r = strings(std::move(min)); !r) return r;
    Spec align = spec(keys::strings_alignment.name, Type::Int, std::int64_t{1}, "The Strings panel's candidates: where a string may start, a multiple of this.");
    align.min = 1;
    align.max = 64;
    if (auto r = strings(std::move(align)); !r) return r;
    if (auto r = strings(spec(keys::strings_null_terminated.name, Type::Bool, true, "The Strings panel's candidates: only strings that end with a NUL.")); !r) return r;
    if (auto r = strings(spec(keys::strings_ascii.name, Type::Bool, true,
                              "The Strings panel's candidates: Ghidra's String Search, printable ASCII in 1-, 2- and 4-byte units.")); !r) {
      return r;
    }
    if (auto r = strings(spec(keys::strings_charsets.name, Type::List, settings::StringList{},
                              "The Strings panel's candidates: other charsets to find strings in (Shift_JIS, GBK, windows-1251 …), as Encoded Strings does.")); !r) {
      return r;
    }
    if (auto r = strings(spec(keys::strings_pascal.name, Type::Bool, false,
                              "The Strings panel's candidates: Pascal strings, with a 1- or 2-byte length before their characters, in place of the other ASCII ones "
                              "(String Search's Pascal Strings).")); !r) {
      return r;
    }
    Spec model = spec(keys::strings_word_model.name, Type::String, std::string("StringModel.sng"),
                      "The Strings panel's candidates: the word model that says whether each string is text (Is Word): a .sng file, or one by name in the "
                      "Ghidra install's stringngrams; empty for none.");
    model.ghidra_option = "Strings.Default String Model Filename";
    if (auto r = strings(std::move(model)); !r) return r;
    if (auto r = strings(spec(keys::strings_words_only.name, Type::Bool, false, "The Strings panel's candidates: only the strings the word model takes for text.")); !r) {
      return r;
    }
    // Encoded Strings' options and filters.
    const auto encoded = [&](const settings::Key<bool>& key, bool value, const char* doc, const char* ghidra) {
      Spec e = spec(key.name, Type::Bool, value, doc);
      e.ghidra_option = std::string("Encoded Strings: ") + ghidra;
      return strings(std::move(e));
    };
    if (auto r = encoded(keys::strings_encoded_align_start, true, "The Strings panel's charsets: a string starts at its characters' alignment.", "Align start of string"); !r) return r;
    if (auto r = encoded(keys::strings_encoded_break_on_ref, true, "The Strings panel's charsets: a string ends before the next address something refers to.", "Truncate at ref"); !r) return r;
    if (auto r = encoded(keys::strings_encoded_exclude_codec_errors, true, "The Strings panel's charsets: leave out strings that don't decode.", "Exclude codec errors"); !r) {
      return r;
    }
    if (auto r = encoded(keys::strings_encoded_exclude_control, true,
                         "The Strings panel's charsets: leave out strings with control characters other than tab, CR and LF, or characters Unicode doesn't define.",
                         "Exclude non-std ctrl chars");
        !r) {
      return r;
    }
    Spec required = spec(keys::strings_encoded_required_script.name, Type::String, std::string(),
                         "The Strings panel's charsets: only strings with characters of this script (Java's name: HAN, CYRILLIC, HIRAGANA …); empty for any.");
    required.ghidra_option = "Encoded Strings: Require script";
    if (auto r = strings(std::move(required)); !r) return r;
    if (auto r = encoded(keys::strings_encoded_allow_latin, true, "The Strings panel's charsets: strings may have Latin letters too.", "A-Z"); !r) return r;
    if (auto r = encoded(keys::strings_encoded_allow_common, true, "The Strings panel's charsets: strings may have Common characters (digits, spaces, punctuation) too.", "0-9,!?");
        !r) {
      return r;
    }
    if (auto r = encoded(keys::strings_encoded_allow_other, true, "The Strings panel's charsets: strings may have characters of any other script too.", "Any"); !r) return r;
    if (auto r = encoded(keys::strings_encoded_require_valid, false,
                         "The Strings panel's charsets: only strings the word model's trigrams take for valid text (strings.candidates.word_model).",
                         "Exclude invalid strings");
        !r) {
      return r;
    }
    if (auto r = strings(spec(keys::strings_make_auto_label.name, Type::Bool, false,
                              "Make String labels each string it makes with its type's default label (s_hello); off, the listing's dynamic labels show.")); !r) {
      return r;
    }
    if (auto r = strings(spec(keys::strings_make_alignment_nulls.name, Type::Bool, false,
                              "Make String takes in the NULs after a string up to the candidates' alignment (a Pascal string's as Alignment data).")); !r) {
      return r;
    }
    if (auto r = strings(spec(keys::strings_make_truncate.name, Type::Bool, false,
                              "Make String cuts a string short where other data or an instruction starts in it; off, that string is left out.")); !r) {
      return r;
    }
    Spec picker = spec(keys::strings_charset_picker_bytes.name, Type::Int, std::int64_t{128},
                       "The charset picker (Choose Charset, the Charset setting's Choose, the Strings panel's charsets): how many bytes it reads in "
                       "each charset from the cursor, where no string or data item there bounds them (one that does is read whole, up to 4096).");
    picker.min = 2;
    picker.max = 4096;
    if (auto r = strings(std::move(picker)); !r) return r;
  }
  {
    Spec s = spec(keys::copy_mask.name, Type::List, settings::StringList{"addresses"},
                  "What Copy As's YARA Hex String and Search Pattern formats mask in instructions: operands, scalars, addresses, data.");
    s.enum_values = {"operands", "scalars", "addresses", "data"};
    s.category = "Copy";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    // Export.
    const auto ex = [&](Spec s, std::string ghidra = {}) {
      s.category = "Export";
      s.ghidra_option = std::move(ghidra);
      return add(std::move(s));
    };
    Spec last = spec(keys::export_last_format.name, Type::String, std::string("gzf"), "The export format the Export dialog starts with: the last one used.");
    last.level = settings::Level::Advanced;
    last.remembered = true;
    if (auto r = ex(std::move(last)); !r) return r;
    Spec folder = spec(keys::export_last_folder.name, Type::String, std::string(), "The folder the Export dialog starts in: the last one exported to; empty for your home folder.");
    folder.level = settings::Level::Advanced;
    folder.remembered = true;
    if (auto r = ex(std::move(folder)); !r) return r;
    if (auto r = ex(spec(keys::export_original_modified.name, Type::Bool, true,
                         "Original File exports the file with its patches (applied relocations put back, as Ghidra does); off, as it was imported."),
                    "Export User Byte Modifications"); !r) {
      return r;
    }
    if (auto r = ex(spec(keys::export_original_directory.name, Type::Bool, false,
                         "Original File writes each of a program's file sources to a directory, as <dir>.0, <dir>.1 …; off, the first alone."),
                    "Save Multiple File Sources To Directory"); !r) {
      return r;
    }
    if (auto r = ex(spec(keys::export_raw_loaded_only.name, Type::Bool, false, "Raw Bytes writes loaded memory only; off, every initialized block as Ghidra does.")); !r) return r;
    Spec ihex = spec(keys::export_ihex_record_size.name, Type::Int, std::int64_t{16}, "Bytes in each Intel HEX record.");
    ihex.min = 1;
    ihex.max = 255;
    if (auto r = ex(std::move(ihex), "Record Size"); !r) return r;
    if (auto r = ex(spec(keys::export_ihex_align.name, Type::Bool, false, "Intel HEX leaves out records shorter than the record size."), "Align To Record Size"); !r) return r;
    Spec srec = spec(keys::export_srec_record_size.name, Type::Int, std::int64_t{16}, "Bytes in each S-record.");
    srec.min = 1;
    srec.max = 250;
    if (auto r = ex(std::move(srec)); !r) return r;
    // The listing as it shows.
    Spec html_theme = spec(keys::export_html_theme.name, Type::Enum, std::string("current"),
                           "The listing as HTML's colors: current, the window's theme; print, dark text on white. Without the window, print.");
    html_theme.enum_values = {"current", "print"};
    if (auto r = ex(std::move(html_theme)); !r) return r;
    if (auto r = ex(spec(keys::export_html_links.name, Type::Bool, true, "The listing as HTML makes references links to what they refer to, where that's exported too.")); !r) return r;
    Spec pdf_theme = spec(keys::export_pdf_theme.name, Type::Enum, std::string("print"),
                          "The listing as PDF's colors: print, dark text on white; current, the window's theme.");
    pdf_theme.enum_values = {"print", "current"};
    if (auto r = ex(std::move(pdf_theme)); !r) return r;
    Spec page = spec(keys::export_pdf_page.name, Type::Enum, std::string("A4"), "The listing as PDF's page size.");
    page.enum_values = {"A4", "Letter", "A3", "Legal"};
    if (auto r = ex(std::move(page)); !r) return r;
    if (auto r = ex(spec(keys::export_pdf_landscape.name, Type::Bool, true, "The listing as PDF's pages are landscape, which fits its columns in a larger type.")); !r) return r;
    for (const keys::XmlExportOption& x : keys::kXmlExportOptions) {
      if (auto r = ex(spec(x.key.name, Type::Bool, true, "XML includes " + std::string(x.about) + "."), std::string(x.ghidra)); !r) return r;
    }
    if (auto r = ex(spec(keys::export_xml_user.name, Type::Bool, false,
                         "XML names who wrote it (INFO_SOURCE's USER, as Ghidra does); off, it leaves the name out.")); !r) {
      return r;
    }
    // C.
    if (auto r = ex(spec(keys::export_c_header.name, Type::Bool, true,
                         "The export writes a .h beside the .c with the types, equates, helpers and prototypes, which the .c includes; off, they head the .c."),
                    "Create Header File (.h)"); !r) {
      return r;
    }
    if (auto r = ex(spec(keys::export_c_types.name, Type::Bool, true,
                         "The export writes the program's data types, as Export C Header does, and its equates as #defines (an enum's members are the enum's)."),
                    "Emit Data-type Definitions"); !r) {
      return r;
    }
    if (auto r = ex(spec(keys::export_c_globals.name, Type::Bool, true,
                         "The export declares the globals the functions use, in address order, typed as the program's data is where there's some."),
                    "Emit Referenced Globals"); !r) {
      return r;
    }
    if (auto r = ex(spec(keys::export_c_helpers.name, Type::Bool, true,
                         "The export defines what the decompiler writes that C doesn't have: CONCAT44, SUB84, ZEXT48, CARRY4 and the rest, the types it makes up "
                         "(unkbyte10), built-ins the types leave out, and calling conventions' names. Only what the functions use.")); !r) {
      return r;
    }
    if (auto r = ex(spec(keys::export_c_addresses.name, Type::Bool, true, "Each function starts with a comment of its name and address, and each global with its address.")); !r) {
      return r;
    }
    if (auto r = ex(spec(keys::export_c_compilable.name, Type::Bool, false,
                         "The types are written as the header a compiler takes (Export C Header's compilable header), which renames some types; "
                         "the functions keep the program's names.")); !r) {
      return r;
    }
    Spec c_comments = spec(keys::export_c_comment_style.name, Type::Enum, std::string("decompiler"),
                           "How the export writes comments: decompiler, as the decompiler's comment style has them; c, /* */; cplusplus, //.");
    c_comments.enum_values = {"decompiler", "c", "cplusplus"};
    if (auto r = ex(std::move(c_comments), "Use C++ Style Comments (//)"); !r) return r;
    if (auto r = ex(spec(keys::export_c_tags.name, Type::String, std::string(),
                         "The export leaves out the functions with any of these function tags, by name, comma separated, or with "
                         "export.c.exclude_tags off writes only them. A tag the program hasn't is no filter."),
                    "Function Tags to Filter"); !r) {
      return r;
    }
    if (auto r = ex(spec(keys::export_c_exclude_tags.name, Type::Bool, true, "The functions with one of export.c.tags are left out; off, they're the only functions written."),
                    "Function Tags Excluded"); !r) {
      return r;
    }
    if (auto r = ex(spec(keys::export_c_skip_library.name, Type::Bool, false,
                         "The export leaves out library code: thunks, and functions Function ID named (its bookmark or plate comment).")); !r) {
      return r;
    }
  }
  {
    // The Compare tab.
    const auto cmp = [&](Spec s, std::string ghidra = {}) {
      s.category = "Compare";
      s.ghidra_option = std::move(ghidra);
      return add(std::move(s));
    };
    if (auto r = cmp(spec(keys::compare_ignore_bytes.name, Type::Bool, false, "The Compare tab's listing doesn't mark matched instructions whose bytes differ.")); !r) return r;
    if (auto r = cmp(spec(keys::compare_ignore_constants.name, Type::Bool, false,
                          "The Compare tab's listing doesn't count different constants or addresses in operands as a change."));
        !r) {
      return r;
    }
    if (auto r = cmp(spec(keys::compare_ignore_registers.name, Type::Bool, false,
                          "The Compare tab's listing doesn't count different registers of the same width in operands as a change."));
        !r) {
      return r;
    }
    if (auto r = cmp(spec(keys::compare_exact_constants.name, Type::Bool, false,
                          "The Compare tab's C matches constants only where their values agree."),
                     "Match Constants Exactly");
        !r) {
      return r;
    }
    Spec view = spec(keys::compare_view.name, Type::Enum, std::string("listing"),
                     "What the Compare tab shows first: listing, the instructions; c, the decompiles; graph, the CFG diff.");
    view.enum_values = {"listing", "c", "graph"};
    view.level = settings::Level::Advanced;
    if (auto r = cmp(std::move(view)); !r) return r;
    // Apply: what Geryon's Comments apply takes, past Ghidra's own applies.
    Spec kinds = spec(keys::compare_apply_comment_kinds.name, Type::List, settings::StringList{"EOL", "PRE", "POST", "PLATE", "REPEATABLE"},
                      "The comments Apply → Comments takes from the other function's matched instructions: EOL, PRE, POST, PLATE, REPEATABLE.");
    kinds.enum_values = std::get<settings::StringList>(kinds.default_value);
    if (auto r = cmp(std::move(kinds)); !r) return r;
    if (auto r = cmp(spec(keys::compare_apply_keep_comments.name, Type::Bool, true,
                          "Apply → Comments leaves a comment this side already has in place, rather than putting the other side's over it."));
        !r) {
      return r;
    }
    // The Graph view, the CFG diff.
    Spec mode = spec(keys::compare_graph_mode.name, Type::Enum, std::string("combined"),
                     "How the Compare tab's Graph view draws the two functions: combined, one union graph with changed blocks as a unified diff; "
                     "side_by_side, each function's own blocks at the union's places.");
    mode.enum_values = {"combined", "side_by_side"};
    if (auto r = cmp(std::move(mode)); !r) return r;
    if (auto r = cmp(spec(keys::compare_graph_structural_match.name, Type::Bool, true,
                          "The Graph view matches the blocks the instruction correlation leaves by structure too: one whose matched neighbors leave a "
                          "single candidate."));
        !r) {
      return r;
    }
    Spec fold = spec(keys::compare_graph_fold_min_blocks.name, Type::Int, std::int64_t{2},
                     "The fewest identical blocks a single-entry single-exit region of the Graph view folds with; 0 folds none.");
    fold.min = 0;
    fold.max = 1000;
    if (auto r = cmp(std::move(fold)); !r) return r;
  }
  {
    // The Checksums panel: Ghidra's Generate Checksum options, and more.
    const auto sums = [&](Spec s) {
      s.category = "Checksums";
      return add(std::move(s));
    };
    Spec algorithms = spec(keys::checksums_algorithms.name, Type::List,
                           settings::StringList{"checksum8", "checksum16", "checksum32", "adler32", "crc16", "crc16_ccitt", "crc32", "crc32c", "crc64", "md2", "md5",
                                                "sha1", "sha256", "sha384", "sha512", "sha3_256", "blake2b"},
                           "The Checksums panel's algorithms, in the order it shows them. Ghidra has all but crc32c, crc64, sha3_256 and blake2b.");
    algorithms.enum_values = std::get<settings::StringList>(algorithms.default_value);
    if (auto r = sums(std::move(algorithms)); !r) return r;
    Spec source = spec(keys::checksums_source.name, Type::Enum, std::string("selection"),
                       "What the Checksums panel sums: the selection, the function or memory block at the cursor, all initialized memory, the imported "
                       "file, or the file with its patches (as Export writes it).");
    source.enum_values = {"selection", "function", "block", "memory", "file", "patched_file"};
    if (auto r = sums(std::move(source)); !r) return r;
    Spec hex = spec(keys::checksums_hex.name, Type::Bool, true, "The Checksums panel shows sums in hex, else in decimal.");
    hex.ghidra_option = "As Hex";
    if (auto r = sums(std::move(hex)); !r) return r;
    if (auto r = sums(spec(keys::checksums_xor.name, Type::Bool, false, "Checksum-8, -16 and -32 XOR their words rather than adding them.")); !r) return r;
    if (auto r = sums(spec(keys::checksums_carry.name, Type::Bool, false, "Checksum-8, -16 and -32 fold their carries back in.")); !r) return r;
    if (auto r = sums(spec(keys::checksums_ones.name, Type::Bool, false, "Sums and CRCs are shown as their ones' complement.")); !r) return r;
    if (auto r = sums(spec(keys::checksums_twos.name, Type::Bool, false, "Sums and CRCs are shown as their two's complement.")); !r) return r;
    Spec order = spec(keys::checksums_word_order.name, Type::Enum, std::string("big"),
                      "How Checksum-16 and -32 read their words: big-endian as Ghidra does, little-endian, or in the program's byte order.");
    order.enum_values = {"big", "little", "program"};
    if (auto r = sums(std::move(order)); !r) return r;
    Spec limit = spec(keys::checksums_auto_limit.name, Type::Int, std::int64_t{4 * 1024 * 1024},
                      "The most bytes the Checksums panel sums again by itself as the selection or cursor moves; more wait for Refresh.");
    limit.min = 0;
    limit.max = 1LL << 40;
    if (auto r = sums(std::move(limit)); !r) return r;
  }
  {
    // The Hex tab.
    const auto hex = [&](Spec s) {
      s.category = "Hex";
      return add(std::move(s));
    };
    Spec per_line = spec(keys::hex_bytes_per_line.name, Type::Int, std::int64_t{16}, "The Hex tab's bytes a row.");
    per_line.min = 1;
    per_line.max = 256;
    per_line.ghidra_option = "ByteViewer.Bytes Per Line";
    if (auto r = hex(std::move(per_line)); !r) return r;
    if (auto r = hex(spec(keys::hex_columns.name, Type::List, settings::StringList{"hex", "text"},
                          "The Hex tab's columns, in order: hex, dec, oct, bin, float or text, each with its size (hex4, dec2, float8) and options "
                          "after a colon: le, be, program or mem (how a cell of several bytes is read), u (unsigned), upper; text:CHARSET.")); !r) {
      return r;
    }
    Spec mode = spec(keys::hex_address_mode.name, Type::Enum, std::string("address"),
                     "What the Hex tab's first column shows: the address, the offset in the imported file, or the offset in the memory block.");
    mode.enum_values = {"address", "file_offset", "block_offset"};
    if (auto r = hex(std::move(mode)); !r) return r;
    if (auto r = hex(spec(keys::hex_tint_units.name, Type::Bool, true,
                          "The Hex tab colors bytes by what holds them: instructions, data, undefined, uninitialized, as the overview bar does.")); !r) {
      return r;
    }
    Spec line = spec(keys::hex_highlight_line.name, Type::Bool, true, "The Hex tab marks the cursor's row.");
    line.ghidra_option = "ByteViewer.Highlight Cursor Line";
    if (auto r = hex(std::move(line)); !r) return r;
    Spec code = spec(keys::hex_edit_code.name, Type::Enum, std::string("redisassemble"),
                     "Bytes typed over an instruction in the Hex tab: redisassemble (patched, and the code read again) or refuse (as Ghidra's byte viewer does).");
    code.enum_values = {"redisassemble", "refuse"};
    if (auto r = hex(std::move(code)); !r) return r;
    Spec idle = spec(keys::hex_commit_idle.name, Type::Int, std::int64_t{3000},
                     "Milliseconds after the last byte typed in the Hex tab before the pending bytes are patched; 0 waits for Enter or leaving them.");
    idle.min = 0;
    idle.max = 600000;
    if (auto r = hex(std::move(idle)); !r) return r;
    if (auto r = hex(spec(keys::hex_edit_default.name, Type::Bool, false, "A new Hex tab starts with editing on.")); !r) return r;
  }
  {
    // Where a program opens.
    Spec re = spec(keys::range_ends.name, Type::Enum, std::string("start"),
                   "Where stepping through a selection's, the highlight's or a layer's ranges stops: start, each range's first address; start_and_end, its last one too before going on (Ghidra's Top and Bottom of Range).");
    re.enum_values = {"start", "start_and_end"};
    re.category = "Navigation";
    re.ghidra_option = "Navigation.Range Navigation";
    if (auto r = add(std::move(re)); !r) return r;
    Spec sh = spec(keys::selection_history.name, Type::Int, std::int64_t{20},
                   "How many selections a listing remembers for Restore Selection, the newest first: one is kept when another replaces it or it's cleared (Ghidra keeps one).");
    sh.category = "Selection";
    sh.min = 1;
    sh.max = 1000;
    if (auto r = add(std::move(sh)); !r) return r;
    Spec st = spec(keys::selection_table_rows.name, Type::Int, std::int64_t{100'000},
                   "The most rows Table from Selection and Ranges from Selection make; past it the status says how many were left out (Ghidra's Table From Selection Limit, 500).");
    st.category = "Selection";
    st.ghidra_option = "Selection Tables.Table From Selection Limit";
    st.min = 1;
    st.max = 10'000'000;
    if (auto r = add(std::move(st)); !r) return r;
    Spec sm = spec(keys::selection_range_min.name, Type::Int, std::int64_t{1},
                   "The shortest range, in bytes, that Ranges from Selection lists (Ghidra's Minimum Length of Address Range in Range Table).");
    sm.category = "Selection";
    sm.ghidra_option = "Selection Tables.Minimum Length of Address Range in Range Table";
    sm.min = 1;
    if (auto r = add(std::move(sm)); !r) return r;
    Spec ne = spec(keys::navigation_external.name, Type::Enum, std::string("ask"),
                   "Following an external function or reference: ask (a menu of its linkage in this program, the pointers and thunks, and of the library's program, which opens in a tab of its own); "
                   "linkage (Ghidra's Navigate to Linkage: to the pointer or thunk, and into the library when followed again from there); library (straight to the library's program).");
    ne.enum_values = {"ask", "linkage", "library"};
    ne.category = "Navigation";
    ne.ghidra_option = "Navigation.External Navigation";
    if (auto r = add(std::move(ne)); !r) return r;
    Spec gp = spec(keys::go_to_other_programs.name, Type::Enum, std::string("offer"),
                   "What Go to Anything does with the other open programs: offer lists their matches below this program's, never switching tabs unless one is chosen; never searches this program alone (Ghidra's 'Go To' in Current Program Only).");
    gp.enum_values = {"offer", "never"};
    gp.category = "Navigation";
    gp.ghidra_option = "Navigation.'Go To' in Current Program Only";
    if (auto r = add(std::move(gp)); !r) return r;
    Spec fi = spec(keys::follow_indirection.name, Type::Bool, false,
                   "Following a link to pointer data (a call or jump through it, a reference to it) goes on to what the pointer points at, an external's linkage or library too; "
                   "Follow Pointer Target (Shift+double-click) does the other of what this says.");
    fi.category = "Navigation";
    fi.ghidra_option = "Navigation.Follow Indirection";
    if (auto r = add(std::move(fi)); !r) return r;
  }
  {
    Spec s = spec(keys::annotations_confirm_urls.name, Type::Bool, true,
                  "Following a comment's {@url …} annotation asks first, showing the URL, before the browser opens it (Geryon opens no network "
                  "address unasked). Off, it opens at once, as Ghidra does.");
    s.category = "Navigation";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::hex_highlight_equal.name, Type::Bool, true,
                  "The Hex tab fills the cells of each column whose value is the cursor's (Ghidra's middle-click highlight, kept up as the cursor moves).");
    s.category = "Hex";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::hex_pointers.name, Type::Bool, true,
                  "The Hex tab underlines a pointer-sized hex or decimal cell whose value, read in the program's byte order, is an address in memory; "
                  "Ctrl+click on it, or Enter, follows it in the listing.");
    s.category = "Hex";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::hex_outline_data.name, Type::Bool, true,
                  "The Hex tab outlines each defined data item, its structure's fields shaded every other one: the structure overlay, with the Data Type "
                  "Preview as its inspector.");
    s.category = "Hex";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec mv = spec(keys::instruction_manual_viewer.name, Type::String, std::string("auto"),
                   "How Processor Manual opens a manual's PDF: a command with {file} and {page} (\"evince -i {page} {file}\"); auto uses evince, okular or zathura, whichever is installed, else the desktop's PDF viewer (Ghidra's Processor Manuals option).");
    mv.category = "Instruction";
    if (auto r = add(std::move(mv)); !r) return r;
    if (auto r = list(keys::instruction_manual_dirs.name, {"~/.local/share/geryon/manuals"},
                      "Where else Processor Manual looks for a manual's PDF, by its file name, after the language's own manuals folder (the install ships none and is often read-only)."); !r) {
      return r;
    }
    Spec rw = spec(keys::range_wrap.name, Type::Bool, false,
                   "Stepping through ranges goes round from the last range to the first (and back), saying so in the status bar; off, it stops there as Ghidra does.");
    rw.category = "Navigation";
    if (auto r = add(std::move(rw)); !r) return r;
    Spec a = spec(keys::start_at.name, Type::Enum, std::string("last"),
                  "A program opens at: last, where it was last closed (in Geryon, else as Ghidra kept it); symbol, the first of navigation.start.symbols it has; code, the start of its lowest executable block; lowest, its lowest address. Each falls back to the next.");
    a.enum_values = {"last", "symbol", "code", "lowest"};
    a.category = "Navigation";
    a.ghidra_option = "Starting Program Location.Start At:";
    if (auto r = add(std::move(a)); !r) return r;
    Spec y = spec(keys::start_symbols.name, Type::List,
                  settings::StringList{"main.main", "main", "wmain", "WinMain", "wWinMain", "DriverEntry", "libc_start_main", "WinMainStartup", "start", "entry"},
                  "The symbols a program opens at with navigation.start.at = symbol, the first there is.");
    y.category = "Navigation";
    y.ghidra_option = "Starting Program Location.Start Symbols:";
    if (auto r = add(std::move(y)); !r) return r;
    Spec u = spec(keys::start_underscores.name, Type::Bool, true, "Each start symbol is looked for with \"_\" and \"__\" before it too.");
    u.category = "Navigation";
    u.ghidra_option = "Starting Program Location.Use Underscores:";
    if (auto r = add(std::move(u)); !r) return r;
    Spec m = spec(keys::start_after_analysis.name, Type::Enum, std::string("move"),
                  "After a program's first analysis: move to the start symbol if the cursor hasn't moved since it opened; ask, with a button in the status bar; never.");
    m.enum_values = {"move", "ask", "never"};
    m.category = "Navigation";
    if (auto r = add(std::move(m)); !r) return r;
  }
  {
    // The Program Summary's checks.
    Spec a = spec(keys::checks_after_analysis.name, Type::Bool, false, "The Program Summary runs its checks when it opens on an analyzed program, not only when asked.");
    a.category = "Program Summary";
    if (auto r = add(std::move(a)); !r) return r;
    Spec t = spec(keys::checks_analyzed_threshold.name, Type::Float, 0.75, "The share of executable memory, defined as code or data, below which the analyzed check warns (Ghidra's 75%).");
    t.category = "Program Summary";
    t.min = 0;
    t.max = 1;
    t.aliases = {"checks.analysed_threshold"};
    if (auto r = add(std::move(t)); !r) return r;
  }
  {
    // Property maps and function tags.
    Spec c = spec(keys::property_maps_confirm_known.name, Type::Bool, true,
                  "Deleting a property map Ghidra or Geryon relies on (CallFixup, StringTranslations, Geryon Provenance …) says what's lost and asks first.");
    c.category = "Panels";
    if (auto r = add(std::move(c)); !r) return r;
    Spec k = spec(keys::tags_colors.name, Type::List, settings::StringList{},
                  "Function tags' colors, each \"tag=#rrggbb\": the Function Tags panel shows them and a tag's layer draws its functions in it. Set for a user or a project.");
    k.category = "Functions";
    k.scopes = settings::kUpToProject;
    if (auto r = add(std::move(k)); !r) return r;
    Spec d = spec(keys::tags_predefined.name, Type::List,
                  settings::StringList{"COMPRESSION", "CONSTRUCTOR", "CRYPTO", "DESTRUCTOR", "IO", "LIBRARY", "NETWORK", "UNPACKER"},
                  "Tags the Function Tags panel offers before a program has them, Ghidra's functionTags.xml by default; one is written to the program only once it's used.");
    d.category = "Functions";
    if (auto r = add(std::move(d)); !r) return r;
  }
  {
    // Source files.
    Spec m = spec(keys::sources_path_map.name, Type::List, settings::StringList{},
                  "Where source files are read from: each \"/from/=/to/\" reads a path starting /from/ in /to/ instead, the most specific first, after a program's own file transforms and Ghidra's (its per-user transforms are read too). Set it for a user, or for a project to serve every program built from one tree.");
    m.category = "Sources";
    m.scopes = settings::kUpToProject;
    if (auto r = add(std::move(m)); !r) return r;
    Spec e = spec(keys::sources_use_existing_path.name, Type::Bool, true, "A source file no transform maps is read from the path the program records for it.");
    e.category = "Sources";
    e.ghidra_option = "Use Existing Path as Default";
    if (auto r = add(std::move(e)); !r) return r;
    Spec v = spec(keys::sources_viewer.name, Type::Enum, std::string("builtin"),
                  "Where Open Source shows a file: builtin, Geryon's read-only source tab linked to the listing; external, the editor command (sources.editor.command, else scripting.editor.command).");
    v.enum_values = {"builtin", "external"};
    v.category = "Sources";
    if (auto r = add(std::move(v)); !r) return r;
    Spec f = spec(keys::sources_follow.name, Type::Bool, true,
                  "The source tab follows the listing's cursor through the Source Map, marking the line its code came from; a click on a line goes to its addresses.");
    f.category = "Sources";
    if (auto r = add(std::move(f)); !r) return r;
    Spec c = spec(keys::sources_editor.name, Type::String, std::string(),
                  "The command that opens a source file outside Geryon, {file} and {line} put in; empty uses scripting.editor.command.");
    c.category = "Sources";
    if (auto r = add(std::move(c)); !r) return r;
    Spec r0 = spec(keys::sources_roots.name, Type::List, settings::StringList{},
                   "The folders Find in Sources looks in for where a symbol is defined (a project's checkout, its include folders).");
    r0.category = "Sources";
    if (auto r = add(std::move(r0)); !r) return r;
  }
  {
    // The Comments panel.
    Spec s = spec(keys::comments_kinds.name, Type::List, settings::StringList{"eol", "pre", "post", "plate", "repeatable", "parameter", "variable"},
                  "The kinds of comment the Comments panel lists: eol, pre, post, plate, repeatable, and the parameters' and variables' (parameter, variable), each a chip in its bar.");
    s.enum_values = std::get<settings::StringList>(s.default_value);
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    // The Patches panel.
    Spec s = spec(keys::patches_unrecorded.name, Type::Bool, true,
                  "The Patches panel shows bytes that differ from the file with no record to explain them (a loader's, an analyzer's, Ghidra's), beside the recorded patches.");
    s.category = "Patches";
    if (auto r = add(std::move(s)); !r) return r;
    Spec o = spec(keys::patches_1337_offsets.name, Type::Enum, std::string("rva"),
                  "How an x64dbg .1337 patch file numbers its bytes: rva, from the image base as x64dbg writes them; file, as offsets in the file.");
    o.enum_values = {"rva", "file"};
    o.category = "Patches";
    if (auto r = add(std::move(o)); !r) return r;
  }
  {
    // The Program Trees panel.
    Spec v = spec(keys::program_trees_view.name, Type::Enum, std::string("scope"),
                  "What a program tree's node does for the other views: scope, Scope to This Node filters the program's panels, its search and the AI's context by the node's addresses (and the listing too, with listing.only_scope); ghidra, Ghidra's view: Set View, Add to View and Remove from View show only those addresses in the listing, which grows to take in what you go to outside it.");
    v.enum_values = {"scope", "ghidra"};
    v.category = "Program Trees";
    if (auto r = add(std::move(v)); !r) return r;
    Spec d = spec(keys::program_trees_double_click.name, Type::Bool, false,
                  "A double-click on a program tree's node scopes to it (or, with program_trees.view = ghidra, makes it the view) instead of going to its first address.");
    d.category = "Program Trees";
    d.ghidra_option = "Replace View on Double-click";
    if (auto r = add(std::move(d)); !r) return r;
    Spec f = spec(keys::program_trees_follow.name, Type::Bool, false,
                  "The Program Trees panel selects the fragment the listing's cursor is in, as it moves (Ghidra's navigation toggle).");
    f.category = "Program Trees";
    if (auto r = add(std::move(f)); !r) return r;
    Spec ip = spec(keys::program_trees_organize_in_place.name, Type::Bool, false,
                   "Organize writes under the chosen node of the tree shown, as Ghidra's Modularize By does, instead of into a new tree (\"By Dominance\" and so on).");
    ip.category = "Program Trees";
    if (auto r = add(std::move(ip)); !r) return r;
    Spec c = spec(keys::program_trees_organize_counts.name, Type::Bool, false,
                  "Organize names each folder with its count of children, \"name   [N]\", as Ghidra's Modularize By does; otherwise the Size column says how big each is.");
    c.category = "Program Trees";
    if (auto r = add(std::move(c)); !r) return r;
    Spec ar = spec(keys::program_trees_rename_function.name, Type::Bool, true,
                   "Auto Rename names a fragment for the function it starts in where the label at its start is a default one (LAB_…, DAT_…); off, the label's name as Ghidra does.");
    ar.category = "Program Trees";
    if (auto r = add(std::move(ar)); !r) return r;
    Spec lc = spec(keys::program_trees_layer_children.name, Type::Int, std::int64_t{12},
                   "Show Children as Layers makes at most this many of a folder's children overlay layers, each its own color; the rest are left out, and it says how many.");
    lc.category = "Program Trees";
    lc.min = 1;
    lc.max = 64;
    if (auto r = add(std::move(lc)); !r) return r;
    Spec o = spec(keys::listing_only_scope.name, Type::Bool, false,
                  "While a scope is set (a program tree's node, a tag's functions, a source file's lines), the listing shows only its addresses, each gap folded to one line; going outside it turns this off for the tab and says so.");
    o.category = "Listing";
    if (auto r = add(std::move(o)); !r) return r;
  }
  {
    Spec s = spec(keys::search_tabs_max.name, Type::Int, std::int64_t{10},
                  "The most tabs of results the Search panel keeps: a new search past it closes the oldest unpinned one.");
    s.category = "Search";
    s.min = 1;
    s.max = 100;
    if (auto r = add(std::move(s)); !r) return r;
  }
  // The Python console.
  {
    Spec s = spec(keys::console_scrollback.name, Type::Int, std::int64_t{10'000},
                  "How many lines of output the Python console keeps; older ones go as new ones come.");
    s.category = "Scripting";
    s.min = 100;
    s.max = 1'000'000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::console_history_size.name, Type::Int, std::int64_t{1000},
                  "How many inputs the Python console remembers for Up and Down to go through.");
    s.category = "Scripting";
    s.min = 0;
    s.max = 100'000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    // Ghidra keeps these in memory only (ProgramContext.setDefaultDisassemblyContext); Geryon keeps
    // them, per program as a rule.
    Spec s = spec(keys::processor_options.name, Type::List, settings::StringList{},
                  "The context register's fields the disassembler starts from (Ghidra's Processor Options) where the language's "
                  "specs and the program's stored values say nothing, each as FIELD=value (0x for hex), as the Program Summary's "
                  "Program Options tab sets them for a program. Fields the language hasn't are passed over.");
    s.category = "Analysis/Disassembly";
    s.scopes = settings::kUpToProgram;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::script_directories.name, Type::List, settings::StringList{},
                  "Folders of scripts the Scripts panel lists besides the user's own (scripts in Geryon's configuration "
                  "directory), the system's and the examples. Their scripts are trusted: they may be put in menus and on keys.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::ghidra_script_directories.name, Type::List, settings::StringList{"~/ghidra_scripts"},
                  "Folders of Ghidra's own scripts (GhidraScripts, .java and .py) the Scripts panel lists to run with Ghidra, ~ "
                  "for the home folder; Ghidra's own default is ~/ghidra_scripts. They run in headless Ghidra on the program in front.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::ghidra_install_scripts.name, Type::Bool, true,
                  "The Scripts panel also lists the Ghidra install's own scripts (Ghidra/*/*/ghidra_scripts), read-only, by their @category.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::debug_host.name, Type::String, std::string("127.0.0.1"),
                  "Where Debug Script's debugpy listens for a debugger to attach: an address of this machine. Another than "
                  "127.0.0.1 lets other machines attach and run code in Geryon. debugpy listens from the first Debug Script until Geryon "
                  "ends, so a change takes effect when Geryon starts again.");
    s.category = "Scripting";
    s.level = settings::Level::Advanced;
    s.apply = settings::Apply::Restart;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::debug_port.name, Type::Int, std::int64_t{5678},
                  "The port Debug Script's debugpy listens on, and the one the launch.json it writes attaches to. 5678 is debugpy's own. "
                  "As with the address, a change takes effect when Geryon starts again.");
    s.category = "Scripting";
    s.apply = settings::Apply::Restart;
    s.min = 1;
    s.max = 65535;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::debug_wait.name, Type::Bool, true,
                  "Debug Script waits for a debugger to attach before the script runs, so breakpoints set beforehand stop it; Stop ends the wait. "
                  "Off, it runs at once, and a debugger attached later stops at breakpoints from then on.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::debug_launch_json.name, Type::Bool, true,
                  "Debug Script writes .vscode/launch.json in the script's folder with an attach configuration (Attach to Geryon) for "
                  "VS Code, when the folder has none and is writable. One already there is never changed.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::trusted_projects.name, Type::List, settings::StringList{},
                  "Projects whose own scripts and extensions (in the project's .geryon folder) the user trusts, by the project's "
                  ".gpr path. A project's scripts are listed and read, but none runs and none of its extensions is imported until "
                  "the project is trusted. "
                  "Kept with the user and the system only, so a project can't trust itself.");
    s.category = "Scripting";
    s.level = settings::Level::Advanced;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::extension_directories.name, Type::List, settings::StringList{},
                  "Folders of extensions besides the user's own (extensions in Geryon's configuration directory) and a "
                  "trusted project's (extensions in its .geryon folder). Each .py file or package folder in them is imported when "
                  "the application starts, and on Reload Extensions: what it declares with @gy.action, @gy.on, @gy.column, "
                  "@gy.annotation and @gy.analyzer is part of the application from then on.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::extensions_enabled.name, Type::Bool, true,
                  "Imports extensions when the application starts, as a trusted project opens and on Reload Extensions. Off, none "
                  "is imported.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::extensions_disabled.name, Type::List, settings::StringList{},
                  "Extensions not to import, by their file's or folder's name (sizes.py or sizes) or by their full path.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::hooks_delay.name, Type::Duration, std::int64_t{150},
                  "How long a run of cursor moves or of changes to a program is waited out before the extensions' "
                  "hooks on it (@gy.on \"location.changed\" and \"program.changed\") are called, with the latest of them.");
    s.category = "Scripting";
    s.min = 0;
    s.max = 10'000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::column_batch_size.name, Type::Int, std::int64_t{200},
                  "How many cells of an extension's table column (@gy.column) are computed at a time, as the table's rows are shown. "
                  "Fewer show sooner; more take Python's thread longer at a time.");
    s.category = "Scripting";
    s.min = 1;
    s.max = 100'000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::columns_hidden.name, Type::List, settings::StringList{},
                  "Extensions' table columns not shown, by their id (<module>.<function>): a table's header menu hides and shows them. "
                  "Every other one is shown.");
    s.category = "Scripting";
    s.level = settings::Level::Advanced;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::annotations_enabled.name, Type::Bool, true,
                  "Shows extensions' annotations (@gy.annotation): text of theirs in the listing, on a line of its own in the EOL "
                  "comment's column, and in the decompiler, at the end of a line of C.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::annotations_hidden.name, Type::List, settings::StringList{},
                  "Extensions' annotations not shown, by their id (<module>.<function>). Every other one is shown.");
    s.category = "Scripting";
    s.level = settings::Level::Advanced;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::editor_command.name, Type::String, std::string("auto"),
                  "The command a script is edited with. auto is VS Code (code {dir} --goto {file}:{line}) when code is "
                  "on the PATH, otherwise Geryon's built-in editor; builtin is always the built-in editor. Any command can be given, with {file}, "
                  "{line} and {dir} (the script's folder) in it: gvim +{line} {file}, kate -l {line} {file}. The built-in editor's Open in "
                  "External Editor uses the command, or for auto and builtin VS Code, else the desktop's opener (xdg-open {file}).");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::script_environment.name, Type::Enum, std::string("managed"),
                  "Where scripts' own packages come from: managed, a virtual environment Geryon makes in its data "
                  "directory when a package is first installed; venv, the one scripting.venv names, of the same Python version "
                  "as Geryon's; none, the system's packages alone. Nothing is installed but when asked (Install Python Package).");
    s.enum_values = {"managed", "venv", "none"};
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::script_venv.name, Type::String, std::string(),
                  "The virtual environment scripts use when scripting.environment is venv: its directory. Its Python's major and "
                  "minor version must be Geryon's, or its packages aren't used.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::script_history_size.name, Type::Int, std::int64_t{30},
                  "How many script runs the Scripts panel remembers, with the values their dialogs were given.");
    s.category = "Scripting";
    s.min = 0;
    s.max = 1000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::output_runs_kept.name, Type::Int, std::int64_t{20},
                  "How many script runs the Script Output panel keeps a tab of; past it the oldest that has ended closes.");
    s.category = "Scripting";
    s.min = 1;
    s.max = 1000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::output_table_rows.name, Type::Int, std::int64_t{15},
                  "How many rows of a table a script shows the Script Output panel gives room to before the table scrolls.");
    s.category = "Scripting";
    s.min = 3;
    s.max = 1000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::load_directory.name, Type::String, std::string(),
                  "Where gy.load keeps the temporary project it imports a file into, each in a directory of its own "
                  "that goes when the script closes the program. Empty for the user's cache directory "
                  "(~/.cache/geryon/loads); a directory on a disk with room suits large files.");
    s.category = "Scripting";
    if (auto r = add(std::move(s)); !r) return r;
  }
  // Panels.
  {
    Spec s = spec(keys::panel_filter_mode.name, Type::Enum, std::string("contains"),
                  "How a panel's filter matches its rows: contains, starts_with, exact, regex (a regular "
                  "expression) or fuzzy (the letters in order, as Go to anything matches).");
    s.category = "Panels";
    s.enum_values = {"contains", "starts_with", "exact", "regex", "fuzzy"};
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::panel_filter_case.name, Type::Bool, false, "Whether panel filters match case.");
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::references_follow.name, Type::Bool, true,
                  "The References panel shows the references to and from the listing's cursor as it moves.");
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  for (const auto& [key, what] : {std::pair{keys::functions_follow.name, "The Functions panel selects the function holding the listing's cursor"},
                                  std::pair{keys::symbol_table_follow.name, "The Symbol Table selects the symbol at the listing's cursor"},
                                  std::pair{keys::memory_map_follow.name, "The Memory Map selects the block holding the listing's cursor"}}) {
    Spec s = spec(key, Type::Bool, false, std::string(what) + " as it moves (Ghidra's Navigate on Incoming Location Changes).");
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::symbol_tree_follow.name, Type::Bool, false,
                  "The Symbol Tree selects the symbol at the listing's cursor as it moves (Ghidra's Navigate on Incoming Location Changes).");
    s.category = "Panels";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::symbol_tree_group.name, Type::Int, std::int64_t{200},
                  "The Symbol Tree groups a folder's symbols by their names' common prefixes when it has "
                  "more than this many (Ghidra's Group Threshold).");
    s.category = "Panels";
    s.min = 10;
    s.max = 100000;
    if (auto r = add(std::move(s)); !r) return r;
  }
  for (const PanelColumns& pc : panel_columns()) {
    settings::StringList def;
    for (std::string_view c : pc.defaults) def.emplace_back(c);
    std::string doc = "The " + std::string(pc.title) + " panel's columns, in order. Columns: ";
    for (std::size_t i = 0; i < pc.all.size(); ++i) doc += (i == 0 ? "" : ", ") + std::string(pc.all[i]);
    doc += ".";
    Spec s = spec(panel_columns_key(pc.panel), Type::List, std::move(def), std::move(doc));
    s.enum_values.assign(pc.all.begin(), pc.all.end());
    s.category = "Panels";
    s.level = settings::Level::Advanced;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::reopen_project.name, Type::Bool, true,
                  "When Geryon starts, the project that was open last opens again.");
    s.category = "Projects";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::parser_mode.name, Type::Enum, std::string("standard"),
                  "The mode Parse C Source parses headers in that aren't one of Ghidra's shipped profiles: standard (C17 with the GNU and "
                  "MSVC extensions) or ghidra (Ghidra's parser, quirks and all). A shipped profile always parses as Ghidra does; a profile of "
                  "your own may say its own mode.");
    s.enum_values = {"standard", "ghidra"};
    s.category = "Data Types/Parser";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::parser_check_paths.name, Type::Bool, true,
                  "Parse C Source flags a profile's files and include paths that aren't there, once its path maps are applied, before a parse.");
    s.category = "Data Types/Parser";
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    // The standards mode's own.
    const auto standard = [&](Spec s) -> Result<void> {
      s.category = "Data Types/Parser/Standards Mode";
      return add(std::move(s));
    };
    if (auto r = standard(spec(keys::parser_predefined.name, Type::String, std::string(),
                               "The predefined macro set the standards mode parses with: a set's id (gcc-x86_64-linux, msvc-x86_64, "
                               "clang-arm64-macos …), \"none\" for the C standard's macros alone, or empty for the one the target's "
                               "architecture takes (MSVC's for the windows compiler spec, else GCC's or Clang's for the processor)."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::parser_sizes.name, Type::Enum, std::string("compiler"),
                    "Whose sizes and alignments of the basic types the standards mode lays types out with: the predefined set's "
                    "compiler's, so structures are laid out as in the binary (a member the target measures otherwise gets a built-in of the "
                    "compiler's size), or the target's data organization's.");
      s.enum_values = {"compiler", "archive"};
      if (auto r = standard(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::parser_error_limit.name, Type::Int, std::int64_t{100},
                    "Errors the standards mode reports before it stops; 0 for no limit.");
      s.min = 0;
      s.max = 1000000;
      if (auto r = standard(std::move(s)); !r) return r;
    }
    if (auto r = standard(spec(keys::parser_apply_with_errors.name, Type::Bool, true,
                               "What the standards mode parsed is applied though there were errors, each erroneous declaration skipped; "
                               "off, a parse with errors applies nothing."));
        !r) {
      return r;
    }
    if (auto r = standard(spec(keys::parser_compiler_layouts.name, Type::Bool, true,
                               "In the standards mode, a structure Ghidra's packing can't lay out as the compiler does (a packed or aligned member, "
                               "MSVC's bit-fields under GCC's rules) isn't packed: it's at the compiler's offsets, with its size and alignment. "
                               "Off, it's packed as Ghidra packs it."));
        !r) {
      return r;
    }
    if (auto r = standard(spec(keys::parser_categories.name, Type::Bool, true,
                               "In the standards mode, each header's types go in a category of the header's file name, as Ghidra puts them; off, in the root."));
        !r) {
      return r;
    }
    if (auto r = standard(spec(keys::parser_functions_category.name, Type::Bool, true,
                               "In the standards mode, function definitions go in a \"functions\" category under their header's, as Ghidra puts them."));
        !r) {
      return r;
    }
    if (auto r = standard(spec(keys::parser_defines.name, Type::Bool, true,
                               "In the standards mode, each macro whose expansion is an integer constant expression becomes a define_NAME enum in its "
                               "header's \"defines\" category, as Ghidra makes its defines'."));
        !r) {
      return r;
    }
    if (auto r = standard(spec(keys::parser_name_function_objects.name, Type::Bool, true,
                               "In the standards mode, the function definition a parameter's or variable's function pointer makes is named after "
                               "the parameter or variable, as Ghidra names it; off, _func_N. A function's and a typedef's are named after them either way."));
        !r) {
      return r;
    }
    if (auto r = standard(spec(keys::parser_rename_typedef_enums.name, Type::Bool, false,
                               "In the standards mode, a typedef of an anonymous enum names it, as a typedef of an anonymous structure does; off, "
                               "as in Ghidra, the enum is enum_N and the typedef names it."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::parser_includes_case.name, Type::Enum, std::string("msvc"),
                    "Look for a header the standards mode can't find as named case-insensitively, a backslash taken as a separator: "
                    "under MSVC's predefined sets (as MSVC finds the Windows SDK's on Windows), always, or never (as GCC and "
                    "Clang on Linux).");
      s.enum_values = {"msvc", "always", "never"};
      if (auto r = standard(std::move(s)); !r) return r;
    }
    if (auto r = standard(spec(keys::parser_write_output.name, Type::Bool, true,
                               "The standards mode writes its preprocessed output, with line markers, beside an archive as <archive>_CParser.out."));
        !r) {
      return r;
    }
  }
  {
    // The Container tab's.
    const auto tab = [&](Spec s) -> Result<void> {
      s.category = "Container";
      return add(std::move(s));
    };
    if (auto r = tab(spec(keys::container_preview_images.name, Type::Bool, true,
                          "The Container tab's preview shows a PNG, JPEG, GIF or BMP file as a picture (decoded by Qt's image readers); "
                          "off, as hex."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::container_preview_whole_mb.name, Type::Int, std::int64_t{32},
                    "Files up to this many MiB are unpacked whole for the Container tab's preview, their SHA-256 shown; a larger "
                    "file shows its first bytes.");
      s.min = 0;
      s.max = 2048;
      if (auto r = tab(std::move(s)); !r) return r;
    }
  }
  {
    // The Data Types panel's.
    const auto panel = [&](Spec s) -> Result<void> {
      s.category = "Data Types/Panel";
      return add(std::move(s));
    };
    if (auto r = panel(spec(keys::data_types_archive_paths.name, Type::List, settings::StringList{},
                            "Folders file archives (.gdt) are looked for in by name, recursively, as Ghidra's archive paths: a program's "
                            "archives that aren't open are opened from them (data_types.open_referenced). The Ghidra install's typeinfo "
                            "folders are looked in after these."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::data_types_recent_count.name, Type::Int, std::int64_t{10}, "How many archives Recent Archives keeps, the newest first.");
      s.min = 0;
      s.max = 100;
      if (auto r = panel(std::move(s)); !r) return r;
    }
    if (auto r = panel(spec(keys::data_types_open_referenced.name, Type::Bool, true,
                            "The archives the program in front took types from open with it, as Ghidra opens them; one that can't be "
                            "found on the archive paths is shown as missing."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::data_types_sync_refresh_on_open.name, Type::Bool, false,
                            "When a source archive opens while a program or archive that took types from it is open, find the types whose "
                            "times say they're in sync but differ (Refresh Sync Indicators), once a pair. Each refresh is an undo step "
                            "of the one that took the types."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::data_types_preview.name, Type::Bool, true, "The selected type shows as C below the Data Types tree.")); !r) return r;
    if (auto r = panel(spec(keys::data_types_preview_offsets.name, Type::Bool, true, "The C preview gives each member's offset (and bit offset).")); !r) {
      return r;
    }
    if (auto r = panel(spec(keys::data_types_preview_sizes.name, Type::Bool, true, "The C preview gives each member's size, and the type's size and alignment."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::data_types_preview_hex.name, Type::Bool, true, "The C preview writes offsets and enum values in hex.")); !r) return r;
    {
      Spec s = spec(keys::data_types_filter_mode.name, Type::Enum, std::string("contains"),
                    "How the Data Types filter matches: contains, starts_with, exact, glob (* and ?) or regex (a regular expression).");
      s.enum_values = {"contains", "starts_with", "exact", "glob", "regex"};
      if (auto r = panel(std::move(s)); !r) return r;
    }
    if (auto r = panel(spec(keys::data_types_filter_case.name, Type::Bool, false, "Whether the Data Types filter matches case.")); !r) return r;
    if (auto r = panel(spec(keys::data_types_filter_name_only.name, Type::Bool, true,
                            "The Data Types filter matches a type's name alone; off, its category path too."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::data_types_filter_members.name, Type::Bool, false,
                            "The Data Types filter matches structures and unions by their members' names and enums by their values' names "
                            "too (Ghidra's Include Data Members in Filter)."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::data_types_kinds.name, Type::List, settings::StringList{"structures", "unions", "enums", "functions", "other"},
                    "The kinds of type the Data Types tree shows: structures, unions, enums, functions, arrays, pointers and other (built-ins "
                    "and the rest). Arrays and pointers are left out, as Ghidra leaves them out.");
      s.enum_values = {"structures", "unions", "enums", "functions", "arrays", "pointers", "other"};
      if (auto r = panel(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::data_types_typedef_kinds.name, Type::List,
                    settings::StringList{"structures", "unions", "enums", "functions", "arrays", "pointers", "other"},
                    "The kinds whose typedefs the Data Types tree shows, whether or not it shows the kind itself: with \"pointers\" "
                    "here, a typedef of a pointer is shown though pointers are hidden.");
      s.enum_values = std::get<settings::StringList>(s.default_value);
      if (auto r = panel(std::move(s)); !r) return r;
    }
    if (auto r = panel(spec(keys::data_types_counts.name, Type::Bool, true, "Each category in the Data Types tree says how many types it holds."));
        !r) {
      return r;
    }
    {
      // DataTypeManagerHandler.initializeFavorites' built-ins.
      settings::StringList favorites;
      for (const char* name : {"pointer", "char", "string", "TerminatedCString", "TerminatedUnicode", "float", "double", "longdouble", "int", "long",
                               "uint", "ulong", "byte", "word", "dword", "qword"}) {
        favorites.push_back(std::string("BuiltInTypes:/") + name);
      }
      Spec s = spec(keys::data_types_favorites.name, Type::List, std::move(favorites),
                    "The favorite data types, each \"<archive or program>:<path>\", starred in the Data Types tree; Ghidra's "
                    "built-in favorites to start with. Each is also a command, Define <name> (data.define.<path>, characters other "
                    "than letters, digits and _ as _), that applies it at the cursor or over the selection as a drop does, and that "
                    "a key can be bound to (Ghidra's Define <favorite data type>).");
      s.aliases = {"data_types.favourites"};
      if (auto r = panel(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::data_types_conflict_mode.name, Type::Enum, std::string("rename_and_add"),
                    "What a paste or drop into a category does with a type of the same name there (Ghidra's Data Type Conflict "
                    "Resolution Mode): rename_and_add (the new one named .conflict), use_existing, replace_existing, or "
                    "replace_empty_structs (an empty structure replaced, else renamed).");
      s.enum_values = {"rename_and_add", "use_existing", "replace_existing", "replace_empty_structs"};
      if (auto r = panel(std::move(s)); !r) return r;
    }
    if (auto r = panel(spec(keys::data_types_export_compilable.name, Type::Bool, false,
                            "Export C Header writes a header a compiler takes rather than Ghidra's output: every name declared and "
                            "valid C, one body each in dependency order, the fixed-width integer types, packing and padding as the types "
                            "have them, and static assertions of each type's size and each member's offset. A choice in its dialog too."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::data_types_export_reserved_prefix.name, Type::String, std::string("g"),
                            "The compilable header's prefix for a name C reserves for the compiler and its library: one starting "
                            "with two underscores or an underscore and a capital anywhere, or with an underscore for a tag, a type or an "
                            "enumerator, which the standard headers may define (glibc's __fsid_t and __WORDSIZE, a compiler's "
                            "__x86_64__): __fsid_t is written g__fsid_t. Letters, digits and underscores, a letter first; empty keeps "
                            "such names as they are."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::value_preview_hover.name, Type::Bool, true,
                            "Resting the mouse on a byte in the listing's Bytes field, or on undefined data, shows the Data Type "
                            "Preview's values read from there."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::value_preview_code_lines.name, Type::Int, std::int64_t{5},
                    "How many instructions the Data Type Preview's As code groups decode from the address it reads, laying nothing down (Ghidra's Disassembled View "
                    "shows 5); one group per instruction-set mode the language has (ARM and Thumb …); 0 shows none.");
      s.min = 0;
      s.max = 64;
      if (auto r = panel(std::move(s)); !r) return r;
    }
    if (auto r = panel(spec(keys::value_preview_hover_code.name, Type::Bool, true,
                            "The Data Type Preview's hover on undefined bytes shows the As code lines too."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::value_preview_hover_rows.name, Type::Int, std::int64_t{16},
                    "How many rows the Data Type Preview's hover shows, a structure's members counted.");
      s.min = 1;
      s.max = 200;
      if (auto r = panel(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::value_preview_max_length.name, Type::Int, std::int64_t{150},
                    "How many bytes the Data Type Preview reads for a string, and shows of a row's bytes (Ghidra's MAX_PREVIEW_LENGTH).");
      s.min = 1;
      s.max = 65536;
      if (auto r = panel(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::value_preview_array_elements.name, Type::Int, std::int64_t{64},
                    "How many of an array's elements the Data Type Preview lists under it.");
      s.min = 0;
      s.max = 100000;
      if (auto r = panel(std::move(s)); !r) return r;
    }
    if (auto r = panel(spec(keys::value_preview_offsets.name, Type::Bool, true,
                            "The Data Type Preview shows an Offset column: each member's offset from the address read."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::value_preview_bytes.name, Type::Bool, true, "The Data Type Preview shows a Bytes column: the bytes each row reads."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::auto_structure_call_depth.name, Type::Int, std::int64_t{1},
                    "How many levels of calls Auto Create Structure follows a pointer into, decompiling each function it's passed to "
                    "(Ghidra's maxCallDepth).");
      s.min = 0;
      s.max = 8;
      if (auto r = panel(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::auto_structure_cut_off.name, Type::Int, std::int64_t{4096},
                    "The offset past which Auto Create Structure takes no new field beyond the structure's size: Ghidra's sanity check "
                    "against runaway structures.");
      s.min = 0;
      s.max = 16777216;
      if (auto r = panel(std::move(s)); !r) return r;
    }
    if (auto r = panel(spec(keys::auto_structure_category.name, Type::String, std::string("/auto_structs"),
                            "The category Auto Create Structure makes new structures in."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::auto_structure_name.name, Type::String, std::string("astruct"),
                            "The name Auto Create Structure gives a new structure, numbered after the first (astruct, astruct_1 …)."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::auto_structure_class_for_this.name, Type::Bool, true,
                            "Auto Create Structure on a void *this makes a class (AutoClass1 …), moves the function into it and fills its "
                            "structure, as Ghidra does; off, it makes a plain structure and this keeps its type."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::data_types_export_one_file.name, Type::Bool, false,
                            "When Export C Header has types of several programs or archives, it writes them to one file, rather than a "
                            "file for each named after it, as Ghidra does. A choice in its dialog too."));
        !r) {
      return r;
    }
    Spec folder = spec(keys::data_types_export_directory.name, Type::String, std::string(),
                       "Where Export C Header last wrote, which it offers next (none: the home folder).");
    folder.remembered = true;
    if (auto r = panel(std::move(folder)); !r) return r;
    if (auto r = panel(spec(keys::data_types_capture_category.name, Type::String, std::string("/_CAPTURED_FROM_{program}"),
                            "The category Capture Function Data Types puts the function definitions it makes in; {program} is the "
                            "program's name. Ghidra's is /_CAPTURED_FROM_{program}."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::data_types_apply_source.name, Type::Enum, std::string("user"),
                    "Whose signatures Apply Function Data Types makes them: user (Ghidra's USER_DEFINED), imported or analysis. A "
                    "function signature as trusted as this is replaced only with data_types.apply_functions.always_replace.");
      s.enum_values = {"user", "imported", "analysis"};
      if (auto r = panel(std::move(s)); !r) return r;
    }
    if (auto r = panel(spec(keys::data_types_apply_always_replace.name, Type::Bool, true,
                            "Apply Function Data Types replaces every signature of a definition's name, as Ghidra's does; off, only those "
                            "less trusted than data_types.apply_functions.source."));
        !r) {
      return r;
    }
    if (auto r = panel(spec(keys::data_types_apply_bookmarks.name, Type::Bool, true,
                            "Apply Function Data Types bookmarks a function whose name the archive defines more than one way (\"Multiple "
                            "Function Signatures\"), as Ghidra's does."));
        !r) {
      return r;
    }
  }
  {
    const auto editors = [&](Spec s) -> Result<void> {
      s.category = "Data Types/Editors";
      s.scopes = settings::kSystemAndUser;
      return add(std::move(s));
    };
    if (auto r = editors(spec(keys::type_editor_hex.name, Type::Bool, true,
                              "The type editors show offsets, lengths, sizes and alignments in hexadecimal (Show Numbers In Hex, which "
                              "Shift+H toggles in a tab); Ghidra's editors start in hex."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::type_editor_gaps.name, Type::Bool, true,
                              "A run of undefined bytes in a structure that isn't packed is one gap row, which a type typed into splits; "
                              "off, a row for each byte, as Ghidra shows them."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::type_editor_colors.name, Type::Bool, true,
                    "Types are colored by kind in the type editors (structure, union, enum, pointer, array, typedef, function, "
                    "integer, float, character, string, undefined, bit-field), in the theme's colors (its [types] section).");
      s.aliases = {"data_types.editor.colours"};
      if (auto r = editors(std::move(s)); !r) return r;
    }
    if (auto r = editors(spec(keys::type_editor_apply_as_you_type.name, Type::Bool, false,
                              "Each edit in a type editor is applied as it's made, a step of the program's or archive's undo each, rather "
                              "than staged until Apply."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::type_editor_map.name, Type::Bool, true,
                              "A type editor shows its layout map above the table: the members as blocks over their bytes, dragged "
                              "to move or resize them; the Map button in a tab's header toggles it."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::type_editor_c_view.name, Type::Bool, false,
                              "A type editor shows the type as C beside its table, to edit as text: read as it's typed, taken "
                              "into the staged edits when it loses the focus, on Ctrl+Enter, or by Apply. The C button in a tab's header "
                              "toggles it."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::type_editor_evidence.name, Type::Bool, false,
                              "A type editor shows its evidence view under the table: what the program's code reads and writes "
                              "at each offset, fields suggested for the undefined bytes, conflicts with the layout, and the values of its "
                              "instances. Showing it decompiles the functions using the type in the background. The Evidence button in a "
                              "tab's header toggles it."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::evidence_functions.name, Type::Int, std::int64_t{200},
                    "How many of the functions using a type the evidence view decompiles at first, those using it in their "
                    "signature first; More decompiles as many again.");
      s.min = 1;
      s.max = 100000;
      if (auto r = editors(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::evidence_call_depth.name, Type::Int, std::int64_t{1},
                    "How many calls down the evidence view follows a pointer to the type into functions whose parameter isn't typed, "
                    "as Auto Create Structure follows it; 0 doesn't follow.");
      s.min = 0;
      s.max = 8;
      if (auto r = editors(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::evidence_cut_off.name, Type::Int, std::int64_t{4096},
                    "How far past a type's length the evidence view follows a pointer's offsets, as Auto Create's sanity check "
                    "does.");
      s.min = 0;
      s.max = 16777216;
      if (auto r = editors(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::evidence_instances.name, Type::Int, std::int64_t{8},
                    "How many of a type's instances in the program's data the evidence view's Values tab shows, a column each.");
      s.min = 1;
      s.max = 1000;
      if (auto r = editors(std::move(s)); !r) return r;
    }
    if (auto r = editors(spec(keys::evidence_straddling.name, Type::Bool, true,
                              "The evidence view flags an access that crosses a member's end or covers parts of two members."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::evidence_past_end.name, Type::Bool, true, "The evidence view flags an access past the type's length."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::evidence_kind.name, Type::Bool, true,
                              "The evidence view flags an access of a member's size whose kind isn't the member's: a float or a pointer read "
                              "from an integer member, and so on."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::evidence_in_table.name, Type::Bool, true,
                              "With the evidence view shown, a type editor's table has a Uses column and a row for each suggested field in "
                              "the undefined bytes it would fill, taken with a double-click."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::evidence_in_map.name, Type::Bool, true,
                              "With the evidence view shown, the layout map marks the bytes the code reads and writes, and those an access "
                              "conflicts at."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::duplicates_across_categories.name, Type::Bool, false,
                              "The Duplicates view also takes types of one name in different categories as copies of each other, beside "
                              "the .conflict copies in a category."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::duplicates_fill_names.name, Type::Bool, true,
                              "A merge in the Duplicates view first gives the type kept the others' member names and comments where its "
                              "own are defaults or none."));
        !r) {
      return r;
    }
    if (auto r = editors(spec(keys::duplicates_plain_name.name, Type::Bool, true,
                              "A .conflict copy kept by a merge in the Duplicates view takes the plain name when the type of that name is one "
                              "of those merged into it."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::rename_in_copies.name, Type::Enum, std::string("ask"),
                    "When a field is renamed in a type that has copies (the same type in the open archives and programs, and its "
                    ".conflict copies): ask, a bar listing them to rename it there; always, renaming it in each copy whose field has "
                    "the old name; never.");
      s.enum_values = {"ask", "always", "never"};
      if (auto r = editors(std::move(s)); !r) return r;
    }
    if (auto r = editors(spec(keys::type_editor_review.name, Type::Bool, true,
                              "Apply in a type editor first shows the type before and after, and what the change touches; off, it "
                              "applies at once."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::type_editor_array_rows.name, Type::Int, std::int64_t{64},
                    "How many of an array's elements a type editor shows when the array is expanded in place; the rest are one "
                    "row.");
      s.min = 1;
      s.max = 100000;
      if (auto r = editors(std::move(s)); !r) return r;
    }
  }
  {
    Spec s = spec(keys::parser_last_profile.name, Type::String, std::string(),
                  "The parser profile Parse C Source opens with: the last one used, as \"shipped:<name>\" or \"user:<name>\".");
    s.category = "Data Types/Parser";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    s.remembered = true;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::parser_target.name, Type::Enum, std::string("program"),
                  "Where Parse C Source parses into, as last chosen: the open program, a new archive file, or a new project archive.");
    s.enum_values = {"program", "file", "project"};
    s.category = "Data Types/Parser";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    s.remembered = true;
    if (auto r = add(std::move(s)); !r) return r;
  }
  {
    Spec s = spec(keys::text_view_whole_mb.name, Type::Int, std::int64_t{8},
                  "A text file opened read-only (a header a message names) bigger than this many megabytes shows the lines around the one "
                  "asked for rather than the whole file.");
    s.category = "Appearance/Code Views";
    s.min = 1;
    s.max = 1024;
    if (auto r = add(std::move(s)); !r) return r;
  }
  // Graphs: the view, every graph's.
  {
    const auto graph = [&](Spec s, std::string ghidra = {}, bool advanced = false) {
      s.category = s.key.starts_with("graph.layout.") ? "Graph/Layout" : "Graph";
      s.ghidra_option = std::move(ghidra);
      if (advanced) s.level = settings::Level::Advanced;
      return add(std::move(s));
    };
    if (auto r = graph(spec(keys::graph_animation.name, Type::Bool, true, "Moves the view smoothly to where it's going, rather than jumping there."), "Use Animation"); !r) return r;
    if (auto r = graph(spec(keys::graph_mouse_relative_zoom.name, Type::Bool, true, "Zooms about the mouse pointer; off, about the middle of the view."),
                       "Use Mouse-relative Zoom");
        !r) {
      return r;
    }
    if (auto r = graph(spec(keys::graph_scroll_wheel_pans.name, Type::Bool, false, "The scroll wheel pans and Ctrl with it zooms; off, the other way round."),
                       "Scroll Wheel Pans");
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::graph_on_open.name, Type::Enum, std::string("fit"),
                    "How a graph is first shown: fit, the whole of it in view; actual, at its actual size about where it starts.");
      s.enum_values = {"fit", "actual"};
      if (auto r = graph(std::move(s), "View Settings"); !r) return r;
    }
    {
      Spec s = spec(keys::graph_readable_px.name, Type::Float, 7.0,
                    "A vertex's rows are drawn as text while a line of it is at least this many pixels high, and as bars below that.");
      s.min = 2;
      s.max = 40;
      if (auto r = graph(std::move(s), {}, true); !r) return r;
    }
    {
      Spec s = spec(keys::graph_greek_px.name, Type::Float, 1.5,
                    "Below this many pixels a line, a vertex's rows aren't drawn at all: it's shown as a card, or as a shape when smaller still.");
      s.min = 0.5;
      s.max = 20;
      if (auto r = graph(std::move(s), {}, true); !r) return r;
    }
    {
      Spec s = spec(keys::graph_label_px.name, Type::Float, 9.0,
                    "An edge's label (a switch's case, a branch's condition) is drawn while its text is at least this many pixels high, and left out below that.");
      s.min = 4;
      s.max = 40;
      if (auto r = graph(std::move(s), {}, true); !r) return r;
    }
    {
      Spec s = spec(keys::graph_card_px.name, Type::Int, std::int64_t{48},
                    "A vertex narrower than this many pixels on screen is drawn as a shape, without its card's name and summary.");
      s.min = 8;
      s.max = 400;
      if (auto r = graph(std::move(s), {}, true); !r) return r;
    }
    {
      Spec s = spec(keys::graph_max_zoom.name, Type::Float, 4.0, "The closest a graph zooms in, as a multiple of its actual size.");
      s.min = 1;
      s.max = 16;
      if (auto r = graph(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_edge_width.name, Type::Float, 1.5, "How thick edges are drawn, in pixels, whatever the zoom; highlighted ones are twice that.");
      s.min = 0.5;
      s.max = 8;
      if (auto r = graph(std::move(s)); !r) return r;
    }
    if (auto r = graph(spec(keys::graph_satellite.name, Type::Bool, true, "Shows the map: the whole graph small in a corner, with what's in view marked.")); !r) return r;
    {
      Spec s = spec(keys::graph_satellite_corner.name, Type::Enum, std::string("bottom-right"), "Which corner of a graph the map sits in.");
      s.enum_values = {"bottom-right", "bottom-left", "top-right", "top-left"};
      if (auto r = graph(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_satellite_size.name, Type::Int, std::int64_t{200}, "How big the map is: its longer side, in pixels.");
      s.min = 60;
      s.max = 1000;
      if (auto r = graph(std::move(s)); !r) return r;
    }
    if (auto r = graph(spec(keys::graph_tools.name, Type::Bool, true, "Shows the floating bar on a graph's canvas: zoom, fit and the map.")); !r) return r;
    if (auto r = graph(spec(keys::graph_popups.name, Type::Bool, true, "Shows a vertex at its actual size in a popup when the mouse rests on it while it's drawn too small to read."),
                       "Display Popup Windows");
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::graph_cache_mb.name, Type::Int, std::int64_t{64},
                    "The memory each graph view keeps vertices' drawings in, in megabytes, so panning doesn't draw them again.");
      s.min = 8;
      s.max = 2048;
      if (auto r = graph(std::move(s), {}, true); !r) return r;
    }
    {
      Spec s = spec(keys::graph_node_gap.name, Type::Float, 40.0, "Room between neighboring vertices in a layer, in pixels at actual size.");
      s.min = 4;
      s.max = 400;
      if (auto r = graph(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_layer_gap.name, Type::Float, 40.0,
                    "Room between one layer of vertices and the next, in pixels at actual size, before more is made for edges running across.");
      s.min = 8;
      s.max = 400;
      if (auto r = graph(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_track_gap.name, Type::Float, 8.0, "Room between edges running side by side, in pixels at actual size.");
      s.min = 2;
      s.max = 40;
      if (auto r = graph(std::move(s), {}, true); !r) return r;
    }
    if (auto r = graph(spec(keys::graph_concentrate.name, Type::Bool, true,
                            "Edges into one vertex that run side by side share a line (edge concentration), so a function's early returns come down one line."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::graph_taken_side.name, Type::Enum, std::string("right"),
                    "Which side of a conditional branch its taken edge leaves from; its fall-through leaves from the other.");
      s.enum_values = {"right", "left"};
      if (auto r = graph(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_sweeps.name, Type::Int, std::int64_t{8}, "How many passes the layout makes to cross fewer edges; more can be slower on big graphs.");
      s.min = 0;
      s.max = 64;
      if (auto r = graph(std::move(s), {}, true); !r) return r;
    }
    {
      // Ghidra's Program Graph options (ProgramGraphPlugin): the Graph menu's graphs.
      const auto program_graph = [&](Spec s) {
        s.category = "Graph/Program Graphs";
        return add(std::move(s));
      };
      Spec lines = spec(keys::program_graph_code_lines.name, Type::Int, std::int64_t{10}, "How many lines of code a block shows in a Code Flow graph and a p-code graph (Ghidra's Max Code Lines Displayed).");
      lines.min = 1;
      lines.max = 1000;
      if (auto r = program_graph(std::move(lines)); !r) return r;
      if (auto r = program_graph(spec(keys::program_graph_entry_nexus.name, Type::Bool, false, "A block flow or call graph gets an Entry Points vertex leading to every entry (Ghidra's Graph Entry Point Nexus).")); !r) return r;
      Spec depth = spec(keys::program_graph_reference_depth.name, Type::Int, std::int64_t{1}, "How many references deep a Data References graph goes from where it starts; 0 for no limit (Ghidra's Max Reference Depth).");
      depth.min = 0;
      depth.max = 100;
      if (auto r = program_graph(std::move(depth)); !r) return r;
      if (auto r = program_graph(spec(keys::program_graph_force_visible.name, Type::Bool, false, "The graph's vertex for the listing's location is kept in view (Ghidra's Force Location Visible on Graph).")); !r) return r;
    }
    {
      // Function Call Trees' options (CallTreeOptions), with Ghidra's defaults; Filter Non-calls
      // keeps its value when another changes, which Ghidra's copy() loses.
      const auto trees = [&](Spec s) {
        s.category = "Calls/Function Call Trees";
        return add(std::move(s));
      };
      Spec depth = spec(keys::call_trees_depth.name, Type::Int, std::int64_t{5}, "How deep Expand Nodes to Depth Limit opens the call trees (Ghidra's Recurse Depth).");
      depth.min = 1;
      depth.max = 64;
      if (auto r = trees(std::move(depth)); !r) return r;
      if (auto r = trees(spec(keys::call_trees_unify.name, Type::Bool, true, "One node per function under each call, its call sites beside it (Ghidra's Unify Functions, Filter Duplicates).")); !r) return r;
      if (auto r = trees(spec(keys::call_trees_filter_non_calls.name, Type::Bool, true, "Only calls; off, every reference to or from a function too, data's included (Ghidra's Filter Non-calls).")); !r) return r;
      if (auto r = trees(spec(keys::call_trees_filter_thunks.name, Type::Bool, false, "A thunk shown as the function it stands for (Ghidra's Filter Thunks).")); !r) return r;
      if (auto r = trees(spec(keys::call_trees_show_namespace.name, Type::Bool, false, "Functions' names with their namespaces (Ghidra's Show Namespace).")); !r) return r;
      if (auto r = trees(spec(keys::call_trees_navigate.name, Type::Bool, false, "Selecting a node goes there in the listing: an incoming call to its call site, an outgoing one to what it calls (Ghidra's Navigate toggles).")); !r) return r;
    }
    {
      // The generic display's (Ghidra's default graph display) arrangement, and where a new
      // graph goes: Ghidra's Reuse Graph and Append Graph.
      Spec s = spec(keys::graph_generic_arrangement.name, Type::Enum, std::string("layered"),
                    "How a Block Flow, Code Flow, Calls, Data References or type graph, or a script's, is first arranged: layered, tree, "
                    "tree-compact, radial, radial-compact, balloon, circle, force, force-balanced, flow-chart or flow-chart-left. Each graph's "
                    "toolbar changes its own. The Function, Call and Data Graph arrange themselves.");
      s.enum_values = {"layered", "tree", "tree-compact", "radial", "radial-compact", "balloon", "circle", "force", "force-balanced", "flow-chart", "flow-chart-left"};
      s.category = "Graph/Display";
      if (auto r = add(std::move(s)); !r) return r;
      Spec reuse = spec(keys::graph_display_reuse.name, Type::Enum, std::string("new"),
                        "Where a new Block Flow, Code Flow, Calls, Data References or type graph goes, or a script's: new (a tab of its own), "
                        "reuse (in place of the graph in front, Ghidra's Reuse Graph; a p-code control flow graph too) or append (added to it, "
                        "Ghidra's Append Graph). The Function, Call and Data Graph always open their own.");
      reuse.enum_values = {"new", "reuse", "append"};
      reuse.category = "Graph/Display";
      if (auto r = add(std::move(reuse)); !r) return r;
    }
    {
      // BlockModelService's Subroutine Block Model; Partitioned Code stays Partitioned Code, where
      // Ghidra's option turns it back into Overlapped Code.
      Spec s = spec(keys::subroutine_model.name, Type::Enum, std::string("multiple-entry"),
                    "The subroutine model Select Subroutine, Select Dead Subroutines and call graphs use: multiple-entry (Ghidra's default: "
                    "all that flows together, however many ways in), isolated-entry (one entry each, code reached from two shared by neither), "
                    "overlapped-code (one entry each, shared code in each) or partitioned-code (the code split into parts with one entry each).");
      s.enum_values = {"multiple-entry", "isolated-entry", "overlapped-code", "partitioned-code"};
      s.category = "Block Models";
      if (auto r = add(std::move(s)); !r) return r;
    }
    if (auto r = graph(spec(keys::graph_regions.name, Type::Bool, true,
                            "Lays a flow graph's single-entry, single-exit regions (its ifs, loops and switches) out as boxes of their own, inside out, "
                            "so each is drawn together and folding one moves the rest without rearranging it."));
        !r) {
      return r;
    }
    if (auto r = graph(spec(keys::graph_sliding.name, Type::Bool, false,
                            "Moves a block with one edge in and one out along its long edge to where it makes the graph shortest (Triskel's sliding). "
                            "It saves about 1% of the area, and a fold can then rearrange the region around it."));
        !r) {
      return r;
    }
    {
      Spec s = spec(keys::graph_function_layout.name, Type::Enum, std::string("structured"),
                    "How a function graph is laid out: structured follows its loops and branches; layered is the plain layered layout; "
                    "nested-code is Ghidra's Nested Code, indented as the decompiler structures the code; flow-chart and flow-chart-left are Ghidra's "
                    "Flow Chart layouts, a tree of fall-throughs packed like a jigsaw, each parent centered over its children or over its first.");
      s.enum_values = {"structured", "layered", "nested-code", "flow-chart", "flow-chart-left"};
      s.category = "Graph/Function Graph";
      if (auto r = add(std::move(s)); !r) return r;
    }
    {
      Spec condensed = spec(keys::graph_function_condensed.name, Type::Bool, true,
                            "Packs Ghidra's grid layouts (Nested Code and the Flow Charts) closely, as its Use Condensed Layout does; Nested Code's columns "
                            "are pulled towards the middle too.");
      condensed.category = "Graph/Function Graph";
      if (auto r = add(std::move(condensed)); !r) return r;
      // Ghidra's Nested Code options (DNLayoutOptions).
      const auto nested = [&](Spec s) {
        s.category = "Graph/Function Graph/Nested Code";
        return add(std::move(s));
      };
      if (auto r = nested(spec(keys::graph_function_nested_route_around.name, Type::Bool, false,
                               "Routes Nested Code's edges around blocks in their way (Ghidra's Route Edges Around Vertices); off, an edge may pass behind a "
                               "block, which keeps the drawing quieter."));
          !r) {
        return r;
      }
      if (auto r = nested(spec(keys::graph_function_nested_dim_returns.name, Type::Bool, true,
                               "Draws Nested Code's edges back to the code's main line lighter (Ghidra's Use Dim Return Edges)."));
          !r) {
        return r;
      }
      Spec alpha = spec(keys::graph_function_nested_dim_alpha.name, Type::Float, 0.25, "How opaque Nested Code's lighter return edges are, from 0.05 to 1.");
      alpha.min = 0.05;
      alpha.max = 1;
      if (auto r = nested(std::move(alpha)); !r) return r;
      Spec labels = spec(keys::graph_function_nested_edge_labels.name, Type::Enum, std::string("structure"),
                         "What labels Nested Code's edges: structure names the construct each leaves (If, If / Else, While Loop, Switch), as Ghidra does; "
                         "branch labels them as the other layouts do (graph.function.edge_labels); none leaves them bare.");
      labels.enum_values = {"structure", "branch", "none"};
      if (auto r = nested(std::move(labels)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_function_edge_labels.name, Type::Bool, true,
                    "Labels a switch's edges with their cases in function graphs, and in C a branch's edges with its condition where it holds and "
                    "else. (A branch's edges also say taken and not taken by their colors.)");
      s.category = "Graph/Function Graph";
      if (auto r = add(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_function_not_taken_dotted.name, Type::Bool, false,
                    "Draws a branch's not-taken edge dotted, so it differs from the taken one by more than its color.");
      s.category = "Graph/Function Graph";
      if (auto r = add(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_function_repeated_rows.name, Type::Bool, false,
                    "Keeps the rows a block's header says in its body too, as Ghidra shows them: a label row, and a function's default banner, "
                    "signature and variables.");
      s.category = "Graph/Function Graph";
      if (auto r = add(std::move(s)); !r) return r;
    }
    {
      // Ghidra's Edit Code Block Fields, as a list: listing::default_graph_fields() (a test holds
      // them the same).
      settings::StringList fields{"Address", "Mnemonic", "Operands", "Label", "Spacer", "Function Signature", "Variable Type", "Variable Location",
                                  "Variable Name", "EOL Comment", "Pre-Comment", "Post-Comment", "Plate Comment", "Plate", "Function Repeatable Comment",
                                  "Variable Comment", "Field Name"};
      Spec s = spec(keys::graph_function_fields.name, Type::List, std::move(fields),
                    "The listing's fields a function graph's blocks show, by name, where the listing's layout has them (Ghidra's Edit Code Block "
                    "Fields): Address, Mnemonic, Operands and Label at Ghidra's graph widths, the rest at the listing's. Rows left with only "
                    "spacers go.");
      s.category = "Graph/Function Graph";
      if (auto r = add(std::move(s)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_function_header_buttons.name, Type::Enum, std::string("hover"),
                    "Where a function graph's blocks show their header buttons (Set Block Color…, Fold or Unfold, Group): hover, on the block "
                    "under the mouse and the focused one; always, on every block; never. Only at full detail.");
      s.enum_values = {"hover", "always", "never"};
      s.category = "Graph/Function Graph";
      if (auto r = add(std::move(s)); !r) return r;
    }
    {
      // Ghidra's seven modes, its "loops" natural loops and its paths found in linear time,
      // and what decides whether a block runs.
      const std::vector<std::string> modes = {"none", "in", "out", "in-out", "scoped-forward", "scoped-reverse", "loops", "all-loops", "paths", "control"};
      const std::string doc =
          " in: every edge leading to it; out: every edge from it; in-out: both; scoped-forward: the blocks it dominates (Ghidra's Scoped Flow From Block); "
          "scoped-reverse: the blocks it post-dominates; loops: the loops it's in; all-loops: every loop of the function; paths: the edges on a path from the focused "
          "block to it; control: the branches that decide whether it runs.";
      Spec hover = spec(keys::graph_function_hover_highlight.name, Type::Enum, std::string("scoped-forward"), "What's highlighted for the block under the mouse." + doc);
      hover.enum_values = modes;
      hover.category = "Graph/Function Graph";
      if (auto r = add(std::move(hover)); !r) return r;
      Spec focus = spec(keys::graph_function_focus_highlight.name, Type::Enum, std::string("loops"), "What's highlighted for the focused block." + doc);
      focus.enum_values = modes;
      focus.category = "Graph/Function Graph";
      if (auto r = add(std::move(focus)); !r) return r;
    }
    {
      Spec s = spec(keys::graph_function_view.name, Type::Enum, std::string("disassembly"),
                    "What function graphs' blocks show: disassembly (listing rows), c (the block's decompiled statements, each in every block it "
                    "has code in), high-pcode, raw-pcode (each instruction's p-code under it) or summary (name, size, calls). The switch on a "
                    "graph's canvas sets it.");
      s.enum_values = {"disassembly", "c", "high-pcode", "raw-pcode", "summary"};
      s.category = "Graph/Function Graph";
      if (auto r = add(std::move(s)); !r) return r;
    }
    {
      // The call graph explorer: Ghidra's Function Call Graph's bow tie, its 100 a "+N
      // more". Each tab keeps its function's own in the sidecar; these are what a
      // function starts with.
      const auto calls = [&](Spec s, std::string ghidra = {}, bool advanced = false) {
        s.category = "Graph/Call Graph";
        s.ghidra_option = std::move(ghidra);
        if (advanced) s.level = settings::Level::Advanced;
        return add(std::move(s));
      };
      const auto count = [&](std::string_view key, std::int64_t def, std::int64_t lo, std::int64_t hi, std::string doc, bool advanced = false) {
        Spec s = spec(key, Type::Int, def, std::move(doc));
        s.min = static_cast<double>(lo);
        s.max = static_cast<double>(hi);
        return calls(std::move(s), {}, advanced);
      };
      if (auto r = count(keys::graph_calls_caller_depth.name, 1, 0, 64, "How many levels of callers the call graph opens above the function in the middle; each function opens or closes its own besides."); !r) return r;
      if (auto r = count(keys::graph_calls_callee_depth.name, 1, 0, 64, "How many levels of callees the call graph opens below the function in the middle."); !r) return r;
      if (auto r = count(keys::graph_calls_per_vertex.name, 100, 1, 100000,
                         "How many of a function's callers (or callees) the call graph shows; the rest are a \"+N more\" badge rather than Ghidra's refusal past 100.");
          !r) {
        return r;
      }
      if (auto r = count(keys::graph_calls_more_step.name, 100, 1, 100000, "How many more a \"+N more\" badge shows each time it's clicked."); !r) return r;
      if (auto r = calls(spec(keys::graph_calls_fold_thunks.name, Type::Bool, true, "A thunk is the function it stands for: a call to it is a call of that one, and it has no vertex of its own.")); !r) return r;
      if (auto r = calls(spec(keys::graph_calls_externals.name, Type::Bool, true, "Calls to external functions (imports) are drawn.")); !r) return r;
      if (auto r = calls(spec(keys::graph_calls_group_externals.name, Type::Bool, false, "External functions are one vertex for each library they come from.")); !r) return r;
      if (auto r = calls(spec(keys::graph_calls_computed.name, Type::Bool, true, "Computed calls the program has resolved, and calls through a pointer (an import's, a function pointer's), are calls.")); !r) return r;
      if (auto r = calls(spec(keys::graph_calls_tail_jumps.name, Type::Bool, false, "A jump to another function's entry (a tail call) is a call.")); !r) return r;
      if (auto r = calls(spec(keys::graph_calls_address_taken.name, Type::Bool, false,
                              "A function whose address is taken (a vtable's entry, a callback passed on) is drawn with a dashed edge from where it's taken."));
          !r) {
        return r;
      }
      if (auto r = calls(spec(keys::graph_calls_hide_library.name, Type::Bool, false, "Leaves out library functions: those Function ID named, by the bookmark it leaves.")); !r) return r;
      if (auto r = count(keys::graph_calls_hide_degree.name, 0, 0, 1000000,
                         "Leaves out functions with more callers than this (memcpy, a logger), but the one in the middle; 0 leaves none out.");
          !r) {
        return r;
      }
      if (auto r = calls(spec(keys::graph_calls_data.name, Type::Bool, false, "Adds the globals and strings each function whose callees are open uses, as vertices of their own (IDA's proximity view).")); !r) return r;
      if (auto r = calls(spec(keys::graph_calls_strings_only.name, Type::Bool, false, "Of the globals and strings, only strings.")); !r) return r;
      if (auto r = calls(spec(keys::graph_calls_fold_recursion.name, Type::Bool, true,
                              "Draws each recursion (functions that call each other round, a strongly connected component) as one vertex, until it's unfolded; a function calling only itself loses its loop."));
          !r) {
        return r;
      }
      if (auto r = calls(spec(keys::graph_calls_indirect_edges.name, Type::Bool, true,
                              "Draws the calls that skip a level or cross from the callers' side to the callees' (Ghidra's indirect edges) as well as those from one level to the next."));
          !r) {
        return r;
      }
      {
        Spec s = spec(keys::graph_calls_edge_labels.name, Type::Enum, std::string("many"),
                      "What labels an edge: many, its number of calls where there's more than one; all, every edge's; none.");
        s.enum_values = {"many", "all", "none"};
        if (auto r = calls(std::move(s)); !r) return r;
      }
      {
        Spec s = spec(keys::graph_calls_double_click.name, Type::Enum, std::string("go"),
                      "What double-clicking a function does: go, the listing goes there (and the graph follows, unless pinned); open, its callers or callees "
                      "outwards are opened or closed; center, the graph is centered on it, the listing left where it is.");
        s.enum_values = {"go", "open", "center"};
        s.former_values = {{"centre", "center"}};
        if (auto r = calls(std::move(s)); !r) return r;
      }
      if (auto r = calls(spec(keys::graph_calls_namespaces.name, Type::Bool, false, "Functions' names with their namespaces.")); !r) return r;
      if (auto r = calls(spec(keys::graph_calls_card_details.name, Type::Bool, true,
                              "Zoomed out, a function's card has its size and how many callers and callees it has under its name."));
          !r) {
        return r;
      }
      {
        Spec s = spec(keys::graph_calls_menu.name, Type::List,
                      settings::StringList{"graph.call_graph.callers", "graph.call_graph.callees", "graph.call_graph.more", "-", "graph.call_graph.center",
                                           "graph.call_graph.go_to", "graph.call_graph.call_trees", "graph.call_graph.function_graph", "-", "graph.call_graph.fold",
                                           "graph.call_graph.unfold", "-", "graph.call_graph.paths_from", "graph.call_graph.paths_to", "graph.call_graph.from_exports", "-",
                                           "graph.call_graph.ai.summarize", "graph.call_graph.ai.summarize_selected", "graph.call_graph.ai.summarize_visible",
                                           "graph.call_graph.ai.explain_path", "-", "graph.call_graph.reset", "graph.fit", "graph.export_image"},
                      "The call graph's context menu, by command id; \"-\" a separator.");
        if (auto r = calls(std::move(s)); !r) return r;
      }
      // The path finder, as IDA 9.4's Pathfinder asks.
      const auto paths = [&](Spec s, bool advanced = false) {
        s.category = "Graph/Call Graph/Path Finder";
        if (advanced) s.level = settings::Level::Advanced;
        return add(std::move(s));
      };
      {
        Spec s = spec(keys::graph_calls_path_depth.name, Type::Int, std::int64_t{12}, "The most calls on a path the path finder lists, until a search says otherwise.");
        s.min = 1;
        s.max = 64;
        if (auto r = paths(std::move(s)); !r) return r;
      }
      {
        Spec s = spec(keys::graph_calls_path_count.name, Type::Int, std::int64_t{200}, "The most paths a search lists; it says when there may be more.");
        s.min = 1;
        s.max = 100000;
        if (auto r = paths(std::move(s)); !r) return r;
      }
      {
        Spec s = spec(keys::graph_calls_path_steps.name, Type::Int, std::int64_t{5000000},
                      "How many steps a search takes before it stops, so a dense program with few paths doesn't search for long; it says when it stopped.");
        s.min = 1000;
        s.max = 1000000000;
        if (auto r = paths(std::move(s), true); !r) return r;
      }
      if (auto r = paths(spec(keys::graph_calls_path_shortest.name, Type::Bool, false, "A search lists only the shortest paths, until it says otherwise.")); !r) return r;
      // The program's call graph (Graph > Program Call Graph).
      const auto program = [&](Spec s) {
        s.category = "Graph/Program Call Graph";
        return add(std::move(s));
      };
      {
        Spec s = spec(keys::graph_calls_program_cluster_by.name, Type::Enum, std::string("namespace"),
                      "How the program's call graph clusters functions: namespace, by namespace, class and library, a namespace's functions in runs by address "
                      "where there are many; address, externals by library and the rest in runs by address only.");
        s.enum_values = {"namespace", "address"};
        if (auto r = program(std::move(s)); !r) return r;
      }
      {
        Spec s = spec(keys::graph_calls_program_cluster_size.name, Type::Int, std::int64_t{40},
                      "The most functions or runs of them a cluster of the program's call graph holds before its functions are split into runs by address.");
        s.min = 2;
        s.max = 10000;
        if (auto r = program(std::move(s)); !r) return r;
      }
      {
        Spec s = spec(keys::graph_calls_program_memory_mb.name, Type::Float, 8.0,
                      "The memory the program's call graph may draw in, in megabytes, estimated at 3 KB a vertex and 1 KB an edge with the layout's working memory; "
                      "opening a cluster that would go past it is refused, so a big program stays responsive.");
        s.min = 0.01;
        s.max = 4096;
        if (auto r = program(std::move(s)); !r) return r;
      }
    }
    {
      // The Data Graph. Ghidra saves four of its options in the plugin's state and never reads
      // them back: here each is read when a graph opens and when it changes, and its toolbar
      // toggle sets it, so the last change wins for every graph, as Ghidra's DegSharedConfig means.
      const auto data = [&](Spec s, std::string ghidra = {}) {
        s.category = "Graph/Data Graph";
        s.ghidra_option = std::move(ghidra);
        return add(std::move(s));
      };
      if (auto r = data(spec(keys::graph_data_navigate_in.name, Type::Bool, false,
                             "Navigate In: the Data Graph selects and centers the vertex holding the listing's cursor as the cursor moves."),
                        "Navigate In");
          !r) {
        return r;
      }
      if (auto r = data(spec(keys::graph_data_navigate_out.name, Type::Bool, true,
                             "Navigate Out: selecting a vertex or a row of the Data Graph moves the listing it was opened from there."),
                        "Navigate Out");
          !r) {
        return r;
      }
      if (auto r = data(spec(keys::graph_data_compact.name, Type::Bool, true,
                             "A data vertex's rows show a name and a value (the type where there's no value), Ghidra's Compact Format; off, its "
                             "Expanded Format, the type in a column of its own first."),
                        "Compact Format");
          !r) {
        return r;
      }
      if (auto r = data(spec(keys::graph_data_popups.name, Type::Bool, true, "Show Popups: a row's tooltip says its address, its offset in the item and its type."),
                        "Show Popups");
          !r) {
        return r;
      }
      {
        Spec s = spec(keys::graph_data_depth.name, Type::Int, std::int64_t{1},
                      "How many levels Add All Outgoing References and Add All Incoming References follow: each new data vertex's in turn, with no cap "
                      "on how many (Ghidra adds one level, 50 at a time).");
        s.min = 1;
        s.max = 16;
        if (auto r = data(std::move(s)); !r) return r;
      }
      {
        Spec s = spec(keys::graph_data_rows.name, Type::Int, std::int64_t{64},
                      "The rows a data vertex shows before a \"+N more rows\" line, which shows as many again when clicked (Ghidra scrolls past 15).");
        s.min = 4;
        s.max = 100000;
        if (auto r = data(std::move(s)); !r) return r;
      }
      if (auto r = data(spec(keys::graph_data_edge_labels.name, Type::Bool, true,
                             "Labels each edge with the types of the references it stands for (read, write, data, ptr for a pointer's value); its color "
                             "is the type's either way."));
          !r) {
        return r;
      }
      {
        Spec s = spec(keys::graph_data_menu.name, Type::List,
                      settings::StringList{"graph.data_graph.outgoing", "graph.data_graph.incoming", "-", "graph.data_graph.delete", "graph.data_graph.set_root",
                                           "graph.data_graph.reset_location", "-", "graph.data_graph.expand_fully", "graph.data_graph.expand_all",
                                           "graph.data_graph.collapse_all", "-", "graph.data_graph.home", "graph.data_graph.relayout", "graph.fit", "-",
                                           "graph.export_image", "graph.export"},
                      "The Data Graph's context menu, by command id; \"-\" a separator.");
        if (auto r = data(std::move(s)); !r) return r;
      }
    }
    {
      // The type graph (Display as Graph): Ghidra's TypeGraphTask's graph with graph.types.ghidra,
      // else with Geryon's additions as these say.
      const auto types = [&](Spec s) {
        s.category = "Graph/Type Graph";
        return add(std::move(s));
      };
      if (auto r = types(spec(keys::graph_types_ghidra.name, Type::Bool, false,
                              "Display as Graph makes Ghidra's graph exactly: composites by bare name (same-named ones merged), pointers and typedefs looked "
                              "through, arrays and functions left out, no field names. The other type graph settings are then ignored."));
          !r) {
        return r;
      }
      if (auto r = types(spec(keys::graph_types_by_category.name, Type::Bool, true,
                              "Keeps types apart by category: vertices by path, so same-named types in other categories are vertices of their own (Ghidra "
                              "merges them)."));
          !r) {
        return r;
      }
      if (auto r = types(spec(keys::graph_types_arrays.name, Type::Bool, true, "Follows an array member's element, as an Array edge (Ghidra leaves arrays out).")); !r) return r;
      if (auto r = types(spec(keys::graph_types_typedefs.name, Type::Bool, false,
                              "Shows a typedef member as a vertex of its own between its holder and what's under it; off, typedefs are looked through as "
                              "Ghidra does."));
          !r) {
        return r;
      }
      if (auto r = types(spec(keys::graph_types_function_pointers.name, Type::Bool, true,
                              "Follows a pointer to a function definition: the definition a vertex, its return type and parameters followed from it."));
          !r) {
        return r;
      }
      if (auto r = types(spec(keys::graph_types_field_names.name, Type::Bool, true, "Names each edge by the members it stands for (its Field attribute).")); !r) return r;
      if (auto r = types(spec(keys::graph_types_class_hierarchy.name, Type::Bool, false,
                              "C++ classes: a base class member (super_X) is an Inherits edge, and a vtable pointer a vertex for the class's vtable, at the "
                              "address of the class namespace's vtable or vftable label."));
          !r) {
        return r;
      }
      {
        Spec s = spec(keys::graph_types_max_depth.name, Type::Int, std::int64_t{0}, "How many edges out from the type the graph goes; 0 for no limit.");
        s.min = 0;
        s.max = 64;
        if (auto r = types(std::move(s)); !r) return r;
      }
    }
    {
      // The decompiler's p-code graphs: Ghidra's, and what Geryon adds to them, each of
      // which can be switched off to have Ghidra's graph exactly.
      const auto pcode = [&](Spec s) {
        s.category = "Graph/P-code Graphs";
        return add(std::move(s));
      };
      if (auto r = pcode(spec(keys::graph_pcode_branches.name, Type::Bool, true,
                              "A p-code control flow graph's conditional edges say true (to where the CBRANCH goes) and false, and are colored so "
                              "(Ghidra's have neither)."));
          !r) {
        return r;
      }
      if (auto r = pcode(spec(keys::graph_pcode_slots.name, Type::Bool, true,
                              "A p-code data flow graph's edges say which input of their op they are (0, 1 …) or that they're its output, so a - b and "
                              "b - a differ (Ghidra's don't)."));
          !r) {
        return r;
      }
      if (auto r = pcode(spec(keys::graph_pcode_variables.name, Type::Bool, true,
                              "A p-code data flow graph's varnodes show their variable's name and their size, beside the register or address Ghidra "
                              "shows."));
          !r) {
        return r;
      }
      if (auto r = pcode(spec(keys::graph_pcode_link.name, Type::Bool, true,
                              "A p-code graph's focused vertex moves the decompiler, the listing and the P-code panel there, and their cursors focus the "
                              "vertex they're on. Off, as Ghidra's: the vertex moves the listing, and only a control flow graph follows the listing."));
          !r) {
        return r;
      }
      {
        Spec s = spec(keys::graph_pcode_stages.name, Type::List, settings::StringList{"firstpass", "register", "paramid", "normalize", "decompile"},
                      "The simplification styles a p-code graph steps through with Previous Style and Next Style, in order (as the "
                      "decompiler runs them); a style the decompiler doesn't have is left out.");
        s.enum_values = {"firstpass", "register", "paramid", "normalize", "jumptable", "decompile"};
        if (auto r = pcode(std::move(s)); !r) return r;
      }
      {
        Spec s = spec(keys::graph_pcode_menu.name, Type::List,
                      settings::StringList{"graph.pcode.previous_style", "graph.pcode.next_style", "-", "graph.pcode.slice_forward", "graph.pcode.slice_backward",
                                           "-", "graph.select_targets", "graph.select_sources", "graph.select_component", "graph.invert_selection", "-",
                                           "graph.hide_selected", "graph.hide_unselected", "graph.show_hidden", "graph.filter", "-",
                                           "graph.selection_as_graph", "-", "graph.fit", "graph.export_image", "graph.export"},
                      "A p-code graph's context menu, by command id; \"-\" a separator.");
        if (auto r = pcode(std::move(s)); !r) return r;
      }
    }
  }
  // The overlays: overlay_settings.cc.
  return register_overlay_settings(registry);
}

}  // namespace geryon::ui
