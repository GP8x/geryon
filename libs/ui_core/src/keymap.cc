#include "geryon/ui_core/keymap.hh"

#include <iterator>
#include <array>
#include <sstream>
#include <utility>

#include "geryon/base/toml.hh"

namespace geryon::ui {

namespace {

/// Commands renamed, by the ids they had: {former, current}.
constexpr std::array<std::pair<std::string_view, std::string_view>, 27> kFormerCommandIds = {{
    {"ai.action.summarise", "ai.action.summarize"},
    {"ai.chat", "assistant.toggle"},
    {"data_types.favourite", "data_types.favorite"},
    {"graph.ai.summarise", "graph.ai.summarize"},
    {"graph.call_graph.ai.summarise", "graph.call_graph.ai.summarize"},
    {"graph.call_graph.ai.summarise_selected", "graph.call_graph.ai.summarize_selected"},
    {"graph.call_graph.ai.summarise_visible", "graph.call_graph.ai.summarize_visible"},
    {"graph.call_graph.centre", "graph.call_graph.center"},
    {"nav.next_unlabelled", "nav.next_unlabeled"},
    {"nav.previous_unlabelled", "nav.previous_unlabeled"},
    {"settings.set.graph.calls.double_click.centre", "settings.set.graph.calls.double_click.center"},
    {"view.panel.ai", "assistant.chat"},
    {"view.panel.ai_changes", "assistant.applied"},
    {"view.panel.review", "assistant.review"},
    {"settings.toggle.data_types.editor.colours", "settings.toggle.data_types.editor.colors"},
    // Each view had its own of these.
    {"listing.follow", "code.follow"},
    {"decompiler.follow", "code.follow"},
    {"listing.show_type", "code.show_type"},
    {"decompiler.show_type", "code.show_type"},
    {"listing.copy", "code.copy"},
    {"decompiler.copy", "code.copy"},
    {"listing.copy_address", "code.copy_address"},
    {"listing.pin_highlight", "code.pin_highlight"},
    {"decompiler.pin_highlight", "code.pin_highlight"},
    {"listing.clear_highlights", "code.clear_highlights"},
    {"decompiler.clear_highlights", "code.clear_highlights"},
    {"decompiler.find_references", "nav.show_references"},
}};

Result<Bindings> read_bindings(const toml::table& root, std::string_view source) {
  Bindings out, former;
  const toml::table* table = root["bindings"].as_table();
  if (table == nullptr) return out;
  for (const auto& [key, node] : *table) {
    const auto* list = node.as_array();
    if (list == nullptr) return fail(Errc::Parse, std::string(source) + ": " + std::string(key.str()) + " must be a list of key sequences");
    std::vector<std::string> seqs;
    for (const auto& item : *list) {
      const auto* s = item.as_string();
      if (s == nullptr) return fail(Errc::Parse, std::string(source) + ": " + std::string(key.str()) + " must be a list of strings");
      seqs.push_back(s->get());
    }
    const std::string_view id = current_command_id(key.str());
    if (id == key.str()) {
      out[std::string(id)] = std::move(seqs);
    } else {
      // Two ids may have become one: the keys of both.
      std::vector<std::string>& all = former[std::string(id)];
      all.insert(all.end(), std::make_move_iterator(seqs.begin()), std::make_move_iterator(seqs.end()));
    }
  }
  // A command named by its former id binds it too, unless the file names it by its id as well.
  for (auto& [id, seqs] : former) out.try_emplace(id, std::move(seqs));
  return out;
}

Result<void> read_mouse(const toml::table& root, std::string_view source, MouseTables& out) {
  const toml::table* views = root["mouse"].as_table();
  if (views == nullptr) return {};
  for (const auto& [view, node] : *views) {
    const toml::table* table = node.as_table();
    if (table == nullptr) return fail(Errc::Parse, std::string(source) + ": mouse." + std::string(view.str()) + " must be a table");
    MouseBindings& bindings = out[std::string(view.str())];
    for (const auto& [gesture, command] : *table) {
      const auto* s = command.as_string();
      if (s == nullptr) return fail(Errc::Parse, std::string(source) + ": " + std::string(gesture.str()) + " must be a command id");
      bindings[std::string(gesture.str())] = std::string(current_command_id(s->get()));
    }
  }
  return {};
}

Result<toml::table> parse_toml(std::string_view text, std::string_view source) {
  try {
    return toml::parse(text, source);
  } catch (const toml::parse_error& e) {
    return fail(Errc::Parse, std::string(source) + ": " + std::string(e.description()));
  }
}

}  // namespace

std::string_view current_command_id(std::string_view id) {
  for (const auto& [former, current] : kFormerCommandIds) {
    if (id == former) return current;
  }
  return id;
}

Result<Keymap> Keymap::parse(std::string_view toml_text, std::string id,
                             const std::function<const Keymap*(std::string_view)>& find) {
  auto root = parse_toml(toml_text, id);
  if (!root) return std::unexpected(root.error());
  Keymap k;
  k.id_ = std::move(id);
  const toml::table* meta = (*root)["keymap"].as_table();
  if (meta == nullptr) return fail(Errc::Parse, "keymap " + k.id_ + ": no [keymap] table");
  k.inherits_ = (*meta)["inherits"].value_or(std::string());
  if (!k.inherits_.empty()) {
    const Keymap* base = find ? find(k.inherits_) : nullptr;
    if (base == nullptr) return fail(Errc::Parse, "keymap " + k.id_ + ": inherits unknown keymap " + k.inherits_);
    k.bindings_ = base->bindings_;
    k.mouse_ = base->mouse_;
  }
  k.name_ = (*meta)["name"].value_or(k.id_);
  auto own = read_bindings(*root, "keymap " + k.id_);
  if (!own) return std::unexpected(own.error());
  for (auto& [cmd, seqs] : *own) k.bindings_[cmd] = std::move(seqs);
  if (auto mouse = read_mouse(*root, "keymap " + k.id_, k.mouse_); !mouse) return std::unexpected(mouse.error());
  return k;
}

MouseBindings with_mouse_entries(MouseBindings base, const std::vector<std::string>& entries) {
  for (const std::string& e : entries) {
    const auto eq = e.find('=');
    if (eq == std::string::npos || eq == 0) continue;
    const std::string gesture = e.substr(0, eq), command(current_command_id(std::string_view(e).substr(eq + 1)));
    if (command.empty()) {
      base.erase(gesture);
    } else {
      base[gesture] = command;
    }
  }
  return base;
}

std::vector<std::string> mouse_entries(const MouseBindings& base, const MouseBindings& wanted) {
  std::vector<std::string> out;
  for (const auto& [gesture, command] : base) {
    if (!wanted.contains(gesture)) out.push_back(gesture + "=");
  }
  for (const auto& [gesture, command] : wanted) {
    if (auto it = base.find(gesture); it == base.end() || it->second != command) out.push_back(gesture + "=" + command);
  }
  return out;
}

Keymap Keymap::with(const Bindings& overrides) const {
  Keymap k = *this;
  for (const auto& [cmd, seqs] : overrides) k.bindings_[cmd] = seqs;
  return k;
}

Result<Bindings> parse_bindings(std::string_view toml_text, std::string_view source) {
  auto root = parse_toml(toml_text, source);
  if (!root) return std::unexpected(root.error());
  return read_bindings(*root, source);
}

std::string render_bindings(const Bindings& bindings) {
  toml::table table;
  for (const auto& [cmd, seqs] : bindings) {
    toml::array list;
    for (const std::string& s : seqs) list.push_back(s);
    table.insert(cmd, std::move(list));
  }
  toml::table root;
  root.insert("bindings", std::move(table));
  std::ostringstream out;
  out << "# Geryon key bindings: yours, on top of the keymap chosen by input.keymap.\n"
         "# Written by Settings' Keymap page; hand edits apply live.\n\n"
      << root << "\n";
  return out.str();
}

}  // namespace geryon::ui
