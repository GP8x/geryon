#pragma once

#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::ui {

/// Command id -> key sequences in Qt's portable text ("Ctrl+Shift+P", chords as "G, G").
/// An empty list unbinds the command.
using Bindings = std::map<std::string, std::vector<std::string>, std::less<>>;

/// A view's mouse gestures -> command ids: "Alt+LeftClick", "LeftDoubleClick",
/// "MiddleClick", "BackClick" …, modifiers in the order Ctrl, Alt, Shift, Meta. A gesture moves
/// the cursor to the click, then runs its command. An empty command unbinds the gesture.
using MouseBindings = std::map<std::string, std::string, std::less<>>;
/// View ("listing") -> its gestures.
using MouseTables = std::map<std::string, MouseBindings, std::less<>>;

/// The id a command has now, for one named by an id it had before it was renamed: keymaps, the
/// user's bindings and settings, scripts and --command keep working under the old id. Any other
/// id is returned as it is.
[[nodiscard]] std::string_view current_command_id(std::string_view id);

/// Applies `input.mouse.<view>`'s "Gesture=command" entries on top of `base` ("Gesture="
/// unbinds it); entries without "=" are skipped.
[[nodiscard]] MouseBindings with_mouse_entries(MouseBindings base, const std::vector<std::string>& entries);
/// The entries that turn `base` into `wanted`, for storing only what the user changed.
[[nodiscard]] std::vector<std::string> mouse_entries(const MouseBindings& base, const MouseBindings& wanted);

/// A keymap preset, e.g. resources/keymaps/ghidra.toml:
///
///   [keymap]        name, inherits (another keymap's id)
///   [bindings]      "app.command_palette" = ["Ctrl+Shift+P"]
///   [mouse.listing] "LeftDoubleClick" = "code.follow"
///
/// Commands a keymap doesn't mention have no keys. The user's own bindings layer on top.
class Keymap {
 public:
  [[nodiscard]] static Result<Keymap> parse(std::string_view toml_text, std::string id,
                                            const std::function<const Keymap*(std::string_view)>& find = {});

  [[nodiscard]] const std::string& id() const { return id_; }
  [[nodiscard]] const std::string& name() const { return name_; }
  [[nodiscard]] const std::string& inherits() const { return inherits_; }
  [[nodiscard]] const Bindings& bindings() const { return bindings_; }
  [[nodiscard]] const MouseTables& mouse() const { return mouse_; }

  /// This keymap with `overrides` replacing its bindings command by command.
  [[nodiscard]] Keymap with(const Bindings& overrides) const;

 private:
  std::string id_, name_, inherits_;
  Bindings bindings_;
  MouseTables mouse_;
};

/// A bindings-only file, such as the user's keybindings.toml: a [bindings] table.
[[nodiscard]] Result<Bindings> parse_bindings(std::string_view toml_text, std::string_view source);

/// Renders `bindings` as a keybindings.toml file.
[[nodiscard]] std::string render_bindings(const Bindings& bindings);

}  // namespace geryon::ui
