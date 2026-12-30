#pragma once

#include <QObject>

#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui_core/keymap.hh"

class QFileSystemWatcher;

namespace geryon::ui {

class CommandRegistry;

/// Loads the keymap presets (resources/keymaps, compiled in) and the user's keymaps, layers the
/// user's own bindings (keybindings.toml) on the one input.keymap names, and applies the
/// result to the command registry. Settings and files changing re-apply it live.
class KeymapManager : public QObject {
  Q_OBJECT

 public:
  /// `config_dir` holds keybindings.toml and the keymaps directory.
  KeymapManager(settings::Store& store, CommandRegistry& commands, std::filesystem::path config_dir,
                QObject* parent = nullptr);
  ~KeymapManager() override;

  /// The presets a user can choose (ids not starting with "_"): Ghidra, IDA and Binary Ninja,
  /// then the user's own by name.
  [[nodiscard]] std::vector<const Keymap*> presets() const;
  /// The effective bindings: the chosen preset plus the user's own.
  [[nodiscard]] const Bindings& bindings() const { return effective_; }
  /// A view's mouse gestures: the keymap's and the pin click, then the user's entries; and
  /// the same without the user's, which those entries are measured against.
  [[nodiscard]] const MouseBindings& mouse(std::string_view view) const;
  [[nodiscard]] const MouseBindings& default_mouse(std::string_view view) const;
  [[nodiscard]] const std::vector<std::string>& diagnostics() const { return diagnostics_; }
  [[nodiscard]] std::filesystem::path user_bindings_file() const { return config_dir_ / "keybindings.toml"; }
  /// The preset in effect: input.keymap's, or Ghidra's when that isn't found.
  [[nodiscard]] const Keymap* preset() const;
  /// The user's own bindings (keybindings.toml); empty when there's none or it can't be read.
  [[nodiscard]] const Bindings& user_bindings() const { return user_; }
  /// Writes the user's own bindings and applies them at once.
  Result<void> set_user_bindings(const Bindings& bindings);

  void reload();

 Q_SIGNALS:
  /// After each reload: the preset, the user's bindings or the gestures may have changed.
  void reloaded();

 private:
  void watch();

  settings::Store& store_;
  CommandRegistry& commands_;
  std::filesystem::path config_dir_;
  settings::Store::Subscription subscription_;
  QFileSystemWatcher* watcher_ = nullptr;
  std::map<std::string, Keymap, std::less<>> keymaps_;
  Bindings effective_, user_;
  std::string preset_;
  MouseTables mouse_, default_mouse_;
  std::vector<std::string> diagnostics_;
};

}  // namespace geryon::ui
