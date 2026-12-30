#pragma once

// A typedef's dialog, to make one and to edit one: its name, the type it names (completed as the
// editors complete types; a new one replaces the definition, which Ghidra's UI can't do), the
// category it's in, its base's description (a typedef has none of its own: TypedefDB ignores
// setDescription), and its settings. What changed is applied as one ChangeSet step.

#include <optional>
#include <string>
#include <vector>

#include "geryon/ui/form_dialog.hh"
#include "geryon/base/error.hh"
#include "geryon/ui/type_editor_tab.hh"
#include "type_editor/settings_dialog.hh"

class QLineEdit;

namespace geryon::changeset {
struct ChangeSet;
}

namespace geryon::ui {

/// Why a type's text was refused: no type of that name, or what the reading says.
[[nodiscard]] QString not_a_type(const Error& error, const QString& text);

class TypedefDialog : public FormDialog {
  Q_OBJECT

 public:
  /// Of the typedef `id` in the target, or of a new one in `category` (none for `id`).
  TypedefDialog(TypeEditorTab::Target target, std::optional<std::int64_t> id, std::string category, QWidget* parent = nullptr);

  /// The type a new one names, to start with.
  void set_base(const QString& text);
  /// What Save or Create applies, from what's in the dialog now; or why it can't.
  [[nodiscard]] Result<changeset::ChangeSet> changes() const;
  /// The path of the typedef made or edited, once it's accepted.
  [[nodiscard]] const std::string& path() const { return made_; }
  void accept() override;
  /// The settings changed with Settings…, applied with the rest.
  void set_setting_edits(std::vector<SettingsDialog::Edit> edits) { settings_ = std::move(edits); }

 private:
  /// What's wrong with the name or the type, under its field, as it's typed.
  void check();
  void open_settings();

  TypeEditorTab::Target target_;
  std::optional<std::int64_t> id_;
  std::string category_;
  std::string path_;  ///< where the one edited is now
  std::string made_;
  QLineEdit* name_ = nullptr;
  QLineEdit* base_ = nullptr;
  std::vector<SettingsDialog::Edit> settings_;
};

}  // namespace geryon::ui
