#pragma once

// Edit Function Signature for a function definition in the Data Types panel:
// DTMEditFunctionSignatureDialog. The signature as text, read as FunctionSignatureParser reads it;
// the calling convention and No Return; OK applies them as one ChangeSet step (one
// type_function_signature item), or makes a new definition in its category.

#include <optional>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/type_editor_tab.hh"

class QComboBox;
class QLineEdit;

namespace geryon::changeset {
struct ChangeSet;
}

namespace geryon::ui {

class Switch;

class FunctionDefinitionDialog : public FormDialog {
  Q_OBJECT

 public:
  /// Of the definition `id` in the target, or of a new one in `category` (none for `id`).
  FunctionDefinitionDialog(TypeEditorTab::Target target, std::optional<std::int64_t> id, std::string category, QWidget* parent = nullptr);

  /// What Save or Create applies, from what's typed now; or why it can't.
  [[nodiscard]] Result<changeset::ChangeSet> changes() const;
  /// The path of what was applied, once it has been.
  [[nodiscard]] const std::string& applied_path() const { return applied_; }
  [[nodiscard]] QLineEdit* signature_field() const { return signature_; }

  void accept() override;

 private:
  TypeEditorTab::Target target_;
  std::optional<std::int64_t> id_;
  std::string category_;
  std::string applied_;
  QLineEdit* signature_ = nullptr;
  QComboBox* convention_ = nullptr;
  Switch* noreturn_ = nullptr;
};

}  // namespace geryon::ui
