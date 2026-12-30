#pragma once

#include <filesystem>
#include <functional>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/ui/form_dialog.hh"

class QLineEdit;

namespace geryon::ui {

/// Asks for a new project's name and location, checking them against Ghidra's rules as you
/// type (names and locations Ghidra accepts, and no project there already).
class NewProjectDialog : public FormDialog {
  Q_OBJECT

 public:
  /// Makes the project at a location, under a name.
  using Create = std::function<Result<void>(const std::filesystem::path& location, const std::string& name)>;

  NewProjectDialog(const std::filesystem::path& location, QWidget* parent = nullptr);

  [[nodiscard]] std::filesystem::path location() const;
  [[nodiscard]] std::string name() const;

  /// Create makes the project with `create`, and the dialog closes once it's made. When it
  /// can't be, the dialog stays open with what was typed and says why under the location, the
  /// raw message behind Details. Without it, Create just closes the dialog.
  void set_create(Create create) { create_ = std::move(create); }
  /// What the dialog says is wrong now: a refused name or location, or why the project couldn't
  /// be made. Empty while it says nothing.
  [[nodiscard]] QString problem() const;

 private:
  void validate();
  /// Makes the project; false when it couldn't, having said why.
  bool create();

  QLineEdit* name_ = nullptr;
  QLineEdit* location_ = nullptr;
  QWidget* details_ = nullptr;  ///< after a failure: its raw message, folded
  Create create_;
};

}  // namespace geryon::ui
