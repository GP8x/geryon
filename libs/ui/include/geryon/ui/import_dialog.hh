#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "geryon/fallback/fallback.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/ui/form_dialog.hh"

class QComboBox;
class QListWidget;
class QPushButton;

namespace geryon::project {
class Project;
}

namespace geryon::ui {

class Switch;

/// Import through headless Ghidra, in the larger dialogs' frame: the files (a list when there are
/// several), the project folder they go into, whether Ghidra analyzes them, and optional
/// language, compiler spec and loader overrides (Ghidra chooses otherwise).
class ImportDialog : public FormDialog {
  Q_OBJECT

 public:
  ImportDialog(const project::Project& project, const ghidra_env::Install& install, std::string folder, bool analyze,
               std::vector<std::filesystem::path> files, QWidget* parent = nullptr);

  /// The import as chosen (its project is the dialog's).
  [[nodiscard]] fallback::ImportRequest request() const;

 private:
  void add_files();
  void language_changed();
  /// The title (the file, or how many), the state line, and whether Import can be pressed.
  void validate();

  const project::Project& project_;
  std::string version_;  ///< the install's, for the state line
  std::optional<lang::LanguageRegistry> languages_;
  QListWidget* files_ = nullptr;
  QComboBox* folder_ = nullptr;
  Switch* analyze_ = nullptr;
  QComboBox* language_ = nullptr;
  QComboBox* cspec_ = nullptr;
  QComboBox* loader_ = nullptr;
  QPushButton* remove_ = nullptr;
};

}  // namespace geryon::ui
