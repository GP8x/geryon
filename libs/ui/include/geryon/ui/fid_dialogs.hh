#pragma once

// Function ID's dialogs: the databases in use (FidPlugin's Choose Active, Create, Attach and
// Detach), a populate's fields (PopulateFidDialog) and its result, and Explain Function ID.

#include <filesystem>
#include <string>
#include <vector>

#include "geryon/ui/fid_tab.hh"
#include "geryon/ui/form_dialog.hh"

class QComboBox;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QRadioButton;
class QTreeWidget;

namespace geryon::analysis {
struct FidExplanation;
struct FidPopulateResult;
}  // namespace geryon::analysis
namespace geryon::settings {
class Store;
}

namespace geryon::ui {

/// The databases Function ID uses: the install's and those added, each switched on or off, with
/// Create, Attach, Detach and Open. Use these keeps the choice in analysis.function_id.added and
/// .inactive (Ghidra's FID.USER.ADDED and FID.INACTIVE, paths as Ghidra writes them).
class FidDatabasesDialog : public FormDialog {
  Q_OBJECT

 public:
  FidDatabasesDialog(settings::Store& store, std::filesystem::path install, QWidget* parent = nullptr);
  /// Kept in the settings.
  void apply();
  /// What Open asked for, once the dialog is done.
  [[nodiscard]] const std::vector<std::filesystem::path>& to_open() const { return to_open_; }
  /// For tests: attach without asking.
  void attach(const std::filesystem::path& file);

 private:
  void fill();
  /// How many are ticked, under the title.
  void say_used();
  /// Which are ticked now, as inactive_ has the others.
  void read_ticks();
  void create();
  void attach_asked();
  void detach();
  void open_current();

  settings::Store& store_;
  std::filesystem::path install_;
  QTreeWidget* list_ = nullptr;
  std::vector<std::string> added_, inactive_;  ///< files, as given
  std::vector<std::filesystem::path> to_open_;
};

/// A populate's fields: the library's names, the programs' language, compiler specs and source
/// languages, the common symbols, a base library, and where the programs come from.
class FidPopulateDialog : public FormDialog {
  Q_OBJECT

 public:
  /// `libraries`: the database's, for the base library; `folders`: the project's, empty without
  /// one; `languages`: the install's ids.
  FidPopulateDialog(const std::vector<std::string>& libraries, const std::vector<std::string>& folders, const std::vector<std::string>& languages,
                    QWidget* parent = nullptr);
  [[nodiscard]] FidPopulateRequest request() const;
  void set_request(const FidPopulateRequest& request);
  /// What Populate waits for, or empty.
  [[nodiscard]] QString problem() const;

 private:
  void check();
  QLineEdit *family_ = nullptr, *version_ = nullptr, *variant_ = nullptr, *specs_ = nullptr, *sources_ = nullptr;
  QComboBox *language_ = nullptr, *base_ = nullptr, *folder_ = nullptr;
  QRadioButton *from_project_ = nullptr, *from_files_ = nullptr;
  QListWidget* files_ = nullptr;
  QPlainTextEdit* common_ = nullptr;
};

/// What was answered about a populate's result.
struct FidResultAnswer {
  enum class Choice { Keep, Discard, Again, Later };
  Choice choice = Choice::Discard;
  std::vector<std::string> common_symbols;  ///< the most called names checked, for Populate again
};

/// What a populate did, asked before it's kept in `database`, in a card over `parent`: the
/// counts, what was left out and why, the callees not found, the most called names (checked ones
/// become common symbols for Populate again), and what was skipped. Keep, Discard (Escape and
/// closing it too) or Populate again.
FidResultAnswer ask_fid_result(const analysis::FidPopulateResult& result, const std::vector<std::string>& skipped, const QString& database, QWidget* parent);

/// Explain Function ID's answer for a function.
void show_fid_explanation(const analysis::FidExplanation& explanation, const QString& function, QWidget* parent);

}  // namespace geryon::ui
