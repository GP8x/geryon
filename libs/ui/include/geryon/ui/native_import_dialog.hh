#pragma once

#include <QDialog>

#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "geryon/importer/importer.hh"
#include "geryon/ui/form_dialog.hh"

class QAction;
class QCheckBox;
class QComboBox;
class QFormLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::ui {

class EmptyState;
class TaskRegistry;

/// The native import dialog: what will be imported and how, in the larger dialogs' frame. Its
/// title names the file (or counts the files), the line under it says what was recognized. With
/// several files a list shows each one's format, language and importer (the native one first,
/// Ghidra's headless import for what it can't take); under it the chosen file's format, language
/// and loader options, then a shared destination folder, and the name of a single file. With
/// none it says how to add some; files dropped on it are added.
class NativeImportDialog : public FormDialog {
  Q_OBJECT

 public:
  struct Row {
    importer::FilePlan plan;
    bool ghidra = false;  ///< Ghidra's headless import takes it
    int loader = -1;      ///< the format chosen: its index in plan.supported
    /// The loader's spec with the language chosen (ImporterDialog.getSelectedLoadSpec); without a
    /// language while one is still to be chosen.
    std::optional<loaders::LoadSpec> spec;
    /// As the options dialog left them; none for the loader's defaults, as Ghidra imports with
    /// when its options dialog isn't opened.
    std::optional<std::vector<loaders::Option>> options;
    /// A data type archive (a .gdt): opened in Data Types as it is, or with `add_archive`
    /// copied into the project as a project archive, as GdtLoader does.
    bool archive = false;
    bool add_archive = false;
  };

  /// `engine` is import.engine's value; `default_search_paths` import.library_search_paths'.
  NativeImportDialog(const project::Project& project, const importer::Importer& importer, std::string engine,
                     std::vector<std::string> default_search_paths, std::string folder, std::vector<std::filesystem::path> files,
                     QWidget* parent = nullptr);

  [[nodiscard]] const std::vector<Row>& rows() const { return rows_; }
  /// The destination folder, with the folders a single file's name starts with.
  [[nodiscard]] std::string folder() const;
  /// The program's name, for a single file; empty for its file's.
  [[nodiscard]] std::string name() const;
  /// What's wrong with the form, as the dialog says it; empty when it can import.
  [[nodiscard]] const QString& problem() const { return problem_; }
  /// How many containers deep a container's batch import goes: 1 its own files, 2 also
  /// those of a container among them, and so on. Shown when a row is a container.
  [[nodiscard]] int container_depth() const;
  void set_container_depth(int depth);
  /// exec()'s result when Open as container was pressed for a container row: browse() is its file.
  static constexpr int kBrowse = 2;
  [[nodiscard]] const std::filesystem::path& browse() const { return browse_; }
  /// The row's file opened as a container instead (kBrowse), if it's a container row.
  void browse_row(int row);
  /// The row whose format, language and options the dialog shows: the list's current one (the
  /// only one for a single file); -1 without files.
  [[nodiscard]] int current_row() const;

 protected:
  void dragEnterEvent(QDragEnterEvent* event) override;
  void dropEvent(QDropEvent* event) override;

 private:
  void add_files(const std::vector<std::filesystem::path>& files);
  /// The files to add asked for.
  void choose_files();
  void remove_selected();
  [[nodiscard]] int row_of(QTreeWidgetItem* item) const;
  /// The list's words for a row: its file, format, language and importer.
  void describe(int index);
  /// The current row's format and language in their controls, and what its options are.
  void show_row();
  void choose_format(int index);
  void choose_language(int index);
  /// The current row's language chosen from every installed one, in the language picker.
  void pick_language(int row);
  void edit_options();
  /// Why the loader options can't be set for the current row, if they can't: one file, natively
  /// loaded, with a language.
  [[nodiscard]] QString options_problem() const;
  /// The options' button on while there are options to set, its tooltip saying why when it's off.
  void update_options();
  /// A strip over the form saying what the options couldn't do; none for an empty title.
  void show_problem(const QString& title, const QString& details);
  /// The rows a single file or a container shows, the suggested name, then validate().
  void update_name_row();
  /// The title (the file, or how many) and the state line (what was recognized).
  void update_header();
  /// What a row's file was recognized as, its size after it: the state line of a single file.
  [[nodiscard]] QString recognized(const Row& row) const;
  /// validateFormInput: what's wrong with the name and the folder under them, what's still to be
  /// chosen in the foot, and whether Import can be pressed.
  void validate();
  /// The name as typed, and whether one is asked for: a single file, natively.
  [[nodiscard]] QString typed_name() const;
  /// validateName's say on the name, if it's wrong.
  [[nodiscard]] QString name_problem() const;
  [[nodiscard]] QString folder_problem() const;
  [[nodiscard]] bool names_one() const;

  const project::Project& project_;
  const importer::Importer& importer_;
  std::string engine_;
  std::vector<std::string> default_paths_;
  std::vector<Row> rows_;
  QTreeWidget* list_ = nullptr;
  EmptyState* empty_ = nullptr;  ///< in the list's place while there are no files
  QFormLayout* where_ = nullptr;  ///< the name and the folder
  QComboBox* folder_ = nullptr;
  QLineEdit* name_ = nullptr;
  QWidget* depth_row_ = nullptr;
  QSpinBox* depth_ = nullptr;
  QLabel* current_ = nullptr;  ///< with several files: the one the rows under it are for
  QWidget* format_row_ = nullptr;
  QComboBox* format_ = nullptr;
  QWidget* language_row_ = nullptr;
  QComboBox* language_ = nullptr;
  QWidget* options_row_ = nullptr;
  QLabel* options_state_ = nullptr;  ///< the loader's defaults, or set for this import
  QPushButton* options_button_ = nullptr;
  QPushButton* ok_ = nullptr;
  QPushButton* add_button_ = nullptr;
  QPushButton* remove_button_ = nullptr;
  QPushButton* browse_button_ = nullptr;
  QWidget* problem_strip_ = nullptr;  ///< what the options couldn't do, over the form
  std::filesystem::path browse_;
  bool user_named_ = false;  ///< userHasChangedName
  std::filesystem::path named_for_;  ///< the file the suggested name was for
  QString problem_;
};

/// Add to Program (AddToProgramDialog): a file loaded into the program in front by one of the
/// loaders that can, in the program's language; the folder and name shown are the program's.
class AddToProgramDialog : public FormDialog {
  Q_OBJECT

 public:
  /// `analyze` is how the Analyze box starts.
  AddToProgramDialog(const project::Project& project, const importer::Importer& importer, std::vector<std::string> default_search_paths,
                     const program::Program& program, const QString& program_path, std::filesystem::path file, bool analyze,
                     QWidget* parent = nullptr);
  ~AddToProgramDialog() override;

  [[nodiscard]] const importer::FilePlan& plan() const { return plan_; }
  [[nodiscard]] std::optional<loaders::LoadSpec> spec() const;
  /// As the options dialog left them; none for the loader's defaults.
  [[nodiscard]] const std::optional<std::vector<loaders::Option>>& options() const { return options_; }
  [[nodiscard]] bool analyze() const;

 private:
  /// AddToProgramDialog.validateFormInput: what the loader says of the options, if anything.
  void validate();

  const project::Project& project_;
  const importer::Importer& importer_;
  std::vector<std::string> default_paths_;
  importer::FilePlan plan_;
  loaders::ExistingProgram existing_;
  std::optional<loaders::ByteProvider> provider_;
  std::unique_ptr<loaders::Language> language_;
  std::optional<std::vector<loaders::Option>> options_;
  QComboBox* format_ = nullptr;
  QCheckBox* analyze_ = nullptr;
  QLabel* status_ = nullptr;
  QWidget* problem_strip_ = nullptr;  ///< what Options… couldn't do, over the dialog
};

/// What the native importer reads of an install, read once per install and shared.
struct ImportServices {
  lang::LanguageRegistry languages;
  lang::OpinionService opinions;
  const compat::Profile* profile = nullptr;
  std::filesystem::path root;
};
[[nodiscard]] Result<std::shared_ptr<const ImportServices>> import_services(const std::filesystem::path& root, const compat::Profile* profile);

/// A file a native import came to, and what importing it did.
struct NativeImported {
  std::string source;
  std::string folder;
  bool skipped = false;
  bool canceled = false;  ///< it failed for the Cancel
  Result<importer::ImportResult> result;
};

/// One native import to run: a file, or a container's files (import_batch).
struct NativeJob {
  importer::ImportRequest request;
  bool container = false;
  int depth = 1;       ///< a container's: how many containers deep its batch import goes
  bool archive = false;  ///< a .gdt copied in as a project archive (importer::import_archive)
};

/// What a run of native imports did: each file's outcome, in order, and whether it was canceled.
struct NativeRun {
  std::vector<NativeImported> items;
  bool canceled = false;
};

/// Runs native imports on a worker thread behind a progress dialog whose Cancel stops them.
/// The dialog is application modal and stays up until the worker's done: the project's
/// index is the import's meanwhile.
/// With `tasks`, the import is a task in the list too, and stays there once done.
[[nodiscard]] NativeRun run_native_imports(QWidget* parent, project::Project& project, const importer::Importer& importer, std::vector<NativeJob> jobs,
                                           TaskRegistry* tasks = nullptr);

/// Ghidra's LibraryPathsDialog, in the larger dialogs' frame: the project's library search
/// paths, reordered, added to and removed from, saved with the project by Save paths; Defaults
/// fills the list with `default_paths` (Ghidra's defaults if empty).
void edit_library_paths(QWidget* parent, const project::Project& project, const std::vector<std::string>& default_paths);

/// The import's preflight: the files the project has already, asked about once: "skip",
/// "replace" or "keep_both", or empty for Cancel. In a main window, Don't ask again keeps the
/// way chosen as the user's import.on_conflict.
[[nodiscard]] std::string ask_import_conflict(QWidget* parent, const QStringList& paths);

/// The Import Results Summary (Ghidra's About Program table) of each program an import made, then
/// the loader's messages; before them what couldn't be imported or saved, a line each.
void show_import_summary(QWidget* parent, const std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>>& programs,
                         const std::vector<std::string>& log, const std::vector<std::string>& problems = {});

}  // namespace geryon::ui
