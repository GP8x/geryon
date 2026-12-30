#pragma once

// A Function ID database in a tab (the FidPlugin and FidDebugPlugin of Ghidra together): its
// libraries, and its function records filtered by name, library, domain path or hash, their four
// flags changed with undo. Populate adds a library in the background from a project folder or from
// files (objects, static libraries, folders of them), and shows what it did before it's kept. Save
// writes the database as it was (a packed .fidb); Save Read-only Copy a raw .fidbf. A database the
// Ghidra install ships is read-only: Save As makes a copy that can be changed.

#include <QPointer>
#include <atomic>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/ui/editor_tab.hh"
#include "geryon/ui_core/tasks.hh"

class QLabel;
class QProgressBar;
class QPushButton;
class QToolButton;
class QUndoStack;

namespace geryon::analysis {
struct FidPopulateResult;
class Monitor;
}  // namespace geryon::analysis
namespace geryon::formats::fid {
class Writer;
}
namespace geryon::project {
class Project;
}
namespace geryon::settings {
class Store;
}

namespace geryon::ui {

class ItemMenu;
class TablePanel;
struct FidFunctions;

/// What a populate is asked to do (PopulateFidDialog's fields, and where the programs come from).
struct FidPopulateRequest {
  std::string family, version, variant, language, compiler_specs, source_languages;
  std::vector<std::string> common_symbols;
  std::string base_library;  ///< "family version variant", or none
  /// A project folder's programs, or files.
  std::string folder;
  std::vector<std::filesystem::path> files;
  bool from_project = false;
};

class FidTab : public EditorTab {
  Q_OBJECT

 public:
  /// The window's project, for a populate from one of its folders; none without one.
  using ProjectOf = std::function<const project::Project*()>;
  FidTab(settings::Store& store, std::filesystem::path file, ProjectOf project, QWidget* parent = nullptr);
  ~FidTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] bool unsaved() const override { return modified(); }
  [[nodiscard]] bool working() const override { return busy(); }
  [[nodiscard]] Kind kind() const override { return Kind::Table; }
  [[nodiscard]] std::string_view glyph() const override { return "fingerprint-pattern"; }
  [[nodiscard]] QString tip() const override;
  /// {"kind": "fid", "file"}.
  [[nodiscard]] QJsonObject save() const override;
  [[nodiscard]] const std::filesystem::path& file() const { return file_; }
  /// Why it can't be changed (the install's own), or empty.
  [[nodiscard]] const QString& read_only() const { return read_only_; }
  [[nodiscard]] bool modified() const;
  [[nodiscard]] bool busy() const { return worker_.joinable(); }

  /// Writes it to its file, as it was (packed, or raw for a .fidbf of its own).
  Result<void> save_file();
  /// Writes it packed at `to`, which it's kept at from then on.
  Result<void> save_as(const std::filesystem::path& to);
  /// Writes a raw copy at `to` (RepackFid, Create Read-only Database).
  Result<void> save_read_only(const std::filesystem::path& to) const;
  /// Before closing: with changes, asks to save, discard or keep the tab. False keeps it.
  [[nodiscard]] bool settle();

  /// Starts a populate in the background; its result is shown when it's done (or, with
  /// `keep_directly`, kept without asking: tests).
  void populate(FidPopulateRequest request, bool keep_directly = false);
  /// Stops a populate: what it took in so far is dropped.
  void cancel_populate();

  // For tests and the commands.
  [[nodiscard]] int shown_rows() const;
  [[nodiscard]] int library_count() const;
  void set_filter(const QString& text);
  /// A populate is a task in this list too.
  void set_tasks(TaskRegistry* tasks) { tasks_ = tasks; }
  /// The flag (FunctionRecord's bit) of the shown row set or cleared, as a click does: a step of undo.
  void set_flag(int row, int flag, bool on);
  [[nodiscard]] int flags_of(int row) const;
  [[nodiscard]] QUndoStack* undo_stack() const { return undo_; }

 Q_SIGNALS:
  void message(const QString& text);
  void modified_changed(bool modified);
  /// A populate finished (kept or not).
  void populated();

 private:
  void load();
  void refresh();
  void show_functions();
  void show_flags(std::int64_t id, std::int8_t flags);
  /// The Flags button for what's chosen.
  void update_flags();
  void add_flags(ItemMenu& menu);
  /// A flag set or cleared for functions (by their index in rows_), as one step of undo.
  void set_flags(const std::vector<int>& rows, int bit, bool on);
  /// Chooses a shown row: its function's index in rows_.
  int choose(int row) const;
  void ask_populate();
  void save_now();
  void save_as_asked();
  void couldnt_save(const QString& name, const Error& error);
  void save_read_only_asked();
  void finish_populate(std::shared_ptr<formats::fid::Writer> made, std::shared_ptr<analysis::FidPopulateResult> result, std::vector<std::string> skipped,
                       QString error, FidPopulateRequest request, bool keep_directly);
  void swap_writer(std::shared_ptr<formats::fid::Writer> writer);

  settings::Store& store_;
  std::filesystem::path file_;
  ProjectOf project_;
  bool packed_ = true;
  QString read_only_;
  std::shared_ptr<formats::fid::Writer> writer_;
  QString load_error_;

  QUndoStack* undo_ = nullptr;
  class EmptyStack* stack_ = nullptr;  ///< the tables, or that there's nothing in them
  TablePanel* libraries_ = nullptr;
  TablePanel* functions_ = nullptr;
  std::shared_ptr<FidFunctions> rows_;  ///< what functions_ shows
  QToolButton* flags_ = nullptr;
  QLabel* status_ = nullptr;
  QLabel* banner_ = nullptr;
  QProgressBar* progress_ = nullptr;
  QPushButton* cancel_ = nullptr;
  QPushButton* populate_ = nullptr;
  QPushButton* save_ = nullptr;

  std::thread worker_;
  std::shared_ptr<analysis::Monitor> monitor_;
  TaskRegistry* tasks_ = nullptr;
  TaskRegistry::Id task_ = 0;  ///< the populate's, while it runs
  friend class FidFlagCommand;
  friend class FidPopulateCommand;
};

}  // namespace geryon::ui
