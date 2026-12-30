#pragma once

#include <QString>
#include <QStringList>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/export/export.hh"
#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/form_dialog.hh"

class QAbstractButton;
class QLabel;
class QLineEdit;
class QPushButton;
class QScrollArea;
class QTreeWidget;

namespace geryon::ui {

class ProgramDocument;

/// Export: one dialog, not Ghidra's two. The formats in a list, the ones Ghidra reads back
/// marked; beside it the one chosen: what it's for, what it covers (the program, or the
/// selection for the formats that take one), where it's written, and its options (its
/// export.<format>.* settings) as described rows. Under them the geryon-cli line that exports the
/// same, which the footer copies. Export (or Enter) closes the dialog and exports the program as
/// it is then, over a copy, in the background: a row in the task list with its progress and Stop,
/// and once it's written a toast and the row's Show in Folder. The listing as PDF is drawn under a
/// progress card over the window instead. Where it can't start (nowhere to write, no decompiler)
/// the dialog stays open, saying why.
class ExportDialog : public FormDialog {
  Q_OBJECT

 public:
  ExportDialog(settings::Store& store, std::shared_ptr<ProgramDocument> document, program::AddressSet selection, QWidget* parent = nullptr);

  void set_format(const QString& id);
  void set_output(const QString& path);
  void set_selection_only(bool on);
  [[nodiscard]] QString format() const;
  [[nodiscard]] QString output() const;
  /// The geryon-cli line that exports the same; empty for a format only the window makes.
  [[nodiscard]] QString command_line() const;
  /// What Export does, the dialog aside: starts the export in the background, or writes the PDF
  /// under its card. Why it couldn't (the PDF: why it didn't get written), or nothing.
  QString start();
  /// The export start() last put in the background; 0 for none (a PDF is written by the time
  /// start() returns).
  [[nodiscard]] CopyTaskId task() const { return task_; }

 private:
  /// A format the list offers: the library's, and the listing as PDF, which the window draws.
  struct Entry {
    std::string id, name, about, extension;
    bool ghidra_reads = false, selection = false, window_only = false;
  };
  void format_changed();
  /// The state line, the command line and whether Export can go, after any change.
  void refresh();
  /// The chosen format's options as rows, each control writing its setting.
  [[nodiscard]] QWidget* options_page(const Entry& f);
  /// An option's new value, kept in its setting (the user's).
  void keep(std::string_view name, const settings::Value& value);
  /// Why the file named can't be written, as far as that can be seen now, or nothing.
  [[nodiscard]] QString output_problem() const;
  /// What Export does: the export started (the dialog closes), or the dialog kept open on why not.
  bool export_now();
  /// What the export covers, for the state line: the whole program, or the selection counted.
  [[nodiscard]] QString covers() const;
  [[nodiscard]] const Entry* entry(const std::string& id) const;
  [[nodiscard]] std::map<std::string, std::string> options() const;
  /// The export over a copy of the program, on a thread of its own: why it can't start, or nothing.
  QString start_in_background(const QString& out);
  /// The listing as PDF, drawn from a copy under a progress card: why it wasn't written, or nothing.
  QString run_pdf(const QString& out);

  settings::Store& store_;
  std::vector<Entry> entries_;
  std::shared_ptr<ProgramDocument> document_;
  program::AddressSet selection_;
  std::uint64_t selected_functions_ = 0;  ///< functions whose entry is in the selection
  CopyTaskId task_ = 0;
  QTreeWidget* formats_ = nullptr;
  QLabel* format_name_ = nullptr;
  QLabel* format_about_ = nullptr;
  QAbstractButton* whole_ = nullptr;
  QAbstractButton* selected_ = nullptr;
  QString offered_;  ///< where it last offered to write, until that's changed
  QLineEdit* output_ = nullptr;
  QScrollArea* options_ = nullptr;
  QLabel* command_ = nullptr;
  QPushButton* copy_ = nullptr;
};

}  // namespace geryon::ui
