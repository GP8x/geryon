#pragma once

#include <QString>
#include <functional>
#include <map>
#include <memory>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/editor_tab.hh"

class QComboBox;
class QLabel;
class QListWidget;
class QStackedWidget;
class QTabWidget;
class QTableWidget;
class QTextBrowser;

namespace geryon::ui {

class ProgramDocument;

/// The Program Summary: what a program is, where it came from, what's in it and how much
/// is analyzed, as a tab (Help › About Program, the project panel, the palette). Counts open
/// their panels; Copy gives it as text or Markdown. Ghidra's Validate Program checks and Geryon's
/// own run when asked (Run Checks; checks.after_analysis runs them after analysis).
class ProgramSummaryTab : public EditorTab {
  Q_OBJECT

 public:
  ProgramSummaryTab(settings::Store& store, std::shared_ptr<ProgramDocument> document, QWidget* parent = nullptr);

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Other; }
  [[nodiscard]] std::string_view glyph() const override { return "info"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override;
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }
  /// The summary again, with the checks if `checks`.
  void refresh(bool checks = false);
  /// What it shows, as plain text and as Markdown.
  [[nodiscard]] QString text() const;
  [[nodiscard]] QString markdown() const;
  /// The checks' findings: one line each ("warn: …", "error: …", "pass: …"); for tests.
  [[nodiscard]] const QStringList& findings() const { return findings_; }

  /// The Program Options tab (Ghidra's Processor Options): the context register's fields
  /// the disassembler starts from, kept for this program by `save` (its settings' file).
  void set_program_settings_saver(std::function<Result<void>()> save) { save_program_settings_ = std::move(save); }
  void show_program_options();
  [[nodiscard]] QTableWidget* options_table() const { return options_; }
  /// The table's values set as the program's: what's empty left out. An error, or empty.
  QString apply_program_options();
  /// The program's own values taken away: the language's defaults again.
  QString restore_program_options();
  /// The program's stored option lists (Ghidra's Program Options): a list's table (option,
  /// type, value; a value typed in where its type is text, a number or a boolean), shown by name.
  [[nodiscard]] QTableWidget* option_table(const QString& list) const;
  void show_option_list(const QString& list);
  /// The values changed in the lists' tables, written as Ghidra stores them (option_set). An error,
  /// or empty.
  QString apply_stored_options();

 Q_SIGNALS:
  /// A count was clicked: its panel is wanted ("functions", "memory_map" …).
  void panel_wanted(const QString& id);
  /// An address was clicked: the listing goes there.
  void address_wanted(program::Address address);

 private:
  settings::Store& store_;
  std::shared_ptr<ProgramDocument> document_;
  QTextBrowser* view_ = nullptr;
  QStringList findings_;
  std::vector<program::Address> addresses_;  ///< those the summary links to, by number
  QTabWidget* pages_ = nullptr;
  QTableWidget* options_ = nullptr;
  QComboBox* radix_ = nullptr;
  QLabel* options_status_ = nullptr;
  std::function<Result<void>()> save_program_settings_;
  void fill_program_options();
  void fill_stored_options();
  QListWidget* lists_ = nullptr;
  QStackedWidget* option_pages_ = nullptr;
  std::map<QString, QTableWidget*> list_tables_;
};

}  // namespace geryon::ui
