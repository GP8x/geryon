#pragma once

// The Help menu (Ghidra's About, RuntimeInfoPlugin, Show Log and Installed Processors):
// what a bug report needs, the log, the processors the Ghidra install has, and the keys.

#include <QString>

#include <functional>

#include "geryon/settings/store.hh"
#include "geryon/ui/form_dialog.hh"

class QLineEdit;
class QPlainTextEdit;
class QSortFilterProxyModel;
class QStandardItemModel;
class QTextBrowser;
class QTreeView;
class QTreeWidget;

namespace geryon::ui {

class CommandRegistry;
class EmptyState;

/// About Geryon's text: Geryon's version, Qt's, Python's (`python`, empty if it hasn't started),
/// the Ghidra install and Java in use, and the system. A line each, "name: value".
[[nodiscard]] QString about_text(const settings::Store& store, const QString& python);

/// About Geryon, with Copy for a Bug Report (the text, then `more`'s: the doctor's checks).
class AboutDialog : public FormDialog {
  Q_OBJECT

 public:
  /// `commands` gives its rows their commands (the scripting reference, the shortcuts, the
  /// processors); none, and those rows aren't there.
  AboutDialog(const settings::Store& store, const QString& python, std::function<QString()> more, QWidget* parent = nullptr,
              const CommandRegistry* commands = nullptr);
  /// What Copy Version Details copies.
  [[nodiscard]] QString report() const;

 private:
  QString text_;
  std::function<QString()> more_;
};

/// The log's last lines (log.kept_lines), as log.level lets them be written: Refresh, Copy,
/// Save, Clear.
class LogDialog : public FormDialog {
  Q_OBJECT

 public:
  /// `show_setting` opens Settings at a setting, by its key; none, and nothing links there.
  explicit LogDialog(const settings::Store& store, QWidget* parent = nullptr, std::function<void(const QString&)> show_setting = {});
  void refresh();
  [[nodiscard]] QString text() const;

 private:
  QPlainTextEdit* text_ = nullptr;
  EmptyState* none_ = nullptr;  ///< in the text's place while nothing's logged
  QList<QPushButton*> of_text_;  ///< the acts on what's there
};

/// The scripting reference, as built with the app: a page of it, beside every page's names under
/// a filter, and the way back.
class ScriptingReference : public FormDialog {
  Q_OBJECT

 public:
  explicit ScriptingReference(QWidget* parent = nullptr);
  /// Shows a page ("functions.md"), or a name on one ("functions.md#functionset").
  void open(const QString& page);

 private:
  void list_names();
  QTextBrowser* page_ = nullptr;
  QTreeWidget* names_ = nullptr;
};

/// The table of a dialog of rows (Installed Processors, Shortcut Cheatsheet): a filter over every
/// column, sorting, and Copy Column and Export Table… in its menu.
class TableDialog : public FormDialog {
  Q_OBJECT

 public:
  /// `name` keys the size it's remembered at, as FormDialog's.
  TableDialog(settings::Store& store, const QString& name, const QString& title, const QStringList& columns, QWidget* parent = nullptr);
  void add_row(const QStringList& cells);
  /// Sizes the columns once the rows are in.
  void settle();
  [[nodiscard]] QTreeView* view() const { return view_; }
  [[nodiscard]] int shown_rows() const;
  void set_filter(const QString& text);

 private:
  settings::Store& store_;
  QStandardItemModel* model_ = nullptr;
  QSortFilterProxyModel* proxy_ = nullptr;
  QTreeView* view_ = nullptr;
  QLineEdit* filter_ = nullptr;
};

/// Installed Processors: the languages of the Ghidra install's .ldefs files, with their compiler
/// specs. Says so where there's no install.
[[nodiscard]] TableDialog* processors_dialog(settings::Store& store, QWidget* parent);
/// Shortcut Cheatsheet: every command with keys, its category and its keys as bound now (the
/// keymap, whose page of Settings changes them).
[[nodiscard]] TableDialog* shortcuts_dialog(settings::Store& store, const CommandRegistry& commands, QWidget* parent);

}  // namespace geryon::ui
