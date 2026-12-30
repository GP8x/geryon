#pragma once

#include <QFileSystemWatcher>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <filesystem>
#include <functional>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/editor_tab.hh"

class QLabel;
class QPushButton;
class QTimer;
class QToolButton;
class QWidget;

namespace geryon::ui {

class CodeEdit;

/// The built-in editor: a text file edited in a tab, a script, a header Parse C read or
/// a legacy Ghidra script, in the code views' font and colors (Python's or C's), with line
/// numbers, undo, find and replace, go to line, comment toggling (the code_editor.* commands, by
/// default Ctrl+F, Ctrl+H, Ctrl+G, Ctrl+/), indenting with spaces, Save, Save As and Revert. A file changed outside
/// reloads, or a bar over the text offers Reload or Keep when there are edits here. A file it may not change opens read-only, with
/// Copy to My Scripts. What the window gives it: Run (F5) for a script, Save and Parse Again for
/// a header, the syntax check and completion of Python (on the console's thread), and opening
/// in the external editor.
class CodeEditorTab : public EditorTab {
  Q_OBJECT

 public:
  enum class Language : std::uint8_t { Plain, Python, C };
  CodeEditorTab(const settings::Store& store, std::filesystem::path file, int line = 1, QWidget* parent = nullptr);
  ~CodeEditorTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] bool unsaved() const override { return modified(); }
  [[nodiscard]] Kind kind() const override { return Kind::Other; }
  [[nodiscard]] std::string_view glyph() const override { return "file-code"; }
  [[nodiscard]] QString tip() const override;
  /// {"kind": "code", "file", "line"}.
  [[nodiscard]] QJsonObject save() const override;
  [[nodiscard]] const std::filesystem::path& file() const { return file_; }
  [[nodiscard]] Language language() const { return language_; }
  [[nodiscard]] static Language language_of(const std::filesystem::path& file);

  [[nodiscard]] QString text() const;
  void set_text(const QString& text);  ///< as typing would: an edit to undo (tests)
  [[nodiscard]] bool modified() const;
  [[nodiscard]] int current_line() const;
  void go_to_line(int line);

  /// Saves to its file (Ctrl+S); the outside watcher doesn't take it for a change of someone
  /// else's.
  Result<void> save_file();
  /// Saves to another file and edits that from then on.
  Result<void> save_as(const std::filesystem::path& to);
  /// Reads its file again, edits here thrown away.
  void revert();
  /// Before closing: with edits, asks to save, discard or keep the tab. False keeps it.
  [[nodiscard]] bool settle();

  /// Read-only (a system or Ghidra-shipped script), saying why, with Copy to My Scripts (`copy`
  /// gives the copy's file, which the tab then edits).
  void set_read_only(const QString& why, std::function<Result<std::filesystem::path>()> copy = {});
  /// Copy to My Scripts, where the tab has it.
  void copy_to_mine();
  [[nodiscard]] bool read_only() const;

  /// Run (F5): saved first, then given to the window.
  void set_runner(std::function<void(const std::filesystem::path&)> run);
  /// Debug: saved first, then run under debugpy for a debugger to attach.
  void set_debugger(std::function<void(const std::filesystem::path&)> debug);
  /// Save and Parse Again, for a header a parse read.
  void set_parse_again(std::function<void()> parse);
  /// Open in External Editor.
  void set_external(std::function<void(const std::filesystem::path&, int line)> open);

  /// A problem the syntax check found: its line (1-based), column and message.
  struct Problem {
    int line = 0, column = 0;
    QString message;
  };
  /// The syntax check, asked a pause after each edit: given the text and the file, it answers
  /// through `done` (on this thread), with none for a text that parses.
  using Checker = std::function<void(const QString& text, const std::filesystem::path& file, std::function<void(std::vector<Problem>)> done)>;
  void set_checker(Checker check);
  /// Completion (Ctrl+Space, and after a dot): given the text, the cursor's line and column
  /// (1-based, 0-based) and the file, it answers how many characters before the cursor a
  /// candidate replaces, and the candidates.
  using Completer = std::function<void(const QString& text, int line, int column, const std::filesystem::path& file,
                                       std::function<void(int replaces, QStringList candidates)> done)>;
  void set_completer(Completer complete);
  [[nodiscard]] const std::vector<Problem>& problems() const { return problems_; }

  /// The next match of `text` from the cursor (wrapping), selected; the cursor stays where it is
  /// with none.
  bool find_next(const QString& text, bool backward = false, bool case_sensitive = false);
  /// Every match replaced, as one step of undo: how many.
  int replace_all(const QString& text, const QString& with, bool case_sensitive = false);
  /// Comments the selection's lines, or uncomments them where all are.
  void toggle_comment();

  // What the code_editor.* commands do in the tab with the focus (keys in the keymaps).
  void save_now();
  void save_as_asked();
  void show_find(bool replace);
  [[nodiscard]] FindBar* find_bar() override;
  void go_to_line_asked();
  void run();
  void debug();
  void complete_now();

 Q_SIGNALS:
  void modified_changed(bool modified);
  void saved(const QString& file);

 private:
  void load();
  void watch();
  void outside_change();
  /// The file changed on disk while there are edits here: a bar offering to reload, losing them,
  /// or to keep them; gone once the text is read again or saved.
  void show_changed_bar();
  void drop_changed_bar();
  void schedule_check();
  void show_banner(const QString& text, bool warning);
  /// The first thing the check found, under the text; not what's on the line being typed.
  void show_problem();
  void update_buttons();
  void go_to_match(bool forward, bool typing);
  int replace(const QString& with, bool all);

  const settings::Store& store_;
  std::filesystem::path file_;
  Language language_ = Language::Plain;
  CodeEdit* edit_ = nullptr;
  QLabel* banner_ = nullptr;
  QLabel* problem_ = nullptr;
  QWidget* changed_bar_ = nullptr;
  FindBar* find_bar_ = nullptr;
  int searched_from_ = 0;  ///< where the cursor was as the search began, or at its last answer
  QToolButton* run_ = nullptr;
  QToolButton* debug_ = nullptr;
  QToolButton* parse_ = nullptr;
  QToolButton* external_ = nullptr;
  QToolButton* copy_ = nullptr;
  QFileSystemWatcher watcher_;
  bool saving_ = false;
  bool read_only_ = false;
  QString read_only_why_;
  std::function<Result<std::filesystem::path>()> copy_mine_;
  std::function<void(const std::filesystem::path&)> runner_;
  std::function<void(const std::filesystem::path&)> debugger_;
  std::function<void()> parse_again_;
  std::function<void(const std::filesystem::path&, int)> external_open_;
  Checker checker_;
  Completer completer_;
  std::vector<Problem> problems_;
  int typing_line_ = 0;  ///< the line the cursor was on as the check looked, until it leaves it
  QTimer* check_timer_ = nullptr;
  int check_generation_ = 0;
};

}  // namespace geryon::ui
