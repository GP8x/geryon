#pragma once

#include <QJsonObject>
#include <QPlainTextEdit>
#include <QString>
#include <filesystem>

#include "geryon/settings/store.hh"
#include "geryon/ui/editor_tab.hh"

class QLabel;

namespace geryon::ui {

/// A text file shown read-only in a tab: a header a parse's message names, at its line,
/// in the code views' font and the theme's code colors, C's syntax colored. A file too big to
/// read whole shows the lines around the one asked for.
class TextFileTab : public EditorTab {
  Q_OBJECT

 public:
  TextFileTab(const settings::Store& store, std::filesystem::path file, int line = 1, QWidget* parent = nullptr);

  [[nodiscard]] QString title() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Other; }
  [[nodiscard]] std::string_view glyph() const override { return "file-text"; }
  [[nodiscard]] QString tip() const override;
  /// {"kind": "text", "file", "line"}.
  [[nodiscard]] QJsonObject save() const override;
  [[nodiscard]] const std::filesystem::path& file() const { return file_; }
  /// Shows `line` (1-based), the cursor on it.
  void go_to_line(int line);
  /// The line the cursor is on (1-based, in the file).
  [[nodiscard]] int current_line() const;
  /// What's shown: the whole file, or a window of it.
  [[nodiscard]] QString text() const;
  /// Bytes read whole at most (parser.view_whole_limit); past it a window of lines is shown.
  static constexpr qint64 kDefaultWholeLimit = 8 * 1024 * 1024;

  /// A source tab: the program's source file it shows, by path and the program's path,
  /// so the listing's cursor marks its lines and a click on one goes to its code.
  void link_source(const QString& program, const std::string& source_path);
  [[nodiscard]] const QString& linked_program() const { return linked_program_; }
  [[nodiscard]] const std::string& linked_source() const { return linked_source_; }
  /// Shows `line` as the listing's cursor's, the keyboard and the tab's cursor left alone.
  void follow_line(int line);

 Q_SIGNALS:
  /// The user put the cursor on a line (1-based): its code is wanted in the listing.
  void line_chosen(int line);

 private:
  void load(int around);
  [[nodiscard]] int to_block(int line) const;

  const settings::Store& store_;
  std::filesystem::path file_;
  QPlainTextEdit* view_ = nullptr;
  QLabel* banner_ = nullptr;
  int first_line_ = 1;  ///< the file's line the view's first block is
  bool partial_ = false;
  bool moving_ = false;  ///< the cursor is put somewhere, not moved by the user
  bool linked_ = false;
  QString linked_program_;
  std::string linked_source_;
};

}  // namespace geryon::ui
