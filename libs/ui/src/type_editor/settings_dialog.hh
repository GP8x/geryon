#pragma once

// The settings dialogs: Ghidra's Default Settings and Data Settings as one
// dialog. A row a setting: its name, what it does, and its value as the definition offers it
// (choices, a number, text); where that's from, unless it's the built-in default; and a reset where
// it's set here. Save settings gives only the rows changed, a reset clearing what's stored. For a
// selection a row shows the value the items share, or "mixed".

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "geryon/program/data.hh"
#include "geryon/program/settings.hh"
#include "geryon/ui/form_dialog.hh"

class QLabel;
class QPushButton;
class QToolButton;

namespace geryon::ui {

class SettingsDialog : public FormDialog {
  Q_OBJECT

 public:
  struct Row {
    program::SettingDefinition definition;
    std::optional<std::int64_t> number;  ///< its value as the lookup finds it (Choice, Number)
    std::optional<std::string> text;     ///< (Text, Charset)
    QString source;                      ///< where that comes from, said; empty for the built-in default
    bool here = false;                   ///< stored at the level the dialog sets: a reset clears it
    bool mixed = false;                  ///< a selection's items differ
    /// What's left once a reset clears it: the next level's value and where that's from.
    std::optional<std::int64_t> inherited_number;
    std::optional<std::string> inherited_text;
    QString inherited_source;
  };
  /// A row changed: its value to store, or none to clear what's stored.
  struct Edit {
    std::string key;
    std::optional<std::variant<std::int64_t, std::string>> value;
  };

  SettingsDialog(const QString& title, std::vector<Row> rows, QWidget* parent = nullptr);

  /// The rows of a level's settings: each definition's value as Ghidra's lookup finds it
  /// starting at `from` (the data at `at`, the component of `component_key`, or the type), where
  /// it's found, and what a reset there would leave.
  [[nodiscard]] static std::vector<Row> rows_for(const program::DataTypeManager& types, const program::DataSettings& settings,
                                                 const std::vector<program::SettingDefinition>& definitions, program::DataSettings::Level from,
                                                 program::Address at, std::int64_t component_key, std::int64_t type);

  [[nodiscard]] std::vector<Edit> edits() const;
  /// The bytes a Charset row reads in each charset, and where they're from: the row is then a
  /// button that shows the charset in use and opens the charset picker, else a list.
  void set_charset_preview(std::vector<std::uint8_t> bytes, bool big_endian, const QString& what);

 private:
  /// A row's widgets.
  struct Line {
    QWidget* value = nullptr;
    QPushButton* choose = nullptr;  ///< a Charset's, in place of the list
    QLabel* source = nullptr;
    QToolButton* reset = nullptr;
  };
  [[nodiscard]] Line add_row(int row);
  void show_row(int row);
  void changed(int row, std::optional<std::variant<std::int64_t, std::string>> value);
  [[nodiscard]] QString text_of(const Row& r) const;
  /// A number field's text as it's typed: why it won't do is said under it, and Save waits.
  void judge();

  std::vector<Row> rows_;
  /// Per row: none if untouched, else what to write (and none inside to clear).
  std::vector<std::optional<std::optional<std::variant<std::int64_t, std::string>>>> edits_;
  std::vector<Line> lines_;
  bool showing_ = false;
  std::vector<std::uint8_t> charset_bytes_;
  bool charset_big_endian_ = false;
  QString charset_what_;
};

}  // namespace geryon::ui
