#pragma once

#include <QObject>
#include <memory>
#include <string>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"

namespace geryon::ui {

class ChipButton;
class ChoiceChip;

class EditCommands;
class ListingView;
class ProgramDocument;
class TablePanel;
struct TableRows;

/// The Registers panel: every stored register value over its range (Ghidra's Register
/// Manager's table, all registers at once), or At the cursor every register's value at the
/// listing's cursor, defaults marked. A register picked above keeps its rows alone; Edit Value
/// sets a range's value, Clear clears it, Select selects it, and Show as Layer draws the
/// register's ranges. Context set over code goes through Set Register Value's offer to clear and
/// disassemble it again.
class RegistersPanel : public QObject {
  Q_OBJECT

 public:
  RegistersPanel(settings::Store& store, TablePanel& panel, EditCommands& edits, QObject* parent = nullptr);
  ~RegistersPanel() override;

  struct Row {
    std::string reg;
    program::Address first, last;
    std::string value;  ///< hex
    bool stored = true;  ///< false: a default (the pspec's or cspec's)
  };
  [[nodiscard]] TableRows rows(ListingView& view, std::shared_ptr<ProgramDocument> document);
  [[nodiscard]] const std::vector<Row>& all() const { return *rows_; }
  void set_at_cursor(bool on);
  [[nodiscard]] bool at_cursor() const { return at_cursor_; }
  /// The selected row's range given `value` (none clears it), one step; "" or why not.
  QString set_selected(std::optional<std::uint64_t> value);

 Q_SIGNALS:
  void message(const QString& text);
  void selection_wanted(program::Address first, program::Address last);
  /// The rows are wanted again: the register picked, or At the cursor.
  void wanted();

 private:
  [[nodiscard]] const Row* selected() const;

  settings::Store& store_;
  TablePanel& panel_;
  EditCommands& edits_;
  ListingView* view_ = nullptr;
  std::shared_ptr<ProgramDocument> document_;
  std::shared_ptr<std::vector<Row>> rows_;
  ChoiceChip* picker_ = nullptr;
  ChipButton* cursor_ = nullptr;
  bool at_cursor_ = false;
};

}  // namespace geryon::ui
