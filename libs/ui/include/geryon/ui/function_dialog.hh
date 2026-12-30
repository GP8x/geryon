#pragma once

#include <QKeySequence>
#include <QList>

#include <cstdint>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/stack_frame.hh"
#include "geryon/edit/types.hh"
#include "geryon/ui/form_dialog.hh"

class QComboBox;
class QAbstractButton;
class QLineEdit;
class QPushButton;
class QTableWidget;
class QTableWidgetItem;
class QTabWidget;

namespace geryon::edit {
class Editor;
}
namespace geryon::program {
struct Function;
}

namespace geryon::ui {

class ProgramDocument;

/// Everything about a function, on tabs: its signature, its parameters and locals, and
/// its stack frame, the last Ghidra's stack editor over the same variables. Nothing changes until
/// Apply changes, which is one step of undo. It's beside the window: the listing goes on being used.
class FunctionDialog : public FormDialog {
  Q_OBJECT

 public:
  enum class Page { Signature, Variables, Stack };

  FunctionDialog(std::shared_ptr<ProgramDocument> document, edit::Editor& editor, const program::Function& function, QWidget* parent);

  void show_page(Page page);
  /// Puts `text` in the signature field and takes it up, as Enter there does.
  void set_signature(const QString& text);
  [[nodiscard]] QString signature() const;
  /// Applies everything: false if there was a problem, which it shows.
  bool apply();
  [[nodiscard]] class FunctionStackTab* stack_tab() const { return stack_tab_; }
  /// The stack editor's keys, by command id, from the keymaps.
  void set_command_keys(const std::function<QList<QKeySequence>(const QString& id)>& keys);

 Q_SIGNALS:
  /// Edit Component on the stack tab: a structure, union, enum or function definition by path.
  void edit_type_requested(const QString& path);

 private:
  /// A local as it stands here: `symbol` is 0 for a new one.
  struct Local {
    std::int64_t symbol = 0;
    std::string name;
    edit::TypeSpec type;
    std::string storage;  ///< as written
    int first_use = 0;
    std::string comment;
    bool stack_only = false;
  };

  void build_signature_page(QTabWidget* tabs);
  void build_variables_page(QTabWidget* tabs);
  void build_stack_page(QTabWidget* tabs);
  /// Where a row of a table went as it's filled again: its row now, or -1 for gone.
  using Moved = std::function<int(int row)>;
  /// Fills the pages from what's edited; a cell that was refused keeps what was typed in it.
  void show_edit(const Moved& moved = {});
  void show_parameters(const Moved& moved = {});
  void show_locals(const Moved& moved = {});
  void show_stack();
  /// Reads the signature as typed; false, and says why, if it can't be.
  bool take_signature();
  /// The signature as the rest makes it; one that was refused stays as it was typed.
  void show_signature();
  /// Looks at everything typed again: a cell that's refused has a red frame and says why, the
  /// footer says the first of what's wrong, and Apply changes waits until nothing is.
  bool look_again();
  void param_changed(QTableWidgetItem* item);
  void local_changed(QTableWidgetItem* item);
  void add_param();
  void remove_param();
  void move_param(int by);
  void add_local();
  void remove_local();
  void problem(const QString& text);
  /// The tables' buttons, as what's chosen in them can be acted on.
  void update_buttons();
  /// The stack tab's frame, of the variables as they are here (StackEditorModel.load), its sizes
  /// at least what the tab grew them to.
  [[nodiscard]] edit::StackFrame build_frame();
  /// A frame changed in the stack tab, taken into the variables here as StackEditorModel.apply
  /// would make them: one step of the tab's undo.
  [[nodiscard]] Result<void> take_frame(const QString& name, const edit::StackFrame& frame);
  [[nodiscard]] Result<void> apply_frame(const edit::StackFrame& before, const edit::StackFrame& after);
  /// A type as written, as a stack variable of it (checkIsAllowableDataType).
  [[nodiscard]] Result<edit::StackVariable> measure(const QString& typed);
  [[nodiscard]] std::optional<std::int64_t> type_id(const edit::TypeSpec& type);
  /// The stack tab's undo goes when the variables change on another tab.
  void forget_stack_undo();

  std::shared_ptr<ProgramDocument> document_;
  edit::Editor& editor_;
  std::int64_t function_ = 0;
  edit::FunctionEdit edit_;
  std::vector<Local> locals_;
  std::vector<std::int64_t> removed_locals_;
  std::set<std::string> tags_;
  bool filling_ = false;  ///< the tables are being filled, not edited
  QString signature_fault_;  ///< why the signature as typed was refused

  QLineEdit* signature_ = nullptr;
  QLineEdit* name_ = nullptr;
  QComboBox* convention_ = nullptr;
  QLineEdit* fixup_ = nullptr;
  QLineEdit* tags_field_ = nullptr;
  QAbstractButton* varargs_ = nullptr;
  QAbstractButton* inline_ = nullptr;
  QAbstractButton* noreturn_ = nullptr;
  QAbstractButton* custom_ = nullptr;
  QTabWidget* tabs_ = nullptr;
  QTableWidget* params_ = nullptr;
  QTableWidget* locals_table_ = nullptr;
  QPushButton* param_remove_ = nullptr;
  QPushButton* param_up_ = nullptr;
  QPushButton* param_down_ = nullptr;
  QPushButton* local_remove_ = nullptr;
  class FunctionStackTab* stack_tab_ = nullptr;
  /// What the stack tab's undo goes back to: the variables before a change.
  struct Snapshot {
    QString name;
    edit::FunctionEdit edit;
    std::vector<Local> locals;
    std::vector<std::int64_t> removed;
    std::optional<int> local_extent, parameter_extent;
  };
  [[nodiscard]] Snapshot snapshot(const QString& name) const;
  void restore(const Snapshot& s);
  std::vector<Snapshot> stack_undo_, stack_redo_;
  /// The frame's sizes as the stack tab last set them (Ghidra's editor shows space grown with no
  /// variables in it; OK keeps it only as the local size).
  std::optional<int> local_extent_, parameter_extent_;
};

}  // namespace geryon::ui
