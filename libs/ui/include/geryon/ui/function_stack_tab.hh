#pragma once

// The Function dialog's Stack frame tab: Ghidra's stack editor over the
// dialog's own variables. A table of the frame's rows (a variable each, a run of undefined bytes
// one gap row), the frame's sizes and offsets, the layout map with the return address and the
// parameter offset marked, Ghidra's stack actions and rules (edit::StackFrame), and an undo of its
// own. Each change is a new frame the dialog takes into its variables, so its other tabs show it
// at once and its OK applies it with the rest. A variable that's a structure, union or array
// shows what it holds under it, to look at.

#include <QKeySequence>
#include <QList>
#include <QStringList>
#include <QWidget>
#include <map>
#include <vector>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"
#include "geryon/edit/stack_frame.hh"

class QLabel;
class QLineEdit;
class QTableView;
class QToolButton;

namespace geryon::program {
class DataTypeManager;
}

namespace geryon::ui {

class LayoutMap;
class StackTableModel;

class FunctionStackTab : public QWidget {
  Q_OBJECT

 public:
  struct Host {
    /// The frame as the dialog's variables have it now.
    std::function<edit::StackFrame()> frame;
    /// A changed frame taken into the dialog's variables as one step of the tab's undo, named.
    std::function<Result<void>(const QString& name, const edit::StackFrame& frame)> take;
    /// A type as written, measured and named as a variable of it would be; or why not
    /// (checkIsAllowableDataType's words).
    std::function<Result<edit::StackVariable>(const QString& typed)> measure;
    /// Whether a symbol of the function's has that name.
    std::function<bool(std::string_view)> taken;
    std::function<bool()> can_undo, can_redo;
    std::function<QString()> undo_name, redo_name;
    std::function<void()> undo, redo;
    /// The program's types, to color a variable's and show what it holds.
    std::function<const program::DataTypeManager*()> types;
    /// A variable's type's id in the program, where it's there.
    std::function<std::optional<std::int64_t>(const edit::TypeSpec&)> type_id;
    /// Edit Component: a structure, union, enum or function definition, by its path.
    std::function<void(const QString&)> edit_type;
    /// What the Type column completes from.
    std::function<QStringList()> type_names;
  };

  FunctionStackTab(Host host, bool hex, bool gaps, int array_rows, QWidget* parent = nullptr);

  /// The frame read again from the dialog's variables.
  void refresh();
  [[nodiscard]] const edit::StackFrame& frame() const { return frame_; }
  [[nodiscard]] QLineEdit* return_offset_field() const { return return_offset_; }
  [[nodiscard]] QLineEdit* purge_field() const { return purge_; }
  [[nodiscard]] QTableView* table() const { return table_; }
  [[nodiscard]] StackTableModel* model() const { return model_; }

  // Ghidra's stack editor actions, on the table's selection.
  void clear();
  void remove();
  void create_pointer();
  void create_array();
  void edit_component();
  void toggle_hex();
  /// The cycle groups: 0 byte..qword, 1 float..longdouble, 2 char, string.
  void cycle(int group);
  void cycle_integer() { cycle(0); }
  void cycle_float() { cycle(1); }
  void cycle_char() { cycle(2); }
  /// The keys of the stack editor's commands (stack_editor.*), from the keymaps, onto the table.
  void set_keys(const std::function<QList<QKeySequence>(const QString& id)>& keys);
  void undo();
  void redo();
  /// The current row's structure, union or array shown under it, or hidden.
  void toggle_expanded();
  /// Local Size and Parameter Size: the frame grown or trimmed, a trim that takes variables
  /// naming them in a toast with Undo.
  void set_local_size(const QString& text);
  void set_parameter_size(const QString& text);

  /// A change of the frame, on a copy: taken into the dialog as one step if it works.
  bool change(const QString& name, const std::function<Result<void>(edit::StackFrame&)>& edit);
  void say(const QString& text, bool error = false);
  [[nodiscard]] const Host& host() const { return host_; }

 private:
  /// The selected rows' first and last stack offsets (a gap row its bytes), and how many runs.
  struct Picked {
    int from = 0, to = -1;
    int runs = 0;
    int first_row = -1;
  };
  [[nodiscard]] Picked picked() const;
  void select_offset(int offset);
  void show_frame();
  /// The names of the variables a trim takes, read before it takes them.
  [[nodiscard]] QStringList trimmed_names(const std::vector<int>& removed) const;
  /// After a trim that took variables: a toast naming them, with Undo.
  void trimmed(const QStringList& names, const QString& what);

  Host host_;
  edit::StackFrame frame_;
  bool hex_ = true, gaps_ = true;
  int array_rows_ = 64;
  StackTableModel* model_ = nullptr;
  QTableView* table_ = nullptr;
  LayoutMap* map_ = nullptr;
  QLineEdit* frame_size_ = nullptr;
  QLineEdit* return_offset_ = nullptr;
  QLineEdit* local_size_ = nullptr;
  QLineEdit* parameter_offset_ = nullptr;
  QLineEdit* parameter_size_ = nullptr;
  QLineEdit* purge_ = nullptr;
  /// The buttons' tips without their keys, by command.
  std::map<QString, std::pair<QToolButton*, QString>> buttons_;
  std::vector<class QAction*> key_actions_;
  QToolButton* undo_button_ = nullptr;
  QToolButton* redo_button_ = nullptr;
  QLabel* status_ = nullptr;
};

}  // namespace geryon::ui
