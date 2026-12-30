// The chips of what goes with a message, and the list that picks several things for it.
#pragma once

#include <QFrame>

#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/ai/context.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/components.hh"

class QHBoxLayout;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QToolButton;

namespace geryon::ui {

/// A form's short words, on a chip ("Listing + C"), and its long ones, in a menu.
[[nodiscard]] QString form_word(ai::FunctionForm form);
[[nodiscard]] QString form_words(ai::FunctionForm form);

/// A chip: its mark, what it is; a function's form with an arrow that opens what can be changed,
/// the target while it follows the cursor; and × to let it go.
class ContextChip final : public QFrame {
  Q_OBJECT

 public:
  ContextChip(const char* glyph, const QString& removes, QWidget* parent);
  void set_text(const QString& text);
  [[nodiscard]] QString text() const;
  /// A function's form, and the menu its arrow opens.
  void set_form(ai::FunctionForm form);
  [[nodiscard]] QString form() const;
  void set_following(bool on);

 Q_SIGNALS:
  void removed();
  /// Its form's arrow: where the menu goes.
  void menu_wanted(QPoint global);

 private:
  QHBoxLayout* row_ = nullptr;
  QLabel* words_ = nullptr;
  QFrame* rule_ = nullptr;
  QToolButton* form_ = nullptr;
  QLabel* target_ = nullptr;
};

/// One of the program's things that can be picked for a message.
struct ContextRow {
  ContextItem item;  ///< its name is the row's: with its namespace, as two can have one name
  Kind kind;
  QString trail = {};  ///< at the right: its address, or a type's folder
  QString tip = {};
};

/// Several of them picked at once: a filter, the rows with a box each, for functions how they're
/// sent, Add. A click or Space ticks the row (Ctrl+Space where Space is typed: a string's words
/// have them), Enter adds those ticked (the row, with none).
class ContextPicker final : public Popover {
  Q_OBJECT

 public:
  /// `form`: how functions are sent; none for what goes one way.
  ContextPicker(const QString& filter, std::vector<ContextRow> rows, std::optional<ai::FunctionForm> form, QWidget* anchor);
  [[nodiscard]] int ticked() const { return static_cast<int>(ticked_.size()); }

 Q_SIGNALS:
  void picked(const std::vector<geryon::ui::ContextItem>& items);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void refill();
  void toggle(int row);
  void add();
  void update_words();

  std::vector<ContextRow> rows_;
  std::vector<int> ticked_;  ///< of the rows, in the order ticked
  bool spaces_ = false;      ///< what's filtered has them
  QLineEdit* filter_ = nullptr;
  QLabel* count_ = nullptr;
  QListWidget* list_ = nullptr;
  QPushButton* add_ = nullptr;
  std::optional<ai::FunctionForm> form_;
};

}  // namespace geryon::ui
