#pragma once

// A type editor's C view: the type as C, editable, its members' offsets and sizes
// in the gutter, read back as it's typed (a problem shown at its line), taken into the staged
// edits when it loses the focus, on Ctrl+Enter, or by Apply.

#include <QWidget>
#include <optional>

#include "geryon/changeset/type_c.hh"

class QLabel;
class QTimer;

namespace geryon::ui {

class CEdit;

class CView : public QWidget {
  Q_OBJECT

 public:
  explicit CView(QWidget* parent = nullptr);

  /// Shows the type's C, unless what's typed hasn't been taken yet.
  void show_c(const changeset::EditableC& c, bool hex);
  /// What's typed differs from what was shown and hasn't been taken.
  [[nodiscard]] bool dirty() const { return dirty_; }
  [[nodiscard]] QString text() const;
  /// Taken (or dropped): what's shown next replaces it.
  void settle() { dirty_ = false; }
  /// The gutter of members' offsets and sizes, shown or not (an enum has none).
  void set_gutter(bool on);
  /// A problem reading it, or none.
  void show_problem(const std::optional<changeset::CProblem>& problem);

 Q_SIGNALS:
  /// Typed, after a pause: to be read for problems.
  void typed();
  /// To be taken into the staged edits.
  void take_wanted();

 private:
  CEdit* edit_ = nullptr;
  QLabel* problem_ = nullptr;
  QTimer* pause_ = nullptr;
  bool dirty_ = false, showing_ = false;
};

}  // namespace geryon::ui
