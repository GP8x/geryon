#pragma once

#include <QFrame>

#include <cstdint>

class QLabel;
class QPushButton;
class QToolButton;

namespace geryon::ui {

/// The review bar: at the foot of a code view, over the code, while the function in front has
/// proposals waiting. "2 of 9 proposals in this function", ‹ ›, Reject, Accept, "Accept all 9",
/// Open review. In a narrow view "2/9" and icons; in a narrower one the count and the arrows; where
/// even those don't fit, nothing. The view it's on places it; it says what was clicked.
class ReviewBar final : public QFrame {
  Q_OBJECT

 public:
  /// Over `view`, at its foot; hidden until set with a total.
  explicit ReviewBar(QWidget* view);
  /// `current`: the proposal in front (from 0), or -1 for none; `total`: how many wait. None
  /// hides it.
  void set(int current, int total);
  /// A control of the view's beside the bar's own words (the code as proposed), shown with it: its
  /// text, or in a narrow view its icon.
  void add_tool(QToolButton* tool);
  [[nodiscard]] int current() const { return current_; }
  [[nodiscard]] int total() const { return total_; }
  [[nodiscard]] QString text() const;

 Q_SIGNALS:
  void step(int by);  ///< -1 the one before, 1 the next
  void accept_current();
  void reject_current();
  void accept_all();
  void open_review();

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  /// How much it says: words, icons, or how many wait and the arrows between them.
  enum class Form : std::uint8_t { Words, Icons, Count };
  /// At the view's foot, in the first form that fits; hidden where none does.
  void place();
  void lay_out(Form form);

  QLabel* said_ = nullptr;
  QToolButton* back_ = nullptr;
  QToolButton* next_ = nullptr;
  QToolButton* tool_ = nullptr;
  QPushButton* reject_ = nullptr;
  QPushButton* accept_ = nullptr;
  QPushButton* all_ = nullptr;
  QPushButton* open_ = nullptr;
  int current_ = -1;
  int total_ = 0;
};

}  // namespace geryon::ui
