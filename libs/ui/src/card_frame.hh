// A floating card as a window's frame: see-through round a rounded face that casts a shadow,
// moved by dragging its header and resized at its border. The larger dialogs (FormDialog) and
// the Settings window are framed so; the questions' cards (messages.cc) are the same card, fixed.
#pragma once

#include <QColor>
#include <QImage>
#include <QMargins>
#include <QPoint>
#include <QRect>
#include <QWidget>

#include <string_view>

class QBoxLayout;
class QLabel;
class QPainter;
class QToolButton;

namespace geryon::ui {

/// Room round the card for its shadow, as the message cards have.
inline constexpr QMargins kCardShadowRoom{24, 16, 24, 32};

/// Says that `window` is a card with `room` round it for its shadow (none: the card fills its
/// window), so that what's laid over the window covers the card alone.
void set_card_room(QWidget* window, const QMargins& room);
/// The card in such a window, in the window's coordinates; all of any other window.
[[nodiscard]] QRect card_face(const QWidget* window);

/// Where something for `where` can be seen: `where` itself, or the main window in front while
/// it's in a window that isn't shown (a closed panel's is a hidden one of its own).
[[nodiscard]] QWidget* seen_from(QWidget* where);
/// Where a question for `where` is asked: seen_from(where), or the dialog in front of that window
/// if one is (Settings, a form), which is where the keyboard and the eyes are.
[[nodiscard]] QWidget* asked_over(QWidget* where);

/// The × in a card's, a form's or a notice's corner.
[[nodiscard]] QToolButton* card_close(QWidget* parent, const QString& tip);

/// Keeps a card's footer on the card's two lines: `foot`'s margins are Space::XL at both sides,
/// and a quiet button first in it, which has no edge to see, is pulled out by its padding so that
/// its icon or its words stand there.
void line_up_footer(QBoxLayout* foot, const QWidget* first);
/// Sets `mark` (a small picture before `words`) on the middle of the words' first line.
void seat_mark(QLabel* mark, const QLabel* words);

/// Moves or resizes a window by hand, where the window system won't do it for us (it does on
/// Wayland and most X11 window managers: QWindow::startSystemMove and startSystemResize).
class WindowDrag {
 public:
  /// From the press at `global`: no edges moves the window, edges resize it there.
  void press(QWidget* window, QPoint global, Qt::Edges edges);
  void move(QPoint global) const;
  void release() { active_ = false; }
  [[nodiscard]] bool active() const { return active_; }

 private:
  QWidget* window_ = nullptr;
  QPoint from_;
  QRect start_;
  Qt::Edges edges_;
  bool active_ = false;
};

/// Asks the window system to resize `w`'s window at `edges`, else starts resizing it by hand.
void start_window_resize(QWidget* w, WindowDrag& drag, QPoint global, Qt::Edges edges);

/// A card's header: dragging it, or the words in it, moves the window.
class CardHeader : public QWidget {
 public:
  explicit CardHeader(QWidget* parent);
  /// A double click maximizes the window, or gives it its size again.
  void set_maximizes(bool on) { maximizes_ = on; }

 protected:
  void mousePressEvent(QMouseEvent* event) override;
  void mouseDoubleClickEvent(QMouseEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mouseReleaseEvent(QMouseEvent* event) override;

 private:
  WindowDrag drag_;
  bool maximizes_ = false;
};

/// A ring astride the card's border that resizes the window.
class CardEdge : public QWidget {
 public:
  explicit CardEdge(QWidget* parent);
  /// Round `card` (in the window), kWindowEdge out and in.
  void fit(const QRect& card);

 protected:
  void mouseMoveEvent(QMouseEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void mouseReleaseEvent(QMouseEvent* event) override;

 private:
  [[nodiscard]] Qt::Edges edges_at(QPoint at) const;

  QRect card_;
  WindowDrag drag_;
};

/// Paints the card's shadow and its rounded face (`fill`, a theme token) with its border, in `w`
/// at `card`. `shadow` and `shadow_color` keep the shadow drawn once for a size and color.
void paint_card(QPainter& p, const QWidget& w, const QRect& card, std::string_view fill, QImage& shadow, QColor& shadow_color);

}  // namespace geryon::ui
