#include "card_frame.hh"

#include <QApplication>
#include <QBoxLayout>
#include <QDialog>
#include <QLabel>
#include <QMainWindow>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QRegion>
#include <QStyle>
#include <QStyleOptionButton>
#include <QToolButton>
#include <QWindow>

#include <algorithm>

#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/window_chrome.hh"
#include "geryon/ui_core/design.hh"
#include "theme/shadow.hh"

namespace geryon::ui {

namespace {

constexpr int kBlur = 20;
constexpr int kDrop = 8;
/// How far along an edge from a corner still takes the corner.
constexpr int kCorner = 12;

QColor token(std::string_view name, const QWidget& w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w.palette().color(fallback);
}

constexpr const char* kRoomProperty = "cardRoom";

/// The ×, brighter while the pointer is on it.
class CloseButton final : public QToolButton {
 public:
  explicit CloseButton(QWidget* parent) : QToolButton(parent) { light(false); }

 protected:
  void enterEvent(QEnterEvent* event) override {
    light(true);
    QToolButton::enterEvent(event);
  }
  void leaveEvent(QEvent* event) override {
    light(false);
    QToolButton::leaveEvent(event);
  }

 private:
  void light(bool on) { setIcon(ui::icon("x", on ? "ui.bright_text" : "ui.placeholder_text")); }
};

}  // namespace

// --- What every card has ----------------------------------------------------------------------

void set_card_room(QWidget* window, const QMargins& room) { window->setProperty(kRoomProperty, QVariant::fromValue(room)); }

QRect card_face(const QWidget* window) { return window->rect().marginsRemoved(window->property(kRoomProperty).value<QMargins>()); }

QWidget* seen_from(QWidget* where) {
  if (where != nullptr && where->window()->isVisible()) return where;
  for (QWidget* w = QApplication::activeWindow(); w != nullptr; w = w->parentWidget()) {
    if (qobject_cast<QMainWindow*>(w) != nullptr && w->isVisible()) return w;
  }
  const QWidgetList windows = QApplication::topLevelWidgets();
  for (QWidget* top : windows) {
    if (top->isVisible() && qobject_cast<QMainWindow*>(top) != nullptr) return top;
  }
  return where;
}

QWidget* asked_over(QWidget* where) {
  QWidget* on = seen_from(where);
  QWidget* front = QApplication::activeWindow();
  if (on == nullptr) return front;
  if (qobject_cast<QDialog*>(front) == nullptr || !front->isVisible()) return on;
  for (const QWidget* w = front->parentWidget(); w != nullptr; w = w->parentWidget()) {
    if (w == on->window()) return front;
  }
  return on;
}

QToolButton* card_close(QWidget* parent, const QString& tip) {
  auto* close = new CloseButton(parent);
  close->setObjectName(QStringLiteral("CardClose"));
  close->setAutoRaise(true);
  close->setFocusPolicy(Qt::NoFocus);
  close->setToolTip(tip);
  return close;
}

void line_up_footer(QBoxLayout* foot, const QWidget* first) {
  const int side = space(Space::XL);
  int out = 0;
  if (const auto* button = qobject_cast<const QPushButton*>(first); button != nullptr && button->property("quiet").toBool()) {
    button->ensurePolished();  // a card is lined up before it's shown: its padding is the style sheet's
    QStyleOptionButton opt;
    opt.initFrom(button);
    out = button->style()->subElementRect(QStyle::SE_PushButtonContents, &opt, button).left();
  }
  const QMargins margins(side - std::clamp(out, 0, side), space(Space::M), side, space(Space::M));
  if (foot->contentsMargins() != margins) foot->setContentsMargins(margins);
}

void seat_mark(QLabel* mark, const QLabel* words) {
  mark->setFixedHeight(words->fontMetrics().height());
  mark->setAlignment(Qt::AlignCenter);
}

// --- WindowDrag ------------------------------------------------------------------------------

void WindowDrag::press(QWidget* window, QPoint global, Qt::Edges edges) {
  window_ = window;
  from_ = global;
  start_ = window->geometry();
  edges_ = edges;
  active_ = true;
}

void WindowDrag::move(QPoint global) const {
  if (!active_ || window_ == nullptr) return;
  const QPoint d = global - from_;
  if (edges_ == Qt::Edges()) {
    window_->move(start_.topLeft() + d);
    return;
  }
  const QSize least = window_->minimumSize().expandedTo(window_->minimumSizeHint());
  QRect r = start_;
  if (edges_.testFlag(Qt::LeftEdge)) r.setLeft(std::min(r.left() + d.x(), r.right() + 1 - least.width()));
  if (edges_.testFlag(Qt::RightEdge)) r.setRight(std::max(r.right() + d.x(), r.left() - 1 + least.width()));
  if (edges_.testFlag(Qt::TopEdge)) r.setTop(std::min(r.top() + d.y(), r.bottom() + 1 - least.height()));
  if (edges_.testFlag(Qt::BottomEdge)) r.setBottom(std::max(r.bottom() + d.y(), r.top() - 1 + least.height()));
  window_->setGeometry(r);
}

void start_window_resize(QWidget* w, WindowDrag& drag, QPoint global, Qt::Edges edges) {
  if (QWindow* handle = w->window()->windowHandle(); handle != nullptr && handle->startSystemResize(edges)) return;
  drag.press(w->window(), global, edges);
}

// --- CardHeader ------------------------------------------------------------------------------

CardHeader::CardHeader(QWidget* parent) : QWidget(parent) {}

void CardHeader::mousePressEvent(QMouseEvent* event) {
  if (event->button() != Qt::LeftButton) return QWidget::mousePressEvent(event);
  event->accept();
  if (QWindow* handle = window()->windowHandle(); handle != nullptr && handle->startSystemMove()) return;
  drag_.press(window(), event->globalPosition().toPoint(), {});
}

void CardHeader::mouseDoubleClickEvent(QMouseEvent* event) {
  if (!maximizes_ || event->button() != Qt::LeftButton) return QWidget::mouseDoubleClickEvent(event);
  event->accept();
  QWidget* w = window();
  if (w->isMaximized()) {
    w->showNormal();
  } else {
    w->showMaximized();
  }
}

void CardHeader::mouseMoveEvent(QMouseEvent* event) { drag_.move(event->globalPosition().toPoint()); }

void CardHeader::mouseReleaseEvent(QMouseEvent* event) {
  drag_.release();
  QWidget::mouseReleaseEvent(event);
}

// --- CardEdge --------------------------------------------------------------------------------

CardEdge::CardEdge(QWidget* parent) : QWidget(parent) { setMouseTracking(true); }

void CardEdge::fit(const QRect& card) {
  card_ = card;
  setGeometry(parentWidget()->rect());
  const QRect outer = card.adjusted(-kWindowEdge, -kWindowEdge, kWindowEdge, kWindowEdge);
  const QRect inner = card.adjusted(kWindowEdge, kWindowEdge, -kWindowEdge, -kWindowEdge);
  setMask(QRegion(outer).subtracted(QRegion(inner)));
  raise();
}

void CardEdge::mouseMoveEvent(QMouseEvent* event) {
  if (drag_.active()) return drag_.move(event->globalPosition().toPoint());
  const Qt::Edges edges = edges_at(event->position().toPoint());
  const bool sideways = edges.testFlag(Qt::LeftEdge) || edges.testFlag(Qt::RightEdge);
  const bool upright = edges.testFlag(Qt::TopEdge) || edges.testFlag(Qt::BottomEdge);
  if (sideways && upright) {
    const bool falling = edges == (Qt::LeftEdge | Qt::TopEdge) || edges == (Qt::RightEdge | Qt::BottomEdge);
    setCursor(falling ? Qt::SizeFDiagCursor : Qt::SizeBDiagCursor);
  } else {
    setCursor(sideways ? Qt::SizeHorCursor : Qt::SizeVerCursor);
  }
}

void CardEdge::mousePressEvent(QMouseEvent* event) {
  const Qt::Edges edges = edges_at(event->position().toPoint());
  if (event->button() != Qt::LeftButton || edges == Qt::Edges()) return QWidget::mousePressEvent(event);
  start_window_resize(this, drag_, event->globalPosition().toPoint(), edges);
}

void CardEdge::mouseReleaseEvent(QMouseEvent* event) {
  drag_.release();
  QWidget::mouseReleaseEvent(event);
}

Qt::Edges CardEdge::edges_at(QPoint at) const {
  Qt::Edges edges;
  if (at.x() < card_.left() + kCorner) edges |= Qt::LeftEdge;
  if (at.x() > card_.right() - kCorner) edges |= Qt::RightEdge;
  if (at.y() < card_.top() + kCorner) edges |= Qt::TopEdge;
  if (at.y() > card_.bottom() - kCorner) edges |= Qt::BottomEdge;
  return edges;
}

// --- The face ---------------------------------------------------------------------------------

void paint_card(QPainter& p, const QWidget& w, const QRect& card, std::string_view fill, QImage& shadow, QColor& shadow_color) {
  const double r = current_radii().dialog;
  const QColor shade = token("ui.drop_shadow", w, QPalette::Shadow);
  const qreal dpr = w.devicePixelRatioF();
  if (shadow.isNull() || shadow.deviceIndependentSize().toSize() != w.size() || shadow.devicePixelRatio() != dpr || shade != shadow_color) {
    shadow = drop_shadow(w.size(), card, r, kBlur, kDrop, shade, dpr);
    shadow_color = shade;
  }
  p.drawImage(QPoint(0, 0), shadow);
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(token("ui.control_border", w, QPalette::Mid));
  p.setBrush(token(fill, w, QPalette::Window));
  p.drawRoundedRect(QRectF(card).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
}

}  // namespace geryon::ui
