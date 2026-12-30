#include "geryon/ui/floating_card.hh"

#include <QAbstractSpinBox>
#include <QApplication>
#include <QCursor>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QScreen>
#include <QTextEdit>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>

#include "geryon/ui/edit_box.hh"
#include "geryon/ui/in_place_edit.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/design.hh"
#include "theme/shadow.hh"

namespace geryon::ui {

namespace {

/// How long it waits for the pointer to come onto it, or back.
constexpr int kHoldMs = 300;
/// From the pointer to the card.
constexpr QPoint kFromPointer{12, 16};
constexpr int kOverPointer = kMenuShadowRoom.bottom() + 2;  // its shadow is part of its window: clear of the pointer too

bool is_modifier(int key) {
  return key == Qt::Key_Shift || key == Qt::Key_Alt || key == Qt::Key_AltGr || key == Qt::Key_Meta || key == Qt::Key_CapsLock || key == Qt::Key_NumLock;
}

bool is_field(const QWidget* w) {
  return qobject_cast<const QLineEdit*>(w) != nullptr || qobject_cast<const QTextEdit*>(w) != nullptr || qobject_cast<const QPlainTextEdit*>(w) != nullptr ||
         qobject_cast<const QAbstractSpinBox*>(w) != nullptr;
}

}  // namespace

FloatingCard::FloatingCard(QWidget* owner) : QFrame(owner, Qt::ToolTip | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint) {
  setObjectName(QStringLiteral("FloatingCard"));
  setFrameShape(QFrame::NoFrame);
  float_on_shadow(this);
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(kMenuShadowRoom + metrics::hairline);
  layout->setSpacing(0);
  // Its window is as large as it's shown, whatever that held before.
  layout->setSizeConstraint(QLayout::SetNoConstraint);
  hide_timer_ = new QTimer(this);
  hide_timer_->setSingleShot(true);
  hide_timer_->setInterval(kHoldMs);
  connect(hide_timer_, &QTimer::timeout, this, [this] {
    if (!pinned_ && !holding()) hide();
  });
  hide();
}

bool FloatingCard::own(const QWidget* w) const {
  for (; w != nullptr; w = w->parentWidget()) {
    if (w == this) return true;
  }
  return false;
}

QRect FloatingCard::card_rect() const { return geometry().marginsRemoved(kMenuShadowRoom); }

bool FloatingCard::holding() const { return isVisible() && (over_ || card_rect().contains(QCursor::pos())); }

void FloatingCard::hide_soon() {
  if (!pinned_ && isVisible() && !holding() && !hide_timer_->isActive()) hide_timer_->start();
}

void FloatingCard::hold() { hide_timer_->stop(); }

void FloatingCard::pin() {
  if (!isVisible() || pinned_) return;
  pinned_ = true;
  hide_timer_->stop();
  update();
}

void FloatingCard::dismiss() {
  pinned_ = false;
  hide();
}

bool FloatingCard::may_open(const QWidget* view) {
  if (QApplication::activePopupWidget() != nullptr) return false;
  const QWidget* modal = QApplication::activeModalWidget();
  if (modal != nullptr && modal != view->window()) return false;
  for (const QWidget* w = QApplication::focusWidget(); w != nullptr && w != view; w = w->parentWidget()) {
    if ((qobject_cast<const InPlaceEdit*>(w) != nullptr || qobject_cast<const EditBox*>(w) != nullptr) && view->isAncestorOf(w)) return false;
  }
  return true;
}

bool FloatingCard::owner_has_keys() const {
  const QWidget* focus = QApplication::focusWidget();
  return focus != nullptr && !is_field(focus) && (focus == parentWidget() || parentWidget()->isAncestorOf(focus));
}

void FloatingCard::show_by(QPoint global, QSize size) {
  QRect card(global + kFromPointer, size);
  const QScreen* screen = QGuiApplication::screenAt(global);
  const QRect window = parentWidget()->window()->geometry();
  const auto keep_in = [&](const QRect& room) {
    if (card.right() > room.right()) card.moveRight(room.right());
    if (card.bottom() > room.bottom()) card.moveBottom(global.y() - kOverPointer);
    if (card.left() < room.left()) card.moveLeft(room.left());
    if (card.top() < room.top()) card.moveTop(room.top());
  };
  if (card.width() <= window.width() && card.height() <= window.height()) keep_in(window);
  if (screen != nullptr) keep_in(screen->availableGeometry());
  // Moved in from an edge it can come under the pointer: over that then, or beside it.
  if (card.marginsAdded(kMenuShadowRoom).contains(global)) {
    const int top = screen != nullptr ? screen->availableGeometry().top() : 0;
    if (global.y() - kOverPointer - card.height() >= top) {
      card.moveBottom(global.y() - kOverPointer);
    } else {
      card.moveRight(global.x() - kMenuShadowRoom.right() - 2);
    }
  }
  show_at(card);
}

void FloatingCard::show_under(const QWidget* anchor, QSize size) {
  const QPoint foot = anchor->mapToGlobal(QPoint(anchor->width(), anchor->height()));
  const int gap = std::max(space(Space::XS), kMenuShadowRoom.top());
  QRect card(QPoint(foot.x() - size.width(), foot.y() + gap), size);
  if (const QScreen* screen = anchor->screen()) {
    const QRect room = screen->availableGeometry();
    if (card.right() > room.right()) card.moveRight(room.right());
    if (card.left() < room.left()) card.moveLeft(room.left());
    if (card.bottom() > room.bottom()) card.moveBottom(foot.y() - anchor->height() - kMenuShadowRoom.bottom());
  }
  show_at(card);
}

void FloatingCard::refit(QSize size) {
  if (isVisible()) resize(QRect(QPoint(), size).marginsAdded(kMenuShadowRoom).size());
}

void FloatingCard::show_at(QRect card) {
  const QRect window = card.marginsAdded(kMenuShadowRoom);
  if (isVisible() && window != geometry()) hide();  // a window that shows can't be moved everywhere
  hide_timer_->stop();
  pinned_ = by_ctrl_ = over_ = false;
  setGeometry(window);
  watch(true);
  show();
  raise();
  update();
}

void FloatingCard::enterEvent(QEnterEvent* event) {
  over_ = card_rect().contains(event->globalPosition().toPoint());
  if (over_) hide_timer_->stop();
  QFrame::enterEvent(event);
}

void FloatingCard::leaveEvent(QEvent* event) {
  over_ = false;
  if (!pinned_) hide_timer_->start();
  QFrame::leaveEvent(event);
}

void FloatingCard::hideEvent(QHideEvent* event) {
  watch(false);
  hide_timer_->stop();
  pinned_ = by_ctrl_ = over_ = false;
  QFrame::hideEvent(event);
}

void FloatingCard::mousePressEvent(QMouseEvent* event) {
  const QPointF at = event->globalPosition();
  if (card_rect().contains(at.toPoint())) return QFrame::mousePressEvent(event);
  // On its shadow: a click on what's under that.
  dismiss();
  QWidget* top = parentWidget()->window();
  QWidget* under = top->childAt(top->mapFromGlobal(at.toPoint()));
  if (under == nullptr) return;
  for (const QEvent::Type type : {QEvent::MouseButtonPress, QEvent::MouseButtonRelease}) {
    const bool press = type == QEvent::MouseButtonPress;
    QMouseEvent click(type, under->mapFromGlobal(at), at, event->button(), press ? event->buttons() : Qt::MouseButtons(), event->modifiers());
    QApplication::sendEvent(under, &click);
  }
}

void FloatingCard::paintEvent(QPaintEvent*) { paint_float_card(this, rect().marginsRemoved(kMenuShadowRoom), pinned_ ? "ui.accent" : "ui.control_border"); }

void FloatingCard::watch(bool on) {
  if (on == watching_) return;
  watching_ = on;
  on ? qApp->installEventFilter(this) : qApp->removeEventFilter(this);
}

bool FloatingCard::take_key(const QKeyEvent&, bool) { return false; }

bool FloatingCard::eventFilter(QObject* watched, QEvent* event) {
  if (!isVisible()) return QFrame::eventFilter(watched, event);
  const auto* w = qobject_cast<const QWidget*>(watched);
  bool go = false;
  switch (event->type()) {
    // A key of its own is taken before the window's shortcuts, which act on the cursor.
    case QEvent::ShortcutOverride:
    case QEvent::KeyPress: {
      if (QApplication::activePopupWidget() != nullptr) break;  // a menu opened from it has the keys
      const auto& key = *static_cast<QKeyEvent*>(event);
      const bool press = event->type() == QEvent::KeyPress;
      if (is_modifier(key.key())) break;
      if (key.key() == Qt::Key_Control) {
        if (press && !pinned_) {
          pin();
          by_ctrl_ = true;
        }
        break;
      }
      const bool escape = key.key() == Qt::Key_Escape;
      if (escape && press) dismiss();
      if (escape || take_key(key, press)) {
        event->accept();
        return true;
      }
      if (by_ctrl_) pinned_ = false;  // Ctrl was the start of a shortcut
      go = true;
      break;
    }
    case QEvent::KeyRelease:
      if (static_cast<QKeyEvent*>(event)->key() == Qt::Key_Control) by_ctrl_ = false;
      break;
    case QEvent::MouseButtonPress:
    case QEvent::MouseButtonDblClick:
      // A menu opened from it closes first; its owner answers a press on itself.
      if (w != nullptr && !own(w) && w != parentWidget() && QApplication::activePopupWidget() == nullptr) dismiss();
      break;
    case QEvent::Wheel:
      go = w != nullptr && !own(w);
      break;
    case QEvent::MouseMove:
      // On something else: its owner's own leave doesn't always come.
      if (w != nullptr && !own(w) && w != parentWidget() && !parentWidget()->isAncestorOf(w)) hide_soon();
      break;
    case QEvent::Show:
      go = w != nullptr && w->isWindow() && !own(w) && (w->windowType() != Qt::ToolTip || qobject_cast<const FloatingCard*>(w) != nullptr);
      break;
    case QEvent::FocusIn:
      go = is_field(w) && !own(w);
      break;
    case QEvent::ApplicationDeactivate:
      go = true;
      break;
    default:
      break;
  }
  if (go && !pinned_) dismiss();
  return QFrame::eventFilter(watched, event);
}

}  // namespace geryon::ui
