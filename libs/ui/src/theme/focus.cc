#include "theme/focus.hh"

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAbstractScrollArea>
#include <QAbstractSlider>
#include <QAbstractSpinBox>
#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QFocusEvent>
#include <QLineEdit>
#include <QPainter>
#include <QScrollBar>
#include <QTabBar>
#include <QTimer>

#include <algorithm>

#include "card_frame.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

QColor themed(std::string_view token, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return w->palette().color(fallback);
}

constexpr int kRingWidth = 2;
constexpr int kRingGap = 2;
constexpr int kRingOut = kRingWidth + kRingGap;  // how far the ring reaches past its control

class RingWidget final : public QWidget {
 public:
  explicit RingWidget(QWidget* window) : QWidget(window) {
    setObjectName(QStringLiteral("FocusRing"));
    setAttribute(Qt::WA_TransparentForMouseEvents);
    setAttribute(Qt::WA_NoSystemBackground);
    setFocusPolicy(Qt::NoFocus);
  }

  /// The ring's outer edge and the part of the window it may draw on, in the window's
  /// coordinates, and the radius of the ring's middle line.
  void set(const QRect& ring, const QRect& clip, double radius) {
    clip_ = clip.translated(-ring.topLeft());
    radius_ = radius;
    setGeometry(ring);
    update();
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    p.setClipRect(clip_);
    p.setPen(QPen(themed("ui.accent", this, QPalette::Highlight), kRingWidth));
    p.setBrush(Qt::NoBrush);
    const double half = kRingWidth / 2.0;
    p.drawRoundedRect(QRectF(rect()).adjusted(half, half, -half, -half), radius_, radius_);
  }

 private:
  QRect clip_;
  double radius_ = 0;
};

class ScrimWidget final : public QWidget {
 public:
  explicit ScrimWidget(QWidget* window) : QWidget(window) {
    setObjectName(QStringLiteral("DialogScrim"));
    setAttribute(Qt::WA_TransparentForMouseEvents);
    setAttribute(Qt::WA_NoSystemBackground);
    setFocusPolicy(Qt::NoFocus);
    setGeometry(window->rect());
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    QColor dim = themed("ui.scrim", this, QPalette::Shadow);
    if (ThemeManager::instance() == nullptr) dim.setAlphaF(0.5);
    const QRect card = card_face(parentWidget());
    if (card == rect()) return p.fillRect(rect(), dim);
    // A card's window is larger than the card, by the room for its shadow, where what's behind
    // it shows, dimmed already.
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(dim);
    p.drawRoundedRect(card, current_radii().dialog, current_radii().dialog);
  }
};

/// The control a focused widget belongs to: an editable combo box's or a spin box's field
/// is drawn as part of it.
QWidget* ring_target(QWidget* w) {
  if (w == nullptr) return nullptr;
  if (QWidget* up = w->parentWidget();
      up != nullptr && qobject_cast<QLineEdit*>(w) != nullptr &&
      (qobject_cast<QComboBox*>(up) != nullptr || qobject_cast<QAbstractSpinBox*>(up) != nullptr)) {
    return up;
  }
  return w;
}

FocusRing* g_ring = nullptr;
DialogScrim* g_scrim = nullptr;

}  // namespace

// --- FocusRing ------------------------------------------------------------------------------

FocusRing::FocusRing(QObject* parent) : QObject(parent) { qApp->installEventFilter(this); }

FocusRing* FocusRing::install() {
  if (g_ring == nullptr) {
    g_ring = new FocusRing(qApp);
    QObject::connect(g_ring, &QObject::destroyed, [] { g_ring = nullptr; });
  }
  return g_ring;
}

FocusRing* FocusRing::instance() { return g_ring; }

QWidget* FocusRing::target() const { return ring_ != nullptr && ring_->isVisible() ? target_.data() : nullptr; }

QWidget* FocusRing::ring() const { return ring_ != nullptr && ring_->isVisible() ? ring_.data() : nullptr; }

bool FocusRing::wants_ring(const QWidget* w) {
  if (w == nullptr) return false;
  if (const QVariant v = w->property("focusRing"); v.isValid()) return v.toBool();
  if (qobject_cast<const QAbstractItemView*>(w) != nullptr || qobject_cast<const QScrollBar*>(w) != nullptr) return false;
  return qobject_cast<const QAbstractButton*>(w) != nullptr || qobject_cast<const QLineEdit*>(w) != nullptr ||
         qobject_cast<const QComboBox*>(w) != nullptr || qobject_cast<const QAbstractSpinBox*>(w) != nullptr ||
         qobject_cast<const QTabBar*>(w) != nullptr || qobject_cast<const QAbstractSlider*>(w) != nullptr;
}

bool FocusRing::eventFilter(QObject* watched, QEvent* event) {
  switch (event->type()) {
    case QEvent::KeyPress:
    case QEvent::ShortcutOverride:  // a key that is a command's: it may never come as a KeyPress
      keyboard_ = true;
      // A key may move what the ring is round within its control (a tab bar's current tab).
      if (target_ != nullptr) QTimer::singleShot(0, this, [this] { place(); });
      break;
    case QEvent::MouseButtonPress:
    case QEvent::MouseButtonDblClick:
    case QEvent::TouchBegin:
    case QEvent::TabletPress:
      keyboard_ = false;
      drop();
      break;
    case QEvent::FocusIn:
      // Not by the reason it gives: Qt says Tab as well when it passes the focus on by itself, as
      // the one that had it is hidden.
      if (auto* w = qobject_cast<QWidget*>(watched); w != nullptr && w == QApplication::focusWidget()) focus_moved(w);
      break;
    case QEvent::FocusOut:
      if (static_cast<QFocusEvent*>(event)->reason() == Qt::ActiveWindowFocusReason && watched == target_) {
        if (ring_ != nullptr) ring_->hide();
      }
      break;
    case QEvent::Move:
    case QEvent::Resize:
    case QEvent::Show:
    case QEvent::Hide:
      if (target_ != nullptr && std::ranges::find(watched_, watched) != watched_.end()) place();
      break;
    default:
      break;
  }
  return false;
}

void FocusRing::focus_moved(QWidget* now) {
  QWidget* t = ring_target(now);
  if (keyboard_ && wants_ring(t)) {
    follow(t);
  } else {
    drop();
  }
}

void FocusRing::follow(QWidget* w) {
  if (target_ != w) {
    drop();
    target_ = w;
    for (QWidget* p = w; p != nullptr; p = p->parentWidget()) {
      watched_.emplace_back(p);
      if (p->isWindow()) break;
    }
    gone_ = connect(w, &QObject::destroyed, this, [this] { drop(); });
  }
  place();
}

void FocusRing::place() {
  QWidget* t = target_;
  if (t == nullptr || !t->isVisible() || t->window() == nullptr) {
    if (ring_ != nullptr) ring_->hide();
    return;
  }
  QWidget* window = t->window();
  if (ring_ == nullptr || ring_->parentWidget() != window) {
    delete ring_.data();
    ring_ = new RingWidget(window);
  }
  QRect area = t->rect();
  if (const auto* tabs = qobject_cast<const QTabBar*>(t); tabs != nullptr && tabs->currentIndex() >= 0) {
    area = tabs->tabRect(tabs->currentIndex());
  }
  const QRect control(t->mapTo(window, area.topLeft()), area.size());
  const QRect ring = control.adjusted(-kRingOut, -kRingOut, kRingOut, kRingOut);
  // Only where the control can be seen: inside the scroll areas it sits in. On a side where all of
  // it shows, the ring is whole, over the area's edge if the control stands at it.
  QRect clip = window->rect();
  for (QWidget* p = t->parentWidget(); p != nullptr && p != window; p = p->parentWidget()) {
    if (const auto* scroll = qobject_cast<const QAbstractScrollArea*>(p->parentWidget()); scroll != nullptr && scroll->viewport() == p) {
      const QRect seen(p->mapTo(window, QPoint(0, 0)), p->size());
      const auto out = [](bool whole) { return whole ? kRingOut : 0; };
      clip &= seen.adjusted(-out(control.left() >= seen.left()), -out(control.top() >= seen.top()), out(control.right() <= seen.right()),
                            out(control.bottom() <= seen.bottom()));
    }
  }
  const double inner = qobject_cast<const Switch*>(t) != nullptr ? area.height() / 2.0 : current_radii().control;
  static_cast<RingWidget*>(ring_.data())->set(ring, clip, inner + kRingGap + kRingWidth / 2.0);
  ring_->raise();
  ring_->show();
}

void FocusRing::drop() {
  disconnect(gone_);
  target_ = nullptr;
  watched_.clear();
  if (ring_ != nullptr) ring_->hide();
}

// --- DialogScrim ----------------------------------------------------------------------------

DialogScrim::DialogScrim(QObject* parent) : QObject(parent) { qApp->installEventFilter(this); }

DialogScrim* DialogScrim::install() {
  if (g_scrim == nullptr) {
    g_scrim = new DialogScrim(qApp);
    QObject::connect(g_scrim, &QObject::destroyed, [] { g_scrim = nullptr; });
  }
  return g_scrim;
}

DialogScrim* DialogScrim::instance() { return g_scrim; }

QWidget* DialogScrim::over(const QWidget* window) const {
  const auto it = std::ranges::find_if(scrims_, [window](const QPointer<QWidget>& s) { return s != nullptr && s->parentWidget() == window && s->isVisible(); });
  return it != scrims_.end() ? it->data() : nullptr;
}

bool DialogScrim::eventFilter(QObject* watched, QEvent* event) {
  switch (event->type()) {
    case QEvent::Show:
      if (auto* d = qobject_cast<QDialog*>(watched); d != nullptr && d->isWindow() && d->isModal()) open(d);
      break;
    case QEvent::Hide:
      if (auto* d = qobject_cast<QDialog*>(watched); d != nullptr && behind_.contains(d)) close(d);
      break;
    case QEvent::Resize:
      for (const QPointer<QWidget>& scrim : scrims_) {
        if (scrim != nullptr && scrim->parentWidget() == watched) scrim->setGeometry(scrim->parentWidget()->rect());
      }
      break;
    default:
      break;
  }
  return false;
}

void DialogScrim::open(QDialog* dialog) {
  if (behind_.contains(dialog) || dialog->parentWidget() == nullptr) return;
  std::vector<QPointer<QWidget>> windows;
  for (QWidget* w = seen_from(dialog->parentWidget()); w != nullptr; w = w->parentWidget()) {
    w = w->window();
    if (w != dialog && w->isVisible()) windows.emplace_back(w);
  }
  if (windows.empty()) return;
  behind_[dialog] = std::move(windows);
  connect(dialog, &QObject::destroyed, this, [this, dialog] { close(dialog); });
  update();
}

void DialogScrim::close(QDialog* dialog) {
  if (behind_.erase(dialog) != 0) update();
}

void DialogScrim::update() {
  std::vector<QWidget*> wanted;
  for (const auto& [dialog, windows] : behind_) {
    for (const QPointer<QWidget>& w : windows) {
      if (w != nullptr && std::ranges::find(wanted, w.data()) == wanted.end()) wanted.push_back(w);
    }
  }
  for (const QPointer<QWidget>& scrim : scrims_) {
    if (scrim != nullptr && std::erase(wanted, scrim->parentWidget()) == 0) delete scrim.data();
    else if (scrim != nullptr) scrim->raise();
  }
  std::erase_if(scrims_, [](const QPointer<QWidget>& scrim) { return scrim == nullptr; });
  for (QWidget* w : wanted) {
    auto* scrim = new ScrimWidget(w);
    scrim->raise();
    scrim->show();
    scrims_.emplace_back(scrim);
  }
}

}  // namespace geryon::ui
