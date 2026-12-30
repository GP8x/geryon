#include "geryon/ui/in_place_edit.hh"

#include <QAbstractScrollArea>
#include <QApplication>
#include <QEvent>
#include <QFocusEvent>
#include <QFontMetrics>
#include <QFrame>
#include <QGridLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QPainter>
#include <QScrollBar>
#include <QTextDocumentFragment>

#include <algorithm>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "key_hints.hh"

namespace geryon::ui {

namespace {

// What QLineEdit puts round its text: its frame (here a pixel of the accent) and its own margins
// inside that (QLineEditPrivate's horizontal and vertical margins). The field sits that far up
// and to the left of the name, so the text it shows lands where the name was drawn.
constexpr int kFrame = 1;
constexpr int kInsetX = 2;
constexpr int kInsetY = 1;

QColor token(std::string_view name, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w->palette().color(fallback);
}

}  // namespace

/// The strip with the field: a mark, what the edit reaches or why the name won't do, and the
/// keys. It floats in the field's window, so it isn't cut off by a narrow panel.
class InPlaceStrip final : public QFrame {
 public:
  explicit InPlaceStrip(QWidget* parent) : QFrame(parent) {
    setObjectName(QStringLiteral("InPlaceStrip"));
    setFocusPolicy(Qt::NoFocus);
    grid_ = new QGridLayout(this);
    grid_->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::XS));
    grid_->setHorizontalSpacing(space(Space::S));
    grid_->setVerticalSpacing(space(Space::XS));
    mark_ = new QLabel(this);
    text_ = new QLabel(this);
    text_->setObjectName(QStringLiteral("InPlaceMessage"));
    text_->setTextFormat(Qt::RichText);
    text_->setTextInteractionFlags(Qt::NoTextInteraction);
    keys_ = new KeyHints(this);
    grid_->addWidget(mark_, 0, 0, Qt::AlignVCenter);
    grid_->addWidget(text_, 0, 1, Qt::AlignVCenter);
    grid_->addWidget(keys_, 0, 2, Qt::AlignVCenter);
  }

  void set_message(const QString& rich, bool refused) {
    if (rich == rich_ && refused == refused_ && !plain_.isNull()) return;
    rich_ = rich;
    dirty_ = true;
    refused_ = refused;
    plain_ = QTextDocumentFragment::fromHtml(rich).toPlainText();
    text_->setText(rich);
    text_->setProperty("error", refused);
    text_->setStyleSheet(QStringLiteral("QLabel { color: %1; }").arg(token(refused ? "ui.error" : "ui.text", this, QPalette::WindowText).name()));
    const bool said = !rich.isEmpty();
    text_->setVisible(said);
    mark_->setVisible(said);
    set_label_icon(mark_, refused ? "triangle-alert" : "check", icon_px(IconSize::Chip), refused ? "ui.error" : "ui.success");
  }

  void set_hints(std::vector<std::pair<QStringList, QString>> hints) {
    keys_->set_hints(std::move(hints));
    dirty_ = true;
  }

  [[nodiscard]] const QString& message() const { return plain_; }
  [[nodiscard]] bool refused() const { return refused_; }

  /// Lays it out in `room` at most: the keys beside the words, or under them, and the words
  /// wrapped when even that is too wide.
  void fit(int room) {
    if (!dirty_ && room == room_) return;
    dirty_ = false;
    room_ = room;
    text_->setWordWrap(false);
    grid_->removeWidget(keys_);
    grid_->addWidget(keys_, 0, 2, Qt::AlignVCenter);
    grid_->activate();
    if (grid_->totalSizeHint().width() > room && text_->isVisible()) {
      grid_->removeWidget(keys_);
      grid_->addWidget(keys_, 1, 1, Qt::AlignLeft | Qt::AlignVCenter);
      grid_->activate();
      if (grid_->totalSizeHint().width() > room) text_->setWordWrap(true);
    }
    grid_->activate();
    const int width = std::max(0, std::min(grid_->totalSizeHint().width(), room));
    const int height = grid_->hasHeightForWidth() ? grid_->totalHeightForWidth(width) : grid_->totalSizeHint().height();
    resize(width, height);
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const double r = current_radii().control;
    p.setPen(token("ui.control_border", this, QPalette::Mid));
    p.setBrush(token("ui.floating", this, QPalette::Window));
    p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
  }

  bool event(QEvent* event) override {
    // A click on the strip is on the edit, not away from it: it stops here, before the view under it.
    switch (event->type()) {
      case QEvent::MouseButtonPress:
      case QEvent::MouseButtonRelease:
      case QEvent::MouseButtonDblClick:
      case QEvent::Wheel:
      case QEvent::ContextMenu:
        event->accept();
        return true;
      default:
        return QFrame::event(event);
    }
  }

 private:
  QGridLayout* grid_ = nullptr;
  QLabel* mark_ = nullptr;
  QLabel* text_ = nullptr;
  KeyHints* keys_ = nullptr;
  QString rich_, plain_;
  bool refused_ = false;
  bool dirty_ = true;  ///< laid out since what it says changed
  int room_ = -1;      ///< the width it was laid out in
};

InPlaceEdit::InPlaceEdit(const InPlace& where, const QString& name) : QLineEdit(name, where.host), host_(where.host), place_(where) {
  setObjectName(QStringLiteral("InPlaceField"));
  setFont(where.font);
  setAlignment(Qt::AlignLeft | Qt::AlignTop);
  setTextMargins(0, 0, 0, 0);
  setAttribute(Qt::WA_MacShowFocusRect, false);
  strip_ = new InPlaceStrip(where.host != nullptr ? where.host->window() : nullptr);
  strip_->hide();
  set_act(tr("rename"));
  restyle();
  connect(this, &QLineEdit::textChanged, this, [this] {
    judge();
    place();
  });
  hide();
}

InPlaceEdit::~InPlaceEdit() { delete strip_; }

void InPlaceEdit::set_check(Check check) {
  check_ = std::move(check);
  judge();
}

void InPlaceEdit::set_apply_guess(Apply apply) {
  apply_guess_ = std::move(apply);
  show_keys();
}

void InPlaceEdit::set_act(const QString& act) {
  act_ = act;
  show_keys();
}

void InPlaceEdit::show_keys() {
  if (strip_ == nullptr) return;
  // A name that won't do can only be put right or left.
  std::vector<std::pair<QStringList, QString>> hints;
  if (!refused_) hints.push_back({{QStringLiteral("Enter")}, act_});
  if (!refused_ && apply_guess_) hints.push_back({{QStringLiteral("Shift"), QStringLiteral("Enter")}, tr("as a guess")});
  hints.push_back({{QStringLiteral("Esc")}, tr("cancel")});
  strip_->set_hints(std::move(hints));
}

void InPlaceEdit::open() {
  if (host_ == nullptr) return;
  for (InPlaceEdit* other : host_->findChildren<InPlaceEdit*>(Qt::FindDirectChildrenOnly)) {
    if (other != this) other->finish();
  }
  judge();
  show();
  raise();
  if (strip_ != nullptr) {
    strip_->show();
    strip_->raise();
  }
  place();
  setFocus(Qt::OtherFocusReason);
  selectAll();
  // A click anywhere else closes it; the view's scrolling and resizing move it with its name.
  qApp->installEventFilter(this);
  if (auto* area = qobject_cast<QAbstractScrollArea*>(host_->parentWidget()); area != nullptr && area->viewport() == host_) {
    connect(area->verticalScrollBar(), &QScrollBar::valueChanged, this, &InPlaceEdit::follow_later);
    connect(area->horizontalScrollBar(), &QScrollBar::valueChanged, this, &InPlaceEdit::follow_later);
  }
}

void InPlaceEdit::accept() { run(apply_); }

void InPlaceEdit::accept_guess() { run(apply_guess_ ? apply_guess_ : apply_); }

void InPlaceEdit::cancel() { finish(); }

QString InPlaceEdit::message() const { return strip_ != nullptr ? strip_->message() : QString(); }

bool InPlaceEdit::refused() const { return strip_ != nullptr && strip_->refused(); }

QWidget* InPlaceEdit::strip() const { return strip_; }

InPlaceEdit* InPlaceEdit::over(const QWidget* host) {
  if (host == nullptr) return nullptr;
  for (InPlaceEdit* e : host->findChildren<InPlaceEdit*>(Qt::FindDirectChildrenOnly)) {
    if (!e->finishing_) return e;
  }
  return nullptr;
}

void InPlaceEdit::moved(const QWidget* host) {
  if (InPlaceEdit* e = over(host)) e->follow_later();
}

void InPlaceEdit::judge() {
  const Verdict v = check_ ? check_(text()) : Verdict{};
  if (std::exchange(refused_, v.refused) != v.refused) show_keys();
  if (strip_ != nullptr) strip_->set_message(v.text, v.refused);
  restyle();
}

void InPlaceEdit::restyle() {
  const bool refused = strip_ != nullptr ? strip_->refused() : refused_;
  if (styled_ && refused == styled_refused_) return;
  styled_ = true;
  styled_refused_ = refused;
  const QColor background = place_.background.isValid() ? place_.background : palette().color(QPalette::Base);
  const QColor ink = place_.ink.isValid() ? place_.ink : palette().color(QPalette::Text);
  const QColor edge = token(refused ? "ui.error" : "ui.accent", this, QPalette::Highlight);
  setStyleSheet(QStringLiteral("QLineEdit#InPlaceField { background: %1; color: %2; border: %3px solid %4; border-radius: %5px; padding: 0px; margin: 0px; "
                               "min-height: 0px; }")
                    .arg(background.name(), ink.name())
                    .arg(kFrame)
                    .arg(edge.name())
                    .arg(current_radii().small));
}

void InPlaceEdit::place() {
  if (host_ == nullptr || finishing_) return;
  const QFontMetrics fm(font());
  const int chrome = 2 * (kFrame + kInsetX);
  const int left = place_.box.left() - kFrame - kInsetX;
  const int top = place_.baseline - fm.ascent() - kInsetY - kFrame;
  const int height = fm.height() + 2 * (kInsetY + kFrame);
  // Over the whole of the name, and wider as the text grows, with room for the cursor after it.
  const int covers = place_.box.width() + chrome;
  const int wants = std::max(covers, fm.horizontalAdvance(text()) + chrome + space(Space::XS));
  const int width = std::max(covers, std::min(wants, host_->width() - left));
  setGeometry(left, top, width, height);
  // The strip right under the field, or over it where the view has no room below: between them a
  // slice of the next row would show.
  QWidget* frame = strip_ != nullptr ? strip_->parentWidget() : nullptr;
  if (frame == nullptr || strip_->isHidden()) return;
  const QRect field(mapTo(frame, QPoint(0, 0)), size());
  const QRect area(host_->mapTo(frame, QPoint(0, 0)), host_->size());
  const int gap = space(Space::XS);
  strip_->fit(std::max(0, frame->width() - 2 * gap));
  int y = field.bottom() + 1;
  if (y + strip_->height() > area.bottom() + 1 && field.top() - strip_->height() >= area.top()) y = field.top() - strip_->height();
  const int x = std::clamp(field.left(), gap, std::max(gap, frame->width() - strip_->width() - gap));
  strip_->move(x, y);
}

void InPlaceEdit::follow_later() {
  if (following_ || finishing_) return;
  following_ = true;
  QMetaObject::invokeMethod(
      this,
      [this] {
        following_ = false;
        follow();
      },
      Qt::QueuedConnection);
}

void InPlaceEdit::follow() {
  if (finishing_ || host_ == nullptr) return;
  if (!follow_) return place();
  std::optional<InPlace> now = follow_();
  if (!now && text() != place_.text && host_->isVisible()) return;  // typed in, its name out of sight: it waits where it is
  if (!now || now->host != host_) return finish();
  if (now->font != font()) setFont(now->font);
  if (now->ink != place_.ink || now->background != place_.background) styled_ = false;
  place_ = std::move(*now);
  restyle();
  place();
}

void InPlaceEdit::run(const Apply& apply) {
  if (finishing_ || refused_) return;
  const QPointer<InPlaceEdit> self(this);
  const QString problem = apply ? apply() : QString();
  if (self == nullptr || finishing_) return;
  if (!problem.isEmpty()) {
    // Why it failed, where the edit is, the field open to put it right.
    if (strip_ != nullptr) strip_->set_message(problem.toHtmlEscaped(), true);
    restyle();
    place();
    return;
  }
  finish();
}

void InPlaceEdit::finish() {
  if (finishing_) return;
  finishing_ = true;
  qApp->removeEventFilter(this);
  if (strip_ != nullptr) {
    strip_->hide();
    strip_->deleteLater();
  }
  // The focus back on the view, if it's still here: a click away then takes it on to what was
  // clicked, if that takes it.
  if (host_ != nullptr && (hasFocus() || window()->focusWidget() == this)) host_->setFocus(Qt::OtherFocusReason);
  hide();
  deleteLater();
}

bool InPlaceEdit::event(QEvent* event) {
  // Enter and Esc are the field's, before any shortcut of the window's.
  if (event->type() == QEvent::ShortcutOverride) {
    const int key = static_cast<QKeyEvent*>(event)->key();
    if (key == Qt::Key_Escape || key == Qt::Key_Return || key == Qt::Key_Enter) {
      event->accept();
      return true;
    }
  }
  return QLineEdit::event(event);
}

void InPlaceEdit::keyPressEvent(QKeyEvent* event) {
  switch (event->key()) {
    case Qt::Key_Escape:
      cancel();
      event->accept();
      return;
    case Qt::Key_Return:
    case Qt::Key_Enter:
      if (event->modifiers().testFlag(Qt::ShiftModifier) && apply_guess_) {
        accept_guess();
      } else {
        accept();
      }
      event->accept();
      return;
    default: QLineEdit::keyPressEvent(event);
  }
}

void InPlaceEdit::focusOutEvent(QFocusEvent* event) {
  QLineEdit::focusOutEvent(event);
  // The window going to the back, or the field's own menu, isn't leaving the edit.
  if (finishing_ || event->reason() == Qt::ActiveWindowFocusReason || event->reason() == Qt::PopupFocusReason) return;
  finish();
}

bool InPlaceEdit::eventFilter(QObject* watched, QEvent* event) {
  if (finishing_) return false;
  switch (event->type()) {
    case QEvent::MouseButtonPress:
    case QEvent::MouseButtonDblClick:
    case QEvent::TabletPress:
    case QEvent::TouchBegin: {
      // A click anywhere but the field and its strip (and a menu over them) cancels, and goes on
      // to what it was on.
      auto* w = qobject_cast<QWidget*>(watched);
      if (w == nullptr || QApplication::activePopupWidget() != nullptr) break;
      if (w == this || isAncestorOf(w) || (strip_ != nullptr && (w == strip_ || strip_->isAncestorOf(w)))) break;
      finish();
      break;
    }
    case QEvent::Hide:
      if (watched == host_) finish();
      break;
    case QEvent::Resize:
      if (watched == host_) follow_later();
      break;
    default: break;
  }
  return false;
}

}  // namespace geryon::ui
