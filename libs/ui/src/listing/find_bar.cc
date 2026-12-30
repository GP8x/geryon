#include "geryon/ui/find_bar.hh"

#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QStyle>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>

#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {
/// The field's width, and how far it gives way where the view has less room than the bar asks for.
constexpr int kField = 220, kNarrowField = 60;
}  // namespace

FindBar::FindBar(Target target, QWidget* parent) : QFrame(parent), target_(std::move(target)) {
  setObjectName(QStringLiteral("FindBar"));
  setFrameShape(QFrame::StyledPanel);
  setAttribute(Qt::WA_NoMousePropagation);  // a click beside its field isn't one on the text under it
  auto* lines = new QVBoxLayout(this);
  lines->setContentsMargins(space(Space::S), space(Space::S), space(Space::S), space(Space::S));  // room for the ring round its field
  lines->setSpacing(space(Space::S));
  auto* layout = new QHBoxLayout;
  layout->setSpacing(metrics::tight);  // its arrows and switches sit together
  lines->addLayout(layout);
  text_ = new QLineEdit(this);
  text_->setObjectName(QStringLiteral("FindField"));
  text_->setPlaceholderText(target_.placeholder);
  text_->setMinimumWidth(kNarrowField);
  text_->installEventFilter(this);
  const auto toggle = [this](std::string_view icon_name, const QString& tip, bool on = false) {
    auto* b = new QToolButton(this);
    b->setIcon(icon(icon_name));
    b->setToolTip(tip);
    b->setCheckable(true);
    b->setChecked(on);
    b->setAutoRaise(true);
    connect(b, &QToolButton::toggled, this, &FindBar::changed);
    return b;
  };
  case_ = toggle("case-sensitive", tr("Match Case"));
  reading_ = toggle(target_.reading_icon, target_.reading_tip.isEmpty() ? tr("Regular Expression") : target_.reading_tip, target_.reading);
  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("PanelCount"));
  status_->setContentsMargins(space(Space::S), 0, 0, 0);
  const auto button = [this](std::string_view icon_name, const QString& tip) {
    auto* b = new QToolButton(this);
    b->setIcon(icon(icon_name));
    b->setToolTip(tip);
    b->setAutoRaise(true);
    return b;
  };
  QToolButton* previous = button("arrow-up", tr("Previous Match (Shift+Enter)"));
  QToolButton* following = button("arrow-down", tr("Next Match (Enter)"));
  QToolButton* close = button("x", tr("Close (Esc)"));
  for (QWidget* w : std::initializer_list<QWidget*>{text_, case_, reading_, status_, previous, following, close}) layout->addWidget(w);
  connect(previous, &QToolButton::clicked, this, [this] { next(false); });
  connect(following, &QToolButton::clicked, this, [this] { next(true); });
  connect(close, &QToolButton::clicked, this, &FindBar::close_bar);
  // A click anywhere on it is the field's: without this it would be the view's under it, and what's
  // typed next would run the view's commands.
  setFocusPolicy(Qt::ClickFocus);
  setFocusProxy(text_);
  // Room for the longest thing it says, so that nothing moves as it's said.
  status_->ensurePolished();
  for (const QString& said : {tr("No matches"), tr("Not a valid pattern"), tr("Searching… %1%").arg(100), tr("%1, wrapped").arg(which_of(999, 999))}) {
    status_->setMinimumWidth(std::max(status_->minimumWidth(), status_->fontMetrics().horizontalAdvance(said)));
  }

  if (target_.replace) {
    second_ = new QWidget(this);
    auto* row = new QHBoxLayout(second_);
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(metrics::tight);
    with_ = new QLineEdit(second_);
    with_->setObjectName(QStringLiteral("ReplaceField"));
    with_->setPlaceholderText(tr("Replace with"));
    with_->installEventFilter(this);
    row->addWidget(with_, 1);
    for (const bool all : {false, true}) {
      auto* b = new QToolButton(second_);
      b->setText(all ? tr("Replace all") : tr("Replace"));
      b->setAutoRaise(true);
      connect(b, &QToolButton::clicked, this, [this, all] { replace(all); });
      row->addWidget(b);
    }
    lines->addWidget(second_);
  }

  // Typing goes to the first match from the cursor once it pauses.
  typing_ = new QTimer(this);
  typing_->setSingleShot(true);
  typing_->setInterval(250);
  connect(typing_, &QTimer::timeout, this, [this] {
    if (!text_->text().isEmpty() && !text_->property("error").toBool()) target_.next(true, true);
  });
  connect(text_, &QLineEdit::textEdited, this, &FindBar::changed);
  hide();
}

void FindBar::progress(int percent) { say(tr("Searching… %1%").arg(percent)); }

void FindBar::finished(bool found, bool wrapped, const QString& which) {
  say(!found ? tr("No matches") : !wrapped ? which : which.isEmpty() ? tr("Wrapped") : tr("%1, wrapped").arg(which));
}

QString FindBar::which_of(qint64 n, qint64 all) { return tr("%1 of %2").arg(number_text(n), number_text(all)); }

void FindBar::say(const QString& text, const QString& wrong) {
  status_->setText(text);
  status_->setToolTip(wrong);
  for (QWidget* w : std::initializer_list<QWidget*>{status_, text_}) {
    if (w->property("error").toBool() == !wrong.isEmpty()) continue;
    w->setProperty("error", !wrong.isEmpty());
    w->style()->unpolish(w);
    w->style()->polish(w);
  }
}

bool FindBar::hand_over() {
  const QString wrong = target_.set(text_->text(), case_->isChecked(), reading_->isChecked());
  say(wrong.isEmpty() ? QString() : tr("Not a valid pattern"), wrong);
  return wrong.isEmpty();
}

QSize FindBar::sizeHint() const {
  QSize size = QFrame::sizeHint();
  size.rwidth() += std::max(0, kField - std::max(kNarrowField, text_->sizeHint().width()));
  return size;
}

int FindBar::rows_covered(const QRect& page, double row_height) const {
  return isHidden() || row_height <= 0 ? 0 : static_cast<int>(std::ceil((geometry().bottom() + 1 - page.top()) / row_height));
}

void FindBar::open(const QString& text, bool replace) {
  if (!text.isEmpty()) text_->setText(text);
  if (second_ != nullptr) second_->setVisible(replace);
  const bool came = isHidden();
  show();
  raise();
  if (came) Q_EMIT opened(true);
  text_->setFocus(Qt::ShortcutFocusReason);
  text_->selectAll();
  changed();
}

void FindBar::close_bar() {
  typing_->stop();
  target_.cancel();
  (void)target_.set({}, false, false);
  hide();
  parentWidget()->setFocus();
  Q_EMIT opened(false);
}

void FindBar::next(bool forward) {
  typing_->stop();
  if (text_->text().isEmpty()) return;
  if (hand_over()) target_.next(forward, false);
}

void FindBar::replace(bool all) {
  typing_->stop();
  if (text_->text().isEmpty()) return;
  if (!hand_over()) return;
  const int n = target_.replace(with_->text(), all);
  if (all) say(n == 0 ? tr("No matches") : tr("%1 replaced").arg(number_text(n)));
}

QString FindBar::status() const { return status_->text(); }

void FindBar::changed() {
  target_.cancel();
  (void)hand_over();
  typing_->start();
}

bool FindBar::eventFilter(QObject* watched, QEvent* event) {
  if ((watched == text_ || (with_ != nullptr && watched == with_)) && event->type() == QEvent::KeyPress) {
    auto* key = static_cast<QKeyEvent*>(event);
    if (key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter) {
      if (watched == with_) {
        replace(false);
      } else {
        next(!(key->modifiers() & Qt::ShiftModifier));
      }
      return true;
    }
    if (key->key() == Qt::Key_Escape) {
      close_bar();
      return true;
    }
  }
  return QFrame::eventFilter(watched, event);
}

}  // namespace geryon::ui
