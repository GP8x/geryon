#include "geryon/ui/review_bar.hh"

#include <QEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QToolButton>

#include "geryon/ui/icons.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"

namespace geryon::ui {

ReviewBar::ReviewBar(QWidget* view) : QFrame(view) {
  setObjectName(QStringLiteral("AiReviewBar"));
  setAttribute(Qt::WA_StyledBackground);
  auto* row = new QHBoxLayout(this);
  row->setContentsMargins(space(Space::M), space(Space::XS), space(Space::XS), space(Space::XS));
  row->setSpacing(space(Space::S));
  auto* mark = new QLabel(this);
  set_label_icon(mark, "sparkles", icon_px(IconSize::Row), "ui.ai");
  row->addWidget(mark);
  said_ = new QLabel(this);
  said_->setObjectName(QStringLiteral("AiReviewBarText"));
  row->addWidget(said_);
  back_ = bar_button("chevron-left", tr("The proposal before"), this);
  back_->setObjectName(QStringLiteral("AiReviewBarBack"));
  next_ = bar_button("chevron-right", tr("The next proposal"), this);
  next_->setObjectName(QStringLiteral("AiReviewBarNext"));
  row->addWidget(back_);
  row->addWidget(next_);
  reject_ = new QPushButton(tr("Reject"), this);
  reject_->setObjectName(QStringLiteral("AiReviewBarReject"));
  accept_ = new QPushButton(tr("Accept"), this);
  accept_->setObjectName(QStringLiteral("AiReviewBarAccept"));
  accept_->setProperty("tone", QStringLiteral("ai"));
  all_ = new QPushButton(this);
  all_->setObjectName(QStringLiteral("AiReviewBarAll"));
  open_ = new QPushButton(tr("Open review"), this);
  open_->setObjectName(QStringLiteral("AiReviewBarOpen"));
  open_->setProperty("quiet", true);
  for (QPushButton* b : {reject_, accept_, all_, open_}) {
    b->setAutoDefault(false);
    b->setFocusPolicy(Qt::NoFocus);
    row->addWidget(b);
  }
  connect(back_, &QToolButton::clicked, this, [this] { Q_EMIT step(-1); });
  connect(next_, &QToolButton::clicked, this, [this] { Q_EMIT step(1); });
  connect(reject_, &QPushButton::clicked, this, &ReviewBar::reject_current);
  connect(accept_, &QPushButton::clicked, this, &ReviewBar::accept_current);
  connect(all_, &QPushButton::clicked, this, &ReviewBar::accept_all);
  connect(open_, &QPushButton::clicked, this, &ReviewBar::open_review);
  view->installEventFilter(this);
  hide();
}

void ReviewBar::add_tool(QToolButton* tool) {
  tool_ = tool;
  tool->setParent(this);
  tool->setFocusPolicy(Qt::NoFocus);
  auto* row = static_cast<QHBoxLayout*>(layout());
  row->insertWidget(row->indexOf(reject_), tool);
}

void ReviewBar::set(int current, int total) {
  current_ = total > 0 && current >= 0 && current < total ? current : -1;
  total_ = total;
  if (total <= 0) {
    hide();
    return;
  }
  back_->setEnabled(total > 1 || current_ < 0);
  next_->setEnabled(total > 1 || current_ < 0);
  reject_->setEnabled(current_ >= 0);
  accept_->setEnabled(current_ >= 0);
  reject_->setToolTip(current_ >= 0 ? tr("Reject the proposal in front") : tr("Step to a proposal first"));
  accept_->setToolTip(current_ >= 0 ? tr("Accept the proposal in front") : tr("Step to a proposal first"));
  place();
  raise();
}

QString ReviewBar::text() const {
  if (total_ <= 0) return {};
  if (current_ < 0) return tr("%n proposal(s) in this function", nullptr, static_cast<int>(total_));
  return total_ == 1 ? tr("1 of 1 proposal in this function") : tr("%1 of %2 proposals in this function").arg(current_ + 1).arg(total_);
}

bool ReviewBar::eventFilter(QObject* watched, QEvent* event) {
  if (watched == parentWidget() && (event->type() == QEvent::Resize || event->type() == QEvent::Show)) place();
  return QFrame::eventFilter(watched, event);
}

void ReviewBar::lay_out(Form form) {
  const bool compact = form != Form::Words, acts = form != Form::Count;
  for (QWidget* w : {static_cast<QWidget*>(tool_), static_cast<QWidget*>(reject_), static_cast<QWidget*>(accept_), static_cast<QWidget*>(open_)}) {
    if (w != nullptr) w->setVisible(acts);
  }
  if (tool_ != nullptr) tool_->setToolButtonStyle(compact ? Qt::ToolButtonIconOnly : Qt::ToolButtonTextOnly);
  said_->setText(compact ? (current_ < 0 ? QString::number(total_) : QStringLiteral("%1/%2").arg(current_ + 1).arg(total_)) : text());
  said_->setToolTip(compact ? text() : QString());
  all_->setText(tr("Accept all %1").arg(total_));
  all_->setVisible(!compact && total_ > 1);
  // Compact: icons for the two, with their words as tips.
  reject_->setText(compact ? QString() : tr("Reject"));
  reject_->setIcon(compact ? icon("x") : QIcon());
  accept_->setText(compact ? QString() : tr("Accept"));
  accept_->setIcon(compact ? accept_mark(this) : QIcon());
  open_->setText(compact ? QString() : tr("Open review"));
  open_->setIcon(compact ? icon("maximize-2") : QIcon());
  open_->setToolTip(compact ? tr("Open review") : QString());
}

void ReviewBar::place() {
  QWidget* view = parentWidget();
  if (view == nullptr || total_ <= 0) return;
  // As much as fits, and what it shows whole: never less than its parts.
  const int room = view->width() - 2 * space(Space::M);
  bool fits = false;
  for (const Form form : {Form::Words, Form::Icons, Form::Count}) {
    lay_out(form);
    layout()->invalidate();
    fits = layout()->totalSizeHint().width() <= room;
    if (fits) break;
  }
  setVisible(fits);
  if (!fits) return;
  const QSize want = layout()->totalSizeHint();
  setGeometry((view->width() - want.width()) / 2, view->height() - want.height() - space(Space::M), want.width(), want.height());
  layout()->activate();  // a form tried on the way has laid its parts out in the old width
}

}  // namespace geryon::ui
