#include "geryon/ui/run_changes.hh"

#include <QHBoxLayout>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <ranges>

#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/review_list.hh"
#include "geryon/ui/review_tab.hh"
#include "geryon/ui/shell_style.hh"

namespace geryon::ui {

RunChangesPanel::RunChangesPanel(AiWork& work, MainWindow& window, QWidget* parent) : QWidget(parent), work_(work), window_(window) {
  setObjectName(QStringLiteral("AiRunChanges"));
  setBackgroundRole(QPalette::Base);
  setAutoFillBackground(true);
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  // Its bar, riding beside its tab: Review N, the review tab.
  QHBoxLayout* bar = bar_layout();
  bar->addStretch(1);
  open_ = new QPushButton(this);
  open_->setObjectName(QStringLiteral("AiRunChangesReview"));
  open_->setProperty("tone", QStringLiteral("ai"));
  open_->setToolTip(tr("Open these in the review tab, the function beside them"));
  open_->hide();
  bar->addWidget(open_);
  layout->addLayout(bar);
  review_ = new ReviewPanel(work_, window_, this);
  review_->set_compact(true);
  review_->show_only_run({});
  stack_ = new EmptyStack(review_, this);
  layout->addWidget(stack_, 1);
  connect(open_, &QPushButton::clicked, this, [this] { window_.open_review_tab()->show_only({.run = run_}); });
  later_ = new QTimer(this);
  later_->setSingleShot(true);
  later_->setInterval(150);
  connect(later_, &QTimer::timeout, this, &RunChangesPanel::refresh);
  connect(&work_, &AiWork::chat_changed, later_, qOverload<>(&QTimer::start));
  connect(&work_, &AiWork::review_changed, later_, qOverload<>(&QTimer::start));
  refresh();
}

void RunChangesPanel::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  refresh();
}

void RunChangesPanel::refresh() {
  const AiChat& chat = work_.chat();
  // The thread's latest run with changes, as sent to Review last.
  QString run;
  for (auto e = chat.entries.rbegin(); e != chat.entries.rend() && run.isEmpty(); ++e) {
    if (e->kind != AiChatEntry::Kind::Note || e->changes.isEmpty()) continue;
    run = e->changes;
    if (const auto kept = std::ranges::find(chat.kept, run.toStdString(), &ai::KeptChanges::run); kept != chat.kept.end() && !kept->again.empty()) {
      run = QString::fromStdString(kept->again.back());
    }
  }
  const bool running = chat.running && std::ranges::any_of(work_.agent_turns(), [&](const AiWork::AgentTurn& t) { return t.chat == chat.id; });
  int waiting = 0;
  if (const auto it = std::ranges::find(work_.review(), run, &ReviewRun::id); it != work_.review().end()) waiting = static_cast<int>(it->items.size());
  if (running) {
    run.clear();  // this run's come when it ends
    waiting = 0;
  }
  if (run != run_) review_->show_only_run(run);
  run_ = run;
  waiting_ = waiting;
  open_->setText(tr("Review %1").arg(waiting));
  open_->setVisible(waiting > 0);
  if (waiting > 0) {
    stack_->show_content();
  } else if (running) {
    stack_->show_empty(EmptyPicture::Table, tr("The run is under way"), tr("What it changes comes here for review when it ends."));
  } else if (!run.isEmpty()) {
    stack_->show_empty(EmptyPicture::Table, tr("Nothing waits from this run"), tr("Its changes have all been accepted or rejected."));
  } else {
    stack_->show_empty(EmptyPicture::Table, tr("No changes from this thread yet"), tr("With Agent on, what a run changes comes here for review when it ends."));
  }
}

}  // namespace geryon::ui
