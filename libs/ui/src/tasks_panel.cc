#include "geryon/ui/tasks_panel.hh"

#include <QHBoxLayout>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QScrollArea>
#include <QScrollBar>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <map>

#include "geryon/ai/probe.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fallback_jobs.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/words.hh"
#ifdef GERYON_SCRIPTING
#include "geryon/ui/script_host.hh"
#endif

namespace geryon::ui {

namespace {

// A script's or a batch's title alone doesn't say what it is: the row does.
QString row_title(const Task& t) {
  const QString title = QString::fromStdString(t.title);
  switch (t.kind) {
    case TaskKind::Script: return QObject::tr("Script: %1").arg(title);
    case TaskKind::AiBatch: return QObject::tr("AI batch: %1").arg(title);
    case TaskKind::AiAgent: return QObject::tr("AI agent: %1").arg(title);
    case TaskKind::AiMcp: return QObject::tr("MCP: %1").arg(title);
    default: return title;
  }
}

// The origin's number or name: "job:3" → "3".
QString origin_key(const std::string& origin) {
  const auto colon = origin.find(':');
  return colon == std::string::npos ? QString() : QString::fromStdString(origin.substr(colon + 1));
}

bool origin_is(const std::string& origin, std::string_view kind) { return origin.starts_with(kind) && origin.size() > kind.size() && origin[kind.size()] == ':'; }

}  // namespace

TasksPanel::TasksPanel(TaskRegistry& tasks, FallbackJobs& jobs, ScriptHost* scripts, QWidget* parent)
    : QWidget(parent), tasks_(tasks), jobs_(jobs), scripts_(scripts) {
  finish_ = bar_icon("circle-check", tr("Finish now"), tr("end the batch with what it has done: its proposals go to review now"), this);
  finish_->setObjectName(QStringLiteral("TaskFinish"));
  finish_->setVisible(false);
  clear_ = bar_icon("list-x", tr("Clear finished"), tr("take the tasks that are over off the list"), this);
  clear_->setObjectName(QStringLiteral("TaskClear"));
  // The panel's bar, first: it rides in the area's title bar; the tasks under it, or the empty state.
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  QHBoxLayout* bar = bar_layout();
  bar->addWidget(clear_);
  bar->addWidget(finish_);
  layout->addLayout(bar);
  auto* content = new QWidget(this);
  auto* column = new QVBoxLayout(content);
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(0);
  auto* scroll = new QScrollArea(content);
  scroll->setObjectName(QStringLiteral("TasksPanelScroll"));
  scroll->setFrameShape(QFrame::NoFrame);
  scroll->setWidgetResizable(true);
  scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  scroll->setFocusPolicy(Qt::NoFocus);  // the rows have it
  auto* rows = new QWidget(scroll);
  rows->setObjectName(QStringLiteral("TasksPanelRows"));
  rows_layout_ = new QVBoxLayout(rows);
  rows_layout_->setContentsMargins(space(Space::XS), 0, space(Space::XS), 0);
  rows_layout_->setSpacing(0);
  log_ = new QPlainTextEdit(rows);
  log_->setObjectName(QStringLiteral("TaskLog"));
  log_->setReadOnly(true);
  log_->setLineWrapMode(QPlainTextEdit::NoWrap);
  log_->setMaximumBlockCount(20000);
  log_->setFrameShape(QFrame::NoFrame);
  log_->hide();
  rows_layout_->addStretch(1);
  scroll->setWidget(rows);
  column->addWidget(scroll, 1);
  footer_ = new TableFooter(content);
  column->addWidget(footer_);
  stack_ = new EmptyStack(content, this);
  layout->addWidget(stack_, 1);

  // The list follows the registry, a change at a time at most every 80 ms; times tick each second.
  coalesce_ = new QTimer(this);
  coalesce_->setSingleShot(true);
  coalesce_->setInterval(80);
  connect(coalesce_, &QTimer::timeout, this, [this] { refresh(); });
  subscription_ = tasks_.subscribe([this](TaskRegistry::Id, TaskRegistry::Change) {
    stale_ = true;
    if (!coalesce_->isActive()) coalesce_->start();
  });
  auto* tick = new QTimer(this);
  connect(tick, &QTimer::timeout, this, [this] {
    if (isVisible() && tasks_.unfinished() > 0) refresh();
  });
  tick->start(1000);
  connect(&jobs_, &FallbackJobs::log_appended, this, [this](int id, const QString& line) {
    if (log_origin_ != "job:" + std::to_string(id)) return;
    log_->appendPlainText(line);
    fit_log();
  });
  connect(finish_, &QAbstractButton::clicked, this, [this] {
    const Task* t = batch();
    if (t != nullptr && ai_ != nullptr) (void)ai_->finish_batch(origin_key(t->origin));
  });
  connect(clear_, &QAbstractButton::clicked, this, [this] { tasks_.dismiss_over(); });
  refresh();
}

void TasksPanel::set_ai(AiWork* work) {
  ai_ = work;
  if (ai_ == nullptr) return;
  // A batch's log grows with each function it's done.
  connect(ai_, &AiWork::batch_changed, this, [this](const QString& id) {
    if (log_origin_ == "batch:" + id.toStdString()) show_log();
  });
}

const Task* TasksPanel::batch() const {
  const auto runs = [](const Task* t) { return t != nullptr && t->kind == TaskKind::AiBatch && !is_over(t->state); };
  if (const Task* t = chosen(); runs(t)) return t;
  for (const Task* t : tasks_.tasks()) {
    if (runs(t)) return t;
  }
  return nullptr;
}

QStringList TasksPanel::rows() {
  if (stale_) refresh();
  QStringList out;
  for (const TaskRow* row : rows_) {
    if (const Task* t = tasks_.find(row->id())) out << row_title(*t) + QLatin1Char('|') + task_state_text(*t);
  }
  return out;
}

void TasksPanel::cancel_row(int row) {
  if (stale_) refresh();
  if (row >= 0 && row < static_cast<int>(rows_.size())) (void)tasks_.cancel(rows_[static_cast<std::size_t>(row)]->id());
}

void TasksPanel::refresh() {
  stale_ = false;
  coalesce_->stop();
  const std::vector<const Task*> tasks = tasks_.tasks();
  // The rows there are, by task, reused in the registry's order.
  std::map<TaskRegistry::Id, TaskRow*> had;
  for (TaskRow* row : rows_) had.emplace(row->id(), row);
  std::vector<TaskRow*> now;
  TaskRegistry::Id fresh = 0;
  for (const Task* t : tasks) {
    TaskRow* row = nullptr;
    if (const auto it = had.find(t->id); it != had.end()) {
      row = it->second;
      had.erase(it);
      row->refresh();
    } else {
      row = new TaskRow(tasks_, t->id, rows_layout_->parentWidget());
      row->setFocusPolicy(Qt::StrongFocus);
      row->setCursor(Qt::PointingHandCursor);
      row->installEventFilter(this);
    }
    row->setAccessibleName(row_title(*t));
    now.push_back(row);
    if (seen_.insert(t->id).second && !is_over(t->state) && fresh == 0) fresh = t->id;
  }
  if (now != rows_) {
    for (TaskRow* row : rows_) rows_layout_->removeWidget(row);
    rows_layout_->removeWidget(log_);
    for (auto& [id, row] : had) delete row;
    rows_ = std::move(now);
    for (std::size_t i = 0; i < rows_.size(); ++i) {
      rows_layout_->insertWidget(static_cast<int>(i), rows_[i]);
      rows_[i]->show();
    }
  }
  clear_->setEnabled(std::ranges::any_of(tasks, [](const Task* t) { return is_over(t->state); }));
  if (tasks.empty()) {
    footer_->clear();
  } else {
    const int n = static_cast<int>(tasks.size()), going = static_cast<int>(tasks_.unfinished());
    footer_->set_count(n, n, tr("tasks"), tr("task"));
    footer_->set_note(going == 0 || going == n ? QString() : tr("%1 not over").arg(number_text(going)));
  }
  if (!tasks.empty()) {
    stack_->show_content();
  } else if (stack_->showing_content()) {
    stack_->show_empty(EmptyPicture::Table, tr("No tasks"), tr("Analysis, imports, exports and scripts show here while they run."));
  }
  // A task just begun is chosen; else the one that was, while it's listed.
  choose(fresh != 0 ? fresh : chosen() != nullptr ? chosen_ : 0);
  update_buttons();
}

void TasksPanel::update_buttons() { finish_->setVisible(ai_ != nullptr && batch() != nullptr); }

void TasksPanel::choose(TaskRegistry::Id id) {
  const bool same = id == chosen_ && (id == 0 || log_->isVisibleTo(this));
  chosen_ = id;
  int at = -1;
  for (std::size_t i = 0; i < rows_.size(); ++i) {
    const bool on = rows_[i]->id() == id;
    if (on) at = static_cast<int>(i);
    if (rows_[i]->property("chosen").toBool() == on) continue;
    rows_[i]->setProperty("chosen", on);
    rows_[i]->update();
  }
  // Given the keyboard, the panel hands it to the task chosen, else to its first.
  setFocusProxy(rows_.empty() ? nullptr : rows_[at < 0 ? 0 : static_cast<std::size_t>(at)]);
  if (at < 0) {
    log_->hide();
    log_origin_.clear();
    return;
  }
  if (rows_layout_->indexOf(log_) != at + 1) {
    rows_layout_->removeWidget(log_);
    rows_layout_->insertWidget(rows_layout_->indexOf(rows_[static_cast<std::size_t>(at)]) + 1, log_);
  }
  log_->show();
  // Another task's log, or one that's written from the task itself (analysis, a script).
  const Task* t = chosen();
  if (!same || t->origin != log_origin_ || !(origin_is(t->origin, "job") || origin_is(t->origin, "batch"))) show_log();
}

bool TasksPanel::eventFilter(QObject* watched, QEvent* event) {
  const auto it = std::ranges::find(rows_, watched, [](TaskRow* row) { return static_cast<QObject*>(row); });
  if (it == rows_.end()) return QWidget::eventFilter(watched, event);
  const auto toggle = [&] {
    choose((*it)->id() == chosen_ ? 0 : (*it)->id());
    update_buttons();
  };
  if (event->type() == QEvent::MouseButtonRelease && static_cast<QMouseEvent*>(event)->button() == Qt::LeftButton) {
    toggle();
    return true;
  }
  if (event->type() == QEvent::KeyPress) {
    const int key = static_cast<QKeyEvent*>(event)->key();
    if (key == Qt::Key_Return || key == Qt::Key_Enter || key == Qt::Key_Space) {
      toggle();
      return true;
    }
    const auto i = std::distance(rows_.begin(), it) + (key == Qt::Key_Down ? 1 : key == Qt::Key_Up ? -1 : 0);
    if ((key == Qt::Key_Down || key == Qt::Key_Up) && i >= 0 && i < static_cast<std::ptrdiff_t>(rows_.size())) {
      rows_[static_cast<std::size_t>(i)]->setFocus(Qt::TabFocusReason);
      return true;
    }
  }
  return QWidget::eventFilter(watched, event);
}

void TasksPanel::fit_log() {
  // As tall as what it says, to a dozen lines; the rest scrolls.
  const int lines = std::clamp(log_->blockCount(), 1, 12);
  log_->setFixedHeight(lines * log_->fontMetrics().lineSpacing() + 2 * space(Space::S) + (log_->horizontalScrollBar()->maximum() > 0 ? log_->horizontalScrollBar()->sizeHint().height() : 0));
}

void TasksPanel::show_log() {
  const Task* t = chosen();
  const std::string origin = t != nullptr ? t->origin : std::string();
  const bool same = origin == log_origin_;
  log_origin_ = origin;
  if (t == nullptr) {
    log_->clear();
    return;
  }
  // Ghidra's jobs: what the JVM printed, as it arrives.
  if (origin_is(origin, "job")) {
    if (same) return;
    const FallbackJobs::Job* job = jobs_.job(origin_key(origin).toInt());
    log_->setPlainText(job != nullptr ? job->log.join(QLatin1Char('\n')) : QString());
    fit_log();
    return;
  }
  QStringList lines;
  if (origin_is(origin, "batch") && ai_ != nullptr) {
    // A batch: what each function came to.
    if (const ai::BatchState* b = ai_->batch(origin_key(origin))) {
      for (const std::string& f : b->functions) {
        const auto d = b->done.find(f);
        if (d == b->done.end()) continue;
        QString line = QString::fromStdString(f + "  " + d->second.name + "  ");
        if (d->second.failed) {
          line += tr("failed: %1").arg(QString::fromStdString(d->second.error));
        } else if (!d->second.items.empty()) {
          line += tr("%n proposal(s)", nullptr, static_cast<int>(d->second.items.size()));
        } else {
          line += d->second.text.empty() ? tr("no proposals") : tr("answered");
        }
        for (const std::string& dropped : d->second.dropped) line += QStringLiteral("; ") + tr("left out: %1").arg(QString::fromStdString(dropped));
        lines << line;
      }
      lines << tr("%1 tokens").arg(b->usage.prompt_tokens + b->usage.completion_tokens) + (b->cost >= 0 ? QStringLiteral(" · ") + QString::fromStdString(ai::cost_text(b->cost)) : QString());
    }
  } else if (origin_is(origin, "run")) {
#ifdef GERYON_SCRIPTING
    const ScriptRun* run = scripts_ != nullptr ? scripts_->script_run(origin_key(origin).toInt()) : nullptr;
    lines << tr("What it prints and shows is in its tab of Script Output.");
    if (run != nullptr && !run->error.isEmpty()) lines << run->error;
#endif
  } else {
    // Analysis and the rest: its stages, each with its time.
    const TaskClock::time_point now = tasks_.now();
    for (const TaskStep& s : t->steps) {
      const QString amount = !s.over && s.total > 0 ? QStringLiteral("  %1 / %2").arg(s.done).arg(s.total) : QString();
      lines << QStringLiteral("%1  %2  %3%4").arg(s.cut ? QStringLiteral("×") : s.over ? QStringLiteral("✓") : QStringLiteral("…"), task_duration(s.time(now)).rightJustified(7), QString::fromStdString(s.name), amount);
    }
    if (t->steps.empty() && !t->status.empty()) lines << QString::fromStdString(t->status);
  }
  if (is_over(t->state) && !t->result.empty()) lines << QString() << QString::fromStdString(t->result);
  const QString text = lines.join(QLatin1Char('\n'));
  if (text != log_->toPlainText()) log_->setPlainText(text);
  fit_log();
}

}  // namespace geryon::ui
