#include "geryon/ui/task_views.hh"

#include <QEnterEvent>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QPainter>
#include <QPushButton>
#include <QScrollArea>
#include <QPainterPath>
#include <QTextLayout>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <cmath>
#include <map>

#include "geryon/program/program.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "giving_label.hh"

namespace geryon::ui {

namespace {

QColor token(std::string_view name, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w->palette().color(fallback);
}

/// Steps the analysis popover lists, the latest.
constexpr int kStepsShown = 8;
/// The widest the task list and the analysis popover get.
constexpr int kListWidth = 380;

QToolButton* small_button(const char* icon_name, const QString& tip, QWidget* parent) {
  auto* b = new QToolButton(parent);
  b->setObjectName(QStringLiteral("TaskButton"));
  b->setIcon(icon(icon_name, "ui.icon"));
  b->setIconSize(QSize(icon_px(IconSize::Chip), icon_px(IconSize::Chip)));
  b->setToolTip(tip);
  b->setAutoRaise(true);
  b->setFocusPolicy(Qt::NoFocus);
  return b;
}

QLabel* text_label(const QString& text, TextRole role, const char* name, QWidget* parent) {
  auto* l = new QLabel(text, parent);
  l->setObjectName(QString::fromLatin1(name));
  set_text_role(l, role);
  return l;
}

/// Words on two lines at the most: what's past them is cut with "…", the whole in the tooltip.
class ShortLines final : public QLabel {
 public:
  explicit ShortLines(QWidget* parent) : QLabel(parent) {
    setTextFormat(Qt::PlainText);
    setWordWrap(true);
  }
  [[nodiscard]] int heightForWidth(int width) const override { return static_cast<int>(std::max<qsizetype>(1, lines(width).size())) * fontMetrics().lineSpacing(); }
  [[nodiscard]] QSize sizeHint() const override { return {fontMetrics().horizontalAdvance(text()), fontMetrics().lineSpacing()}; }
  [[nodiscard]] QSize minimumSizeHint() const override { return {fontMetrics().averageCharWidth() * 8, fontMetrics().lineSpacing()}; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setPen(palette().color(foregroundRole()));
    int y = fontMetrics().ascent();
    for (const QString& line : lines(width())) {
      p.drawText(0, y, line);
      y += fontMetrics().lineSpacing();
    }
  }

 private:
  [[nodiscard]] QStringList lines(int width) const {
    constexpr qsizetype kMost = 2;
    QStringList out;
    QTextLayout layout(text(), font());
    QTextOption option;
    option.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
    layout.setTextOption(option);
    layout.beginLayout();
    for (QTextLine line = layout.createLine(); line.isValid(); line = layout.createLine()) {
      line.setLineWidth(std::max(1, width));
      if (out.size() == kMost - 1) {
        out << fontMetrics().elidedText(text().mid(line.textStart()), Qt::ElideRight, width);
        break;
      }
      out << text().mid(line.textStart(), line.textLength());
    }
    layout.endLayout();
    return out;
  }
};

/// How long ago, for a task that's over: "just now", "2 min ago".
QString ago(TaskClock::duration d) { return ago_text(std::chrono::duration_cast<std::chrono::seconds>(d).count()); }

/// A hairline bar of how far: `fraction` of `r`, on the theme's track.
void paint_bar(QPainter& p, const QRectF& r, double fraction, const QColor& fill, const QColor& track) {
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  p.setBrush(track);
  p.drawRoundedRect(r, r.height() / 2, r.height() / 2);
  if (fraction > 0) {
    p.setBrush(fill);
    p.drawRoundedRect(QRectF(r.left(), r.top(), std::max(r.height(), r.width() * std::min(fraction, 1.0)), r.height()), r.height() / 2, r.height() / 2);
  }
  p.restore();
}

/// How many there are in each state, what goes on first and what failed before what's done:
/// "1 running · 3 failed · 2 done".
QString state_counts(const std::vector<const Task*>& tasks) {
  constexpr std::array kOrder{TaskState::Running, TaskState::Paused, TaskState::Queued, TaskState::Failed, TaskState::Canceled, TaskState::Succeeded};
  QStringList out;
  for (const TaskState state : kOrder) {
    if (const auto n = std::ranges::count(tasks, state, &Task::state); n > 0) out << task_count_text(state, static_cast<int>(n));
  }
  return out.join(QStringLiteral(" · "));
}

/// What a task that hasn't stopped or paused yet says it's about to do; empty for one not asked.
QString asked_text(const Task& t) {
  if (is_over(t.state) || t.asked == TaskAsked::Nothing) return {};
  const bool stop = t.asked == TaskAsked::Stop;
  if (t.steps.empty()) return stop ? QObject::tr("Stopping…") : QObject::tr("Pausing…");
  return stop ? QObject::tr("Stopping after this step…") : QObject::tr("Pausing after this step…");
}

/// The line under a task's title, by its state.
QString task_line(const Task& t, TaskClock::time_point now) {
  if (is_over(t.state)) {
    // The reason; the raw message after it is behind Details.
    QString line = QString::fromStdString(t.result).section(QStringLiteral("\n\n"), 0, 0).simplified();
    if (line.isEmpty()) line = task_state_text(t.state);
    if (t.times > 1) line += QStringLiteral(" · ") + QObject::tr("%n time(s)", nullptr, t.times);
    return line + QStringLiteral(" · ") + ago(now - t.ended);
  }
  if (const QString asked = asked_text(t); !asked.isEmpty()) return asked;
  if (t.state == TaskState::Queued) return QObject::tr("Waiting its turn");
  QString line = QString::fromStdString(t.status);
  if (const TaskStep* step = t.current_step(); step != nullptr && step->total > 0) {
    line = QStringLiteral("%1 · %2 / %3").arg(QString::fromStdString(step->name)).arg(step->done).arg(step->total);
  }
  if (t.state == TaskState::Paused) line = line.isEmpty() ? QObject::tr("Paused") : QObject::tr("Paused · %1").arg(line);
  const QString time = task_duration(t.time(now));
  return line.isEmpty() ? time : line + QStringLiteral(" · ") + time;
}

}  // namespace

QString task_state_text(TaskState state) {
  switch (state) {
    case TaskState::Queued: return QObject::tr("Waiting");
    case TaskState::Running: return QObject::tr("Running");
    case TaskState::Paused: return QObject::tr("Paused");
    case TaskState::Succeeded: return QObject::tr("Done");
    case TaskState::Failed: return QObject::tr("Failed");
    case TaskState::Canceled: return QObject::tr("Stopped");
  }
  return {};
}

QString task_state_text(const Task& task) {
  if (is_over(task.state) || task.asked == TaskAsked::Nothing) return task_state_text(task.state);
  return task.asked == TaskAsked::Stop ? QObject::tr("Stopping") : QObject::tr("Pausing");
}

QString task_count_text(TaskState state, int n) {
  switch (state) {
    case TaskState::Queued: return QObject::tr("%n waiting", nullptr, n);
    case TaskState::Running: return QObject::tr("%n running", nullptr, n);
    case TaskState::Paused: return QObject::tr("%n paused", nullptr, n);
    case TaskState::Succeeded: return QObject::tr("%n done", nullptr, n);
    case TaskState::Failed: return QObject::tr("%n failed", nullptr, n);
    case TaskState::Canceled: return QObject::tr("%n stopped", nullptr, n);
  }
  return {};
}

TaskLook task_look(TaskState state) {
  switch (state) {
    case TaskState::Queued: return {"clock", "ui.icon"};
    case TaskState::Running: return {"circle-play", "ui.accent"};
    case TaskState::Paused: return {"pause", "ui.warning"};
    case TaskState::Succeeded: return {"circle-check", "ui.success"};
    case TaskState::Failed: return {"circle-x", "ui.error"};
    case TaskState::Canceled: return {"circle-slash", "ui.secondary_text"};
  }
  return {"circle-dot", "ui.icon"};
}

QString task_duration(TaskClock::duration d) {
  const double s = std::chrono::duration<double>(d).count();
  if (s < 10) return QStringLiteral("%1 s").arg(std::max(0.0, s), 0, 'f', 1);
  const auto whole = static_cast<long long>(std::lround(s));
  if (whole < 60) return QStringLiteral("%1 s").arg(whole);
  if (whole < 3600) return QStringLiteral("%1:%2").arg(whole / 60).arg(whole % 60, 2, 10, QLatin1Char('0'));
  return QStringLiteral("%1:%2:%3").arg(whole / 3600).arg(whole / 60 % 60, 2, 10, QLatin1Char('0')).arg(whole % 60, 2, 10, QLatin1Char('0'));
}

const char* task_icon(TaskKind kind) {
  switch (kind) {
    case TaskKind::Analysis: return "activity";
    case TaskKind::Import: return "file-down";
    case TaskKind::GhidraJob: return "server";
    case TaskKind::Script: return "terminal";
    case TaskKind::AiBatch: return "layers";
    case TaskKind::FunctionId: return "fingerprint-pattern";
    case TaskKind::ParseC: return "file-code";
    case TaskKind::Search: return "search";
    case TaskKind::Export: return "file-up";
    case TaskKind::Archive: return "archive";
    case TaskKind::Compare: return "git-compare";
    case TaskKind::AiAgent: return "bot";
    case TaskKind::AiMcp: return "plug";
    case TaskKind::Other: return "circle-dot";
  }
  return "circle-dot";
}

// --- TaskRow ------------------------------------------------------------------------------

TaskRow::TaskRow(TaskRegistry& tasks, TaskRegistry::Id id, QWidget* parent) : QWidget(parent), tasks_(tasks), id_(id) {
  setObjectName(QStringLiteral("TaskRow"));
  auto* grid = new QGridLayout(this);
  grid->setContentsMargins(space(Space::S), space(Space::S), space(Space::XS), space(Space::S));
  grid->setHorizontalSpacing(space(Space::S));
  grid->setVerticalSpacing(space(Space::M));  // room for the bar between
  icon_ = new QLabel(this);
  icon_->setFixedSize(icon_px(IconSize::Row), icon_px(IconSize::Row));
  mark_ = new ProgressMark(this);
  mark_->hide();
  // The words give way to the buttons: one line of title, two under it.
  title_ = new GivingLabel(QString(), Qt::ElideMiddle, this);
  title_->setObjectName(QStringLiteral("TaskTitle"));
  title_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
  set_text_role(title_, TextRole::Strong);
  amount_ = text_label(QString(), TextRole::Small, "TaskAmount", this);
  line_ = new ShortLines(this);
  line_->setObjectName(QStringLiteral("TaskLine"));
  set_text_role(line_, TextRole::Small);
  for (QLabel* quiet : {amount_, line_}) quiet->setProperty("quiet", true);
  action_ = new QPushButton(this);
  action_->setObjectName(QStringLiteral("TaskAction"));
  action_->setProperty("quiet", true);
  action_->setCursor(Qt::PointingHandCursor);
  action_->setFocusPolicy(Qt::NoFocus);
  pause_ = small_button("pause", tr("Pause"), this);
  stop_ = small_button("circle-stop", tr("Stop"), this);
  dismiss_ = small_button("x", tr("Dismiss"), this);
  state_ = new Chip(QString(), Tone::Success, this);
  state_->setObjectName(QStringLiteral("TaskState"));
  state_->hide();
  auto* buttons = new QHBoxLayout;
  buttons->setContentsMargins(0, 0, 0, 0);
  buttons->setSpacing(metrics::hairline);
  buttons->addWidget(amount_);
  buttons->addWidget(pause_);
  buttons->addWidget(stop_);
  buttons->addWidget(state_);
  buttons->addWidget(dismiss_);
  // As wide with an icon as with the mark that moves: the words of every row start on one line.
  auto* lead = new QHBoxLayout;
  lead->setContentsMargins(0, 0, 0, 0);
  lead->addWidget(icon_, 0, Qt::AlignCenter);
  lead->addWidget(mark_, 0, Qt::AlignCenter);
  grid->addLayout(lead, 0, 0, Qt::AlignVCenter);
  grid->setColumnMinimumWidth(0, std::max(icon_px(IconSize::Row), mark_->sizeHint().width()));
  grid->addWidget(title_, 0, 1);
  grid->addLayout(buttons, 0, 2, Qt::AlignRight | Qt::AlignVCenter);
  auto* under = new QVBoxLayout;
  under->setSpacing(space(Space::XS));
  under->addWidget(line_);
  under->addWidget(action_, 0, Qt::AlignLeft);
  grid->addLayout(under, 1, 1, 1, 2);
  grid->setColumnStretch(1, 1);
  connect(pause_, &QAbstractButton::clicked, this, [this] {
    const Task* t = tasks_.find(id_);
    if (t == nullptr) return;
    if (t->state == TaskState::Paused) {
      tasks_.resume(id_);
    } else {
      tasks_.pause(id_);
    }
  });
  connect(stop_, &QAbstractButton::clicked, this, [this] { tasks_.cancel(id_); });
  connect(dismiss_, &QAbstractButton::clicked, this, [this] { tasks_.dismiss(id_); });
  connect(action_, &QAbstractButton::clicked, this, [this] { tasks_.act(id_); });
  refresh();
}

void TaskRow::set_card(bool card) {
  card_ = card;
  auto* grid = static_cast<QGridLayout*>(layout());
  // A card's bar is under its line: the room for it is at the foot.
  grid->setContentsMargins(card ? space(Space::M) : space(Space::S), card ? space(Space::M) : space(Space::S), card ? space(Space::S) : space(Space::XS),
                           card ? space(Space::M) + space(Space::M) : space(Space::S));
  grid->setVerticalSpacing(card ? space(Space::XS) : space(Space::M));
  refresh();
}

void TaskRow::refresh() {
  const Task* t = tasks_.find(id_);
  if (t == nullptr) return;
  const bool over = is_over(t->state);
  const bool moving = !card_ && (t->state == TaskState::Running || t->state == TaskState::Queued);
  title_->setText(QString::fromStdString(t->title));
  line_->setText(task_line(*t, tasks_.now()));
  line_->updateGeometry();  // on one line or two
  line_->setToolTip(over ? QString::fromStdString(t->result) : QString());
  const std::optional<double> f = t->fraction();
  fraction_ = over || !f ? -1 : *f;
  amount_->setText(!over && f ? percent_text(*f) : QString());
  amount_->setVisible(!amount_->text().isEmpty());
  mark_->setVisible(moving);
  icon_->setVisible(!moving);
  const int px = icon_px(IconSize::Row);
  if (card_) {
    // Its kind, in its state's color; the chip says how it ended.
    const char* tone = over || t->state == TaskState::Paused ? task_look(t->state).color : "ui.ai";
    set_label_icon(icon_, task_icon(t->kind), px, tone);
    state_->set_text(task_state_text(t->state).toLower());
    state_->set_tone(t->state == TaskState::Succeeded ? Tone::Success : t->state == TaskState::Failed ? Tone::Error : Tone::Neutral);
    amount_->hide();
    // Ended with nothing to say: the chip says how, the line when.
    if (over && t->result.empty()) line_->setText(tr("Ended %1").arg(ago(tasks_.now() - t->ended)));
  } else if (!moving) {
    const TaskLook look = task_look(t->state);
    set_label_icon(icon_, look.icon, px, look.color);
  }
  state_->setVisible(card_ && over);
  pause_->setVisible(!over && t->can_pause);
  pause_->setIcon(icon(t->state == TaskState::Paused ? "play" : "pause", "ui.icon"));
  pause_->setToolTip(t->state == TaskState::Paused ? tr("Resume") : tr("Pause"));
  pause_->setEnabled(t->asked == TaskAsked::Nothing);
  stop_->setVisible(!over && t->can_cancel);
  stop_->setEnabled(t->asked != TaskAsked::Stop);
  dismiss_->setVisible(over && !card_);  // a card goes with Clear Finished
  action_->setVisible(over && !t->action.empty());
  action_->setText(QString::fromStdString(t->action));
  update();
}

void TaskRow::paintEvent(QPaintEvent*) {
  if (card_) {
    // The card: outlined in the AI's color while it runs; its bar under its line.
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const Task* t = tasks_.find(id_);
    const bool running = t != nullptr && !is_over(t->state);
    const QColor panel = token("ui.panel", this, QPalette::Base);
    const double r = current_radii().card;
    p.setPen(QPen(running ? blend(token("ui.ai", this, QPalette::Highlight), panel, 0.55) : token("ui.border", this, QPalette::Mid), 1));
    p.setBrush(Qt::NoBrush);
    p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
    if (fraction_ >= 0) {
      const QRect line = line_->geometry();
      const int right = width() - space(Space::M);
      paint_bar(p, QRectF(line.left(), line.bottom() + space(Space::S), std::max(1, right - line.left()), 4), fraction_, token("ui.ai", this, QPalette::Highlight),
                token("ui.tab_active", this, QPalette::Mid));
    }
    return;
  }
  QPainter p(this);
  // In the Tasks panel one is chosen, its log under it, and the keyboard goes from row to row.
  if (const bool chosen = property("chosen").toBool(); chosen || hasFocus()) {
    p.setRenderHint(QPainter::Antialiasing);
    const double r = current_radii().control;
    p.setPen(hasFocus() ? QPen(token("ui.focus_border", this, QPalette::Highlight), 1) : QPen(Qt::NoPen));
    p.setBrush(chosen ? QBrush(chosen_row_fill(this)) : QBrush(Qt::NoBrush));
    p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
    p.setRenderHint(QPainter::Antialiasing, false);
  }
  if (fraction_ < 0) return;
  const QRect title = title_->geometry();
  const int right = stop_->isVisible() ? stop_->geometry().right() : amount_->geometry().right();
  const double y = title.bottom() + space(Space::XS);
  paint_bar(p, QRectF(title.left(), y, std::max(1, right - title.left()), 3), fraction_, token("ui.accent", this, QPalette::Highlight),
            token("ui.control_border", this, QPalette::Mid));
}

// --- Popover contents ---------------------------------------------------------------------

namespace {

/// The list of every task, for the status bar's chip: running first, then those over, each a
/// row; Clear finished and the Tasks panel at the foot.
class TaskList : public QWidget {
 public:
  TaskList(TaskRegistry& tasks, std::function<void()> open_panel, QWidget* parent) : QWidget(parent), tasks_(tasks) {
    setObjectName(QStringLiteral("TaskList"));
    setFixedWidth(kListWidth);
    auto* v = new QVBoxLayout(this);
    v->setContentsMargins(0, 0, 0, 0);
    v->setSpacing(0);
    auto* head = new QHBoxLayout;
    head->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::XS));
    head->addWidget(text_label(tr("Tasks"), TextRole::Strong, "TaskListTitle", this));
    head->addStretch();
    summary_ = text_label(QString(), TextRole::Small, "TaskListSummary", this);
    summary_->setProperty("quiet", true);
    head->addWidget(summary_);
    v->addLayout(head);
    scroll_ = new QScrollArea(this);
    scroll_->setObjectName(QStringLiteral("TaskListScroll"));
    scroll_->setFrameShape(QFrame::NoFrame);
    scroll_->setWidgetResizable(true);
    scroll_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    rows_ = new QWidget(scroll_);
    rows_->setObjectName(QStringLiteral("TaskListRows"));
    rows_layout_ = new QVBoxLayout(rows_);
    rows_layout_->setContentsMargins(space(Space::XS), 0, space(Space::XS), 0);
    rows_layout_->setSpacing(0);
    rows_layout_->addStretch();
    scroll_->setWidget(rows_);
    v->addWidget(scroll_, 1);
    empty_ = text_label(tr("Nothing is running"), TextRole::Small, "TaskListEmpty", this);
    empty_->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::M));
    v->addWidget(empty_);
    auto* foot = new QHBoxLayout;
    foot->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::S));
    clear_ = new QPushButton(tr("Clear finished"), this);
    clear_->setObjectName(QStringLiteral("TaskListClear"));
    clear_->setProperty("quiet", true);
    auto* panel = new QPushButton(tr("Open Tasks panel"), this);
    panel->setObjectName(QStringLiteral("TaskListPanel"));
    panel->setProperty("quiet", true);
    foot->addWidget(clear_);
    foot->addStretch();
    foot->addWidget(panel);
    v->addLayout(foot);
    connect(clear_, &QPushButton::clicked, this, [this] { tasks_.dismiss_over(); });
    connect(panel, &QPushButton::clicked, this, [this, open_panel = std::move(open_panel)] {
      if (QWidget* w = window()) w->close();
      if (open_panel) open_panel();
    });
    subscription_ = tasks_.subscribe([this](TaskRegistry::Id, TaskRegistry::Change) { coalesce_->start(); });
    coalesce_ = new QTimer(this);
    coalesce_->setSingleShot(true);
    coalesce_->setInterval(80);
    connect(coalesce_, &QTimer::timeout, this, [this] { refresh(); });
    tick_ = new QTimer(this);  // times move on
    tick_->setInterval(1000);
    connect(tick_, &QTimer::timeout, this, [this] { refresh(); });
    tick_->start();
    refresh();
  }

  void refresh() {
    const std::vector<const Task*> list = tasks_.tasks();
    // The rows as the list is: new ones made, gone ones dropped, all in order.
    std::map<TaskRegistry::Id, TaskRow*> had;
    for (TaskRow* r : rows_->findChildren<TaskRow*>(Qt::FindDirectChildrenOnly)) had.emplace(r->id(), r);
    int index = 0, over = 0;
    for (const Task* t : list) {
      over += is_over(t->state) ? 1 : 0;
      TaskRow* row = nullptr;
      if (auto it = had.find(t->id); it != had.end()) {
        row = it->second;
        had.erase(it);
        row->refresh();
      } else {
        row = new TaskRow(tasks_, t->id, rows_);
      }
      rows_layout_->removeWidget(row);
      rows_layout_->insertWidget(index++, row);
      row->show();
    }
    for (auto& [id, row] : had) delete row;
    summary_->setText(state_counts(list));
    empty_->setVisible(list.empty());
    scroll_->setVisible(!list.empty());
    clear_->setEnabled(over > 0);
    int h = 0;
    const int wide = kListWidth - 2 * space(Space::XS);
    for (TaskRow* r : rows_->findChildren<TaskRow*>(Qt::FindDirectChildrenOnly)) h += r->hasHeightForWidth() ? r->heightForWidth(wide) : r->sizeHint().height();
    scroll_->setFixedHeight(std::min(h, 420));
    if (QWidget* top = window(); top != nullptr && top != this) top->adjustSize();
  }

 private:
  TaskRegistry& tasks_;
  TaskRegistry::Subscription subscription_;
  QLabel* summary_ = nullptr;
  QLabel* empty_ = nullptr;
  QScrollArea* scroll_ = nullptr;
  QWidget* rows_ = nullptr;
  QVBoxLayout* rows_layout_ = nullptr;
  QPushButton* clear_ = nullptr;
  QTimer* coalesce_ = nullptr;
  QTimer* tick_ = nullptr;
};

/// The analysis pill's popover: the program's analysis, its steps with their times, Pause,
/// Stop, and the list of tasks; or how the last one went, Analyze and its options.
class AnalysisCard : public QWidget {
 public:
  AnalysisCard(TaskRegistry& tasks, const AnalysisPill& pill, AnalysisPill::Actions actions, QWidget* parent)
      : QWidget(parent), tasks_(tasks), pill_(pill) {
    setObjectName(QStringLiteral("AnalysisCard"));
    setFixedWidth(kListWidth - 40);
    auto* v = new QVBoxLayout(this);
    v->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
    v->setSpacing(space(Space::XS));
    auto* head = new QHBoxLayout;
    head->addWidget(text_label(tr("Analysis"), TextRole::Strong, "AnalysisCardTitle", this));
    head->addStretch();
    time_ = text_label(QString(), TextRole::Small, "AnalysisCardTime", this);
    head->addWidget(time_);
    v->addLayout(head);
    state_ = text_label(QString(), TextRole::Small, "AnalysisCardState", this);
    state_->setTextFormat(Qt::PlainText);
    state_->setWordWrap(true);
    v->addWidget(state_);
    bar_ = new QWidget(this);
    bar_->setFixedHeight(3);
    bar_->installEventFilter(this);
    v->addWidget(bar_);
    steps_ = new QVBoxLayout;
    steps_->setSpacing(metrics::tight);
    v->addLayout(steps_);
    auto* foot = new QHBoxLayout;
    foot->setContentsMargins(0, space(Space::XS), 0, 0);
    pause_ = new QPushButton(this);
    pause_->setObjectName(QStringLiteral("AnalysisPause"));
    stop_ = new QPushButton(tr("Stop"), this);
    stop_->setObjectName(QStringLiteral("AnalysisStop"));
    stop_->setProperty("quiet", true);
    analyze_ = new QPushButton(tr("Analyze"), this);
    analyze_->setObjectName(QStringLiteral("AnalysisAnalyze"));
    analyze_->setProperty("primary", true);
    options_ = new QPushButton(tr("Options…"), this);
    options_->setObjectName(QStringLiteral("AnalysisOptions"));
    auto* open = new QPushButton(tr("Open Tasks panel"), this);
    open->setObjectName(QStringLiteral("AnalysisOpenTasks"));
    open->setProperty("quiet", true);
    foot->addWidget(pause_);
    foot->addWidget(stop_);
    foot->addWidget(analyze_);
    foot->addWidget(options_);
    foot->addStretch();
    foot->addWidget(open);
    v->addLayout(foot);
    connect(pause_, &QPushButton::clicked, this, [this] {
      if (const Task* t = pill_.task()) {
        if (t->state == TaskState::Paused) {
          tasks_.resume(t->id);
        } else {
          tasks_.pause(t->id);
        }
      }
    });
    connect(stop_, &QPushButton::clicked, this, [this] {
      if (const Task* t = pill_.task()) tasks_.cancel(t->id);
    });
    const auto runs = [this](QPushButton* button, std::function<void()> act) {
      connect(button, &QPushButton::clicked, this, [this, act = std::move(act)] {
        if (QWidget* w = window()) w->close();
        if (act) act();
      });
    };
    runs(analyze_, std::move(actions.analyze));
    runs(options_, std::move(actions.options));
    runs(open, std::move(actions.open_tasks));
    subscription_ = tasks_.subscribe([this](TaskRegistry::Id, TaskRegistry::Change) { coalesce_->start(); });
    coalesce_ = new QTimer(this);
    coalesce_->setSingleShot(true);
    coalesce_->setInterval(80);
    connect(coalesce_, &QTimer::timeout, this, [this] { refresh(); });
    tick_ = new QTimer(this);
    tick_->setInterval(1000);
    connect(tick_, &QTimer::timeout, this, [this] { refresh(); });
    tick_->start();
    refresh();
  }

  void refresh() {
    const Task* t = pill_.task();
    const TaskClock::time_point now = tasks_.now();
    const bool going = t != nullptr && !is_over(t->state);
    fraction_ = -1;
    if (t == nullptr) {
      time_->clear();
      state_->setText(pill_.look() == AnalysisPill::Look::Analyzed ? tr("%1 has been analyzed.").arg(pill_.program())
                                                                   : tr("%1 hasn't been analyzed. You can read on while it runs.").arg(pill_.program()));
    } else if (going) {
      time_->setText(task_duration(t->time(now)));
      const TaskStep* step = t->current_step();
      // What it's at is the last of the steps below; once asked to stop or pause, that it will.
      const QString asked = asked_text(*t);
      state_->setText(!asked.isEmpty()                   ? asked
                      : t->state == TaskState::Paused ? tr("Paused between two steps. Edits still go ahead.")
                      : step != nullptr               ? tr("Analyzing %1").arg(pill_.program())
                                                      : tr("Starting"));
      if (const auto f = t->fraction()) fraction_ = *f;
    } else {
      time_->setText(task_duration(t->time(now)));
      state_->setText(t->state == TaskState::Succeeded ? tr("Finished %1.").arg(ago(now - t->ended))
                      : t->state == TaskState::Canceled ? tr("Stopped %1.").arg(ago(now - t->ended))
                                                         : tr("Failed: %1").arg(QString::fromStdString(t->result)));
    }
    bar_->setVisible(going);
    bar_->update();
    // The steps, the latest last.
    while (QLayoutItem* item = steps_->takeAt(0)) {
      delete item->widget();
      delete item->layout();
      delete item;
    }
    if (t != nullptr) {
      const auto n = static_cast<int>(t->steps.size());
      if (n > kStepsShown) {
        steps_->addWidget(text_label(tr("%n earlier step(s)", "", n - kStepsShown), TextRole::Small, "AnalysisEarlier", this));
      }
      for (int i = std::max(0, n - kStepsShown); i < n; ++i) {
        const TaskStep& s = t->steps[static_cast<std::size_t>(i)];
        auto* row = new QWidget(this);
        row->setObjectName(QStringLiteral("AnalysisStep"));
        auto* h = new QHBoxLayout(row);
        h->setContentsMargins(0, 0, 0, 0);
        h->setSpacing(space(Space::S));
        const bool current = !s.over && going;
        // Its mark, in a column as wide for every step: done, being done, resting, or cut short.
        auto* moving = new ProgressMark(row);
        const int column = moving->sizeHint().width();
        if (current && !s.resting) {
          h->addWidget(moving);
        } else {
          delete moving;
          auto* mark = new QLabel(row);
          mark->setObjectName(s.cut ? QStringLiteral("AnalysisStepCut") : QStringLiteral("AnalysisStepMark"));
          mark->setFixedWidth(column);
          mark->setAlignment(Qt::AlignCenter);
          const int px = icon_px(IconSize::Chip);
          const TaskLook look = current ? task_look(TaskState::Paused) : s.cut ? task_look(t->state) : TaskLook{"check", "ui.success"};
          set_label_icon(mark, look.icon, px, look.color);
          h->addWidget(mark);
        }
        auto* name = new GivingLabel(QString::fromStdString(s.name), Qt::ElideRight, row);
        name->setObjectName(current ? QStringLiteral("AnalysisStepCurrent") : QStringLiteral("AnalysisStepName"));
        name->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        set_text_role(name, TextRole::Small);
        h->addWidget(name, 1);
        const QString amount = current && s.total > 0 ? QStringLiteral("%1 / %2").arg(s.done).arg(s.total) : task_duration(s.time(now));
        h->addWidget(text_label(amount, TextRole::Small, "AnalysisStepTime", row));
        steps_->addWidget(row);
      }
    }
    pause_->setVisible(going && t->can_pause);
    pause_->setText(going && t->state == TaskState::Paused ? tr("Resume") : tr("Pause"));
    pause_->setEnabled(going && t->asked == TaskAsked::Nothing);
    stop_->setVisible(going && t->can_cancel);
    stop_->setEnabled(going && t->asked != TaskAsked::Stop);
    analyze_->setVisible(!going && pill_.look() != AnalysisPill::Look::Analyzed);
    options_->setVisible(analyze_->isVisibleTo(this));
    if (QWidget* top = window(); top != nullptr && top != this) top->adjustSize();
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (watched == bar_ && event->type() == QEvent::Paint) {
      if (fraction_ < 0) return true;  // no count to show: its room is kept, so nothing moves when one comes
      QPainter p(bar_);
      paint_bar(p, QRectF(bar_->rect()), fraction_, token("ui.accent", this, QPalette::Highlight), token("ui.control_border", this, QPalette::Mid));
      return true;
    }
    return QWidget::eventFilter(watched, event);
  }

 private:
  TaskRegistry& tasks_;
  const AnalysisPill& pill_;
  TaskRegistry::Subscription subscription_;
  QLabel* time_ = nullptr;
  QLabel* state_ = nullptr;
  QWidget* bar_ = nullptr;
  QVBoxLayout* steps_ = nullptr;
  QPushButton* pause_ = nullptr;
  QPushButton* stop_ = nullptr;
  QPushButton* analyze_ = nullptr;
  QPushButton* options_ = nullptr;
  QTimer* coalesce_ = nullptr;
  QTimer* tick_ = nullptr;
  double fraction_ = -1;
};

}  // namespace

void paint_pill(QPainter& p, const QRectF& r, const QColor& tone, const QColor& surface, bool hover) {
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(QPen(blend(tone, surface, 0.55), 1));
  p.setBrush(blend(tone, surface, hover ? 0.22 : 0.12));
  p.drawRoundedRect(r.adjusted(0.5, 0.5, -0.5, -0.5), r.height() / 2, r.height() / 2);
}

// --- AnalysisPill -------------------------------------------------------------------------

AnalysisPill::AnalysisPill(TaskRegistry& tasks, QWidget* parent) : QAbstractButton(parent), tasks_(tasks) {
  setObjectName(QStringLiteral("AnalysisPill"));
  setCursor(Qt::PointingHandCursor);
  setFocusPolicy(Qt::NoFocus);
  setFont(role_font(TextRole::Small, font()));
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);  // never cut: it leaves its words out whole (set_short())
  mark_ = new ProgressMark(this);
  mark_->hide();
  show_after_ = new QTimer(this);
  show_after_->setSingleShot(true);
  connect(show_after_, &QTimer::timeout, this, [this] { update_look(); });
  coalesce_ = new QTimer(this);
  coalesce_->setSingleShot(true);
  coalesce_->setInterval(50);
  connect(coalesce_, &QTimer::timeout, this, [this] { update_look(); });
  linger_ = new QTimer(this);
  linger_->setSingleShot(true);
  linger_->setInterval(kAnalyzedShownMs);
  connect(linger_, &QTimer::timeout, this, [this] { update_look(); });
  subscription_ = tasks_.subscribe([this](TaskRegistry::Id id, TaskRegistry::Change) {
    const Task* t = tasks_.find(id);
    if (t == nullptr || (t->kind == TaskKind::Analysis && t->subject == path_)) coalesce_->start();
  });
  connect(this, &QAbstractButton::clicked, this, [this] { open_popover(); });
  hide();
}

void AnalysisPill::set_program(const std::shared_ptr<ProgramDocument>& document) {
  if (const auto had = document_.lock(); had == document) {
    update_look();
    return;
  }
  if (const auto had = document_.lock()) disconnect(had.get(), nullptr, this, nullptr);
  document_ = document;
  path_ = document != nullptr ? document->path().toStdString() : std::string();
  if (document != nullptr) {
    // "Analyzed" is the program's to say: once it has loaded, and once analysis ends.
    connect(document.get(), &ProgramDocument::ready, this, [this] { update_look(); });
    connect(document.get(), &ProgramDocument::analysis_finished, this, [this] { update_look(); });
  }
  if (popover_ != nullptr) popover_->close();
  update_look();
}

QString AnalysisPill::program() const {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  return doc != nullptr ? doc->name() : QString();
}

const Task* AnalysisPill::task() const { return path_.empty() ? nullptr : tasks_.latest(TaskKind::Analysis, path_); }

void AnalysisPill::update_look() {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  Look next = Look::None;
  bool passing = false;  // what it says for a moment, of a program that's analyzed
  fraction_ = -1;
  if (doc != nullptr && doc->loaded()) {
    const bool analyzed = doc->program().option("Program Information", "Analyzed") == "true";
    const Look resting = analyzed ? Look::Analyzed : Look::NotAnalyzed;
    const Task* t = task();
    if (t != nullptr && !is_over(t->state)) {
      const auto ran = std::chrono::duration_cast<std::chrono::milliseconds>(tasks_.now() - t->started).count();
      if (t->state == TaskState::Paused) {
        next = Look::Paused;
      } else if (ran >= kTaskShowAfterMs || look_ == Look::Analyzing) {
        next = Look::Analyzing;
        if (const auto f = t->fraction()) fraction_ = *f;
      } else {
        next = look_ == Look::None ? resting : look_;
        show_after_->start(static_cast<int>(kTaskShowAfterMs - ran));
      }
    } else if (t != nullptr && t->state == TaskState::Failed) {
      next = Look::Failed;
    } else if (t != nullptr && t->state == TaskState::Canceled &&
               (!analyzed || look_ == Look::Analyzing || look_ == Look::Paused || (look_ == Look::Stopped && linger_->isActive()))) {
      next = Look::Stopped;
      passing = analyzed;
    } else {
      next = resting;
      passing = next == Look::Analyzed;
    }
  }
  const bool changed = next != look_;
  // A run that has just ended says so a moment; a program that's analyzed needs no pill.
  if (passing && (look_ == Look::Analyzing || look_ == Look::Paused)) {
    linger_->start();
  } else if (!passing) {
    linger_->stop();
  }
  look_ = next;
  const bool shown = look_ != Look::None && (look_ != Look::Analyzed || linger_->isActive());
  if (!shown && popover_ != nullptr) popover_->close();
  if (shown == isHidden()) {
    setVisible(shown);
    updateGeometry();
  }
  mark_->setVisible(look_ == Look::Analyzing);
  const Task* t = task();
  const TaskStep* step = t != nullptr ? t->current_step() : nullptr;
  setToolTip(look_ == Look::Analyzing && step != nullptr ? tr("%1: %2").arg(label(), QString::fromStdString(step->name))
             : look_ == Look::NotAnalyzed                ? tr("Not analyzed: click to analyze %1").arg(program())
                                                         : label());
  setAccessibleName(label());
  if (changed || label() != laid_out_) updateGeometry();
  laid_out_ = label();
  update();
}

void AnalysisPill::set_short(bool on) {
  if (short_ == on) return;
  short_ = on;
  updateGeometry();
  update();
}

int AnalysisPill::said_width() const { return space(Space::XS) + QFontMetrics(font()).horizontalAdvance(label()); }

int AnalysisPill::spare() const { return isHidden() ? 0 : said_width(); }

QString AnalysisPill::label() const {
  if (const Task* t = task(); t != nullptr && look_ == Look::Analyzing && t->asked != TaskAsked::Nothing) return task_state_text(*t);
  switch (look_) {
    case Look::None: return {};
    case Look::NotAnalyzed: return tr("Not analyzed");
    case Look::Analyzing: return tr("Analyzing");
    case Look::Paused: return tr("Paused");
    case Look::Stopped: return tr("Analysis stopped");
    case Look::Failed: return tr("Analysis failed");
    case Look::Analyzed: return tr("Analyzed");
  }
  return {};
}

QSize AnalysisPill::sizeHint() const {
  const QFontMetrics fm(font());
  const int h = fm.height() + 2 * space(Space::XS);
  const int lead = look_ == Look::Analyzing ? mark_->sizeHint().width() : icon_px(IconSize::Chip);
  return {space(Space::S) + lead + (short_ ? 0 : said_width()) + space(Space::S), h};
}

void AnalysisPill::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const char* tone = "ui.mid";
  const char* glyph = "circle-dashed";
  switch (look_) {
    case Look::Analyzed: tone = "ui.success"; glyph = "activity"; break;
    case Look::Analyzing: tone = "ui.accent"; glyph = nullptr; break;
    case Look::Paused: tone = "ui.warning"; glyph = "pause"; break;
    case Look::Stopped: tone = "ui.secondary_text"; glyph = "circle-slash"; break;
    case Look::Failed: tone = "ui.error"; glyph = "triangle-alert"; break;
    case Look::NotAnalyzed:
    case Look::None: break;
  }
  const QColor color = token(tone, this, QPalette::Mid);
  const QColor surface = token("ui.window", this, QPalette::Window);
  const QRectF r(rect());
  paint_pill(p, r, color, surface, hover_);
  if (look_ == Look::Analyzing && fraction_ > 0) {
    // How far it is fills the pill itself, once there's a count of it.
    p.save();
    QPainterPath shape;
    shape.addRoundedRect(r, r.height() / 2, r.height() / 2);
    p.setClipPath(shape);
    p.fillRect(QRectF(r.left(), r.top(), r.width() * std::min(1.0, fraction_), r.height()), blend(color, surface, 0.25));
    p.restore();
  }
  const int px = icon_px(IconSize::Chip);
  const QRect lead(space(Space::S), (height() - px) / 2, glyph != nullptr ? px : mark_->sizeHint().width(), px);
  if (glyph != nullptr) {
    p.drawPixmap(lead, ui::icon(glyph, tone).pixmap(QSize(px, px), devicePixelRatioF()));
  } else {
    const QSize m = mark_->sizeHint();
    mark_->setGeometry(lead.center().x() - m.width() / 2, (height() - m.height()) / 2, m.width(), m.height());
  }
  p.setPen(look_ == Look::NotAnalyzed ? token("ui.text", this, QPalette::WindowText) : color);
  p.setFont(font());
  if (short_) return;
  const int text_x = lead.right() + 1 + space(Space::XS);
  p.drawText(QRect(text_x, 0, fontMetrics().horizontalAdvance(label()) + 1, height()), Qt::AlignLeft | Qt::AlignVCenter, label());
}

void AnalysisPill::enterEvent(QEnterEvent* event) {
  QAbstractButton::enterEvent(event);
  hover_ = true;
  update();
}

void AnalysisPill::leaveEvent(QEvent* event) {
  QAbstractButton::leaveEvent(event);
  hover_ = false;
  update();
}

void AnalysisPill::open_popover() {
  if (popover_ != nullptr) {
    popover_->close();
    return;
  }
  popover_ = new Popover(this);
  popover_->setObjectName(QStringLiteral("AnalysisPopover"));
  popover_->body()->addWidget(new AnalysisCard(tasks_, *this, actions_, popover_));
  popover_->open_at(this, Qt::AlignRight);
}

// --- TasksChip ----------------------------------------------------------------------------

TasksChip::TasksChip(TaskRegistry& tasks, QWidget* parent) : StatusSegment(parent), tasks_(tasks) {
  setObjectName(QStringLiteral("TasksChip"));
  mark_ = new ProgressMark(this);
  mark_->hide();
  coalesce_ = new QTimer(this);
  coalesce_->setSingleShot(true);
  coalesce_->setInterval(80);
  connect(coalesce_, &QTimer::timeout, this, [this] { update_state(); });
  subscription_ = tasks_.subscribe([this](TaskRegistry::Id, TaskRegistry::Change) { coalesce_->start(); });
  connect(this, &QAbstractButton::clicked, this, [this] { open_list(); });
  update_state();
}

TasksChip::Counts TasksChip::counts() const {
  Counts c;
  const TaskClock::time_point now = tasks_.now();
  for (const Task* t : tasks_.tasks()) {
    if (is_over(t->state)) {
      // What went well is said a moment, then it's the Tasks panel's; what didn't, until its
      // list has been looked at.
      const auto ago = std::chrono::duration_cast<std::chrono::milliseconds>(now - t->ended).count();
      const bool bad = t->state == TaskState::Failed || t->warned;
      if (bad ? t->id <= seen_ : ago >= kDoneShownMs) continue;
      ++(t->state == TaskState::Failed ? c.failed : t->state == TaskState::Canceled ? c.stopped : t->warned ? c.warned : c.done);
      if (!bad) c.soon = std::min(c.soon, static_cast<int>(kDoneShownMs - ago));
    } else if (now - t->queued >= std::chrono::milliseconds(kTaskShowAfterMs)) {
      ++(t->state == TaskState::Paused ? c.paused : c.going);  // one only just started shows once it has run a moment
    } else {
      c.soon = std::min(c.soon, static_cast<int>(kTaskShowAfterMs - std::chrono::duration_cast<std::chrono::milliseconds>(now - t->queued).count()));
    }
  }
  return c;
}

QString TasksChip::label() const {
  const Counts c = counts();
  if (const int unfinished = c.going + c.paused; unfinished > 0) {
    const Task* busiest = tasks_.busiest();
    QString text = busiest != nullptr ? QString::fromStdString(busiest->title) : tr("%n task(s)", "", unfinished);
    if (c.going == 0) text = tr("Paused: %1").arg(text);
    if (busiest != nullptr) {
      if (const auto f = busiest->fraction()) text += QLatin1Char(' ') + percent_text(*f);
    }
    if (unfinished > 1) text += QStringLiteral(" · +%1").arg(unfinished - 1);
    return text;
  }
  if (c.failed > 0) return task_count_text(TaskState::Failed, c.failed);
  if (c.warned > 0) return tr("%n warning(s)", "", c.warned);
  QStringList over;
  if (c.done > 0) over << task_count_text(TaskState::Succeeded, c.done);
  if (c.stopped > 0) over << task_count_text(TaskState::Canceled, c.stopped);
  return over.join(QStringLiteral(" · "));
}

void TasksChip::update_state() {
  const Counts c = counts();
  going_ = c.going > 0;
  look_ = c.paused > 0   ? task_look(TaskState::Paused)
          : c.failed > 0 ? task_look(TaskState::Failed)
          : c.warned > 0 ? TaskLook{"triangle-alert", "ui.warning"}
          : c.done > 0   ? task_look(TaskState::Succeeded)
                         : task_look(TaskState::Canceled);
  mark_->setVisible(going_);
  any_ = c.going + c.paused + c.failed + c.warned + c.stopped + c.done > 0;
  refresh_shown();
  setToolTip(label().isEmpty() ? tr("Tasks: what runs, and what came of it") : label() + QLatin1Char('\n') + tr("Show the tasks"));
  if (c.soon < kNotSoon) QTimer::singleShot(c.soon + 10, this, [this] { update_state(); });
  updateGeometry();
  update();
}

QSize TasksChip::sizeHint() const {
  const QFontMetrics fm(font());
  const QString text = fm.elidedText(label(), Qt::ElideRight, 260);
  const int line = divided() ? metrics::hairline + metrics::tight : 0;
  const int lead = going_ ? mark_->sizeHint().width() : icon_px(IconSize::Chip);
  return {line + space(Space::S) + lead + space(Space::XS) + ui::words_width(text, font()) + space(Space::S), StatusSegment::sizeHint().height()};
}

void TasksChip::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  paint_frame(p);
  const QRect r = inner();
  const int px = icon_px(IconSize::Chip);
  // The mark while it goes is wider than an icon: the words start after it.
  const QRect lead(r.left(), (height() - px) / 2, going_ ? mark_->sizeHint().width() : px, px);
  if (!going_) {
    p.drawPixmap(lead, ui::icon(look_.icon, look_.color).pixmap(QSize(px, px), devicePixelRatioF()));
  } else {
    const QSize m = mark_->sizeHint();
    mark_->setGeometry(lead.center().x() - m.width() / 2, (height() - m.height()) / 2, m.width(), m.height());
  }
  p.setPen(token("ui.status_text", this, QPalette::WindowText));
  const QFontMetrics fm(font());
  const int x = lead.right() + 1 + space(Space::XS);
  p.drawText(QRect(x, 0, r.right() + 1 - x, height()), Qt::AlignLeft | Qt::AlignVCenter, fm.elidedText(label(), Qt::ElideRight, r.right() + 1 - x));
}

void TasksChip::open_list() {
  if (popover_ != nullptr) {
    popover_->close();
    return;
  }
  // Looked at: what failed is known now.
  for (const Task* t : tasks_.tasks()) seen_ = std::max(seen_, t->id);
  coalesce_->start();
  popover_ = new Popover(this);
  popover_->setObjectName(QStringLiteral("TasksPopover"));
  popover_->body()->addWidget(new TaskList(tasks_, open_panel_, popover_));
  popover_->open_at(this, Qt::AlignRight);
}

}  // namespace geryon::ui
