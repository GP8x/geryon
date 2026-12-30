#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/probe.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/runs_view.hh"

#include <QToolButton>
#include <QMenu>
#include <QPointer>
#include <QKeyEvent>
#include <QApplication>
#include <QBoxLayout>
#include <QDateTime>
#include <QEvent>
#include <QGridLayout>
#include <QHelpEvent>
#include <QLabel>
#include <QPen>
#include <QLocale>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QStyle>
#include <QTimer>

#include <algorithm>
#include <chrono>
#include <set>

#include <nlohmann/json.hpp>

#include "geryon/ai/actions.hh"
#include "geryon/ai/batch.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/help_dialogs.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/review_list.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"

#include "chat_tools.hh"
#include "giving_label.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

QString q(const std::string& s) { return QString::fromStdString(s); }

QColor token(std::string_view name, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w->palette().color(fallback);
}

/// A cell's color by its state.
std::string_view cell_token(CellState s) {
  switch (s) {
    case CellState::Failed: return "ui.error";
    case CellState::InFlight: return "ui.ai";
    case CellState::Done: return "ui.success";
    case CellState::Waiting: break;
  }
  return "ui.border";
}

/// The local day of a time the sidecar keeps ("2026-12-18T07:00:00Z"), as a Julian day number.
std::int64_t local_day(const std::string& iso) {
  const QDateTime t = QDateTime::fromString(q(iso), Qt::ISODate);
  return t.isValid() ? t.toLocalTime().date().toJulianDay() : QDate::currentDate().toJulianDay();
}

/// How long, as a clock reads it: "3:10", "1:02:03".
QString clock_text(std::chrono::seconds d) {
  const auto s = std::max<std::int64_t>(d.count(), 0);
  if (s >= 3600) return QStringLiteral("%1:%2:%3").arg(s / 3600).arg(s / 60 % 60, 2, 10, QLatin1Char('0')).arg(s % 60, 2, 10, QLatin1Char('0'));
  return QStringLiteral("%1:%2").arg(s / 60).arg(s % 60, 2, 10, QLatin1Char('0'));
}

/// About how long, for what's left: "~40 s", "~6 min", "~2 h".
QString about_text(std::chrono::seconds d) {
  const auto s = d.count();
  if (s < 60) return QObject::tr("~%1 s").arg(std::max<std::int64_t>(s, 1));
  if (s < 3600) return QObject::tr("~%1 min").arg((s + 30) / 60);
  return QObject::tr("~%1 h").arg((s + 1800) / 3600);
}

QLabel* dim(const QString& text, QWidget* parent) {
  auto* l = new QLabel(text, parent);
  l->setForegroundRole(QPalette::PlaceholderText);
  return l;
}

/// A legend's entry: its cells' color, and how many.
QWidget* legend(CellState state, const QString& text, QWidget* parent) {
  auto* w = new QWidget(parent);
  auto* h = new QHBoxLayout(w);
  h->setContentsMargins(0, 0, 0, 0);
  h->setSpacing(metrics::bar_margin);
  auto* mark = new QLabel(w);
  const auto fill = [mark, state] {
    const qreal dpr = mark->devicePixelRatioF();
    const int side = metrics::page_margin;
    QPixmap swatch(QSize(side, side) * dpr);
    swatch.setDevicePixelRatio(dpr);
    swatch.fill(Qt::transparent);
    QPainter p(&swatch);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(token(cell_token(state), mark, QPalette::Mid));
    p.drawRoundedRect(QRectF(0, 0, side, side), metrics::tight, metrics::tight);
    p.end();
    mark->setPixmap(swatch);
  };
  fill();
  if (ThemeManager* tm = ThemeManager::instance()) QObject::connect(tm, &ThemeManager::changed, mark, fill);  // a picture doesn't follow the theme by itself
  h->addWidget(mark);
  auto* said = new QLabel(text, w);
  said->setObjectName(QStringLiteral("RunCount"));
  h->addWidget(said);
  return w;
}

/// A label that elides its text to fit as it paints: its text() stays whole, and says it all as
/// a tooltip when it doesn't fit.
class ElidedLabel : public QLabel {
 public:
  explicit ElidedLabel(QWidget* parent) : QLabel(parent) { setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, QLabel::minimumSizeHint().height()}; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    const QRect r = contentsRect();
    const QString shown = fontMetrics().elidedText(text(), Qt::ElideRight, r.width());
    setToolTip(shown == text() ? QString() : text());
    p.setPen(palette().color(foregroundRole()));
    p.drawText(r, static_cast<int>(alignment() | Qt::AlignVCenter), shown);
  }
};

/// How long between two times the sidecar keeps.
std::chrono::seconds between(const std::string& from, const std::string& to) {
  const QDateTime a = QDateTime::fromString(q(from), Qt::ISODate);
  const QDateTime b = QDateTime::fromString(q(to), Qt::ISODate);
  return std::chrono::seconds(a.isValid() && b.isValid() ? a.secsTo(b) : 0);
}

/// An agent's steps, a line joining their marks (each row's first, at its left).
class StepRail : public QWidget {
 public:
  using QWidget::QWidget;

 protected:
  void paintEvent(QPaintEvent*) override {
    std::vector<QRect> rows;
    for (QWidget* w : findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly)) {
      if (w->isVisible()) rows.push_back(w->geometry());
    }
    if (rows.size() < 2) return;
    std::ranges::sort(rows, {}, &QRect::top);
    const ThemeManager* tm = ThemeManager::instance();
    QPainter p(this);
    p.setPen(QPen(tm != nullptr ? tm->color("ui.control_border") : palette().color(QPalette::Mid), metrics::hairline));
    const int x = metrics::icon / 2;
    const int gap = metrics::tight;
    for (std::size_t k = 0; k + 1 < rows.size(); ++k) {
      const int from = rows[k].center().y() + metrics::icon / 2 + gap;
      const int to = rows[k + 1].center().y() - metrics::icon / 2 - gap;
      if (to > from) p.drawLine(x, from, x, to);
    }
  }
};

/// An agent's step: how it went, in words, what it's about as chips.
QWidget* step_row(const StepLine& e, const QFont& code, QWidget* parent) {
  auto* row = new QWidget(parent);
  row->setObjectName(QStringLiteral("RunStep"));
  auto* h = new QHBoxLayout(row);
  h->setContentsMargins(0, 0, 0, 0);
  h->setSpacing(space(Space::XS));
  auto* mark = new QLabel(row);
  const bool running = e.state == StepState::Running, failed = e.state == StepState::Failed;
  set_label_icon(mark, running ? "loader" : failed ? "circle-x" : "circle-check", metrics::icon, running ? "ui.ai" : failed ? "ui.error" : "ui.success");
  h->addWidget(mark);
  h->addSpacing(metrics::tight);
  auto* words = new GivingRow(space(Space::XS), GivingRow::Cut::Words, row);
  say_step(*words, e, code, {}, "RunStepText");
  h->addWidget(words);
  h->addStretch(1);
  return row;
}

constexpr int kCell = 8;  ///< a cell's side, px
constexpr int kGap = 3;   ///< between cells, px

}  // namespace

// ---- BatchGrid ----

namespace {

/// What a batch over its limit is offered on top of what it has spent: its limit again, or one
/// function's worth where that's more, so it always gets somewhere.
std::int64_t more_tokens(const ai::BatchState& b) {
  const std::int64_t spent = static_cast<std::int64_t>(b.usage.prompt_tokens) + b.usage.completion_tokens;
  return std::max(b.max_tokens, spent / std::max<std::int64_t>(1, static_cast<std::int64_t>(b.done.size())) + 1);
}
double more_cost(const ai::BatchState& b) { return std::max(b.max_cost, b.cost / static_cast<double>(std::max<std::size_t>(1, b.done.size()))); }

/// A function's entry as the listing writes it, where its program is open; else as a batch keeps it.
QString entry_words(const Workspace& workspace, const std::string& program, const std::string& entry) {
  for (const auto& doc : workspace.open_documents()) {
    if (doc->path() != q(program) || !doc->loaded()) continue;
    if (const auto at = changeset::parse_address(doc->program(), entry)) return q(program::ghidra_address_string(*at));
  }
  return q(entry);
}

/// The limit a batch stopped at, in words.
QString limit_words(const ai::BatchState& b) {
  if (b.max_cost > 0 && b.why == "the cost cap") return QObject::tr("its cost limit (%1)").arg(q(ai::cost_text(b.max_cost)));
  if (b.max_tokens > 0) return QObject::tr("its token limit (%1)").arg(short_count(b.max_tokens));
  return q(b.why);
}

}  // namespace

BatchGrid::BatchGrid(QWidget* parent) : QWidget(parent) {
  setMouseTracking(true);
  setFocusPolicy(Qt::StrongFocus);
  setAccessibleName(tr("The batch's functions: arrows move, Enter opens one"));
  setObjectName(QStringLiteral("RunGrid"));
  setMouseTracking(true);
  QSizePolicy policy(QSizePolicy::Expanding, QSizePolicy::Preferred);
  policy.setHeightForWidth(true);
  setSizePolicy(policy);
}

void BatchGrid::set_cells(std::vector<GridCell> cells, std::function<QString(const GridCell&)> describe) {
  const bool grew = cells.size() != cells_.size();
  cells_ = std::move(cells);
  describe_ = std::move(describe);
  if (grew) updateGeometry();
  update();
}

int BatchGrid::columns(int width) const { return std::max(1, (width + kGap) / (kCell + kGap)); }

int BatchGrid::heightForWidth(int width) const {
  if (cells_.empty()) return 0;
  const int cols = columns(width);
  const int rows = (static_cast<int>(cells_.size()) + cols - 1) / cols;
  return rows * (kCell + kGap) - kGap;
}

QSize BatchGrid::sizeHint() const { return {space(Space::XL) * 12, heightForWidth(space(Space::XL) * 12)}; }

QSize BatchGrid::minimumSizeHint() const { return {kCell, cells_.empty() ? 0 : kCell}; }

QRect BatchGrid::cell_rect(std::size_t i) const {
  const int cols = columns(width());
  const int n = static_cast<int>(i);
  return {(n % cols) * (kCell + kGap), (n / cols) * (kCell + kGap), kCell, kCell};
}

std::optional<std::size_t> BatchGrid::cell_at(QPoint at) const {
  if (at.x() < 0 || at.y() < 0) return std::nullopt;
  const int cols = columns(width());
  const int col = at.x() / (kCell + kGap);
  const int row = at.y() / (kCell + kGap);
  if (col >= cols || at.x() % (kCell + kGap) >= kCell || at.y() % (kCell + kGap) >= kCell) return std::nullopt;
  const auto i = static_cast<std::size_t>(row * cols + col);
  if (i >= cells_.size()) return std::nullopt;
  return i;
}

bool BatchGrid::event(QEvent* event) {
  if (event->type() == QEvent::ToolTip) {
    const auto i = cell_at(static_cast<QHelpEvent*>(event)->pos());
    if (!i || !describe_) event->ignore();
    Tips::show(this, i && describe_ ? describe_(cells_[*i]) : QString(), i ? cell_rect(*i) : QRect());
    return true;
  }
  return QWidget::event(event);
}

void BatchGrid::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  std::map<CellState, QColor> colors;
  for (const CellState s : {CellState::Failed, CellState::InFlight, CellState::Waiting, CellState::Done}) colors[s] = token(cell_token(s), this, QPalette::Mid);
  for (std::size_t i = 0; i < cells_.size(); ++i) {
    p.setBrush(colors[cells_[i].state]);
    p.drawRoundedRect(QRectF(cell_rect(i)), metrics::tight, metrics::tight);
  }
  if (hasFocus() && front_ < static_cast<int>(cells_.size())) {
    const ThemeManager* tm = ThemeManager::instance();
    p.setBrush(Qt::NoBrush);
    p.setPen(tm != nullptr ? tm->color("ui.accent") : palette().color(QPalette::Highlight));
    p.drawRect(cell_rect(static_cast<std::size_t>(front_)).adjusted(-2, -2, 1, 1));
  }
}

void BatchGrid::mouseMoveEvent(QMouseEvent* event) { setCursor(cell_at(event->pos()) ? Qt::PointingHandCursor : Qt::ArrowCursor); }

void BatchGrid::keyPressEvent(QKeyEvent* event) {
  if (cells_.empty()) return QWidget::keyPressEvent(event);
  const int last = static_cast<int>(cells_.size()) - 1, across = columns(width());
  int to = std::clamp(front_, 0, last);
  switch (event->key()) {
    case Qt::Key_Left: to = front_ - 1; break;
    case Qt::Key_Right: to = front_ + 1; break;
    case Qt::Key_Up: to = front_ - across; break;
    case Qt::Key_Down: to = front_ + across; break;
    case Qt::Key_Home: to = 0; break;
    case Qt::Key_End: to = last; break;
    case Qt::Key_Return:
    case Qt::Key_Enter:
    case Qt::Key_Space: Q_EMIT cell_clicked(static_cast<std::size_t>(to)); return;
    default: return QWidget::keyPressEvent(event);
  }
  front_ = std::clamp(to, 0, last);
  if (describe_) Tips::show(this, describe_(cells_[static_cast<std::size_t>(front_)]), cell_rect(static_cast<std::size_t>(front_)));
  update();
}

void BatchGrid::mouseReleaseEvent(QMouseEvent* event) {
  if (event->button() == Qt::LeftButton) {
    if (const auto i = cell_at(event->position().toPoint())) Q_EMIT cell_clicked(*i);
  }
  QWidget::mouseReleaseEvent(event);
}

// ---- BatchCard ----

BatchCard::BatchCard(AiWork& work, MainWindow& window, const QString& id, QWidget* parent) : QFrame(parent), work_(work), window_(window), id_(id) {
  setObjectName(QStringLiteral("RunCard"));
  setProperty("kind", QStringLiteral("batch"));
  auto* outer = new QVBoxLayout(this);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);
  // What it is, and its controls: a band of its own while it runs.
  auto* head = new QHBoxLayout;
  head->setContentsMargins(space(Space::M), space(Space::S), space(Space::S), space(Space::S));
  head->setSpacing(space(Space::S));
  icon_ = new QLabel(this);
  head->addWidget(icon_);
  // Its whole title, on a second line beside its state and controls where it takes one.
  title_ = new QLabel(this);
  title_->setObjectName(QStringLiteral("RunTitle"));
  title_->setWordWrap(true);
  set_text_role(title_, TextRole::Strong);
  head->addWidget(title_, 1);
  state_ = new Chip(QString(), Tone::Neutral, this);
  state_->setObjectName(QStringLiteral("RunState"));
  head->addWidget(state_);
  pause_ = new QPushButton(this);
  pause_->setObjectName(QStringLiteral("RunPause"));
  pause_->setAutoDefault(false);
  head->addWidget(pause_);
  stop_ = new QPushButton(ui::icon("square"), tr("Stop"), this);
  stop_->setObjectName(QStringLiteral("RunStop"));
  stop_->setAutoDefault(false);
  stop_->setToolTip(tr("Stops it; what it hasn't done can be resumed later"));
  head->addWidget(stop_);
  outer->addLayout(head);
  rule_ = new QFrame(this);
  rule_->setObjectName(QStringLiteral("FormRule"));
  rule_->setFixedHeight(metrics::hairline);
  outer->addWidget(rule_);
  body_ = new QWidget(this);
  auto* col = new QVBoxLayout(body_);
  col->setSpacing(space(Space::M));
  outer->addWidget(body_);
  // Running: every function as a cell, and how many of each.
  grid_ = new BatchGrid(this);
  col->addWidget(grid_);
  counts_ = new QWidget(this);
  auto* counts = new QHBoxLayout(counts_);
  counts->setContentsMargins(0, 0, 0, 0);
  counts->setSpacing(space(Space::L));
  col->addWidget(counts_);
  // Its tokens, its pace and what it has made.
  facts_ = new QWidget(this);
  auto* facts = new QGridLayout(facts_);
  facts->setContentsMargins(0, 0, 0, 0);
  facts->setHorizontalSpacing(space(Space::L));
  facts->setVerticalSpacing(space(Space::XS));
  facts->setColumnStretch(1, 1);
  facts->addWidget(dim(tr("Tokens"), facts_), 0, 0);
  auto* spent = new QHBoxLayout;
  spent->setSpacing(space(Space::S));
  meter_ = new BudgetBar(facts_);
  meter_->setFixedWidth(space(Space::XL) * 7);
  spent->addWidget(meter_);
  tokens_ = new QLabel(facts_);
  tokens_->setObjectName(QStringLiteral("RunTokens"));
  spent->addWidget(tokens_, 1);
  facts->addLayout(spent, 0, 1);
  speed_label_ = dim(tr("Speed"), facts_);
  facts->addWidget(speed_label_, 1, 0);
  speed_ = new QLabel(facts_);
  speed_->setObjectName(QStringLiteral("RunSpeed"));
  facts->addWidget(speed_, 1, 1);
  facts->addWidget(dim(tr("Result"), facts_), 2, 0, Qt::AlignTop);
  result_ = new QLabel(facts_);
  result_->setObjectName(QStringLiteral("RunResult"));
  result_->setWordWrap(true);
  facts->addWidget(result_, 2, 1);
  col->addWidget(facts_);
  // Finished: what it came to, its tokens and how long.
  line_ = new QLabel(this);
  line_->setObjectName(QStringLiteral("RunLine"));
  line_->setWordWrap(true);
  line_->setForegroundRole(QPalette::PlaceholderText);
  col->addWidget(line_);
  meta_ = dim(QString(), this);
  meta_->setObjectName(QStringLiteral("RunMeta"));
  set_text_role(meta_, TextRole::Small);
  col->addWidget(meta_);
  // On as many lines as they need: a sidebar is narrow.
  auto* buttons = new QWidget(this);
  QLayout* footer = flow_layout(buttons);
  raise_ = new QPushButton(this);
  raise_->setObjectName(QStringLiteral("RunRaise"));
  raise_->setProperty("tone", QStringLiteral("ai"));
  raise_->setAutoDefault(false);
  raise_->hide();
  footer->addWidget(raise_);
  connect(raise_, &QPushButton::clicked, this, [this] {
    const ai::BatchState* b = work_.batch(id_);
    if (b == nullptr) return;
    const std::int64_t used = static_cast<std::int64_t>(b->usage.prompt_tokens) + b->usage.completion_tokens;
    raise_budget(b->max_tokens > 0 ? used + more_tokens(*b) : 0, b->max_cost > 0 ? b->cost + more_cost(*b) : 0);
  });
  budget_ = new QPushButton(tr("Set budget…"), this);
  budget_->setObjectName(QStringLiteral("RunBudget"));
  budget_->setProperty("quiet", true);
  budget_->setAutoDefault(false);
  budget_->hide();
  footer->addWidget(budget_);
  connect(budget_, &QPushButton::clicked, this, &BatchCard::ask_budget);
  finish_ = new QPushButton(this);
  finish_->setObjectName(QStringLiteral("RunFinish"));
  finish_->setAutoDefault(false);
  finish_->setToolTip(tr("Ends it here: what it has proposed so far waits in Review"));
  finish_->hide();
  footer->addWidget(finish_);
  connect(finish_, &QPushButton::clicked, this, [this] {
    if (auto done = work_.finish_batch(id_); !done) return notify_error(this, tr("Couldn't end the batch"), q(done.error().message));
    show_review();
  });
  review_ = new QPushButton(tr("Review"), this);
  review_->setObjectName(QStringLiteral("RunReview"));
  review_->setAutoDefault(false);
  footer->addWidget(review_);
  retry_ = new QPushButton(this);
  retry_->setObjectName(QStringLiteral("RunRetry"));
  retry_->setProperty("quiet", true);
  retry_->setAutoDefault(false);
  retry_->setToolTip(tr("Runs the action again on the functions that failed, as a batch of their own"));
  footer->addWidget(retry_);
  raw_ = new QPushButton(tr("Raw events"), this);
  raw_->setObjectName(QStringLiteral("RunRaw"));
  raw_->setProperty("quiet", true);
  raw_->setAutoDefault(false);
  raw_->setToolTip(tr("Each function, its state, its tokens and what it came to, as a table"));
  footer->addWidget(raw_);
  col->addWidget(buttons);

  connect(pause_, &QPushButton::clicked, this, [this] {
    const ai::BatchState* b = work_.batch(id_);
    if (b == nullptr) return;
    if (b->state == ai::BatchState::State::Running) return work_.pause_batch(id_);
    if (auto resumed = work_.resume_batch(id_); !resumed) notify_error(this, tr("Couldn't resume the batch"), q(resumed.error().message));
  });
  connect(stop_, &QPushButton::clicked, this, [this] { work_.stop_batch(id_); });
  connect(review_, &QPushButton::clicked, this, &BatchCard::show_review);
  connect(retry_, &QPushButton::clicked, this, &BatchCard::retry_failed);
  connect(raw_, &QPushButton::clicked, this, &BatchCard::raw_events);
  connect(grid_, &BatchGrid::cell_clicked, this, &BatchCard::open_cell);
  refresh();
}

void BatchCard::show_review() {
  const ai::BatchState* b = work_.batch(id_);
  Assistant* assistant = window_.ai_commands().assistant();
  if (b == nullptr || assistant == nullptr) return;
  assistant->waiting()->show_run(q(b->review));
  assistant->show_section(Assistant::Section::Review);
  assistant->show_review(Assistant::ReviewPage::Waiting);
}

QString BatchCard::function_name(const std::string& entry) const {
  const ai::BatchState* b = work_.batch(id_);
  if (b != nullptr) {
    if (const auto d = b->done.find(entry); d != b->done.end() && !d->second.name.empty()) return q(d->second.name);
    for (const auto& doc : window_.workspace().open_documents()) {
      if (doc->path() != q(b->program) || !doc->loaded()) continue;
      const auto at = changeset::parse_address(doc->program(), entry);
      if (!at) break;
      if (const program::Function* f = doc->listing().function_at(*at); f != nullptr && f->symbol != nullptr) return q(doc->listing().symbols().name(*f->symbol));
    }
  }
  return q(entry);
}

void BatchCard::refresh() {
  const ai::BatchState* b = work_.batch(id_);
  if (b == nullptr) return;
  using State = ai::BatchState::State;
  const bool going = b->state == State::Running || b->state == State::Paused;
  if (property("running").toBool() != going) {
    setProperty("running", going);
    style()->unpolish(this);
    style()->polish(this);
  }
  title_->setText(tr("Batch · %1").arg(q(b->title)));
  // Each function's state, and how many of each.
  const std::vector<std::string> under = work_.batch_under_way(id_);
  const std::set<std::string> under_set(under.begin(), under.end());
  std::vector<CellState> states;
  states.reserve(b->functions.size());
  int done = 0, failed = 0, flying = 0, waiting = 0, items = 0, answers = 0;
  for (const std::string& f : b->functions) {
    if (const auto d = b->done.find(f); d != b->done.end()) {
      if (d->second.failed) {
        states.push_back(CellState::Failed);
        ++failed;
      } else {
        states.push_back(CellState::Done);
        ++done;
        items += static_cast<int>(d->second.items.size());
        if (!d->second.text.empty()) ++answers;
      }
    } else if (under_set.contains(f)) {
      states.push_back(CellState::InFlight);
      ++flying;
    } else {
      states.push_back(CellState::Waiting);
      ++waiting;
    }
  }
  const ai::ActionSpec* spec = ai::find_action(b->action);
  const bool proposes = spec != nullptr ? spec->answer != ai::ActionSpec::Answer::Text : items > 0;  // else answers, kept as a report
  grid_->set_cells(grid_cells(states), [this, functions = b->functions](const GridCell& cell) {
    const auto state_word = [](CellState s) {
      switch (s) {
        case CellState::Failed: return tr("failed");
        case CellState::InFlight: return tr("under way");
        case CellState::Waiting: return tr("waiting");
        case CellState::Done: break;
      }
      return tr("done");
    };
    if (cell.count == 1) return tr("%1 · %2").arg(function_name(functions[cell.first]), state_word(cell.state));
    return tr("%1 functions, %2 to %3 · %4").arg(cell.count).arg(function_name(functions[cell.first]), function_name(functions[cell.first + cell.count - 1]), state_word(cell.state));
  });
  auto* counts = static_cast<QHBoxLayout*>(counts_->layout());
  while (QLayoutItem* item = counts->takeAt(0)) {
    delete item->widget();
    delete item;
  }
  counts->addWidget(legend(CellState::Done, tr("%1 done").arg(done), counts_));
  if (failed > 0) counts->addWidget(legend(CellState::Failed, tr("%1 failed").arg(failed), counts_));
  if (flying > 0) counts->addWidget(legend(CellState::InFlight, tr("%1 under way").arg(flying), counts_));
  if (waiting > 0) counts->addWidget(legend(CellState::Waiting, tr("%1 waiting").arg(waiting), counts_));
  counts->addStretch(1);

  // Its tokens, against the budget where it has one.
  const std::int64_t spent = static_cast<std::int64_t>(b->usage.prompt_tokens) + b->usage.completion_tokens;
  tokens_->setText(usage_line(spent, b->max_tokens, b->cost));
  meter_->setVisible(b->max_tokens > 0);
  static_cast<BudgetBar*>(meter_)->set(b->max_tokens > 0 ? static_cast<double>(spent) / static_cast<double>(b->max_tokens) : 0);
  // Its pace, while it goes.
  if (b->state == State::Paused) {
    speed_->setText(flying > 0 ? tr("Paused: %1 finishing, nothing more starts").arg(flying) : tr("Paused: nothing more starts"));
  } else {
    QString pace = tr("%1 at once").arg(flying);
    if (const auto speed = work_.batch_speed(id_)) {
      const BatchPace p = batch_pace(speed->done, speed->elapsed, waiting + flying);
      if (p.left) pace += tr(" · %1 functions/min · %2 left").arg(QLocale().toString(p.per_minute, 'f', p.per_minute < 10 ? 1 : 0), about_text(*p.left));
    }
    speed_->setText(pace);
  }
  result_->setText(proposes ? (tr("%n proposal(s) so far, sent to Review as one run when it ends", nullptr, static_cast<int>(items)))
                            : (tr("%n answer(s) so far, kept as one report when it ends", nullptr, static_cast<int>(answers))));

  // Finished: what it came to, its tokens and how long it took.
  if (!going) {
    QString came;
    if (b->state == State::Stopped) {
      came = b->why.empty() || b->why == "stopped" ? tr("Stopped with %1 of %2 done").arg(done).arg(b->functions.size()) : tr("Stopped at %1 with %2 of %3 done").arg(limit_words(*b)).arg(done).arg(b->functions.size());
    } else if (proposes) {
      came = tr("%n proposal(s)", nullptr, static_cast<int>(items));
      if (!b->review.empty()) came += tr(", sent to Review");
    } else {
      came = tr("%n answer(s), kept as one report", nullptr, static_cast<int>(answers));
    }
    if (failed > 0) came += failed == 1 ? tr(" · 1 failed") : tr(" · %1 failed").arg(failed);
    line_->setText(came);
    const QDateTime from = QDateTime::fromString(q(b->created), Qt::ISODate);
    const QDateTime to = QDateTime::fromString(q(b->time), Qt::ISODate);
    meta_->setText(usage_line(spent, b->max_tokens, b->cost, from.isValid() && to.isValid() ? from.msecsTo(to) : -1));
  }
  for (QWidget* w : {static_cast<QWidget*>(grid_), counts_, facts_}) w->setVisible(going);
  line_->setVisible(!going);
  meta_->setVisible(!going);
  // Running, the head is a band over the detail; finished, a line or two under the title.
  rule_->setVisible(going);
  body_->layout()->setContentsMargins(space(Space::M), going ? space(Space::M) : 0, space(Space::M), space(Space::M));
  body_->layout()->setSpacing(going ? space(Space::M) : space(Space::S));
  const bool all_failed = b->state == State::Done && failed > 0 && done == 0;
  const char* tone = going ? "ui.ai" : b->state == State::Stopped ? "ui.warning" : all_failed ? "ui.error" : "ui.success";
  set_label_icon(icon_, "layers", metrics::icon, tone);
  // Its state where it isn't plain running, and its controls.
  if (b->state == State::Running) {
    state_->hide();
  } else {
    state_->set_text(b->state == State::Paused ? tr("paused") : b->state == State::Stopped ? tr("stopped") : all_failed ? tr("failed") : tr("done"));
    state_->set_tone(b->state == State::Paused || b->state == State::Stopped ? Tone::Warning : all_failed ? Tone::Error : Tone::Success);
    state_->show();
  }
  const bool resumes = b->state != State::Running;
  // All AI work paused, it goes on with the rest: Runs' banner resumes it.
  // At its limit, going on is raising it: Resume alone would stop again at once.
  const bool spent_out = b->state == State::Stopped && waiting > 0 && b->over_budget().has_value();
  pause_->setVisible((going || (b->state == State::Stopped && waiting > 0)) && !spent_out && !(resumes && work_.all_paused()));
  raise_->setVisible(spent_out);
  budget_->setVisible(spent_out);
  if (spent_out) raise_->setText(tr("Allow %1 more and resume").arg(b->max_cost > 0 ? q(ai::cost_text(more_cost(*b))) : short_count(more_tokens(*b))));
  // What it has proposed waits with it until it's done: it can go to Review now.
  finish_->setVisible(b->state == State::Stopped && items > 0 && b->review.empty());
  finish_->setText(tr("Send %1 to Review").arg(items));
  if (property("limit").toBool() != spent_out) {
    setProperty("limit", spent_out);
    style()->unpolish(this);
    style()->polish(this);
  }
  pause_->setIcon(ui::icon(resumes ? "play" : "pause"));
  pause_->setText(resumes ? tr("Resume") : tr("Pause"));
  pause_->setToolTip(resumes ? tr("Goes on with what it hasn't done") : tr("No more functions start; those under way finish"));
  stop_->setVisible(going);
  const bool waits = !b->review.empty() && std::ranges::any_of(work_.review(), [&](const ReviewRun& r) { return r.id == q(b->review); });
  review_->setVisible(waits);
  // Under way: what it has proposed so far.
  review_->setText(going ? tr("Review what's ready") : tr("Review"));
  review_->setToolTip(going ? tr("Opens Review at what it has proposed so far; the rest joins it as it comes") : QString());
  if (auto* col = qobject_cast<QVBoxLayout*>(body_->layout())) {
    changes_.show(work_, going ? QString() : q(b->review), col, col->indexOf(line_) + 1, code_font(window_.workspace().ai().workspace_store()), body_);
  }
  retry_->setVisible(failed > 0 && !going && b->others.empty());
  retry_->setText(failed == 1 ? tr("Retry the failed one") : tr("Retry the %1 failed").arg(failed));
  // The first of them against the card's edge, as its words are.
  bool first = true;
  for (QPushButton* button : {raise_, budget_, review_, retry_, raw_}) {
    if (button->isHidden()) continue;
    const bool flush = std::exchange(first, false) && button->property("quiet").toBool();
    if (button->property("flush").toBool() == flush) continue;
    button->setProperty("flush", flush);
    button->style()->unpolish(button);
    button->style()->polish(button);
  }
}

void BatchCard::raise_budget(std::int64_t tokens, double cost) {
  if (auto raised = work_.raise_batch_budget(id_, tokens, cost); !raised) notify_error(this, tr("Couldn't resume the batch"), q(raised.error().message));
}

void BatchCard::ask_budget() {
  const ai::BatchState* b = work_.batch(id_);
  if (b == nullptr) return;
  const bool dollars = b->max_cost > 0;
  const double spent = dollars ? b->cost : static_cast<double>(b->usage.prompt_tokens) + b->usage.completion_tokens;
  const QString said_spent = dollars ? q(ai::cost_text(spent)) : QLocale().toString(static_cast<qlonglong>(spent));
  Prompt asked;
  asked.title = tr("What may the batch spend?");
  asked.subject = dollars ? tr("It has cost %1 so far").arg(said_spent) : tr("It has spent %1 tokens so far").arg(said_spent);
  asked.hint = dollars ? tr("In dollars, all its functions together.") : tr("In tokens, all its functions together.");
  asked.value = dollars ? QString::number(spent + more_cost(*b), 'f', 2) : QString::number(static_cast<std::int64_t>(spent) + more_tokens(*b));
  asked.accept = tr("Set and resume");
  asked.check = [spent, said_spent, dollars](const QString& text) {
    bool ok = false;
    const double n = QString(text).remove(QLatin1Char(',')).remove(QLatin1Char('$')).trimmed().toDouble(&ok);
    if (!ok) return tr("A number");
    if (n > spent) return QString();
    return dollars ? tr("It has cost %1 already: allow more than that").arg(said_spent) : tr("It has spent %1 already: allow more than that").arg(said_spent);
  };
  const std::optional<QString> said = prompt(this, asked);
  if (!said) return;
  const double n = QString(*said).remove(QLatin1Char(',')).remove(QLatin1Char('$')).trimmed().toDouble();
  raise_budget(dollars ? b->max_tokens : static_cast<std::int64_t>(n), dollars ? n : b->max_cost);
}

void BatchCard::open_cell(std::size_t index) {
  const ai::BatchState* b = work_.batch(id_);
  if (b == nullptr || index >= grid_->cells().size()) return;
  const GridCell cell = grid_->cells()[index];
  // The function it stands for: the first in it with the state it shows.
  std::string entry = b->functions[cell.first];
  const std::vector<std::string> under = work_.batch_under_way(id_);
  for (std::size_t i = cell.first; i < cell.first + cell.count; ++i) {
    const std::string& f = b->functions[i];
    const auto d = b->done.find(f);
    const CellState s = d != b->done.end() ? (d->second.failed ? CellState::Failed : CellState::Done)
                        : std::ranges::find(under, f) != under.end() ? CellState::InFlight
                                                                     : CellState::Waiting;
    if (s == cell.state) {
      entry = f;
      break;
    }
  }
  auto* pop = new Popover(grid_);
  pop->setObjectName(QStringLiteral("RunCellPopover"));
  auto* box = new QWidget(pop);
  box->setMaximumWidth(fontMetrics().averageCharWidth() * 56);
  auto* col = new QVBoxLayout(box);
  col->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  col->setSpacing(space(Space::S));
  auto* head = new QHBoxLayout;
  head->setSpacing(space(Space::S));
  auto* name = new QLabel(function_name(entry), box);
  name->setObjectName(QStringLiteral("RunCellName"));
  set_text_role(name, TextRole::Strong);
  head->addWidget(name, 1);
  auto* said = new QLabel(box);
  said->setObjectName(QStringLiteral("RunCellText"));
  said->setWordWrap(true);
  said->setTextInteractionFlags(Qt::TextSelectableByMouse);
  if (const auto d = b->done.find(entry); d != b->done.end()) {
    if (d->second.failed) {
      head->addWidget(new Chip(tr("failed"), Tone::Error, box));
      said->setText(d->second.error.empty() ? tr("It failed without saying why.") : q(d->second.error));
    } else {
      head->addWidget(new Chip(tr("done"), Tone::Success, box));
      if (!d->second.text.empty()) {
        QString text = q(d->second.text).trimmed();
        if (text.size() > 900) text = text.left(900) + QStringLiteral("…");
        said->setText(text);
      } else {
        const int n = static_cast<int>(d->second.items.size());
        said->setText(n == 0 ? tr("Nothing proposed") : tr("%n proposal(s)", nullptr, static_cast<int>(n)));
      }
    }
  } else {
    const bool flying = std::ranges::find(under, entry) != under.end();
    said->setText(flying ? tr("Under way") : tr("Waiting to start"));
  }
  col->addLayout(head);
  col->addWidget(said);
  auto* go = new QPushButton(tr("Go to the function"), box);
  go->setObjectName(QStringLiteral("RunCellGo"));
  go->setProperty("link", true);
  go->setCursor(Qt::PointingHandCursor);
  connect(go, &QPushButton::clicked, this, [this, pop, entry] {
    pop->close();
    go_to(entry);
  });
  col->addWidget(go, 0, Qt::AlignLeft);
  pop->body()->addWidget(box);
  pop->open_at(grid_, grid_->cell_rect(index));
}

void BatchCard::raw_events() {
  const ai::BatchState* b = work_.batch(id_);
  if (b == nullptr) return;
  auto* table = new TableDialog(window_.workspace().store(), QStringLiteral("raw_events"), tr("Raw events: %1").arg(q(b->title)),
                                {tr("Function"), tr("Name"), tr("State"), tr("Tokens"), tr("Came to")}, window());
  table->setObjectName(QStringLiteral("RunRawEvents"));
  table->setAttribute(Qt::WA_DeleteOnClose);
  const std::vector<std::string> under = work_.batch_under_way(id_);
  for (const std::string& f : b->functions) {
    const QString name = function_name(f), at = entry_words(window_.workspace(), b->program, f);
    const auto d = b->done.find(f);
    if (d == b->done.end()) {
      table->add_row({at, name == q(f) ? QString() : name, std::ranges::find(under, f) != under.end() ? tr("under way") : tr("waiting"), QString(), QString()});
      continue;
    }
    const ai::Usage& u = d->second.usage;
    const QString tokens = QString::number(static_cast<std::int64_t>(u.prompt_tokens) + u.completion_tokens);
    QString came;
    if (d->second.failed) {
      came = q(d->second.error);
    } else if (!d->second.items.empty()) {
      came = q(d->second.items.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
    } else {
      came = q(d->second.text);
    }
    table->add_row({at, name == q(f) ? QString() : name, d->second.failed ? tr("failed") : tr("done"), tokens, came});
  }
  table->settle();
  table->show();
}

void BatchCard::go_to(const std::string& entry) {
  const ai::BatchState* b = work_.batch(id_);
  if (b == nullptr) return;
  for (ProgramTab* tab : window_.editor().tabs()) {
    if (tab->document() == nullptr || tab->document()->path() != q(b->program) || !tab->document()->loaded() || tab->view() == nullptr) continue;
    const auto at = changeset::parse_address(tab->document()->program(), entry);
    if (!at) return;
    window_.editor().show_tab(tab);
    tab->view()->go_to(*at);
    return;
  }
  offer_program(tr("%1 isn't open, where its functions are"));
}

void BatchCard::offer_program(const QString& words) {
  const ai::BatchState* b = work_.batch(id_);
  if (b == nullptr) return;
  const QString path = q(b->program), name = path.section(QLatin1Char('/'), -1);
  Note open;
  open.action = tr("Open %1").arg(name);
  open.act = [w = QPointer<MainWindow>(&window_), path] {
    if (w != nullptr) w->open_program(path);
  };
  notify(&window_, words.arg(name), Tone::Neutral, std::move(open));
}

void BatchCard::retry_failed() {
  const ai::BatchState* b = work_.batch(id_);
  if (b == nullptr) return;
  std::vector<std::string> failed;
  for (const std::string& f : b->functions) {
    if (const auto d = b->done.find(f); d != b->done.end() && d->second.failed) failed.push_back(f);
  }
  std::shared_ptr<ProgramDocument> document;
  for (const auto& doc : window_.workspace().open_documents()) {
    if (doc->path() == q(b->program) && doc->loaded()) document = doc;
  }
  if (document == nullptr) {
    return offer_program(tr("%1 isn't open, which retrying needs"));
  }
  AiWork::BatchOptions options;
  options.profile = b->profile;
  options.concurrency = b->concurrency;
  if (auto started = work_.start_batch(document, q(b->action), failed, options); !started) notify_error(this, tr("Couldn't retry them"), q(started.error().message));
}

// ---- How a run ended ----

QString RunsView::ghost_line() const { return ghosts_->isVisibleTo(this) ? ghosts_->text() : QString(); }

QWidget* step_timeline(const std::vector<StepLine>& steps, const QFont& code, QWidget* parent) {
  auto* rail = new StepRail(parent);
  rail->setObjectName(QStringLiteral("StepTimeline"));
  auto* list = new QVBoxLayout(rail);
  list->setContentsMargins(0, 0, 0, 0);
  list->setSpacing(space(Space::S));
  for (const StepLine& step : steps) list->addWidget(step_row(step, code, rail));
  return rail;
}

QString run_line(const ai::RunRecord& r) {
  const QString changes = QObject::tr("%n change(s)", nullptr, static_cast<int>(r.changes));
  const QString program = q(r.program).section(QLatin1Char('/'), -1);
  if (r.kind == "mcp") {
    if (r.ended == "applied") return QObject::tr("%1, applied: the client may apply without review").arg(changes);
    if (r.ended == "waiting") return QObject::tr("They wait for %1 to be opened").arg(program);
    if (r.ended == "none") return QObject::tr("None of them fit %1 as it is now").arg(program);
    return QObject::tr("%1, sent to Review").arg(changes);
  }
  QString steps = QObject::tr("%n step(s)", nullptr, static_cast<int>(r.steps));
  if (r.steers > 0) steps += r.steers == 1 ? QObject::tr(", steered once") : QObject::tr(", steered %1 times").arg(r.steers);
  if (r.ended == "failed") return r.why.empty() ? QObject::tr("It failed after %1").arg(steps) : QObject::tr("It failed: %1").arg(q(r.why));
  if (r.ended == "stopped") return r.steps > 0 ? QObject::tr("Stopped after %1; what it changed was dropped").arg(steps) : QObject::tr("Stopped before its first step");
  if (r.ended == "nothing") return r.steps > 0 ? QObject::tr("Ended without an answer after %1").arg(steps) : QObject::tr("Ended without an answer");
  if (r.ended == "limit") return QObject::tr("Stopped at %1 after %2").arg(q(r.why), steps) + (r.changes > 0 ? QObject::tr(" · %1").arg(changes) : QString());
  return r.changes == 0 ? QObject::tr("Answered after %1").arg(steps) : QObject::tr("%1 in %2").arg(changes, steps);
}

// ---- AgentCard ----

AgentCard::AgentCard(AiWork& work, MainWindow& window, const QString& run, QWidget* parent) : QFrame(parent), work_(work), window_(window), run_(run) {
  setObjectName(QStringLiteral("RunCard"));
  setProperty("kind", QStringLiteral("agent"));
  auto* outer = new QVBoxLayout(this);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);
  auto* head = new QHBoxLayout;
  head->setContentsMargins(space(Space::M), space(Space::S), space(Space::S), space(Space::S));
  head->setSpacing(space(Space::S));
  icon_ = new QLabel(this);
  head->addWidget(icon_);
  title_ = new ElidedLabel(this);
  title_->setObjectName(QStringLiteral("RunTitle"));
  set_text_role(title_, TextRole::Strong);
  head->addWidget(title_, 1);
  step_ = dim(QString(), this);
  step_->setObjectName(QStringLiteral("RunSteps"));
  head->addWidget(step_);
  state_ = new Chip(QString(), Tone::Neutral, this);
  state_->setObjectName(QStringLiteral("RunState"));
  head->addWidget(state_);
  stop_ = new QPushButton(ui::icon("square"), tr("Stop"), this);
  stop_->setObjectName(QStringLiteral("RunStop"));
  stop_->setAutoDefault(false);
  stop_->setToolTip(tr("Stops it; what it changed is dropped"));
  head->addWidget(stop_);
  outer->addLayout(head);
  rule_ = new QFrame(this);
  rule_->setObjectName(QStringLiteral("FormRule"));
  rule_->setFixedHeight(metrics::hairline);
  outer->addWidget(rule_);
  body_ = new QWidget(this);
  auto* col = new QVBoxLayout(body_);
  outer->addWidget(body_);
  // Its latest steps, while it runs.
  steps_ = new StepRail(body_);
  auto* steps = new QVBoxLayout(steps_);
  steps->setContentsMargins(0, 0, 0, 0);
  steps->setSpacing(space(Space::S));
  col->addWidget(steps_);
  // Ended: how.
  line_ = new QLabel(body_);
  line_->setObjectName(QStringLiteral("RunLine"));
  line_->setWordWrap(true);
  line_->setForegroundRole(QPalette::PlaceholderText);
  col->addWidget(line_);
  // Its tokens and time, and its thread.
  auto* footer = new QHBoxLayout;
  footer->setSpacing(space(Space::S));
  meta_ = dim(QString(), body_);
  meta_->setObjectName(QStringLiteral("RunMeta"));
  set_text_role(meta_, TextRole::Small);
  footer->addWidget(meta_, 1);
  raw_ = new QPushButton(tr("Raw events"), body_);
  raw_->setObjectName(QStringLiteral("RunRaw"));
  raw_->setProperty("link", true);
  raw_->setCursor(Qt::PointingHandCursor);
  raw_->setAutoDefault(false);
  raw_->setToolTip(tr("What was said, each tool call with its arguments and result, as a table"));
  footer->addWidget(raw_);
  raw_->hide();  // under ⋯: seldom wanted
  open_ = new QPushButton(tr("Open the thread"), body_);
  open_->setObjectName(QStringLiteral("RunOpenThread"));
  open_->setAutoDefault(false);
  footer->addWidget(open_);
  auto* more = new QToolButton(body_);
  more->setObjectName(QStringLiteral("RunMore"));
  more->setIcon(ui::icon("ellipsis"));
  more->setAutoRaise(true);
  more->setToolTip(tr("More"));
  more->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(more);
  connect(menu->addAction(tr("Raw events")), &QAction::triggered, raw_, &QPushButton::click);
  more->setMenu(menu);
  footer->addWidget(more);
  col->addLayout(footer);

  connect(stop_, &QPushButton::clicked, this, [this] {
    const std::optional<AiWork::AgentTurn> turn = work_.agent_turn(run_);
    if (!turn) return;
    const StopRun how = ask_to_stop(this, work_, turn->chat);
    if (how != StopRun::No) work_.stop_turn(run_, how == StopRun::Keep);
  });
  connect(open_, &QPushButton::clicked, this, &AgentCard::open_thread);
  connect(raw_, &QPushButton::clicked, this, &AgentCard::raw_events);
  if (work_.agent_turn(run_)) {
    connect(&work_, &AiWork::chat_changed, this, &AgentCard::refresh);
    clock_ = new QTimer(this);
    clock_->setInterval(1000);
    connect(clock_, &QTimer::timeout, this, &AgentCard::refresh);
    clock_->start();
  }
  refresh();
}

void AgentCard::refresh() {
  const std::optional<AiWork::AgentTurn> turn = work_.agent_turn(run_);
  const bool going = turn.has_value();
  if (!going && clock_ != nullptr) clock_->stop();
  if (property("running").toBool() != going) {
    setProperty("running", going);
    style()->unpolish(this);
    style()->polish(this);
  }
  rule_->setVisible(going);
  body_->layout()->setContentsMargins(space(Space::M), going ? space(Space::M) : 0, space(Space::M), space(Space::M));
  body_->layout()->setSpacing(going ? space(Space::M) : space(Space::S));
  steps_->setVisible(going);
  line_->setVisible(!going);
  stop_->setVisible(going);
  step_->setVisible(going);
  state_->setVisible(!going);
  if (going) {
    set_label_icon(icon_, "bot", metrics::icon, "ui.ai");
    title_->setText(tr("Agent · %1").arg(turn->title));
    step_->setText(turn->waiting ? tr("waiting") : turn->max_steps > 0 ? tr("step %1 of %2").arg(turn->steps).arg(turn->max_steps) : tr("step %1").arg(turn->steps));
    // Its last three steps, the one under way last: in its own thread, in front or not.
    const AiChat* in = work_.find_thread(turn->chat);
    static const std::vector<AiChatEntry> none;
    const std::vector<AiChatEntry>& entries = in != nullptr ? in->entries : none;
    std::vector<std::size_t> tools;  // its calls, and your steers among them
    for (std::size_t i = turn->from; i < entries.size(); ++i) {
      if (entries[i].kind == AiChatEntry::Kind::Tool || (entries[i].kind == AiChatEntry::Kind::User && (entries[i].steer >= 0 || entries[i].steer_waiting))) tools.push_back(i);
    }
    const bool answering = !entries.empty() && entries.back().kind == AiChatEntry::Kind::Assistant && !entries.back().text.isEmpty();
    const QString shown = QStringLiteral("%1/%2/%3/%4/%5")
                              .arg(tools.size())
                              .arg(!tools.empty() && !entries[tools.back()].result.isEmpty())
                              .arg(answering)
                              .arg(turn->waiting)
                              .arg(std::ranges::count_if(tools, [&](std::size_t k) { return entries[k].steer_waiting; }));
    auto* steps = static_cast<QVBoxLayout*>(steps_->layout());
    if (shown != steps_shown_) {
      steps_shown_ = shown;
      while (QLayoutItem* item = steps->takeAt(0)) {
        delete item->widget();
        delete item;
      }
      const QFont code = code_font(window_.workspace().ai().workspace_store());
      const std::size_t latest = std::min<std::size_t>(tools.size(), 3);
      for (std::size_t k = tools.size() - latest; k < tools.size(); ++k) {
        const AiChatEntry& e = entries[tools[k]];
        if (e.kind == AiChatEntry::Kind::User) {
          // Your steer, among its steps.
          auto* said = new QLabel(tr("You: %1").arg(e.text.simplified()), steps_);
          said->setObjectName(QStringLiteral("RunSteer"));
          said->setWordWrap(true);
          said->setForegroundRole(QPalette::PlaceholderText);
          steps->addWidget(said);
          continue;
        }
        const bool under_way = e.result.isEmpty() && e.navigate.isEmpty();
        steps->addWidget(step_row({e.text, e.arguments, step_state(under_way, e.failed, !e.navigate.isEmpty(), e.writes, e.staged)}, code, steps_));
      }
      const bool last_done = tools.empty() || entries[tools.back()].kind == AiChatEntry::Kind::User || !entries[tools.back()].result.isEmpty();
      if (last_done) {
        // Between steps: it's thinking, or answering.
        auto* row = new QWidget(steps_);
        auto* h = new QHBoxLayout(row);
        h->setContentsMargins(0, 0, 0, 0);
        h->setSpacing(space(Space::XS));
        auto* mark = new QLabel(row);
        set_label_icon(mark, "loader", metrics::icon, "ui.ai");
        h->addWidget(mark);
        h->addSpacing(metrics::tight);
        auto* said = dim(turn->waiting ? tr("Waits for the agent turn changing %1 to end").arg(turn->program.section(QLatin1Char('/'), -1))
                         : answering   ? tr("Answering…")
                                       : tr("Thinking…"),
                         row);
        said->setObjectName(QStringLiteral("RunStepText"));
        h->addWidget(said);
        h->addStretch(1);
        steps->addWidget(row);
      }
    }
    const auto took = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - turn->started);
    meta_->setText((turn->max_tokens > 0 ? tr("%1 of %2 tokens").arg(short_count(turn->tokens), short_count(turn->max_tokens)) : tr("%1 tokens").arg(short_count(turn->tokens))) +
                   QStringLiteral("   ") + clock_text(took));
    open_->show();
    return;
  }
  const auto& turns = work_.run_records();
  const auto it = std::ranges::find(turns, run_.toStdString(), &ai::RunRecord::run);
  if (it == turns.end()) return;
  const ai::RunRecord& r = *it;
  const bool failed = r.ended == "failed";
  const bool stopped = r.ended == "stopped" || r.ended == "limit";
  const bool nothing = r.ended == "nothing";
  set_label_icon(icon_, "bot", metrics::icon, failed ? "ui.error" : stopped ? "ui.warning" : nothing ? "ui.secondary_text" : "ui.success");
  title_->setText(tr("Agent · %1").arg(q(r.title)));
  state_->set_text(failed ? tr("failed") : stopped ? tr("stopped") : nothing ? tr("no answer") : tr("done"));
  state_->set_tone(failed ? Tone::Error : stopped ? Tone::Warning : nothing ? Tone::Neutral : Tone::Success);
  line_->setText(run_line(r));
  meta_->setText(tr("%1 tokens").arg(short_count(r.tokens)) + QStringLiteral("   ") + clock_text(between(r.started, r.time)));
  open_->setVisible(!r.chat.empty());
}

void AgentCard::raw_events() {
  // Its entries: the chat's own while it's the chat's, else as its conversation was kept.
  std::vector<ai::ChatEntry> entries;
  QString title;
  std::size_t from = 0, to = 0;
  const auto from_chat = [&](const AiChat& chat) {
    for (const AiChatEntry& e : chat.entries) {
      ai::ChatEntry c;
      c.kind = e.kind == AiChatEntry::Kind::User ? "user" : e.kind == AiChatEntry::Kind::Assistant ? "assistant" : e.kind == AiChatEntry::Kind::Tool ? "tool" : "note";
      c.text = e.text.toStdString();
      c.reasoning = e.reasoning.toStdString();
      c.arguments = e.arguments.toStdString();
      c.result = e.result.toStdString();
      c.failed = e.failed;
      entries.push_back(std::move(c));
    }
  };
  if (const std::optional<AiWork::AgentTurn> turn = work_.agent_turn(run_)) {
    const AiChat* in = work_.find_thread(turn->chat);
    if (in == nullptr) return;
    from_chat(*in);
    title = turn->title;
    from = turn->from;
    to = entries.size();
  } else {
    const auto& records = work_.run_records();
    const auto it = std::ranges::find(records, run_.toStdString(), &ai::RunRecord::run);
    if (it == records.end()) return;
    title = q(it->title);
    from = static_cast<std::size_t>(std::max(it->from, 0));
    to = static_cast<std::size_t>(std::max(it->to, 0));
    if (q(it->chat) == work_.chat().id) {
      from_chat(work_.chat());
    } else if (const project::Project* project = window_.workspace().session().project()) {
      if (auto kept = ai::read_chat(project->locator().sidecar(), it->chat)) entries = std::move(kept->entries);
    }
  }
  to = std::min(to, entries.size());
  if (from >= to) {
    notify(&window_, tr("Its events weren't kept: keeping transcripts was off then"), Tone::Neutral,
           {.action = tr("Open the Setting"), .act = [w = QPointer<MainWindow>(&window_)] {
              if (w != nullptr) w->show_setting(QString::fromLatin1(ai::keys::transcripts.name));
            }});
    return;
  }
  auto* table = new TableDialog(window_.workspace().store(), QStringLiteral("raw_events"), tr("Raw events: %1").arg(title), {tr("#"), tr("Kind"), tr("What"), tr("Arguments"), tr("Result")}, window());
  table->setObjectName(QStringLiteral("RunRawEvents"));
  table->setAttribute(Qt::WA_DeleteOnClose);
  for (std::size_t i = from; i < to; ++i) {
    const ai::ChatEntry& e = entries[i];
    const QString n = QString::number(i - from + 1);
    if (!e.reasoning.empty()) table->add_row({n, tr("reasoning"), q(e.reasoning), QString(), QString()});
    QString gave = q(e.result).simplified();
    if (gave.size() > 400) gave = gave.left(400) + QChar(0x2026);
    table->add_row({n, q(e.kind), q(e.text), q(e.arguments), e.failed && e.kind == "tool" ? tr("error: %1").arg(gave) : gave});
  }
  table->settle();
  table->show();
}

void AgentCard::open_thread() {
  QString chat;
  if (const std::optional<AiWork::AgentTurn> turn = work_.agent_turn(run_)) {
    chat = turn->chat;
  } else {
    const auto& turns = work_.run_records();
    const auto it = std::ranges::find(turns, run_.toStdString(), &ai::RunRecord::run);
    if (it == turns.end()) return;
    chat = q(it->chat);
  }
  Assistant* assistant = window_.ai_commands().assistant();
  if (assistant == nullptr || chat.isEmpty()) return;
  if (chat != work_.chat().id) {
    if (auto opened = work_.open_chat(chat); !opened) {
      notify_error(this, tr("Couldn't open the thread"), q(opened.error().message));
      return;
    }
  }
  assistant->show_section(Assistant::Section::Chat);
}

// ---- McpCard ----

McpCard::McpCard(AiWork& work, MainWindow& window, const QString& run, QWidget* parent) : QFrame(parent), work_(work), window_(window), run_(run) {
  setObjectName(QStringLiteral("RunCard"));
  setProperty("kind", QStringLiteral("mcp"));
  auto* outer = new QVBoxLayout(this);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);
  auto* head = new QHBoxLayout;
  head->setContentsMargins(space(Space::M), space(Space::S), space(Space::S), space(Space::S));
  head->setSpacing(space(Space::S));
  icon_ = new QLabel(this);
  head->addWidget(icon_);
  title_ = new ElidedLabel(this);
  title_->setObjectName(QStringLiteral("RunTitle"));
  set_text_role(title_, TextRole::Strong);
  head->addWidget(title_, 1);
  state_ = new Chip(QString(), Tone::Neutral, this);
  state_->setObjectName(QStringLiteral("RunState"));
  head->addWidget(state_);
  outer->addLayout(head);
  auto* col = new QVBoxLayout;
  col_ = col;
  col->setContentsMargins(space(Space::M), 0, space(Space::M), space(Space::M));
  col->setSpacing(space(Space::S));
  outer->addLayout(col);
  line_ = new QLabel(this);
  line_->setObjectName(QStringLiteral("RunLine"));
  line_->setWordWrap(true);
  line_->setForegroundRole(QPalette::PlaceholderText);
  col->addWidget(line_);
  auto* footer = new QHBoxLayout;
  footer->setSpacing(space(Space::S));
  meta_ = dim(QString(), this);
  meta_->setObjectName(QStringLiteral("RunMeta"));
  set_text_role(meta_, TextRole::Small);
  footer->addWidget(meta_, 1);
  review_ = new QPushButton(tr("Review"), this);
  review_->setObjectName(QStringLiteral("RunReview"));
  review_->setProperty("link", true);
  review_->setCursor(Qt::PointingHandCursor);
  review_->setAutoDefault(false);
  footer->addWidget(review_);
  col->addLayout(footer);
  connect(review_, &QPushButton::clicked, this, [this] {
    Assistant* assistant = window_.ai_commands().assistant();
    if (assistant == nullptr) return;
    assistant->waiting()->show_run(run_);
    assistant->show_section(Assistant::Section::Review);
    assistant->show_review(Assistant::ReviewPage::Waiting);
  });
  refresh();
}

void McpCard::refresh() {
  const auto& records = work_.run_records();
  const auto it = std::ranges::find(records, run_.toStdString(), &ai::RunRecord::run);
  if (it == records.end()) return;
  const ai::RunRecord& r = *it;
  const bool waits = std::ranges::any_of(work_.review(), [&](const ReviewRun& run) { return run.id == run_; });
  const char* tone = r.ended == "applied" ? "ui.success" : r.ended == "waiting" ? "ui.warning" : r.ended == "none" ? "ui.secondary_text" : "ui.ai";
  set_label_icon(icon_, "plug", metrics::icon, tone);
  title_->setText(tr("MCP · %1: %2").arg(r.client.empty() ? tr("a client") : q(r.client), q(r.title)));
  const bool applied = r.ended == "applied", waiting = r.ended == "waiting", none = r.ended == "none";
  state_->set_text(applied ? tr("applied") : waiting ? tr("waiting") : none ? tr("nothing fit") : waits ? tr("in review") : tr("reviewed"));
  state_->set_tone(applied ? Tone::Success : waiting ? Tone::Warning : none ? Tone::Neutral : waits ? Tone::Ai : Tone::Success);
  line_->setText(run_line(r));
  line_->setToolTip(r.why.empty() ? QString() : tr("Left out: %1").arg(q(r.why)));
  changes_.show(work_, run_, col_, col_->indexOf(line_) + 1, code_font(window_.workspace().ai().workspace_store()), this);
  const QDateTime at = QDateTime::fromString(q(r.time), Qt::ISODate);
  meta_->setText(at.isValid() ? QLocale().toString(at.toLocalTime().time(), QLocale::ShortFormat) : QString());
  review_->setVisible(waits);
}

// ---- the changes card's rows ----

QString proposed_title(const ReviewRun& run) {
  const int n = static_cast<int>(run.items.size());
  const auto all = [&](const auto& is) { return n > 0 && std::ranges::all_of(run.items, [&](const ReviewRun::Item& i) { return is(std::string_view(i.proposal.kind)); }); };
  if (all([](std::string_view k) { return k.starts_with("Rename"); })) return QObject::tr("%n name(s) proposed", nullptr, n);
  if (all([](std::string_view k) { return k.starts_with("Retype") || k == "Set return type"; })) return QObject::tr("%n type(s) proposed", nullptr, n);
  if (all([](std::string_view k) { return k.ends_with("comment"); })) return QObject::tr("%n comment(s) proposed", nullptr, n);
  if (all([](std::string_view k) { return k == "Add tag"; })) return QObject::tr("%n tag(s) proposed", nullptr, n);
  if (all([](std::string_view k) { return k == "Bookmark"; })) return QObject::tr("%n bookmark(s) proposed", nullptr, n);
  return QObject::tr("%n change(s) proposed", nullptr, n);
}

std::vector<ChatChange> card_changes(const ReviewRun& run, std::size_t most) {
  std::vector<ChatChange> changes;
  for (std::size_t k = 0; k < run.items.size() && changes.size() < most; ++k) {
    const ai::Proposal& p = run.items[k].proposal;
    const ChangeWords words = change_words(p);
    changes.push_back({q(p.kind), words.was, words.becomes, p.confidence, run.id, static_cast<int>(k), p.checked, q(p.reason)});
    changes.back().missing = q(p.missing_type);
    changes.back().flag = flag_word(p);
  }
  return changes;
}

void RunChanges::show(AiWork& work, const QString& run, QVBoxLayout* col, int at, const QFont& code, QWidget* parent) {
  const auto it = std::ranges::find(work.review(), run, &ReviewRun::id);
  std::vector<ChatChange> now = it == work.review().end() ? std::vector<ChatChange>{} : card_changes(*it);
  const int count = it == work.review().end() ? 0 : static_cast<int>(it->items.size());
  if (rows != nullptr && now == changes && count == total) return;
  delete rows.data();
  changes = std::move(now);
  total = count;
  if (changes.empty()) return;
  // A tick is Review's: the queue has it once the box is done with its click (the card is drawn
  // again, which deletes the box).
  rows = change_rows(changes, total, code, parent, [&work](const QString& r, int item, bool on) {
    QMetaObject::invokeMethod(&work, [&work, r, item, on] { work.set_checked(r, item, on); }, Qt::QueuedConnection);
  });
  rows->setObjectName(QStringLiteral("RunChanges"));
  col->insertWidget(at, rows);
}

// ---- RunsView ----

RunsView::RunsView(AiWork& work, MainWindow& window, QWidget* parent) : QWidget(parent), work_(work), window_(window) {
  setObjectName(QStringLiteral("AssistantRunsView"));
  list_ = new QVBoxLayout(this);
  list_->setContentsMargins(space(Space::M), metrics::page_margin, space(Space::M), metrics::page_margin);
  list_->setSpacing(metrics::page_margin);
  for (const auto& [day, text] : {std::pair{RunDay::Today, tr("Earlier today")}, std::pair{RunDay::Yesterday, tr("Yesterday")}, std::pair{RunDay::Earlier, tr("Earlier")}}) {
    auto* label = new QLabel(text, this);
    label->setObjectName(QStringLiteral("AssistantRunsDay"));
    label->setFont(role_font(TextRole::Label, label->font()));
    label->setForegroundRole(QPalette::PlaceholderText);
    label->setContentsMargins(metrics::tight, space(Space::S), 0, 0);
    label->hide();
    days_[day] = label;
  }
  ghosts_ = new QLabel(this);
  ghosts_->setObjectName(QStringLiteral("RunsGhostNames"));
  ghosts_->setForegroundRole(QPalette::PlaceholderText);
  ghosts_->setContentsMargins(metrics::tight, 0, 0, 0);
  ghosts_->setToolTip(tr("Ghost names ask about each function you open, in the background"));
  ghosts_->hide();
  // All AI work paused: said over the cards, with the way back.
  paused_ = new QFrame(this);
  paused_->setObjectName(QStringLiteral("RunsPaused"));
  auto* paused_row = new QHBoxLayout(paused_);
  paused_row->setContentsMargins(space(Space::M), space(Space::S), space(Space::S), space(Space::S));
  paused_row->setSpacing(space(Space::S));
  auto* paused_icon = new QLabel(paused_);
  set_label_icon(paused_icon, "pause", metrics::icon, "ui.warning");
  paused_row->addWidget(paused_icon);
  auto* paused_text = new QLabel(tr("All AI work is paused: no batch goes on and no request starts"), paused_);
  paused_text->setWordWrap(true);
  paused_row->addWidget(paused_text, 1);
  auto* resume = new QPushButton(ui::icon("play"), tr("Resume"), paused_);
  resume->setObjectName(QStringLiteral("RunsResumeAll"));
  resume->setAutoDefault(false);
  connect(resume, &QPushButton::clicked, this, [this] { work_.set_all_paused(false); });
  paused_row->addWidget(resume);
  paused_->hide();
  connect(&work_, &AiWork::batch_changed, this, &RunsView::refresh);
  connect(&work_, &AiWork::review_changed, this, &RunsView::refresh);
  connect(&work_, &AiWork::runs_changed, this, &RunsView::refresh);
  connect(&work_, &AiWork::all_paused_changed, this, &RunsView::refresh);
  refresh();
}

BatchCard* RunsView::card(const QString& id) const {
  const auto it = cards_.find(QStringLiteral("batch:") + id);
  return it == cards_.end() ? nullptr : qobject_cast<BatchCard*>(it->second.data());
}

AgentCard* RunsView::agent_card(const QString& run) const {
  // None named: the oldest under way.
  const std::vector<AiWork::AgentTurn> going = work_.agent_turns();
  if (run.isEmpty() && going.empty()) return nullptr;
  const auto it = cards_.find(QStringLiteral("turn:") + (run.isEmpty() ? going.front().run : run));
  return it == cards_.end() ? nullptr : qobject_cast<AgentCard*>(it->second.data());
}

McpCard* RunsView::mcp_card(const QString& run) const {
  const auto it = cards_.find(QStringLiteral("mcp:") + run);
  return it == cards_.end() ? nullptr : qobject_cast<McpCard*>(it->second.data());
}

void RunsView::clear_finished() {
  const std::set<std::string> were = cleared_;
  for (const ai::BatchState& b : work_.batches()) {
    if (b.state == ai::BatchState::State::Done || b.state == ai::BatchState::State::Stopped) cleared_.insert("batch:" + b.id);
  }
  for (const ai::RunRecord& t : work_.run_records()) cleared_.insert((t.kind == "mcp" ? "mcp:" : "turn:") + t.run);
  refresh();
  if (cleared_ == were) return;
  Note note;
  note.undo = [self = QPointer<RunsView>(this), were] {
    if (self == nullptr) return;
    self->cleared_ = were;
    self->refresh();
  };
  notify(this, tr("Cleared the finished runs"), Tone::Success, std::move(note));
}

void RunsView::refresh() {
  // What shows, in order: running work, then the finished by the day they ended, the latest first.
  const std::int64_t today = QDate::currentDate().toJulianDay();
  std::vector<QString> running;
  std::map<RunDay, std::vector<std::pair<std::string, QString>>> ended;  // (when, key)
  const auto finished_at = [&](const std::string& key, const std::string& time) {
    if (cleared_.contains(key)) return;
    const RunDay day = run_day(local_day(time), today);
    if (day != RunDay::Older) ended[day].emplace_back(time, q(key));
  };
  for (const ai::BatchState& b : work_.batches()) {
    const bool going = b.state == ai::BatchState::State::Running || b.state == ai::BatchState::State::Paused;
    if (going) {
      running.push_back(q("batch:" + b.id));
    } else {
      finished_at("batch:" + b.id, b.time);
    }
  }
  for (const AiWork::AgentTurn& t : work_.agent_turns()) running.push_back(QStringLiteral("turn:") + t.run);
  for (const ai::RunRecord& t : work_.run_records()) finished_at((t.kind == "mcp" ? "mcp:" : "turn:") + t.run, t.time);
  std::map<RunDay, std::vector<QString>> finished;
  for (auto& [day, list] : ended) {
    std::ranges::stable_sort(list, std::greater<>{}, &std::pair<std::string, QString>::first);
    for (const auto& [when, key] : list) finished[day].push_back(key);
  }
  std::set<QString> wanted(running.begin(), running.end());
  for (const auto& [day, ids] : finished) wanted.insert(ids.begin(), ids.end());
  for (auto it = cards_.begin(); it != cards_.end();) {
    if (wanted.contains(it->first) && it->second != nullptr) {
      ++it;
      continue;
    }
    delete it->second.data();
    it = cards_.erase(it);
  }
  // Laid out again in that order: the cards stay as they are, made only where new.
  while (QLayoutItem* item = list_->takeAt(0)) delete item;
  paused_->setVisible(work_.all_paused());
  if (work_.all_paused()) list_->addWidget(paused_);
  const auto place = [&](const QString& key) {
    QPointer<QFrame>& c = cards_[key];
    if (c == nullptr) {
      if (key.startsWith(QStringLiteral("batch:"))) {
        c = new BatchCard(work_, window_, key.mid(6), this);
      } else if (key.startsWith(QStringLiteral("mcp:"))) {
        c = new McpCard(work_, window_, key.mid(4), this);
      } else {
        c = new AgentCard(work_, window_, key.mid(5), this);
      }
    }
    if (auto* batch = qobject_cast<BatchCard*>(c.data())) batch->refresh();
    if (auto* turn = qobject_cast<AgentCard*>(c.data())) turn->refresh();
    if (auto* mcp = qobject_cast<McpCard*>(c.data())) mcp->refresh();
    list_->addWidget(c);
  };
  for (const QString& id : running) place(id);
  finished_ = 0;
  // Ghost names' background requests: their own line under Today.
  const AiWork::GhostTally ghosts = work_.ghost_tally();
  ghosts_->setVisible(ghosts.functions > 0);
  if (ghosts.functions > 0) ghosts_->setText(tr("Ghost names · %n function(s) · %1 tokens", nullptr, ghosts.functions).arg(short_count(ghosts.tokens)));
  for (const auto& [day, label] : days_) {
    const auto it = finished.find(day);
    const bool ghost_line = day == RunDay::Today && ghosts.functions > 0;
    label->setVisible(it != finished.end() || ghost_line);
    if (it == finished.end() && !ghost_line) continue;
    // "Earlier today" says so only under work still running; alone it's "Today".
    if (day == RunDay::Today) label->setText(running.empty() ? tr("Today") : tr("Earlier today"));
    list_->addWidget(label);
    if (ghost_line) list_->addWidget(ghosts_);
    if (it == finished.end()) continue;
    for (const QString& id : it->second) place(id);
    finished_ += static_cast<int>(it->second.size());
  }
  list_->addStretch(1);
  Q_EMIT counted();
}

}  // namespace geryon::ui
