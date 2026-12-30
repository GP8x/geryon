#include "geryon/ui/assistant.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/assistant_pill.hh"

#include <QAction>
#include <QBoxLayout>
#include <QDateTime>
#include <QFontMetrics>
#include <QFrame>
#include <QGridLayout>
#include <QLabel>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QStyle>
#include <QTimer>
#include <QToolButton>
#include <QUrl>

#include <algorithm>
#include <limits>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/endpoints.hh"
#include "geryon/ai/probe.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/floating_card.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

QColor tone_color(std::string_view name, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w->palette().color(fallback);
}

QString q(const std::string& s) { return QString::fromStdString(s); }

/// A small label on the card, dim.
QLabel* dim_label(const QString& text, QWidget* parent) {
  auto* l = new QLabel(text, parent);
  set_text_role(l, TextRole::Small);
  l->setForegroundRole(QPalette::PlaceholderText);
  return l;
}

}  // namespace

/// The pill's card: made each time it opens, gone when it closes.
class PillCard final : public FloatingCard {
 public:
  explicit PillCard(AssistantPill* pill) : FloatingCard(pill) { setObjectName(QStringLiteral("AssistantPopover")); }

  /// Holds `content` in place of what it held, as large as that, under its pill.
  void set(QWidget* content) {
    if (content_ != nullptr) {
      layout()->removeWidget(content_);
      content_->hide();
      content_->deleteLater();
    }
    content_ = content;
    layout()->addWidget(content);
    content->show();
    // Its least width isn't in its hint.
    const QSize size = content->sizeHint().expandedTo(content->minimumSize()) + QSize(2 * metrics::hairline, 2 * metrics::hairline);
    isVisible() ? refit(size) : show_under(parentWidget(), size);
  }
  /// Whether the pointer is on what it holds.
  [[nodiscard]] bool in_use() const { return content_ != nullptr && content_->underMouse(); }

 protected:
  void hideEvent(QHideEvent* event) override {
    FloatingCard::hideEvent(event);
    deleteLater();
  }

 private:
  QWidget* content_ = nullptr;
};

AssistantPill::AssistantPill(MainWindow& window, QWidget* parent) : QAbstractButton(parent), window_(window) {
  setObjectName(QStringLiteral("AssistantPill"));
  setCursor(Qt::PointingHandCursor);
  setFocusPolicy(Qt::NoFocus);
  setFont(role_font(TextRole::Small, font()));
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);  // never cut: it leaves its words out whole (set_short())
  mark_ = new ProgressMark(this);
  mark_->hide();
  coalesce_ = new QTimer(this);
  coalesce_->setSingleShot(true);
  coalesce_->setInterval(80);
  connect(coalesce_, &QTimer::timeout, this, [this] { update_look(); });
  hover_open_ = new QTimer(this);
  hover_open_->setSingleShot(true);
  hover_open_->setInterval(style()->styleHint(QStyle::SH_ToolTip_WakeUpDelay));  // as long as a tooltip waits
  connect(hover_open_, &QTimer::timeout, this, [this] {
    if (card() == nullptr && underMouse() && FloatingCard::may_open(this)) open_card(false);
  });
  TaskRegistry& tasks = window_.workspace().tasks();
  subscription_ = tasks.subscribe([this, &tasks](TaskRegistry::Id id, TaskRegistry::Change) {
    const Task* t = tasks.find(id);
    if (t == nullptr || t->kind == TaskKind::AiBatch || t->kind == TaskKind::AiAgent) coalesce_->start();
  });
  AiHost& ai = window_.workspace().ai();
  connect(&ai.work(), &AiWork::chat_changed, coalesce_, qOverload<>(&QTimer::start));
  connect(&ai.work(), &AiWork::review_changed, coalesce_, qOverload<>(&QTimer::start));
  connect(&ai.work(), &AiWork::all_paused_changed, coalesce_, qOverload<>(&QTimer::start));
  connect(&ai, &AiHost::profiles_changed, coalesce_, qOverload<>(&QTimer::start));
  // A click goes to what it says: what asks or failed, what waits. With nothing to go to, it
  // shows or hides the Assistant.
  connect(this, &QAbstractButton::clicked, this, [this] {
    close_card();
    if (look_ == Look::NeedsYou || look_ == Look::Failed) {
      window_.ai_commands().reveal(Assistant::Section::Chat);
      if (look_ == Look::Failed) seen();
      return;
    }
    if (look_ == Look::Waiting) return window_.ai_commands().reveal_review(Assistant::ReviewPage::Waiting);
    if (QAction* a = window_.commands().action(QStringLiteral("assistant.toggle"))) a->trigger();
  });
  // It's the AI's: gone with the switch.
  hold_ai_widget(ai.surfaces(), this, "assistant.pill");
  update_look();
}

void AssistantPill::update_look() {
  const AiWork& work = window_.workspace().ai().work();
  const AiChat& chat = work.chat();
  // Work running: the threads answering, the agent turns, and the AI's batches.
  running_ = static_cast<int>(work.answering().size() + work.agent_turns().size());
  paused_ = 0;
  double sum = 0;
  int measured = 0;
  for (const Task* t : window_.workspace().tasks().tasks()) {
    if (t->kind != TaskKind::AiBatch || is_over(t->state)) continue;
    if (t->state == TaskState::Paused) {
      ++paused_;
      continue;
    }
    ++running_;
    if (const auto f = t->fraction()) {
      sum += *f;
      ++measured;
    }
  }
  fraction_ = measured > 0 ? sum / measured : -1;
  waiting_ = work.pending();
  asking_ = chat.asking;
  const bool asking = !asking_.isEmpty() || std::ranges::any_of(chat.entries, [](const AiChatEntry& e) { return e.ask != 0; });
  // A failure is news until it's been looked at.
  const bool ended_badly = !chat.running && !chat.entries.empty() && chat.entries.back().kind == AiChatEntry::Kind::Note && chat.entries.back().failed;
  failure_ = ended_badly ? chat.id + QLatin1Char('#') + QString::number(chat.entries.size()) : QString();
  const bool failed = ended_badly && failure_ != seen_;
  look_ = asking ? Look::NeedsYou : failed ? Look::Failed : work.all_paused() ? Look::Paused : running_ > 0 ? Look::Working : waiting_ > 0 ? Look::Waiting : paused_ > 0 ? Look::Paused : Look::Idle;
  // The chat profile's host, where it's remote.
  host_.clear();
  if (const ai::Profile* p = window_.workspace().ai().profiles().resolve(work.chat_profile().toStdString())) {
    if (ai::reach(p->base_url, window_.workspace().store().get(ai::keys::trusted_hosts)) == ai::Reach::Remote) host_ = QUrl(q(p->base_url)).host();
  }
  mark_->setVisible(look_ == Look::Working);
  switch (look_) {
    case Look::Idle: setToolTip(tr("Show or hide the Assistant")); break;
    case Look::Waiting: setToolTip(waiting_ == 1 ? tr("1 proposal waits for review") : tr("%1 proposals wait for review").arg(waiting_)); break;
    case Look::Working: setToolTip(tr("The AI's work running: hover for it")); break;
    case Look::NeedsYou:
      setToolTip(asking_.isEmpty() ? tr("A tool waits for you to let it run, in the Assistant's chat")
                                   : tr("The Assistant asks before sending this project's code to %1").arg(asking_));
      break;
    case Look::Failed: setToolTip(tr("The last request didn't get an answer: the Assistant's chat says why")); break;
    case Look::Paused:
      setToolTip(work.all_paused() ? tr("All AI work is paused: hover to resume it") : paused_ == 1 ? tr("A batch is paused: Runs resumes it") : tr("%1 batches are paused: Runs resumes them").arg(paused_));
      break;
  }
  setAccessibleName(label());
  if (card() != nullptr) setToolTip(QString());  // it says more
  updateGeometry();
  update();
  // Its card follows what it's about.
  if (card() != nullptr && !card_->in_use()) card_->set(card_content());
}

void AssistantPill::seen() {
  seen_ = failure_;
  coalesce_->start();
}

QString AssistantPill::label() const {
  switch (look_) {
    case Look::Idle:
    case Look::Waiting: return host_.isEmpty() ? tr("Assistant") : tr("Assistant · %1").arg(host_);
    case Look::Working: {
      const QString n = running_ == 1 ? tr("1 running") : tr("%1 running").arg(running_);
      return fraction_ < 0 ? n : QStringLiteral("%1 · %2").arg(n, percent_text(fraction_));
    }
    case Look::NeedsYou: return asking_.isEmpty() ? tr("A tool asks to run") : tr("Asks before sending");
    case Look::Failed: return tr("Request failed");
    case Look::Paused: return tr("Paused");
  }
  return {};
}

const char* AssistantPill::glyph() const {
  switch (look_) {
    case Look::Idle:
    case Look::Waiting: return host_.isEmpty() ? "sparkles" : "globe";
    case Look::Working: return nullptr;  // the progress mark
    case Look::NeedsYou: return asking_.isEmpty() ? "hand" : "globe";
    case Look::Failed: return "circle-x";
    case Look::Paused: return "pause";
  }
  return "sparkles";
}

const char* AssistantPill::tone() const {
  switch (look_) {
    case Look::NeedsYou:
    case Look::Paused: return "ui.warning";
    case Look::Failed: return "ui.error";
    default: return "ui.ai";
  }
}

QSize AssistantPill::sizeHint() const {
  const QFontMetrics fm(font());
  const int h = fm.height() + 2 * space(Space::XS);
  const int lead = look_ == Look::Working ? mark_->sizeHint().width() : icon_px(IconSize::Chip);  // the progress mark is wider than an icon
  int w = space(Space::S) + lead + (short_ ? 0 : space(Space::XS) + fm.horizontalAdvance(label())) + space(Space::S);
  if (look_ == Look::Waiting) w += space(Space::XS) + std::max(fm.height(), fm.horizontalAdvance(QString::number(waiting_)) + 2 * space(Space::XS));
  return {w, h};
}

void AssistantPill::set_short(bool on) {
  if (short_ == on) return;
  short_ = on;
  updateGeometry();
  update();
}

int AssistantPill::spare() const { return isHidden() ? 0 : space(Space::XS) + QFontMetrics(font()).horizontalAdvance(label()); }

void AssistantPill::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const QColor color = tone_color(tone(), this, QPalette::Highlight);
  const QColor surface = tone_color("ui.window", this, QPalette::Window);
  paint_pill(p, QRectF(rect()), color, surface, hover_);
  const int px = icon_px(IconSize::Chip);
  QRect lead(space(Space::S), (height() - px) / 2, px, px);
  if (const char* g = glyph()) {
    p.drawPixmap(lead, ui::icon(g, tone()).pixmap(QSize(px, px), devicePixelRatioF()));
  } else {
    const QSize m = mark_->sizeHint();
    lead = QRect(space(Space::S), (height() - m.height()) / 2, m.width(), m.height());
    mark_->setGeometry(lead);
  }
  const QFontMetrics fm(font());
  const QString words = short_ ? QString() : label();
  const int text_x = lead.right() + 1 + (short_ ? 0 : space(Space::XS));
  p.setFont(font());
  p.setPen(color);
  p.drawText(QRect(text_x, 0, fm.horizontalAdvance(words) + 1, height()), Qt::AlignLeft | Qt::AlignVCenter, words);
  if (look_ == Look::Waiting) {
    // The count, filled in the tone.
    const QString n = QString::number(waiting_);
    const int bh = fm.height() - 2;
    const int bw = std::max(bh, fm.horizontalAdvance(n) + 2 * space(Space::XS));
    const QRectF badge(text_x + fm.horizontalAdvance(words) + space(Space::XS), (height() - bh) / 2.0, bw, bh);
    p.setPen(Qt::NoPen);
    p.setBrush(color);
    p.drawRoundedRect(badge, bh / 2.0, bh / 2.0);
    p.setPen(surface);
    p.drawText(badge, Qt::AlignCenter, n);
  }
}

void AssistantPill::enterEvent(QEnterEvent* event) {
  QAbstractButton::enterEvent(event);
  hover_ = true;
  card() != nullptr ? card_->hold() : hover_open_->start();
  update();
}

void AssistantPill::leaveEvent(QEvent* event) {
  QAbstractButton::leaveEvent(event);
  hover_ = false;
  hover_open_->stop();
  if (card() != nullptr) card_->hide_soon();
  update();
}

void AssistantPill::mousePressEvent(QMouseEvent* event) {
  if (event->button() == Qt::RightButton) {
    const bool open = card() != nullptr && card_->pinned();
    close_card();
    if (!open) open_card(true);
    event->accept();
    return;
  }
  QAbstractButton::mousePressEvent(event);
}

FloatingCard* AssistantPill::card() const { return card_ != nullptr && card_->isVisible() ? card_.data() : nullptr; }

void AssistantPill::close_card() {
  hover_open_->stop();
  if (card() != nullptr) card_->dismiss();
}

void AssistantPill::open_card(bool stays) {
  close_card();
  card_ = new PillCard(this);
  card_->set(card_content());
  if (stays) card_->pin();
  setToolTip(QString());  // it says more
  Tips::hide();
}

QWidget* AssistantPill::card_content() {
  AiHost& ai = window_.workspace().ai();
  AiWork& work = ai.work();
  auto* box = new QWidget(card_);
  box->setObjectName(QStringLiteral("AssistantCard"));
  box->setMinimumWidth(fontMetrics().averageCharWidth() * 52);
  auto* col = new QVBoxLayout(box);
  col->setContentsMargins(space(Space::M), space(Space::M), space(Space::M), space(Space::M));
  col->setSpacing(space(Space::S));
  const auto run = [this](const char* command) {
    close_card();
    if (QAction* a = window_.commands().action(QLatin1String(command))) a->trigger();
  };
  const auto rule = [&] {
    auto* line = new QFrame(box);
    line->setObjectName(QStringLiteral("PopoverRule"));
    line->setFrameShape(QFrame::HLine);
    col->addWidget(line);
  };
  // What it's doing, and Runs.
  auto* head = new QHBoxLayout;
  head->setSpacing(space(Space::S));
  auto* state = new Chip(label(), look_ == Look::NeedsYou || look_ == Look::Paused ? Tone::Warning : look_ == Look::Failed ? Tone::Error : Tone::Ai, box);
  state->setObjectName(QStringLiteral("AssistantState"));
  head->addWidget(state);
  head->addStretch(1);
  auto* runs = new QPushButton(tr("Open runs"), box);
  runs->setObjectName(QStringLiteral("AssistantOpenRuns"));
  connect(runs, &QPushButton::clicked, this, [run] { run("assistant.runs"); });
  head->addWidget(runs);
  col->addLayout(head);
  // The work running: the conversation answering, and each batch and agent turn as Runs' tasks.
  if (const std::vector<QString> asking = work.answering(); !asking.empty()) {
    auto* row = new QHBoxLayout;
    row->setSpacing(space(Space::S));
    auto* mark = new QLabel(box);
    set_label_icon(mark, "message-square", metrics::icon, "ui.ai");
    row->addWidget(mark);
    row->addWidget(new QLabel(asking.size() == 1 ? tr("The chat is answering…") : tr("%1 threads are answering…").arg(asking.size()), box), 1);
    auto* stop = new QPushButton(tr("Stop"), box);
    stop->setObjectName(QStringLiteral("AssistantStopChat"));
    connect(stop, &QPushButton::clicked, this, [this, &work, asking] {
      for (const QString& chat : asking) work.stop_chat(chat);
      close_card();
    });
    row->addWidget(stop);
    col->addLayout(row);
  }
  for (const Task* t : window_.workspace().tasks().tasks()) {
    if ((t->kind != TaskKind::AiBatch && t->kind != TaskKind::AiAgent) || is_over(t->state)) continue;
    auto* row = new TaskRow(window_.workspace().tasks(), t->id, box);
    row->setObjectName(QStringLiteral("AssistantRun"));
    row->set_card(true);
    col->addWidget(row);
  }
  // What waits for review.
  if (const int n = work.pending(); n > 0) {
    rule();
    auto* row = new QHBoxLayout;
    row->setSpacing(space(Space::S));
    auto* mark = new QLabel(box);
    set_label_icon(mark, "git-pull-request-arrow", metrics::icon, "ui.ai");
    row->addWidget(mark);
    auto* says = new QLabel(n == 1 ? tr("<b>1 proposal</b> waits for review") : tr("<b>%1 proposals</b> wait for review").arg(n), box);
    says->setObjectName(QStringLiteral("AssistantWaiting"));
    row->addWidget(says, 1);
    auto* review = new QPushButton(tr("Review"), box);
    review->setObjectName(QStringLiteral("AssistantReviewNow"));
    connect(review, &QPushButton::clicked, this, [run] { run("assistant.review"); });
    row->addWidget(review);
    col->addLayout(row);
  }
  rule();
  // The profile the conversation goes to, and the others to switch to.
  auto* grid = new QGridLayout;
  grid->setHorizontalSpacing(space(Space::M));
  grid->setVerticalSpacing(space(Space::XS));
  grid->addWidget(dim_label(tr("Profile"), box), 0, 0);
  auto* profile_row = new QHBoxLayout;
  profile_row->setSpacing(space(Space::XS));
  const ai::Profile* profile = ai.profiles().resolve(work.chat_profile().toStdString());  // the setting may name a role
  const QString name = profile != nullptr ? q(profile->name) : ai.profiles().profiles.empty() ? QString() : work.chat_profile();
  auto* reach = new QLabel(box);
  set_label_icon(reach, profile != nullptr ? reach_badge(ai.reach(profile->base_url)) : ui::icon("globe", "ui.secondary_text"), metrics::icon);
  if (profile != nullptr) reach->setToolTip(reach_words(ai.reach(profile->base_url)));
  profile_row->addWidget(reach);
  auto* profile_name = new QLabel(name.isEmpty() ? tr("No profile") : QStringLiteral("<b>%1</b>").arg(name.toHtmlEscaped()), box);
  profile_name->setObjectName(QStringLiteral("AssistantProfile"));
  profile_row->addWidget(profile_name);
  if (profile != nullptr && !profile->model.empty()) profile_row->addWidget(dim_label(q(profile->model), box));
  profile_row->addStretch(1);
  auto* change = new QToolButton(box);
  change->setObjectName(QStringLiteral("AssistantSwitchProfile"));
  change->setText(tr("Switch"));
  change->setIcon(ui::icon("chevron-down", "ui.icon"));
  change->setIconSize(QSize(icon_px(IconSize::Chip), icon_px(IconSize::Chip)));
  change->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  change->setLayoutDirection(Qt::RightToLeft);
  change->setAutoRaise(true);
  connect(change, &QToolButton::clicked, this, [this, &ai, &work, change, name] {
    // The window's menu, not the card's: a menu can't open from a window that has no grab.
    if (card() != nullptr) card_->pin();
    auto* menu = new ItemMenu(this);
    menu->setObjectName(QStringLiteral("AssistantProfiles"));
    menu->setAttribute(Qt::WA_DeleteOnClose);
    for (const ai::Profile& p : ai.profiles().profiles) {
      const QString n = q(p.name);
      QAction* a = menu->addAction(n + QLatin1Char('\t') + reach_words(ai.reach(p.base_url)), this, [this, &work, n] {
        work.set_chat_profile(n);
        close_card();
      });
      a->setCheckable(true);
      a->setChecked(n == name);
    }
    if (!menu->isEmpty()) menu->addSeparator();
    menu->addAction(tr("Manage profiles…"), this, [this] {
      close_card();
      window_.show_settings_page(QStringLiteral("ai.profiles"));
    });
    menu->popup(change->mapToGlobal(QPoint(0, change->height())));
  });
  profile_row->addWidget(change);
  grid->addLayout(profile_row, 0, 1);
  // Today's usage in this project, from its audit log (none while it's off).
  const project::Project* project = window_.workspace().session().project();
  if (project != nullptr && window_.workspace().store().get(ai::keys::audit_enabled, window_.workspace().session().context())) {
    const QString since = QDateTime(QDate::currentDate(), QTime(0, 0)).toUTC().toString(QStringLiteral("yyyy-MM-ddTHH:mm:ss.zzzZ"));
    if (auto today = ai::audit_totals(project->locator().sidecar() / "ai" / "audit.jsonl", since.toStdString()); today && today->requests > 0) {
      grid->addWidget(dim_label(tr("Today"), box), 1, 0);
      // What it cost, at each profile's prices as they are now, where it has them.
      double cost = 0;
      bool priced = false;
      for (const auto& [used_on, used_by] : today->by_profile) {
        const ai::Profile* p = window_.workspace().ai().profiles().find(used_on);
        const auto prices = p != nullptr ? ai::prices_of(*p) : std::nullopt;
        if (!prices) continue;
        ai::Usage u;
        u.prompt_tokens = static_cast<int>(std::min<std::int64_t>(used_by.first, std::numeric_limits<int>::max()));
        u.completion_tokens = static_cast<int>(std::min<std::int64_t>(used_by.second, std::numeric_limits<int>::max()));
        cost += ai::cost_of(u, *prices);
        priced = true;
      }
      auto* used = new QLabel(tr("%1 tokens in · %2 out · %3").arg(short_count(today->prompt_tokens), short_count(today->completion_tokens),
                                                                   tr("%n request(s)", nullptr, static_cast<int>(today->requests))) +
                                  (priced ? QStringLiteral(" · ") + QString::fromStdString(ai::cost_text(cost)) : QString()),
                              box);
      if (priced) used->setToolTip(tr("The cost at each profile's prices as they are now"));
      used->setObjectName(QStringLiteral("AssistantToday"));
      set_text_role(used, TextRole::Small);
      grid->addWidget(used, 1, 1);
      // Ghost names' background requests, their own line.
      if (const auto ghosts = today->by_client.find("ghost names"); ghosts != today->by_client.end() && ghosts->second.first > 0) {
        auto* ghost = new QLabel(tr("Ghost names · %n function(s) · %1 tokens", nullptr, ghosts->second.first).arg(short_count(ghosts->second.second)), box);
        ghost->setObjectName(QStringLiteral("AssistantTodayGhosts"));
        set_text_role(ghost, TextRole::Small);
        ghost->setForegroundRole(QPalette::PlaceholderText);
        grid->addWidget(ghost, 2, 1);
      }
    }
  }
  grid->setColumnStretch(1, 1);
  col->addLayout(grid);
  // Pause All AI Work: every batch paused and new requests held, until it's switched back.
  rule();
  auto* pause_row = new QHBoxLayout;
  pause_row->setSpacing(space(Space::S));
  auto* pause_label = new QLabel(tr("Pause all AI work"), box);
  pause_row->addWidget(pause_label, 1);
  auto* pause = new Switch(box);
  pause->setObjectName(QStringLiteral("AssistantPauseAll"));
  pause->setChecked(work.all_paused());
  pause->setToolTip(tr("Every batch pauses and new requests wait, the chat's too; those under way finish"));
  pause_label->setBuddy(pause);
  connect(pause, &QAbstractButton::toggled, this, [this](bool on) { window_.workspace().ai().work().set_all_paused(on); });
  pause_row->addWidget(pause);
  col->addLayout(pause_row);
  return box;
}

}  // namespace geryon::ui
