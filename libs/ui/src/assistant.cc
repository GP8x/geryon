#include "geryon/ui/assistant.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/review_list.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/fonts.hh"

#include <QApplication>
#include <QAbstractButton>
#include <QButtonGroup>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QMenu>
#include <QMouseEvent>
#include <QKeyEvent>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QStyledItemDelegate>
#include <QPainter>
#include <QStackedWidget>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <optional>
#include <ranges>
#include <set>

#include "geryon/ai/transcript.hh"
#include "geryon/ui/ai_changes_panel.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/runs_view.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/thread_list.hh"
#include "geryon/ui/workspace.hh"
#include "icon_label.hh"
#include "rows_filter.hh"

namespace geryon::ui {

namespace {

constexpr int kRunRole = Qt::UserRole + 1;
constexpr int kIndexRole = Qt::UserRole + 2;

QString q(const std::string& s) { return QString::fromStdString(s); }

/// A row of a page's own controls, as a panel's bar is spaced; one with a field stands off the
/// edges, as the composer does: the ring round it touches nothing.
QHBoxLayout* page_bar(bool field = false) {
  auto* row = new QHBoxLayout;
  set_bar_metrics(row);
  if (field) row->setContentsMargins(space(Space::S), space(Space::S), space(Space::S), space(Space::XS));
  return row;
}

/// The page under a section's own row, edge to edge.
QVBoxLayout* page_layout(QWidget* page) {
  auto* layout = new QVBoxLayout(page);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  return layout;
}

/// A thread's name, as much of it as there's room for (the whole in its tooltip and its "whole"
/// property); a click is the way to change it.
class ThreadTitle : public QLabel {
 public:
  ThreadTitle(std::function<void()> clicked, QWidget* parent) : QLabel(parent), clicked_(std::move(clicked)) {
    set_text_role(this, TextRole::Strong);
    setCursor(Qt::IBeamCursor);
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  }
  void set(const QString& name) {
    if (property("whole").toString() == name) return;
    setProperty("whole", name);
    setToolTip(name);
    updateGeometry();
    update();
  }
  [[nodiscard]] QSize sizeHint() const override { return {fontMetrics().horizontalAdvance(property("whole").toString()) + 1, fontMetrics().height()}; }
  [[nodiscard]] QSize minimumSizeHint() const override { return {fontMetrics().averageCharWidth() * 8, fontMetrics().height()}; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setPen(palette().color(QPalette::BrightText));
    p.drawText(rect(), Qt::AlignLeft | Qt::AlignVCenter, fontMetrics().elidedText(property("whole").toString(), Qt::ElideRight, width()));
  }
  void mouseReleaseEvent(QMouseEvent* event) override {
    if (event->button() == Qt::LeftButton && rect().contains(event->position().toPoint()) && clicked_) clicked_();
  }

 private:
  std::function<void()> clicked_;
};

constexpr int kOpenWidth = 432;  ///< first opened: its four sections keep their icons
constexpr int kLeastWidth = 304;  ///< no narrower: its sections as icons with their counts and the header's buttons, and the composer's row

}  // namespace

Assistant::Assistant(AiWork& work, MainWindow& window, QWidget* parent) : QWidget(parent), work_(work), window_(window) {
  setObjectName(QStringLiteral("Assistant"));
  // One surface, as its lists and its chat are: the strips between them aren't the window's.
  setBackgroundRole(QPalette::Base);
  setAutoFillBackground(true);
  QVBoxLayout* outer = page_layout(this);
  // Its header, in its tab's place while it's alone in its area: its mark, the sections as flat
  // tabs (Review's count on it), then New thread and ⤢; the area's ··· after them.
  setProperty("own_header", true);
  setProperty("sidebar_width", kOpenWidth);
  setProperty("least_width", kLeastWidth);
  QHBoxLayout* bar = bar_layout();
  mark_ = new QLabel(this);
  mark_->setObjectName(QStringLiteral("AssistantMark"));
  set_label_icon(mark_, "sparkles", metrics::icon, "ui.ai");
  bar->addWidget(mark_);
  sections_frame_ = flat_tabs({{"message-square", tr("Chat")}, {"git-pull-request-arrow", tr("Review")}, {"activity", tr("Runs")},
                               {"rotate-ccw-clock", tr("History")}},
                              this, sections_);
  sections_frame_->setObjectName(QStringLiteral("AssistantSections"));
  bar->addWidget(sections_frame_);
  back_ = bar_button("arrow-left", tr("Back to the conversation"), this);
  back_->setObjectName(QStringLiteral("AssistantBack"));
  back_->setText(tr("Conversation"));
  back_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  back_->hide();
  connect(back_, &QToolButton::clicked, this, &Assistant::go_back);
  bar->addWidget(back_);
  place_ = new QLabel(this);
  place_->setObjectName(QStringLiteral("AssistantPlace"));
  set_text_role(place_, TextRole::Strong);
  place_->hide();
  bar->addWidget(place_);
  // In the AI layout the header is the thread's: its name, which a click or the pencil changes
  // where it stands.
  thread_title_ = new ThreadTitle([this] { rename_here(); }, this);
  thread_title_->setObjectName(QStringLiteral("AssistantThreadTitle"));
  thread_title_->hide();
  bar->addWidget(thread_title_);
  thread_edit_ = new QLineEdit(this);
  thread_edit_->setObjectName(QStringLiteral("AssistantThreadRename"));
  thread_edit_->hide();
  thread_edit_->installEventFilter(this);
  connect(thread_edit_, &QLineEdit::returnPressed, this, [this] { end_rename(true); });
  bar->addWidget(thread_edit_, 1000);
  thread_pencil_ = bar_button("pencil", tr("Rename the thread"), this);
  thread_pencil_->setObjectName(QStringLiteral("AssistantThreadPencil"));
  thread_pencil_->hide();
  connect(thread_pencil_, &QAbstractButton::clicked, this, &Assistant::rename_here);
  bar->addWidget(thread_pencil_);
  bar->addStretch(1);
  // The AI layout's meter, there in its place.
  meter_text_ = new QLabel(this);
  meter_text_->setObjectName(QStringLiteral("AssistantMeterText"));
  meter_text_->setForegroundRole(QPalette::PlaceholderText);
  set_text_role(meter_text_, TextRole::Small);
  meter_text_->hide();
  meter_text_->setCursor(Qt::PointingHandCursor);
  meter_text_->installEventFilter(this);  // a click opens what goes with the message
  bar->addWidget(meter_text_);
  auto* meter_bar = new BudgetBar(this);
  meter_bar->setObjectName(QStringLiteral("AssistantMeterBar"));
  meter_bar->setFixedWidth(space(Space::XL) * 3);
  meter_bar->hide();
  meter_bar_ = meter_bar;
  bar->addWidget(meter_bar, 0, Qt::AlignVCenter);
  auto* new_thread = bar_button("plus", tr("New thread"), this);
  new_thread->setObjectName(QStringLiteral("AssistantNewThread"));
  new_thread_ = new_thread;
  bar->addWidget(new_thread);
  // In Runs, what there is to start is a batch.
  new_batch_ = bar_button("list-plus", tr("New batch run: one action over many functions"), this);
  new_batch_->setObjectName(QStringLiteral("AssistantNewBatch"));
  new_batch_->hide();
  bar->addWidget(new_batch_);
  connect(new_batch_, &QAbstractButton::clicked, this, [this] { window_.open_ai_batch(); });
  auto* agent = bar_button("panel-left", tr("The AI layout: the threads, the conversation, the code following the run and its changes; again, the Code layout"), this);
  agent->setObjectName(QStringLiteral("AssistantAgentView"));
  agent_view_ = agent;
  bar->addWidget(agent);
  connect(agent, &QAbstractButton::clicked, this, &Assistant::agent_view_requested);
  auto* floating = bar_button("maximize-2", tr("Float the Assistant, or dock it again"), this);
  floating->setObjectName(QStringLiteral("AssistantFloat"));
  float_ = floating;
  bar->addWidget(floating);
  outer->addLayout(bar);
  pages_ = new QStackedWidget(this);
  outer->addWidget(pages_, 1);
  connect(sections_, &QButtonGroup::idClicked, this, [this](int section) { show_section(static_cast<Section>(section)); });
  // A section behind doesn't hold the sidebar wider than the one in front needs.
  connect(new_thread, &QAbstractButton::clicked, this, [this] {
    chat_->new_thread();
    show_section(Section::Chat);
    chat_->setFocus(Qt::OtherFocusReason);
  });
  connect(floating, &QAbstractButton::clicked, this, &Assistant::float_requested);
  // Under the title bar's ⋯: what Review does less often.
  const auto rare = [&](const char* name, const char* glyph, const QString& text, bool checkable) {
    auto* b = bar_button(glyph, text, this);
    b->setObjectName(QString::fromLatin1(name));
    b->setProperty("rare", true);
    b->setCheckable(checkable);
    b->hide();  // in the ⋯, never in the bar: no room is kept for it
    bar->addWidget(b);
    return b;
  };
  accept_all_ = rare("AssistantAcceptAll", "check-check", tr("Accept All Waiting"), false);
  connect(accept_all_, &QAbstractButton::clicked, this, [this] { waiting_->accept_all(); });
  clear_runs_ = rare("AssistantClearRuns", "brush-cleaning", tr("Clear Finished Runs"), false);
  connect(clear_runs_, &QAbstractButton::clicked, this, [this] { runs_view_->clear_finished(); });
  auto_apply_ = rare("AssistantAutoApply", "badge-check", tr("Auto-Apply This Session"), true);
  connect(auto_apply_, &QAbstractButton::toggled, this, [this](bool on) { work_.set_auto_apply(on); });

  // Chat.
  chat_ = new AiPanel(work_, window_, pages_);
  pages_->addWidget(chat_);
  QToolButton* reasoning = rare("AssistantReasoning", "brain", tr("Show Reasoning"), true);
  connect(reasoning, &QAbstractButton::toggled, chat_, &AiPanel::set_reasoning);
  copy_thread_ = rare("AssistantCopyThread", "copy", tr("Copy Conversation"), false);
  connect(copy_thread_, &QAbstractButton::clicked, chat_, &AiPanel::copy_conversation);
  pin_thread_ = rare("AssistantPinThread", "pin", tr("Pin Thread"), true);
  connect(pin_thread_, &QAbstractButton::toggled, this, [this](bool on) {
    if (auto pinned = work_.pin_thread(work_.chat().id, on); !pinned) notify_error(this, tr("Couldn't pin the thread"), QString::fromStdString(pinned.error().message));
  });
  delete_thread_ = rare("AssistantDeleteThread", "trash", tr("Delete Thread…"), false);
  connect(delete_thread_, &QAbstractButton::clicked, this, [this] {
    const QString id = work_.chat().id;
    Ask a;
    a.kind = AskKind::Destructive;
    a.title = tr("Delete “%1”?").arg(thread_name());
    a.body = tr("Its messages go from the project, and the changes kept with it to review again. What it changed in the program stays.");
    a.accept = tr("Delete thread");
    if (ask(this, a).answer != Answer::Accept) return;
    if (auto gone = work_.delete_thread(id); !gone) notify_error(this, tr("Couldn't delete the thread"), QString::fromStdString(gone.error().message));
  });

  // Review: Waiting, Applied, Rejected.
  auto* review = new QWidget(pages_);
  review->setObjectName(QStringLiteral("AssistantReview"));
  QVBoxLayout* review_layout = page_layout(review);
  QHBoxLayout* review_bar = page_bar();
  review_pages_frame_ = flat_tabs({{{}, tr("Waiting")}, {{}, tr("Applied")}, {{}, tr("Rejected")}}, review, review_pages_);
  review_pages_frame_->setObjectName(QStringLiteral("AssistantReviewPages"));
  review_bar->addWidget(review_pages_frame_);
  review_bar->addStretch(1);
  review_layout->addLayout(review_bar);
  review_stack_ = new QStackedWidget(review);
  review_layout->addWidget(review_stack_, 1);
  waiting_ = new ReviewPanel(work_, window_, review_stack_);
  review_stack_->addWidget(waiting_);
  applied_ = new AiChangesPanel(window_, review_stack_);
  review_stack_->addWidget(applied_);
  connect(review_pages_, &QButtonGroup::idClicked, this, [this](int page) { show_review(static_cast<ReviewPage>(page)); });

  auto* rejected = new QWidget(review_stack_);
  rejected->setObjectName(QStringLiteral("AssistantRejected"));
  QVBoxLayout* rejected_layout = page_layout(rejected);
  QHBoxLayout* rejected_bar = page_bar(true);
  rejected_filter_ = panel_filter(rejected);
  rejected_bar->addWidget(rejected_filter_, 1);
  restore_ = new QPushButton(tr("Restore"), rejected);
  restore_->setObjectName(QStringLiteral("AssistantRestore"));
  restore_->setToolTip(tr("Put the ticked proposals back in Waiting"));
  rejected_bar->addWidget(restore_);
  auto* more = bar_button("ellipsis", tr("More"), rejected);
  more->setObjectName(QStringLiteral("AssistantRejectedMore"));
  more->setPopupMode(QToolButton::InstantPopup);
  auto* more_menu = new ItemMenu(more);
  more_menu->addAction(tr("Clear rejected"), this, &Assistant::clear_rejected)->setObjectName(QStringLiteral("AssistantClearRejected"));
  more->setMenu(more_menu);
  rejected_more_ = more;
  rejected_bar->addWidget(more);
  rejected_layout->addLayout(rejected_bar);
  rejected_tree_ = new QTreeWidget(rejected);
  rejected_tree_->setObjectName(QStringLiteral("AssistantRejectedTree"));
  rejected_tree_->setHeaderLabels({tr("Proposal"), tr("Where"), tr("Now"), tr("Proposed"), tr("Confidence"), tr("Why")});
  rejected_tree_->setFrameShape(QFrame::NoFrame);
  auto* rejected_rows = new ReviewRows(rejected_tree_);
  rejected_rows->set_code_font(code_font(window_.workspace().store()));
  rejected_ = new EmptyStack(rejected_tree_, rejected);
  rejected_layout->addWidget(rejected_, 1);
  review_stack_->addWidget(rejected);
  connect(restore_, &QPushButton::clicked, this, &Assistant::restore_checked);
  rejected_filtering_ = new RowsFilter(window_.workspace().store(), rejected_filter_, nullptr, [this](const TextFilter&) {
    refresh_rejected();
    return 0;
  });
  // A run's box ticks all of it.
  connect(rejected_tree_, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem* item, int column) {
    if (column != 0) return;
    if (item->parent() == nullptr) {
      const QSignalBlocker quiet(rejected_tree_);
      for (int i = 0; i < item->childCount(); ++i) item->child(i)->setCheckState(0, item->checkState(0));
    }
    update_restore();
  });
  pages_->addWidget(review);

  // Runs: the AI's work, running first, then what finished by the day it ended.
  auto* runs_scroll = new QScrollArea(pages_);
  runs_scroll->setObjectName(QStringLiteral("AssistantRuns"));
  runs_scroll->setWidgetResizable(true);
  runs_scroll->setFrameShape(QFrame::NoFrame);
  runs_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);  // its cards take the width there is
  runs_view_ = new RunsView(work_, window_, runs_scroll);
  runs_scroll->setWidget(runs_view_);
  runs_ = new EmptyStack(runs_scroll, pages_);
  pages_->addWidget(runs_);
  connect(runs_view_, &RunsView::counted, this, &Assistant::refresh_runs);

  // History: the conversations kept in the project.
  auto* history = new QWidget(pages_);
  history->setObjectName(QStringLiteral("AssistantHistory"));
  QVBoxLayout* history_layout = page_layout(history);
  QHBoxLayout* history_bar = page_bar(true);
  history_filter_ = panel_filter(history, tr("Search threads…"));
  history_bar->addWidget(history_filter_, 1);
  history_layout->addLayout(history_bar);
  history_list_ = new ThreadList(work_, window_, history);
  history_list_->setObjectName(QStringLiteral("AssistantHistoryList"));
  history_list_->set_here([this] { return chat_->function_in_front(); });
  connect(chat_, &AiPanel::function_changed, history_list_, &ThreadList::refresh_soon);
  history_ = new EmptyStack(history_list_, history);
  history_layout->addWidget(history_, 1);
  pages_->addWidget(history);
  history_filtering_ = new RowsFilter(window_.workspace().store(), history_filter_, nullptr, [this](const TextFilter&) {
    fill_history();
    return 0;
  });
  connect(history_list_, &ThreadList::thread_opened, this, [this] { show_section(Section::Chat); });
  connect(history_list_, &ThreadList::runs_asked, this, [this] { show_section(Section::Runs); });
  connect(history_list_, &ThreadList::filled, this, [this](int total, bool shown) {
    history_filter_->setPlaceholderText(total == 0 ? tr("Search threads…") : tr("Search %n thread(s)", nullptr, static_cast<int>(total)));
    if (shown) {
      history_->show_content();
    } else if (total == 0) {
      history_->show_empty(EmptyPicture::Search, tr("No conversations yet"), tr("Conversations with the Assistant are kept in the project, and listed here to open again."));
    } else {
      history_->show_empty(EmptyPicture::Search, tr("No conversation matches"));
    }
  });

  connect(&work_, &AiWork::review_changed, this, [this] {
    update_counts();
    if (review_page() == ReviewPage::Rejected) refresh_rejected();
  });
  connect(&work_, &AiWork::chat_changed, this, [this] {
    update_thread_actions();
    if (section() == Section::History) fill_history();
    if (agent_layout_) refresh_head();
  });
  connect(chat_, &AiPanel::meter_changed, this, [this] {
    if (agent_layout_) refresh_head();
  });
  size_to_front(pages_);
  size_to_front(review_stack_);
  show_section(Section::Chat);
  update_counts();
  refresh_runs();
}

void Assistant::show_section(Section section) {
  if (review_only_) section = Section::Review;
  const QWidget* had = QApplication::focusWidget();
  const bool keys = had != nullptr && static_cast<int>(section) != pages_->currentIndex() && pages_->isAncestorOf(had);
  pages_->setCurrentIndex(static_cast<int>(section));
  if (QAbstractButton* b = sections_->button(static_cast<int>(section))) b->setChecked(true);
  if (section == Section::Review) show_review(review_page());
  if (section == Section::History) fill_history();
  if (section == Section::Runs) runs_view_->refresh();
  if (away()) end_rename(true);
  update_header();
  update_new_buttons();
  update_focus();
  if (keys) setFocus();  // the page that had the keys is hidden: to what the new one is worked with
}

bool Assistant::away() const { return agent_layout_ && !review_only_ && section() != Section::Chat; }

void Assistant::go_back() {
  show_section(Section::Chat);
  chat_->setFocus(Qt::OtherFocusReason);
}

void Assistant::keyPressEvent(QKeyEvent* event) {
  if (away() && event->key() == Qt::Key_Escape && event->modifiers() == Qt::NoModifier) return go_back();
  QWidget::keyPressEvent(event);
}

void Assistant::update_header() {
  const bool thread = agent_layout_ && !review_only_, behind = away();
  sections_frame_->setVisible(!agent_layout_ && !review_only_);
  back_->setVisible(behind);
  place_->setVisible(behind);
  if (behind) place_->setText(section_button(section())->text());
  mark_->setVisible(!review_only_ && !behind);
  const bool named = thread && !behind && thread_edit_->isHidden();
  thread_title_->setVisible(named);
  thread_pencil_->setVisible(named);
  meter_text_->setVisible(thread && !behind);
  meter_bar_->setVisible(thread && !behind && metered_);
}

void Assistant::update_new_buttons() {
  const bool runs = section() == Section::Runs;
  new_batch_->setVisible(runs && !review_only_);
  new_thread_->setVisible(!runs && !review_only_);
}

Assistant::Section Assistant::section() const { return static_cast<Section>(pages_->currentIndex()); }

void Assistant::show_review(ReviewPage page) {
  if (review_only_) page = ReviewPage::Waiting;
  if (page == ReviewPage::Waiting && !waiting_shown_) page = ReviewPage::Applied;
  review_stack_->setCurrentIndex(static_cast<int>(page));
  if (QAbstractButton* b = review_pages_->button(static_cast<int>(page))) b->setChecked(true);
  if (page == ReviewPage::Applied) applied_->refresh();
  if (page == ReviewPage::Rejected) refresh_rejected();
  update_focus();
}

Assistant::ReviewPage Assistant::review_page() const { return static_cast<ReviewPage>(review_stack_->currentIndex()); }

void Assistant::set_review_only(bool only) {
  if (only == review_only_) return;
  review_only_ = only;
  // Review alone has its tab back, which names it.
  setProperty("own_header", !only);
  update_header();
  update_new_buttons();
  review_pages_frame_->setVisible(!only);
  if (only) show_section(Section::Review);
  Q_EMIT title_changed();
}

void Assistant::set_waiting_shown(bool shown) {
  if (shown == waiting_shown_) return;
  waiting_shown_ = shown;
  review_button(ReviewPage::Waiting)->setVisible(shown);
  if (!shown && review_page() == ReviewPage::Waiting) show_review(ReviewPage::Applied);
}

QString Assistant::title() const {
  if (review_only_) return tr("Review");
  return agent_layout_ ? head_title_ : tr("Assistant");
}

QIcon Assistant::mark() const {
  if (review_only_) return icon("list-checks");
  return icon(agent_layout_ ? (head_agent_ ? "bot" : "message-square") : "sparkles");
}

void Assistant::set_agent_layout(bool on) {
  if (on == agent_layout_) return;
  agent_layout_ = on;
  // The conversation alone: its header names the thread. (There's only ever the one: no tab.)
  setProperty("own_header", !review_only_);
  end_rename(false);
  for (QWidget* w : {static_cast<QWidget*>(agent_view_), static_cast<QWidget*>(float_)}) w->setVisible(!on);
  set_label_icon(mark_, "sparkles", metrics::icon, "ui.ai");
  chat_->set_meter_shown(!on);  // the header has it
  if (on) {
    show_section(Section::Chat);
    refresh_head();
  }
  update_header();
  Q_EMIT title_changed();
}

QString Assistant::meter_text() const { return meter_text_->text(); }

QString Assistant::thread_name() const {
  const AiChat& chat = work_.chat();
  if (!chat.title.isEmpty()) return chat.title;
  const auto first = std::ranges::find(chat.entries, AiChatEntry::Kind::User, &AiChatEntry::kind);
  return first != chat.entries.end() ? first->text.simplified() : tr("New thread");
}

void Assistant::update_thread_actions() {
  const AiChat& chat = work_.chat();
  const bool any = !chat.entries.empty();
  copy_thread_->setEnabled(any);
  pin_thread_->setEnabled(any);
  delete_thread_->setEnabled(any && !chat.running);
  const QSignalBlocker quiet(pin_thread_);
  pin_thread_->setChecked(chat.pinned);
}

void Assistant::rename_here() {
  if (work_.chat().id.isEmpty()) return;  // nothing said in it yet
  thread_title_->hide();
  thread_pencil_->hide();
  thread_edit_->setText(thread_name());
  thread_edit_->show();
  thread_edit_->selectAll();
  thread_edit_->setFocus(Qt::OtherFocusReason);
}

void Assistant::end_rename(bool keep) {
  if (thread_edit_ == nullptr || thread_edit_->isHidden()) return;
  const QString name = thread_edit_->text().trimmed();
  thread_edit_->hide();
  update_header();
  if (keep && name != thread_name()) {
    if (auto renamed = work_.rename_thread(work_.chat().id, name); !renamed) {
      notify_error(this, tr("Couldn't rename the thread"), QString::fromStdString(renamed.error().message));
    }
  }
  refresh_head();
}

bool Assistant::eventFilter(QObject* watched, QEvent* event) {
  if (watched == meter_text_ && event->type() == QEvent::MouseButtonRelease) {
    chat_->open_meter();
    return true;
  }
  if (watched == thread_edit_) {
    if (event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape) {
      end_rename(false);
      return true;
    }
    // Gone elsewhere: what was typed is kept, as a rename in the tables is.
    if (event->type() == QEvent::FocusOut && static_cast<QFocusEvent*>(event)->reason() != Qt::PopupFocusReason) end_rename(true);
  }
  return QWidget::eventFilter(watched, event);
}

void Assistant::refresh_head() {
  const AiChat& chat = work_.chat();
  std::optional<AiWork::AgentTurn> turn;
  for (const AiWork::AgentTurn& t : work_.agent_turns()) {
    if (t.chat == chat.id) turn = t;
  }
  // The thread's name: its run's while one goes, its own, or what was said first.
  QString title = turn ? tr("Agent: %1").arg(turn->title) : chat.title;
  if (title.isEmpty()) {
    const auto first = std::ranges::find(chat.entries, AiChatEntry::Kind::User, &AiChatEntry::kind);
    title = first != chat.entries.end() ? first->text.simplified() : tr("New thread");
  }
  constexpr int kMost = 48;
  if (title.size() > kMost) title = title.left(kMost - 1) + QChar(0x2026);
  const bool agent = chat.agent || turn.has_value();
  if (agent_layout_) {
    static_cast<ThreadTitle*>(thread_title_)->set(thread_name());
    set_label_icon(mark_, agent ? "bot" : "message-square", metrics::icon, "ui.ai");
  }
  // The meter: the run's spend against its budget, else the next message's against the window.
  qint64 spent = 0, of = 0;
  if (turn) {
    spent = turn->tokens;
    of = turn->max_tokens;
  } else {
    const auto [total, window] = chat_->meter();
    spent = total;
    of = window;
  }
  meter_text_->setText(of > 0 ? tr("%1 of %2 tokens").arg(short_count(spent), short_count(of)) : tr("%1 tokens").arg(short_count(spent)));
  meter_text_->setToolTip(turn ? tr("What this run has spent, of its budget") : tr("About what the next message would take, of the model's context window"));
  static_cast<BudgetBar*>(meter_bar_)->set(of > 0 ? static_cast<double>(spent) / static_cast<double>(of) : 0);
  metered_ = of > 0;
  update_header();
  if (title != head_title_ || agent != head_agent_) {
    head_title_ = title;
    head_agent_ = agent;
    Q_EMIT title_changed();
  }
}

QAbstractButton* Assistant::section_button(Section section) const { return sections_->button(static_cast<int>(section)); }
QAbstractButton* Assistant::review_button(ReviewPage page) const { return review_pages_->button(static_cast<int>(page)); }

void Assistant::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  if (section() == Section::History) fill_history();
  if (section() == Section::Review && review_page() == ReviewPage::Applied) applied_->refresh();
}

void Assistant::update_counts() {
  // What waits, on Review and on Waiting; what the ⋯ offers.
  const int pending = work_.pending();
  accept_all_->setEnabled(pending > 0);
  update_thread_actions();
  {
    const QSignalBlocker quiet(auto_apply_);
    auto_apply_->setChecked(work_.auto_apply());
  }
  static_cast<FlatTab*>(section_button(Section::Review))->set_count(pending);
  static_cast<FlatTab*>(review_button(ReviewPage::Waiting))->set_count(pending);
}

void Assistant::update_focus() {
  QWidget* proxy = nullptr;
  switch (section()) {
    case Section::Chat: proxy = chat_; break;
    case Section::Review:
      proxy = review_page() == ReviewPage::Waiting ? static_cast<QWidget*>(waiting_->tree())
              : review_page() == ReviewPage::Applied ? static_cast<QWidget*>(applied_->tree())
                                                     : static_cast<QWidget*>(rejected_tree_);
      break;
    case Section::Runs: break;
    case Section::History: proxy = history_filter_; break;
  }
  setFocusProxy(proxy);
}

void Assistant::refresh_rejected() {
  // Which runs were folded, and what was ticked, kept as it's drawn again.
  std::set<QString> folded;
  std::set<std::pair<QString, int>> ticked;
  for (int i = 0; i < rejected_tree_->topLevelItemCount(); ++i) {
    const QTreeWidgetItem* run = rejected_tree_->topLevelItem(i);
    if (!run->isExpanded()) folded.insert(run->data(0, kRunRole).toString());
    for (int c = 0; c < run->childCount(); ++c) {
      if (run->child(c)->checkState(0) == Qt::Checked) ticked.emplace(run->data(0, kRunRole).toString(), run->child(c)->data(0, kIndexRole).toInt());
    }
  }
  const QSignalBlocker quiet(rejected_tree_);
  rejected_tree_->clear();
  const TextFilter filter = rejected_filtering_->filter();
  // The newest run first.
  const std::vector<ReviewRun>& runs = work_.rejected();
  for (const ReviewRun& run : std::views::reverse(runs)) {
    auto* group = new QTreeWidgetItem(rejected_tree_, {run.title});
    group->setData(0, kRunRole, run.id);
    group->setData(0, kRowGroupRole, true);
    group->setData(0, kRowIconRole, run.type ? QStringLiteral("braces") : QStringLiteral("sparkles"));
    group->setFirstColumnSpanned(true);
    group->setToolTip(0, tr("%1 · %2, %3").arg(run.source, run.program, q(run.info.time)));
    group->setFlags(group->flags() | Qt::ItemIsUserCheckable);
    bool all = true;
    for (std::size_t i = 0; i < run.items.size(); ++i) {
      const ai::Proposal& p = run.items[i].proposal;
      auto* item = new QTreeWidgetItem;
      fill_review_row(item, p);
      bool matches = filter.empty();
      for (int c = 0; !matches && c < rejected_tree_->columnCount(); ++c) matches = filter.matches(item->text(c));
      if (!matches) {
        delete item;
        continue;
      }
      group->addChild(item);
      item->setData(0, kRunRole, run.id);
      item->setData(0, kIndexRole, static_cast<int>(i));
      item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
      const bool on = ticked.contains({run.id, static_cast<int>(i)});
      item->setCheckState(0, on ? Qt::Checked : Qt::Unchecked);
      all = all && on;
    }
    if (group->childCount() == 0) {
      delete group;
      continue;
    }
    group->setCheckState(0, all ? Qt::Checked : Qt::Unchecked);
    group->setExpanded(!folded.contains(run.id));
  }
  const bool any = !runs.empty();
  update_restore();
  rejected_more_->setEnabled(any);
  if (rejected_tree_->topLevelItemCount() > 0) {
    rejected_->show_content();
  } else if (any) {
    rejected_->show_empty(EmptyPicture::Search, tr("No rejected proposal matches “%1”").arg(rejected_filter_->text()));
  } else {
    rejected_->show_empty(EmptyPicture::Table, tr("Nothing rejected"), tr("Proposals you reject are kept here with their run until you clear them, to put back in Waiting."));
  }
  for (int c = 0; c < 5; ++c) rejected_tree_->resizeColumnToContents(c);
}

void Assistant::update_restore() {
  int ticked = 0;
  for (int i = 0; i < rejected_tree_->topLevelItemCount(); ++i) {
    for (int c = 0; c < rejected_tree_->topLevelItem(i)->childCount(); ++c) ticked += rejected_tree_->topLevelItem(i)->child(c)->checkState(0) == Qt::Checked ? 1 : 0;
  }
  restore_->setEnabled(ticked > 0);
  restore_->setText(ticked > 0 ? tr("Restore %1").arg(ticked) : tr("Restore"));
}

void Assistant::restore_checked() {
  std::map<QString, std::vector<int>> chosen;
  for (int i = 0; i < rejected_tree_->topLevelItemCount(); ++i) {
    const QTreeWidgetItem* run = rejected_tree_->topLevelItem(i);
    for (int c = 0; c < run->childCount(); ++c) {
      const QTreeWidgetItem* item = run->child(c);
      if (item->checkState(0) == Qt::Checked) chosen[item->data(0, kRunRole).toString()].push_back(item->data(0, kIndexRole).toInt());
    }
  }
  if (chosen.empty()) return window_.edit_commands().refuse(tr("Tick the proposals to put back in Waiting"));
  for (const auto& [run, items] : chosen) work_.restore(run, items);
}

void Assistant::clear_rejected() {
  if (work_.rejected().empty()) return;
  int n = 0;
  for (const ReviewRun& run : work_.rejected()) n += static_cast<int>(run.items.size());
  Note note;
  note.undo = [work = QPointer<AiWork>(&work_), were = work_.rejected()] {
    if (work != nullptr) work->restore_rejected(were);
  };
  work_.clear_rejected();
  notify(this, tr("Cleared %n rejected proposal(s)", nullptr, static_cast<int>(n)), Tone::Success, std::move(note));
}

void Assistant::fill_history() { history_list_->set_filter(history_filtering_->filter()); }

QListWidgetItem* Assistant::history_item(int row) const { return history_list_->thread_item(row); }

QStringList Assistant::history_rows() const { return history_list_->rows(); }

void Assistant::fill_history_menu(ItemMenu& menu, int row) { history_list_->fill_menu(menu, row); }

bool Assistant::rename_history(int row) { return history_list_->rename(row); }

bool Assistant::pin_history(int row) { return history_list_->pin(row); }

bool Assistant::delete_history(int row) { return history_list_->remove(row); }

int Assistant::history_count() const { return history_list_->thread_count(); }

bool Assistant::open_history(int row) { return history_list_->open(row); }

int Assistant::runs_count() const { return runs_view_->count(); }

void Assistant::refresh_runs() {
  clear_runs_->setEnabled(runs_view_->finished_count() > 0);
  static_cast<FlatTab*>(section_button(Section::Runs))->set_count(runs_view_->count() - runs_view_->finished_count());  // what's running
  if (runs_view_->count() > 0 || work_.all_paused() || work_.ghost_tally().functions > 0) {  // paused, the view says so
    runs_->show_content();
  } else {
    if (new_run_ == nullptr) {
      new_run_ = new QAction(tr("New Batch Run…"), this);
      connect(new_run_, &QAction::triggered, this, [this] { window_.open_ai_batch(); });
    }
    runs_->show_empty(EmptyPicture::Table, tr("No runs yet"),
                      tr("Run one action over many functions. The turns an agent takes show here too, as they go, and stay for a week once they're done."), {new_run_});
  }
}

}  // namespace geryon::ui
