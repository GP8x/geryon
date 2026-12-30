#include "geryon/program/symbols.hh"
#include "geryon/ui/code_ai.hh"

#include <QAction>
#include <QMenu>
#include <algorithm>
#include <cmath>

#include <QEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QResizeEvent>
#include <QVBoxLayout>
#include <QLineEdit>
#include <QKeyEvent>
#include <QStyle>
#include <QTimer>
#include <QToolButton>
#include <QUrl>

#include "geryon/ai/ai_settings.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/ai_trust_card.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/answer_blocks.hh"
#include "geryon/ui/answer_view.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/notes_tab.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"
#include "giving_label.hh"
#include "icon_label.hh"

namespace geryon::ui {

LensLine::LensLine(QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("AiLensLine"));
  // The words in a frame of their own width: a narrow view cuts them at its edge. Each is as tall
  // as the line, whatever it would like.
  inner_ = new QWidget(this);
  auto* row = new QHBoxLayout(inner_);
  row->setContentsMargins(space(Space::S), 0, space(Space::S), 0);
  row->setSpacing(space(Space::XS));
  mark_ = new QLabel(this);
  row->addWidget(mark_);
  const auto dot = [&] {
    auto* d = new QLabel(QStringLiteral("·"), this);
    d->setForegroundRole(QPalette::PlaceholderText);
    d->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Ignored);
    row->addWidget(d);
    return d;
  };
  // How many wait, first: it stays in sight however narrow the view.
  waiting_ = new QToolButton(this);
  waiting_->setObjectName(QStringLiteral("AiLensWaiting"));
  waiting_->setAutoRaise(true);
  waiting_->setCursor(Qt::PointingHandCursor);
  waiting_->setFocusPolicy(Qt::NoFocus);
  waiting_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Ignored);
  waiting_->setToolTip(tr("Proposals waiting in this function: a click goes to the first"));
  waiting_->hide();
  connect(waiting_, &QToolButton::clicked, this, &LensLine::waiting_clicked);
  row->addWidget(waiting_);
  suggestions_ = new QLabel(this);
  suggestions_->setObjectName(QStringLiteral("AiLensSuggestions"));
  suggestions_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Ignored);
  suggestions_->setToolTip(tr("Names suggested for this function's default ones: Tab on one takes it, or a click on the suggestion"));
  suggestions_->hide();
  row->addWidget(suggestions_);
  take_dot_ = dot();
  take_all_ = new QToolButton(this);
  take_all_->setObjectName(QStringLiteral("AiLensTakeAll"));
  take_all_->setText(tr("Take all"));
  take_all_->setToolTip(tr("Takes every name suggested in this function, as one change"));
  take_all_->setAutoRaise(true);
  take_all_->setCursor(Qt::PointingHandCursor);
  take_all_->setFocusPolicy(Qt::NoFocus);
  take_all_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Ignored);
  take_all_->hide();
  connect(take_all_, &QToolButton::clicked, this, [this] { Q_EMIT command(QStringLiteral("ai.ghost.take_all")); });
  row->addWidget(take_all_);
  const auto word = [&](const QString& words, const QString& id, const QString& tip) {
    auto* b = new QToolButton(this);
    b->setObjectName(QStringLiteral("AiLensAction"));
    b->setText(words);
    b->setToolTip(tip);
    b->setAutoRaise(true);
    b->setCursor(Qt::PointingHandCursor);
    b->setFocusPolicy(Qt::NoFocus);
    b->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Ignored);  // cut at the view's edge, never squeezed to nothing
    connect(b, &QToolButton::clicked, this, [this, id] { Q_EMIT command(id); });
    return b;
  };
  for (const auto& [words, id, tip] : {std::tuple{tr("Explain"), QStringLiteral("ai.action.explain"), tr("What the function does, from the AI")},
                                       std::tuple{tr("Name"), QStringLiteral("ai.action.name"), tr("Names for it and its variables, to review")},
                                       std::tuple{tr("Retype"), QStringLiteral("ai.action.retype"), tr("Types for its variables, to review")},
                                       std::tuple{tr("Comment"), QStringLiteral("ai.action.comment"), tr("Comments on its interesting lines, to review")},
                                       std::tuple{tr("Vulnerabilities"), QStringLiteral("ai.action.vulnerabilities"), tr("Risky patterns in it, advisory")},
                                       std::tuple{tr("Ask…"), QStringLiteral("ai.ask_here"), tr("Ask about it in a box here")}}) {
    QLabel* before = dot();
    QToolButton* action = word(words, id, tip);
    row->addWidget(action);
    actions_.emplace_back(before, action);
  }
  more_ = new QToolButton(this);
  more_->setObjectName(QStringLiteral("AiLensMore"));
  more_->setText(QStringLiteral("···"));  // as words are drawn, so on their line and in their color
  more_->setToolTip(tr("More from the AI"));
  more_->setAutoRaise(true);
  more_->setCursor(Qt::PointingHandCursor);
  more_->setFocusPolicy(Qt::NoFocus);
  more_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Ignored);
  more_->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(more_);
  connect(menu, &QMenu::aboutToShow, this, [this, menu] {
    menu->clear();
    for (const auto& [before, action] : actions_) {
      if (action->isHidden()) connect(menu->addAction(action->text()), &QAction::triggered, action, &QToolButton::click);
    }
  });
  more_->setMenu(menu);
  more_->hide();
  row->addWidget(more_);
  row->addStretch(1);
}

void LensLine::fit() {
  // In a row of the code, however small that is.
  const QFont fitted = beside_code(font(), height() > 0 ? height() : QFontMetricsF(font()).height());
  if (inner_->font() != fitted || mark_->pixmap().isNull()) {
    inner_->setFont(fitted);
    for (QWidget* w : inner_->findChildren<QWidget*>(Qt::FindDirectChildrenOnly)) w->setFont(fitted);  // one with a style of its own doesn't take its parent's
    const double scale = QFontMetricsF(fitted).height() / QFontMetricsF(font()).height();
    const int px = std::max(1, static_cast<int>(std::floor(icon_px(IconSize::Chip) * scale)));
    set_label_icon(mark_, "sparkles", px, "ui.ai");
    inner_->layout()->setSpacing(static_cast<int>(std::round(space(Space::XS) * scale)));
  }
  // Whole actions, as many as there's room for; the rest in the menu after them.
  const auto needs = [this] {
    inner_->layout()->invalidate();
    return inner_->layout()->sizeHint().width();
  };
  const bool suggests = suggested_ > 0;
  const auto show = [&](std::size_t i, bool on) {
    actions_[i].first->setVisible(on && (i > 0 || suggests));
    actions_[i].second->setVisible(on);
  };
  for (std::size_t i = 0; i < actions_.size(); ++i) show(i, true);
  for (QWidget* w : {static_cast<QWidget*>(suggestions_), static_cast<QWidget*>(take_dot_), static_cast<QWidget*>(take_all_)}) w->setVisible(suggests);
  waiting_->setText(tr("%1 waiting").arg(waits_));
  waiting_->setVisible(waits_ > 0);
  more_->hide();
  if (width() > 0 && needs() > width()) {
    more_->show();
    for (std::size_t i = actions_.size(); i-- > (waits_ > 0 || suggests ? 0U : 1U) && needs() > width();) show(i, false);
    if (needs() > width()) {
      for (QWidget* w : {static_cast<QWidget*>(suggestions_), static_cast<QWidget*>(take_dot_), static_cast<QWidget*>(take_all_)}) w->hide();
    }
    if (needs() > width()) waiting_->setText(QString::number(waits_));
  }
  inner_->setGeometry(0, 0, std::max(width(), needs()), height());
}

void LensLine::resizeEvent(QResizeEvent* event) {
  QWidget::resizeEvent(event);
  fit();
}

void LensLine::set_waiting(int n) {
  waits_ = n;
  fit();
}

void LensLine::set_suggestions(int n) {
  suggested_ = n;
  suggestions_->setText(tr("%n suggestion(s)", nullptr, n));
  fit();
}

QString LensLine::text() const {
  QStringList words;
  for (QToolButton* b : findChildren<QToolButton*>(QStringLiteral("AiLensAction"))) words << b->text();
  QString out = words.join(QStringLiteral(" · "));
  if (take_all_->isVisibleTo(this)) out += QStringLiteral("  ") + suggestions_->text() + QStringLiteral(" · ") + take_all_->text();
  if (waiting_->isVisibleTo(this)) out += QStringLiteral("  ") + waiting_->text();  // read last, though shown first
  return out;
}

SelectionToolbar::SelectionToolbar(QWidget* view) : QFrame(view) {
  setObjectName(QStringLiteral("AiSelectionToolbar"));
  setAttribute(Qt::WA_StyledBackground);
  setCursor(Qt::ArrowCursor);  // the code's is a text cursor
  auto* row = new QHBoxLayout(this);
  row->setContentsMargins(space(Space::S), space(Space::XS), space(Space::XS), space(Space::XS));
  row->setSpacing(0);
  auto* mark = new QLabel(this);
  set_label_icon(mark, "sparkles", icon_px(IconSize::Chip), "ui.ai");
  row->addWidget(mark);
  row->addSpacing(space(Space::XS));
  for (const auto& [picture, words, id, tip] :
       {std::tuple{"book-open", tr("Explain"), QStringLiteral("ai.action.explain"), tr("Explain the function this is in")},
        std::tuple{"text-cursor-input", tr("Name"), QStringLiteral("ai.action.name"), tr("Names for the function and its variables, to review")},
        std::tuple{"message-square-text", tr("Comment"), QStringLiteral("ai.action.comment"), tr("Comments on the function's lines, to review")},
        std::tuple{"message-square-plus", tr("Add to chat"), QStringLiteral("assistant.add_context"), tr("Add the selection to the Assistant's chat")},
        std::tuple{"message-circle-question-mark", tr("Ask here"), QStringLiteral("ai.ask_here"), tr("Ask about it in a box here")}}) {
    QToolButton* b = bar_button(picture, tip, this);
    b->setObjectName(QStringLiteral("AiSelectionAction"));
    b->setText(words);
    b->setProperty("command", id);
    b->setFocusPolicy(Qt::NoFocus);
    connect(b, &QToolButton::clicked, this, [this, id] {
      hide();
      Q_EMIT command(id);
    });
    row->addWidget(b);
    auto* keys = new KeyCaps(QKeySequence(), this);
    row->addWidget(keys);
    actions_.emplace_back(b, keys);
  }
  timer_ = new QTimer(this);
  timer_->setSingleShot(true);
  connect(timer_, &QTimer::timeout, this, &SelectionToolbar::place);
  view->installEventFilter(this);
  hide();
}

void SelectionToolbar::place() {
  QWidget* v = parentWidget();
  if (v == nullptr) return;
  // Its words and the two keys worth knowing here; in a narrower view the words, or the icons alone.
  for (const auto& [words, with_keys] : {std::pair{true, true}, {true, false}, {false, false}}) {
    for (const auto& [button, keys] : actions_) {
      const QString id = button->property("command").toString();
      const auto* w = qobject_cast<const MainWindow*>(window());
      const QAction* a = w != nullptr && (id == QLatin1String("assistant.add_context") || id == QLatin1String("ai.ask_here")) ? w->commands().action(id) : nullptr;
      const QKeySequence given = a != nullptr ? a->shortcut() : QKeySequence();
      button->setToolButtonStyle(words ? Qt::ToolButtonTextBesideIcon : Qt::ToolButtonIconOnly);
      keys->set_keys(given);
      keys->setVisible(with_keys && !given.isEmpty());
    }
    layout()->invalidate();
    if (layout()->sizeHint().width() <= v->width()) break;
  }
  const QSize s = layout()->sizeHint();
  const int x = std::clamp(lines_.left(), 0, std::max(0, v->width() - s.width()));
  // Over the first line of what's selected, or under the last: never on it while there's room.
  int y = lines_.top() - s.height() - space(Space::XS);
  if (y < 0) y = std::min(lines_.bottom() + space(Space::XS), v->height() - s.height());
  setGeometry(x, std::max(0, y), s.width(), s.height());
  Q_EMIT shown();
  show();
  raise();
}

void SelectionToolbar::offer(QRect lines, int delay_ms) {
  lines_ = lines;
  hide();
  timer_->start(delay_ms);
}

void SelectionToolbar::withdraw() {
  timer_->stop();
  hide();
}

bool SelectionToolbar::eventFilter(QObject* watched, QEvent* event) {
  if (watched == parentWidget()) {
    switch (event->type()) {
      case QEvent::KeyPress:
      case QEvent::MouseButtonPress:
      case QEvent::Wheel:
      case QEvent::Leave:
      case QEvent::Hide:
        withdraw();
        break;
      default: break;
    }
  }
  return QFrame::eventFilter(watched, event);
}

namespace {

/// How many lines of an answer the box shows.
constexpr int kAnswerLines = 8;
constexpr int kBoxWidth = 432;  ///< at the most: the Assistant's as it opens, so its lines are as long as a card's there

}  // namespace

AskBox::AskBox(Workspace& workspace, std::shared_ptr<ProgramDocument> document, program::Address entry, const QString& name, QWidget* parent)
    : QFrame(parent), workspace_(workspace), document_(std::move(document)), entry_(entry) {
  setObjectName(QStringLiteral("AiAskBox"));
  setAttribute(Qt::WA_StyledBackground);
  setMaximumWidth(kBoxWidth);
  auto* outer = new QVBoxLayout(this);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);
  // A card as the chat's are: its head says what it asks about.
  auto* head = new QFrame(this);
  head->setObjectName(QStringLiteral("AiAskBoxHead"));
  auto* h = new QHBoxLayout(head);
  h->setContentsMargins(space(Space::M), space(Space::XS), space(Space::XS), space(Space::XS));
  h->setSpacing(space(Space::S));
  auto* mark = new QLabel(head);
  set_label_icon(mark, "sparkles", icon_px(IconSize::Row), "ui.ai");
  h->addWidget(mark);
  auto* what = new GivingLabel(tr("Ask about %1").arg(name), Qt::ElideRight, head);
  what->setObjectName(QStringLiteral("AiAskBoxAbout"));
  what->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  set_text_role(what, TextRole::Strong);
  h->addWidget(what, 1);
  QToolButton* close = bar_button("x", tr("Close"), head);
  connect(close, &QToolButton::clicked, this, &AskBox::closed);
  h->addWidget(close);
  outer->addWidget(head);
  auto* col = new QVBoxLayout;
  col->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  col->setSpacing(space(Space::S));
  outer->addLayout(col);
  prompt_ = new QLineEdit(this);
  prompt_->setObjectName(QStringLiteral("AiAskBoxPrompt"));
  prompt_->setPlaceholderText(tr("Enter asks here, Ctrl+Enter in the Assistant"));
  prompt_->installEventFilter(this);
  col->addWidget(prompt_);
  trust_ = new AiTrustCard(workspace_.ai(), this);
  col->addWidget(trust_);
  connect(trust_, &AiTrustCard::answered, this, [this](AiTrustCard::Answer a) {
    const auto [text, to_assistant] = std::exchange(held_, {});
    prompt_->setFocus(Qt::OtherFocusReason);
    if (a == AiTrustCard::Answer::Canceled) {  // the question stays in the prompt
      say(nothing_sent(trust_->host()), false);
      return fit();
    }
    send(text, to_assistant, a == AiTrustCard::Answer::UseInstead ? trust_->instead() : QString());
  });
  state_ = new QLabel(this);
  state_->setObjectName(QStringLiteral("AiAskBoxState"));
  state_->setWordWrap(true);
  state_->hide();
  col->addWidget(state_);
  answer_ = new AnswerView(this);
  answer_->setObjectName(QStringLiteral("AiAskBoxAnswer"));
  answer_->set_code_font(code_font(workspace_.store()));
  answer_->set_resolver(names_in(workspace_, document_->path()));
  answer_->hide();
  connect(answer_, &AnswerView::link, this, [this](const QUrl& url) { go_to_named(workspace_, document_->path(), url); });
  col->addWidget(answer_);
  continue_ = new QToolButton(this);
  continue_->setObjectName(QStringLiteral("AiAskBoxContinue"));
  continue_->setAutoRaise(true);
  continue_->setCursor(Qt::PointingHandCursor);
  continue_->hide();
  connect(continue_, &QToolButton::clicked, this, [this] {
    if (!thread_.isEmpty()) (void)workspace_.ai().work().open_chat(thread_);
    Q_EMIT assistant_wanted();
  });
  col->addWidget(continue_, 0, Qt::AlignLeft);
  connect(&workspace_.ai().work(), &AiWork::chat_changed, this, [this] {
    const AiChat* c = thread_.isEmpty() ? nullptr : workspace_.ai().work().find_thread(thread_);
    if (c == nullptr) return;
    const auto said = std::ranges::find(c->entries.rbegin(), c->entries.rend(), AiChatEntry::Kind::Assistant, &AiChatEntry::kind);
    const QString text = said != c->entries.rend() ? said->text : QString();
    if (text == markdown_ && c->running == running_) return;
    markdown_ = text;
    running_ = c->running;
    show_answer();
  });
  fit();
}

void AskBox::send(const QString& text, bool to_assistant, const QString& profile) {
  AiWork& work = workspace_.ai().work();
  const QString asks = !profile.isEmpty() ? profile : QString::fromStdString(workspace_.store().get(ai::keys::chat_profile, workspace_.session().context()));
  if (trust_->ask(asks, document_->name())) {
    held_ = {text, to_assistant};
    state_->hide();
    return fit();
  }
  // A thread of its own, filed under the function.
  work.new_chat();
  if (!profile.isEmpty()) work.set_chat_profile(profile);
  const program::Function* function = document_->loaded() ? document_->listing().function_at(entry_) : nullptr;
  if (auto sent = work.send(document_, function, {}, text, false); !sent) {
    const QString why = QString::fromStdString(sent.error().message);
    say(why.left(1).toUpper() + why.mid(1), true);
    return fit();
  }
  thread_ = work.chat().id;
  if (to_assistant) {
    Q_EMIT assistant_wanted();
    Q_EMIT closed();
    return;
  }
  running_ = true;
  show_answer();
}

void AskBox::say(const QString& text, bool error) {
  state_->setProperty("error", error);
  state_->style()->unpolish(state_);
  state_->style()->polish(state_);
  state_->setText(text);
  state_->setVisible(!text.isEmpty());
}

void AskBox::show_answer() {
  // Its start; the rest is in the thread.
  const int across = std::max(20, (width() - 2 * space(Space::M)) / std::max(1, fontMetrics().averageCharWidth()));
  const answer::Start start = answer::start_of(running_ ? answer::settled_part(markdown_) : markdown_, kAnswerLines, across);
  say(running_ && start.markdown.isEmpty() ? tr("Thinking…") : QString(), false);
  answer_->set_markdown(link_addresses(start.markdown));
  answer_->setVisible(!start.markdown.isEmpty());
  continue_->setText(start.more ? tr("More in the Assistant") : tr("Continue in the Assistant"));
  continue_->setVisible(!running_);
  fit();
}

void AskBox::fit() {
  layout()->activate();
  const int needs = layout()->hasHeightForWidth() ? layout()->totalHeightForWidth(std::max(width(), minimumWidth())) : layout()->totalSizeHint().height();
  if (needs == tall_) return;
  tall_ = needs;
  updateGeometry();
  Q_EMIT resized();
}

QSize AskBox::sizeHint() const { return {QFrame::sizeHint().width(), tall_}; }

QSize AskBox::minimumSizeHint() const { return {0, tall_}; }

void AskBox::resizeEvent(QResizeEvent* event) {
  QFrame::resizeEvent(event);
  // Not at once: the view sizes it while it paints, and its rows change with its height.
  if (event->size().width() == event->oldSize().width()) return;
  QMetaObject::invokeMethod(this, [this] {
    if (thread_.isEmpty()) return fit();
    show_answer();
  }, Qt::QueuedConnection);
}

void AskBox::focus_prompt() { prompt_->setFocus(Qt::OtherFocusReason); }

QString AskBox::prompt_text() const { return prompt_->text(); }

void AskBox::set_prompt_text(const QString& text) { prompt_->setText(text); }

bool AskBox::eventFilter(QObject* watched, QEvent* event) {
  if (watched == prompt_ && event->type() == QEvent::KeyPress) {
    auto* key = static_cast<QKeyEvent*>(event);
    if (key->key() == Qt::Key_Escape) {
      Q_EMIT closed();
      return true;
    }
    if ((key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter) && !prompt_->text().trimmed().isEmpty()) {
      send(prompt_->text().trimmed(), (key->modifiers() & Qt::ControlModifier) != 0);
      return true;
    }
  }
  return QFrame::eventFilter(watched, event);
}

}  // namespace geryon::ui
