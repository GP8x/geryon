#include "geryon/ui/chat_transcript.hh"

#include <QApplication>
#include <QBoxLayout>
#include <QClipboard>
#include <QCoreApplication>
#include <QFontMetrics>
#include <QFrame>
#include <QKeyEvent>
#include <QLabel>
#include <QPainter>
#include <QPushButton>
#include <QScrollBar>
#include <QStyleOption>
#include <QTextDocument>
#include <QAction>
#include <QTimer>
#include <QToolButton>

#include <algorithm>
#include <map>
#include <span>

#include "geryon/ui/answer_blocks.hh"
#include "geryon/ui/answer_cards.hh"
#include "geryon/ui/answer_view.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/runs_view.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/design.hh"
#include "answer_parts.hh"
#include "card_head.hh"
#include "change_text.hh"
#include "chat_tools.hh"
#include "giving_label.hh"
#include "icon_label.hh"
#include "name_chip.hh"

namespace geryon::ui {

namespace {

/// Markdown as the words it shows.
QString plain_of(const QString& markdown) {
  QTextDocument d;
  d.setMarkdown(markdown);
  return d.toPlainText();
}

/// An icon drawn at the bar's size, as a label that lets clicks through.
QLabel* glyph(const char* name, const char* token, QWidget* parent) {
  auto* l = new QLabel(parent);
  set_label_icon(l, name, metrics::icon, token);
  l->setAttribute(Qt::WA_TransparentForMouseEvents);
  return l;
}

/// Shows `shown` while the mouse is on what it filters, or the keyboard is in it. Its room is
/// kept while it's hidden, so nothing moves.
class HoverShows : public QObject {
 public:
  HoverShows(QWidget* on, QWidget* shown) : QObject(shown), on_(on), shown_(shown) {
    QSizePolicy keep = shown->sizePolicy();
    keep.setRetainSizeWhenHidden(true);
    shown->setSizePolicy(keep);
    shown->hide();
    on->setAttribute(Qt::WA_Hover);
    on->setFocusPolicy(Qt::TabFocus);  // the keyboard's way to them
    on->installEventFilter(this);
    for (QWidget* w : shown->findChildren<QWidget*>()) w->installEventFilter(this);
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (watched == on_ && (event->type() == QEvent::Enter || event->type() == QEvent::HoverEnter)) shown_->show();
    if (watched == on_ && (event->type() == QEvent::Leave || event->type() == QEvent::HoverLeave) && !keyed()) shown_->hide();
    if (event->type() == QEvent::FocusIn) {
      // Come to with Tab, not with the window's.
      const Qt::FocusReason why = static_cast<QFocusEvent*>(event)->reason();
      if (why == Qt::TabFocusReason || why == Qt::BacktabFocusReason) by_key_ = true;
      if (by_key_) shown_->show();
    }
    if (event->type() == QEvent::FocusOut) {
      // Where the keyboard went is known once it's there.
      QMetaObject::invokeMethod(this, [this] {
        if (!within()) by_key_ = false;
        if (!keyed() && !on_->underMouse()) shown_->hide();
      }, Qt::QueuedConnection);
    }
    return QObject::eventFilter(watched, event);
  }

 private:
  [[nodiscard]] bool within() const {
    const QWidget* f = QApplication::focusWidget();
    return f != nullptr && (f == on_ || shown_->isAncestorOf(f));
  }
  [[nodiscard]] bool keyed() const { return by_key_ && within(); }
  bool by_key_ = false;
  QWidget* on_;
  QWidget* shown_;
};

/// How near the end counts as at it, px.
constexpr int kNearEnd = 4;

/// A card's inside: its margins, and its head (a mark in a tone, a title) as its first row.
QVBoxLayout* card_layout(QFrame* card) {
  auto* in = new QVBoxLayout(card);
  in->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  in->setSpacing(space(Space::S));
  return in;
}
QLabel* card_head(QFrame* card, QVBoxLayout* in, const char* mark, const char* token, const QString& title) {
  auto* head = new QHBoxLayout;
  head->setSpacing(space(Space::S));
  head->addWidget(glyph(mark, token, card), 0, Qt::AlignVCenter);
  auto* said = new QLabel(title, card);
  said->setTextFormat(Qt::PlainText);
  said->setWordWrap(true);
  set_text_role(said, TextRole::Strong);
  head->addWidget(said, 1);
  in->addLayout(head);
  return said;
}

/// Calls `says` when the mouse comes onto what it filters.
class HoverSays : public QObject {
 public:
  HoverSays(QObject* parent, std::function<void()> says) : QObject(parent), says_(std::move(says)) {}

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::Enter || event->type() == QEvent::HoverEnter) says_();
    return QObject::eventFilter(watched, event);
  }

 private:
  std::function<void()> says_;
};

/// Your words in their bubble: as wide as they are, up to the room there is, then wrapped.
class BubbleText : public QLabel {
 public:
  using QLabel::QLabel;
  QString words;  ///< what's shown, as plain text (its text may be marked up)
  /// As wide as its longest line: the narrowest width that lays it out as it is laid out with
  /// room to spare (selectable text lays out with a little more than its advance).
  [[nodiscard]] QSize sizeHint() const override {
    const QFontMetrics fm(font());
    int lo = 0;
    for (const QString& line : (words.isEmpty() ? text() : words).split(QLatin1Char('\n'))) lo = std::max(lo, fm.horizontalAdvance(line));
    lo += contentsMargins().left() + contentsMargins().right() + 2 * margin();
    const int slack = 4 * fm.averageCharWidth();
    const int unwrapped = heightForWidth(lo + 16 * slack);
    int hi = lo + slack;
    if (heightForWidth(hi) > unwrapped) return {hi, heightForWidth(hi)};
    while (lo < hi) {
      const int mid = lo + (hi - lo) / 2;
      (heightForWidth(mid) > unwrapped ? lo = mid + 1 : hi = mid);
    }
    return {lo, heightForWidth(lo)};
  }
};

}  // namespace

RowButton::RowButton(QWidget* parent) : QAbstractButton(parent) {
  setAttribute(Qt::WA_Hover);
  setFocusPolicy(Qt::TabFocus);  // a click leaves the keys where they are
  setCursor(Qt::PointingHandCursor);
  QSizePolicy policy(QSizePolicy::Expanding, QSizePolicy::Preferred);
  policy.setHeightForWidth(true);
  setSizePolicy(policy);
  row_ = new QHBoxLayout(this);
  row_->setContentsMargins(space(Space::S), metrics::bar_margin, space(Space::S), metrics::bar_margin);
  row_->setSpacing(space(Space::S));
}

void RowButton::paintEvent(QPaintEvent*) {
  QStyleOption option;
  option.initFrom(this);
  if (isDown()) option.state |= QStyle::State_Sunken;
  QPainter p(this);
  style()->drawPrimitive(QStyle::PE_Widget, &option, &p, this);
}

void RowButton::keyPressEvent(QKeyEvent* event) {
  if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) return click();
  QAbstractButton::keyPressEvent(event);
}

ChatTranscript::ChatTranscript(QWidget* parent) : QScrollArea(parent) {
  setFrameShape(QFrame::NoFrame);
  setWidgetResizable(true);
  setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  column_ = new QWidget(this);
  column_->setObjectName(QStringLiteral("AiChatColumn"));
  layout_ = new QVBoxLayout(column_);
  layout_->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  layout_->setSpacing(space(Space::M));
  // While a turn is under way: what it's doing, where its foot will be.
  status_ = new QWidget(column_);
  status_->setObjectName(QStringLiteral("AiChatStatus"));
  auto* st = new QHBoxLayout(status_);
  st->setContentsMargins(0, 0, 0, 0);
  st->setSpacing(space(Space::S));
  st->addWidget(new ProgressMark(status_), 0, Qt::AlignVCenter);
  status_text_ = new QLabel(status_);
  status_text_->setObjectName(QStringLiteral("AiChatStatusText"));
  set_text_role(status_text_, TextRole::Small);
  status_text_->setForegroundRole(QPalette::PlaceholderText);
  st->addWidget(status_text_);
  st->addStretch(1);
  status_->setFixedHeight(foot_height());
  status_->hide();
  layout_->addWidget(status_);
  // What the whole thread took, where that's more than its last answer says.
  footer_ = new QLabel(column_);
  footer_->setObjectName(QStringLiteral("AiChatThreadFooter"));
  set_text_role(footer_, TextRole::Small);
  footer_->setForegroundRole(QPalette::PlaceholderText);
  footer_->setAlignment(Qt::AlignRight);
  footer_->hide();
  layout_->addWidget(footer_);
  layout_->addStretch(1);
  setWidget(column_);
  viewport()->setAutoFillBackground(false);  // the Assistant's surface
  column_->setAutoFillBackground(false);
  // Back to the end, while it's scrolled away from it.
  latest_ = new QPushButton(icon("arrow-down"), tr("Jump to latest"), this);
  latest_->setObjectName(QStringLiteral("AiChatJumpToLatest"));
  latest_->setFocusPolicy(Qt::NoFocus);
  latest_->hide();
  connect(latest_, &QPushButton::clicked, this, &ChatTranscript::follow);
  // It follows what comes in while it's at the end. Only a person's scrolling changes that (the
  // wheel, the bar, the keys: an action of the bar's), never the conversation's own growing.
  QScrollBar* bar = verticalScrollBar();
  connect(bar, &QScrollBar::actionTriggered, this, [this, bar] {
    follow_ = bar->sliderPosition() >= bar->maximum() - kNearEnd;
    place_latest();
  });
  connect(bar, &QScrollBar::rangeChanged, this, [this, bar](int, int max) {
    if (follow_) bar->setValue(max);
    place_latest();
  });
}

int ChatTranscript::foot_height() const {
  return std::max(QFontMetrics(role_font(TextRole::Small, font())).height(), metrics::icon + 2 * metrics::bar_margin);
}

void ChatTranscript::follow() {
  follow_ = true;
  verticalScrollBar()->setValue(verticalScrollBar()->maximum());
  place_latest();
}

void ChatTranscript::place_latest() {
  const bool away = !follow_ && verticalScrollBar()->value() < verticalScrollBar()->maximum() - kNearEnd;
  if (away) {
    latest_->adjustSize();
    latest_->move(viewport()->x() + (viewport()->width() - latest_->width()) / 2, viewport()->geometry().bottom() - latest_->height() - space(Space::S));
    latest_->raise();
  }
  latest_->setVisible(away);
}

void ChatTranscript::resizeEvent(QResizeEvent* event) {
  // As wide as the panel whatever a card asks for: there's no bar to scroll it sideways, so what's
  // wider would be out of reach.
  column_->setMaximumWidth(viewport()->width());
  QScrollArea::resizeEvent(event);
  place_latest();
}

void ChatTranscript::drop_turns(std::size_t from) {
  for (std::size_t i = from; i < turns_.size(); ++i) {
    layout_->removeWidget(turns_[i].widget);
    turns_[i].widget->hide();
    turns_[i].widget->deleteLater();  // a button of it may be what asked
  }
  turns_.resize(std::min(from, turns_.size()));
}

void ChatTranscript::clear_pieces() {
  drop_turns(0);
  shown_.clear();
  open_.clear();
  open_calls_.clear();
  running_ = false;
  follow_ = true;
  latest_->hide();
  footer_->hide();
}

void ChatTranscript::show_pieces(const std::vector<ChatPiece>& pieces, const QString& footer, bool running) {
  if (pieces != shown_ || running != running_) {
    running_ = running;
    // The turns: each of your messages, and what came after it.
    struct Span {
      bool user = false;
      std::size_t first = 0, count = 0;
    };
    std::vector<Span> spans;
    for (std::size_t i = 0; i < pieces.size(); ++i) {
      const bool user = pieces[i].kind == ChatPiece::Kind::User;
      if (user || spans.empty() || spans.back().user) {
        spans.push_back({user, i, 1});
      } else {
        ++spans.back().count;
      }
    }
    last_answering_ = spans.size();
    for (std::size_t t = 0; t < spans.size(); ++t) {
      if (!spans[t].user) last_answering_ = t;
    }
    // What's drawn stays, and takes what changed; a turn where there was another kind is new.
    for (std::size_t t = 0; t < spans.size(); ++t) {
      const Span& s = spans[t];
      if (t < turns_.size() && turns_[t].user != s.user) drop_turns(t);
      if (t < turns_.size() && s.user && !(pieces[s.first] == shown_[turns_[t].first])) {
        Turn made = user_turn(pieces[s.first], s.first);
        delete layout_->replaceWidget(turns_[t].widget, made.widget);
        turns_[t].widget->hide();
        turns_[t].widget->deleteLater();
        made.widget->show();
        turns_[t] = std::move(made);
        continue;
      }
      if (t == turns_.size()) {
        turns_.push_back(s.user ? user_turn(pieces[s.first], s.first) : assistant_turn());
        QWidget* after = t > 0 ? turns_[t - 1].widget : nullptr;
        layout_->insertWidget(after != nullptr ? layout_->indexOf(after) + 1 : 0, turns_[t].widget);
        if (s.user) turns_[t].widget->show();
      }
      if (s.user) {
        turns_[t].first = s.first;
      } else {
        update_turn(t, pieces, s.first, s.first + s.count);
        turns_[t].widget->show();
      }
    }
    drop_turns(spans.size());
    shown_ = pieces;
    // What it's doing, under the turn it's doing it in.
    layout_->removeWidget(status_);
    const int at = last_answering_ < turns_.size() ? layout_->indexOf(turns_[last_answering_].widget) + 1 : static_cast<int>(turns_.size());
    layout_->insertWidget(at, status_);
    status_->setVisible(running_);
  }
  footer_->setText(footer);
  footer_->setVisible(!running_ && !footer.isEmpty() && std::ranges::count(shown_, ChatPiece::Kind::Answer, &ChatPiece::kind) > 1);
}

QLabel* ChatTranscript::words(const QString& text, Qt::TextFormat format, QWidget* parent) {
  auto* l = new QLabel(parent);
  l->setTextFormat(format);
  l->setText(text);
  l->setWordWrap(true);
  l->setTextInteractionFlags(Qt::TextBrowserInteraction);
  l->setOpenExternalLinks(false);
  connect(l, &QLabel::linkActivated, this, [this](const QString& url) { Q_EMIT link(QUrl(url)); });
  return l;
}

QPushButton* ChatTranscript::button(const ChatButton& b, QWidget* parent) {
  auto* button = new QPushButton(b.text, parent);
  button->setObjectName(b.name);
  const ButtonKind kind = b.primary ? (b.ai ? ButtonKind::Ai : ButtonKind::Primary) : b.quiet ? ButtonKind::Quiet : ButtonKind::Plain;
  set_kind(button, kind);
  if (!b.icon.isEmpty()) button->setIcon(icon(b.icon.toStdString(), icon_ink(kind)));
  button->setProperty("link", b.link);
  connect(button, &QPushButton::clicked, this, [this, url = b.link] { Q_EMIT link(url); });
  return button;
}

QWidget* ChatTranscript::buttons(const std::vector<ChatButton>& list, QWidget* parent) {
  // The one the card is for first, the others after it, on as many lines as they need (a sidebar
  // is narrow); the quiet ones at the row's right end.
  auto* box = new QWidget(parent);
  auto* row = new QHBoxLayout(box);
  row->setContentsMargins(0, 0, 0, 0);
  row->setSpacing(space(Space::S));
  auto* acts = new QWidget(box);
  QLayout* flow = flow_layout(acts);
  for (const ChatButton& b : list) {
    if (b.primary) flow->addWidget(button(b, acts));
  }
  for (const ChatButton& b : list) {
    if (!b.primary && !b.quiet) flow->addWidget(button(b, acts));
  }
  row->addWidget(acts, 1);
  for (const ChatButton& b : list) {
    if (b.quiet) row->addWidget(button(b, box), 0, Qt::AlignTop);
  }
  return box;
}

namespace {

QWidget* change_row(const ChatChange& change, const QFont& code, QWidget* parent,
                   const std::function<void(const QString& run, int item, bool on)>& ticked) {
  auto* row = new QWidget(parent);
  row->setObjectName(QStringLiteral("AiChatChange"));
  auto* r = new QHBoxLayout(row);
  r->setContentsMargins(0, metrics::tight, 0, metrics::tight);
  r->setSpacing(metrics::bar_spacing);
  if (change.item >= 0) {
    auto* tick = new ReviewTick(row);
    tick->setObjectName(QStringLiteral("AiChatChangeTick"));
    tick->setChecked(change.checked);
    tick->setToolTip(QCoreApplication::translate("ChatTranscript", "Ticked, it's accepted with the rest; the same tick as Review's"));
    QObject::connect(tick, &QAbstractButton::toggled, tick, [ticked, run = change.run, item = change.item](bool on) {
      if (ticked) ticked(run, item, on);
    });
    r->addWidget(tick);
  }
  r->addWidget(glyph(change_icon(change.kind), "ui.secondary_text", row));
  auto* words = new ChangeLabel(change.now, change.proposed, code, row);
  words->setObjectName(QStringLiteral("AiChatChangeProposed"));
  r->addWidget(words);
  if (!change.missing.isEmpty()) {
    auto* sign = glyph("triangle-alert", "ui.warning", row);
    sign->setObjectName(QStringLiteral("AiChatChangeMissing"));
    r->addWidget(sign);
  }
  r->addStretch(1);
  if (!change.flag.isEmpty()) {
    auto* flag = new Chip(change.flag, Tone::Warning, row);
    flag->setObjectName(QStringLiteral("AiChatChangeFlag"));
    r->addWidget(flag);
  }
  if (change.confidence >= 0) r->addWidget(new ConfidenceMark(change.confidence, row));
  return row;
}

/// What there is to know about a card's changes, small under them.
QLabel* card_note(const QString& text, QWidget* parent) {
  auto* said = new QLabel(text, parent);
  said->setObjectName(QStringLiteral("AiChatCardNote"));
  said->setWordWrap(true);
  said->setForegroundRole(QPalette::PlaceholderText);
  set_text_role(said, TextRole::Small);
  return said;
}

}  // namespace

QWidget* change_rows(const std::vector<ChatChange>& changes, int total, const QFont& code, QWidget* parent,
                     const std::function<void(const QString& run, int item, bool on)>& ticked) {
  auto* body = new QWidget(parent);
  auto* rows = new QVBoxLayout(body);
  rows->setContentsMargins(0, 0, 0, 0);
  rows->setSpacing(0);
  // Why, for the row the mouse is on.
  auto* why = new QLabel(body);
  why->setObjectName(QStringLiteral("AiChatChangeReason"));
  why->setWordWrap(true);
  why->setTextFormat(Qt::RichText);
  set_text_role(why, TextRole::Small);
  why->setForegroundRole(QPalette::PlaceholderText);
  const auto said = [code](const ChatChange& c) {
    return QCoreApplication::translate("ChatTranscript", "<b>Why %1:</b> %2")
        .arg(QStringLiteral("<span style=\"font-family:'%1'\">%2</span>").arg(code.family().toHtmlEscaped(), c.proposed.toHtmlEscaped()), c.reason.toHtmlEscaped());
  };
  for (const ChatChange& c : changes) {
    QWidget* row = change_row(c, code, body, ticked);
    if (!c.reason.isEmpty()) {
      row->setToolTip(c.reason);
      row->setAttribute(Qt::WA_Hover);
      row->installEventFilter(new HoverSays(row, [why, text = said(c)] { why->setText(text); }));
    }
    rows->addWidget(row);
    if (!c.missing.isEmpty()) {
      auto* missing = new QLabel(QCoreApplication::translate("ChatTranscript", "%1 isn't a type of this program: this waits till it is").arg(c.missing), body);
      missing->setObjectName(QStringLiteral("AiChatChangeWaits"));
      missing->setTextFormat(Qt::PlainText);
      missing->setWordWrap(true);
      set_text_role(missing, TextRole::Small);
      missing->setForegroundRole(QPalette::PlaceholderText);
      rows->addWidget(missing);
    }
  }
  if (total > static_cast<int>(changes.size())) {
    auto* more = new QLabel(QCoreApplication::translate("ChatTranscript", "and %1 more").arg(total - static_cast<int>(changes.size())), body);
    more->setForegroundRole(QPalette::PlaceholderText);
    rows->addWidget(more);
  }
  const auto first = std::ranges::find_if(changes, [](const ChatChange& c) { return !c.reason.isEmpty(); });
  if (first != changes.end()) {
    why->setText(said(*first));
    rows->addSpacing(metrics::bar_margin);
    rows->addWidget(why);
  } else {
    why->hide();
  }
  return body;
}

ChatTranscript::Turn ChatTranscript::user_turn(const ChatPiece& piece, std::size_t index) {
  Turn turn;
  turn.widget = new QWidget(column_);
  turn.first = index;
  turn.count = 1;
  turn.user = true;
  turn.widget->setObjectName(QStringLiteral("AiChatYou"));
  auto* row = new QHBoxLayout(turn.widget);
  row->setContentsMargins(space(Space::XL), 0, 0, 0);  // yours, at the right
  row->setSpacing(0);
  row->addStretch(1);
  auto* bubble = new QFrame(turn.widget);
  bubble->setObjectName(QStringLiteral("AiChatUser"));
  auto* in = new QVBoxLayout(bubble);
  in->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  in->setSpacing(metrics::bar_spacing);
  auto* said = new BubbleText(bubble);
  said->setObjectName(QStringLiteral("AiChatUserText"));
  said->words = without_ticks(piece.text);
  if (piece.mentions.isEmpty()) {
    said->setTextFormat(Qt::PlainText);
    said->setText(said->words);
  } else {
    // What it mentions, in the AI's colour on its tint, as the composer had them.
    QString html = said->words.toHtmlEscaped();
    if (const ThemeManager* tm = ThemeManager::instance()) {
      QColor tint = tm->color("ui.ai");
      tint.setAlphaF(0.14);
      const QString style = QStringLiteral("color:%1;background-color:%2").arg(tm->color("ui.ai").name(), tint.name(QColor::HexArgb));
      for (const QString& m : piece.mentions) {
        const QString at = (QLatin1Char('@') + m).toHtmlEscaped();
        html.replace(at, QStringLiteral("<span style=\"%1\">%2</span>").arg(style, at));
      }
    }
    said->setTextFormat(Qt::RichText);
    said->setText(QStringLiteral("<span style=\"white-space:pre-wrap\">%1</span>").arg(html));
  }
  said->setWordWrap(true);
  said->setTextInteractionFlags(Qt::TextSelectableByMouse);
  in->addWidget(said);
  if (!piece.chips.isEmpty() || !piece.who.isEmpty()) {
    auto* chips = new QWidget(bubble);
    QLayout* flow = flow_layout(chips);
    // What it is, first: a steer, a message waiting.
    if (!piece.who.isEmpty()) {
      auto* tag = new Chip(piece.who, Tone::Ai, bubble);
      tag->setObjectName(QStringLiteral("AiChatUserTag"));
      flow->addWidget(tag);
    }
    // In the look of what each is, as an answer has them.
    for (const QString& c : piece.chips) {
      const bool quoted = c.size() > 2 && c.startsWith(QLatin1Char('"')) && c.endsWith(QLatin1Char('"'));
      const QString words = quoted ? c.mid(1).chopped(1) : c;
      answer::Named is = resolve_ ? resolve_(words, quoted) : answer::Named{};
      const bool string = quoted && is.entity == answer::Entity::String;
      if (quoted && !string && resolve_) is = resolve_(words, false);  // a name written in quotes
      const bool function = is.entity == answer::Entity::None && c == piece.about;  // renamed since, or its program's shut
      auto* chip = new NameChip(string || is.entity == answer::Entity::None ? c : words, name_look(function ? answer::Entity::Function : is.entity), code_, chips);
      chip->setObjectName(QStringLiteral("AiChatUserChip"));
      chip->set_about(tr("Its context went with the message"));
      flow->addWidget(chip);
    }
    in->addWidget(chips);
  }
  // Where it is: waiting for the next step, seen at one, sent when the answer ends.
  if (!piece.detail.isEmpty()) {
    auto* state = new QLabel(piece.detail, bubble);
    state->setObjectName(QStringLiteral("AiChatUserState"));
    state->setForegroundRole(QPalette::PlaceholderText);
    set_text_role(state, TextRole::Small);
    in->addWidget(state);
  }
  // What can be done with it, beside the bubble, while the mouse is on it.
  if (piece.entry >= 0 || !piece.buttons.empty()) {
    auto* actions = new QWidget(turn.widget);
    actions->setObjectName(QStringLiteral("AiChatUserActions"));
    auto* a = new QHBoxLayout(actions);
    a->setContentsMargins(0, 0, space(Space::XS), 0);
    a->setSpacing(metrics::tight);
    for (const ChatButton& b : piece.buttons) {
      QToolButton* act = bar_button(b.icon.toStdString(), b.text, actions);
      act->setObjectName(b.name);
      connect(act, &QToolButton::clicked, this, [this, url = b.link] { Q_EMIT link(url); });
      a->addWidget(act);
    }
    if (piece.entry >= 0) {
      QToolButton* copy = bar_button("copy", tr("Copy your message"), actions);
      copy->setObjectName(QStringLiteral("AiChatCopyMessage"));
      connect(copy, &QToolButton::clicked, this, [text = piece.text] { QApplication::clipboard()->setText(text); });
      a->addWidget(copy);
      QToolButton* edit = bar_button("pencil", tr("Edit and ask again: in a new thread, with what was said before it"), actions);
      edit->setObjectName(QStringLiteral("AiChatEditMessage"));
      connect(edit, &QToolButton::clicked, this, [this, entry = piece.entry] { Q_EMIT link(QUrl(QStringLiteral("geryon-ai:edit/%1").arg(entry))); });
      a->addWidget(edit);
    }
    row->addWidget(actions, 0, Qt::AlignBottom);
    // One that waits can always be taken back.
    if (piece.entry >= 0) show_on_hover(turn.widget, actions);
  }
  row->addWidget(bubble, 0, Qt::AlignRight);
  return turn;
}

std::vector<ChatTranscript::Part> ChatTranscript::parts_of(const std::vector<ChatPiece>& pieces, std::size_t from, std::size_t to) {
  std::vector<Part> out;
  for (std::size_t i = from; i < to; ++i) {
    const ChatPiece::Kind kind = pieces[i].kind;
    if (kind == ChatPiece::Kind::Tool && !out.empty() && out.back().kind == kind) {
      ++out.back().count;  // a run of calls is drawn as one
    } else {
      out.push_back({kind, i, 1});
    }
  }
  return out;
}

ChatTranscript::Turn ChatTranscript::assistant_turn() {
  Turn turn;
  turn.widget = new QWidget(column_);
  turn.widget->setObjectName(QStringLiteral("AiChatAssistant"));
  turn.col = new QVBoxLayout(turn.widget);
  turn.col->setContentsMargins(0, 0, 0, 0);
  turn.col->setSpacing(space(Space::S));
  // Who: the assistant's mark and name; what ran, so it's known scrolling back.
  auto* who = new QHBoxLayout;
  who->setSpacing(metrics::bar_spacing);
  auto* mark = new QLabel(turn.widget);
  mark->setObjectName(QStringLiteral("AiChatAvatar"));
  mark->setAlignment(Qt::AlignCenter);
  mark->setFixedSize(metrics::icon + 2 * metrics::tight, metrics::icon + 2 * metrics::tight);
  set_label_icon(mark, "sparkles", metrics::icon - 4, "ui.ai");
  who->addWidget(mark);
  auto* name = new QLabel(tr("Assistant"), turn.widget);
  set_text_role(name, TextRole::Strong);
  who->addWidget(name);
  turn.who = new QLabel(turn.widget);
  turn.who->setForegroundRole(QPalette::PlaceholderText);
  turn.who->hide();
  who->addWidget(turn.who);
  who->addStretch(1);
  turn.col->addLayout(who);
  return turn;
}

void ChatTranscript::update_turn(std::size_t index, const std::vector<ChatPiece>& pieces, std::size_t from, std::size_t to) {
  Turn& turn = turns_[index];
  const auto here = std::span(pieces).subspan(from, to - from);
  // Beside its name: what ran, and that it failed.
  QStringList said;
  if (const auto ran = std::ranges::find_if(here, [](const ChatPiece& p) { return !p.who.isEmpty(); }); ran != here.end()) said << ran->who;
  if (std::ranges::any_of(here, [](const ChatPiece& p) { return p.kind == ChatPiece::Kind::Failed; })) said << tr("failed");
  turn.who->setText(said.isEmpty() ? QString() : QStringLiteral("· ") + said.join(QStringLiteral(" · ")));
  turn.who->setVisible(!said.isEmpty());
  turn.who->setObjectName(said.isEmpty() ? QString() : QStringLiteral("AiChatWho"));
  // Its parts, each against the one that was there: kept, set in place, or made.
  std::vector<Part> was = std::move(turn.parts);
  std::vector<Part> now = parts_of(pieces, from, to);
  const auto drop = [&](const Part& p) {
    if (p.widget == nullptr) return;
    turn.col->removeWidget(p.widget);
    p.widget->hide();
    p.widget->deleteLater();  // a button of it may be what asked
  };
  std::size_t o = 0;
  int place = 1;  // in the column, after its name
  std::map<ChatPiece::Kind, int> nth;
  for (std::size_t k = 0; k < now.size(); ++k) {
    Part& p = now[k];
    p.key = QStringLiteral("%1/%2/%3").arg(index).arg(static_cast<int>(p.kind)).arg(nth[p.kind]++);
    // One that went, unless its like is still to come (then this one is new, above it).
    while (o < was.size() && was[o].kind != p.kind &&
           std::none_of(now.begin() + static_cast<std::ptrdiff_t>(k) + 1, now.end(), [&](const Part& later) { return later.kind == was[o].kind; })) {
      drop(was[o++]);
    }
    if (o < was.size() && was[o].kind == p.kind) {
      const Part& old = was[o++];
      const bool same = old.count == p.count && old.widget != nullptr &&
                        std::equal(shown_.begin() + static_cast<std::ptrdiff_t>(old.first), shown_.begin() + static_cast<std::ptrdiff_t>(old.first + old.count),
                                   pieces.begin() + static_cast<std::ptrdiff_t>(p.first));
      if (same || set_part(old, p, pieces)) {
        p.widget = old.widget;
        p.answer = old.answer;
        p.tools = old.tools;
        ++place;
        continue;
      }
      drop(old);
    }
    make_part(p, pieces, turn.widget);
    if (p.widget != nullptr) {
      turn.col->insertWidget(place++, p.widget);
      p.widget->show();
    }
  }
  while (o < was.size()) drop(was[o++]);
  turn.parts = std::move(now);
  turn.first = from;
  turn.count = to - from;
  // Its foot, once it has ended: what it's doing stands there till then.
  const ChatPiece* answer = nullptr;
  if (!(running_ && index == last_answering_)) {
    for (const ChatPiece& p : here) {
      if (p.kind == ChatPiece::Kind::Answer && !p.running) answer = &p;
    }
  }
  const bool last = std::none_of(pieces.begin() + static_cast<std::ptrdiff_t>(to), pieces.end(), [](const ChatPiece& p) { return p.kind == ChatPiece::Kind::Answer; });
  foot(turn, answer, last);
}

bool ChatTranscript::set_part(const Part& old, const Part& now, const std::vector<ChatPiece>& pieces) {
  const ChatPiece& p = pieces[now.first];
  const ChatPiece& was = shown_[old.first];
  switch (p.kind) {
    case ChatPiece::Kind::Answer:
      // As it streams, only its words change.
      if (old.answer == nullptr || p.running || !p.card.isEmpty() || p.buttons != was.buttons) return false;
      old.answer->set_markdown(p.text);
      return true;
    case ChatPiece::Kind::Tool:
      if (old.tools == nullptr || buttons_of(pieces, now) != buttons_of(shown_, old)) return false;
      old.tools->set(pieces, now.first, now.first + now.count);
      return true;
    case ChatPiece::Kind::Reasoning:
      if (auto* thought = old.widget != nullptr ? old.widget->findChild<QLabel*>(QStringLiteral("AiChatReasoning")) : nullptr) {
        thought->setText(p.text);
        return true;
      }
      return false;
    default: return false;
  }
}

std::vector<ChatButton> ChatTranscript::buttons_of(const std::vector<ChatPiece>& pieces, const Part& part) {
  std::vector<ChatButton> out;
  for (std::size_t k = part.first; k < part.first + part.count; ++k) out.insert(out.end(), pieces[k].buttons.begin(), pieces[k].buttons.end());
  return out;
}

QWidget* ChatTranscript::with_buttons(QWidget* body, const std::vector<ChatButton>& list, QWidget* parent) {
  if (list.empty()) return body;
  auto* box = new QWidget(parent);
  auto* col = new QVBoxLayout(box);
  col->setContentsMargins(0, 0, 0, 0);
  col->setSpacing(space(Space::S));
  col->addWidget(body);
  col->addWidget(buttons(list, box));
  return box;
}

AnswerView* ChatTranscript::answer_view(const QString& markdown, const char* name, QWidget* parent) {
  auto* said = new AnswerView(parent);
  said->setObjectName(QLatin1String(name));
  said->set_code_font(code_);
  said->set_resolver(resolve_);
  said->set_locator(locate_);
  said->set_markdown(markdown);
  connect(said, &AnswerView::link, this, &ChatTranscript::link);
  connect(said, &AnswerView::peek, this, &ChatTranscript::peek);
  return said;
}

QWidget* ChatTranscript::proposals_card(const ChatPiece& p, QWidget* parent) {
  // What it proposed, waiting: its first changes, and Review for all of them.
  auto* card = new QFrame(parent);
  card->setObjectName(QStringLiteral("AiChatProposals"));
  auto* in = new QVBoxLayout(card);
  in->setContentsMargins(0, 0, 0, 0);
  in->setSpacing(0);
  auto* head = new QFrame(card);
  head->setObjectName(QStringLiteral("AiChatProposalsHead"));
  auto* h = new CardHeadLayout(head);
  h->setContentsMargins(space(Space::M), metrics::bar_margin, metrics::bar_margin, metrics::bar_margin);
  h->setSpacing(space(Space::S));
  h->addWidget(glyph(p.changes.empty() ? "list-checks" : change_icon(p.changes.front().kind), "ui.ai", head));
  auto* title = new GivingLabel(p.text, Qt::ElideRight, head, 0);  // its buttons are kept whole
  title->setObjectName(QStringLiteral("AiChatProposalsTitle"));
  title->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  set_text_role(title, TextRole::Strong);
  h->addWidget(title);
  for (const ChatButton& b : p.buttons) h->addWidget(button(b, head));
  in->addWidget(head);
  if (p.changes.empty() && p.total <= 0) {
    // Settled: nothing waits, its line is all.
    card->setProperty("settled", true);
    head->setProperty("alone", true);
    return card;
  }
  // Tags: chips, ticked as Review's, a tag new to the program marked +.
  if (p.shape == QLatin1String("tags")) {
    auto* chips = new QWidget(card);
    chips->setObjectName(QStringLiteral("AiChatTagChips"));
    QLayout* flow = flow_layout(chips);
    flow->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
    for (const ChatChange& c : p.changes) {
      auto* chip = new QToolButton(chips);
      chip->setObjectName(QStringLiteral("AiChatTagChip"));
      chip->setCheckable(true);
      chip->setChecked(c.checked);
      chip->setText(c.fresh ? QStringLiteral("+ ") + c.proposed : c.proposed);
      chip->setToolTip((c.fresh ? tr("New to the program") + (c.reason.isEmpty() ? QString() : QStringLiteral(": ")) : QString()) + c.reason);
      connect(chip, &QToolButton::toggled, this, [this, run = c.run, item = c.item](bool on) { Q_EMIT ticked(run, item, on); });
      flow->addWidget(chip);
    }
    in->addWidget(chips);
    if (!p.detail.isEmpty()) {
      QLabel* said = card_note(p.detail, card);
      said->setContentsMargins(space(Space::M), 0, space(Space::M), space(Space::S));
      in->addWidget(said);
    }
    return card;
  }
  // As code: a structure's C, or the C with its comments to come, as ghost text.
  if (p.shape == QLatin1String("code") && !p.code.empty()) {
    auto* body = new QWidget(card);
    auto* rows = new QVBoxLayout(body);
    rows->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
    rows->setSpacing(space(Space::S));
    rows->addWidget(code_card(p.code, code_, resolve_, body));
    if (!p.detail.isEmpty()) {
      auto* said = new QLabel(p.detail, body);
      said->setObjectName(QStringLiteral("AiChatCardDetail"));
      said->setWordWrap(true);
      said->setForegroundRole(QPalette::PlaceholderText);
      rows->addWidget(said);
    }
    for (const QString& w : p.warnings) {
      auto* line = new QHBoxLayout;
      line->setSpacing(space(Space::S));
      line->addWidget(glyph("triangle-alert", "ui.warning", body), 0, Qt::AlignTop);
      auto* said = new QLabel(w, body);
      said->setObjectName(QStringLiteral("AiChatCardWarning"));
      said->setWordWrap(true);
      line->addWidget(said, 1);
      rows->addLayout(line);
    }
    in->addWidget(body);
    return card;
  }
  QWidget* body = change_rows(p.changes, p.total, code_, card, [this](const QString& run, int item, bool on) { Q_EMIT ticked(run, item, on); });
  body->layout()->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  if (!p.detail.isEmpty()) body->layout()->addWidget(card_note(p.detail, body));
  in->addWidget(body);
  return card;
}

void ChatTranscript::make_part(Part& part, const std::vector<ChatPiece>& pieces, QWidget* parent) {
  const ChatPiece& p = pieces[part.first];
  // Whether a fold is open: as it was left, else as it starts.
  const auto fold = [&](bool open) {
    auto* box = new FoldBox([this, key = part.key](bool on) { open_[key] = on; }, parent);
    const auto left = open_.find(part.key);
    box->set_open(left != open_.end() ? left->second : open);
    return box;
  };
  switch (p.kind) {
    case ChatPiece::Kind::Tool: {
      // An agent's run is followed as it goes, and stays as it was once it ends; else one line.
      const bool live = std::any_of(pieces.begin() + static_cast<std::ptrdiff_t>(part.first), pieces.begin() + static_cast<std::ptrdiff_t>(part.first + part.count),
                                    [](const ChatPiece& t) { return t.live; });
      const ToolLook look{code_, resolve_, [this](const QUrl& url) { Q_EMIT link(url); }, [this](const QUrl& url, QPoint at) { Q_EMIT peek(url, at); }};
      part.tools = new ToolCalls(look, [this, key = part.key](bool on) { open_[key] = on; }, open_calls_[part.key], parent);
      if (live) open_.emplace(part.key, true);
      const auto left = open_.find(part.key);
      part.tools->set_open(left != open_.end() && left->second);
      part.tools->set(pieces, part.first, part.first + part.count);
      part.widget = with_buttons(part.tools, buttons_of(pieces, part), parent);
      return;
    }
    case ChatPiece::Kind::Earlier: {
      FoldBox* box = fold(false);
      box->set_line(QStringLiteral("clock"), QStringLiteral("ui.secondary_text"), p.detail.isEmpty() ? tr("Earlier answer") : tr("Earlier answer · %1").arg(p.detail), QString());
      QLabel* was = words(p.text, Qt::MarkdownText, box);
      was->setObjectName(QStringLiteral("AiChatEarlier"));
      box->content()->addWidget(was);
      part.widget = box;
      return;
    }
    case ChatPiece::Kind::Reasoning: {
      FoldBox* box = fold(false);
      box->set_line(QStringLiteral("brain"), QStringLiteral("ui.secondary_text"), tr("Reasoning"), QString());
      QLabel* thought = words(p.text, Qt::MarkdownText, box);
      thought->setObjectName(QStringLiteral("AiChatReasoning"));
      thought->setForegroundRole(QPalette::PlaceholderText);
      box->content()->addWidget(thought);
      part.widget = box;
      return;
    }
    case ChatPiece::Kind::Answer: {
      if (p.running) return;  // not begun: what it's doing is said under the turn
      if (!p.card.isEmpty()) {
        const nlohmann::json answer = nlohmann::json::parse(p.card_json.toStdString(), nullptr, false);
        auto* card = new ActionCard(p.card, p.about, answer.is_discarded() ? nlohmann::json::object() : answer, {code_, resolve_, locate_, excerpt_}, p.card_answer, parent);
        connect(card, &ActionCard::link, this, &ChatTranscript::link);
        connect(card, &ActionCard::peek, this, &ChatTranscript::peek);
        part.widget = with_buttons(card, p.buttons, parent);
        return;
      }
      // Drawn as its blocks: typeset, its code highlighted, links told as the transcript's.
      part.answer = answer_view(p.text, "AiChatAnswer", parent);
      part.widget = with_buttons(part.answer, p.buttons, parent);
      return;
    }
    case ChatPiece::Kind::Finding: {
      // What a run found: what it is, its lines' mark to light them.
      auto* card = new QFrame(parent);
      card->setObjectName(QStringLiteral("AiChatFinding"));
      QVBoxLayout* in = card_layout(card);
      in->setSpacing(metrics::tight);
      QLabel* title = card_head(card, in, "triangle-alert", "ui.warning", p.live ? (p.detail.isEmpty() ? tr("Finding so far") : tr("Finding so far · %1").arg(p.detail))
                                                                                  : (p.detail.isEmpty() ? tr("Finding") : tr("Finding · %1").arg(p.detail)));
      title->setObjectName(QStringLiteral("AiChatFindingTitle"));
      if (const ThemeManager* tm = ThemeManager::instance()) {
        QPalette pal = title->palette();
        pal.setColor(QPalette::WindowText, tm->color("ui.warning"));
        title->setPalette(pal);
        title->setForegroundRole(QPalette::WindowText);
      }
      in->addWidget(answer_view(p.chips.isEmpty() ? p.text : answer::with_citations(p.text + QStringLiteral(" [1]"), {{1, p.chips}}), "AiChatFindingText", card));
      part.widget = card;
      return;
    }
    case ChatPiece::Kind::Limit:
    case ChatPiece::Kind::Unshaped: {
      // Why it ended short, and the ways to go on.
      const bool limit = p.kind == ChatPiece::Kind::Limit;
      auto* card = new QFrame(parent);
      card->setObjectName(limit ? QStringLiteral("AiChatLimit") : QStringLiteral("AiChatUnshaped"));
      QVBoxLayout* in = card_layout(card);
      card_head(card, in, limit ? "triangle-alert" : "info", limit ? "ui.warning" : "ui.secondary_text", p.detail);
      if (!p.text.isEmpty()) in->addWidget(words(p.text, Qt::PlainText, card));
      if (!p.buttons.empty()) in->addWidget(buttons(p.buttons, card));
      part.widget = card;
      return;
    }
    case ChatPiece::Kind::Ask:
    case ChatPiece::Kind::Failed: {
      // What waits on you, or what went wrong: a card.
      const bool asks = p.kind == ChatPiece::Kind::Ask;
      auto* card = new QFrame(parent);
      card->setObjectName(asks ? QStringLiteral("AiChatAsk") : QStringLiteral("AiChatFailed"));
      QVBoxLayout* in = card_layout(card);
      if (!p.detail.isEmpty()) {
        card_head(card, in, "circle-x", "ui.error", p.detail);
        if (!p.text.isEmpty()) {
          QLabel* where = words(p.text, Qt::PlainText, card);
          where->setForegroundRole(QPalette::PlaceholderText);
          in->addWidget(where);
        }
      } else {
        auto* head = new QHBoxLayout;
        head->setSpacing(space(Space::S));
        head->addWidget(glyph(asks ? "shield-alert" : "circle-x", asks ? "ui.ai" : "ui.error", card), 0, Qt::AlignTop);
        head->addWidget(words(p.text, Qt::MarkdownText, card), 1);
        in->addLayout(head);
      }
      // The raw words, for who asks for them.
      if (!p.result.isEmpty()) {
        auto* line = new QHBoxLayout;
        line->setSpacing(space(Space::S));
        auto* details = new QPushButton(icon("chevron-right", "ui.secondary_text"), tr("Details"), card);
        details->setObjectName(QStringLiteral("AiChatFailedDetails"));
        details->setProperty("quiet", true);
        details->setProperty("flush", true);
        details->setCheckable(true);
        line->addWidget(details);
        QToolButton* copy = bar_button("copy", tr("Copy the details"), card);
        connect(copy, &QToolButton::clicked, this, [raw = p.result] { QApplication::clipboard()->setText(raw); });
        line->addWidget(copy);
        line->addStretch(1);
        in->addLayout(line);
        QLabel* raw = words(p.result, Qt::PlainText, card);
        raw->setObjectName(QStringLiteral("AiChatFailedRaw"));
        raw->setFont(role_font(TextRole::Small, code_));
        in->addWidget(raw);
        const auto show = [details, raw, copy](bool on) {
          raw->setVisible(on);
          copy->setVisible(on);
          details->setIcon(icon(on ? "chevron-down" : "chevron-right", "ui.secondary_text"));
        };
        const auto left = open_.find(part.key);
        details->setChecked(left != open_.end() && left->second);
        show(details->isChecked());
        connect(details, &QPushButton::toggled, this, [this, show, key = part.key](bool on) {
          open_[key] = on;
          show(on);
        });
      }
      if (!p.buttons.empty()) in->addWidget(buttons(p.buttons, card));
      part.widget = card;
      return;
    }
    case ChatPiece::Kind::Proposals: part.widget = proposals_card(p, parent); return;
    case ChatPiece::Kind::Note: {
      QLabel* note = words(p.text, Qt::MarkdownText, parent);
      note->setObjectName(QStringLiteral("AiChatNote"));
      note->setForegroundRole(QPalette::PlaceholderText);
      part.widget = with_buttons(note, p.buttons, parent);
      return;
    }
    case ChatPiece::Kind::User: return;  // a turn of its own
  }
}

void ChatTranscript::show_on_hover(QWidget* on, QWidget* shown) { new HoverShows(on, shown); }

void ChatTranscript::set_status(const QString& text) { status_text_->setText(text); }

void ChatTranscript::foot(Turn& turn, const ChatPiece* said, bool last) {
  const auto gone = [&turn](QWidget*& w) {
    if (w == nullptr) return;
    turn.col->removeWidget(w);
    w->hide();
    w->deleteLater();
    w = nullptr;
  };
  if (said == nullptr) {
    gone(turn.foot);
    gone(turn.next);
    turn.foot_of = {};
    return;
  }
  ChatPiece of;  // what the foot is drawn from
  of.stats = said->stats;
  of.entry = said->entry;
  of.retry = said->retry;
  of.follow_ups = said->follow_ups;
  of.running = last;
  if (turn.foot != nullptr) {
    turn.foot->setProperty("words", said->text);
    if (of == turn.foot_of) return;
  }
  gone(turn.foot);
  gone(turn.next);
  turn.foot_of = of;
  // Its actions, on hover (the last answer's always), and what it took. The row is there all the
  // while, as high as its buttons, where what the turn was doing stood as it ran.
  auto* row = new QWidget(turn.widget);
  turn.foot = row;
  row->setObjectName(QStringLiteral("AiChatFooter"));
  row->setProperty("words", said->text);
  row->setFixedHeight(foot_height() + space(Space::M) - space(Space::S));
  auto* r = new QHBoxLayout(row);
  r->setContentsMargins(0, space(Space::M) - space(Space::S), 0, 0);
  r->setSpacing(metrics::tight);
  auto* actions = new QWidget(row);
  actions->setObjectName(QStringLiteral("AiChatAnswerActions"));
  auto* a = new QHBoxLayout(actions);
  a->setContentsMargins(0, 0, 0, 0);
  a->setSpacing(metrics::tight);
  QToolButton* copy = bar_button("copy", tr("Copy this answer"), actions);
  copy->setObjectName(QStringLiteral("AiChatCopyAnswer"));
  connect(copy, &QToolButton::clicked, this, [row, copy] {
    QApplication::clipboard()->setText(row->property("words").toString());
    show_copied(copy);
  });
  a->addWidget(copy);
  if (said->retry) {
    QToolButton* again = bar_button("rotate-ccw", tr("Ask again: the new answer comes under this one"), actions);
    again->setObjectName(QStringLiteral("AiChatRetryAnswer"));
    connect(again, &QToolButton::clicked, this, [this] { Q_EMIT link(QUrl(QStringLiteral("geryon-ai:retry"))); });
    a->addWidget(again);
  }
  if (said->entry >= 0) {
    QToolButton* notes = bar_button("notebook-text", tr("Add to the program's notes, as a section"), actions);
    notes->setObjectName(QStringLiteral("AiChatAddToNotes"));
    connect(notes, &QToolButton::clicked, this, [this, entry = said->entry] { Q_EMIT link(QUrl(QStringLiteral("geryon-ai:notes/%1").arg(entry))); });
    a->addWidget(notes);
    QToolButton* branch = bar_button("git-branch", tr("Branch from here: a new thread with what was said up to this answer"), actions);
    branch->setObjectName(QStringLiteral("AiChatBranch"));
    connect(branch, &QToolButton::clicked, this, [this, entry = said->entry] { Q_EMIT link(QUrl(QStringLiteral("geryon-ai:branch/%1").arg(entry))); });
    a->addWidget(branch);
  }
  r->addWidget(actions);
  r->addStretch(1);
  auto* stats = new QLabel(said->stats, row);
  stats->setObjectName(QStringLiteral("AiChatStats"));
  set_text_role(stats, TextRole::Small);
  stats->setForegroundRole(QPalette::PlaceholderText);
  r->addWidget(stats);
  if (!last) show_on_hover(turn.widget, actions);
  turn.col->addWidget(row);
  row->show();
  // The questions it suggests: a click asks one.
  if (!said->follow_ups.isEmpty()) {
    auto* next = new QWidget(turn.widget);
    turn.next = next;
    next->setObjectName(QStringLiteral("AiChatFollowUps"));
    QLayout* flow = flow_layout(next);
    for (qsizetype k = 0; k < said->follow_ups.size(); ++k) {
      auto* ask = new QPushButton(icon("corner-down-right", "ui.secondary_text"), without_ticks(said->follow_ups[k]), next);
      ask->setObjectName(QStringLiteral("AiChatFollowUp"));
      ask->setToolTip(tr("Asks this in the thread"));
      connect(ask, &QPushButton::clicked, this, [this, k] { Q_EMIT link(QUrl(QStringLiteral("geryon-ai:follow/%1").arg(k))); });
      flow->addWidget(ask);
    }
    turn.col->addWidget(next);
    next->show();
  }
}

QString ChatTranscript::plain_text() const {
  QStringList out;
  for (const ChatPiece& p : shown_) {
    QString text;
    switch (p.kind) {
      case ChatPiece::Kind::User:
        text = (p.who.isEmpty() ? QString() : p.who + QStringLiteral(": ")) + p.text + (p.chips.isEmpty() ? QString() : QStringLiteral("\n") + p.chips.join(QStringLiteral(", "))) +
               (p.detail.isEmpty() ? QString() : QStringLiteral("\n(") + p.detail + QLatin1Char(')'));
        break;
      case ChatPiece::Kind::Tool: text = p.text + (p.detail.isEmpty() ? QString() : QStringLiteral(" ") + p.detail); break;
      case ChatPiece::Kind::Finding: text = tr("Finding so far: %1").arg(p.text); break;
      case ChatPiece::Kind::Limit:
      case ChatPiece::Kind::Unshaped: text = p.detail + (p.text.isEmpty() ? QString() : QStringLiteral(": ") + p.text); break;
      case ChatPiece::Kind::Failed: text = p.detail.isEmpty() ? plain_of(p.text) : p.detail + (p.text.isEmpty() ? QString() : QStringLiteral("\n") + p.text); break;
      case ChatPiece::Kind::Proposals: {
        text = p.text;
        for (const ChatChange& c : p.changes) text += QStringLiteral("\n") + (c.now.isEmpty() ? c.proposed : c.now + QStringLiteral(" → ") + c.proposed);
        if (p.total > static_cast<int>(p.changes.size())) text += QStringLiteral("\n") + tr("and %1 more").arg(p.total - static_cast<int>(p.changes.size()));
        break;
      }
      default: text = plain_of(p.text); break;
    }
    for (const ChatButton& b : p.buttons) text += QStringLiteral("\n") + b.text;
    out << text;
  }
  return out.join(QStringLiteral("\n\n"));
}

QString ChatTranscript::markdown() const {
  const auto spanned = [](QString text) {
    text.replace(QLatin1Char('`'), QLatin1Char('\''));
    return QStringLiteral("`") + text + QStringLiteral("`");
  };
  QStringList out;
  bool assistant = false;
  for (const ChatPiece& p : shown_) {
    QString text;
    switch (p.kind) {
      case ChatPiece::Kind::User: {
        QStringList with;
        for (const QString& c : p.chips) with << spanned(c);
        text = tr("**You**") + (with.isEmpty() ? QString() : QStringLiteral(" · ") + tr("with %1").arg(with.join(QStringLiteral(", ")))) + QStringLiteral("\n\n") + p.text;
        assistant = false;
        break;
      }
      case ChatPiece::Kind::Tool: text = QStringLiteral("⚙ ") + spanned(p.text + (p.detail.isEmpty() ? QString() : QStringLiteral(" ") + p.detail)); break;
      case ChatPiece::Kind::Finding: text = QStringLiteral("> ") + tr("**Finding so far** · %1").arg(p.text); break;
      case ChatPiece::Kind::Reasoning: {
        QString quoted = p.text;
        quoted.replace(QLatin1Char('\n'), QStringLiteral("\n> "));
        text = QStringLiteral("> ") + quoted;
        break;
      }
      case ChatPiece::Kind::Failed:
      case ChatPiece::Kind::Limit:
      case ChatPiece::Kind::Unshaped:
        text = QStringLiteral("⚠ ") + (p.detail.isEmpty() ? p.text : p.detail + (p.text.isEmpty() ? QString() : QStringLiteral(" · ") + p.text)) +
               (p.result.isEmpty() ? QString() : QStringLiteral(" · ") + spanned(p.result.simplified()));
        break;
      case ChatPiece::Kind::Proposals: {
        text = QStringLiteral("**") + p.text + QStringLiteral("**");
        for (const ChatChange& c : p.changes) {
          text += QStringLiteral("\n- ") + (c.now.isEmpty() ? QString() : spanned(c.now) + QStringLiteral(" → ")) + spanned(c.proposed) +
                  (c.confidence >= 0 ? QStringLiteral(" (%1%)").arg(c.confidence) : QString());
        }
        if (p.total > static_cast<int>(p.changes.size())) text += QStringLiteral("\n\n") + tr("and %1 more").arg(p.total - static_cast<int>(p.changes.size()));
        break;
      }
      default: text = p.running ? QStringLiteral("…") : p.text; break;
    }
    if (p.kind != ChatPiece::Kind::User && !assistant) {
      // As its head has it: what ran, and the profile.
      const auto rest = std::span(shown_).subspan(static_cast<std::size_t>(&p - shown_.data()));
      const auto end = std::ranges::find(rest, ChatPiece::Kind::User, &ChatPiece::kind);
      const auto who = std::find_if(rest.begin(), end, [](const ChatPiece& o) { return !o.who.isEmpty(); });
      text = tr("**Assistant**") + (who == end ? QString() : QStringLiteral(" · ") + who->who) + QStringLiteral("\n\n") + text;
      assistant = true;
    }
    for (const ChatButton& b : p.buttons) text += QStringLiteral(" [%1](%2)").arg(b.text, b.link.toString());
    out << text;
  }
  return out.join(QStringLiteral("\n\n"));
}

}  // namespace geryon::ui
