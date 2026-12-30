#include "context_chips.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/ui/ai_panels.hh"

#include <QTreeWidgetItemIterator>
#include <QAbstractButton>
#include <QTextDocument>
#include <QAbstractTextDocumentLayout>
#include <QApplication>
#include <QButtonGroup>
#include <QLocale>
#include <QDateTime>
#include <QHash>
#include <QCursor>
#include <QBoxLayout>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QFrame>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMouseEvent>
#include <QPainter>
#include <QPointer>
#include <QStyledItemDelegate>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QStackedWidget>
#include <QTextCursor>
#include <QTextCharFormat>
#include <QSyntaxHighlighter>
#include <QTextBrowser>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>
#include <set>
#include <QUrl>

#include <algorithm>
#include <limits>
#include <cmath>
#include <array>
#include <map>

#include "geryon/ai/actions.hh"
#include "geryon/ai/batch.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/context.hh"
#include "geryon/ai/endpoints.hh"
#include "geryon/ai/failure.hh"
#include "geryon/ai/keys.hh"
#include "geryon/ai/probe.hh"
#include "geryon/base/json_field.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/program/type_text.hh"
#include "geryon/settings/files.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/brief_tab.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui/hover_popup.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/ai_setup_card.hh"
#include "geryon/ui/ai_trust_card.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/chat_transcript.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/review_list.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/review_tab.hh"
#include "geryon/ui/run_follow.hh"
#include "geryon/ui/runs_view.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/finder_rows.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/mcp_service.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/welcome_page.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/fuzzy.hh"
#include "geryon/ui_core/runs.hh"
#include "budget_tone.hh"
#include "docks/panel_docks.hh"
#include "giving_label.hh"
#include "icon_label.hh"
#include "setting_links.hh"
#include "theme/shadow.hh"

namespace geryon::ui {

namespace {

/// A panel's status line: shown with something to say, gone without, so it leaves no strip.
void show_status(QLabel* label, const QString& text) {
  label->setText(text);
  label->setVisible(!text.isEmpty());
}

QString q(const std::string& s) { return QString::fromStdString(s); }

/// Goes to an address of a program in the tab that shows it; false where none does.
bool reveal(MainWindow& window, const QString& program, const std::string& address) {
  ProgramTab* tab = window.workspace().find_tab(program);
  if (tab == nullptr || tab->document() == nullptr || !tab->document()->loaded()) return false;
  auto a = changeset::parse_address(tab->document()->program(), address);
  if (!a) return false;
  tab->view()->go_to(*a);
  tab->view()->setFocus();
  return true;
}

/// The composer's ring while it has the keys: the AI's tint, faint, round its corners.
class ComposerGlow : public QWidget {
 public:
  static constexpr int kRing = metrics::tight + metrics::hairline;
  using QWidget::QWidget;

 protected:
  void paintEvent(QPaintEvent*) override {
    const ThemeManager* tm = ThemeManager::instance();
    if (tm == nullptr) return;
    QColor ring = tm->color("ui.ai");
    ring.setAlphaF(0.18);
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(ring);
    const double radius = current_radii().card + kRing;
    p.drawRoundedRect(QRectF(rect()), radius, radius);
  }
};

/// A button of the composer's bottom row, its icon with words beside it. Where the row is short of
/// room the words give way, cut in their middle or gone altogether, before the switch beside them.
class GivingButton final : public QToolButton {
 public:
  enum class Short { Cut, Gone };
  GivingButton(Short how, QWidget* parent) : QToolButton(parent), how_(how) {
    setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);  // a tool button gives no way by itself
  }
  void set_words(const QString& words) {
    words_ = words;
    setText(words);
    if (isVisible()) fit();
    updateGeometry();
  }
  [[nodiscard]] QSize sizeHint() const override { return with(words_); }
  [[nodiscard]] QSize minimumSizeHint() const override { return with(how_ == Short::Gone ? QString() : words_.left(kLeast)); }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QToolButton::resizeEvent(event);
    fit();
  }
  void showEvent(QShowEvent* event) override {
    QToolButton::showEvent(event);
    fit();
  }

 private:
  static constexpr qsizetype kLeast = 5;  ///< the letters it has room for where they're cut
  static constexpr int kGap = 4;          ///< a tool button's own, between its icon and its words
  /// Its size with those words in it, without the two spaces a tool button has to spare after its own.
  [[nodiscard]] QSize with(const QString& words) const {
    const QFontMetrics fm = fontMetrics();
    const QSize now = QToolButton::sizeHint();
    const int bare = now.width() - (text().isEmpty() ? 0 : kGap + fm.horizontalAdvance(text()) + 2 * fm.horizontalAdvance(QLatin1Char(' ')));
    return {bare + (words.isEmpty() ? 0 : kGap + fm.horizontalAdvance(words)), std::max(now.height(), fm.height())};
  }
  void fit() {
    const int room = width() - with({}).width() - kGap;
    const bool all = width() == 0 || fontMetrics().horizontalAdvance(words_) <= room;  // whole while it isn't laid out
    const QString shown = all ? words_ : how_ == Short::Gone ? QString() : fontMetrics().elidedText(words_, Qt::ElideMiddle, std::max(0, room));
    if (shown != text()) setText(shown);
  }
  Short how_;
  QString words_;
};

/// A mention in words: `@parse_record`; in quotes, a string, or a name with other characters in it
/// (`@"handshake failed"`, `@"zoo::Duck::~Duck"`).
struct MentionWords {
  int from = 0, size = 0;  ///< with its `@`
  QString words;
  bool quoted = false;
};
std::vector<MentionWords> mentions_of(const QString& text) {
  static const QRegularExpression at(QStringLiteral(R"re((?:^|(?<=\s))@(?:"([^"\n]+)"|([\w.:]+)))re"));
  std::vector<MentionWords> out;
  for (auto it = at.globalMatch(text); it.hasNext();) {
    const QRegularExpressionMatch m = it.next();
    const bool quoted = !m.captured(1).isEmpty();
    out.push_back({static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength()), quoted ? m.captured(1) : m.captured(2), quoted});
  }
  return out;
}
/// Whether a name is read as it is, without quotes.
bool plain_mention(const QString& name) {
  static const QRegularExpression plain(QStringLiteral("^[\\w.:]+$"));
  return plain.match(name).hasMatch();
}

/// The mentions in the composer's words, in the AI's colour on its tint where they name something
/// in the program.
class MentionColours : public QSyntaxHighlighter {
 public:
  MentionColours(QTextDocument* document, std::function<bool(const QString&, bool)> names) : QSyntaxHighlighter(document), names_(std::move(names)) {}

 protected:
  void highlightBlock(const QString& text) override {
    const ThemeManager* tm = ThemeManager::instance();
    if (tm == nullptr) return;
    QTextCharFormat f;
    f.setForeground(tm->color("ui.ai"));
    QColor tint = tm->color("ui.ai");
    tint.setAlphaF(0.14);
    f.setBackground(tint);
    for (const MentionWords& m : mentions_of(text)) {
      if (names_(m.words, m.quoted)) setFormat(m.from, m.size, f);
    }
  }

 private:
  std::function<bool(const QString&, bool)> names_;
};

/// The actions `/` offers: each one's mark and what it gives.
struct SlashAction {
  QString id, icon, what;
};
std::vector<SlashAction> slash_actions() {
  static const std::map<std::string, std::pair<const char*, const char*>> said{
      {"explain", {"book-open", QT_TRANSLATE_NOOP("geryon::ui::AiPanel", "what it does")}},
      {"summarize", {"file-text", QT_TRANSLATE_NOOP("geryon::ui::AiPanel", "what it does, in a line or two")}},
      {"name", {"text-cursor-input", QT_TRANSLATE_NOOP("geryon::ui::AiPanel", "names for the function and its variables")}},
      {"retype", {"braces", QT_TRANSLATE_NOOP("geryon::ui::AiPanel", "types for its variables")}},
      {"comment", {"message-square-text", QT_TRANSLATE_NOOP("geryon::ui::AiPanel", "comments on its interesting lines")}},
      {"struct", {"box", QT_TRANSLATE_NOOP("geryon::ui::AiPanel", "a structure from a pointer's use")}},
      {"vulnerabilities", {"shield-alert", QT_TRANSLATE_NOOP("geryon::ui::AiPanel", "risky patterns, advisory")}},
      {"tags", {"tag", QT_TRANSLATE_NOOP("geryon::ui::AiPanel", "tags that say what it is")}},
  };
  std::vector<SlashAction> out;
  for (const ai::ActionSpec& a : ai::actions()) {
    const auto it = said.find(a.id);
    out.push_back({QString::fromStdString(a.id), it != said.end() ? QString::fromLatin1(it->second.first) : QStringLiteral("sparkles"),
                   it != said.end() ? QCoreApplication::translate("geryon::ui::AiPanel", it->second.second) : QString::fromStdString(a.title)});
  }
  // The program's, not a function's.
  out.push_back({QStringLiteral("triage"), QStringLiteral("notebook-text"), QCoreApplication::translate("geryon::ui::AiPanel", "what this program does")});
  out.push_back({QStringLiteral("batch"), QStringLiteral("layers"), QCoreApplication::translate("geryon::ui::AiPanel", "one action over many functions")});
  return out;
}

/// The word after `/` when that's all the text is (empty for `/` alone); none otherwise.
std::optional<QString> slash_word(const QString& text) {
  static const QRegularExpression word(QStringLiteral("^/([A-Za-z_]*)$"));
  const QRegularExpressionMatch m = word.match(text);
  return m.hasMatch() ? std::optional(m.captured(1)) : std::nullopt;
}

/// A mention's: what it names, as name_of() has it.
enum SlashRole { SlashEntityRole = Qt::UserRole + 70, SlashTargetRole };

/// The rows of `/` and `@`: those of every list searched by typing, and on the one Enter runs, its
/// key; its room is there on them all, so nothing moves or is cut as the row picked does.
class SlashRows final : public FinderRowDelegate {
 public:
  using FinderRowDelegate::FinderRowDelegate;
  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    // A blank cap, its arrow drawn in it as an icon (the font's is too small).
    static const QStringList enter{QStringLiteral(" ")};
    const QFont font = role_font(TextRole::Small, option.font);
    const QSizeF cap = key_caps_size(enter, font);
    const ThemeManager* tm = ThemeManager::instance();
    const bool picked = (option.state & QStyle::State_Selected) != 0 && tm != nullptr;
    p->save();
    p->setRenderHint(QPainter::Antialiasing);
    if (picked) {
      p->setPen(Qt::NoPen);
      p->setBrush(tm->color("ui.highlight"));
      p->drawRoundedRect(QRectF(option.rect), current_radii().small, current_radii().small);
    }
    QStyleOptionViewItem row = option;
    row.rect.setRight(option.rect.right() - static_cast<int>(std::ceil(cap.width())) - space(Space::S));
    row.state &= ~QStyle::State_MouseOver;
    FinderRowDelegate::paint(p, row, index);
    if (picked) {
      const QPointF at(option.rect.right() + 1 - kPad - cap.width(), option.rect.top() + (option.rect.height() - cap.height()) / 2);
      paint_key_caps(*p, at, cap.height() - 1, enter, font, tm->color("ui.raised"), tm->color("ui.control_border"), tm->color("ui.status_text"));
      const int arrow = QFontMetrics(font).ascent();
      const QRectF face(at, QSizeF(cap.width(), cap.height() - 1));
      icon("corner-down-left", "ui.status_text").paint(p, QRectF(face.center() - QPointF(arrow, arrow) / 2, QSizeF(arrow, arrow)).toRect());
    }
    p->restore();
  }
};

/// The `/` list's card, drawn as a menu is: the floating surface, its border and corners, and
/// its shadow in the room round it (none below, where the composer is). A press in that room
/// closes it.
class SlashCard final : public QFrame {
 public:
  using QFrame::QFrame;
  [[nodiscard]] static QMargins room() { return {kMenuShadowRoom.left(), kMenuShadowRoom.top(), kMenuShadowRoom.right(), space(Space::S)}; }
  [[nodiscard]] QRect card() const { return rect().marginsRemoved(room()); }

 protected:
  void paintEvent(QPaintEvent*) override {
    const ThemeManager* tm = ThemeManager::instance();
    if (tm == nullptr) return;
    const int radius = current_radii().card;
    const qreal dpr = devicePixelRatioF();
    const QColor shade = tm->color("ui.drop_shadow");
    const QString key = QStringLiteral("%1x%2@%3 %4 %5").arg(width()).arg(height()).arg(dpr).arg(shade.name(QColor::HexArgb)).arg(radius);
    if (key != shadow_key_) {
      shadow_ = drop_shadow(size(), card(), radius, kMenuShadowBlur, kMenuShadowDrop, shade, dpr);
      shadow_key_ = key;
    }
    QPainter p(this);
    p.drawImage(QPoint(0, 0), shadow_);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(tm->color("ui.control_border"), 1));
    p.setBrush(tm->color("ui.floating"));
    p.drawRoundedRect(QRectF(card()).adjusted(0.5, 0.5, -0.5, -0.5), radius, radius);
  }
  void mousePressEvent(QMouseEvent* event) override {
    if (!card().contains(event->position().toPoint())) hide();
    QFrame::mousePressEvent(event);
  }

 private:
  QImage shadow_;
  QString shadow_key_;
};

/// How often the conversation is drawn while words come, ms; how much of a tool's result goes in
/// the conversation copied as text.
constexpr int kStreamMs = 40;
constexpr qsizetype kMostSaid = 400;

/// How long something has gone on: "0:09", "1:12".
QString elapsed(qint64 ms) {
  const qint64 s = std::max<qint64>(0, ms) / 1000;
  return QStringLiteral("%1:%2").arg(s / 60).arg(s % 60, 2, 10, QLatin1Char('0'));
}

/// How many of a run's changes its card in the chat lists; Review has the rest.
constexpr std::size_t kCardRows = 12;

/// An Explain's or Summarize's answer can be the function's plate comment; a graph's summary,
/// its region's pre-comment.
bool keepable(const AiAnswer& a) { return a.comment_at.has_value() || a.action == QLatin1String("explain") || a.action == QLatin1String("summarize"); }

QString state_text(const AiAnswer& a) {
  switch (a.state) {
    case AiAnswer::State::Running:
      return QObject::tr("running");
    case AiAnswer::State::Done:
      return QObject::tr("done");
    case AiAnswer::State::Failed:
      return QObject::tr("failed");
    case AiAnswer::State::Stopped:
      return QObject::tr("stopped");
  }
  return {};
}

/// The program in front and the function the cursor is in, as the chat sees them: the
/// decompiler's function, or the listing's at its cursor.
std::pair<std::shared_ptr<ProgramDocument>, const program::Function*> in_front(MainWindow& window) {
  if (auto* decompiler = qobject_cast<DecompilerTab*>(window.editor().current_page())) {
    const std::shared_ptr<ProgramDocument>& doc = decompiler->document();
    if (doc == nullptr || !doc->loaded()) return {nullptr, nullptr};
    const std::optional<program::Address> entry = decompiler->function_entry();
    return {doc, entry ? doc->listing().function_at(*entry) : nullptr};
  }
  ProgramTab* tab = window.editor().current_tab();
  std::shared_ptr<ProgramDocument> doc = tab != nullptr ? tab->document() : nullptr;
  if (doc == nullptr || !doc->loaded()) return {nullptr, nullptr};
  if (tab->view() == nullptr) return {doc, nullptr};
  return {doc, doc->listing().function_containing(tab->view()->cursor_address())};
}

/// What usage cost, where the profile's prices are known: " · $0.0123", or nothing.
QString cost_said(MainWindow& window, const QString& profile, const ai::Usage& usage) {
  const ai::Profile* p = window.workspace().ai().profiles().find(profile.toStdString());
  if (p == nullptr) return {};
  const auto prices = ai::prices_of(*p);
  return prices ? QStringLiteral(" · ") + q(ai::cost_text(ai::cost_of(usage, *prices))) : QString();
}

/// Whether a kept change set only names things: "names applied" rather than "changes".
bool only_names(const nlohmann::json& changes) {
  const auto items = changes.find("items");
  if (items == changes.end() || !items->is_array() || items->empty()) return false;
  return std::ranges::all_of(*items, [](const nlohmann::json& i) {
    const std::string op = i.value("op", std::string());
    return op == "rename" || op == "symbol_rename_move" || op.ends_with("_rename");
  });
}

/// What's said in a code span: no backticks, which would end it.
/// A prompt to try: an outlined row, its icon and its words (names in the code font), wrapping
/// when the panel is narrow.
RowButton* prompt_row(const QIcon& mark, const QString& rich, const QString& plain, QWidget* parent) {
  auto* b = new RowButton(parent);
  b->setText(plain);
  auto* glyph = new QLabel(b);
  set_label_icon(glyph, mark, metrics::icon);
  glyph->setAttribute(Qt::WA_TransparentForMouseEvents);
  b->row()->addWidget(glyph, 0, Qt::AlignVCenter);
  auto* words = new QLabel(rich, b);
  words->setTextFormat(Qt::RichText);
  words->setWordWrap(true);
  words->setAttribute(Qt::WA_TransparentForMouseEvents);
  b->row()->addWidget(words, 1);
  return b;
}

/// What a suggested navigation's button says.
QString navigation_label(const QString& action_json) {
  const nlohmann::json a = nlohmann::json::parse(action_json.toStdString(), nullptr, false);
  if (!a.is_object()) return QObject::tr("Go there");
  const QString shown = q(json_field(a, "shown", ""));
  const std::string op = json_field(a, "op", "");
  if (op == "goto") return QObject::tr("Go to %1").arg(shown);
  if (op == "highlight") return QObject::tr("Highlight %1").arg(shown);
  if (op == "open_view") {
    const QString view = q(view_words(json_field(a, "view", "")));
    return shown.isEmpty() ? QObject::tr("Open %1").arg(view) : QObject::tr("Open %1 at %2").arg(view, shown);
  }
  return QObject::tr("Go there");
}

}  // namespace

QString link_addresses(const QString& markdown) {
  static const QRegularExpression address(QStringLiteral("(?<![\\w:/\\[])(0x)?([0-9a-fA-F]{8,16})(?![\\w\\]])"));
  QStringList out;
  bool fenced = false;
  for (const QString& line : markdown.split(QLatin1Char('\n'))) {
    if (line.trimmed().startsWith(QStringLiteral("```"))) {
      fenced = !fenced;
      out << line;
      continue;
    }
    if (fenced) {
      out << line;
      continue;
    }
    // Outside code spans only: every other piece between backticks.
    const QStringList pieces = line.split(QLatin1Char('`'));
    QStringList linked;
    for (int i = 0; i < pieces.size(); ++i) {
      if (i % 2 == 1) {
        linked << pieces[i];
        continue;
      }
      QString piece = pieces[i];
      piece.replace(address, QStringLiteral("[\\1\\2](geryon:\\2)"));
      linked << piece;
    }
    out << linked.join(QLatin1Char('`'));
  }
  return out.join(QLatin1Char('\n'));
}

StopRun ask_to_stop(QWidget* parent, const AiWork& work, const QString& thread) {
  const int staged = work.staged_in(thread);
  if (staged == 0) return StopRun::Drop;
  Ask ask;
  ask.kind = AskKind::Warning;
  ask.title = QCoreApplication::translate("AiPanel", "Stop the run?");
  ask.body = staged == 1 ? QCoreApplication::translate("AiPanel", "It has proposed 1 change so far.") : QCoreApplication::translate("AiPanel", "It has proposed %1 changes so far.").arg(staged);
  ask.accept = QCoreApplication::translate("AiPanel", "Stop and review them");
  ask.lose = QCoreApplication::translate("AiPanel", "Stop and drop them");
  const Answered answer = ui::ask(parent, ask);
  return answer.answer == Answer::Accept ? StopRun::Keep : answer.answer == Answer::Lose ? StopRun::Drop : StopRun::No;
}

// --- The AI panel ----------------------------------------------------------------------------

AiPanel::AiPanel(AiWork& work, MainWindow& window, QWidget* parent) : QWidget(parent), work_(work), window_(window) {
  setObjectName(QStringLiteral("AiPanel"));
  auto* outer = new QVBoxLayout(this);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);
  // Its thread is in front already: the Assistant shows it.
  connect(&work_, &AiWork::answer_added, this, [this] { show_chat(); });

  // The thread's page. (Its controls are in the Assistant's header and its ⋯.)
  auto* chat_page = new QWidget(this);
  outer->addWidget(chat_page, 1);
  // One surface under the conversation and around the composer.
  chat_page->setBackgroundRole(QPalette::Base);
  chat_page->setAutoFillBackground(true);
  auto* chat = new QVBoxLayout(chat_page);
  chat->setContentsMargins(0, 0, 0, 0);
  chat->setSpacing(0);
  chat_view_ = new ChatTranscript(chat_page);
  chat_view_->setObjectName(QStringLiteral("AiChat"));
  chat_view_->set_code_font(code_font(window_.workspace().store()));
  // Names in answers as chips of the thread's program; the code views' card for one, on a rest.
  chat_view_->set_resolver([this](const QString& words, bool quoted) { return name_of(words, quoted); });
  chat_view_->set_locator([this](const QString& code) { return code_from(code); });
  chat_view_->set_excerpt([this](const QStringList& addresses) { return excerpt(addresses); });
  state_timer_ = new QTimer(this);
  state_timer_->setInterval(1000);
  connect(state_timer_, &QTimer::timeout, this, &AiPanel::refresh_state);
  peek_timer_ = new QTimer(this);
  peek_timer_->setSingleShot(true);
  connect(peek_timer_, &QTimer::timeout, this, [this] { peek_at(peek_url_); });
  connect(chat_view_, &ChatTranscript::peek, this, [this](const QUrl& url, QPoint) {
    // A citation lights its lines at once; a chip's card waits the hover's delay.
    if (url.scheme() == QLatin1String("geryon-cite")) {
      light(url, false);
      return;
    }
    peek_url_ = url;
    peek_timer_->stop();
    if (url.isEmpty()) {
      if (peek_card_ != nullptr) peek_card_->hide_soon();
      return;
    }
    peek_timer_->start(static_cast<int>(window_.workspace().store().get(keys::hover_delay).count()));
  });
  chat->addWidget(chat_view_, 1);
  // Nothing asked yet: about the program in front, prompts made from it and the cursor (a click
  // sends one), and the rule that never changes.
  welcome_ = new QWidget(chat_page);
  welcome_->setObjectName(QStringLiteral("AiChatWelcome"));
  auto* w = new QVBoxLayout(welcome_);
  w->setContentsMargins(space(Space::M), metrics::page_margin, space(Space::M), metrics::page_margin);
  w->setSpacing(metrics::bar_spacing);
  w->addStretch(1);
  welcome_about_ = new QWidget(welcome_);
  auto* about_row = new QHBoxLayout(welcome_about_);
  about_row->setContentsMargins(0, 0, 0, 0);
  about_row->setSpacing(space(Space::M));
  auto* logo = new QLabel(welcome_);
  logo->setPixmap(app_icon().pixmap(QSize(32, 32), logo->devicePixelRatioF()));  // lint:allow(raw-size): the app's mark beside what it's about
  about_row->addWidget(logo, 0, Qt::AlignTop);
  auto* about_text = new QVBoxLayout;
  about_text->setSpacing(0);
  welcome_title_ = new GivingLabel(QString(), Qt::ElideMiddle, welcome_);
  welcome_title_->setObjectName(QStringLiteral("AiChatWelcomeTitle"));
  set_text_role(welcome_title_, TextRole::Strong);
  welcome_stats_ = new QLabel(welcome_);
  welcome_stats_->setObjectName(QStringLiteral("AiChatWelcomeStats"));
  set_text_role(welcome_stats_, TextRole::Small);
  welcome_stats_->setWordWrap(true);
  about_text->addWidget(welcome_title_);
  about_text->addWidget(welcome_stats_);
  welcome_open_ = new QPushButton(welcome_);
  welcome_open_->setObjectName(QStringLiteral("AiChatOpenProgram"));
  welcome_open_->setProperty("primary", true);
  welcome_open_->hide();
  connect(welcome_open_, &QPushButton::clicked, this, [this] {
    // In a project, its programs are in the Project panel; with none open, a project first.
    const char* id = window_.workspace().session().is_open() ? "view.panel.project" : "project.open";
    if (QAction* a = window_.commands().action(QLatin1String(id)); a != nullptr && !(a->isCheckable() && a->isChecked())) a->trigger();
  });
  about_text->addWidget(welcome_open_, 0, Qt::AlignLeft);
  about_row->addLayout(about_text, 1);
  w->addWidget(welcome_about_);
  // With no profile yet: connecting a model, here.
  setup_ = new AiSetupCard(window_.workspace().ai(), window_, welcome_);
  setup_->hide();
  w->addWidget(setup_);
  welcome_try_ = new QLabel(tr("Try"), welcome_);
  welcome_try_->setObjectName(QStringLiteral("AiChatTry"));
  welcome_try_->setFont(role_font(TextRole::Label, welcome_try_->font()));
  welcome_try_->setForegroundRole(QPalette::PlaceholderText);
  welcome_try_->setContentsMargins(0, metrics::page_margin, 0, 0);
  w->addWidget(welcome_try_);
  welcome_tries_ = new QVBoxLayout;
  welcome_tries_->setSpacing(metrics::bar_spacing);
  w->addLayout(welcome_tries_);
  welcome_rule_ = new QLabel(tr("Reading is always allowed. Changing the program needs Agent, and goes to review."), welcome_);
  welcome_rule_->setObjectName(QStringLiteral("AiChatRule"));
  set_text_role(welcome_rule_, TextRole::Small);
  welcome_rule_->setWordWrap(true);
  welcome_rule_->setForegroundRole(QPalette::PlaceholderText);
  welcome_rule_->setContentsMargins(0, metrics::tight, 0, 0);
  w->addWidget(welcome_rule_);
  w->addStretch(0);  // under the set-up; a chat's welcome sits low
  welcome_->hide();
  chat->addWidget(welcome_, 1);
  // The question before a message goes to a host that isn't local or trusted, at the thread's end.
  trust_card_ = new AiTrustCard(window_.workspace().ai(), chat_page);
  auto* asking = new QHBoxLayout;
  asking->setContentsMargins(space(Space::S), space(Space::S), space(Space::S), 0);
  asking->addWidget(trust_card_);
  chat->addLayout(asking);
  // A thread about a program that isn't in front: says so, with the way there.
  elsewhere_ = new QFrame(chat_page);
  elsewhere_->setObjectName(QStringLiteral("AiChatElsewhere"));
  auto* elsewhere_row = new QHBoxLayout(elsewhere_);
  elsewhere_row->setContentsMargins(space(Space::M), space(Space::S), space(Space::S), space(Space::S));
  elsewhere_row->setSpacing(space(Space::M));
  auto* elsewhere_mark = new QLabel(elsewhere_);
  set_label_icon(elsewhere_mark, "info", icon_px(IconSize::Row), "ui.icon");
  elsewhere_row->addWidget(elsewhere_mark);
  elsewhere_text_ = new QLabel(elsewhere_);
  elsewhere_text_->setObjectName(QStringLiteral("AiChatElsewhereText"));
  elsewhere_text_->setWordWrap(true);
  elsewhere_row->addWidget(elsewhere_text_, 1);
  elsewhere_go_ = new QPushButton(elsewhere_);
  elsewhere_go_->setObjectName(QStringLiteral("AiChatBringToFront"));
  elsewhere_row->addWidget(elsewhere_go_);
  elsewhere_->hide();
  auto* elsewhere_box = new QHBoxLayout;
  elsewhere_box->setContentsMargins(space(Space::S), space(Space::S), space(Space::S), 0);
  elsewhere_box->addWidget(elsewhere_);
  chat->addLayout(elsewhere_box);
  connect(elsewhere_go_, &QPushButton::clicked, this, [this] {
    const QString program = work_.chat().program;
    if (program.isEmpty()) return;
    if (!window_.go_to_program(program)) window_.open_program(program);
    refresh_elsewhere();
  });
  connect(trust_card_, &AiTrustCard::answered, this, [this](AiTrustCard::Answer a) {
    const auto go = std::exchange(held_, nullptr);
    work_.set_asking({});
    prompt_->setFocus(Qt::OtherFocusReason);  // the card goes: it had them
    if (a == AiTrustCard::Answer::Canceled) return notify(this, nothing_sent(trust_card_->host()));
    if (!go) return;
    go(a == AiTrustCard::Answer::UseInstead ? trust_card_->instead() : QString());
  });
  // The composer, one box under the conversation: what goes with the message as chips, the
  // message, then the mode, the profile and Send (Stop while it answers).
  composer_ = new QFrame(chat_page);
  composer_->setObjectName(QStringLiteral("AiComposer"));
  auto* box = new QVBoxLayout(composer_);
  box->setContentsMargins(space(Space::S), space(Space::S), space(Space::S), space(Space::S));
  box->setSpacing(space(Space::XS));
  // Why what was typed can't be sent, right above it: its line is always there, so saying it
  // moves nothing.
  chat_about_ = new QLabel(chat_page);
  chat_about_->setObjectName(QStringLiteral("AiChatAbout"));
  chat_about_->setTextFormat(Qt::PlainText);
  chat_about_->setProperty("error", true);
  set_text_role(chat_about_, TextRole::Small);
  chat_about_->setContentsMargins(space(Space::M), 0, space(Space::M), 0);
  QSizePolicy kept(QSizePolicy::Ignored, QSizePolicy::Fixed);
  kept.setRetainSizeWhenHidden(true);
  chat_about_->setSizePolicy(kept);
  chat_about_->hide();
  chat->addWidget(chat_about_);
  auto* around = new QHBoxLayout;
  around->setContentsMargins(space(Space::S), 0, space(Space::S), space(Space::S));
  around->addWidget(composer_);
  // A thread that's only to read: what to do instead, in the composer's place.
  read_only_ = new QFrame(chat_page);
  read_only_->setObjectName(QStringLiteral("AiChatReadOnly"));
  auto* only = new QHBoxLayout(read_only_);
  only->setContentsMargins(space(Space::M), space(Space::S), space(Space::S), space(Space::S));
  only->setSpacing(space(Space::S));
  auto* only_said = new QLabel(tr("This thread is to read"), read_only_);
  only_said->setForegroundRole(QPalette::PlaceholderText);
  only->addWidget(only_said, 1);
  auto* plain_new = new QPushButton(tr("New thread"), read_only_);
  plain_new->setObjectName(QStringLiteral("AiChatReadOnlyNew"));
  plain_new->setProperty("quiet", true);
  connect(plain_new, &QPushButton::clicked, this, [this] {
    new_thread();
    prompt_->setFocus(Qt::OtherFocusReason);
  });
  only->addWidget(plain_new);
  auto* about_it = new QPushButton(tr("New thread about this"), read_only_);
  about_it->setObjectName(QStringLiteral("AiChatReadOnlyAsk"));
  connect(about_it, &QPushButton::clicked, this, [this] {
    if (auto made = work_.ask_about_thread(); !made) return refuse(q(made.error().message));
    prompt_->setFocus(Qt::OtherFocusReason);
  });
  only->addWidget(about_it);
  read_only_->hide();
  around->addWidget(read_only_);
  chat->addLayout(around);
  // What goes with the message, as chips that wrap: the cursor's function, the selection, what
  // was added, the brief; then + for more.
  chips_row_ = new QWidget(composer_);
  chips_row_->setObjectName(QStringLiteral("AiChatChips"));
  flow_layout(chips_row_);
  function_chip_ = new ContextChip("square-function", tr("Don't send this function's context"), chips_row_);
  function_chip_->setObjectName(QStringLiteral("AiChatFunctionChip"));
  function_chip_->set_following(true);
  connect(function_chip_, &ContextChip::removed, this, &AiPanel::toggle_function_chip);
  connect(function_chip_, &ContextChip::menu_wanted, this, [this](QPoint at) { open_form_menu(-1, at); });
  selection_chip_ = new ContextChip("lasso-select", tr("Don't send the selection"), chips_row_);
  selection_chip_->setObjectName(QStringLiteral("AiChatSelectionChip"));
  connect(selection_chip_, &ContextChip::removed, this, &AiPanel::toggle_selection_chip);
  // A brief that goes with the next message (Ask about this): × lets it go.
  brief_chip_ = new ContextChip("notebook-text", tr("Don't send the brief"), chips_row_);
  brief_chip_->setObjectName(QStringLiteral("AiChatBriefChip"));
  connect(brief_chip_, &ContextChip::removed, this, [this] { work_.attach_brief(QString()); });
  brief_chip_->hide();
  add_chip_ = new QToolButton(chips_row_);
  add_chip_->setObjectName(QStringLiteral("AiChatAddContext"));
  add_chip_->setProperty("chip", QStringLiteral("plain"));
  add_chip_->setIcon(icon("plus"));
  add_chip_->setIconSize(QSize(icon_px(IconSize::Chip), icon_px(IconSize::Chip)));
  add_chip_->setToolTip(tr("Add what the message is about: functions, types, strings, addresses, what calls what"));
  add_chip_->setPopupMode(QToolButton::InstantPopup);
  add_chip_->setMenu(new ItemMenu(add_chip_));
  connect(add_chip_->menu(), &QMenu::aboutToShow, this, &AiPanel::fill_add_menu);
  for (QWidget* chip : {static_cast<QWidget*>(function_chip_), static_cast<QWidget*>(selection_chip_), static_cast<QWidget*>(brief_chip_), static_cast<QWidget*>(add_chip_)}) {
    chips_row_->layout()->addWidget(chip);
  }
  box->addWidget(chips_row_);
  prompt_ = new QPlainTextEdit(composer_);
  prompt_->setObjectName(QStringLiteral("AiChatPrompt"));
  prompt_->setFrameShape(QFrame::NoFrame);
  prompt_->setPlaceholderText(tr("Ask about this program… @ to mention, / for actions"));
  prompt_->setToolTip(tr("Enter sends; Shift+Enter starts a new line; Esc stops an answer"));
  prompt_->setTabChangesFocus(true);
  // As tall as what's in it, from two lines (a short dock keeps its buttons) to six.
  const auto fit_prompt = [this] {
    const double lines = prompt_->document()->documentLayout()->documentSize().height();
    prompt_->setFixedHeight(prompt_->fontMetrics().lineSpacing() * std::clamp(static_cast<int>(std::ceil(lines)), 2, 6) + 8);
  };
  connect(prompt_->document()->documentLayout(), &QAbstractTextDocumentLayout::documentSizeChanged, this, fit_prompt);
  fit_prompt();
  prompt_->installEventFilter(this);
  box->addWidget(prompt_);
  QHBoxLayout* bottom = new QHBoxLayout;
  bottom->setSpacing(space(Space::XS));
  QButtonGroup* modes = nullptr;
  QWidget* mode = pill_switch({tr("Ask"), tr("Agent")}, composer_, modes);
  mode->setSizePolicy(QSizePolicy::Fixed, mode->sizePolicy().verticalPolicy());  // in a narrow sidebar the others give way
  ask_ = modes->button(0);
  ask_->setToolTip(tr("Ask: the AI reads the program and answers; it changes nothing"));
  agent_ = modes->button(1);
  agent_->setObjectName(QStringLiteral("AiChatAgent"));
  agent_->setToolTip(tr("Agent: the AI may change the program in this conversation. What it changes goes to review when it has answered, or applies at once while review is off."));
  bottom->addWidget(mode);
  profile_ = new GivingButton(GivingButton::Short::Cut, composer_);
  profile_->setObjectName(QStringLiteral("AiChatProfile"));
  profile_->setPopupMode(QToolButton::InstantPopup);
  profile_->setIconSize(QSize(12, 12));
  profile_->setMenu(new ItemMenu(profile_));
  connect(profile_->menu(), &QMenu::aboutToShow, this, &AiPanel::fill_profiles);
  bottom->addWidget(profile_);
  bottom->addStretch(1);
  meter_ = new GivingButton(GivingButton::Short::Gone, composer_);
  meter_->setObjectName(QStringLiteral("AiChatMeter"));
  meter_->setAutoRaise(true);
  meter_->setIconSize(QSize(icon_px(IconSize::Chip), icon_px(IconSize::Chip)));
  meter_->setFont(role_font(TextRole::Small, meter_->font()));
  connect(meter_, &QToolButton::clicked, this, &AiPanel::open_meter);
  bottom->addWidget(meter_);
  cards_timer_ = new QTimer(this);
  cards_timer_->setSingleShot(true);
  cards_timer_->setInterval(motion_ms(Motion::Standard));
  connect(cards_timer_, &QTimer::timeout, this, &AiPanel::refresh_chat);
  meter_timer_ = new QTimer(this);
  meter_timer_->setSingleShot(true);
  meter_timer_->setInterval(motion_ms(Motion::Standard));
  connect(meter_timer_, &QTimer::timeout, this, &AiPanel::refresh_meter);
  // Now: while a run goes and the box has words, steers it at once.
  now_ = new GivingButton(GivingButton::Short::Gone, composer_);
  now_->setObjectName(QStringLiteral("AiChatSteerNow"));
  now_->setIcon(icon("zap", "ui.ai"));
  static_cast<GivingButton*>(now_)->set_words(tr("Now"));
  now_->setAutoRaise(true);
  now_->setToolTip(tr("Steer it now (Ctrl+Enter): what it's writing is cut off and it's asked again with your words"));
  now_->hide();
  connect(now_, &QToolButton::clicked, this, &AiPanel::steer_now);
  bottom->addWidget(now_);
  // Stop, while it answers and the box has words: Send is Send then.
  stop_ = new QToolButton(composer_);
  stop_->setObjectName(QStringLiteral("AiChatStopAnswer"));
  stop_->setIcon(icon("square", "ui.ai"));
  stop_->setIconSize(QSize(metrics::icon, metrics::icon));
  stop_->setFixedSize(control_height(font()), control_height(font()));
  stop_->setToolTip(tr("Stop (Esc)"));
  stop_->hide();
  connect(stop_, &QToolButton::clicked, this, &AiPanel::stop_here);
  bottom->addWidget(stop_);
  send_ = new QToolButton(composer_);
  send_->setObjectName(QStringLiteral("AiChatSend"));
  send_->setIconSize(QSize(metrics::icon, metrics::icon));
  send_->setFixedSize(control_height(font()), control_height(font()));
  bottom->addWidget(send_);
  box->addLayout(bottom);
  composer_->installEventFilter(this);
  // The mode is the thread's.
  connect(agent_, &QAbstractButton::toggled, this, [this](bool on) { work_.set_chat_agent(on); });
  // While it has the keys: a soft ring round it, under it.
  glow_ = new ComposerGlow(composer_->parentWidget());
  glow_->setObjectName(QStringLiteral("AiComposerGlow"));
  glow_->hide();
  // The actions `/` offers, filtered as you type.
  slash_ = new SlashCard(composer_->parentWidget());
  slash_->setObjectName(QStringLiteral("AiSlash"));
  auto* slash_box = new QVBoxLayout(slash_);
  slash_box->setContentsMargins(SlashCard::room() + QMargins(space(Space::XS), space(Space::XS), space(Space::XS), space(Space::XS)));
  slash_list_ = finder_list(slash_);  // the keys stay in the prompt
  slash_list_->setObjectName(QStringLiteral("AiSlashList"));
  slash_list_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  slash_list_->setItemDelegate(new SlashRows(slash_list_));
  slash_box->addWidget(slash_list_);
  slash_->hide();
  connect(slash_list_, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) {
    if (mention_from_ < 0) return void(run_slash(item->data(Qt::UserRole).toString()));
    put_mention(*item);
    prompt_->setFocus();
  });
  // The cursor moved off the `@` being typed: the list follows.
  connect(prompt_, &QPlainTextEdit::cursorPositionChanged, this, [this] {
    if (mention_from_ >= 0 && prompt_->textCursor().position() != mention_cursor_) refresh_slash();
  });
  // What's mentioned, coloured as the program's names are, where it names something.
  new MentionColours(prompt_->document(), [this](const QString& words, bool quoted) { return mention_of(words, quoted).entity != answer::Entity::None; });
  connect(prompt_, &QPlainTextEdit::textChanged, this, &AiPanel::refresh_slash);
  connect(prompt_, &QPlainTextEdit::textChanged, meter_timer_, qOverload<>(&QTimer::start));

  // Send (or steer, or wait to send), or Stop while it answers and the box is empty.
  connect(send_, &QToolButton::clicked, this, [this] {
    if (work_.chat().running && prompt_->toPlainText().trimmed().isEmpty()) {
      stop_here();
    } else {
      send();
    }
  });
  connect(prompt_, &QPlainTextEdit::textChanged, this, &AiPanel::update_send);
  connect(prompt_, &QPlainTextEdit::textChanged, this, [this] {
    if (!said_.isEmpty()) refuse(QString());  // typed on: it's about what was there
  });
  // A steer the run never saw, stopped by you: back in the box.
  connect(&work_, &AiWork::steer_returned, this, [this](const QString& words) {
    const QString there = prompt_->toPlainText().trimmed();
    prompt_->setPlainText(there.isEmpty() ? words : words + QStringLiteral("\n\n") + there);
  });
  connect(chat_view_, &ChatTranscript::link, this, &AiPanel::follow_chat);
  // Words come many times a second: drawn together a few times a second. Anything else (a step,
  // the end, another thread) at once.
  stream_timer_ = new QTimer(this);
  stream_timer_->setSingleShot(true);
  stream_timer_->setInterval(kStreamMs);
  connect(stream_timer_, &QTimer::timeout, this, &AiPanel::refresh_chat);
  connect(&work_, &AiWork::chat_changed, this, [this] {
    if (work_.chat().running && shape_of(work_.chat()) == shown_shape_) {
      if (!stream_timer_->isActive()) stream_timer_->start();
      return;
    }
    refresh_chat();
  });
  connect(&work_, &AiWork::runs_changed, meter_timer_, qOverload<>(&QTimer::start));  // a run's spend
  // A profile set up, here or in Settings: the composer names it, the welcome asks with it.
  connect(&window_.workspace().ai(), &AiHost::profiles_changed, this, [this] {
    const bool here = setup_->isAncestorOf(QApplication::focusWidget());
    refresh_profile();
    refresh_welcome();
    if (here && !setup_->isVisibleTo(this)) prompt_->setFocus(Qt::OtherFocusReason);  // set up: what to ask is next
  });
  connect(&work_, &AiWork::review_changed, this, &AiPanel::refresh_chat);
  // A card's tick is Review's: the queue has it after the box is done with its click (the turn
  // is drawn again, which deletes the box).
  connect(chat_view_, &ChatTranscript::ticked, this, [this](const QString& run, int item, bool on) {
    QMetaObject::invokeMethod(this, [this, run, item, on] { work_.set_checked(run, item, on); }, Qt::QueuedConnection);
  });  // a run taken or rejected: its changes can be reviewed again
  connect(&work_, &AiWork::chat_changed, this, &AiPanel::refresh_chips);  // its program, once it has one
  connect(&window_.editor(), &EditorArea::current_changed, this, &AiPanel::follow_front);
  // A program that loads in the tab in front (a session's, as the window opens) is there to ask
  // about once it has: after this, when its tab has its view.
  connect(&window_.workspace(), &Workspace::document_ready, this, &AiPanel::follow_front, Qt::QueuedConnection);
  // The navigation tools act through this window.
  work_.set_navigator([this](const nlohmann::json& action) { return navigate(action); });
  refresh_chat();
  follow_front();
}

void AiPanel::refresh_slash() {
  // `@` and a word just before the cursor: what it may mention.
  mention_from_ = -1;
  {
    const QTextCursor cursor = prompt_->textCursor();
    mention_cursor_ = cursor.position();
    const QString before = prompt_->toPlainText().left(cursor.position());
    static const QRegularExpression at(QStringLiteral(R"re((^|\s)@("[^"\n]*|[^\s"]*)$)re"));
    if (const QRegularExpressionMatch m = at.match(before); m.hasMatch() && composer_->isEnabled() && work_.chat().asking.isEmpty()) {
      mention_from_ = static_cast<int>(m.capturedStart(2)) - 1;
      if (offer_mentions(m.captured(2))) {
        slash_->setVisible(true);
        place_slash();
        return;
      }
      mention_from_ = -1;
    }
  }
  // A space after the word, or a line, closes it.
  const std::optional<QString> word = slash_word(prompt_->toPlainText());
  const bool offered = word.has_value() && composer_->isEnabled() && work_.chat().asking.isEmpty();
  const QString typed = word.value_or(QString());
  // The row picked stays picked as the word changes; shown afresh, the first.
  const QString was = slash_->isVisible() && slash_list_->currentItem() != nullptr ? slash_list_->currentItem()->data(Qt::UserRole).toString() : QString();
  slash_list_->clear();
  if (offered) {
    // Those it starts first, then those it's in.
    std::vector<SlashAction> shown;
    for (const SlashAction& a : slash_actions()) {
      if (a.id.startsWith(typed, Qt::CaseInsensitive)) shown.push_back(a);
    }
    for (const SlashAction& a : slash_actions()) {
      if (!a.id.startsWith(typed, Qt::CaseInsensitive) && a.id.contains(typed, Qt::CaseInsensitive)) shown.push_back(a);
    }
    for (const SlashAction& a : shown) {
      FinderRow row;
      row.title = QLatin1Char('/') + a.id;
      row.quiet = a.what;
      row.glyph = a.icon;
      row.code = true;
      if (const qsizetype at = a.id.indexOf(typed, 0, Qt::CaseInsensitive); at >= 0) {
        for (qsizetype k = 0; k < typed.size(); ++k) row.matched << static_cast<int>(at + k + 1);  // after its slash
      }
      QListWidgetItem* item = add_finder_row(*slash_list_, row);
      item->setData(Qt::UserRole, a.id);
      item->setToolTip(a.id == QLatin1String("batch") ? tr("Opens the form to run one action over many functions") : tr("Runs on the function chip's function, in this thread: Enter runs it, Tab completes it"));
      if (a.id == was) slash_list_->setCurrentItem(item);
    }
    if (slash_list_->currentItem() == nullptr && slash_list_->count() > 0) slash_list_->setCurrentRow(0);
  }
  slash_->setVisible(slash_list_->count() > 0);
  place_slash();
}

bool AiPanel::offer_mentions(const QString& typed) {
  const QString program = work_.chat().program;
  const std::shared_ptr<ProgramDocument> document = program.isEmpty() ? in_front(window_).first : open_document(program);
  slash_list_->clear();
  if (document == nullptr || !document->loaded()) return false;
  const listing::ListingModel& m = document->listing();
  using Place = listing::ListingModel::Place;
  // Scored first, the rows made only for the best: a program has many names.
  struct Found {
    int score = 0;
    const Place* place = nullptr;
    const program::DataTypeRecord* type = nullptr;
    std::optional<program::Address> address = std::nullopt;
    std::vector<int> positions = {};  ///< the bytes of its name that were typed
  };
  constexpr std::size_t kShown = 8;
  constexpr int kTyped = 1 << 24;  // a name that starts as typed, case and all
  std::vector<Found> found;
  const bool quoted = typed.startsWith(QLatin1Char('"'));
  const std::string pattern = (quoted ? typed.mid(1) : typed).toStdString();
  if (typed.isEmpty()) {
    // Nothing typed: the function in front, what it calls, then what the thread has mentioned.
    std::vector<program::Address> near;
    const auto add = [&near](program::Address at) {
      if (std::ranges::find(near, at) == near.end()) near.push_back(at);
    };
    const Front f = front();
    const program::Function* here = f.document == document ? f.function : nullptr;
    if (here != nullptr) {
      add(here->entry);
      // What it calls itself: an import's thunk, not the import.
      for (const analysis::calls::Call& call : analysis::calls::callees(analysis::calls::ListingReader(m), *here, {.fold_thunks = false})) {
        if (call.callee != nullptr) add(call.callee->entry);
      }
    }
    const auto& entries = work_.chat().entries;
    std::vector<const program::DataTypeRecord*> types;
    for (auto e = entries.rbegin(); e != entries.rend(); ++e) {
      for (const QString& said : e->mentions) {
        const bool in_quotes = said.startsWith(QLatin1Char('"'));
        const QString target = mention_of(in_quotes ? said.mid(1).chopped(1) : said, in_quotes).target;
        if (target.startsWith(QLatin1String("geryon-type:"))) {
          if (const program::DataTypeRecord* t = m.types().find(target.mid(12).toLongLong()); t != nullptr && std::ranges::find(types, t) == types.end()) types.push_back(t);
        } else if (const auto at = changeset::parse_address(document->program(), target.mid(7).toStdString())) {
          add(*at);
        }
      }
    }
    for (const Place& place : m.places()) {
      const auto at = std::ranges::find(near, place.address);
      if (at == near.end() || std::ranges::any_of(found, [&](const Found& o) { return o.place->address == place.address; })) continue;
      found.push_back({kTyped - static_cast<int>(at - near.begin()), &place});
    }
    for (const program::DataTypeRecord* t : types) found.push_back({0, nullptr, t});
  }
  for (const Place& place : m.places()) {
    if (typed.isEmpty() && !found.empty()) break;
    // In quotes, a string, or a name that's written in them.
    if (quoted ? place.kind != Place::Kind::String && plain_mention(q(place.name)) : place.kind == Place::Kind::String) continue;
    // As typed, case and all, at the start: ahead of the rest.
    if (auto match = fuzzy_match(pattern, place.name)) found.push_back({match->score + (place.name.starts_with(pattern) ? kTyped : 0), &place, nullptr, std::nullopt, std::move(match->positions)});
  }
  if (!quoted && !pattern.empty()) {
    for (const program::DataTypeRecord* t : m.types().listed()) {
      using program::TypeKind;
      if (t->kind != TypeKind::Composite && t->kind != TypeKind::Enum && t->kind != TypeKind::Typedef) continue;
      if (auto match = fuzzy_match(pattern, t->name)) found.push_back({match->score + (t->name.starts_with(pattern) ? kTyped : 0), nullptr, t, std::nullopt, std::move(match->positions)});
    }
    static const QRegularExpression hex(QStringLiteral("^(?:0x)?[0-9a-fA-F]{4,16}$"));
    if (hex.match(typed).hasMatch()) {
      if (const std::optional<program::Address> a = m.find(typed.startsWith(QLatin1String("0x")) ? typed.mid(2).toStdString() : typed.toStdString())) {
        found.push_back({std::numeric_limits<int>::max(), nullptr, nullptr, a});
      }
    }
  }
  const auto best = found.begin() + static_cast<std::ptrdiff_t>(std::min(kShown, found.size()));
  std::ranges::partial_sort(found, best, std::greater<>{}, &Found::score);
  for (auto it = found.begin(); it != best; ++it) {
    using answer::Entity;
    FinderRow row;
    row.code = row.code_trail = true;
    QString name, target;
    Entity entity = Entity::Address;
    if (it->type != nullptr) {
      using program::TypeKind;
      name = q(it->type->name);
      target = QStringLiteral("geryon-type:%1").arg(it->type->id);
      entity = Entity::Type;
      row.kind = it->type->kind == TypeKind::Composite ? Kind::Struct : it->type->kind == TypeKind::Enum ? Kind::Enum : Kind::Type;
      row.trail = tr("type");
      row.code_trail = false;
    } else {
      const QString at = q(program::ghidra_address_string(it->place != nullptr ? it->place->address : *it->address));
      target = QStringLiteral("geryon:") + at;
      row.trail = at;
      if (it->place == nullptr) {
        name = at;
        row.glyph = QStringLiteral("map-pin");
        row.trail = tr("address");
        row.code_trail = false;
      } else {
        name = q(it->place->name);
        row.kind = it->place->kind == Place::Kind::String     ? Kind::String
                   : it->place->kind == Place::Kind::Label    ? Kind::Label
                   : it->place->kind == Place::Kind::External ? Kind::Import
                                                              : Kind::Function;
        entity = it->place->kind == Place::Kind::String ? Entity::String : it->place->kind == Place::Kind::Label ? Entity::Label : Entity::Function;
      }
    }
    // As it's written: in quotes where it has more than a name's letters; by its address where it
    // has a quote or a line's end in it.
    const bool string = entity == Entity::String, in_quotes = string || !plain_mention(name);
    const bool by_address = it->place != nullptr && in_quotes && (name.contains(QLatin1Char('"')) || name.contains(QLatin1Char('\n')));
    const QString insert = by_address ? QLatin1Char('@') + row.trail : in_quotes ? QStringLiteral("@\"%1\"").arg(name) : QLatin1Char('@') + name;
    row.matched = matched_characters(name, it->positions);
    if (string) {
      constexpr qsizetype kMostWords = 200;  // more than a row shows
      row.title = QStringLiteral("\"%1\"").arg(name.left(kMostWords).replace(QLatin1Char('\n'), QLatin1Char(' ')));
      row.text = true;
      row.code = false;
      for (int& k : row.matched) ++k;  // after its quote
    } else {
      row.title = name;
      row.tail = name_tail(name);
    }
    QListWidgetItem* item = add_finder_row(*slash_list_, row);
    item->setData(Qt::UserRole, insert);
    item->setData(SlashEntityRole, static_cast<int>(entity));
    item->setData(SlashTargetRole, target);
    item->setToolTip(tr("Mentions it: its context goes with the message. Enter or Tab picks it"));
  }
  if (slash_list_->count() > 0) slash_list_->setCurrentRow(0);
  return slash_list_->count() > 0;
}

void AiPanel::put_mention(const QListWidgetItem& row) {
  // In the words, where its `@` was typed.
  QString said = row.data(Qt::UserRole).toString();
  const QString target = row.data(SlashTargetRole).toString();
  QString name = said.startsWith(QLatin1String("@\"")) ? said.mid(2).chopped(1) : said.mid(1);
  // Another of its name is in them already: this one by its address.
  if (const auto it = picked_.find(name); it != picked_.end() && it->second.target != target && target.startsWith(QLatin1String("geryon:")) &&
                                          std::ranges::any_of(mentions_of(prompt_->toPlainText()), [&](const MentionWords& m) { return m.words == name; })) {
    name = target.mid(7);
    said = QLatin1Char('@') + name;
  }
  picked_[name] = {static_cast<answer::Entity>(row.data(SlashEntityRole).toInt()), target};
  QTextCursor c = prompt_->textCursor();
  c.setPosition(mention_from_);
  c.setPosition(prompt_->textCursor().position(), QTextCursor::KeepAnchor);
  c.insertText(said + QLatin1Char(' '));
  prompt_->setTextCursor(c);
  slash_->hide();
}

answer::Named AiPanel::mention_of(const QString& words, bool quoted) {
  const QString program = work_.chat().program;
  const std::shared_ptr<ProgramDocument> document = program.isEmpty() ? in_front(window_).first : open_document(program);
  // Picked from the list: that one, whatever else has its name.
  if (const QString of = document != nullptr ? document->path() : QString(); of != picked_in_) {
    picked_.clear();
    picked_in_ = of;
  }
  if (const auto it = picked_.find(words); it != picked_.end()) return it->second;
  const answer::Named n = name_of(words, quoted);
  return quoted && n.entity == answer::Entity::None ? name_of(words, false) : n;
}

std::vector<AiWork::Mention> AiPanel::mentions_in(const QString& text) {
  std::vector<AiWork::Mention> out;
  const QString program = work_.chat().program;
  const std::shared_ptr<ProgramDocument> document = program.isEmpty() ? in_front(window_).first : open_document(program);
  if (document == nullptr || !document->loaded()) return out;
  for (const MentionWords& said : mentions_of(text)) {
    const answer::Named n = mention_of(said.words, said.quoted);
    if (n.entity == answer::Entity::None) continue;
    AiWork::Mention mention;
    mention.entity = n.entity;
    mention.name = said.quoted ? QStringLiteral("\"%1\"").arg(said.words) : said.words;
    if (n.target.startsWith(QLatin1String("geryon-type:"))) {
      mention.type = n.target.mid(12).toLongLong();
    } else if (auto a = changeset::parse_address(document->program(), n.target.mid(7).toStdString())) {
      mention.at = *a;
    } else {
      continue;
    }
    // A variable mentioned is its function's.
    if (mention.entity == answer::Entity::Variable) mention.entity = answer::Entity::Function;
    if (std::ranges::none_of(out, [&](const AiWork::Mention& o) { return o.name == mention.name; })) out.push_back(std::move(mention));
  }
  return out;
}

void AiPanel::place_slash() {
  if (!slash_->isVisible()) return;
  const int rows = slash_list_->count();
  const int row = rows > 0 ? slash_list_->sizeHintForRow(0) : 0;
  const QMargins m = slash_->layout()->contentsMargins();
  const QMargins room = SlashCard::room();
  const int height = rows * row + m.top() + m.bottom();
  const QRect c = composer_->geometry();
  slash_->setGeometry(c.left() - room.left(), std::max(0, c.top() - height), c.width() + room.left() + room.right(), height);
  slash_->raise();
}

void AiPanel::refuse(const QString& why) {
  said_ = why;
  chat_about_->setToolTip(why);
  show_status(chat_about_, why);
}

void AiPanel::set_reasoning(bool on) {
  reasoning_ = on;
  refresh_chat();
}

void AiPanel::copy_conversation() {
  QApplication::clipboard()->setText(chat_view_->markdown());
  notify(this, tr("Copied the conversation"), Tone::Success);
}

bool AiPanel::ask_first(const QString& profile, const QString& program, std::function<void(const QString& instead)> go) {
  if (!trust_card_->ask(profile, program)) return false;
  held_ = std::move(go);
  work_.set_asking(q(trust_card_->host()));
  return true;
}

bool AiPanel::run_slash(const QString& action, const QString& also, const QString& profile) {
  slash_->hide();
  // A batch isn't the thread's: its form opens, at the action named after it.
  if (action == QLatin1String("batch")) {
    prompt_->clear();
    window_.open_ai_batch(also.section(QLatin1Char(' '), 0, 0).toLower());
    return true;
  }
  const AiChat& chat = work_.chat();
  if (chat.running || !chat.asking.isEmpty() || chat.read_only) return false;
  const auto asked = [&](const QString& program) {
    const QString role = q(window_.workspace().store().get(ai::keys::actions_profile, window_.workspace().session().context()));
    return profile.isEmpty() && ask_first(role, program, [this, action, also](const QString& instead) { run_slash(action, also, instead); });
  };
  // The program's triage: on the program, no chip needed.
  if (action == QLatin1String("triage")) {
    if (const auto document = window_.current_document(); document != nullptr && asked(document->name())) return false;
    auto started = window_.ai_commands().start_triage(chat.entries.empty() ? QString() : chat.id, profile);
    if (!started) {
      refuse(q(started.error().message));
      return false;
    }
    refuse(QString());
    prompt_->clear();
    refresh_chat();
    return true;
  }
  const ai::ActionSpec* spec = ai::find_action(action.toStdString());
  if (spec == nullptr) return false;
  // On the function chip's function: the chip is what it runs on.
  const Front f = front();
  if (!function_attached(f)) {
    refuse(f.function == nullptr ? tr("/%1 runs on a function: put the cursor in one").arg(q(spec->id)) : tr("/%1 runs on the function attached here: add it with + first").arg(q(spec->id)));
    return false;
  }
  if (asked(f.document->name())) return false;
  auto started = window_.ai_commands().start(q(spec->id), chat.entries.empty() ? QString() : chat.id, also, profile);
  if (!started) {
    refuse(q(started.error().message));
    return false;
  }
  refuse(QString());
  prompt_->clear();
  refresh_chat();
  return true;
}

void AiPanel::return_to_code() {
  QWidget* page = window_.editor().current_page();
  if (auto* tab = qobject_cast<ProgramTab*>(page); tab != nullptr && tab->view() != nullptr) {
    tab->view()->setFocus(Qt::ShortcutFocusReason);
  } else if (page != nullptr) {
    page->setFocus(Qt::ShortcutFocusReason);
  }
}

void AiPanel::new_thread() {
  work_.new_chat();
  // A new conversation starts as a conversation does: in Ask, on the chat role's profile.
  ask_->setChecked(true);
  blocks_.reset();
  refuse(QString());
  refresh_chat();
  refresh_chips();
}

Result<std::string> AiPanel::navigate(const nlohmann::json& action) {
  const std::string op = json_field(action, "op", "");
  const QString program = q(json_field(action, "program", ""));
  const std::string shown = json_field(action, "shown", "");
  // Only the program the user is looking at: a view isn't pulled to another.
  const auto [document, ignored] = in_front(window_);
  (void)ignored;
  if (document == nullptr || document->path() != program) {
    return fail(Errc::InvalidArgument, "the user isn't looking at " + program.toStdString() + " now: tell them where instead");
  }
  ProgramTab* tab = window_.workspace().find_tab(program);
  if (tab == nullptr || tab->view() == nullptr) return fail(Errc::InvalidArgument, "the program's listing isn't open");
  const auto address_of = [&](const nlohmann::json& text) -> Result<program::Address> {
    if (!text.is_string()) return fail(Errc::InvalidArgument, "an address is a string");
    return changeset::parse_address(document->program(), text.get<std::string>());
  };
  if (op == "goto") {
    auto a = address_of(json_field<nlohmann::json>(action, "address", nlohmann::json()));
    if (!a) return std::unexpected(a.error());
    // An external: to its linkage here, without asking the user.
    if (a->space != nullptr && a->space->type == program::SpaceType::External) {
      if (!window_.follow_external(tab->view(), *a, std::string("linkage"))) return fail(Errc::NotFound, "the external " + shown + " has no linkage in this program to show");
      return "the user's view is at the linkage of " + shown;
    }
    tab->view()->go_to(*a);
    return "the user's view is at " + shown;
  }
  if (op == "highlight") {
    program::AddressSet set;
    std::optional<program::Address> first;
    for (const nlohmann::json& range : json_array(action, "ranges")) {
      if (!range.is_array() || range.size() != 2) return fail(Errc::InvalidArgument, "a range is [start, end]");
      auto start = address_of(range[0]);
      auto end = address_of(range[1]);
      if (!start) return std::unexpected(start.error());
      if (!end) return std::unexpected(end.error());
      if (start->space != end->space || *end < *start) return fail(Errc::InvalidArgument, "a range ends before it starts");
      set.add(*start, *end);
      if (!first) first = *start;
    }
    if (set.empty()) return fail(Errc::InvalidArgument, "nothing to highlight");
    // A layer of the AI's own: the user's selection and Program Highlight stay theirs.
    ProgramOverlays* overlays = window_.workspace().overlays().of(document);
    if (overlays == nullptr) return fail(Errc::InvalidArgument, "the program's overlays aren't there");
    overlays->set_ai_highlight(set);
    tab->view()->go_to(*first);
    return "marked " + shown + " in the user's listing, in the AI's highlight layer";
  }
  if (op == "open_view") {
    const std::string view = json_field(action, "view", "");
    std::optional<program::Address> at;
    if (action.contains("address")) {
      auto a = address_of(action["address"]);
      if (!a) return std::unexpected(a.error());
      at = *a;
    }
    // A graph: the window's own command for it, from the place asked about (a function graph and
    // the call graph explorer follow the listing; the Graph menu's are made from its cursor).
    static const std::map<std::string, QString> kGraphs = {{"function_graph", QStringLiteral("graph.function.open")},
                                                           {"call_graph", QStringLiteral("graph.call_graph.open")},
                                                           {"program_call_graph", QStringLiteral("graph.program_calls")},
                                                           {"block_flow_graph", QStringLiteral("graph.block_flow")},
                                                           {"code_flow_graph", QStringLiteral("graph.code_flow")},
                                                           {"calls_graph", QStringLiteral("graph.calls")},
                                                           {"data_references_graph", QStringLiteral("graph.data_references")}};
    if (const auto graph = kGraphs.find(view); graph != kGraphs.end()) {
      QAction* open = window_.commands().action(graph->second);
      if (open == nullptr) return fail(Errc::Unsupported, "this window has no " + view);
      window_.editor().show_tab(tab);
      if (at) tab->view()->go_to(*at);
      open->trigger();
      return "opened the " + view + (at ? " at " + shown : std::string());
    }
    if (view == "listing") {
      window_.editor().show_tab(tab);
    } else {
      static const std::map<std::string, QString> kPanels = {{"decompiler", QStringLiteral("decompiler")}, {"pcode", QStringLiteral("pcode")},
                                                             {"symbol_tree", QStringLiteral("symbol_tree")}, {"search", QStringLiteral("search")},
                                                             {"review", QStringLiteral("review")}, {"ai_changes", QStringLiteral("ai_changes")}};
      const auto panel = kPanels.find(view);
      if (panel == kPanels.end()) return fail(Errc::InvalidArgument, "there's no view " + view);
      QAction* toggle = window_.panel_command(panel->second);
      if (toggle == nullptr) return fail(Errc::Unsupported, "this window has no " + view + " view");
      if (view == "review" || view == "ai_changes") {  // the Assistant's, at that page
        window_.ai_commands().reveal_review(view == "review" ? Assistant::ReviewPage::Waiting : Assistant::ReviewPage::Applied);
      } else if (!toggle->isCheckable() || !toggle->isChecked()) {
        toggle->trigger();
      } else {
        reveal_panel(window_.dock_manager(), panel->second);  // open already, but maybe behind another
      }
    }
    if (at) tab->view()->go_to(*at);
    return "opened the " + view + (at ? " at " + shown : std::string());
  }
  return fail(Errc::InvalidArgument, "there's no navigation " + op);
}

void AiPanel::show_chat() {
  setFocus(Qt::ShortcutFocusReason);
  follow_front();
}

void AiPanel::follow_front() {
  for (const QMetaObject::Connection& c : following_) disconnect(c);
  following_.clear();
  // Its program's edits (Mark Reviewed, Revert …): the thread's cards say what stands of their runs.
  if (const std::shared_ptr<ProgramDocument> document = in_front(window_).first) {
    following_.push_back(connect(document.get(), &ProgramDocument::edited, cards_timer_, qOverload<>(&QTimer::start)));
  }
  if (auto* decompiler = qobject_cast<DecompilerTab*>(window_.editor().current_page())) {
    following_.push_back(connect(decompiler->view(), &DecompilerView::cursor_moved, this, &AiPanel::refresh_chips));
    // It comes to another function after the listing's cursor does: its title changes then.
    following_.push_back(connect(decompiler, &EditorTab::title_changed, this, &AiPanel::refresh_chips));
  }
  if (ProgramTab* tab = window_.editor().current_tab(); tab != nullptr && tab->view() != nullptr) {
    following_.push_back(connect(tab->view(), &ListingView::cursor_moved, this, &AiPanel::refresh_chips));
    following_.push_back(connect(tab->view(), &ListingView::selection_changed, this, &AiPanel::refresh_chips));
  }
  refresh_chips();
  refresh_elsewhere();
}

void AiPanel::refresh_elsewhere() {
  if (elsewhere_ == nullptr) return;
  const AiChat& chat = work_.chat();
  const auto [document, function] = in_front(window_);
  (void)function;
  const bool away = !chat.program.isEmpty() && !chat.entries.empty() && (document == nullptr || document->path() != chat.program);
  elsewhere_->setVisible(away);
  if (!away) return;
  const QString name = chat.program.section(QLatin1Char('/'), -1);
  const bool open = open_document(chat.program) != nullptr;
  elsewhere_text_->setText(open ? tr("This thread is about %1, which isn't in front.").arg(name) : tr("This thread is about %1, which isn't open.").arg(name));
  elsewhere_go_->setText(open ? tr("Bring to front") : tr("Open %1").arg(name));
  elsewhere_go_->setToolTip(open ? tr("Shows %1 where it's open").arg(chat.program) : tr("Opens %1").arg(chat.program));
}

AiPanel::Standing AiPanel::standing(const QString& run, const QString& program) const {
  Standing out;
  const std::string id = run.toStdString();
  if (const std::shared_ptr<ProgramDocument> document = open_document(program)) {
    for (const auto& [at, records] : document->listing().provenance_records().all()) {
      for (const auto& [about, record] : records) {
        if (record.ai && record.run == id) ++(record.reviewed ? out.accepted : out.applied);
      }
    }
  }
  for (const ReviewRun& r : work_.rejected()) {
    if (r.id == run) out.rejected += static_cast<int>(r.items.size());
  }
  return out;
}

std::shared_ptr<ProgramDocument> AiPanel::open_document(const QString& program) const {
  for (const std::shared_ptr<ProgramDocument>& d : window_.workspace().open_documents()) {
    if (d->path() == program && d->loaded()) return d;
  }
  return nullptr;
}

AiPanel::Front AiPanel::front() const {
  Front out;
  auto [document, function] = in_front(window_);
  if (document == nullptr) return out;
  // Only the chat's program's, once it has one.
  if (!work_.chat().program.isEmpty() && document->path() != work_.chat().program) return out;
  out.document = document;
  out.function = function;
  if (ProgramTab* tab = window_.editor().current_tab(); tab != nullptr && tab->document() == document && tab->view() != nullptr) out.selection = tab->view()->selection();
  return out;
}

bool AiPanel::function_attached(const Front& f) const {
  if (f.function == nullptr) return false;
  const ChatContext& with = work_.chat().context;
  const bool by_itself = with.follow && work_.chat_scope() >= ChatScope::Function;  // the thread's scope; × or + flips it for this function
  const bool flipped = with.function_flipped && *with.function_flipped == f.function->entry && with.flipped_program == f.document->path();
  return by_itself != flipped;
}

bool AiPanel::selection_attached(const Front& f) const {
  if (f.selection.empty()) return false;
  const settings::Context scope = window_.workspace().session().context();
  const ChatContext& with = work_.chat().context;
  const bool by_itself = window_.workspace().ai().workspace_store().get(ai::keys::chat_chip_selection, scope);
  const bool flipped = with.selection_flipped && *with.selection_flipped == f.selection && with.flipped_program == f.document->path();
  return by_itself != flipped;
}

QString AiPanel::function_chip_text() const {
  const Front f = front();
  if (f.function == nullptr) return {};
  const listing::ListingModel& model = f.document->listing();
  return f.function->symbol != nullptr ? q(model.symbols().name(*f.function->symbol)) : q(program::ghidra_address_string(f.function->entry));
}

QString AiPanel::selection_chip_text() const {
  const Front f = front();
  return f.selection.empty() ? QString() : q(ai::selection_text(f.selection));
}

ChatContext AiPanel::flips_for(const Front& f) const {
  ChatContext with = work_.chat().context;
  if (with.flipped_program != f.document->path()) {
    with.function_flipped.reset();
    with.selection_flipped.reset();
    with.flipped_program = f.document->path();
  }
  return with;
}

QWidget* AiPanel::function_chip() const { return function_chip_; }

QWidget* AiPanel::selection_chip() const { return selection_chip_; }

void AiPanel::toggle_function_chip() {
  const Front f = front();
  if (f.function == nullptr) return;
  ChatContext with = flips_for(f);
  with.function_flipped = with.function_flipped && *with.function_flipped == f.function->entry ? std::nullopt : std::optional(f.function->entry);
  work_.set_chat_context(std::move(with));
  refresh_chips();
}

void AiPanel::toggle_selection_chip() {
  const Front f = front();
  if (f.selection.empty()) return;
  ChatContext with = flips_for(f);
  with.selection_flipped = with.selection_flipped && *with.selection_flipped == f.selection ? std::nullopt : std::optional(f.selection);
  work_.set_chat_context(std::move(with));
  refresh_chips();
}

int AiPanel::item_index(const ContextItem& item) const {
  const std::vector<ContextItem>& items = work_.chat().context.items;
  const auto it = std::ranges::find_if(items, [&](const ContextItem& o) { return o.same(item); });
  return it != items.end() ? static_cast<int>(it - items.begin()) : -1;
}

void AiPanel::attach(ContextItem item) {
  ChatContext with = work_.chat().context;
  if (const int there = item_index(item); there >= 0) {
    with.items[static_cast<std::size_t>(there)] = std::move(item);
  } else {
    with.items.push_back(std::move(item));
  }
  work_.set_chat_context(std::move(with));
  refresh_chips();
}

void AiPanel::detach(int index) {
  ChatContext with = work_.chat().context;
  if (index < 0 || index >= static_cast<int>(with.items.size())) return;
  with.items.erase(with.items.begin() + index);
  work_.set_chat_context(std::move(with));
  refresh_chips();
}

void AiPanel::set_form(int index, ai::FunctionForm form) {
  ChatContext with = work_.chat().context;
  if (index < 0) {
    with.form = form;
  } else if (index < static_cast<int>(with.items.size())) {
    with.items[static_cast<std::size_t>(index)].form = form;
  }
  work_.set_chat_context(std::move(with));
  refresh_chips();
}

void AiPanel::set_following(int index, bool follow) {
  const Front f = front();
  ChatContext with = work_.chat().context;
  with.follow = follow;
  if (follow) {
    // The chip that stayed is the cursor's again.
    if (index >= 0 && index < static_cast<int>(with.items.size())) with.items.erase(with.items.begin() + index);
    with.function_flipped.reset();
  } else if (f.function != nullptr) {
    ContextItem stays = function_item(*f.document, *f.function);
    stays.form = work_.chat_form();
    if (item_index(stays) < 0) with.items.insert(with.items.begin(), std::move(stays));
  }
  work_.set_chat_context(std::move(with));
  refresh_chips();
}

ContextItem AiPanel::function_item(const ProgramDocument& document, const program::Function& f) const {
  ContextItem item;
  item.at = f.entry.str();
  item.name = f.symbol != nullptr ? q(document.listing().symbols().name(*f.symbol)) : q(program::ghidra_address_string(f.entry));
  item.form = work_.chat_form();
  return item;
}

void AiPanel::open_form_menu(int index, QPoint global) {
  const Front f = front();
  const std::shared_ptr<ProgramDocument> document = f.document != nullptr ? f.document : open_document(work_.chat().program);
  const std::vector<ContextItem>& items = work_.chat().context.items;
  const program::Function* function = index < 0 ? f.function : nullptr;
  ai::FunctionForm form = work_.chat_form();
  if (index >= 0 && index < static_cast<int>(items.size())) {
    form = items[static_cast<std::size_t>(index)].form;
    if (document != nullptr) {
      if (const auto at = changeset::parse_address(document->program(), items[static_cast<std::size_t>(index)].at)) function = document->listing().function_at(*at);
    }
  }
  ItemMenu menu(this);
  menu.setObjectName(QStringLiteral("AiChatFormMenu"));
  std::array<int, 3> costs{};
  bool counted = false;
  if (function != nullptr && document != nullptr) {
    const auto known = items_c_.find(static_cast<std::int64_t>(function->entry.offset));
    const decomp::DecodedFunction* c = index < 0 && meter_c_ != nullptr ? meter_c_->function.get() : known != items_c_.end() && known->second != nullptr ? known->second->function.get() : nullptr;
    costs = work_.form_costs(*document, *function, c);
    counted = c != nullptr;
  }
  for (const ai::FunctionForm one : {ai::FunctionForm::Both, ai::FunctionForm::Listing, ai::FunctionForm::Decompilation}) {
    const bool known = counted || one == ai::FunctionForm::Listing;
    const QString trail = known && costs[static_cast<std::size_t>(one)] > 0 ? short_count(costs[static_cast<std::size_t>(one)]) : QString();
    QAction* a = menu.addAction(trail.isEmpty() ? form_words(one) : form_words(one) + QLatin1Char('\t') + trail);
    a->setCheckable(true);
    a->setChecked(one == form);
    connect(a, &QAction::triggered, this, [this, index, one] { set_form(index, one); });
  }
  menu.addSeparator();
  QAction* follow = menu.addAction(tr("Follow the cursor"));
  follow->setCheckable(true);
  follow->setChecked(index < 0);
  follow->setEnabled(index < 0 || !work_.chat().context.follow);  // one does, at most
  connect(follow, &QAction::triggered, this, [this, index](bool on) { set_following(index, on); });
  QAction* remove = menu.addAction(icon("x"), tr("Remove"));
  connect(remove, &QAction::triggered, this, [this, index] { index < 0 ? toggle_function_chip() : detach(index); });
  menu.exec(global);
}

void AiPanel::fill_add_menu() {
  QMenu* menu = add_chip_->menu();
  menu->clear();
  const Front f = front();
  // A row that's attached has its tick, and takes it away.
  const auto row = [&](const QString& words, const QString& count, bool on, std::function<void()> act) {
    QAction* a = menu->addAction(count.isEmpty() ? words : words + QLatin1Char('\t') + count);
    a->setCheckable(true);
    a->setChecked(on);
    connect(a, &QAction::triggered, this, std::move(act));
    return a;
  };
  const auto item_row = [&](const QString& words, const QString& count, const ContextItem& item) {
    const int there = item_index(item);
    return row(words, count, there >= 0, [this, item] {
      if (const int at = item_index(item); at >= 0) {
        detach(at);
      } else {
        attach(item);
      }
    });
  };
  const bool ready = f.document != nullptr && f.document->loaded();
  if (f.function != nullptr || !f.selection.empty()) {
    menu->addSection(tr("At the cursor"));
    if (f.function != nullptr) row(tr("Function %1").arg(function_chip_text()), {}, function_attached(f), [this] { toggle_function_chip(); });
    if (!f.selection.empty()) row(tr("Selection %1").arg(selection_chip_text()), {}, selection_attached(f), [this] { toggle_selection_chip(); });
  }
  if (ready) {
    const listing::ListingModel& m = f.document->listing();
    menu->addSection(tr("From the program"));
    menu->addAction(icon("square-function"), tr("Functions…"), this, &AiPanel::pick_functions);
    menu->addAction(icon("braces"), tr("Data types…"), this, &AiPanel::pick_type);
    menu->addAction(icon("quote"), tr("Strings…"), this, &AiPanel::pick_string);
    menu->addAction(icon("map-pin"), tr("An address or range…"), this, &AiPanel::pick_range);
    if (f.function != nullptr) {
      const analysis::calls::ListingReader reader(m);
      std::set<const program::Function*> callers, callees;
      for (const analysis::calls::Call& call : analysis::calls::callers(reader, *f.function)) {
        if (call.caller != nullptr) callers.insert(call.caller);
      }
      for (const analysis::calls::Call& call : analysis::calls::callees(reader, *f.function)) {
        if (call.callee != nullptr && !call.callee->external) callees.insert(call.callee);
      }
      const QString name = function_chip_text();
      ContextItem item;
      item.at = f.function->entry.str();
      item.kind = ContextItem::Kind::Callers;
      item.name = tr("Callers of %1").arg(name);
      item_row(item.name, QString::number(callers.size()), item)->setEnabled(!callers.empty() || item_index(item) >= 0);
      item.kind = ContextItem::Kind::Callees;
      item.name = tr("What %1 calls").arg(name);
      item_row(item.name, QString::number(callees.size()), item)->setEnabled(!callees.empty() || item_index(item) >= 0);
    }
    if (ProgramTab* tab = window_.editor().current_tab(); tab != nullptr && tab->document() == f.document && tab->view() != nullptr && tab->view()->cursor_address().valid()) {
      const program::Address at = tab->view()->cursor_address();
      const std::size_t n = m.references_to(at).size();
      const program::Symbol* symbol = m.primary_symbol(at);
      const QString name = symbol != nullptr ? q(m.symbols().name(*symbol)) : q(program::ghidra_address_string(at));
      ContextItem item;
      item.kind = ContextItem::Kind::References;
      item.at = at.str();
      item.name = tr("References to %1").arg(name);
      if (n > 0) item_row(item.name, QString::number(n), item);
    }
    menu->addSection(tr("About the program"));
    ContextItem overview;
    overview.kind = ContextItem::Kind::Overview;
    overview.name = tr("Program overview");
    item_row(overview.name, {}, overview);
    const QString path = f.document->path();
    if (work_.brief(path)) row(tr("The brief"), {}, work_.chat().brief == path, [this, path] { work_.attach_brief(work_.chat().brief == path ? QString() : path); });
    if (!work_.notes(path).text.empty()) {
      ContextItem notes;
      notes.kind = ContextItem::Kind::Notes;
      notes.name = tr("Notes on %1").arg(f.document->name());
      item_row(notes.name, {}, notes);
    }
  }
  if (!menu->isEmpty() && !ready) menu->addSeparator();
  menu->addAction(icon("pin"), tr("Pin a note…"), this, [this] { pin_note(); });
}

void AiPanel::pick_items(const QString& filter, std::vector<ContextRow> rows, bool functions) {
  auto* picker = new ContextPicker(filter, std::move(rows), functions ? std::optional(work_.chat_form()) : std::nullopt, add_chip_);
  connect(picker, &ContextPicker::picked, this, [this](const std::vector<ContextItem>& chosen) {
    ChatContext with = work_.chat().context;
    for (const ContextItem& item : chosen) {
      const auto there = std::ranges::find_if(with.items, [&](const ContextItem& o) { return o.same(item); });
      if (there != with.items.end()) {
        *there = item;
      } else {
        with.items.push_back(item);
      }
    }
    work_.set_chat_context(std::move(with));
    refresh_chips();
    prompt_->setFocus(Qt::OtherFocusReason);
  });
  picker->open_at(add_chip_);
  picker->setFocus();
}

void AiPanel::pick_functions() {
  const Front f = front();
  if (f.document == nullptr || !f.document->loaded()) return;
  const listing::ListingModel& m = f.document->listing();
  std::vector<ContextRow> rows;
  for (const program::Function& one : m.functions().all()) {
    if (one.external || one.symbol == nullptr) continue;
    std::uint64_t bytes = 0;
    for (const auto& [first, last] : one.body) bytes += last.offset - first.offset + 1;
    ContextRow row{.item = {}, .kind = one.thunked ? Kind::Thunk : Kind::Function};
    row.item.at = one.entry.str();
    row.item.name = q(m.symbols().path(*one.symbol));
    row.trail = q(program::ghidra_address_string(one.entry));
    row.tip = count_text(static_cast<std::int64_t>(bytes), "byte(s)");
    rows.push_back(std::move(row));
  }
  std::ranges::sort(rows, {}, [](const ContextRow& r) -> const QString& { return r.item.name; });
  pick_items(tr("Filter…"), std::move(rows), true);
}

void AiPanel::pick_type() {
  const Front f = front();
  if (f.document == nullptr || !f.document->loaded()) return;
  const program::DataTypeManager& types = f.document->listing().types();
  std::vector<ContextRow> rows;
  for (const program::DataTypeRecord* t : types.listed()) {
    using program::TypeKind;
    if (t->kind != TypeKind::Composite && t->kind != TypeKind::Enum && t->kind != TypeKind::Typedef) continue;
    ContextRow row{.item = {}, .kind = t->kind == TypeKind::Composite ? Kind::Struct : t->kind == TypeKind::Enum ? Kind::Enum : Kind::Type};
    row.item.kind = ContextItem::Kind::Type;
    row.item.type = t->id;
    row.item.name = q(t->name);
    row.tip = q(types.path(t->id));
    row.trail = row.tip.section(QLatin1Char('/'), 1, -2);  // its folder: two can have one name
    rows.push_back(std::move(row));
  }
  if (rows.empty()) return refuse(tr("The program has no structures, enums or typedefs"));
  std::ranges::sort(rows, {}, [](const ContextRow& r) -> const QString& { return r.item.name; });
  pick_items(tr("Filter data types…"), std::move(rows), false);
}

void AiPanel::pick_string() {
  const Front f = front();
  if (f.document == nullptr || !f.document->loaded()) return;
  using Place = listing::ListingModel::Place;
  std::vector<ContextRow> rows;
  for (const Place& place : f.document->listing().places()) {
    if (place.kind != Place::Kind::String) continue;
    const QString text = q(place.name);
    ContextRow row{.item = {}, .kind = Kind::String};
    row.item.kind = ContextItem::Kind::String;
    row.item.at = place.address.str();
    row.item.name = QStringLiteral("\"%1\"").arg(text.size() > 80 ? text.left(79) + QChar(0x2026) : text);
    row.trail = q(program::ghidra_address_string(place.address));
    rows.push_back(std::move(row));
  }
  if (rows.empty()) return refuse(tr("The program has no strings"));
  pick_items(tr("Filter strings…"), std::move(rows), false);
}

void AiPanel::pick_range() {
  const Front f = front();
  if (f.document == nullptr || !f.document->loaded()) return;
  Prompt asked;
  asked.title = tr("Send the listing of an address or range");
  asked.hint = tr("An address, a name, or two with a dash between: 00101190-001011b0.");
  asked.placeholder = QStringLiteral("00101190-001011b0");
  asked.accept = tr("Add");
  const listing::ListingModel& m = f.document->listing();
  // One place (a name may have a dash in it), else the first and the last of a range.
  using Ends = std::pair<program::Address, std::optional<program::Address>>;
  const auto ends = [&m](const QString& typed) -> std::optional<Ends> {
    const QString text = typed.trimmed();
    if (const auto at = m.find(text.toStdString())) return Ends{*at, std::nullopt};
    for (qsizetype dash = text.indexOf(QLatin1Char('-'), 1); dash > 0; dash = text.indexOf(QLatin1Char('-'), dash + 1)) {
      const auto first = m.find(text.left(dash).trimmed().toStdString()), last = m.find(text.mid(dash + 1).trimmed().toStdString());
      if (first && last && first->space == last->space && last->offset >= first->offset) return Ends{*first, *last};
    }
    return std::nullopt;
  };
  asked.check = [&ends](const QString& typed) { return ends(typed) ? QString() : tr("%1 isn't an address or a range of this program").arg(typed.trimmed()); };
  const std::optional<QString> said = ui::prompt(this, asked);
  const std::optional<Ends> found = said ? ends(*said) : std::nullopt;
  if (!found) return;
  const program::Address* from = &found->first;
  std::optional<program::Address> to = found->second;
  if (!to) {
    // One address: the function it starts, else its code unit.
    if (const program::Function* at = m.function_at(*from)) return attach(function_item(*f.document, *at));
    to = m.unit_end(*from);
  }
  ContextItem item;
  item.kind = ContextItem::Kind::Range;
  item.at = from->str();
  item.to = to->str();
  item.name = QStringLiteral("%1–%2").arg(q(program::ghidra_address_string(*from)), q(program::ghidra_address_string(*to)));
  attach(std::move(item));
}

QString AiPanel::attach_here() {
  const Front f = front();
  if (f.document == nullptr) {
    // A program the thread isn't about: a new thread about it (the old one stays in History).
    if (in_front(window_).first != nullptr && !work_.chat().program.isEmpty()) {
      new_thread();
      return attach_here();
    }
    return tr("No program in front to add from");
  }
  if (!f.selection.empty()) {
    if (!selection_attached(f)) toggle_selection_chip();
  } else if (f.function != nullptr) {
    if (!function_attached(f)) toggle_function_chip();
  } else {
    return tr("Nothing is selected and the cursor isn't in a function");
  }
  return {};
}

void AiPanel::attach_blocks(const std::shared_ptr<ProgramDocument>& document, const AiBlocks& blocks, const program::AddressSet& selection) {
  if (document == nullptr || selection.empty()) return;
  blocks_program_ = document->path();
  blocks_ = blocks;
  blocks_selection_ = selection;
  // Asked for: the selection's chip attaches, whatever ai.chat.chips.selection says.
  const Front f = front();
  if (f.document == document && f.selection == selection && !selection_attached(f)) toggle_selection_chip();
  refresh_chips();
}

bool AiPanel::blocks_attached() const {
  if (!blocks_) return false;
  const Front f = front();
  return f.document != nullptr && f.document->path() == blocks_program_ && f.selection == blocks_selection_ && selection_attached(f);
}

void AiPanel::refresh_welcome() {
  if (!work_.chat().entries.empty()) return;
  const Front f = front();
  // What it's about: the program, how many functions and how many still unnamed, its processor.
  QString program_name;
  QStringList stats;
  int unnamed = 0;
  ai::Reads reads = ai::Reads::Neither;
  if (f.document != nullptr && f.document->loaded()) {
    program_name = f.document->name();
    const listing::ListingModel& model = f.document->listing();
    const auto& all = model.functions().all();
    unnamed = static_cast<int>(ai::pick_functions(model, ai::FunctionSet::DefaultNames).size());  // as the batch form counts them
    std::vector<std::string> imports;
    for (const auto& [at, fn] : model.functions().external_entries()) {
      if (fn->symbol != nullptr) imports.emplace_back(model.symbols().name(*fn->symbol));
    }
    reads = ai::what_it_reads(imports);
    stats << (tr("%n function(s)", nullptr, static_cast<int>(all.size())));
    if (unnamed > 0) stats << tr("%1 still unnamed").arg(unnamed);
    if (const QString arch = architecture_of(QString::fromStdString(f.document->program().language_id())); !arch.isEmpty()) stats << arch;
  }
  // No profile yet: set one up first.
  const bool none = window_.workspace().ai().profiles().profiles.empty();
  setup_->setVisible(none);
  if (auto* w = qobject_cast<QVBoxLayout*>(welcome_->layout())) {
    w->setStretch(0, none ? 0 : 1);  // the set-up at the top, where it doesn't move as it fills
    w->setStretch(w->count() - 1, none ? 1 : 0);
  }
  welcome_about_->setVisible(!none);
  welcome_rule_->setVisible(!none);
  composer_->setVisible(!none);  // nothing to ask with yet
  setFocusProxy(none ? static_cast<QWidget*>(setup_) : prompt_);
  welcome_try_->setVisible(!none && !program_name.isEmpty());
  welcome_title_->setText(program_name.isEmpty() ? tr("Ask about a program") : tr("Ask about %1").arg(program_name));
  welcome_stats_->setText(program_name.isEmpty() ? tr("Open one, and ask about it here") : stats.join(QStringLiteral(" · ")));
  const bool nothing_open = !none && program_name.isEmpty() && work_.chat().program.isEmpty();
  welcome_open_->setVisible(nothing_open);
  welcome_stats_->setContentsMargins(0, 0, 0, nothing_open ? space(Space::S) : 0);
  welcome_open_->setText(window_.workspace().session().is_open() ? tr("Open a Program…") : tr("Open a Project…"));
  prompt_->setPlaceholderText(nothing_open ? tr("Open a program first: what you ask is about it") : tr("Ask about this program… @ to mention, / for actions"));
  // Prompts to try, from the program and the function the cursor is in.
  while (QLayoutItem* item = welcome_tries_->takeAt(0)) {
    delete item->widget();
    delete item;
  }
  if (none || program_name.isEmpty()) return;
  const QString function = function_chip_text();
  struct Try {
    const char* icon;
    QString text;   ///< as sent
    QString rich;   ///< as shown: a name in the code font
    QString batch;  ///< not sent: the batch form, at this action, for the functions with default names
    bool here = false;  ///< about the function in front, the one there when it's sent
  };
  const QString mono = code_font(window_.workspace().store()).family().toHtmlEscaped();
  const auto plain = [](const QString& words) { return Try{nullptr, words, words.toHtmlEscaped(), {}}; };
  const auto naming = [&](const QString& words, const QString& name) {
    return Try{nullptr, words.arg(name), words.toHtmlEscaped().arg(QStringLiteral("<span style=\"font-family:'%1'\">%2</span>").arg(mono, name.toHtmlEscaped())), {}};
  };
  const auto with = [](Try t, const char* mark) {
    t.icon = mark;
    return t;
  };
  // Up to four: the program, the function the cursor's in, its default names, and one question
  // from what it imports.
  std::vector<Try> tries{with(plain(tr("What does this program do?")), "notebook-text")};
  tries.front().batch = QStringLiteral("triage");  // the program's triage, its brief kept
  const QString explain = tr("Explain %1, where the cursor is");
  if (!function.isEmpty()) {
    tries.push_back(with(naming(explain, function), "book-open"));
    tries.back().here = true;
  }
  if (unnamed > 0) {
    Try t = with(plain(unnamed == 1 ? tr("Name the function that still has a default name") : tr("Name the %1 functions that still have default names").arg(unnamed)), "text-cursor-input");
    t.batch = QStringLiteral("name");
    tries.push_back(std::move(t));
  }
  switch (reads) {
    case ai::Reads::Network:
      tries.push_back(with(plain(tr("Where does input from the network come in?")), "search"));
      break;
    case ai::Reads::Files:
      tries.push_back(with(plain(tr("Where does it read its files?")), "file-text"));
      break;
    case ai::Reads::Neither:
      tries.push_back(with(plain(tr("Which functions matter most?")), "list-checks"));
      break;
  }
  for (const Try& t : tries) {
    auto* b = prompt_row(icon(t.icon, "ui.ai"), t.rich, t.text, welcome_);
    b->setObjectName(QStringLiteral("AiChatTryPrompt"));
    b->setToolTip(t.batch.isEmpty()                    ? tr("Sends this")
                  : t.batch == QLatin1String("triage") ? tr("Triages the program: its answer opens as a brief that stays with it")
                                                       : tr("Opens Run AI Action on Functions… for them: nothing is sent until you run it"));
    connect(b, &QAbstractButton::clicked, this, [this, text = t.text, batch = t.batch, here = t.here, explain] {
      if (!work_.chat().asking.isEmpty()) return;  // a message waits on the question
      if (batch == QLatin1String("triage")) {
        run_slash(batch);
        return;
      }
      if (!batch.isEmpty()) {
        window_.open_ai_batch(batch);
        return;
      }
      const QString function = here ? function_chip_text() : QString();
      send_text(function.isEmpty() ? text : explain.arg(function), false);
    });
    welcome_tries_->addWidget(b);
  }
}

void AiPanel::refresh_chips() {
  if (brief_chip_ == nullptr) return;  // still being made
  const QString brief = work_.chat().brief;
  brief_chip_->set_text(tr("Brief: %1").arg(brief.section(QLatin1Char('/'), -1)));
  brief_chip_->setVisible(!brief.isEmpty());
  if (meter_timer_ != nullptr) meter_timer_->start();  // what goes with the message changed
  const Front f = front();
  const bool function = function_attached(f), selection = selection_attached(f);
  if (function) {
    function_chip_->set_text(function_chip_text());
    function_chip_->set_form(work_.chat_form());
    function_chip_->setToolTip(tr("%1 goes with the message: its signature, callers, callees and strings, and its %2").arg(q(f.document->listing().signature(*f.function)), form_word(work_.chat_form())));
  }
  if (selection) {
    const QString text = selection_chip_text();
    if (blocks_attached()) {
      // Blocks of a graph: their disassembly and C.
      selection_chip_->set_text(tr("%n block(s): ", nullptr, static_cast<int>(blocks_->spans.size())) + (text.size() > 32 ? text.left(31) + QStringLiteral("…") : text));
      selection_chip_->setToolTip(tr("The disassembly and C of %n block(s) of the function graph go with the message: %1", nullptr, static_cast<int>(blocks_->spans.size())).arg(text));
    } else {
      selection_chip_->set_text(text);
      selection_chip_->setToolTip(tr("The listing of %1 (%2 addresses) goes with the message").arg(text).arg(f.selection.count()));
    }
  }
  function_chip_->setVisible(function);
  selection_chip_->setVisible(selection);
  // What was added, a chip each: made again only when the list changed.
  const std::vector<ContextItem>& items = work_.chat().context.items;
  QStringList now;
  for (const ContextItem& i : items) now << QStringLiteral("%1|%2|%3|%4|%5").arg(static_cast<int>(i.kind)).arg(i.name, q(i.at)).arg(i.type).arg(static_cast<int>(i.form));
  if (now != items_shown_) {
    items_shown_ = now;
    for (ContextChip* chip : item_chips_) {
      chips_row_->layout()->removeWidget(chip);
      chip->hide();
      chip->deleteLater();
    }
    item_chips_.clear();
    // Before the brief and +, which stay last.
    chips_row_->layout()->removeWidget(brief_chip_);
    chips_row_->layout()->removeWidget(add_chip_);
    for (std::size_t k = 0; k < items.size(); ++k) {
      const ContextItem& item = items[k];
      static constexpr const char* kGlyphs[] = {"square-function", "braces", "quote", "map-pin", "phone-incoming", "phone-outgoing", "split", "info", "list"};
      auto* chip = new ContextChip(kGlyphs[static_cast<int>(item.kind)], tr("Don't send this"), chips_row_);
      chip->setObjectName(QStringLiteral("AiChatItemChip"));
      chip->set_text(item.name);
      chip->setToolTip(tr("%1 goes with this thread's messages").arg(item.name));
      const int index = static_cast<int>(k);
      if (item.kind == ContextItem::Kind::Function) {
        chip->set_form(item.form);
        connect(chip, &ContextChip::menu_wanted, this, [this, index](QPoint at) { open_form_menu(index, at); });
      }
      connect(chip, &ContextChip::removed, this, [this, index] { detach(index); });
      chips_row_->layout()->addWidget(chip);
      chip->show();
      item_chips_.push_back(chip);
    }
    chips_row_->layout()->addWidget(brief_chip_);
    chips_row_->layout()->addWidget(add_chip_);
  }
  chips_row_->updateGeometry();
  if (work_.chat().entries.empty()) refresh_welcome();
  const std::pair<QString, std::optional<program::Address>> now_front{f.document != nullptr ? f.document->path() : QString(), f.function != nullptr ? std::optional(f.function->entry) : std::nullopt};
  if (now_front != front_was_) {
    front_was_ = now_front;
    Q_EMIT function_changed();
  }
}

bool AiPanel::eventFilter(QObject* watched, QEvent* event) {
  if (watched == prompt_ && event->type() == QEvent::FocusIn) follow_front();  // a view that came since
  // The box shows where the keys are.
  if (watched == prompt_ && (event->type() == QEvent::FocusIn || event->type() == QEvent::FocusOut)) {
    composer_->setProperty("focused", event->type() == QEvent::FocusIn);
    composer_->style()->unpolish(composer_);
    composer_->style()->polish(composer_);
  }
  if ((watched == composer_ && (event->type() == QEvent::Resize || event->type() == QEvent::Move)) || (watched == prompt_ && event->type() == QEvent::FocusOut)) {
    if (event->type() == QEvent::FocusOut) slash_->hide();
    place_slash();
  }
  // The ring: round the composer, under it, while the prompt has the keys.
  if ((watched == prompt_ && (event->type() == QEvent::FocusIn || event->type() == QEvent::FocusOut)) || (watched == composer_ && (event->type() == QEvent::Resize || event->type() == QEvent::Move))) {
    const int r = ComposerGlow::kRing;
    glow_->setGeometry(composer_->geometry().adjusted(-r, -r, r, r));
    if (watched == prompt_) glow_->setVisible(event->type() == QEvent::FocusIn && composer_->isVisible());
    glow_->stackUnder(composer_);
  }
  if (watched == prompt_ && event->type() == QEvent::KeyPress && slash_->isVisible()) {
    const auto* key = static_cast<QKeyEvent*>(event);
    const int count = slash_list_->count();
    QListWidgetItem* current = slash_list_->currentItem();
    switch (key->key()) {
      case Qt::Key_Up:
      case Qt::Key_Down: {
        const int step = key->key() == Qt::Key_Up ? -1 : 1;
        slash_list_->setCurrentRow((slash_list_->currentRow() + step + count) % count);
        slash_->update();
        return true;
      }
      case Qt::Key_Return:
      case Qt::Key_Enter:
      case Qt::Key_Tab:
        if (key->key() != Qt::Key_Tab && (key->modifiers() & Qt::ShiftModifier)) break;
        if (current != nullptr && mention_from_ >= 0) {
          put_mention(*current);
          return true;
        }
        if (key->key() != Qt::Key_Tab) {
          if (current != nullptr) run_slash(current->data(Qt::UserRole).toString());
          return true;
        }
        if (current != nullptr) {
          prompt_->setPlainText(QLatin1Char('/') + current->data(Qt::UserRole).toString());
          prompt_->moveCursor(QTextCursor::End);
        }
        return true;
      case Qt::Key_Escape:
        slash_->hide();
        return true;
      default:
        break;
    }
  }
  // Esc: stops what's answering, else back to the code.
  if (watched == prompt_ && event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape) {
    if (work_.chat().running) {
      stop_here();
    } else {
      return_to_code();
    }
    return true;
  }
  if (watched == prompt_ && event->type() == QEvent::KeyPress) {
    const auto* key = static_cast<QKeyEvent*>(event);
    // Up in an empty box, or in one that holds what it brought back: what you said before.
    if ((key->key() == Qt::Key_Up || key->key() == Qt::Key_Down) && key->modifiers() == Qt::NoModifier && recall(key->key() == Qt::Key_Up)) return true;
    if ((key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter) && !(key->modifiers() & Qt::ShiftModifier)) {
      // Ctrl+Enter while a run goes: steer it now.
      if ((key->modifiers() & Qt::ControlModifier) && work_.steerable()) {
        steer_now();
      } else {
        send();
      }
      return true;
    }
  }
  return QWidget::eventFilter(watched, event);
}

bool AiPanel::recall(bool older) {
  std::vector<QString> said;
  for (const AiChatEntry& e : work_.chat().entries) {
    if (e.kind == AiChatEntry::Kind::User && e.answer == 0 && !e.steer_waiting) said.push_back(e.text);
  }
  const QString here = prompt_->toPlainText();
  // What's there is what it brought back last, or nothing: else the keys are the box's.
  const bool recalled = recalled_ >= 0 && recalled_ < static_cast<int>(said.size()) && said[static_cast<std::size_t>(recalled_)] == here;
  if (!recalled && !here.isEmpty()) return false;
  if (!recalled && !older) return false;
  const int at = !recalled ? static_cast<int>(said.size()) - 1 : recalled_ + (older ? -1 : 1);
  if (at < 0) return true;  // the first already
  if (at >= static_cast<int>(said.size())) {
    recalled_ = -1;
    prompt_->clear();
    return true;
  }
  recalled_ = at;
  prompt_->setPlainText(said[static_cast<std::size_t>(at)]);
  prompt_->moveCursor(QTextCursor::End);
  return true;
}

void AiPanel::steer_now() {
  const QString text = prompt_->toPlainText().trimmed();
  if (text.isEmpty() || !work_.steerable()) return;
  if (auto steered = work_.steer(text, true); !steered) return refuse(q(steered.error().message));
  prompt_->clear();
}

void AiPanel::stop_here() {
  switch (ask_to_stop(this, work_, work_.chat().id)) {
    case StopRun::No: return;
    case StopRun::Drop: work_.stop_thread(); break;
    case StopRun::Keep: work_.stop_thread(true); break;
  }
  // What waited for it comes back to the box.
  QStringList back;
  for (const QString& text : work_.take_all_queued()) back << text;
  if (back.isEmpty()) return;
  const QString there = prompt_->toPlainText().trimmed();
  if (!there.isEmpty()) back << there;
  prompt_->setPlainText(back.join(QStringLiteral("\n\n")));
  refresh_chat();
}

void AiPanel::update_send() {
  const AiChat& chat = work_.chat();
  const bool words = !prompt_->toPlainText().trimmed().isEmpty();
  const bool stop = chat.running && !words;
  send_->setIcon(icon(stop ? "square" : "arrow-up", icon_ink(ButtonKind::Ai)));
  send_->setToolTip(stop                 ? tr("Stop (Esc)")
                    : work_.steerable()  ? tr("Steer it at its next step (Enter); Now, or Ctrl+Enter, cuts in at once")
                    : chat.running       ? tr("Send when this answer ends (Enter)")
                                         : tr("Send (Enter)"));
  now_->setVisible(words && work_.steerable());
  stop_->setVisible(words && chat.running);
}

void AiPanel::send() {
  if (send_text(prompt_->toPlainText(), true)) prompt_->clear();
}

bool AiPanel::send_text(const QString& given, bool box) {
  const QString text = given.trimmed();
  if (text.isEmpty() || !work_.chat().asking.isEmpty()) return false;
  // An agent run going: your words steer it, at its next step.
  if (work_.steerable()) {
    if (auto steered = work_.steer(text); !steered) {
      refuse(q(steered.error().message));
      return false;
    }
    return true;
  }
  // A batch isn't the thread's to wait for.
  static const QRegularExpression batch(QStringLiteral("^/batch(?:\\s+(.+))?$"));
  if (const QRegularExpressionMatch m = batch.match(text); m.hasMatch()) return run_slash(QStringLiteral("batch"), m.captured(1).trimmed());
  // An answer coming: the message waits, shown, and goes when it ends.
  if (work_.chat().running) {
    work_.queue(text);
    return true;
  }
  // An action, and what's said with it ("/explain the error path").
  static const QRegularExpression slash(QStringLiteral("^/([A-Za-z_]+)(?:\\s+(.+))?$"), QRegularExpression::DotMatchesEverythingOption);
  if (const QRegularExpressionMatch m = slash.match(text);
      m.hasMatch() && (ai::find_action(m.captured(1).toStdString()) != nullptr || m.captured(1) == QLatin1String("triage"))) {
    run_slash(m.captured(1), m.captured(2).trimmed());  // it clears the box itself
    return false;
  }
  const Front f = front();
  const auto [document, ignored] = in_front(window_);
  (void)ignored;
  // A host that isn't trusted, not yet allowed for this project: asked first, in the thread.
  const QString program = !work_.chat().program.isEmpty() ? work_.chat().program.section(QLatin1Char('/'), -1)
                          : f.document != nullptr                ? f.document->name()
                          : document != nullptr                  ? document->name()
                                                                 : QString();
  const auto go = [this, text, box](const QString& instead) {
    if (!instead.isEmpty()) work_.set_chat_profile(instead);
    if (box) {
      send();  // the box has it still, as it may have been changed to
    } else {
      send_text(text, false);
    }
  };
  if (ask_first(work_.chat_profile(), program, go)) return false;
  const bool selection = selection_attached(f);
  if (auto sent = work_.send(f.document != nullptr ? f.document : document, function_attached(f) ? f.function : nullptr, selection ? f.selection : program::AddressSet{},
                             text, agent_->isChecked(), selection && blocks_attached() ? blocks_ : std::nullopt, mentions_in(text));
      !sent) {
    refuse(q(sent.error().message));
    return false;
  }
  refuse(QString());
  recalled_ = -1;
  return true;
}

void AiPanel::send_next() {
  if (sending_next_ || work_.chat().running || work_.chat().queued.empty() || !work_.chat().asking.isEmpty()) return;
  sending_next_ = true;
  QMetaObject::invokeMethod(this, [this] {
    sending_next_ = false;
    if (work_.chat().running) return;
    const std::optional<QString> next = work_.take_queued();
    if (!next || send_text(*next, false) || held_) return;
    // It can't go: back in the box, with why above it.
    const QString there = prompt_->toPlainText().trimmed(), why = said_;
    prompt_->setPlainText(there.isEmpty() ? *next : *next + QStringLiteral("\n\n") + there);
    refuse(why);
  }, Qt::QueuedConnection);
}

QString AiPanel::chat_text() const { return chat_view_->plain_text(); }

/// A profile's badge: where its requests go.
QString AiPanel::other_profile() const {
  const ai::Profile* current = window_.workspace().ai().profiles().resolve(work_.chat_profile().toStdString());
  for (const ai::Profile& p : window_.workspace().ai().profiles().profiles) {
    if (current != nullptr && p.name == current->name) continue;
    if (window_.workspace().ai().reach(p.base_url) != ai::Reach::Remote) return q(p.name);
  }
  return {};
}

QIcon AiPanel::reach_icon(const QString& profile) const {
  const ai::Profile* p = window_.workspace().ai().profiles().resolve(profile.toStdString());
  if (p == nullptr) return icon("globe", "ui.secondary_text");
  return reach_badge(window_.workspace().ai().reach(p->base_url));
}

void AiPanel::refresh_profile() {
  // The profile itself, where the setting names a role ("chat").
  const QString name = work_.chat_profile();
  const ai::Profile* p = window_.workspace().ai().profiles().resolve(name.toStdString());
  // None at all says so; a name that's gone is shown as it's named.
  const bool none = window_.workspace().ai().profiles().profiles.empty();
  const QString shown = p != nullptr ? QString::fromStdString(p->name) : none || name.isEmpty() ? tr("No profile") : name;
  static_cast<GivingButton*>(profile_)->set_words(shown);
  profile_->setIcon(reach_icon(name));
  profile_->setToolTip(none ? tr("The profile this conversation's messages go to") : tr("%1: the profile this conversation's messages go to").arg(shown));
}

void AiPanel::fill_profiles() {
  QMenu* menu = profile_->menu();
  menu->clear();
  const ai::Profile* chosen = window_.workspace().ai().profiles().resolve(work_.chat_profile().toStdString());
  const QString current = chosen != nullptr ? QString::fromStdString(chosen->name) : QString();
  for (const ai::Profile& p : window_.workspace().ai().profiles().profiles) {
    const QString name = q(p.name);
    QAction* a = menu->addAction(name + QLatin1Char('\t') + reach_words(window_.workspace().ai().reach(p.base_url)), this, [this, name] { work_.set_chat_profile(name); });
    a->setCheckable(true);
    a->setChecked(name == current);
  }
  if (!menu->isEmpty()) menu->addSeparator();
  menu->addAction(tr("Manage profiles…"), this, [this] { window_.show_settings_page(QStringLiteral("ai.profiles")); });
}

std::vector<int> AiPanel::shape_of(const AiChat& chat) {
  // What a word more doesn't change: how many entries, and whether the last has words yet.
  int waiting = 0, given = 0;
  for (const AiChatEntry& e : chat.entries) {
    waiting += e.steer_waiting ? 1 : 0;
    given += e.result.isEmpty() ? 0 : 1;
  }
  return {static_cast<int>(qHash(chat.id)), chat.running ? 1 : 0, static_cast<int>(chat.entries.size()), waiting, given, static_cast<int>(chat.queued.size()),
          chat.entries.empty() || chat.entries.back().text.isEmpty() ? 0 : 1};
}

void AiPanel::refresh_chat() {
  const AiChat& chat = work_.chat();
  stream_timer_->stop();
  shown_shape_ = shape_of(chat);
  // A message waiting on the question stays in the composer, as it was.
  trust_card_->setVisible(!chat.asking.isEmpty());
  if (chat.asking.isEmpty()) held_ = nullptr;  // another thread, or another profile chosen: nothing waits
  prompt_->setReadOnly(!chat.asking.isEmpty());
  send_->setEnabled(chat.asking.isEmpty());
  update_send();
  send_next();  // one waiting for the answer to end: it's ended, so it goes
  // An agent run going: your words steer it.
  const bool run_going = chat.running && std::ranges::any_of(work_.agent_turns(), [&](const AiWork::AgentTurn& t) { return t.chat == chat.id; });
  prompt_->setPlaceholderText(run_going ? tr("Steer the run, or wait…") : tr("Ask about this program… @ to mention, / for actions"));
  // A kept transcript's or a batch's report: to read.
  composer_->setEnabled(!chat.read_only);
  composer_->setVisible(!chat.read_only && !window_.workspace().ai().profiles().profiles.empty());
  read_only_->setVisible(chat.read_only);
  refresh_profile();
  refresh_elsewhere();
  if (chat.id != shown_chat_) {
    chat_view_->clear_pieces();
    refuse(QString());  // what was said was the other thread's
    recalled_ = -1;
    shown_chat_ = chat.id;
    const QSignalBlocker ask_quiet(ask_), agent_quiet(agent_);
    (chat.agent ? agent_ : ask_)->setChecked(true);
  }
  chat_view_->setVisible(!chat.entries.empty());
  welcome_->setVisible(chat.entries.empty());
  if (chat.entries.empty()) {
    chat_view_->clear_pieces();
    refresh_welcome();
    return;
  }
  std::vector<ChatPiece> pieces;
  // How many calls an agent's turn made, said beside the Assistant's name: each part's own, where
  // steers cut it in parts.
  std::map<std::size_t, int> calls;
  std::size_t asked_at = 0, part_at = 0;
  for (std::size_t k = 0; k < chat.entries.size(); ++k) {
    if (chat.entries[k].kind == AiChatEntry::Kind::User && !chat.entries[k].steer_waiting) part_at = k;
    if (chat.entries[k].kind == AiChatEntry::Kind::Tool) ++calls[part_at];
  }
  const std::size_t last_part = part_at;
  // Where the answer that's coming is: the last entry, but for the messages that wait for it.
  std::size_t coming_at = chat.entries.size();
  if (chat.running) {
    const auto last = std::ranges::find_if_not(chat.entries.rbegin(), chat.entries.rend(), &AiChatEntry::steer_waiting);
    if (last != chat.entries.rend()) coming_at = static_cast<std::size_t>(chat.entries.rend() - last) - 1;
  }
  // The agent turn under way in this thread, if one is: its calls drawn as steps as they go, how
  // far it is beside the Assistant's name, its latest finding as a card.
  std::optional<AiWork::AgentTurn> live;
  for (const AiWork::AgentTurn& t : work_.agent_turns()) {
    if (t.chat == chat.id) live = t;
  }
  // A turn's latest finding: a card after its calls, there once the turn has ended too.
  std::optional<RunFinding> finding;
  std::size_t turn_piece = 0;
  const auto place_finding = [&](bool going) {
    if (finding) {
      ChatPiece f;
      f.kind = ChatPiece::Kind::Finding;
      f.text = link_addresses(finding->text);
      f.detail = finding->title;
      f.chips = finding->addresses;
      f.live = going;
      auto after = pieces.end();
      while (after != pieces.begin() + static_cast<std::ptrdiff_t>(turn_piece) && std::prev(after)->kind != ChatPiece::Kind::Tool) --after;
      pieces.insert(after, std::move(f));
    }
    finding.reset();
  };
  asked_at = part_at = 0;
  std::map<std::size_t, QString> answered_by;  // each message's piece, and what answers it
  for (std::size_t index = 0; index < chat.entries.size(); ++index) {
    const AiChatEntry& e = chat.entries[index];
    if (e.kind == AiChatEntry::Kind::User) {
      if (!e.steer_waiting) place_finding(live && index > live->from);
      turn_piece = pieces.size() + 1;
      if (e.steer < 0 && !e.steer_waiting) asked_at = index;
      if (!e.steer_waiting) part_at = index;
    }
    // Who's answering, of an agent's turn: how far it is, or how many steps it took.
    const auto agent_said = [&]() -> QString {
      if (live && index >= live->from && part_at == last_part) {
        return live->waiting         ? tr("Agent · waiting")
               : live->steps == 0    ? tr("Agent")
               : live->max_steps > 0 ? tr("Agent · step %1 of %2").arg(live->steps).arg(live->max_steps)
                                     : tr("Agent · step %1").arg(live->steps);
      }
      if (asked_at >= chat.entries.size() || !chat.entries[asked_at].agent) return {};
      const auto made = calls.find(part_at);
      return made == calls.end() ? tr("Agent") : tr("Agent · %n step(s)", nullptr, static_cast<int>(made->second));
    };
    // An answer asked again: folded above the one that followed (what it used goes with it).
    if (e.earlier) {
      if (e.kind == AiChatEntry::Kind::Assistant && !e.text.trimmed().isEmpty()) {
        ChatPiece was;
        was.kind = ChatPiece::Kind::Earlier;
        was.text = e.text;
        if (const QDateTime when = QDateTime::fromString(e.when, Qt::ISODateWithMs); when.isValid()) {
          was.detail = QLocale().toString(when.toLocalTime().time(), QLocale::ShortFormat);
        }
        pieces.push_back(std::move(was));
      }
      continue;
    }
    ChatPiece p, card;
    bool settled_applied = false;  // the card is what was applied without review
    p.text = e.text;
    switch (e.kind) {
      case AiChatEntry::Kind::User: {
        p.kind = ChatPiece::Kind::User;
        if (e.steer < 0) answered_by[pieces.size()] = e.by;
        p.about = e.function;
        if (!e.function.isEmpty()) p.chips << e.function;
        if (!e.selection.isEmpty()) p.chips << e.selection;
        p.chips << e.with;
        for (const QString& m : e.mentions) {
          if (!p.chips.contains(m)) p.chips << m;  // the function's own chip is one already
        }
        p.mentions = e.mentions;
        // A steer, and where the run is with it; a message waiting for the answer to end.
        if (e.steer >= 0 || e.steer_waiting) {
          p.who = tr("Steer");
          p.detail = e.steer_waiting ? tr("waiting for the next step") : e.steer == 0 ? tr("seen before its first step") : tr("seen at step %1").arg(e.steer);
        } else if (e.answer == 0 && !chat.running && !chat.read_only) {
          p.entry = static_cast<int>(index);
        }
        // Seen, and nothing said since: what comes next comes under it.
        if (index == coming_at) {
          pieces.push_back(std::move(p));
          p = ChatPiece();
          p.kind = ChatPiece::Kind::Answer;
          p.running = true;
          p.who = agent_said();
        }
        break;
      }
      case AiChatEntry::Kind::Assistant: {
        if (reasoning_ && !e.reasoning.isEmpty()) {
          ChatPiece thought;
          thought.kind = ChatPiece::Kind::Reasoning;
          thought.text = link_addresses(e.reasoning);
          pieces.push_back(std::move(thought));
        }
        // Words, or, while the last is coming, that it's thinking.
        // A run's next call written as words (where the endpoint doesn't parse calls) isn't an answer.
        const bool newest = index == coming_at;
        const bool coming = newest && (e.text.isEmpty() || e.text.trimmed().startsWith(QLatin1Char('{')));
        if (e.text.isEmpty() && !coming) continue;
        p.kind = ChatPiece::Kind::Answer;
        // While it comes, without the end that would be drawn one way and then another.
        p.text = coming ? QString() : link_addresses(answer::lines_listed(newest ? answer::settled_part(e.text) : e.text));
        p.running = coming;
        p.who = agent_said();
        // Its foot: what it took; Retry on the thread's last; Branch from here; what to ask next.
        if (e.in > 0 || e.out > 0) {
          QStringList took{tr("%1 in · %2 out").arg(short_count(e.in), short_count(e.out))};
          if (e.ms > 0) took << tr("%1 s").arg(QLocale().toString(e.ms / 1000.0, 'f', 1));
          if (e.cached > 0) took << tr("%1 cached").arg(short_count(e.cached));
          p.stats = took.join(QStringLiteral(" · "));
        }
        const bool last = !chat.running && std::none_of(chat.entries.begin() + static_cast<std::ptrdiff_t>(index) + 1, chat.entries.end(),
                                                         [](const AiChatEntry& later) { return later.kind == AiChatEntry::Kind::User || later.kind == AiChatEntry::Kind::Assistant; });
        p.retry = last && !chat.read_only;
        if (!chat.read_only && e.history >= 0) p.entry = static_cast<int>(index);
        if (last && window_.workspace().ai().workspace_store().get(ai::keys::chat_follow_ups, window_.workspace().session().context())) p.follow_ups = e.follow_ups;
        // An action's answer: which, and what it can become.
        if (const AiAnswer* action = e.answer != 0 ? work_.answer(e.answer) : nullptr) {
          if (!action->card.isEmpty()) {
            p.card = action->action;
            p.card_json = action->card;
            p.about = action->action == QLatin1String("triage") ? action->program.section(QLatin1Char('/'), -1)
                                                                 : action->title.section(QLatin1Char(' '), 1, -1).section(QStringLiteral(": "), 0, 0);
            p.card_answer = action->id;
          }
          // What it can become: a comment (proposed), asked afresh (a graph's).
          if (action->state == AiAnswer::State::Done && !action->kept && keepable(*action)) {
            p.buttons.push_back({.text = action->comment_at ? tr("Keep as pre-comment") : tr("Keep as plate comment"),
                                 .link = QUrl(QStringLiteral("geryon-ai:keep/%1").arg(action->id)),
                                 .name = QStringLiteral("AiKeep"),
                                 .icon = QStringLiteral("message-square-text")});
          }
          if (action->afresh && action->state != AiAnswer::State::Running) {
            p.buttons.push_back({.text = tr("Ask afresh"), .link = QUrl(QStringLiteral("geryon-ai:afresh")), .name = QStringLiteral("AiAskAfresh"), .icon = QStringLiteral("rotate-ccw")});
          }
        }
        break;
      }
      case AiChatEntry::Kind::Tool: {
        p.kind = ChatPiece::Kind::Tool;
        p.arguments = e.arguments;
        p.live = live && index >= live->from;
        if (std::optional<RunFinding> f = finding_of(e)) finding = std::move(f);
        p.who = agent_said();
        p.detail = e.arguments;
        if (!e.result.isEmpty()) {
          const QString gave = e.result.simplified();
          p.detail += (e.failed ? QStringLiteral(" ✗ ") : QStringLiteral(" → ")) + (gave.size() > kMostSaid ? gave.left(kMostSaid) + QChar(0x2026) : gave);
        }
        p.result = e.result;
        p.writes = e.writes;
        p.staged = e.staged;
        p.suggested = !e.navigate.isEmpty();
        p.ms = e.ms;
        p.failed = e.failed;
        p.running = e.result.isEmpty() && e.navigate.isEmpty() && chat.running;
        // Suggested, not done: a button for it.
        if (!e.navigate.isEmpty()) p.buttons.push_back({navigation_label(e.navigate), QUrl(QStringLiteral("geryon-ai:nav/%1").arg(index)), QStringLiteral("AiChatGo"), false});
        break;
      }
      case AiChatEntry::Kind::Note: {
        p.kind = e.ask != 0 ? ChatPiece::Kind::Ask : e.failed ? ChatPiece::Kind::Failed : ChatPiece::Kind::Note;
        // Nothing was said after it: what it offers still makes sense.
        const bool newest = !chat.running && !chat.read_only && std::none_of(chat.entries.begin() + static_cast<std::ptrdiff_t>(index) + 1, chat.entries.end(),
                                                                              [](const AiChatEntry& later) { return later.kind != AiChatEntry::Kind::Note; });
        // Why a turn failed, in plain words, with what helps; the raw words behind Details.
        std::optional<FailureSaid> why;
        if (e.failed && !e.result.isEmpty()) {
          why = say_failure(e.result, chat);
          p.detail = why->title;
          p.text = why->where;
          p.result = e.result;
        }
        // The last turn failed: ask again, here or on a profile that's local or trusted.
        if (e.failed && newest) {
          const auto asked = std::ranges::find(chat.entries.rbegin(), chat.entries.rend(), AiChatEntry::Kind::User, &AiChatEntry::kind);
          if (asked != chat.entries.rend() && asked->answer == 0) {
            if (const QString other = other_profile(); !other.isEmpty()) {
              p.buttons.push_back({.text = tr("Use %1 instead").arg(other), .link = QUrl(QStringLiteral("geryon-ai:retry/") + other), .name = QStringLiteral("AiChatRetryOn")});
            }
          }
          const bool helps = why && why->help;
          p.buttons.push_back({.text = tr("Try again"), .link = QUrl(QStringLiteral("geryon-ai:retry")), .name = QStringLiteral("AiChatRetry"), .primary = !helps, .icon = QStringLiteral("rotate-ccw")});
          if (helps) p.buttons.push_back(*why->help);
        }
        // Stopped at a limit: what it spent, what became of its changes, and the ways on.
        if (!e.ended.isEmpty() && e.ended != QLatin1String("you")) {
          p.kind = e.ended == QLatin1String("unshaped") ? ChatPiece::Kind::Unshaped : ChatPiece::Kind::Limit;
          say_ending(p, e, index, newest);
        }
        // An external tool waiting to be let run.
        if (e.ask != 0) {
          const QString ask = QString::number(e.ask);
          p.buttons.push_back({.text = tr("Deny"), .link = QUrl(QStringLiteral("geryon-ai:ask/%1/deny").arg(ask)), .name = QStringLiteral("AiChatDeny"), .quiet = true});
          p.buttons.push_back({tr("Always for this tool"), QUrl(QStringLiteral("geryon-ai:ask/%1/always").arg(ask)), QStringLiteral("AiChatAllowAlways"), false});
          p.buttons.push_back({tr("Allow once"), QUrl(QStringLiteral("geryon-ai:ask/%1/once").arg(ask)), QStringLiteral("AiChatAllowOnce"), true});
        }
        // What an agent turn changed, once nothing of it waits: what stands of it, as a card, and
        // to review again.
        const auto kept = std::ranges::find(chat.kept, e.changes.toStdString(), &ai::KeptChanges::run);
        // Its runs: the turn's, and each time it was sent to Review again, newest last.
        QStringList runs;
        if (!e.changes.isEmpty()) runs << e.changes;
        if (kept != chat.kept.end()) {
          for (const std::string& r : kept->again) runs << q(r);
        }
        const bool waiting = std::ranges::any_of(runs, [&](const QString& r) { return work_.waiting(r); });
        if (!e.changes.isEmpty() && kept != chat.kept.end() && !chat.running && !waiting) {
          const QUrl again(QStringLiteral("geryon-ai:again/%1").arg(kept - chat.kept.begin()));
          Standing s;
          for (const QString& r : runs) {
            const Standing one = standing(r, chat.program);
            s.accepted += one.accepted;
            s.applied += one.applied;
            s.rejected += one.rejected;
          }
          if (s.applied > 0) {
            // Applied without review: Undo puts back what they replaced, as one step.
            const bool names = only_names(kept->changes);
            card.kind = ChatPiece::Kind::Proposals;
            card.text = names ? (tr("%n name(s) applied", nullptr, static_cast<int>(s.applied)))
                              : (tr("%n change(s) applied", nullptr, static_cast<int>(s.applied)));
            card.buttons.push_back({tr("Undo"), QUrl(QStringLiteral("geryon-ai:undo/") + e.changes), QStringLiteral("AiChatUndoRun"), false});
            settled_applied = true;
          } else if (s.accepted + s.rejected > 0) {
            QStringList said;
            if (s.accepted > 0) said << tr("%1 accepted").arg(s.accepted);
            if (s.rejected > 0) said << tr("%1 rejected").arg(s.rejected);
            card.kind = ChatPiece::Kind::Proposals;
            card.text = said.join(QStringLiteral(" · "));
            card.buttons.push_back({tr("Review again"), again, QStringLiteral("AiChatAgain"), false});
          } else {
            p.buttons.push_back({tr("Review these changes again"), again, QStringLiteral("AiChatAgain"), false});
          }
        }
        // While they wait: a card of them (the newest of its runs that does).
        auto run = work_.review().end();
        for (auto r = runs.rbegin(); r != runs.rend() && run == work_.review().end(); ++r) {
          const auto found = std::ranges::find(work_.review(), *r, &ReviewRun::id);
          if (found != work_.review().end() && !found->items.empty()) run = found;
        }
        if (!e.changes.isEmpty() && run != work_.review().end() && !run->items.empty()) {
          card.kind = ChatPiece::Kind::Proposals;
          card.text = proposed_title(*run);
          card.total = static_cast<int>(run->items.size());
          card.changes = card_changes(*run, kCardRows);
          // Deciding here is reviewing: on Review's ticks.
          const auto ticked = static_cast<int>(std::ranges::count_if(run->items, [](const ReviewRun::Item& i) { return i.proposal.checked; }));
          card.buttons.push_back({.text = tr("Review"), .link = QUrl(QStringLiteral("geryon-ai:review/") + run->id), .name = QStringLiteral("AiChatReview"), .quiet = true});
          const auto decide = [&](qsizetype n) {
            card.buttons.push_back({.text = tr("Reject"), .link = QUrl(QStringLiteral("geryon-ai:reject/") + run->id), .name = QStringLiteral("AiChatReject")});
            card.buttons.push_back({.text = tr("Accept %1").arg(n), .link = QUrl(QStringLiteral("geryon-ai:accept/") + run->id), .name = QStringLiteral("AiChatAccept"), .primary = true, .ai = true});
          };
          if (ticked > 0) decide(ticked);
          shape_card(card, *run);  // after its buttons: Tags says Add
          // One change shown as code has no box to tick: it's taken as it's shown.
          if (ticked == 0 && card.total == 1 && !card.code.empty()) decide(1);
          if (card.code.empty()) card.detail = unticked_words(*run, static_cast<int>(work_.host().workspace_store().get(ai::keys::review_confident)));
        }
        break;
      }
    }
    if (card.kind == ChatPiece::Kind::Proposals && settled_applied) {
      // Applied: the card says how many; the note, under it, what they were and what wasn't.
      const qsizetype at = p.text.indexOf(QStringLiteral("\n\n"));
      p.text = at >= 0 ? p.text.mid(at + 2) : QString();
      pieces.push_back(std::move(card));
      if (!p.text.isEmpty() || !p.buttons.empty()) pieces.push_back(std::move(p));
      continue;
    }
    if (card.kind == ChatPiece::Kind::Proposals) {
      // The card says what the note listed; the note keeps only what was left out.
      const QString left_out = tr("Left out: %1").arg(QString());
      const qsizetype at = p.text.indexOf(left_out);
      p.text = at >= 0 ? p.text.mid(at) : QString();
      if (!p.text.isEmpty() || !p.buttons.empty()) pieces.push_back(std::move(p));
      pieces.push_back(std::move(card));
      continue;
    }
    pieces.push_back(std::move(p));
  }
  place_finding(live.has_value());
  // Every turn's head: an agent's steps, then what ran and the profile it went to.
  QString by;
  for (std::size_t k = 0; k < pieces.size();) {
    if (pieces[k].kind == ChatPiece::Kind::User) {
      if (const auto it = answered_by.find(k); it != answered_by.end()) by = it->second;
      ++k;
      continue;
    }
    std::size_t head = k, end = k;
    while (end < pieces.size() && pieces[end].kind != ChatPiece::Kind::User) ++end;
    while (head < end && pieces[head].who.isEmpty()) ++head;
    ChatPiece& first = pieces[head < end ? head : k];
    if (!by.isEmpty()) first.who += (first.who.isEmpty() ? QString() : QStringLiteral(" · ")) + by;
    k = end;
  }
  // The messages that wait for this answer to end, each with its way back out.
  for (std::size_t k = 0; k < chat.queued.size(); ++k) {
    ChatPiece next;
    next.kind = ChatPiece::Kind::User;
    next.text = chat.queued[k];
    next.who = tr("Next");
    next.detail = chat.running ? tr("Sends when this answer ends") : tr("Sends next");
    next.buttons.push_back({.text = tr("Don't send this"), .link = QUrl(QStringLiteral("geryon-ai:unqueue/%1").arg(k)), .name = QStringLiteral("AiChatUnqueue"), .icon = QStringLiteral("x")});
    pieces.push_back(std::move(next));
  }
  // Under the last answer, where there's more than one: what the conversation took.
  QString footer;
  if (chat.prompt_tokens > 0 || chat.completion_tokens > 0) {
    qint64 took = 0;
    for (const AiChatEntry& e : chat.entries) {
      if (e.kind == AiChatEntry::Kind::Assistant && e.ms > 0) took += e.ms;
    }
    footer = tr("Thread: %1 tokens").arg(short_count(static_cast<qint64>(chat.prompt_tokens) + chat.completion_tokens)) +
             cost_said(window_, chat.profile, {chat.prompt_tokens, chat.completion_tokens, chat.cached_tokens}) + (took > 0 ? QStringLiteral(" · ") + elapsed(took) : QString());
  }
  chat_view_->show_pieces(pieces, footer, chat.running);
  refresh_state();
  refresh_chips();  // the brief's chip, as the thread has it
  meter_timer_->start();
}

namespace {

/// A ring filled as far as `fraction` (0 to 1), its arc in `tone`: the meter's mark.
QIcon ring(double fraction, const QColor& tone, const QColor& track, qreal dpr) {
  const int px = icon_px(IconSize::Chip);
  QPixmap pm(QSize(px, px) * dpr);
  pm.setDevicePixelRatio(dpr);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  p.setRenderHint(QPainter::Antialiasing);
  const double w = std::max(2.0, px * 3.0 / 14.0);  // a ring three fourteenths of its size thick
  const QRectF r = QRectF(0, 0, px, px).adjusted(w / 2, w / 2, -w / 2, -w / 2);
  p.setPen(QPen(track, w));
  p.drawEllipse(r);
  p.setPen(QPen(tone, w, Qt::SolidLine, Qt::RoundCap));
  const int span = -static_cast<int>(std::lround(std::clamp(fraction, 0.0, 1.0) * 360 * 16));
  if (span != 0) p.drawArc(r, 90 * 16, span);
  return QIcon(pm);
}

}  // namespace

void AiPanel::set_meter_shown(bool shown) {
  meter_shown_ = shown;
  refresh_meter();
}

void AiPanel::count_items(const Front& f) {
  // The C of the functions added, kept while the program is as it was.
  if (f.document == nullptr || !f.document->loaded()) return;
  const std::pair state{f.document->path(), f.document->content_generation()};
  if (state != items_state_) {
    items_state_ = state;
    items_c_.clear();
  }
  for (const program::Function* one : work_.functions_attached(*f.document)) {
    const auto at = static_cast<std::int64_t>(one->entry.offset);
    if (!items_c_.emplace(at, nullptr).second) continue;  // asked for
    QPointer<AiPanel> self(this);
    f.document->decompile(*one, [self, state, at](std::shared_ptr<const DecompiledResult> result) {
      if (self == nullptr || self->items_state_ != state) return;
      self->items_c_[at] = std::move(result);
      self->meter_timer_->start();
    });
  }
}

void AiPanel::refresh_meter() {
  if (meter_ == nullptr) return;
  const Front f = front();
  const program::Function* function = function_attached(f) ? f.function : nullptr;
  // The function's C: kept by its program while it's shown; asked for once otherwise.
  if (function == nullptr || f.document == nullptr || meter_program_ != f.document->path() || meter_entry_ != function->entry) {
    meter_c_.reset();
    meter_program_ = f.document != nullptr ? f.document->path() : QString();
    meter_entry_ = function != nullptr ? std::optional(function->entry) : std::nullopt;
    if (function != nullptr && f.document != nullptr) {
      QPointer<AiPanel> self(this);
      f.document->decompile(*function, [self, path = meter_program_, entry = function->entry](std::shared_ptr<const DecompiledResult> result) {
        if (self == nullptr || self->meter_program_ != path || self->meter_entry_ != entry) return;
        self->meter_c_ = std::move(result);
        self->meter_timer_->start();
      });
    }
  }
  count_items(f);
  const program::AddressSet selection = selection_attached(f) ? f.selection : program::AddressSet{};
  const AiWork::ContextEstimate e = work_.estimate(f.document, function, meter_c_ != nullptr ? meter_c_->function.get() : nullptr, selection, prompt_->toPlainText(), agent_->isChecked(),
                                                   mentions_in(prompt_->toPlainText()), items_c_);
  const int total = e.total();
  // While an agent run goes in the thread: what it has spent of its budget, as the conversation's
  // head says; else what the next message would take of the context window.
  std::optional<AiWork::AgentTurn> run;
  for (const AiWork::AgentTurn& t : work_.agent_turns()) {
    if (t.chat == work_.chat().id) run = t;
  }
  const qint64 shown = run ? run->tokens : total;
  const qint64 of = run ? run->max_tokens : e.window;
  const double fraction = of > 0 ? static_cast<double>(shown) / static_cast<double>(of) : 0;
  const char* tone = budget_token(fraction);
  const ThemeManager* tm = ThemeManager::instance();
  meter_->setIcon(ring(fraction, tm != nullptr ? tm->color(tone) : palette().color(QPalette::Highlight), tm != nullptr ? tm->color("ui.border") : palette().color(QPalette::Mid),
                       devicePixelRatioF()));
  static_cast<GivingButton*>(meter_)->set_words(meter_shown_ ? short_count(shown) : QString());
  if (run) {
    meter_->setToolTip(of > 0 ? tr("This run has spent %1 of its %2-token budget").arg(short_count(shown), short_count(of)) : tr("This run has spent %1 tokens").arg(short_count(shown)));
  } else {
    meter_->setToolTip(of > 0 ? tr("About %1 of %2 tokens go with the message: click for what").arg(short_count(total), short_count(of))
                              : tr("About %1 tokens go with the message: click for what").arg(short_count(total)));
  }
  meter_->setProperty("over", fraction > 1.0);
  if (total != meter_total_ || e.window != meter_window_) {
    meter_total_ = total;
    meter_window_ = e.window;
    Q_EMIT meter_changed();
  }
}

void AiPanel::open_meter() {
  refresh_meter();
  const Front f = front();
  const program::Function* function = function_attached(f) ? f.function : nullptr;
  const program::AddressSet selection = selection_attached(f) ? f.selection : program::AddressSet{};
  const AiWork::ContextEstimate e = work_.estimate(f.document, function, meter_c_ != nullptr ? meter_c_->function.get() : nullptr, selection, prompt_->toPlainText(), agent_->isChecked(),
                                                   mentions_in(prompt_->toPlainText()), items_c_);
  auto* pop = new Popover(meter_);
  pop->setObjectName(QStringLiteral("AiChatMeterPopover"));
  QVBoxLayout* b = pop->padded();
  // What a line of figures says: what it is, how much of how much, and the bar of it.
  const auto measure = [&](const QString& title, qint64 used, qint64 of) {
    auto* line = new QHBoxLayout;
    line->setSpacing(space(Space::L));
    auto* name = new QLabel(title, pop);
    set_text_role(name, TextRole::Strong);
    line->addWidget(name, 1);
    auto* figures = new QLabel(of > 0 ? tr("%1 of %2 tokens").arg(short_count(used), short_count(of)) : tr("%1 tokens").arg(short_count(used)), pop);
    figures->setObjectName(QStringLiteral("AiChatMeterUsed"));
    set_text_role(figures, TextRole::Small);
    figures->setForegroundRole(QPalette::PlaceholderText);
    line->addWidget(figures);
    b->addLayout(line);
    auto* bar = new BudgetBar(pop);
    bar->setObjectName(QStringLiteral("AiChatMeterBar"));
    bar->set(of > 0 ? static_cast<double>(used) / static_cast<double>(of) : 0);
    bar->setVisible(of > 0);
    b->addWidget(bar);
  };
  const auto rule = [&] {
    auto* line = new QFrame(pop);
    line->setObjectName(QStringLiteral("PopoverRule"));
    line->setFrameShape(QFrame::HLine);
    b->addWidget(line);
  };
  // While a run goes, the button says what it has spent: first here too.
  const auto turns = work_.agent_turns();
  if (const auto run = std::ranges::find(turns, work_.chat().id, &AiWork::AgentTurn::chat); run != turns.end()) {
    measure(tr("This run"), run->tokens, run->max_tokens);
    rule();
    measure(tr("Next message"), e.total(), e.window);
  } else {
    measure(tr("Context"), e.total(), e.window);
  }
  auto* rows = new QGridLayout;
  rows->setHorizontalSpacing(space(Space::L));
  rows->setVerticalSpacing(space(Space::XS));
  rows->setColumnStretch(0, 1);
  int row = 0;
  for (const AiWork::ContextPart& part : e.parts) {
    auto* what = new QLabel(part.what, pop);
    what->setObjectName(QStringLiteral("AiChatMeterPart"));
    rows->addWidget(what, row, 0);
    auto* n = new QLabel(short_count(part.tokens), pop);
    n->setForegroundRole(QPalette::PlaceholderText);
    n->setFont(role_font(TextRole::Small, code_font(window_.workspace().store())));
    rows->addWidget(n, row, 1, Qt::AlignRight | Qt::AlignVCenter);
    ++row;
  }
  b->addLayout(rows);
  rule();
  // The thread's scope: how much of the program goes with its messages, each wider than the last.
  auto* scope_row = new QHBoxLayout;
  scope_row->setSpacing(space(Space::M));
  auto* scope_head = new QLabel(tr("Scope"), pop);
  scope_head->setForegroundRole(QPalette::PlaceholderText);
  scope_row->addWidget(scope_head);
  QButtonGroup* scopes = nullptr;
  QWidget* scope = segmented_switch({tr("Selection"), tr("Function"), tr("+ callees"), tr("Program")}, pop, scopes);
  scope->setObjectName(QStringLiteral("AiChatScope"));
  scopes->button(static_cast<int>(work_.chat_scope()))->setChecked(true);
  scopes->button(0)->setToolTip(tr("Only the selection goes with the thread's messages"));
  scopes->button(1)->setToolTip(tr("The function the cursor is in goes too: its signature and C"));
  scopes->button(2)->setToolTip(tr("Its callees' C goes too, as far as the budget goes"));
  scopes->button(3)->setToolTip(tr("The program's overview goes too: its entry points, imports, largest functions and strings"));
  connect(scopes, &QButtonGroup::idClicked, pop, [this, pop](int id) {
    work_.set_chat_scope(static_cast<ChatScope>(id));
    {
      ChatContext with = work_.chat().context;
      with.function_flipped.reset();  // the scope says, for every function
      with.follow = true;
      work_.set_chat_context(std::move(with));
    }
    refresh_chips();
    pop->close();
  });
  scope_row->addWidget(scope);
  scope_row->addStretch(1);
  b->addLayout(scope_row);
  // The project's pinned notes: with every chat message in it.
  rule();
  auto* pinned_head = new QLabel(tr("Pinned to this project's chats"), pop);
  set_text_role(pinned_head, TextRole::Label);
  pinned_head->setForegroundRole(QPalette::PlaceholderText);
  b->addWidget(pinned_head);
  const std::vector<ai::PinnedNote> notes = work_.pinned_notes();
  for (std::size_t k = 0; k < notes.size(); ++k) {
    auto* line = new QHBoxLayout;
    line->setSpacing(space(Space::S));
    auto* mark = new QLabel(pop);
    set_label_icon(mark, "pin", icon_px(IconSize::Chip), "ui.ai");
    line->addWidget(mark, 0, Qt::AlignTop);
    auto* said = new QLabel(pop);
    said->setObjectName(QStringLiteral("AiChatPinnedNote"));
    said->setTextFormat(Qt::RichText);
    said->setWordWrap(true);
    said->setText((notes[k].label.empty() ? QString() : QStringLiteral("<b>%1:</b> ").arg(q(notes[k].label).toHtmlEscaped())) + q(notes[k].text).toHtmlEscaped());
    line->addWidget(said, 1);
    QToolButton* drop = bar_button("x", tr("Unpin this note"), pop);
    drop->setObjectName(QStringLiteral("AiChatUnpinNote"));
    connect(drop, &QToolButton::clicked, pop, [this, pop, k] {
      std::vector<ai::PinnedNote> left = work_.pinned_notes();
      if (k < left.size()) left.erase(left.begin() + static_cast<std::ptrdiff_t>(k));
      if (auto kept = work_.set_pinned_notes(std::move(left)); !kept) notify_error(this, tr("Couldn't unpin it"), q(kept.error().message));
      pop->close();
      open_meter();
    });
    line->addWidget(drop);
    b->addLayout(line);
  }
  auto* add = new QPushButton(icon("plus"), tr("Pin a note…"), pop);
  add->setObjectName(QStringLiteral("AiChatPinNote"));
  add->setProperty("quiet", true);
  add->setProperty("flush", true);
  connect(add, &QPushButton::clicked, pop, [this, pop] {
    pop->close();
    pin_note();
  });
  b->addWidget(add, 0, Qt::AlignLeft);
  pop->open_at(meter_, Qt::AlignRight);
}

void AiPanel::pin_note() {
  Prompt asked;
  asked.title = tr("Pin a note to this project's chats");
  asked.hint = tr("It goes with every chat message in the project, as \"Label: what it says\" (Naming: snake_case; globals start g_).");
  asked.placeholder = tr("Naming: snake_case");
  asked.accept = tr("Pin");
  const std::optional<QString> said = ui::prompt(this, asked);  // the dialog, not the panel's prompt box
  if (!said || said->trimmed().isEmpty()) return;
  ai::PinnedNote note;
  const QString text = said->trimmed();
  const qsizetype colon = text.indexOf(QLatin1Char(':'));
  if (colon > 0 && colon <= 24) {
    note.label = text.left(colon).trimmed().toStdString();
    note.text = text.mid(colon + 1).trimmed().toStdString();
  } else {
    note.text = text.toStdString();
  }
  std::vector<ai::PinnedNote> notes = work_.pinned_notes();
  notes.push_back(std::move(note));
  if (auto kept = work_.set_pinned_notes(std::move(notes)); !kept) notify_error(this, tr("Couldn't pin it"), q(kept.error().message));
}

AiPanel::FailureSaid AiPanel::say_failure(const QString& raw, const AiChat& chat) const {
  FailureSaid out;
  const ai::Profile* p = window_.workspace().ai().profiles().resolve((chat.profile.isEmpty() ? work_.chat_profile() : chat.profile).toStdString());
  const QString name = p != nullptr ? q(p->name) : chat.profile;
  const QString host = p != nullptr ? QUrl(q(p->base_url)).host() : QString();
  out.where = p != nullptr ? name + QStringLiteral(" · ") + q(p->base_url) : name;
  const auto help = [](const QString& text, const char* link, const char* object) {
    return ChatButton{.text = text, .link = QUrl(QLatin1String(link)), .name = QLatin1String(object), .primary = true};
  };
  switch (ai::failure_kind(raw.toStdString())) {
    case ai::FailureKind::KeyRefused:
      out.title = tr("The endpoint refused the key");
      out.help = help(tr("Set key…"), "geryon-ai:key", "AiChatSetKey");
      break;
    case ai::FailureKind::NoModel:
      out.title = p != nullptr ? tr("The endpoint has no model named %1").arg(q(p->model)) : tr("The endpoint doesn't have the model");
      out.help = help(tr("Edit the profile"), "geryon-ai:profiles", "AiChatEditProfile");
      break;
    case ai::FailureKind::RateLimited: out.title = tr("The endpoint is rate-limited: wait a little"); break;
    case ai::FailureKind::Unreachable:
      out.title = host.isEmpty() ? tr("Couldn't reach the endpoint") : tr("Couldn't reach %1").arg(host);
      out.help = help(tr("Edit the profile"), "geryon-ai:profiles", "AiChatEditProfile");
      break;
    case ai::FailureKind::TooLong:
      out.title = tr("Too much for the model's context");
      out.help = help(tr("Trim what's sent…"), "geryon-ai:context", "AiChatTrim");
      break;
    case ai::FailureKind::CutOff:
      out.title = tr("The answer was cut off at its length limit");
      out.help = ChatButton{.text = tr("Answer length…"), .link = QUrl(setting_link(ai::keys::context_answer_tokens.name)), .name = QStringLiteral("AiChatLimitSetting"), .primary = true};
      break;
    case ai::FailureKind::Unavailable: out.title = tr("The endpoint failed"); break;
    case ai::FailureKind::Other: out.title = tr("It failed"); break;
  }
  return out;
}

void AiPanel::say_ending(ChatPiece& p, const AiChatEntry& e, std::size_t index, bool newest) const {
  const AiChat& chat = work_.chat();
  if (p.kind == ChatPiece::Kind::Unshaped) {
    p.detail = tr("This answer came back as text");
    if (newest) {
      p.buttons.push_back({.text = tr("Try again"), .link = QUrl(QStringLiteral("geryon-ai:retry")), .name = QStringLiteral("AiChatRetry"), .icon = QStringLiteral("rotate-ccw")});
      p.buttons.push_back({.text = tr("Use another profile…"), .link = QUrl(QStringLiteral("geryon-ai:other-profile")), .name = QStringLiteral("AiChatOtherProfile")});
    }
    return;
  }
  if (e.ended == QLatin1String("nothing")) {
    p.detail = tr("The model answered with nothing");
    p.text = e.in + e.out > 0 ? tr("%1 in · %2 out.").arg(short_count(e.in), short_count(e.out)) : QString();
    if (newest) p.buttons.push_back({.text = tr("Try again"), .link = QUrl(QStringLiteral("geryon-ai:retry")), .name = QStringLiteral("AiChatRetry"), .icon = QStringLiteral("rotate-ccw")});
    return;
  }
  const bool tokens = e.ended == QLatin1String("tokens"), steps = e.ended == QLatin1String("steps");
  const QString calls = tr("%n tool call(s)", nullptr, static_cast<int>(e.steps));
  const QString spent = short_count(static_cast<qint64>(e.in) + e.out);
  p.detail = tokens ? tr("It stopped at the token budget") : steps ? tr("It stopped at the step limit") : tr("The answer was cut off at its length limit");
  p.text = tokens  ? tr("%1 of %2 tokens after %3.").arg(spent, short_count(e.of), calls)
           : steps ? tr("%1 of %2, and %3 tokens.").arg(e.steps).arg(tr("%n tool call(s)", nullptr, static_cast<int>(e.of)), spent)
                   : tr("It had more to say than one answer may hold.");
  // What it had changed isn't lost: where it is now.
  for (std::size_t k = index + 1; k < chat.entries.size() && chat.entries[k].kind == AiChatEntry::Kind::Note; ++k) {
    const auto run = std::ranges::find(work_.review(), chat.entries[k].changes, &ReviewRun::id);
    if (chat.entries[k].changes.isEmpty() || run == work_.review().end()) continue;
    p.text += QLatin1Char(' ') + (run->items.size() == 1 ? tr("Its change is waiting in Review; nothing was lost.") : tr("Its %1 changes are waiting in Review; nothing was lost.").arg(run->items.size()));
  }
  if (!newest) return;
  p.buttons.push_back({.text = tr("Continue"), .link = QUrl(QStringLiteral("geryon-ai:continue")), .name = QStringLiteral("AiChatContinue"), .primary = true});
  p.buttons.push_back({.text = tokens ? tr("Double the budget and continue") : tr("Double the limit and continue"), .link = QUrl(QStringLiteral("geryon-ai:double/") + e.ended), .name = QStringLiteral("AiChatDouble")});
  p.buttons.push_back({.text = tokens ? tr("Token budget…") : steps ? tr("Step limit…") : tr("Answer length…"),
                       .link = QUrl(setting_link(tokens ? ai::keys::agent_max_tokens.name : steps ? ai::keys::agent_max_steps.name : ai::keys::context_answer_tokens.name)),
                       .name = QStringLiteral("AiChatLimitSetting"),
                       .quiet = true});
}

void AiPanel::double_limit(const QString& which) {
  const bool tokens = which == QLatin1String("tokens"), steps = which == QLatin1String("steps");
  const settings::Key<std::int64_t>& key = tokens ? ai::keys::agent_max_tokens : steps ? ai::keys::agent_max_steps : ai::keys::context_answer_tokens;
  settings::Store& store = window_.workspace().store();
  const std::int64_t was = store.get(key);
  const auto set = [this, &store, &key](std::int64_t to) -> Result<void> {
    if (auto done = store.set(key.name, to, settings::Scope::User); !done) return done;
    return settings::save_scope(store, settings::Scope::User, window_.workspace().config_dir());
  };
  if (auto done = set(was * 2); !done) {
    notify_error(this, tr("Couldn't raise the limit"), q(done.error().message));
    return;
  }
  const QString now = short_count(was * 2);
  notify(this, tokens ? tr("The token budget is now %1").arg(now) : steps ? tr("The step limit is now %1").arg(now) : tr("An answer may now be %1 tokens").arg(now), Tone::Neutral,
         {.undo = [set, was] { (void)set(was); }});
}

bool AiPanel::branch_from(std::size_t entry) {
  const QString from = work_.chat().id;
  if (auto branched = work_.branch(entry); !branched) {
    refuse(q(branched.error().message));
    return false;
  }
  notify(this, tr("Branched to a new thread"), Tone::Success, {.action = tr("Go back"), .act = [this, from] { (void)work_.open_chat(from); }});
  return true;
}

void AiPanel::set_key() {
  AiHost& host = window_.workspace().ai();
  const ai::Profile* p = host.profiles().resolve(work_.chat_profile().toStdString());
  if (p == nullptr) return window_.show_settings_page(QStringLiteral("ai.profiles"));
  const std::string name = p->name;
  if (auto ok = host.keys().available(); !ok) return notify_error(this, tr("Couldn't reach the Secret Service"), q(ok.error().message));
  Prompt asked;
  asked.title = tr("Set the API key for %1?").arg(q(name));
  asked.hint = tr("It's kept in the Secret Service, not in ai.toml.");
  asked.accept = tr("Save key");
  asked.password = true;
  const std::optional<QString> key = ui::prompt(this, asked);
  if (!key || key->isEmpty()) return;
  Result<void> kept = host.keys().store(name, key->toStdString());
  if (kept) {
    ai::Profiles profiles = host.profiles();
    const auto it = std::ranges::find(profiles.profiles, name, &ai::Profile::name);
    if (it != profiles.profiles.end() && it->api_key != "secret:" + name) {
      it->api_key = "secret:" + name;
      kept = host.save_profiles(profiles);
    }
  }
  if (!kept) return notify_error(this, tr("Couldn't keep the key"), q(kept.error().message));
  notify(this, tr("Kept the key for %1").arg(q(name)), Tone::Success, {.action = tr("Try again"), .act = [this] { follow_chat(QUrl(QStringLiteral("geryon-ai:retry"))); }});
}

void AiPanel::refresh_state() {
  const AiChat& chat = work_.chat();
  const std::optional<AiWork::Progress> p = chat.running ? work_.progress(chat.id) : std::nullopt;
  if (!p) {
    state_timer_->stop();
    chat_view_->set_status(chat.running ? tr("Working…") : QString());
    return;
  }
  if (!state_timer_->isActive()) state_timer_->start();
  const QString time = elapsed(QDateTime::currentMSecsSinceEpoch() - p->started);
  QString said = time;
  if (p->writing > 0) {
    // How fast the words come while they do, about four characters a token.
    const double seconds = std::max(1.0, static_cast<double>(p->writing) / 1000.0);
    said = tr("%1 tokens/s · %2").arg(static_cast<int>(std::lround(p->streamed / 4.0 / seconds))).arg(time);
  } else if (p->sent > 0) {
    said = tr("%1 tokens sent · %2").arg(short_count(p->sent), time);
  }
  chat_view_->set_status(said);
}

void AiPanel::follow_chat(const QUrl& link) {
  // The action's answer as its comment, proposed; its graph's question again.
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().section(QLatin1Char('/'), 0, 0) == QLatin1String("keep")) {
    const int id = link.path().section(QLatin1Char('/'), 1, 1).toInt();
    auto kept = work_.keep_answer(id != 0 ? id : work_.chat().answer);
    refuse(kept ? QString() : q(kept.error().message));
    refresh_chat();
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path() == QLatin1String("afresh")) {
    ask_afresh();
    return;
  }
  // A finding kept: a bookmark, or its line's comment, proposed.
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("finding/"))) {
    const QStringList part = link.path().split(QLatin1Char('/'));
    if (part.size() != 4) return;
    auto kept = work_.propose_finding(part[1].toInt(), part[2].toInt(), part[3] == QLatin1String("bookmark"));
    refuse(kept ? QString() : q(kept.error().message));
    refresh_chat();
    return;
  }
  // Branch from here; a suggested question asked.
  // Add to notes: the answer, a section of the program's notes.
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("notes/"))) {
    const AiChat& chat = work_.chat();
    const std::size_t entry = link.path().section(QLatin1Char('/'), 1).toULongLong();
    if (entry < chat.entries.size() && !chat.program.isEmpty()) {
      const QString title = chat.title.isEmpty() ? tr("From the Assistant") : chat.title;
      auto added = work_.add_to_notes(chat.program, title, chat.entries[entry].text, chat.model);
      if (added) {
        notify(this, tr("Added to the notes on %1").arg(chat.program.section(QLatin1Char('/'), -1)), Tone::Success,
               {.action = tr("Open"), .act = [this, program = chat.program] { (void)window_.open_notes(program); }});
      } else {
        notify_error(this, tr("Couldn't add it to the notes"), q(added.error().message));
      }
    }
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("branch/"))) {
    branch_from(link.path().section(QLatin1Char('/'), 1).toULongLong());
    return;
  }
  // Your message again, changed: in the box, in a thread with what was said before it.
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("edit/"))  && link.path().count(QLatin1Char('/')) == 1) {
    const auto& entries = work_.chat().entries;
    const std::size_t at = link.path().section(QLatin1Char('/'), 1).toULongLong();
    if (at >= entries.size() || entries[at].kind != AiChatEntry::Kind::User) return;
    const QString text = entries[at].text;
    std::size_t before = at;
    while (before > 0 && !(entries[before - 1].kind == AiChatEntry::Kind::Assistant && entries[before - 1].history >= 0)) --before;
    const bool agent = agent_->isChecked();
    if (before > 0) {
      if (!branch_from(before - 1)) return;
    } else {
      new_thread();  // it was the first thing said
    }
    (agent ? agent_ : ask_)->setChecked(true);
    prompt_->setPlainText(text);
    prompt_->moveCursor(QTextCursor::End);
    prompt_->setFocus(Qt::OtherFocusReason);
    return;
  }
  // A message that waits, taken back out.
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("unqueue/"))) {
    work_.unqueue(link.path().section(QLatin1Char('/'), 1).toULongLong());
    return;
  }
  // From where it stopped at a limit: on, as it is or with the limit twice what it was.
  if (link.scheme() == QLatin1String("geryon-ai") && (link.path() == QLatin1String("continue") || link.path().startsWith(QLatin1String("double/")))) {
    if (link.path().startsWith(QLatin1String("double/"))) double_limit(link.path().section(QLatin1Char('/'), 1));
    auto on = work_.carry_on();
    refuse(on ? QString() : q(on.error().message));
    refresh_chat();
    return;
  }
  // What helps a failure: the key, the profile; what goes with the message.
  if (link.scheme() == QLatin1String("geryon-ai") && link.path() == QLatin1String("profiles")) {
    window_.show_settings_page(QStringLiteral("ai.profiles"));
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path() == QLatin1String("key")) {
    set_key();
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path() == QLatin1String("context")) {
    open_meter();
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path() == QLatin1String("other-profile")) {
    fill_profiles();
    profile_->showMenu();
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("follow/"))) {
    const auto& entries = work_.chat().entries;
    const auto said = std::ranges::find(entries.rbegin(), entries.rend(), AiChatEntry::Kind::Assistant, &AiChatEntry::kind);
    const qsizetype k = link.path().section(QLatin1Char('/'), 1).toInt();
    if (said == entries.rend() || k < 0 || k >= said->follow_ups.size()) return;
    send_text(QString(said->follow_ups[k]), false);
    return;
  }
  // Ask again (on another profile).
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().section(QLatin1Char('/'), 0, 0) == QLatin1String("retry")) {
    const auto& entries = work_.chat().entries;
    const auto asked = std::ranges::find_if(entries.rbegin(), entries.rend(), [](const AiChatEntry& e) { return e.kind == AiChatEntry::Kind::User && e.steer < 0; });
    auto again = work_.retry(link.path().section(QLatin1Char('/'), 1), asked != entries.rend() ? mentions_in(asked->text) : std::vector<AiWork::Mention>{});
    refuse(again ? QString() : q(again.error().message));
    refresh_chat();
    return;
  }
  // A card's Accept and Reject: its ticked changes, as Review's would.
  if (link.scheme() == QLatin1String("geryon-ai") && (link.path().startsWith(QLatin1String("accept/")) || link.path().startsWith(QLatin1String("reject/")))) {
    const QString run = link.path().section(QLatin1Char('/'), 1);
    const auto it = std::ranges::find(work_.review(), run, &ReviewRun::id);
    if (it == work_.review().end()) return;
    std::vector<int> items;
    for (std::size_t k = 0; k < it->items.size(); ++k) {
      if (it->items[k].proposal.checked) items.push_back(static_cast<int>(k));
    }
    if (items.empty() && it->items.size() == 1) items.push_back(0);  // shown whole, with no box to tick
    if (link.path().startsWith(QLatin1String("accept/"))) {
      if (auto accepted = work_.accept(run, items); !accepted) notify_error(this, tr("Couldn't accept them"), q(accepted.error().message));
    } else {
      work_.reject(run, items);
    }
    refresh_chat();
    return;
  }
  // A card's Review: Review's Waiting, at its run.
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("review/"))) {
    if (Assistant* assistant = window_.ai_commands().assistant()) {
      assistant->waiting()->show_run(link.path().mid(7));
      assistant->show_section(Assistant::Section::Review);
      assistant->show_review(Assistant::ReviewPage::Waiting);
    }
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("undo/"))) {
    // What a run applied without review, put back as one step: what still stands of it.
    const std::string run = link.path().mid(5).toStdString();
    const std::shared_ptr<ProgramDocument> document = open_document(work_.chat().program);
    if (document == nullptr) {
      const QString program = work_.chat().program;
      notify(this, tr("Open %1 to undo its changes").arg(program.section(QLatin1Char('/'), -1)), Tone::Neutral, {.action = tr("Open"), .act = [this, program] { window_.open_program(program); }});
    } else {
      std::vector<std::pair<program::Address, std::string>> items;
      for (const auto& [at, records] : document->listing().provenance_records().all()) {
        for (const auto& [about, record] : records) {
          if (record.ai && record.run == run) items.emplace_back(at, about);
        }
      }
      const changeset::ChangeSet undo = ai::revert_changeset(document->listing(), items, "Undo AI Changes");
      if (undo.items.empty()) {
        notify_refusal(this, tr("There's nothing kept to put back"));
      } else if (auto done = document->apply_changeset(undo); !done) {
        notify_error(this, tr("Couldn't undo its changes"), q(done.error().message));
      }
    }
    refresh_chat();
    return;
  }
  // A structure's Edit: defined as proposed, then its editor.
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("edit/"))) {
    const QStringList parts = link.path().split(QLatin1Char('/'));
    if (parts.size() == 3) {
      const auto run = std::ranges::find(work_.review(), parts[1], &ReviewRun::id);
      const QString program = run != work_.review().end() ? run->program : QString();
      auto made = work_.define_first(parts[1], parts[2].toInt());
      if (!made) {
        notify_error(this, tr("Couldn't define it"), q(made.error().message));
      } else if (const std::shared_ptr<ProgramDocument> doc = open_document(program)) {
        window_.open_type_editor(doc.get(), nullptr, *made);
      }
      refresh_chat();
    }
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("again/"))) {
    const std::size_t index = link.path().mid(6).toULong();
    const AiChat& chat = work_.chat();
    if (index < chat.kept.size()) {
      const auto [document, ignored] = in_front(window_);
      (void)ignored;
      if (auto again = work_.review_again(q(chat.kept[index].run), document); !again) notify_error(this, tr("Couldn't send them to Review again"), q(again.error().message));
      refresh_chat();
    }
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("ask/"))) {
    const QStringList parts = link.path().split(QLatin1Char('/'));
    if (parts.size() == 3) {
      const ai::ExternalTools::Answer answer = parts[2] == QLatin1String("once")     ? ai::ExternalTools::Answer::Once
                                               : parts[2] == QLatin1String("always") ? ai::ExternalTools::Answer::Always
                                                                                     : ai::ExternalTools::Answer::Deny;
      work_.answer_ask(parts[1].toInt(), answer);
    }
    return;
  }
  if (link.scheme() == QLatin1String("geryon-ai") && link.path().startsWith(QLatin1String("nav/"))) {
    const std::size_t index = link.path().mid(4).toULong();
    const AiChat& chat = work_.chat();
    if (index < chat.entries.size() && !chat.entries[index].navigate.isEmpty()) {
      nlohmann::json action = nlohmann::json::parse(chat.entries[index].navigate.toStdString(), nullptr, false);
      if (action.is_object()) {
        action["program"] = chat.program.toStdString();
        if (auto done = navigate(action); !done) notify(this, q(done.error().message));
      }
    }
    return;
  }
  if (open_setting_link(window_, link)) return;
  // A triage's card: its brief, as a tab.
  if (link.scheme() == QLatin1String("geryon-ai") && link.path() == QLatin1String("brief")) {
    const QString program = !work_.chat().program.isEmpty() ? work_.chat().program : (in_front(window_).first != nullptr ? in_front(window_).first->path() : QString());
    if (!program.isEmpty()) window_.open_brief(program);
    return;
  }
  // A citation: its lines, gone to and lit.
  if (link.scheme() == QLatin1String("geryon-cite")) {
    light(link, true);
    return;
  }
  // A type's chip: the type editor.
  if (link.scheme() == QLatin1String("geryon-type")) {
    if (const std::shared_ptr<ProgramDocument> document = open_document(work_.chat().program); document != nullptr && document->loaded()) {
      window_.open_type_editor(document.get(), nullptr, link.path().toLongLong());
    } else if (const QString program = work_.chat().program; !program.isEmpty()) {
      notify(this, tr("%1 isn't open, where the type is").arg(program.section(QLatin1Char('/'), -1)), Tone::Neutral,
             {.action = tr("Open"), .act = [this, program] { window_.open_program(program); }});
    }
    return;
  }
  if (link.scheme() != QLatin1String("geryon")) return;
  const QString program = work_.chat().program;
  if (program.isEmpty() || !reveal(window_, program, link.path().toStdString())) {
    notify(this, tr("Open %1 to go to %2").arg(program.section(QLatin1Char('/'), -1), link.path()), Tone::Neutral,
           {.action = tr("Open"), .act = [this, program] { window_.open_program(program); }});
  }
}

struct AiPanel::Names {
  QString program;
  std::size_t places = 0;  ///< how many it was read from: read again when they change
  QHash<QString, std::pair<answer::Entity, program::Address>> symbols;  ///< by full and short name
  QHash<QString, program::Address> strings;
};

answer::Named AiPanel::name_of(const QString& words, bool quoted) {
  using answer::Entity;
  const QString program = work_.chat().program;
  const std::shared_ptr<ProgramDocument> document = program.isEmpty() ? in_front(window_).first : open_document(program);
  if (document == nullptr || !document->loaded()) return {};
  const listing::ListingModel& model = document->listing();
  const auto& places = model.places();
  if (names_ == nullptr || names_->program != document->path() || names_->places != places.size()) {
    names_ = std::make_shared<Names>();
    names_->program = document->path();
    names_->places = places.size();
    for (const listing::ListingModel::Place& place : places) {
      const QString name = q(place.name);
      if (place.kind == listing::ListingModel::Place::Kind::String) {
        names_->strings.insert(name, place.address);
        continue;
      }
      const Entity e = place.kind == listing::ListingModel::Place::Kind::Label ? Entity::Label : Entity::Function;
      names_->symbols.insert(name, {e, place.address});
      if (const qsizetype colons = name.lastIndexOf(QStringLiteral("::")); colons >= 0 && !names_->symbols.contains(name.mid(colons + 2))) {
        names_->symbols.insert(name.mid(colons + 2), {e, place.address});
      }
    }
  }
  const auto to = [](program::Address a) { return QStringLiteral("geryon:") + q(program::ghidra_address_string(a)); };
  if (quoted) {
    if (const auto it = names_->strings.find(words); it != names_->strings.end()) return {Entity::String, to(*it)};
    return {};
  }
  // An address.
  static const QRegularExpression hex(QStringLiteral("^(?:0x)?[0-9a-fA-F]{6,16}$"));
  if (hex.match(words).hasMatch()) {
    const QString digits = words.startsWith(QLatin1String("0x")) ? words.mid(2) : words;
    if (const std::optional<program::Address> a = model.find(digits.toStdString())) return {Entity::Address, to(*a)};
    return {};
  }
  if (const auto it = names_->symbols.find(words); it != names_->symbols.end()) return {it->first, to(it->second)};
  // A type of the program's own: a structure, union, enum, typedef or function definition.
  if (const program::DataTypeRecord* t = model.types().listed_named(words.toStdString())) {
    using program::TypeKind;
    if (t->kind == TypeKind::Composite || t->kind == TypeKind::Enum || t->kind == TypeKind::Typedef || t->kind == TypeKind::FunctionDef) {
      return {Entity::Type, QStringLiteral("geryon-type:%1").arg(t->id)};
    }
  }
  // A variable of the function the thread was last about.
  const auto& entries = work_.chat().entries;
  for (auto e = entries.rbegin(); e != entries.rend(); ++e) {
    if (e->function.isEmpty()) continue;
    const auto it = names_->symbols.find(e->function);
    const program::Function* f = it != names_->symbols.end() ? model.function_at(it->second) : nullptr;
    if (f == nullptr) break;
    const std::string wanted = words.toStdString();
    const auto named = [&](const program::Variable& v) { return v.name == wanted; };
    if (std::ranges::any_of(f->params, named) || std::ranges::any_of(f->locals, named)) return {Entity::Variable, to(f->entry)};
    break;
  }
  return {};
}

std::vector<AiPanel::SentC> AiPanel::sent_c() const {
  // "Function NAME at ENTRY", then its C in a fence, each line after its address where the
  // prompt gave them.
  static const QRegularExpression head(QStringLiteral("^Function (\\S+) at (\\S+)$"), QRegularExpression::MultilineOption);
  static const QRegularExpression addressed(QStringLiteral("^([0-9a-fA-F]{4,16})  "));
  std::vector<SentC> out;
  const nlohmann::json& history = work_.chat().history;
  for (auto m = history.rbegin(); m != history.rend(); ++m) {
    if (json_field(*m, "role", "") != "user") continue;
    const QString content = q(json_field(*m, "content", ""));
    const qsizetype c_at = content.indexOf(QStringLiteral("\nDecompiled C"));
    if (c_at < 0) continue;
    const qsizetype open = content.indexOf(QStringLiteral("```c\n"), c_at);
    const qsizetype close = open < 0 ? -1 : content.indexOf(QStringLiteral("\n```"), open + 5);
    if (close < 0) continue;
    SentC c;
    c.lines = content.mid(open + 5, close - open - 5).split(QLatin1Char('\n'));
    c.addresses.resize(static_cast<std::size_t>(c.lines.size()));
    qsizetype column = 0;  // the addresses', with the gap after it
    for (qsizetype i = 0; i < c.lines.size(); ++i) {
      if (const QRegularExpressionMatch a = addressed.match(c.lines[i]); a.hasMatch()) {
        c.addresses[static_cast<std::size_t>(i)] = a.captured(1);
        column = std::max(column, a.capturedLength());
      }
    }
    // A line without an address has spaces in its place: they aren't the C's either.
    for (qsizetype i = 0; i < c.lines.size(); ++i) {
      qsizetype before = column;
      if (c.addresses[static_cast<std::size_t>(i)].isEmpty()) {
        const auto words = std::ranges::find_if(c.lines[i], [](QChar ch) { return ch != QLatin1Char(' '); });
        before = std::min<qsizetype>(column, words - c.lines[i].begin());
      }
      c.lines[i].remove(0, before);
    }
    // The last head before the C: the function it is.
    for (auto it = head.globalMatch(content.left(c_at)); it.hasNext();) {
      const QRegularExpressionMatch h = it.next();
      c.function = h.captured(1);
      c.entry = h.captured(2);
    }
    out.push_back(std::move(c));
  }
  return out;
}

std::optional<answer::CodeFrom> AiPanel::code_from(const QString& code) const {
  for (const SentC& c : sent_c()) {
    const std::optional<std::vector<int>> found = answer::lines_in(code, c.lines);
    if (!found) continue;
    answer::CodeFrom from;
    from.lines = *found;
    from.function = c.function;
    // Go to: the first line's own address, else the nearest one before it, else the function's.
    const auto first = std::ranges::find_if(from.lines, [](int n) { return n > 0; });
    QString at;
    for (int i = first != from.lines.end() ? *first - 1 : -1; i >= 0 && at.isEmpty(); --i) at = c.addresses[static_cast<std::size_t>(i)];
    if (at.isEmpty()) at = c.entry;
    if (!at.isEmpty()) from.target = QStringLiteral("geryon:") + at;
    return from;
  }
  return std::nullopt;
}

void AiPanel::shape_card(ChatPiece& card, const ReviewRun& run) const {
  if (run.items.empty()) return;
  const auto all = [&](const auto& is) { return std::ranges::all_of(run.items, [&](const ReviewRun::Item& i) { return is(i.proposal.kind); }); };
  const std::shared_ptr<ProgramDocument> document = open_document(run.program.isEmpty() ? work_.chat().program : run.program);
  // A function's tags: every one, as chips; those new to the program marked.
  const bool one_place = std::ranges::all_of(run.items, [&](const ReviewRun::Item& i) { return i.proposal.where == run.items.front().proposal.where; });
  if (one_place && all([](const std::string& k) { return k == "Add tag"; })) {
    card.shape = QStringLiteral("tags");
    card.changes = card_changes(run, run.items.size());
    std::set<std::string> known;
    if (document != nullptr) {
      if (auto tags = document->program().function_tags()) {
        for (const program::FunctionTag& t : *tags) known.insert(t.name);
      }
    }
    for (ChatChange& c : card.changes) c.fresh = !known.contains(c.proposed.toStdString());
    const auto ticked = std::ranges::count_if(run.items, [](const ReviewRun::Item& i) { return i.proposal.checked; });
    for (ChatButton& b : card.buttons) {
      if (b.name == QLatin1String("AiChatAccept")) b.text = tr("Add %1").arg(ticked);
    }
    return;
  }
  // A structure: its C, each field's offset; what it retypes; the bytes no field covers.
  if (run.items.size() == 1 && run.items.front().proposal.kind == "Define structure") {
    const ai::Proposal& p = run.items.front().proposal;
    const auto define = std::ranges::find(p.before, std::string("type_define"), &changeset::Item::op);
    if (define == p.before.end()) {
      // Defined already (Edit): its C as it stands; Accept retypes with it.
      const QString proposed = q(p.proposed);
      const QString name = proposed.startsWith(QLatin1String("struct ")) ? proposed.mid(7).section(QLatin1Char(' '), 0, 0) : QString();
      const program::DataTypeRecord* t = document != nullptr && !name.isEmpty() ? document->listing().types().listed_named(name.toStdString()) : nullptr;
      if (t != nullptr) {
        card.shape = QStringLiteral("code");
        card.text = tr("Structure · %1").arg(name);
        for (const QString& line : q(program::plain_text(program::type_as_c(document->listing().types(), t->id))).split(QLatin1Char('\n'))) {
          if (!line.isEmpty()) card.code.push_back({line});
        }
      }
      card.detail = tr("Defined for editing: Accept retypes %1 with it as it stands").arg(q(p.where).section(QStringLiteral(": "), -1));
      return;
    }
    card.buttons.insert(card.buttons.begin() + std::min<std::ptrdiff_t>(1, static_cast<std::ptrdiff_t>(card.buttons.size())),
                        {.text = tr("Edit"), .link = QUrl(QStringLiteral("geryon-ai:edit/%1/0").arg(run.id)), .name = QStringLiteral("AiChatEditType")});
    const changeset::Value* path = define->get("path");
    const changeset::Value* members = define->get("members");
    if (path == nullptr || path->as_text() == nullptr || members == nullptr || members->as_list() == nullptr) return;
    const QString name = q(*path->as_text()).section(QLatin1Char('/'), -1);
    card.text = tr("Structure · %1").arg(name);
    const int pointer = document != nullptr ? document->program().pointer_size() : 8;
    // The size of a field's type where it's plain to see; nullopt where it isn't.
    const auto size_of = [pointer](const std::string& type) -> std::optional<std::int64_t> {
      if (type.find('*') != std::string::npos) return pointer;
      static const std::map<std::string, std::int64_t> plain = {{"char", 1}, {"uchar", 1}, {"byte", 1}, {"bool", 1}, {"undefined1", 1}, {"int8_t", 1}, {"uint8_t", 1},
                                                                {"short", 2}, {"ushort", 2}, {"word", 2}, {"undefined2", 2}, {"int16_t", 2}, {"uint16_t", 2},
                                                                {"int", 4}, {"uint", 4}, {"dword", 4}, {"float", 4}, {"undefined4", 4}, {"int32_t", 4}, {"uint32_t", 4},
                                                                {"longlong", 8}, {"ulonglong", 8}, {"qword", 8}, {"double", 8}, {"undefined8", 8}, {"int64_t", 8}, {"uint64_t", 8}};
      if (const auto it = plain.find(type); it != plain.end()) return it->second;
      return std::nullopt;
    };
    card.shape = QStringLiteral("code");
    // As the type's C is written once it's there (type_as_c()).
    card.code.push_back({QStringLiteral("struct %1 {").arg(name)});
    const changeset::Value* length = define->get("length");
    const std::optional<std::int64_t> end = length != nullptr ? length->as_int() : std::nullopt;
    int digits = 2;
    for (std::int64_t l = end.value_or(1); l > 0xff; l >>= 4) ++digits;
    const auto offset_of = [digits](std::int64_t at) { return QStringLiteral("0x%1").arg(at, digits, 16, QLatin1Char('0')); };
    std::optional<std::int64_t> covered = 0;  // the end of the fields so far, where it's known
    // The bytes no field covers, up to the next.
    const auto gap = [&](std::int64_t to) {
      if (!covered || to <= *covered) return;
      card.code.push_back({QStringLiteral("    /* %1 */ // %2 undefined bytes").arg(offset_of(*covered)).arg(to - *covered)});
      card.warnings << (to - *covered == 1 ? tr("+0x%1 is never touched").arg(*covered, 0, 16) : tr("+0x%1 to +0x%2 are never touched").arg(*covered, 0, 16).arg(to - 1, 0, 16));
    };
    for (const changeset::Value& m : *members->as_list()) {
      const changeset::Value* offset = m.find("offset");
      const changeset::Value* type = m.find("type");
      const changeset::Value* field = m.find("name");
      if (offset == nullptr || !offset->as_int() || type == nullptr || type->as_text() == nullptr || field == nullptr || field->as_text() == nullptr) continue;
      const std::int64_t at = *offset->as_int();
      gap(at);
      const std::optional<std::int64_t> size = size_of(*type->as_text());
      covered = size ? std::optional(at + *size) : std::nullopt;
      // "char *text": the stars with the name.
      QString of = q(*type->as_text()).simplified(), called = q(*field->as_text());
      while (of.endsWith(QLatin1Char('*'))) {
        of = of.chopped(1).trimmed();
        called.prepend(QLatin1Char('*'));
      }
      QString line = QStringLiteral("    /* %1%2 */ %3 %4;").arg(offset_of(at), size ? QStringLiteral(" %1").arg(*size) : QString(), of, called);
      if (const changeset::Value* comment = m.find("comment"); comment != nullptr && comment->as_text() != nullptr && !comment->as_text()->empty()) {
        line += QStringLiteral(" // ") + q(*comment->as_text()).section(QLatin1Char('\n'), 0, 0);
      }
      card.code.push_back({line});
    }
    if (end) gap(*end);
    card.code.push_back({end ? QStringLiteral("}; /* size %1 */").arg(*end) : QStringLiteral("};")});
    const QString where = q(p.where);
    card.detail = tr("Applying it retypes %1 (now %2) as %3 *").arg(where.section(QStringLiteral(": "), -1), q(p.now), name) +
                  (where.contains(QStringLiteral(": ")) ? tr(" in %1").arg(where.section(QStringLiteral(": "), 0, 0)) : QString());
    return;
  }
  // Comments: the C they're about, each comment as ghost text where it'll land, a few lines round
  // each; rows where the C isn't in the thread.
  if (all([](const std::string& k) { return k.ends_with("comment"); })) {
    const auto digits = [](QString a) {
      a = a.trimmed().toLower();
      if (const qsizetype colon = a.lastIndexOf(QLatin1Char(':')); colon >= 0) a = a.mid(colon + 1);
      if (a.startsWith(QLatin1String("0x"))) a = a.mid(2);
      while (a.size() > 1 && a.front() == QLatin1Char('0')) a.remove(0, 1);
      return a;
    };
    std::map<QString, std::vector<const ai::Proposal*>> by_line;
    for (const ReviewRun::Item& i : run.items) by_line[digits(i.at.isEmpty() ? q(program::ghidra_address_string(i.proposal.at)) : i.at)].push_back(&i.proposal);
    for (const SentC& c : sent_c()) {
      // The statement each comment's address starts.
      std::vector<std::size_t> marked;
      for (std::size_t k = 0; k < c.addresses.size(); ++k) {
        if (!c.addresses[k].isEmpty() && by_line.contains(digits(c.addresses[k]))) marked.push_back(k);
      }
      if (marked.empty()) continue;
      constexpr std::size_t kAround = 2;
      std::set<std::size_t> shown;
      for (const std::size_t k : marked) {
        for (std::size_t j = k > kAround ? k - kAround : 0; j <= k + kAround && j < static_cast<std::size_t>(c.lines.size()); ++j) shown.insert(j);
      }
      card.shape = QStringLiteral("code");
      std::optional<std::size_t> last;
      for (const std::size_t j : shown) {
        if (last && j > *last + 1) card.code.push_back({QStringLiteral("    ⋯"), true});
        last = j;
        const QString line = c.lines[static_cast<qsizetype>(j)];
        const auto at = c.addresses[j].isEmpty() ? by_line.end() : by_line.find(digits(c.addresses[j]));
        QString eol, note;
        if (at != by_line.end()) {
          for (const ai::Proposal* p : at->second) {
            const QString left = p->checked || card.total == 1 ? QString() : p->warning.empty() ? tr("%1% sure: not ticked").arg(p->confidence) : tr("not ticked: it %1").arg(q(p->warning));
            if (p->kind == "EOL comment") {
              eol = QStringLiteral("// ") + q(p->proposed);
              note = left;
            } else {
              const QString lead = QString(line.size() - line.trimmed().size(), QLatin1Char(' '));
              for (const QString& said : q(p->proposed).split(QLatin1Char('\n'))) card.code.push_back({lead + QStringLiteral("// ") + said, true});
              card.code.back().note = left;
            }
          }
        }
        ChatCodeLine code{line};
        code.after = eol;
        code.note = note;
        card.code.push_back(std::move(code));
      }
      return;
    }
  }
}

std::optional<QString> AiPanel::excerpt(const QStringList& addresses) const {
  const auto digits = [](QString a) {
    a = a.trimmed().toLower();
    if (a.startsWith(QLatin1String("0x"))) a = a.mid(2);
    while (a.size() > 1 && a.front() == QLatin1Char('0')) a.remove(0, 1);
    return a;
  };
  QStringList wanted;
  for (const QString& a : addresses) wanted << digits(a);
  for (const SentC& c : sent_c()) {
    QStringList out;
    bool in = false;  // in a statement whose first line was wanted
    for (qsizetype i = 0; i < c.lines.size(); ++i) {
      const QString& at = c.addresses[static_cast<std::size_t>(i)];
      if (!at.isEmpty()) in = wanted.contains(digits(at));
      if (in && !c.lines[i].trimmed().isEmpty()) out << c.lines[i];
    }
    if (!out.isEmpty()) return out.join(QLatin1Char('\n'));
  }
  return std::nullopt;
}

void AiPanel::light(const QUrl& cite, bool go) {
  const QStringList at = cite.path().split(QLatin1Char(','), Qt::SkipEmptyParts);
  if (at.isEmpty()) return;
  const QString program = work_.chat().program;
  const std::shared_ptr<ProgramDocument> document = program.isEmpty() ? in_front(window_).first : open_document(program);
  if (document == nullptr || !document->loaded()) return;
  if (go) reveal(window_, document->path(), at.front().toStdString());
  // The window's decompiler, where it shows the function: its lines marked.
  const auto a = changeset::parse_address(document->program(), at.front().toStdString());
  if (!a) return;
  for (EditorTab* tab : window_.editor().all_tabs()) {
    if (auto* decompiler = dynamic_cast<DecompilerTab*>(tab); decompiler != nullptr && decompiler->view() != nullptr) decompiler->view()->mark_address(*a);
  }
}

void AiPanel::peek_at(const QUrl& url) {
  if (url.scheme() != QLatin1String("geryon")) return;  // a type has no card yet
  const QString program = work_.chat().program;
  const std::shared_ptr<ProgramDocument> document = program.isEmpty() ? in_front(window_).first : open_document(program);
  if (document == nullptr || !document->loaded()) return;
  const auto at = changeset::parse_address(document->program(), url.path().toStdString());
  if (!at) return;
  if (peek_card_ == nullptr || peek_program_ != document->path()) {
    delete peek_card_;
    peek_card_ = new HoverPopup(window_.workspace().store(), document->listing(), this);
    peek_card_->setObjectName(QStringLiteral("AiChatPeek"));
    peek_program_ = document->path();
    const auto go = [this](program::Address a) { reveal(window_, peek_program_, program::ghidra_address_string(a)); };
    connect(peek_card_, &HoverPopup::go_wanted, this, go);
    connect(peek_card_, &HoverPopup::references_wanted, this, [this, go](program::Address a) {
      go(a);
      window_.program_panels().show_references_to(a);
    });
  }
  if (!peek_card_->show_function(*at, QCursor::pos())) peek_card_->show_listing(*at, QCursor::pos());
}

void AiPanel::show_answer(int id) {
  if (const AiAnswer* a = work_.answer(id); a != nullptr && !a->thread.isEmpty() && a->thread != work_.chat().id) {
    if (auto opened = work_.open_chat(a->thread); !opened) notify_error(this, tr("Couldn't open its thread"), q(opened.error().message));
  }
  show_chat();
}

int AiPanel::shown() const { return work_.chat().answer; }

QString AiPanel::text() const {
  const AiAnswer* a = work_.answer(work_.chat().answer);
  return a != nullptr ? a->text : QString();
}

QString AiPanel::about() const {
  const AiAnswer* a = work_.answer(work_.chat().answer);
  if (a == nullptr) return {};
  QStringList about;
  if (!a->model.isEmpty()) about << tr("%1 on %2").arg(a->model, a->profile);
  // From the answers kept: nothing was sent for it.
  if (a->cached) about << (a->asked.isEmpty() ? tr("kept from before: nothing was sent") : tr("kept from %1: nothing was sent").arg(a->asked));
  if (a->prompt_tokens > 0 || a->completion_tokens > 0) {
    about << tr("%1 tokens in, %2 out").arg(a->prompt_tokens).arg(a->completion_tokens) + (a->cached_tokens > 0 ? tr(" (%1 cached)").arg(a->cached_tokens) : QString()) +
                 cost_said(window_, a->profile, {a->prompt_tokens, a->completion_tokens, a->cached_tokens});
  }
  if (!a->truncated.isEmpty()) about << tr("left out to fit: %1").arg(a->truncated.join(QStringLiteral(", ")));
  if (!a->dropped.isEmpty()) about << tr("left out of the answer: %1").arg(a->dropped.join(QStringLiteral("; ")));
  if (a->state == AiAnswer::State::Failed || a->state == AiAnswer::State::Stopped) about << state_text(*a) + (a->error.isEmpty() ? QString() : QStringLiteral(": ") + a->error);
  return about.join(QStringLiteral(" · "));
}

bool AiPanel::ask_afresh() {
  auto again = work_.ask_afresh(work_.chat().answer);
  if (!again) {
    refuse(q(again.error().message));
    return false;
  }
  show_answer(*again);
  return true;
}

// --- The Review panel ------------------------------------------------------------------------

namespace {

/// Review's chips, in their order: a kind each, All first.
constexpr std::array kKinds{ReviewKind::All, ReviewKind::Name, ReviewKind::Type, ReviewKind::Comment, ReviewKind::Other};

/// "4 min ago" for an ISO time; none for what doesn't read as one.
QString time_ago(const QString& iso) {
  return ago_text(QDateTime::fromString(iso, Qt::ISODate));
}

}  // namespace

ReviewPanel::ReviewPanel(AiWork& work, MainWindow& window, QWidget* parent) : QWidget(parent), work_(work), window_(window) {
  setObjectName(QStringLiteral("ReviewPanel"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  // Chips: by kind, by confidence, and by run while more than one waits.
  QHBoxLayout* chips = bar_layout();
  auto* by_kind = new QWidget(this);
  QLayout* kinds = flow_layout(by_kind);
  kinds->setSpacing(space(Space::XS));
  kinds_ = new QButtonGroup(this);
  kinds_->setExclusive(true);
  for (int k = 0; k < static_cast<int>(kKinds.size()); ++k) {
    auto* chip = new ChipButton(QString(), {}, by_kind);
    chip->setObjectName(QStringLiteral("ReviewKind%1").arg(k));
    kinds_->addButton(chip, k);
    kinds->addWidget(chip);
  }
  kinds_->button(0)->setChecked(true);
  connect(kinds_, &QButtonGroup::idClicked, this, [this] { refresh(); });
  chips->addWidget(by_kind, 1);
  // Expand: review as a tab, the function beside; it shows what's shown here.
  QToolButton* expand = bar_button("maximize-2", tr("Open review as a tab, the function beside the proposals"), this);
  expand->setObjectName(QStringLiteral("ReviewExpand"));
  connect(expand, &QToolButton::clicked, this, [this] { window_.open_review_tab()->show_only(filter()); });
  chips->addWidget(expand, 0, Qt::AlignTop);
  layout->addLayout(chips);
  // Under them: how sure, and which run while more than one waits.
  auto* more_chips = new QHBoxLayout;
  set_bar_metrics(more_chips);
  more_chips->setSpacing(space(Space::XS));
  more_chips->setContentsMargins(metrics::bar_margin, 0, metrics::bar_margin, metrics::bar_margin);
  auto* run_chip = new ChipButton(QString(), "layers", this);
  run_chip_ = run_chip;
  run_chip_->setObjectName(QStringLiteral("ReviewRunChip"));
  auto* runs_menu = new ItemMenu(run_chip_);
  run_chip->set_menu(runs_menu);
  connect(runs_menu, &QMenu::aboutToShow, this, [this, runs_menu] {
    QMenu* menu = runs_menu;
    menu->clear();
    const auto pick = [this](const QString& id) {
      run_filter_ = id;
      refresh();
    };
    QAction* all = menu->addAction(tr("All runs"), this, [pick] { pick(QString()); });
    all->setCheckable(true);
    all->setChecked(run_filter_.isEmpty());
    menu->addSeparator();
    for (const ReviewRun& run : work_.review()) {
      QAction* a = menu->addAction(run.title, this, [pick, id = run.id] { pick(id); });
      a->setToolTip(run.source);
      a->setCheckable(true);
      a->setChecked(run.id == run_filter_);
    }
  });
  sure_ = new ChipButton(tr("≥ %1%").arg(sure_from()), "sliders-horizontal", this);
  sure_->setObjectName(QStringLiteral("ReviewSure"));
  sure_->setToolTip(tr("Only what the model is at least this sure of"));
  connect(sure_, &QAbstractButton::toggled, this, [this] { refresh(); });
  more_chips->addWidget(sure_);
  more_chips->addWidget(run_chip_);
  more_chips->addStretch(1);
  layout->addLayout(more_chips);
  // What decides, under the list: a sidebar's width holds it.
  accept_ = new QPushButton(accept_mark(this), tr("Accept"), this);
  accept_->setObjectName(QStringLiteral("ReviewAccept"));
  accept_->setProperty("tone", QStringLiteral("ai"));
  accept_->setToolTip(tr("Accept the ticked proposals"));
  reject_ = new QPushButton(tr("Reject"), this);
  reject_->setObjectName(QStringLiteral("ReviewReject"));
  reject_->setToolTip(tr("Reject the ticked proposals: kept in Rejected, to restore"));
  auto* decide = new QHBoxLayout;
  set_bar_metrics(decide);
  decide->addWidget(accept_, 1);
  decide->addWidget(reject_);
  // MCP clients' drafts still being written: taken early, they come here now.
  // Its own row, hidden with them: its margin left a gap under the bar.
  drafts_row_ = new QWidget(this);
  drafts_row_->hide();
  QHBoxLayout* drafts = bar_layout(drafts_row_);
  drafts->setContentsMargins(metrics::bar_margin, 0, metrics::bar_margin, metrics::bar_margin);
  drafts_ = new QLabel(drafts_row_);
  drafts_->setObjectName(QStringLiteral("ReviewDrafts"));
  take_drafts_ = new QPushButton(tr("Take now"), drafts_row_);
  take_drafts_->setObjectName(QStringLiteral("ReviewTakeDrafts"));
  take_drafts_->setToolTip(tr("Bring the MCP clients' drafts here for review now, before they submit them"));
  drafts->addWidget(drafts_, 1);
  drafts->addWidget(take_drafts_);
  layout->addWidget(drafts_row_);
  McpService& mcp = window_.workspace().ai().mcp();
  connect(take_drafts_, &QPushButton::clicked, this, [&mcp] { mcp.take_all_drafts(); });
  connect(&mcp, &McpService::changed, this, &ReviewPanel::refresh_drafts);
  auto* poll = new QTimer(this);  // a client's call starts a draft without a word
  poll->setInterval(1000);
  connect(poll, &QTimer::timeout, this, [this] {
    if (isVisible()) refresh_drafts();
  });
  poll->start();
  // Grouped by function, with Accept on each group for what's ticked in it.
  list_ = new ReviewList(work_, window_.workspace(), this);
  list_->setObjectName(QStringLiteral("ReviewTree"));
  list_->look()->set_group_action(tr("Accept %1"));
  connect(list_->look(), &ReviewRows::group_action, this, &ReviewPanel::accept_group);
  stack_ = new EmptyStack(list_, this);
  layout->addWidget(stack_, 1);
  // The row in front's run, and what to know about it.
  from_ = new QLabel(this);
  from_->setObjectName(QStringLiteral("ReviewFrom"));
  from_->setWordWrap(true);
  from_->setTextFormat(Qt::RichText);
  from_->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  from_->hide();
  auto* from_row = new QHBoxLayout;
  from_row->setContentsMargins(space(Space::S), metrics::bar_margin, space(Space::S), metrics::bar_margin);
  from_row->addWidget(from_);
  layout->addLayout(from_row);
  connect(list_, &QTreeWidget::currentItemChanged, this, [this] { refresh_from(); });
  // Ticked, but not shown: not acted on, and said.
  hidden_ = new QLabel(this);
  hidden_->setObjectName(QStringLiteral("ReviewHidden"));
  hidden_->setTextFormat(Qt::RichText);
  hidden_->setWordWrap(true);
  hidden_->setForegroundRole(QPalette::PlaceholderText);
  hidden_->setContentsMargins(metrics::bar_margin, 0, metrics::bar_margin, 0);
  hidden_->hide();
  connect(hidden_, &QLabel::linkActivated, this, [this] {
    run_filter_.clear();
    kinds_->button(0)->setChecked(true);
    const QSignalBlocker quiet(sure_);
    sure_->setChecked(false);
    refresh();
  });
  layout->addWidget(hidden_);
  layout->addLayout(decide);
  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("ReviewStatus"));
  status_->setWordWrap(true);
  status_->setContentsMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, metrics::bar_margin);
  layout->addWidget(status_);

  connect(accept_, &QPushButton::clicked, this, &ReviewPanel::accept_checked);
  connect(reject_, &QPushButton::clicked, this, &ReviewPanel::reject_checked);
  connect(list_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* row) { go_to(row); });  // Enter, a double click
  connect(list_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* row) {
    if (list_->take_box_click(row)) return;
    if (QApplication::keyboardModifiers() == Qt::NoModifier && window_.workspace().store().get(keys::panel_single_click)) go_to(row);
  });
  connect(list_, &QTreeWidget::currentItemChanged, this, [this] {
    if (refreshing_ || said_.isEmpty()) return;
    said_.clear();  // it was about what was done before
    status_->hide();
  });
  connect(list_, &ReviewList::refreshed, this, &ReviewPanel::listed);
  refresh();
  refresh_drafts();
}

void ReviewPanel::refresh_drafts() {
  const std::vector<ai::McpTools::Draft> open = window_.workspace().ai().mcp().drafts();
  int changes = 0;
  QStringList clients;
  for (const ai::McpTools::Draft& d : open) {
    changes += d.writes;
    const QString client = d.client.empty() ? tr("an MCP client") : q(d.client);
    if (!clients.contains(client)) clients << client;
  }
  const QString from = open.size() == 1 ? tr("1 MCP draft in progress (%1)").arg(clients.join(QStringLiteral(", "))) : tr("%1 MCP drafts in progress (%2)").arg(open.size()).arg(clients.join(QStringLiteral(", ")));
  drafts_->setText(open.empty() ? QString() : changes == 1 ? tr("%1, 1 change so far").arg(from) : tr("%1, %2 changes so far").arg(from).arg(changes));
  drafts_->setVisible(!open.empty());
  take_drafts_->setVisible(!open.empty());
  drafts_row_->setVisible(!compact_ && !open.empty());
}

int ReviewPanel::sure_from() const { return static_cast<int>(work_.host().workspace_store().get(ai::keys::review_confident)); }

ReviewFilter ReviewPanel::filter() const {
  ReviewFilter out;
  out.run = only_run_ && run_filter_.isEmpty() ? QStringLiteral("none") : run_filter_;
  out.kind = kKinds[static_cast<std::size_t>(std::max(0, kinds_->checkedId()))];
  if (sure_->isChecked()) out.sure = sure_from();
  return out;
}

void ReviewPanel::update_counts() {
  // What's ticked of what's shown: that's what Accept and Reject act on.
  int ticked = 0, all = 0;
  for (const auto& [run, items] : list_->ticked()) ticked += static_cast<int>(items.size());
  for (const ReviewRun& run : work_.review()) all += static_cast<int>(std::ranges::count_if(run.items, [](const ReviewRun::Item& i) { return i.proposal.checked; }));
  const int hidden = all - ticked;
  accept_->setText(ticked > 0 ? tr("Accept %n checked", nullptr, ticked) : tr("Accept"));
  accept_->setEnabled(ticked > 0);
  reject_->setEnabled(ticked > 0);
  hidden_->setText(tr("%1 hidden by the filter · <a href=\"all\">Show all</a>").arg(hidden == 1 ? tr("1 more ticked is") : tr("%1 more ticked are").arg(hidden)));
  hidden_->setVisible(!compact_ && !only_run_ && hidden > 0);
}

void ReviewPanel::refresh() {
  refreshing_ = true;
  list_->set_filter(filter());
  refreshing_ = false;
}

void ReviewPanel::listed() {
  // A run filtered on that's gone: all of them again. And the setting as it is now.
  const std::vector<ReviewRun>& runs = work_.review();
  const auto filtered = std::ranges::find(runs, run_filter_, &ReviewRun::id);
  if (!only_run_ && !run_filter_.isEmpty() && filtered == runs.end()) run_filter_.clear();
  const ReviewFilter now = filter();
  if (now != list_->filter()) return refresh();
  // The chips say how many of each there are; a kind with none isn't offered.
  std::array<int, kKinds.size()> counts{};
  ReviewFilter any = now;
  any.kind = ReviewKind::All;
  for (const ReviewRun& run : runs) {
    for (const ReviewRun::Item& item : run.items) {
      if (!any.shows(run, item)) continue;
      ++counts[0];
      ++counts[static_cast<std::size_t>(std::ranges::find(kKinds, review_kind(item.proposal.kind)) - kKinds.begin())];
    }
  }
  const std::array<QString, kKinds.size()> names{tr("All"), tr("Names"), tr("Types"), tr("Comments"), tr("Other")};
  for (std::size_t k = 0; k < kKinds.size(); ++k) {
    QAbstractButton* chip = kinds_->button(static_cast<int>(k));
    chip->setText(QStringLiteral("%1 %2").arg(names[k]).arg(counts[k]));
    chip->setVisible(!compact_ && (k == 0 || counts[k] > 0 || kKinds[k] == now.kind));
    chip->updateGeometry();
  }
  sure_->setText(tr("≥ %1%").arg(sure_from()));
  run_chip_->setText(filtered != runs.end() ? filtered->title : tr("All runs"));
  run_chip_->setProperty("on", filtered != runs.end());
  run_chip_->setVisible(!compact_ && runs.size() > 1);
  run_chip_->updateGeometry();
  refresh_from();
  update_counts();
  // Nothing waiting: the empty state says so, and the line keeps only what the last thing done
  // came to.
  if (work_.pending() > 0) {
    stack_->show_content();
  } else {
    stack_->show_empty(EmptyPicture::Table, tr("Nothing to review"), tr("Changes the Assistant proposes, and those a port or a diff brings, wait here until you accept or reject them."));
  }
  status_->setText(said_);
  status_->setVisible(!compact_ && !said_.isEmpty());
}

void ReviewPanel::say(const QString& text) {
  said_ = text;
  refresh();
}

QString ReviewPanel::status() const { return status_->text(); }

void ReviewPanel::accept_where(const std::function<bool(const QString& run, int index, const ai::Proposal& p)>& pick) {
  // Run by run: each is one step of undo.
  std::vector<std::pair<QString, std::vector<int>>> chosen;
  std::set<QString> of_types;  // a type's runs: staged in its editor
  for (const ReviewRun& run : work_.review()) {
    std::vector<int> items;
    for (std::size_t i = 0; i < run.items.size(); ++i) {
      if (pick(run.id, static_cast<int>(i), run.items[i].proposal)) items.push_back(static_cast<int>(i));
    }
    if (run.type) of_types.insert(run.id);
    if (!items.empty()) chosen.emplace_back(run.id, std::move(items));
  }
  int applied = 0, staged = 0;
  QStringList problems;
  for (const auto& [run, items] : chosen) {
    auto done = work_.accept(run, items);
    if (done) {
      (of_types.contains(run) ? staged : applied) += *done;
    } else {
      problems << q(done.error().message);
    }
  }
  if (applied == 0 && staged == 0 && !problems.isEmpty()) return notify_refusal(this, tr("Couldn't apply them: %1").arg(problems.join(QStringLiteral("; "))));
  QStringList said;
  if (applied > 0 || staged == 0) said << (tr("Applied %n proposal(s), AI · reviewed.", nullptr, static_cast<int>(applied)));
  if (staged > 0) said << tr("Staged %n in the type's editor: Apply there keeps them.", nullptr, staged);
  if (!problems.isEmpty()) said << tr("Not done: %1").arg(problems.join(QStringLiteral("; ")));
  say(said.join(QLatin1Char(' ')));
}

void ReviewPanel::accept_checked() {
  accept_where([ticked = list_->ticked()](const QString& run, int index, const ai::Proposal&) {
    const auto in = ticked.find(run);
    return in != ticked.end() && std::ranges::find(in->second, index) != in->second.end();
  });
}

void ReviewPanel::show_run(const QString& run) {
  run_filter_ = run;
  only_run_ = false;
  refresh();
}

void ReviewPanel::show_only_run(const QString& run) {
  run_filter_ = run;
  only_run_ = true;
  refresh();
}

void ReviewPanel::set_compact(bool on) {
  compact_ = on;
  for (QAbstractButton* chip : kinds_->buttons()) chip->setVisible(!on);
  for (QWidget* w : {static_cast<QWidget*>(sure_), static_cast<QWidget*>(run_chip_), static_cast<QWidget*>(accept_), static_cast<QWidget*>(reject_),
                     static_cast<QWidget*>(from_), static_cast<QWidget*>(status_), drafts_row_}) {
    w->setVisible(!on && w != from_ && w != drafts_row_);
  }
  if (auto* expand = findChild<QToolButton*>(QStringLiteral("ReviewExpand"))) expand->setVisible(!on);
  // The rows its controls were in, emptied, keep no room.
  if (margins_.empty()) {
    for (int i = 0; i < layout()->count(); ++i) {
      if (QLayout* row = layout()->itemAt(i)->layout()) margins_.emplace_back(row, row->contentsMargins());
    }
  }
  for (const auto& [row, kept] : margins_) {
    if (row != nullptr) row->setContentsMargins(on ? QMargins() : kept);
  }
  refresh();
  if (!on) refresh_drafts();
}

void ReviewPanel::accept_all() {
  // What replaces something a person or an import gave is asked about; the rest isn't held by it.
  // What takes a type the program hasn't got can't be accepted: it stays.
  int plain = 0, replacing = 0;
  for (const ReviewRun& run : work_.review()) {
    for (const ReviewRun::Item& item : run.items) {
      if (item.proposal.missing_type.empty()) ++(item.proposal.warning.empty() ? plain : replacing);
    }
  }
  bool every = replacing == 0;
  if (replacing > 0) {
    Ask question;
    question.kind = AskKind::Warning;
    question.title = replacing == 1 ? tr("One of these replaces something you or an import gave") : tr("%1 of these replace something you or an import gave").arg(replacing);
    question.body = tr("The rest can be accepted without it. Undo takes back whatever you accept.");
    if (plain > 0) question.accept = plain == 1 ? tr("Accept 1, leave %1").arg(replacing) : tr("Accept %1, leave %2").arg(plain).arg(replacing);
    question.lose = tr("Accept all %1").arg(plain + replacing);
    const Answered answer = ask(this, question);
    if (answer.answer == Answer::Cancel) return;
    every = answer.answer == Answer::Lose;
  }
  accept_where([every](const QString&, int, const ai::Proposal& p) { return every || p.warning.empty(); });
}

void ReviewPanel::accept_group(QTreeWidgetItem* group) {
  // What's ticked in it.
  std::set<std::pair<QString, int>> in;
  for (int c = 0; c < group->childCount(); ++c) in.emplace(ReviewList::run_of(group->child(c)), ReviewList::item_of(group->child(c)));
  accept_where([&](const QString& run, int index, const ai::Proposal& p) { return p.checked && in.contains({run, index}); });
}

void ReviewPanel::refresh_from() {
  // The row in front's run; with none, the first row's.
  const std::vector<QTreeWidgetItem*> rows = list_->rows();
  const QTreeWidgetItem* row = list_->currentItem();
  if ((row == nullptr || row->parent() == nullptr) && !rows.empty()) row = rows.front();
  const auto [run, item] = list_->of(row);
  if (run == nullptr || compact_) {
    from_->hide();
    return;
  }
  // The run on a line of its own; under it, small, where it came from, what arrived unticked and
  // why, and why this one is proposed.
  QStringList about{run->source.toHtmlEscaped()};
  if (const QString when = time_ago(q(run->info.time)); !when.isEmpty()) about.front() += QStringLiteral(" · ") + when;
  if (const QString unticked = unticked_words(*run, sure_from()); !unticked.isEmpty()) about << unticked.toHtmlEscaped();
  if (const ai::Proposal& p = item->proposal; !p.missing_type.empty()) {
    about << tr("%1: this waits till it is.").arg(q(ai::caution(p))).toHtmlEscaped();
  } else if (!p.warning.empty()) {
    about << tr("This one %1.").arg(q(p.warning).toHtmlEscaped());
  } else if (!p.reason.empty()) {
    about << q(p.reason).toHtmlEscaped();
  }
  from_->setText(QStringLiteral("<p style='margin:0'><b>%1</b></p><p style='margin:0;font-size:%2px'>%3</p>")
                     .arg(run->title.toHtmlEscaped())
                     .arg(QFontInfo(role_font(TextRole::Small, from_->font())).pixelSize())
                     .arg(about.join(QStringLiteral("<br>"))));
  from_->show();
}

void ReviewPanel::reject_checked() {
  int rejected = 0;
  for (const auto& [run, items] : list_->ticked()) {
    rejected += static_cast<int>(items.size());
    work_.reject(run, items);
  }
  say(tr("Rejected %n proposal(s).", nullptr, static_cast<int>(rejected)));
}

void ReviewPanel::go_to(const QTreeWidgetItem* row) {
  const auto [run, item] = list_->of(row);
  if (run != nullptr && !reveal(window_, run->program, item->at.toStdString())) notify_refusal(this, tr("Open %1 to go there").arg(run->program));
}

}  // namespace geryon::ui
