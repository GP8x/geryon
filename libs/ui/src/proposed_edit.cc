#include "geryon/ui/components.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/proposed_edit.hh"

#include <utility>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QRegularExpression>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>

#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/answer_view.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

ProposedEdit::ProposedEdit(MainWindow& window, QWidget* parent) : QWidget(parent), window_(window) {
  setObjectName(QStringLiteral("ProposedEdit"));
  auto* row = new QHBoxLayout(this);
  row->setContentsMargins(space(Space::M), space(Space::XS), space(Space::M), space(Space::XS));
  row->setSpacing(space(Space::S));
  mark_ = new ProgressMark(this);
  mark_->hide();
  row->addWidget(mark_);
  said_ = new QLabel(this);
  said_->setObjectName(QStringLiteral("ProposedEditSaid"));
  said_->setWordWrap(true);
  said_->setForegroundRole(QPalette::PlaceholderText);
  row->addWidget(said_, 1);
  // While it's asked: the way out. What went wrong, and what can be done of it.
  const auto quiet = [&](const QString& words, const char* name, auto act) {
    auto* b = new QPushButton(words, this);
    b->setObjectName(QLatin1String(name));
    b->setProperty("quiet", true);
    b->hide();
    row->addWidget(b);
    connect(b, &QPushButton::clicked, this, act);
    return b;
  };
  cancel_ = quiet(tr("Cancel"), "ProposedEditCancel", [this] {
    const QString thread = std::exchange(thread_, {});  // its end isn't an answer
    window_.workspace().ai().work().stop_chat(thread);
    reject();
  });
  open_ = quiet(tr("Open the Thread"), "ProposedEditOpen", [this] {
    if (auto opened = window_.workspace().ai().work().open_chat(asked_in_); !opened) return notify_error(this, tr("Couldn't open the thread"), QString::fromStdString(opened.error().message));
    window_.ai_commands().reveal(Assistant::Section::Chat);
  });
  retry_ = quiet(tr("Retry"), "ProposedEditRetry", [this] { ask(program_, what_, wanted_, before_); });
  dismiss_ = quiet(tr("Dismiss"), "ProposedEditDismiss", [this] { reject(); });
  reject_ = new QPushButton(tr("Reject"), this);
  reject_->setObjectName(QStringLiteral("ProposedEditReject"));
  reject_->hide();
  row->addWidget(reject_);
  accept_ = new QPushButton(tr("Accept"), this);
  accept_->setObjectName(QStringLiteral("ProposedEditAccept"));
  accept_->setProperty("tone", QStringLiteral("ai"));
  accept_->hide();
  row->addWidget(accept_);
  connect(accept_, &QPushButton::clicked, this, &ProposedEdit::accept);
  connect(reject_, &QPushButton::clicked, this, &ProposedEdit::reject);
  connect(&window_.workspace().ai().work(), &AiWork::chat_changed, this, &ProposedEdit::answered);
  hide();
}

bool ProposedEdit::ask(const QString& program, const QString& what, const QString& wanted, const QString& text) {
  AiWork& work = window_.workspace().ai().work();
  std::shared_ptr<ProgramDocument> document;
  for (const auto& d : window_.workspace().open_documents()) {
    if (d->path() == program && d->loaded()) document = d;
  }
  const QString name = program.section(QLatin1Char('/'), -1);
  if (document == nullptr) {
    window_.refuse(tr("Open %1 first: the Assistant asks about it").arg(name));
    return false;
  }
  // The message is what's wanted, in the user's words; how to answer and the document go along.
  const QString along = tr("The user wants the %1 of %2 changed. Answer with the whole of the new %1 in one ```markdown block, and nothing else of it. It reads now:\n\n```markdown\n%3\n```")
                            .arg(what, name, text);
  // A thread of its own, answering behind the one in front.
  const QString front = work.chat().entries.empty() ? QString() : work.chat().id;
  work.new_chat();
  work.attach_text(tr("%1: %2").arg(what.left(1).toUpper() + what.mid(1), name), along);
  if (auto sent = work.send(document, nullptr, {}, wanted, false); !sent) {
    if (!front.isEmpty()) (void)work.open_chat(front);
    notify_error(this, tr("Couldn't ask the Assistant"), QString::fromStdString(sent.error().message));
    return false;
  }
  thread_ = asked_in_ = work.chat().id;
  program_ = program;
  wanted_ = wanted;
  what_ = what;
  before_ = text;
  proposal_.clear();
  if (!front.isEmpty()) (void)work.open_chat(front);
  said_->setText(tr("Asking the Assistant: %1").arg(wanted.simplified()));
  offer({cancel_}, true);
  show();
  return true;
}

void ProposedEdit::ask_with_prompt(const QString& program, const QString& what, const QString& text) {
  Prompt asked;
  asked.title = tr("Ask the Assistant for Changes");
  asked.hint = tr("Say what you want of the %1: tidy it, group the findings by function, add what a thread found …").arg(what);
  asked.accept = tr("Ask");
  asked.multiline = true;
  if (const std::optional<QString> wanted = ui::prompt(this, asked); wanted && !wanted->trimmed().isEmpty()) ask(program, what, wanted->trimmed(), text);
}

void ProposedEdit::answered() {
  if (thread_.isEmpty()) return;
  const AiChat* c = window_.workspace().ai().work().find_thread(thread_);
  if (c == nullptr || c->running) return;
  const auto said = std::ranges::find(c->entries.rbegin(), c->entries.rend(), AiChatEntry::Kind::Assistant, &AiChatEntry::kind);
  thread_.clear();
  // It didn't get an answer: why, and again.
  if (!c->entries.empty() && c->entries.back().kind == AiChatEntry::Kind::Note && c->entries.back().failed) {
    const QString raw = !c->entries.back().result.isEmpty() ? c->entries.back().result : c->entries.back().text;
    said_->setText(tr("The request failed: %1").arg(raw.simplified()));
    return offer({dismiss_, retry_});
  }
  // Its Markdown block, the new document; without one, nothing to propose.
  static const QRegularExpression block(QStringLiteral(R"(```(?:markdown|md)?\s*\n(.*?)\n```)"), QRegularExpression::DotMatchesEverythingOption);
  const QRegularExpressionMatch m = said != c->entries.rend() ? block.match(said->text) : QRegularExpressionMatch();
  if (!m.hasMatch()) {
    said_->setText(tr("It answered without a new %1").arg(what_));
    return offer({dismiss_, open_, retry_});
  }
  proposal_ = m.captured(1);
  model_ = c->model;
  // How many lines change: those not in both.
  const QStringList before = before_.split(QLatin1Char('\n')), after = proposal_.split(QLatin1Char('\n'));
  const auto added = std::ranges::count_if(after, [&](const QString& line) { return !before.contains(line); });
  const auto gone = std::ranges::count_if(before, [&](const QString& line) { return !after.contains(line); });
  said_->setText(tr("The Assistant's changes to the %1: ").arg(what_) + tr("%n line(s) added", nullptr, static_cast<int>(added)) + QStringLiteral(", ") +
                 tr("%n taken out", nullptr, static_cast<int>(gone)) + QStringLiteral(". ") + tr("Nothing has changed yet."));
  offer({reject_, accept_});
  Q_EMIT proposed(proposal_);
}

void ProposedEdit::accept() {
  if (proposal_.isEmpty()) return;
  const QString text = proposal_;
  Q_EMIT accepted(text);
  reject();
}

void ProposedEdit::reject() {
  proposal_.clear();
  thread_.clear();
  hide();
  offer({});
  Q_EMIT closed();
}

void ProposedEdit::offer(std::initializer_list<QPushButton*> buttons, bool working) {
  for (QPushButton* b : {cancel_, open_, retry_, dismiss_, reject_, accept_}) b->setVisible(std::ranges::find(buttons, b) != buttons.end());
  mark_->setVisible(working);
  Q_EMIT busy_changed();
}

namespace {

/// A list's item, by how its line begins.
bool is_item(const QString& block) {
  static const QRegularExpression item(QStringLiteral(R"(^\s*(?:[-*+]|\d+[.)])\s)"));
  return item.match(block).hasMatch();
}

/// A run of a list's items as far left as its first is, which alone would be code.
QString outdented(const QString& text) {
  const auto indent = [](const QString& line) { return static_cast<qsizetype>(std::ranges::find_if(line, [](QChar c) { return c != QLatin1Char(' '); }) - line.begin()); };
  QStringList lines = text.split(QLatin1Char('\n'));
  const qsizetype by = indent(lines.front());
  for (QString& line : lines) line.remove(0, std::min(by, indent(line)));
  return lines.join(QLatin1Char('\n'));
}

/// Markdown in the blocks a change is told by: a heading, a list's item, a paragraph, a table, a
/// fence with what's in it.
QStringList blocks_of(const QString& text) {
  QStringList out;
  QString block;
  const auto end = [&] {
    if (!block.trimmed().isEmpty()) out << block;
    block.clear();
  };
  bool fenced = false;
  for (const QString& line : text.split(QLatin1Char('\n'))) {
    const bool fence = line.trimmed().startsWith(QLatin1String("```"));
    const bool heading = !fenced && line.startsWith(QLatin1Char('#'));
    if (!fenced && (heading || fence || is_item(line) || line.trimmed().isEmpty())) end();
    block += (block.isEmpty() ? QString() : QStringLiteral("\n")) + line;
    if (fence) fenced = !fenced;
    if (heading || (fence && !fenced)) end();
  }
  end();
  return out;
}

}  // namespace

std::vector<DocumentChanges::Piece> DocumentChanges::pieces(const QString& before, const QString& after) {
  const QStringList a = blocks_of(before), b = blocks_of(after);
  const auto same = [&](qsizetype i, qsizetype j) { return a[i].trimmed() == b[j].trimmed(); };
  // The longest run of blocks both have, in order: `common[i][j]` of those from a[i] and b[j] on.
  const std::size_t width = static_cast<std::size_t>(b.size()) + 1;
  std::vector<int> common((static_cast<std::size_t>(a.size()) + 1) * width, 0);
  const auto at = [&](qsizetype i, qsizetype j) -> int& { return common[static_cast<std::size_t>(i) * width + static_cast<std::size_t>(j)]; };
  for (qsizetype i = a.size() - 1; i >= 0; --i) {
    for (qsizetype j = b.size() - 1; j >= 0; --j) at(i, j) = same(i, j) ? at(i + 1, j + 1) + 1 : std::max(at(i + 1, j), at(i, j + 1));
  }
  std::vector<Piece> out;
  QString last;  // the block before, to put a list's items under each other
  const auto add = [&](Piece::Kind kind, const QString& block) {
    if (out.empty() || out.back().kind != kind) {
      out.push_back({kind, block});
    } else {
      out.back().text += (is_item(last) && is_item(block) ? QStringLiteral("\n") : QStringLiteral("\n\n")) + block;
    }
    last = block;
  };
  QStringList fresh;  // what's new waits until all that goes is said
  const auto say_new = [&] {
    for (const QString& block : std::as_const(fresh)) add(Piece::Kind::New, block);
    fresh.clear();
  };
  qsizetype i = 0, j = 0;
  while (i < a.size() || j < b.size()) {
    if (i < a.size() && j < b.size() && same(i, j)) {
      say_new();
      add(Piece::Kind::Same, b[j]);
      ++i, ++j;
    } else if (j >= b.size() || (i < a.size() && at(i + 1, j) >= at(i, j + 1))) {
      add(Piece::Kind::Gone, a[i++]);
    } else {
      fresh << b[j++];
    }
  }
  say_new();
  return out;
}

DocumentChanges::DocumentChanges(QFont code, QWidget* parent) : QScrollArea(parent), code_(std::move(code)) {
  setFrameShape(QFrame::NoFrame);
  setWidgetResizable(true);
}

void DocumentChanges::show_changes(const QString& before, const QString& after, const answer::Resolve& names) {
  auto* page = new QWidget;
  auto* col = new QVBoxLayout(page);
  col->setContentsMargins(space(Space::XL), space(Space::L), space(Space::XL), space(Space::L));
  col->setSpacing(space(Space::S));
  QWidget* first = nullptr;  // that changes
  for (const Piece& piece : pieces(before, after)) {
    const bool same = piece.kind == Piece::Kind::Same, gone = piece.kind == Piece::Kind::Gone;
    auto* frame = new QFrame(page);
    frame->setObjectName(same ? QStringLiteral("DocumentSame") : gone ? QStringLiteral("DocumentGone") : QStringLiteral("DocumentNew"));
    auto* in = new QHBoxLayout(frame);
    // The words stand under each other, with a sign before them or not.
    const int above = same ? 0 : space(Space::XS);
    in->setContentsMargins(space(Space::S), above, space(Space::S), above);
    in->setSpacing(space(Space::S));
    auto* sign = new QLabel(same ? QString() : gone ? QStringLiteral("−") : QStringLiteral("+"), frame);
    sign->setFixedWidth(space(Space::M));
    in->addWidget(sign, 0, Qt::AlignTop);
    auto* view = new AnswerView(frame);
    view->set_code_font(code_);
    view->set_resolver(names);
    view->set_markdown(outdented(piece.text));
    connect(view, &AnswerView::link, this, &DocumentChanges::link);
    in->addWidget(view, 1);
    col->addWidget(frame);
    if (first == nullptr && !same) first = frame;
  }
  col->addStretch(1);
  setWidget(page);
  if (first == nullptr) return;
  // Where it changes, once it's laid out.
  QTimer::singleShot(0, first, [this, first] { ensureWidgetVisible(first, 0, space(Space::XL)); });
}

}  // namespace geryon::ui
