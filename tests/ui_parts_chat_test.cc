// The Assistant's conversation: its answers, its steps, its cards and the composer under them.

#include <doctest/doctest.h>

#include <QAction>
#include <QApplication>
#include <QFontMetrics>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTest>
#include <QTextBlock>
#include <QTextLayout>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>

#include <DockWidget.h>

#include "geryon/ai/actions.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/ui/ai_changes_panel.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/answer_view.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/chat_transcript.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui_core/design.hh"
#include "change_text.hh"
#include "context_chips.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

using Piece = ui::ChatPiece;

ui::ChatButton link_button(const char* text, const char* name, bool primary = false, bool quiet = false) {
  return {.text = QString::fromUtf8(text), .link = QUrl(QStringLiteral("geryon-ai:none")), .name = QString::fromLatin1(name), .primary = primary, .quiet = quiet};
}

/// Proposals waiting, with the buttons a card of them has.
Piece proposals(const QString& title, bool structure = false) {
  Piece p;
  p.kind = Piece::Kind::Proposals;
  p.text = title;
  p.total = 4;
  p.buttons = {link_button("Review", "AiChatReview", false, true), link_button("Reject", "AiChatReject"), link_button("Accept 4", "AiChatAccept", true)};
  if (structure) p.buttons.insert(p.buttons.begin() + 1, link_button("Edit", "AiChatEditType"));
  return p;
}

/// The window's own events, a few times over: a layout settles in more than one pass.
void settle() {
  for (int i = 0; i < 6; ++i) QCoreApplication::processEvents();
}

/// The lines of the newest card with C that has `word` in it.
QStringList card_code(const Talk& t, const QString& word) {
  QStringList out;
  for (const QPlainTextEdit* e : t.shown<QPlainTextEdit>("AiChatCardCode")) {
    if (e->toPlainText().contains(word)) out = e->toPlainText().split(QLatin1Char('\n'));
  }
  return out;
}

}  // namespace

TEST_CASE("Whatever a card holds, the conversation is as wide as its panel and every button of it is in reach") {
  Gui gui;
  ui::ChatTranscript transcript;
  std::vector<Piece> pieces(1);
  pieces[0].kind = Piece::Kind::User;
  pieces[0].text = QStringLiteral("comment it");
  // A comment on a function with a line of C far wider than any panel.
  Piece comment = proposals(QStringLiteral("2 comments on a_function_with_quite_a_long_name"));
  comment.shape = QStringLiteral("code");
  comment.code = {{QStringLiteral("  iVar1 = a_function_of_many_words(the_first_argument,the_second_argument + 0x10,&the_third_argument,(undefined8 *)0x0,the_fifth_argument);")},
                  {QStringLiteral("  // what it does"), true}};
  pieces.push_back(comment);
  Piece structure = proposals(QStringLiteral("Structure · a_record_with_a_long_name_t"), true);
  structure.shape = QStringLiteral("code");
  structure.code = {{QStringLiteral("struct a_record_with_a_long_name_t {")}, {QStringLiteral("    /* 0x00 8 */ a_type_whose_name_is_no_shorter *the_first_field_of_the_record;  // and what it's for")}, {QStringLiteral("};")}};
  pieces.push_back(structure);
  Piece names = proposals(QStringLiteral("4 changes proposed"));
  ui::ChatChange change;
  change.kind = QStringLiteral("Rename variable");
  change.now = QStringLiteral("a_variable_with_quite_a_long_name_already");
  change.proposed = QStringLiteral("another_name_for_it_that_is_no_shorter_at_all");
  change.confidence = 90;
  names.changes = {change};
  pieces.push_back(names);
  transcript.resize(700, 900);
  transcript.show_pieces(pieces, QString());
  transcript.show();
  for (const int width : {700, 500, 400, 325}) {
    transcript.resize(width, 900);
    settle();
    CAPTURE(width);
    const int room = transcript.viewport()->width();
    CHECK(transcript.widget()->width() <= room);
    int seen = 0;
    for (const char* name : {"AiChatReview", "AiChatEditType", "AiChatReject", "AiChatAccept"}) {
      for (const QPushButton* b : transcript.findChildren<QPushButton*>(QLatin1String(name))) {
        if (!b->isVisible()) continue;
        ++seen;
        CAPTURE(b->text().toStdString());
        const int left = b->mapTo(transcript.viewport(), QPoint(0, 0)).x();
        CHECK(left >= 0);
        CHECK(left + b->width() <= room);
        CHECK(b->width() >= b->sizeHint().width());
      }
    }
    CHECK(seen == 10);
  }
}

TEST_CASE("A comment's card has its C as the decompiler has it, each line where it was" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  const std::shared_ptr<ui::ProgramDocument> document = t.tab->document();
  const program::Function* f = document->listing().function_at(*document->listing().find("corpus_main"));
  REQUIRE(f != nullptr);
  ui::DecompilerTab* decompiler = nullptr;
  for (ui::EditorTab* e : t.window->editor().all_tabs()) {
    if (auto* found = qobject_cast<ui::DecompilerTab*>(e)) decompiler = found;
  }
  REQUIRE(decompiler != nullptr);
  REQUIRE(wait_for([&] { return decompiler->view()->text().contains(QStringLiteral("corpus_main")) && decompiler->result() != nullptr; }, 20000));
  const QStringList c = decompiler->view()->text().split(QLatin1Char('\n'));
  t.mock.answer(json::array({{{"content", R"({"comments": [{"address": "0010119e", "kind": "eol", "text": "says hello", "confidence": 0.9, "reason": "the greeting"}]})"}}}));
  REQUIRE(t.work->run(document, *f, QStringLiteral("comment")));
  REQUIRE(wait_for([&] { return !t.work->answers().empty() && t.work->answers().back().state != ui::AiAnswer::State::Running; }));
  REQUIRE(wait_for([&] { return !card_code(t, QStringLiteral("says hello")).isEmpty(); }, 5000));
  const QStringList shown = card_code(t, QStringLiteral("says hello"));
  CAPTURE(shown.join(QLatin1Char('\n')).toStdString());
  int plain = 0;
  for (const QString& line : shown) {
    if (line.trimmed().isEmpty() || line.contains(QStringLiteral("//")) || line.contains(QChar(0x22ef))) continue;
    CAPTURE(line.toStdString());
    CHECK(c.contains(line));
    ++plain;
  }
  CHECK(plain > 0);
}

TEST_CASE("What isn't an address or a range is refused under the prompt's field, which keeps it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  auto* add = t.in_panel<QToolButton>("AiChatAddContext");
  REQUIRE(add != nullptr);
  Q_EMIT add->menu()->aboutToShow();
  QAction* range = nullptr;
  for (QAction* a : add->menu()->actions()) {
    if (a->text().startsWith(QStringLiteral("An Address or"), Qt::CaseInsensitive)) range = a;
  }
  REQUIRE(range != nullptr);
  bool waited = false, kept = false, red = false;
  QTimer::singleShot(0, qApp, [&] {
    QWidget* box = QApplication::activeModalWidget();
    auto* field = box != nullptr ? box->findChild<QLineEdit*>(QStringLiteral("PromptField")) : nullptr;
    if (field == nullptr) return;
    field->setText(QStringLiteral("zzz"));
    QTest::keyClick(field, Qt::Key_Return);
    waited = QApplication::activeModalWidget() == box;
    kept = field->text() == QStringLiteral("zzz");
    for (const QLabel* l : box->findChildren<QLabel*>()) red = red || (l->isVisible() && l->text().contains(QStringLiteral("isn't an address")));
    field->setText(QStringLiteral("0010119e-001011a5"));
    QTest::keyClick(field, Qt::Key_Return);
  });
  range->trigger();
  CHECK(waited);
  CHECK(kept);
  CHECK(red);
  REQUIRE(t.work->chat().context.items.size() == 1);
  CHECK(t.work->chat().context.items[0].kind == ui::ContextItem::Kind::Range);
}

TEST_CASE("A program that opens with the Assistant already there is the one it asks about" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects, true);
  auto* title = t.in_panel<QLabel>("AiChatWelcomeTitle");
  REQUIRE(title != nullptr);
  CHECK(title->text().contains(QStringLiteral("hello")));
  const QString other = QString::fromStdString("/" + kStem + "/O2g/hello2");
  t.window->open_program(other);
  // While it loads, whatever is said; once it's there, it's what the welcome names, its function
  // on its chip.
  REQUIRE(wait_for([&] { return t.window->has_program(other); }));
  settle();
  CHECK(title->text().contains(QStringLiteral("hello2")));
  CHECK(t.panel->function_chip()->isVisibleTo(t.panel));
}

TEST_CASE("Asked again and refused, a thread is as it was: the model still knows what it shows" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  t.mock.answer(json::array({{{"content", "It prints a greeting."}}, {{"content", "Nobody calls it."}}}));
  t.say(QStringLiteral("what does it do?"));
  REQUIRE(t.settled());
  const std::size_t said = t.work->chat().history.size();
  REQUIRE(said >= 2);
  const std::size_t entries = t.work->chat().entries.size();
  // With no profile, nothing can be asked.
  const ai::Profiles profiles = t.ai->profiles();
  REQUIRE(t.ai->save_profiles(ai::Profiles{}));
  CHECK_FALSE(t.work->retry());
  CHECK(t.work->chat().history.size() == said);
  CHECK(t.work->chat().entries.size() == entries);
  REQUIRE(t.ai->save_profiles(profiles));
  t.say(QStringLiteral("who calls it?"));
  REQUIRE(t.settled());
  const std::string sent = t.mock.requests().back()["body"]["messages"].dump();
  CHECK(sent.find("what does it do?") != std::string::npos);
  CHECK(sent.find("It prints a greeting.") != std::string::npos);
}

TEST_CASE("A change that doesn't fit is cut where both sides are the same, and what differs is marked") {
  Gui gui;
  const QFont font = QFontDatabase::systemFont(QFontDatabase::FixedFont);
  const QFontMetrics fm(font);
  const QString was = QStringLiteral("int classify(Record * r, int flags)"), becomes = QStringLiteral("int classify(Record * r, uint flags)");
  const auto wide = [&](const ui::FittedChange& f) { return fm.horizontalAdvance(f.was.text) + fm.horizontalAdvance(f.becomes.text); };
  const auto marked = [](const ui::ChangeSide& s) {
    QStringList out;
    for (const auto& [from, size] : s.marks) out << s.text.mid(from, size);
    return out;
  };
  // Whole where there's room; only the word that changes is marked.
  const ui::FittedChange whole = ui::fit_change(was, becomes, fm, 10000);
  CHECK(whole.was.text == was);
  CHECK(whole.becomes.text == becomes);
  CHECK(marked(whole.was) == QStringList{QStringLiteral("int")});
  CHECK(marked(whole.becomes) == QStringList{QStringLiteral("uint")});
  // Less: the start they share goes, on both sides, and the change stays.
  const int room = fm.horizontalAdvance(QStringLiteral("0")) * 34;
  const ui::FittedChange cut = ui::fit_change(was, becomes, fm, room);
  CHECK(wide(cut) <= room);
  CHECK(cut.was.text.startsWith(QChar(0x2026)));
  CHECK(cut.was.text.endsWith(QStringLiteral("int flags)")));
  CHECK(cut.becomes.text.endsWith(QStringLiteral("uint flags)")));
  CHECK(marked(cut.was) == QStringList{QStringLiteral("int")});
  CHECK(marked(cut.becomes) == QStringList{QStringLiteral("uint")});
  // Nothing in common: another name, with nothing to pick out; the longer gives way.
  const ui::FittedChange other = ui::fit_change(QStringLiteral("iVar1"), QStringLiteral("the_number_of_the_records_that_were_read"), fm, room);
  CHECK(marked(other.was).isEmpty());
  CHECK(other.was.text == QStringLiteral("iVar1"));
  CHECK(other.becomes.text.endsWith(QChar(0x2026)));
  CHECK(wide(other) <= room);
}

TEST_CASE("A type is proposed with its variable, and one the program hasn't got waits while the rest is taken" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  const std::shared_ptr<ui::ProgramDocument> document = t.tab->document();
  const program::Function* f = document->listing().function_at(*document->listing().find("corpus_main"));
  REQUIRE(f != nullptr);
  const auto ask = [&](const char* action, const char* answer) {
    const std::size_t before = t.work->review().size();
    t.mock.answer(json::array({{{"content", answer}}}));
    REQUIRE(t.work->run(document, *f, QString::fromLatin1(action)));
    REQUIRE(wait_for([&] { return t.work->review().size() == before + 1 && t.work->answers().back().state != ui::AiAnswer::State::Running; }));
    settle();
    return t.work->review().back().id;
  };
  const QString comment = ask("comment", R"({"comments": [{"address": "0010119e", "kind": "eol", "text": "says hello", "confidence": 90, "reason": "the greeting"}]})");
  const QString retype = ask("retype", R"({"variables": [{"name": "pcVar1", "type": "session_t *", "confidence": 80, "reason": "a session"}]})");
  const auto waiting = [&](const QString& run) {
    const auto it = std::ranges::find(t.work->review(), run, &ui::ReviewRun::id);
    return it == t.work->review().end() ? std::vector<ui::ReviewRun::Item>{} : it->items;
  };
  REQUIRE(waiting(retype).size() == 1);
  const ai::Proposal p = waiting(retype).front().proposal;
  CHECK(p.missing_type == "session_t");
  CHECK(p.warning.empty());  // it replaces nothing
  CHECK_FALSE(p.checked);
  // Its row: the variable after the type, on both sides, and what it waits for.
  QStringList rows;
  for (const QLabel* l : t.shown<QLabel>("AiChatChangeProposed")) rows << l->text() + QLatin1Char('|') + l->accessibleName();
  CAPTURE(rows.join(QStringLiteral(" / ")).toStdString());
  CHECK(std::ranges::any_of(rows, [](const QString& r) { return r.startsWith(QStringLiteral("session_t *pcVar1|")) && r.count(QStringLiteral("pcVar1")) == 3; }));
  const auto waits = t.shown<QLabel>("AiChatChangeWaits");
  REQUIRE(waits.size() == 1);
  CHECK(waits[0]->text().contains(QStringLiteral("session_t isn't a type of this program")));
  // Accepted by itself, it says why it can't be; with others, they're taken and it stays.
  const auto alone = t.work->accept(retype, {0});
  CHECK_FALSE(alone);
  if (!alone) CHECK(alone.error().message.find("session_t") != std::string::npos);
  const auto both = t.work->accept({{comment, 0}, {retype, 0}});
  REQUIRE(both);
  CHECK(*both == 1);
  CHECK(waiting(comment).empty());
  CHECK(waiting(retype).size() == 1);
  CHECK(document->listing().comment_at(*document->listing().find("0010119e"), 0).value_or("") == "says hello");
  // Defined since, it waits no more.
  auto define = changeset::from_json(R"({"changeset": 1, "label": "Types", "items": [{"op": "type_define", "kind": "struct", "path": "/session_t", "members": [{"type": "int", "name": "id"}]}]})");
  REQUIRE(define);
  REQUIRE(document->apply_changeset(*define));
  CHECK(wait_for([&] { return waiting(retype).front().proposal.missing_type.empty() && t.shown<QLabel>("AiChatChangeWaits").empty(); }));
  // One it has is taken, and is listed among what was applied with its variable too.
  const QString known = ask("retype", R"({"variables": [{"name": "pcVar1", "type": "uchar *", "confidence": 80, "reason": "bytes"}]})");
  REQUIRE(waiting(known).size() == 1);
  CHECK(waiting(known).front().proposal.missing_type.empty());
  REQUIRE(t.work->accept(known, {0}));
  ui::AiChangesPanel* applied = t.window->ai_commands().changes();
  applied->refresh();
  QStringList listed;
  for (int i = 0; i < applied->tree()->topLevelItemCount(); ++i) {
    if (const QTreeWidgetItem* row = applied->tree()->topLevelItem(i); row->text(1) == QLatin1String("Type")) listed << row->text(4) + QLatin1Char('|') + row->text(3);
  }
  CAPTURE(listed.join(QStringLiteral(" / ")).toStdString());
  REQUIRE(listed.size() == 1);
  CHECK(listed[0].endsWith(QStringLiteral("|uchar *pcVar1")));
  CHECK(listed[0].count(QStringLiteral("pcVar1")) == 2);
}

TEST_CASE("@ offers what's near first, as wide as the composer, and what's picked goes with the message whatever its name" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  QPlainTextEdit* prompt = t.panel->prompt();
  QListWidget* list = t.panel->slash_list();
  auto* composer = t.in_panel<QWidget>("AiComposer");
  REQUIRE(composer != nullptr);
  const auto offered = [&] {
    QStringList rows;
    if (!list->parentWidget()->isVisible()) return rows;
    for (int i = 0; i < list->count(); ++i) rows << list->item(i)->text();
    return rows;
  };
  const auto as_wide = [&] {
    // The card's edges, inside its shadow's room, are the composer's.
    const QRect card = list->parentWidget()->geometry().marginsRemoved(list->parentWidget()->layout()->contentsMargins());
    return std::abs(card.left() - composer->geometry().left()) <= ui::space(ui::Space::S) && std::abs(card.right() - composer->geometry().right()) <= ui::space(ui::Space::S);
  };
  prompt->setFocus();
  // `@` alone: the function in front, then what it calls.
  QTest::keyClicks(prompt, QStringLiteral("@"));
  CAPTURE(offered().join(QStringLiteral(" | ")).toStdString());
  REQUIRE(offered().size() >= 2);
  CHECK(offered()[0] == QStringLiteral("corpus_main"));
  CHECK(offered().contains(QStringLiteral("<EXTERNAL>::puts")));  // its thunk, as the listing names it
  QStringList once = offered();
  CHECK(once.removeDuplicates() == 0);
  CHECK(as_wide());
  // A name with more than letters in it is put in quotes, marked, and sent.
  QTest::keyClicks(prompt, QStringLiteral("__libc_start"));
  CAPTURE(offered().join(QStringLiteral(" | ")).toStdString());
  REQUIRE(offered().contains(QStringLiteral("<EXTERNAL>::__libc_start_main")));
  CHECK(as_wide());
  list->setCurrentRow(static_cast<int>(offered().indexOf(QStringLiteral("<EXTERNAL>::__libc_start_main"))));
  QTest::keyClick(prompt, Qt::Key_Return);
  const QString put = QStringLiteral("@\"<EXTERNAL>::__libc_start_main\"");
  CHECK(prompt->toPlainText() == put + QLatin1Char(' '));
  const auto marks = prompt->document()->firstBlock().layout()->formats();
  REQUIRE(marks.size() == 1);
  CHECK(marks[0].start == 0);
  CHECK(marks[0].length == put.size());
  QTest::keyClicks(prompt, QStringLiteral("is what?"));
  t.mock.answer(json::array({{{"content", "It starts it."}}}));
  t.panel->send();
  REQUIRE(t.settled());
  CHECK(t.mock.requests().back()["body"]["messages"].dump().find("The message mentions `__libc_start_main`") != std::string::npos);
  REQUIRE(t.work->chat().entries.front().mentions.size() == 1);
  // Its chip in the message has the name without the quotes.
  settle();
  QStringList chips;
  for (const QWidget* c : t.shown<QWidget>("AiChatUserChip")) chips << c->accessibleName();
  CAPTURE(chips.join(QStringLiteral(" | ")).toStdString());
  CHECK(chips.contains(QStringLiteral("<EXTERNAL>::__libc_start_main")));
  // Asked again, it goes with it again.
  t.mock.answer(json::array({{{"content", "It starts it, once more."}}}));
  Q_EMIT t.transcript->link(QUrl(QStringLiteral("geryon-ai:retry")));
  REQUIRE(t.settled());
  const json again = t.mock.requests().back()["body"]["messages"];
  CHECK(again.dump().find("The message mentions `__libc_start_main`") != std::string::npos);
  // `/` has the same card.
  prompt->setPlainText(QStringLiteral("/"));
  CHECK(offered().front() == QStringLiteral("/explain"));
  CHECK(as_wide());
}

TEST_CASE("Types and strings are picked as functions are: over the composer, several at once" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  auto* add = t.in_panel<QToolButton>("AiChatAddContext");
  REQUIRE(add != nullptr);
  const auto open = [&](const char* words) -> ui::ContextPicker* {
    Q_EMIT add->menu()->aboutToShow();
    for (QAction* a : add->menu()->actions()) {
      if (a->text() == QLatin1String(words) || a->text() == QString::fromUtf8(words)) a->trigger();
    }
    settle();
    ui::ContextPicker* shown = nullptr;
    for (ui::ContextPicker* p : t.window->findChildren<ui::ContextPicker*>()) {
      if (p->isVisible()) shown = p;
    }
    return shown;
  };
  ui::ContextPicker* strings = open("Strings…");
  REQUIRE(strings != nullptr);
  auto* filter = strings->findChild<QLineEdit*>(QStringLiteral("AiContextPickerFilter"));
  QTest::keyClicks(filter, QStringLiteral("Hello from"));  // with its space
  CHECK(filter->text() == QStringLiteral("Hello from"));
  QTest::keyClick(filter, Qt::Key_Return);
  settle();
  REQUIRE(t.work->chat().context.items.size() == 1);
  CHECK(t.work->chat().context.items[0].kind == ui::ContextItem::Kind::String);
  ui::ContextPicker* types = open("Data types…");
  REQUIRE(types != nullptr);
  filter = types->findChild<QLineEdit*>(QStringLiteral("AiContextPickerFilter"));
  QTest::keyClick(filter, Qt::Key_Space);
  QTest::keyClick(filter, Qt::Key_Down);
  QTest::keyClick(filter, Qt::Key_Space);
  CHECK(types->ticked() == 2);
  QTest::keyClick(filter, Qt::Key_Return);
  settle();
  REQUIRE(t.work->chat().context.items.size() == 3);
  CHECK(t.work->chat().context.items[1].kind == ui::ContextItem::Kind::Type);
  CHECK(t.work->chat().context.items[2].kind == ui::ContextItem::Kind::Type);
}

TEST_CASE("Every turn's head says what answered: the action, and the profile it went to" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  const auto heads = [&] {
    settle();
    QStringList out;
    for (const QLabel* l : t.shown<QLabel>("AiChatWho")) out << l->text();
    return out;
  };
  // A question's, whose words are shown as they'd be read; what's sent has them as they were.
  t.mock.answer(json::array({{{"content", "It prints with `puts`.\n\nNext: What does `puts` print?"}}, {{"content", "A line."}}}));
  t.say(QStringLiteral("what does `corpus_main` do?"));
  REQUIRE(t.settled());
  CHECK(heads() == QStringList{QStringLiteral("· mock")});
  const auto said = t.shown<QLabel>("AiChatUserText");
  REQUIRE(said.size() == 1);
  CHECK(said[0]->text() == QStringLiteral("what does corpus_main do?"));
  const auto next = t.shown<QPushButton>("AiChatFollowUp");
  REQUIRE(next.size() == 1);
  CHECK(next[0]->text() == QStringLiteral("What does puts print?"));
  next[0]->click();
  REQUIRE(wait_for([&] { return t.work->chat().entries.size() == 4 && !t.work->chat().running; }));
  CHECK(t.work->chat().entries[2].text == QStringLiteral("What does `puts` print?"));
  // An action's, whose answer is only a card.
  t.mock.answer(json::array({{{"content", R"({"comments": [{"address": "0010119e", "kind": "eol", "text": "says hello", "confidence": 90, "reason": "the greeting"}]})"}}}));
  const std::shared_ptr<ui::ProgramDocument> document = t.tab->document();
  REQUIRE(t.work->run(document, *document->listing().function_at(*document->listing().find("corpus_main")), QStringLiteral("comment"), {}, t.work->chat().id));
  REQUIRE(wait_for([&] { return !t.work->chat().running && t.work->review().size() == 1; }));
  CHECK(heads() == QStringList{QStringLiteral("· mock"), QStringLiteral("· mock"), QStringLiteral("· Comment · mock")});
  CHECK(t.transcript->markdown().contains(QStringLiteral("**Assistant** · Comment · mock")));
}

TEST_CASE("The Assistant opened and closed by its command gives the keys back to where they were" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  QAction* command = t.window->commands().action(QStringLiteral("assistant.toggle"));
  REQUIRE(command != nullptr);
  ads::CDockWidget* dock = t.window->ai_commands().assistant_dock();
  t.window->activateWindow();
  if (!dock->isClosed()) dock->toggleView(false);
  settle();
  t.tab->view()->setFocus();
  settle();
  REQUIRE(t.tab->view()->hasFocus());
  command->trigger();
  settle();
  CHECK(t.panel->prompt()->hasFocus());
  command->trigger();  // it has them: closed
  settle();
  REQUIRE(dock->isClosed());
  CHECK(t.tab->view()->hasFocus());

  // With another tab opened in front of that one meanwhile, that tab stays in front and has them.
  command->trigger();
  settle();
  REQUIRE(t.panel->prompt()->hasFocus());
  t.window->commands().action(QStringLiteral("graph.function.open"))->trigger();
  REQUIRE(wait_for([&] { return !t.tab->isVisible(); }));
  CHECK(t.panel->prompt()->hasFocus());
  command->trigger();
  settle();
  REQUIRE(dock->isClosed());
  CHECK_FALSE(t.tab->isVisible());
  const ui::EditorTab* front = t.window->editor().current_page();
  REQUIRE(front != nullptr);
  CHECK(front->isAncestorOf(t.window->focusWidget()));
}
