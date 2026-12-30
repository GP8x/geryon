// The Assistant's conversation: what it looks like as an answer or a run comes in, how it ends,
// and what can be done about it from there.

#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

constexpr const char* kDecompile = R"({"tool": "decompile", "arguments": {"function": "corpus_main"}})";

}  // namespace

TEST_CASE("As an answer comes in, nothing above its last words moves, and the turn never shrinks until it ends" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  // A run: two reads, then an answer with a table and its next questions, in small pieces.
  t.mock.configure({{"delay", 0.01}, {"chunk", 6}});
  t.mock.answer(json::array({{{"content", kDecompile}, {"reasoning", "The function comes first."}},
                             {{"content", R"({"tool": "list_tags", "arguments": {}})"}},
                             {{"content", "It prints a greeting.\n\n| Address | Function | What it does |\n|---|---|---|\n| `00101190` | `corpus_main` | Prints it and returns |\n"
                                          "| `00101060` | `puts` | Writes a line |\n\nThat's all of it.\n\nNext: Who calls corpus_main? | What does puts print?"}}}));
  t.say(QStringLiteral("what does it do?"));
  REQUIRE(t.work->chat().running);
  struct Place {
    QString what;
    int top;
  };
  std::vector<Place> places;  // of the turn's rows, as last seen
  int height = 0;
  QStringList moved, shrank;
  QString text;
  bool told_next = false;
  while (t.work->chat().running) {
    QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    const auto turns = t.shown("AiChatAssistant");
    if (turns.empty() || !t.work->chat().running) continue;
    QWidget* turn = turns.back();
    if (turn->height() <= 1) continue;  // not laid out yet
    if (turn->height() < height) shrank << QStringLiteral("%1 to %2").arg(height).arg(turn->height());
    height = turn->height();
    std::vector<Place> now;
    for (const char* name : {"AiChatFold", "AiChatToolCard", "AiChatAnswer", "AnswerTable"}) {
      const auto all = t.shown(name);
      for (std::size_t k = 0; k < all.size(); ++k) now.push_back({QStringLiteral("%1 %2").arg(QLatin1String(name)).arg(k), all[k]->mapTo(turn, QPoint(0, 0)).y()});
    }
    for (const Place& p : places) {
      const auto still = std::ranges::find(now, p.what, &Place::what);
      if (still == now.end()) {
        moved << p.what + QStringLiteral(" went");
      } else if (still->top != p.top) {
        moved << QStringLiteral("%1 from %2 to %3").arg(p.what).arg(p.top).arg(still->top);
      }
    }
    places = std::move(now);
    told_next = told_next || t.panel->chat_text().contains(QStringLiteral("Next:"));
  }
  CAPTURE(shrank.mid(0, 6).join(QStringLiteral("; ")).toStdString());
  CHECK(shrank.isEmpty());
  CAPTURE(moved.mid(0, 6).join(QStringLiteral("; ")).toStdString());
  CHECK(moved.isEmpty());
  CHECK_FALSE(told_next);  // the next questions come as buttons, never as words first
  QCoreApplication::processEvents();
  CHECK(t.shown("AiChatFollowUp").size() == 2);
  // The steps are still there once it has ended, where they were.
  const auto turns = t.shown("AiChatAssistant");
  REQUIRE_FALSE(turns.empty());
  CHECK(turns.back()->height() >= height - 4);
}

TEST_CASE("Scrolled back while an answer comes, the conversation stays where it is; at the end it follows" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  QString paragraph;
  for (int i = 0; i < 60; ++i) paragraph += QStringLiteral("Paragraph %1 of a long answer that goes past the window.\n\n").arg(i);
  t.mock.answer(json::array({{{"content", paragraph.toStdString()}}}));
  t.say(QStringLiteral("tell me a lot"));
  REQUIRE(t.settled());
  t.mock.configure({{"delay", 0.01}, {"chunk", 6}});
  t.mock.answer(json::array({{{"content", kDecompile}}, {{"content", "And then a second answer, which takes a while to come, so that there are many pieces of it.\n\nAnother paragraph of it, as long.\n\nAnd one more after that."}}}));
  t.say(QStringLiteral("and more"));
  QScrollBar* bar = t.transcript->verticalScrollBar();
  REQUIRE(wait_for([&] { return t.work->chat().running && bar->maximum() > 400 && bar->value() == bar->maximum(); }));
  // The wheel, up: as a person does.
  QWidget* at = t.transcript->viewport();
  for (int k = 0; k < 4; ++k) {
    QWheelEvent wheel(QPointF(20, 20), at->mapToGlobal(QPointF(20, 20)), QPoint(), QPoint(0, 120), Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
    QCoreApplication::sendEvent(at, &wheel);
  }
  const int where = bar->value();
  REQUIRE(where < bar->maximum());
  QStringList moved;
  while (t.work->chat().running) {
    QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    if (bar->value() != where) moved << QString::number(bar->value());
  }
  QCoreApplication::processEvents();
  CAPTURE(where);
  CAPTURE(moved.mid(0, 5).join(QStringLiteral(", ")).toStdString());
  CHECK(moved.isEmpty());
  CHECK(bar->value() == where);
  // A way back to the end, where it follows again.
  auto* latest = t.in_panel<QAbstractButton>("AiChatJumpToLatest");
  REQUIRE(latest != nullptr);
  latest->click();
  CHECK(wait_for([&] { return bar->value() == bar->maximum(); }, 2000));
  CHECK(wait_for([&] { return !latest->isVisible(); }, 2000));
}

TEST_CASE("A table's column widths: unwrapped where they fit, else the long one gives way, never under what can't break") {
  using ui::answer::column_widths;
  using Widths = std::vector<int>;
  CHECK(column_widths({40, 60}, {80, 100}, 200, 10) == Widths{80, 110});               // what's left to the widest
  CHECK(column_widths({90, 140, 60, 30}, {90, 140, 2000, 40}, 600, 12) == Widths{90, 140, 303, 31});  // the long one wraps
  CHECK(column_widths({100, 100}, {300, 300}, 150, 10) == Widths{100, 100});           // not even the narrowest: it scrolls
  CHECK(column_widths({}, {}, 100, 10).empty());
}

TEST_CASE("An answer still coming: the start of its follow-ups and a table not yet one are held back") {
  using ui::answer::settled_part;
  CHECK(settled_part(QStringLiteral("It greets.\n\nNe")) == QStringLiteral("It greets.\n"));
  CHECK(settled_part(QStringLiteral("It greets.\n\n**Next:** Who calls it? | Wh")) == QStringLiteral("It greets.\n"));
  CHECK(settled_part(QStringLiteral("It greets.\nNever mind")) == QStringLiteral("It greets.\nNever mind"));
  CHECK(settled_part(QStringLiteral("Next")) == QStringLiteral("Next"));  // its first words: shown
  CHECK(settled_part(QStringLiteral("So:\n\n| A | B |\n|--")) == QStringLiteral("So:\n"));
  CHECK(settled_part(QStringLiteral("So:\n\n| A | B |\n|---|---|")) == QStringLiteral("So:\n\n| A | B |\n|---|---|"));
  CHECK(settled_part(QStringLiteral("So:\n\n| A | B |\n|---|---|\n| one | tw")).endsWith(QStringLiteral("| one | tw")));
}

TEST_CASE("An answer's table shares its width: a chip is never cut, the long text wraps") {
  Gui gui;
  QWidget host;
  auto* box = new QVBoxLayout(&host);
  const auto view = [&] {
    auto* v = new ui::AnswerView(&host);
    v->set_code_font(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    v->set_resolver([](const QString& words, bool) {
      if (words.startsWith(QLatin1String("0010"))) return ui::answer::Named{ui::answer::Entity::Address, QStringLiteral("geryon:") + words};
      return words.contains(QLatin1Char('_')) ? ui::answer::Named{ui::answer::Entity::Function, QStringLiteral("geryon:") + words} : ui::answer::Named{};
    });
    box->addWidget(v);
    return v;
  };
  ui::AnswerView* table = view();
  ui::AnswerView* alone = view();  // a chip by itself: how wide it is
  box->addStretch(1);
  const QString said = QStringLiteral("Mixes the client nonce with a constant and runs the result through HKDF; the output is kept in the session for the rest of the connection.");
  table->set_markdown(QStringLiteral("| Address | Function | What it does | Risk |\n|---|---|---|---|\n| `00104a20` | `derive_session_key` | %1 | high |\n| `00104b90` | `copy_key` | Copies the key. | low |").arg(said));
  alone->set_markdown(QStringLiteral("`derive_session_key`"));
  host.resize(560, 500);
  host.show();
  QCoreApplication::processEvents();
  // The cells, by row, left to right: what has the text cursor and no children of its own.
  QWidget* t = table->findChild<QWidget*>(QStringLiteral("AnswerTable"));
  REQUIRE(t != nullptr);
  std::vector<QWidget*> cells;
  for (QWidget* w : t->findChildren<QWidget*>()) {
    if (w->cursor().shape() == Qt::IBeamCursor) cells.push_back(w);
  }
  REQUIRE(cells.size() == 12);
  // A row's cells start at their own heights (their words are on one line): by row, then across.
  std::ranges::sort(cells, {}, [t](const QWidget* w) { return w->mapTo(t, QPoint(0, 0)).y(); });
  for (auto row = cells.begin(); row != cells.end(); row += 4) std::ranges::sort(row, row + 4, {}, [t](const QWidget* w) { return w->mapTo(t, QPoint(0, 0)).x(); });
  const int chip = alone->unit_widgets().front()->sizeHint().width();
  CAPTURE(chip);
  CHECK(cells[5]->width() >= chip);
  CHECK(cells[4]->width() >= cells[4]->sizeHint().width());
  CHECK(cells[7]->width() >= QFontMetrics(cells[7]->font()).horizontalAdvance(QStringLiteral("high")));
  // The long one has what's left, and wraps.
  CHECK(cells[6]->width() > cells[5]->width());
  CHECK(cells[6]->height() > 2 * cells[10]->height());
  CHECK(cells[7]->mapTo(t, QPoint(cells[7]->width(), 0)).x() <= t->width());
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) host.grab().save(QString::fromLocal8Bit(shots) + "/answer-table.png");
  // As it streams, its cells are set in place: a row added doesn't make it again.
  const QString start = QStringLiteral("| A | B |\n|---|---|\n| one | tw");
  table->set_markdown(start);
  const std::vector<QWidget*> before = table->unit_widgets();
  table->set_markdown(start + QStringLiteral("o |"));
  CHECK(table->unit_widgets() == before);
  table->set_markdown(start + QStringLiteral("o |\n| three | four |"));
  CHECK(table->unit_widgets() == before);
}

TEST_CASE("While it answers, the composer always has a Stop, and the conversation has none" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  t.mock.configure({{"delay", 0.05}});
  t.mock.answer(json::array({{{"content", "A slow answer that goes on for a long time, so it can be stopped while something is being typed."}}}));
  t.say(QStringLiteral("what is this?"));
  REQUIRE(wait_for([&] { return t.panel->chat_text().contains(QStringLiteral("A slow")); }));
  CHECK(t.in_panel("AiChatStop") == nullptr);
  REQUIRE(t.in_panel("AiChatStatus") != nullptr);
  t.panel->prompt()->setPlainText(QStringLiteral("a draft"));
  QCoreApplication::processEvents();
  auto* stop = t.in_panel<QToolButton>("AiChatStopAnswer");
  REQUIRE(stop != nullptr);
  CHECK(t.panel->send_button()->isVisibleTo(t.panel));
  CHECK_FALSE(t.panel->send_button()->toolTip().startsWith(QStringLiteral("Stop")));
  t.picture("composer-stop");
  stop->click();
  REQUIRE(t.settled());
  CHECK(t.panel->prompt()->toPlainText() == QStringLiteral("a draft"));
  QCoreApplication::processEvents();
  CHECK(t.in_panel("AiChatStopAnswer") == nullptr);
}

TEST_CASE("The mouse onto an earlier answer shows its buttons, and moves nothing") {
  Gui gui;
  ui::ChatTranscript transcript;
  transcript.resize(420, 700);
  using Piece = ui::ChatPiece;
  std::vector<Piece> pieces(4);
  pieces[0].kind = pieces[2].kind = Piece::Kind::User;
  pieces[0].text = QStringLiteral("first");
  pieces[2].text = QStringLiteral("second");
  pieces[1].kind = pieces[3].kind = Piece::Kind::Answer;
  pieces[1].text = QStringLiteral("One answer.");
  pieces[3].text = QStringLiteral("Another.");
  pieces[1].entry = 1;
  pieces[3].entry = 3;
  pieces[3].retry = true;
  transcript.show_pieces(pieces, QString());
  transcript.show();
  QCoreApplication::processEvents();
  const auto turns = transcript.findChildren<QWidget*>(QStringLiteral("AiChatAssistant"));
  REQUIRE(turns.size() == 2);
  const int height = turns[0]->height(), below = turns[1]->y();
  auto* actions = turns[0]->findChild<QWidget*>(QStringLiteral("AiChatAnswerActions"));
  REQUIRE(actions != nullptr);
  CHECK_FALSE(actions->isVisible());
  QEvent enter(QEvent::Enter), leave(QEvent::Leave);
  QCoreApplication::sendEvent(turns[0], &enter);
  QCoreApplication::processEvents();
  CHECK(actions->isVisible());
  CHECK(turns[0]->height() == height);
  CHECK(turns[1]->y() == below);
  QCoreApplication::sendEvent(turns[0], &leave);
  QCoreApplication::processEvents();
  CHECK_FALSE(actions->isVisible());
  CHECK(turns[0]->height() == height);
  // The last answer's are always there.
  CHECK(turns[1]->findChild<QWidget*>(QStringLiteral("AiChatAnswerActions"))->isVisible());
}

TEST_CASE("Stopped at a limit: a card that says what was spent, carries on, or raises the limit" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  // The token budget.
  t.set(ai::keys::agent_max_tokens, std::int64_t{300});
  t.mock.answer(json::array({{{"content", kDecompile}, {"prompt_tokens", 290}, {"completion_tokens", 30}}}));
  t.say(QStringLiteral("look at main"));
  REQUIRE(t.settled());
  QCoreApplication::processEvents();
  auto cards = t.shown("AiChatLimit");
  REQUIRE(cards.size() == 1);
  QStringList said;
  for (QLabel* l : cards[0]->findChildren<QLabel*>()) said << l->text();
  const QString all = said.join(QLatin1Char('\n'));
  CAPTURE(all.toStdString());
  CHECK(all.contains(QStringLiteral("It stopped at the token budget")));
  CHECK(all.contains(QStringLiteral("320 of 300 tokens")));
  t.picture("limit-card");
  const auto press = [&](const char* name) {
    auto* b = t.in_panel<QAbstractButton>(name);
    REQUIRE(b != nullptr);
    b->click();
  };
  // Kept with the thread: opened again, it's there.
  const QString id = t.work->chat().id;
  t.work->new_chat();
  REQUIRE(t.work->open_chat(id));
  QCoreApplication::processEvents();
  CHECK(t.shown("AiChatLimit").size() == 1);
  // Continue: the thread goes on, with a budget of its own.
  t.mock.answer(json::array({{{"content", "It greets."}}}));
  press("AiChatContinue");
  CHECK(t.work->chat().running);
  REQUIRE(t.settled());
  CHECK(t.panel->chat_text().contains(QStringLiteral("It greets.")));
  QCoreApplication::processEvents();
  CHECK(t.in_panel("AiChatContinue") == nullptr);  // it has gone on: the card only says
  // The step limit, and the limit doubled.
  t.set(ai::keys::agent_max_tokens, std::int64_t{200000});
  t.set(ai::keys::agent_max_steps, std::int64_t{1});
  t.mock.answer(json::array({{{"content", kDecompile}}, {{"content", kDecompile}}, {{"content", kDecompile}}}));
  t.say(QStringLiteral("look again"));
  REQUIRE(t.settled());
  QCoreApplication::processEvents();
  CHECK(t.panel->chat_text().contains(QStringLiteral("It stopped at the step limit")));
  t.mock.answer(json::array({{{"content", "Done now."}}}));
  press("AiChatDouble");
  CHECK(t.gui->store->get(ai::keys::agent_max_steps) == 2);
  REQUIRE(t.settled());
  CHECK(t.panel->chat_text().contains(QStringLiteral("Done now.")));
  // An answer cut off at its own limit.
  t.mock.answer(json::array({{{"content", "It starts by"}, {"finish_reason", "length"}}}));
  t.say(QStringLiteral("in full"));
  REQUIRE(t.settled());
  QCoreApplication::processEvents();
  CHECK(t.panel->chat_text().contains(QStringLiteral("The answer was cut off at its length limit")));
}

TEST_CASE("What a fold holds is set in from its line, and a tool's call is a card that stays open") {
  Gui gui;
  ui::ChatTranscript transcript;
  transcript.resize(460, 700);
  using Piece = ui::ChatPiece;
  std::vector<Piece> pieces(4);
  pieces[0].kind = Piece::Kind::Reasoning;
  pieces[0].text = QStringLiteral("The entry point calls it.");
  pieces[1].kind = pieces[2].kind = Piece::Kind::Tool;
  pieces[1].text = pieces[2].text = QStringLiteral("decompile");
  pieces[1].arguments = QStringLiteral(R"({"function":"corpus_main","limit":50})");
  pieces[1].detail = pieces[1].arguments + QStringLiteral(" → int corpus_main(void)");
  pieces[2].arguments = QStringLiteral(R"({"function":"nowhere"})");
  pieces[2].detail = pieces[2].arguments + QStringLiteral(" ✗ there's no function nowhere");
  pieces[2].failed = true;
  pieces[3].kind = Piece::Kind::Answer;
  pieces[3].text = QStringLiteral("It greets");
  transcript.show_pieces(pieces, QString());
  transcript.show();
  QCoreApplication::processEvents();
  const auto folds = [&] {
    std::vector<QAbstractButton*> out;
    for (QAbstractButton* b : transcript.findChildren<QAbstractButton*>(QStringLiteral("AiChatFold"))) {
      if (b->isVisible()) out.push_back(b);
    }
    return out;
  };
  REQUIRE(folds().size() == 2);
  for (QAbstractButton* f : folds()) f->setChecked(true);
  QCoreApplication::processEvents();
  auto* thought = transcript.findChild<QLabel*>(QStringLiteral("AiChatReasoning"));
  REQUIRE(thought != nullptr);
  CHECK(thought->mapTo(transcript.widget(), QPoint(0, 0)).x() >= folds()[0]->mapTo(transcript.widget(), QPoint(0, 0)).x() + ui::space(ui::Space::L));
  // A card per call, in words; opened, its arguments a row each, and what it gave.
  const auto cards = [&] {
    std::vector<QFrame*> out;
    for (QFrame* f : transcript.findChildren<QFrame*>(QStringLiteral("AiChatToolCard"))) {
      if (f->isVisible()) out.push_back(f);
    }
    return out;
  };
  REQUIRE(cards().size() == 2);
  CHECK(folds()[1]->text() == QStringLiteral("Looked at 1 thing"));  // the other wasn't there to look at
  const auto texts = [](QWidget* w) {
    QStringList out;
    for (QWidget* chip : w->findChildren<QWidget*>(QStringLiteral("RunStepChip"))) {
      if (chip->isVisible()) out << chip->accessibleName();
    }
    for (QLabel* l : w->findChildren<QLabel*>()) {
      if (l->isVisible() && !l->text().isEmpty()) out << l->text();
    }
    for (QPlainTextEdit* e : w->findChildren<QPlainTextEdit*>()) {
      if (e->isVisible()) out << e->toPlainText();
    }
    return out;
  };
  CHECK(texts(cards()[0]).contains(QStringLiteral("corpus_main")));
  CHECK_FALSE(texts(cards()[0]).contains(QStringLiteral("limit")));
  auto* head = cards()[0]->findChild<QAbstractButton*>(QStringLiteral("AiChatToolHead"));
  REQUIRE(head != nullptr);
  head->click();
  QCoreApplication::processEvents();
  CHECK(texts(cards()[0]).contains(QStringLiteral("limit")));
  CHECK(texts(cards()[0]).contains(QStringLiteral("50")));
  CHECK(cards()[1]->property("failed").toBool());
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) transcript.grab().save(QString::fromLocal8Bit(shots) + "/tool-cards.png");
  // More of the answer comes: the card is still open.
  pieces[3].text += QStringLiteral(", and returns.");
  transcript.show_pieces(pieces, QString());
  pieces.insert(pieces.begin() + 3, pieces[1]);
  transcript.show_pieces(pieces, QString());
  QCoreApplication::processEvents();
  REQUIRE(cards().size() == 3);
  CHECK(texts(cards()[0]).contains(QStringLiteral("limit")));
  CHECK_FALSE(texts(cards()[2]).contains(QStringLiteral("limit")));
}

TEST_CASE("The context card: set in from its frame, with what's used and what of" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  auto* meter = t.panel->findChild<QToolButton*>(QStringLiteral("AiChatMeter"));
  REQUIRE(wait_for([&] { return !meter->text().isEmpty() && meter->text() != QLatin1String("0"); }));
  meter->click();
  ui::Popover* pop = nullptr;
  REQUIRE(wait_for([&] {
    for (QWidget* w : QApplication::allWidgets()) {
      if (w->objectName() == QLatin1String("AiChatMeterPopover") && w->isVisible()) pop = qobject_cast<ui::Popover*>(w);
    }
    return pop != nullptr;
  }));
  QCoreApplication::processEvents();
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    pop->grab().save(QString::fromLocal8Bit(shots) + "/context-card.png");
  }
  const auto parts = pop->findChildren<QLabel*>(QStringLiteral("AiChatMeterPart"));
  REQUIRE_FALSE(parts.empty());
  CHECK(parts.front()->mapTo(pop, QPoint(0, 0)).x() >= pop->card().left() + ui::space(ui::Space::L));
  CHECK(pop->findChild<QWidget*>(QStringLiteral("AiChatMeterBar")) != nullptr);
  pop->close();
}

TEST_CASE("Messages typed while it answers all wait, in order, with their own thread" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  t.mock.configure({{"delay", 0.05}});
  t.mock.answer(json::array({{{"content", "A slow answer, taking its time to come out, chunk by chunk, and on and on."}}, {{"content", "The second."}}, {{"content", "The third."}}}));
  t.say(QStringLiteral("what is this?"));
  REQUIRE(wait_for([&] { return t.work->chat().running; }));
  t.say(QStringLiteral("and that?"));
  t.say(QStringLiteral("and the other?"));
  CHECK(t.panel->chat_text().contains(QStringLiteral("Next: and that?")));
  CHECK(t.panel->chat_text().contains(QStringLiteral("Next: and the other?")));
  // Another thread in front: nothing of the first's is sent there.
  const QString first = t.work->chat().id;
  t.panel->new_thread();
  QCoreApplication::processEvents();
  CHECK_FALSE(t.panel->chat_text().contains(QStringLiteral("and that?")));
  REQUIRE(wait_for([&] {
    const ui::AiChat* c = t.work->find_thread(first);
    return c != nullptr && !c->running;
  }));
  wait_for([] { return false; }, 300);
  CHECK(t.work->chat().entries.empty());
  // Back in it, they go, one after the other.
  REQUIRE(t.work->open_chat(first));
  REQUIRE(wait_for([&] { return t.panel->chat_text().contains(QStringLiteral("The third.")); }, 20000));
  const QString all = t.panel->chat_text();
  CHECK(all.indexOf(QStringLiteral("and that?")) < all.indexOf(QStringLiteral("The second.")));
  CHECK(all.indexOf(QStringLiteral("The second.")) < all.indexOf(QStringLiteral("and the other?")));
  CHECK_FALSE(all.contains(QStringLiteral("Next:")));
}

TEST_CASE("A request that fails says why in plain words, with what to do about it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  t.mock.fail({401, 401, 401, 401});
  t.say(QStringLiteral("hello"));
  REQUIRE(t.settled());
  QCoreApplication::processEvents();
  const auto cards = t.shown("AiChatFailed");
  REQUIRE(cards.size() == 1);
  CHECK(t.panel->chat_text().contains(QStringLiteral("The endpoint refused the key")));
  CHECK(t.in_panel("AiChatSetKey") != nullptr);
  CHECK(t.in_panel("AiChatRetry") != nullptr);
  // The raw words behind Details.
  auto* details = t.in_panel<QAbstractButton>("AiChatFailedDetails");
  REQUIRE(details != nullptr);
  details->click();
  QCoreApplication::processEvents();
  QStringList said;
  for (QLabel* l : cards[0]->findChildren<QLabel*>()) {
    if (l->isVisible()) said << l->text();
  }
  CHECK(said.join(QLatin1Char('\n')).contains(QStringLiteral("mock failure 401")));
  t.picture("failed-card");
}

TEST_CASE("Stopping a run that has proposed changes asks first, and can keep them for review" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  const auto start = [&] {
    t.mock.configure({{"delay", 0.05}});
    t.mock.answer(json::array({{{"content", R"({"tool": "rename_variable", "arguments": {"function": "corpus_main", "name": "pcVar1", "new_name": "size_word"}})"}},
                               {{"content", "A long answer that takes its time to come, a few letters at a time, slowly, so it can be stopped before it has ended."}}}));
    t.panel->agent()->setChecked(true);
    t.say(QStringLiteral("name pcVar1"));
    REQUIRE(wait_for([&] { return t.panel->chat_text().contains(QStringLiteral("A long")); }));
  };
  start();
  // Asked; canceled, it goes on.
  auto met = answer_modals({click(QStringLiteral("Cancel"))}, 5000);
  t.panel->send_button()->click();  // Stop: the box is empty
  CHECK(met->titles.size() == 1);
  CHECK(t.work->chat().running);
  // Stopped, and what it proposed kept.
  met = answer_modals({click(QStringLiteral("Stop and review them"))}, 5000);
  t.panel->send_button()->click();
  CHECK(met->titles.size() == 1);
  REQUIRE(t.settled());
  CHECK(wait_for([&] { return t.work->pending() == 1; }, 5000));
}

TEST_CASE("Small things: a follow-up leaves your draft alone, Up recalls what you said, a thread opened again has its answers' feet" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  t.mock.answer(json::array({{{"content", "It greets.\n\nNext: Who calls it?"}, {"prompt_tokens", 1200}, {"completion_tokens", 80}}, {{"content", "main does."}}}));
  t.say(QStringLiteral("what does it do?"));
  REQUIRE(t.settled());
  QCoreApplication::processEvents();
  t.panel->prompt()->setPlainText(QStringLiteral("my draft"));
  auto* ask = t.in_panel<QAbstractButton>("AiChatFollowUp");
  REQUIRE(ask != nullptr);
  ask->click();
  REQUIRE(wait_for([&] { return t.panel->chat_text().contains(QStringLiteral("main does.")); }));
  REQUIRE(t.settled());
  CHECK(t.panel->prompt()->toPlainText() == QStringLiteral("my draft"));
  // Up in an empty box: what was said, the last first.
  t.panel->prompt()->clear();
  QTest::keyClick(t.panel->prompt(), Qt::Key_Up);
  CHECK(t.panel->prompt()->toPlainText() == QStringLiteral("Who calls it?"));
  QTest::keyClick(t.panel->prompt(), Qt::Key_Up);
  CHECK(t.panel->prompt()->toPlainText() == QStringLiteral("what does it do?"));
  QTest::keyClick(t.panel->prompt(), Qt::Key_Down);
  CHECK(t.panel->prompt()->toPlainText() == QStringLiteral("Who calls it?"));
  t.panel->prompt()->clear();
  // An action with words after it: they go with it, and show in what was asked.
  {
    const QString before = t.work->chat().id;
    t.mock.answer(json::array({{{"content", "It can't fail."}}}));
    t.say(QStringLiteral("/explain the error path"));
    REQUIRE(wait_for([&] { return t.panel->chat_text().contains(QStringLiteral("It can't fail.")); }));
    REQUIRE(t.settled());
    CHECK(t.work->chat().id == before);
    CHECK(t.panel->chat_text().contains(QStringLiteral("Explain: the error path")));
    CHECK(t.mock.requests().back()["body"]["messages"].back()["content"].get<std::string>().ends_with("The user adds: the error path"));
    CHECK(t.panel->prompt()->toPlainText().isEmpty());
  }
  // Opened again from where it's kept: what each answer took, and its buttons.
  const QString id = t.work->chat().id;
  const auto feet = [&] {
    QStringList out;
    for (QLabel* l : t.shown<QLabel>("AiChatStats")) out << l->text();
    return out;
  };
  const QStringList were = feet();
  CHECK(were.value(0).contains(QStringLiteral("1.2k in")));
  t.work->new_chat();  // none of it in front as the project closes
  t.window->commands().action(QStringLiteral("project.close"))->trigger();
  REQUIRE(wait_for([&] { return t.work->find_thread(id) == nullptr; }, 10000));
  REQUIRE(t.window->open_project(t.d.path() / (kStem + ".gpr")));
  REQUIRE(t.work->open_chat(id));
  QCoreApplication::processEvents();
  CHECK(feet() == were);
  CHECK_FALSE(t.transcript->findChildren<QWidget*>(QStringLiteral("AiChatBranch")).empty());
}

TEST_CASE("A conversation in a narrow panel is as wide as the panel: long words give way, before the names among them") {
  Gui gui;
  ui::ChatTranscript transcript;
  using Piece = ui::ChatPiece;
  std::vector<Piece> pieces(4);
  for (Piece& p : pieces) p.kind = Piece::Kind::Tool;
  pieces[0].text = QStringLiteral("rename");
  pieces[0].arguments = QStringLiteral(R"({"function":"a_function_with_quite_a_long_name","name":"pcVar1","new_name":"the_word_for_its_size_as_shown"})");
  pieces[0].writes = true;
  pieces[0].ms = 12;
  pieces[1].text = QStringLiteral("decompile");
  pieces[1].arguments = QStringLiteral(R"({"function":"another_function_whose_name_goes_on_and_on_past_any_panel_there_is"})");
  pieces[1].ms = 194;
  pieces[2].text = QStringLiteral("report_finding");
  pieces[2].arguments = QStringLiteral(R"({"title":"a finding whose title is a sentence of its own, long enough to need more than a line"})");
  pieces[3].kind = Piece::Kind::Answer;
  pieces[3].text = QStringLiteral("It prints a greeting with `puts` and returns 0.");
  // Cards with buttons: what waits on you, a limit, a failure, an external tool.
  const auto button = [](const char* text, bool primary) { return ui::ChatButton{.text = QString::fromUtf8(text), .link = QUrl(QStringLiteral("geryon-ai:none")), .name = {}, .primary = primary}; };
  Piece card;
  card.kind = Piece::Kind::Proposals;
  card.text = QStringLiteral("12 changes proposed");
  card.buttons = {button("Review", false), button("Reject", false), button("Accept 12", true)};
  card.total = 12;
  ui::ChatChange change;
  change.kind = QStringLiteral("Rename variable");
  change.now = QStringLiteral("a_variable_with_quite_a_long_name_already");
  change.proposed = QStringLiteral("another_name_for_it_that_is_no_shorter_at_all");
  change.run = QStringLiteral("run");
  change.item = 0;
  card.changes = {change};
  pieces.push_back(card);
  Piece limit;
  limit.kind = Piece::Kind::Limit;
  limit.detail = QStringLiteral("It reached its token budget");
  limit.text = QStringLiteral("It spent 200k of its 200k tokens in 24 steps.");
  limit.buttons = {button("Continue with 200k more", true), button("Answer with what it has", false), button("Token budget…", false)};
  pieces.push_back(limit);
  Piece failed = limit;
  failed.kind = Piece::Kind::Failed;
  failed.detail = QStringLiteral("The endpoint refused the key");
  failed.result = QStringLiteral("HTTP 401: a_word_of_the_server's_own_that_has_no_place_to_break_in_it_at_all");
  failed.buttons = {button("Try again", false), button("Set key…", true)};
  pieces.push_back(failed);
  Piece ask;
  ask.kind = Piece::Kind::Ask;
  ask.text = QStringLiteral("**lookup_symbol** of `an-external-server-with-a-long-name` wants to run.");
  ask.buttons = {button("Run once", true), button("Always in this thread", false), button("Don't run", false)};
  pieces.push_back(ask);
  transcript.resize(700, 900);
  transcript.show_pieces(pieces, QString());
  transcript.show();
  QCoreApplication::processEvents();
  for (QAbstractButton* b : transcript.findChildren<QAbstractButton*>(QStringLiteral("AiChatFold"))) b->setChecked(true);
  for (const int width : {700, 430, 400, 325}) {  // the last: as narrow as the panel goes
    transcript.resize(width, 900);
    for (int i = 0; i < 5; ++i) QCoreApplication::processEvents();
    CAPTURE(width);
    CAPTURE(transcript.viewport()->width());
    CHECK(transcript.widget()->width() <= transcript.viewport()->width());
    // How long each call took is in sight too.
    for (const QWidget* took : transcript.findChildren<QWidget*>(QStringLiteral("AiChatToolTook"))) {
      if (took->isVisible()) CHECK(took->mapTo(transcript.viewport(), QPoint(took->width(), 0)).x() <= transcript.viewport()->width());
    }
    // What it did is cut only where that leaves what it did it to whole.
    for (const QWidget* did : transcript.findChildren<QWidget*>(QStringLiteral("AiChatToolWords"))) {
      if (width < 400 || !did->isVisible() || did->width() >= did->sizeHint().width()) continue;
      for (const QWidget* name : did->parentWidget()->findChildren<QWidget*>(QStringLiteral("RunStepChip"))) CHECK(name->width() >= name->sizeHint().width());
    }
    // No name runs out of its line, however narrow.
    for (const QWidget* name : transcript.findChildren<QWidget*>(QStringLiteral("RunStepChip"))) {
      if (name->isVisible()) CHECK(name->geometry().right() < name->parentWidget()->width());
    }
    // What's too wide, by name, where something is.
    if (transcript.widget()->width() > transcript.viewport()->width()) {
      for (const QWidget* w : transcript.widget()->findChildren<QWidget*>()) {
        if (w->isVisible() && w->minimumSizeHint().width() > transcript.viewport()->width() - 2 * ui::space(ui::Space::M)) {
          MESSAGE(w->metaObject()->className(), " ", w->objectName().toStdString(), " ", w->minimumSizeHint().width());
        }
      }
    }
  }
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) transcript.grab().save(QString::fromLocal8Bit(shots) + "/tool-cards-narrow.png");
}
