// What of the program goes with a message: the chips, what + adds, how each function is sent.
#include <QAction>
#include <QLineEdit>
#include <QMenu>
#include <QTimer>

#include "context_chips.hh"
#include "geryon/ai/context.hh"
#include "geryon/ui/program_document.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

std::vector<ui::ContextChip*> chips(const Talk& t) {
  std::vector<ui::ContextChip*> out;
  for (auto* c : t.panel->findChildren<ui::ContextChip*>(QStringLiteral("AiChatItemChip"))) {
    if (c->isVisibleTo(t.panel)) out.push_back(c);
  }
  return out;
}

ui::ContextItem function(const Talk& t, const char* name, ai::FunctionForm form) {
  ui::ContextItem item;
  item.name = QString::fromLatin1(name);
  item.at = t.tab->view()->model().find(name)->str();
  item.form = form;
  return item;
}

/// What the last request said of the user's last message.
std::string sent(const Talk& t) { return t.mock.requests().back()["body"]["messages"].back()["content"].get<std::string>(); }

/// The part of it about a function: from its heading to the next one's.
std::string part(const std::string& whole, const std::string& name) {
  const std::size_t from = whole.find("`" + name + "`");
  if (from == std::string::npos) return {};
  const std::size_t to = whole.find("The user attached", from);
  return whole.substr(from, to == std::string::npos ? to : to - from);
}

}  // namespace

TEST_CASE("Several functions go with a message, each as its chip says: C, listing, or both; again, they aren't said twice" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  // Only what's added: not the cursor's.
  t.panel->toggle_function_chip();
  t.panel->attach(function(t, "corpus_main", ai::FunctionForm::Decompilation));
  t.panel->attach(function(t, "main", ai::FunctionForm::Listing));
  const std::vector<ui::ContextChip*> shown = chips(t);
  REQUIRE(shown.size() == 2);
  CHECK(shown[0]->text() == QStringLiteral("corpus_main"));
  CHECK(shown[0]->form() == QStringLiteral("C"));
  CHECK(shown[1]->form() == QStringLiteral("Listing"));
  t.picture("context-chips");
  // The card lists each with what it takes.
  REQUIRE(wait_for([&] { return t.panel->findChild<QToolButton*>(QStringLiteral("AiChatMeter"))->text() != QStringLiteral("0"); }));
  t.panel->open_meter();
  QStringList parts;
  for (QLabel* l : t.window->findChildren<QLabel*>(QStringLiteral("AiChatMeterPart"))) parts << l->text();
  CAPTURE(parts.join(QStringLiteral(" | ")).toStdString());
  CHECK(parts.contains(QStringLiteral("corpus_main · C")));
  CHECK(parts.contains(QStringLiteral("main · Listing")));
  if (auto* card = t.window->findChild<QWidget*>(QStringLiteral("AiChatMeterPopover"))) card->close();

  t.mock.answer(json::array({{{"content", "One calls the other."}}, {{"content", "As I said."}}}));
  t.say(QStringLiteral("How do these go together?"));
  REQUIRE(t.settled());
  const std::string said = sent(t);
  const std::string first = part(said, "corpus_main"), second = part(said, "main");
  CAPTURE(said);
  CHECK(first.find("Decompiled C") != std::string::npos);
  CHECK(first.find("Disassembly:") == std::string::npos);
  CHECK(second.find("Disassembly:") != std::string::npos);
  CHECK(second.find("Decompiled C") == std::string::npos);
  // The message shows what went with it.
  CHECK(t.work->chat().entries.front().with == QStringList{QStringLiteral("corpus_main · C"), QStringLiteral("main · Listing")});
  t.say(QStringLiteral("Say it again"));
  REQUIRE(t.settled());
  CHECK(sent(t).find("(`corpus_main` is as above.)") != std::string::npos);
  CHECK(sent(t).find("Decompiled C") == std::string::npos);
  // Asked for in another form, it's said as that.
  const int same = 0;
  ui::ContextItem both = function(t, "corpus_main", ai::FunctionForm::Both);
  t.panel->attach(both);
  REQUIRE(chips(t).size() == 2);
  CHECK(chips(t)[same]->form() == QStringLiteral("Listing + C"));
  t.mock.answer(json::array({{{"content", "Once more."}}}));
  t.say(QStringLiteral("And now?"));
  REQUIRE(t.settled());
  CHECK(part(sent(t), "corpus_main").find("Decompiled C") != std::string::npos);
  CHECK(part(sent(t), "corpus_main").find("Disassembly:") != std::string::npos);
}

TEST_CASE("What goes with a thread's messages is the thread's: another has its own, and it's there when the thread is opened again" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  t.panel->toggle_function_chip();  // × on the cursor's, in this thread
  REQUIRE_FALSE(t.panel->function_chip()->isVisibleTo(t.panel));
  t.panel->attach(function(t, "main", ai::FunctionForm::Listing));
  t.mock.answer(json::array({{{"content", "It starts the program."}}}));
  t.say(QStringLiteral("What is this?"));
  REQUIRE(t.settled());
  const QString first = t.work->chat().id;
  t.panel->new_thread();
  QCoreApplication::processEvents();
  CHECK(chips(t).empty());
  CHECK(t.panel->function_chip()->isVisibleTo(t.panel));  // the other thread's × isn't this one's
  REQUIRE(t.work->open_chat(first));
  QCoreApplication::processEvents();
  REQUIRE(chips(t).size() == 1);
  CHECK(chips(t).front()->text() == QStringLiteral("main"));
  CHECK(chips(t).front()->form() == QStringLiteral("Listing"));
  // As it's kept in the project.
  const ui::ChatContext kept = ui::ChatContext::from_json(t.work->chat().context.to_json());
  REQUIRE(kept.items.size() == 1);
  CHECK(kept.items.front().same(t.work->chat().context.items.front()));
  CHECK(kept.items.front().form == ai::FunctionForm::Listing);
  CHECK(ui::ChatContext::from_json(json{{"items", json::array({json{{"kind", "a later kind"}}})}}).items.empty());
}

TEST_CASE("+ lists what there is to send; a row sent already has its tick and takes it away; Functions picks several" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  auto* add = t.panel->findChild<QToolButton*>(QStringLiteral("AiChatAddContext"));
  REQUIRE(add != nullptr);
  const auto row = [&](const QString& starts) -> QAction* {
    Q_EMIT add->menu()->aboutToShow();
    for (QAction* a : add->menu()->actions()) {
      if (a->text().startsWith(starts)) return a;
    }
    return nullptr;
  };
  for (const char* words : {"Function corpus_main", "Functions…", "Data types…", "Strings…", "An address or range…", "Callers of corpus_main", "What corpus_main calls", "References to corpus_main",
                            "Program overview", "Pin a note…"}) {
    CAPTURE(words);
    CHECK(row(QString::fromUtf8(words)) != nullptr);
  }
  CHECK(row(QStringLiteral("Function corpus_main"))->isChecked());
  QAction* callers = row(QStringLiteral("Callers of corpus_main"));
  REQUIRE(callers != nullptr);
  CHECK_FALSE(callers->isChecked());
  callers->trigger();
  REQUIRE(chips(t).size() == 1);
  callers = row(QStringLiteral("Callers of corpus_main"));
  CHECK(callers->isChecked());
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    add->menu()->popup(t.panel->mapToGlobal(QPoint(20, 100)));
    wait_for([] { return false; }, 300);
    add->menu()->grab().save(QString::fromLocal8Bit(shots) + "/context-menu.png");
    add->menu()->close();
  }
  t.panel->toggle_function_chip();
  t.mock.answer(json::array({{{"content", "main does."}}}));
  t.say(QStringLiteral("Who calls it?"));
  REQUIRE(t.settled());
  CHECK(sent(t).find("What calls `corpus_main`:") != std::string::npos);
  CHECK(sent(t).find("main(") != std::string::npos);
  row(QStringLiteral("Callers of corpus_main"))->trigger();
  CHECK(chips(t).empty());

  // Several functions at once: typed for, ticked with Space, added with Enter.
  row(QStringLiteral("Functions…"))->trigger();
  QCoreApplication::processEvents();
  auto* picker = t.window->findChild<ui::ContextPicker*>(QStringLiteral("AiContextPicker"));
  REQUIRE(picker != nullptr);
  auto* filter = picker->findChild<QLineEdit*>(QStringLiteral("AiContextPickerFilter"));
  QTest::keyClicks(filter, QStringLiteral("main"));
  QTest::keyClick(filter, Qt::Key_Space);
  QTest::keyClick(filter, Qt::Key_Down);
  QTest::keyClick(filter, Qt::Key_Space);
  CHECK(picker->ticked() == 2);
  CHECK(picker->findChild<QPushButton*>(QStringLiteral("AiContextPickerAdd"))->text() == QStringLiteral("Add 2"));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    picker->grab().save(QString::fromLocal8Bit(shots) + "/function-picker.png");
  }
  QTest::keyClick(filter, Qt::Key_Return);
  QCoreApplication::processEvents();
  REQUIRE(chips(t).size() == 2);
  CHECK(chips(t).front()->form() == QStringLiteral("Listing + C"));  // the setting's, until one is chosen
}

TEST_CASE("The cursor's function can be sent in another form, or stay where it is" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  auto* chip = qobject_cast<ui::ContextChip*>(t.panel->function_chip());
  REQUIRE(chip != nullptr);
  CHECK(chip->form() == QStringLiteral("Listing + C"));
  const auto choose = [&](const QString& starts, QToolButton* arrow) {
    bool found = false;
    QTimer::singleShot(150, [&] {
      auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
      if (menu == nullptr) return;
      if (std::getenv("GERYON_SCREENSHOTS") != nullptr) menu->grab().save(QString::fromLocal8Bit(std::getenv("GERYON_SCREENSHOTS")) + "/function-form.png");
      QAction* act = nullptr;
      for (QAction* a : menu->actions()) {
        if (a->text().startsWith(starts)) act = a;
      }
      found = act != nullptr;
      menu->close();
      if (act != nullptr) act->trigger();
    });
    arrow->click();
    return found;
  };
  auto* arrow = chip->findChild<QToolButton*>(QStringLiteral("AiChatChipForm"));
  CHECK(choose(QStringLiteral("Listing only"), arrow));
  CHECK(chip->form() == QStringLiteral("Listing"));
  CHECK(choose(QStringLiteral("Follow the cursor"), arrow));
  QCoreApplication::processEvents();
  CHECK_FALSE(t.panel->function_chip()->isVisibleTo(t.panel));
  REQUIRE(chips(t).size() == 1);
  CHECK(chips(t).front()->text() == QStringLiteral("corpus_main"));
  CHECK(chips(t).front()->form() == QStringLiteral("Listing"));
  // Elsewhere, it stayed.
  t.tab->view()->go_to(*t.tab->view()->model().find("main"));
  QCoreApplication::processEvents();
  CHECK(chips(t).front()->text() == QStringLiteral("corpus_main"));
  CHECK_FALSE(t.panel->function_chip()->isVisibleTo(t.panel));
  CHECK(choose(QStringLiteral("Follow the cursor"), chips(t).front()->findChild<QToolButton*>(QStringLiteral("AiChatChipForm"))));
  QCoreApplication::processEvents();
  CHECK(chips(t).empty());
  CHECK(t.panel->function_chip()->isVisibleTo(t.panel));
  CHECK(chip->text() == QStringLiteral("main"));
}
