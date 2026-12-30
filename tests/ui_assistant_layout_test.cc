// The AI layout: where panels and views open in it, the conversation's header, the threads.

#include <QMenu>
#include <QSignalSpy>
#include <QListWidget>

#include <DockAreaTabBar.h>
#include <DockAreaTitleBar.h>
#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>

#include "geryon/ui/code_ai.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/thread_list.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

/// The window's dock areas with a panel open in them.
std::vector<ads::CDockAreaWidget*> areas(ui::MainWindow& window) {
  std::vector<ads::CDockAreaWidget*> out;
  for (ads::CDockWidget* d : window.findChildren<ads::CDockWidget*>()) {
    if (d->isClosed() || d->dockAreaWidget() == nullptr || std::ranges::find(out, d->dockAreaWidget()) != out.end()) continue;
    out.push_back(d->dockAreaWidget());
  }
  return out;
}

ads::CDockWidget* dock(ui::MainWindow& window, const char* id) {
  ads::CDockWidget* d = window.dock_manager()->findDockWidget(QLatin1String(id));  // one never opened has no parent
  REQUIRE(d != nullptr);
  return d;
}

}  // namespace

TEST_CASE("The AI layout's places: side panels open beside Threads, the lists beside the run's changes, the decompiler where it was" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::MainWindow& window = *t.window;
  const auto run = [&](const char* id) {
    QAction* a = window.commands().action(QLatin1String(id));
    REQUIRE(a != nullptr);
    a->trigger();
    QCoreApplication::processEvents();
  };
  run("assistant.agent_view");
  REQUIRE(window.agent_view());
  wait_for([] { return false; }, 100);
  ads::CDockWidget* threads = dock(window, "threads");
  ads::CDockWidget* changes = dock(window, "run_changes");
  const std::size_t before = areas(window).size();
  const auto opens_beside = [&](const char* panel, ads::CDockWidget* beside) {
    run((std::string("view.panel.") + panel).c_str());
    ads::CDockWidget* d = dock(window, panel);
    CAPTURE(panel);
    CHECK_FALSE(d->isClosed());
    CHECK(d->dockAreaWidget() == beside->dockAreaWidget());
    CHECK_FALSE(threads->isClosed());
    CHECK_FALSE(changes->isClosed());
    CHECK(areas(window).size() == before);
  };
  opens_beside("functions", threads);
  opens_beside("project", threads);
  opens_beside("strings", changes);
  opens_beside("references", changes);
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    window.grab().save(QString::fromLocal8Bit(shots) + "/ai-layout-panels.png");
  }
  // The decompiler, closed and opened again: in the code's one group, first.
  REQUIRE(window.editor().groups().size() == 1);
  ui::DecompilerTab* decompiler = nullptr;
  for (ui::EditorTab* tab : window.editor().all_tabs()) {
    if (auto* d = qobject_cast<ui::DecompilerTab*>(tab)) decompiler = d;
  }
  REQUIRE(decompiler != nullptr);
  window.editor().show_tab(decompiler);
  run("tab.close");
  run("view.panel.decompiler");
  QCoreApplication::processEvents();
  CHECK(window.editor().groups().size() == 1);
  REQUIRE_FALSE(window.editor().all_tabs().empty());
  CHECK(qobject_cast<ui::DecompilerTab*>(window.editor().all_tabs().front()) != nullptr);
  // Kept with the session and read back: the same places.
  window.workspace().save_session();
  REQUIRE(window.workspace().restore_session());
  QCoreApplication::processEvents();
  REQUIRE(window.agent_view());
  run("view.panel.symbol_tree");
  CHECK(dock(window, "symbol_tree")->dockAreaWidget() == dock(window, "threads")->dockAreaWidget());
  // Code again: its panels are its own.
  run("assistant.agent_view");
  REQUIRE_FALSE(window.agent_view());
  run("view.panel.functions");
  CHECK(dock(window, "functions")->dockAreaWidget() == dock(window, "project")->dockAreaWidget());
}

TEST_CASE("The AI layout's conversation is headed by its thread's name, not a tab; it's renamed there" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::MainWindow& window = *t.window;
  t.mock.answer(json::array({{{"content", "It greets."}}}));
  t.say(QStringLiteral("what does main do?"));
  REQUIRE(t.settled());
  window.commands().action(QStringLiteral("assistant.agent_view"))->trigger();
  wait_for([] { return false; }, 200);
  ads::CDockAreaWidget* area = dock(window, "assistant")->dockAreaWidget();
  REQUIRE(area != nullptr);
  CHECK_FALSE(area->titleBar()->tabBar()->isVisible());
  auto* title = window.findChild<QLabel*>(QStringLiteral("AssistantThreadTitle"));
  REQUIRE(title != nullptr);
  CHECK(title->isVisible());
  CHECK(title->property("whole").toString() == QStringLiteral("what does main do?"));
  // A click renames it in its place; Escape leaves it, Enter keeps it.
  QTest::mouseClick(title, Qt::LeftButton);
  auto* edit = window.findChild<QLineEdit*>(QStringLiteral("AssistantThreadRename"));
  REQUIRE(edit != nullptr);
  CHECK(edit->isVisible());
  CHECK(edit->text() == QStringLiteral("what does main do?"));
  edit->setText(QStringLiteral("no"));
  QTest::keyClick(edit, Qt::Key_Escape);
  CHECK_FALSE(edit->isVisible());
  CHECK(title->property("whole").toString() == QStringLiteral("what does main do?"));
  QTest::mouseClick(title, Qt::LeftButton);
  edit->setText(QStringLiteral("The greeter"));
  QTest::keyClick(edit, Qt::Key_Return);
  CHECK(wait_for([&] { return title->property("whole").toString() == QStringLiteral("The greeter"); }, 3000));
  CHECK(t.work->chat().title == QStringLiteral("The greeter"));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 200);
    window.grab().save(QString::fromLocal8Bit(shots) + "/ai-layout-header.png");
  }
  // Another thread in front: its name.
  t.work->new_chat();
  CHECK(wait_for([&] { return title->property("whole").toString() == QStringLiteral("New thread"); }, 3000));
}

TEST_CASE("One click opens a thread" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  t.mock.answer(json::array({{{"content", "One."}}, {{"content", "Two."}}}));
  t.say(QStringLiteral("first question"));
  REQUIRE(t.settled());
  const QString first = t.work->chat().id;
  t.panel->new_thread();
  t.say(QStringLiteral("second question"));
  REQUIRE(t.settled());
  t.window->commands().action(QStringLiteral("assistant.agent_view"))->trigger();
  auto* list = t.window->ai_commands().threads()->findChild<ui::ThreadList*>();
  REQUIRE(list != nullptr);
  REQUIRE(wait_for([&] { return list->isVisible() && list->thread_count() == 2; }, 5000));
  QListWidgetItem* item = nullptr;
  for (int i = 0; i < list->count(); ++i) {
    if (list->item(i)->text() == QStringLiteral("first question")) item = list->item(i);
  }
  REQUIRE(item != nullptr);
  QTest::mouseClick(list->viewport(), Qt::LeftButton, Qt::NoModifier, list->visualItemRect(item).center());
  CHECK(t.work->chat().id == first);
}

TEST_CASE("The AI line keeps whole actions in a narrow pane, the rest in its menu") {
  Gui gui;
  ui::LensLine line(nullptr);
  line.resize(900, 26);
  line.show();
  auto* more = line.findChild<QToolButton*>(QStringLiteral("AiLensMore"));
  REQUIRE(more != nullptr);
  const auto shown = [&] {
    QStringList out;
    for (const QToolButton* b : line.findChildren<QToolButton*>(QStringLiteral("AiLensAction"))) {
      if (!b->isHidden()) out << b->text();
    }
    return out;
  };
  const QStringList all = shown();
  REQUIRE(all.size() == 6);
  CHECK(more->isHidden());
  line.resize(220, 26);
  QCoreApplication::processEvents();
  const QStringList some = shown();
  CHECK_FALSE(more->isHidden());
  CHECK(some.size() >= 1);
  CHECK(some.size() < all.size());
  CHECK(some == all.mid(0, some.size()));
  CHECK(more->mapTo(&line, QPoint(more->width(), 0)).x() <= line.width());  // it isn't cut itself
  Q_EMIT more->menu()->aboutToShow();
  QStringList folded;
  for (const QAction* a : more->menu()->actions()) folded << a->text();
  CHECK(folded == all.mid(some.size()));
  QSignalSpy asked(&line, &ui::LensLine::command);
  more->menu()->actions().back()->trigger();
  REQUIRE(asked.size() == 1);
  CHECK(asked[0][0].toString() == QStringLiteral("ai.ask_here"));
  line.resize(900, 26);
  QCoreApplication::processEvents();
  CHECK(shown() == all);
}

TEST_CASE("Back from the AI layout, a side that had no panel open in Code opens at a panel's width" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::MainWindow& window = *t.window;
  const auto settle = [] { wait_for([] { return false; }, 100); };
  for (ads::CDockWidget* d : window.dock_manager()->dockWidgetsMap()) {
    if (d != window.dock_manager()->centralWidget() && !d->isClosed()) d->toggleView(false);
  }
  settle();
  QAction* layout = window.commands().action(QStringLiteral("assistant.agent_view"));
  REQUIRE(layout != nullptr);
  layout->trigger();
  settle();
  REQUIRE(window.agent_view());
  layout->trigger();
  settle();
  REQUIRE_FALSE(window.agent_view());
  ads::CDockWidget* functions = dock(window, "functions");
  ads::CDockWidget* assistant = dock(window, "assistant");
  REQUIRE(functions->isClosed());
  REQUIRE(assistant->isClosed());
  functions->toggleView(true);
  settle();
  CHECK(functions->dockAreaWidget()->width() >= std::min(300, window.dock_manager()->width() / 3 - 20));
  assistant->toggleView(true);
  settle();
  CHECK(assistant->dockAreaWidget()->width() >= std::min(380, window.dock_manager()->width() / 3 - 20));
}
