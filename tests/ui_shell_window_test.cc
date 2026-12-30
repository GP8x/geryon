// The window round a program: what its tabs are called, when Welcome and the analysis pill
// show, what the status bar says, and where the window says what it has to.

#include <QClipboard>
#include <QGuiApplication>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QScrollArea>
#include <QStatusBar>
#include <QTreeView>

#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>

#include "geryon/ui/project_session.hh"
#include "geryon/ui/code_ai.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/function_strip.hh"
#include "geryon/ui/go_to.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_panel.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/task_views.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

/// A state directory of the case's own: a window keeps its layout there, for others to find.
struct OwnState {
  TempDir dir;
  ScopedEnv home{"XDG_STATE_HOME", dir.path().string()};
};

/// The tabs' names and tooltips, group by group.
std::vector<std::pair<QString, QString>> tabs_of(ui::MainWindow& window) {
  std::vector<std::pair<QString, QString>> out;
  for (ui::TabGroup* g : window.editor().groups()) {
    for (int i = 0; i < g->count(); ++i) out.emplace_back(g->tabText(i), g->tabToolTip(i));
  }
  return out;
}
bool has_tab(ui::MainWindow& window, const QString& name) {
  return std::ranges::any_of(tabs_of(window), [&](const auto& t) { return t.first == name; });
}

ui::StatusSegment* segment(ui::MainWindow& window, const char* name) {
  auto* s = window.findChild<ui::StatusSegment*>(QLatin1String(name));
  REQUIRE(s != nullptr);
  return s;
}

}  // namespace

TEST_CASE("A view's tab is named by what it shows; its kind is in its tooltip, and before the name where that's asked for" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::MainWindow& window = *t.window;
  window.commands().action(QStringLiteral("graph.function.open"))->trigger();
  REQUIRE(wait_for([&] { return has_tab(window, QStringLiteral("corpus_main")) || has_tab(window, QStringLiteral("Decompile: corpus_main")); }, 20000));
  wait_for([] { return false; }, 300);
  const auto named = [&] {
    int n = 0;
    for (const auto& [name, tip] : tabs_of(window)) n += name == QStringLiteral("corpus_main") ? 1 : 0;
    return n;
  };
  CHECK(named() == 2);
  CHECK(std::ranges::any_of(tabs_of(window), [](const auto& tab) { return tab.second.startsWith(QStringLiteral("Decompile: corpus_main")); }));
  CHECK(std::ranges::any_of(tabs_of(window), [](const auto& tab) { return tab.second.startsWith(QStringLiteral("Graph: corpus_main")); }));
  CHECK(t.gui->store->set("ui.tabs.kind_prefix", true, settings::Scope::User));
  CHECK(wait_for([&] { return has_tab(window, QStringLiteral("Decompile: corpus_main")) && has_tab(window, QStringLiteral("Graph: corpus_main")); }, 3000));
  CHECK(t.gui->store->set("ui.tabs.kind_prefix", false, settings::Scope::User));
  CHECK(wait_for([&] { return named() == 2; }, 3000));
}

TEST_CASE("a left panel opens at a panel's width in a window that came back with none open there" * doctest::timeout(120)) {
  const OwnState state;
  const auto settle = [] { wait_for([] { return false; }, 100); };
  const auto open = [&](ui::MainWindow& window) {
    window.resize(1500, 900);
    window.show();
    settle();
  };
  const auto functions_of = [](ui::MainWindow& window) {
    ads::CDockWidget* functions = window.dock_manager()->findDockWidget(QStringLiteral("functions"));
    REQUIRE(functions != nullptr);
    return functions;
  };
  const auto close_left = [&](ui::MainWindow& window) {
    for (ads::CDockWidget* d : functions_of(window)->dockAreaWidget()->dockWidgets()) {
      if (!d->isClosed()) d->toggleView(false);
    }
    settle();
    REQUIRE(functions_of(window)->dockAreaWidget()->openDockWidgetsCount() == 0);
  };
  {
    Gui gui;
    open(*gui.window);
    close_left(*gui.window);
    gui.window->workspace().save_session();
  }
  {
    Gui gui;
    ui::MainWindow& window = *gui.window;
    open(window);
    ads::CDockWidget* functions = functions_of(window);
    REQUIRE(functions->isClosed());
    functions->toggleView(true);
    settle();
    CHECK(functions->dockAreaWidget()->width() >= 300);
    CHECK(functions->dockAreaWidget()->width() <= 340);
    // Made narrower, it's that wide the next time it's opened, and so is another in its place.
    window.dock_manager()->setSplitterSizes(functions->dockAreaWidget(), {250, window.dock_manager()->width() - 250});
    settle();
    const int narrow = functions->dockAreaWidget()->width();
    REQUIRE(narrow < 300);
    functions->toggleView(false);
    settle();
    functions->toggleView(true);
    settle();
    CHECK(functions->dockAreaWidget()->width() == narrow);
    ads::CDockWidget* tree = window.dock_manager()->findDockWidget(QStringLiteral("symbol_tree"));
    REQUIRE(tree != nullptr);
    tree->toggleView(true);
    settle();
    CHECK(tree->dockAreaWidget()->width() == narrow);
    window.workspace().save_session();
  }
  {
    // It was open when the window closed: at the width it was left.
    Gui gui;
    open(*gui.window);
    ads::CDockWidget* tree = gui.window->dock_manager()->findDockWidget(QStringLiteral("symbol_tree"));
    REQUIRE(tree != nullptr);
    REQUIRE_FALSE(tree->isClosed());
    CHECK(tree->dockAreaWidget()->width() < 300);
    tree->toggleView(false);
    settle();
    tree->toggleView(true);
    settle();
    CHECK(tree->dockAreaWidget()->width() < 300);
  }
}

TEST_CASE("left panels one above another open at a panel's width too, in a window that came back with none open" * doctest::timeout(120)) {
  const OwnState state;
  const auto settle = [] { wait_for([] { return false; }, 100); };
  for (const bool again : {false, true}) {
    CAPTURE(again);
    Gui gui;
    ui::MainWindow& window = *gui.window;
    window.resize(1500, 900);
    window.show();
    settle();
    ads::CDockWidget* project = window.dock_manager()->findDockWidget(QStringLiteral("project"));
    ads::CDockWidget* functions = window.dock_manager()->findDockWidget(QStringLiteral("functions"));
    REQUIRE(project != nullptr);
    REQUIRE(functions != nullptr);
    if (!again) {
      functions->toggleView(true);
      window.dock_manager()->addDockWidget(ads::BottomDockWidgetArea, functions, project->dockAreaWidget());
      settle();
    }
    REQUIRE(functions->dockAreaWidget() != project->dockAreaWidget());
    if (again) {
      functions->toggleView(true);
      settle();
      CHECK(functions->dockAreaWidget()->width() >= 300);
      project->toggleView(true);
      settle();
      CHECK(project->dockAreaWidget()->width() == functions->dockAreaWidget()->width());
    } else {
      for (ads::CDockWidget* d : window.dock_manager()->dockWidgetsMap()) {
        if (d != window.dock_manager()->centralWidget() && !d->isClosed()) d->toggleView(false);
      }
      settle();
      window.workspace().save_session();
    }
  }
}

TEST_CASE("Welcome goes once a program is open, comes back with the last tab closed, and from Help" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::MainWindow& window = *t.window;
  QCoreApplication::processEvents();
  CHECK_FALSE(has_tab(window, QStringLiteral("Welcome")));
  QAction* welcome = window.commands().action(QStringLiteral("help.welcome"));
  CHECK(welcome->text() == QStringLiteral("Welcome"));  // as its tab is called
  CHECK(welcome != nullptr);
  if (welcome != nullptr) {
    welcome->trigger();
    CHECK(has_tab(window, QStringLiteral("Welcome")));
    window.editor().show_tab(t.tab);
  }
  window.commands().action(QStringLiteral("program.close_all"))->trigger();
  REQUIRE(wait_for([&] { return window.editor().tabs().empty(); }, 5000));
  CHECK(wait_for([&] { return has_tab(window, QStringLiteral("Welcome")); }, 5000));
}

TEST_CASE("Welcome shows whole in a window of any width: its keys in fewer columns, its words on more lines") {
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  gui.window->show();
  const auto* scroll = gui.window->findChild<QScrollArea*>(QStringLiteral("StartScroll"));
  const auto* keys = gui.window->findChild<QWidget*>(QStringLiteral("StartKeys"));
  REQUIRE(scroll != nullptr);
  REQUIRE(keys != nullptr);
  int tallest = 0;
  for (const int width : {1512, 1280, 1100, 960}) {
    CAPTURE(width);
    gui.window->resize(width, 760);
    for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
    CHECK(scroll->widget()->width() <= scroll->viewport()->width());
    if (width >= 1280) {
      CHECK(keys->isVisible());
      CHECK(keys->height() > tallest);  // fewer in a row
      tallest = keys->height();
    }
  }
}

TEST_CASE("A panel that goes to a window of its own leaves the keyboard to the code; docked from there, it brings it along" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::MainWindow& window = *t.window;
  // Where the window's keys go when it's in front.
  const auto keys_in = [&](const QWidget* place) { return window.focusWidget() != nullptr && place->isAncestorOf(window.focusWidget()); };
  ads::CDockWidget* panel = window.dock_manager()->findDockWidget(QStringLiteral("functions"));
  REQUIRE(panel != nullptr);
  panel->toggleView(true);
  auto* list = panel->findChild<QTreeView*>();
  REQUIRE(list != nullptr);
  list->setFocus();
  REQUIRE(keys_in(panel));
  panel->setFloating();
  REQUIRE(panel->isInFloatingContainer());
  CHECK(wait_for([&] { return keys_in(window.dock_manager()->centralWidget()); }, 3000));
  QWidget* own = panel->window();
  own->activateWindow();
  REQUIRE(wait_for([&] { return own->isActiveWindow(); }, 3000));
  auto* dock = own->findChild<QAbstractButton*>(QStringLiteral("ChromeDock"));
  REQUIRE(dock != nullptr);
  dock->click();
  REQUIRE(wait_for([&] { return !panel->isInFloatingContainer(); }, 3000));
  CHECK(wait_for([&] { return keys_in(panel); }, 3000));
}

TEST_CASE("What the AI renamed stops counting as unreviewed once it's accepted or marked, its variables too" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  // An agent names a local and the function; accepted.
  t.mock.answer(json::array({{{"content", R"({"tool": "rename_variable", "arguments": {"function": "corpus_main", "name": "pcVar1", "new_name": "size_word"}})"}},
                             {{"content", R"({"tool": "rename", "arguments": {"target": "corpus_main", "new_name": "greet"}})"}},
                             {{"content", "Named them."}}}));
  t.panel->agent()->setChecked(true);
  t.say(QStringLiteral("name them"));
  REQUIRE(t.settled());
  REQUIRE(t.work->pending() == 2);
  const QString run = t.work->review().back().id;
  REQUIRE(t.work->accept(run, {0, 1}));
  QCoreApplication::processEvents();
  ui::StatusSegment* marked = segment(*t.window, "StatusMarked");
  CAPTURE(marked->text().toStdString());
  CHECK_FALSE(marked->text().contains(QStringLiteral("unreviewed")));
  const program::SymbolTable& symbols = t.tab->document()->listing().symbols();
  const program::Symbol* local = nullptr;
  for (const program::Symbol* s : symbols.marked_symbols()) {
    if (symbols.name(*s) == "size_word") local = s;
  }
  REQUIRE(local != nullptr);
  CHECK(symbols.provenance(*local) == program::Provenance::AiReviewed);
  // Marked as a person's, it isn't the AI's any more.
  const program::Address entry = *t.tab->view()->model().find("greet");
  REQUIRE(t.tab->document()->apply_changeset(ai::review_changeset(t.tab->document()->listing(), {{entry, "var:@size_word"}}, false, {}, "Mark as mine")));
  local = nullptr;
  for (const program::Symbol& s : symbols.all()) {
    if (symbols.name(s) == "size_word") local = &s;
  }
  REQUIRE(local != nullptr);
  CHECK(symbols.provenance(*local) == program::Provenance::Human);
}

TEST_CASE("The analysis pill is there while it has something to say, and not for a program that's analyzed" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  auto* pill = t.window->findChild<ui::AnalysisPill*>();
  REQUIRE(pill != nullptr);
  REQUIRE(pill->look() == ui::AnalysisPill::Look::Analyzed);
  CHECK(wait_for([&] { return !pill->isVisible(); }, 2000));
}

TEST_CASE("What the window says is a toast, the cursor's place in the status bar never covered" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::MainWindow& window = *t.window;
  ui::StatusSegment* address = segment(window, "StatusAddress");
  REQUIRE(wait_for([&] { return !address->text().isEmpty(); }, 5000));
  window.commands().action(QStringLiteral("select.restore"))->trigger();  // nothing to restore: it says so
  QCoreApplication::processEvents();
  CHECK(window.statusBar()->currentMessage().isEmpty());
  CHECK(address->isVisible());
  ui::Toast* toast = toast_in(&window);
  REQUIRE(toast != nullptr);
  CHECK(toast->text().contains(QStringLiteral("No earlier selection to restore")));
}

TEST_CASE("The status bar follows the tab in front; nothing after its last segment" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects, true);
  ui::MainWindow& window = *t.window;
  ui::StatusSegment* address = segment(window, "StatusAddress");
  ui::StatusSegment* symbol = segment(window, "StatusSymbol");
  REQUIRE(wait_for([&] { return symbol->text() == QStringLiteral("corpus_main"); }, 5000));
  const QString here = address->text();
  const QString other = QString::fromStdString("/" + kStem + "/O2g/hello2");
  window.open_program(other);
  REQUIRE(wait_for([&] { return window.has_program(other) && window.workspace().find_tab(other)->view() != nullptr; }));
  wait_for([] { return false; }, 200);
  CHECK(address->text() != here);
  CHECK(symbol->text() != QStringLiteral("corpus_main"));
  window.editor().show_tab(t.tab);
  QCoreApplication::processEvents();
  CHECK(address->text() == here);
  CHECK(symbol->text() == QStringLiteral("corpus_main"));
  // Each segment shown says something: an empty one would be a separator with nothing after it.
  QStringList empty;
  for (const ui::StatusSegment* s : window.findChildren<ui::StatusSegment*>()) {
    if (s->isVisible() && s->text().isEmpty() && dynamic_cast<const ui::TasksChip*>(s) == nullptr) empty << s->objectName();
  }
  const std::string nothing_said = empty.join(QStringLiteral(" | ")).toStdString();
  CHECK(nothing_said == std::string());
}

TEST_CASE("Go to anything says when nothing matches and what its signs find, lets Escape out, and is empty after going" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::MainWindow& window = *t.window;
  window.activateWindow();
  REQUIRE(wait_for([&] { return window.isActiveWindow(); }, 5000));
  auto* popup = window.findChild<ui::GoToPopup*>();
  REQUIRE(popup != nullptr);
  QLineEdit* box = window.omnibox();
  box->setFocus();
  REQUIRE(wait_for([&] { return box->hasFocus(); }, 3000));
  // Empty: what the signs are for.
  QTest::keyClick(box, Qt::Key_Down);
  QCoreApplication::processEvents();
  auto* signs = popup->findChild<QWidget*>(QStringLiteral("GoToSigns"));
  REQUIRE(signs != nullptr);
  CHECK(signs->isVisible());
  box->clear();
  QTest::keyClicks(box, QStringLiteral("@zzqqxx"));
  QCoreApplication::processEvents();
  CHECK(popup->isVisible());
  CHECK_FALSE(signs->isVisible());
  CHECK(popup->rows() == QStringList{QStringLiteral("\tNothing is named “zzqqxx”\t")});
  // Escape: the list, then the words, then back to the code.
  for (int k = 0; k < 3; ++k) QTest::keyClick(box, Qt::Key_Escape);
  CHECK(box->text().isEmpty());
  CHECK(wait_for([&] { return !box->hasFocus(); }, 2000));
  // Gone somewhere: the box is empty again; Up brings back what was typed.
  box->setFocus();
  QTest::keyClicks(box, QStringLiteral("@corpus_main"));
  REQUIRE(wait_for([&] { return popup->isVisible(); }, 3000));
  QTest::keyClick(box, Qt::Key_Return);
  CHECK(box->text().isEmpty());
  box->setFocus();
  QTest::keyClick(box, Qt::Key_Up);
  CHECK(box->text() == QStringLiteral("@corpus_main"));
}

TEST_CASE("Closing the other tabs asks about saving once, and focus goes to the tab that's left" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects, true);
  ui::MainWindow& window = *t.window;
  window.activateWindow();
  REQUIRE(wait_for([&] { return window.isActiveWindow(); }, 5000));
  const QString second = QString::fromStdString("/" + kStem + "/O2g/hello2");
  window.open_program(second);
  REQUIRE(wait_for([&] { return window.has_program(second) && window.workspace().find_tab(second)->view() != nullptr; }));
  ui::ProgramTab* other = window.workspace().find_tab(second);
  window.editor().show_tab(other);
  window.commands().action(QStringLiteral("tab.close"))->trigger();
  QCoreApplication::processEvents();
  REQUIRE(window.editor().tabs().size() == 1);
  CHECK(wait_for([&] {
    const QWidget* f = QApplication::focusWidget();
    return f != nullptr && window.editor().isAncestorOf(f);
  }, 2000));
}

TEST_CASE("View's Panels lists every panel by its name, ticked while it's open; choosing one opens it" * doctest::timeout(300)) {
  const OwnState own;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.show();
  auto* menu = window.findChild<QMenu*>(QStringLiteral("PanelsMenu"));
  REQUIRE(menu != nullptr);
  Q_EMIT menu->aboutToShow();
  // The rail's panels first, the rest in a submenu.
  const auto rows = [&] {
    QList<QAction*> all;
    for (QAction* a : menu->actions()) {
      if (a->menu() != nullptr) all += a->menu()->actions();
      else if (!a->isSeparator()) all << a;
    }
    return all;
  };
  QStringList names;
  QAction* data_types = nullptr;
  for (QAction* a : rows()) {
    names << a->text();
    if (a->property("panel").toString() == QLatin1String("data_types")) data_types = a;
  }
  CAPTURE(names.join(QStringLiteral(", ")).toStdString());
  for (const char* name : {"Project", "Functions", "Data Types", "Function Call Trees", "Classes", "Strings", "Threads"}) CHECK(names.contains(QLatin1String(name)));
  CHECK(std::ranges::none_of(names, [](const QString& n) { return n.startsWith(QStringLiteral("Toggle")); }));
  REQUIRE(data_types != nullptr);
  CHECK_FALSE(data_types->isChecked());
  data_types->trigger();
  QCoreApplication::processEvents();
  Q_EMIT menu->aboutToShow();
  bool open = false;
  for (QAction* a : rows()) open = open || (a->property("panel").toString() == QLatin1String("data_types") && a->isChecked());
  CHECK(open);
}

TEST_CASE("Reset Layout can be taken back" * doctest::timeout(300)) {
  const OwnState own;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.show();
  QAction* strings = window.commands().action(QStringLiteral("view.panel.strings"));
  REQUIRE(strings != nullptr);
  const bool first = strings->isChecked();
  strings->trigger();
  QCoreApplication::processEvents();
  REQUIRE(strings->isChecked() != first);
  window.commands().action(QStringLiteral("view.reset_layout"))->trigger();
  QCoreApplication::processEvents();
  CHECK(strings->isChecked() == first);
  CHECK(press_toast(&window, QStringLiteral("Undo")));
  QCoreApplication::processEvents();
  CHECK(strings->isChecked() != first);
}

TEST_CASE("The window is called by the program in front and its project; a tab's menu commands act on the tab it was opened on" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects, true);
  ui::MainWindow& window = *t.window;
  QCoreApplication::processEvents();
  CAPTURE(window.windowTitle().toStdString());
  CHECK(window.windowTitle().startsWith(QStringLiteral("hello — ")));
  CHECK(window.windowTitle().endsWith(QStringLiteral(" — Geryon")));
  const QString second = QString::fromStdString("/" + kStem + "/O2g/hello2");
  window.open_program(second);
  REQUIRE(wait_for([&] { return window.has_program(second) && window.workspace().find_tab(second)->view() != nullptr; }));
  CHECK(wait_for([&] { return window.windowTitle().startsWith(QStringLiteral("hello2")); }, 3000));
  window.commands().action(QStringLiteral("tab.copy_path"))->trigger();
  CHECK(QApplication::clipboard()->text() == second);
  // The others of its group go together.
  window.commands().action(QStringLiteral("tab.close_others"))->trigger();
  QCoreApplication::processEvents();
  CHECK(window.editor().tabs() == std::vector<ui::ProgramTab*>{window.workspace().find_tab(second)});
}

TEST_CASE("A toast wraps what doesn't fit and stays in its window; what failed stays till it's closed, Escape will do") {
  const OwnState own;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(900, 600);
  window.show();
  QCoreApplication::processEvents();
  ui::notify(&window, QStringLiteral("A long sentence about a file in a folder far down in a tree of folders, whose path is long too. ").repeated(6));
  ui::Toast* toast = toast_in(&window);
  REQUIRE(toast != nullptr);
  CHECK(toast->x() >= 0);
  CHECK(toast->geometry().right() <= window.width());
  CHECK(toast->counting());
  auto* words = toast->findChild<QLabel*>(QStringLiteral("ToastText"));
  REQUIRE(words != nullptr);
  CHECK(words->height() <= 3 * words->fontMetrics().lineSpacing());
  CHECK(words->height() >= 2 * words->fontMetrics().lineSpacing());
  ui::notify_error(&window, QStringLiteral("Couldn't save it"), QStringLiteral("raw"));
  toast = toast_in(&window);
  REQUIRE(toast != nullptr);
  CHECK_FALSE(toast->counting());
  QTest::keyClick(&window, Qt::Key_Escape);
  CHECK(wait_for([&] { return toast_in(&window) == nullptr; }, 1000));
}

TEST_CASE("The tasks' chip says what's done a moment, what failed until its list is looked at; a warning isn't a success") {
  ui::TaskRegistry tasks;
  ui::TasksChip chip(tasks);
  const auto add = [&](const char* title, ui::TaskState state, bool warned) {
    ui::Task task;
    task.title = title;
    task.state = ui::TaskState::Running;
    task.warned = warned;
    const auto id = tasks.add(std::move(task), {});
    tasks.finish(id, state, {});
  };
  add("one", ui::TaskState::Succeeded, false);
  CHECK(chip.label().contains(QStringLiteral("1 done")));
  add("two", ui::TaskState::Succeeded, true);
  CHECK(chip.label().contains(QStringLiteral("1 warning")));
  add("three", ui::TaskState::Failed, false);
  CHECK(chip.label().contains(QStringLiteral("1 failed")));
  chip.open_list();
  CHECK_FALSE(chip.label().contains(QStringLiteral("failed")));
  if (chip.popover() != nullptr) chip.popover()->close();
}

TEST_CASE("Go to anything lists a command that can't run now with why, and Enter leaves it; it says when none is called so") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.show();
  QAction* comment = window.commands().action(QStringLiteral("edit.comment"));
  REQUIRE(comment != nullptr);
  REQUIRE_FALSE(comment->isEnabled());  // no program
  const QString title = comment->text().remove(QLatin1Char('&'));
  ui::GoToPopup& finder = window.go_to_anything();
  // Its name in full: first, though others can run.
  finder.open(QStringLiteral(">") + title);
  REQUIRE_FALSE(finder.rows().isEmpty());
  CHECK(finder.rows().front() == QStringLiteral("Command\t%1\topen a project first").arg(title));
  QTest::keyClick(window.omnibox(), Qt::Key_Return);
  CHECK(finder.isVisible());
  finder.open(QStringLiteral(">zzqqxx"));
  CHECK(finder.rows() == QStringList{QStringLiteral("\tNo command is called “zzqqxx”\t")});
  // Nothing looked for: what can run.
  finder.open(QStringLiteral(">"));
  const QStringList rows = finder.rows();
  CHECK(rows.size() > 1);
  for (const QString& row : rows) CHECK_FALSE(row.endsWith(QStringLiteral("\topen a project first")));
  QTest::keyClick(window.omnibox(), Qt::Key_Escape);
  CHECK_FALSE(finder.isVisible());
}

TEST_CASE("A toast can offer a second thing to do") {
  Gui gui;
  gui.window->show();
  int again = 0, other = 0;
  ui::Note note;
  note.action = QStringLiteral("Retry");
  note.act = [&] { ++again; };
  note.also = QStringLiteral("Save As…");
  note.also_act = [&] { ++other; };
  ui::notify_failure(gui.window.get(), QStringLiteral("Couldn't save hello"), QStringLiteral("The disk is full."), QStringLiteral("ENOSPC"), note);
  ui::Toast* up = toast_in(gui.window.get());
  REQUIRE(up != nullptr);
  QAbstractButton* save_as = nullptr;
  for (auto* b : up->findChildren<QAbstractButton*>()) {
    if (b->text() == QStringLiteral("Save As…")) save_as = b;
  }
  REQUIRE(save_as != nullptr);
  save_as->click();
  CHECK(other == 1);
  CHECK(again == 0);
}

TEST_CASE("A program still being read can be given up, and its tab goes" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects, true);
  t.window->open_program(QStringLiteral("/programs-x86_64-linux-gnu-96217183/O2g/hello2"));
  ui::ProgramTab* opening = nullptr;
  for (ui::ProgramTab* tab : t.window->editor().tabs()) {
    if (tab != t.tab) opening = tab;
  }
  REQUIRE(opening != nullptr);
  REQUIRE(opening->view() == nullptr);
  auto* cancel = opening->findChild<QPushButton*>(QStringLiteral("OpeningCancel"));
  REQUIRE(cancel != nullptr);
  CHECK_FALSE(cancel->isVisible());  // not for one that's read at once
  cancel->click();
  CHECK(wait_for([&] { return t.window->editor().tabs().size() == 1; }, 5000));
  wait_for([] { return false; }, 300);  // what was reading it ends without it
  CHECK(t.tab->view() != nullptr);
}

TEST_CASE("The project's files say their types whole, the names taking what's left" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects, true);
  t.window->commands().action(QStringLiteral("view.panel.project"))->trigger();
  QTreeView* tree = t.window->project_panel().tree();
  tree->expandAll();
  REQUIRE(wait_for([&] { return tree->isVisible() && tree->columnWidth(1) > 0; }));
  for (int i = 0; i < 5; ++i) QCoreApplication::processEvents();
  auto* rows = qobject_cast<ui::RowDelegate*>(tree->itemDelegate());
  REQUIRE(rows != nullptr);
  QStyleOptionViewItem option;
  option.font = tree->font();
  int said = 0;
  const std::function<void(const QModelIndex&)> walk = [&](const QModelIndex& parent) {
    for (int r = 0; r < tree->model()->rowCount(parent); ++r) {
      const QModelIndex type = tree->model()->index(r, 1, parent);
      if (!type.data().toString().isEmpty()) {
        ++said;
        CAPTURE(type.data().toString().toStdString());
        CHECK(rows->whole_width(option, type) <= tree->columnWidth(1));
      }
      walk(tree->model()->index(r, 0, parent));
    }
  };
  walk({});
  CHECK(said > 0);
}

TEST_CASE("Several files chosen in the project are deleted together, asked about once" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects, true);
  QTreeView* tree = t.window->project_panel().tree();
  for (const char* name : {"first", "second", "third"}) REQUIRE(t.window->session().create_folder("/", name));
  QCoreApplication::processEvents();
  tree->expandAll();
  QModelIndexList files;
  const std::function<void(const QModelIndex&)> walk = [&](const QModelIndex& parent) {
    for (int r = 0; r < tree->model()->rowCount(parent); ++r) {
      const QModelIndex at = tree->model()->index(r, 0, parent);
      const QString name = at.data().toString();
      if (name == QStringLiteral("first") || name == QStringLiteral("second") || name == QStringLiteral("third")) files << at;
      walk(at);
    }
  };
  walk({});
  REQUIRE(files.size() >= 2);
  const auto count = files.size();
  tree->setCurrentIndex(files[0]);
  tree->selectionModel()->select(files[0], QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
  tree->selectionModel()->select(files[1], QItemSelectionModel::Select | QItemSelectionModel::Rows);
  const auto met = answer_modals({click(QStringLiteral("Delete 2"))});
  t.window->commands().action(QStringLiteral("project.delete"))->trigger();
  QCoreApplication::processEvents();
  CHECK(met->titles.size() == 1);
  CHECK(met->stuck == 0);
  files.clear();
  tree->expandAll();
  walk({});
  CHECK(files.size() == count - 2);
}

TEST_CASE("A function only marked by its symbol, the program not analyzed: the listing's header names the block, and the AI line waits" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (!std::filesystem::exists(raw / (stem + ".gpr")) || !test::real_ghidra()) return;
  const OwnState state;
  TempDir d;
  std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  Gui gui;
  ui::MainWindow& window = *gui.window;
  REQUIRE(gui.store->set(ai::keys::enabled.name, true, settings::Scope::User));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path) && window.editor().tabs()[0]->view() != nullptr; }, 120000));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  const std::shared_ptr<ui::ProgramDocument> document = tab->document();
  REQUIRE_FALSE(document->listing().functions().all().empty());
  const program::Function& first = document->listing().functions().all().front();
  const program::Address entry = first.entry;
  const std::string name = document->listing().symbols().name(*first.symbol);
  tab->view()->go_to(entry);
  QCoreApplication::processEvents();
  const auto header = [&] { return tab->view()->strip()->text().toStdString(); };
  CHECK(header().find(name) == std::string::npos);
  CHECK_FALSE(header().empty());
  CHECK(tab->view()->findChild<ui::LensLine*>() == nullptr);
  // Analyzed: both are there, with nothing moved or clicked.
  REQUIRE(document->start_analysis());
  REQUIRE(wait_for([&] { return !document->analyzing(); }, 200000));
  tab->view()->go_to(entry);
  REQUIRE(wait_for([&] { return header().find(name) != std::string::npos; }));
  CHECK(wait_for([&] { return tab->view()->findChild<ui::LensLine*>() != nullptr; }));
}
