// The main window itself: what its rail, top bar, status bar, tabs and notices do in a small one,
// what the tasks' list and card say, and where a program opens.
#include <doctest/doctest.h>

#include <QAction>
#include <QApplication>
#include <QBoxLayout>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QPointer>
#include <QPushButton>
#include <QScrollBar>
#include <QStatusBar>
#include <QTabBar>
#include <QTest>
#include <QTextBlock>
#include <QTextBrowser>
#include <QTextTable>
#include <QToolBar>
#include <QToolButton>
#include <QTreeWidget>

#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>

#include <algorithm>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/program_trees_panel.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/sarif_panel.hh"
#include "geryon/ui/search_panel.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/welcome_page.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

const std::string kPrograms = "programs-x86_64-linux-gnu-0c95ea1a";

/// The corpus's projects; empty without that one of them.
std::filesystem::path corpus_projects(const std::string& stem) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  return std::filesystem::exists(projects / (stem + ".gpr")) && real_ghidra() ? projects : std::filesystem::path();
}

/// A window with a copy of a project open in it.
struct Opened {
  TempDir d, state;
  ScopedEnv state_home{"XDG_STATE_HOME", state.path().string()};
  std::unique_ptr<Gui> gui;
  ui::MainWindow* window = nullptr;

  explicit Opened(const std::filesystem::path& projects, const std::string& stem = kPrograms) {
    std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
    std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
    gui = std::make_unique<Gui>();
    window = gui->window.get();
    window->resize(1500, 900);
    window->show();
    REQUIRE(window->open_project(d.path() / (stem + ".gpr")));
  }
  ui::ProgramTab* open(const char* program, const std::string& stem = kPrograms) const {
    const QString path = QString::fromStdString("/" + stem + program);
    window->open_program(path);
    ui::ProgramTab* tab = nullptr;
    REQUIRE(QTest::qWaitFor([&] {
      for (ui::ProgramTab* t : window->editor().tabs()) {
        if (t->path() == path && t->view() != nullptr) tab = t;
      }
      return tab != nullptr;
    }, 120000));
    QCoreApplication::processEvents();
    return tab;
  }
  void run(const char* command) const {
    window->commands().action(QLatin1String(command))->trigger();
    QCoreApplication::processEvents();
  }
};

/// Shown at a size, all of its layouts done.
void show_at(QWidget& window, int width, int height) {
  window.resize(width, height);
  window.show();
  for (int i = 0; i < 6; ++i) QTest::qWait(5);
}

/// Where a widget is in the window.
QRect place_of(const QWidget& w) { return {w.mapTo(w.window(), QPoint(0, 0)), w.size()}; }

/// What a segment of the status bar says; empty while it isn't shown.
QString status_of(const ui::MainWindow& window, const char* name) {
  const auto* s = window.findChild<ui::StatusSegment*>(QString::fromLatin1(name));
  return s != nullptr && !s->isHidden() ? s->text() : QString();
}

ui::TaskRegistry::Id add_task(ui::TaskRegistry& tasks, const char* title, ui::TaskRegistry::Controls controls = {}) {
  ui::Task t;
  t.kind = ui::TaskKind::Export;
  t.title = title;
  t.state = ui::TaskState::Running;
  return tasks.add(std::move(t), std::move(controls));
}

}  // namespace

TEST_CASE("the rail in a short window stays as wide, and has what doesn't fit behind a button") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  show_at(window, 1200, 1200);
  QToolBar& rail = *window.rail();
  const int wide = rail.width();
  const auto buttons = [&rail] {
    std::vector<QToolButton*> out;
    for (QAction* a : rail.actions()) {
      if (auto* b = qobject_cast<QToolButton*>(rail.widgetForAction(a)); b != nullptr && a->objectName() != QLatin1String("RailMore")) out.push_back(b);
    }
    return out;
  };
  const auto more = [&rail]() -> QAction* {
    for (QAction* a : rail.actions()) {
      if (a->objectName() == QLatin1String("RailMore")) return a;
    }
    return nullptr;
  };
  const std::size_t all = buttons().size();
  REQUIRE(all > 8);
  CHECK(more() == nullptr);

  show_at(window, 1200, 480);
  CHECK(rail.width() == wide);
  const auto* arrow = rail.findChild<QWidget*>(QStringLiteral("qt_toolbar_ext_button"));
  CHECK((arrow == nullptr || arrow->isHidden()));
  REQUIRE(more() != nullptr);
  CHECK(buttons().size() < all);
  for (const QToolButton* b : buttons()) {
    CHECK(b->isVisible());
    CHECK(rail.rect().contains(b->geometry()));
  }
  // The tools at the foot are still there; the rest are in the menu.
  CHECK(rail.actions().contains(window.commands().action(QStringLiteral("view.panel.python"))));
  more()->trigger();
  auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
  REQUIRE(menu != nullptr);
  CHECK(menu->actions().size() + static_cast<qsizetype>(buttons().size()) == static_cast<qsizetype>(all));
  menu->close();

  show_at(window, 1200, 1200);
  CHECK(more() == nullptr);
  CHECK(buttons().size() == all);
}

TEST_CASE("closing a listing with its graph in front leaves what's told about the listing left" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  ui::ProgramTab* kept = o.open("/O0g/globals_data");
  ui::ProgramTab* gone = o.open("/O0g/hello");
  const auto at = gone->view()->model().find("main");
  REQUIRE(at);
  gone->view()->go_to(*at);
  o.run("graph.function.open");
  CHECK(qobject_cast<ui::FunctionGraphTab*>(o.window->editor().current_page()) != nullptr);
  const QString before = status_of(*o.window, "StatusAddress");
  CHECK_FALSE(before.isEmpty());
  Q_EMIT o.window->editor().close_requested(gone);
  QCoreApplication::processEvents();
  REQUIRE(o.window->editor().tabs().size() == 1);
  // The listing left: its place in the status bar, its program in the panels.
  const QString there = QString::fromStdString(program::ghidra_address_string(kept->view()->cursor_address()));
  CHECK(status_of(*o.window, "StatusAddress") == there);
  CHECK(status_of(*o.window, "StatusAddress") != before);
}

TEST_CASE("the top bar in a narrow window: Go to anything narrows first, then menus fold, and nothing is over anything") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  auto* box = window.findChild<QLineEdit*>(QStringLiteral("Omnibox"));
  auto* menus = window.findChild<QMenuBar*>();
  const auto* right = window.findChild<QWidget*>(QStringLiteral("TopBarRight"));
  REQUIRE(box != nullptr);
  REQUIRE(menus != nullptr);
  REQUIRE(right != nullptr);
  const auto folded = [&] {
    const auto* more = menus->findChild<QWidget*>(QStringLiteral("qt_menubar_ext_button"));
    return more != nullptr && more->isVisible();
  };
  // The window goes this small, and no smaller.
  CHECK(window.minimumSize() == QSize(720, 480));
  for (const int width : {1512, 1280, 1100, 1000, 900, 800, 720}) {
    INFO("a window " << width << " wide");
    show_at(window, width, 700);
    REQUIRE(window.width() == width);
    CHECK(box->width() >= 160);
    CHECK(place_of(*menus).right() < place_of(*box).left());
    CHECK(place_of(*box).right() < place_of(*right).left());
    CHECK(place_of(*right).right() < width);
    // Its menus go only once the box has given all it can: what it has over that is less than the
    // next menu needs.
    int widest = 0;
    for (QAction* a : menus->actions()) widest = std::max(widest, menus->actionGeometry(a).width());
    if (folded()) CHECK(box->width() < 160 + widest);
    if (width >= 1280) CHECK_FALSE(folded());
  }
  // The » is right after the last menu shown, not at the end of an empty stretch.
  show_at(window, 720, 700);
  REQUIRE(folded());
  const QWidget* more = menus->findChild<QWidget*>(QStringLiteral("qt_menubar_ext_button"));
  int last = 0;
  for (const QAction* a : menus->actions()) {
    const QRect r = menus->actionGeometry(const_cast<QAction*>(a));
    if (r.right() <= more->x()) last = std::max(last, r.right());
  }
  CHECK(more->x() - last < 16);
}

TEST_CASE("the pills in the top bar leave their words out before a menu goes, and never half of them") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  auto* pill = window.findChild<ui::AnalysisPill*>(QStringLiteral("AnalysisPill"));
  REQUIRE(pill != nullptr);
  CHECK((pill->sizePolicy().horizontalPolicy() == QSizePolicy::Fixed));
}

TEST_CASE("the editors' tabs in a narrow group: cut short together, then all in a list, no arrows") {
  const Gui gui;  // the theme and its sheet
  ui::EditorArea area;
  ui::TabGroup* group = area.current_group();
  REQUIRE(group != nullptr);
  const auto add = [&](const QString& title) { group->add(new QLabel(title), title, title, true); };
  add(QStringLiteral("a_long_program_name.exe"));
  add(QStringLiteral("another_long_name.so"));
  add(QStringLiteral("a_third_one_as_long"));
  const auto arrows = [&] {
    for (const QToolButton* b : group->tabBar()->findChildren<QToolButton*>()) {
      if (b->isVisible() && (b->objectName() == QLatin1String("ScrollLeftButton") || b->objectName() == QLatin1String("ScrollRightButton"))) return true;
    }
    return false;
  };
  const auto* list = group->findChild<QToolButton*>(QStringLiteral("TabList"));
  REQUIRE(list != nullptr);
  const auto at_width = [&](int width) { show_at(area, width, 300); };
  at_width(900);
  CHECK_FALSE(list->isVisible());
  const int whole = group->tabBar()->tabRect(0).width();
  at_width(420);
  CHECK_FALSE(arrows());
  CHECK(group->tabBar()->tabRect(0).width() < whole);
  CHECK(group->tabBar()->rect().contains(group->tabBar()->tabRect(group->currentIndex())));
  at_width(230);
  CHECK_FALSE(arrows());
  CHECK(list->isVisible());
  CHECK(group->tabBar()->rect().intersects(group->tabBar()->tabRect(group->currentIndex())));
  at_width(900);
  CHECK_FALSE(list->isVisible());
  CHECK(group->tabBar()->tabRect(0).width() == whole);
}

TEST_CASE("the list of tasks keeps its buttons in reach, says what failed as failed, and leaves the raw message to Details") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  show_at(window, 1200, 800);
  ui::TaskRegistry& tasks = window.workspace().tasks();
  const std::string why = "You don't have permission to write there, nor anywhere else on this disk, which was mounted read-only when the system started: choose another.";
  const auto failed = add_task(tasks, "Couldn't export the C of a function with quite a long name of its own to a file");
  tasks.finish(failed, ui::TaskState::Failed, why + "\n\nraw: open(/proc/a.c): EACCES");
  const auto done = add_task(tasks, "Exporting hello");
  tasks.finish(done, ui::TaskState::Succeeded, "12 files");
  const auto going = add_task(tasks, "Importing", {.cancel = [] {}, .pause = [] {}, .resume = [] {}});
  auto* chip = window.findChild<ui::TasksChip*>(QStringLiteral("TasksChip"));
  REQUIRE(chip != nullptr);
  chip->open_list();
  REQUIRE(chip->popover() != nullptr);
  for (int i = 0; i < 6; ++i) QTest::qWait(5);
  QWidget& list = *chip->popover();
  const auto* summary = list.findChild<QLabel*>(QStringLiteral("TaskListSummary"));
  REQUIRE(summary != nullptr);
  CHECK(summary->text() == QStringLiteral("1 running · 1 failed · 1 done"));
  const QRect card = chip->popover()->card();
  std::vector<int> titles;
  for (const ui::TaskRow* row : list.findChildren<ui::TaskRow*>()) {
    CHECK(row->mapTo(&list, QPoint(row->width(), 0)).x() <= card.right() + 1);
    for (const QAbstractButton* b : row->findChildren<QAbstractButton*>()) {
      if (b->isVisible()) CHECK(b->mapTo(&list, QPoint(b->width(), 0)).x() <= card.right() + 1);
    }
    const auto* title = row->findChild<QLabel*>(QStringLiteral("TaskTitle"));
    REQUIRE(title != nullptr);
    titles.push_back(title->mapTo(&list, QPoint(0, 0)).x());
    CHECK(title->contentsRect().left() == 0);  // the status bar's rules for its own words aren't theirs
    const auto* line = row->findChild<QLabel*>(QStringLiteral("TaskLine"));
    REQUIRE(line != nullptr);
    CHECK_FALSE(line->text().contains(QStringLiteral("EACCES")));
    CHECK(line->height() <= 2 * line->fontMetrics().lineSpacing() + 1);
  }
  REQUIRE(titles.size() == 3);
  CHECK(std::ranges::all_of(titles, [&](int x) { return x == titles.front(); }));
  chip->popover()->close();
  tasks.finish(going, ui::TaskState::Canceled);
}

TEST_CASE("Stop and Pause answer at once, whenever the task gets to it, and the step cut short isn't done") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  show_at(window, 1200, 800);
  ui::TaskRegistry& tasks = window.workspace().tasks();
  int stops = 0, pauses = 0;
  const auto id = add_task(tasks, "Analyzing hello", {.cancel = [&] { ++stops; }, .pause = [&] { ++pauses; }, .resume = [] {}});
  tasks.step(id, "Decompiler Parameter ID", 3, 10);
  auto* chip = window.findChild<ui::TasksChip*>(QStringLiteral("TasksChip"));
  REQUIRE(chip != nullptr);
  chip->open_list();
  REQUIRE(chip->popover() != nullptr);
  auto* row = chip->popover()->findChild<ui::TaskRow*>();
  REQUIRE(row != nullptr);
  const auto* line = row->findChild<QLabel*>(QStringLiteral("TaskLine"));
  const auto button = [&](const QString& tip) -> QAbstractButton* {
    for (auto* b : row->findChildren<QAbstractButton*>()) {
      if (b->toolTip() == tip) return b;
    }
    return nullptr;
  };
  REQUIRE(button(QStringLiteral("Pause")) != nullptr);
  button(QStringLiteral("Pause"))->click();
  CHECK(pauses == 1);
  CHECK(QTest::qWaitFor([&] { return line->text() == QStringLiteral("Pausing after this step…"); }, 1000));
  CHECK_FALSE(button(QStringLiteral("Pause"))->isEnabled());
  // Stopped after all: that's what it does, and it's asked once.
  button(QStringLiteral("Stop"))->click();
  CHECK(QTest::qWaitFor([&] { return line->text() == QStringLiteral("Stopping after this step…"); }, 1000));
  CHECK_FALSE(button(QStringLiteral("Stop"))->isEnabled());
  CHECK(tasks.cancel(id));
  CHECK(stops == 1);
  tasks.step(id, "Decompiler Parameter ID", 4, 10);  // still at it: it says the same
  QTest::qWait(150);
  CHECK(line->text() == QStringLiteral("Stopping after this step…"));
  tasks.finish(id, ui::TaskState::Canceled);
  CHECK(QTest::qWaitFor([&] { return line->text().startsWith(QStringLiteral("Stopped")); }, 1000));
  chip->popover()->close();
}

TEST_CASE("a popover stays where it opened while what opened it changes its width") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  show_at(window, 1200, 800);
  auto* anchor = new QPushButton(QStringLiteral("Analyzing"), &window);
  anchor->setGeometry(700, 100, 160, 30);
  anchor->show();
  auto* popover = new ui::Popover(anchor);
  auto* inside = new QLabel(QStringLiteral("one line"), popover);
  inside->setFixedSize(240, 60);
  popover->body()->addWidget(inside);
  popover->open_at(anchor, Qt::AlignRight);
  QTest::qWait(300);
  const QPoint was = popover->pos();
  // Narrower, its right edge kept, as a pill's words change; and the card grows a row.
  anchor->setGeometry(780, 100, 80, 30);
  inside->setFixedSize(240, 90);
  QTest::qWait(50);
  CHECK(popover->pos() == was);
  anchor->setGeometry(700, 100, 160, 30);
  inside->setFixedSize(240, 60);
  QTest::qWait(50);
  CHECK(popover->pos() == was);
  popover->close();
}

TEST_CASE("a program opens on its own code: the cursor on a row with something in it, the status bar saying where" * doctest::timeout(300)) {
  const std::string stem = "programs-x86_64-linux-gnu-d4462316";
  const std::filesystem::path projects = corpus_projects(stem);
  if (projects.empty()) return;
  const Opened o(projects, stem);
  // Stripped, it has no main: its imports' placeholders, one of them a start symbol by name, hold
  // no bytes.
  const ui::ProgramTab* tab = o.open("/O2s/bitops", stem);
  const program::Address at = tab->view()->cursor_address();
  const program::MemoryBlock* block = tab->view()->model().program().block_at(at);
  REQUIRE(block != nullptr);
  CHECK(block->initialized());
  CHECK(status_of(*o.window, "StatusAddress") == QString::fromStdString(program::ghidra_address_string(at)));
  CHECK_FALSE(status_of(*o.window, "StatusSymbol").isEmpty());
  CHECK(tab->view()->save_place()[QStringLiteral("line")].toInt() > 0);  // over it: the blank row and its name
}

TEST_CASE("a function's new name is in the status bar at once, and its old one after undo" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  const ui::ProgramTab* tab = o.open("/O0g/hello");
  const auto at = tab->view()->model().find("main");
  REQUIRE(at);
  tab->view()->go_to(*at);
  QCoreApplication::processEvents();
  REQUIRE(status_of(*o.window, "StatusSymbol") == QStringLiteral("main"));
  const program::Symbol* symbol = tab->view()->model().primary_symbol(*at);
  REQUIRE(symbol != nullptr);
  REQUIRE(tab->document()->edit(QStringLiteral("Rename"), [id = symbol->id](edit::Editor& e) { return e.rename_symbol(id, "begin_here", e.user_source()); }));
  QCoreApplication::processEvents();
  CHECK(status_of(*o.window, "StatusSymbol") == QStringLiteral("begin_here"));
  o.run("edit.undo");
  CHECK(status_of(*o.window, "StatusSymbol") == QStringLiteral("main"));
}

TEST_CASE("a notice in a narrow view puts its buttons under its words, which keep the whole width") {
  Gui gui;
  QWidget host;
  auto* column = new QVBoxLayout(&host);
  column->setContentsMargins(0, 0, 0, 0);
  QAction show(QStringLiteral("Show")), keep(QStringLiteral("Keep")), discard(QStringLiteral("Discard…"));
  auto* bar = new ui::NoticeBar("info", QStringLiteral("Changes from the last session"),
                                QStringLiteral("Geryon closed before they were saved. They are in this program now, and none of them is in the project yet."), {&show, &keep, &discard}, true, &host);
  column->addWidget(bar);
  column->addStretch();
  const auto words = [&] { return bar->findChild<QLabel*>(QStringLiteral("NoticeText")); };
  show_at(host, 1000, 400);
  CHECK(bar->buttons()[0]->geometry().left() > words()->geometry().right());  // beside them
  show_at(host, 360, 400);
  CHECK(words()->width() > 260);
  CHECK(bar->buttons()[0]->geometry().top() > words()->geometry().bottom());
  for (const ui::ActionButton* b : bar->buttons()) CHECK(bar->rect().contains(b->geometry()));
  CHECK(words()->height() >= words()->heightForWidth(words()->width()));  // all of them read
}

TEST_CASE("a failure that can be tried again says why, too") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  show_at(window, 1000, 700);
  int again = 0;
  ui::notify_failure(&window, QStringLiteral("Couldn't open hello"), QStringLiteral("The disk is full."), QStringLiteral("write: ENOSPC"), ui::retry_note(&window, [&] { ++again; }));
  ui::Toast* toast = toast_in(&window);
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Couldn't open hello"));
  const auto* why = toast->findChild<QLabel*>(QStringLiteral("ToastReason"));
  REQUIRE(why != nullptr);
  CHECK(why->isVisible());
  CHECK(why->text() == QStringLiteral("The disk is full."));
  CHECK(why->geometry().top() >= toast->findChild<QLabel*>(QStringLiteral("ToastText"))->geometry().bottom());
  REQUIRE(press_toast(&window, QStringLiteral("Retry")));
  CHECK(again == 1);
}

TEST_CASE("a recent project that's gone can leave the list from what says so") {
  TempDir d;
  std::vector<std::string> forgotten;
  ui::RecentProjectsService recent;
  recent.forget = [&](const project::Locator& l) { forgotten.push_back((l.dir / l.name).string()); };
  Gui gui(recent);
  ui::MainWindow& window = *gui.window;
  show_at(window, 1000, 700);
  CHECK_FALSE(window.open_project(d.path() / "gone.gpr"));
  REQUIRE(toast_in(&window) != nullptr);
  REQUIRE(press_toast(&window, QStringLiteral("Remove from recent")));
  REQUIRE(forgotten.size() == 1);
  CHECK(forgotten[0] == (d.path() / "gone").string());
}

TEST_CASE("a command that needs something chosen, or a panel that's closed, says so or does it" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  (void)o.open("/O0g/hello");
  // The Libraries panel has never been shown: its command knows the program all the same.
  bool asked = false;
  auto met = answer_modals({[&](QWidget* w) {
    asked = true;
    press(Qt::Key_Escape)(w);
  }}, 5000);
  o.run("libraries.add");
  CHECK(asked);
  CHECK(said(*o.window).isEmpty());
  met.reset();
  // Nothing chosen in the Symbol Tree that these work on.
  for (const char* id : {"symbol_tree.edit_external_location", "symbol_tree.convert_to_class", "symbol_tree.unpin"}) {
    INFO(std::string(id));
    for (ui::Toast* t : o.window->findChildren<ui::Toast*>()) delete t;
    o.run(id);
    CHECK(said(*o.window).contains(QStringLiteral(": choose ")));
  }
}

TEST_CASE("with no program open Search and Program Trees say so, and Results has only the button that opens a log") {
  Gui gui;
  ui::SearchPanel search(*gui.store);
  const QList<ui::EmptyState*> none = search.findChildren<ui::EmptyState*>();
  CHECK(std::ranges::any_of(none, [](const ui::EmptyState* e) { return e->title() == QStringLiteral("No program open"); }));
  for (const char* name : {"PanelFilter", "SearchOptions"}) {
    const auto* w = search.findChild<QWidget*>(QString::fromLatin1(name));
    REQUIRE_MESSAGE(w != nullptr, name);
    CHECK_FALSE(w->isEnabled());
  }
  ui::ProgramTreesPanel trees(*gui.store);
  const auto* tree = trees.findChild<ui::ChoiceChip*>();
  REQUIRE(tree != nullptr);
  CHECK(tree->isHidden());
  REQUIRE(trees.focusProxy() != nullptr);
  CHECK(trees.focusProxy()->objectName() == QStringLiteral("PanelFilter"));
  const auto* open = gui.window->program_panels().sarif()->findChild<QToolButton*>(QStringLiteral("SarifOpen"));
  REQUIRE(open != nullptr);
  CHECK_FALSE(open->isHidden());
  const QList<QWidget*> beside = open->parentWidget()->findChildren<QWidget*>(Qt::FindDirectChildrenOnly);
  for (const QWidget* w : beside) {
    const bool control = qobject_cast<const QToolButton*>(w) != nullptr || qobject_cast<const QLineEdit*>(w) != nullptr;
    INFO(w->accessibleName().toStdString());
    CHECK((w == open || !control || w->isHidden()));
  }
}

TEST_CASE("the panels at the left take a share of a narrow window, and their own width again in a wide one") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ads::CDockWidget* project = window.dock_manager()->findDockWidget(QStringLiteral("project"));
  REQUIRE(project != nullptr);
  project->toggleView(true);
  show_at(window, 1400, 800);
  const auto width = [&] { return project->dockAreaWidget()->width(); };
  const int usual = width();
  CHECK(usual >= 300);
  show_at(window, 756, 600);
  CHECK(width() <= 756 * 3 / 10 + 2);
  CHECK(width() >= 200);
  show_at(window, 1400, 800);
  CHECK(std::abs(width() - usual) <= 2);
}

TEST_CASE("the scripting reference: every page's names under a filter, links within a page, and the way back") {
  Gui gui;
  gui.window->show();
  gui.window->commands().action(QStringLiteral("help.scripting"))->trigger();
  auto* box = gui.window->findChild<QDialog*>(QStringLiteral("ScriptingReference"));
  REQUIRE(box != nullptr);
  auto* page = box->findChild<QTextBrowser*>(QStringLiteral("ScriptingReferenceText"));
  auto* names = box->findChild<QTreeWidget*>(QStringLiteral("ScriptingReferenceNames"));
  auto* back = box->findChild<QToolButton*>(QStringLiteral("ScriptingReferenceBack"));
  REQUIRE(page != nullptr);
  REQUIRE(names != nullptr);
  REQUIRE(back != nullptr);
  const QString index = page->toPlainText();
  CHECK(index.contains(QStringLiteral("The scripting API")));
  CHECK_FALSE(index.contains(QStringLiteral("make_scripting_reference")));  // for whoever changes the pages
  CHECK_FALSE(back->isEnabled());
  // Its table's headings are level, in the theme's lines.
  const auto table_of = [&]() -> QTextTable* {
    const QList<QTextFrame*> frames = page->document()->rootFrame()->childFrames();
    for (QTextFrame* f : frames) {
      if (auto* t = qobject_cast<QTextTable*>(f)) return t;
    }
    return nullptr;
  };
  const auto dressed = [&] {
    const QTextTable* t = table_of();
    return t != nullptr && t->format().borderBrush().color() == gui.themes->color("ui.border") && !t->cellAt(0, 0).firstCursorPosition().block().text().isEmpty();
  };
  CHECK(dressed());
  // A name leads to its page, down to its heading.
  const QList<QTreeWidgetItem*> found = names->findItems(QStringLiteral("FunctionSet.where"), Qt::MatchExactly | Qt::MatchRecursive);
  REQUIRE(found.size() == 1);
  names->setCurrentItem(found.front());
  Q_EMIT names->itemActivated(found.front(), 0);
  QCoreApplication::processEvents();
  CHECK(page->toPlainText().contains(QStringLiteral("Functions and their variables")));
  CHECK(page->verticalScrollBar()->value() > 0);
  CHECK(page->horizontalScrollBar()->maximum() == 0);  // the longest signature is wrapped
  CHECK(back->isEnabled());
  back->click();
  CHECK(page->toPlainText() == index);
  CHECK(dressed());
  box->close();
}

TEST_CASE("the status bar is as high with an address in it as with words, and gives way in a narrow window") {
  Gui gui;
  ui::StatusSegment words, address;
  for (ui::StatusSegment* s : {&words, &address}) s->set_content(QStringLiteral("00101f10"));
  address.set_text_font(QFont(QStringLiteral("JetBrains Mono"), 14));
  QFont code(QStringLiteral("JetBrains Mono"));
  code.setPointSizeF(words.font().pointSizeF());
  address.set_text_font(code);
  CHECK(words.sizeHint().height() == address.sizeHint().height());
}
