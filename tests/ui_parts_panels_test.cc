// The docked panels: what each says of its rows, and how it uses the width and height it has.

#include <doctest/doctest.h>

#include <QApplication>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QTabBar>
#include <QTabWidget>
#include <QTableView>
#include <QTableWidget>
#include <QTest>
#include <QTextBrowser>
#include <QToolButton>
#include <QTreeWidget>
#include <QTreeView>

#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <map>

#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/call_graph_tab.hh"
#include "geryon/ui/call_trees_panel.hh"
#include "geryon/ui/classes_panel.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/compare_tab.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/overlays_panel.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/program_trees_panel.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/sarif_panel.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/script_manager_panel.hh"
#include "geryon/ui/search_panel.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/symbol_tree_panel.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/tasks_panel.hh"
#include "geryon/ui/type_editor_tab.hh"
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

void settle() {
  for (int i = 0; i < 8; ++i) QCoreApplication::processEvents();
}

/// A window with a copy of a project open in it.
struct Opened {
  TempDir d, state;
  ScopedEnv state_home{"XDG_STATE_HOME", state.path().string()};
  std::unique_ptr<Gui> gui;
  ui::MainWindow* window = nullptr;
  ui::ProgramTab* tab = nullptr;

  explicit Opened(const std::filesystem::path& projects, const char* program = "/O0g/hello") {
    std::filesystem::copy(projects / (kPrograms + ".gpr"), d.path() / (kPrograms + ".gpr"));
    std::filesystem::copy(projects / (kPrograms + ".rep"), d.path() / (kPrograms + ".rep"), std::filesystem::copy_options::recursive);
    gui = std::make_unique<Gui>();
    window = gui->window.get();
    window->resize(1500, 900);
    window->show();
    REQUIRE(window->open_project(d.path() / (kPrograms + ".gpr")));
    const QString path = QString::fromStdString("/" + kPrograms + program);
    window->open_program(path);
    REQUIRE(QTest::qWaitFor([&] {
      for (ui::ProgramTab* t : window->editor().tabs()) {
        if (t->path() == path && t->view() != nullptr) tab = t;
      }
      return tab != nullptr;
    }, 120000));
    settle();
  }
  [[nodiscard]] ui::ProgramPanels& panels() const { return window->program_panels(); }
  /// A panel's dock, open and in front.
  ads::CDockWidget* show(const char* id) const { return show_panel(*window, id); }
  static ads::CDockWidget* show_panel(ui::MainWindow& window, const char* id) {
    ads::CDockWidget* dock = window.dock_manager()->findDockWidget(QString::fromLatin1(id));
    REQUIRE(dock != nullptr);
    dock->toggleView(true);
    dock->setAsCurrentTab();
    settle();
    return dock;
  }
};

/// A dock on its own, as wide as asked.
void float_at(ads::CDockWidget* dock, int width, int height = 420) {
  dock->setFloating();
  settle();
  dock->window()->resize(width, height);
  settle();
}

/// How wide a tree's columns are, those hidden 0.
std::vector<int> widths_of(const QTreeView* view) {
  std::vector<int> out;
  for (int i = 0; i < view->header()->count(); ++i) out.push_back(view->header()->isSectionHidden(i) ? 0 : view->columnWidth(i));
  return out;
}

ui::ChoiceChip* mode_chip(const ui::SearchPanel& search) {
  for (auto* chip : search.findChildren<ui::ChoiceChip*>()) {
    if (chip->find_text(QStringLiteral("Address tables")) >= 0) return chip;
  }
  // Its bar rides in the title bar of its dock.
  for (auto* chip : search.window()->findChildren<ui::ChoiceChip*>()) {
    if (chip->find_text(QStringLiteral("Address tables")) >= 0) return chip;
  }
  return nullptr;
}

/// Chosen from the chip's list, as by the user.
void pick(ui::ChoiceChip* chip, const QString& text) {
  const int i = chip->find_text(text);
  REQUIRE(i >= 0);
  chip->set_current(i);
  Q_EMIT chip->picked(i);
  settle();
}

int found_by(ui::SearchPanel& search) {
  search.search();
  REQUIRE(QTest::qWaitFor([&] { return !search.running(); }, 60000));
  settle();
  return search.results().shown_rows();
}

bool out_of_date(const ui::SearchPanel& search) { return search.results().view()->property("stale").toBool(); }

}  // namespace

TEST_CASE("nothing lies over the tabs of a class's details, and until one is chosen the classes have the panel" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects, "/O0g/cpp_classes");
  ads::CDockWidget* dock = o.show("classes");
  float_at(dock, 700, 640);
  auto* panel = dock->findChild<ui::ClassesPanel*>();
  REQUIRE(panel != nullptr);
  REQUIRE(QTest::qWaitFor([&] { return !panel->class_paths().isEmpty(); }, 20000));
  settle();
  auto* tabs = panel->findChild<QTabWidget*>();
  REQUIRE(tabs != nullptr);
  CHECK_FALSE(tabs->isVisible());
  for (const QTreeWidget* t : panel->findChildren<QTreeWidget*>()) CHECK_FALSE(t->isVisible());
  // How many there are, with nothing typed in the filter yet.
  const auto* footer = panel->findChild<ui::TableFooter*>();
  REQUIRE(footer != nullptr);
  CHECK_MESSAGE((footer->isVisible() && footer->text().endsWith(QStringLiteral(" classes")) && !footer->text().contains(QStringLiteral(" of "))), footer->text().toStdString());
  // What's in the middle of each tab, where it isn't the tab.
  const auto over_the_tabs = [&] {
    QStringList out;
    for (int i = 0; i < tabs->count(); ++i) {
      const QWidget* there = panel->childAt(tabs->tabBar()->mapTo(panel, tabs->tabBar()->tabRect(i).center()));
      if (there != tabs->tabBar()) out << tabs->tabText(i) + QStringLiteral(": ") + QString::fromLatin1(there != nullptr ? there->metaObject()->className() : "nothing");
    }
    return out;
  };
  REQUIRE(panel->select_class(panel->class_paths().constFirst()));
  settle();
  REQUIRE(tabs->isVisible());
  REQUIRE(tabs->count() == 4);
  for (int i = 0; i < tabs->count(); ++i) {
    tabs->setCurrentIndex(i);
    settle();
    CHECK_MESSAGE(over_the_tabs().isEmpty(), over_the_tabs().join(QStringLiteral(", ")).toStdString());
  }
  // A child of theirs that is no tab would be seen here: it lies at their corner.
  QTreeWidget stray(tabs);
  stray.show();
  settle();
  CHECK_FALSE(over_the_tabs().isEmpty());
}

TEST_CASE("a search says what found its results, and they look out of date once the form asks for something else" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  o.show("search");
  ui::SearchPanel& search = *o.panels().search();
  search.set_mode(ui::SearchPanel::Mode::Bytes);
  search.set_text(QStringLiteral("c3"));
  const int returns = found_by(search);
  REQUIRE(returns >= 1);
  auto* heading = search.findChild<ui::PanelAbout*>(QStringLiteral("SearchHeading"));
  REQUIRE(heading != nullptr);
  CHECK(heading->isVisible());
  CHECK(heading->text().contains(QStringLiteral("c3")));
  CHECK(heading->text().contains(QStringLiteral("in bytes")));
  CHECK_FALSE(out_of_date(search));
  // Another query in the form, not searched yet: the rows are the old one's.
  search.set_text(QStringLiteral("c3 90"));
  settle();
  CHECK(out_of_date(search));
  CHECK(heading->text().contains(QStringLiteral("c3")));
  search.set_text(QStringLiteral("c3"));
  settle();
  CHECK_FALSE(out_of_date(search));
  search.set_mode(ui::SearchPanel::Mode::Text);
  settle();
  CHECK(out_of_date(search));
  // Searched, they're the form's again, and say so.
  search.set_text(QStringLiteral("main"));
  (void)found_by(search);
  CHECK_FALSE(out_of_date(search));
  CHECK(heading->text().contains(QStringLiteral("in text")));
}

TEST_CASE("the keys stay in the search's form when what's looked for changes, and Ctrl+Enter searches from its lines" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  const ads::CDockWidget* dock = o.show("search");
  o.window->activateWindow();
  ui::SearchPanel& search = *o.panels().search();
  ui::ChoiceChip* mode = mode_chip(search);
  REQUIRE(mode != nullptr);
  search.focus_query();
  settle();
  const auto in_the_form = [&] {
    const QWidget* now = QApplication::focusWidget();
    return now != nullptr && (dock->isAncestorOf(now) || dock->dockAreaWidget()->isAncestorOf(now)) && now->isVisible();
  };
  REQUIRE(in_the_form());
  for (const char* kind : {"Address tables", "Instructions", "Bytes"}) {
    INFO(std::string(kind));
    pick(mode, QString::fromLatin1(kind));
    CHECK(in_the_form());
  }
  CHECK(qobject_cast<QLineEdit*>(QApplication::focusWidget()) != nullptr);
  // Nothing to type for address tables: Enter there is the button's.
  pick(mode, QStringLiteral("Address tables"));
  CHECK(qobject_cast<QPushButton*>(QApplication::focusWidget()) != nullptr);
  // Several lines of instructions: Enter makes another, Ctrl+Enter searches.
  search.set_query(ui::SearchPanel::Kind::Assembly, QStringLiteral("RET"));
  search.focus_query();
  settle();
  auto* lines = qobject_cast<QPlainTextEdit*>(QApplication::focusWidget());
  REQUIRE(lines != nullptr);
  int over = 0;
  QObject::connect(&search, &ui::SearchPanel::finished, lines, [&] { ++over; });
  QTest::keyClick(lines, Qt::Key_Return, Qt::ControlModifier);
  CHECK(QTest::qWaitFor([&] { return over == 1; }, 30000));
  CHECK(lines->toPlainText() == QStringLiteral("RET"));
}

TEST_CASE("before a search and without results the panel has no filter and no count, and says there are none" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  o.show("search");
  ui::SearchPanel& search = *o.panels().search();
  const auto filters = [&] {
    int n = 0;
    for (const auto* f : search.results().findChildren<QLineEdit*>()) n += f->isVisible() ? 1 : 0;
    return n;
  };
  CHECK(filters() == 0);
  search.set_mode(ui::SearchPanel::Mode::Text);
  search.set_text(QStringLiteral("no such text in hello"));
  CHECK(found_by(search) == 0);
  CHECK(filters() == 0);
  CHECK(search.status() == QStringLiteral("No matches"));
  // With results: how many at the foot, once, and the filter beside it.
  search.set_mode(ui::SearchPanel::Mode::Bytes);
  search.set_text(QStringLiteral("c3"));
  const int n = found_by(search);
  REQUIRE(n >= 1);
  CHECK(filters() == 1);
  const auto* footer = search.results().findChild<ui::TableFooter*>();
  REQUIRE(footer != nullptr);
  CHECK(footer->isVisible());
  CHECK(footer->text().contains(n == 1 ? QStringLiteral("1 match") : QStringLiteral("%1 matches").arg(n)));
  for (const QLabel* l : search.findChildren<QLabel*>()) {
    if (l->isVisible() && !footer->isAncestorOf(l)) CHECK_MESSAGE(!l->text().contains(QStringLiteral(" matches")), l->text().toStdString());
  }
}

TEST_CASE("in a narrow panel the names keep their room and the last columns go; they come back with the width" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  for (const char* id : {"strings", "symbol_table", "functions", "references"}) {
    INFO(std::string(id));
    ads::CDockWidget* dock = o.window->dock_manager()->findDockWidget(QString::fromLatin1(id));
    if (dock == nullptr) continue;
    o.show(id);
    const auto* table = dock->findChild<ui::TablePanel*>();
    REQUIRE(table != nullptr);
    if (!QTest::qWaitFor([&] { return table->shown_rows() > 0; }, 20000)) continue;
    float_at(dock, 1300);
    const std::vector<int> wide = widths_of(table->view());
    CHECK(std::ranges::count(wide, 0) == 0);
    float_at(dock, 300);
    const std::vector<int> narrow = widths_of(table->view());
    CHECK(table->view()->horizontalScrollBar()->maximum() == 0);
    CHECK(*std::ranges::max_element(narrow) >= 12 * table->view()->fontMetrics().averageCharWidth());
    // A column is there with room for its title, or it's gone.
    for (std::size_t i = 0; i < narrow.size(); ++i) {
      const QString title = table->view()->model()->headerData(static_cast<int>(i), Qt::Horizontal).toString();
      CHECK_MESSAGE((narrow[i] == 0 || narrow[i] >= table->view()->header()->fontMetrics().horizontalAdvance(title)), title.toStdString());
    }
    float_at(dock, 1300);
    CHECK(widths_of(table->view()) == wide);
  }
  // The trees with columns of their own.
  ads::CDockWidget* trees = o.show("program_trees");
  auto* view = trees->findChild<QTreeView*>();
  REQUIRE(view != nullptr);
  float_at(trees, 900);
  const std::vector<int> wide = widths_of(view);
  CHECK(std::ranges::count(wide, 0) == 0);
  float_at(trees, 220);
  CHECK(view->columnWidth(0) >= 18 * view->fontMetrics().averageCharWidth());
  CHECK(view->horizontalScrollBar()->maximum() == 0);
  float_at(trees, 900);
  CHECK(widths_of(view) == wide);
}

TEST_CASE("a task's log opens under its row by a click or a key, one at a time, and folds again" * doctest::timeout(120)) {
  Gui gui;
  gui.window->resize(1500, 900);
  gui.window->show();
  const ads::CDockWidget* dock = Opened::show_panel(*gui.window, "tasks");
  ui::TasksPanel& panel = *gui.window->tasks_panel();
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();
  REQUIRE(QTest::qWaitFor([&] {
    tasks.dismiss_over();
    return panel.rows().isEmpty();
  }, 10000));
  const auto add = [&](const char* title, const char* result) {
    ui::Task t;
    t.title = title;
    t.state = ui::TaskState::Running;
    const ui::TaskRegistry::Id id = tasks.add(t);
    tasks.finish(id, ui::TaskState::Failed, result);
    return id;
  };
  add("Reading one", "one is cut short");
  add("Reading two", "two isn't there");
  settle();
  REQUIRE(panel.rows().size() == 2);
  const auto* log = panel.findChild<QPlainTextEdit*>(QStringLiteral("TaskLog"));
  REQUIRE(log != nullptr);
  const QList<ui::TaskRow*> rows = panel.findChildren<ui::TaskRow*>();
  REQUIRE(rows.size() == 2);
  const auto under = [&](const ui::TaskRow* row) { return log->isVisible() && log->mapTo(&panel, QPoint()).y() >= row->mapTo(&panel, QPoint()).y() + row->height() - 1; };
  for (ui::TaskRow* row : rows) {
    if (log->isVisible() && row->property("chosen").toBool()) QTest::mouseClick(row, Qt::LeftButton, {}, QPoint(row->width() / 2, 4));
  }
  settle();
  REQUIRE_FALSE(log->isVisible());
  QTest::mouseClick(rows[0], Qt::LeftButton, {}, QPoint(rows[0]->width() / 2, 4));
  settle();
  CHECK(under(rows[0]));
  const QString first = log->toPlainText();
  CHECK_FALSE(first.isEmpty());
  // The other's, by its key: the one there was goes.
  rows[1]->setFocus();
  QTest::keyClick(rows[1], Qt::Key_Return);
  settle();
  CHECK(under(rows[1]));
  CHECK(log->toPlainText() != first);
  // As high as what it says, not a pane of its own.
  CHECK(log->height() < dock->height() / 2);
  QTest::keyClick(rows[1], Qt::Key_Return);
  settle();
  CHECK_FALSE(log->isVisible());
}

TEST_CASE("Results: a log's levels in words, how many it has and how many have no place, and a click on a place goes there" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  const ads::CDockWidget* dock = o.show("sarif");
  ui::SarifPanel& panel = *o.panels().sarif();
  // No log: nothing to narrow or close, only the way to open one.
  for (const auto* f : dock->findChildren<QLineEdit*>()) CHECK_FALSE(f->isVisible());
  const program::Function* main = nullptr;
  for (const program::Function& f : o.tab->view()->model().functions().all()) {
    if (f.symbol != nullptr && !f.external && o.tab->view()->model().symbols().name(*f.symbol) == "main") main = &f;
  }
  REQUIRE(main != nullptr);
  const program::Address entry = main->entry;
  const std::string at = std::to_string(entry.offset);
  o.d.write("a.sarif", R"({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "checker"}}, "results": [
    {"ruleId": "E1", "level": "error", "message": {"text": "bad at the entry"}, "locations": [{"physicalLocation": {"address": {"absoluteAddress": )" + at + R"(}}}]},
    {"ruleId": "N1", "level": "note", "message": {"text": "nowhere"}, "locations": [{"physicalLocation": {"address": {"absoluteAddress": 16, "fullyQualifiedName": "NOSUCH"}}}]}
  ]}]})");
  REQUIRE(panel.open_log(QString::fromStdString((o.d.path() / "a.sarif").string())).isEmpty());
  settle();
  REQUIRE(panel.shown_rows() == 2);
  const auto* footer = dock->findChild<ui::TableFooter*>();
  REQUIRE(footer != nullptr);
  CHECK_MESSAGE(footer->text().contains(QStringLiteral("2 results")), footer->text().toStdString());
  CHECK_MESSAGE(footer->text().contains(QStringLiteral("1 not placed")), footer->text().toStdString());
  const auto* table = dock->findChild<ui::TablePanel*>();
  REQUIRE(table != nullptr);
  QStringList cells;
  for (int c = 0; c < table->view()->model()->columnCount(); ++c) {
    for (int r = 0; r < 2; ++r) cells << table->view()->model()->index(r, c).data().toString();
  }
  CHECK_MESSAGE(cells.contains(QStringLiteral("Error")), cells.join('|').toStdString());
  CHECK(cells.contains(QStringLiteral("Note")));
  // The result with a place, then the place itself.
  int gone = 0;
  QObject::connect(&panel, &ui::SarifPanel::go_to, &panel, [&](program::Address a) { gone += a == entry ? 1 : 0; });
  for (int r = 0; r < 2; ++r) {
    if (panel.placed(r) != nullptr && panel.placed(r)->address) panel.choose(r);
  }
  settle();
  auto* places = dock->findChild<QTreeWidget*>(QStringLiteral("SarifPlaces"));
  REQUIRE(places != nullptr);
  CHECK(places->isVisible());
  REQUIRE(places->topLevelItemCount() >= 1);
  QTreeWidgetItem* place = places->topLevelItem(0);
  if (place->childCount() > 0) place = place->child(0);
  gone = 0;
  QTest::mouseClick(places->viewport(), Qt::LeftButton, {}, places->visualItemRect(place).center());
  settle();
  if (gone == 0) Q_EMIT places->itemActivated(place, 0);
  settle();
  CHECK(gone >= 1);
}

TEST_CASE("Overlays: the coverage expression keeps its row at the panel's foot, however low the panel is" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  ads::CDockWidget* dock = o.show("overlays");
  ui::OverlaysPanel& panel = *o.panels().overlays();
  REQUIRE(panel.overlays() != nullptr);
  o.d.write("run.txt", "hello+10\nhello+20\n");
  (void)panel.import_file(QString::fromStdString((o.d.path() / "run.txt").string()));
  settle();
  REQUIRE(panel.overlays()->coverage_sets().size() == 1);
  float_at(dock, 420, 260);
  const auto* row = dock->findChild<QWidget*>(QStringLiteral("OverlaysExpression"));
  REQUIRE(row != nullptr);
  CHECK(row->isVisible());
  CHECK(panel.expression()->isVisible());
  const QRect at(row->mapTo(&panel, QPoint()), row->size());
  CHECK(panel.rect().contains(at));
  CHECK(at.top() > panel.layers()->mapTo(&panel, QPoint()).y());
}

TEST_CASE("the trees mark what the filter found in their names, and say how many there are" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  const ads::CDockWidget* dock = o.show("symbol_tree");
  auto* symbols = dock->findChild<ui::SymbolTreePanel*>();
  REQUIRE(symbols != nullptr);
  const auto* footer = symbols->findChild<ui::TableFooter*>();
  REQUIRE(footer != nullptr);
  REQUIRE(QTest::qWaitFor([&] { return footer->text().contains(QStringLiteral("symbols")); }, 20000));
  const QString all = footer->text();
  symbols->set_filter(QStringLiteral("main"));
  settle();
  CHECK_MESSAGE(footer->text() != all, footer->text().toStdString());
  int marked = 0, folders = 0;
  const std::function<void(const QModelIndex&)> walk = [&](const QModelIndex& parent) {
    const QAbstractItemModel& m = *symbols->view()->model();
    for (int r = 0; r < m.rowCount(parent); ++r) {
      const QModelIndex i = m.index(r, 0, parent);
      const auto spans = i.data(ui::MatchRole).value<QList<QPoint>>();
      const QString name = i.data().toString();
      if (m.rowCount(i) > 0) folders += spans.isEmpty() ? 0 : 1;
      if (m.rowCount(i) == 0 && name.contains(QStringLiteral("main"), Qt::CaseInsensitive)) {
        CHECK_MESSAGE(!spans.isEmpty(), name.toStdString());
        marked += spans.isEmpty() ? 0 : 1;
      }
      walk(i);
    }
  };
  walk({});
  CHECK(marked >= 1);
  CHECK(folders == 0);
  symbols->set_filter({});
  settle();
  CHECK(footer->text() == all);
}

TEST_CASE("Data Types: a type has its kind's mark, and its details go with it when the filter hides it" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  o.show("data_types");
  ui::DataTypesPanel& panel = *o.panels().data_types();
  // Every type there is, though no archive is open yet; with a filter, how many of them.
  const auto* footer = panel.findChild<ui::TableFooter*>();
  REQUIRE(footer != nullptr);
  CHECK_MESSAGE((footer->text().endsWith(QStringLiteral(" types")) && !footer->text().contains(QStringLiteral(" of "))), footer->text().toStdString());
  REQUIRE(QTest::qWaitFor([&] { return panel.select(QStringLiteral("hello"), "/ELF/Elf64_Ehdr"); }, 20000));
  settle();
  CHECK(panel.view()->currentIndex().data(ui::KindRole).toInt() == static_cast<int>(ui::Kind::Struct));
  CHECK_FALSE(panel.view()->currentIndex().parent().data(ui::KindRole).isValid());
  CHECK(panel.preview()->toPlainText().contains(QStringLiteral("Elf64_Ehdr")));
  panel.set_filter(QStringLiteral("no type is called this"));
  settle();
  CHECK_MESSAGE(!panel.preview()->toPlainText().contains(QStringLiteral("Elf64_Ehdr")), panel.preview()->toPlainText().toStdString());
  CHECK_MESSAGE(footer->text().startsWith(QStringLiteral("0 of ")), footer->text().toStdString());
  panel.set_filter({});
}

TEST_CASE("Checksums: the foot says how many and of what; with nothing selected the panel says what to do" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  const ads::CDockWidget* dock = o.show("checksums");
  const auto* table = dock->findChild<ui::TablePanel*>();
  REQUIRE(table != nullptr);
  REQUIRE(o.gui->store->set(ui::keys::checksums_source.name, std::string("block"), settings::Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return table->shown_rows() > 0; }, 20000));
  const auto* footer = dock->findChild<ui::TableFooter*>();
  REQUIRE(footer != nullptr);
  CHECK_MESSAGE(footer->text().startsWith(QStringLiteral("%1 checksums").arg(table->shown_rows())), footer->text().toStdString());
  CHECK_MESSAGE(footer->text().contains(QStringLiteral("byte")), footer->text().toStdString());
  REQUIRE(o.gui->store->set(ui::keys::checksums_source.name, std::string("selection"), settings::Scope::User));
  CHECK(QTest::qWaitFor([&] {
    for (const auto* e : dock->findChildren<ui::EmptyState*>()) {
      if (e->isVisible() && e->title() == QStringLiteral("Nothing selected")) return true;
    }
    return false;
  }, 20000));
}

TEST_CASE("Label History is a table like the others: the newest first, filtered by its words, and a row leads to its address" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  ui::ListingView& listing = *o.tab->view();
  const auto main = listing.model().find("main");
  REQUIRE(main);
  REQUIRE(o.window->edit_commands().add_label_at(o.tab->document(), *main, "a_long_label_that_takes_all_the_room_a_column_of_labels_could_ask_for", false, false).isEmpty());
  REQUIRE(o.window->edit_commands().add_label_at(o.tab->document(), *main, "a_name_of_its_own", false, false).isEmpty());
  REQUIRE(o.gui->store->set("appearance.ui_font.size", 13.0, settings::Scope::User));
  settle();
  o.window->commands().action(QStringLiteral("edit.label_history_all"))->trigger();
  settle();
  const auto* box = o.window->findChild<QDialog*>(QStringLiteral("LabelHistoryDialog"));
  REQUIRE(box != nullptr);
  const auto* table = box->findChild<ui::TablePanel*>(QStringLiteral("LabelHistoryTable"));
  REQUIRE(table != nullptr);
  const QAbstractItemModel& m = *table->view()->model();
  const int all = table->shown_rows();
  REQUIRE(all > 1);
  CHECK(m.index(0, 2).data().toString() == QStringLiteral("a_name_of_its_own"));
  CHECK(table->view()->header()->sortIndicatorSection() == 4);
  CHECK(table->view()->header()->sortIndicatorOrder() == Qt::DescendingOrder);
  for (const int column : {0, 2}) CHECK(m.index(0, column).data(Qt::FontRole).value<QFont>().family() == ui::code_font().family());
  // A date is there whole, however long the labels are.
  const QString date = m.index(0, 4).data().toString();
  CAPTURE(date.toStdString());
  CHECK(table->view()->columnWidth(4) >= table->view()->fontMetrics().horizontalAdvance(date) + 2 * ui::space(ui::Space::S));
  const auto* footer = table->findChild<ui::TableFooter*>();
  REQUIRE(footer != nullptr);
  CHECK_MESSAGE(footer->text() == QStringLiteral("%1 changes").arg(all), footer->text().toStdString());
  table->filter_box()->setText(QStringLiteral("a_name_of"));
  CHECK(QTest::qWaitFor([&] { return table->shown_rows() == 1; }, 5000));
  CHECK_MESSAGE(footer->text() == QStringLiteral("1 of %1 changes").arg(all), footer->text().toStdString());
  // Enter goes to the rows, then where the one it's on leads; the window stays.
  listing.go_to(program::Address{main->space, main->offset + 0x20});
  REQUIRE(listing.cursor_address() != *main);
  QTest::keyClick(table->filter_box(), Qt::Key_Return);
  CHECK(box->isVisible());
  QTest::keyClick(table->view(), Qt::Key_Return);
  settle();
  CHECK(listing.cursor_address() == *main);
  CHECK(box->isVisible());
  // Which columns it has is kept, as the panels' are.
  REQUIRE(o.gui->store->set("panels.label_history.columns", settings::StringList{"label", "date"}, settings::Scope::User));
  CHECK(QTest::qWaitFor([&] { return table->view()->header()->count() == 2; }, 5000));
}

TEST_CASE("Function Call Trees says at its foot how many call the function and how many it calls, and how many of them a filter shows" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects, "/O0g/recursion");
  const auto main = o.tab->view()->model().find("corpus_main");
  REQUIRE(main);
  o.tab->view()->go_to(*main);
  o.show("call_trees");
  ui::CallTreesPanel& trees = *o.panels().call_trees();
  const auto root = [](const QTreeWidget* tree) { return tree->topLevelItem(0); };
  REQUIRE(QTest::qWaitFor([&] { return root(trees.outgoing()) != nullptr && root(trees.outgoing())->childCount() > 0; }, 20000));
  const auto* footer = trees.findChild<ui::TableFooter*>();
  REQUIRE(footer != nullptr);
  const int in = root(trees.incoming())->childCount(), out = root(trees.outgoing())->childCount();
  const QString all = ui::count_words(in, in, QStringLiteral("callers"), QStringLiteral("caller")) + QStringLiteral(" · ") +
                      ui::count_words(out, out, QStringLiteral("callees"), QStringLiteral("callee"));
  CHECK_MESSAGE(footer->text() == all, footer->text().toStdString());
  REQUIRE(out > 1);
  trees.set_filter(root(trees.outgoing())->child(0)->text(0));
  CHECK(QTest::qWaitFor([&] { return footer->text() != all; }, 5000));
  CHECK_MESSAGE(footer->text().contains(QStringLiteral(" of %1").arg(out)), footer->text().toStdString());
  trees.set_filter({});
  CHECK(QTest::qWaitFor([&] { return footer->text() == all; }, 5000));
}

TEST_CASE("With an array's element chosen, or no field, the type editor says what to select instead of asking about none" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  const std::shared_ptr<ui::ProgramDocument> doc = o.tab->document();
  auto made = changeset::from_json(
      R"({"changeset": 1, "label": "A type", "items": [{"op": "type_define", "kind": "struct", "path": "/mine/with_four", "members": [{"type": "int[4]", "name": "four"}, {"type": "char", "name": "last"}]}]})");
  REQUIRE(made);
  REQUIRE(doc->apply_changeset(*made));
  const program::DataTypeRecord* type = doc->listing().types().listed_named("/mine/with_four");
  REQUIRE(type != nullptr);
  o.window->open_type_editor(doc.get(), nullptr, type->id);
  settle();
  auto* editor = qobject_cast<ui::TypeEditorTab*>(o.window->editor().current_page());
  REQUIRE(editor != nullptr);
  auto* table = editor->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  const auto* says = editor->findChild<QLabel*>(QStringLiteral("TypeEditorStatus"));
  REQUIRE(table != nullptr);
  REQUIRE(says != nullptr);
  const QAbstractItemModel& m = *table->model();
  const int closed = m.rowCount();
  table->selectRow(0);
  editor->expand();
  REQUIRE(m.rowCount() >= closed + 4);
  const auto asked = answer_modals({});
  for (const int row : {1, m.rowCount() - 1}) {  // an element, and the blank row after the last field
    for (void (ui::TypeEditorTab::*act)() : {&ui::TypeEditorTab::create_structure, &ui::TypeEditorTab::create_array}) {
      table->selectRow(row);
      (editor->*act)();
      settle();
      CHECK_MESSAGE(says->text().contains(row == 1 ? QStringLiteral("select the array's row") : QStringLiteral("Select ")), says->text().toStdString());
    }
  }
  CHECK_MESSAGE(asked->extra == 0, asked->titles.join(QStringLiteral(" | ")).toStdString());
}

TEST_CASE("The program's calls: a level of more than a dozen cards is in several rows" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects, "/O0g/cpp_classes");
  REQUIRE(o.gui->store->set(ui::keys::graph_calls_program_cluster_size.name, std::int64_t{400}, settings::Scope::User));
  o.window->commands().action(QStringLiteral("graph.program_calls"))->trigger();
  settle();
  auto* graph = qobject_cast<ui::ProgramCallGraphTab*>(o.window->editor().current_page());
  REQUIRE(graph != nullptr);
  const auto drawn = [&] { return QTest::qWaitFor([&] { return !graph->working() && graph->view()->scene() != nullptr; }, 60000); };
  REQUIRE(drawn());
  // Every group opened: each function is a card.
  for (int c = 0; c < static_cast<int>(graph->clusters().size()); ++c) {
    if (graph->clusters()[static_cast<std::size_t>(c)].children.empty() || graph->drawn_of(c) == graph::kNoVertex) continue;
    REQUIRE(graph->open_cluster(c));
    REQUIRE(drawn());
  }
  const auto scene = graph->view()->scene();
  REQUIRE(scene->graph.size() > 40);
  std::map<double, int> cards;
  for (const auto& at : scene->layout.positions) ++cards[at.y];
  for (const auto& [y, count] : cards) CHECK(count <= 12);
}

TEST_CASE("The calls' graphs and Compare are as widely spaced as the code is" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  const auto spaced = [&](double lines) { REQUIRE(o.gui->store->set(ui::keys::code_font_line_spacing.name, lines, settings::Scope::User)); };
  spaced(1.0);
  o.window->commands().action(QStringLiteral("graph.program_calls"))->trigger();
  settle();
  const auto* graph = qobject_cast<ui::ProgramCallGraphTab*>(o.window->editor().current_page());
  REQUIRE(graph != nullptr);
  REQUIRE(QTest::qWaitFor([&] { return !graph->working() && graph->view()->scene() != nullptr && graph->view()->content() != nullptr; }, 60000));
  const double one = graph->view()->content()->line_height(), letters = graph->view()->content()->letter_height();
  const std::shared_ptr<ui::ProgramDocument> doc = o.tab->document();
  const auto compared = [&](const char* function) {
    const auto at = o.tab->view()->model().find(function);
    REQUIRE(at);
    const ui::CompareTab* tab = o.window->open_compare(doc, *at, doc, *at);
    REQUIRE(tab != nullptr);
    return tab->findChild<QTableWidget*>(QStringLiteral("CompareRows"))->verticalHeader()->defaultSectionSize();
  };
  const int row = compared("main");
  spaced(2.0);
  CHECK(QTest::qWaitFor([&] { return !graph->working() && graph->view()->content()->line_height() > one * 1.5; }, 60000));
  CHECK(graph->view()->content()->letter_height() == letters);
  CHECK(compared("corpus_main") > row * 1.5);
}

#ifdef GERYON_SCRIPTING

TEST_CASE("a script that prints nothing leaves Script Output closed; its panel says how it went, with the way to what it printed" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened o(projects);
  TempDir mine;
  mine.write("quiet.py", "\"\"\"Quiet one.\"\"\"\nx = 1\n");
  mine.write("prints.py", "\"\"\"Says hello.\"\"\"\nprint('hello')\n");
  mine.write("fails.py", "\"\"\"Goes wrong.\"\"\"\nraise ValueError('no')\n");
  REQUIRE(o.gui->store->set(ui::keys::script_directories.name, settings::StringList{mine.path().string()}, settings::Scope::User));
  ui::ScriptManagerPanel* manager = o.window->script_manager();
  REQUIRE(manager != nullptr);
  o.show("scripts");
  o.window->activateWindow();
  REQUIRE(QTest::qWaitFor([&] { return o.window->isActiveWindow(); }));
  manager->refresh();
  REQUIRE(QTest::qWaitFor([&] { return manager->settled(); }, 60000));
  ads::CDockWidget* output = o.window->dock_manager()->findDockWidget(QStringLiteral("script_output"));
  REQUIRE(output != nullptr);
  REQUIRE(output->isClosed());
  ui::ScriptHost& host = o.window->workspace().scripts();
  const auto run = [&](const char* file) {
    const std::size_t before = host.script_runs().size();
    REQUIRE(manager->run(QString::fromStdString((mine.path() / file).string())));
    REQUIRE(QTest::qWaitFor([&] { return host.script_runs().size() > before && !host.script_runs().back()->active(); }, 60000));
    settle();
  };
  run("quiet.py");
  CHECK(output->isClosed());
  CHECK_MESSAGE(manager->status().startsWith(QStringLiteral("Quiet one: done in ")), manager->status().toStdString());
  CHECK_FALSE(manager->status().contains(QStringLiteral("Show output")));
  run("prints.py");
  CHECK_FALSE(output->isClosed());
  CHECK_MESSAGE(manager->status().startsWith(QStringLiteral("Says hello: done in ")), manager->status().toStdString());
  CHECK(manager->status().contains(QStringLiteral("Show output")));
  output->toggleView(false);
  run("fails.py");
  CHECK_MESSAGE(manager->status().startsWith(QStringLiteral("Goes wrong: failed after ")), manager->status().toStdString());
  CHECK(manager->status().contains(QStringLiteral("Show output")));
  // The way to it, from the line itself.
  output->toggleView(false);
  auto* said = manager->findChild<QLabel*>(QStringLiteral("ScriptStatus"));
  REQUIRE(said != nullptr);
  Q_EMIT said->linkActivated(QStringLiteral("output"));
  settle();
  CHECK_FALSE(output->isClosed());
}

#endif
