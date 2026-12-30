// Filters: a table of very many rows that's filtered and sorted while the window goes on, and one
// way to match and one set of words for nothing left, whichever panel it is.
#include <QAbstractEventDispatcher>
#include <QBoxLayout>
#include <QElapsedTimer>
#include <QLineEdit>
#include <QScrollBar>
#include <QTreeView>
#include <QToolButton>

#include <algorithm>
#include <numeric>

#include "DockManager.h"
#include "DockWidget.h"

#include "geryon/ui/components.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/project_panel.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

constexpr int kMany = 120000;

/// Rows whose columns sort by a text, a number, an address and a comparison of their own, each in
/// another order than the rows'.
struct ManyRows {
  program::AddressSpace ram, stack;
  ManyRows() {
    ram.name = "ram";
    stack.name = "stack";
    stack.type = program::SpaceType::Stack;
  }
  static QString name(int r) { return QStringLiteral("Sym_%1").arg((r * 7919LL) % kMany, 6, 10, QLatin1Char('0')); }
  static std::int64_t number(int r) { return (r * 104729LL) % 1000; }  // with ties
  [[nodiscard]] program::Address address(int r) const {
    if (r % 3 == 0) return {&stack, static_cast<std::uint64_t>(static_cast<std::int64_t>(r % 200) - 100)};  // a signed offset
    return {&ram, static_cast<std::uint64_t>((r * 31337LL) % kMany)};
  }
  [[nodiscard]] ui::TableRows rows(int count = kMany) const {
    ui::TableRows t;
    t.count = count;
    t.columns = {{"name", "Name", [](int r) { return name(r); }},
                 {"number", "Number", [](int r) { return QString::number(number(r)); }, {}, true},
                 {"address", "Address", [this](int r) { return QString::fromStdString(address(r).str()); }},
                 {"own", "Own", [](int r) { return QString::number(r % 977); }, [](int a, int b) { return a % 977 < b % 977; }}};
    t.columns[1].sort_number = [](int r) { return number(r); };
    t.columns[2].sort_address = [this](int r) { return address(r); };
    t.identity = [](int r) { return name(r); };
    t.all_columns = true;
    t.parallel = true;
    return t;
  }
};

/// The names shown, from the top.
QStringList shown(const ui::TablePanel& panel) {
  QStringList out;
  const QAbstractItemModel* m = panel.view()->model();
  for (int v = 0; v < m->rowCount(); ++v) out << m->index(v, 0).data().toString();
  return out;
}

/// The names the rows `keep` lets by have, in the order `less` puts them, ties as they were.
QStringList expected(const std::function<bool(int)>& keep, const std::function<bool(int, int)>& less) {
  std::vector<int> rows;
  for (int r = 0; r < kMany; ++r) {
    if (keep(r)) rows.push_back(r);
  }
  std::ranges::stable_sort(rows, less);
  QStringList out;
  for (const int r : rows) out << ManyRows::name(r);
  return out;
}

/// Takes the window's events until the table has settled: how many times round.
int settle(const ui::TablePanel& panel) {
  int turns = 0;
  QElapsedTimer t;
  t.start();
  while (panel.filtering() && t.elapsed() < 60000) {
    QCoreApplication::processEvents(QEventLoop::AllEvents | QEventLoop::WaitForMoreEvents);
    ++turns;
  }
  REQUIRE_FALSE(panel.filtering());
  return turns;
}

QLabel* footer(const ui::TablePanel& panel) { return panel.findChild<QLabel*>(QStringLiteral("PanelCount")); }

/// A panel's filter, wherever its bar rides.
QLineEdit* filter_of(ui::MainWindow& window, const char* id) {
  const QWidget* bar = window.panel_header(window.dock_manager()->findDockWidget(QLatin1String(id)));
  return bar != nullptr ? bar->findChild<QLineEdit*>(QStringLiteral("PanelFilter")) : nullptr;
}

}  // namespace

TEST_CASE("A table of very many rows is filtered and sorted while the window goes on, to the rows and the order it should have" * doctest::timeout(300)) {
  Gui gui;
  const ManyRows many;
  ui::TablePanel panel(*gui.store, "symbol_table", QStringLiteral("nothing yet"));
  panel.resize(800, 600);
  panel.show();
  panel.set_rows(many.rows());
  settle(panel);
  REQUIRE(panel.shown_rows() == kMany);

  panel.view()->sortByColumn(1, Qt::AscendingOrder);  // as its header does
  CHECK(panel.filtering());
  CHECK(panel.shown_rows() == kMany);  // what was there, until there's something to show instead
  CHECK(footer(panel)->text() == QStringLiteral("Sorting…"));
  CHECK(panel.findChild<QWidget*>(QStringLiteral("PanelWorking"))->isVisible());
  CHECK(settle(panel) >= 2);
  CHECK_FALSE(panel.findChild<QWidget*>(QStringLiteral("PanelWorking"))->isVisible());
  const auto by_number = [](int a, int b) { return ManyRows::number(a) < ManyRows::number(b); };
  CHECK(shown(panel) == expected([](int) { return true; }, by_number));

  // A row chosen stays chosen, wherever the next filter puts it.
  const QString chosen = ManyRows::name(1234);
  panel.select_row(1234);
  REQUIRE(panel.selected_rows() == std::vector<int>{1234});
  panel.set_filter(QStringLiteral("SYM_0"));
  CHECK(panel.filtering());
  CHECK(footer(panel)->text() == QStringLiteral("Filtering…"));
  settle(panel);
  const auto has = [](const QString& text) { return [text](int r) { return ManyRows::name(r).contains(text, Qt::CaseInsensitive); }; };
  REQUIRE(chosen.contains(QStringLiteral("Sym_0")));
  CHECK(shown(panel) == expected(has(QStringLiteral("SYM_0")), by_number));
  CHECK(panel.selected_rows() == std::vector<int>{1234});

  // Each other way a column compares.
  panel.view()->sortByColumn(2, Qt::AscendingOrder);
  settle(panel);
  CHECK(shown(panel).size() == expected(has(QStringLiteral("sym_0")), by_number).size());
  panel.set_filter(QStringLiteral("Sym_01"));
  settle(panel);
  CHECK(shown(panel) == expected(has(QStringLiteral("sym_01")), [&](int a, int b) { return many.address(a) < many.address(b); }));
  panel.view()->sortByColumn(3, Qt::AscendingOrder);
  panel.set_filter(QStringLiteral("Sym_02"));
  settle(panel);
  CHECK(shown(panel) == expected(has(QStringLiteral("sym_02")), [](int a, int b) { return a % 977 < b % 977; }));
  panel.view()->sortByColumn(0, Qt::AscendingOrder);
  panel.set_filter(QStringLiteral("Sym_03"));
  settle(panel);
  CHECK(shown(panel) == expected(has(QStringLiteral("sym_03")), [](int a, int b) { return ManyRows::name(a) < ManyRows::name(b); }));
  // One that reads each cell's own text.
  REQUIRE(gui.store->set(ui::keys::panel_filter_mode.name, std::string("regex"), settings::Scope::User));
  panel.set_filter(QStringLiteral("_0[45]99"));
  settle(panel);
  CHECK(shown(panel).size() == 200);
}

TEST_CASE("A filter of very many rows under way is dropped for the next one, for other rows and with its table" * doctest::timeout(300)) {
  Gui gui;
  const ManyRows many;
  auto panel = std::make_unique<ui::TablePanel>(*gui.store, "symbol_table", QStringLiteral("nothing yet"));
  panel->resize(800, 600);
  panel->show();
  panel->set_rows(many.rows());
  settle(*panel);
  // Typed on before it was done.
  panel->set_filter(QStringLiteral("Sym_1"));
  QCoreApplication::processEvents();
  panel->set_filter(QStringLiteral("Sym_0000"));
  settle(*panel);
  CHECK(panel->shown_rows() == 100);
  // The same table after an edit: its picture stands in until its rows are in place, and then the
  // same one is at the top and the same one chosen.
  panel->set_filter({});
  panel->view()->sortByColumn(0, Qt::DescendingOrder);
  settle(*panel);
  panel->view()->verticalScrollBar()->setValue(panel->view()->verticalScrollBar()->maximum() / 2);
  const QString top = panel->view()->indexAt(QPoint(5, 5)).siblingAtColumn(0).data().toString();
  panel->view()->setCurrentIndex(panel->view()->indexAt(QPoint(5, 60)));
  const std::vector<int> chosen = panel->selected_rows();
  REQUIRE(chosen.size() == 1);
  panel->set_rows(many.rows(), true);
  REQUIRE(panel->filtering());
  CHECK(panel->findChild<QWidget*>(QStringLiteral("TableStill")) != nullptr);
  // Edited once more meanwhile.
  QCoreApplication::processEvents();
  panel->set_rows(many.rows(), true);
  settle(*panel);
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  CHECK(panel->findChild<QWidget*>(QStringLiteral("TableStill")) == nullptr);
  CHECK(panel->view()->indexAt(QPoint(5, 5)).siblingAtColumn(0).data().toString() == top);
  CHECK(panel->selected_rows() == chosen);
  // Cells that keep coming meanwhile (an extension's) don't keep it from its end; they're in the
  // order once they've come.
  panel->view()->sortByColumn(0, Qt::AscendingOrder);
  settle(*panel);
  panel->set_filter(QStringLiteral("Sym_11"));
  REQUIRE(panel->filtering());
  int turns = 0;
  while (panel->filtering() && turns < 400) {
    panel->cells_changed("name");
    QTest::qSleep(60);  // so that the whole of it takes longer than the wait to sort late cells in
    QCoreApplication::processEvents(QEventLoop::AllEvents | QEventLoop::WaitForMoreEvents);
    ++turns;
  }
  CAPTURE(turns);
  CHECK_FALSE(panel->filtering());
  settle(*panel);
  CHECK(wait_for([&] { return !panel->filtering() && std::ranges::is_sorted(shown(*panel)) && panel->shown_rows() == 10000; }, 10000));
  // What it reads outdated, it stops reading.
  panel->set_filter(QStringLiteral("Sym_2"));
  REQUIRE(panel->filtering());
  panel->rows_outdated();
  CHECK_FALSE(panel->filtering());
  // No rows any more; and the table gone while another thread sorts for it.
  panel->set_filter(QStringLiteral("Sym_3"));
  panel->clear();
  CHECK_FALSE(panel->filtering());
  panel->set_filter({});
  panel->set_rows(many.rows());
  for (int i = 0; i < 20 && panel->filtering(); ++i) {
    panel->view()->sortByColumn(0, i % 2 == 0 ? Qt::AscendingOrder : Qt::DescendingOrder);
    QCoreApplication::processEvents();
  }
  panel->view()->sortByColumn(2, Qt::AscendingOrder);
  for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
  panel.reset();
  for (int i = 0; i < 20; ++i) QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
}

TEST_CASE("The panels' filters match alike, as the settings say, and say when nothing matches" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects, true);
  t.window->commands().action(QStringLiteral("view.panel.project"))->trigger();
  ui::ProjectPanel& project = t.window->project_panel();
  REQUIRE(wait_for([&] { return project.isVisible(); }, 5000));
  QLineEdit* filter = filter_of(*t.window, "project");
  REQUIRE(filter != nullptr);
  QTreeView* tree = project.tree();
  const auto files = [&] {
    int n = 0;
    const std::function<void(const QModelIndex&)> walk = [&](const QModelIndex& parent) {
      for (int r = 0; r < tree->model()->rowCount(parent); ++r) {
        const QModelIndex at = tree->model()->index(r, 0, parent);
        if (at.data().toString().startsWith(QStringLiteral("hello"))) ++n;
        walk(at);
      }
    };
    walk({});
    return n;
  };
  const int all = files();
  REQUIRE(all >= 2);
  auto* words = tree->viewport()->findChild<ui::EmptyState*>(QStringLiteral("NothingMatches"));
  REQUIRE(words != nullptr);
  CHECK_FALSE(words->isVisible());
  filter->setText(QStringLiteral("HELLO2"));
  CHECK(files() == 1);
  filter->setText(QStringLiteral("no such file"));
  CHECK(words->isVisible());
  CHECK(words->title() == QStringLiteral("Nothing matches \"no such file\""));
  REQUIRE_FALSE(words->buttons().empty());
  words->buttons().front()->click();
  CHECK(filter->text().isEmpty());
  CHECK_FALSE(words->isVisible());
  CHECK(files() == all);
  // As panels.filter.mode says, at once for what's typed already.
  filter->setText(QStringLiteral("^hello.$"));
  CHECK(files() == 0);
  REQUIRE(t.gui->store->set(ui::keys::panel_filter_mode.name, std::string("regex"), settings::Scope::User));
  CHECK(wait_for([&] { return files() == 1; }, 2000));
  CHECK_FALSE(words->isVisible());
}

TEST_CASE("Moving a file in the project says where it went, with the way back" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects, true);
  ui::ProjectSession& session = t.window->session();
  REQUIRE(session.writable());
  REQUIRE(session.create_folder("/", "elsewhere"));
  const std::string was = "/" + kStem + "/O2g/hello2";
  const auto there = [&](const std::string& folder) {
    const auto found = session.project()->files(folder);
    return found && std::ranges::any_of(*found, [](const project::FileEntry& f) { return f.name == "hello2"; });
  };
  REQUIRE(there("/" + kStem + "/O2g"));
  t.window->commands().action(QStringLiteral("view.panel.project"))->trigger();
  REQUIRE(wait_for([&] { return t.window->project_panel().isVisible(); }, 5000));
  t.window->project_panel().move_into({was}, "/elsewhere");
  QCoreApplication::processEvents();
  CHECK(there("/elsewhere"));
  CHECK(said(*t.window) == QStringLiteral("Moved hello2 to /elsewhere"));
  REQUIRE(press_toast(t.window, QStringLiteral("Undo")));
  QCoreApplication::processEvents();
  CHECK_FALSE(there("/elsewhere"));
  CHECK(there("/" + kStem + "/O2g"));
}

TEST_CASE("What a relocation is, is said by its name; what follows the cursor and what pins are in the same places" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::ProgramPanels& panels = t.window->program_panels();
  const auto open = [&](const char* id) {
    ui::TablePanel* p = panels.table(id);
    REQUIRE(p != nullptr);
    if (!p->isVisible()) t.window->commands().action(QStringLiteral("view.panel.") + QLatin1String(id))->trigger();
    REQUIRE(wait_for([&] { return p->isVisible(); }, 5000));
    return p;
  };
  const ui::TablePanel* relocations = open("relocations");
  REQUIRE(relocations->shown_rows() > 0);
  const QAbstractItemModel* m = relocations->view()->model();
  int type = -1;
  for (int c = 0; c < m->columnCount(); ++c) {
    if (m->headerData(c, Qt::Horizontal).toString() == QStringLiteral("Type")) type = c;
  }
  REQUIRE(type >= 0);
  for (int r = 0; r < m->rowCount(); ++r) CHECK(m->index(r, type).data().toString().startsWith(QStringLiteral("R_X86_64_")));

  const std::pair<const char*, const settings::Key<bool>*> follows[] = {
      {"functions", &ui::keys::functions_follow}, {"symbol_table", &ui::keys::symbol_table_follow}, {"memory_map", &ui::keys::memory_map_follow}, {"references", &ui::keys::references_follow}};
  for (const auto& [id, key] : follows) {
    CAPTURE(id);
    const ui::TablePanel* panel = open(id);
    QToolButton* toggle = nullptr;
    for (auto* b : t.window->findChildren<QToolButton*>(QStringLiteral("PanelFollow"))) {
      for (int i = 0; i < panel->bar()->count(); ++i) {
        if (panel->bar()->itemAt(i)->widget() == b) toggle = b;
      }
    }
    REQUIRE(toggle != nullptr);
    CHECK(toggle->property("rare").toBool());  // under the panel's ···
    CHECK(toggle->toolTip() == QStringLiteral("Follow the Cursor"));
    const bool on = t.gui->store->get(*key);
    CHECK(toggle->isChecked() == on);
    toggle->click();
    CHECK(t.gui->store->get(*key) == !on);
    REQUIRE(t.gui->store->set(key->name, on, settings::Scope::User));
    CHECK(wait_for([&] { return toggle->isChecked() == on; }, 2000));
    if (std::string_view(id) != "references") continue;
    // The pin holds what the panel is about, and is beside it, first in the bar.
    const auto* about = qobject_cast<ui::PanelAbout*>(panel->bar()->itemAt(0)->widget());
    REQUIRE(about != nullptr);
    REQUIRE(about->pin() != nullptr);
    CHECK(about->pin()->toolTip().startsWith(QStringLiteral("Pin")));
  }
}

TEST_CASE("An object file's relocations are named by its machine" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  for (const auto& [stem, names] : std::initializer_list<std::pair<const char*, const char*>>{{"coff-x86_64-pc-windows-msvc-8d792d01", "IMAGE_REL_AMD64_"},
                                                                                             {"coff-i686-pc-windows-msvc-7d0ed7fc", "IMAGE_REL_I386_"},
                                                                                             {"coff-aarch64-pc-windows-msvc-be4b3a33", "IMAGE_REL_ARM64_"}}) {
    CAPTURE(stem);
    const std::string at = stem;
    if (!std::filesystem::exists(projects / (at + ".gpr"))) continue;
    TempDir state, d;
    const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
    std::filesystem::copy(projects / (at + ".gpr"), d.path() / (at + ".gpr"));
    std::filesystem::copy(projects / (at + ".rep"), d.path() / (at + ".rep"), std::filesystem::copy_options::recursive);
    Gui gui;
    REQUIRE(gui.window->open_project(d.path() / (at + ".gpr")));
    gui.window->show();
    QString first;
    REQUIRE(gui.window->session().project()->walk([&](std::string_view, const std::vector<project::FileEntry>& files) {
      for (const project::FileEntry& f : files) {
        if (first.isEmpty() && f.item.content_type == "Program") first = QString::fromStdString(f.path);
      }
    }));
    REQUIRE_FALSE(first.isEmpty());
    gui.window->open_program(first);
    REQUIRE(wait_for([&] { return gui.window->current_document() != nullptr && gui.window->current_document()->loaded() && gui.window->current_view() != nullptr; }));
    ui::TablePanel* panel = gui.window->program_panels().table("relocations");
    REQUIRE(panel != nullptr);
    if (!panel->isVisible()) gui.window->commands().action(QStringLiteral("view.panel.relocations"))->trigger();
    REQUIRE(wait_for([&] { return panel->shown_rows() > 0; }, 5000));
    const QAbstractItemModel* m = panel->view()->model();
    for (int c = 0; c < m->columnCount(); ++c) {
      if (m->headerData(c, Qt::Horizontal).toString() != QStringLiteral("Type")) continue;
      for (int r = 0; r < m->rowCount(); ++r) CHECK_MESSAGE(m->index(r, c).data().toString().startsWith(QLatin1String(names)), m->index(r, c).data().toString().toStdString());
    }
  }
}
