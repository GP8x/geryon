// The call graphs, the data graph and the program's and types' graphs: how they open and are
// laid out, what their bars, menus and path finder say, and what they export.
#include <doctest/doctest.h>

#include <QApplication>
#include <QFileDialog>
#include <QLabel>
#include <QLineEdit>
#include <QLineF>
#include <QListWidget>
#include <QMenu>
#include <QPointer>
#include <QTest>
#include <QTimer>
#include <QToolButton>

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "geryon/analysis/data_graph.hh"
#include "geryon/graph/layout.hh"
#include "geryon/settings/sections.hh"
#include "geryon/ui/call_graph_tab.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/data_graph_tab.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/graph_tab.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ghidra_fixture.hh"
#include "settings_rows.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

const std::string kPrograms = "programs-x86_64-linux-gnu-0c95ea1a";
const std::string kGlobals = "programs-x86_64-linux-gnu-c6b0e4ae";

/// The corpus's projects; empty without that one of them.
std::filesystem::path corpus_projects(const std::string& stem) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  return std::filesystem::exists(projects / (stem + ".gpr")) && real_ghidra() ? projects : std::filesystem::path();
}

/// A window with one of a project's programs open, the listing at a name in it.
struct Opened {
  TempDir d, state;
  ScopedEnv state_home{"XDG_STATE_HOME", state.path().string()};
  std::unique_ptr<Gui> gui;
  ui::MainWindow* window = nullptr;
  ui::ProgramTab* tab = nullptr;

  Opened(const std::filesystem::path& projects, const std::string& stem, const char* program, const char* place) {
    std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
    std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
    gui = std::make_unique<Gui>();
    REQUIRE(gui->store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
    window = gui->window.get();
    window->resize(1500, 900);
    window->show();
    REQUIRE(window->open_project(d.path() / (stem + ".gpr")));
    const QString path = QString::fromStdString("/" + stem + program);
    window->open_program(path);
    REQUIRE(QTest::qWaitFor([&] { return window->has_program(path); }, 120000));
    tab = window->editor().tabs().front();
    REQUIRE(QTest::qWaitFor([&] { return tab->view() != nullptr; }, 60000));
    go_to(place);
  }
  void go_to(const char* place) const {
    window->editor().open_tab(tab);
    const auto at = tab->view()->model().find(place);
    REQUIRE(at);
    tab->view()->go_to(*at);
    QCoreApplication::processEvents();
  }
  void run(const char* command) const {
    window->commands().action(QLatin1String(command))->trigger();
    QCoreApplication::processEvents();
  }
  /// Runs a command and waits for the graph it opens to be laid out.
  template <class T>
  [[nodiscard]] T* open(const char* command) const {
    run(command);
    T* page = nullptr;
    for (ui::EditorTab* t : window->editor().all_tabs()) {
      if (auto* found = qobject_cast<T*>(t)) page = found;
    }
    REQUIRE(page != nullptr);
    REQUIRE(QTest::qWaitFor([&] { return !page->working() && page->view()->scene() != nullptr && page->view()->isVisible(); }, 60000));
    QCoreApplication::processEvents();
    return page;
  }
};

bool settled(const ui::CallGraphTab& calls) {
  return QTest::qWaitFor([&] { return !calls.busy() && calls.view()->scene() != nullptr; }, 60000);
}

/// All of the graph is in its view, large enough to be seen.
bool whole_in_view(const ui::GraphView& view) {
  if (view.scene() == nullptr || view.zoom() < 0.05) return false;
  for (graph::Vertex v = 0; v < view.scene()->graph.size(); ++v) {
    const QRectF r = view.vertex_rect(v);
    if (!QRectF(view.rect()).adjusted(-1, -1, 1, 1).contains(QRectF(view.to_view(r.topLeft()), view.to_view(r.bottomRight())))) return false;
  }
  return true;
}

const program::Function* function_named(const Opened& t, const char* name) {
  listing::ListingModel& model = t.tab->view()->model();
  const auto at = model.find(name);
  REQUIRE(at);
  const program::Function* f = model.function_at(*at);
  REQUIRE(f != nullptr);
  return f;
}

/// The path finder's fields: from, to, through, avoiding.
QList<QLineEdit*> path_fields(const ui::CallGraphTab& calls) {
  QList<QLineEdit*> out;
  for (QLineEdit* edit : calls.path_finder()->findChildren<QLineEdit*>()) {
    if (edit->objectName() != QLatin1String("qt_spinbox_lineedit")) out << edit;
  }
  return out;
}

/// What the path finder's labels say, but for its fields' names.
QString finder_says(const ui::CallGraphTab& calls) {
  QStringList out;
  for (const QLabel* label : calls.path_finder()->findChildren<QLabel*>()) {
    if (!label->text().isEmpty()) out << label->text();
  }
  for (const QListWidget* list : calls.path_finder()->findChildren<QListWidget*>()) {
    for (int i = 0; i < list->count(); ++i) out << list->item(i)->text();
  }
  return out.join(QLatin1Char('\n'));
}

/// A run up or down of an edge.
struct Upright {
  graph::EdgeId edge = 0;
  double x = 0, top = 0, bottom = 0;
};
std::vector<Upright> uprights_of(const graph::Layout& layout) {
  std::vector<Upright> out;
  for (graph::EdgeId e = 0; e < layout.routes.size(); ++e) {
    const std::vector<graph::Point>& p = layout.routes[e].points;
    for (std::size_t i = 0; i + 1 < p.size(); ++i) {
      if (p[i].x == p[i + 1].x && p[i].y != p[i + 1].y) out.push_back({e, p[i].x, std::min(p[i].y, p[i + 1].y), std::max(p[i].y, p[i + 1].y)});
    }
  }
  return out;
}

/// Saves under a name in the next file dialog, one of its kinds chosen; says what it suggested.
Answer save_as(const std::filesystem::path& path, const QString& kind, QString* suggested) {
  return [=](QWidget* w) {
    auto* chooser = qobject_cast<QFileDialog*>(w);
    if (chooser == nullptr) {
      FAIL_CHECK("not a file dialog");
      return;
    }
    if (suggested != nullptr) *suggested = QFileInfo(chooser->selectedFiles().value(0)).fileName();
    chooser->setDirectory(QString::fromStdString(path.parent_path().string()));
    for (const QString& filter : chooser->nameFilters()) {
      if (filter.startsWith(kind)) chooser->selectNameFilter(filter);
    }
    // Typed: selectFile() leaves a name being edited alone.
    auto* name = chooser->findChild<QLineEdit*>(QStringLiteral("fileNameEdit"));
    if (name == nullptr) {
      FAIL_CHECK("no field for the name");
      return;
    }
    name->setText(QString::fromStdString(path.filename().string()));
    QMetaObject::invokeMethod(chooser, "accept");
  };
}

/// What a right click on a card, or beside them all (kNoVertex), offers, its submenus' rows after
/// their names; a ticked one ends in a tick.
QStringList offered(ui::GraphView& view, graph::Vertex at) {
  QStringList out;
  QTimer::singleShot(0, &view, [&out] {
    auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
    if (menu == nullptr) return;
    const std::function<void(const QMenu&)> list = [&](const QMenu& m) {
      for (const QAction* a : m.actions()) {
        if (a->isSeparator() || a->text().isEmpty()) continue;
        out << (a->isChecked() ? a->text() + QStringLiteral(" ✓") : a->text());
        if (a->menu() != nullptr) list(*a->menu());
      }
    };
    list(*menu);
    menu->close();
  });
  Q_EMIT view.context_menu_requested(at, view.mapToGlobal(QPoint(5, 5)));
  return out;
}

}  // namespace

TEST_CASE("a call graph, the program's, the data graph and the first paths drawn open whole in their view" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/recursion", "_IO_stdin_used");
  // Off any function, the tab has only its message: the paths are the first thing it draws.
  t.run("graph.call_graph.open");
  ui::CallGraphTab* calls = nullptr;
  for (ui::EditorTab* page : t.window->editor().all_tabs()) {
    if (auto* found = qobject_cast<ui::CallGraphTab*>(page)) calls = found;
  }
  REQUIRE(calls != nullptr);
  REQUIRE(calls->view()->scene() == nullptr);
  calls->show_path_finder(true);
  calls->find_paths({.from = QStringLiteral("main"), .to = QStringLiteral("is_odd"), .through = {}, .excluded = {}});
  REQUIRE(settled(*calls));
  REQUIRE(calls->showing_paths());
  CHECK(QTest::qWaitFor([&] { return whole_in_view(*calls->view()); }, 3000));
  CAPTURE(calls->view()->zoom());
  t.window->editor().open_tab(calls);
  t.run("tab.close");

  t.go_to("corpus_main");
  calls = t.open<ui::CallGraphTab>("graph.call_graph.open");
  CHECK(QTest::qWaitFor([&] { return whole_in_view(*calls->view()); }, 3000));
  t.go_to("corpus_main");
  const auto* program = t.open<ui::ProgramCallGraphTab>("graph.program_calls");
  CHECK(QTest::qWaitFor([&] { return whole_in_view(*program->view()); }, 3000));
  t.go_to("_IO_stdin_used");
  const auto* data = t.open<ui::DataGraphTab>("graph.data_graph.open");
  CHECK(QTest::qWaitFor([&] { return whole_in_view(*data->view()); }, 3000));
}

TEST_CASE("the path finder: Enter finds, what it found is said by what was asked, a wrong name under its own field, and no setting's key" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/recursion", "corpus_main");
  auto* calls = t.open<ui::CallGraphTab>("graph.call_graph.open");
  calls->show_path_finder(true);
  const QList<QLineEdit*> fields = path_fields(*calls);
  REQUIRE(fields.size() == 4);
  fields[0]->setText(QStringLiteral("main"));
  fields[1]->setText(QStringLiteral("is_odd"));
  QTest::keyClick(fields[1], Qt::Key_Return);
  CHECK(QTest::qWaitFor([&] { return calls->showing_paths() && !calls->busy(); }, 20000));
  CHECK(calls->status() == QStringLiteral("1 path from main to is_odd"));
  // The fields are typed in for the next question; the foot goes on about this one.
  fields[0]->setText(QStringLiteral("fib"));
  REQUIRE(t.gui->store->set(ui::keys::graph_calls_edge_labels.name, std::string("all"), settings::Scope::User));
  QTest::qWait(300);
  REQUIRE(settled(*calls));
  CHECK(calls->status() == QStringLiteral("1 path from main to is_odd"));

  fields[0]->setText(QStringLiteral("main"));
  fields[1]->setText(QStringLiteral("no_such_function"));
  QTest::keyClick(fields[0], Qt::Key_Return);
  CHECK(calls->path_error().contains(QStringLiteral("no_such_function")));
  CHECK(ui::field_problem(fields[1]).contains(QStringLiteral("no_such_function")));
  CHECK(ui::field_problem(fields[0]).isEmpty());
  fields[2]->setText(QStringLiteral("nor_this"));
  fields[1]->setText(QStringLiteral("is_odd"));
  QTest::keyClick(fields[2], Qt::Key_Return);
  CHECK(ui::field_problem(fields[1]).isEmpty());
  CHECK(ui::field_problem(fields[2]).contains(QStringLiteral("nor_this")));
  fields[2]->clear();
  CHECK(ui::field_problem(fields[2]).isEmpty());

  // From the exports: one that is exported itself is no path of no calls.
  calls->find_paths({.from = {}, .to = QStringLiteral("corpus_main"), .through = {}, .excluded = {}, .from_exports = true});
  REQUIRE(settled(*calls));
  CHECK(finder_says(*calls).contains(QStringLiteral("corpus_main is exported itself")));
  CHECK_FALSE(finder_says(*calls).contains(QStringLiteral("0 calls")));
  for (const auto& path : calls->paths().paths) CHECK(path.size() > 1);
  // Cut short, it says so without a setting's key.
  REQUIRE(t.gui->store->set(ui::keys::graph_calls_path_count.name, std::int64_t{1}, settings::Scope::User));
  calls->find_paths({.from = {}, .to = QStringLiteral("fib"), .through = {}, .excluded = {}, .from_exports = true});
  REQUIRE(settled(*calls));
  CHECK_FALSE(finder_says(*calls).contains(QStringLiteral("graph.")));
  CHECK(calls->status().contains(QStringLiteral("from the exports to fib")));

  // The hints are whole in fields as narrow as the finder's.
  for (const QLineEdit* field : fields) {
    CAPTURE(field->placeholderText().toStdString());
    CHECK(field->fontMetrics().horizontalAdvance(field->placeholderText()) + 16 <= field->width());
  }
}

TEST_CASE("an option of the call graph changed in Settings changes the function in view, whatever was chosen there, and has the bar's name" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/recursion", "corpus_main");
  auto* calls = t.open<ui::CallGraphTab>("graph.call_graph.open");
  const program::Function* is_odd = function_named(t, "is_odd");
  CHECK(calls->drawn_of(*is_odd) == graph::kNoVertex);  // two calls away
  // Something chosen for this function alone: its own state from here on.
  ui::CallGraphTab::State state = calls->state();
  state.filter.tail_jumps = !state.filter.tail_jumps;
  calls->set_state(state);
  REQUIRE(settled(*calls));
  REQUIRE(t.gui->store->set(ui::keys::graph_calls_callee_depth.name, std::int64_t{2}, settings::Scope::User));
  CHECK(QTest::qWaitFor([&] { return !calls->busy() && calls->drawn_of(*is_odd) != graph::kNoVertex; }, 10000));
  CHECK(calls->state().callee_depth == 2);
  CHECK(calls->state().filter.tail_jumps == state.filter.tail_jumps);  // not asked about

  // The Filters menu and Settings name a thing alike.
  std::set<QString> names;
  for (const QMenu* menu : calls->findChildren<QMenu*>()) {
    for (const QAction* a : menu->actions()) names.insert(a->text().toLower());
  }
  for (const char* key : {"graph.calls.fold_thunks", "graph.calls.externals", "graph.calls.group_externals", "graph.calls.computed", "graph.calls.tail_jumps", "graph.calls.address_taken",
                          "graph.calls.hide_library", "graph.calls.data", "graph.calls.strings_only", "graph.calls.fold_recursion"}) {
    const QString title = QString::fromStdString(settings::mapped_title(key));
    CAPTURE(title.toStdString());
    CHECK(names.contains(title.toLower()));
  }
}

TEST_CASE("a function's calls leave its card by one stem, each one's count at the card it's for" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/recursion", "corpus_main");
  REQUIRE(t.gui->store->set(ui::keys::graph_calls_edge_labels.name, std::string("all"), settings::Scope::User));
  auto* calls = t.open<ui::CallGraphTab>("graph.call_graph.open");
  const graph::Vertex center = calls->drawn_of(*function_named(t, "corpus_main"));
  ui::GraphView& view = *calls->view();
  const ui::GraphScene& scene = *view.scene();
  std::set<std::pair<double, double>> stems;
  int counted = 0;
  for (const graph::EdgeId e : scene.graph.out(center)) {
    const graph::Edge& edge = scene.graph.edge(e);
    if (edge.to == center) continue;
    stems.insert({view.layout().routes[e].points.front().x, view.layout().routes[e].points.front().y});
    const QRectF label = view.label_rect(e);
    if (label.isEmpty()) continue;
    ++counted;
    CHECK(view.vertex_rect(edge.to).top() - label.bottom() < label.top() - view.vertex_rect(center).bottom());
  }
  REQUIRE(scene.graph.out(center).size() >= 4);
  CHECK(stems.size() == 1);
  CHECK(counted >= 4);
}

TEST_CASE("the data graph's lines end at the edges of what they join, each with an upright of its own" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kGlobals);
  if (projects.empty()) return;
  const Opened t(projects, kGlobals, "/O0g/globals_data", "00103dc0");
  auto* data = t.open<ui::DataGraphTab>("graph.data_graph.open");
  t.run("graph.data_graph.outgoing");
  t.run("graph.data_graph.incoming");
  const ui::GraphView& view = *data->view();
  const ui::GraphScene& scene = *view.scene();
  const auto code = [&](graph::Vertex v) { return data->exploration()->vertices()[static_cast<std::size_t>(data->vertex_of(v))].code; };
  int from_code = 0;
  for (graph::EdgeId e = 0; e < scene.graph.edge_count(); ++e) {
    const graph::Edge& edge = scene.graph.edge(e);
    const std::vector<graph::Point>& points = view.layout().routes[e].points;
    if (code(edge.from)) {
      ++from_code;
      CHECK(points.front().x == doctest::Approx(view.vertex_rect(edge.from).right()));
    }
    if (code(edge.to)) CHECK(points.back().x == doctest::Approx(view.vertex_rect(edge.to).left()));
  }
  CHECK(from_code >= 1);
  CHECK(scene.graph.edge_count() >= 4);
  const std::vector<Upright> uprights = uprights_of(view.layout());
  CHECK(uprights.size() >= 3);
  for (const Upright& a : uprights) {
    for (const Upright& b : uprights) {
      if (a.edge >= b.edge || a.top >= b.bottom || b.top >= a.bottom) continue;
      CAPTURE(a.edge);
      CAPTURE(b.edge);
      CHECK(std::abs(a.x - b.x) >= 7.5);
    }
  }
}

TEST_CASE("a data card's Expand All, Collapse All and Remove are buttons in its header, the root without the last" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kGlobals);
  if (projects.empty()) return;
  const Opened t(projects, kGlobals, "/O0g/globals_data", "00103dc0");
  auto* data = t.open<ui::DataGraphTab>("graph.data_graph.open");
  t.run("graph.data_graph.outgoing");
  ui::GraphView& view = *data->view();
  const int root = data->exploration()->root();
  REQUIRE(view.scene()->graph.size() >= 2);
  const auto button = [&](int vertex, int which) {
    view.set_zoom(1);
    view.set_focused(data->drawn_of(vertex), true);
    view.center_on(data->drawn_of(vertex));
    QCoreApplication::processEvents();
    return view.header_button_rect(data->drawn_of(vertex), which);
  };
  const auto press = [&](const QRectF& r) {
    QTest::mouseClick(&view, Qt::LeftButton, Qt::NoModifier, r.center().toPoint());
    QCoreApplication::processEvents();
  };
  const std::size_t closed = data->rows(root).size();
  REQUIRE_FALSE(button(root, 0).isEmpty());
  press(button(root, 0));
  CHECK(data->rows(root).size() > closed);
  press(button(root, 1));
  CHECK(data->rows(root).size() == 1);
  CHECK(button(root, 2).isEmpty());  // the graph is about it: it stays
  // Another card: its cross takes it out of the graph.
  int other = -1;
  for (std::size_t v = 0; v < data->exploration()->vertices().size(); ++v) {
    if (static_cast<int>(v) != root && !data->exploration()->vertices()[v].code) other = static_cast<int>(v);
  }
  REQUIRE(other >= 0);
  const std::size_t drawn = view.scene()->graph.size();
  const QRectF cross = button(other, 2);
  REQUIRE_FALSE(cross.isEmpty());
  press(cross);
  CHECK(view.scene()->graph.size() < drawn);
  CHECK(data->drawn_of(other) == graph::kNoVertex);
}

TEST_CASE("a data card stays where it is in the view as its rows open and as cards in view are added" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kGlobals);
  if (projects.empty()) return;
  const Opened t(projects, kGlobals, "/O0g/globals_data", "00103dc0");
  auto* data = t.open<ui::DataGraphTab>("graph.data_graph.open");
  ui::GraphView& view = *data->view();
  const int root = data->exploration()->root();
  const auto corner = [&] { return view.to_view(view.vertex_rect(data->drawn_of(root)).topLeft()); };
  view.set_zoom(1);
  view.set_focused(data->drawn_of(root));
  QPointF at = corner();
  for (const char* command : {"graph.data_graph.expand_all", "graph.data_graph.collapse_all"}) {
    CAPTURE(command);
    const double height = view.vertex_rect(data->drawn_of(root)).height();
    t.run(command);
    CHECK(view.vertex_rect(data->drawn_of(root)).height() != doctest::Approx(height));
    CHECK(QLineF(corner(), at).length() < 1.5);
  }
  // Far enough out for what's added to be in view; one that isn't is gone to.
  view.set_zoom(0.3);
  view.center_on(data->drawn_of(root));
  at = corner();
  for (const char* command : {"graph.data_graph.incoming", "graph.data_graph.outgoing"}) {
    CAPTURE(command);
    t.run(command);
    CHECK(QLineF(corner(), at).length() < 1.5);
  }
  CHECK(view.scene()->graph.size() > 2);
  CHECK(data->status().startsWith(QStringLiteral("%1 vertices · ").arg(view.scene()->graph.size())));
}

TEST_CASE("a graph's bar folds what there's no room for into its menu, what stays being whole" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/recursion", "corpus_main");
  for (const std::string command : {"graph.call_graph.open", "graph.program_calls", "graph.block_flow", "graph.data_graph.open"}) {
    CAPTURE(command);
    t.go_to(command == "graph.data_graph.open" ? "_IO_stdin_used" : "corpus_main");
    t.run(command.c_str());
    ui::EditorTab* page = t.window->editor().current_page();
    REQUIRE(page != t.tab);
    const auto* bar = page->findChild<QWidget*>(QStringLiteral("PanelHeader"));
    REQUIRE(bar != nullptr);
    auto* more = bar->findChild<QToolButton*>(QStringLiteral("PanelMore"));
    REQUIRE(more != nullptr);
    std::size_t all = 0;
    for (const int width : {1200, 420, 326, 250}) {
      CAPTURE(width);
      page->setMaximumWidth(width);
      for (int i = 0; i < 8; ++i) QCoreApplication::processEvents();
      REQUIRE(page->width() <= width);
      std::size_t shown = 0;
      for (const QAbstractButton* part : bar->findChildren<QAbstractButton*>(Qt::FindDirectChildrenOnly)) {
        if (!part->isVisible() || part == more) continue;
        ++shown;
        const std::string name = (part->text() + QLatin1Char('|') + part->accessibleName()).toStdString();
        CAPTURE(name);
        CHECK(part->geometry().right() < bar->width());
        CHECK(part->width() >= part->sizeHint().width());
      }
      CHECK(shown >= 1);
      if (all == 0) all = shown;
      if (width == 250 && (command == "graph.call_graph.open" || command == "graph.data_graph.open")) CHECK(shown < all);
      CHECK(more->isVisible() == (shown < all));
    }
    page->setMaximumWidth(QWIDGETSIZE_MAX);
  }
}

TEST_CASE("a graph's context menu offers what there's something to do with, beside the cards only the graph's own" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/recursion", "corpus_main");
  auto* flow = t.open<ui::FunctionGraphTab>("graph.function.open");
  QStringList rows = offered(*flow->view(), graph::kNoVertex);
  CHECK(rows.contains(QStringLiteral("Zoom to Window")));
  CHECK_FALSE(rows.contains(QStringLiteral("Unfold Everything")));
  CHECK_FALSE(rows.contains(QStringLiteral("Show Every Block")));
  const qsizetype as = rows.indexOf(QStringLiteral("Blocks as"));
  REQUIRE(as >= 0);
  CHECK(rows.mid(as + 1, 5) == QStringList{QStringLiteral("Assembly ✓"), QStringLiteral("C"), QStringLiteral("P-code"), QStringLiteral("High P-code"), QStringLiteral("Summary")});
  auto* calls = t.open<ui::CallGraphTab>("graph.call_graph.open");
  REQUIRE(settled(*calls));
  rows = offered(*calls->view(), graph::kNoVertex);
  CHECK(rows.contains(QStringLiteral("Zoom to Window")));
  for (const char* of_a_function : {"Center the Call Graph Here", "Show or Hide the Callers", "Fold the Recursion", "Find Paths to This Function", "Show Call Trees"}) {
    CAPTURE(of_a_function);
    CHECK_FALSE(rows.contains(QLatin1String(of_a_function)));
  }
  calls->view()->set_focused(calls->drawn_of(*calls->center()));
  rows = offered(*calls->view(), calls->drawn_of(*calls->center()));
  CHECK(rows.contains(QStringLiteral("Center the Call Graph Here")));
  CHECK(rows.contains(QStringLiteral("Show or Hide the Callees")));
  CHECK_FALSE(rows.contains(QStringLiteral("Fold the Recursion")));
}

TEST_CASE("Escape closes a graph's View Options at once, from a switch just clicked too" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/recursion", "corpus_main");
  auto* calls = t.open<ui::CallGraphTab>("graph.call_graph.open");
  Q_EMIT t.window->editor().options_requested(calls, calls);
  QPointer<QWidget> pop;
  REQUIRE(QTest::qWaitFor([&] {
    for (QWidget* top : QApplication::topLevelWidgets()) {
      if (top->objectName() == QStringLiteral("ViewOptionsPopover") && top->isVisible()) pop = top;
    }
    return pop != nullptr;
  }));
  QAbstractButton* control = nullptr;
  for (QAbstractButton* b : pop->findChildren<QAbstractButton*>()) {
    if (control == nullptr && b->isCheckable() && b->isVisible()) control = b;
  }
  REQUIRE(control != nullptr);
  const std::vector<int> before = [&] {
    std::vector<int> tops;
    for (const QWidget* row : pop->findChildren<ui::settings_window::SettingRow*>()) tops.push_back(row->mapTo(pop.data(), QPoint()).y());
    return tops;
  }();
  QTest::mouseClick(control, Qt::LeftButton);
  QCoreApplication::processEvents();
  std::vector<int> after;
  for (const QWidget* row : pop->findChildren<ui::settings_window::SettingRow*>()) after.push_back(row->mapTo(pop.data(), QPoint()).y());
  CHECK(after == before);  // no row moves for its reset arrow
  control->setFocus();
  QTest::keyClick(control, Qt::Key_Escape);
  CHECK(QTest::qWaitFor([&] { return pop == nullptr || !pop->isVisible(); }, 2000));
}

TEST_CASE("a graph's tab says what it's of, then which graph of it" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/recursion", "corpus_main");
  const auto name = [&](const char* command) {
    t.go_to("corpus_main");
    t.run(command);
    return t.window->editor().current_page()->short_title();
  };
  CHECK(name("graph.block_flow") == QStringLiteral("corpus_main (block flow)"));
  CHECK(name("graph.calls") == QStringLiteral("corpus_main (calls)"));
  const QString references = name("graph.data_references");
  CAPTURE(references.toStdString());
  CHECK(references.endsWith(QStringLiteral(" (references)")));
  CHECK_FALSE(references.startsWith(QStringLiteral("References")));
}

TEST_CASE("a graph's export suggests the graph's name, adds the ending of the kind chosen and says what it wrote" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/recursion", "corpus_main");
  TempDir out;
  auto* calls = t.open<ui::CallGraphTab>("graph.call_graph.open");
  t.window->editor().open_tab(calls);
  QString suggested;
  auto met = answer_modals({save_as(out.path() / "picture", QStringLiteral("PNG"), &suggested)});
  t.run("graph.export_image");
  CHECK(met->titles.size() == 1);
  CHECK(suggested.startsWith(QStringLiteral("corpus_main")));
  CHECK(suggested.endsWith(QStringLiteral(".svg")));
  CHECK(std::filesystem::exists(out.path() / "picture.png"));
  CHECK(said(*t.window).contains(QStringLiteral("Wrote picture.png")));
  // An ending typed stays.
  met = answer_modals({save_as(out.path() / "typed.svg", QStringLiteral("PNG"), nullptr)});
  t.run("graph.export_image");
  CHECK(std::filesystem::exists(out.path() / "typed.svg"));
  // As data: a program's graph can, a call graph can't and doesn't offer it.
  CHECK_FALSE(t.window->commands().action(QStringLiteral("graph.export"))->isEnabled());
  t.go_to("corpus_main");
  const auto* flow = t.open<ui::GraphTab>("graph.block_flow");
  REQUIRE(flow != nullptr);
  CHECK(t.window->commands().action(QStringLiteral("graph.export"))->isEnabled());
  met = answer_modals({save_as(out.path() / "graph", QStringLiteral("GraphML"), &suggested)});
  t.run("graph.export");
  CHECK(suggested.startsWith(QStringLiteral("corpus_main")));
  CHECK(std::filesystem::exists(out.path() / "graph.graphml"));
  CHECK(said(*t.window).contains(QStringLiteral("Wrote graph.graphml")));
}
