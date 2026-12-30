// Graphs: what an edge's label and color say and where the label stands, the bar and the map in a
// narrow view, and what has the keyboard once a graph is open.
#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QAbstractSpinBox>
#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
#include <QLineEdit>
#include <QMenu>
#include <QPointer>
#include <QSpinBox>
#include <QTest>
#include <QToolButton>

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "geryon/changeset/schema.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/graph/labels.hh"
#include "geryon/graph/layout.hh"
#include "geryon/ui/call_graph_tab.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

const std::string kPrograms = "programs-x86_64-linux-gnu-0c95ea1a";
const std::string kLarge = "graphs-x86_64-linux-gnu-2980cc5b";

/// The corpus's projects; empty without that one of them.
std::filesystem::path corpus_projects(const std::string& stem) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  return std::filesystem::exists(projects / (stem + ".gpr")) && real_ghidra() ? projects : std::filesystem::path();
}

/// A window with one of a project's programs open at a function, its C beside it.
struct Opened {
  TempDir d, state;
  ScopedEnv state_home{"XDG_STATE_HOME", state.path().string()};
  std::unique_ptr<Gui> gui;
  ui::MainWindow* window = nullptr;
  ui::ProgramTab* tab = nullptr;

  Opened(const std::filesystem::path& projects, const std::string& stem, const char* program, const char* function) {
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
    window->editor().open_tab(tab);
    const auto at = tab->view()->model().find(function);
    REQUIRE(at);
    tab->view()->go_to(*at);
    QCoreApplication::processEvents();
  }
  void run(const char* command) const {
    window->commands().action(QLatin1String(command))->trigger();
    QCoreApplication::processEvents();
  }
  template <class T>
  [[nodiscard]] T* page() const {
    for (ui::EditorTab* t : window->editor().all_tabs()) {
      if (auto* found = qobject_cast<T*>(t)) return found;
    }
    return nullptr;
  }
  /// The function's graph, its blocks showing `body`, laid out.
  [[nodiscard]] ui::FunctionGraphTab* function_graph(const char* body) const {
    REQUIRE(gui->store->set(ui::keys::graph_function_view.name, std::string(body), settings::Scope::User));
    run("graph.function.open");
    auto* graph = page<ui::FunctionGraphTab>();
    REQUIRE(graph != nullptr);
    REQUIRE(QTest::qWaitFor([&] { return !graph->busy() && graph->view()->scene() != nullptr; }, 180000));
    return graph;
  }
};

QToolButton* tool_named(const QWidget* bar, const QString& tip) {
  for (auto* b : bar->findChildren<QToolButton*>()) {
    if (b->toolTip() == tip) return b;
  }
  return nullptr;
}

/// How far apart two rectangles are.
double between(const QRectF& a, const QRectF& b) {
  return std::hypot(std::max({0.0, a.left() - b.right(), b.left() - a.right()}), std::max({0.0, a.top() - b.bottom(), b.top() - a.bottom()}));
}

/// Every edge's label is clear of the cards, the arrowheads, the other edges and the other labels.
/// Says how many there are and how many have a place.
std::pair<int, int> check_labels(ui::GraphView& view) {
  const ui::GraphScene& s = *view.scene();
  std::vector<std::pair<graph::EdgeId, QRectF>> labels;
  int wanted = 0;
  for (graph::EdgeId e = 0; e < s.graph.edge_count(); ++e) {
    if (s.edge_labels[e].isEmpty()) continue;
    ++wanted;
    if (const QRectF r = view.label_rect(e); !r.isEmpty()) labels.emplace_back(e, r);
  }
  int on_cards = 0, on_arrowheads = 0, on_edges = 0, on_labels = 0;
  for (std::size_t i = 0; i < labels.size(); ++i) {
    const auto& [e, r] = labels[i];
    for (graph::Vertex v = 0; v < s.graph.size(); ++v) on_cards += r.intersects(view.vertex_rect(v)) ? 1 : 0;
    for (graph::EdgeId o = 0; o < s.graph.edge_count(); ++o) {
      const std::vector<graph::Point>& route = view.drawn_route(o);
      if (route.size() < 2) continue;
      const graph::Rect head = graph::arrowhead(route, 11);
      on_arrowheads += r.intersects(QRectF(head.x, head.y, head.w, head.h)) ? 1 : 0;
      if (o == e) continue;
      for (std::size_t k = 0; k + 1 < route.size(); ++k) {
        const QRectF run = QRectF(QPointF(route[k].x, route[k].y), QPointF(route[k + 1].x, route[k + 1].y)).normalized().adjusted(-0.5, -0.5, 0.5, 0.5);
        on_edges += r.intersects(run) ? 1 : 0;
      }
    }
    for (std::size_t k = i + 1; k < labels.size(); ++k) on_labels += r.intersects(labels[k].second) ? 1 : 0;
  }
  CHECK(on_cards == 0);
  CHECK(on_arrowheads == 0);
  CHECK(on_edges == 0);
  CHECK(on_labels == 0);
  return {wanted, static_cast<int>(labels.size())};
}

}  // namespace

TEST_CASE("in the C a branch's edge is green at the right where its condition holds, and red where it doesn't, whichever way the jump goes" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/heap_lists", "vec_push");
  ui::FunctionGraphTab* graph = t.function_graph("c");
  const ui::GraphView& view = *graph->view();
  const ui::GraphScene& s = *view.scene();
  // `if (v->len == v->cap)`: a JNZ over the block it guards, which is where it holds.
  const auto vertex_at = [&](const char* where) { return graph->vertex_of(graph->block_at(*graph->document()->listing().program().addresses().parse(where))); };
  const graph::Vertex asks = vertex_at("ram:10126b"), guarded = vertex_at("ram:101293"), after = vertex_at("ram:1012f9");
  int seen = 0;
  for (graph::EdgeId e = 0; e < s.graph.edge_count(); ++e) {
    if (s.graph.edge(e).from != asks) continue;
    ++seen;
    const bool holds = s.graph.edge(e).to == guarded;
    CHECK((holds || s.graph.edge(e).to == after));
    CHECK(s.edge_labels[e] == (holds ? QStringLiteral("v->len == v->cap") : QStringLiteral("else")));
    CHECK(s.edge_tokens[e] == (holds ? QStringLiteral("graph.edge_true") : QStringLiteral("graph.edge_false")));
  }
  CHECK(seen == 2);
  int branches = 0;
  for (graph::EdgeId holds = 0; holds < s.graph.edge_count(); ++holds) {
    if (s.edge_labels[holds].isEmpty() || s.edge_labels[holds] == QStringLiteral("else")) continue;
    CAPTURE(s.edge_labels[holds].toStdString());
    CHECK(s.edge_tokens[holds] == QStringLiteral("graph.edge_true"));
    for (graph::EdgeId other = 0; other < s.graph.edge_count(); ++other) {
      if (other == holds || s.graph.edge(other).from != s.graph.edge(holds).from) continue;
      ++branches;
      CHECK(s.edge_labels[other] == QStringLiteral("else"));
      CHECK(s.edge_tokens[other] == QStringLiteral("graph.edge_false"));
      CHECK(view.drawn_route(holds).front().x > view.drawn_route(other).front().x);
    }
  }
  CHECK(branches >= 3);
}

TEST_CASE("a graph's text gives way to bars at the same zoom however far apart its lines are" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/heap_lists", "vec_push");
  const ui::FunctionGraphTab* graph = t.function_graph("c");
  const auto details = [&] {
    std::vector<ui::GraphDetail> out;
    for (double scale = 0.05; scale < 1.5; scale *= 1.1) out.push_back(graph->view()->detail_at(scale));
    return out;
  };
  const double line = graph->view()->content()->line_height();
  const std::vector<ui::GraphDetail> before = details();
  REQUIRE(std::ranges::contains(before, ui::GraphDetail::Greeked));
  for (const double lines : {0.8, 2.0}) {
    CAPTURE(lines);
    REQUIRE(t.gui->store->set("appearance.code_font.line_spacing", lines, settings::Scope::User));
    REQUIRE(QTest::qWaitFor([&] { return !graph->busy() && graph->view()->scene() != nullptr && graph->view()->content()->line_height() == std::round(lines * line); }, 180000));
    CHECK(details() == before);
  }
}

TEST_CASE("a switch's case stands by the block it leads to, and no label lies over anything, in a function of hundreds of blocks" * doctest::timeout(600)) {
  const std::filesystem::path projects = corpus_projects(kLarge);
  if (projects.empty()) return;
  const Opened t(projects, kLarge, "/O1/bigcfg", "wide400");
  ui::FunctionGraphTab* graph = t.function_graph("disassembly");
  ui::GraphView& view = *graph->view();
  const ui::GraphScene& s = *view.scene();
  REQUIRE(s.graph.size() > 300);
  const auto [cases, placed] = check_labels(view);
  CAPTURE(cases);
  CHECK(cases >= 300);
  CHECK(placed == cases);
  int astray = 0;
  for (graph::EdgeId e = 0; e < s.graph.edge_count(); ++e) {
    const QRectF label = view.label_rect(e);
    if (label.isEmpty()) continue;
    const double own = between(label, view.vertex_rect(s.graph.edge(e).to));
    for (graph::Vertex v = 0; v < s.graph.size(); ++v) {
      if (v != s.graph.edge(e).to && between(label, view.vertex_rect(v)) <= own) {
        ++astray;
        break;
      }
    }
  }
  CHECK(astray == 0);

  // Its conditions, where each branch has two of them.
  t.window->editor().open_tab(t.tab);
  t.tab->view()->go_to(*t.tab->view()->model().find("deep300"));
  (void)t.function_graph("c");
  REQUIRE(QTest::qWaitFor([&] { return !graph->busy() && graph->title().contains(QStringLiteral("deep300")) && view.scene() != nullptr; }, 180000));
  const auto [conditions, shown] = check_labels(view);
  CAPTURE(conditions);
  CHECK(conditions >= 200);
  CHECK(shown > conditions * 9 / 10);
}

TEST_CASE("Find looks in the view in front: a graph's blocks, the C once it's clicked; Select All takes the graph's blocks" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/heap_lists", "vec_push");
  ui::GraphView* view = t.function_graph("disassembly")->view();
  CHECK(t.window->commands().action(QStringLiteral("edit.find"))->isEnabled());
  t.run("edit.find");
  ui::FindBar& bar = view->find_bar();
  REQUIRE(bar.isVisible());
  CHECK_FALSE(t.tab->view()->find_bar().isVisible());
  CHECK(t.window->focusWidget() == bar.field());
  CHECK(view->rect().contains(bar.geometry()));
  CHECK_FALSE(bar.geometry().intersects(view->tools()->geometry()));
  // It steps through the blocks that have the words, round and round.
  QTest::keyClicks(bar.field(), QStringLiteral("cmp"));
  std::vector<graph::Vertex> with;
  for (graph::Vertex v = 0; v < view->scene()->graph.size(); ++v) {
    if (view->content()->text(v).contains(QStringLiteral("cmp"), Qt::CaseInsensitive)) with.push_back(v);
  }
  REQUIRE(with.size() >= 2);
  std::vector<graph::Vertex> found;
  for (std::size_t i = 0; i < with.size(); ++i) {
    QTest::keyClick(bar.field(), Qt::Key_Return);
    found.push_back(view->focused());
  }
  const auto listed = [](const std::vector<graph::Vertex>& of) {
    std::string out;
    for (const graph::Vertex v : of) out += std::to_string(v) + " ";
    return out;
  };
  CAPTURE(listed(found));
  CAPTURE(listed(with));
  CAPTURE(bar.status().toStdString());
  CHECK(bar.status().contains(QStringLiteral(" of %1").arg(with.size())));
  std::ranges::sort(found);
  CHECK(found == with);
  QTest::keyClick(bar.field(), Qt::Key_Escape);
  CHECK_FALSE(bar.isVisible());
  CHECK(t.window->focusWidget() == view);

  t.run("select.all");
  CHECK(view->selected().size() == view->scene()->graph.size());
  CHECK(t.tab->view()->selection().empty());

  // The C beside it, clicked: Find and Close Tab are the C's.
  auto* c = t.page<ui::DecompilerTab>();
  REQUIRE(c != nullptr);
  REQUIRE(QTest::qWaitFor([&] { return c->isVisible() && !c->working() && !c->view()->text().isEmpty(); }, 60000));
  QTest::mouseClick(c->view()->viewport(), Qt::LeftButton, Qt::NoModifier, QPoint(80, 60));
  CHECK(t.window->editor().current_page() == c);
  t.run("edit.find");
  CHECK(c->view()->find_bar().isVisible());
  CHECK_FALSE(bar.isVisible());
}

TEST_CASE("a graph just opened has the keyboard: an arrow key moves in it and changes nothing in its bar" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/heap_lists", "vec_push");
  for (const std::string command : {"graph.function.open", "graph.call_graph.open", "graph.program_calls", "graph.data_graph.open", "graph.block_flow", "graph.calls"}) {
    CAPTURE(command);
    t.window->editor().open_tab(t.tab);
    CHECK(t.window->focusWidget() == t.tab->view());
    // The data graph starts at data.
    t.tab->view()->go_to(*t.tab->view()->model().find(command == "graph.data_graph.open" ? "_IO_stdin_used" : "vec_push"));
    t.run(command.c_str());
    ui::EditorTab* page = t.window->editor().current_page();
    REQUIRE(page != nullptr);
    REQUIRE(page->graph_canvas() != nullptr);
    REQUIRE(QTest::qWaitFor([&] { return page->graph_canvas()->isVisible(); }, 60000));
    const QWidget* keys = t.window->focusWidget();
    CAPTURE(keys != nullptr ? (QString::fromLatin1(keys->metaObject()->className()) + QLatin1Char(' ') + keys->objectName()).toStdString() : std::string("none"));
    CHECK(keys == page->graph_canvas());
    const auto said = [&] {
      QStringList out;
      for (const auto* b : page->findChildren<QComboBox*>()) out << b->currentText();
      for (const auto* b : page->findChildren<QSpinBox*>()) out << b->text();
      for (const auto* b : page->findChildren<ui::ChoiceChip*>()) out << b->text();
      return out;
    };
    const QStringList before = said();
    QTest::keyClick(t.window->focusWidget(), Qt::Key_Down);
    CHECK(said() == before);
  }
}

TEST_CASE("whatever opens among the editors has the keyboard in what it shows, not in a field or a button of its bar" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/heap_lists", "vec_push");
  const std::shared_ptr<ui::ProgramDocument> document = t.tab->document();
  const auto changes = changeset::from_json(
      R"({"changeset": 1, "label": "Types", "items": [{"op": "type_define", "kind": "struct", "path": "/mine/pair", "members": [{"type": "int"}, {"type": "char"}]},
          {"op": "type_define", "kind": "struct", "path": "/mine/other", "members": [{"type": "int"}]}]})");
  REQUIRE(changes);
  REQUIRE(document->apply_changeset(*changes));
  const auto type = [&](const char* path) { return document->listing().types().listed_named(path)->id; };
  t.d.write("notes.txt", "one\ntwo\n");
  t.d.write("made.h", "struct made { int a; };\n");
  {
    auto w = formats::fid::Writer::create();
    REQUIRE(w);
    REQUIRE(w->add_library("libc", "1", "x64", "12.2", "x86:LE:64:default", 1, 4, "", ""));
    REQUIRE(w->save_packed(t.d.path() / "made.fidb"));
  }
  const std::vector<std::pair<const char*, std::function<void()>>> opens = {
      {"a structure's editor", [&] { t.window->open_type_editor(document.get(), nullptr, type("/mine/pair")); }},
      {"two types compared", [&] { t.window->open_type_compare(document.get(), nullptr, type("/mine/pair"), document.get(), nullptr, type("/mine/other")); }},
      {"a program's bytes", [&] { t.window->open_hex(); }},
      {"a text file", [&] { t.window->open_text_file(t.d.path() / "notes.txt", 1); }},
      {"a source file", [&] { (void)t.window->open_code_editor(t.d.path() / "made.h", 1); }},
      {"a Function ID database", [&] { (void)t.window->open_fid(t.d.path() / "made.fidb"); }},
      {"a program's summary", [&] { (void)t.window->open_summary(document); }},
      {"a program's notes", [&] { (void)t.window->open_notes(document->path()); }},
  };
  for (const auto& [name, open] : opens) {
    CAPTURE(std::string(name));
    t.window->editor().open_tab(t.tab);
    open();
    QCoreApplication::processEvents();
    ui::EditorTab* page = t.window->editor().current_page();
    REQUIRE(page != nullptr);
    CHECK(page != t.tab);
    const QWidget* keys = t.window->focusWidget();
    REQUIRE(keys != nullptr);
    CAPTURE((QString::fromLatin1(keys->metaObject()->className()) + QLatin1Char(' ') + keys->objectName()).toStdString());
    CHECK((keys == page || page->isAncestorOf(keys)));
    CHECK(qobject_cast<const QAbstractButton*>(keys) == nullptr);
    CHECK(qobject_cast<const QComboBox*>(keys) == nullptr);
    CHECK(qobject_cast<const QAbstractSpinBox*>(keys) == nullptr);
    CHECK(qobject_cast<const QLineEdit*>(keys) == nullptr);
  }
}

TEST_CASE("a group too large to open says so, and its message leads to the setting though the graph is closed by then" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus_projects(kPrograms);
  if (projects.empty()) return;
  const Opened t(projects, kPrograms, "/O0g/heap_lists", "vec_push");
  int asked = 0;
  t.window->set_settings_handler([&asked]() -> ui::SettingsWindow* {
    ++asked;
    return nullptr;
  });
  t.run("graph.program_calls");
  const QPointer<ui::ProgramCallGraphTab> graph(t.page<ui::ProgramCallGraphTab>());
  REQUIRE(graph != nullptr);
  REQUIRE(QTest::qWaitFor([&] { return !graph->busy() && graph->view()->scene() != nullptr; }, 60000));
  using Cluster = ui::ProgramCallGraphTab::Cluster;
  const std::vector<Cluster>& clusters = graph->clusters();
  int group = -1;
  for (std::size_t c = 1; c < clusters.size(); ++c) {
    if (clusters[c].kind != Cluster::Kind::Function && !clusters[c].open && graph->drawn_of(static_cast<int>(c)) != graph::kNoVertex) group = static_cast<int>(c);
  }
  REQUIRE(group > 0);
  REQUIRE(t.gui->store->set(ui::keys::graph_calls_program_memory_mb.name, static_cast<double>(graph->estimated_bytes()) / (1 << 20), settings::Scope::User));
  CHECK_FALSE(graph->open_cluster(group));
  CHECK(said(*t.window).contains(clusters[static_cast<std::size_t>(group)].name));
  t.window->editor().open_tab(graph);
  t.run("tab.close");
  REQUIRE(QTest::qWaitFor([&] { return graph == nullptr; }, 10000));
  REQUIRE(press_toast(t.window, QStringLiteral("Change the Limit")));
  CHECK(asked == 1);
}

TEST_CASE("a graph's bar and map fit a view of any width: the bodies fold into one button, a fitted graph stays fitted, and no button moves as the zoom changes" * doctest::timeout(60)) {
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
  auto scene = std::make_shared<ui::GraphScene>();
  scene->graph = graph::Digraph(8);
  for (graph::Vertex v = 1; v < 8; ++v) scene->graph.add_edge((v - 1) / 2, v);
  auto content = std::make_shared<ui::TextGraphContent>(std::vector<QStringList>(8, {QStringLiteral("MOV EAX,dword ptr [RBP + -0x14]")}), std::vector<QString>(8, QStringLiteral("block")),
                                                        ui::code_font(*gui.store));
  scene->sizes = content->sizes();
  graph::LayoutInput in;
  in.graph = &scene->graph;
  in.sizes = scene->sizes;
  auto layout = graph::layered(in);
  REQUIRE(layout);
  scene->layout = std::move(*layout);
  scene->edge_tokens.assign(7, QStringLiteral("graph.edge_jump"));
  scene->key = {{QStringLiteral("graph.edge_jump"), QStringLiteral("Jump")}};
  ui::GraphView view(*gui.store);
  view.resize(900, 600);
  QButtonGroup* bodies = nullptr;
  QWidget* four = ui::segmented_switch({QStringLiteral("Assembly"), QStringLiteral("C"), QStringLiteral("P-code"), QStringLiteral("High P-code")}, nullptr, bodies);
  bodies->button(0)->setChecked(true);
  view.add_choice(four, bodies);
  view.set_scene(scene, content);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  QWidget* bar = view.tools();
  auto* one = bar->findChild<QToolButton*>(QStringLiteral("GraphToolsChoice"));
  QToolButton* fit = tool_named(bar, QStringLiteral("Zoom to Window"));
  REQUIRE(one != nullptr);
  REQUIRE(fit != nullptr);
  for (const int width : {900, 505, 326, 180}) {
    CAPTURE(width);
    view.resize(width, 600);
    view.set_zoom(4);
    QCoreApplication::processEvents();
    CHECK(view.rect().contains(bar->geometry()));
    for (auto* b : bar->findChildren<QToolButton*>()) {
      if (b->isVisible()) CHECK(bar->rect().contains(QRect(b->mapTo(bar, QPoint(0, 0)), b->size())));
    }
    CHECK(fit->isVisible());
    CHECK(four->isVisible() != one->isVisible());
    const QWidget* map = view.satellite();
    CHECK(map->isVisible() == (width >= 300));
    if (map->isVisible()) CHECK(map->width() <= width * 0.35 + 1);
  }
  CHECK(one->isVisible());
  CHECK(one->text() == QStringLiteral("Assembly"));
  Q_EMIT one->menu()->aboutToShow();
  REQUIRE(one->menu()->actions().size() == 4);
  one->menu()->actions()[1]->trigger();
  CHECK(bodies->checkedId() == 1);
  CHECK(one->text() == QStringLiteral("C"));

  // Fitted, all of it stays in view as the view narrows.
  view.resize(900, 600);
  CHECK(four->isVisible());
  view.fit();
  view.resize(326, 500);
  QCoreApplication::processEvents();
  for (graph::Vertex v = 0; v < 8; ++v) {
    const QRectF r = view.vertex_rect(v);
    CHECK(QRectF(view.rect()).contains(QRectF(view.to_view(r.topLeft()), view.to_view(r.bottomRight()))));
  }
  // The pointer on Zoom In, clicked past 100 %, is still on it.
  view.resize(900, 600);
  view.set_zoom(0.88);
  QCoreApplication::processEvents();
  QToolButton* in_button = tool_named(bar, QStringLiteral("Zoom In"));
  REQUIRE(in_button != nullptr);
  const QRect was = in_button->geometry();
  view.set_zoom(1.17);
  QCoreApplication::processEvents();
  CHECK(in_button->geometry() == was);
}
