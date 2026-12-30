// `geryon --bench-graph FUNCTION --program PATH`: the graph view's performance check. A
// function's flow graph is laid out (the fastest of three), then drawn in a graph view while
// it's fitted, panned at actual size and zoomed through every level of detail, each frame timed.

#include "bench_graph.hh"

#include <QAction>
#include <QApplication>
#include <QElapsedTimer>
#include <QGuiApplication>
#include <QWindow>

#include <algorithm>
#include <cstdio>
#include <memory>

#include "geryon/analysis/flow_graph.hh"
#include "geryon/graph/layout.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::app {

namespace {

struct Frames {
  std::vector<double> ms;
  void report(const char* what) const {
    if (ms.empty()) return;
    std::vector<double> sorted = ms;
    std::ranges::sort(sorted);
    double sum = 0;
    for (double x : ms) sum += x;
    const double p99 = sorted[sorted.size() * 99 / 100];
    std::printf("bench-graph: %s: %zu frames, avg %.2f ms, p50 %.2f ms, p99 %.2f ms, max %.2f ms (%.0f fps at p99)\n", what, ms.size(), sum / static_cast<double>(ms.size()),
                sorted[sorted.size() / 2], p99, sorted.back(), 1000.0 / p99);
  }
};

}  // namespace

int bench_graph(ui::MainWindow& window, settings::Store& store, const QString& program, const QString& function, const QString& screenshot) {
  std::shared_ptr<ui::ProgramDocument> doc = window.workspace().document(program);
  if (!doc) {
    std::fprintf(stderr, "bench-graph: %s isn't open\n", qPrintable(program));
    return 1;
  }
  listing::ListingModel& model = doc->listing();
  const program::Function* chosen = nullptr;
  const std::string want = function.toStdString();
  for (const program::Function& f : model.functions().all()) {
    if (f.external) continue;
    const std::string name = f.symbol != nullptr ? model.symbols().name(*f.symbol) : std::string();
    if (name == want || f.entry.str() == want || (want.starts_with("0x") && f.entry.offset == std::stoull(want, nullptr, 16))) chosen = &f;
  }
  if (chosen == nullptr) {
    std::fprintf(stderr, "bench-graph: no function %s\n", qPrintable(function));
    return 1;
  }
  QElapsedTimer clock;
  clock.start();
  auto flow = analysis::function_flow_graph(model, *chosen);
  if (!flow) {
    std::fprintf(stderr, "bench-graph: no instruction at the function's entry\n");
    return 1;
  }
  std::vector<QStringList> lines;
  std::vector<QString> names;
  for (const analysis::CodeBlock& block : flow->blocks) {
    QStringList rows;
    for (std::optional<program::Address> a = block.first; a && *a <= block.last; a = model.next_instruction(*a)) {
      rows << QString::fromStdString(a->str() + "  " + model.code_unit_text(*a));
    }
    lines.push_back(std::move(rows));
    names.push_back(QString::fromStdString(block.first.str()));
  }
  const double built = static_cast<double>(clock.nsecsElapsed()) / 1e6;
  auto content = std::make_shared<ui::TextGraphContent>(std::move(lines), std::move(names), ui::code_font(store));
  auto scene = std::make_shared<ui::GraphScene>();
  scene->graph = flow->graph;
  scene->sizes = content->sizes();
  graph::LayoutInput in;
  in.graph = &scene->graph;
  in.sizes = scene->sizes;
  if (flow->entry != graph::kNoVertex) in.roots = {flow->entry};
  for (graph::EdgeId e = 0; e < scene->graph.edge_count(); ++e) {
    const analysis::EdgeRole role = analysis::edge_role(*flow, e);
    in.edges.push_back({role == analysis::EdgeRole::True ? 1 : 0, role == analysis::EdgeRole::Fall || role == analysis::EdgeRole::False});
    static const char* const kTokens[] = {"graph.edge_fall", "graph.edge_true", "graph.edge_false", "graph.edge_jump", "graph.edge_computed", "graph.edge_call"};
    scene->edge_tokens.push_back(QString::fromLatin1(kTokens[static_cast<int>(role)]));
    scene->edge_labels.push_back(role == analysis::EdgeRole::True ? QStringLiteral("T") : role == analysis::EdgeRole::False ? QStringLiteral("F") : QString());
  }
  scene->entries = flow->entries;
  scene->exits = flow->exits;
  double best = 1e300;
  for (int i = 0; i < 3; ++i) {
    QElapsedTimer t;
    t.start();
    auto layout = graph::layered(in);
    best = std::min(best, static_cast<double>(t.nsecsElapsed()) / 1e6);
    if (!layout) {
      std::fprintf(stderr, "bench-graph: %s\n", layout.error().to_string().c_str());
      return 1;
    }
    scene->layout = std::move(*layout);
  }
  std::printf("bench-graph: %s: %zu blocks, %zu edges, %d dummies; built in %.1f ms, laid out in %.1f ms (fastest of 3)\n", qPrintable(function), scene->graph.size(),
              scene->graph.edge_count(), scene->layout.dummies, built, best);

  ui::GraphView view(store);
  view.resize(1600, 1000);
  view.set_scene(scene, content);
  view.show();
  QApplication::processEvents();
  // On a desktop the window has to be on screen before a repaint draws anything (Wayland exposes
  // it once the compositor has configured it): until then frames would time nothing.
  if (QWindow* w = view.windowHandle(); w != nullptr && QGuiApplication::platformName() != QLatin1String("offscreen")) {
    QElapsedTimer exposing;
    exposing.start();
    while (!w->isExposed() && exposing.elapsed() < 10000) QApplication::processEvents(QEventLoop::AllEvents, 20);
    if (!w->isExposed()) {
      std::fprintf(stderr, "bench-graph: the window wasn't put on screen, so its frames can't be timed\n");
      return 1;
    }
    // A first frame drawn, as the compositor asks for one.
    for (int i = 0; i < 10; ++i) QApplication::processEvents(QEventLoop::AllEvents, 20);
  }
  double edge_ms = 0;
  // Each frame's time as the repaint takes it (on a desktop, with whatever the window system
  // makes it wait for), and its paint's own (drawing the frame, which is Geryon's part).
  Frames painted;
  const auto frame = [&](Frames& f) {
    QElapsedTimer t;
    t.start();
    view.repaint();
    f.ms.push_back(static_cast<double>(t.nsecsElapsed()) / 1e6);
    painted.ms.push_back(view.last_paint().ms);
    edge_ms += view.last_paint().edges_ms;
  };
  Frames fitted, panned, zoomed, all;
  view.fit();
  for (int i = 0; i < 60; ++i) frame(fitted);
  std::printf("bench-graph: fitted: edges %.2f ms of a frame, %d vertices and %d edges drawn\n", edge_ms / 60, view.last_paint().vertices, view.last_paint().edges);
  // At actual size, down the graph from its entry and back up.
  view.set_focused(flow->entry == graph::kNoVertex ? 0 : flow->entry, false);
  view.actual_size();
  view.set_origin(view.to_scene(QPointF(0, 0)));
  const graph::Rect b = scene->layout.bounds;
  const int steps = 300;
  for (int i = 0; i < steps; ++i) {
    const double y = b.y + (b.h - 1000) * (i < steps / 2 ? i : steps - i) / (steps / 2.0);
    const double x = b.x + (b.w - 1600) * 0.5 + 200 * std::sin(i / 20.0);
    view.set_origin(QPointF(x, y));
    frame(panned);
  }
  // From fitted to the closest zoom and back, through every level of detail.
  view.fit();
  const double from = view.zoom();
  for (int i = 0; i < 240; ++i) {
    const double k = i < 120 ? i / 119.0 : (239 - i) / 119.0;
    view.set_zoom(from * std::pow(4.0 / from, k), QPointF(800, 500));
    frame(zoomed);
  }
  for (const Frames* f : {&fitted, &panned, &zoomed}) all.ms.insert(all.ms.end(), f->ms.begin(), f->ms.end());
  // Once a zoom stops, the view draws everything sharp at the new zoom: one frame each.
  Frames settled;
  for (int i = 0; i <= 12; ++i) {
    view.set_zoom(from * std::pow(4.0 / from, i / 12.0), QPointF(800, 500));
    QElapsedTimer wait;
    wait.start();
    while (wait.elapsed() < 200) QApplication::processEvents(QEventLoop::AllEvents, 50);
    // The settling repaint ran in the event loop: its own time.
    settled.ms.push_back(view.last_paint().ms);
  }
  fitted.report("fitted");
  panned.report("panned at actual size");
  zoomed.report("zoomed through the levels of detail");
  all.report("all while moving");
  painted.report("all while moving, the paint alone");
  settled.report("the frame after a zoom settles");
  if (!screenshot.isEmpty()) {
    view.fit();
    view.grab().save(screenshot);
  }

  // The Graph tab as it opens on the function: its blocks' listing rows built, then laid out in
  // the function graph's layout (graph.function.layout).
  // One the session brought back is closed first, to time a new one.
  for (ui::EditorTab* t : window.editor().all_tabs()) {
    if (qobject_cast<ui::FunctionGraphTab*>(t) == nullptr) continue;
    window.editor().show_tab(t);
    window.commands().action(QStringLiteral("tab.close"))->trigger();
    QApplication::processEvents();
  }
  if (ui::ProgramTab* listing = window.editor().current_tab(); listing != nullptr && listing->view() != nullptr) {
    window.editor().show_tab(listing);
    listing->view()->go_to(chosen->entry);
    QElapsedTimer opened;
    opened.start();
    window.commands().action(QStringLiteral("graph.function.open"))->trigger();
    ui::FunctionGraphTab* tab = nullptr;
    for (ui::EditorTab* t : window.editor().all_tabs()) {
      if (auto* g = qobject_cast<ui::FunctionGraphTab*>(t)) tab = g;
    }
    while (tab != nullptr && (tab->busy() || tab->view()->scene() == nullptr) && opened.elapsed() < 600000) QApplication::processEvents(QEventLoop::AllEvents, 5);
    if (tab != nullptr && tab->view()->scene() != nullptr) {
      std::printf("bench-graph: the Graph tab (%s): shown in %.1f ms\n", store.get(ui::keys::graph_function_layout).c_str(), static_cast<double>(opened.nsecsElapsed()) / 1e6);
    }
  }
  return 0;
}

}  // namespace geryon::app
