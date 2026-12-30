// gy.graph's native half: the attributed graphs scripts build and take from a program (a function's
// control flow, the calls around it, the program's calls, the Graph menu's graphs), their layouts,
// writers and analyses, and the graphs gy.graph.show hands the application. geryon/graph.py is the
// API: what is here is private to it.

#include <algorithm>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/pair.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/tuple.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/analysis/flow_graph.hh"
#include "geryon/analysis/program_graphs.hh"
#include "geryon/graph/analysis.hh"
#include "geryon/graph/arrange.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/graph/export.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/script/graphs.hh"

namespace geryon::script::detail {

namespace {

using graph::EdgeId;
using graph::Vertex;

/// A graph as gy.graph.Graph holds it: Ghidra's AttributedGraph, its vertices and edges found by
/// their ids, where flow starts in it, and what a graph taken from a program tells the display.
struct PyGraph {
  std::shared_ptr<graph::AttributedGraph> g = std::make_shared<graph::AttributedGraph>();
  std::unordered_map<std::string, Vertex> vertex_ids;
  std::unordered_map<std::string, EdgeId> edge_ids;
  std::vector<Vertex> roots;  ///< as set; none: the vertices nothing leads to
  // A Graph menu graph's display options and Ghidra's focus and selection; the program it's of.
  std::string label_attribute, color_attribute;
  std::optional<Vertex> focus;
  std::vector<Vertex> selected;
  std::string program;
  std::uint64_t next_edge = 1;  ///< the number an edge given no id is named by, as Ghidra numbers them
};

/// A layout of a graph, as Graph.layout() made it.
struct PyGraphLayout {
  std::weak_ptr<const graph::AttributedGraph> of;
  std::size_t vertices = 0, edges = 0;  ///< the graph's when it was laid out
  std::string arrangement;
  graph::Layout layout;
  std::vector<graph::Size> sizes;
};

// What a vertex is drawn as, from its label, where no size is given: a 12px monospace font's lines.
constexpr double kCharWidth = 7.2;
constexpr double kLineHeight = 16;
constexpr double kPadding = 4;

[[nodiscard]] std::vector<std::string> lines_of(std::string_view text) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (true) {
    const std::size_t end = text.find('\n', start);
    out.emplace_back(text.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
    if (end == std::string_view::npos) break;
    start = end + 1;
  }
  return out;
}

[[nodiscard]] graph::Size size_of(std::string_view label) {
  const std::vector<std::string> lines = lines_of(label);
  std::size_t widest = 1;
  for (const std::string& line : lines) widest = std::max(widest, line.size());
  return {static_cast<double>(widest) * kCharWidth + 2 * kPadding, static_cast<double>(lines.size()) * kLineHeight + 2 * kPadding};
}

[[nodiscard]] Vertex vertex_at(const PyGraph& p, std::int64_t v) {
  if (v < 0 || static_cast<std::size_t>(v) >= p.g->graph.size()) throw nb::index_error("no such vertex");
  return static_cast<Vertex>(v);
}

[[nodiscard]] EdgeId edge_at(const PyGraph& p, std::int64_t e) {
  if (e < 0 || static_cast<std::size_t>(e) >= p.g->graph.edge_count()) throw nb::index_error("no such edge");
  return static_cast<EdgeId>(e);
}

[[nodiscard]] graph::AttributedGraph::Item& item_at(PyGraph& p, bool edge, std::int64_t i) {
  return edge ? p.g->edges[edge_at(p, i)] : p.g->vertices[vertex_at(p, i)];
}

Vertex add_vertex(PyGraph& p, const std::string& id) {
  if (id.empty()) throw nb::value_error("a vertex's id is text, and not empty");
  if (const auto it = p.vertex_ids.find(id); it != p.vertex_ids.end()) return it->second;
  const Vertex v = p.g->add_vertex(id);
  p.vertex_ids.emplace(id, v);
  return v;
}

EdgeId add_edge(PyGraph& p, Vertex from, Vertex to, const std::optional<std::string>& id) {
  std::string chosen;
  if (id) {
    if (id->empty()) throw nb::value_error("an edge's id is text, and not empty");
    if (p.edge_ids.contains(*id)) throw nb::value_error(("the graph has an edge " + *id + " already").c_str());
    chosen = *id;
  } else {
    do {
      chosen = std::to_string(p.next_edge++);
    } while (p.edge_ids.contains(chosen));
  }
  const EdgeId e = p.g->add_edge(from, to, chosen);
  p.edge_ids.emplace(std::move(chosen), e);
  return e;
}

/// A graph made natively, as a script's: its ids indexed.
[[nodiscard]] PyGraph adopt(graph::AttributedGraph g) {
  PyGraph p;
  p.g = std::make_shared<graph::AttributedGraph>(std::move(g));
  for (Vertex v = 0; v < p.g->vertices.size(); ++v) p.vertex_ids.emplace(p.g->vertices[v].id, v);
  for (EdgeId e = 0; e < p.g->edges.size(); ++e) p.edge_ids.emplace(p.g->edges[e].id, e);
  p.next_edge = p.g->edges.size() + 1;
  return p;
}

[[nodiscard]] PyGraph copy_of(const PyGraph& p) {
  PyGraph out = p;
  out.g = std::make_shared<graph::AttributedGraph>(*p.g);
  return out;
}

/// gy.graph.Graph around a graph made here.
[[nodiscard]] nb::object as_graph(PyGraph p) {
  nb::object native = nb::cast(std::move(p));
  return nb::module_::import_("geryon.graph").attr("Graph").attr("_of")(native);
}

/// Where flow starts: the roots set, else the vertices nothing leads to, else the first.
[[nodiscard]] std::vector<Vertex> roots_of(const PyGraph& p) {
  if (!p.roots.empty()) return p.roots;
  std::vector<Vertex> out;
  const graph::Digraph& g = p.g->graph;
  for (Vertex v = 0; v < g.size(); ++v) {
    if (g.in(v).empty()) out.push_back(v);
  }
  if (out.empty() && g.size() > 0) out.push_back(0);
  return out;
}

/// The formats' or arrangements' ids, for a message saying which there are.
[[nodiscard]] std::string ids_of(const auto& list) {
  std::string out;
  for (const auto& info : list) out += (out.empty() ? "" : ", ") + std::string(info.id);
  return out;
}

[[nodiscard]] PyGraphLayout lay_out(const PyGraph& p, const std::string& arrangement, const std::optional<std::vector<std::pair<double, double>>>& sizes) {
  const auto chosen = graph::arrangement_by_id(arrangement);
  if (!chosen) throw nb::value_error(("there's no arrangement \"" + arrangement + "\": " + ids_of(graph::arrangements())).c_str());
  const graph::Digraph& g = p.g->graph;
  PyGraphLayout out;
  out.of = p.g;
  out.vertices = g.size();
  out.edges = g.edge_count();
  out.arrangement = arrangement;
  if (sizes) {
    if (sizes->size() != g.size()) throw nb::value_error("sizes are one for each vertex");
    for (const auto& [w, h] : *sizes) out.sizes.push_back({w, h});
  } else {
    for (Vertex v = 0; v < g.size(); ++v) out.sizes.push_back(size_of(p.g->label(v)));
  }
  if (g.size() == 0) return out;
  graph::LayoutInput input;
  input.graph = &g;
  input.sizes = out.sizes;
  input.roots = roots_of(p);
  out.layout = unwrap(graph::arrange(input, *chosen));
  return out;
}

[[nodiscard]] bool fits(const PyGraphLayout& layout, const PyGraph& p) {
  return layout.of.lock() == p.g && layout.vertices == p.g->graph.size() && layout.edges == p.g->graph.edge_count();
}

/// A name as CSS has a class: letters, digits and dashes, in lower case.
[[nodiscard]] std::string css_class(std::string_view text) {
  std::string out;
  for (const char c : text) {
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
      out += c;
    } else if (c >= 'A' && c <= 'Z') {
      out += static_cast<char>(c - 'A' + 'a');
    } else if (!out.empty() && out.back() != '-') {
      out += '-';
    }
  }
  while (!out.empty() && out.back() == '-') out.pop_back();
  return out;
}

[[nodiscard]] std::string write_graph(const PyGraph& p, const std::string& format, const PyGraphLayout* layout) {
  if (layout != nullptr && !fits(*layout, p)) throw nb::value_error("the layout is of the graph as it was: lay it out again");
  if (format == "svg") {
    PyGraphLayout own;
    if (layout == nullptr) {
      own = lay_out(p, "layered", std::nullopt);
      layout = &own;
    }
    const graph::AttributedGraph& g = *p.g;
    graph::Drawing d;
    d.graph = &g.graph;
    d.layout = &layout->layout;
    d.sizes = layout->sizes;
    d.line_height = kLineHeight;
    d.padding = kPadding;
    d.title = g.name;
    for (Vertex v = 0; v < g.graph.size(); ++v) {
      d.lines.push_back(lines_of(g.label(v)));
      d.vertex_classes.push_back(css_class(g.vertices[v].get("VertexType").value_or("")));
    }
    for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
      const graph::AttributedGraph::Item& item = g.edges[e];
      const std::string_view role = item.get("Role").value_or("");
      d.edge_classes.push_back(css_class(role.empty() ? item.get("EdgeType").value_or("") : role));
      d.edge_labels.emplace_back(item.get("Label") ? std::string(*item.get("Label")) : role == "true" ? "T" : role == "false" ? "F" : "");
    }
    return graph::to_svg(d);
  }
  const auto chosen = graph::format_by_id(format);
  if (!chosen) throw nb::value_error(("there's no format \"" + format + "\": " + ids_of(graph::formats()) + ", svg").c_str());
  return graph::write(*p.g, *chosen, layout != nullptr ? &layout->layout : nullptr, layout != nullptr ? &layout->sizes : nullptr);
}

/// Each vertex's immediate dominator (or post-dominator): -1 for a root, -2 for one not reached.
[[nodiscard]] std::vector<std::int64_t> dominators(const PyGraph& p, bool post) {
  const graph::Digraph& g = p.g->graph;
  const std::vector<Vertex> roots = roots_of(p);
  const graph::DominatorTree tree = post ? graph::DominatorTree::build_post(g) : graph::DominatorTree::build(g, roots);
  std::vector<std::int64_t> out;
  for (Vertex v = 0; v < g.size(); ++v) out.push_back(!tree.reached(v) ? -2 : tree.idom(v) == graph::kNoVertex ? -1 : static_cast<std::int64_t>(tree.idom(v)));
  return out;
}

[[nodiscard]] std::int64_t or_none(std::uint32_t value, std::uint32_t none) { return value == none ? -1 : static_cast<std::int64_t>(value); }

/// Natural loops and irreducible regions, outer before inner: (header, body, back edges, parent, depth, irreducible).
[[nodiscard]] nb::list loops(const PyGraph& p) {
  const graph::Digraph& g = p.g->graph;
  const std::vector<Vertex> roots = roots_of(p);
  const graph::LoopForest forest = graph::find_loops(g, graph::DominatorTree::build(g, roots), roots);
  nb::list out;
  for (const graph::Loop& loop : forest.loops) {
    out.append(nb::make_tuple(loop.header, loop.body, loop.back_edges, loop.parent, loop.depth, loop.irreducible));
  }
  return out;
}

/// The program structure tree, the whole graph first: (entry edge, exit edge, entry vertex, exit
/// vertex, parent, children, every vertex, depth), -1 for none.
[[nodiscard]] nb::list regions(const PyGraph& p) {
  const graph::Digraph& g = p.g->graph;
  nb::list out;
  if (g.size() == 0) return out;
  const graph::RegionTree tree = graph::program_structure_tree(g, roots_of(p));
  for (std::size_t i = 0; i < tree.regions.size(); ++i) {
    const graph::Region& r = tree.regions[i];
    out.append(nb::make_tuple(or_none(r.entry, graph::kNoEdge), or_none(r.exit, graph::kNoEdge), or_none(r.entry_vertex, graph::kNoVertex),
                              or_none(r.exit_vertex, graph::kNoVertex), r.parent, r.children, tree.vertices(static_cast<int>(i)), r.depth));
  }
  return out;
}

[[nodiscard]] std::vector<Vertex> reach(const PyGraph& p, const std::vector<std::int64_t>& given, bool forward) {
  std::vector<Vertex> from;
  for (std::int64_t v : given) from.push_back(vertex_at(p, v));
  const std::vector<bool> marked = forward ? graph::reachable_from(p.g->graph, from) : graph::reaching(p.g->graph, from);
  std::vector<Vertex> out;
  for (Vertex v = 0; v < marked.size(); ++v) {
    if (marked[v]) out.push_back(v);
  }
  return out;
}

/// The fewest edges from `a` to `b`, as the vertices on the way: a breadth-first search.
[[nodiscard]] std::optional<std::vector<Vertex>> shortest_path(const PyGraph& p, Vertex a, Vertex b) {
  const graph::Digraph& g = p.g->graph;
  std::vector<Vertex> came(g.size(), graph::kNoVertex);
  std::vector<bool> seen(g.size(), false);
  std::deque<Vertex> queue{a};
  seen[a] = true;
  while (!queue.empty() && !seen[b]) {
    const Vertex v = queue.front();
    queue.pop_front();
    for (const EdgeId e : g.out(v)) {
      const Vertex to = g.edge(e).to;
      if (seen[to]) continue;
      seen[to] = true;
      came[to] = v;
      queue.push_back(to);
    }
  }
  if (!seen[b]) return std::nullopt;
  std::vector<Vertex> out{b};
  while (out.back() != a) out.push_back(came[out.back()]);
  std::ranges::reverse(out);
  return out;
}

/// Strongly connected components, a component's successors before it, each by vertex.
[[nodiscard]] std::vector<std::vector<Vertex>> components(const PyGraph& p) {
  const graph::Components c = graph::strongly_connected(p.g->graph);
  std::vector<std::vector<Vertex>> out(static_cast<std::size_t>(c.count));
  for (Vertex v = 0; v < c.of.size(); ++v) out[static_cast<std::size_t>(c.of[v])].push_back(v);
  return out;
}

/// The vertices given, by index, and the edges between them, as a graph of its own.
[[nodiscard]] PyGraph subgraph(const PyGraph& p, const std::vector<std::int64_t>& given) {
  std::vector<Vertex> chosen;
  for (std::int64_t v : given) chosen.push_back(vertex_at(p, v));
  std::ranges::sort(chosen);
  chosen.erase(std::unique(chosen.begin(), chosen.end()), chosen.end());
  PyGraph out;
  out.g->name = p.g->name;
  out.g->type = p.g->type;
  out.program = p.program;
  out.label_attribute = p.label_attribute;
  out.color_attribute = p.color_attribute;
  std::vector<Vertex> now(p.g->graph.size(), graph::kNoVertex);
  for (Vertex v : chosen) {
    now[v] = add_vertex(out, p.g->vertices[v].id);
    out.g->vertices[now[v]].attributes = p.g->vertices[v].attributes;
  }
  for (EdgeId e = 0; e < p.g->graph.edge_count(); ++e) {
    const graph::Edge& edge = p.g->graph.edge(e);
    if (now[edge.from] == graph::kNoVertex || now[edge.to] == graph::kNoVertex) continue;
    const EdgeId added = add_edge(out, now[edge.from], now[edge.to], p.g->edges[e].id);
    out.g->edges[added].attributes = p.g->edges[e].attributes;
  }
  for (Vertex r : p.roots) {
    if (now[r] != graph::kNoVertex) out.roots.push_back(now[r]);
  }
  return out;
}

// The graphs gy.graph.show handed the application, until its graph tab takes them.
std::mutex g_shown_mutex;
std::map<std::uint64_t, std::shared_ptr<graph::AttributedGraph>> g_shown;  ///< under g_shown_mutex
std::uint64_t g_last_shown = 0;                                            ///< under g_shown_mutex
constexpr std::size_t kMostWaiting = 16;

[[nodiscard]] std::uint64_t hand_over(const PyGraph& p, const std::optional<std::string>& title, const std::optional<std::string>& type) {
  auto copy = std::make_shared<graph::AttributedGraph>(*p.g);
  if (title) copy->name = *title;
  if (type) copy->type = *type;
  std::lock_guard lock(g_shown_mutex);
  // Shown where nothing takes them (a run without the window's graph tab): the oldest go.
  while (g_shown.size() >= kMostWaiting) g_shown.erase(g_shown.begin());
  g_shown.emplace(++g_last_shown, std::move(copy));
  return g_last_shown;
}

// --- Graphs of a program ----------------------------------------------------------------------

[[nodiscard]] const program::Function& live_function(const PyFunction& function) {
  const program::Function* f = function.view->live().functions().find(function.id);
  if (f == nullptr || f->symbol == nullptr) raise_error("NotFound", "the function is gone");
  return *f;
}

[[nodiscard]] analysis::calls::Filter call_filter(bool fold_thunks, bool externals, bool computed, bool tail_jumps, bool address_taken) {
  analysis::calls::Filter filter;
  filter.fold_thunks = fold_thunks;
  filter.externals = externals;
  filter.computed = computed;
  filter.tail_jumps = tail_jumps;
  filter.address_taken = address_taken;
  return filter;
}

[[nodiscard]] const char* kind_name(analysis::calls::Kind kind) {
  using analysis::calls::Kind;
  switch (kind) {
    case Kind::Direct: return "direct";
    case Kind::Computed: return "computed";
    case Kind::Pointer: return "pointer";
    case Kind::Jump: return "jump";
    case Kind::Thunk: return "thunk";
    case Kind::AddressTaken: return "address_taken";
    case Kind::Data: return "data";
  }
  return "direct";
}

/// An edge of a call: Ghidra's edge type for what its sites are, how many calls, which kinds, where.
void describe_call(graph::AttributedGraph::Item& item, const analysis::calls::Call& call) {
  using analysis::calls::Kind;
  const char* type = "Unconditional Call";
  if (call.only(Kind::Data)) {
    type = "Read";
  } else if (call.only(Kind::AddressTaken)) {
    type = "Data";
  } else if (call.only(Kind::Thunk)) {
    type = "Thunk";
  } else if (call.only(Kind::Jump)) {
    type = "Unconditional Jump";
  } else if (std::ranges::all_of(call.sites, [](const analysis::calls::Site& s) { return s.kind == Kind::Computed || s.kind == Kind::Pointer; })) {
    type = "Computed Call";
  }
  item.set("EdgeType", type);
  item.set("Count", std::to_string(call.count()));
  std::set<std::string> kinds;
  std::string sites;
  for (const analysis::calls::Site& site : call.sites) {
    kinds.insert(kind_name(site.kind));
    sites += (sites.empty() ? "" : ",") + address_text(site.from);
  }
  std::string kinds_text;
  for (const std::string& k : kinds) kinds_text += (kinds_text.empty() ? "" : ",") + k;
  item.set("Kinds", kinds_text);
  item.set("Sites", sites);
}

void describe_function(graph::AttributedGraph::Item& item, const analysis::calls::Reader& reader, const program::Function& f) {
  item.set("VertexType", f.external ? "External" : "Body");
  item.set("Address", address_text(f.entry));
  if (f.external) {
    if (const std::string library = reader.library(f); !library.empty()) item.set("Library", library);
  }
  if (f.thunked) item.set("Thunk", "true");
}

constexpr const char* kRoles[] = {"fall", "true", "false", "jump", "computed", "call"};

}  // namespace

nb::object native_graph(graph::AttributedGraph g, std::optional<Vertex> focus, std::string label_attribute, const std::string& program) {
  PyGraph p = adopt(std::move(g));
  p.focus = focus;
  p.label_attribute = std::move(label_attribute);
  p.program = program;
  return as_graph(std::move(p));
}

nb::object function_cfg(const PyFunction& function) {
  listing::ListingModel& model = function.view->live();
  const program::Function& f = live_function(function);
  const std::string name = model.symbols().name(*f.symbol);
  if (f.external) raise_error("NotFound", name + " is external: it has no code in this program");
  std::optional<analysis::FlowGraph> flow = analysis::function_flow_graph(model, f);
  if (!flow) raise_error("NotFound", "there's no instruction at the entry point of " + name + ", " + address_text(f.entry));
  const analysis::calls::ListingReader reader(model);
  graph::AttributedGraph a;
  a.name = name;
  a.type = "Control Flow Graph";
  for (Vertex v = 0; v < flow->blocks.size(); ++v) {
    const analysis::CodeBlock& block = flow->blocks[v];
    const std::string start = address_text(block.first);
    const std::optional<analysis::calls::Reader::Symbol> symbol = reader.primary_symbol(block.first);
    graph::AttributedGraph::Item& item = a.vertices[a.add_vertex(start, symbol ? symbol->name : start)];
    const program::FlowTypeInfo leaves = program::flow_type_info(flow->block_flows[v]);
    item.set("VertexType", flow->entries[v] ? "Entry" : flow->exits[v] ? "Exit" : leaves.jump && leaves.computed ? "Switch" : "Body");
    item.set("Address", start);
    item.set("End", address_text(block.last));
    item.set("FlowType", flow->block_flows[v]);
    if (flow->entries[v]) item.set("Entry", "true");
    if (flow->exits[v]) item.set("Exit", "true");
  }
  for (EdgeId e = 0; e < flow->graph.edge_count(); ++e) {
    const graph::Edge& edge = flow->graph.edge(e);
    graph::AttributedGraph::Item& item = a.edges[a.add_edge(edge.from, edge.to, std::to_string(e + 1))];
    item.set("EdgeType", analysis::program_graph_edge_type(flow->flows[e].type));
    item.set("FlowType", flow->flows[e].type);
    item.set("Role", kRoles[static_cast<int>(analysis::edge_role(*flow, e))]);
  }
  PyGraph p = adopt(std::move(a));
  if (flow->entry != graph::kNoVertex) p.roots = {flow->entry};
  p.program = function.view->path;
  return as_graph(std::move(p));
}

nb::object function_call_graph(const PyFunction& function, int depth, std::optional<int> callers, std::optional<int> callees, int per_vertex, bool fold_thunks,
                                             bool externals, bool computed, bool tail_jumps, bool address_taken, bool group_externals, bool data) {
  if (depth < 0 || callers.value_or(0) < 0 || callees.value_or(0) < 0) throw nb::value_error("a depth is 0 or more");
  if (per_vertex < 1) throw nb::value_error("per_vertex is 1 or more");
  listing::ListingModel& model = function.view->live();
  const program::Function& f = live_function(function);
  const analysis::calls::ListingReader reader(model);
  analysis::calls::GraphRequest request;
  request.center = f.entry;
  request.options.filter = call_filter(fold_thunks, externals, computed, tail_jumps, address_taken);
  request.options.caller_depth = callers.value_or(depth);
  request.options.callee_depth = callees.value_or(depth);
  request.options.per_vertex = static_cast<std::size_t>(per_vertex);
  request.options.group_externals = group_externals;
  request.options.data = data;
  std::optional<analysis::calls::CallGraph> built = analysis::calls::build_call_graph(reader, request);
  if (!built) raise_error("NotFound", "no function starts at " + address_text(f.entry));
  graph::AttributedGraph a;
  a.name = reader.name(f, false);
  a.type = "Call Graph";
  std::set<std::string> ids;
  for (Vertex v = 0; v < built->vertices.size(); ++v) {
    using VertexKind = analysis::calls::CallGraph::Vertex::Kind;
    const analysis::calls::CallGraph::Vertex& cv = built->vertices[v];
    std::string id, name;
    if (cv.kind == VertexKind::Function && cv.function != nullptr) {
      id = address_text(cv.function->entry);
      name = reader.name(*cv.function, false);
    } else if (cv.kind == VertexKind::Library) {
      id = name = cv.library;
    } else {
      id = address_text(cv.data);
      const std::optional<analysis::calls::Reader::Symbol> symbol = reader.primary_symbol(cv.data);
      name = symbol ? symbol->name : id;
    }
    // An id met again (a function and the data at its entry) is made one of its own.
    std::string unique = id;
    for (int n = 2; !ids.insert(unique).second; ++n) unique = id + "#" + std::to_string(n);
    graph::AttributedGraph::Item& item = a.vertices[a.add_vertex(unique, name)];
    if (cv.kind == VertexKind::Function && cv.function != nullptr) {
      describe_function(item, reader, *cv.function);
    } else if (cv.kind == VertexKind::Library) {
      item.set("VertexType", "External");
      item.set("Library", cv.library);
    } else {
      item.set("VertexType", "Data");
      item.set("Address", id);
      if (cv.string) item.set("String", "true");
    }
    item.set("Level", std::to_string(cv.level));
    item.set("Callers", std::to_string(cv.callers));
    item.set("Callees", std::to_string(cv.callees));
    if (cv.more_callers > 0) item.set("MoreCallers", std::to_string(cv.more_callers));
    if (cv.more_callees > 0) item.set("MoreCallees", std::to_string(cv.more_callees));
    if (cv.more_data > 0) item.set("MoreData", std::to_string(cv.more_data));
    if (cv.recursion >= 0) item.set("Recursion", std::to_string(cv.recursion));
  }
  for (EdgeId e = 0; e < built->graph.edge_count(); ++e) {
    const graph::Edge& edge = built->graph.edge(e);
    graph::AttributedGraph::Item& item = a.edges[a.add_edge(edge.from, edge.to, std::to_string(e + 1))];
    describe_call(item, built->edges[e].call);
    if (!built->edges[e].direct) item.set("Direct", "false");
  }
  PyGraph p = adopt(std::move(a));
  if (built->center != graph::kNoVertex) p.focus = built->center;
  p.program = function.view->path;
  return as_graph(std::move(p));
}

nb::object program_call_graph(const ViewPtr& view, bool fold_thunks, bool externals, bool computed, bool tail_jumps, bool address_taken, bool isolated) {
  const analysis::calls::ListingReader reader(view->live());
  const analysis::calls::CallIndex index = analysis::calls::CallIndex::build(reader, call_filter(fold_thunks, externals, computed, tail_jumps, address_taken));
  const graph::Digraph& calls = index.graph();
  graph::AttributedGraph a;
  a.name = view->program->name();
  a.type = "Call Graph";
  std::vector<Vertex> now(calls.size(), graph::kNoVertex);
  for (Vertex v = 0; v < calls.size(); ++v) {
    if (!isolated && calls.in(v).empty() && calls.out(v).empty()) continue;
    const program::Function& f = *index.function(v);
    now[v] = a.add_vertex(address_text(f.entry), reader.name(f, false));
    describe_function(a.vertices[now[v]], reader, f);
    if (index.exported(v)) a.vertices[now[v]].set("Exported", "true");
  }
  for (EdgeId e = 0; e < calls.edge_count(); ++e) {
    const graph::Edge& edge = calls.edge(e);
    if (now[edge.from] == graph::kNoVertex || now[edge.to] == graph::kNoVertex) continue;
    graph::AttributedGraph::Item& item = a.edges[a.add_edge(now[edge.from], now[edge.to], std::to_string(a.edges.size() + 1))];
    item.set("EdgeType", "Unconditional Call");
    item.set("Count", std::to_string(index.count(e)));
  }
  PyGraph p = adopt(std::move(a));
  p.program = view->path;
  return as_graph(std::move(p));
}

nb::object program_graph(const ViewPtr& view, const std::string& kind, const std::optional<std::string>& model, nb::handle selection, nb::handle location,
                                       int max_code_lines, bool entry_point_nexus, int max_reference_depth) {
  listing::ListingModel& listing = view->live();
  analysis::ProgramGraphContext context;
  if (std::optional<program::AddressSet> within = addresses_within(view, selection)) context.selection = std::move(*within);
  if (!location.is_none()) context.location = to_address(view, location);
  analysis::ProgramGraphOptions options;
  options.max_code_lines = max_code_lines;
  options.entry_point_nexus = entry_point_nexus;
  options.max_reference_depth = max_reference_depth;
  Result<analysis::ProgramGraph> made = fail(Errc::InvalidArgument, "no graph");
  if (kind == "block_flow") {
    made = analysis::block_flow_graph(listing, context, options, model.value_or(std::string(analysis::kSimpleBlockModel)));
  } else if (kind == "code_flow") {
    made = analysis::code_flow_graph(listing, context, options, model.value_or(std::string(analysis::kSimpleBlockModel)));
  } else if (kind == "calls") {
    made = analysis::call_graph(listing, context, options, model.value_or(std::string(analysis::kIsolatedEntryModel)));
  } else if (kind == "data_references" || kind == "data_references_to" || kind == "data_references_from") {
    if (model) throw nb::value_error("a data references graph takes no model");
    const analysis::DataReferenceDirection direction = kind == "data_references_to"     ? analysis::DataReferenceDirection::To
                                                       : kind == "data_references_from" ? analysis::DataReferenceDirection::From
                                                                                        : analysis::DataReferenceDirection::Both;
    made = analysis::data_reference_graph(listing, context, direction, options);
  } else {
    throw nb::value_error(("there's no graph \"" + kind + "\": block_flow, code_flow, calls, data_references, data_references_to or data_references_from").c_str());
  }
  analysis::ProgramGraph graph = unwrap(std::move(made));
  PyGraph p = adopt(std::move(graph.graph));
  p.label_attribute = std::move(graph.label_attribute);
  p.color_attribute = std::move(graph.color_attribute);
  p.focus = graph.focus;
  p.selected = std::move(graph.selected);
  p.program = view->path;
  return as_graph(std::move(p));
}

void bind_graph(nb::module_& m) {
  nb::class_<PyGraphLayout>(m, "_GraphLayout")
      .def_prop_ro("arrangement", [](const PyGraphLayout& l) { return l.arrangement; })
      .def("positions",
           [](const PyGraphLayout& l) {
             std::vector<std::pair<double, double>> out;
             for (const graph::Point& p : l.layout.positions) out.emplace_back(p.x, p.y);
             return out;
           })
      .def("sizes",
           [](const PyGraphLayout& l) {
             std::vector<std::pair<double, double>> out;
             for (const graph::Size& s : l.sizes) out.emplace_back(s.w, s.h);
             return out;
           })
      .def("routes",
           [](const PyGraphLayout& l) {
             std::vector<std::vector<std::pair<double, double>>> out;
             for (const graph::EdgeRoute& r : l.layout.routes) {
               std::vector<std::pair<double, double>> points;
               for (const graph::Point& p : r.points) points.emplace_back(p.x, p.y);
               out.push_back(std::move(points));
             }
             return out;
           })
      .def("back",
           [](const PyGraphLayout& l) {
             std::vector<bool> out;
             for (const graph::EdgeRoute& r : l.layout.routes) out.push_back(r.back);
             return out;
           })
      .def("bounds", [](const PyGraphLayout& l) { return std::make_tuple(l.layout.bounds.x, l.layout.bounds.y, l.layout.bounds.w, l.layout.bounds.h); });

  nb::class_<PyGraph>(m, "_Graph")
      .def(nb::init<>())
      .def_prop_rw("name", [](const PyGraph& p) { return p.g->name; }, [](PyGraph& p, const std::string& name) { p.g->name = name; })
      .def_prop_rw("type", [](const PyGraph& p) { return p.g->type; }, [](PyGraph& p, const std::string& type) { p.g->type = type; })
      .def("vertex_count", [](const PyGraph& p) { return p.g->graph.size(); })
      .def("edge_count", [](const PyGraph& p) { return p.g->graph.edge_count(); })
      .def("add_vertex", [](PyGraph& p, const std::string& id) { return add_vertex(p, id); })
      .def("vertex",
           [](const PyGraph& p, const std::string& id) -> std::optional<Vertex> {
             const auto it = p.vertex_ids.find(id);
             return it != p.vertex_ids.end() ? std::optional(it->second) : std::nullopt;
           })
      .def("vertex_id", [](const PyGraph& p, std::int64_t v) { return p.g->vertices[vertex_at(p, v)].id; })
      .def("add_edge", [](PyGraph& p, std::int64_t from, std::int64_t to, const std::optional<std::string>& id) { return add_edge(p, vertex_at(p, from), vertex_at(p, to), id); },
           nb::arg("source"), nb::arg("target"), nb::arg("id").none())
      .def("edge",
           [](const PyGraph& p, const std::string& id) -> std::optional<EdgeId> {
             const auto it = p.edge_ids.find(id);
             return it != p.edge_ids.end() ? std::optional(it->second) : std::nullopt;
           })
      .def("edge_id", [](const PyGraph& p, std::int64_t e) { return p.g->edges[edge_at(p, e)].id; })
      .def("ends",
           [](const PyGraph& p, std::int64_t e) {
             const graph::Edge& edge = p.g->graph.edge(edge_at(p, e));
             return std::make_pair(edge.from, edge.to);
           })
      .def("out_edges",
           [](const PyGraph& p, std::int64_t v) {
             const auto out = p.g->graph.out(vertex_at(p, v));
             return std::vector<EdgeId>(out.begin(), out.end());
           })
      .def("in_edges",
           [](const PyGraph& p, std::int64_t v) {
             const auto in = p.g->graph.in(vertex_at(p, v));
             return std::vector<EdgeId>(in.begin(), in.end());
           })
      .def("get",
           [](PyGraph& p, bool edge, std::int64_t i, const std::string& key) -> std::optional<std::string> {
             const std::optional<std::string_view> value = item_at(p, edge, i).get(key);
             return value ? std::optional(std::string(*value)) : std::nullopt;
           })
      .def("set", [](PyGraph& p, bool edge, std::int64_t i, std::string key, std::string value) { item_at(p, edge, i).set(std::move(key), std::move(value)); })
      .def("unset",
           [](PyGraph& p, bool edge, std::int64_t i, const std::string& key) {
             auto& attributes = item_at(p, edge, i).attributes;
             return std::erase_if(attributes, [&](const auto& kv) { return kv.first == key; }) > 0;
           })
      .def("attributes", [](PyGraph& p, bool edge, std::int64_t i) { return item_at(p, edge, i).attributes; })
      .def("label", [](const PyGraph& p, std::int64_t v) { return std::string(p.g->label(vertex_at(p, v))); })
      .def_prop_rw(
          "roots", [](const PyGraph& p) { return p.roots; },
          [](PyGraph& p, const std::vector<std::int64_t>& roots) {
            std::vector<Vertex> chosen;
            for (std::int64_t v : roots) chosen.push_back(vertex_at(p, v));
            p.roots = std::move(chosen);
          })
      .def("effective_roots", [](const PyGraph& p) { return roots_of(p); })
      .def("hints",
           [](const PyGraph& p) {
             return nb::make_tuple(p.label_attribute, p.color_attribute, p.focus ? nb::cast(*p.focus) : nb::none(), p.selected, p.program);
           })
      .def("write", [](const PyGraph& p, const std::string& format, const PyGraphLayout* layout) { return write_graph(p, format, layout); }, nb::arg("format"),
           nb::arg("layout").none())
      .def("layout", [](const PyGraph& p, const std::string& arrangement, const std::optional<std::vector<std::pair<double, double>>>& sizes) { return lay_out(p, arrangement, sizes); },
           nb::arg("arrangement"), nb::arg("sizes").none())
      .def("fits", [](const PyGraph& p, const PyGraphLayout& layout) { return fits(layout, p); })
      .def("dominators", [](const PyGraph& p, bool post) { return dominators(p, post); })
      .def("loops", [](const PyGraph& p) { return loops(p); })
      .def("regions", [](const PyGraph& p) { return regions(p); })
      .def("reach", [](const PyGraph& p, const std::vector<std::int64_t>& from, bool forward) { return reach(p, from, forward); })
      .def("path_edges", [](const PyGraph& p, std::int64_t a, std::int64_t b) { return graph::edges_between(p.g->graph, vertex_at(p, a), vertex_at(p, b)); })
      .def("shortest_path", [](const PyGraph& p, std::int64_t a, std::int64_t b) { return shortest_path(p, vertex_at(p, a), vertex_at(p, b)); })
      .def("components", [](const PyGraph& p) { return components(p); })
      .def("subgraph", [](const PyGraph& p, const std::vector<std::int64_t>& vertices) { return subgraph(p, vertices); })
      .def("copy", [](const PyGraph& p) { return copy_of(p); })
      .def("hand_over", [](const PyGraph& p, const std::optional<std::string>& title, const std::optional<std::string>& type) { return hand_over(p, title, type); },
           nb::arg("title").none(), nb::arg("type").none());

  m.def("_graph_formats", [] {
    std::vector<std::string> out;
    for (const graph::FormatInfo& f : graph::formats()) out.emplace_back(f.id);
    out.emplace_back("svg");
    return out;
  });
  m.def("_graph_extensions", [] {
    std::vector<std::pair<std::string, std::string>> out;
    for (const graph::FormatInfo& f : graph::formats()) out.emplace_back(f.id, f.extension);
    return out;
  });
  m.def("_graph_arrangements", [] {
    std::vector<std::string> out;
    for (const graph::ArrangementInfo& a : graph::arrangements()) out.emplace_back(a.id);
    return out;
  });
}

}  // namespace geryon::script::detail

namespace geryon::script {

std::shared_ptr<graph::AttributedGraph> take_shown_graph(std::uint64_t handle) {
  std::lock_guard lock(detail::g_shown_mutex);
  const auto it = detail::g_shown.find(handle);
  if (it == detail::g_shown.end()) return nullptr;
  std::shared_ptr<graph::AttributedGraph> out = std::move(it->second);
  detail::g_shown.erase(it);
  return out;
}

}  // namespace geryon::script
