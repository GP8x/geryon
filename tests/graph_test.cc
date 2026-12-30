// The graph engine: the analyses checked against their definitions, by brute force, on
// many small random graphs.

#include <doctest/doctest.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <set>
#include <vector>

#include <nlohmann/json.hpp>

#include <map>
#include <regex>
#include <string>

#include "geryon/graph/analysis.hh"
#include "geryon/graph/arrange.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/graph/digraph.hh"
#include "geryon/graph/flowchart.hh"
#include "geryon/graph/labels.hh"
#include "geryon/graph/layout.hh"
#include "geryon/graph/nested.hh"
#include "geryon/graph/tiers.hh"

using namespace geryon::graph;

namespace {

/// A repeatable stream of numbers (an LCG), so a failure can be replayed.
struct Random {
  std::uint64_t state;
  explicit Random(std::uint64_t seed) : state(seed * 6364136223846793005ULL + 1442695040888963407ULL) {}
  std::uint32_t next(std::uint32_t bound) {
    state = state * 6364136223846793005ULL + 1442695040888963407ULL;
    return static_cast<std::uint32_t>((state >> 33) % bound);
  }
};

/// A function-like graph: vertex 0 the entry, mostly forward edges, some back, some to an exit.
Digraph random_graph(Random& r, std::uint32_t n, std::uint32_t extra) {
  Digraph g(n);
  for (Vertex v = 1; v < n; ++v) g.add_edge(r.next(v), v);  // everything reachable from 0
  for (std::uint32_t i = 0; i < extra; ++i) g.add_edge(r.next(n), r.next(n));
  return g;
}

/// What the roots reach with `removed` taken out.
std::vector<bool> reach_without(const Digraph& g, const std::vector<Vertex>& roots, Vertex removed, bool forward) {
  std::vector<bool> seen(g.size(), false);
  std::vector<Vertex> queue;
  for (Vertex r : roots) {
    if (r != removed && !seen[r]) {
      seen[r] = true;
      queue.push_back(r);
    }
  }
  for (std::size_t i = 0; i < queue.size(); ++i) {
    for (EdgeId e : forward ? g.out(queue[i]) : g.in(queue[i])) {
      const Vertex w = forward ? g.edge(e).to : g.edge(e).from;
      if (w != removed && !seen[w]) {
        seen[w] = true;
        queue.push_back(w);
      }
    }
  }
  return seen;
}

}  // namespace

TEST_CASE("dominators are what removing a vertex cuts off") {
  for (std::uint64_t seed = 1; seed <= 300; ++seed) {
    Random r(seed);
    const std::uint32_t n = 2 + r.next(14);
    const Digraph g = random_graph(r, n, r.next(2 * n));
    // One entry, or several (a virtual root above them).
    std::vector<Vertex> roots{0};
    if (seed % 3 == 0) roots.push_back(r.next(n));
    const DominatorTree d = DominatorTree::build(g, roots);
    const std::vector<bool> reached = reach_without(g, roots, kNoVertex, true);
    for (Vertex a = 0; a < n; ++a) {
      CHECK(d.reached(a) == reached[a]);
      const std::vector<bool> without = reach_without(g, roots, a, true);
      for (Vertex b = 0; b < n; ++b) {
        if (!reached[a] || !reached[b]) continue;
        const bool expected = a == b || !without[b];
        INFO("seed " << seed << " a " << a << " b " << b);
        CHECK(d.dominates(a, b) == expected);
      }
    }
    // The immediate dominator is the closest strict dominator.
    for (Vertex b = 0; b < n; ++b) {
      if (!reached[b] || d.idom(b) == kNoVertex) continue;
      const Vertex i = d.idom(b);
      CHECK(d.dominates(i, b));
      for (Vertex a = 0; a < n; ++a) {
        if (a != b && reached[a] && d.dominates(a, b)) CHECK(d.dominates(a, i));
      }
    }
  }
}

TEST_CASE("post-dominators, endless loops given exits of their own") {
  for (std::uint64_t seed = 1; seed <= 300; ++seed) {
    Random r(seed);
    const std::uint32_t n = 2 + r.next(14);
    const Digraph g = random_graph(r, n, r.next(2 * n));
    const DominatorTree p = DominatorTree::build_post(g);
    std::vector<Vertex> exits;
    for (Vertex v = 0; v < n; ++v) {
      if (g.out(v).empty()) exits.push_back(v);
    }
    // Every vertex is in the tree, endless loops or not.
    for (Vertex v = 0; v < n; ++v) CHECK(p.reached(v));
    // Where every vertex reaches an exit, the definition holds exactly.
    const std::vector<bool> to_exit = reach_without(g, exits, kNoVertex, false);
    if (std::ranges::find(to_exit, false) != to_exit.end()) continue;
    for (Vertex a = 0; a < n; ++a) {
      const std::vector<bool> without = reach_without(g, exits, a, false);
      for (Vertex b = 0; b < n; ++b) {
        INFO("seed " << seed << " a " << a << " b " << b);
        CHECK(p.dominates(a, b) == (a == b || !without[b]));
      }
    }
  }
  // An endless loop at the end: its last vertex stands in for the exit.
  Digraph g(4);
  g.add_edge(0, 1);
  g.add_edge(1, 2);
  g.add_edge(2, 3);
  g.add_edge(3, 2);
  const DominatorTree p = DominatorTree::build_post(g);
  CHECK(p.dominates(3, 2));
  CHECK(p.dominates(2, 1));
  CHECK(p.idom(0) == 1);
}

TEST_CASE("control dependence is Ferrante, Ottenstein and Warren's") {
  for (std::uint64_t seed = 1; seed <= 300; ++seed) {
    Random r(seed);
    const std::uint32_t n = 2 + r.next(12);
    const Digraph g = random_graph(r, n, r.next(2 * n));
    const DominatorTree p = DominatorTree::build_post(g);
    const auto deps = control_dependences(g, p);
    // y depends on x when x has a successor s that y post-dominates, and y doesn't strictly
    // post-dominate x.
    for (Vertex y = 0; y < n; ++y) {
      std::set<Vertex> expected;
      for (const Edge& e : g.edges()) {
        if (p.dominates(y, e.to) && !(y != e.from && p.dominates(y, e.from))) expected.insert(e.from);
      }
      INFO("seed " << seed << " y " << y);
      CHECK(std::vector<Vertex>(expected.begin(), expected.end()) == deps[y]);
    }
  }
}

TEST_CASE("strongly connected components, and natural and irreducible loops") {
  for (std::uint64_t seed = 1; seed <= 300; ++seed) {
    Random r(seed);
    const std::uint32_t n = 2 + r.next(14);
    const Digraph g = random_graph(r, n, r.next(2 * n));
    const Components c = strongly_connected(g);
    for (Vertex a = 0; a < n; ++a) {
      const Vertex from_a[] = {a};
      const std::vector<bool> fa = reachable_from(g, from_a);
      for (Vertex b = 0; b < n; ++b) {
        const Vertex from_b[] = {b};
        const bool together = fa[b] && reachable_from(g, from_b)[a];
        CHECK((c.of[a] == c.of[b]) == together);
        // A component's successors come before it.
        if (fa[b] && !together) CHECK(c.of[b] < c.of[a]);
      }
    }
    const Vertex roots[] = {0};
    const DominatorTree d = DominatorTree::build(g, roots);
    const LoopForest forest = find_loops(g, d, roots);
    for (std::size_t i = 0; i < forest.loops.size(); ++i) {
      const Loop& loop = forest.loops[i];
      INFO("seed " << seed << " loop " << i);
      CHECK(std::ranges::is_sorted(loop.body));
      CHECK(std::ranges::binary_search(loop.body, loop.header));
      // Each loop is a cycle: every vertex of it reaches every other within it.
      for (Vertex v : loop.body) CHECK(c.of[v] == c.of[loop.header]);
      if (!loop.irreducible) {
        for (Vertex v : loop.body) CHECK(d.dominates(loop.header, v));
        for (EdgeId e : loop.back_edges) CHECK(g.edge(e).to == loop.header);
      } else {
        // More than one way in from outside it.
        int entries = 0;
        for (Vertex v : loop.body) {
          for (EdgeId e : g.in(v)) {
            if (!std::ranges::binary_search(loop.body, g.edge(e).from)) {
              ++entries;
              break;
            }
          }
        }
        CHECK(entries >= 2);
      }
      if (loop.parent >= 0) {
        CHECK(static_cast<std::size_t>(loop.parent) < i);
        CHECK(std::ranges::includes(forest.loops[static_cast<std::size_t>(loop.parent)].body, loop.body));
        CHECK(loop.depth == forest.loops[static_cast<std::size_t>(loop.parent)].depth + 1);
      }
    }
    // Every cycle is in some loop: with each loop's back edges gone and each irreducible
    // region's vertices taken out, nothing cycles.
    Digraph rest(n);
    std::vector<char> back(g.edge_count(), 0), irreducible(n, 0);
    for (const Loop& loop : forest.loops) {
      for (EdgeId e : loop.back_edges) back[e] = 1;
      if (loop.irreducible) {
        for (Vertex v : loop.body) irreducible[v] = 1;
      }
    }
    for (EdgeId e = 0; e < g.edge_count(); ++e) {
      const Edge& edge = g.edge(e);
      if (!back[e] && !irreducible[edge.from] && !irreducible[edge.to]) rest.add_edge(edge.from, edge.to);
    }
    const Components left = strongly_connected(rest);
    CHECK(left.count == static_cast<int>(n));
  }
}

namespace {

/// A canonical region as the definition gives it, in the terms program_structure_tree reports.
struct Sese {
  EdgeId entry, exit;
  Vertex entry_vertex, exit_vertex;
  std::vector<Vertex> vertices;
  auto operator<=>(const Sese&) const = default;
};

/// The canonical single-entry, single-exit regions by their definition, every pair of edges
/// tried: the graph closed as program_structure_tree says (a start to the roots and what they
/// don't reach, exits and endless loops' highest vertices to an end, the end to the start);
/// (a, b) a region when a dominates b, b post-dominates a and every cycle through either passes
/// the other; canonical when b dominates the exit of every region a enters and a post-dominates
/// the entry of every region b leaves; its vertices those reached from a without passing b.
/// Those holding no vertex or every vertex are left out.
std::vector<Sese> brute_regions(const Digraph& g, const std::vector<Vertex>& roots) {
  const auto n = static_cast<Vertex>(g.size());
  const Vertex start = n, end = n + 1;
  std::vector<Edge> edges(g.edges().begin(), g.edges().end());
  const std::size_t m = edges.size();
  std::vector<bool> reached(n, false);
  const auto mark = [&](Vertex v) {
    const Vertex from[] = {v};
    const std::vector<bool> more = reachable_from(g, from);
    for (Vertex w = 0; w < n; ++w) reached[w] = reached[w] || more[w];
  };
  std::vector<Vertex> firsts;
  for (Vertex r : roots) {
    if (std::ranges::find(firsts, r) == firsts.end()) firsts.push_back(r);
  }
  for (Vertex r : firsts) {
    edges.push_back({start, r});
    mark(r);
  }
  for (Vertex v = 0; v < n; ++v) {
    if (!reached[v]) {
      edges.push_back({start, v});
      mark(v);
    }
  }
  std::vector<Vertex> exits;
  for (Vertex v = 0; v < n; ++v) {
    if (g.out(v).empty()) exits.push_back(v);
  }
  const std::vector<bool> to_exit = reach_without(g, exits, kNoVertex, false);
  // An endless loop: a cycle nothing leaves, which every vertex of it reaches; its highest vertex.
  for (Vertex v = 0; v < n; ++v) {
    if (to_exit[v]) continue;
    const Vertex from[] = {v};
    const std::vector<bool> from_v = reachable_from(g, from);
    bool closed = true, highest = true;
    for (Vertex w = 0; w < n; ++w) {
      if (!from_v[w]) continue;
      const Vertex back[] = {w};
      if (!reachable_from(g, back)[v]) closed = false;
      if (w > v) highest = false;
    }
    if (closed && highest) exits.push_back(v);
  }
  for (Vertex x : exits) edges.push_back({x, end});
  const auto closing = static_cast<EdgeId>(edges.size());
  edges.push_back({end, start});
  const std::size_t total = edges.size();
  // What `from` reaches without the edges given.
  const auto reach = [&](Vertex from, EdgeId skip1, EdgeId skip2) {
    std::vector<bool> seen(n + 2, false);
    std::vector<Vertex> queue{from};
    seen[from] = true;
    for (std::size_t i = 0; i < queue.size(); ++i) {
      for (EdgeId e = 0; e < total; ++e) {
        if (e == skip1 || e == skip2 || edges[e].from != queue[i] || seen[edges[e].to]) continue;
        seen[edges[e].to] = true;
        queue.push_back(edges[e].to);
      }
    }
    return seen;
  };
  // Paths from the start, and paths to the end, don't go round through the closing edge.
  std::vector<std::vector<bool>> from_start_without(total);
  for (EdgeId a = 0; a < total; ++a) from_start_without[a] = reach(start, a, closing);
  const auto dom = [&](EdgeId a, EdgeId b) { return a == b || !from_start_without[a][edges[b].from]; };
  const auto pdom = [&](EdgeId b, EdgeId a) { return a == b || b == closing || !reach(edges[a].to, b, closing)[end]; };
  const auto cycle_free = [&](EdgeId a, EdgeId without) { return !reach(edges[a].to, without, kNoEdge)[edges[a].from]; };
  std::vector<std::vector<char>> sese(total, std::vector<char>(total, 0));
  for (EdgeId a = 0; a < total; ++a) {
    for (EdgeId b = 0; b < total; ++b) {
      sese[a][b] = a != b && dom(a, b) && pdom(b, a) && cycle_free(a, b) && cycle_free(b, a);
    }
  }
  std::vector<Sese> out;
  for (EdgeId a = 0; a < total; ++a) {
    for (EdgeId b = 0; b < total; ++b) {
      if (!sese[a][b]) continue;
      bool canonical = true;
      for (EdgeId x = 0; x < total; ++x) {
        if (sese[a][x] && !dom(b, x)) canonical = false;
        if (sese[x][b] && !pdom(a, x)) canonical = false;
      }
      if (!canonical) continue;
      Sese r{a < m ? a : kNoEdge, b < m ? b : kNoEdge, edges[a].to, edges[b].from < n ? edges[b].from : kNoVertex, {}};
      // Its vertices: what flow reaches after entering by a and before leaving by b.
      const std::vector<bool> inside = reach(edges[a].to, b, closing);
      for (Vertex v = 0; v < n; ++v) {
        if (inside[v]) r.vertices.push_back(v);
      }
      if (!r.vertices.empty() && r.vertices.size() < n) out.push_back(std::move(r));
    }
  }
  std::ranges::sort(out);
  return out;
}

std::string describe(const Digraph& g) {
  std::string out = std::to_string(g.size()) + " vertices:";
  for (const Edge& e : g.edges()) out += " " + std::to_string(e.from) + ">" + std::to_string(e.to);
  return out;
}

std::string describe(const std::vector<Sese>& regions) {
  std::string out;
  const auto id = [](std::uint32_t x) { return x == kNoVertex ? std::string("-") : std::to_string(x); };
  for (const Sese& r : regions) {
    out += "\n  edges " + id(r.entry) + "," + id(r.exit) + " vertices " + id(r.entry_vertex) + "," + id(r.exit_vertex) + " {";
    for (Vertex v : r.vertices) out += " " + std::to_string(v);
    out += " }";
  }
  return out;
}

}  // namespace

TEST_CASE("the program structure tree is the canonical single-entry, single-exit regions, nested") {
  // A loop whose body is an if/else: 0 → 1, the header, left for 6 → 7; its body 2 branches to 3
  // or 4, both join at 5, which goes back to 1.
  Digraph g(8);
  const EdgeId into = g.add_edge(0, 1), body = g.add_edge(1, 2), leave = g.add_edge(1, 6);
  g.add_edge(2, 3);
  g.add_edge(2, 4);
  g.add_edge(3, 5);
  g.add_edge(4, 5);
  const EdgeId latch = g.add_edge(5, 1);
  g.add_edge(6, 7);
  const RegionTree t = program_structure_tree(g, std::vector<Vertex>{0});
  REQUIRE(t.regions.size() == 8);  // the whole, 0, the loop, its body, 3, 4, 6 and 7
  CHECK(t.regions[0].size == 8);
  CHECK(t.regions[0].entry_vertex == 0);
  CHECK(t.regions[0].exit_vertex == 7);
  const int loop = t.innermost[1], inside = t.innermost[2];
  CHECK(t.regions[static_cast<std::size_t>(loop)].entry == into);
  CHECK(t.regions[static_cast<std::size_t>(loop)].exit == leave);
  CHECK(t.regions[static_cast<std::size_t>(loop)].exit_vertex == 1);
  CHECK(t.vertices(loop) == std::vector<Vertex>{1, 2, 3, 4, 5});
  CHECK(t.regions[static_cast<std::size_t>(loop)].parent == 0);
  // The body is entered from the header and left by the edge back to it.
  CHECK(t.regions[static_cast<std::size_t>(inside)].entry == body);
  CHECK(t.regions[static_cast<std::size_t>(inside)].exit == latch);
  CHECK(t.regions[static_cast<std::size_t>(inside)].parent == loop);
  CHECK(t.regions[static_cast<std::size_t>(inside)].vertices == std::vector<Vertex>{2, 5});
  CHECK(t.regions[static_cast<std::size_t>(inside)].size == 4);
  CHECK(t.regions[static_cast<std::size_t>(inside)].depth == 2);
  CHECK(t.within(t.innermost[3], loop));
  CHECK_FALSE(t.within(t.innermost[6], loop));
  // The exit 7 ends where flow does.
  CHECK(t.regions[static_cast<std::size_t>(t.innermost[7])].exit == kNoEdge);
  CHECK(t.regions[static_cast<std::size_t>(t.innermost[7])].exit_vertex == 7);

  for (std::uint64_t seed = 1; seed <= 400; ++seed) {
    Random r(seed);
    const std::uint32_t n = 1 + r.next(12);
    Digraph d = random_graph(r, n, r.next(2 * n));
    // Now and then a cycle nothing reaches, more roots, or a loop nothing leaves.
    if (seed % 7 == 0) {
      const Vertex a = d.add_vertex(), b = d.add_vertex();
      d.add_edge(a, b);
      d.add_edge(b, a);
      if (seed % 2 == 0) d.add_edge(b, r.next(n));
    }
    std::vector<Vertex> roots{0};
    if (seed % 5 == 0) roots.push_back(r.next(static_cast<std::uint32_t>(d.size())));
    const RegionTree tree = program_structure_tree(d, roots);
    INFO("seed " << seed);
    std::vector<Sese> got;
    for (std::size_t i = 1; i < tree.regions.size(); ++i) {
      const Region& x = tree.regions[i];
      got.push_back({x.entry, x.exit, x.entry_vertex, x.exit_vertex, tree.vertices(static_cast<int>(i))});
      CHECK(static_cast<int>(got.back().vertices.size()) == x.size);
    }
    std::ranges::sort(got);
    const std::vector<Sese> expected = brute_regions(d, roots);
    CHECK_MESSAGE(got == expected, "graph " << describe(d) << "\ngot " << describe(got) << "\nexpected " << describe(expected));
    // Each region's parent is the smallest holding it, each vertex's region the smallest holding it.
    for (std::size_t i = 1; i < tree.regions.size(); ++i) {
      const Region& x = tree.regions[i];
      const std::vector<Vertex> mine = tree.vertices(static_cast<int>(i));
      REQUIRE(x.parent >= 0);
      CHECK(static_cast<std::size_t>(x.parent) < i);
      CHECK(x.depth == tree.regions[static_cast<std::size_t>(x.parent)].depth + 1);
      const std::vector<Vertex> around = tree.vertices(x.parent);
      CHECK(std::ranges::includes(around, mine));
      CHECK(around.size() > mine.size());
      for (std::size_t j = 1; j < tree.regions.size(); ++j) {
        if (j == i || static_cast<int>(j) == x.parent) continue;
        const std::vector<Vertex> other = tree.vertices(static_cast<int>(j));
        if (std::ranges::includes(other, mine) && std::ranges::includes(around, other)) FAIL_CHECK("region " << j << " lies between " << i << " and its parent");
      }
    }
    for (Vertex v = 0; v < d.size(); ++v) {
      const int at = tree.innermost[v];
      CHECK(std::ranges::binary_search(tree.regions[static_cast<std::size_t>(at)].vertices, v));
      for (const int c : tree.regions[static_cast<std::size_t>(at)].children) CHECK_FALSE(std::ranges::binary_search(tree.vertices(c), v));
    }
  }
}

TEST_CASE("the edges on a path between two blocks, a loop on the way included") {
  // 0 → 1 → 2 → 4, with 2 ⇄ 3 a loop on the way and 1 → 5 off it.
  Digraph g(6);
  const EdgeId e01 = g.add_edge(0, 1), e12 = g.add_edge(1, 2), e24 = g.add_edge(2, 4), e23 = g.add_edge(2, 3), e32 = g.add_edge(3, 2);
  g.add_edge(1, 5);
  CHECK(edges_between(g, 0, 4) == std::vector<EdgeId>{e01, e12, e24, e23, e32});
  CHECK(edges_between(g, 4, 0).empty());
  CHECK(reverse_postorder(g, std::vector<Vertex>{0}) == std::vector<Vertex>{0, 1, 5, 2, 3, 4});
}

namespace {

LayoutInput sized(const Digraph& g, Random& r) {
  LayoutInput in;
  in.graph = &g;
  for (Vertex v = 0; v < g.size(); ++v) in.sizes.push_back({40.0 + r.next(200), 20.0 + 14.0 * r.next(12)});
  for (EdgeId e = 0; e < g.edge_count(); ++e) in.edges.push_back({static_cast<int>(r.next(3)), r.next(2) == 0});
  return in;
}

}  // namespace

TEST_CASE("a layered layout overlaps nothing, routes through no vertex, and is repeatable") {
  for (std::uint64_t seed = 1; seed <= 200; ++seed) {
    Random r(seed);
    const std::uint32_t n = 1 + r.next(60);
    const Digraph g = random_graph(r, n, r.next(2 * n));
    const LayoutInput in = sized(g, r);
    const bool structured = seed % 4 != 0;
    LayeredOptions options;
    options.structured = structured;
    options.concentrate = seed % 3 != 0;
    options.regions = seed % 2 == 0;
    auto layout = layered(in, options);
    REQUIRE(layout);
    INFO("seed " << seed);
    const LayoutQuality q = measure(in, *layout);
    CHECK(q.overlapping_vertices == 0);
    CHECK(q.edges_through_vertices == 0);
    for (EdgeId e = 0; e < g.edge_count(); ++e) {
      const std::vector<Point>& p = layout->routes[e].points;
      REQUIRE(p.size() >= 2);
      for (std::size_t i = 0; i + 1 < p.size(); ++i) CHECK((p[i].x == p[i + 1].x || p[i].y == p[i + 1].y));
      // From the source's bottom border to the target's top border.
      const Edge& edge = g.edge(e);
      const Point from = layout->positions[edge.from], to = layout->positions[edge.to];
      CHECK(p.front().y == doctest::Approx(from.y + in.sizes[edge.from].h));
      CHECK(p.front().x >= from.x - 1e-9);
      CHECK(p.front().x <= from.x + in.sizes[edge.from].w + 1e-9);
      CHECK(p.back().y == doctest::Approx(to.y));
      CHECK(p.back().x >= to.x - 1e-9);
      CHECK(p.back().x <= to.x + in.sizes[edge.to].w + 1e-9);
      // Forward edges go down a layer at least; back edges are the others.
      if (!layout->routes[e].back) CHECK(layout->layers[edge.to] > layout->layers[edge.from]);
    }
    auto again = layered(in, options);
    REQUIRE(again);
    CHECK(again->positions == layout->positions);
  }
}

TEST_CASE("the structured layout: back edges by dominance, a loop's exits below it, ports kept apart") {
  // 0 → 1; the loop 1 → 2 → 3 → 1, left from its header 1 → 4.
  Digraph g(5);
  g.add_edge(0, 1);
  g.add_edge(1, 2);
  g.add_edge(2, 3);
  const EdgeId back = g.add_edge(3, 1);
  g.add_edge(1, 4);
  LayoutInput in;
  in.graph = &g;
  in.sizes.assign(5, Size{80, 30});
  auto layout = layered(in);
  REQUIRE(layout);
  CHECK(layout->routes[back].back);
  CHECK(layout->layers[4] > layout->layers[3]);
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    if (e != back) CHECK_FALSE(layout->routes[e].back);
  }

  // An if/else: the fall-through (port 0) to the left of the taken edge (port 1).
  Digraph d(4);
  const EdgeId fall = d.add_edge(0, 2);
  const EdgeId taken = d.add_edge(0, 1);
  d.add_edge(1, 3);
  d.add_edge(2, 3);
  LayoutInput branch;
  branch.graph = &d;
  branch.sizes.assign(4, Size{80, 30});
  branch.edges.resize(4);
  branch.edges[fall] = {0, true};
  branch.edges[taken] = {1, false};
  auto b = layered(branch);
  REQUIRE(b);
  CHECK(b->positions[2].x < b->positions[1].x);
  CHECK(b->routes[fall].points.front().x < b->routes[taken].points.front().x);
}

TEST_CASE("a layout can be canceled") {
  Random r(7);
  const Digraph g = random_graph(r, 200, 300);
  const LayoutInput in = sized(g, r);
  std::atomic<bool> cancel{true};
  auto layout = layered(in, {}, &cancel);
  REQUIRE_FALSE(layout);
  CHECK(layout.error().code == geryon::Errc::Canceled);
}

TEST_CASE("tiers: each level under the last, one stem from a vertex, nothing overlapping, no edge through a vertex") {
  for (std::uint64_t seed = 1; seed <= 100; ++seed) {
    Random r(seed);
    // What a function calls and what that calls, some of it called from further up as well.
    std::vector<int> levels{0};
    std::vector<std::pair<Vertex, Vertex>> calls;
    std::vector<Vertex> last{0};
    const int deep = 1 + static_cast<int>(r.next(4));
    for (int level = 1; level <= deep; ++level) {
      std::vector<Vertex> now;
      for (std::uint32_t i = 0, n = 1 + r.next(level == 1 ? 80 : 30); i < n; ++i) {
        const auto v = static_cast<Vertex>(levels.size());
        levels.push_back(level);
        calls.emplace_back(last[r.next(static_cast<std::uint32_t>(last.size()))], v);
        now.push_back(v);
      }
      last = now;
    }
    for (std::uint32_t i = 0, n = r.next(12); i < n; ++i) {
      const Vertex a = r.next(static_cast<std::uint32_t>(levels.size())), b = r.next(static_cast<std::uint32_t>(levels.size()));
      if (levels[a] < levels[b]) calls.emplace_back(a, b);
    }
    Digraph g(static_cast<std::uint32_t>(levels.size()));
    for (const auto& [a, b] : calls) g.add_edge(a, b);
    const LayoutInput in = sized(g, r);
    auto layout = tiers(in, levels);
    REQUIRE(layout);
    INFO("seed " << seed);
    const LayoutQuality q = measure(in, *layout);
    CHECK(q.overlapping_vertices == 0);
    CHECK(q.edges_through_vertices == 0);
    std::map<Vertex, Point> stems;
    for (EdgeId e = 0; e < g.edge_count(); ++e) {
      const std::vector<Point>& p = layout->routes[e].points;
      REQUIRE(p.size() >= 2);
      for (std::size_t i = 0; i + 1 < p.size(); ++i) CHECK((p[i].x == p[i + 1].x || p[i].y == p[i + 1].y));
      const Edge& edge = g.edge(e);
      const Point from = layout->positions[edge.from], to = layout->positions[edge.to];
      // All of a vertex's edges leave from one place on its bottom, down.
      CHECK(stems.try_emplace(edge.from, p.front()).first->second == p.front());
      CHECK(p.front().x > from.x);
      CHECK(p.front().x < from.x + in.sizes[edge.from].w);
      CHECK(p.front().y == doctest::Approx(from.y + in.sizes[edge.from].h));
      CHECK(p[1].y > p[0].y);
      CHECK(p.back().y == doctest::Approx(to.y));
      CHECK(p.back().x >= to.x - 1e-9);
      CHECK(p.back().x <= to.x + in.sizes[edge.to].w + 1e-9);
      CHECK(to.y > from.y + in.sizes[edge.from].h);
    }
  }
}

TEST_CASE("tiers: a level of a hundred is in rows, one of twelve in one") {
  const auto rows_of = [](Vertex callees) {
    Digraph g(callees + 1);
    std::vector<int> levels(callees + 1, 1);
    levels[0] = 0;
    for (Vertex v = 1; v <= callees; ++v) g.add_edge(0, v);
    LayoutInput in;
    in.graph = &g;
    in.sizes.assign(callees + 1, Size{160, 40});
    auto layout = tiers(in, levels);
    REQUIRE(layout);
    std::map<double, int> rows;
    for (Vertex v = 1; v <= callees; ++v) ++rows[layout->positions[v].y];
    for (const auto& [y, count] : rows) CHECK(count <= 12);
    return rows.size();
  };
  CHECK(rows_of(12) == 1);
  CHECK(rows_of(13) == 2);
  CHECK(rows_of(98) == 9);
  std::atomic<bool> cancel{true};
  Digraph g(2);
  g.add_edge(0, 1);
  LayoutInput in;
  in.graph = &g;
  in.sizes.assign(2, Size{80, 30});
  auto stopped = tiers(in, {0, 1}, {}, &cancel);
  REQUIRE_FALSE(stopped);
  CHECK(stopped.error().code == geryon::Errc::Canceled);
}

TEST_CASE("layered with a row's length: a longer layer is in rows, round a cycle too, and what isn't joined is under the rest") {
  LayeredOptions options;
  options.structured = false;
  options.regions = false;
  options.row = 12;
  // A program's calls: many that nothing calls, some that call each other or themselves, some alone.
  for (std::uint64_t seed = 1; seed <= 60; ++seed) {
    Random r(seed);
    const bool hub = seed % 2 == 0;  // one calls them all
    const Vertex roots = hub ? 1 : 40 + r.next(30), callees = 60 + r.next(60), alone = r.next(30);
    Digraph g(roots + callees + alone);
    for (Vertex v = roots; v < roots + callees; ++v) g.add_edge(hub ? 0 : r.next(v), v);
    for (std::uint32_t i = 0, n = r.next(30); i < n; ++i) g.add_edge(r.next(roots + callees), r.next(roots + callees));
    const LayoutInput in = sized(g, r);
    auto layout = layered(in, options);
    REQUIRE(layout);
    INFO("seed " << seed);
    const LayoutQuality q = measure(in, *layout);
    CHECK(q.overlapping_vertices == 0);
    CHECK(q.edges_through_vertices == 0);
    std::map<double, int> rows;
    double lowest_joined = 0, highest_alone = std::numeric_limits<double>::max();
    for (Vertex v = 0; v < g.size(); ++v) {
      const double y = layout->positions[v].y;
      ++rows[y];
      const bool joined = std::ranges::any_of(g.edges(), [&](const Edge& e) { return e.from != e.to && (e.from == v || e.to == v); });
      if (joined) lowest_joined = std::max(lowest_joined, y);
      if (!joined) highest_alone = std::min(highest_alone, y);
    }
    for (const auto& [y, count] : rows) CHECK(count <= 12);
    CHECK(lowest_joined < highest_alone);
    for (EdgeId e = 0; e < g.edge_count(); ++e) {
      // From its source's side to its target's, whichever way it goes; all of it in the drawing.
      const std::vector<Point>& p = layout->routes[e].points;
      REQUIRE(p.size() >= 2);
      const auto on = [&](Vertex v, const Point& at) {
        const Point from = layout->positions[v];
        const Size size = in.sizes[v];
        return at.x >= from.x - 1e-9 && at.x <= from.x + size.w + 1e-9 && at.y >= from.y - 1e-9 && at.y <= from.y + size.h + 1e-9;
      };
      CHECK(on(g.edge(e).from, p.front()));
      CHECK(on(g.edge(e).to, p.back()));
      CHECK(layout->routes[e].back == (p.front().y >= p.back().y || g.edge(e).from == g.edge(e).to));
      for (const Point& at : p) {
        CHECK(at.x >= layout->bounds.x - 1e-9);
        CHECK(at.x <= layout->bounds.right() + 1e-9);
        CHECK(at.y <= layout->bounds.bottom() + 1e-9);
      }
    }
  }
  // What fits its rows is laid out as without them.
  Random r(7);
  const Digraph chain = [] {
    Digraph g(10);
    for (Vertex v = 1; v < 10; ++v) g.add_edge(v / 2, v);
    return g;
  }();
  const LayoutInput in = sized(chain, r);
  auto rows = layered(in, options);
  options.row = 0;
  auto plain = layered(in, options);
  REQUIRE(rows);
  REQUIRE(plain);
  CHECK(rows->positions == plain->positions);
}

TEST_CASE("edges into one block share a column: early returns come down one line") {
  // A chain 0 → 1 → … → 7 → 8 (the exit), and 1, 2, 3 and 4 each leaving early for the exit.
  Digraph g(9);
  for (Vertex v = 0; v < 8; ++v) g.add_edge(v, v + 1);
  for (Vertex v = 1; v <= 4; ++v) g.add_edge(v, 8);
  LayoutInput in;
  in.graph = &g;
  in.sizes.assign(9, Size{80, 30});
  LayeredOptions apart;
  apart.concentrate = false;
  auto separate = layered(in, apart);
  auto shared = layered(in);
  REQUIRE(separate);
  REQUIRE(shared);
  CHECK(separate->dummies == 3 + 4 + 5 + 6);
  CHECK(shared->dummies == 6);
  const LayoutQuality q = measure(in, *shared);
  CHECK(q.edges_through_vertices == 0);
  CHECK(q.overlapping_vertices == 0);
  // The early returns all come into the exit at one point, down one column.
  const Point end = shared->routes[8].points.back();
  for (EdgeId e = 9; e < 12; ++e) CHECK(shared->routes[e].points.back() == end);
  CHECK(shared->routes[9].points[shared->routes[9].points.size() - 2].x == shared->routes[11].points[shared->routes[11].points.size() - 2].x);
}

namespace {

/// Code after `at`: one to three of straight code, if/then, if/else, while, do/while and a
/// switch, nested at random while `budget` lasts. Returns where the code ends.
Vertex grow(Digraph& g, Random& r, Vertex at, int& budget, int depth) {
  const std::uint32_t parts = 1 + r.next(3);
  for (std::uint32_t i = 0; i < parts && budget > 0; ++i) {
    --budget;
    const std::uint32_t kind = depth > 5 ? 0 : r.next(6);
    if (kind == 0) {
      const Vertex v = g.add_vertex();
      g.add_edge(at, v);
      at = v;
    } else if (kind == 1 || kind == 2) {
      const Vertex a = g.add_vertex();
      g.add_edge(at, a);
      const Vertex a_end = grow(g, r, a, budget, depth + 1);
      Vertex b_end = at;
      if (kind == 2) {
        const Vertex b = g.add_vertex();
        g.add_edge(at, b);
        b_end = grow(g, r, b, budget, depth + 1);
      }
      const Vertex join = g.add_vertex();
      g.add_edge(a_end, join);
      g.add_edge(b_end, join);
      at = join;
    } else if (kind == 3) {
      const Vertex head = g.add_vertex(), body = g.add_vertex();
      g.add_edge(at, head);
      g.add_edge(head, body);
      g.add_edge(grow(g, r, body, budget, depth + 1), head);
      const Vertex out = g.add_vertex();
      g.add_edge(head, out);
      at = out;
    } else if (kind == 4) {
      const Vertex body = g.add_vertex();
      g.add_edge(at, body);
      const Vertex latch = grow(g, r, body, budget, depth + 1);
      g.add_edge(latch, body);
      const Vertex out = g.add_vertex();
      g.add_edge(latch, out);
      at = out;
    } else {
      std::vector<Vertex> ends;
      for (int c = 0; c < 3; ++c) {
        const Vertex v = g.add_vertex();
        g.add_edge(at, v);
        ends.push_back(grow(g, r, v, budget, depth + 1));
      }
      const Vertex join = g.add_vertex();
      for (Vertex e : ends) g.add_edge(e, join);
      at = join;
    }
  }
  return at;
}

/// A structured function from vertex 0, with now and then an early return or a goto, which
/// break the regions they cross.
Digraph structured_graph(Random& r, int budget) {
  Digraph g(1);
  const Vertex last = grow(g, r, 0, budget, 0);
  const auto n = static_cast<std::uint32_t>(g.size());
  const std::uint32_t jumps = r.next(3);
  for (std::uint32_t i = 0; i < jumps; ++i) g.add_edge(r.next(n), r.next(2) == 0 ? last : r.next(n));
  return g;
}

Rect rect_at(const Layout& l, const LayoutInput& in, Vertex v) { return {l.positions[v].x, l.positions[v].y, in.sizes[v].w, in.sizes[v].h}; }

/// Whether two rectangles share some of their insides.
bool overlap(const Rect& a, const Rect& b) {
  constexpr double e = 1e-6;
  return std::max(a.x, b.x) < std::min(a.right(), b.right()) - e && std::max(a.y, b.y) < std::min(a.bottom(), b.bottom()) - e;
}

/// Whether a horizontal or vertical segment passes through a rectangle's inside.
bool crosses(const Rect& r, Point p, Point q) {
  constexpr double e = 1e-6;
  const double x0 = std::min(p.x, q.x), x1 = std::max(p.x, q.x), y0 = std::min(p.y, q.y), y1 = std::max(p.y, q.y);
  if (x0 == x1) return r.x + e < x0 && x0 < r.right() - e && std::max(r.y, y0) < std::min(r.bottom(), y1) - e;
  return r.y + e < y0 && y0 < r.bottom() - e && std::max(r.x, x0) < std::min(r.right(), x1) - e;
}

/// Every route square, from its source's bottom border to its target's top, forward edges down.
void check_routes(const Digraph& g, const LayoutInput& in, const Layout& layout) {
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    const std::vector<Point>& p = layout.routes[e].points;
    REQUIRE(p.size() >= 2);
    for (std::size_t i = 0; i + 1 < p.size(); ++i) CHECK((p[i].x == p[i + 1].x || p[i].y == p[i + 1].y));
    const Edge& edge = g.edge(e);
    const Point from = layout.positions[edge.from], to = layout.positions[edge.to];
    CHECK(p.front().y == doctest::Approx(from.y + in.sizes[edge.from].h));
    CHECK(p.front().x >= from.x - 1e-9);
    CHECK(p.front().x <= from.x + in.sizes[edge.from].w + 1e-9);
    CHECK(p.back().y == doctest::Approx(to.y));
    CHECK(p.back().x >= to.x - 1e-9);
    CHECK(p.back().x <= to.x + in.sizes[edge.to].w + 1e-9);
    if (!layout.routes[e].back) CHECK(layout.layers[edge.to] > layout.layers[edge.from]);
  }
}

}  // namespace

TEST_CASE("the region layout keeps each region in a box of its own, back edges too, and the layered layout's promises") {
  int boxes = 0;
  for (std::uint64_t seed = 1; seed <= 200; ++seed) {
    Random r(seed);
    // Mostly structured code, now and then any graph at all.
    const Digraph g = seed % 5 == 0 ? random_graph(r, 1 + r.next(60), r.next(60)) : structured_graph(r, 1 + static_cast<int>(r.next(30)));
    const auto n = static_cast<std::uint32_t>(g.size());
    const LayoutInput in = sized(g, r);
    LayeredOptions options;
    options.regions = true;
    options.structured = seed % 4 != 0;
    options.concentrate = seed % 3 != 0;
    options.sliding = seed % 2 == 0;
    auto layout = layered(in, options);
    REQUIRE(layout);
    INFO("seed " << seed);
    const LayoutQuality q = measure(in, *layout);
    CHECK(q.overlapping_vertices == 0);
    CHECK(q.edges_through_vertices == 0);
    check_routes(g, in, *layout);
    auto again = layered(in, options);
    REQUIRE(again);
    CHECK(again->positions == layout->positions);
    for (EdgeId e = 0; e < g.edge_count(); ++e) CHECK(again->routes[e].points == layout->routes[e].points);
    // Each region of two vertices or more: what's drawn of it (its vertices, and its edges,
    // back edges included) is in a box nothing else enters but its entry and exit edges.
    const RegionTree tree = program_structure_tree(g, std::vector<Vertex>{0});
    for (std::size_t i = 1; i < tree.regions.size(); ++i) {
      if (tree.regions[i].size < 2) continue;
      ++boxes;
      std::vector<char> in_it(n, 0);
      for (Vertex v : tree.vertices(static_cast<int>(i))) in_it[v] = 1;
      double x0 = 1e300, y0 = 1e300, x1 = -1e300, y1 = -1e300;
      const auto take = [&](double x, double y) {
        x0 = std::min(x0, x), y0 = std::min(y0, y), x1 = std::max(x1, x), y1 = std::max(y1, y);
      };
      for (Vertex v = 0; v < n; ++v) {
        if (!in_it[v]) continue;
        take(layout->positions[v].x, layout->positions[v].y);
        take(layout->positions[v].x + in.sizes[v].w, layout->positions[v].y + in.sizes[v].h);
      }
      for (EdgeId e = 0; e < g.edge_count(); ++e) {
        if (in_it[g.edge(e).from] && in_it[g.edge(e).to]) {
          for (const Point& p : layout->routes[e].points) take(p.x, p.y);
        }
      }
      const Rect box{x0, y0, x1 - x0, y1 - y0};
      INFO("region " << i);
      for (Vertex v = 0; v < n; ++v) {
        if (!in_it[v]) CHECK_FALSE(overlap(box, rect_at(*layout, in, v)));
      }
      for (EdgeId e = 0; e < g.edge_count(); ++e) {
        if (in_it[g.edge(e).from] || in_it[g.edge(e).to]) continue;
        const std::vector<Point>& p = layout->routes[e].points;
        for (std::size_t k = 0; k + 1 < p.size(); ++k) CHECK_FALSE(crosses(box, p[k], p[k + 1]));
      }
    }
  }
  CHECK(boxes > 500);

  // Canceled without regions too (with them, as by default, the test above).
  Random r(7);
  const Digraph g = random_graph(r, 200, 300);
  const LayoutInput in = sized(g, r);
  std::atomic<bool> cancel{true};
  LayeredOptions options;
  options.regions = false;
  auto layout = layered(in, options, &cancel);
  REQUIRE_FALSE(layout);
  CHECK(layout.error().code == geryon::Errc::Canceled);
}

TEST_CASE("folding a region into one vertex moves the rest of the region layout without re-flowing it") {
  int folds = 0;
  for (std::uint64_t seed = 1; seed <= 80; ++seed) {
    Random r(seed);
    const Digraph g = seed % 8 == 0 ? random_graph(r, 4 + r.next(40), r.next(30)) : structured_graph(r, 2 + static_cast<int>(r.next(16)));
    const auto n = static_cast<std::uint32_t>(g.size());
    LayoutInput in = sized(g, r);
    in.roots = {0};
    LayeredOptions options;
    options.regions = true;
    options.structured = seed % 5 != 0;
    auto before = layered(in, options);
    REQUIRE(before);
    const RegionTree tree = program_structure_tree(g, in.roots);
    for (std::size_t c = 1; c < tree.regions.size(); ++c) {
      if (tree.regions[c].size < 2) continue;
      // The graph with region c folded: its vertices one, in the place of its first, as the
      // function graph draws a fold; the edges inside it gone.
      const std::vector<Vertex> folded = tree.vertices(static_cast<int>(c));
      std::vector<char> inside(n, 0);
      for (Vertex v : folded) inside[v] = 1;
      std::vector<Vertex> renumber(n);
      Vertex next = 0;
      for (Vertex v = 0; v < n; ++v) renumber[v] = !inside[v] || v == folded.front() ? next++ : kNoVertex;
      for (Vertex v : folded) renumber[v] = renumber[folded.front()];
      Digraph h(next);
      LayoutInput fin;
      fin.graph = &h;
      fin.sizes.assign(next, Size{});
      for (Vertex v = 0; v < n; ++v) fin.sizes[renumber[v]] = inside[v] ? Size{120, 40} : in.sizes[v];
      for (EdgeId e = 0; e < g.edge_count(); ++e) {
        if (inside[g.edge(e).from] && inside[g.edge(e).to]) continue;
        h.add_edge(renumber[g.edge(e).from], renumber[g.edge(e).to]);
        fin.edges.push_back(in.edges[e]);
      }
      fin.roots = {renumber[0]};
      auto after = layered(fin, options);
      REQUIRE(after);
      ++folds;
      INFO("seed " << seed << " folding region " << c);
      CHECK(measure(fin, *after).overlapping_vertices == 0);
      CHECK(measure(fin, *after).edges_through_vertices == 0);
      // Every region apart from the fold is drawn as it was, moved.
      for (std::size_t d = 1; d < tree.regions.size(); ++d) {
        const std::vector<Vertex> other = tree.vertices(static_cast<int>(d));
        if (tree.within(static_cast<int>(c), static_cast<int>(d)) || inside[other.front()]) continue;
        const Vertex a = other.front();
        const double dx = after->positions[renumber[a]].x - before->positions[a].x, dy = after->positions[renumber[a]].y - before->positions[a].y;
        for (Vertex v : other) {
          CHECK(after->positions[renumber[v]].x - before->positions[v].x == doctest::Approx(dx));
          CHECK(after->positions[renumber[v]].y - before->positions[v].y == doctest::Approx(dy));
        }
      }
      // Side by side stays side by side in the same order, and one above another stays so.
      for (Vertex u = 0; u < n; ++u) {
        for (Vertex v = 0; v < n; ++v) {
          if (u == v || inside[u] || inside[v]) continue;
          const Rect a = rect_at(*before, in, u), b = rect_at(*before, in, v);
          const Rect a2 = rect_at(*after, fin, renumber[u]), b2 = rect_at(*after, fin, renumber[v]);
          const bool rows = std::max(a.y, b.y) < std::min(a.bottom(), b.bottom()), columns = std::max(a.x, b.x) < std::min(a.right(), b.right());
          if (rows && a.right() <= b.x + 1e-6) CHECK(a2.right() <= b2.x + 1e-6);
          if (columns && a.bottom() <= b.y + 1e-6) CHECK(a2.bottom() <= b2.y + 1e-6);
        }
      }
    }
  }
  CHECK(folds > 150);
}

TEST_CASE("sliding moves a vertex along a long edge to where its height costs least") {
  // 0 branches to the chain 1 → 2 → 3 and to 4, which joins it at 5: 4 → 5 spans two layers.
  // 4 is as tall as 2, the tall one of the chain, so beside 2 it costs nothing.
  Digraph g(6);
  g.add_edge(0, 1);
  g.add_edge(0, 4);
  g.add_edge(1, 2);
  g.add_edge(2, 3);
  g.add_edge(3, 5);
  g.add_edge(4, 5);
  LayoutInput in;
  in.graph = &g;
  in.sizes = {{80, 30}, {80, 20}, {80, 120}, {80, 20}, {80, 120}, {80, 30}};
  auto plain = layered(in);
  LayeredOptions options;
  options.sliding = true;
  auto slid = layered(in, options);
  REQUIRE(plain);
  REQUIRE(slid);
  CHECK(plain->layers[4] == plain->layers[1]);
  CHECK(slid->layers[4] == slid->layers[2]);
  // Layer 1 goes from 120 high to 20; the edges' tracks take a little of that back.
  CHECK(slid->bounds.h < plain->bounds.h - 60);
  CHECK(measure(in, *slid).edges_through_vertices == 0);
  // A vertex as short as its neighbors stays where it was.
  in.sizes[4] = {80, 20};
  auto stays = layered(in, options);
  REQUIRE(stays);
  CHECK(stays->layers[4] == stays->layers[1]);
}

namespace {

/// A graph with every awkward character in its ids, names and attributes, laid out.
AttributedGraph awkward(Layout& layout, std::vector<Size>& sizes) {
  AttributedGraph g;
  g.name = "a \"graph\" <of> & things";
  g.type = "Test Graph";
  const Vertex a = g.add_vertex("ram:00401000", "main");
  const Vertex b = g.add_vertex("id, with \"quotes\"", "line one\nline two");
  const Vertex c = g.add_vertex("<&>", "it's <&> fine");
  g.vertices[a].set("VertexType", "Entry");
  g.vertices[b].set("Comment", "a,b;c");
  const EdgeId ab = g.add_edge(a, b);
  g.edges[ab].set("EdgeType", "Fall-Through");
  g.add_edge(b, c);
  g.add_edge(c, a);
  g.add_edge(a, c);
  LayoutInput in;
  in.graph = &g.graph;
  sizes.assign(3, Size{60, 20});
  in.sizes = sizes;
  layout = *layered(in);
  return g;
}

/// Our DOT read back: each vertex's attributes, and each edge's ends and attributes.
struct Dot {
  std::map<std::string, std::map<std::string, std::string>> vertices;
  std::vector<std::pair<std::string, std::string>> edges;
};
Dot read_dot(const std::string& text) {
  Dot d;
  std::size_t i = 0;
  const auto skip = [&] {
    while (i < text.size() && (text[i] == ' ' || text[i] == '\n' || text[i] == ',' || text[i] == ';')) ++i;
  };
  const auto token = [&]() -> std::string {
    skip();
    std::string out;
    if (i < text.size() && text[i] == '"') {
      for (++i; i < text.size() && text[i] != '"'; ++i) {
        if (text[i] == '\\') ++i;
        out += text[i];
      }
      ++i;
      return out;
    }
    while (i < text.size() && std::string(" \n,;=[]{}\"").find(text[i]) == std::string::npos) out += text[i++];
    if (out.empty() && i < text.size()) out += text[i++];
    return out;
  };
  REQUIRE(token() == "digraph");
  (void)token();
  REQUIRE(token() == "{");
  for (;;) {
    const std::string first = token();
    if (first == "}") break;
    std::map<std::string, std::string> attrs;
    std::string second;
    std::size_t at = i;
    if (token() == "->") {
      second = token();
      d.edges.emplace_back(first, second);
    } else {
      i = at;
    }
    if (token() == "[") {
      for (;;) {
        const std::string k = token();
        if (k == "]") break;
        REQUIRE(token() == "=");
        attrs[k] = token();
      }
    }
    if (second.empty()) d.vertices[first] = attrs;
  }
  return d;
}

/// Every tag closed in order, nothing left unescaped between them.
void well_formed(const std::string& xml_text) {
  std::vector<std::string> open;
  const std::regex tag(R"(<(/?)([A-Za-z_:][-A-Za-z0-9_:.]*)[^>]*?(/?)>)");
  // After the declaration.
  std::size_t last = xml_text.starts_with("<?xml") ? xml_text.find("?>") + 2 : 0;
  for (auto it = std::sregex_iterator(xml_text.begin() + static_cast<std::ptrdiff_t>(last), xml_text.end(), tag); it != std::sregex_iterator(); ++it) {
    const std::size_t start = static_cast<std::size_t>(it->position()) + (xml_text.starts_with("<?xml") ? xml_text.find("?>") + 2 : 0);
    const std::string between = xml_text.substr(last, start - last);
    CHECK(between.find('<') == std::string::npos);
    last = start + static_cast<std::size_t>(it->length());
    const std::string name = (*it)[2];
    if (name == "xml") continue;
    if ((*it)[1] == "/") {
      REQUIRE_FALSE(open.empty());
      CHECK(open.back() == name);
      open.pop_back();
    } else if ((*it)[3] != "/") {
      open.push_back(name);
    }
  }
  CHECK(open.empty());
}

}  // namespace

TEST_CASE("graphs written in every format keep their vertices, edges and attributes") {
  Layout layout;
  std::vector<Size> sizes;
  const AttributedGraph g = awkward(layout, sizes);
  CHECK(formats().size() == 13);
  for (const FormatInfo& f : formats()) {
    INFO(std::string(f.id));
    CHECK(format_by_id(f.id) == f.format);
    CHECK_FALSE(write(g, f.format, &layout, &sizes).empty());
  }
  // JSON, as JGraphT writes it.
  auto json = nlohmann::json::parse(write(g, Format::Json));
  REQUIRE(json["nodes"].size() == 3);
  CHECK(json["nodes"][1]["id"] == "id, with \"quotes\"");
  CHECK(json["nodes"][1]["Name"] == "line one\nline two");
  CHECK(json["edges"][0]["EdgeType"] == "Fall-Through");
  CHECK(json["edges"].size() == 4);
  // Geryon's own keeps the layout.
  auto own = nlohmann::json::parse(write(g, Format::GeryonJson, &layout, &sizes));
  CHECK(own["type"] == "Test Graph");
  CHECK(own["vertices"][2]["attributes"]["Name"] == "it's <&> fine");
  CHECK(own["vertices"][0]["x"] == doctest::Approx(layout.positions[0].x));
  CHECK(own["edges"][2]["back"] == layout.routes[2].back);
  CHECK(own["edges"][0]["points"].size() == layout.routes[0].points.size());
  // Cytoscape's, with positions.
  auto cy = nlohmann::json::parse(write(g, Format::CytoscapeJson, &layout, &sizes));
  CHECK(cy["elements"]["nodes"][0]["position"]["x"] == doctest::Approx(layout.positions[0].x + 30));
  // DOT read back.
  const Dot dot = read_dot(write(g, Format::Dot, &layout, &sizes));
  REQUIRE(dot.vertices.size() == 3);
  CHECK(dot.vertices.at("id, with \"quotes\"").at("label") == "line one line two");
  CHECK(dot.vertices.at("ram:00401000").at("VertexType") == "Entry");
  CHECK(dot.vertices.at("<&>").contains("pos"));
  CHECK(dot.edges.size() == 4);
  CHECK(dot.edges[2] == std::pair<std::string, std::string>("<&>", "ram:00401000"));
  // The XML formats are well formed, their text escaped.
  for (Format f : {Format::GraphMl, Format::Gexf}) {
    const std::string text = write(g, f, &layout, &sizes);
    well_formed(text);
    CHECK(text.find("&lt;&amp;&gt;") != std::string::npos);
  }
  // DIMACS and the matrix number vertices from 1, as their readers need.
  const std::string dimacs = write(g, Format::Dimacs);
  CHECK(dimacs.find("p edge 3 4\n") != std::string::npos);
  CHECK(dimacs.find("e 3 1\n") != std::string::npos);
  CHECK(write(g, Format::Matrix).find("\n3 3 4\n") != std::string::npos);
  // CSV quotes what needs quoting.
  CHECK(write(g, Format::CsvEdges).find("ram:00401000,\"id, with \"\"quotes\"\"\"\n") == 0);
  // Mermaid: quotes as entities, line breaks as <br/>.
  const std::string mermaid = write(g, Format::Mermaid);
  CHECK(mermaid.find("n1[\"line one<br/>line two\"]") != std::string::npos);
  CHECK(mermaid.find("n0 -->|\"Fall-Through\"| n1") != std::string::npos);
}

TEST_CASE("every arrangement overlaps nothing and is repeatable; a tree's parents sit over their children") {
  for (const ArrangementInfo& info : arrangements()) {
    for (std::uint64_t seed = 1; seed <= 25; ++seed) {
      Random r(seed * 31 + static_cast<std::uint64_t>(info.arrangement));
      const std::uint32_t n = 1 + r.next(80);
      const Digraph g = random_graph(r, n, r.next(n));
      const LayoutInput in = sized(g, r);
      auto layout = arrange(in, info.arrangement);
      REQUIRE(layout);
      INFO(std::string(info.id) << " seed " << seed << " n " << n);
      const LayoutQuality q = measure(in, *layout);
      CHECK(q.overlapping_vertices == 0);
      for (const Point& p : layout->positions) CHECK((std::isfinite(p.x) && std::isfinite(p.y)));
      for (const EdgeRoute& route : layout->routes) CHECK(route.points.size() >= 2);
      auto again = arrange(in, info.arrangement);
      REQUIRE(again);
      CHECK(again->positions == layout->positions);
      if (info.arrangement == Arrangement::Tree || info.arrangement == Arrangement::TreeCompact) {
        for (EdgeId e = 0; e < g.edge_count(); ++e) {
          const Edge& edge = g.edge(e);
          if (layout->layers[edge.to] == layout->layers[edge.from] + 1 && !layout->routes[e].back) {
            CHECK(layout->positions[edge.from].y + in.sizes[edge.from].h < layout->positions[edge.to].y);
          }
        }
      }
    }
    CHECK(arrangement_by_id(info.id) == info.arrangement);
  }
  // Compact trees take no more room than plain ones.
  Random r(99);
  const Digraph g = random_graph(r, 120, 0);
  const LayoutInput in = sized(g, r);
  CHECK(arrange(in, Arrangement::TreeCompact)->bounds.w <= arrange(in, Arrangement::Tree)->bounds.w + 1e-6);
}

namespace {

/// Whether `p` is on the border of the rectangle at `top_left` of `size`.
bool on_border(Point p, Point top_left, Size size) {
  constexpr double eps = 1e-9;
  const double right = top_left.x + size.w, bottom = top_left.y + size.h;
  const bool within_x = p.x >= top_left.x - eps && p.x <= right + eps;
  const bool within_y = p.y >= top_left.y - eps && p.y <= bottom + eps;
  const bool on_side = std::abs(p.x - top_left.x) < eps || std::abs(p.x - right) < eps;
  const bool on_top_or_bottom = std::abs(p.y - top_left.y) < eps || std::abs(p.y - bottom) < eps;
  return (within_x && on_top_or_bottom) || (within_y && on_side);
}

/// A flow chart's vertices as Ghidra's grid has them: centered on their column's line.
double center(const Layout& layout, const LayoutInput& in, Vertex v) { return layout.positions[v].x + in.sizes[v].w / 2; }

/// A layout input of `n` blocks 80 by 30, its edges' ports and fall-throughs as given.
LayoutInput blocks(const Digraph& g, std::vector<LayoutEdge> edges) {
  LayoutInput in;
  in.graph = &g;
  in.sizes.assign(g.size(), Size{80, 30});
  in.edges = std::move(edges);
  return in;
}

}  // namespace

TEST_CASE("a flow chart overlaps nothing, routes orthogonally from border to border, and is repeatable") {
  for (std::uint64_t seed = 1; seed <= 150; ++seed) {
    Random r(seed);
    const std::uint32_t n = 1 + r.next(60);
    const Digraph g = random_graph(r, n, r.next(2 * n));
    LayoutInput in = sized(g, r);
    // Sometimes a second root, which the first may reach; half the time sizes in fractions of
    // a pixel, as text measures them.
    if (seed % 5 == 0) in.roots = {0, r.next(n)};
    if (seed % 2 == 0) {
      for (Size& s : in.sizes) s = {s.w * 1.2 + 0.4, s.h + 0.3};
    }
    for (const bool left : {false, true}) {
      FlowChartOptions options = seed % 3 == 0 ? FlowChartOptions::uncondensed() : FlowChartOptions{};
      options.left = left;
      auto layout = flow_chart(in, options);
      REQUIRE(layout);
      INFO("seed " << seed << (left ? " left" : ""));
      const LayoutQuality q = measure(in, *layout);
      CHECK(q.overlapping_vertices == 0);
      // Ghidra's router runs nothing through a vertex: a column's runs keep to rows without
      // one, and the columns are sized so runs at most touch their neighbors' vertices.
      CHECK(q.edges_through_vertices == 0);
      REQUIRE(layout->positions.size() == n);
      REQUIRE(layout->routes.size() == g.edge_count());
      // A layer is a grid row: its vertices share their top.
      std::map<int, double> tops;
      for (Vertex v = 0; v < n; ++v) {
        CHECK(layout->layers[v] >= 0);
        CHECK(tops.try_emplace(layout->layers[v], layout->positions[v].y).first->second == layout->positions[v].y);
      }
      for (EdgeId e = 0; e < g.edge_count(); ++e) {
        const std::vector<Point>& p = layout->routes[e].points;
        REQUIRE(p.size() >= 2);
        for (std::size_t i = 0; i + 1 < p.size(); ++i) CHECK((p[i].x == p[i + 1].x || p[i].y == p[i + 1].y));
        const Edge& edge = g.edge(e);
        CHECK(on_border(p.front(), layout->positions[edge.from], in.sizes[edge.from]));
        CHECK(on_border(p.back(), layout->positions[edge.to], in.sizes[edge.to]));
        // Into a vertex from above: the last run comes down onto its top, or beside it to its side.
        CHECK(p[p.size() - 2].y <= p.back().y);
        CHECK(layout->routes[e].back == (layout->layers[edge.to] <= layout->layers[edge.from]));
      }
      auto again = flow_chart(in, options);
      REQUIRE(again);
      CHECK(again->positions == layout->positions);
      for (EdgeId e = 0; e < g.edge_count(); ++e) CHECK(again->routes[e].points == layout->routes[e].points);
    }
  }
}

TEST_CASE("a flow chart puts a chain in one column, spaced as Ghidra's") {
  Digraph g(4);
  for (Vertex v = 0; v < 3; ++v) g.add_edge(v, v + 1);
  const LayoutInput in = blocks(g, {{0, true}, {0, true}, {0, true}});
  auto layout = flow_chart(in);
  REQUIRE(layout);
  // Condensed: column 1's line is the column padding (15) and half the widest vertex (40) in;
  // row 1's is a vertex row's padding (25) down, and each vertex row is a vertex (30), an edge
  // row's padding (15) and a vertex row's (25) below the one before.
  for (Vertex v = 0; v < 4; ++v) {
    CHECK(layout->positions[v] == Point{15, 25 + 70.0 * v});
    CHECK(layout->layers[v] == static_cast<int>(v));
  }
  for (EdgeId e = 0; e < 3; ++e) {
    CHECK(layout->routes[e].points == std::vector<Point>{{55, 55 + 70.0 * e}, {55, 95 + 70.0 * e}});
    CHECK_FALSE(layout->routes[e].back);
  }
  // Uncondensed: paddings of 30, 25 and 35.
  auto wide = flow_chart(in, FlowChartOptions::uncondensed());
  REQUIRE(wide);
  CHECK(wide->positions[1] == Point{30, 35 + 30 + 25 + 35});
  // Flow Chart (Left) is the same for a chain; blocks of different widths share a center line.
  LayoutInput varied = in;
  varied.sizes = {{80, 30}, {200, 50}, {40, 20}, {120, 30}};
  auto left = flow_chart(varied, {.left = true});
  REQUIRE(left);
  for (Vertex v = 0; v < 4; ++v) CHECK(center(*left, varied, v) == 115);
}

TEST_CASE("a flow chart's if/else: the fall-through left, the join under it, edges apart on their lines") {
  // 0 falls through to 1 and jumps to 2; 1 jumps over 2 to the join 3, and 2 falls into it.
  Digraph g(4);
  const EdgeId fall = g.add_edge(0, 1), taken = g.add_edge(0, 2), over = g.add_edge(1, 3), into = g.add_edge(2, 3);
  const LayoutInput in = blocks(g, {{0, true}, {1, false}, {0, false}, {0, true}});
  auto layout = flow_chart(in);
  REQUIRE(layout);
  // Ghidra's grid: 0 at column 2, 1 at column 1, 2 at column 3, and the join in the first
  // child's subtree, at column 1.
  CHECK(layout->layers == std::vector<int>{0, 1, 1, 2});
  CHECK(center(*layout, in, 1) < center(*layout, in, 0));
  CHECK(center(*layout, in, 0) < center(*layout, in, 2));
  CHECK(center(*layout, in, 3) == center(*layout, in, 1));
  // The branch's two edges leave either side of its line (offsets -1 and 1, at 5 each); the
  // straight edge into the join stays on the join's line and the other comes in beside it
  // (offset 2).
  CHECK(layout->routes[fall].points.front().x == center(*layout, in, 0) - 5);
  CHECK(layout->routes[taken].points.front().x == center(*layout, in, 0) + 5);
  CHECK(layout->routes[over].points.size() == 2);
  CHECK(layout->routes[over].points.back().x == center(*layout, in, 3));
  CHECK(layout->routes[into].points.back().x == center(*layout, in, 3) + 10);
  for (const EdgeRoute& r : layout->routes) CHECK_FALSE(r.back);

  // Flow Chart (Left): the branch over its fall-through, the join under both.
  auto left = flow_chart(in, {.left = true});
  REQUIRE(left);
  CHECK(left->layers == std::vector<int>{0, 1, 1, 2});
  CHECK(center(*left, in, 0) == center(*left, in, 1));
  CHECK(center(*left, in, 3) == center(*left, in, 1));
  CHECK(center(*left, in, 2) > center(*left, in, 0));
  CHECK(left->routes[fall].points.size() == 2);
}

TEST_CASE("a flow chart fits subtrees together like a jigsaw; Flow Chart (Left) keeps parents over first children") {
  // 0 falls through to the leaf 1 and jumps to 2, a switch to 3 (its fall-through), 4 and 5.
  Digraph g(6);
  g.add_edge(0, 1);
  g.add_edge(0, 2);
  g.add_edge(2, 3);
  g.add_edge(2, 4);
  g.add_edge(2, 5);
  const LayoutInput in = blocks(g, {{0, true}, {1, false}, {0, true}, {1, false}, {2, false}});
  auto layout = flow_chart(in);
  REQUIRE(layout);
  CHECK(layout->layers == std::vector<int>{0, 1, 1, 2, 2, 2});
  // 2's subtree shares no row with the leaf 1 but its own, so it moves no further right than
  // that row needs: 2's first child sits under 1.
  CHECK(center(*layout, in, 3) == center(*layout, in, 1));
  CHECK(center(*layout, in, 4) == center(*layout, in, 2));
  CHECK(center(*layout, in, 5) > center(*layout, in, 4));
  CHECK(center(*layout, in, 1) < center(*layout, in, 0));
  CHECK(center(*layout, in, 0) < center(*layout, in, 2));

  // Left-aligned, 2 sits over 3, so its subtree moves right of 1's column.
  auto left = flow_chart(in, {.left = true});
  REQUIRE(left);
  CHECK(left->layers == std::vector<int>{0, 1, 1, 2, 2, 2});
  CHECK(center(*left, in, 0) == center(*left, in, 1));
  CHECK(center(*left, in, 2) == center(*left, in, 3));
  CHECK(center(*left, in, 1) < center(*left, in, 2));
  CHECK(center(*left, in, 3) < center(*left, in, 4));
  CHECK(center(*left, in, 4) < center(*left, in, 5));
}

TEST_CASE("a flow chart's back edges go round the right, offset from the straight edges") {
  // 0 → 1 → 2, then 2 back to 1 (taken) or on to 3 (falling through).
  Digraph g(4);
  g.add_edge(0, 1);
  g.add_edge(1, 2);
  const EdgeId back = g.add_edge(2, 1);
  g.add_edge(2, 3);
  const LayoutInput in = blocks(g, {{0, true}, {0, true}, {1, false}, {0, true}});
  auto layout = flow_chart(in);
  REQUIRE(layout);
  CHECK(layout->layers == std::vector<int>{0, 1, 2, 3});
  for (Vertex v = 1; v < 4; ++v) CHECK(center(*layout, in, v) == center(*layout, in, 0));
  const EdgeRoute& r = layout->routes[back];
  CHECK(r.back);
  // Down from 2's bottom beside the straight edge (offset 2), right to column 2 (the padding
  // and half a block past column 1's line), up past both, left and down onto 1's top, beside
  // the straight edge there too: five segments.
  REQUIRE(r.points.size() == 6);
  const double line = center(*layout, in, 1);
  CHECK(r.points.front() == Point{line + 10, layout->positions[2].y + 30});
  CHECK(r.points[2].x == line + 55);
  CHECK(r.points[3].x == line + 55);
  CHECK(r.points[3].y < layout->positions[1].y);
  CHECK(r.points.back() == Point{line + 10, layout->positions[1].y});
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    if (e != back) CHECK(layout->routes[e].points.size() == 2);
  }

  // A self-loop: out of the bottom, round the right, into the top.
  Digraph self(1);
  self.add_edge(0, 0);
  const LayoutInput one = blocks(self, {});
  auto loop = flow_chart(one);
  REQUIRE(loop);
  const EdgeRoute& s = loop->routes[0];
  CHECK(s.back);
  REQUIRE(s.points.size() == 6);
  CHECK(s.points.front().y == loop->positions[0].y + 30);
  CHECK(s.points.back().y == loop->positions[0].y);
  CHECK(s.points[2].x > loop->positions[0].x + 80);
}

TEST_CASE("a flow chart puts separate flows and what no root reaches side by side") {
  // 0 → 1 and 2 → 3 start where nothing leads; the cycle 4 ⇄ 5 is reached from neither.
  Digraph g(6);
  g.add_edge(0, 1);
  g.add_edge(2, 3);
  g.add_edge(4, 5);
  g.add_edge(5, 4);
  const LayoutInput in = blocks(g, {});
  for (const bool left : {false, true}) {
    auto layout = flow_chart(in, {.left = left});
    REQUIRE(layout);
    CHECK(layout->layers == std::vector<int>{0, 1, 0, 1, 0, 1});
    CHECK(measure(in, *layout).overlapping_vertices == 0);
    for (Vertex v = 0; v < 6; v += 2) CHECK(center(*layout, in, v) == center(*layout, in, v + 1));
    CHECK(center(*layout, in, 0) < center(*layout, in, 2));
    CHECK(center(*layout, in, 2) < center(*layout, in, 4));
    CHECK(layout->positions[0].y == layout->positions[4].y);
  }
}

TEST_CASE("the flow charts are arrangements, can be canceled, and take big graphs") {
  Random r(11);
  const Digraph g = random_graph(r, 40, 30);
  const LayoutInput in = sized(g, r);
  CHECK(arrangement_by_id("flow-chart") == Arrangement::FlowChart);
  CHECK(arrangement_by_id("flow-chart-left") == Arrangement::FlowChartLeft);
  auto direct = flow_chart(in, {.left = true});
  auto arranged = arrange(in, Arrangement::FlowChartLeft);
  REQUIRE(direct);
  REQUIRE(arranged);
  CHECK(arranged->positions == direct->positions);
  CHECK(arrange(in, Arrangement::FlowChart)->positions == flow_chart(in)->positions);

  std::atomic<bool> cancel{true};
  auto canceled = flow_chart(in, {}, &cancel);
  REQUIRE_FALSE(canceled);
  CHECK(canceled.error().code == geryon::Errc::Canceled);
  CHECK(flow_chart(LayoutInput{}).error().code == geryon::Errc::InvalidArgument);

  // A deep function (a chain of 20,000 blocks with loops back) and a wide one.
  Digraph deep(20000);
  for (Vertex v = 1; v < 20000; ++v) deep.add_edge(v - 1, v);
  for (Vertex v = 100; v < 20000; v += 100) deep.add_edge(v, v - 50);
  LayoutInput deep_in;
  deep_in.graph = &deep;
  deep_in.sizes.assign(deep.size(), Size{100, 40});
  auto tall = flow_chart(deep_in);
  REQUIRE(tall);
  CHECK(tall->layers[19999] == 19999);
  CHECK(measure(deep_in, *tall).overlapping_vertices == 0);
  Random w(12);
  const Digraph wide = random_graph(w, 3000, 3000);
  const LayoutInput wide_in = sized(wide, w);
  auto broad = flow_chart(wide_in);
  REQUIRE(broad);
  CHECK(measure(wide_in, *broad).overlapping_vertices == 0);
}

TEST_CASE("a flow chart's outermost run beside the widest block runs along its side, not into it") {
  // A chain 0 → … → 5 and four jumps from 0 past 1, round the left in column 0 at offsets -3,
  // -1, 1 and 3. Ghidra's sizer packs the last run (x 15, the padding) against the column's
  // widest block, 1, with nothing between; in whole pixels, as Ghidra's are, the run lies on
  // the block's side. A block 238.4 wide once came out 15 + 119.2 - 119.2 = 14.99…986 from
  // the left, the run a hair inside it (bash's FUN_001b7c90 on aarch64).
  Digraph g(6);
  for (Vertex v = 0; v < 5; ++v) g.add_edge(v, v + 1);
  for (Vertex v = 2; v < 6; ++v) g.add_edge(0, v);
  LayoutInput in = blocks(g, {{0, true}, {0, true}, {0, true}, {0, true}, {0, true}, {1, false}, {1, false}, {1, false}, {1, false}});
  in.sizes[1].w = 238.4;
  for (const bool left : {false, true}) {
    auto layout = flow_chart(in, {.left = left});
    REQUIRE(layout);
    CHECK(measure(in, *layout).edges_through_vertices == 0);
    // The jump to 2 is the run nearest 1, just clear of its side.
    const std::vector<Point>& jump = layout->routes[5].points;
    REQUIRE(jump.size() == 6);
    CHECK(jump[2].x == 15);
    CHECK(jump[2].x <= layout->positions[1].x);
    CHECK(layout->positions[1].x - jump[2].x < 1);
  }
}

namespace {

/// A structure written out by hand: kinds and leaves, parents filled in.
Structure structure_of(std::vector<std::pair<Structure::Kind, std::vector<int>>> nodes, std::vector<Vertex> leaves) {
  Structure s;
  for (auto& [kind, children] : nodes) s.nodes.push_back({kind, kNoVertex, -1, children});
  for (std::size_t i = 0; i < s.nodes.size(); ++i) {
    for (const int c : s.nodes[i].children) s.nodes[static_cast<std::size_t>(c)].parent = static_cast<int>(i);
  }
  for (std::size_t i = 0, leaf = 0; i < s.nodes.size(); ++i) {
    if (s.nodes[i].kind == Structure::Kind::Copy) s.nodes[i].vertex = leaves[leaf++];
  }
  return s;
}

bool on_border(const Rect& r, Point p) {
  constexpr double e = 1e-6;
  const bool in_x = p.x >= r.x - e && p.x <= r.right() + e, in_y = p.y >= r.y - e && p.y <= r.bottom() + e;
  const bool side = std::abs(p.x - r.x) < e || std::abs(p.x - r.right()) < e;
  const bool cap = std::abs(p.y - r.y) < e || std::abs(p.y - r.bottom()) < e;
  return in_x && in_y && (side || cap);
}

Rect rect_of(const Layout& l, const std::vector<Size>& sizes, Vertex v) {
  return {l.positions[v].x, l.positions[v].y, sizes[v].w, sizes[v].h};
}

}  // namespace

TEST_CASE("nested code: the grid, the routes and the labels are Ghidra's Nested Code's") {
  using K = Structure::Kind;
  // An if/else (0 branches to 1 or 2, both to 3), as the decompiler structures it.
  Digraph g(4);
  g.add_edge(0, 1);
  g.add_edge(0, 2);
  g.add_edge(1, 3);
  g.add_edge(2, 3);
  const Structure diamond = structure_of({{K::Graph, {1}}, {K::List, {2, 6}}, {K::IfElse, {3, 4, 5}}, {K::Copy, {}}, {K::Copy, {}}, {K::Copy, {}}, {K::Copy, {}}},
                                                {0, 1, 2, 3});
  CHECK(to_text(diamond) == "graph(list(ifelse(0,1,2),3))");
  CHECK(kind_by_name("whiledo") == K::WhileDo);
  CHECK(kind_name(K::IfGoto) == "ifgoto");
  LayoutInput in;
  in.graph = &g;
  in.sizes.assign(4, Size{120, 40});
  for (const bool condensed : {true, false}) {
    for (const bool around : {false, true}) {
      NestedOptions options;
      options.condensed = condensed;
      options.route_around = around;
      auto laid = nested(in, diamond, {}, options);
      REQUIRE(laid);
      // A row each, in the tree's order; the branches one column in, the join back level.
      CHECK(laid->cells[0].row == 0);
      CHECK(laid->cells[1].row == 1);
      CHECK(laid->cells[2].row == 2);
      CHECK(laid->cells[3].row == 3);
      CHECK(laid->cells[0].column == 0);
      CHECK(laid->cells[1].column == 1);
      CHECK(laid->cells[2].column == 1);
      CHECK(laid->cells[3].column == 0);
      const Layout& l = laid->layout;
      CHECK(l.positions[1].x > l.positions[0].x);
      CHECK(l.positions[1].x == doctest::Approx(l.positions[2].x));
      CHECK(l.positions[3].x == doctest::Approx(l.positions[0].x));
      for (Vertex v = 1; v < 4; ++v) CHECK(l.positions[v].y > l.positions[v - 1].y + 40 - 1e-6);
      // Each edge from border to border, square; the edges back to the main line lighter.
      for (EdgeId e = 0; e < g.edge_count(); ++e) {
        const EdgeRoute& r = l.routes[e];
        REQUIRE(r.points.size() >= 2);
        CHECK(on_border(rect_of(l, in.sizes, g.edge(e).from), r.points.front()));
        CHECK(on_border(rect_of(l, in.sizes, g.edge(e).to), r.points.back()));
        for (std::size_t i = 0; i + 1 < r.points.size(); ++i) {
          CHECK((r.points[i].x == doctest::Approx(r.points[i + 1].x) || r.points[i].y == doctest::Approx(r.points[i + 1].y)));
        }
        CHECK_FALSE(r.back);
      }
      CHECK_FALSE(laid->dimmed[0]);
      CHECK_FALSE(laid->dimmed[1]);
      CHECK(laid->dimmed[2]);
      CHECK(laid->dimmed[3]);
      // labelEdges: each named for the structure it leaves.
      CHECK(laid->labels[0] == "If / Else");
      CHECK(laid->labels[2] == "If / Else");
      const LayoutQuality q = measure(in, l);
      CHECK(q.overlapping_vertices == 0);
    }
  }

  // A while loop: 1 tests, 2 is its body and jumps back; 3 follows. The back edge goes up the
  // loop's right, past everything in it, and is named for the loop.
  Digraph w(4);
  w.add_edge(0, 1);
  w.add_edge(1, 2);
  w.add_edge(1, 3);
  w.add_edge(2, 1);
  const Structure loop = structure_of({{K::Graph, {1}}, {K::List, {2, 3, 6}}, {K::Copy, {}}, {K::WhileDo, {4, 5}}, {K::Copy, {}}, {K::Copy, {}}, {K::Copy, {}}},
                                             {0, 1, 2, 3});
  LayoutInput win;
  win.graph = &w;
  win.sizes = {{100, 30}, {100, 30}, {160, 50}, {100, 30}};
  auto laid = nested(win, loop);
  REQUIRE(laid);
  CHECK(laid->cells[2].column == 1);
  CHECK(laid->cells[3].column == 0);
  const EdgeRoute& back = laid->layout.routes[3];
  CHECK(back.back);
  double rightmost = 0;
  for (const Point& p : back.points) rightmost = std::max(rightmost, p.x);
  CHECK(rightmost > rect_of(laid->layout, win.sizes, 2).right());
  CHECK(laid->labels[3] == "While Loop");
  CHECK_FALSE(laid->dimmed[3]);

  // Grouped: a vertex standing for blocks 1 and 2 takes block 1's cell; the rows of the rest
  // stay where they are, an empty row taking no room when condensed.
  Digraph grouped(3);
  grouped.add_edge(0, 1);
  grouped.add_edge(1, 2);
  LayoutInput gin;
  gin.graph = &grouped;
  gin.sizes.assign(3, Size{100, 30});
  auto folded = nested(gin, loop, {{0}, {1, 2}, {3}});
  REQUIRE(folded);
  CHECK(folded->cells[1].row == 1);
  CHECK(folded->cells[2].row == 3);
  CHECK(folded->layout.positions[2].y == doctest::Approx(folded->layout.positions[1].y + 30 + 25));

  // Any graph, any structure: the leaves in a list. Nothing overlaps, every edge runs border to
  // border, and the same input gives the same picture.
  Random rng(18);
  for (int round = 0; round < 120; ++round) {
    const std::uint32_t n = 2 + rng.next(40);
    const Digraph r = random_graph(rng, n, rng.next(2 * n));
    Structure flat;
    flat.nodes.push_back({K::Graph, kNoVertex, -1, {1}});
    flat.nodes.push_back({K::List, kNoVertex, 0, {}});
    for (Vertex v = 0; v < r.size(); ++v) {
      flat.nodes[1].children.push_back(static_cast<int>(flat.nodes.size()));
      flat.nodes.push_back({K::Copy, v, 1, {}});
    }
    LayoutInput rin = sized(r, rng);
    NestedOptions options;
    options.route_around = round % 2 == 1;
    auto a = nested(rin, flat, {}, options);
    auto b = nested(rin, flat, {}, options);
    REQUIRE(a);
    REQUIRE(b);
    CHECK(measure(rin, a->layout).overlapping_vertices == 0);
    for (EdgeId e = 0; e < r.edge_count(); ++e) {
      const EdgeRoute& route = a->layout.routes[e];
      REQUIRE(route.points.size() >= 2);
      CHECK(route.points == b->layout.routes[e].points);
      if (r.edge(e).from == r.edge(e).to) continue;
      CHECK(on_border(rect_of(a->layout, rin.sizes, r.edge(e).from), route.points.front()));
      CHECK(on_border(rect_of(a->layout, rin.sizes, r.edge(e).to), route.points.back()));
    }
  }

  // Canceled before it starts.
  std::atomic<bool> stop = true;
  auto canceled = nested(in, diamond, {}, {}, &stop);
  REQUIRE_FALSE(canceled);
  CHECK(canceled.error().code == geryon::Errc::Canceled);
}

namespace {

/// What's wrong with where labels are: over a vertex, an arrowhead, another edge or another label.
int labels_over_things(const std::vector<std::optional<Rect>>& labels, const std::vector<std::vector<Point>>& routes, const std::vector<Rect>& vertices, double arrow) {
  int wrong = 0;
  for (std::size_t e = 0; e < labels.size(); ++e) {
    if (!labels[e]) continue;
    for (const Rect& v : vertices) wrong += overlap(*labels[e], v) ? 1 : 0;
    for (std::size_t f = 0; f < routes.size(); ++f) {
      if (f > e && f < labels.size() && labels[f] && overlap(*labels[e], *labels[f])) ++wrong;
      if (overlap(*labels[e], arrowhead(routes[f], arrow))) ++wrong;
      if (f == e) continue;
      for (std::size_t i = 0; i + 1 < routes[f].size(); ++i) {
        const Point &a = routes[f][i], &b = routes[f][i + 1];
        if (overlap(*labels[e], {std::min(a.x, b.x) - 0.05, std::min(a.y, b.y) - 0.05, std::abs(a.x - b.x) + 0.1, std::abs(a.y - b.y) + 0.1})) ++wrong;
      }
    }
  }
  return wrong;
}

}  // namespace

TEST_CASE("edges' labels stand on stretches of their own, over nothing else") {
  Random r(20260724);
  int asked = 0, placed = 0;
  for (int round = 0; round < 120; ++round) {
    const std::uint32_t n = 4 + r.next(40);
    const Digraph g = random_graph(r, n, r.next(n));
    LayoutInput in;
    in.graph = &g;
    for (Vertex v = 0; v < n; ++v) in.sizes.push_back({60.0 + r.next(240), 40.0 + r.next(200)});
    std::vector<EdgeLabel> labels;
    for (EdgeId e = 0; e < g.edge_count(); ++e) {
      EdgeLabel label;
      label.size = {30.0 + r.next(120), 22};
      label.least = 30;
      label.at_end = g.out(g.edge(e).from).size() > 2;
      LayoutEdge edge;
      // Two ways out leave from sides of their own, more from one place, as a switch's.
      edge.port = label.at_end || g.out(g.edge(e).from).front() == e ? 0 : 1;
      (label.at_end ? edge.end_room : edge.start_room) = 29;
      labels.push_back(label);
      in.edges.push_back(edge);
    }
    const auto layout = layered(in);
    REQUIRE(layout);
    std::vector<std::vector<Point>> routes;
    for (const EdgeRoute& route : layout->routes) routes.push_back(route.points);
    std::vector<Rect> vertices;
    for (Vertex v = 0; v < n; ++v) vertices.push_back({layout->positions[v].x, layout->positions[v].y, in.sizes[v].w, in.sizes[v].h});
    const LabelOptions options;
    const auto at = place_labels(g, routes, vertices, labels, options);
    REQUIRE(at.size() == g.edge_count());
    CHECK(labels_over_things(at, routes, vertices, options.arrow) == 0);
    for (EdgeId e = 0; e < g.edge_count(); ++e) {
      if (g.edge(e).from == g.edge(e).to) continue;
      ++asked;
      placed += at[e] ? 1 : 0;
      if (at[e]) CHECK(at[e]->w >= labels[e].least);
    }
  }
  MESSAGE(placed << " of " << asked << " labels have a place");
  CHECK(placed * 10 > asked * 8);
}

TEST_CASE("a switch's cases are named at the blocks they lead to, a branch's ways where they part") {
  // 0 is a switch to 1 to 5, which leave from one port; 1 a branch to 6 and 7.
  Digraph g(8);
  LayoutInput in;
  std::vector<EdgeLabel> labels;
  for (Vertex v = 1; v <= 5; ++v) {
    g.add_edge(0, v);
    in.edges.push_back({.end_room = 29});
    labels.push_back({{50, 22}, 20, true});
  }
  for (Vertex v = 6; v <= 7; ++v) {
    g.add_edge(1, v);
    in.edges.push_back({.port = static_cast<int>(v) - 6, .start_room = 29});
    labels.push_back({{70, 22}, 20, false});
  }
  in.graph = &g;
  in.sizes.assign(8, {120, 60});
  const auto layout = layered(in);
  REQUIRE(layout);
  std::vector<std::vector<Point>> routes;
  for (const EdgeRoute& route : layout->routes) routes.push_back(route.points);
  std::vector<Rect> vertices;
  for (const Point& p : layout->positions) vertices.push_back({p.x, p.y, 120, 60});
  const auto at = place_labels(g, routes, vertices, labels);
  const auto apart = [](const Rect& a, const Rect& b) {
    return std::hypot(std::max({0.0, a.x - b.right(), b.x - a.right()}), std::max({0.0, a.y - b.bottom(), b.y - a.bottom()}));
  };
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    CAPTURE(e);
    REQUIRE(at[e]);
    CHECK(at[e]->w == labels[e].size.w);
    const Vertex own = labels[e].at_end ? g.edge(e).to : g.edge(e).from;
    for (Vertex v = 0; v < g.size(); ++v) {
      if (v != own) CHECK(apart(*at[e], vertices[own]) <= apart(*at[e], vertices[v]));
    }
  }
  // The branch's: each on the side away from the other.
  CHECK(at[5]->right() < routes[5].front().x);
  CHECK(at[6]->x > routes[6].front().x);
}
