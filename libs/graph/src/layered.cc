// The layered layout: cycles broken, ranks, crossing reduction, coordinates and
// orthogonal routing.

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <limits>
#include <map>
#include <numeric>
#include <optional>
#include <queue>
#include <tuple>
#include <set>
#include <utility>

#include "geryon/graph/analysis.hh"
#include "geryon/graph/layout.hh"
#include "geryon/graph/tiers.hh"
#include "layered_core.hh"

namespace geryon::graph {
namespace {

using detail::Canceled;

constexpr double kInf = std::numeric_limits<double>::infinity();

/// A vertex of the graph being laid out, or a dummy standing in for an edge in a layer it crosses.
struct Node {
  Vertex vertex = kNoVertex;
  EdgeId edge = kNoEdge;  ///< a dummy's edge
  int layer = 0;
  double w = 0, h = 0;
  int pos = 0;      ///< place in its layer, left to right
  int anchor = -1;  ///< a back edge's dummy beside its end: the node it must stay right of
  int trunk = -1;   ///< a dummy shared by the edges into this vertex (edge concentration)
  double x = 0;     ///< center
  [[nodiscard]] bool dummy() const { return vertex == kNoVertex; }
};

/// A link between consecutive layers, from an upper node to a lower one.
struct Link {
  int upper = 0, lower = 0;
  EdgeId edge = kNoEdge;
  int slot = 0;   ///< which of the upper node's ports it leaves from
  bool straight = false;
};

class Layered {
 public:
  Layered(const LayoutInput& input, const LayeredOptions& options, const std::atomic<bool>* cancel, Vertex sink)
      : in_(input), g_(*input.graph), o_(options), cancel_(cancel), sink_(sink < input.graph->size() ? sink : kNoVertex) {}

  Layout run() {
    roots();
    break_cycles();
    rank();
    build_nodes();
    order();
    if (o_.concentrate) concentrate();
    coordinates();
    return route();
  }

  /// Each vertex's layer, and per edge whether it goes against the flow.
  std::pair<std::vector<int>, std::vector<char>> layers() {
    roots();
    break_cycles();
    rank();
    return {rank_, back_};
  }

 private:
  void check() const {
    if (cancel_ != nullptr && cancel_->load(std::memory_order_relaxed)) throw Canceled{};
  }

  [[nodiscard]] LayoutEdge edge_info(EdgeId e) const { return e < in_.edges.size() ? in_.edges[e] : LayoutEdge{}; }

  void roots() { roots_ = detail::layout_roots(in_); }

  // A port given as an offset from a vertex's left, or a negative number for none.
  [[nodiscard]] double in_port(Vertex v) const { return v < in_.in_ports.size() ? in_.in_ports[v] : -1; }
  [[nodiscard]] double out_port(Vertex v) const { return v < in_.out_ports.size() ? in_.out_ports[v] : -1; }

  // Back edges: those whose target dominates their source; then a depth-first search in vertex
  // order breaks whatever cycles are left, from the roots and then from anything unreached.
  void break_cycles() {
    back_.assign(g_.edge_count(), 0);
    if (o_.structured) {
      dominators_.emplace(DominatorTree::build(g_, roots_));
      for (EdgeId e = 0; e < g_.edge_count(); ++e) {
        const Edge& edge = g_.edge(e);
        if (dominators_->reached(edge.from) && dominators_->dominates(edge.to, edge.from)) back_[e] = 1;
      }
    }
    for (EdgeId e = 0; e < g_.edge_count(); ++e) {
      if (g_.edge(e).from == g_.edge(e).to) back_[e] = 1;
    }
    std::vector<char> color(g_.size(), 0);  // 0 new, 1 on the stack, 2 done
    std::vector<std::pair<Vertex, std::size_t>> stack;
    const auto search = [&](Vertex root) {
      if (color[root] != 0) return;
      color[root] = 1;
      stack.emplace_back(root, 0);
      while (!stack.empty()) {
        const Vertex v = stack.back().first;
        const auto out = g_.out(v);
        if (stack.back().second < out.size()) {
          const EdgeId e = out[stack.back().second++];
          if (back_[e]) continue;
          const Vertex w = g_.edge(e).to;
          if (color[w] == 1) {
            back_[e] = 1;
          } else if (color[w] == 0) {
            color[w] = 1;
            stack.emplace_back(w, 0);
          }
        } else {
          color[v] = 2;
          stack.pop_back();
        }
      }
    };
    for (Vertex r : roots_) search(r);
    for (Vertex v = 0; v < g_.size(); ++v) search(v);
  }

  // Longest path over the edges with back edges turned round, each edge one layer at least; with
  // the structured layout a natural loop's exits go below its whole body (VEIL), through a
  // constraint node per loop.
  void rank() {
    const std::size_t n = g_.size();
    struct Arc {
      std::uint32_t to;
      int length;
    };
    std::vector<std::vector<Arc>> arcs(n);
    for (EdgeId e = 0; e < g_.edge_count(); ++e) {
      const Edge& edge = g_.edge(e);
      if (edge.from == edge.to) continue;
      if (back_[e]) {
        arcs[edge.to].push_back({edge.from, 1});
      } else {
        arcs[edge.from].push_back({edge.to, 1});
      }
    }
    const std::size_t plain = n;
    if (o_.structured && dominators_) {
      const LoopForest loops = find_loops(g_, *dominators_, roots_);
      for (const Loop& loop : loops.loops) {
        if (loop.irreducible) continue;
        std::vector<Vertex> exits;
        for (Vertex v : loop.body) {
          for (EdgeId e : g_.out(v)) {
            const Vertex x = g_.edge(e).to;
            if (!back_[e] && !std::ranges::binary_search(loop.body, x)) exits.push_back(x);
          }
        }
        if (exits.empty()) continue;
        const auto bottom = static_cast<std::uint32_t>(arcs.size());
        arcs.emplace_back();
        for (Vertex v : loop.body) arcs[v].push_back({bottom, 0});
        for (Vertex x : exits) arcs[bottom].push_back({x, 1});
      }
    }
    const auto longest = [&](std::size_t count) -> bool {
      std::vector<int> indegree(count, 0);
      for (std::size_t v = 0; v < count; ++v) {
        for (const Arc& a : arcs[v]) {
          if (a.to < count) ++indegree[a.to];
        }
      }
      std::vector<std::uint32_t> queue;
      for (std::size_t v = 0; v < count; ++v) {
        if (indegree[v] == 0) queue.push_back(static_cast<std::uint32_t>(v));
      }
      rank_.assign(count, 0);
      for (std::size_t i = 0; i < queue.size(); ++i) {
        const std::uint32_t v = queue[i];
        for (const Arc& a : arcs[v]) {
          if (a.to >= count) continue;
          rank_[a.to] = std::max(rank_[a.to], rank_[v] + a.length);
          if (--indegree[a.to] == 0) queue.push_back(a.to);
        }
      }
      return queue.size() == count;
    };
    if (!longest(arcs.size())) {
      // A loop's exit that leads back into it (an irreducible tangle the dominators missed):
      // without the constraints, which can't make a cycle themselves.
      for (std::size_t v = 0; v < plain; ++v) {
        std::erase_if(arcs[v], [&](const Arc& a) { return a.to >= plain; });
      }
      arcs.resize(plain);
      (void)longest(plain);
    }
    if (o_.sliding) {
      std::vector<std::vector<std::pair<std::uint32_t, int>>> into(arcs.size());
      for (std::size_t v = 0; v < arcs.size(); ++v) {
        for (const Arc& a : arcs[v]) into[a.to].emplace_back(static_cast<std::uint32_t>(v), a.length);
      }
      const auto range = [&](Vertex v) {
        int lo = 0, hi = std::numeric_limits<int>::max();
        for (const auto& [from, length] : into[v]) lo = std::max(lo, rank_[from] + length);
        for (const Arc& a : arcs[v]) hi = std::min(hi, rank_[a.to] - a.length);
        return std::pair(lo, hi);
      };
      slide(range);
    }
    rank_.resize(n);
    layers_ = 0;
    for (Vertex v = 0; v < n; ++v) {
      if (v != sink_) layers_ = std::max(layers_, rank_[v] + 1);
    }
    // A region's exit, in a layer of its own below everything.
    if (sink_ != kNoVertex) rank_[sink_] = layers_++;
  }

  // Triskel's sliding: a vertex with one edge in and one out, both forward, can sit in any layer
  // between its neighbors' (`range` gives the layers the ranking's constraints leave it),
  // without its edges getting longer between them. Each moves where its height adds least to
  // the height of its layer, if that's less than where it is, a few passes over the vertices.
  template <class Range>
  void slide(const Range& range) {
    const std::size_t n = g_.size();
    const auto height = [&](Vertex v) { return v < in_.sizes.size() ? in_.sizes[v].h : 0.0; };
    std::vector<Vertex> movable;
    int top = 0;
    for (Vertex v = 0; v < n; ++v) {
      top = std::max(top, rank_[v]);
      if (v == sink_ || g_.in(v).size() != 1 || g_.out(v).size() != 1) continue;
      const EdgeId in = g_.in(v)[0], out = g_.out(v)[0];
      if (back_[in] || back_[out] || g_.edge(in).from == v || g_.edge(out).to == v) continue;
      movable.push_back(v);
    }
    if (movable.empty()) return;
    // Each layer's vertex heights, sorted, so its tallest is the last.
    std::vector<std::vector<double>> heights(static_cast<std::size_t>(top) + 1);
    for (Vertex v = 0; v < n; ++v) {
      if (v == sink_) continue;
      auto& layer = heights[static_cast<std::size_t>(rank_[v])];
      layer.insert(std::ranges::upper_bound(layer, height(v)), height(v));
    }
    const auto tallest = [&](int r) { return heights[static_cast<std::size_t>(r)].empty() ? 0.0 : heights[static_cast<std::size_t>(r)].back(); };
    for (int pass = 0; pass < 4; ++pass) {
      check();
      bool moved = false;
      for (Vertex v : movable) {
        const auto [lo, hi] = range(v);
        if (lo >= hi) continue;
        const double h = height(v);
        const int was = rank_[v];
        auto& from = heights[static_cast<std::size_t>(was)];
        from.erase(std::ranges::lower_bound(from, h));
        int best = was;
        double cost = std::max(0.0, h - tallest(was));
        for (int r = std::max(lo, 0); r <= std::min(hi, top); ++r) {
          const double c = std::max(0.0, h - tallest(r));
          if (c < cost - 1e-9) {
            cost = c;
            best = r;
          }
        }
        auto& to = heights[static_cast<std::size_t>(best)];
        to.insert(std::ranges::upper_bound(to, h), h);
        rank_[v] = best;
        moved = moved || best != was;
      }
      if (!moved) break;
    }
  }

  [[nodiscard]] int new_node(Node node) {
    nodes_.push_back(node);
    return static_cast<int>(nodes_.size() - 1);
  }

  // Nodes for the vertices, and dummies: a forward edge gets one in each layer it crosses; a
  // back edge (a self-loop too) a column beside its ends, from its target's layer down to its
  // source's, the top one kept right of the target and the bottom one right of the source.
  void build_nodes() {
    const std::size_t n = g_.size();
    nodes_.reserve(n * 2);
    for (Vertex v = 0; v < n; ++v) {
      Node node;
      node.vertex = v;
      node.layer = rank_[v];
      if (v < in_.sizes.size()) {
        node.w = in_.sizes[v].w;
        node.h = in_.sizes[v].h;
      }
      (void)new_node(node);
    }
    // Each real node's ports: its out-edges' slots, distinct values left to right, back edges
    // last (they leave to the right, for the column beside it).
    slots_.assign(n, {});
    edge_slot_.assign(g_.edge_count(), 0);
    for (Vertex v = 0; v < n; ++v) {
      std::vector<std::pair<int, int>> keys;  // (back, port)
      for (EdgeId e : g_.out(v)) keys.emplace_back(back_[e], edge_info(e).port);
      std::ranges::sort(keys);
      keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
      slots_[v] = static_cast<int>(keys.size());
      for (EdgeId e : g_.out(v)) {
        const auto at = std::ranges::lower_bound(keys, std::pair<int, int>(back_[e], edge_info(e).port));
        edge_slot_[e] = static_cast<int>(at - keys.begin());
      }
    }
    chains_.assign(g_.edge_count(), {});
    for (EdgeId e = 0; e < g_.edge_count(); ++e) {
      const Edge& edge = g_.edge(e);
      std::vector<int>& chain = chains_[e];
      if (!back_[e]) {
        chain.push_back(static_cast<int>(edge.from));
        for (int r = rank_[edge.from] + 1; r < rank_[edge.to]; ++r) {
          Node d;
          d.edge = e;
          d.layer = r;
          chain.push_back(new_node(d));
        }
        chain.push_back(static_cast<int>(edge.to));
        for (std::size_t i = 0; i + 1 < chain.size(); ++i) {
          Link l;
          l.upper = chain[i];
          l.lower = chain[i + 1];
          l.edge = e;
          l.slot = i == 0 ? edge_slot_[e] : 0;
          l.straight = edge_info(e).straight;
          links_.push_back(l);
        }
      } else {
        // Top to bottom: the target's layer down to the source's.
        for (int r = rank_[edge.to]; r <= rank_[edge.from]; ++r) {
          Node d;
          d.edge = e;
          d.layer = r;
          chain.push_back(new_node(d));
        }
        nodes_[static_cast<std::size_t>(chain.front())].anchor = static_cast<int>(edge.to);
        nodes_[static_cast<std::size_t>(chain.back())].anchor = static_cast<int>(edge.from);
        for (std::size_t i = 0; i + 1 < chain.size(); ++i) {
          Link l;
          l.upper = chain[i];
          l.lower = chain[i + 1];
          l.edge = e;
          links_.push_back(l);
        }
      }
    }
    dummies_ = static_cast<int>(nodes_.size() - n);
    upper_.assign(nodes_.size(), {});
    lower_.assign(nodes_.size(), {});
    for (std::size_t i = 0; i < links_.size(); ++i) {
      lower_[static_cast<std::size_t>(links_[i].upper)].push_back(static_cast<int>(i));
      upper_[static_cast<std::size_t>(links_[i].lower)].push_back(static_cast<int>(i));
    }
    layer_nodes_.assign(static_cast<std::size_t>(layers_), {});
    for (std::size_t i = 0; i < nodes_.size(); ++i) layer_nodes_[static_cast<std::size_t>(nodes_[i].layer)].push_back(static_cast<int>(i));
  }

  // Where a link leaves its upper node, as a position in the layer: the node's place, moved
  // within it by the port, so a conditional's two edges keep their sides.
  [[nodiscard]] double upper_value(const Link& l) const {
    const Node& u = nodes_[static_cast<std::size_t>(l.upper)];
    if (u.dummy()) return u.pos;
    const int k = slots_[u.vertex];
    return u.pos + (k <= 1 ? 0.0 : 0.8 * ((l.slot + 1.0) / (k + 1.0) - 0.5));
  }

  void set_positions(std::vector<int>& layer) {
    for (std::size_t i = 0; i < layer.size(); ++i) nodes_[static_cast<std::size_t>(layer[i])].pos = static_cast<int>(i);
  }

  // A back edge's end dummy stays right of the node it belongs beside.
  void keep_anchors(std::vector<int>& layer) {
    bool moved = false;
    for (std::size_t i = 0; i < layer.size(); ++i) {
      const Node& d = nodes_[static_cast<std::size_t>(layer[i])];
      if (d.anchor < 0) continue;
      const int anchor_pos = nodes_[static_cast<std::size_t>(d.anchor)].pos;
      if (d.pos > anchor_pos) continue;
      const int id = layer[i];
      layer.erase(layer.begin() + static_cast<std::ptrdiff_t>(i));
      const auto at = std::ranges::find(layer, d.anchor);
      layer.insert(at + 1, id);
      set_positions(layer);
      moved = true;
      i = static_cast<std::size_t>(-1);
    }
    if (moved) set_positions(layer);
  }

  // Inversions between the two layers' links, with ports, by a Fenwick tree.
  [[nodiscard]] long long crossings_below(std::size_t r) const {
    std::vector<std::pair<std::pair<int, int>, int>> ends;
    for (int u : layer_nodes_[r]) {
      for (int li : lower_[static_cast<std::size_t>(u)]) {
        const Link& l = links_[static_cast<std::size_t>(li)];
        ends.push_back({{nodes_[static_cast<std::size_t>(u)].pos, l.slot}, nodes_[static_cast<std::size_t>(l.lower)].pos});
      }
    }
    std::ranges::sort(ends);
    const std::size_t width = layer_nodes_[r + 1].size() + 1;
    std::vector<int> tree(width + 1, 0);
    long long count = 0;
    long long seen = 0;
    for (const auto& [up, low] : ends) {
      // Links seen so far ending to the right of this one cross it.
      int at_most = 0;
      for (int i = low + 1; i > 0; i -= i & -i) at_most += tree[static_cast<std::size_t>(i)];
      count += seen - at_most;
      for (auto i = static_cast<std::size_t>(low + 1); i <= width; i += i & (~i + 1)) ++tree[i];
      ++seen;
    }
    return count;
  }

  [[nodiscard]] long long crossings() const {
    long long total = 0;
    for (std::size_t r = 0; r + 1 < layer_nodes_.size(); ++r) total += crossings_below(r);
    return total;
  }

  // The initial order: a depth-first search from the roots over the links, ports left to
  // right; then each layer sorted by when its nodes were found. A back edge's column starts
  // beside its target.
  void initial_order() {
    std::vector<double> key(nodes_.size(), -1);
    double next = 0;
    std::vector<std::pair<int, std::size_t>> stack;
    std::vector<std::vector<int>> out(nodes_.size());
    for (std::size_t i = 0; i < nodes_.size(); ++i) {
      out[i] = lower_[i];
      std::ranges::stable_sort(out[i], [&](int a, int b) { return links_[static_cast<std::size_t>(a)].slot < links_[static_cast<std::size_t>(b)].slot; });
    }
    const auto search = [&](int root) {
      if (key[static_cast<std::size_t>(root)] >= 0) return;
      key[static_cast<std::size_t>(root)] = next++;
      stack.emplace_back(root, 0);
      while (!stack.empty()) {
        const int v = stack.back().first;
        const auto& links = out[static_cast<std::size_t>(v)];
        if (stack.back().second < links.size()) {
          const int w = links_[static_cast<std::size_t>(links[stack.back().second++])].lower;
          if (key[static_cast<std::size_t>(w)] < 0) {
            key[static_cast<std::size_t>(w)] = next++;
            stack.emplace_back(w, 0);
          }
        } else {
          stack.pop_back();
        }
      }
    };
    for (Vertex r : roots_) search(static_cast<int>(r));
    for (std::size_t v = 0; v < g_.size(); ++v) search(static_cast<int>(v));
    for (std::size_t i = 0; i < nodes_.size(); ++i) {
      if (key[i] >= 0 || !nodes_[i].dummy()) continue;
      const Edge& edge = g_.edge(nodes_[i].edge);
      key[i] = key[edge.to] + 0.5;
    }
    for (std::vector<int>& layer : layer_nodes_) {
      std::ranges::stable_sort(layer, [&](int a, int b) { return key[static_cast<std::size_t>(a)] < key[static_cast<std::size_t>(b)]; });
      set_positions(layer);
    }
    for (std::vector<int>& layer : layer_nodes_) keep_anchors(layer);
  }

  static double median(std::vector<double>& values) {
    std::ranges::sort(values);
    const std::size_t m = values.size() / 2;
    if (values.size() % 2 == 1) return values[m];
    return (values[m - 1] + values[m]) / 2;
  }

  void sweep(bool down) {
    const std::size_t count = layer_nodes_.size();
    std::vector<double> values;
    for (std::size_t step = 1; step < count; ++step) {
      check();
      const std::size_t r = down ? step : count - 1 - step;
      std::vector<int>& layer = layer_nodes_[r];
      std::vector<double> key(layer.size());
      for (std::size_t i = 0; i < layer.size(); ++i) {
        const auto v = static_cast<std::size_t>(layer[i]);
        values.clear();
        if (down) {
          for (int li : upper_[v]) values.push_back(upper_value(links_[static_cast<std::size_t>(li)]));
        } else {
          for (int li : lower_[v]) values.push_back(nodes_[static_cast<std::size_t>(links_[static_cast<std::size_t>(li)].lower)].pos);
        }
        key[i] = values.empty() ? static_cast<double>(i) : median(values);
      }
      std::vector<std::size_t> idx(layer.size());
      std::iota(idx.begin(), idx.end(), std::size_t{0});
      std::ranges::stable_sort(idx, [&](std::size_t a, std::size_t b) { return key[a] < key[b]; });
      std::vector<int> sorted;
      sorted.reserve(layer.size());
      for (std::size_t i : idx) sorted.push_back(layer[i]);
      layer = std::move(sorted);
      set_positions(layer);
      keep_anchors(layer);
    }
  }

  // Crossings between two neighbors of a layer and the layers either side, in the order given.
  [[nodiscard]] long long pair_crossings(int a, int b) const {
    long long c = 0;
    for (int la : upper_[static_cast<std::size_t>(a)]) {
      for (int lb : upper_[static_cast<std::size_t>(b)]) {
        if (upper_value(links_[static_cast<std::size_t>(la)]) > upper_value(links_[static_cast<std::size_t>(lb)])) ++c;
      }
    }
    for (int la : lower_[static_cast<std::size_t>(a)]) {
      for (int lb : lower_[static_cast<std::size_t>(b)]) {
        if (nodes_[static_cast<std::size_t>(links_[static_cast<std::size_t>(la)].lower)].pos > nodes_[static_cast<std::size_t>(links_[static_cast<std::size_t>(lb)].lower)].pos) ++c;
      }
    }
    return c;
  }

  // Neighbors swapped where that crosses less, a few passes over every layer.
  void transpose() {
    for (int pass = 0; pass < 4; ++pass) {
      check();
      bool improved = false;
      for (std::vector<int>& layer : layer_nodes_) {
        if (layer.size() > 2000) continue;
        for (std::size_t i = 0; i + 1 < layer.size(); ++i) {
          const int a = layer[i], b = layer[i + 1];
          if (nodes_[static_cast<std::size_t>(b)].anchor == a) continue;
          if (pair_crossings(b, a) < pair_crossings(a, b)) {
            std::swap(layer[i], layer[i + 1]);
            nodes_[static_cast<std::size_t>(a)].pos = static_cast<int>(i + 1);
            nodes_[static_cast<std::size_t>(b)].pos = static_cast<int>(i);
            improved = true;
          }
        }
        keep_anchors(layer);
      }
      if (!improved) break;
    }
  }

  // Edge concentration: dummies of edges into one vertex that ordering left side by side in a
  // layer become one, so a function's early returns come down one line, not one each. Only
  // neighbors merge, so no crossing is added.
  void concentrate() {
    const std::size_t n = g_.size();
    std::vector<int> rep(nodes_.size());
    std::iota(rep.begin(), rep.end(), 0);
    const auto mergeable = [&](const Node& d) { return d.dummy() && d.anchor < 0 && !back_[d.edge]; };
    bool merged = false;
    for (std::vector<int>& layer : layer_nodes_) {
      std::vector<int> kept;
      for (int id : layer) {
        Node& d = nodes_[static_cast<std::size_t>(id)];
        if (!kept.empty() && mergeable(d)) {
          Node& p = nodes_[static_cast<std::size_t>(kept.back())];
          if (mergeable(p) && g_.edge(p.edge).to == g_.edge(d.edge).to) {
            rep[static_cast<std::size_t>(id)] = kept.back();
            p.trunk = static_cast<int>(g_.edge(d.edge).to);
            merged = true;
            continue;
          }
        }
        kept.push_back(id);
      }
      layer = std::move(kept);
    }
    if (!merged) return;
    // Renumber what's left (vertices keep their numbers), links and chains with it.
    std::vector<int> renumber(nodes_.size(), -1);
    std::vector<Node> kept_nodes;
    for (std::size_t i = 0; i < nodes_.size(); ++i) {
      if (rep[i] != static_cast<int>(i)) continue;
      renumber[i] = static_cast<int>(kept_nodes.size());
      kept_nodes.push_back(nodes_[i]);
    }
    const auto map = [&](int id) { return renumber[static_cast<std::size_t>(rep[static_cast<std::size_t>(id)])]; };
    std::vector<Link> links;
    std::set<std::tuple<int, int, int>> seen;
    for (Link l : links_) {
      l.upper = map(l.upper);
      l.lower = map(l.lower);
      if (seen.emplace(l.upper, l.lower, l.slot).second) links.push_back(l);
    }
    for (std::vector<int>& chain : chains_) {
      for (int& id : chain) id = map(id);
    }
    for (std::vector<int>& layer : layer_nodes_) {
      for (int& id : layer) id = map(id);
      set_positions(layer);
    }
    nodes_ = std::move(kept_nodes);
    for (std::vector<int>& layer : layer_nodes_) set_positions(layer);
    links_ = std::move(links);
    upper_.assign(nodes_.size(), {});
    lower_.assign(nodes_.size(), {});
    for (std::size_t i = 0; i < links_.size(); ++i) {
      lower_[static_cast<std::size_t>(links_[i].upper)].push_back(static_cast<int>(i));
      upper_[static_cast<std::size_t>(links_[i].lower)].push_back(static_cast<int>(i));
    }
    dummies_ = static_cast<int>(nodes_.size() - n);
  }

  void order() {
    initial_order();
    std::vector<std::vector<int>> best = layer_nodes_;
    long long best_count = crossings();
    for (int s = 0; s < o_.sweeps && best_count > 0; ++s) {
      sweep(s % 2 == 0);
      transpose();
      const long long c = crossings();
      if (c < best_count) {
        best_count = c;
        best = layer_nodes_;
      }
    }
    layer_nodes_ = std::move(best);
    for (std::vector<int>& layer : layer_nodes_) set_positions(layer);
  }

  [[nodiscard]] double separation(int a, int b) const {
    const Node& x = nodes_[static_cast<std::size_t>(a)];
    const Node& y = nodes_[static_cast<std::size_t>(b)];
    const double gap = x.dummy() || y.dummy() ? o_.edge_gap : o_.node_gap;
    return (x.w + y.w) / 2 + gap;
  }

  // How far right of the upper node's middle a link must reach the lower node's for it to run
  // straight: none, unless a vertex has ports of its own.
  [[nodiscard]] double port_shift(const Link& l) const {
    double shift = 0;
    const Node& u = nodes_[static_cast<std::size_t>(l.upper)];
    const Node& w = nodes_[static_cast<std::size_t>(l.lower)];
    if (!u.dummy()) {
      if (const double at = out_port(u.vertex); at >= 0) shift += at - u.w / 2;
    }
    if (!w.dummy()) {
      if (const double at = in_port(w.vertex); at >= 0) shift -= at - w.w / 2;
    }
    return shift;
  }

  // Brandes and Köpf: type 1 conflicts marked; for each of the four directions, vertices
  // aligned with a median neighbor (a straight edge first where it's a median) into blocks,
  // and the blocks compacted. Each direction's compaction is a longest path over the blocks,
  // which keeps every separation where the original's class shifts can fail (Brandes, Walter
  // and Zink's 2020 erratum); then the four balanced. A vertex with ports sits in its block
  // shifted by them, so the edge it's aligned along runs straight between the ports.
  void coordinates() {
    check();
    const std::size_t count = nodes_.size();
    std::vector<char> marked(links_.size(), 0);
    const auto inner = [&](const Link& l) { return nodes_[static_cast<std::size_t>(l.upper)].dummy() && nodes_[static_cast<std::size_t>(l.lower)].dummy(); };
    for (std::size_t r = 1; r + 1 < layer_nodes_.size(); ++r) {
      const std::vector<int>& lower = layer_nodes_[r + 1];
      int k0 = 0;
      std::size_t l = 0;
      for (std::size_t l1 = 0; l1 < lower.size(); ++l1) {
        int inner_upper = -1;
        for (int li : upper_[static_cast<std::size_t>(lower[l1])]) {
          if (inner(links_[static_cast<std::size_t>(li)])) inner_upper = nodes_[static_cast<std::size_t>(links_[static_cast<std::size_t>(li)].upper)].pos;
        }
        if (l1 + 1 != lower.size() && inner_upper < 0) continue;
        const int k1 = inner_upper >= 0 ? inner_upper : static_cast<int>(layer_nodes_[r].size()) - 1;
        for (; l <= l1; ++l) {
          for (int li : upper_[static_cast<std::size_t>(lower[l])]) {
            const Link& link = links_[static_cast<std::size_t>(li)];
            const int k = nodes_[static_cast<std::size_t>(link.upper)].pos;
            if ((k < k0 || k > k1) && !inner(link)) marked[static_cast<std::size_t>(li)] = 1;
          }
        }
        k0 = k1;
      }
    }

    std::vector<std::vector<double>> xs;
    for (int dir = 0; dir < 4; ++dir) {
      const bool up = dir < 2;       // align with upper neighbors, layers top down
      const bool left = dir % 2 == 0;  // layers left to right
      std::vector<int> root(count), align(count);
      std::vector<double> shift(count, 0);  // from the block's position
      std::iota(root.begin(), root.end(), 0);
      std::iota(align.begin(), align.end(), 0);
      const std::size_t layers = layer_nodes_.size();
      for (std::size_t step = 0; step < layers; ++step) {
        const std::size_t r = up ? step : layers - 1 - step;
        const std::vector<int>& layer = layer_nodes_[r];
        int last = left ? -1 : std::numeric_limits<int>::max();
        for (std::size_t s = 0; s < layer.size(); ++s) {
          const int v = layer[left ? s : layer.size() - 1 - s];
          std::vector<int> neighbors = up ? upper_[static_cast<std::size_t>(v)] : lower_[static_cast<std::size_t>(v)];
          if (neighbors.empty()) continue;
          const auto other = [&](int li) { const Link& l = links_[static_cast<std::size_t>(li)]; return up ? l.upper : l.lower; };
          std::ranges::stable_sort(neighbors, [&](int a, int b) { return nodes_[static_cast<std::size_t>(other(a))].pos < nodes_[static_cast<std::size_t>(other(b))].pos; });
          const std::size_t d = neighbors.size();
          std::vector<std::size_t> medians{(d - 1) / 2, d / 2};
          if (medians[0] == medians[1]) medians.pop_back();
          if (!left) std::ranges::reverse(medians);
          if (medians.size() == 2 && links_[static_cast<std::size_t>(neighbors[medians[1]])].straight && !links_[static_cast<std::size_t>(neighbors[medians[0]])].straight) {
            std::swap(medians[0], medians[1]);
          }
          for (std::size_t m : medians) {
            if (align[static_cast<std::size_t>(v)] != v) break;
            const int li = neighbors[m];
            const int u = other(li);
            const int upos = nodes_[static_cast<std::size_t>(u)].pos;
            if (marked[static_cast<std::size_t>(li)] || !(left ? last < upos : last > upos)) continue;
            align[static_cast<std::size_t>(u)] = v;
            root[static_cast<std::size_t>(v)] = root[static_cast<std::size_t>(u)];
            align[static_cast<std::size_t>(v)] = root[static_cast<std::size_t>(v)];
            // Measured toward this direction's side: mirrored when it's the right.
            const double along = port_shift(links_[static_cast<std::size_t>(li)]) * (up ? 1 : -1) * (left ? 1 : -1);
            shift[static_cast<std::size_t>(v)] = shift[static_cast<std::size_t>(u)] + along;
            last = upos;
          }
        }
      }
      // Compaction: each block as far toward its side as the separations allow.
      std::vector<std::vector<std::pair<int, double>>> after(count);
      std::vector<int> indegree(count, 0);
      for (const std::vector<int>& layer : layer_nodes_) {
        for (std::size_t s = 1; s < layer.size(); ++s) {
          const int a = layer[left ? s - 1 : layer.size() - s];
          const int b = layer[left ? s : layer.size() - 1 - s];
          const double gap = separation(a, b) + shift[static_cast<std::size_t>(a)] - shift[static_cast<std::size_t>(b)];
          after[static_cast<std::size_t>(root[static_cast<std::size_t>(a)])].emplace_back(root[static_cast<std::size_t>(b)], gap);
          ++indegree[static_cast<std::size_t>(root[static_cast<std::size_t>(b)])];
        }
      }
      std::vector<double> x(count, 0);
      std::vector<int> queue;
      for (std::size_t v = 0; v < count; ++v) {
        if (root[v] == static_cast<int>(v) && indegree[v] == 0) queue.push_back(static_cast<int>(v));
      }
      for (std::size_t i = 0; i < queue.size(); ++i) {
        const auto v = static_cast<std::size_t>(queue[i]);
        for (const auto& [w, gap] : after[v]) {
          x[static_cast<std::size_t>(w)] = std::max(x[static_cast<std::size_t>(w)], x[v] + gap);
          if (--indegree[static_cast<std::size_t>(w)] == 0) queue.push_back(w);
        }
      }
      std::vector<double> placed(count);
      for (std::size_t v = 0; v < count; ++v) placed[v] = (x[static_cast<std::size_t>(root[v])] + shift[v]) * (left ? 1 : -1);
      xs.push_back(std::move(placed));
    }
    // Balance: the four aligned to the narrowest, each vertex at the mean of its two medians.
    std::array<double, 4> lo{}, hi{};
    std::size_t narrowest = 0;
    for (std::size_t k = 0; k < 4; ++k) {
      lo[k] = kInf;
      hi[k] = -kInf;
      for (std::size_t v = 0; v < count; ++v) {
        lo[k] = std::min(lo[k], xs[k][v] - nodes_[v].w / 2);
        hi[k] = std::max(hi[k], xs[k][v] + nodes_[v].w / 2);
      }
      if (hi[k] - lo[k] < hi[narrowest] - lo[narrowest]) narrowest = k;
    }
    for (std::size_t k = 0; k < 4; ++k) {
      const double shift = k % 2 == 0 ? lo[narrowest] - lo[k] : hi[narrowest] - hi[k];
      for (double& v : xs[k]) v += shift;
    }
    for (std::size_t v = 0; v < count; ++v) {
      std::array<double, 4> c{xs[0][v], xs[1][v], xs[2][v], xs[3][v]};
      std::ranges::sort(c);
      nodes_[v].x = (c[1] + c[2]) / 2;
    }
    if (count == 0) return;
    double min_x = kInf;
    for (const Node& node : nodes_) min_x = std::min(min_x, node.x - node.w / 2);
    for (Node& node : nodes_) node.x -= min_x;
  }

  [[nodiscard]] double left_of(const Node& n) const { return n.x - n.w / 2; }

  [[nodiscard]] double port_x(Vertex v, int slot) const {
    const Node& n = nodes_[v];
    if (const double at = out_port(v); at >= 0) return left_of(n) + at;
    const int k = slots_[v];
    if (k <= 1) return n.x;
    return left_of(n) + n.w * (slot + 1.0) / (k + 1.0);
  }

  // Where edges arrive at a vertex: its middle, or its in-port.
  [[nodiscard]] double arrival_x(Vertex v) const {
    const Node& n = nodes_[v];
    if (const double at = in_port(v); at >= 0) return left_of(n) + at;
    return n.x;
  }

  // A horizontal run of an edge in the channel below a layer.
  struct Run {
    int channel;  ///< the layer it's below; -1 above the first
    double a, b;
    int group;
  };

  Layout route() {
    check();
    const std::size_t n = g_.size();
    // Runs grouped: into one target they share a trunk; from one port they share a stem.
    std::vector<int> parent;
    const auto find = [&](int x) {
      while (parent[static_cast<std::size_t>(x)] != x) x = parent[static_cast<std::size_t>(x)] = parent[static_cast<std::size_t>(parent[static_cast<std::size_t>(x)])];
      return x;
    };
    std::map<std::pair<int, int>, int> trunk, stem;  // (channel, target), (vertex, slot)
    std::vector<Run> runs;
    const auto add_run = [&](int channel, double a, double b, int target, int stem_vertex, int stem_slot) -> int {
      const int id = static_cast<int>(runs.size());
      parent.push_back(id);
      runs.push_back({channel, std::min(a, b), std::max(a, b), id});
      if (target >= 0) {
        auto [it, fresh] = trunk.try_emplace({channel, target}, id);
        if (!fresh) parent[static_cast<std::size_t>(find(id))] = find(it->second);
      }
      if (stem_vertex >= 0) {
        auto [it, fresh] = stem.try_emplace({stem_vertex, stem_slot}, id);
        if (!fresh) parent[static_cast<std::size_t>(find(id))] = find(it->second);
      }
      return id;
    };
    // Each edge's path as columns and the channel runs between them.
    struct Leg {
      double x;    ///< column
      int run = -1;  ///< the run leaving this column, or -1
    };
    std::vector<std::vector<Leg>> legs(g_.edge_count());
    std::vector<double> start_x(g_.edge_count()), end_x(g_.edge_count());
    for (EdgeId e = 0; e < g_.edge_count(); ++e) {
      const Edge& edge = g_.edge(e);
      const std::vector<int>& chain = chains_[e];
      if (!back_[e]) {
        start_x[e] = port_x(edge.from, edge_slot_[e]);
        end_x[e] = arrival_x(edge.to);
        double x = start_x[e];
        for (std::size_t i = 0; i + 1 < chain.size(); ++i) {
          const Node& next = nodes_[static_cast<std::size_t>(chain[i + 1])];
          const double nx = next.dummy() ? next.x : end_x[e];
          Leg leg{x};
          // A column a rounding hair from the next (ports summed another way) is kept.
          if (std::abs(nx - x) > 1e-6) {
            // Runs into the target, or into its trunk, share a track.
            const int target = next.dummy() ? next.trunk : static_cast<int>(edge.to);
            leg.run = add_run(nodes_[static_cast<std::size_t>(chain[i])].layer, x, nx, target, i == 0 ? static_cast<int>(edge.from) : -1, edge_slot_[e]);
            x = nx;
          }
          legs[e].push_back(leg);
        }
        legs[e].push_back({x});
      } else {
        // Out of the source's bottom, round its column, up beside the layers, over the target.
        start_x[e] = port_x(edge.from, edge_slot_[e]);
        end_x[e] = arrival_x(edge.to);
        const Node& bottom = nodes_[static_cast<std::size_t>(chain.back())];
        Leg first{start_x[e]};
        first.run = add_run(bottom.layer, start_x[e], bottom.x, -1, static_cast<int>(edge.from), edge_slot_[e]);
        legs[e].push_back(first);
        for (std::size_t i = chain.size(); i-- > 0;) {
          const Node& d = nodes_[static_cast<std::size_t>(chain[i])];
          const double nx = i > 0 ? nodes_[static_cast<std::size_t>(chain[i - 1])].x : end_x[e];
          Leg leg{d.x};
          if (std::abs(nx - d.x) > 1e-6) leg.run = add_run(d.layer - 1, d.x, nx, i > 0 ? -1 : static_cast<int>(edge.to), -1, 0);
          legs[e].push_back(leg);
        }
        legs[e].push_back({end_x[e]});
      }
    }
    // Tracks: each channel's groups as intervals, given tracks greedily left to right.
    const int channels = layers_ + 1;  // index c + 1 for the channel below layer c
    std::vector<std::vector<int>> groups_in(static_cast<std::size_t>(channels));
    std::map<int, std::pair<double, double>> extent;
    for (std::size_t i = 0; i < runs.size(); ++i) {
      const int gid = find(static_cast<int>(i));
      runs[i].group = gid;
      auto [it, fresh] = extent.try_emplace(gid, runs[i].a, runs[i].b);
      if (fresh) {
        groups_in[static_cast<std::size_t>(runs[i].channel + 1)].push_back(gid);
      } else {
        it->second.first = std::min(it->second.first, runs[i].a);
        it->second.second = std::max(it->second.second, runs[i].b);
      }
    }
    std::map<int, int> track;
    std::vector<int> tracks(static_cast<std::size_t>(channels), 0);
    for (std::size_t c = 0; c < groups_in.size(); ++c) {
      std::vector<int>& gs = groups_in[c];
      std::ranges::stable_sort(gs, [&](int a, int b) { return extent[a].first < extent[b].first; });
      std::vector<double> ends;  // per track, its last run's right end
      for (int gid : gs) {
        const auto [a, b] = extent[gid];
        std::size_t t = 0;
        while (t < ends.size() && ends[t] + o_.track_gap > a) ++t;
        if (t == ends.size()) ends.push_back(b);
        ends[t] = b;
        track[gid] = static_cast<int>(t);
      }
      tracks[c] = static_cast<int>(ends.size());
    }
    // The room edges' labels ask for in each channel, over its tracks and under them.
    std::vector<double> room_over(static_cast<std::size_t>(channels), 0), room_under(static_cast<std::size_t>(channels), 0);
    for (EdgeId e = 0; e < g_.edge_count() && e < in_.edges.size(); ++e) {
      const LayoutEdge& asked = in_.edges[e];
      double& over = room_over[static_cast<std::size_t>(rank_[g_.edge(e).from] + 1)];
      double& under = room_under[static_cast<std::size_t>(rank_[g_.edge(e).to])];
      over = std::max(over, asked.start_room);
      under = std::max(under, asked.end_room);
    }
    // Layers and channels top down.
    std::vector<double> layer_top(static_cast<std::size_t>(layers_), 0), layer_height(static_cast<std::size_t>(layers_), 0);
    std::vector<double> channel_top(static_cast<std::size_t>(channels), 0), channel_height(static_cast<std::size_t>(channels), 0);
    for (const Node& node : nodes_) layer_height[static_cast<std::size_t>(node.layer)] = std::max(layer_height[static_cast<std::size_t>(node.layer)], node.h);
    double y = 0;
    for (int c = 0; c < channels; ++c) {
      const int t = tracks[static_cast<std::size_t>(c)];
      const bool edge_channel = c == 0 || c == channels - 1 || (sink_ != kNoVertex && c == layers_ - 1);
      double need = t == 0 ? 0 : (t + 1) * o_.track_gap;
      if (const double over = room_over[static_cast<std::size_t>(c)], under = room_under[static_cast<std::size_t>(c)]; over > 0 || under > 0) {
        const double least = o_.layer_gap / 2;
        need = std::max(need, std::max(over, least) + std::max(0, t - 1) * o_.track_gap + std::max(under, least));
      }
      channel_height[static_cast<std::size_t>(c)] = edge_channel ? need : std::max(o_.layer_gap, need);
      channel_top[static_cast<std::size_t>(c)] = y;
      y += channel_height[static_cast<std::size_t>(c)];
      if (c < layers_) {
        layer_top[static_cast<std::size_t>(c)] = y;
        y += layer_height[static_cast<std::size_t>(c)];
      }
    }
    const auto track_y = [&](int gid, int channel) {
      const auto c = static_cast<std::size_t>(channel + 1);
      const double tall = (tracks[c] - 1) * o_.track_gap;
      // In the channel's middle, or as far from it as the labels' room asks.
      const double top = std::max(room_over[c], std::min((channel_height[c] - tall) / 2, channel_height[c] - tall - room_under[c]));
      return channel_top[c] + top + track[gid] * o_.track_gap;
    };

    Layout out;
    out.positions.resize(n);
    out.layers.assign(rank_.begin(), rank_.end());
    out.routes.resize(g_.edge_count());
    out.dummies = dummies_;
    for (Vertex v = 0; v < n; ++v) out.positions[v] = {left_of(nodes_[v]), layer_top[static_cast<std::size_t>(rank_[v])]};
    for (EdgeId e = 0; e < g_.edge_count(); ++e) {
      check();
      const Edge& edge = g_.edge(e);
      EdgeRoute& route = out.routes[e];
      route.back = back_[e] != 0;
      std::vector<Point>& p = route.points;
      const Node& source = nodes_[edge.from];
      const Node& target = nodes_[edge.to];
      const double source_bottom = layer_top[static_cast<std::size_t>(source.layer)] + source.h;
      const double target_top = layer_top[static_cast<std::size_t>(target.layer)];
      p.push_back({start_x[e], source_bottom});
      const std::vector<int>& chain = chains_[e];
      if (!back_[e]) {
        for (std::size_t i = 0; i < legs[e].size(); ++i) {
          const Leg& leg = legs[e][i];
          if (leg.run < 0) continue;
          const int channel = nodes_[static_cast<std::size_t>(chain[i])].layer;
          const double ty = track_y(runs[static_cast<std::size_t>(leg.run)].group, channel);
          p.push_back({leg.x, ty});
          p.push_back({legs[e][i + 1].x, ty});
        }
        p.push_back({legs[e].back().x, target_top});
      } else {
        // Down into the channel below the source, across to the column, up through each layer
        // to the channel above the target, across, and down into it.
        for (std::size_t i = 0; i < legs[e].size(); ++i) {
          const Leg& leg = legs[e][i];
          if (leg.run < 0) continue;
          const int channel = runs[static_cast<std::size_t>(leg.run)].channel;
          const double ty = track_y(runs[static_cast<std::size_t>(leg.run)].group, channel);
          p.push_back({leg.x, ty});
          p.push_back({legs[e][i + 1].x, ty});
        }
        p.push_back({end_x[e], target_top});
      }
      // Corners only: drop points in a line with their neighbors.
      std::vector<Point> simple;
      for (const Point& q : p) {
        if (!simple.empty() && simple.back() == q) continue;
        if (simple.size() >= 2) {
          const Point& a = simple[simple.size() - 2];
          const Point& b = simple.back();
          if ((a.x == b.x && b.x == q.x) || (a.y == b.y && b.y == q.y)) simple.pop_back();
        }
        simple.push_back(q);
      }
      p = std::move(simple);
    }
    double lo_x = kInf, lo_y = kInf, hi_x = -kInf, hi_y = -kInf;
    for (Vertex v = 0; v < n; ++v) {
      lo_x = std::min(lo_x, out.positions[v].x);
      lo_y = std::min(lo_y, out.positions[v].y);
      hi_x = std::max(hi_x, out.positions[v].x + nodes_[v].w);
      hi_y = std::max(hi_y, out.positions[v].y + nodes_[v].h);
    }
    for (const EdgeRoute& r : out.routes) {
      for (const Point& q : r.points) {
        lo_x = std::min(lo_x, q.x);
        lo_y = std::min(lo_y, q.y);
        hi_x = std::max(hi_x, q.x);
        hi_y = std::max(hi_y, q.y);
      }
    }
    if (lo_x <= hi_x) out.bounds = {lo_x, lo_y, hi_x - lo_x, hi_y - lo_y};
    return out;
  }

  const LayoutInput& in_;
  const Digraph& g_;
  const LayeredOptions& o_;
  const std::atomic<bool>* cancel_;
  Vertex sink_;
  std::vector<Vertex> roots_;
  std::optional<DominatorTree> dominators_;
  std::vector<char> back_;
  std::vector<int> rank_;
  int layers_ = 0;
  std::vector<Node> nodes_;
  std::vector<Link> links_;
  std::vector<std::vector<int>> upper_, lower_;  ///< per node, its links
  std::vector<std::vector<int>> layer_nodes_;
  std::vector<std::vector<int>> chains_;  ///< per edge: forward, source to target; back, top to bottom
  std::vector<int> slots_;                ///< per vertex: its ports
  std::vector<int> edge_slot_;            ///< per edge: its port at its source
  int dummies_ = 0;
};

}  // namespace

namespace detail {

std::vector<Vertex> layout_roots(const LayoutInput& input) {
  const Digraph& g = *input.graph;
  std::vector<Vertex> roots = input.roots;
  if (roots.empty()) {
    for (Vertex v = 0; v < g.size(); ++v) {
      bool entered = false;
      for (EdgeId e : g.in(v)) entered = entered || g.edge(e).from != v;
      if (!entered) roots.push_back(v);
    }
  }
  if (roots.empty() && g.size() > 0) roots.push_back(0);
  return roots;
}

Layout layered_flat(const LayoutInput& input, const LayeredOptions& options, const std::atomic<bool>* cancel, Vertex sink) {
  if (input.graph->size() == 0) return Layout{};
  return Layered(input, options, cancel, sink).run();
}

}  // namespace detail

namespace {

/// What no edge joins to another vertex has a level of its own, under the rest: among what leads
/// on it would only be in the way.
void put_loose_last(const Digraph& g, std::vector<int>& levels) {
  const int last = *std::ranges::max_element(levels);
  for (Vertex v = 0; v < g.size(); ++v) {
    const bool joined = std::ranges::any_of(g.in(v), [&](EdgeId e) { return g.edge(e).from != v; }) || std::ranges::any_of(g.out(v), [&](EdgeId e) { return g.edge(e).to != v; });
    if (!joined) levels[v] = last + 1;
  }
}

int longest_level(const std::vector<int>& levels) {
  std::map<int, int> count;
  int most = 0;
  for (const int level : levels) most = std::max(most, ++count[level]);
  return most;
}

/// The layers as levels in rows. An edge against the flow (`back`) is laid out from its target, as
/// every edge there goes down, and its route turned round after; a vertex's edge to itself is a
/// loop at its right.
Result<Layout> in_rows(const LayoutInput& input, const LayeredOptions& options, const std::vector<int>& levels, const std::vector<char>& back, const std::atomic<bool>* cancel) {
  constexpr double kLoop = 14;  // how far a loop stands out, where the gap beside it has the room
  const Digraph& g = *input.graph;
  Digraph down(g.size());
  LayoutInput in;
  in.graph = &down;
  in.sizes = input.sizes;
  in.sizes.resize(g.size());
  std::vector<EdgeId> edge_of;
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    const Edge& edge = g.edge(e);
    if (edge.from == edge.to) continue;
    LayoutEdge info = e < input.edges.size() ? input.edges[e] : LayoutEdge{};
    if (back[e]) std::swap(info.start_room, info.end_room);
    (void)(back[e] ? down.add_edge(edge.to, edge.from) : down.add_edge(edge.from, edge.to));
    in.edges.push_back(info);
    edge_of.push_back(e);
  }
  Result<Layout> laid = tiers(in, levels, {options.row, options.node_gap, options.layer_gap, options.track_gap, options.edge_gap}, cancel);
  if (!laid) return laid;
  std::vector<EdgeRoute> routes(g.edge_count());
  for (std::size_t i = 0; i < edge_of.size(); ++i) {
    EdgeRoute& route = routes[edge_of[i]];
    route.points = std::move(laid->routes[i].points);
    route.back = back[edge_of[i]] != 0;
    if (route.back) std::ranges::reverse(route.points);
  }
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    const Vertex v = g.edge(e).from;
    if (v != g.edge(e).to) continue;
    const Point at = laid->positions[v];
    const double x = at.x + in.sizes[v].w, out = x + std::min(kLoop, options.node_gap / 2);
    const double top = at.y + in.sizes[v].h * 0.35, bottom = at.y + in.sizes[v].h * 0.65;
    routes[e] = {{{x, top}, {out, top}, {out, bottom}, {x, bottom}}, true};
    laid->bounds.w = std::max(laid->bounds.w, out - laid->bounds.x);
  }
  laid->routes = std::move(routes);
  return laid;
}

}  // namespace

Result<Layout> layered(const LayoutInput& input, const LayeredOptions& options, const std::atomic<bool>* cancel) {
  if (input.graph == nullptr) return fail(Errc::InvalidArgument, "no graph to lay out");
  if (input.graph->size() == 0) return Layout{};
  try {
    if (options.row > 0) {
      auto [levels, back] = Layered(input, options, cancel, kNoVertex).layers();
      if (longest_level(levels) > options.row) {
        put_loose_last(*input.graph, levels);
        return in_rows(input, options, levels, back, cancel);
      }
    }
    return options.regions ? detail::layered_regions(input, options, cancel) : detail::layered_flat(input, options, cancel);
  } catch (const Canceled&) {
    return fail(Errc::Canceled, "the layout was canceled");
  }
}

}  // namespace geryon::graph
