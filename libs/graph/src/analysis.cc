#include "geryon/graph/analysis.hh"

#include <algorithm>
#include <limits>
#include <utility>

namespace geryon::graph {

std::vector<Vertex> reverse_postorder(const Digraph& g, std::span<const Vertex> roots) {
  std::vector<char> seen(g.size(), 0);
  std::vector<Vertex> post;
  post.reserve(g.size());
  std::vector<std::pair<Vertex, std::size_t>> stack;
  for (Vertex root : roots) {
    if (root >= g.size() || seen[root]) continue;
    seen[root] = 1;
    stack.emplace_back(root, 0);
    while (!stack.empty()) {
      const Vertex v = stack.back().first;
      const auto out = g.out(v);
      if (stack.back().second < out.size()) {
        const Vertex w = g.edge(out[stack.back().second++]).to;
        if (!seen[w]) {
          seen[w] = 1;
          stack.emplace_back(w, 0);
        }
      } else {
        post.push_back(v);
        stack.pop_back();
      }
    }
  }
  std::ranges::reverse(post);
  return post;
}

namespace {

std::vector<bool> search(const Digraph& g, std::span<const Vertex> from, bool forward) {
  std::vector<bool> seen(g.size(), false);
  std::vector<Vertex> queue;
  for (Vertex v : from) {
    if (v < g.size() && !seen[v]) {
      seen[v] = true;
      queue.push_back(v);
    }
  }
  for (std::size_t i = 0; i < queue.size(); ++i) {
    const Vertex v = queue[i];
    for (EdgeId e : forward ? g.out(v) : g.in(v)) {
      const Vertex w = forward ? g.edge(e).to : g.edge(e).from;
      if (!seen[w]) {
        seen[w] = true;
        queue.push_back(w);
      }
    }
  }
  return seen;
}

}  // namespace

std::vector<bool> reachable_from(const Digraph& g, std::span<const Vertex> from) { return search(g, from, true); }

std::vector<bool> reaching(const Digraph& g, std::span<const Vertex> to) { return search(g, to, false); }

std::vector<EdgeId> edges_between(const Digraph& g, Vertex from, Vertex to) {
  const Vertex a[] = {from};
  const Vertex b[] = {to};
  const std::vector<bool> forward = reachable_from(g, a), backward = reaching(g, b);
  std::vector<EdgeId> out;
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    if (forward[g.edge(e).from] && backward[g.edge(e).to]) out.push_back(e);
  }
  return out;
}

Components strongly_connected(const Digraph& g) {
  const std::size_t n = g.size();
  Components c;
  c.of.assign(n, -1);
  std::vector<int> index(n, -1), low(n, 0);
  std::vector<char> on_stack(n, 0);
  std::vector<Vertex> stack;
  std::vector<std::pair<Vertex, std::size_t>> frames;
  int next = 0;
  for (Vertex s = 0; s < n; ++s) {
    if (index[s] >= 0) continue;
    index[s] = low[s] = next++;
    stack.push_back(s);
    on_stack[s] = 1;
    frames.emplace_back(s, 0);
    while (!frames.empty()) {
      const Vertex v = frames.back().first;
      const auto out = g.out(v);
      if (frames.back().second < out.size()) {
        const Vertex w = g.edge(out[frames.back().second++]).to;
        if (index[w] < 0) {
          index[w] = low[w] = next++;
          stack.push_back(w);
          on_stack[w] = 1;
          frames.emplace_back(w, 0);
        } else if (on_stack[w]) {
          low[v] = std::min(low[v], index[w]);
        }
        continue;
      }
      if (low[v] == index[v]) {
        for (;;) {
          const Vertex w = stack.back();
          stack.pop_back();
          on_stack[w] = 0;
          c.of[w] = c.count;
          if (w == v) break;
        }
        ++c.count;
      }
      frames.pop_back();
      if (!frames.empty()) {
        const Vertex u = frames.back().first;
        low[u] = std::min(low[u], low[v]);
      }
    }
  }
  return c;
}

DominatorTree DominatorTree::compute(const Digraph& g, std::span<const Vertex> roots) {
  const std::size_t n = g.size();
  const auto virtual_root = static_cast<Vertex>(n);
  const std::vector<Vertex> order = reverse_postorder(g, roots);
  // Positions in reverse postorder from the virtual root, which is 0.
  std::vector<int> pos(n + 1, -1);
  pos[n] = 0;
  for (std::size_t i = 0; i < order.size(); ++i) pos[order[i]] = static_cast<int>(i) + 1;
  std::vector<char> is_root(n, 0);
  for (Vertex r : roots) {
    if (r < n) is_root[r] = 1;
  }
  std::vector<Vertex> idom(n + 1, kNoVertex);
  idom[n] = virtual_root;
  const auto intersect = [&](Vertex a, Vertex b) {
    while (a != b) {
      while (pos[a] > pos[b]) a = idom[a];
      while (pos[b] > pos[a]) b = idom[b];
    }
    return a;
  };
  for (bool changed = true; changed;) {
    changed = false;
    for (Vertex v : order) {
      Vertex now = is_root[v] ? virtual_root : kNoVertex;
      for (EdgeId e : g.in(v)) {
        const Vertex p = g.edge(e).from;
        if (pos[p] < 0 || idom[p] == kNoVertex) continue;
        now = now == kNoVertex ? p : intersect(p, now);
      }
      if (idom[v] != now) {
        idom[v] = now;
        changed = true;
      }
    }
  }
  DominatorTree t;
  t.idom_.assign(n, kNoVertex);
  t.children_.resize(n);
  t.pre_.assign(n, -1);
  t.post_.assign(n, -1);
  for (Vertex v : order) {
    if (idom[v] == virtual_root) {
      t.roots_.push_back(v);
    } else {
      t.idom_[v] = idom[v];
      t.children_[idom[v]].push_back(v);
    }
  }
  t.number();
  return t;
}

void DominatorTree::number() {
  int pre = 0, post = 0;
  std::vector<std::pair<Vertex, std::size_t>> stack;
  for (Vertex root : roots_) {
    pre_[root] = pre++;
    stack.emplace_back(root, 0);
    while (!stack.empty()) {
      const Vertex v = stack.back().first;
      if (stack.back().second < children_[v].size()) {
        const Vertex w = children_[v][stack.back().second++];
        pre_[w] = pre++;
        stack.emplace_back(w, 0);
      } else {
        post_[v] = post++;
        stack.pop_back();
      }
    }
  }
}

DominatorTree DominatorTree::build(const Digraph& g, std::span<const Vertex> roots) { return compute(g, roots); }

DominatorTree DominatorTree::build_post(const Digraph& g) {
  const std::size_t n = g.size();
  std::vector<Vertex> exits;
  for (Vertex v = 0; v < n; ++v) {
    if (g.out(v).empty()) exits.push_back(v);
  }
  // What can't reach an exit can't reach one through anything else either, so it's closed under
  // successors and ends in cycles that edges don't leave: one exit for each, its highest vertex.
  const std::vector<bool> reaches = reaching(g, exits);
  if (std::ranges::find(reaches, false) != reaches.end()) {
    const Components c = strongly_connected(g);
    std::vector<char> leaves(static_cast<std::size_t>(c.count), 0);
    std::vector<Vertex> highest(static_cast<std::size_t>(c.count), kNoVertex);
    for (Vertex v = 0; v < n; ++v) {
      if (reaches[v]) continue;
      const auto k = static_cast<std::size_t>(c.of[v]);
      if (highest[k] == kNoVertex || v > highest[k]) highest[k] = v;
      for (EdgeId e : g.out(v)) {
        if (c.of[g.edge(e).to] != c.of[v]) leaves[k] = 1;
      }
    }
    for (std::size_t k = 0; k < highest.size(); ++k) {
      if (highest[k] != kNoVertex && !leaves[k]) exits.push_back(highest[k]);
    }
  }
  return compute(g.reversed(), exits);
}

bool DominatorTree::dominates(Vertex a, Vertex b) const {
  if (a >= pre_.size() || b >= pre_.size() || pre_[a] < 0 || pre_[b] < 0) return false;
  return pre_[a] <= pre_[b] && post_[b] <= post_[a];
}

LoopForest find_loops(const Digraph& g, const DominatorTree& dominators, std::span<const Vertex> roots) {
  const std::size_t n = g.size();
  const std::vector<Vertex> order = reverse_postorder(g, roots);
  std::vector<int> pos(n, -1);
  for (std::size_t i = 0; i < order.size(); ++i) pos[order[i]] = static_cast<int>(i);

  // Natural loops, by header in reverse postorder.
  std::vector<std::vector<EdgeId>> back(n);
  std::vector<char> is_back(g.edge_count(), 0);
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    const Edge& edge = g.edge(e);
    if (pos[edge.from] >= 0 && dominators.dominates(edge.to, edge.from)) {
      back[edge.to].push_back(e);
      is_back[e] = 1;
    }
  }
  std::vector<Loop> loops;
  std::vector<char> in_body(n, 0);
  for (Vertex h : order) {
    if (back[h].empty()) continue;
    Loop loop;
    loop.header = h;
    loop.back_edges = back[h];
    std::vector<Vertex> queue{h};
    in_body[h] = 1;
    for (EdgeId e : back[h]) {
      const Vertex t = g.edge(e).from;
      if (!in_body[t]) {
        in_body[t] = 1;
        queue.push_back(t);
      }
    }
    for (std::size_t i = 1; i < queue.size(); ++i) {
      for (EdgeId e : g.in(queue[i])) {
        const Vertex p = g.edge(e).from;
        if (pos[p] >= 0 && !in_body[p]) {
          in_body[p] = 1;
          queue.push_back(p);
        }
      }
    }
    for (Vertex v : queue) in_body[v] = 0;
    std::ranges::sort(queue);
    loop.body = std::move(queue);
    loops.push_back(std::move(loop));
  }

  // Irreducible regions: the cycles left once natural back edges are gone.
  Digraph rest(n);
  for (EdgeId e = 0; e < g.edge_count(); ++e) {
    const Edge& edge = g.edge(e);
    if (!is_back[e] && pos[edge.from] >= 0 && pos[edge.to] >= 0) rest.add_edge(edge.from, edge.to);
  }
  const Components c = strongly_connected(rest);
  std::vector<std::vector<Vertex>> members(static_cast<std::size_t>(c.count));
  for (Vertex v = 0; v < n; ++v) {
    if (pos[v] >= 0) members[static_cast<std::size_t>(c.of[v])].push_back(v);
  }
  for (std::vector<Vertex>& m : members) {
    if (m.size() < 2) continue;  // a self-loop's edge is a natural back edge
    Loop loop;
    loop.header = *std::ranges::min_element(m, {}, [&](Vertex v) { return pos[v]; });
    loop.body = std::move(m);
    loop.irreducible = true;
    loops.push_back(std::move(loop));
  }

  // Outer before inner; each one's parent the smallest loop holding it.
  std::ranges::stable_sort(loops, [&](const Loop& a, const Loop& b) {
    if (a.body.size() != b.body.size()) return a.body.size() > b.body.size();
    return pos[a.header] < pos[b.header];
  });
  LoopForest out;
  out.innermost.assign(n, -1);
  for (std::size_t i = 0; i < loops.size(); ++i) {
    for (std::size_t j = i; j-- > 0;) {
      if (std::ranges::includes(loops[j].body, loops[i].body)) {
        loops[i].parent = static_cast<int>(j);
        loops[i].depth = loops[j].depth + 1;
        break;
      }
    }
    for (Vertex v : loops[i].body) out.innermost[v] = static_cast<int>(i);
  }
  out.loops = std::move(loops);
  return out;
}

std::vector<std::vector<Vertex>> control_dependences(const Digraph& g, const DominatorTree& post_dominators) {
  std::vector<std::vector<Vertex>> deps(g.size());
  for (const Edge& e : g.edges()) {
    const Vertex a = e.from, b = e.to;
    if (!post_dominators.reached(a) || !post_dominators.reached(b)) continue;
    if (b != a && post_dominators.dominates(b, a)) continue;
    const Vertex stop = post_dominators.idom(a);
    for (Vertex x = b; x != kNoVertex && x != stop; x = post_dominators.idom(x)) deps[x].push_back(a);
  }
  for (std::vector<Vertex>& d : deps) {
    std::ranges::sort(d);
    d.erase(std::unique(d.begin(), d.end()), d.end());
  }
  return deps;
}

namespace {

/// Cycle equivalence in an undirected multigraph with no bridges (Johnson, Pearson and Pingali's
/// figure 4): each edge's class, two edges sharing one when every cycle through either passes
/// the other. A depth-first search from `root` makes a tree; a tree edge's brackets are the back
/// edges from below it to above it, and two tree edges are equivalent when their bracket sets
/// are the same, which the sets' topmost bracket and size tell in constant time. A back edge is
/// equivalent to a tree edge it alone brackets, and to nothing else.
std::vector<int> cycle_classes(std::size_t vertices, const std::vector<Edge>& edges, Vertex root) {
  const std::size_t m = edges.size();
  std::vector<std::vector<EdgeId>> incident(vertices);
  for (EdgeId e = 0; e < m; ++e) {
    incident[edges[e].from].push_back(e);
    if (edges[e].to != edges[e].from) incident[edges[e].to].push_back(e);
  }
  std::vector<int> cls(m, -1);
  int next_class = 0;
  // The search: preorder numbers, tree children, and each back edge seen from its lower end.
  std::vector<int> num(vertices, -1);
  std::vector<Vertex> order;
  std::vector<EdgeId> parent_edge(vertices, kNoEdge);
  std::vector<std::vector<Vertex>> children(vertices);
  std::vector<std::vector<EdgeId>> up(vertices), down(vertices);  // back edges from a vertex, and into it
  std::vector<char> seen(m, 0);
  std::vector<std::pair<Vertex, std::size_t>> stack;
  num[root] = 0;
  order.push_back(root);
  stack.emplace_back(root, 0);
  while (!stack.empty()) {
    const Vertex v = stack.back().first;
    if (stack.back().second == incident[v].size()) {
      stack.pop_back();
      continue;
    }
    const EdgeId e = incident[v][stack.back().second++];
    if (seen[e]) continue;
    seen[e] = 1;
    const Vertex w = edges[e].from == v ? edges[e].to : edges[e].from;
    if (w == v) {
      cls[e] = next_class++;  // a self-loop is a cycle of its own
    } else if (num[w] < 0) {
      num[w] = static_cast<int>(order.size());
      order.push_back(w);
      parent_edge[w] = e;
      children[v].push_back(w);
      stack.emplace_back(w, 0);
    } else {
      // Not seen from w yet, so w is still being searched: an ancestor.
      up[v].push_back(e);
      down[w].push_back(e);
    }
  }

  // Bracket lists, linked through each bracket (a back edge, or a capping edge added below).
  struct List {
    int head = -1, tail = -1, size = 0;
  };
  std::vector<int> prev(m, -1), next(m, -1), recent_size(m, -1), recent_class(m, -1);
  const auto push = [&](List& l, int b) {
    prev[static_cast<std::size_t>(b)] = -1;
    next[static_cast<std::size_t>(b)] = l.head;
    if (l.head >= 0) {
      prev[static_cast<std::size_t>(l.head)] = b;
    } else {
      l.tail = b;
    }
    l.head = b;
    ++l.size;
  };
  const auto remove = [&](List& l, int b) {
    const int p = prev[static_cast<std::size_t>(b)], q = next[static_cast<std::size_t>(b)];
    if (p >= 0) {
      next[static_cast<std::size_t>(p)] = q;
    } else {
      l.head = q;
    }
    if (q >= 0) {
      prev[static_cast<std::size_t>(q)] = p;
    } else {
      l.tail = p;
    }
    --l.size;
  };
  const auto append = [&](List& into, List& from) {
    if (from.size == 0) return;
    if (into.size == 0) {
      into = from;
    } else {
      next[static_cast<std::size_t>(into.tail)] = from.head;
      prev[static_cast<std::size_t>(from.head)] = into.tail;
      into.tail = from.tail;
      into.size += from.size;
    }
    from = {};
  };
  constexpr int kNone = std::numeric_limits<int>::max();
  std::vector<List> lists(vertices);
  std::vector<int> hi(vertices, kNone);
  std::vector<std::vector<int>> capping_into(vertices);
  for (std::size_t k = order.size(); k-- > 0;) {
    const Vertex n = order[k];
    // How high the back edges from n and from below its children reach.
    int hi0 = kNone;
    for (EdgeId e : up[n]) hi0 = std::min(hi0, num[edges[e].from == n ? edges[e].to : edges[e].from]);
    int hi1 = kNone;
    Vertex hichild = kNoVertex;
    for (Vertex c : children[n]) {
      if (hi[c] < hi1) {
        hi1 = hi[c];
        hichild = c;
      }
    }
    hi[n] = std::min(hi0, hi1);
    int hi2 = kNone;
    for (Vertex c : children[n]) {
      if (c != hichild) hi2 = std::min(hi2, hi[c]);
    }
    List& l = lists[n];
    for (Vertex c : children[n]) append(l, lists[c]);
    for (int d : capping_into[n]) remove(l, d);
    for (EdgeId b : down[n]) {
      remove(l, static_cast<int>(b));
      if (cls[b] < 0) cls[b] = next_class++;
    }
    for (EdgeId b : up[n]) push(l, static_cast<int>(b));
    // Brackets from another child reaching above n's own: a capping edge over them, so they
    // can't change the size under the topmost bracket of the child reaching highest. Those that
    // end at n itself are gone already and need none. (The paper's figure tests hi2 < hi0 alone,
    // which caps them with an edge from n to n that nothing removes; graph_test's brute force
    // finds classes wrong then.)
    if (hi2 < hi0 && hi2 < num[n]) {
      const auto d = static_cast<int>(prev.size());
      prev.push_back(-1);
      next.push_back(-1);
      recent_size.push_back(-1);
      recent_class.push_back(-1);
      push(l, d);
      capping_into[order[static_cast<std::size_t>(hi2)]].push_back(d);
    }
    // The tree edge into n.
    if (parent_edge[n] == kNoEdge) continue;
    const EdgeId e = parent_edge[n];
    if (l.size == 0) {
      cls[e] = next_class++;  // a bridge: none in a graph closed into a cycle
      continue;
    }
    const auto b = static_cast<std::size_t>(l.head);
    if (recent_size[b] != l.size) {
      recent_size[b] = l.size;
      recent_class[b] = next_class++;
    }
    cls[e] = recent_class[b];
    if (recent_size[b] == 1 && b < m) cls[b] = cls[e];
  }
  for (int& c : cls) {
    if (c < 0) c = next_class++;  // what the search didn't reach
  }
  return cls;
}

}  // namespace

std::vector<Vertex> RegionTree::vertices(int region) const {
  std::vector<Vertex> out;
  std::vector<int> stack{region};
  while (!stack.empty()) {
    const Region& r = regions[static_cast<std::size_t>(stack.back())];
    stack.pop_back();
    out.insert(out.end(), r.vertices.begin(), r.vertices.end());
    stack.insert(stack.end(), r.children.begin(), r.children.end());
  }
  std::ranges::sort(out);
  return out;
}

bool RegionTree::within(int inner, int outer) const {
  for (int r = inner; r >= 0; r = regions[static_cast<std::size_t>(r)].parent) {
    if (r == outer) return true;
  }
  return false;
}

RegionTree program_structure_tree(const Digraph& g, std::span<const Vertex> roots) {
  const std::size_t n = g.size();
  RegionTree tree;
  tree.regions.emplace_back();
  tree.innermost.assign(n, 0);
  if (n == 0) return tree;
  // The graph closed: the start (n) to the roots and what they don't reach, the exits and each
  // endless loop's highest vertex to the end (n + 1), and the end back to the start.
  const auto start = static_cast<Vertex>(n), end = static_cast<Vertex>(n + 1);
  std::vector<Edge> edges(g.edges().begin(), g.edges().end());
  const std::size_t m = edges.size();
  std::vector<std::vector<EdgeId>> out(n + 2);
  for (Vertex v = 0; v < n; ++v) out[v].assign(g.out(v).begin(), g.out(v).end());
  const auto add = [&](Vertex from, Vertex to) {
    out[from].push_back(static_cast<EdgeId>(edges.size()));
    edges.push_back({from, to});
  };
  std::vector<char> reached(n, 0);
  std::vector<Vertex> queue;
  const auto reach = [&](Vertex v) {
    if (reached[v]) return;
    reached[v] = 1;
    queue.assign(1, v);
    for (std::size_t i = 0; i < queue.size(); ++i) {
      for (EdgeId e : g.out(queue[i])) {
        const Vertex w = g.edge(e).to;
        if (!reached[w]) {
          reached[w] = 1;
          queue.push_back(w);
        }
      }
    }
  };
  std::vector<Vertex> firsts;
  for (Vertex r : roots) {
    if (r < n && std::ranges::find(firsts, r) == firsts.end()) firsts.push_back(r);
  }
  for (Vertex r : firsts) {
    add(start, r);
    reach(r);
  }
  for (Vertex v = 0; v < n; ++v) {
    if (reached[v]) continue;
    add(start, v);
    firsts.push_back(v);
    reach(v);
  }
  std::vector<Vertex> lasts;
  for (Vertex v = 0; v < n; ++v) {
    if (g.out(v).empty()) lasts.push_back(v);
  }
  const std::vector<bool> to_exit = reaching(g, lasts);
  if (std::ranges::find(to_exit, false) != to_exit.end()) {
    // As for post-dominators: the cycles no edge leaves, each its highest vertex.
    const Components c = strongly_connected(g);
    std::vector<char> leaves(static_cast<std::size_t>(c.count), 0);
    std::vector<Vertex> highest(static_cast<std::size_t>(c.count), kNoVertex);
    for (Vertex v = 0; v < n; ++v) {
      if (to_exit[v]) continue;
      const auto k = static_cast<std::size_t>(c.of[v]);
      if (highest[k] == kNoVertex || v > highest[k]) highest[k] = v;
      for (EdgeId e : g.out(v)) {
        if (c.of[g.edge(e).to] != c.of[v]) leaves[k] = 1;
      }
    }
    for (std::size_t k = 0; k < highest.size(); ++k) {
      if (highest[k] != kNoVertex && !leaves[k]) lasts.push_back(highest[k]);
    }
    std::ranges::sort(lasts);
  }
  for (Vertex v : lasts) add(v, end);
  add(end, start);

  const std::vector<int> cls = cycle_classes(n + 2, edges, start);
  const int classes = cls.empty() ? 0 : *std::ranges::max_element(cls) + 1;
  std::vector<int> class_size(static_cast<std::size_t>(classes), 0), met(static_cast<std::size_t>(classes), 0), open(static_cast<std::size_t>(classes), -1);
  for (int c : cls) ++class_size[static_cast<std::size_t>(c)];

  // A directed search from the start meets each class's edges in dominance order: each edge
  // after the first closes the region the one before opened, each before the last opens one.
  struct Raw {
    int parent = -1;
    EdgeId entry = kNoEdge, exit = kNoEdge;
  };
  std::vector<Raw> raw(1);
  std::vector<int> region_of(n + 2, -1);
  region_of[start] = 0;
  std::vector<std::pair<Vertex, std::size_t>> stack{{start, 0}};
  while (!stack.empty()) {
    const Vertex u = stack.back().first;
    if (stack.back().second == out[u].size()) {
      stack.pop_back();
      continue;
    }
    const EdgeId e = out[u][stack.back().second++];
    int r = region_of[u];
    const auto k = static_cast<std::size_t>(cls[e]);
    const int at = met[k]++;
    if (at > 0) {
      const auto closed = static_cast<std::size_t>(open[k]);
      raw[closed].exit = e;
      r = raw[closed].parent;
    }
    if (at + 1 < class_size[k]) {
      raw.push_back({r, e, kNoEdge});
      open[k] = static_cast<int>(raw.size() - 1);
      r = open[k];
    }
    const Vertex w = edges[e].to;
    if (region_of[w] < 0) {
      region_of[w] = r;
      stack.emplace_back(w, 0);
    }
  }

  // The real vertices in each, and the regions kept: those holding some vertex, and not the
  // same ones as the region around them.
  std::vector<int> count(raw.size(), 0);
  for (Vertex v = 0; v < n; ++v) ++count[static_cast<std::size_t>(region_of[v])];
  for (std::size_t i = raw.size(); i-- > 1;) count[static_cast<std::size_t>(raw[i].parent)] += count[i];
  std::vector<int> kept(raw.size(), 0);
  Region& whole = tree.regions[0];
  whole.size = static_cast<int>(n);
  if (firsts.size() == 1) whole.entry_vertex = firsts[0];
  if (lasts.size() == 1) whole.exit_vertex = lasts[0];
  for (std::size_t i = 1; i < raw.size(); ++i) {
    const int parent = kept[static_cast<std::size_t>(raw[i].parent)];
    if (count[i] == 0 || count[i] == tree.regions[static_cast<std::size_t>(parent)].size) {
      kept[i] = parent;
      continue;
    }
    Region r;
    r.entry = raw[i].entry < m ? raw[i].entry : kNoEdge;
    r.exit = raw[i].exit < m ? raw[i].exit : kNoEdge;
    r.entry_vertex = edges[raw[i].entry].to;
    if (raw[i].exit != kNoEdge && edges[raw[i].exit].from < n) r.exit_vertex = edges[raw[i].exit].from;
    r.parent = parent;
    r.size = count[i];
    r.depth = tree.regions[static_cast<std::size_t>(parent)].depth + 1;
    kept[i] = static_cast<int>(tree.regions.size());
    tree.regions[static_cast<std::size_t>(parent)].children.push_back(kept[i]);
    tree.regions.push_back(std::move(r));
  }
  for (Vertex v = 0; v < n; ++v) {
    const int r = kept[static_cast<std::size_t>(region_of[v])];
    tree.innermost[v] = r;
    tree.regions[static_cast<std::size_t>(r)].vertices.push_back(v);
  }
  return tree;
}

}  // namespace geryon::graph
