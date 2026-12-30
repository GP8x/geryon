#include "geryon/compare/graph_diff.hh"

#include <algorithm>
#include <iterator>
#include <map>
#include <set>
#include <utility>

#include "geryon/graph/analysis.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"

namespace geryon::compare {

using graph::EdgeId;
using graph::kNoEdge;
using graph::kNoVertex;
using graph::Vertex;
using program::Address;

namespace {

/// A side's blocks by where they start, to find the one holding an address.
class BlockIndex {
 public:
  explicit BlockIndex(const analysis::FlowGraph& g) : g_(g) {
    for (Vertex v = 0; v < g.blocks.size(); ++v) by_first_.emplace(g.blocks[v].first, v);
  }
  [[nodiscard]] Vertex at(Address a) const {
    auto it = by_first_.upper_bound(a);
    if (it == by_first_.begin()) return kNoVertex;
    --it;
    const analysis::CodeBlock& b = g_.blocks[it->second];
    return b.first.space == a.space && a.offset <= b.last.offset ? it->second : kNoVertex;
  }

 private:
  const analysis::FlowGraph& g_;
  std::map<Address, Vertex> by_first_;
};

/// Each block's best partner by the correlated instructions it holds: the block most of them land
/// in, the first such by vertex where two tie; none for a block with none correlated.
std::vector<Vertex> best_partners(const std::map<Address, Address>& map, const BlockIndex& from, const BlockIndex& to, std::size_t count) {
  std::vector<std::map<Vertex, int>> votes(count);
  for (const auto& [x, y] : map) {
    const Vertex u = from.at(x), v = to.at(y);
    if (u != kNoVertex && v != kNoVertex) ++votes[u][v];
  }
  std::vector<Vertex> best(count, kNoVertex);
  for (std::size_t u = 0; u < count; ++u) {
    int most = 0;
    for (const auto& [v, n] : votes[u]) {
      if (n > most) {
        most = n;
        best[u] = v;
      }
    }
  }
  return best;
}

/// The unmatched blocks next to a matched neighbor's partner in the same direction, for each of
/// `u`'s matched neighbors, intersected; none where `u` has no matched neighbor.
std::optional<std::set<Vertex>> candidates(Vertex u, const graph::Digraph& here, const graph::Digraph& there, const std::vector<Vertex>& partner,
                                           const std::vector<Vertex>& partner_there) {
  std::optional<std::set<Vertex>> out;
  const auto narrow = [&](std::set<Vertex> next) {
    if (!out) {
      out = std::move(next);
    } else {
      std::set<Vertex> both;
      std::ranges::set_intersection(*out, next, std::inserter(both, both.begin()));
      out = std::move(both);
    }
  };
  for (const EdgeId e : here.in(u)) {
    const Vertex p = here.edge(e).from;
    if (p == u || partner[p] == kNoVertex) continue;
    std::set<Vertex> next;
    for (const EdgeId f : there.out(partner[p])) {
      if (const Vertex s = there.edge(f).to; partner_there[s] == kNoVertex) next.insert(s);
    }
    narrow(std::move(next));
  }
  for (const EdgeId e : here.out(u)) {
    const Vertex s = here.edge(e).to;
    if (s == u || partner[s] == kNoVertex) continue;
    std::set<Vertex> next;
    for (const EdgeId f : there.in(partner[s])) {
      if (const Vertex p = there.edge(f).from; partner_there[p] == kNoVertex) next.insert(p);
    }
    narrow(std::move(next));
  }
  return out;
}

}  // namespace

Result<GraphDiff> diff_graphs(const Side& a, const Side& b, const GraphDiffOptions& options, const std::function<bool()>& stop) {
  if (a.model == nullptr || a.function == nullptr || b.model == nullptr || b.function == nullptr) return fail(Errc::InvalidArgument, "a graph diff needs two functions");
  auto rows = diff_functions(a, b, options.listing, stop);
  if (!rows) return std::unexpected(rows.error());
  auto flow_a = analysis::function_flow_graph(*a.model, *a.function);
  if (!flow_a) return fail(Errc::NotFound, "No instruction at function entry point: " + a.function->entry.str());
  auto flow_b = analysis::function_flow_graph(*b.model, *b.function);
  if (!flow_b) return fail(Errc::NotFound, "No instruction at function entry point: " + b.function->entry.str());
  GraphDiff out;
  out.a = std::move(*flow_a);
  out.b = std::move(*flow_b);
  out.rows = std::move(*rows);
  const BlockIndex index_a(out.a), index_b(out.b);
  const std::size_t na = out.a.blocks.size(), nb = out.b.blocks.size();

  // Mutually best by the correlation, then by structure.
  std::vector<Vertex> a_to_b(na, kNoVertex), b_to_a(nb, kNoVertex);
  std::vector<bool> structural_a(na, false);
  const std::vector<Vertex> best_a = best_partners(out.rows.correlation.a_to_b, index_a, index_b, na);
  const std::vector<Vertex> best_b = best_partners(out.rows.correlation.b_to_a, index_b, index_a, nb);
  for (Vertex u = 0; u < na; ++u) {
    const Vertex v = best_a[u];
    if (v != kNoVertex && best_b[v] == u) {
      a_to_b[u] = v;
      b_to_a[v] = u;
    }
  }
  if (options.structural_match) {
    const auto match = [&](Vertex u, Vertex v) {
      a_to_b[u] = v;
      b_to_a[v] = u;
      structural_a[u] = true;
    };
    // The entries are each other's where nothing else took them.
    if (out.a.entry != kNoVertex && out.b.entry != kNoVertex && a_to_b[out.a.entry] == kNoVertex && b_to_a[out.b.entry] == kNoVertex) match(out.a.entry, out.b.entry);
    for (bool found = true; found;) {
      if (stop && stop()) return fail(Errc::Canceled, "the comparison was stopped");
      found = false;
      for (Vertex u = 0; u < na; ++u) {
        if (a_to_b[u] != kNoVertex) continue;
        const auto here = candidates(u, out.a.graph, out.b.graph, a_to_b, b_to_a);
        if (!here || here->size() != 1) continue;
        const Vertex v = *here->begin();
        const auto back = candidates(v, out.b.graph, out.a.graph, b_to_a, a_to_b);
        if (!back || back->size() != 1 || *back->begin() != u) continue;
        match(u, v);
        found = true;
      }
    }
  }

  // The union: A's blocks in order, each with its partner, then B's left.
  out.of_a.assign(na, kNoVertex);
  out.of_b.assign(nb, kNoVertex);
  for (Vertex u = 0; u < na; ++u) {
    GraphDiff::Block block;
    block.a = u;
    block.b = a_to_b[u];
    block.structural = structural_a[u];
    block.status = block.b == kNoVertex ? GraphDiff::Status::OnlyA : GraphDiff::Status::Identical;
    out.of_a[u] = out.graph.add_vertex();
    if (block.b != kNoVertex) out.of_b[block.b] = out.of_a[u];
    out.blocks.push_back(block);
  }
  for (Vertex v = 0; v < nb; ++v) {
    if (out.of_b[v] != kNoVertex) continue;
    GraphDiff::Block block;
    block.b = v;
    block.status = GraphDiff::Status::OnlyB;
    out.of_b[v] = out.graph.add_vertex();
    out.blocks.push_back(block);
  }
  out.entry = out.a.entry != kNoVertex ? out.of_a[out.a.entry] : kNoVertex;

  // Edges: an A edge with a B edge between the same union vertices, of the same kind where there's
  // one (identical), else of another (changed); the rest one side's alone.
  std::map<std::pair<Vertex, Vertex>, std::vector<EdgeId>> b_edges;
  for (EdgeId f = 0; f < out.b.graph.edge_count(); ++f) {
    const graph::Edge& e = out.b.graph.edge(f);
    b_edges[{out.of_b[e.from], out.of_b[e.to]}].push_back(f);
  }
  std::vector<bool> b_used(out.b.graph.edge_count(), false);
  const auto add_edge = [&](Vertex from, Vertex to, EdgeId ea, EdgeId eb, GraphDiff::Status status) {
    out.graph.add_edge(from, to);
    out.edges.push_back({ea, eb, status});
  };
  for (EdgeId e = 0; e < out.a.graph.edge_count(); ++e) {
    const graph::Edge& edge = out.a.graph.edge(e);
    const Vertex from = out.of_a[edge.from], to = out.of_a[edge.to];
    std::vector<EdgeId>& there = b_edges[{from, to}];
    const analysis::EdgeRole role = analysis::edge_role(out.a, e);
    auto same = std::ranges::find_if(there, [&](EdgeId f) { return !b_used[f] && analysis::edge_role(out.b, f) == role; });
    if (same == there.end()) same = std::ranges::find_if(there, [&](EdgeId f) { return !b_used[f]; });
    if (same == there.end()) {
      add_edge(from, to, e, kNoEdge, GraphDiff::Status::OnlyA);
      continue;
    }
    b_used[*same] = true;
    add_edge(from, to, e, *same, analysis::edge_role(out.b, *same) == role ? GraphDiff::Status::Identical : GraphDiff::Status::Changed);
  }
  for (EdgeId f = 0; f < out.b.graph.edge_count(); ++f) {
    if (b_used[f]) continue;
    const graph::Edge& edge = out.b.graph.edge(f);
    add_edge(out.of_b[edge.from], out.of_b[edge.to], kNoEdge, f, GraphDiff::Status::OnlyB);
  }

  // Each block's rows, and a matched pair's status: identical where each row is the same, bytes
  // and all, its two instructions in this pair, and each of its edges is identical.
  for (int r = 0; r < static_cast<int>(out.rows.rows.size()); ++r) {
    const DiffRow& row = out.rows.rows[static_cast<std::size_t>(r)];
    const Vertex ua = row.a ? index_a.at(*row.a) : kNoVertex, ub = row.b ? index_b.at(*row.b) : kNoVertex;
    const Vertex va = ua != kNoVertex ? out.of_a[ua] : kNoVertex, vb = ub != kNoVertex ? out.of_b[ub] : kNoVertex;
    if (va != kNoVertex) out.blocks[va].rows.push_back(r);
    if (vb != kNoVertex && vb != va) out.blocks[vb].rows.push_back(r);
    const bool same = row.status == DiffRow::Status::Same && !row.bytes_differ && va == vb;
    for (const Vertex v : {va, vb}) {
      if (v != kNoVertex && !same && out.blocks[v].status == GraphDiff::Status::Identical) out.blocks[v].status = GraphDiff::Status::Changed;
    }
  }
  for (EdgeId e = 0; e < out.edges.size(); ++e) {
    if (out.edges[e].status == GraphDiff::Status::Identical) continue;
    const graph::Edge& edge = out.graph.edge(e);
    for (const Vertex v : {edge.from, edge.to}) {
      if (out.blocks[v].status == GraphDiff::Status::Identical) out.blocks[v].status = GraphDiff::Status::Changed;
    }
  }
  for (const GraphDiff::Block& block : out.blocks) {
    switch (block.status) {
      case GraphDiff::Status::Identical: ++out.identical; break;
      case GraphDiff::Status::Changed: ++out.changed; break;
      case GraphDiff::Status::OnlyA: ++out.only_a; break;
      case GraphDiff::Status::OnlyB: ++out.only_b; break;
    }
  }

  // The outermost single-entry single-exit regions whose blocks and edges inside are all identical,
  // of at least fold_min_blocks blocks.
  if (out.entry != kNoVertex && options.fold_min_blocks > 0) {
    const Vertex roots[] = {out.entry};
    const graph::RegionTree tree = graph::program_structure_tree(out.graph, roots);
    std::vector<bool> in_region(out.graph.size(), false);
    std::vector<int> work{0};
    while (!work.empty()) {
      const int r = work.back();
      work.pop_back();
      const std::vector<Vertex> vertices = tree.vertices(r);
      bool fold = static_cast<int>(vertices.size()) >= options.fold_min_blocks;
      for (const Vertex v : vertices) {
        fold = fold && out.blocks[v].status == GraphDiff::Status::Identical;
        in_region[v] = true;
      }
      for (EdgeId e = 0; fold && e < out.edges.size(); ++e) {
        const graph::Edge& edge = out.graph.edge(e);
        if (in_region[edge.from] && in_region[edge.to] && out.edges[e].status != GraphDiff::Status::Identical) fold = false;
      }
      for (const Vertex v : vertices) in_region[v] = false;
      if (fold) {
        GraphDiff::Fold f;
        f.blocks = vertices;
        for (const Vertex v : vertices) {
          for (const int row : out.blocks[v].rows) {
            if (out.rows.rows[static_cast<std::size_t>(row)].a) ++f.instructions;
          }
        }
        out.folds.push_back(std::move(f));
        continue;
      }
      const std::vector<int>& children = tree.regions[static_cast<std::size_t>(r)].children;
      for (auto it = children.rbegin(); it != children.rend(); ++it) work.push_back(*it);
    }
  }
  return out;
}

std::vector<UnifiedLine> unified_lines(const GraphDiff& d, Vertex block) {
  std::vector<UnifiedLine> out;
  if (block >= d.blocks.size()) return out;
  const GraphDiff::Block& here = d.blocks[block];
  for (const int r : here.rows) {
    const DiffRow& row = d.rows.rows[static_cast<std::size_t>(r)];
    const bool a_here = row.a && here.a != kNoVertex && d.a.blocks[here.a].first <= *row.a && *row.a <= d.a.blocks[here.a].last && row.a->space == d.a.blocks[here.a].first.space;
    const bool b_here = row.b && here.b != kNoVertex && d.b.blocks[here.b].first <= *row.b && *row.b <= d.b.blocks[here.b].last && row.b->space == d.b.blocks[here.b].first.space;
    if (a_here && b_here && row.status == DiffRow::Status::Same && !row.bytes_differ) {
      out.push_back({' ', *row.a, true});
      continue;
    }
    if (a_here) out.push_back({'-', *row.a, true});
    if (b_here) out.push_back({'+', *row.b, false});
  }
  return out;
}

FoldedGraph folded(const GraphDiff& d, const std::set<int>& open) {
  FoldedGraph out;
  out.drawn_of.assign(d.blocks.size(), kNoVertex);
  for (int f = 0; f < static_cast<int>(d.folds.size()); ++f) {
    if (open.contains(f)) continue;
    const Vertex v = out.graph.add_vertex();
    out.members.push_back(d.folds[static_cast<std::size_t>(f)].blocks);
    out.fold.push_back(f);
    for (const Vertex u : d.folds[static_cast<std::size_t>(f)].blocks) out.drawn_of[u] = v;
  }
  for (Vertex u = 0; u < d.blocks.size(); ++u) {
    if (out.drawn_of[u] != kNoVertex) continue;
    out.drawn_of[u] = out.graph.add_vertex();
    out.members.push_back({u});
    out.fold.push_back(-1);
  }
  for (EdgeId e = 0; e < d.graph.edge_count(); ++e) {
    const graph::Edge& edge = d.graph.edge(e);
    const Vertex from = out.drawn_of[edge.from], to = out.drawn_of[edge.to];
    if (from == to && out.fold[from] >= 0) continue;  // inside a fold
    out.graph.add_edge(from, to);
    out.edges.push_back(e);
  }
  out.entry = d.entry != kNoVertex ? out.drawn_of[d.entry] : kNoVertex;
  return out;
}

}  // namespace geryon::compare
