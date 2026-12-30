#include "geryon/asm/context_graph.hh"

#include <algorithm>
#include <functional>
#include <queue>
#include <set>

#include "geryon/asm/resolver.hh"

namespace geryon::assembler {

ContextGraph::ContextGraph(const Language& language, const Grammar& grammar) : grammar_(grammar), start_(grammar.start_name()) {
  // The start may be "$S" once the parser has augmented the grammar; the prefixes are
  // instruction's.
  start_ = "instruction";
  if (const Production* rec = grammar.pure_recursion(start_)) {
    for (const Semantic* s : grammar.semantics(*rec)) semantics_.push_back(s);
  }
  // The default context's distances, as Java's constructor computes them.
  if (const std::optional<PatternBlock> def = language.default_context()) (void)source(vertex(def->fill_mask(), start_));
}

int ContextGraph::vertex(const PatternBlock& ctx, const std::string& table) const {
  // HashMap<Vertex>: the context's hash and the table's, then equality (semantic contexts).
  const std::int32_t h = jiadd(jimul(ctx.hash(), 31), java_hash(std::string_view(table)));
  auto [lo, hi] = by_hash_.equal_range(h);
  for (auto it = lo; it != hi; ++it) {
    const Vertex& v = vertices_[static_cast<std::size_t>(it->second)];
    if (v.table == table && v.ctx.equals(ctx)) return it->second;
  }
  const int id = static_cast<int>(vertices_.size());
  vertices_.push_back({ctx, table});
  by_hash_.emplace(h, id);
  return id;
}

const std::vector<int>& ContextGraph::out_edges(int v) const {
  if (const auto it = out_.find(v); it != out_.end()) return it->second;
  std::vector<int> result;
  const Vertex from = vertices_[static_cast<std::size_t>(v)];
  if (from.table == start_) {
    for (const Semantic* sem : semantics_) {
      const Constructor& ct = *sem->constructor();
      for (const Res& rc : sem->patterns()) {
        const std::optional<PatternBlock> outer = from.ctx.combine(rc->ctx);
        if (!outer) continue;
        if (ct.operands.empty()) continue;
        // inst_start in a context op here: Java's NullPointerException.
        const Res irc = apply_context_changes_forward(*sem, Vals{}, rec::context_only(*outer, "For context transition"));
        for (std::size_t i = 0; i < ct.operands.size(); ++i) {
          const Operand& op = ct.operands[i];
          if (op.defining == nullptr || op.defining->kind != Symbol::Kind::Subtable || op.defining->name != from.table) continue;
          const int to = vertex(irc->ctx, op.defining->name);
          const bool known = std::ranges::any_of(result, [&](int e) {
            const Edge& x = edges_[static_cast<std::size_t>(e)];
            return x.sem == sem && x.op == static_cast<int>(i) && x.to == to;
          });
          if (known) continue;
          edges_.push_back({sem, static_cast<int>(i), v, to});
          result.push_back(static_cast<int>(edges_.size()) - 1);
        }
      }
    }
  }
  return out_.emplace(v, std::move(result)).first->second;
}

const ContextGraph::Source& ContextGraph::source(int v) const {
  if (const auto it = sources_.find(v); it != sources_.end()) return it->second;
  // Dijkstra, unit weights, no further than there are prefixes; every optimal in-edge kept.
  Source src;
  const int max = static_cast<int>(semantics_.size());
  std::map<int, int> queued;  // vertex -> distance, not yet visited
  std::set<std::pair<int, int>> queue;  // (distance, vertex)
  queued[v] = 0;
  queue.emplace(0, v);
  while (!queue.empty()) {
    const auto [d, u] = *queue.begin();
    queue.erase(queue.begin());
    queued.erase(u);
    src.distance[u] = d;
    for (const int e : out_edges(u)) {
      const int nd = d + 1;
      if (nd > max) continue;
      const int dest = edges_[static_cast<std::size_t>(e)].to;
      if (src.distance.contains(dest)) continue;
      const auto it = queued.find(dest);
      if (it == queued.end()) {
        queued[dest] = nd;
        queue.emplace(nd, dest);
        src.best_ins[dest].push_back(e);
      } else if (nd < it->second) {
        queue.erase({it->second, dest});
        it->second = nd;
        queue.emplace(nd, dest);
        src.best_ins[dest].assign(1, e);
      } else if (nd == it->second) {
        src.best_ins[dest].push_back(e);
      }
    }
  }
  return sources_.emplace(v, std::move(src)).first->second;
}

std::vector<std::vector<const Semantic*>> ContextGraph::optimal_applications(const PatternBlock& src_ctx, const PatternBlock& dst_ctx) const {
  const int s = vertex(src_ctx, start_);
  const Source& src = source(s);
  // The visited vertices matching dst at the least distance.
  std::vector<int> best;
  std::optional<int> best_distance;
  for (const auto& [v, d] : src.distance) {
    const Vertex& vx = vertices_[static_cast<std::size_t>(v)];
    if (vx.table != start_ || !vx.ctx.combine(dst_ctx)) continue;
    if (!best_distance || d < *best_distance) {
      best.assign(1, v);
      best_distance = d;
    } else if (d == *best_distance) {
      best.push_back(v);
    }
  }
  // Every optimal path to each, as its semantics outermost first; equal sequences once.
  std::vector<std::vector<const Semantic*>> paths;
  std::vector<const Semantic*> so_far;
  const std::function<void(int)> walk = [&](int at) {
    if (at == s) {
      std::vector<const Semantic*> path(so_far.rbegin(), so_far.rend());
      if (std::ranges::find(paths, path) == paths.end()) paths.push_back(std::move(path));
      return;
    }
    const auto it = src.best_ins.find(at);
    if (it == src.best_ins.end()) return;
    for (const int e : it->second) {
      const Edge& edge = edges_[static_cast<std::size_t>(e)];
      so_far.push_back(edge.sem);
      walk(edge.from);
      so_far.pop_back();
    }
  };
  for (const int d : best) walk(d);
  std::ranges::stable_sort(paths, [](const std::vector<const Semantic*>& a, const std::vector<const Semantic*>& b) {
    if (a.size() != b.size()) return a.size() < b.size();
    for (std::size_t i = 0; i < a.size(); ++i) {
      const int c = a[i]->constructor()->compare(*b[i]->constructor());
      if (c != 0) return c < 0;
    }
    return false;
  });
  return paths;
}

}  // namespace geryon::assembler
