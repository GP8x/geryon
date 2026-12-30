#include "geryon/graph/digraph.hh"

namespace geryon::graph {

Vertex Digraph::add_vertex() {
  out_.emplace_back();
  in_.emplace_back();
  return static_cast<Vertex>(out_.size() - 1);
}

EdgeId Digraph::add_edge(Vertex from, Vertex to) {
  const auto e = static_cast<EdgeId>(edges_.size());
  edges_.push_back({from, to});
  out_[from].push_back(e);
  in_[to].push_back(e);
  return e;
}

Digraph Digraph::reversed() const {
  Digraph r;
  r.edges_.reserve(edges_.size());
  for (const Edge& e : edges_) r.edges_.push_back({e.to, e.from});
  r.out_ = in_;
  r.in_ = out_;
  return r;
}

}  // namespace geryon::graph
