#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>

namespace geryon::graph {

using Vertex = std::uint32_t;
using EdgeId = std::uint32_t;
inline constexpr Vertex kNoVertex = std::numeric_limits<Vertex>::max();
inline constexpr EdgeId kNoEdge = std::numeric_limits<EdgeId>::max();

struct Edge {
  Vertex from = 0, to = 0;
};

/// A directed multigraph: vertices and edges numbered densely in the order they were added, and
/// each vertex's edges kept in that order too, so whatever walks it is repeatable.
class Digraph {
 public:
  Digraph() = default;
  explicit Digraph(std::size_t vertices) : out_(vertices), in_(vertices) {}

  Vertex add_vertex();
  EdgeId add_edge(Vertex from, Vertex to);

  [[nodiscard]] std::size_t size() const { return out_.size(); }
  [[nodiscard]] std::size_t edge_count() const { return edges_.size(); }
  [[nodiscard]] const Edge& edge(EdgeId e) const { return edges_[e]; }
  [[nodiscard]] const std::vector<Edge>& edges() const { return edges_; }
  [[nodiscard]] std::span<const EdgeId> out(Vertex v) const { return out_[v]; }
  [[nodiscard]] std::span<const EdgeId> in(Vertex v) const { return in_[v]; }

  /// The same vertices and edge numbers, every edge turned around.
  [[nodiscard]] Digraph reversed() const;

 private:
  std::vector<Edge> edges_;
  std::vector<std::vector<EdgeId>> out_, in_;
};

}  // namespace geryon::graph
