#pragma once

#include <span>
#include <vector>

#include "geryon/graph/digraph.hh"

namespace geryon::graph {

/// The vertices a depth-first search from `roots` (in that order) reaches, in reverse postorder,
/// each vertex's successors taken in edge order. Iterative, so any depth is fine.
[[nodiscard]] std::vector<Vertex> reverse_postorder(const Digraph& g, std::span<const Vertex> roots);

/// What `from` reaches, forward (itself included).
[[nodiscard]] std::vector<bool> reachable_from(const Digraph& g, std::span<const Vertex> from);
/// What reaches `to` (itself included).
[[nodiscard]] std::vector<bool> reaching(const Digraph& g, std::span<const Vertex> to);

/// The edges on some path from `from` to `to`: each leaving a vertex `from` reaches for one that
/// reaches `to`. In linear time, where Ghidra's path highlight lists every path.
[[nodiscard]] std::vector<EdgeId> edges_between(const Digraph& g, Vertex from, Vertex to);

/// Strongly connected components (Tarjan's, iterative): each vertex's component, numbered so a
/// component's successors come before it (reverse topological order).
struct Components {
  std::vector<int> of;  ///< per vertex
  int count = 0;
};
[[nodiscard]] Components strongly_connected(const Digraph& g);

/// A dominator tree (Cooper, Harvey and Kennedy). Built from several roots, or with vertices
/// those roots don't reach, the tree hangs under a virtual root that idom() reports as
/// kNoVertex; unreached vertices aren't in it.
class DominatorTree {
 public:
  /// Dominators from `roots`.
  [[nodiscard]] static DominatorTree build(const Digraph& g, std::span<const Vertex> roots);
  /// Post-dominators: dominators of the reversed graph from the exits, the vertices with no
  /// successors. What never reaches an exit ends in cycles no edge leaves (endless loops): each
  /// of those gets an exit of its own, its highest-numbered vertex.
  [[nodiscard]] static DominatorTree build_post(const Digraph& g);

  [[nodiscard]] bool reached(Vertex v) const { return pre_[v] >= 0; }
  /// The immediate dominator, or kNoVertex for a root or a vertex not reached.
  [[nodiscard]] Vertex idom(Vertex v) const { return idom_[v]; }
  /// Whether `a` dominates `b` (every vertex dominates itself). False if either isn't reached.
  [[nodiscard]] bool dominates(Vertex a, Vertex b) const;
  [[nodiscard]] std::span<const Vertex> children(Vertex v) const { return children_[v]; }
  /// The vertices directly under the virtual root.
  [[nodiscard]] std::span<const Vertex> roots() const { return roots_; }

 private:
  static DominatorTree compute(const Digraph& g, std::span<const Vertex> roots);
  void number();

  std::vector<Vertex> idom_;
  std::vector<std::vector<Vertex>> children_;
  std::vector<Vertex> roots_;
  std::vector<int> pre_, post_;
};

/// A loop: a natural loop (the vertices that reach a back edge's source without passing its
/// header, every back edge to one header together), or an irreducible region (a cycle the
/// natural loops leave, entered at more than one vertex), its header the first of it a
/// depth-first search from the roots meets.
struct Loop {
  Vertex header = kNoVertex;
  std::vector<Vertex> body;         ///< sorted, the header included
  std::vector<EdgeId> back_edges;   ///< natural loops: the edges to the header from its body
  int parent = -1;                  ///< the innermost loop holding this one
  int depth = 1;                    ///< 1 for an outermost loop
  bool irreducible = false;
};

struct LoopForest {
  std::vector<Loop> loops;  ///< outer loops before the loops they hold
  std::vector<int> innermost;  ///< per vertex: its innermost loop, or -1
};
[[nodiscard]] LoopForest find_loops(const Digraph& g, const DominatorTree& dominators, std::span<const Vertex> roots);

/// Control dependence (Ferrante, Ottenstein and Warren): for each vertex, the vertices whose
/// branch decides whether it runs, sorted. From the post-dominator tree: for an edge a→b where b
/// doesn't post-dominate a, b and its post-dominators up to ipdom(a) depend on a.
[[nodiscard]] std::vector<std::vector<Vertex>> control_dependences(const Digraph& g, const DominatorTree& post_dominators);

/// A single-entry, single-exit region: vertices that flow enters by one edge and leaves by one
/// edge (Johnson, Pearson and Pingali's canonical regions). Two regions are nested or disjoint.
struct Region {
  EdgeId entry = kNoEdge;  ///< the edge in, or kNoEdge where flow starts in the region
  EdgeId exit = kNoEdge;   ///< the edge out, or kNoEdge where flow ends in it
  Vertex entry_vertex = kNoVertex;  ///< the entry edge's target, or the vertex flow starts at
  /// The exit edge's source; where flow ends in the region, the one vertex it ends at (an endless
  /// loop's highest vertex standing in for an exit, as for post-dominators), or kNoVertex.
  Vertex exit_vertex = kNoVertex;
  int parent = -1;
  std::vector<int> children;     ///< in the order a depth-first search from the roots meets them
  std::vector<Vertex> vertices;  ///< those in it and in none of its children, sorted
  int size = 0;                  ///< all its vertices, its children's included
  int depth = 0;                 ///< 0 for the whole graph
};

/// The program structure tree: the canonical regions and how they nest.
struct RegionTree {
  std::vector<Region> regions;  ///< region 0 is the whole graph; parents come before children
  std::vector<int> innermost;   ///< per vertex: the smallest region holding it
  /// All of a region's vertices, sorted.
  [[nodiscard]] std::vector<Vertex> vertices(int region) const;
  /// Whether `inner` is `outer` or lies within it.
  [[nodiscard]] bool within(int inner, int outer) const;
};

/// The program structure tree (Johnson, Pearson and Pingali, PLDI 1994), in linear time. The
/// graph is closed as theirs is: a virtual start leads to the roots and then to each vertex they
/// don't reach, in order; each vertex without successors leads to a virtual end, as does each
/// endless loop's highest vertex; the end leads back to the start. Edges are cycle equivalent
/// when every cycle through one passes the other, found from the bracket sets of an undirected
/// depth-first search; the edges of a class, in the order a directed search from the start meets
/// them (their order by dominance), bound a chain of canonical regions. A region holding no
/// vertex, or the same vertices as the one around it, is left out, so region 0 is the whole graph.
[[nodiscard]] RegionTree program_structure_tree(const Digraph& g, std::span<const Vertex> roots);

}  // namespace geryon::graph
