#pragma once

// Comparison: two versions of a function as one union graph, laid
// out once. Ghidra has no CFG diff; this is Geryon's own. Blocks match mutually best by the
// instruction correlation, then by structure; a matched pair is identical where every
// instruction of both is the same under the Listing view's ignores and each of its edges is matched
// and of the same kind; single-entry single-exit regions of identical blocks fold.

#include <functional>
#include <optional>
#include <set>
#include <vector>

#include "geryon/analysis/flow_graph.hh"
#include "geryon/base/error.hh"
#include "geryon/compare/function_diff.hh"
#include "geryon/graph/digraph.hh"

namespace geryon::compare {

struct GraphDiffOptions {
  DiffOptions listing;            ///< what an identical block may differ in (compare.listing.*)
  bool structural_match = true;   ///< compare.graph.structural_match
  int fold_min_blocks = 2;        ///< compare.graph.fold_min_blocks
};

struct GraphDiff {
  enum class Status { Identical, Changed, OnlyA, OnlyB };
  /// A vertex of the union: a matched pair of blocks, or a block one side has alone.
  struct Block {
    graph::Vertex a = graph::kNoVertex, b = graph::kNoVertex;  ///< the sides' flow graph vertices
    Status status = Status::Identical;
    bool structural = false;  ///< matched by structure, not by the correlation
    /// The function diff's rows of its instructions, in row order: a unified diff of the block.
    std::vector<int> rows;
  };
  struct Edge {
    graph::EdgeId a = graph::kNoEdge, b = graph::kNoEdge;  ///< the sides' flow graph edges
    Status status = Status::Identical;  ///< Changed: both sides have it, of another kind
  };
  /// A single-entry single-exit region of identical blocks, folded to one vertex.
  struct Fold {
    std::vector<graph::Vertex> blocks;  ///< union vertices, sorted
    int instructions = 0;               ///< A's in it
  };

  analysis::FlowGraph a, b;
  FunctionDiff rows;
  /// The union, a vertex per Block and an edge per Edge, in the same order.
  graph::Digraph graph;
  std::vector<Block> blocks;
  std::vector<Edge> edges;
  graph::Vertex entry = graph::kNoVertex;
  std::vector<Fold> folds;  ///< disjoint, the outermost such regions
  std::vector<graph::Vertex> of_a, of_b;  ///< each side's flow graph vertex: its union vertex
  int identical = 0, changed = 0, only_a = 0, only_b = 0;  ///< blocks
};

/// The union graph of `a` and `b`; `stop` as correlate's. Fails where either has no flow graph
/// (no instruction at its entry).
[[nodiscard]] Result<GraphDiff> diff_graphs(const Side& a, const Side& b, const GraphDiffOptions& options = {}, const std::function<bool()>& stop = {});

/// A line of a block as a unified diff shows it: ' ' an instruction the same on both
/// sides, '-' A's alone or as it was, '+' B's alone or as it is.
struct UnifiedLine {
  char mark = ' ';
  program::Address at;
  bool a_side = true;  ///< `at` is A's; else B's
};
/// The block's lines in row order, a changed pair as A's line then B's.
[[nodiscard]] std::vector<UnifiedLine> unified_lines(const GraphDiff& d, graph::Vertex block);

/// The union as drawn: each fold not in `open` one vertex, every other block a vertex of its own,
/// and an edge for each union edge between two drawn vertices.
struct FoldedGraph {
  graph::Digraph graph;
  std::vector<std::vector<graph::Vertex>> members;  ///< per drawn vertex: its union vertices
  std::vector<int> fold;                            ///< per drawn vertex: its fold, or -1
  std::vector<graph::EdgeId> edges;                 ///< per drawn edge: its union edge
  std::vector<graph::Vertex> drawn_of;              ///< per union vertex
  graph::Vertex entry = graph::kNoVertex;
};
[[nodiscard]] FoldedGraph folded(const GraphDiff& d, const std::set<int>& open = {});

}  // namespace geryon::compare
