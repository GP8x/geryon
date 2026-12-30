#pragma once

#include <atomic>
#include <optional>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/graph/flowchart.hh"
#include "geryon/graph/layout.hh"

namespace geryon::graph {

/// The arrangements for graphs that aren't control flow: call graphs, type graphs,
/// program graphs, scripts' graphs. Each of Ghidra's 17 named arrangements maps to one of these
/// Ghidra's function graph's two Flow Charts are offered too, as they suit any graph with
/// roots.
enum class Arrangement {
  Layered,        ///< the layered layout, cycles broken by a depth-first search
  Tree,           ///< a spanning tree, each parent over its children
  TreeCompact,    ///< the same, subtrees packed by their outlines (Reingold and Tilford)
  Radial,         ///< the tree on rings, a ring per depth
  RadialCompact,  ///< the same, each subtree's share of a ring by its leaves
  Balloon,        ///< each subtree on a circle round its parent
  Circle,         ///< every vertex on one circle, in depth-first order
  Force,          ///< force-directed (Fruchterman and Reingold, with a Barnes-Hut tree)
  ForceBalanced,  ///< stress majorization: distances in the drawing near those in the graph
  FlowChart,      ///< Ghidra's Flow Chart: a spanning tree on a grid, edges routed orthogonally
  FlowChartLeft,  ///< Ghidra's Flow Chart (Left): the same, each parent over its first child
};

struct ArrangementInfo {
  Arrangement arrangement;
  std::string_view id;    ///< "layered", "tree" …
  std::string_view name;  ///< as a menu shows it
};
[[nodiscard]] const std::vector<ArrangementInfo>& arrangements();
[[nodiscard]] std::optional<Arrangement> arrangement_by_id(std::string_view id);

struct ArrangeOptions {
  double gap = 40;          ///< between neighbors
  double level_gap = 80;    ///< between a tree's levels, a radial layout's rings
  int iterations = 300;     ///< the force-directed layouts' rounds
  LayeredOptions layered;   ///< for Layered
  FlowChartOptions flow_chart;  ///< for the flow charts, `left` set by which one
};

/// Places `input`'s vertices in `arrangement`, with no two overlapping. Edges are straight
/// from border to border (a tree's from a parent's bottom to a child's top); Layered's and the
/// flow charts' are routed as `layered` and `flow_chart` route them.
[[nodiscard]] Result<Layout> arrange(const LayoutInput& input, Arrangement arrangement, const ArrangeOptions& options = {}, const std::atomic<bool>* cancel = nullptr);

}  // namespace geryon::graph
