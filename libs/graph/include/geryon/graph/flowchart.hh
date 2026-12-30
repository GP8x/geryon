#pragma once

#include <atomic>

#include "geryon/base/error.hh"
#include "geryon/graph/layout.hh"

namespace geryon::graph {

/// Ghidra's Flow Chart layouts' choices. The spacing defaults are Ghidra's with its Use Condensed
/// Layout option on, as it is by default; `uncondensed()` gives its spacing with that option off.
struct FlowChartOptions {
  /// Flow Chart (Left): each parent over its first child, where Flow Chart centers it over its
  /// first and last.
  bool left = false;
  double edge_row_padding = 15;    ///< above each row of edges' horizontal runs (25 uncondensed)
  double vertex_row_padding = 25;  ///< above each row of vertices (35 uncondensed)
  double column_padding = 15;      ///< the least room either side of a column's edges (30 uncondensed)
  /// One step of an edge's offset from its grid line (7 uncondensed). Offsets go in twos, so
  /// parallel runs are twice this apart.
  double edge_spacing = 5;

  [[nodiscard]] static constexpr FlowChartOptions uncondensed(bool left_aligned = false) {
    FlowChartOptions o;
    o.left = left_aligned;
    o.edge_row_padding = 25;
    o.vertex_row_padding = 35;
    o.column_padding = 30;
    o.edge_spacing = 7;
    return o;
  }
};

/// Ghidra's Flow Chart and Flow Chart (Left), ported from its function graph. The graph
/// becomes a spanning tree from the roots that prefers fall-throughs (`straight` edges), its
/// vertices on the deepest level their forward edges allow; each subtree gets a grid, a leaf one
/// cell, and a parent's children's grids are put side by side, each moved right only as far as
/// keeps an empty column beside the one before in every row they share (a jigsaw), the parent
/// two rows above, centered over its first and last child's columns or, with `left`, over its
/// first. A vertex's children go left to right fall-through first, then by `port`. Edges leave
/// a vertex's bottom and enter a vertex's top along the grid's lines in 1, 3 or 5 segments:
/// straight down where nothing is in the way, else down the source's or the target's column or
/// one between them, else round the side through the nearest open column (back edges to the
/// right, clear of their ancestors' children); parallel runs on one line are moved apart. Rows
/// and columns are then sized to their vertices and the edges along them.
///
/// The layout's `layers` are the grid's vertex rows, 0 at the top; a route is `back` when its
/// target's row isn't below its source's. With several roots, or vertices the roots don't
/// reach, each further tree goes beside the others as a sibling would. `cancel`, when set,
/// stops it with Errc::Canceled.
[[nodiscard]] Result<Layout> flow_chart(const LayoutInput& input, const FlowChartOptions& options = {}, const std::atomic<bool>* cancel = nullptr);

}  // namespace geryon::graph
