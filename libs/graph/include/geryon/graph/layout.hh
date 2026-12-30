#pragma once

#include <atomic>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/graph/digraph.hh"

namespace geryon::graph {

struct Size {
  double w = 0, h = 0;
};

struct Point {
  double x = 0, y = 0;
  bool operator==(const Point&) const = default;
};

struct Rect {
  double x = 0, y = 0, w = 0, h = 0;
  [[nodiscard]] double right() const { return x + w; }
  [[nodiscard]] double bottom() const { return y + h; }
};

/// What the layout needs to know of an edge, beyond its ends.
struct LayoutEdge {
  /// Its place among its source's out-edges, left to right: a conditional's fall-through and
  /// taken edges leave from fixed sides this way. Equal slots share a port.
  int port = 0;
  /// Kept vertical where it can be (a fall-through).
  bool straight = false;
  /// Room kept for a label under its source and over its target, between the vertex and the
  /// edges' runs across (the layered layout's).
  double start_room = 0, end_room = 0;
};

struct LayeredOptions {
  double node_gap = 40;   ///< between neighbors in a layer
  double layer_gap = 40;  ///< between layers, before room is made for edges' tracks
  double track_gap = 8;   ///< between parallel horizontal runs of edges
  double edge_gap = 16;   ///< between a vertical run of an edge and what's beside it
  double port_gap = 16;   ///< between an edge's port and a vertex's side, and between ports
  int sweeps = 8;         ///< crossing reduction's passes, down and up
  /// Forward edges into one vertex that cross layers share a column (edge concentration).
  bool concentrate = true;
  /// The structured layout: back edges are the edges whose target dominates their source
  /// (cycles left broken by a depth-first search), and a loop's exits go below its whole body.
  /// Off, cycles are broken by a depth-first search alone, for graphs that aren't control flow.
  bool structured = true;
  /// Single-entry, single-exit regions (the program structure tree) laid out bottom up, each
  /// drawn inside the region around it as one vertex the size of its drawing, so a region's
  /// edges and back edges stay in its box and folding it to one vertex moves the rest
  /// of the graph without re-flowing it. On bash's 2,724 functions: 4% fewer crossings, as many
  /// bends, 2% more area, and the 2,000-block function in 60% of the time.
  bool regions = true;
  /// Triskel's sliding: a vertex with one edge in and one out, both forward, moves along them to
  /// the layer where its height adds least to the drawing's. Off: on bash it saves only 1% of
  /// the area, and as it weighs heights, folding a region can move its neighbors to other layers.
  bool sliding = false;
  /// How many vertices a layer has side by side before the layout is in rows (tiers.hh): its layers
  /// as levels, a longer one in several rows, edges against the flow the same way turned round, and
  /// what no edge touches under the rest. 0: a layer is one row, however long. For graphs that
  /// aren't control flow (`structured` and `regions` off).
  int row = 0;
};

/// A graph to lay out. Vertices are taken to be in their natural order (a function's blocks by
/// address), which breaks ties, so the same input always gives the same picture.
struct LayoutInput {
  const Digraph* graph = nullptr;
  std::vector<Size> sizes;        ///< per vertex
  std::vector<LayoutEdge> edges;  ///< per edge; empty for every edge's defaults
  /// Where flow starts. Empty: the vertices nothing leads to, or vertex 0 if there are none.
  std::vector<Vertex> roots;
  /// Per vertex, its ports as offsets from its left: where its in-edges arrive and where its
  /// out-edges all leave, as for a vertex that stands for a drawing of its own (a region).
  /// Empty, or negative for a vertex: in-edges arrive at its middle and out-edges leave from
  /// their ports spread across its bottom. (Given initializers, so a caller's braces that stop
  /// at `roots` don't warn of missing fields.)
  std::vector<double> in_ports = {}, out_ports = {};
};

struct EdgeRoute {
  /// From the source's port to the target's, each segment horizontal or vertical.
  std::vector<Point> points;
  /// Laid out against the flow: a loop's back edge, or the edge that broke a cycle.
  bool back = false;
};

struct Layout {
  std::vector<Point> positions;  ///< each vertex's top left
  std::vector<int> layers;       ///< each vertex's layer, 0 at the top; with regions, its row (by its top)
  std::vector<EdgeRoute> routes;  ///< per edge
  Rect bounds;
  int dummies = 0;  ///< vertices added for edges that cross layers
};

/// Sugiyama's layered layout: cycles broken, ranks by longest path (a loop's exits below its
/// body), order by median sweeps with ports and ties by vertex order, coordinates by Brandes and
/// Köpf's alignment and balancing (each direction compacted as a longest path over its blocks,
/// which can't break a separation as the original's class shifts can: the 2020 erratum's
/// problem), edges routed orthogonally through the channels between layers (a target's in-edges
/// on one trunk, back edges up the side), no edge through a vertex.
/// With regions, each single-entry, single-exit region is laid out so on its own, with the
/// regions in it as single vertices, and drawn as one vertex in the region around it.
/// `cancel`, when set, stops it with Errc::Canceled.
[[nodiscard]] Result<Layout> layered(const LayoutInput& input, const LayeredOptions& options = {}, const std::atomic<bool>* cancel = nullptr);

/// An edge routed simply between two vertices, one of them moved by hand: down from the
/// source's port at `port_x`, across halfway, down into the target's middle; round the right
/// of both when the target isn't below (Ghidra drops a moved vertex's bends likewise).
[[nodiscard]] EdgeRoute route_between(const Rect& from, const Rect& to, double port_x);

/// Moves a vertex of a layout (its top left), its edges routed again with route_between, each
/// leaving from the same place across its source; the bounds grow to take it in.
void move_vertex(Layout& layout, const Digraph& g, const std::vector<Size>& sizes, Vertex v, Point top_left);

/// How a layout reads: what the engine's tests and benchmarks record.
struct LayoutQuality {
  int crossings = 0;          ///< places where edges cross
  int bends = 0;              ///< corners in edges
  int edges_through_vertices = 0;  ///< segments passing through a vertex they don't end at
  int overlapping_vertices = 0;    ///< pairs of vertices that overlap
  double area = 0;
};
[[nodiscard]] LayoutQuality measure(const LayoutInput& input, const Layout& layout);

}  // namespace geryon::graph
