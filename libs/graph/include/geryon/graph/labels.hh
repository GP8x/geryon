#pragma once

#include <optional>
#include <vector>

#include "geryon/graph/digraph.hh"
#include "geryon/graph/layout.hh"

namespace geryon::graph {

/// A label to put by an edge.
struct EdgeLabel {
  Size size;          ///< of the whole label; no width for an edge that has none
  double least = 0;   ///< the narrowest it may be cut to
  /// It belongs where the edge arrives (a switch's case) rather than where it leaves (a
  /// branch's condition).
  bool at_end = false;
};

struct LabelOptions {
  double gap = 11;    ///< between an upright run and the label beside it
  double clear = 3;   ///< between a label and anything else
  double bend = 9;    ///< left free at the ends of a run that a label stands on
  double arrow = 15;  ///< an arrowhead's length and width
};

/// Where each edge's label goes: on a run across or beside an upright one, where the edge has the
/// run alone, as near as it can to the end it belongs to. A label is never over a vertex, an
/// arrowhead, another edge or another label: where there's too little room it's cut to what there
/// is, down to its least width, and where there isn't even that, it has no place.
/// `routes` are the edges as drawn, `vertices` the vertices' rectangles.
[[nodiscard]] std::vector<std::optional<Rect>> place_labels(const Digraph& g, const std::vector<std::vector<Point>>& routes, const std::vector<Rect>& vertices,
                                                            const std::vector<EdgeLabel>& labels, const LabelOptions& options = {});

/// The room an arrowhead `size` long and wide takes at the end of a route.
[[nodiscard]] Rect arrowhead(const std::vector<Point>& route, double size);

}  // namespace geryon::graph
