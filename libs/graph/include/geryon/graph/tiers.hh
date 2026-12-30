#pragma once

#include <atomic>
#include <vector>

#include "geryon/graph/layout.hh"

namespace geryon::graph {

struct TiersOptions {
  int row = 12;           ///< the vertices a level has in one row, before it takes several
  double node_gap = 40;   ///< between neighbors in a row
  double layer_gap = 40;  ///< between rows, before room is made for the edges' runs across
  double track_gap = 8;   ///< between parallel runs of edges
  double edge_gap = 16;   ///< between a run down through a row and the vertices beside it
};

/// Levels under one another, a level too long for one row in several, about twice as wide as
/// they're tall: what a function calls, and what that calls. Every edge goes from a level to a
/// deeper one (`levels`, per vertex, from 0). A vertex's edges leave by one stem from the middle
/// of its bottom, which runs across above the row under it and branches at each vertex there;
/// what's further down is reached by a way left free through the middle of the rows. Edges into
/// one vertex come in together, and none runs through a vertex. A level's vertices are in the
/// order of what leads to them, then their own; where nothing does, those that lead on are last,
/// in the rows nearest what they lead to.
/// `cancel`, when set, stops it with Errc::Canceled.
[[nodiscard]] Result<Layout> tiers(const LayoutInput& input, const std::vector<int>& levels, const TiersOptions& options = {}, const std::atomic<bool>* cancel = nullptr);

}  // namespace geryon::graph
