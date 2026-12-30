#pragma once

// What the region layout (regions.cc) needs of the layered layout's phases (layered.cc).

#include <atomic>
#include <vector>

#include "geryon/graph/layout.hh"

namespace geryon::graph::detail {

/// Thrown out of a layout that's been canceled.
struct Canceled {};

/// Where a layout's flow starts: the input's roots, else the vertices nothing leads to, else
/// vertex 0.
[[nodiscard]] std::vector<Vertex> layout_roots(const LayoutInput& input);

/// The layered layout's phases over one graph, regions or not. `sink`, when set, gets a layer of
/// its own below every other vertex, with no more room above it than its edges' tracks need: the
/// place a region's exit edge leaves its drawing. Throws Canceled.
[[nodiscard]] Layout layered_flat(const LayoutInput& input, const LayeredOptions& options, const std::atomic<bool>* cancel, Vertex sink = kNoVertex);

/// The region layout (LayeredOptions::regions). Throws Canceled.
[[nodiscard]] Layout layered_regions(const LayoutInput& input, const LayeredOptions& options, const std::atomic<bool>* cancel);

}  // namespace geryon::graph::detail
