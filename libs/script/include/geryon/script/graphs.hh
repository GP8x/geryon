#pragma once

#include <cstdint>
#include <memory>

namespace geryon::graph {
struct AttributedGraph;
}

namespace geryon::script {

/// A graph gy.graph.show handed the application: what "graph" in gy.ui's JSON names by its
/// `graph` handle. Taken once, by the application's graph tab; none for a handle taken already or
/// never given. A script's graphs not taken (shown where nothing opens them) are let go of once
/// more are shown.
[[nodiscard]] std::shared_ptr<graph::AttributedGraph> take_shown_graph(std::uint64_t handle);

}  // namespace geryon::script
