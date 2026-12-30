#pragma once

#include <atomic>
#include <string>
#include <utility>
#include <vector>

#include "geryon/analysis/blocks.hh"
#include "geryon/graph/digraph.hh"

namespace geryon::analysis {

/// A function's control flow as Ghidra's Function Graph builds it (FunctionGraphFactory
/// .createGraph): BasicBlockModel's instruction blocks over the function's body, in the order
/// SimpleBlockIterator gives them, and an edge for each of a block's destinations whose block
/// is one of them, keeping the reference's flow type (a recursive call included).
struct FlowGraph {
  graph::Digraph graph;
  std::vector<CodeBlock> blocks;            ///< per vertex
  std::vector<std::string> block_flows;     ///< per vertex: CodeBlock.getFlowType
  std::vector<bool> entries;                ///< per vertex: isEntry (the function's entry, nothing flowing in, or a call)
  std::vector<bool> exits;                  ///< per vertex: a terminal flow, or no edges out
  std::vector<BlockFlow> flows;             ///< per edge
  graph::Vertex entry = graph::kNoVertex;   ///< the block at the function's entry point
};

/// What an edge is, to draw it: a conditional branch's taken edge (True) and its
/// fall-through (False), a plain fall-through, an unconditional jump, a computed jump (a
/// switch's cases), or a call (a recursive one).
enum class EdgeRole { Fall, True, False, Jump, Computed, Call };
[[nodiscard]] EdgeRole edge_role(const FlowGraph& g, graph::EdgeId e);

/// The function's flow graph, or nothing if its entry has no instruction (Ghidra's "No
/// instruction at function entry point"). `cancel` stops it early, returning what's built.
[[nodiscard]] std::optional<FlowGraph> function_flow_graph(listing::ListingModel& model, const program::Function& f, const std::atomic<bool>* cancel = nullptr);

/// The edges Ghidra's Nested Code layout gives the decompiler to structure
/// (DecompilerNestedLayout.buildCurrentFunctionGraph): each destination of a block that's
/// another of the graph's, calls left out, every one (the flow graph keeps one of each kind),
/// in the order Ghidra adds them: by source in the order its HashMap of blocks gives them, and by
/// destination in the source's order. The order is what the decompiler's collapsing follows.
[[nodiscard]] std::vector<std::pair<graph::Vertex, graph::Vertex>> structure_edges(listing::ListingModel& model, const FlowGraph& g);

}  // namespace geryon::analysis
