#include "geryon/analysis/flow_graph.hh"

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"

#include <algorithm>
#include <map>
#include <set>
#include <tuple>

namespace geryon::analysis {

using program::Address;

EdgeRole edge_role(const FlowGraph& g, graph::EdgeId e) {
  const program::FlowTypeInfo info = program::flow_type_info(g.flows[e].type);
  const bool fall = g.flows[e].type == "FALL_THROUGH";
  if (info.call) return EdgeRole::Call;
  // A branch: the block's flow is conditional and it has a jump and a fall-through out.
  const program::FlowTypeInfo block = program::flow_type_info(g.block_flows[g.graph.edge(e).from]);
  if (block.conditional && !block.call) {
    if (fall) return EdgeRole::False;
    if (!info.computed) return EdgeRole::True;
  }
  if (fall) return EdgeRole::Fall;
  return info.computed ? EdgeRole::Computed : EdgeRole::Jump;
}

std::optional<FlowGraph> function_flow_graph(listing::ListingModel& model, const program::Function& f, const std::atomic<bool>* cancel) {
  SimpleBlockModel blocks(model, true);
  if (blocks.first_containing(f.entry) == nullptr || !model.is_instruction(blocks.first_containing(f.entry)->first)) return std::nullopt;
  program::AddressSet body;
  for (const auto& [first, last] : f.body) body.add(first, last);
  FlowGraph out;
  std::map<Address, graph::Vertex> by_start;
  SimpleBlockIterator it(blocks, body);
  while (const CodeBlock* block = it.next()) {
    if (cancel != nullptr && cancel->load(std::memory_order_relaxed)) break;
    const graph::Vertex v = out.graph.add_vertex();
    out.blocks.push_back(*block);
    out.block_flows.push_back(blocks.flow_type(*block));
    bool entry = true;
    for (const BlockFlow& source : blocks.sources(*block)) {
      entry = false;
      if (program::flow_type_info(source.type).call) {
        entry = true;
        break;
      }
    }
    out.entries.push_back(entry || block->first == f.entry);
    by_start.emplace(block->first, v);
    if (block->first.space == f.entry.space && block->first <= f.entry && f.entry <= block->last) out.entry = v;
  }
  // Each destination's block, as CodeBlockReference.getDestinationBlock finds it, if it's ours.
  std::set<std::tuple<graph::Vertex, graph::Vertex, std::string>> seen;
  for (graph::Vertex v = 0; v < out.blocks.size(); ++v) {
    if (cancel != nullptr && cancel->load(std::memory_order_relaxed)) break;
    for (const BlockFlow& flow : blocks.destinations(out.blocks[v])) {
      const CodeBlock destination = blocks.destination_block(flow);
      const auto to = by_start.find(destination.first);
      if (to == by_start.end()) continue;
      if (!seen.emplace(v, to->second, flow.type).second) continue;
      out.graph.add_edge(v, to->second);
      out.flows.push_back(flow);
    }
  }
  for (graph::Vertex v = 0; v < out.blocks.size(); ++v) {
    out.exits.push_back(program::flow_type_info(out.block_flows[v]).terminal || out.graph.out(v).empty());
  }
  return out;
}

std::vector<std::pair<graph::Vertex, graph::Vertex>> structure_edges(listing::ListingModel& model, const FlowGraph& g) {
  SimpleBlockModel blocks(model, true);
  std::map<Address, graph::Vertex> by_start;
  std::vector<Address> starts;
  starts.reserve(g.blocks.size());
  for (graph::Vertex v = 0; v < g.blocks.size(); ++v) {
    by_start.emplace(g.blocks[v].first, v);
    starts.push_back(g.blocks[v].first);
  }
  // A DualHashBidiMap's keys: a CodeBlock hashes as its first start.
  std::vector<std::pair<graph::Vertex, graph::Vertex>> out;
  for (const Address& start : program::java_hash_order(starts)) {
    const graph::Vertex v = by_start.at(start);
    for (const BlockFlow& flow : blocks.destinations(g.blocks[v])) {
      if (program::flow_type_info(flow.type).call) continue;
      const auto to = by_start.find(blocks.destination_block(flow).first);
      if (to != by_start.end()) out.emplace_back(v, to->second);
    }
  }
  return out;
}

}  // namespace geryon::analysis
