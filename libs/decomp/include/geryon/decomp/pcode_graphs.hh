#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/decomp/high.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/program/address.hh"

// The decompiler's p-code graphs: Ghidra's Graph Control Flow (PCodeCfgGraphTask with
// CONTROL_FLOW_GRAPH), Graph Data Flow (PCodeDfgGraphTask) and its scripts' Combined
// (PCodeCombinedGraphTask, GraphASTAndFlowScript) and Selected (SelectedPCodeDfgGraphTask,
// GraphSelectedASTScript), from a decompile's syntax tree; and Geryon's slice graph. Each is
// built as Ghidra's task builds it, in its order: vertices and edges in the order they're added,
// ids as Ghidra makes them, attributes in the order Ghidra's HashMap gives them, and a repeated
// edge counted up in its "Weight" (AttributedGraph.addEdge). The op order is Ghidra's
// getPcodeOps(): by address, then by the op's time (SequenceNumber).
//
// Geryon's improvements are attributes Ghidra's graphs don't have, each switched off by its
// option: a conditional's out-edges named "true" (to the block the CBRANCH's destination starts)
// and "false" ("Branch"), the slot of the op each data-flow edge goes into or comes out of
// ("Slot"), and on a varnode vertex its variable's name and its size ("Variable", "Size",
// "Label").

namespace geryon::program {
class Program;
}

namespace geryon::decomp {

/// The graph types' names: PCodeCfgGraphType's (a ProgramGraphType, drawn as the Graph menu's)
/// and PCodeDfgGraphType's.
inline constexpr std::string_view kPcodeControlFlowType = "Pcode";
inline constexpr std::string_view kPcodeDataFlowType = "AST Graph";

/// What a p-code graph is made from: a decompile's syntax tree and scope, and what the program
/// it's of says: its address spaces and its registers' names.
struct PcodeGraphSource {
  const HighTree& tree;
  const HighLocals& locals;
  const program::AddressFactory& spaces;
  /// Program.getRegister(address, size)'s name, empty if there's none; size 0 asks for the
  /// largest there. pcode_register_names gives a program's.
  std::function<std::string(program::Address, int)> register_name;
  std::string function_name;  ///< Function.getName, for the title
  /// A global variable's name by its symbol, for the improvements; empty: none.
  std::function<std::string(std::uint64_t)> global_name;
};
/// A program's registers' names, as PcodeGraphSource reads them.
[[nodiscard]] std::function<std::string(program::Address, int)> pcode_register_names(const program::Program& program);

struct PcodeGraphOptions {
  /// The Code a control flow vertex shows: this many ops, then "..." (0 or less: all of them).
  /// Ghidra reads it as "Max Code Lines Displayed" from the Graph options, where the Graph menu
  /// keeps it as "Program Graph.Max Code Lines Displayed", so Ghidra's is always 10.
  int max_code_lines = 10;
  bool branches = true;   ///< "Branch": true and false on a conditional's out-edges
  bool slots = true;      ///< "Slot": an edge's input slot of its op, or "out"
  bool variables = true;  ///< "Variable", "Size" and "Label" on varnode vertices
  /// Ghidra's graphs exactly: no improvements.
  [[nodiscard]] static PcodeGraphOptions ghidra() { return {.max_code_lines = 10, .branches = false, .slots = false, .variables = false}; }
};

enum class PcodeGraphKind { ControlFlow, DataFlow, Combined, Selected, Slice };

struct PcodeGraph {
  PcodeGraphKind kind = PcodeGraphKind::ControlFlow;
  /// `name` is the display's title ("AST Control Flow for main", "AST Data Flow Graph For main"),
  /// `type` the graph type's name.
  graph::AttributedGraph graph;
  /// The vertex at the location (setGraphLocation), if any: a control flow graph's.
  std::optional<graph::Vertex> focus;
  /// The display options' overrides: what a vertex shows ("Code"), the attribute naming its shape
  /// ("Shape"), an edge's label ("Branch" or "Slot") and what an edge is colored by ("Branch").
  std::string label_attribute, shape_attribute, edge_label_attribute, edge_type_attribute;
  /// What each vertex stands for: a block (control flow), or an op or a varnode (data flow), by
  /// its index in the tree.
  struct Item {
    enum class Kind : std::uint8_t { Block, Op, Varnode };
    Kind kind = Kind::Block;
    int index = -1;
  };
  std::vector<Item> items;  ///< by vertex

  [[nodiscard]] std::optional<graph::Vertex> vertex_of(Item::Kind what, int index) const;
};

/// Graph Control Flow: a vertex per basic block, by its index ("0", "1" …), typed Entry (no
/// edge in), Exit (none out), Body (one out) or Switch, its Code its ops as Ghidra's formatOp
/// writes them; an edge per out-edge, in the block's order. `location` is focused, as
/// PCodeCfgDisplayListener finds it: the first block that covers it.
[[nodiscard]] PcodeGraph pcode_control_flow_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options,
                                                 std::optional<program::Address> location = {});
/// Graph Data Flow: each op ("ram:00401000 o 12", named by its mnemonic, a LOAD's or STORE's with
/// its space, an INDIRECT's with the op it's for) and each varnode it reads (a LOAD's and STORE's
/// space and an INDIRECT's op left out) or writes ("ram:00401000 v 34" by its writer, "i v 34"
/// if none: named by its register or its address, typed by its space and flags, an input a
/// Triangle Down), edges from what's read and to what's written.
[[nodiscard]] PcodeGraph pcode_data_flow_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options);
/// GraphASTAndFlowScript's: the data flow graph, then an edge from each op to the next in its
/// block ("Within Block") and from each block's last op to the first of each block it goes to
/// ("Between Blocks"). Ghidra walks a HashMap of blocks for the last, so their order isn't
/// Ghidra's (it differs from run to run there): here it is by block, each block's edges in.
[[nodiscard]] PcodeGraph pcode_combined_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options);
/// GraphSelectedASTScript's: the data flow graph of the ops at one address.
[[nodiscard]] PcodeGraph pcode_selected_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options, program::Address at);
/// A slice graph: the data flow graph of what flows from `varnodes` (forward) or into
/// them (backward), high_slice's varnodes and ops, the edges between them; `what` names it.
[[nodiscard]] PcodeGraph pcode_slice_graph(const PcodeGraphSource& source, const PcodeGraphOptions& options, const std::vector<int>& varnodes,
                                          bool forward, const std::string& what);

/// The ops in Ghidra's getPcodeOps() order: by address, then time.
[[nodiscard]] std::vector<int> pcode_ops_in_order(const HighTree& tree);
/// A block's start and end (PcodeBlockBasic.getStart and getStop): its cover's least and
/// greatest addresses; none if it covers nothing.
[[nodiscard]] std::optional<std::pair<program::Address, program::Address>> pcode_block_bounds(const HighTree& tree, int block);
/// PCodeCfgDisplayListener.getVertexId: the first block, by index, from whose start to whose end
/// `a` is; -1 if none.
[[nodiscard]] int pcode_block_at(const HighTree& tree, program::Address a);
/// A conditional block's out-edges as true and false: its last op a CBRANCH, the
/// out-edge to the block that starts where the CBRANCH goes "true" (else, where neither starts
/// there, to the one whose ranges hold it), the other "false", both if they're one block. Empty
/// for a block that doesn't end in a CBRANCH with two out-edges, one going within its instruction
/// (a relative destination), or where neither or both are where it goes.
[[nodiscard]] std::vector<std::string> pcode_branch_labels(const HighTree& tree, int block);
/// Where an op of one decompile is in another's (for the stage graphs): the op at the same
/// address with the same time, else the one at that address whose time is nearest; -1 if none.
[[nodiscard]] int pcode_matching_op(const HighTree& tree, program::Address address, std::uint32_t uniq);
/// The varnodes of the variable `varnode` is an instance of (all of them), else `varnode` alone.
[[nodiscard]] std::vector<int> pcode_variable_instances(const HighTree& tree, int varnode);
/// HighVariable.getName of a variable, as Ghidra's decode names it: a symbol's name, "UNNAMED"
/// for part of one or none; empty when Ghidra's is null.
[[nodiscard]] std::string pcode_variable_name(const PcodeGraphSource& source, int variable);

/// Java's String.hashCode over ASCII keys, and a HashMap<String, String>'s iteration order
/// (analysis::java_hash_order's, which can't be reached from here).
void pcode_hash_order(std::vector<std::pair<std::string, std::string>>& attributes);

}  // namespace geryon::decomp
