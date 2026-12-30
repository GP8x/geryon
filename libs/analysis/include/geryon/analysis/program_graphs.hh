#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/analysis/block_models.hh"
#include "geryon/base/error.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/program/address_set.hh"

// Ghidra's Graph menu (ProgramGraphPlugin): Block Flow, Code Flow, Calls, Calls Using Model and
// Data References, each an attributed graph with the vertices, edges and attributes Ghidra's
// BlockGraphTask and DataReferenceGraph give it, in Ghidra's order: vertices and edges in the order
// they were added, each item's attributes in the order its HashMap gives them (as the display's
// tooltips and the exports list them), vertex ids as Ghidra makes them (an address's toString, an
// external block's symbol with its namespaces, a data graph's code unit's symbol) and edges
// numbered from "1". A second flow or reference between the same two vertices makes no edge of its
// own: the edge's "Weight" counts them, as Ghidra's AttributedGraph does.
//
// Three of Ghidra's display bugs are done as Ghidra means: every flow type names its
// edge's type (Ghidra's ProgramGraphType maps CALL_OVERRIDE_UNCONDITIONAL where it means
// JUMP_OVERRIDE_UNCONDITIONAL and the two CALLOTHER overrides, and leaves out CALL_TERMINATOR,
// FLOW and INVALID, so their edges have no type); the Entry Points vertex's edges are typed
// "Entry" (Ghidra gives them the vertex type "Entry-Nexus"); and every code unit a data graph
// starts from is colored, not only those it hadn't reached already.

namespace geryon::listing {
class ListingModel;
}

namespace geryon::analysis {

/// Ghidra's Program Graph options (Tool Options > Graph > Program Graph), with Ghidra's defaults.
struct ProgramGraphOptions {
  /// "Max Code Lines Displayed": the code units a Code Flow vertex shows, then "..." (0 or less:
  /// all of them).
  int max_code_lines = 10;
  /// "Graph Entry Point Nexus": an "Entry Points" vertex with an edge to each graphed block that
  /// starts at an exported entry point, when there are two or more.
  bool entry_point_nexus = false;
  /// "Max Reference Depth": how many references deep Data References goes from where it starts
  /// (0: until nothing new is found).
  int max_reference_depth = 1;
  /// "Reuse Graph" and "Force Location Visible on Graph" are the display's: the graph is the
  /// same either way.
  bool reuse_graph = false;
  bool force_location_visible = false;
};

/// Where the Graph menu is used from: the listing's selection (maybe empty) and its location.
/// The location is taken as Ghidra's ProgramLocation has it: to the start of the instruction, or
/// of the innermost data component, that holds it.
struct ProgramGraphContext {
  program::AddressSet selection;
  std::optional<program::Address> location;
};

/// A Graph menu graph and what Ghidra's task tells the display with it.
struct ProgramGraph {
  /// `name` is the display's title ("Block Flow Graph: main", "Data references for: 00401000"),
  /// `type` the graph type's name ("Block Flow Graph", "Code Flow Graph", "Call Graph",
  /// "Data Flow Graph").
  graph::AttributedGraph graph;
  /// The vertex at the location (setFocusedVertex), if the graph has one there.
  std::optional<graph::Vertex> focus;
  /// The vertices of the blocks the selection overlaps (selectVertices), in the order they're
  /// found; a data graph selects none.
  std::vector<graph::Vertex> selected;
  /// The display options' overrides: the attribute shown as a vertex's label ("Code" for Code
  /// Flow) and the one that colors it ("Color" for Data References); empty for none.
  std::string label_attribute;
  std::string color_attribute;
  /// Where Ghidra's task fails instead of showing the graph, why (a data graph that follows a
  /// reference to an address with no code unit, a stack variable or an external, beyond the
  /// first step: "no code unit at Stack[-0x10]"). The graph is then what Ghidra means: what's
  /// there isn't followed further.
  std::optional<std::string> ghidra_fails;
};

/// Graph > Block Flow: the blocks of `model` (the block model service's active block model,
/// Simple Block) over the selection, else over the function holding the location, else over all
/// of memory; each block a vertex named by its CodeBlock name and typed Entry, Exit, Switch, Data,
/// Bad, External or Body, and an edge for each of its destinations that the scope overlaps, typed
/// by its flow. A subroutine model takes a function's scope as Calls does. An error for a model
/// that isn't one's.
[[nodiscard]] Result<ProgramGraph> block_flow_graph(listing::ListingModel& listing, const ProgramGraphContext& context,
                                                    const ProgramGraphOptions& options = {}, std::string_view model = kSimpleBlockModel);
/// Graph > Code Flow: as Block Flow, each vertex also with its "Symbols" (the names at its start)
/// and its "Code" (its code units, the mnemonics lined up), which the display shows as its label.
[[nodiscard]] Result<ProgramGraph> code_flow_graph(listing::ListingModel& listing, const ProgramGraphContext& context,
                                                   const ProgramGraphOptions& options = {}, std::string_view model = kSimpleBlockModel);
/// Graph > Calls (Isolated Entry, whatever the default subroutine model is) and Calls Using
/// Model > (each of subroutine_model_names()): the subroutines of `model` over the selection, or
/// over the function holding the location and its callers and callees, or over all of memory.
[[nodiscard]] Result<ProgramGraph> call_graph(listing::ListingModel& listing, const ProgramGraphContext& context,
                                              const ProgramGraphOptions& options = {}, std::string_view model = kIsolatedEntryModel);

/// Which references Data References follows: Graph > Data References > To/From References,
/// To References and From References.
enum class DataReferenceDirection { Both, To, From };
/// Graph > Data References: from the code unit at the location, or every code unit of the
/// selection if it holds the location, each code unit's references that aren't flows, to it and
/// from it as asked, `max_reference_depth` deep. A vertex is a code unit, named by its primary
/// symbol (with its namespaces) or its address, with the "Address" it was reached at, its
/// "VertexType" (Data with its "DataType", Instruction, or Stack where there's no code unit) and,
/// where it was started from, "Color" Orange; an edge has the reference's "Source", "EdgeType" and
/// "Symbol". An error without a location, or one in no code unit outside the selection.
[[nodiscard]] Result<ProgramGraph> data_reference_graph(listing::ListingModel& listing, const ProgramGraphContext& context,
                                                        DataReferenceDirection direction, const ProgramGraphOptions& options = {});
/// A data graph from each code unit starting in `addresses`, `depth` deep: what the display's
/// "Add Bidirectional References For Selection", "Add References To Selection" and "Add
/// References From Selection" add to the graph (Append Graph), from the selected vertices'
/// addresses with the depth the graph was made with. It has no title.
[[nodiscard]] ProgramGraph data_references_from(listing::ListingModel& listing, const program::AddressSet& addresses,
                                                DataReferenceDirection direction, int depth);

/// The pieces, for the tests.
/// The edge type of a flow or reference type by its RefType name: "CONDITIONAL_JUMP" is
/// "Conditional Jump", EXTERNAL_REF's (named "EXTERNAL") "External" (ProgramGraphType.fixup).
[[nodiscard]] std::string program_graph_edge_type(std::string_view ref_type);
/// A Code Flow vertex's "Code": the lines up to `max_lines` (then "..."; 0 or less: all), each
/// line's first space widened so what follows starts where it does on the line with the longest
/// mnemonic (BlockGraphTask.adjustCode).
[[nodiscard]] std::string program_graph_code(const std::vector<std::string>& lines, int max_lines);
/// Puts attributes in the order a Java HashMap<String, String> holding them iterates: by bucket,
/// those in one bucket in the order they were added.
void java_hash_order(std::vector<std::pair<std::string, std::string>>& attributes);

}  // namespace geryon::analysis
