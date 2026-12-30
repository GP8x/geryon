#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "geryon/graph/attributed.hh"

// The type graph: the Data Types panel's Display as Graph.
// With TypeGraphOptions::ghidra() it is Ghidra's TypeGraphTask's graph exactly, what the oracle
// (tools/oracle/graphs/data-graph-check.py) compares: graph type "Data Graph", a vertex per
// composite named and identified by its bare name, with its tooltip as its "Description"; an
// edge from a composite to each composite it holds ("Composite") or points to, through any
// pointers and typedefs ("Reference"), numbered from "1"; a second edge between the same two
// counting up the first's "Weight", and a composite reached again by an edge that's there already
// not walked again. Arrays, function definitions and everything else are left out, a typedef
// is looked through, and a pointer to a composite graphs the composite.
//
// The other options are Geryon's additions: same-named types in different categories kept apart
// (Ghidra merges them), arrays, typedefs and function pointers followed, edges named by the members
// they stand for, a depth limit, and C++ classes' bases and vtables.

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class DataTypeManager;
}

namespace geryon::analysis {

/// The graph type's name, as Ghidra's GraphTypeBuilder names it (the Data Graph plugin's graph,
/// unrelated, shares the name).
inline constexpr std::string_view kTypeGraphType = "Data Graph";

struct TypeGraphOptions {
  /// Vertices by path ("/net/addr"), so same-named types in other categories stay apart; their
  /// Name stays the bare name.
  bool by_category = true;
  /// An array member's element followed as the member itself would be ("Array" for composites).
  bool arrays = true;
  /// A typedef member a vertex of its own between its holder and its base ("Typedef"), where
  /// what's under it is graphed.
  bool typedefs = false;
  /// A pointer to a function definition: the definition a vertex ("Function"), its return type
  /// and parameters followed from it.
  bool function_pointers = true;
  /// Each edge's "Field": the members it stands for, by name, joined by ", ".
  bool field_names = true;
  /// C++ classes: a member named super_X (DWARF's base classes) is an "Inherits" edge, and with
  /// a listing, a class namespace's vtable or vftable label a "Vtable" vertex the class points to.
  bool class_hierarchy = false;
  /// How many edges out from the type to go (0: no limit).
  int max_depth = 0;
  /// None of the additions: Ghidra's graph.
  [[nodiscard]] static TypeGraphOptions ghidra();
};

/// Whether Display as Graph is offered for a type (DisplayTypeAsGraphAction.isEnabledForContext):
/// under its typedefs, a composite or a pointer; with the additions' arrays or function pointers
/// on, an array of composites or a function definition too.
[[nodiscard]] bool type_graph_offered(const program::DataTypeManager& types, std::int64_t id, const TypeGraphOptions& options = TypeGraphOptions::ghidra());

/// The graph of a type, titled "Graph of Type: <name>" (the name as selected, a typedef's own).
/// `listing`, when given, is the program the types are, for class_hierarchy's vtables.
[[nodiscard]] graph::AttributedGraph type_graph(const program::DataTypeManager& types, std::int64_t id, const TypeGraphOptions& options = {},
                                                const listing::ListingModel* listing = nullptr);

/// ToolTipUtils.getToolTipText of a composite: CompositeDataTypeHTMLRepresentation's truncated
/// HTML (the comment's first lines, the name, length and alignment, then 15 lines of members,
/// each type a link where Ghidra makes one, the padding between them, and the packing).
[[nodiscard]] std::string composite_tooltip_html(const program::DataTypeManager& types, std::int64_t id);

/// HTMLUtilities.friendlyEncodeHTML and escapeHTML, over UTF-8, for the tests.
[[nodiscard]] std::string friendly_encode_html(std::string_view text, bool skip_leading_whitespace = true);
[[nodiscard]] std::string escape_html(std::string_view text);

}  // namespace geryon::analysis
