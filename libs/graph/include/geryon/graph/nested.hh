#pragma once

#include <atomic>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/graph/layout.hh"

namespace geryon::graph {

/// A control-flow graph's structure as the decompiler collapses it (Ghidra's structureGraph): a
/// tree of FlowBlock kinds whose leaves (Copy) are the graph's vertices, each node's children in
/// the order the decompiler orders them.
struct Structure {
  enum class Kind { Plain, Basic, Graph, Copy, Goto, MultiGoto, List, Condition, ProperIf, IfElse, IfGoto, WhileDo, DoWhile, Switch, InfLoop };
  struct Node {
    Kind kind = Kind::Graph;
    Vertex vertex = kNoVertex;  ///< a Copy's: the vertex it stands for
    int parent = -1;
    std::vector<int> children;
  };
  std::vector<Node> nodes;  ///< the root first; empty for none
};

/// FlowBlock.typeToName's names: "plain", "basic", "graph", "copy", "goto", "multigoto", "list",
/// "condition", "properif", "ifelse", "ifgoto", "whiledo", "dowhile", "switch", "infloop".
[[nodiscard]] std::string_view kind_name(Structure::Kind kind);
[[nodiscard]] std::optional<Structure::Kind> kind_by_name(std::string_view name);
/// The tree as text, for checking against Ghidra's: `kind(child,child)`, a leaf as its vertex.
[[nodiscard]] std::string to_text(const Structure& structure);

/// Ghidra's Nested Code layout's options (DNLayoutOptions, and the Function Graph's own).
struct NestedOptions {
  bool condensed = true;      ///< Use Condensed Layout: columns packed, pulled 30% to the middle
  bool route_around = false;  ///< Route Edges Around Vertices
  bool dim_returns = true;    ///< Use Dim Return Edges: edges back to the code's main line, lighter
};

struct NestedLayout {
  Layout layout;
  struct Cell {
    int row = -1, column = -1;
  };
  std::vector<Cell> cells;          ///< per vertex: where the grid put it
  std::vector<std::string> labels;  ///< per edge: the structure it leaves (labelEdges), or empty
  std::vector<bool> dimmed;         ///< per edge: a return edge, drawn lighter
};

/// Ghidra's Nested Code layout (DecompilerNestedLayout): each of the structure's leaves a row of
/// its own, in the tree's order; columns by nesting, as Ghidra's block kinds set them (a list's
/// children level, a condition's each one deeper, a do-loop's all in, anything else's first
/// level and the rest in); edges routed as Ghidra routes them, loops' back edges up the right of
/// the loop. `blocks[v]` are the structure's vertices drawn vertex `v` stands for (a group's
/// blocks; empty for `v` itself): a vertex takes the cell of the first of them in the tree, as
/// Ghidra's grouped vertices do, and one with none goes below the rest. Edges go from border to
/// border; `cancel`, when set, stops it with Errc::Canceled.
[[nodiscard]] Result<NestedLayout> nested(const LayoutInput& input, const Structure& structure,
                                          const std::vector<std::vector<Vertex>>& blocks = {},
                                          const NestedOptions& options = {}, const std::atomic<bool>* cancel = nullptr);

}  // namespace geryon::graph
