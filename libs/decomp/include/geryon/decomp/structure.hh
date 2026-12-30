#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/graph/nested.hh"

namespace geryon::decomp {

/// The edges of a graph to structure, in the order they're added: each block's in-edges and
/// out-edges keep it (BlockGraph.addEdge), and the decompiler's collapsing can follow it.
using StructureEdges = std::vector<std::pair<graph::Vertex, graph::Vertex>>;

/// Ghidra's structureGraph command's parameter (DecompInterface.structureGraph, for the Nested
/// Code layout): a BlockGraph of `blocks` copies, indexed in turn, and the edges between them, as
/// BlockGraph.encode writes it (each copy named a plain block, as Ghidra names it).
[[nodiscard]] std::string encode_structure_graph(const Ids& ids, std::size_t blocks, const StructureEdges& edges);

/// The decompiler's answer, the graph collapsed into its structure: the tree of blocks, each
/// leaf the index of the block it copies (its altindex). Gotos' targets and edges aren't kept.
[[nodiscard]] Result<graph::Structure> decode_structure(const Ids& ids, std::string_view packed);

}  // namespace geryon::decomp
