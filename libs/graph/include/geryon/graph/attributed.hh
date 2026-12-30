#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/graph/digraph.hh"
#include "geryon/graph/layout.hh"

namespace geryon::graph {

/// A graph whose vertices and edges carry named string attributes: Ghidra's AttributedGraph,
/// what program graphs and scripts' graphs are, and what the writers take. A vertex's "Name"
/// is its label and "VertexType" its type; an edge's "EdgeType" its type.
struct AttributedGraph {
  struct Item {
    std::string id;
    std::vector<std::pair<std::string, std::string>> attributes;  ///< in the order they were set
    [[nodiscard]] std::optional<std::string_view> get(std::string_view key) const;
    void set(std::string key, std::string value);
  };
  std::string name;  ///< a title
  std::string type;  ///< the graph type's name ("Call Graph"), which says how it's styled
  Digraph graph;
  std::vector<Item> vertices, edges;

  Vertex add_vertex(std::string id, std::string name = {});
  EdgeId add_edge(Vertex from, Vertex to, std::string id = {});
  /// A vertex's label: its Name, else its id.
  [[nodiscard]] std::string_view label(Vertex v) const;
};

/// What a graph is written as: Ghidra's nine formats, the ones Ghidra lacks, and
/// Geryon's own, which keeps everything.
enum class Format {
  CsvAdjacency,   ///< Ghidra's CSV:Adjacency List
  CsvEdges,       ///< CSV:Edge List
  Dimacs,         ///< DIMACS, its vertices numbered 1 to N as the format says (Ghidra writes its ids)
  Dot,            ///< Graphviz DOT, with positions when laid out
  Gml,            ///< GML, with labels and attributes (Ghidra's has neither), and graphics when laid out
  GraphMl,        ///< GraphML, attributes as keys, and yEd's geometry when laid out
  Json,           ///< JGraphT's JSON, as Ghidra writes it
  Matrix,         ///< a sparse adjacency matrix
  VisioCsv,       ///< Visio's import CSV (Ghidra calls it VISIO and gives it .vsd)
  Gexf,           ///< GEXF, for Gephi, with positions and sizes when laid out
  CytoscapeJson,  ///< Cytoscape.js's elements JSON, with positions
  Mermaid,        ///< a Mermaid flowchart, for small excerpts (Mermaid stops at 500 edges)
  GeryonJson,     ///< everything: attributes, positions, sizes and edges' routes
};

struct FormatInfo {
  Format format;
  std::string_view id;         ///< for settings and the command line: "dot", "graphml" …
  std::string_view name;       ///< as a menu shows it
  std::string_view extension;  ///< without the dot
};
[[nodiscard]] const std::vector<FormatInfo>& formats();
[[nodiscard]] std::optional<Format> format_by_id(std::string_view id);

/// The graph in `format`; `layout` and `sizes`, when given, place it where the format allows.
[[nodiscard]] std::string write(const AttributedGraph& g, Format format, const Layout* layout = nullptr, const std::vector<Size>* sizes = nullptr);

}  // namespace geryon::graph
