#pragma once

#include <string>
#include <vector>

#include "geryon/graph/digraph.hh"
#include "geryon/graph/layout.hh"

namespace geryon::graph {

/// A laid-out graph to draw. Colors aren't here: elements carry CSS classes and the caller's
/// stylesheet, made from its theme, says what they look like.
struct Drawing {
  const Digraph* graph = nullptr;
  const Layout* layout = nullptr;
  std::vector<Size> sizes;                         ///< per vertex
  std::vector<std::vector<std::string>> lines;     ///< per vertex: its text, a line each
  std::vector<std::string> vertex_classes;         ///< per vertex, or empty
  std::vector<std::string> edge_classes;           ///< per edge, or empty
  std::vector<std::string> edge_labels;            ///< per edge, or empty: T, F, a case value
  std::string stylesheet;                          ///< CSS for the classes
  std::string font_family = "monospace";
  double font_size = 12;
  double line_height = 16;
  double padding = 4;     ///< between a vertex's border and its text
  std::string title;
};

/// SVG 1.1, self-contained: the vertices as boxes of text, the edges as orthogonal
/// paths with arrowheads, back edges dashed.
[[nodiscard]] std::string to_svg(const Drawing& drawing);

}  // namespace geryon::graph
