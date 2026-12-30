#include "geryon/graph/export.hh"

#include <cstdio>

namespace geryon::graph {
namespace {

std::string escape(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&apos;"; break;
      default:
        // XML 1.0 has no place for most control characters.
        if (static_cast<unsigned char>(c) < 0x20 && c != '\t' && c != '\n' && c != '\r') {
          out += ' ';
        } else {
          out += c;
        }
    }
  }
  return out;
}

std::string num(double v) {
  char buf[32];
  std::snprintf(buf, sizeof buf, "%.2f", v);
  std::string s(buf);
  while (!s.empty() && s.back() == '0') s.pop_back();
  if (!s.empty() && s.back() == '.') s.pop_back();
  return s == "-0" ? "0" : s;
}

}  // namespace

std::string to_svg(const Drawing& d) {
  const Layout& l = *d.layout;
  const double margin = 16;
  const Rect b = l.bounds;
  std::string out;
  out += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
  out += "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" width=\"" + num(b.w + 2 * margin) + "\" height=\"" + num(b.h + 2 * margin) + "\" viewBox=\"" +
         num(b.x - margin) + " " + num(b.y - margin) + " " + num(b.w + 2 * margin) + " " + num(b.h + 2 * margin) + "\">\n";
  if (!d.title.empty()) out += "<title>" + escape(d.title) + "</title>\n";
  out += "<defs><marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"10\" refY=\"5\" markerWidth=\"8\" markerHeight=\"8\" orient=\"auto-start-reverse\">"
         "<path d=\"M0,0 L10,5 L0,10 z\" fill=\"context-stroke\" stroke=\"none\"/></marker></defs>\n";
  out += "<style>\n.vertex rect{fill:none;stroke:currentColor}\n.vertex text{font-family:" + escape(d.font_family) + ";font-size:" + num(d.font_size) +
         "px;fill:currentColor;white-space:pre}\n.edge{fill:none;stroke:currentColor;stroke-width:1.2}\n.edge.back{stroke-dasharray:5 3}\n.label{font-family:" +
         escape(d.font_family) + ";font-size:" + num(d.font_size * 0.85) + "px;fill:currentColor}\n" + d.stylesheet + "\n</style>\n";
  const Digraph& g = *d.graph;
  out += "<g class=\"edges\">\n";
  for (EdgeId e = 0; e < g.edge_count() && e < l.routes.size(); ++e) {
    const EdgeRoute& r = l.routes[e];
    if (r.points.empty()) continue;
    std::string cls = "edge";
    if (r.back) cls += " back";
    if (e < d.edge_classes.size() && !d.edge_classes[e].empty()) cls += " " + d.edge_classes[e];
    out += "<path class=\"" + escape(cls) + "\" marker-end=\"url(#arrow)\" d=\"";
    for (std::size_t i = 0; i < r.points.size(); ++i) out += (i == 0 ? "M" : " L") + num(r.points[i].x) + "," + num(r.points[i].y);
    out += "\"/>\n";
    if (e < d.edge_labels.size() && !d.edge_labels[e].empty() && r.points.size() >= 2) {
      // Just below where the edge leaves its source.
      out += "<text class=\"label " + escape(cls) + "\" x=\"" + num(r.points[0].x + 3) + "\" y=\"" + num(r.points[0].y + d.font_size) + "\">" + escape(d.edge_labels[e]) + "</text>\n";
    }
  }
  out += "</g>\n<g class=\"vertices\">\n";
  for (Vertex v = 0; v < g.size() && v < l.positions.size(); ++v) {
    const Point p = l.positions[v];
    const Size s = v < d.sizes.size() ? d.sizes[v] : Size{};
    std::string cls = "vertex";
    if (v < d.vertex_classes.size() && !d.vertex_classes[v].empty()) cls += " " + d.vertex_classes[v];
    out += "<g class=\"" + escape(cls) + "\"><rect x=\"" + num(p.x) + "\" y=\"" + num(p.y) + "\" width=\"" + num(s.w) + "\" height=\"" + num(s.h) + "\"/>";
    if (v < d.lines.size()) {
      double y = p.y + d.padding + d.font_size;
      for (const std::string& line : d.lines[v]) {
        out += "<text x=\"" + num(p.x + d.padding) + "\" y=\"" + num(y) + "\" xml:space=\"preserve\">" + escape(line) + "</text>";
        y += d.line_height;
      }
    }
    out += "</g>\n";
  }
  out += "</g>\n</svg>\n";
  return out;
}

}  // namespace geryon::graph
