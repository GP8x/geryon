// Attributed graphs and the writers: Ghidra's formats and the others.

#include "geryon/graph/attributed.hh"

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>

namespace geryon::graph {

std::optional<std::string_view> AttributedGraph::Item::get(std::string_view key) const {
  for (const auto& [k, v] : attributes) {
    if (k == key) return v;
  }
  return std::nullopt;
}

void AttributedGraph::Item::set(std::string key, std::string value) {
  for (auto& [k, v] : attributes) {
    if (k == key) {
      v = std::move(value);
      return;
    }
  }
  attributes.emplace_back(std::move(key), std::move(value));
}

Vertex AttributedGraph::add_vertex(std::string id, std::string label_text) {
  const Vertex v = graph.add_vertex();
  Item item;
  item.id = std::move(id);
  if (!label_text.empty()) item.set("Name", std::move(label_text));
  vertices.push_back(std::move(item));
  return v;
}

EdgeId AttributedGraph::add_edge(Vertex from, Vertex to, std::string id) {
  const EdgeId e = graph.add_edge(from, to);
  Item item;
  item.id = id.empty() ? std::to_string(e) : std::move(id);
  edges.push_back(std::move(item));
  return e;
}

std::string_view AttributedGraph::label(Vertex v) const {
  if (auto named = vertices[v].get("Name")) return *named;
  return vertices[v].id;
}

const std::vector<FormatInfo>& formats() {
  static const std::vector<FormatInfo> all = {
      {Format::CsvAdjacency, "csv-adjacency", "CSV: adjacency list", "csv"},
      {Format::CsvEdges, "csv-edges", "CSV: edge list", "csv"},
      {Format::Dimacs, "dimacs", "DIMACS", "col"},
      {Format::Dot, "dot", "DOT (Graphviz)", "dot"},
      {Format::Gml, "gml", "GML", "gml"},
      {Format::GraphMl, "graphml", "GraphML", "graphml"},
      {Format::Json, "json", "JSON (JGraphT)", "json"},
      {Format::Matrix, "matrix", "Sparse adjacency matrix", "mtx"},
      {Format::VisioCsv, "visio", "Visio CSV", "csv"},
      {Format::Gexf, "gexf", "GEXF (Gephi)", "gexf"},
      {Format::CytoscapeJson, "cytoscape", "Cytoscape JSON", "cyjs"},
      {Format::Mermaid, "mermaid", "Mermaid flowchart", "mmd"},
      {Format::GeryonJson, "geryon", "Geryon graph JSON", "geryon-graph.json"},
  };
  return all;
}

std::optional<Format> format_by_id(std::string_view id) {
  for (const FormatInfo& f : formats()) {
    if (f.id == id) return f.format;
  }
  return std::nullopt;
}

namespace {

std::string num(double v) {
  char buf[32];
  std::snprintf(buf, sizeof buf, "%.2f", v);
  std::string s(buf);
  while (!s.empty() && s.back() == '0') s.pop_back();
  if (!s.empty() && s.back() == '.') s.pop_back();
  return s == "-0" ? "0" : s;
}

std::string json_string(std::string_view s) {
  std::string out = "\"";
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          out += buf;
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  return out + "\"";
}

std::string xml(std::string_view s) {
  std::string out;
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&apos;"; break;
      default: out += static_cast<unsigned char>(c) < 0x20 && c != '\t' && c != '\n' && c != '\r' ? ' ' : c;
    }
  }
  return out;
}

/// A field for CSV: quoted when it has to be (RFC 4180).
std::string csv(std::string_view s) {
  if (s.find_first_of(",\"\r\n") == std::string_view::npos) return std::string(s);
  std::string out = "\"";
  for (char c : s) {
    if (c == '"') out += '"';
    out += c;
  }
  return out + "\"";
}

/// A DOT id or string.
std::string dot(std::string_view s) {
  std::string out = "\"";
  for (char c : s) {
    if (c == '"' || c == '\\') out += '\\';
    out += c == '\n' ? ' ' : c;
  }
  return out + "\"";
}

/// A GML string: quotes and ampersands as entities.
std::string gml(std::string_view s) {
  std::string out = "\"";
  for (char c : s) {
    if (c == '"') {
      out += "&quot;";
    } else if (c == '&') {
      out += "&amp;";
    } else {
      out += c;
    }
  }
  return out + "\"";
}

/// Every attribute key, in the order first met, for formats that declare them.
std::vector<std::string> keys_of(const std::vector<AttributedGraph::Item>& items) {
  std::vector<std::string> out;
  std::set<std::string, std::less<>> seen;
  for (const auto& item : items) {
    for (const auto& [k, v] : item.attributes) {
      if (seen.insert(k).second) out.push_back(k);
    }
  }
  return out;
}

struct Placed {
  bool laid_out = false;
  const Layout* layout = nullptr;
  const std::vector<Size>* sizes = nullptr;
  [[nodiscard]] Point center(Vertex v) const {
    const Size s = sizes != nullptr && v < sizes->size() ? (*sizes)[v] : Size{};
    return {layout->positions[v].x + s.w / 2, layout->positions[v].y + s.h / 2};
  }
  [[nodiscard]] Size size(Vertex v) const { return sizes != nullptr && v < sizes->size() ? (*sizes)[v] : Size{}; }
};

std::string write_csv_adjacency(const AttributedGraph& g) {
  std::string out;
  for (Vertex v = 0; v < g.graph.size(); ++v) {
    out += csv(g.vertices[v].id);
    for (EdgeId e : g.graph.out(v)) out += "," + csv(g.vertices[g.graph.edge(e).to].id);
    out += "\n";
  }
  return out;
}

std::string write_csv_edges(const AttributedGraph& g) {
  std::string out;
  for (const Edge& e : g.graph.edges()) out += csv(g.vertices[e.from].id) + "," + csv(g.vertices[e.to].id) + "\n";
  return out;
}

std::string write_dimacs(const AttributedGraph& g) {
  std::string out = "c\nc SOURCE: Geryon\nc\nc " + g.name + "\n";
  for (Vertex v = 0; v < g.graph.size(); ++v) out += "c " + std::to_string(v + 1) + " " + g.vertices[v].id + "\n";
  out += "p edge " + std::to_string(g.graph.size()) + " " + std::to_string(g.graph.edge_count()) + "\n";
  for (const Edge& e : g.graph.edges()) out += "e " + std::to_string(e.from + 1) + " " + std::to_string(e.to + 1) + "\n";
  return out;
}

std::string write_dot(const AttributedGraph& g, const Placed& p) {
  std::string out = "digraph " + dot(g.name.empty() ? "Geryon" : g.name) + " {\n";
  for (Vertex v = 0; v < g.graph.size(); ++v) {
    out += "  " + dot(g.vertices[v].id) + " [label=" + dot(g.label(v));
    for (const auto& [k, val] : g.vertices[v].attributes) {
      if (k != "Name") out += ", " + dot(k) + "=" + dot(val);
    }
    if (p.laid_out) {
      // Graphviz's points, y up, for `neato -n`.
      const Point c = p.center(v);
      const Size s = p.size(v);
      out += ", pos=\"" + num(c.x) + "," + num(-c.y) + "!\", width=" + num(s.w / 72) + ", height=" + num(s.h / 72);
    }
    out += "];\n";
  }
  for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const Edge& edge = g.graph.edge(e);
    out += "  " + dot(g.vertices[edge.from].id) + " -> " + dot(g.vertices[edge.to].id) + " [id=" + dot(g.edges[e].id);
    for (const auto& [k, val] : g.edges[e].attributes) out += ", " + dot(k) + "=" + dot(val);
    out += "];\n";
  }
  return out + "}\n";
}

std::string write_gml(const AttributedGraph& g, const Placed& p) {
  const auto key = [](std::string_view k) {
    // GML keys are letters and digits, starting with a letter.
    std::string out;
    for (char c : k) {
      if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9' && !out.empty())) out += c;
    }
    return out.empty() ? std::string("attribute") : out;
  };
  std::string out = "graph [\n  directed 1\n  label " + gml(g.name) + "\n";
  for (Vertex v = 0; v < g.graph.size(); ++v) {
    out += "  node [\n    id " + std::to_string(v) + "\n    label " + gml(g.label(v)) + "\n    vertexId " + gml(g.vertices[v].id) + "\n";
    for (const auto& [k, val] : g.vertices[v].attributes) {
      if (k != "Name") out += "    " + key(k) + " " + gml(val) + "\n";
    }
    if (p.laid_out) {
      const Point c = p.center(v);
      const Size s = p.size(v);
      out += "    graphics [ x " + num(c.x) + " y " + num(c.y) + " w " + num(s.w) + " h " + num(s.h) + " ]\n";
    }
    out += "  ]\n";
  }
  for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const Edge& edge = g.graph.edge(e);
    out += "  edge [\n    id " + std::to_string(e) + "\n    source " + std::to_string(edge.from) + "\n    target " + std::to_string(edge.to) + "\n";
    for (const auto& [k, val] : g.edges[e].attributes) out += "    " + key(k) + " " + gml(val) + "\n";
    out += "  ]\n";
  }
  return out + "]\n";
}

std::string write_graphml(const AttributedGraph& g, const Placed& p) {
  const std::vector<std::string> vk = keys_of(g.vertices), ek = keys_of(g.edges);
  std::string out = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\""
                    " xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:y=\"http://www.yworks.com/xml/graphml\""
                    " xsi:schemaLocation=\"http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd\">\n";
  for (std::size_t i = 0; i < vk.size(); ++i) out += "  <key id=\"v" + std::to_string(i) + "\" for=\"node\" attr.name=\"" + xml(vk[i]) + "\" attr.type=\"string\"/>\n";
  for (std::size_t i = 0; i < ek.size(); ++i) out += "  <key id=\"e" + std::to_string(i) + "\" for=\"edge\" attr.name=\"" + xml(ek[i]) + "\" attr.type=\"string\"/>\n";
  if (p.laid_out) {
    out += "  <key id=\"ng\" for=\"node\" yfiles.type=\"nodegraphics\"/>\n  <key id=\"eg\" for=\"edge\" yfiles.type=\"edgegraphics\"/>\n";
  }
  out += "  <graph id=\"" + xml(g.name.empty() ? "G" : g.name) + "\" edgedefault=\"directed\">\n";
  for (Vertex v = 0; v < g.graph.size(); ++v) {
    out += "    <node id=\"" + xml(g.vertices[v].id) + "\">\n";
    for (const auto& [k, val] : g.vertices[v].attributes) {
      const auto i = std::ranges::find(vk, k) - vk.begin();
      out += "      <data key=\"v" + std::to_string(i) + "\">" + xml(val) + "</data>\n";
    }
    if (p.laid_out) {
      const Size s = p.size(v);
      out += "      <data key=\"ng\"><y:ShapeNode><y:Geometry x=\"" + num(p.layout->positions[v].x) + "\" y=\"" + num(p.layout->positions[v].y) + "\" width=\"" + num(s.w) +
             "\" height=\"" + num(s.h) + "\"/><y:NodeLabel>" + xml(g.label(v)) + "</y:NodeLabel></y:ShapeNode></data>\n";
    }
    out += "    </node>\n";
  }
  for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const Edge& edge = g.graph.edge(e);
    out += "    <edge id=\"" + xml(g.edges[e].id) + "\" source=\"" + xml(g.vertices[edge.from].id) + "\" target=\"" + xml(g.vertices[edge.to].id) + "\">\n";
    for (const auto& [k, val] : g.edges[e].attributes) {
      const auto i = std::ranges::find(ek, k) - ek.begin();
      out += "      <data key=\"e" + std::to_string(i) + "\">" + xml(val) + "</data>\n";
    }
    if (p.laid_out && e < p.layout->routes.size() && p.layout->routes[e].points.size() > 2) {
      out += "      <data key=\"eg\"><y:PolyLineEdge><y:Path>";
      const auto& pts = p.layout->routes[e].points;
      for (std::size_t i = 1; i + 1 < pts.size(); ++i) out += "<y:Point x=\"" + num(pts[i].x) + "\" y=\"" + num(pts[i].y) + "\"/>";
      out += "</y:Path></y:PolyLineEdge></data>\n";
    }
    out += "    </edge>\n";
  }
  return out + "  </graph>\n</graphml>\n";
}

std::string write_json(const AttributedGraph& g) {
  std::string out = "{\"creator\":\"Geryon\",\"version\":\"1\",\"nodes\":[";
  for (Vertex v = 0; v < g.graph.size(); ++v) {
    out += (v == 0 ? "" : ",") + std::string("{\"id\":") + json_string(g.vertices[v].id);
    for (const auto& [k, val] : g.vertices[v].attributes) out += "," + json_string(k) + ":" + json_string(val);
    out += "}";
  }
  out += "],\"edges\":[";
  for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const Edge& edge = g.graph.edge(e);
    out += (e == 0 ? "" : ",") + std::string("{\"id\":") + json_string(g.edges[e].id) + ",\"source\":" + json_string(g.vertices[edge.from].id) +
           ",\"target\":" + json_string(g.vertices[edge.to].id);
    for (const auto& [k, val] : g.edges[e].attributes) out += "," + json_string(k) + ":" + json_string(val);
    out += "}";
  }
  return out + "]}\n";
}

std::string write_matrix(const AttributedGraph& g) {
  // Matrix Market coordinate form, vertices numbered from 1, each id in a comment.
  std::map<std::pair<Vertex, Vertex>, int> weight;
  for (const Edge& e : g.graph.edges()) ++weight[{e.from, e.to}];
  std::string out = "%%MatrixMarket matrix coordinate integer general\n";
  for (Vertex v = 0; v < g.graph.size(); ++v) out += "% " + std::to_string(v + 1) + " " + g.vertices[v].id + "\n";
  out += std::to_string(g.graph.size()) + " " + std::to_string(g.graph.size()) + " " + std::to_string(weight.size()) + "\n";
  for (const auto& [ends, w] : weight) out += std::to_string(ends.first + 1) + " " + std::to_string(ends.second + 1) + " " + std::to_string(w) + "\n";
  return out;
}

std::string write_visio(const AttributedGraph& g) {
  std::string out;
  for (Vertex v = 0; v < g.graph.size(); ++v) out += "Shape," + csv(g.vertices[v].id) + ",," + csv(g.label(v)) + "\n";
  for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const Edge& edge = g.graph.edge(e);
    out += "Link," + csv(g.edges[e].id) + ",,," + csv(g.vertices[edge.from].id) + "," + csv(g.vertices[edge.to].id) + "\n";
  }
  return out;
}

std::string write_gexf(const AttributedGraph& g, const Placed& p) {
  const std::vector<std::string> vk = keys_of(g.vertices), ek = keys_of(g.edges);
  std::string out = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<gexf xmlns=\"http://gexf.net/1.3\" xmlns:viz=\"http://gexf.net/1.3/viz\" version=\"1.3\">\n";
  out += "  <meta><creator>Geryon</creator><description>" + xml(g.name) + "</description></meta>\n  <graph defaultedgetype=\"directed\">\n";
  out += "    <attributes class=\"node\">\n";
  for (std::size_t i = 0; i < vk.size(); ++i) out += "      <attribute id=\"" + std::to_string(i) + "\" title=\"" + xml(vk[i]) + "\" type=\"string\"/>\n";
  out += "    </attributes>\n    <attributes class=\"edge\">\n";
  for (std::size_t i = 0; i < ek.size(); ++i) out += "      <attribute id=\"" + std::to_string(i) + "\" title=\"" + xml(ek[i]) + "\" type=\"string\"/>\n";
  out += "    </attributes>\n    <nodes>\n";
  for (Vertex v = 0; v < g.graph.size(); ++v) {
    out += "      <node id=\"" + xml(g.vertices[v].id) + "\" label=\"" + xml(g.label(v)) + "\">\n        <attvalues>";
    for (const auto& [k, val] : g.vertices[v].attributes) {
      out += "<attvalue for=\"" + std::to_string(std::ranges::find(vk, k) - vk.begin()) + "\" value=\"" + xml(val) + "\"/>";
    }
    out += "</attvalues>\n";
    if (p.laid_out) {
      const Point c = p.center(v);
      out += "        <viz:position x=\"" + num(c.x) + "\" y=\"" + num(-c.y) + "\" z=\"0\"/><viz:size value=\"" + num(std::max(p.size(v).w, p.size(v).h) / 2) + "\"/>\n";
    }
    out += "      </node>\n";
  }
  out += "    </nodes>\n    <edges>\n";
  for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const Edge& edge = g.graph.edge(e);
    out += "      <edge id=\"" + xml(g.edges[e].id) + "\" source=\"" + xml(g.vertices[edge.from].id) + "\" target=\"" + xml(g.vertices[edge.to].id) + "\"><attvalues>";
    for (const auto& [k, val] : g.edges[e].attributes) {
      out += "<attvalue for=\"" + std::to_string(std::ranges::find(ek, k) - ek.begin()) + "\" value=\"" + xml(val) + "\"/>";
    }
    out += "</attvalues></edge>\n";
  }
  return out + "    </edges>\n  </graph>\n</gexf>\n";
}

std::string write_cytoscape(const AttributedGraph& g, const Placed& p) {
  std::string out = "{\"data\":{\"name\":" + json_string(g.name) + "},\"elements\":{\"nodes\":[";
  for (Vertex v = 0; v < g.graph.size(); ++v) {
    out += (v == 0 ? "" : ",") + std::string("{\"data\":{\"id\":") + json_string(g.vertices[v].id) + ",\"label\":" + json_string(g.label(v));
    for (const auto& [k, val] : g.vertices[v].attributes) {
      if (k != "id" && k != "label") out += "," + json_string(k) + ":" + json_string(val);
    }
    out += "}";
    if (p.laid_out) {
      const Point c = p.center(v);
      out += ",\"position\":{\"x\":" + num(c.x) + ",\"y\":" + num(c.y) + "}";
    }
    out += "}";
  }
  out += "],\"edges\":[";
  for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const Edge& edge = g.graph.edge(e);
    out += (e == 0 ? "" : ",") + std::string("{\"data\":{\"id\":") + json_string("e" + g.edges[e].id) + ",\"source\":" + json_string(g.vertices[edge.from].id) +
           ",\"target\":" + json_string(g.vertices[edge.to].id);
    for (const auto& [k, val] : g.edges[e].attributes) {
      if (k != "id" && k != "source" && k != "target") out += "," + json_string(k) + ":" + json_string(val);
    }
    out += "}}";
  }
  return out + "]}}\n";
}

std::string write_mermaid(const AttributedGraph& g) {
  std::string out;
  if (g.graph.edge_count() > 500) out += "%% " + std::to_string(g.graph.edge_count()) + " edges: Mermaid draws 500 unless its maxEdges is raised\n";
  out += "flowchart TD\n";
  const auto text = [](std::string_view s) {
    // Inside quotes Mermaid takes anything but a quote, which goes as an entity.
    std::string t;
    for (char c : s) {
      if (c == '"') {
        t += "#quot;";
      } else if (c == '\n') {
        t += "<br/>";
      } else {
        t += c;
      }
    }
    return t;
  };
  for (Vertex v = 0; v < g.graph.size(); ++v) out += "  n" + std::to_string(v) + "[\"" + text(g.label(v)) + "\"]\n";
  for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const Edge& edge = g.graph.edge(e);
    const auto type = g.edges[e].get("EdgeType");
    out += "  n" + std::to_string(edge.from) + " -->" + (type ? "|\"" + text(*type) + "\"|" : std::string()) + " n" + std::to_string(edge.to) + "\n";
  }
  return out;
}

std::string write_geryon(const AttributedGraph& g, const Placed& p) {
  std::string out = "{\"format\":\"geryon-graph\",\"version\":1,\"name\":" + json_string(g.name) + ",\"type\":" + json_string(g.type) + ",\"vertices\":[";
  const auto attributes = [&](const AttributedGraph::Item& item) {
    std::string a = "{";
    for (std::size_t i = 0; i < item.attributes.size(); ++i) a += (i == 0 ? "" : ",") + json_string(item.attributes[i].first) + ":" + json_string(item.attributes[i].second);
    return a + "}";
  };
  for (Vertex v = 0; v < g.graph.size(); ++v) {
    out += (v == 0 ? "" : ",") + std::string("{\"id\":") + json_string(g.vertices[v].id) + ",\"attributes\":" + attributes(g.vertices[v]);
    if (p.laid_out) {
      const Size s = p.size(v);
      out += ",\"x\":" + num(p.layout->positions[v].x) + ",\"y\":" + num(p.layout->positions[v].y) + ",\"w\":" + num(s.w) + ",\"h\":" + num(s.h);
    }
    out += "}";
  }
  out += "],\"edges\":[";
  for (EdgeId e = 0; e < g.graph.edge_count(); ++e) {
    const Edge& edge = g.graph.edge(e);
    out += (e == 0 ? "" : ",") + std::string("{\"id\":") + json_string(g.edges[e].id) + ",\"source\":" + std::to_string(edge.from) + ",\"target\":" + std::to_string(edge.to) +
           ",\"attributes\":" + attributes(g.edges[e]);
    if (p.laid_out && e < p.layout->routes.size()) {
      out += ",\"back\":" + std::string(p.layout->routes[e].back ? "true" : "false") + ",\"points\":[";
      const auto& pts = p.layout->routes[e].points;
      for (std::size_t i = 0; i < pts.size(); ++i) out += (i == 0 ? "" : ",") + std::string("[") + num(pts[i].x) + "," + num(pts[i].y) + "]";
      out += "]";
    }
    out += "}";
  }
  return out + "]}\n";
}

}  // namespace

std::string write(const AttributedGraph& g, Format format, const Layout* layout, const std::vector<Size>* sizes) {
  Placed p;
  p.laid_out = layout != nullptr && layout->positions.size() == g.graph.size();
  p.layout = layout;
  p.sizes = sizes;
  switch (format) {
    case Format::CsvAdjacency: return write_csv_adjacency(g);
    case Format::CsvEdges: return write_csv_edges(g);
    case Format::Dimacs: return write_dimacs(g);
    case Format::Dot: return write_dot(g, p);
    case Format::Gml: return write_gml(g, p);
    case Format::GraphMl: return write_graphml(g, p);
    case Format::Json: return write_json(g);
    case Format::Matrix: return write_matrix(g);
    case Format::VisioCsv: return write_visio(g);
    case Format::Gexf: return write_gexf(g, p);
    case Format::CytoscapeJson: return write_cytoscape(g, p);
    case Format::Mermaid: return write_mermaid(g);
    case Format::GeryonJson: return write_geryon(g, p);
  }
  return {};
}

}  // namespace geryon::graph
