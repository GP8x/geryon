#pragma once

#include <QString>
#include <QStringList>

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/editor_tab.hh"
#include "geryon/ui/graph_view.hh"

class QToolButton;

namespace geryon::ui {

class ChoiceChip;
class ItemMenu;
class TableFooter;
class Workspace;

/// How a graph type is drawn (Ghidra's GraphDisplayOptions): each vertex type's shape and
/// color by its VertexType attribute, each edge type's color by its EdgeType, as theme tokens.
struct GraphStyle {
  struct VertexType {
    std::string type;
    VertexShape shape = VertexShape::Rectangle;
    QString token;
  };
  struct EdgeType {
    std::string type;
    QString token;
    QString name = {};  ///< in the key; empty: the type's, in sentence case
  };
  std::vector<VertexType> vertices;
  std::vector<EdgeType> edges;
  VertexShape default_shape = VertexShape::Rectangle;
  QString default_vertex;  ///< empty: graph.vertex
  QString default_edge;    ///< empty: graph.edge
  QString default_edge_name;  ///< in the key; empty for none
  /// GraphDisplayOptions' overrides, by attribute: what a vertex shows in place of its name (a
  /// Code Flow graph's "Code"), its fill (a color by name or #rrggbb, a Data References graph's
  /// "Color"), its shape (a VertexShape's name, Ghidra's "Triangle Down" …), and an edge's label.
  /// They go with the graph: Reuse Graph takes the new one's.
  std::string label_attribute, color_attribute, shape_attribute, edge_label_attribute;
  /// The attribute an edge's color goes by, among `edges`, where it has it: in place of its
  /// EdgeType (a p-code control flow graph's "Branch", true or false).
  std::string edge_type_attribute;
  /// Edges are labeled where they arrive (an op's input slots), not where they leave.
  bool edge_labels_at_end = false;
  /// Layered, a level too long for one row is in several: calls, one function making a hundred.
  bool rows = false;
  /// Ghidra's program graphs' (ProgramGraphDisplayOptions): the Graph menu's.
  [[nodiscard]] static GraphStyle program();
  /// The decompiler's p-code graphs': the control flow graph's, a program graph's with its
  /// Code shown and its true and false edges colored; the data flow graphs'
  /// (PCodeDfgDisplayOptions), with the Shape override, the varnodes' labels and the edges' slots.
  [[nodiscard]] static GraphStyle pcode_control_flow();
  [[nodiscard]] static GraphStyle pcode_data_flow();
  /// A style for a graph type by its name: the program graphs' and the p-code graphs' for
  /// theirs, else none.
  [[nodiscard]] static GraphStyle for_type(std::string_view graph_type);
};

/// Ghidra's default graph display, on Geryon's engine: any attributed graph (the Graph menu's, a
/// script's), styled by its type, laid out in any arrangement, filtered by its vertices' and edges'
/// attribute values, with Ghidra's selection actions (grow to targets, sources or the component;
/// hide the selection or the rest; invert; the selection as a new graph), Reuse Graph and Append
/// Graph, and export. No vertex cap: a big graph is drawn at less detail.
class GraphTab : public EditorTab {
  Q_OBJECT

 public:
  GraphTab(Workspace& workspace, std::shared_ptr<const graph::AttributedGraph> graph, GraphStyle style, QWidget* parent = nullptr);
  ~GraphTab() override;

  [[nodiscard]] QString title() const override;
  /// What it's of, then which graph of it: many graphs share this tab's icon.
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] bool working() const override { return busy(); }
  [[nodiscard]] Kind kind() const override { return Kind::Graph; }
  [[nodiscard]] std::string_view options_view() const override { return "graph"; }
  [[nodiscard]] std::string_view glyph() const override { return "workflow"; }
  [[nodiscard]] QString tip() const override;
  /// Graphs are made by what shows them, so a session doesn't bring them back.
  [[nodiscard]] QJsonObject save() const override { return {}; }

  [[nodiscard]] GraphView* view() const { return view_; }
  [[nodiscard]] GraphView* graph_canvas() const override { return view_; }
  [[nodiscard]] const graph::AttributedGraph& graph() const { return *graph_; }
  /// Laying out, not yet shown.
  [[nodiscard]] bool busy() const { return pending_ != 0; }
  /// The graph's vertex a drawn vertex is, and the drawn vertex of a graph's (or kNoVertex if
  /// it's hidden or filtered out).
  [[nodiscard]] graph::Vertex vertex_of(graph::Vertex drawn) const;
  [[nodiscard]] graph::Vertex drawn_of(graph::Vertex vertex) const;

  /// Ghidra's Reuse Graph: another graph here, in place of this one. Append Graph: its vertices
  /// and edges added to this one's, those with ids this one has merged.
  void replace(std::shared_ptr<const graph::AttributedGraph> graph, GraphStyle style);
  void append(const graph::AttributedGraph& more);

  /// What a vertex shows: the attribute's value (a Code Flow graph's "Code", lines and all), else
  /// its name; the attribute naming its fill (a Data References graph's "Color"); the one naming
  /// its shape; and what an edge is labeled with (a type graph's "Field"). The style's, changed.
  /// Entries a vertex's context menu has before the graph's own: a Data References graph's Add To
  /// and From References. Given the menu and the drawn vertex clicked.
  using VertexMenu = std::function<void(ItemMenu& menu, graph::Vertex drawn)>;
  void set_vertex_menu(VertexMenu menu) { vertex_menu_ = std::move(menu); }
  [[nodiscard]] const VertexMenu& vertex_menu() const { return vertex_menu_; }

  void set_label_attribute(std::string attribute);
  void set_color_attribute(std::string attribute);
  void set_shape_attribute(std::string attribute);
  void set_edge_label_attribute(std::string attribute);
  [[nodiscard]] const GraphStyle& style() const { return style_; }

  /// The arrangement (an id of graph::arrangements()).
  [[nodiscard]] QString arrangement() const { return arrangement_; }
  void set_arrangement(const QString& id);

  /// Whether a command has something to do on the graph as it is, with what's selected and
  /// hidden: what its context menu offers.
  [[nodiscard]] bool applies(std::string_view command) const;

  // Ghidra's selection actions, on the graph's vertices by drawn vertex.
  void select_targets();    ///< the selection and what its edges lead to
  void select_sources();    ///< the selection and what leads to it
  void select_component();  ///< everything connected to the selection
  void invert_selection();
  void hide_selected();
  void hide_unselected();
  void show_all();
  /// The selected vertices and the edges between them, as a graph of its own (Ghidra's
  /// Display Selected as New Graph).
  [[nodiscard]] std::shared_ptr<graph::AttributedGraph> selected_graph() const;

  /// Attribute filters (Ghidra's FilterDialog): for each attribute, the values whose vertices
  /// (or edges) are hidden. What has attributes with few values is offered.
  struct Filters {
    std::map<std::string, std::set<std::string>> vertices, edges;
  };
  [[nodiscard]] const Filters& filters() const { return filters_; }
  void set_filters(Filters filters);
  /// The attributes worth filtering by and their values (at most `limit` values each).
  [[nodiscard]] std::map<std::string, std::set<std::string>> vertex_attribute_values(std::size_t limit = 40) const;
  [[nodiscard]] std::map<std::string, std::set<std::string>> edge_attribute_values(std::size_t limit = 40) const;
  /// Opens the filter: a tick for each value, acting at once.
  void edit_filters();

  /// Writes the graph: an image by its extension (.png, .svg, .pdf), or a graph format by id, of
  /// what's shown (hidden and filtered out left out), laid out.
  [[nodiscard]] Result<void> export_to(const QString& path, const QString& format = {});

 Q_SIGNALS:
  /// A graph vertex was activated (double-clicked, or Enter on it): its id.
  void vertex_activated(const QString& id);
  /// The selection changed: the selected graph vertices' ids.
  void selection_changed(const QStringList& ids);
  /// A graph is on show, laid out.
  void shown();

 private:
  VertexMenu vertex_menu_;
  void rebuild();
  void hovered(graph::Vertex drawn);
  /// How much there is, and how much of it shows (some may be hidden, by hand or by the filter):
  /// in the foot, and on the bar's buttons.
  void say_shown();

  Workspace& workspace_;
  settings::Store& store_;
  std::shared_ptr<const graph::AttributedGraph> graph_;
  GraphStyle style_;
  QString arrangement_;
  Filters filters_;
  std::vector<bool> hidden_;              ///< per graph vertex, hidden by hand
  std::vector<graph::Vertex> drawn_;       ///< per drawn vertex: the graph's
  std::vector<graph::Vertex> drawn_of_;    ///< per graph vertex: drawn, or kNoVertex
  std::vector<graph::EdgeId> drawn_edges_;  ///< per drawn edge: the graph's
  GraphView* view_ = nullptr;
  ChoiceChip* arrangements_ = nullptr;
  TableFooter* foot_ = nullptr;
  QToolButton* filter_ = nullptr;
  QToolButton* show_all_ = nullptr;
  QString shown_words_;  ///< what the foot says while no vertex is under the pointer
  settings::Store::Subscription subscription_;
  std::uint64_t pending_ = 0, next_request_ = 0;
  std::shared_ptr<std::atomic<bool>> cancel_;
};

}  // namespace geryon::ui
