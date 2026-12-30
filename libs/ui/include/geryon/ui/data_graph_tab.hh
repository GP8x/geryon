#pragma once

#include <QJsonObject>
#include <QPointF>
#include <QPointer>
#include <QString>

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

#include "geryon/analysis/data_graph.hh"
#include "geryon/analysis/type_graph.hh"
#include "geryon/base/error.hh"
#include "geryon/graph/digraph.hh"
#include "geryon/graph/layout.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/editor_tab.hh"
#include "geryon/ui/graph_tab.hh"

class QAction;
class QSpinBox;
class QToolBar;

namespace geryon::ui {

class DataGraphContent;
class GraphView;
class ProgramDocument;
class ProgramTab;
class TableFooter;
class Workspace;

/// The Data Graph (Ghidra's DataGraphPlugin): a tab of its own, as Ghidra's is a provider of its
/// own rather than its generic display, since its vertices are trees of rows with a button on each
/// that follows that row's references, and its edges leave from the row that refers. It starts from
/// the outermost data holding where it's opened; each vertex is a code unit
/// (analysis::DataExploration, checked equal to Ghidra's exploration): data shows its components as
/// a tree of rows (an array's in groups of 100), code a circle with its function's name. References
/// are followed from a row, from every row at once or to the item, graph.data.depth levels deep
/// rather than Ghidra's 50 at a time; edges show their references' types; titles are read again as
/// the program changes; vertices go when their code unit does. Ghidra's four saved options are
/// settings read as Ghidra means them (it reads none): Navigate In, Navigate Out, Compact Format
/// and Show Popups, each a toolbar toggle that sets its setting, so the last change wins for every
/// graph, as Ghidra's shared config says. Laid out as Ghidra's DegLayout lays it: outgoing vertices
/// in a column to the right of what reached them, by the row that refers, incoming ones to the
/// left, by address; vertices moved by hand stay until Relayout. Export as an image or in any of
/// the graph formats.
class DataGraphTab : public EditorTab {
  Q_OBJECT

 public:
  DataGraphTab(Workspace& workspace, ProgramTab* source, program::Address start, QWidget* parent = nullptr);
  ~DataGraphTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Graph; }
  [[nodiscard]] std::string_view options_view() const override { return "graph"; }
  [[nodiscard]] std::string_view glyph() const override { return "network"; }
  [[nodiscard]] QString tip() const override;
  /// Transient, as Ghidra's provider is: a session doesn't bring it back.
  [[nodiscard]] QJsonObject save() const override { return {}; }

  /// Whether there was data where it was opened.
  [[nodiscard]] bool valid() const { return graph_.has_value(); }
  [[nodiscard]] GraphView* view() const { return view_; }
  [[nodiscard]] GraphView* graph_canvas() const override { return view_; }
  [[nodiscard]] ProgramTab* source() const;
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }
  [[nodiscard]] const analysis::DataExploration* exploration() const { return graph_ ? &*graph_ : nullptr; }
  [[nodiscard]] const analysis::DataGraphReader* reader() const { return reader_.get(); }

  /// The exploration's vertex a drawn vertex is, and the other way (-1, kNoVertex for none).
  [[nodiscard]] int vertex_of(graph::Vertex drawn) const;
  [[nodiscard]] graph::Vertex drawn_of(int vertex) const;
  /// What the actions act on: the focused vertex (else the root), and the selection (else that).
  [[nodiscard]] int current_vertex() const;
  [[nodiscard]] std::vector<int> selected_vertices() const;
  /// A data vertex's rows as shown, and the one selected in it (-1 for none).
  [[nodiscard]] std::vector<analysis::DataRow> rows(int vertex) const;
  [[nodiscard]] int selected_row(int vertex) const;

  // Ghidra's actions.
  /// Add All Outgoing References and Add All Incoming References, graph.data.depth levels.
  bool add_all_outgoing(int vertex);
  bool add_all_incoming(int vertex);
  /// A row's pointer button: the references from that row.
  void follow_row(int vertex, int row);
  /// Delete Selected Vertices (with what was reached from them; never the root).
  /// Each that returns a bool: whether there was something to do.
  bool delete_vertices(const std::vector<int>& vertices);
  /// Set Vertex as Original Source.
  bool set_root(int vertex);
  /// Select Home Vertex: the root focused and in the middle.
  void select_home();
  /// Relayout Graph: every vertex moved by hand put back; Restore Location: one.
  bool relayout();
  bool reset_location(int vertex);
  [[nodiscard]] bool moved(int vertex) const;
  /// A row opened or closed; every row of a vertex (Expand All, Collapse All); everything under
  /// the selected row (Expand Fully).
  void set_expanded(int vertex, int row, bool open);
  bool expand_all(int vertex);
  bool collapse_all(int vertex);
  bool expand_fully(int vertex);
  /// Selects a row (navigating out, if that's on).
  void select_row(int vertex, int row);

  /// What a point of a drawn vertex (from its top left, in scene units) is.
  struct Hit {
    enum class Kind { None, Header, Toggle, Pointer, Row, More };
    Kind kind = Kind::None;
    int row = -1;
  };
  [[nodiscard]] Hit hit(graph::Vertex drawn, QPointF at) const;
  /// Where a hit's button is in a drawn vertex, for tests: its center, from the vertex's top left.
  [[nodiscard]] std::optional<QPointF> point_of(graph::Vertex drawn, Hit::Kind kind, int row = -1) const;

  /// The drawing as an image (.png, .svg, .pdf), or the graph in a format by id.
  [[nodiscard]] Result<void> export_to(const QString& path, const QString& format = {});
  [[nodiscard]] QString status() const;

 Q_SIGNALS:
  /// The graph is on show, laid out.
  void shown();

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  struct VertexState {
    std::set<analysis::DataRowKey> expanded;
    int row_limit = 0;  ///< 0: graph.data.rows
    int selected_row = -1;
    std::optional<graph::Point> moved;  ///< its top left, set by hand
  };
  void build_ui();
  void settings_changed();
  void sync_toolbar();
  void program_edited(bool types);
  void cursor_moved(program::Address a);
  /// The scene made again from the exploration: rows, sizes, Ghidra's layout, the edges' rows.
  void rebuild(bool keep_view);
  void navigate_out(program::Address a);
  void after_adding(int vertex, const std::vector<int>& added, const QString& what);
  void set_setting(std::string_view key, bool on);
  [[nodiscard]] VertexState& state(int vertex);

  Workspace& workspace_;
  settings::Store& store_;
  settings::Store::Subscription subscription_;
  QPointer<ProgramTab> source_;
  std::shared_ptr<ProgramDocument> document_;
  std::unique_ptr<analysis::DataGraphReader> reader_;
  std::optional<analysis::DataExploration> graph_;
  std::map<int, VertexState> states_;
  QToolButton* expanded_format_ = nullptr;
  QToolButton* navigate_in_ = nullptr;
  QToolButton* navigate_out_ = nullptr;
  QToolButton* popups_ = nullptr;
  ChoiceChip* depth_ = nullptr;
  GraphView* view_ = nullptr;
  TableFooter* foot_ = nullptr;
  std::shared_ptr<DataGraphContent> content_;
  std::vector<int> drawn_;               ///< per drawn vertex: the exploration's
  std::map<int, graph::Vertex> drawn_of_;
  QString status_text_;
  bool following_ = false;  ///< the listing is moving because of us
};

/// How the type graph (Display as Graph, graph type "Data Graph") is drawn: Ghidra's
/// TypeGraphTask's display options (vertices blue, Composite edges magenta, Reference blue) as
/// theme tokens, and the additions' types.
[[nodiscard]] GraphStyle type_graph_style();
/// The type graph's options as graph.types.* say: Ghidra's with graph.types.ghidra.
[[nodiscard]] analysis::TypeGraphOptions type_graph_options(const settings::Store& store);

}  // namespace geryon::ui
