#pragma once

#include <QJsonObject>
#include <QPoint>
#include <QPointer>
#include <QPointF>
#include <QRectF>
#include <QString>
#include <QStringList>

#include <atomic>
#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/base/error.hh"
#include "geryon/graph/digraph.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/editor_tab.hh"

class QAction;
class QCheckBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QSpinBox;
class QTimer;
class QToolButton;

namespace geryon::program {
struct Function;
}

namespace geryon::ui {

class CallGraphContent;
class ChoiceChip;
class GraphView;
class ProgramDocument;
class ProgramTab;
class TableFooter;
class Workspace;

/// The call graph explorer: Ghidra's Function Call Graph's bow tie, extended. The function at the
/// cursor of the listing it follows (unless pinned) is in the middle, its callers in rows above it
/// and its callees in rows below, each row a level of calls (analysis::calls::build_call_graph,
/// checked equal to Ghidra). The two sides are laid out apart by the layered layout with the levels
/// as its ranks, the callers' side upside down, and joined at the center, off the window's thread.
/// Each function opens or closes its own side by its badges, and a level cut at
/// graph.calls.per_vertex shows a "+N more" badge rather than Ghidra's all or nothing. Filters say
/// what's a call (thunks folded, externals, computed calls, tail jumps, addresses taken, drawn
/// dashed) and what's left out (Function ID's library functions, very high-degree helpers);
/// externals can be one vertex a library; recursion (each strongly connected component) is folded
/// to one vertex until unfolded; edges carry their call counts, and their call sites in a popup.
/// The path finder lists the paths from one function to another through waypoints, avoiding some,
/// at most so deep, or the paths from the exports, and draws them. What a function's graph shows
/// (depths, filters, what's opened) is kept per function in the project's sidecar as it changes.
class CallGraphTab : public EditorTab {
  Q_OBJECT

 public:
  explicit CallGraphTab(Workspace& workspace, QWidget* parent = nullptr);
  ~CallGraphTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] bool working() const override { return busy(); }
  [[nodiscard]] Kind kind() const override { return Kind::Graph; }
  [[nodiscard]] std::string_view options_view() const override { return "call_graph"; }
  [[nodiscard]] std::string_view glyph() const override { return "git-fork"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override;
  /// What save() gave: a pinned tab's function comes back once it follows a listing again.
  void restore(const QJsonObject& state);
  void set_pinned(bool pinned) override;

  /// The listing to follow: the one in front, or none.
  void follow(ProgramTab* tab);
  [[nodiscard]] ProgramTab* source() const { return source_; }
  [[nodiscard]] GraphView* view() const { return view_; }
  [[nodiscard]] GraphView* graph_canvas() const override { return view_; }
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }
  /// Laying out, or finding paths, not yet shown.
  [[nodiscard]] bool busy() const { return pending_ != 0 || searching_ != 0; }

  /// What a function's graph shows, kept per function (the center's entry) in the sidecar.
  struct State {
    int caller_depth = 1, callee_depth = 1;
    std::size_t per_vertex = 100;
    analysis::calls::Filter filter;
    bool group_externals = false;
    bool hide_library = false;     ///< Function ID's library functions left out
    std::size_t hide_degree = 0;   ///< functions with more callers than this left out; 0 for none
    bool data = false, strings_only = false;
    bool fold_recursion = true;
    std::map<program::Address, analysis::calls::GraphRequest::Open> opened;
    std::set<program::Address> unfolded;  ///< recursions shown unfolded, by their head's entry
    bool operator==(const State&) const;
  };
  [[nodiscard]] const State& state() const { return state_; }
  /// This function's state, kept and shown.
  void set_state(State state);
  /// Whether a command has something to do on the graph as it is, clicked on a drawn vertex or
  /// (kNoVertex) beside them all: what its context menu offers.
  [[nodiscard]] bool applies(std::string_view command, graph::Vertex drawn) const;
  /// The settings' defaults (graph.calls.*).
  [[nodiscard]] State defaults() const;

  /// The function in the middle, and the graph around it.
  [[nodiscard]] const program::Function* center() const;
  [[nodiscard]] const analysis::calls::CallGraph* call_graph() const { return graph_.get(); }
  /// Another function in the middle, the listing left where it is.
  void set_center(program::Address entry);

  /// What's drawn: each call graph vertex, or a folded recursion standing for several. The drawn
  /// vertex showing a function (kNoVertex if none does), and the call graph vertices of a drawn
  /// one; the call graph edges a drawn edge stands for.
  [[nodiscard]] graph::Vertex drawn_of(const program::Function& f) const;
  [[nodiscard]] std::vector<graph::Vertex> members_of(graph::Vertex drawn) const;
  [[nodiscard]] std::vector<graph::EdgeId> calls_of(graph::EdgeId drawn) const;
  /// The folded recursion a drawn vertex is (its index in CallGraph::recursion), or -1.
  [[nodiscard]] int folded_recursion(graph::Vertex drawn) const;
  /// The function a drawn vertex shows (a folded recursion's head), or none.
  [[nodiscard]] const program::Function* function_of(graph::Vertex drawn) const;

  /// The badges on a vertex: its callers' and callees' (open or close that side), their "+N
  /// more", and a folded recursion's unfold. Where one is in the vertex, from its top left in
  /// scene units (empty if it has none), and which is at a point of it.
  enum class Badge { None, Callers, Callees, MoreCallers, MoreCallees, Unfold };
  [[nodiscard]] QRectF badge_rect(graph::Vertex drawn, Badge badge) const;
  [[nodiscard]] Badge badge_at(graph::Vertex drawn, QPointF at) const;
  /// What a badge says ("+ 2 callees"); empty where there's none.
  [[nodiscard]] QString badge_text(graph::Vertex drawn, Badge badge) const;

  /// Opens or closes a drawn vertex's callers or callees (a folded recursion's, all of its
  /// functions'); shows more of what its "+N more" badge counts.
  void toggle(graph::Vertex drawn, analysis::calls::Direction direction);
  void show_more(graph::Vertex drawn, analysis::calls::Direction direction);
  /// A recursion folded to one vertex, or shown as its functions.
  void fold_recursion(graph::Vertex drawn);
  bool unfold_recursion(graph::Vertex drawn);  ///< false where nothing is folded
  /// Forgets what's been opened, closed and unfolded here.
  void reset();

  /// The listing goes to a drawn vertex's function (an external's thunk, where it has one), or
  /// to a call site; a site's the graph stays on.
  void go_to(graph::Vertex drawn);
  void go_to_site(program::Address site);
  /// The drawn edge near a point of the scene (a few pixels on screen), or kNoEdge; its sites.
  [[nodiscard]] graph::EdgeId edge_at(QPointF scene_point) const;
  [[nodiscard]] std::vector<analysis::calls::Site> sites_of(graph::EdgeId drawn) const;
  /// A drawn edge's call sites as a menu, each going there.
  void show_sites(graph::EdgeId drawn, QPoint global);

  /// The path finder (IDA 9.4's Pathfinder's questions): the paths from one function to another
  /// through waypoints in order, avoiding some, at most so many calls (0: graph.calls.paths.
  /// max_depth), only the shortest; or with `from_exports` the paths from the exports to `to`.
  /// Functions are named by name or address. Found off the window's thread over the program's
  /// calls (made once per change of the program or the filter), then drawn in place of the
  /// explorer, each path listed and picked out when chosen.
  struct PathQuery {
    QString from, to;
    QStringList through, excluded;
    int max_depth = 0;
    bool shortest = false;
    bool from_exports = false;
  };
  void find_paths(const PathQuery& query);
  [[nodiscard]] const analysis::calls::PathResult& paths() const { return paths_; }
  /// Why the last query found nothing to look for (a name that names no function), or empty.
  [[nodiscard]] const QString& path_error() const { return path_error_; }
  [[nodiscard]] bool showing_paths() const { return showing_paths_; }
  /// Picks out a path: its functions marked, its calls highlighted.
  void show_path(int index);
  [[nodiscard]] int shown_path() const { return shown_path_; }
  /// Back from the paths to the explorer.
  void show_calls();
  void show_path_finder(bool shown);
  [[nodiscard]] QWidget* path_finder() const { return finder_; }
  /// The path finder's fields, filled from a function: from it, or to it; and the paths from
  /// the exports to it, found.
  void paths_from(graph::Vertex drawn);
  void paths_to(graph::Vertex drawn);
  void paths_from_exports(graph::Vertex drawn);

  // The AI.
  /// A function's AI summary for its card, as the window keeps them (none for none): shown on
  /// the card zoomed out, and as a row of the vertex.
  using CardSummaries = std::function<QString(const program::Function&)>;
  void set_card_summaries(CardSummaries summaries);
  /// What a card's summary is kept by among the AI's answers: "card:<entry>". By default the
  /// cards show the newest kept, while the AI is on.
  [[nodiscard]] static QString card_subject(program::Address entry);
  /// The vertices drawn again with the summaries as they are now, soon: several coming at once
  /// are drawn once, where they were.
  void refresh_cards();
  /// The functions drawn: the selected vertices', or those in view, externals left out.
  [[nodiscard]] std::vector<const program::Function*> selected_functions() const;
  [[nodiscard]] std::vector<const program::Function*> visible_functions() const;
  /// The path the path finder picks out, its functions in order; none while it isn't showing one.
  [[nodiscard]] std::vector<const program::Function*> shown_path_functions() const;

  /// A function named by name (as shown, or with namespaces) or address, or none.
  [[nodiscard]] const program::Function* function_named(const QString& text) const;
  /// Where function's states are kept: the project's sidecar, else the user's state directory.
  [[nodiscard]] QString state_file() const;
  /// The drawing as an image, by the path's extension (.png, .svg, .pdf).
  [[nodiscard]] Result<void> export_to(const QString& path);
  [[nodiscard]] QString status() const;

 Q_SIGNALS:
  /// A graph is on show, laid out.
  void shown();
  /// Show Call Trees and Open Function Graph, for a function: the window's to do.
  void call_trees_requested(geryon::program::Address entry);
  void function_graph_requested(geryon::program::Address entry);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  struct Drawn {
    std::vector<graph::Vertex> members;  ///< call graph vertices, the head first
    int recursion = -1;                  ///< a folded recursion's index
    int level = 0;
  };
  struct Anchor {
    std::optional<program::Address> entry;
    QPointF at;  ///< where its top left was in the view
    double zoom = 1;
  };

  void build_ui();
  void cursor_moved(program::Address a);
  void show_at(program::Address a);
  void program_edited();
  /// The graph built again from the state; laid out off the window's thread.
  void rebuild(bool keep_view);
  /// What's drawn from the graph (recursions folded, calls merged), then laid out.
  void build_scene(bool keep_view);
  void changed(graph::Vertex anchor);  ///< the state changed: kept, and shown again about `anchor`
  [[nodiscard]] Anchor anchor_of(graph::Vertex drawn) const;
  /// These settings changed: they hold for the function in view too.
  void settings_changed(const std::vector<std::string>& keys);
  void sync_toolbar();
  /// The graph's place while there's none: what isn't here and why, or the work under way; an
  /// empty title shows the graph.
  void show_message(const QString& title, const QString& text = {}, bool working = false);
  void update_status();
  [[nodiscard]] QString name_of(const program::Function& f) const;
  [[nodiscard]] analysis::calls::GraphRequest request() const;
  /// The program's calls for the path finder, under the state's filter.
  [[nodiscard]] std::shared_ptr<const analysis::calls::CallIndex> index();
  void paths_found(const analysis::calls::PathResult& result);
  void lay_out_paths();
  void path_query_from_fields();
  /// The names in a field that takes several.
  [[nodiscard]] static QStringList path_names(const QLineEdit* field);
  [[nodiscard]] std::optional<State> load_state(program::Address entry) const;
  void save_state();

  Workspace& workspace_;
  settings::Store& store_;
  settings::Store::Subscription subscription_;
  ChoiceChip* caller_depth_ = nullptr;
  ChoiceChip* callee_depth_ = nullptr;
  std::map<QString, QAction*> toggles_;  ///< the filters' actions, by name
  QToolButton* back_ = nullptr;
  QToolButton* finder_button_ = nullptr;
  GraphView* view_ = nullptr;
  EmptyStack* message_ = nullptr;  ///< the graph, or its state
  TableFooter* foot_ = nullptr;
  QWidget* finder_ = nullptr;
  QLineEdit *from_ = nullptr, *to_ = nullptr, *through_ = nullptr, *excluded_ = nullptr;
  QSpinBox* path_depth_ = nullptr;
  QCheckBox* shortest_ = nullptr;
  QLabel* path_status_ = nullptr;
  QListWidget* path_list_ = nullptr;
  QTimer* save_timer_ = nullptr;
  QTimer* cards_timer_ = nullptr;
  CardSummaries card_summaries_;

  QPointer<ProgramTab> source_;
  std::shared_ptr<ProgramDocument> document_;
  std::unique_ptr<analysis::calls::ListingReader> reader_;
  std::optional<program::Address> center_entry_;  ///< what's asked for (a thunk's, folding, shows its target)
  QString restored_;                              ///< a pinned session's center, until a listing comes
  State state_;
  bool dirty_ = false;  ///< changed here since the function was shown: kept in the sidecar
  std::shared_ptr<const analysis::calls::CallGraph> graph_;
  std::vector<Drawn> drawn_;
  std::vector<graph::Vertex> drawn_of_;  ///< per call graph vertex
  std::vector<std::vector<graph::EdgeId>> drawn_edges_;  ///< per drawn edge: the call graph's
  std::shared_ptr<CallGraphContent> content_;
  std::uint64_t pending_ = 0, next_request_ = 0;
  std::shared_ptr<std::atomic<bool>> cancel_;
  Anchor anchor_;

  // The path finder.
  std::shared_ptr<const analysis::calls::CallIndex> index_;
  analysis::calls::Filter index_filter_;
  analysis::calls::PathResult paths_;
  QString path_error_;
  PathQuery asking_, asked_;  ///< the search under way, and what the paths on show answer
  std::uint64_t searching_ = 0;
  std::shared_ptr<std::atomic<bool>> path_cancel_;
  bool showing_paths_ = false;
  bool summaries_drawn_ = false;  ///< the cards drawn last show an AI's summary
  int shown_path_ = -1;
  std::vector<const program::Function*> path_functions_;  ///< the paths' drawn vertices
  std::vector<std::pair<graph::Vertex, graph::Vertex>> path_edges_;  ///< the paths' drawn edges

  bool following_ = false;  ///< the listing is moving because of us
  QPoint press_;            ///< where a press on the view was, for a click on an edge
  /// The last click's vertex and badge: a double-click on a badge isn't a double-click on the vertex.
  graph::Vertex last_click_ = graph::kNoVertex;
  Badge last_badge_ = Badge::None;
};

/// Graph > Program Call Graph: a program's calls (analysis::calls::CallIndex) clustered by
/// namespace, class and library, the global namespace's functions in clusters by address, never
/// more than graph.calls.program.cluster_size to a cluster. It shows the program's top level, each
/// cluster one vertex that opens in place to what's in it, its edges the calls between what's
/// drawn, counted; opening is refused past graph.calls.program.memory_mb (what's drawn estimated
/// per vertex and edge), so a bash-sized program stays responsive. Laid out off the window's
/// thread.
class ProgramCallGraphTab : public EditorTab {
  Q_OBJECT

 public:
  explicit ProgramCallGraphTab(Workspace& workspace, QWidget* parent = nullptr);
  ~ProgramCallGraphTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] bool working() const override { return busy(); }
  [[nodiscard]] Kind kind() const override { return Kind::Graph; }
  [[nodiscard]] std::string_view options_view() const override { return "graph"; }
  [[nodiscard]] std::string_view glyph() const override { return "git-fork"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override;
  /// The clusters save() said were open open again, once the program's calls are read.
  void restore(const QJsonObject& state);

  /// The program to show: the front listing's.
  void follow(ProgramTab* tab);
  [[nodiscard]] ProgramTab* source() const { return source_; }
  [[nodiscard]] GraphView* view() const { return view_; }
  [[nodiscard]] GraphView* graph_canvas() const override { return view_; }
  [[nodiscard]] bool busy() const { return pending_ != 0; }

  /// The tree of clusters: the root (the program), namespaces, classes, libraries, runs of
  /// functions by address, and the functions.
  struct Cluster {
    enum class Kind { Root, Namespace, Class, Library, Range, Function };
    Kind kind = Kind::Root;
    QString name;
    QString key;  ///< its path of names, which save() keeps
    int parent = -1;
    std::vector<int> children;
    const program::Function* function = nullptr;
    graph::Vertex index_vertex = graph::kNoVertex;
    std::size_t functions = 0;  ///< under it
    bool open = false;
  };
  [[nodiscard]] const std::vector<Cluster>& clusters() const { return clusters_; }
  [[nodiscard]] int cluster_of(graph::Vertex drawn) const;
  [[nodiscard]] graph::Vertex drawn_of(int cluster) const;
  /// Opens a cluster in place; false, and a message says why, when what would be drawn is over the
  /// memory cap. Closing one (or the cluster holding a function) folds it to one vertex again.
  bool open_cluster(int cluster);
  bool close_cluster(int cluster);  ///< false where there's nothing to close
  /// Whether there's anything there to open, or to close.
  [[nodiscard]] bool can_open(int cluster) const;
  [[nodiscard]] bool can_close(int cluster) const;
  /// What's drawn now, estimated, and the cap.
  [[nodiscard]] std::size_t estimated_bytes() const { return estimate(drawn_.size(), edge_count_); }
  [[nodiscard]] std::size_t cap_bytes() const;
  [[nodiscard]] static std::size_t estimate(std::size_t vertices, std::size_t edges);
  [[nodiscard]] QString status() const;
  /// The drawing as an image, by the path's extension.
  [[nodiscard]] Result<void> export_to(const QString& path);

 Q_SIGNALS:
  void shown();
  /// A function to explore: the call graph explorer on it.
  void call_graph_requested(geryon::program::Address entry);

 private:
  void load();
  void build_tree();
  /// What's drawn with these clusters open: the drawn clusters, and the edges between them.
  struct Frame {
    std::vector<int> drawn;
    std::map<std::pair<int, int>, std::size_t> edges;  ///< drawn index pair: calls
  };
  [[nodiscard]] Frame frame(const std::vector<bool>& open) const;
  void rebuild(int anchor);
  /// The foot: how many groups, functions and calls are drawn.
  void say_what_shows();
  /// The bar's buttons on while they'd do something to what's focused.
  void sync_bar();
  /// The graph's place while there's none: what isn't here and why, or the work under way; an
  /// empty title shows the graph.
  void show_message(const QString& title, const QString& text = {}, bool working = false);

  Workspace& workspace_;
  settings::Store& store_;
  settings::Store::Subscription subscription_;
  QToolButton *open_ = nullptr, *close_ = nullptr, *top_level_ = nullptr;
  GraphView* view_ = nullptr;
  EmptyStack* message_ = nullptr;  ///< the graph, or its state
  TableFooter* foot_ = nullptr;
  QPointer<ProgramTab> source_;
  std::shared_ptr<ProgramDocument> document_;
  std::unique_ptr<analysis::calls::ListingReader> reader_;
  std::shared_ptr<const analysis::calls::CallIndex> index_;
  std::vector<Cluster> clusters_;
  std::vector<int> drawn_;  ///< per drawn vertex: its cluster
  std::size_t edge_count_ = 0;
  std::set<QString> restored_open_;
  std::uint64_t pending_ = 0, next_request_ = 0;
  std::shared_ptr<std::atomic<bool>> cancel_;
};

}  // namespace geryon::ui
