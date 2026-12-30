#pragma once

#include <utility>
#include <QColor>
#include <QPointF>
#include <QPointer>
#include <QString>

#include <atomic>
#include <map>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/analysis/flow_graph.hh"
#include "geryon/base/error.hh"
#include "geryon/graph/layout.hh"
#include "geryon/graph/nested.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/editor_tab.hh"

class QButtonGroup;
class QLabel;
class QTimer;

namespace geryon::program {
struct Function;
}

namespace geryon::decomp {
struct DecodedFunction;
}

namespace geryon::ui {

class FunctionGraphContent;
class GraphView;
class ProgramDocument;
class ProgramTab;
class Workspace;
struct BlockContent;
struct DecompiledResult;

/// The function graph: the function at the cursor of the listing
/// in front, as its blocks and the flow between them, Ghidra's Function Graph's. A tab
/// beside the listing that follows its cursor, as the decompiler does; pinned, it stays on its
/// function. Blocks show their listing rows, their decompiled C (a branch's edges then say its
/// condition), their high or raw p-code, or a summary, as a switch on the canvas sets for every
/// graph (graph.function.view). Regions fold (loops, if/else, switches) and blocks group as Ghidra's do; Show Only
/// lays out just the blocks reaching or reachable from one, or on paths between two. What's
/// arranged (the view, groups, folds, what's shown, blocks moved by hand) is kept per function in
/// the project's sidecar as it changes. Layout goes on off the window's thread.
class FunctionGraphTab : public EditorTab {
  Q_OBJECT

 public:
  explicit FunctionGraphTab(Workspace& workspace, QWidget* parent = nullptr);
  ~FunctionGraphTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] bool working() const override { return busy(); }
  [[nodiscard]] Kind kind() const override { return Kind::Graph; }
  [[nodiscard]] std::string_view options_view() const override { return "function_graph"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override;

  /// The listing to follow: the one in front, or none.
  void follow(ProgramTab* tab);
  [[nodiscard]] ProgramTab* source() const { return source_; }
  [[nodiscard]] GraphView* view() const { return view_; }
  [[nodiscard]] GraphView* graph_canvas() const override { return view_; }
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }
  /// The function on show, and its flow graph.
  [[nodiscard]] const program::Function* function() const { return shown_; }
  [[nodiscard]] const analysis::FlowGraph* flow() const { return flow_.get(); }
  /// The flow graph's block holding `a`, or kNoVertex.
  [[nodiscard]] graph::Vertex block_at(program::Address a) const;
  /// The vertex drawn for a block (itself, or the folded group holding it), or kNoVertex if
  /// Show Only leaves it out; and the blocks a drawn vertex stands for.
  [[nodiscard]] graph::Vertex vertex_of(graph::Vertex block) const;
  [[nodiscard]] std::vector<graph::Vertex> blocks_of(graph::Vertex vertex) const;
  /// The row there, on screen, as a click on it: the listing's cursor goes to it. False where
  /// there's none (the canvas, a fold).
  bool point_at(QPoint global);
  /// Where the row last clicked goes: the function it calls, or its branch's target.
  [[nodiscard]] std::optional<program::Address> clicked_target() const;
  /// Laying a graph out, or decompiling for it, not yet shown.
  [[nodiscard]] bool busy() const { return pending_ != 0 || decompiling_ != 0 || structuring_ != 0; }

  /// The edges of what's drawn a highlight mode (graph.function.*_highlight) picks out for the
  /// drawn vertex `v`; `other` is the focused one, for paths.
  [[nodiscard]] std::vector<graph::EdgeId> highlight(std::string_view mode, graph::Vertex v, graph::Vertex other);
  /// Colors the focused block, its whole range, as the listing's color: a step.
  bool color_block(std::optional<QColor> color);
  /// The focused block's color as stored (its first address's), if it has one.
  [[nodiscard]] std::optional<QColor> block_color() const;
  /// Where on screen the focused block's bottom left is: what its swatches open at.
  [[nodiscard]] QPoint block_anchor() const;
  /// Writes the graph to `path`: an image by its extension (.png, .svg, .pdf: the whole graph at
  /// actual size, drawn as the view draws it), or one of the graph formats by `format`'s
  /// id, laid out (Ghidra's Code Flow graph's attributes).
  [[nodiscard]] Result<void> export_to(const QString& path, const QString& format = {});

  /// What blocks show: disassembly, c, high-pcode, raw-pcode or summary. Setting it sets
  /// graph.function.view, saved, which every function graph shows.
  [[nodiscard]] QString block_view() const;
  bool set_block_view(const QString& view);
  /// What blocks show by the command that sets it ("graph.view.c"), by its name on the bar's switch
  /// (empty for any other command), and whether they show it now.
  [[nodiscard]] static QString body_name(std::string_view command);
  [[nodiscard]] bool showing_body(std::string_view command) const;

  /// Whether a command has something to do on the graph as it is, with the block that has the
  /// focus and those selected: what its context menu offers.
  [[nodiscard]] bool applies(std::string_view command);

  /// A region the code's structure makes: a loop, an if/else, or a switch, and its blocks.
  struct Region {
    QString kind;  ///< loop, if, switch, or region (another single-entry, single-exit one)
    graph::Vertex head = graph::kNoVertex;
    std::vector<graph::Vertex> blocks;  ///< sorted
    int depth = 0;                      ///< how many regions hold it
  };
  [[nodiscard]] const std::vector<Region>& regions();

  // Folding and groups: a fold or a group is drawn as one vertex.
  /// Each says whether there was something to do.
  bool fold();                    ///< the innermost region holding the focused block
  /// A block's header button: 0 its color, 1 fold or unfold, 2 group with the selection.
  void header_clicked(graph::Vertex v, int button);
  bool unfold();                  ///< the focused vertex's group or fold
  void fold_to_depth(int depth);  ///< every region that deep folded (0: the outermost)
  bool fold_others();             ///< everything but the focused block's regions
  bool unfold_all();
  void group_selected(const QString& label);  ///< Ghidra's Group: the selection as one vertex
  bool add_to_group();                         ///< the selection into the focused group
  bool regroup();                              ///< the focused block's group, ungrouped, again
  /// Remove From Group: the selected blocks (else the focused one) out of the groups they're
  /// in; a group left with fewer than two goes.
  bool remove_from_group();
  /// Reset Graph: the function's moved blocks, groups and Show Only forgotten.
  bool reset_arrangement();
  /// How many groups Group made (not folded regions), for tests.
  [[nodiscard]] std::size_t user_groups() const {
    return static_cast<std::size_t>(std::ranges::count(arrangement_.groups, QStringLiteral("group"), &Group::kind));
  }
  /// Go To Function Entry Point: the listing, and so the graph's focus, to the entry.
  void go_to_entry();
  /// Make Selection From Focused (or Hovered) Edges: the blocks at either end of the
  /// highlighted edges, as the listing's selection. False if no edge is highlighted.
  bool select_from_edges(bool hovered);

  /// Show Only: reaching (what reaches the focused block), reachable (what it reaches), paths
  /// (between the selected and the focused block, or from the entry), region (the innermost
  /// region holding it); empty for everything.
  bool show_only(const QString& kind);
  [[nodiscard]] QString showing() const;

  // The AI.
  /// What Summarize and Ask AI are about: the focused vertex if it's a fold or a group, else the
  /// selected blocks, else the focused block. Its blocks (sorted), the group it is (-1 for none),
  /// and its kind (loop, if, switch, region, group; blocks for others) and label.
  struct Picked {
    std::vector<graph::Vertex> blocks;
    int group = -1;
    QString kind, label;
  };
  [[nodiscard]] std::optional<Picked> picked() const;
  /// What Explain the Path is about: from the other selected block (else the entry's) to the
  /// focused one, as Show Only the Paths has it, and the blocks on any path between them.
  struct PickedPath {
    graph::Vertex from = graph::kNoVertex, to = graph::kNoVertex;
    std::vector<graph::Vertex> blocks;  ///< sorted
  };
  [[nodiscard]] std::optional<PickedPath> picked_path() const;
  /// An AI's summary of the blocks starting at `starts` of the function at `entry`, as the label
  /// of their group: the group they are, or a new one of them, folded, of `kind` and `label` (a
  /// selection grouped as Ghidra's Group does). Kept with the function's arrangement,
  /// whether the function's on show or not.
  /// A line for each block, by its start, shown in its header and, zoomed out, as its name; none
  /// takes them away.
  void set_block_lines(std::map<program::Address, QString> lines);
  [[nodiscard]] bool has_block_lines() const { return !block_lines_.empty(); }
  void set_summary(program::Address entry, const std::vector<program::Address>& starts, const QString& text, const QString& model, const QString& profile,
                   const QString& kind, const QString& label);
  /// The focused vertex's group's summary: its text, who gave it, and where its pre-comment goes
  /// (its blocks' first address).
  struct Summary {
    QString text, model, profile, label;
    program::Address at;
  };
  [[nodiscard]] std::optional<Summary> focused_summary() const;

 Q_SIGNALS:
  /// A graph is on show, laid out.
  void shown();

 private:
  void point_at(graph::Vertex v, program::Address a);
  std::optional<std::pair<graph::Vertex, program::Address>> clicked_;  ///< the row last clicked
  std::map<program::Address, QString> block_lines_;  ///< the AI's line on each block, by its start
  struct Group {
    std::vector<program::Address> starts;  ///< its blocks', matched again by overlap after edits
    QString label, kind;                   ///< kind: group, loop, if, switch
    bool folded = true;
    QString summary, summary_model, summary_profile;  ///< an AI's summary, its label, and who gave it
  };
  struct Only {
    QString kind;
    std::optional<program::Address> a, b;
  };
  /// A function's arrangement, as kept in the sidecar.
  struct Arrangement {
    QString view = QStringLiteral("disassembly");
    std::vector<Group> groups;
    Only only;
    std::map<QString, std::map<program::Address, graph::Point>> moved;  ///< per layout and view, by block start
  };
  struct Drawn {
    std::vector<graph::Vertex> blocks;
    int group = -1;  ///< the Arrangement group it is, or -1 for one block
  };
  /// A conditional branch's condition as the C has it (empty where the C has it inside another),
  /// and whether it holds on the taken edge (else on the fall-through).
  struct Condition {
    QString text;
    bool on_taken = false;
  };
  struct Analysis;

  void cursor_moved(program::Address a);
  void show_at(program::Address a);
  /// The function's flow graph, its arrangement, its blocks' content, then arrange().
  void load(const program::Function& f, program::Address a);
  void build_content();
  void build_rows(bool pcode);
  void build_text(const std::shared_ptr<const DecompiledResult>& result, bool c);
  /// Each conditional block's branch condition in the C (conditions_).
  void find_conditions(const decomp::DecodedFunction& d);
  /// What a switch's edge to `block` is labeled: its cases, from the labels Ghidra's switch
  /// analysis gives the block.
  [[nodiscard]] QString case_label(graph::Vertex block) const;
  /// The switch shows what blocks show.
  void sync_body_switch();
  /// graph.function.view changed (here, or in another graph or the settings): shown.
  void view_setting_changed();
  void build_summary();
  /// The decompiler's structure of the flow graph, for Nested Code; then arrange() again.
  void request_structure(bool keep_view);
  /// What's drawn, from the blocks and the arrangement, laid out off the window's thread.
  void arrange(bool keep_view);
  void show_part();
  void focus_cursor(program::Address a);
  /// A note over the graph (why it's drawn as it is); empty for none.
  void show_message(const QString& text);
  /// The graph's place while there's none: what isn't here and why, or the work under way; an
  /// empty title shows the graph.
  void show_state(const QString& title, const QString& text = {}, bool working = false);
  void update_highlights();
  void update_colors();
  void changed();  ///< the arrangement changed: saved, and arranged again
  /// What the next layout keeps where it is on screen: `block`'s vertex, by its top left corner.
  void anchor_on(graph::Vertex block);
  [[nodiscard]] std::vector<graph::Vertex> group_blocks(const Group& g) const;
  [[nodiscard]] QString moved_key() const;
  void load_arrangement();
  void save_arrangement();
  [[nodiscard]] QString state_file() const;
  /// A group's summary into another function's arrangement in the sidecar: the group of its
  /// blocks there, or the group as it's given.
  void store_summary(program::Address entry, const Group& g);
  [[nodiscard]] static QJsonObject group_json(const Group& g);

  Workspace& workspace_;
  settings::Store& store_;
  settings::Store::Subscription subscription_;
  GraphView* view_ = nullptr;
  QButtonGroup* bodies_ = nullptr;  ///< the switch on the canvas: Assembly, C, P-code, High P-code
  QLabel* message_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the graph, or its state
  QString state_title_;
  QTimer* save_timer_ = nullptr;
  QPointer<ProgramTab> source_;
  std::shared_ptr<ProgramDocument> document_;
  const program::Function* shown_ = nullptr;
  std::optional<program::Address> shown_entry_;
  QString function_name_;
  std::shared_ptr<analysis::FlowGraph> flow_;
  std::vector<std::shared_ptr<BlockContent>> blocks_;  ///< per flow block, in the current view
  std::vector<std::optional<Condition>> conditions_;   ///< per flow block, in C: its branch's condition
  double width_ = 0;                                   ///< how wide the blocks run: a fold's summary wraps to it
  std::vector<Region> regions_;
  bool regions_known_ = false;
  bool summaries_drawn_ = false;  ///< the folds drawn last show an AI's summary
  Arrangement arrangement_;
  std::vector<Drawn> drawn_;                    ///< the vertices on screen: the last arrangement laid out
  std::vector<graph::Vertex> drawn_of_block_;  ///< each block's vertex on screen
  std::shared_ptr<FunctionGraphContent> content_;
  std::unique_ptr<Analysis> analysis_;  ///< of what's drawn, once wanted
  std::uint64_t pending_ = 0;           ///< the layout awaited, 0 for none
  std::uint64_t decompiling_ = 0;       ///< the decompile awaited, 0 for none
  std::uint64_t structuring_ = 0;       ///< the structure awaited, 0 for none
  std::shared_ptr<const graph::Structure> structure_;  ///< the decompiler's, for Nested Code, once asked for
  QString structure_error_;             ///< why there's none
  std::uint64_t next_request_ = 0;
  std::shared_ptr<std::atomic<bool>> cancel_;
  program::Address cursor_;
  graph::Vertex cursor_vertex_ = graph::kNoVertex;  ///< the vertex the cursor's line was last drawn in
  bool following_ = false;  ///< the listing is moving because of us
  bool keep_view_ = false;  ///< the graph laid out again keeps where the view was
  struct Anchor {
    graph::Vertex block;
    QPointF at;  ///< on screen
  };
  std::optional<Anchor> anchor_;  ///< a fold or unfold's: it stays put as the graph changes round it
};

}  // namespace geryon::ui
