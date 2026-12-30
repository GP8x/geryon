#pragma once

// The Compare tab: two functions side by side, from one program or two, in the listing's and the
// C's own colors. In every view what only A has is on red, what only B has on green, and what both
// have but not alike on amber. The Listing view puts their instructions in rows, matched ones beside
// each other (Ghidra's correlation); the C view puts their decompiles beside each other, each token
// in Pinning's bin, and a click lights up a token and its partner; the Graph view is the CFG diff,
// the two functions' blocks as one union graph.

#include <QPointer>
#include <QString>

#include <array>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "geryon/changeset/changeset.hh"
#include "geryon/compare/apply.hh"
#include "geryon/compare/function_diff.hh"
#include "geryon/compare/graph_diff.hh"
#include "geryon/compare/pinning.hh"
#include "geryon/program/address.hh"
#include "geryon/ui/editor_tab.hh"

class QAction;
class QHBoxLayout;
class QPlainTextEdit;
class QStackedWidget;
class QTabBar;
class QTableWidget;
class QToolButton;

namespace geryon::decomp {
struct DecodedFunction;
}
namespace geryon::settings {
class Store;
}

namespace geryon::ui {

class BarFit;
struct CodeLine;
class CodeLines;
class DiffCounts;
class GraphView;
class ItemMenu;
class ProgramDocument;
class SideHeads;
class SideRows;
class PaneHighlighter;

class CompareTab : public EditorTab {
  Q_OBJECT

 public:
  CompareTab(settings::Store& store, const QFont& code_font, QWidget* parent = nullptr);
  ~CompareTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Other; }
  [[nodiscard]] std::string_view glyph() const override { return "git-compare"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override { return {}; }

  /// Side 0 is A, side 1 B: a function of a program, by its entry.
  void set_side(int side, std::shared_ptr<ProgramDocument> document, program::Address entry);
  /// Both sides at once, compared once (the Matches tab's selected pair).
  void set_sides(std::shared_ptr<ProgramDocument> a, program::Address fa, std::shared_ptr<ProgramDocument> b, program::Address fb);
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document(int side) const { return sides_[static_cast<std::size_t>(side)].document; }
  [[nodiscard]] program::Address entry(int side) const { return sides_[static_cast<std::size_t>(side)].entry; }
  /// Compares again (a side, an option or the program changed); `keep_place`: the same two
  /// functions, so the views stay where they are.
  void refresh(bool keep_place = false);
  /// A and B change places.
  void swap();
  enum class View { Listing, C, Graph };
  void show_view(View view);
  [[nodiscard]] View view() const;
  /// The view: the listing (false) or the C (true).
  void show_c(bool on) { show_view(on ? View::C : View::Listing); }
  /// The Graph view's mode (compare.graph.mode): one union graph, or each side's blocks side by side.
  void set_side_by_side(bool on);
  /// A fold of the Graph view opened, or every fold closed again.
  void unfold(int fold);
  void fold_all();
  /// The next (or previous) change of the view in front: a run of the listing's rows that differ
  /// the same way, selected whole; a run of lines of either side's C with words the other doesn't
  /// have; a block of the graph. At the last one it says so.
  void next_change(bool forward);

  /// What Apply takes from the other side: Ghidra's name and signature applies, and
  /// Geryon's comments, labels, tags and every matched variable; Everything is the last four and
  /// the signature with its data types, as one step.
  enum class Apply { Name, Signature, SignatureTypes, Comments, Labels, Tags, Variables, VariablesSkeleton, Everything };
  /// Applies the other side's to side `to` (0 A, 1 B), as one step of undo of its program.
  void apply(int to, Apply what);
  /// What a matched token of the C takes from its partner on the other side, into `to`'s.
  enum class TokenApply { VariableName, VariableType, VariableSkeletonType, CalleeName, CalleeSignature, CalleeSignatureTypes };
  /// The applies the token at (line, index) of side `to` offers, given its partner.
  [[nodiscard]] std::vector<TokenApply> token_applies(int to, int line, int index) const;
  void apply_token(int to, int line, int index, TokenApply what);
  /// The comments (or labels) at the matched instructions of the Graph view's drawn vertex
  /// `vertex`, from the other side into `to`'s.
  void apply_to_block(int to, unsigned vertex, bool labels) { apply_block(to, vertex, labels); }
  /// What the last apply came to, as it was said.
  [[nodiscard]] const QString& apply_status() const { return apply_status_; }

  // For tests.
  [[nodiscard]] const compare::FunctionDiff* diff() const { return diff_ ? &*diff_ : nullptr; }
  [[nodiscard]] int current_row() const;
  [[nodiscard]] bool c_ready() const { return bins_.has_value(); }
  [[nodiscard]] const compare::TokenBins* bins() const { return bins_ ? &*bins_ : nullptr; }
  /// Clicks a token of the C (its line and index on that side): its partner is lit up.
  void click_token(int side, int line, int index);
  /// The tokens lit up on a side, as (line, index).
  [[nodiscard]] std::vector<std::pair<int, int>> lit(int side) const { return lit_[static_cast<std::size_t>(side)]; }
  /// How much of the two functions' instructions differs, in words.
  [[nodiscard]] QString summary() const;
  /// A side's decompile, once it's there (the C view's).
  [[nodiscard]] std::shared_ptr<const decomp::DecodedFunction> decoded(int side) const { return sides_[static_cast<std::size_t>(side)].decoded; }
  /// A button on the tab's bar for a window command (Explain the Change), shown as the action is.
  void add_tool_action(QAction* action);
  /// The window's commands for the buttons to the changes, whose keys their tooltips show.
  void set_change_actions(QAction* previous, QAction* next);
  /// The Graph view's union and what it draws now (the folds left closed one vertex each).
  [[nodiscard]] const compare::GraphDiff* graph_diff() const { return graph_ ? &*graph_ : nullptr; }
  [[nodiscard]] const compare::FoldedGraph& drawn() const { return drawn_; }
  /// 0 the combined view's, 1 and 2 A's and B's side by side.
  [[nodiscard]] GraphView* graph_view(int pane) const { return graph_views_[static_cast<std::size_t>(pane)]; }

 private:
  struct SideState {
    std::shared_ptr<ProgramDocument> document;
    program::Address entry;
    std::shared_ptr<const decomp::DecodedFunction> decoded;
    QString error;
    /// Each token's place in the text: its start and end, by (line, index).
    std::vector<std::array<int, 4>> spans;  ///< line, index, start, end
  };

  void take_side(int side, std::shared_ptr<ProgramDocument> document, program::Address entry);
  /// Compares again as a side's program changes; one that's both sides' is listened to once.
  void watch();
  void fill_listing();
  /// An instruction of a side as the listing's row `row` draws it; null where the side has none.
  [[nodiscard]] const CodeLine* row_line(int row, int side);
  void decompile(bool keep_place);
  void decompiled();
  void render_c();
  void decorate_c();
  /// The lines of either side with words the other doesn't have, in the order they're read.
  void find_c_runs();
  /// The count of the view in front, on the bar.
  void show_counts();
  /// Where B's half of the view in front starts.
  [[nodiscard]] int split_at() const;
  void next_listing_change(bool forward);
  void next_c_change(bool forward);
  void next_graph_change(bool forward);
  /// Says there's no change further on (or back); `any`: there are some.
  void no_more_changes(bool forward, bool any);
  void c_clicked(int side);
  void row_activated(int row, int column);
  [[nodiscard]] compare::DiffOptions options() const;
  /// A side as Apply sees it: its function, decompile and the name `from` gives its program.
  [[nodiscard]] compare::ApplySide apply_side(int side) const;
  /// Why side `to` can't take an apply, or nothing.
  [[nodiscard]] QString cannot_apply(int to) const;
  /// The token at (line, index) on `side`, and its partner's on the other side (the first token
  /// of its kind in the matched bin, as DualDecompilerActionContext pairs them).
  [[nodiscard]] const decomp::CToken* token(int side, int line, int index) const;
  [[nodiscard]] const decomp::CToken* partner(int side, int line, int index) const;
  /// What tells a side from the other: its program's name, or in one program its function's.
  [[nodiscard]] QString side_name(int side) const;
  /// Applies `changes` to side `to` and says what came of it; `what` names what was taken ("the
  /// comments").
  void run_apply(int to, const changeset::ChangeSet& changes, const QString& what);
  void say_apply(const QString& text);
  void fill_apply_menu();
  void token_menu(int side, const QPoint& at);
  /// The union made, if it isn't, and drawn: combined or side by side.
  void build_graph(bool keep_place = false);
  void draw_graph();
  void graph_activated(int pane, unsigned vertex);
  void graph_menu(unsigned vertex, const QPoint& global);
  /// The instructions of a drawn vertex's blocks on `side`, each with its partner on the other.
  [[nodiscard]] std::map<program::Address, program::Address> block_pairs(unsigned vertex, int from) const;
  /// The comments or labels at a drawn vertex's matched instructions, taken from the other side
  /// into `to`'s (Apply, scoped to a block).
  void apply_block(int to, unsigned vertex, bool labels);
  /// compare.apply.comment_kinds as comment kinds (0 EOL … 4 REPEATABLE).
  [[nodiscard]] std::vector<int> comment_kinds() const;

  settings::Store& store_;
  QFont font_;
  std::array<SideState, 2> sides_;
  std::vector<QMetaObject::Connection> watched_;
  std::optional<compare::FunctionDiff> diff_;
  std::array<std::unique_ptr<CodeLines>, 2> lines_;     ///< each side's code, as its listing writes it
  std::map<std::pair<int, int>, CodeLine> row_lines_;  ///< by row and side, as they're drawn
  std::optional<compare::TokenBins> bins_;
  std::optional<compare::Pinned> pinned_;  ///< A's ops and varnodes to B's
  std::optional<compare::GraphDiff> graph_;
  QString graph_error_;
  compare::FoldedGraph drawn_;
  std::set<int> open_folds_;
  bool syncing_ = false;  ///< the side-by-side panes following each other
  QString apply_status_;
  std::array<std::vector<std::pair<int, int>>, 2> lit_;
  /// Lines of a side's C with words the other side doesn't have, one after another.
  struct CRun {
    double at = 0;  ///< where it's read: A's line, or for B's the one of A's it comes after
    int side = 0, first = 0, last = 0;
    friend auto operator<=>(const CRun&, const CRun&) = default;
  };
  std::vector<CRun> c_runs_;
  std::vector<int> b_line_in_a_;  ///< the line of A's C each of B's stands beside
  std::optional<CRun> c_run_;     ///< the run gone to
  int c_side_ = -1;               ///< the side clicked, or gone to, last
  int generation_ = 0;  ///< decompiles asked for before this are stale
  int answers_ = 0;     ///< of this generation's two

  BarFit* fit_ = nullptr;
  SideHeads* heads_ = nullptr;
  DiffCounts* counts_ = nullptr;
  QTabBar* views_ = nullptr;
  QToolButton* previous_ = nullptr;
  QToolButton* next_ = nullptr;
  QToolButton* side_by_side_ = nullptr;  ///< the graph's two ways: a pane each, or one graph
  QToolButton* fold_ = nullptr;
  QToolButton* swap_ = nullptr;
  QStackedWidget* stack_ = nullptr;
  QTableWidget* table_ = nullptr;
  SideRows* rows_ = nullptr;  ///< what draws the table's rows
  QPlainTextEdit* code_[2] = {nullptr, nullptr};
  PaneHighlighter* colors_[2] = {nullptr, nullptr};
  ItemMenu* apply_menu_ = nullptr;
  QHBoxLayout* tools_ = nullptr;  ///< the bar the window's buttons join
  QStackedWidget* graph_stack_ = nullptr;
  std::array<GraphView*, 3> graph_views_{};
};

}  // namespace geryon::ui
