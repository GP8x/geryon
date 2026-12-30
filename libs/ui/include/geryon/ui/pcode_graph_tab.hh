#pragma once

#include <QPointer>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/decomp/pcode_graphs.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/ui/graph_tab.hh"

class QToolButton;

namespace geryon::program {
struct Function;
}

namespace geryon::ui {

class DecompilerView;
class ListingView;
class ProgramDocument;
struct DecompiledResult;

/// A decompiler p-code graph in a tab of its own: Ghidra's Graph Control Flow, Graph Data Flow,
/// Combined and Selected, a slice graph, and the stage graphs (any of them under another
/// simplification style, stepped through with the focus kept on the same op). With
/// graph.pcode.link, focusing a vertex moves the listing, the decompiler and the P-code panel
/// there, and their cursors focus the vertex they're on; off, as Ghidra's display listeners do,
/// only the listing, and only a control flow graph follows it back. The graph is made again when
/// the decompile is out of date or a graph.pcode setting changes.
class PcodeGraphTab : public GraphTab {
  Q_OBJECT

 public:
  /// What to graph: the kind, the style, the address (Selected's, and where a control flow graph
  /// focuses first), and a slice's varnode, by the decompiler's reference, and whether all of its
  /// variable's instances are where it starts.
  struct Request {
    decomp::PcodeGraphKind kind = decomp::PcodeGraphKind::ControlFlow;
    std::string style = "decompile";
    std::optional<program::Address> at;
    int varnode_ref = -1;
    bool forward = true;
    bool whole_variable = true;
  };
  PcodeGraphTab(Workspace& workspace, std::shared_ptr<ProgramDocument> document, const program::Function& function, Request request, QWidget* parent = nullptr);
  ~PcodeGraphTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Graph; }
  [[nodiscard]] std::string_view glyph() const override { return "workflow"; }
  [[nodiscard]] QString tip() const override;

  [[nodiscard]] const Request& request() const { return request_; }
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }
  [[nodiscard]] program::Address function_entry() const { return entry_; }
  /// The function, as the program has it now (none if it's gone).
  [[nodiscard]] const program::Function* function() const;
  /// The simplification style on show.
  [[nodiscard]] const std::string& simplification_style() const { return request_.style; }
  /// The graph on show and the decompile it's of, once there is one.
  [[nodiscard]] const decomp::PcodeGraph* pcode() const { return pcode_.get(); }
  [[nodiscard]] const std::shared_ptr<const DecompiledResult>& result() const { return result_; }
  /// Decompiled, built and laid out.
  [[nodiscard]] bool ready() const { return pcode_ != nullptr && !busy() && !waiting_; }
  /// Why there's no graph (the decompile failed), if there isn't.
  [[nodiscard]] const QString& problem() const { return problem_; }

  /// The styles it steps through: graph.pcode.stages's, those the decompiler has.
  [[nodiscard]] std::vector<std::string> styles() const;
  /// Another style, the focus kept on the same op (by address and time; else the nearest op at
  /// that address; else the block covering it).
  void set_simplification_style(const std::string& style);
  void step_style(int delta);
  [[nodiscard]] bool steps() const { return request_.kind != decomp::PcodeGraphKind::Slice; }

  /// Another function's graph here (Ghidra's Reuse Graph, which Graph Control Flow means to read).
  void retarget(std::shared_ptr<ProgramDocument> document, const program::Function& function, Request request);
  /// The listing and decompiler it's linked with (either may be none).
  void link(ListingView* listing, DecompilerView* decompiler);
  /// Their cursors: the vertex at an address (a control flow graph's block covering it, a data
  /// flow graph's first op there), and of a token's op or varnode (of the "decompile" style's
  /// tree, so only a graph in that style follows a token).
  void follow_address(program::Address a);
  void follow_token(int op_uniq, int varnode_ref, const std::string& style = "decompile");
  /// The listing's selection: a control flow graph selects the blocks it touches
  /// (PCodeCfgDisplayListener.getVertices); with graph.pcode.link a data flow graph its ops there.
  void follow_selection(const program::AddressSet& selection);
  /// The op the focus is on: what a style step keeps.
  struct FocusOp {
    program::Address address;
    std::optional<std::uint32_t> uniq;
  };
  [[nodiscard]] const std::optional<FocusOp>& focus_op() const { return focus_op_; }
  /// The varnode of the focused vertex, by the decompiler's reference, or -1.
  [[nodiscard]] int focused_varnode() const;
  /// The focused vertex, by the graph's vertex, or kNoVertex.
  [[nodiscard]] graph::Vertex focused_vertex() const;

 Q_SIGNALS:
  /// A vertex was focused by the user: where it is, its op's time and its varnode's reference
  /// (-1 if none), in its style.
  void located(geryon::program::Address a, int op_uniq, int varnode_ref, const QString& style);
  /// A new graph is on show, laid out and focused.
  void graph_ready();

 private:
  void request_decompile();
  void build();
  void focus_kept();
  void vertex_focused(graph::Vertex drawn);
  /// The vertices selected here, as the listing's selection (getAddresses): blocks' ranges, the
  /// addresses of ops and of varnodes' writers.
  void vertices_selected();
  [[nodiscard]] std::optional<graph::Vertex> vertex_for(const FocusOp& at) const;
  [[nodiscard]] decomp::PcodeGraphOptions options() const;
  [[nodiscard]] std::vector<std::string> settings_of_stages() const;
  void update_bar();

  settings::Store& settings_;
  std::shared_ptr<ProgramDocument> document_;
  program::Address entry_;
  Request request_;
  std::shared_ptr<const DecompiledResult> result_;
  std::unique_ptr<decomp::PcodeGraph> pcode_;
  std::optional<FocusOp> focus_op_;
  QString problem_;
  std::uint64_t asked_ = 0;   ///< which decompile is awaited
  bool waiting_ = false;      ///< for a decompile
  bool following_ = false;    ///< focusing for the others, not the user
  QPointer<ListingView> listing_;
  QPointer<DecompilerView> decompiler_;
  ChoiceChip* styles_ = nullptr;
  QToolButton* previous_ = nullptr;
  QToolButton* next_ = nullptr;
  settings::Store::Subscription pcode_settings_;
};

}  // namespace geryon::ui
