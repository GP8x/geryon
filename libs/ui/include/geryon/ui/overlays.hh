#pragma once

#include <QColor>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QStringList>

#include <array>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/analysis/coverage.hh"
#include "geryon/analysis/overlays.hh"
#include "geryon/base/error.hh"
#include "geryon/formats/coverage.hh"
#include "geryon/graph/digraph.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/program_document.hh"

class QTimer;

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Function;
}

namespace geryon::ui {

class Overlays;
class Workspace;

/// A named coverage set, kept with its program in the sidecar: the addresses a coverage
/// file came to in the program, and where they came from.
struct CoverageSet {
  QString name;    ///< as expressions name it
  QString source;  ///< the file it was imported from
  QString format;  ///< formats::coverage::format_name's
  QString module;  ///< the module taken for the program, by its path; empty for an address list
  std::size_t blocks = 0;
  program::AddressSet addresses;
};

/// One program's overlays: its layers, the built-in ones (search hits, bookmarks,
/// AI-changed and AI-reviewed, selection and highlight, the complexity heat maps and coverage)
/// and those scripts make, kept up to date as the program, the settings and the theme change; and
/// its coverage sets, combined by an expression into the coverage layer. Every view of the program
/// asks it what to draw, so all draw the same marks in the same order. What's slow to work out (a
/// function's coverage and complexity) is worked out as views ask, and kept until the code
/// changes; the heat maps over the whole program are worked out in slices meanwhile.
class ProgramOverlays : public QObject {
  Q_OBJECT

 public:
  ProgramOverlays(Overlays& owner, ProgramDocument& document);
  ~ProgramOverlays() override;

  [[nodiscard]] ProgramDocument& document() const { return document_; }
  /// The workspace's overlays, whose settings these draw by.
  [[nodiscard]] Overlays& owner() const { return owner_; }
  /// The layers, brought up to date.
  [[nodiscard]] const analysis::overlays::Stack& stack();
  /// What changes whenever what's drawn does.
  [[nodiscard]] std::uint64_t generation() const { return generation_; }

  /// The views, each of which draws some layers its own way: the listing its own selection.
  enum class View : std::uint8_t { Listing, Overview, Decompiler, Graph, Table };
  /// The fills over [first, last] for a view, the bottom layer's first.
  void fills(program::Address first, program::Address last, View view, std::vector<QColor>& out);
  /// The fills over several ranges (a group of blocks): each layer as strongly as it marks any.
  void fills(const std::vector<std::pair<program::Address, program::Address>>& ranges, View view, std::vector<QColor>& out);
  /// The marks over [first, last] for a view, the bottom layer's first, for views that place
  /// each layer's marks themselves (the decompiler's lines and tokens); and a mark's fill.
  [[nodiscard]] std::vector<analysis::overlays::Stack::Mark> marks(program::Address first, program::Address last, View view);
  [[nodiscard]] QColor fill(const analysis::overlays::Stack::Mark& mark) const;
  /// The topmost layer's color over [first, last], opaque: the marker margin's and the
  /// overview's mark.
  [[nodiscard]] std::optional<QColor> top(program::Address first, program::Address last, View view);
  /// The fills over something that stands for a function (a call graph's vertex).
  void function_fills(const program::Function& f, View view, std::vector<QColor>& out);
  /// Whether [first, last] lies in a coverage frontier block (marked while the coverage layer is
  /// on and overlays.coverage.frontier says), and whether `a` is one's last instruction.
  [[nodiscard]] bool frontier(program::Address first, program::Address last);
  [[nodiscard]] bool frontier_branch(program::Address a);
  [[nodiscard]] QColor frontier_color() const;
  /// The overview bar's marks, a pixel row each: the topmost layer's color at each of `rows`
  /// equal stretches of the listing's address index, made again only when something changes.
  [[nodiscard]] const std::vector<std::optional<QColor>>& overview(const listing::ListingModel& model, int rows);

  // What some built-in layers hold, from the views.
  void set_selection(const program::AddressSet& selection);
  void set_search(const program::AddressSet& hits);
  /// Where Program Diff found this program differs from another, the ignored left out: by
  /// group, code (bytes, code units, program context), symbols (labels, functions, tags),
  /// comments, and the rest, each a layer of its own.
  void set_diff(const std::array<program::AddressSet, 4>& differences);
  [[nodiscard]] const program::AddressSet& highlight() const { return highlight_; }
  /// What range stepping goes through in a layer: its addresses, a value layer's ranges
  /// and its functions (whole) where they have a value; empty for none, or a layer worked out only
  /// while it shows (entropy, the heat maps) that's off.
  [[nodiscard]] program::AddressSet step_set(std::string_view id);
  /// The Program Highlight, kept with the program's window state across sessions.
  void set_highlight(const program::AddressSet& highlight);
  /// What the AI's highlight tool points at: a layer of its own.
  void set_ai_highlight(const program::AddressSet& addresses);

  /// A script's layer (gy.overlay): what's given changes, the rest stays as it was.
  struct ScriptLayer {
    std::string id;
    std::optional<std::string> name, token;
    std::optional<int> order;
    std::optional<bool> on;
    std::optional<program::AddressSet> addresses;
    /// Values over ranges (first, last, value) and per function (by entry).
    std::optional<std::vector<std::tuple<program::Address, program::Address, double>>> values;
    std::optional<std::map<program::Address, double>> function_values;
    std::optional<bool> column;
    std::optional<std::string> unit;
    std::optional<bool> log_scale;
  };
  /// Adds or changes a script's layer; an id a built-in layer has is refused.
  [[nodiscard]] Result<void> put_script_layer(const ScriptLayer& layer);
  bool remove_script_layer(std::string_view id);
  [[nodiscard]] bool is_builtin(std::string_view id) const;
  /// Turns a layer on or off, or moves it up (positive) or down the drawing order: a built-in
  /// layer's in its settings (overlays.<id>.show and .order), a script's where it is.
  void set_on(std::string_view id, bool on);
  void move(std::string_view id, int by);

  // Coverage.
  [[nodiscard]] const std::vector<CoverageSet>& coverage_sets() const { return sets_; }
  [[nodiscard]] const CoverageSet* coverage_set(const QString& name) const;
  /// The expression combining the sets into the coverage layer; empty: all of them.
  [[nodiscard]] const QString& expression() const { return expression_; }
  /// Why the expression can't be evaluated, or empty: the layer then shows no coverage.
  [[nodiscard]] const QString& expression_error() const { return expression_error_; }
  /// A new expression, kept even if it doesn't evaluate (its error says why); one that doesn't
  /// parse is refused.
  [[nodiscard]] Result<void> set_expression(const QString& text);
  /// Adds a set, kept in the sidecar; its name must be one an expression can use and not taken.
  [[nodiscard]] Result<void> add_coverage(CoverageSet set);
  bool remove_coverage(const QString& name);
  [[nodiscard]] Result<void> rename_coverage(const QString& from, const QString& to);
  /// A name no set has yet: A, B … Z, then AA, AB ….
  [[nodiscard]] QString next_coverage_name() const;
  /// What the coverage layer shows: the expression's, else every set's.
  [[nodiscard]] const program::AddressSet& coverage();
  /// A function's coverage of it, and its complexity, kept until the code changes.
  [[nodiscard]] const analysis::coverage::FunctionCoverage& coverage_of(const program::Function& f);
  [[nodiscard]] const analysis::Complexity& complexity_of(const program::Function& f);

  /// The function table's columns: the layers that are on, worth a column and not hidden by
  /// overlays.columns.hidden, the bottom one first; and a function's value in one (coverage's per
  /// cent, a count, a script's value), none for an empty cell.
  [[nodiscard]] std::vector<const analysis::overlays::Layer*> column_layers();
  [[nodiscard]] std::optional<double> column_value(const analysis::overlays::Layer& layer, const program::Function& f);
  /// A column's cell as text.
  [[nodiscard]] static QString column_text(const analysis::overlays::Layer& layer, std::optional<double> value);

  /// The heat maps over the whole program are still being worked out.
  [[nodiscard]] bool busy() const;
  /// Works out what's left of them now (for tests).
  void settle();

 Q_SIGNALS:
  /// What's drawn changed: views draw again.
  void changed();
  /// The function table's overlay columns, or what's in them, changed.
  void columns_changed();
  /// The coverage sets or their expression changed.
  void coverage_changed();

 private:
  friend class Overlays;
  void settings_changed(const std::vector<std::string>& keys);
  void program_edited(ProgramDocument::Touched touched);
  /// Something drawn changed: views are told soon after (several changes at once tell once).
  void note(bool columns = false);
  void flush();
  void read_builtin(analysis::overlays::Layer& l);
  void rebuild_bookmarks();
  void rebuild_colors();
  void rebuild_unsaved();
  void rebuild_ai();
  /// The Patched layer: the patches' bytes, and each function's count of them.
  void rebuild_patched();
  /// The Entropy layer: each chunk's, worked out a slice at a time while it shows.
  void entropy_step();

 public:
  /// What an entropy is like, by Ghidra's named ranges: "compressed or encrypted" …; none between.
  [[nodiscard]] static QString entropy_class(double bits);

 private:
  void rebuild_coverage();
  /// The heat maps' values for a function, put in their layers as it's worked out.
  void put_heat(const program::Function& f, const analysis::Complexity& c);
  void rebuild_heat();
  void heat_step();
  [[nodiscard]] bool heat_wanted() const;
  void load_coverage();
  void save_coverage() const;
  [[nodiscard]] std::vector<std::string> skipped(View view) const;
  [[nodiscard]] QColor fill_of(const analysis::overlays::Layer& l, double strength) const;

  Overlays& owner_;
  ProgramDocument& document_;
  analysis::overlays::Stack stack_;
  std::uint64_t generation_ = 1;
  bool bookmarks_dirty_ = true, ai_dirty_ = true, coverage_dirty_ = true, patched_dirty_ = true, unsaved_dirty_ = true, colors_dirty_ = true;
  bool entropy_dirty_ = true;
  QTimer* entropy_timer_ = nullptr;
  std::size_t entropy_block_ = 0;     ///< the block being measured
  std::uint64_t entropy_offset_ = 0;  ///< and how far into it
  std::map<program::Address, double> entropy_functions_;  ///< each function's, for its column
  std::uint64_t ai_records_seen_ = ~std::uint64_t{0};
  program::AddressSet highlight_;
  // Coverage.
  std::vector<CoverageSet> sets_;
  QString expression_, expression_error_;
  std::map<program::Address, analysis::coverage::FunctionCoverage> function_coverage_;
  // The heat maps: each function's complexity, worked out as asked and in slices.
  std::map<program::Address, analysis::Complexity> complexity_;
  std::vector<program::Address> heat_todo_;
  bool heat_started_ = false;
  QTimer* heat_timer_ = nullptr;
  QTimer* notify_timer_ = nullptr;
  bool columns_pending_ = false;
  std::size_t next_script_token_ = 0;
  // The overview's rows, as last made.
  std::vector<std::optional<QColor>> overview_;
  /// What they were made from: each layer drawn there (its revision, switch and order), the
  /// rows and the theme. The selection changing as it's dragged doesn't make them again.
  std::vector<std::uint64_t> overview_key_;
};

/// The workspace's overlays: each open program's, made when first asked for, gone with the
/// program; and the settings and theme they're drawn with.
class Overlays : public QObject {
  Q_OBJECT

 public:
  Overlays(settings::Store& store, Workspace& workspace, QObject* parent = nullptr);
  ~Overlays() override;

  /// A loaded program's overlays; none for none, or one not loaded yet.
  [[nodiscard]] ProgramOverlays* of(ProgramDocument* document);
  [[nodiscard]] ProgramOverlays* of(const std::shared_ptr<ProgramDocument>& document) { return of(document.get()); }
  /// A program's by its path, if they've been made.
  [[nodiscard]] ProgramOverlays* find(const QString& path) const;
  [[nodiscard]] settings::Store& store() const { return store_; }
  /// Where coverage sets are kept: the open project's sidecar, else the user's state directory.
  [[nodiscard]] QString coverage_file() const;
  /// A layer's color: its token's, at overlays.opacity and `strength`; and opaque.
  [[nodiscard]] QColor fill(const analysis::overlays::Layer& layer, double strength) const;
  [[nodiscard]] QColor solid(const analysis::overlays::Layer& layer) const;

 Q_SIGNALS:
  /// A program's overlays were made.
  void added(geryon::ui::ProgramOverlays* overlays);

 private:
  settings::Store& store_;
  Workspace& workspace_;
  settings::Store::Subscription subscription_;
  std::map<ProgramDocument*, std::unique_ptr<ProgramOverlays>> programs_;
};

/// What a graph's drawn vertex stands for, for the overlays to mark it: address ranges (a block,
/// a code unit), or a function (a call graph's vertex); `blocks` for a function graph's, whose
/// frontier blocks are framed.
struct OverlayElement {
  std::vector<std::pair<program::Address, program::Address>> ranges;
  const program::Function* function = nullptr;
  bool blocks = false;
};

/// Keeps a graph view's vertices marked by a program's overlays, as its scene, the
/// overlays or the program change: `overlays` says whose (none: no marks), `element` what a drawn
/// vertex stands for (none: nothing).
class GraphOverlays : public QObject {
  Q_OBJECT

 public:
  GraphOverlays(GraphView* view, std::function<ProgramOverlays*()> overlays, std::function<std::optional<OverlayElement>(graph::Vertex)> element);
  /// Marks every vertex again, soon.
  void refresh();
  /// Marks them now.
  void apply();

 private:
  QPointer<GraphView> view_;
  std::function<ProgramOverlays*()> overlays_;
  std::function<std::optional<OverlayElement>(graph::Vertex)> element_;
  QPointer<ProgramOverlays> watched_;
  QMetaObject::Connection connection_;
  QTimer* timer_ = nullptr;
};

/// Reading a coverage file for a program: its format (`format`, or as its first lines
/// say), its modules matched to the program, `choose` asked which candidate is the program when
/// more than one could be or none matched by name (an index into the matching's candidates, or
/// none to give up), its blocks mapped and kept as a new set named `name` (else the next free
/// name). What it says: the set's name, and what matched and didn't.
struct CoverageImport {
  QString name;
  QStringList report;
  std::uint64_t addresses = 0;
};
using ChooseModule = std::function<std::optional<std::size_t>(const formats::coverage::File& file, const analysis::coverage::Matching& matching)>;
[[nodiscard]] Result<CoverageImport> import_coverage(ProgramOverlays& overlays, const QString& path, std::optional<formats::coverage::Format> format,
                                                     const ChooseModule& choose, QString name = {});

}  // namespace geryon::ui
