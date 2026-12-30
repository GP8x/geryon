#pragma once

#include <QWidget>

#include <functional>

#include <cstdint>
#include <string_view>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/rows.hh"

class QLineEdit;
class QSortFilterProxyModel;
class QStackedWidget;
class QLabel;
class QTimer;
class QTreeView;

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Symbol;
}

namespace geryon::ui {

class FilterPlace;

class Indicators;
class SymbolTreeModel;

/// What a symbol is, as its kind's mark: a function, a thunk, an import, a label …
[[nodiscard]] RowKind symbol_kind(const listing::ListingModel& model, const program::Symbol& symbol);

/// The Symbol Tree, as Ghidra's: Imports (libraries and their external symbols),
/// Exports (the entry points), Functions (global ones, with their parameters, locals and
/// labels), Labels (global), Classes and Namespaces (with what they hold). A folder with
/// more symbols than the group threshold is split by their names' common prefixes, as
/// Ghidra's OrganizationNode does. Filtered as you type; activating a symbol goes to it.
class SymbolTreePanel : public QWidget {
  Q_OBJECT

 public:
  explicit SymbolTreePanel(settings::Store& store, QWidget* parent = nullptr);
  ~SymbolTreePanel() override;

  /// Shows the symbols of the program behind `model`; it must outlive them (clear() first).
  void set_model(listing::ListingModel* model, int group_threshold);
  /// Runs `rebuild`, which sets the model again, leaving the same folders open and the view
  /// where it was.
  void keep_open(const std::function<void()>& rebuild);
  void clear();
  /// Work under way instead of the tree: the program being read.
  void show_working(const QString& title, const QString& text = {});
  /// What stands in for the tree, while it does: no program, work under way, or no matches.
  [[nodiscard]] const EmptyState* shown_empty() const;
  void set_filter(const QString& text);
  /// Badges marked names with these.
  void set_indicators(Indicators* indicators);
  [[nodiscard]] QTreeView* view() const { return view_; }
  [[nodiscard]] SymbolTreeModel* tree_model() const { return model_; }
  /// The folder a row is in, at the top: what the Symbol Tree's commands make there (a library in
  /// Imports, a namespace in Namespaces …).
  enum class Category { None, Imports, Exports, Functions, Labels, Classes, Namespaces };
  /// The selected rows' symbols (folders and groups left out), in the view's order.
  [[nodiscard]] std::vector<std::int64_t> selected_symbols() const;
  /// The current row's symbol, -1 for a folder or none.
  [[nodiscard]] std::int64_t current_symbol() const;
  [[nodiscard]] Category current_category() const;
  /// Makes that symbol's row the current and only selected one, its folders opened and the row
  /// scrolled to. False where it isn't shown (filtered out, or not in the tree).
  bool select_symbol(std::int64_t id);

 Q_SIGNALS:
  void activated(program::Address a);
  /// One click on a symbol, under panels.single_click: go there, leaving the keyboard here.
  void picked(program::Address a);
  /// The context menu was asked for over the tree.
  void menu_requested(QPoint global);

 private:
  void refilter();

  settings::Store& store_;
  SymbolTreeModel* model_ = nullptr;
  QSortFilterProxyModel* proxy_ = nullptr;
  QStackedWidget* stack_ = nullptr;
  class TableFooter* footer_ = nullptr;
  EmptyState* empty_ = nullptr;  ///< instead of the tree: no program, work under way, or no matches
  QAction* clear_filter_ = nullptr;
  QTreeView* view_ = nullptr;
  Indicators* indicators_ = nullptr;
  FilterPlace* unfiltered_ = nullptr;  ///< what was open before the filter
  QLineEdit* filter_ = nullptr;
  QTimer* debounce_ = nullptr;
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
