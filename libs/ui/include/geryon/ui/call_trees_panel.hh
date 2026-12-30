#pragma once

#include <QPointer>
#include <QWidget>

#include <memory>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"

class QLineEdit;
class QTreeWidget;
class QTreeWidgetItem;
class QToolButton;

namespace geryon::program {
struct Function;
}

namespace geryon::ui {

class ListingView;
class PanelAbout;
class ProgramDocument;
class TableFooter;

/// Function Call Trees: Ghidra's CallTreeProvider as a dock panel. The function at
/// the cursor of the listing in front, its incoming calls and its outgoing calls as two trees,
/// each node's children found as it's opened (analysis::calls, checked equal to Ghidra's), with
/// Ghidra's options as settings (calls.trees.*; Filter Non-calls kept as set, which Ghidra's
/// copy of its options loses); each call's sites beside it; a text filter; kept up to
/// date as the program changes. Pinned, it stays on its function.
class CallTreesPanel : public QWidget {
  Q_OBJECT

 public:
  explicit CallTreesPanel(settings::Store& store, QWidget* parent = nullptr);
  ~CallTreesPanel() override;

  void set_view(ListingView* view, std::shared_ptr<ProgramDocument> document);
  /// With no view: the name of the program being opened, or empty for none.
  void set_opening(const QString& name) {
    opening_ = name;
    build();
  }
  /// The cursor moved: the trees go to its function, unless pinned.
  void cursor_moved();
  /// The program changed: both trees built again, for the same function.
  void refresh();
  /// Ghidra's Expand Nodes to Depth Limit, on both trees.
  void expand_to_depth();

  [[nodiscard]] const program::Function* function() const { return function_; }
  [[nodiscard]] QTreeWidget* incoming() const { return incoming_; }
  [[nodiscard]] QTreeWidget* outgoing() const { return outgoing_; }
  [[nodiscard]] bool pinned() const;
  void set_pinned(bool pinned);
  void set_filter(const QString& text);

 Q_SIGNALS:
  /// Go to an address: a node's function, or a call site.
  /// A click on a row, under panels.single_click: go there, the keyboard staying here.
  void picked(program::Address a);
  void activated(program::Address a);

 protected:
  void showEvent(QShowEvent* event) override;

 private:
  struct Node {
    analysis::calls::TreeNode node;
    bool incoming = false;
    bool loaded = false;
    std::vector<const program::Function*> path;  ///< the functions above it, the root's first
  };
  void show_function(const program::Function* f);
  void build();
  void load(QTreeWidgetItem* item);
  QTreeWidgetItem* add(QTreeWidgetItem* parent, Node node);
  void apply_filter();
  /// Shows what the filter lets by, and says how many nodes that is.
  int show_matching(const class TextFilter& f);
  /// How many call the function and how many it calls, those the filter lets by of them.
  void say_count();
  void item_menu(QTreeWidget* tree, QPoint at);
  [[nodiscard]] analysis::calls::TreeOptions options() const;
  [[nodiscard]] Node* node_of(QTreeWidgetItem* item);

  settings::Store& store_;
  settings::Store::Subscription subscription_;
  QPointer<ListingView> view_;
  std::shared_ptr<ProgramDocument> document_;
  std::unique_ptr<analysis::calls::ListingReader> reader_;
  const program::Function* function_ = nullptr;
  program::Address entry_;  ///< the function's entry, to find it again after an edit
  std::vector<std::unique_ptr<Node>> nodes_;
  PanelAbout* title_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the trees, or why there are none
  QString opening_;
  QLineEdit* filter_ = nullptr;
  class RowsFilter* filtering_ = nullptr;
  QToolButton* pin_ = nullptr;
  QTreeWidget* incoming_ = nullptr;
  QTreeWidget* outgoing_ = nullptr;
  TableFooter* footer_ = nullptr;
  bool dirty_ = false;  ///< asked to follow while hidden
  bool staying_ = false;  ///< the listing is moving to one of its rows
  bool stale_ = false;  ///< the program edited while hidden
};

}  // namespace geryon::ui
