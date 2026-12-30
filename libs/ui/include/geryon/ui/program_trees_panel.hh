#pragma once

#include <QPointer>
#include <QWidget>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"

class QLabel;
class QLineEdit;
class QPushButton;
class QSortFilterProxyModel;
class QStackedWidget;
class QTimer;
class QTreeView;

namespace geryon::changeset {
struct Item;
struct OrganizeOptions;
}

namespace geryon::ui {

class FilterPlace;

class ChoiceChip;
class CommandRegistry;
class ListingView;
class ProgramDocument;
class ProgramTreesModel;
struct Pick;
struct Prompt;

/// The Program Trees panel: one of the program's trees at a time, picked above, its
/// folders (modules) and fragments with their sizes. A node is a scope, not Ghidra's hidden
/// view: Scope to This Node filters the program's panels by its addresses (and, opted in, folds
/// the listing outside them); `program_trees.view` = ghidra gives Ghidra's Set, Add to and
/// Remove from View instead. Every change is a tree op through the program's ChangeSet, one
/// step of undo each.
class ProgramTreesPanel : public QWidget {
  Q_OBJECT

 public:
  struct Node;  ///< a folder or fragment where it shows
  explicit ProgramTreesPanel(settings::Store& store, QWidget* parent = nullptr);
  ~ProgramTreesPanel() override;

  /// The program in front and its listing, or none.
  void set_document(const std::shared_ptr<ProgramDocument>& document, ListingView* view);
  /// With no program: the name of the program being opened, or empty for none.
  void set_opening(const QString& name);
  /// Reads the trees again, keeping the tree shown, what's open and the current node.
  void refresh();
  void add_commands(CommandRegistry& commands);

  [[nodiscard]] QTreeView* view() const { return view_; }
  /// The tree shown ("" with none).
  [[nodiscard]] QString tree() const;
  void show_tree(const QString& name);
  /// Every tree's name, as the picker lists them.
  [[nodiscard]] QStringList trees() const;
  /// The current node's path ("/" for the root, "/a/b" below), or "" for none; for tests.
  [[nodiscard]] QString current_path() const;
  /// Makes the node at that path current; false if there's none.
  bool select_path(const QString& path);
  /// Every node's path in the tree shown, in order; for tests.
  [[nodiscard]] QStringList paths() const;
  /// The addresses of the selected nodes.
  [[nodiscard]] program::AddressSet selected_addresses() const;
  /// The path of the fragment holding `a` in the tree shown.
  [[nodiscard]] QString fragment_path_at(program::Address a) const;

  // The panel's commands, also run by tests.
  void new_folder();
  void new_fragment();
  void rename_current();
  void delete_current();
  void merge_current();
  void edit_comment();
  void fragment_from_selection();
  void move_selection_to_fragment();
  /// Organize by a kind's name ("dominance", "subroutine" …), the subroutine model for
  /// "subroutine": the current node's addresses (the selection's in them, if `selection_only`).
  /// It works in the background on a copy of the program as it is now, and is applied as one
  /// step of undo once it's done if the program hasn't changed meanwhile; if it has, a toast
  /// offers to run it again. Asked while the program is analyzed, it starts once analysis is over.
  void organize(const QString& kind, const QString& model = {}, bool selection_only = false);
  /// Whether the program shown is being organized, or waits its turn (or analysis) to be.
  [[nodiscard]] bool organizing() const;
  /// Sort (ModuleSortPlugin) the current folder's children, recursively: "address", "name" or
  /// "natural"; and Auto Rename the selected fragments after their first label.
  void sort_current(const QString& by);
  void auto_rename();
  /// Rename Fragment from Code Browser: the fragment holding the listing's cursor named
  /// after the label there.
  void rename_from_cursor();
  void new_tree();
  void rename_tree();
  void delete_tree();
  /// The overlay layers of nodes: the current node's shown or taken away; each child of the
  /// current folder a layer (to program_trees.layers.children_max of them), the map by source
  /// file the DWARF tree gives; and every layer of the tree shown taken away.
  void toggle_layer();
  void layer_children();
  void hide_layers();
  /// The layer id a node of a tree has: "tree:<tree>:<path>".
  [[nodiscard]] static std::string layer_id(const QString& tree, const QString& path);

  /// For tests and dialogs: answers the next question (a name, a fragment, a choice) instead of
  /// asking it.
  void answer_next(const QString& text) { answers_.push_back(text); }

 Q_SIGNALS:
  void activated(program::Address a);
  void picked(program::Address a);
  /// Scope to This Node: the address set and what to call it ("Program Tree: /.text").
  void scope_wanted(const program::AddressSet& set, const QString& label);
  /// Ghidra's view (program_trees.view = ghidra): show only these addresses in the listing.
  void view_wanted(const program::AddressSet& set, const QString& label);
  void selection_wanted(const program::AddressSet& set);
  void message(const QString& text);

 protected:
  void hideEvent(QHideEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  /// The tree shown, the current node and the open folders, kept in the program's sidecar.
  void keep_state();
  void rebuild(const QString& keep_tree, const QString& keep_path);
  void refilter();
  [[nodiscard]] Node* current_node() const;
  [[nodiscard]] std::vector<Node*> selected_nodes() const;
  /// The layers of the tree in front that the listing shows.
  [[nodiscard]] std::vector<std::string> layers_shown() const;
  /// Applies tree ops as one step called `label`; the error, or "" when it worked.
  QString apply(const std::string& label, std::vector<changeset::Item> items);
  /// The next answer queued, else the prompt's value; "" when it's canceled.
  QString ask(const Prompt& prompt);
  /// The next answer queued, else the title of the row picked; "" when it's canceled.
  QString choose(const Pick& pick);
  [[nodiscard]] QString unique_name(const QString& base) const;
  void begin_rename(Node* n);
  void show_menu(const QPoint& at);
  /// Organizes `document` with these options (its addresses the document's), in the background;
  /// once analysis is over if it's being analyzed.
  void start_organize(ProgramDocument& document, const changeset::OrganizeOptions& options);
  /// The line over the tree while the program shown is being organized; forgets those over.
  void show_organizing();

  settings::Store& store_;
  std::weak_ptr<ProgramDocument> document_;
  QPointer<ListingView> listing_;
  ProgramTreesModel* model_ = nullptr;
  class TextFilterProxy* proxy_ = nullptr;
  class RowsFilter* filtering_ = nullptr;
  ChoiceChip* picker_ = nullptr;
  FilterPlace* unfiltered_ = nullptr;  ///< what was open before the filter
  QLineEdit* filter_ = nullptr;
  QTreeView* view_ = nullptr;
  QStackedWidget* stack_ = nullptr;
  EmptyState* empty_ = nullptr;  ///< instead of the tree: no program, none read yet, or no trees
  class TableFooter* footer_ = nullptr;
  int start_width_ = 0;  ///< the Start column's, while there's no room for it
  /// The columns there's room for beside the names.
  void fit_columns();
  QAction* new_tree_ = nullptr;
  QString opening_;
  void show_none();
  std::vector<QString> answers_;
  bool picking_ = false;  ///< filling the picker, not choosing from it
  std::optional<std::set<QString>> restoring_;  ///< the folders to open, from last time
  QTimer* keep_timer_ = nullptr;
  struct Organizing;
  std::vector<Organizing> organizing_;  ///< the Organizes asked here and not over, in order
  std::uint64_t organize_serial_ = 0;   ///< the last one's
  QWidget* organizing_bar_ = nullptr;
  QLabel* organizing_text_ = nullptr;
  QPushButton* organizing_stop_ = nullptr;

  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
