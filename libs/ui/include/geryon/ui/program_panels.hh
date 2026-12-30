#pragma once

#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <functional>
#include <set>
#include <tuple>
#include <vector>

#include "geryon/settings/store.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/table_panel.hh"

class QToolButton;
class QTimer;

namespace ads {
class CDockWidget;
}

namespace geryon::ui {

class DataTypesPanel;
class ListingView;
class MainWindow;
class CallTreesPanel;
class OverlaysPanel;
class SarifPanel;
class InstructionPanel;
class PcodePanel;
class SearchPanel;
class StringCandidates;
class PatchesPanel;
class ChecksumsPanel;
class LibrariesPanel;
class SymbolTreeCommands;
class SymbolTreePanel;
class ProgramTreesPanel;
class ClassesPanel;
class ClassRecovery;
class CommentsPanel;
class SourceFilesPanel;
class PropertyMapsPanel;
class TagsPanel;
class RegistersPanel;
class ValuePreviewPanel;

/// The program panels: Symbol Tree, Data Types and Functions on the left rail; Strings, Data,
/// Bookmarks, References, Memory Map, Equates, Relocations and Symbol Table as tabs in the
/// bottom area. They show the program in front, build their rows only while shown, and go
/// to what's activated. The References panel follows the cursor
/// (panels.references.follow_cursor).
class ProgramPanels : public QObject {
  Q_OBJECT

 public:
  ProgramPanels(settings::Store& store, MainWindow& window);
  ~ProgramPanels() override;
  /// What Show References is about when another view than the listing is in front (the C: the
  /// name at its cursor, or its line); none, and it's the listing's cursor.
  void set_code_target(std::function<std::optional<program::Address>()> target) { code_target_ = std::move(target); }

  /// The listing in front changed; none: no program is in front.
  /// The program changed: what's showing and reads what changed is read again, the rest when
  /// it next shows.
  void program_edited(ProgramDocument::Touched touched);
  void set_view(ListingView* view);
  /// Shows the references to and from the cursor's code unit, opening the panel.
  void show_references();
  /// The References panel about `a`, not the listing's cursor, until the cursor moves (with
  /// panels.references.follow_cursor on).
  void show_references_to(program::Address a);
  /// The References panel showing what the function at `entry` refers to: its data references, or
  /// its flows (Ghidra's Data and Instruction References From).
  void show_references_from_function(program::Address entry, bool data);
  /// The address the References panel is about: the one it was given, else the listing's cursor.
  [[nodiscard]] std::optional<program::Address> references_address() const;

  /// Opens the symbol table on the names in a provenance state, by its label.
  void show_marked(const QString& state);
  /// For tests and the app: a panel by id ("functions", "strings" …).
  [[nodiscard]] TablePanel* table(const std::string& id) const;
  [[nodiscard]] SymbolTreePanel* symbol_tree() const { return tree_; }
  [[nodiscard]] SymbolTreeCommands* symbol_tree_commands() const { return symbol_commands_; }
  /// The Program Trees panel.
  [[nodiscard]] ProgramTreesPanel* program_trees() const { return trees_; }
  [[nodiscard]] ads::CDockWidget* program_trees_dock() const { return trees_dock_; }
  [[nodiscard]] SearchPanel* search() const { return search_; }
  /// The Strings panel's candidates.
  [[nodiscard]] StringCandidates* string_candidates() const { return string_candidates_; }
  [[nodiscard]] PatchesPanel* patches() const { return patches_; }
  /// The Libraries panel.
  [[nodiscard]] LibrariesPanel* libraries() const { return libraries_; }
  /// The Classes panel and Recover Classes.
  [[nodiscard]] ClassesPanel* classes() const { return classes_; }
  [[nodiscard]] ClassRecovery* class_recovery() const { return class_recovery_; }
  /// The Comments panel's own.
  [[nodiscard]] CommentsPanel* comments() const { return comments_; }
  [[nodiscard]] SourceFilesPanel* source_files() const { return source_files_; }
  /// How the tables are arranged (sorts and widths, by panel), for the session, and put back.
  [[nodiscard]] QJsonObject arrangements() const;
  void arrange(const QJsonObject& from);
  [[nodiscard]] PropertyMapsPanel* property_maps() const { return property_maps_; }
  [[nodiscard]] TagsPanel* tags() const { return tags_; }
  [[nodiscard]] RegistersPanel* registers() const { return registers_; }
  [[nodiscard]] ChecksumsPanel* checksums() const { return checksums_; }
  [[nodiscard]] PcodePanel* pcode() const { return pcode_; }
  [[nodiscard]] InstructionPanel* instruction() const { return instruction_; }
  [[nodiscard]] CallTreesPanel* call_trees() const { return call_trees_; }
  [[nodiscard]] ads::CDockWidget* call_trees_dock() const { return call_trees_dock_; }
  [[nodiscard]] DataTypesPanel* data_types() const { return types_; }
  [[nodiscard]] ValuePreviewPanel* value_preview() const { return preview_; }
  /// The Overlays panel.
  [[nodiscard]] OverlaysPanel* overlays() const { return overlays_; }
  /// The Results panel: SARIF logs.
  [[nodiscard]] SarifPanel* sarif() const { return sarif_; }
  [[nodiscard]] ads::CDockWidget* overlays_dock() const { return overlays_dock_; }

 private:
  /// What each table says with no program and with no rows, once the commands it offers exist.
  void word_tables();
  /// A table with no program in front: a program being opened, or none.
  void show_no_program(TablePanel& panel);
  struct Table {
    TablePanel* panel = nullptr;
    ads::CDockWidget* dock = nullptr;
    std::function<TableRows(ListingView&)> build;
    const void* built_for = nullptr;  ///< the model the rows are from
    std::function<bool(ProgramDocument::Touched)> reads;  ///< whether an edit shows here
  };
  /// `same`: after an edit, its place kept.
  void refresh(Table& t, bool same = false);
  /// The References panel stays about what it shows now: until the cursor's moved elsewhere than
  /// from its rows, or while it's pinned.
  void keep_references();
  void keeping_references(const std::function<void()>& go);
  /// The AI's filter chips over Functions: those with unreviewed AI changes, with default names,
  /// with no summary kept. One at a time; again, all.
  void add_ai_chips(TablePanel& panel);
  void refilter_ai();
  /// The row of a table built for the program in front that the cursor is in: its accent bar.
  void mark_cursor(Table& t);
  void refresh_tree();
  void tree_after_edits();
  void follow_in_tree();
  /// The program in front's scope, on every table.
  void apply_scope();
  void refresh_references();
  void go_to(program::Address a);
  /// Goes there, leaving the keyboard where it is.
  void glance(program::Address a);
  void show_table_menu(TablePanel* panel, QPoint global);
  [[nodiscard]] bool shown(const ads::CDockWidget* dock) const;

  settings::Store& store_;
  MainWindow& window_;
  QPointer<ListingView> view_;
  std::vector<Table> tables_;
  SymbolTreePanel* tree_ = nullptr;
  SymbolTreeCommands* symbol_commands_ = nullptr;
  ads::CDockWidget* tree_dock_ = nullptr;
  ProgramTreesPanel* trees_ = nullptr;
  ads::CDockWidget* trees_dock_ = nullptr;
  bool trees_stale_ = false;  ///< edited while hidden
  // The Classes panel and Recover Classes.
  ClassesPanel* classes_ = nullptr;
  ads::CDockWidget* classes_dock_ = nullptr;
  bool classes_stale_ = false;  ///< edited while hidden
  ClassRecovery* class_recovery_ = nullptr;
  QMetaObject::Connection scope_connection_;
  QToolButton* references_pin_ = nullptr;
  bool references_held_ = false;  ///< the listing is moving to one of its rows
  std::optional<std::pair<program::Address, bool>> references_shown_;  ///< what its rows are about (a function's, if true)
  std::vector<std::pair<QPointer<QAbstractButton>, std::function<void()>>> ai_filters_;  ///< Functions' AI chips, and each one's filter worked out again
  PanelAbout* references_at_ = nullptr;  ///< the address the References panel is about
  std::function<std::optional<program::Address>()> code_target_;
  std::optional<program::Address> references_given_;  ///< show_references_to's, until the cursor moves
  /// Data (true) or Instruction References From the function at an entry, until the cursor moves.
  std::optional<std::pair<program::Address, bool>> references_function_;
  /// The References panel's selected rows: from, to and operand each.
  [[nodiscard]] std::vector<std::tuple<program::Address, program::Address, int>> selected_references() const;
  SearchPanel* search_ = nullptr;
  StringCandidates* string_candidates_ = nullptr;
  QAction* find_strings_ = nullptr;  ///< the Strings panel's candidates turned on, from its empty state
  PatchesPanel* patches_ = nullptr;
  LibrariesPanel* libraries_ = nullptr;
  CommentsPanel* comments_ = nullptr;
  SourceFilesPanel* source_files_ = nullptr;
  PropertyMapsPanel* property_maps_ = nullptr;
  TagsPanel* tags_ = nullptr;
  RegistersPanel* registers_ = nullptr;
  ChecksumsPanel* checksums_ = nullptr;
  ads::CDockWidget* search_dock_ = nullptr;
  CallTreesPanel* call_trees_ = nullptr;
  ads::CDockWidget* call_trees_dock_ = nullptr;
  PcodePanel* pcode_ = nullptr;
  ads::CDockWidget* pcode_dock_ = nullptr;
  InstructionPanel* instruction_ = nullptr;
  ads::CDockWidget* instruction_dock_ = nullptr;
  DataTypesPanel* types_ = nullptr;
  ads::CDockWidget* types_dock_ = nullptr;
  ValuePreviewPanel* preview_ = nullptr;
  ads::CDockWidget* preview_dock_ = nullptr;
  OverlaysPanel* overlays_ = nullptr;
  SarifPanel* sarif_ = nullptr;
  ads::CDockWidget* sarif_dock_ = nullptr;
  ads::CDockWidget* overlays_dock_ = nullptr;
  std::weak_ptr<ProgramDocument> document_;  ///< the program of view_
  /// The program in front's overlays' columns changed: the functions table made again, soon.
  void overlay_columns_changed();
  /// The program highlight (Ghidra's Select > Program Highlight), from or to the selection.
  void highlight(const QString& how);
  const void* tree_built_for_ = nullptr;
  QTimer* tree_edited_ = nullptr;  ///< gathers edits, as the tree is slow to build on a big program
  QPointer<TablePanel> menu_table_;  ///< the table the panel.* commands act on
  QMetaObject::Connection cursor_connection_;
  std::set<const void*> watched_;  ///< views whose destruction clears the panels
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
