#pragma once

#include <QAbstractItemModel>
#include <QPointer>
#include <QWidget>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/archive_registry.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/type_drag.hh"
#include "geryon/ui/sync_dialog.hh"

class QDialog;
class QJsonArray;
class QLabel;
class QLineEdit;
class QMimeData;
class QSplitter;
class QTextBrowser;
class QTimer;
class QToolButton;
class QTreeView;

namespace geryon::compat {
struct Profile;
}
namespace geryon::program {
class DataTypeManager;
struct DataTypeRecord;
struct SettingDefinition;
}  // namespace geryon::program
namespace geryon::edit {
class SyncIndex;
}  // namespace geryon::program
namespace geryon::changeset {
struct ChangeSet;
}

namespace geryon::ui {

class ItemMenu;
class FilterPlace;

class ArchiveDocument;
class ChipButton;
class CommandRegistry;
class ProgramDocument;

/// How the Data Types tree is filtered.
struct TypeFilter {
  enum class Mode { Contains, StartsWith, Exact, Glob, Regex };
  QString text;
  Mode mode = Mode::Contains;
  bool match_case = false;
  bool name_only = true;  ///< the name alone, else the path
  bool members = false;   ///< members' and enum values' names too
  /// The kinds shown, and those whose typedefs are, as bits of TypeFilter::Kind.
  unsigned kinds = 0;
  unsigned typedef_kinds = 0;
  enum Kind : unsigned { Structures = 1, Unions = 2, Enums = 4, Functions = 8, Arrays = 16, Pointers = 32, Other = 64 };
  /// The kinds by their settings' names ("structures" …).
  [[nodiscard]] static unsigned kinds_of(const std::vector<std::string>& names);
  [[nodiscard]] static std::vector<std::string> names_of(unsigned kinds);
};

/// The Data Types tree: the built-in types, the program in front, the open
/// project archives and file archives (each by name), then the missing ones, as Ghidra orders
/// them; under each its categories (categories first, then types, by name) and types. A
/// source's tree is read when it's first opened; the filter reads every source.
class DataTypesModel : public QAbstractItemModel {
  Q_OBJECT

 public:
  enum Role { KindRole = Qt::UserRole + 1, PathRole, TypeIdRole, SourceRole, SyncRole };
  enum class NodeKind : std::uint8_t { Root, Category, Type };
  enum class SourceKind : std::uint8_t { BuiltIn, Program, Project, File, Missing };
  /// Ghidra's DataTypeSyncState of a type taken from another archive.
  enum class Sync : std::uint8_t { None, Unknown, InSync, Update, Commit, Conflict, Orphan };

  explicit DataTypesModel(QObject* parent = nullptr);
  ~DataTypesModel() override;

  void set_builtins(const compat::Profile* profile);
  void set_program(ProgramDocument* program);
  void set_archives(const std::vector<ArchiveDocument*>& archives, const std::vector<ArchiveRegistry::Missing>& missing);
  /// A source's types changed: its tree is read again.
  void refresh(ArchiveDocument* archive);
  void refresh_program();
  void set_filter(const TypeFilter& filter);
  [[nodiscard]] const TypeFilter& filter() const { return filter_; }
  void set_counts(bool counts);

  /// What an index is.
  struct Item {
    NodeKind kind = NodeKind::Root;
    SourceKind source = SourceKind::BuiltIn;
    std::string path;  ///< a category's or type's path, "/" for a root
    std::int64_t id = 0;  ///< a managed type's id; a built-in's index in the profile
    ArchiveDocument* archive = nullptr;
    ProgramDocument* program = nullptr;
    const program::DataTypeManager* types = nullptr;
    ArchiveRegistry::Place place;  ///< a missing archive's
    QString why;                   ///< why it's missing
  };
  [[nodiscard]] Item item(const QModelIndex& index) const;
  /// The index of a root by its source's name (the program's, an archive's, "BuiltInTypes").
  [[nodiscard]] QModelIndex root(const QString& name) const;
  [[nodiscard]] QModelIndex root_of(const ArchiveDocument* archive) const;
  [[nodiscard]] QModelIndex program_root() const;
  /// A category or type under a root by path, reading the root's tree if it hasn't been.
  [[nodiscard]] QModelIndex find(const QModelIndex& root, const std::string& path);
  /// A stable key for an index ("<root name>\n<path>"), to find it again after a rebuild.
  [[nodiscard]] QString key(const QModelIndex& index) const;
  [[nodiscard]] QModelIndex from_key(const QString& key);
  [[nodiscard]] const compat::Profile* profile() const { return profile_; }
  /// How a type from another archive stands with it.
  [[nodiscard]] Sync sync_of(const program::DataTypeManager& types, const program::DataTypeRecord& t) const;
  /// How many types the filter shows, all sources read.
  [[nodiscard]] int shown_types() const;
  /// Every type of every source, shown or not.
  [[nodiscard]] int all_types() const;
  /// The sources with types of their own (the program, the archives), by root name.
  [[nodiscard]] std::vector<std::pair<QString, const program::DataTypeManager*>> managers() const;
  /// Whether what's at an index can be changed: a stored type or category of a program or an
  /// archive that can be.
  [[nodiscard]] bool modifiable(const QModelIndex& index) const;
  /// The favorites, each "<root name>:<path>": marked with a star.
  void set_favorites(std::vector<std::string> favorites);
  [[nodiscard]] bool favorite(const QModelIndex& index) const;
  /// What's cut, by key: dimmed until it's pasted or the cut's cleared.
  void set_cut(const QStringList& keys);
  /// The kind of data a drag carries: the dragged items' keys, a line each.
  static constexpr const char* kMimeType = kDataTypesMime;

  // QAbstractItemModel.
  [[nodiscard]] QModelIndex index(int row, int column, const QModelIndex& parent = {}) const override;
  [[nodiscard]] QModelIndex parent(const QModelIndex& child) const override;
  [[nodiscard]] int rowCount(const QModelIndex& parent = {}) const override;
  [[nodiscard]] int columnCount(const QModelIndex& parent = {}) const override;
  [[nodiscard]] bool hasChildren(const QModelIndex& parent = {}) const override;
  [[nodiscard]] bool canFetchMore(const QModelIndex& parent) const override;
  void fetchMore(const QModelIndex& parent) override;
  [[nodiscard]] QVariant data(const QModelIndex& index, int role) const override;
  [[nodiscard]] Qt::ItemFlags flags(const QModelIndex& index) const override;
  bool setData(const QModelIndex& index, const QVariant& value, int role) override;
  [[nodiscard]] QStringList mimeTypes() const override;
  [[nodiscard]] QMimeData* mimeData(const QModelIndexList& indexes) const override;
  [[nodiscard]] Qt::DropActions supportedDropActions() const override;
  [[nodiscard]] Qt::DropActions supportedDragActions() const override;
  [[nodiscard]] bool canDropMimeData(const QMimeData* data, Qt::DropAction action, int row, int column, const QModelIndex& parent) const override;
  bool dropMimeData(const QMimeData* data, Qt::DropAction action, int row, int column, const QModelIndex& parent) override;

 Q_SIGNALS:
  /// Items dropped on a category or root: the panel moves or copies them there.
  void drop_asked(const QStringList& keys, const QModelIndex& target, Qt::DropAction action);
  /// A name edited in place: the panel renames it.
  void rename_asked(const QModelIndex& index, const QString& name);

 private:
  struct Node;
  struct Source;
  void rebuild();
  void build(Source& source);
  void apply_filter();
  /// What the filter shows of a source that's been read.
  void filter(Source& source);
  [[nodiscard]] bool active_filter() const;
  [[nodiscard]] Node* node(const QModelIndex& index) const;
  [[nodiscard]] QModelIndex index_of(const Node* n) const;
  [[nodiscard]] Source* source_of(const Node* n) const;
  [[nodiscard]] const program::DataTypeManager* types_of(const Source& s) const;

  const compat::Profile* profile_ = nullptr;
  QPointer<ProgramDocument> program_;
  std::vector<QPointer<ArchiveDocument>> archives_;
  std::vector<ArchiveRegistry::Missing> missing_;
  std::vector<std::unique_ptr<Source>> sources_;  ///< in Ghidra's order
  std::vector<Node*> roots_shown_;
  TypeFilter filter_;
  bool counts_ = true;
  std::vector<std::string> favorites_;  ///< sorted
  QStringList cut_;
  /// An open archive's types by universal id, for sync states: made as first asked.
  mutable std::unordered_map<std::int64_t, std::unique_ptr<edit::SyncIndex>> by_uid_;
};

/// A type a Find search found, as the Search panel lists it.
struct FoundType {
  QString root;  ///< its source's root name
  std::string path;
  QString kind;
  int size = -1;
};

/// The Data Types panel: the tree, its filter and kind chips, the archive
/// actions, and the preview of the selected type as C. It shows the program in front.
class DataTypesPanel : public QWidget {
  Q_OBJECT

 public:
  DataTypesPanel(settings::Store& store, ArchiveRegistry& archives, ProjectSession& session, QWidget* parent = nullptr);
  ~DataTypesPanel() override;

  /// The program in front, or none.
  void set_program(const std::shared_ptr<ProgramDocument>& program);
  /// The program's types changed.
  void program_types_changed();
  /// Registers the panel's commands: their keys work while the tree has focus.
  void add_commands(CommandRegistry& commands);
  void set_filter(const QString& text);

  [[nodiscard]] QTreeView* view() const { return view_; }
  [[nodiscard]] DataTypesModel* tree_model() const { return model_; }
  [[nodiscard]] QTextBrowser* preview() const { return preview_; }
  FilterPlace* unfiltered_ = nullptr;  ///< what was open before the filter
  [[nodiscard]] QLineEdit* filter_field() const { return filter_; }
  /// Selects a type or category under the root of that name, opening the way to it.
  bool select(const QString& root, const std::string& path);
  /// The archive the selection is in, if it's in one.
  [[nodiscard]] ArchiveDocument* current_archive() const;
  /// The menu of what can be done with the selection (the context menu), for tests.
  void fill_menu(ItemMenu& menu);

  // The type operations, on the selection, as commands and menus run them. Each change
  // is a ChangeSet applied to the program or archive, a step of its undo.
  void new_category();
  void new_structure();
  void new_union();
  void new_enum();
  void new_function_definition();
  void new_pointer();
  void new_typedef();
  /// New > Typedef… (CreateTypeDefFromDialogAction): a typedef named and based as asked, in
  /// the category at the row. `name` and `base` instead of asking (tests).
  void new_typedef_dialog(QString name = {}, QString base = {});
  /// Enum from Selection: one enum in the root category holding the selected enums'
  /// values (a name that's another value's gets underscores and a note). `name` instead of asking.
  void enum_from_selection(QString name = {});
  /// Merge… (MergeDataTypeAction): another of the program's types of the same kind (enum,
  /// union or structure) merged into the one at the row by Ghidra's rules, shown with its warnings
  /// to confirm, then replaced by it everywhere; refused with every conflict listed. `from` (a
  /// path) instead of asking, and `confirm` false to take it without asking (tests). An error, or
  /// empty.
  QString merge_selected(QString from = {}, bool confirm = true);
  void rename_selected();
  void delete_selected();
  void show_base_type();
  /// Default Settings ("Settings…"): the selected type's default settings in the settings dialog.
  ///
  void default_settings();
  /// What it offers: a program's type all its settings, an archive's only its TypeDef ones.
  [[nodiscard]] std::vector<program::SettingDefinition> default_settings_definitions() const;
  void find_uses();
  void replace_selected();
  void toggle_favorite();
  /// Ghidra's cut, copy and paste: within one archive or program a cut's paste moves, a copy's
  /// copies (Copy_N_of_ in its own category); from another, both copy, as DataTypeTreeCopyMoveTask
  /// does. The conflict mode (data_types.conflict_mode) settles a name that's taken.
  void cut_selected();
  void copy_selected();
  void paste();
  void clear_cut();
  /// Moves or copies the items of those keys into the category at `target`, as a paste does.
  void paste_into(const QStringList& keys, bool cut, const QModelIndex& target);
  /// The Find searches, their matches in the Search panel's table, each selecting its type
  /// here when activated: by name (contains), by size, enums by value, structures by size, and
  /// structures with a member (or, not packed, an undefined byte) at an offset. Sizes, values and
  /// offsets as Ghidra's NumberRangeInputDialog takes them: "4, 8:16, 0x20".
  void find_by_name(const QString& text);
  void find_by_size(const QString& ranges);
  void find_enums_by_value(const QString& ranges);
  void find_structures_by_size(const QString& ranges);
  void find_structures_by_offset(const QString& ranges);
  /// ApplyEnumsAsLabelsAction: in the program in front, a label (user-defined, global) for each
  /// value of the selected enums that's an address in its memory, named for the value, where
  /// there isn't one of that name already. Says how many it made.
  void create_labels_from_enums();
  /// Asks for the text, then finds: "name", "size", "enum_value", "structure_size" or
  /// "structure_offset".
  void ask_and_find(const QString& what);
  /// CaptureFunctionDataTypesAction: the functions of the program in front whose entries are in
  /// its listing selection (all of them, without one) as function definitions in the selected
  /// archive or program, in data_types.capture.category.
  void capture_function_types();
  /// ApplyFunctionDataTypesAction: the selected archive's or category's function definitions
  /// applied to the program in front's functions of their names (data_types.apply_functions.*).
  void apply_function_types();
  /// The managers a type op's `from` names ("archive:<location>", "program:<path>"): the open
  /// archives and the program in front, as they are now.
  [[nodiscard]] const program::DataTypeManager* source_types(const std::string& name) const;
  /// Edit Data Type: the selected structure, union or enum in its editor, or function definition in
  /// its dialog. False for another kind.
  bool edit_selected();
  /// Show in Data Types: a type of a program or archive selected, the way to it opened, the
  /// panel shown. False where it isn't in the tree.
  bool reveal(ProgramDocument* program, ArchiveDocument* archive, const std::string& path);
  /// Where the program in front's listing selection comes from, for Capture Function Data Types.
  void set_selection_source(std::function<program::AddressSet()> source) { selection_source_ = std::move(source); }
  /// Applies a ChangeSet to what's at `at`'s source, the tree read again after.
  [[nodiscard]] Result<void> apply(const DataTypesModel::Item& at, const changeset::ChangeSet& changes);
  /// What uses a type, or the types in a category (but not what they make of each other): types
  /// holding or naming them, and in a program its data and functions, as rows of the Search panel.
  [[nodiscard]] TableRows uses_of(const DataTypesModel::Item& at) const;

  // The archive actions, as commands and menus run them.
  void open_file_archive();
  void open_project_archive();
  void new_file_archive();
  void new_project_archive();
  void open_standard_archive(const std::filesystem::path& file);
  void close_archive(ArchiveDocument* archive);
  void save_archive(ArchiveDocument* archive);
  void save_archive_as(ArchiveDocument* archive);
  /// GdtLoader: a file archive's file copied into the project as a project archive, which
  /// then opens.
  void copy_to_project(ArchiveDocument* archive);
  /// GdtExporter: a project archive written to a .gdt of its own.
  void save_as_file_archive(ArchiveDocument* archive);
  /// File archives opened as they are and shown (the import dialog's "open it in Data Types").
  void open_archive_files(const std::vector<std::filesystem::path>& files);
  void delete_archive(ArchiveDocument* archive);
  void set_editing(ArchiveDocument* archive, bool editing);
  void undo(ArchiveDocument* archive);
  void redo(ArchiveDocument* archive);
  void edit_archive_paths();
  /// SetArchiveArchitectureAction: a language and compiler spec chosen, confirmed, then
  /// archive_architecture (TRANSLATE; CLEAR where the old one can't be translated, if the user
  /// says so). ClearArchiveArchitectureAction: back to the default data organization. Each saves
  /// the archive's changes first, as Ghidra does, so that the change can be gone back on.
  void set_architecture(ArchiveDocument* archive);
  void clear_architecture(ArchiveDocument* archive);

  // Sync with source archives and Compare.
  /// The sync dialog of the program or archive at `client` (a root or a type of it) with the
  /// source archive of that universal id, a type's row selected if given.
  void open_sync(const DataTypesModel::Item& client, std::int64_t archive_id, std::int64_t select = 0);
  /// The single-type actions on the selected type (Ghidra's CommitSingleDataTypeAction,
  /// UpdateSingleDataTypeAction and RevertDataTypeAction).
  void commit_selected();
  void update_selected();
  void revert_selected();
  /// DisassociateDataTypeAction: the selected types taken from archives made their managers' own.
  void disassociate_selected();
  /// AssociateDataTypeAction: the selected types of the program put in an open archive (its
  /// root, or a category), and taken from it from then on.
  void associate_selected();
  /// UpdateSourceArchiveNamesAction: the client's records named as their open archives are.
  void update_source_names(const DataTypesModel::Item& client);
  /// With data_types.sync.refresh_on_open, Refresh Sync Indicators for each open client
  /// of each open source archive, once a pair.
  void refresh_sync_on_open();
  /// Compare...: the selected type and one chosen, in a Compare tab.
  void compare_selected();
  /// Compare with Source: the selected type and its source archive's version.
  void compare_with_source();
  /// ExportToHeaderAction: the selected types, categories and archives
  /// written as C, a file each or one for all, Ghidra's output or a header a compiler takes.
  void export_c_header();
  /// Export Data Types (ISF): the chosen types of the program in front (all of them where
  /// its root is chosen), with its metadata and symbols, as IsfDataTypeWriter writes them.
  void export_isf();
  /// How the panel chooses a file or a folder (QFileDialog by default): tests give one.
  void set_file_chooser(std::function<QString(const QString& title, const QString& suggested, bool directory)> choose) { file_chooser_ = std::move(choose); }
  /// The sync dialog last opened while it's open, for tests.
  [[nodiscard]] SyncDialog* sync_dialog() const { return sync_dialog_; }
  /// How the panel asks yes or no (the window's card by default): tests answer it.
  void set_asker(std::function<bool(const QString& title, const QString& text)> ask) { ask_ = std::move(ask); }
  /// How the panel shows a dialog (exec by default): tests show it and drive it.
  void set_dialog_runner(std::function<int(QDialog&)> run) { run_dialog_ = std::move(run); }

 Q_SIGNALS:
  /// Something to say in the status bar.
  void message(const QString& text);
  /// Settings should open on these keys.
  void setting_wanted(const QString& key);
  /// Rows for the Search panel's table (Find Uses), with what they are.
  void results_ready(const QString& status, geryon::ui::TableRows rows);
  /// The panel should be shown (a found type was activated in another panel).
  void show_wanted();
  /// A structure, union or enum to open an editor tab of: in a program or an archive.
  void edit_type_requested(geryon::ui::ProgramDocument* program, geryon::ui::ArchiveDocument* archive, qint64 id);
  /// A new type to edit, made on Apply: "struct", "union", "enum" or "function", in a
  /// category of a program or archive.
  void new_type_requested(geryon::ui::ProgramDocument* program, geryon::ui::ArchiveDocument* archive, const QString& kind, const QString& category);
  /// Two types to compare in a tab: each in a program or an archive.
  void compare_requested(geryon::ui::ProgramDocument* left_program, geryon::ui::ArchiveDocument* left_archive, qint64 left_id,
                         geryon::ui::ProgramDocument* right_program, geryon::ui::ArchiveDocument* right_archive, qint64 right_id);
  /// Find Duplicates: the copies among a program's or archive's types under a category.
  void duplicates_requested(geryon::ui::ProgramDocument* program, geryon::ui::ArchiveDocument* archive, const QString& category);
  /// Display as Graph: the selected types' graphs, the window's to make.
  void type_graph_requested();

 private:
  void read_filter_settings();
  void refilter();
  void show_preview();
  void follow_link(const QUrl& url);
  void remember_open();
  void restore_open();
  void fill_archive_menu(ItemMenu& menu);
  void add_function_type_actions(ItemMenu& menu, const DataTypesModel::Item& it);
  void add_export_action(ItemMenu& menu, const DataTypesModel::Item& it);
  void add_duplicates_action(ItemMenu& menu, const DataTypesModel::Item& it);
  /// Display as Graph, last (Ghidra's "ZVeryLast" group), where a selected type can be graphed.
  void add_graph_action(ItemMenu& menu);
  /// Ghidra's "Save Archive Changes" ask before an architecture change: false if not saved.
  [[nodiscard]] bool saved_first(ArchiveDocument* archive);
  [[nodiscard]] bool confirm_close(ArchiveDocument* archive);
  [[nodiscard]] QString program_key() const;
  /// Where New puts a type: the selected category, or the selected type's.
  [[nodiscard]] std::pair<DataTypesModel::Item, std::string> new_place() const;
  /// The row a new type or category goes at: the one chosen, or the program's own types where none
  /// is, or one that can't be changed. Invalid with nowhere to make one.
  [[nodiscard]] QModelIndex new_row() const;
  /// Makes a type or category of a definition there and selects it, ready to rename.
  void make_new(const char* what, const std::function<std::string(const DataTypesModel::Item&, const std::string& category)>& item_json);
  void start_rename(const QString& root, const std::string& path);
  void rename(const QModelIndex& index, const QString& name);
  void show_found(const QString& what, const std::shared_ptr<std::vector<struct FoundType>>& found);
  [[nodiscard]] static std::string source_name(const DataTypesModel::Item& at);
  /// The sync and compare entries of the context menu.
  void add_sync_actions(ItemMenu& menu, const DataTypesModel::Item& it);
  /// The sync dialog's view of a client.
  [[nodiscard]] SyncDialog::Host sync_host(const DataTypesModel::Item& client, std::int64_t archive_id);
  /// The open archive with that universal id.
  [[nodiscard]] ArchiveDocument* open_archive(std::int64_t universal_id) const;
  /// A type's source archive record id, if it's taken from another archive.
  [[nodiscard]] static std::optional<std::int64_t> source_of(const DataTypesModel::Item& it);
  /// Ghidra's single-type commit or update (with revert, the same update) of the selected type.
  void sync_one(SyncDialog::Op op);
  [[nodiscard]] int run_dialog(QDialog& dialog);
  [[nodiscard]] QString choose_file(const QString& title, const QString& suggested, bool directory);
  /// Applies a ChangeSet of type ops to a client, the managers its items name found.
  [[nodiscard]] Result<void> apply_with_sources(const DataTypesModel::Item& at, const QString& label, const QJsonArray& items);

  settings::Store& store_;
  ArchiveRegistry& archives_;
  ProjectSession& session_;
  DataTypesModel* model_ = nullptr;
  QTreeView* view_ = nullptr;
  QTextBrowser* preview_ = nullptr;
  QSplitter* splitter_ = nullptr;
  QLineEdit* filter_ = nullptr;
  class NothingMatches* nothing_ = nullptr;
  class TableFooter* footer_ = nullptr;
  void show_count();
  QToolButton* mode_ = nullptr;
  QToolButton* archive_menu_ = nullptr;
  QToolButton* preview_toggle_ = nullptr;
  ChipButton* kinds_ = nullptr;
  QTimer* debounce_ = nullptr;
  QTimer* program_edited_ = nullptr;
  QPointer<ProgramDocument> program_;
  QStringList clip_;  ///< what's cut or copied, by key
  bool clip_cut_ = false;
  QToolButton* conflict_ = nullptr;
  QStringList expanded_;  ///< what was open before a rebuild
  QString selected_;
  std::unordered_map<std::string, QString> selection_by_program_;  ///< each program's selection
  settings::Store::Subscription subscription_;
  std::function<program::AddressSet()> selection_source_;
  QPointer<SyncDialog> sync_dialog_;
  std::function<bool(const QString&, const QString&)> ask_;
  std::function<int(QDialog&)> run_dialog_;
  std::function<QString(const QString&, const QString&, bool)> file_chooser_;
  /// The pairs refresh_sync_on_open refreshed: "<client ref>\n<archive id>".
  std::set<std::string> refreshed_;
};

}  // namespace geryon::ui
