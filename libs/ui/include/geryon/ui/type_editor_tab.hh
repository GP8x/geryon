#pragma once

// A structure or union editor: one tab a type, in the central area beside listings and
// decompilers. Its edits are staged in a private copy (changeset::TypeSession) with an undo of
// their own until Apply makes them one step of the program's or archive's undo.

#include <QPointer>
#include <functional>
#include <map>
#include <vector>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"
#include "geryon/edit/evidence.hh"
#include "geryon/program/address.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/editor_tab.hh"

class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QTableView;
class QToolButton;

namespace geryon::changeset {
class TypeSession;
struct ChangeSet;
struct RowSelection;
struct EditorRow;
}  // namespace geryon::changeset
namespace geryon::edit {
class Editor;
}
namespace geryon::program {
class DataTypeManager;
}
namespace geryon::settings {
class Store;
}

class QAction;

namespace geryon::ui {

class ArchiveDocument;
class ProgramDocument;
class TypeTableModel;

class TypeEditorTab : public EditorTab {
  Q_OBJECT

 public:
  /// The registered commands it shows as buttons and in its table's menu, by id.
  void set_commands(const std::function<QAction*(const char* id)>& find);
  /// What the type is in: a program or an archive, whichever is set.
  struct Target {
    std::shared_ptr<ProgramDocument> program;
    QPointer<ArchiveDocument> archive;
    [[nodiscard]] edit::Editor* editor() const;
    [[nodiscard]] QString name() const;
    /// Why it can't be changed now; empty if it can.
    [[nodiscard]] QString read_only_reason() const;
    [[nodiscard]] Result<void> apply(const changeset::ChangeSet& changes,
                                     const std::function<const program::DataTypeManager*(const std::string&)>& sources) const;
    [[nodiscard]] bool same(const Target& other) const { return program == other.program && archive == other.archive; }
  };
  /// A field renamed: where it was before (a union's by ordinal), its old name ("" for
  /// none) and its new one.
  struct FieldRename {
    int offset = 0;
    int ordinal = 0;
    QString from, to;
  };
  /// The fields a step renamed in a composite: each member of `after` matched to one of `before` by
  /// its record, else by offset and length (a union's: ordinal), whose name differs.
  [[nodiscard]] static std::vector<FieldRename> renamed_fields(const std::vector<program::TypeComponent>& before, const std::vector<program::TypeComponent>& after,
                                                               bool is_union);

  TypeEditorTab(Target target, std::unique_ptr<changeset::TypeSession> session, settings::Store& store, QWidget* parent = nullptr);
  ~TypeEditorTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] bool unsaved() const override { return has_changes(); }
  [[nodiscard]] Kind kind() const override { return Kind::Other; }
  [[nodiscard]] std::string_view glyph() const override { return "braces"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override;
  /// The table; a new type's name first.
  void focus_view() override;

  [[nodiscard]] const Target& target() const { return target_; }
  /// The edited type's id in the target; none for a new one not yet applied.
  [[nodiscard]] std::optional<std::int64_t> original() const;
  /// Its path in the target (or the new one's).
  [[nodiscard]] std::string path() const;
  [[nodiscard]] bool has_changes() const;
  /// The host's other type managers, for types brought in from them.
  void set_type_sources(std::function<const program::DataTypeManager*(const std::string&)> sources);
  /// The open programs, for an archive's type's evidence: those holding it are offered.
  using ProgramList = std::function<std::vector<std::shared_ptr<ProgramDocument>>()>;
  void set_evidence_programs(ProgramList programs);
  /// The evidence view shown, with what Auto Create Structure traced beside its search.
  void show_auto_create_evidence(std::vector<edit::TypeAccess> accesses);

  // The editor's commands (Ghidra's editor actions), on the selection.
  void apply();
  void undo();
  void redo();
  void insert_undefined();
  void move_up();
  void move_down();
  void clear();
  void duplicate();
  void duplicate_multiple();
  void remove();
  void create_pointer();
  void create_array();
  void unpackage();
  void create_structure();
  void edit_field();
  void toggle_hex();
  void next_defined();
  void previous_defined();
  void jump_to_offset();
  void cycle(int group);  ///< 0 byte..qword, 1 float..longdouble, 2 char, string, unicode
  void edit_component();
  void add_bitfield();
  void edit_bitfield();
  void reload();
  /// Default Settings on a field: a program's type's member's default settings, staged as
  /// an edit of the copy.
  void field_settings();
  /// The current row's structure, union or array shown in place under it, or hidden.
  void expand();
  void collapse();
  /// Make a Private Copy Here: the shared structure or union of the current row, or of the
  /// row the current one is under.
  void private_copy();
  /// Split into a Union of Variants on the selected fields.
  void split_union();
  /// A shown row's expansion toggled.
  void toggle_row(int shown);
  /// The edited type's member holding an offset made the current row (Retype Field's offer).
  void show_offset(int offset);
  /// The target changed (an edit, undo or redo there): reloaded with nothing staged, else Reload
  /// or Keep Mine offered.
  void target_changed();
  /// Asks to apply or drop staged edits; false if the person canceled.
  [[nodiscard]] bool settle();
  /// The evidence view shown or hidden.
  void toggle_evidence();
  /// What the evidence view shows: the accesses, whose (1 the search, 2 Auto Create's, 3 both),
  /// read against the staged type; and whether the search is still decompiling.
  [[nodiscard]] const std::vector<edit::TypeAccess>& evidence_accesses() const { return shown_accesses_; }
  [[nodiscard]] const std::vector<int>& evidence_origin() const { return shown_origin_; }
  [[nodiscard]] const edit::EvidenceReading& evidence_reading() const { return reading_; }
  [[nodiscard]] bool evidence_running() const;
  /// The current row's suggested field staged, or every suggestion that fits.
  void take_suggestion();
  void take_all_suggestions();

  /// Ask AI: asks the window to run it on this type.
  void ask_ai();
  /// What Ask AI sends: the type as staged here and the evidence view's findings; why
  /// not, while there's nothing to send (the search hasn't settled, or isn't shown).
  [[nodiscard]] Result<AiTypeSubject> ai_subject();
  /// AI proposals accepted in review staged here, each a step of the editor's undo: how
  /// many were; an error if none could be.
  [[nodiscard]] Result<int> stage_proposals(const std::vector<ai::Proposal>& proposals);
  /// Ask AI shown in the evidence view while the AI's on.
  void set_ai_available(bool on);

 Q_SIGNALS:
  /// Ask AI on this type.
  void ai_requested();
  /// A type to open an editor of (Edit Component), by its path in the target.
  void edit_type_requested(const QString& path);
  /// After Apply, the type's path in the target.
  void applied(const QString& path);
  /// After an Apply that renamed fields: the type's id in the target, and the renames.
  void fields_renamed(qint64 type, const std::vector<geryon::ui::TypeEditorTab::FieldRename>& renames);
  /// Something to say in the window's status bar too.
  void message(const QString& text);
  /// An access in the evidence view to go to: its function's decompiler at the address.
  void open_location(geryon::ui::ProgramDocument* program, geryon::program::Address function, geryon::program::Address at);

 private:
  class Focus;
  void build();
  void refresh();
  void refresh_header();
  /// Why one of the commands can't be used where the selection is; empty where it can.
  [[nodiscard]] QString why_not(std::string_view id) const;
  [[nodiscard]] bool no_fields() const;
  /// What a type without a field has in the place of its rows and its map.
  void show_empty();
  void say(const QString& text, bool error = false);
  void act(const std::function<Result<changeset::RowSelection>()>& action);
  void act_void(const std::function<Result<void>()>& action);
  /// Selects rows of the level the selection is in (the edited type, or one expanded in place).
  void select(const changeset::RowSelection& rows);
  /// The selected rows of the current row's level, as that level's structure numbers them.
  [[nodiscard]] changeset::RowSelection selection() const;
  [[nodiscard]] int current_row() const;
  /// The model's level the current row is in.
  [[nodiscard]] int level() const;
  [[nodiscard]] const std::vector<changeset::EditorRow>& level_rows() const;
  /// Whether the current row is an array's element (or the row for the rest of them).
  [[nodiscard]] bool on_element() const;
  /// The row a private copy would retype: its level's key and the row, from the current row.
  [[nodiscard]] std::optional<std::pair<std::string, int>> copy_target() const;
  /// The shared bar: where else the structure or union at hand is used.
  void update_shared();
  /// The types of the target holding a type of it, by name.
  [[nodiscard]] QStringList holders_of(std::int64_t original, std::optional<std::int64_t> except);
  void show_bar(const QString& text, bool deleted);
  [[nodiscard]] std::string target_fingerprint() const;
  void open_session(std::unique_ptr<changeset::TypeSession> session);
  /// A type of no fixed length's bytes, at most `max`, for the member at `at` (its offset as shown).
  [[nodiscard]] std::optional<int> ask_length(const QString& name, int max, const QString& at);
  /// Apply's review: the type before and after, what it touches; false if canceled.
  [[nodiscard]] bool review();
  void type_over_range(int first, int bytes, const QString& typed);
  void resize_member(int row, int bytes);
  [[nodiscard]] QStringList type_names() const;
  void bitfield(bool editing);
  /// The C view's text into the staged edits; false if it can't be read.
  bool take_c();
  // The evidence view.
  /// The type's id in a program, for an archive's type by its universal id.
  [[nodiscard]] std::optional<std::int64_t> evidence_type(ProgramDocument& program) const;
  /// The search made again: for the target program, or the program chosen for an archive.
  void start_evidence();
  /// What's found read against the staged type, into the table, the map and the pane; true if
  /// the table's rows change with it (a suggestion came or went).
  bool update_evidence();
  void show_map();
  /// The search moved on: the view follows, the rows kept if the suggestions didn't change.
  void evidence_changed();
  void evidence_filter();
  void read_values();
  void pick_instances();
  void take_suggestion_at(int index);

  Target target_;
  std::unique_ptr<changeset::TypeSession> session_;
  settings::Store& store_;
  std::function<const program::DataTypeManager*(const std::string&)> sources_;
  TypeTableModel* model_ = nullptr;
  class LayoutMap* map_ = nullptr;
  QToolButton* map_toggle_ = nullptr;
  class CView* c_view_ = nullptr;
  QToolButton* c_toggle_ = nullptr;
  QToolButton* evidence_toggle_ = nullptr;
  class EvidencePane* evidence_ = nullptr;
  class EvidenceSearch* search_ = nullptr;
  ProgramList evidence_programs_;
  std::vector<std::shared_ptr<ProgramDocument>> evidence_candidates_;  ///< an archive's: the programs holding it
  int evidence_program_ = 0;
  std::vector<edit::TypeAccess> auto_accesses_;  ///< Auto Create's trace
  std::vector<edit::TypeAccess> shown_accesses_;
  std::vector<int> shown_origin_;
  edit::EvidenceReading reading_;
  std::vector<program::Address> chosen_instances_;  ///< the Values tab's, none for the first ones
  bool evidence_quiet_ = false;  ///< the toggle set without remembering it
  QTableView* table_ = nullptr;
  int column_ = 2;  ///< the current cell's: its type at first
  class OverRows* no_fields_ = nullptr;
  QLabel* kind_ = nullptr;
  /// Says why a name or a size typed can't be, at its field and below.
  void refuse(const QString& why);
  bool closing_ = false, asked_ = false, dropped_ = false;  ///< Apply asked for by closing: its review shown, and said no to
  QWidget* tools_ = nullptr;  ///< the table's acts, as buttons
  QLineEdit* name_ = nullptr;
  QLabel* category_ = nullptr;
  QLineEdit* description_ = nullptr;
  QLineEdit* size_ = nullptr;
  QComboBox* align_ = nullptr;
  QSpinBox* align_value_ = nullptr;
  QComboBox* pack_ = nullptr;
  QSpinBox* pack_value_ = nullptr;
  QLabel* actual_ = nullptr;
  QLabel* status_ = nullptr;
  QFrame* bar_ = nullptr;
  QLabel* bar_text_ = nullptr;
  QPushButton* bar_keep_ = nullptr;
  QFrame* shared_bar_ = nullptr;
  QLabel* shared_text_ = nullptr;
  QPushButton* shared_copy_ = nullptr;
  std::map<std::int64_t, QStringList> holders_;  ///< holders_of, until the target changes
  QPushButton* apply_button_ = nullptr;
  QToolButton* undo_button_ = nullptr;
  QToolButton* redo_button_ = nullptr;
  std::string seen_;  ///< the target's type as the session was opened on it
  std::string level_key_;  ///< the level the selection is in: "" for the edited type
  /// When each type of the target the copy came with last changed, as it came.
  std::map<std::int64_t, std::int64_t> seen_times_;
  bool keep_mine_ = false;
  bool hex_ = true;
  int last_elements_ = 1, last_duplicates_ = 1;
};

}  // namespace geryon::ui
