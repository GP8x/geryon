#pragma once

// An enum editor: one tab an enum, beside the structure editors. Its values
// are edited in a copy (changeset::EnumSession) with an undo of its own, its C beside it,
// until Apply replaces the enum whole as Ghidra's editor does.

#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "geryon/ui/ai_work.hh"
#include "geryon/ui/editor_tab.hh"
#include "geryon/ui/type_editor_tab.hh"

class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPushButton;
class QSortFilterProxyModel;
class QTableView;
class QToolButton;

namespace geryon::changeset {
class EnumSession;
}
namespace geryon::settings {
class Store;
}

class QAction;

namespace geryon::ui {

class EmptyState;

class CView;
class EnumTableModel;

class EnumEditorTab : public EditorTab {
  Q_OBJECT

 public:
  /// The registered commands it shows as buttons and in its table's menu, by id.
  void set_commands(const std::function<QAction*(const char* id)>& find);
  using Target = TypeEditorTab::Target;

  EnumEditorTab(Target target, std::unique_ptr<changeset::EnumSession> session, settings::Store& store, QWidget* parent = nullptr);
  ~EnumEditorTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] bool unsaved() const override { return has_changes(); }
  [[nodiscard]] Kind kind() const override { return Kind::Other; }
  [[nodiscard]] std::string_view glyph() const override { return "list-ordered"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override;
  /// The table; a new enum's name first.
  void focus_view() override;

  [[nodiscard]] const Target& target() const { return target_; }
  /// The enum's id in the target; none for a new one not yet applied.
  [[nodiscard]] std::optional<std::int64_t> original() const;
  [[nodiscard]] std::string path() const;
  [[nodiscard]] bool has_changes() const;
  [[nodiscard]] changeset::EnumSession* session() const { return session_.get(); }

  // The editor's commands (EnumEditorProvider's actions).
  void apply();
  void undo();
  void redo();
  /// Add Enum Value: after the selected one, its name being edited.
  void add_value();
  /// Delete Enum Value: the selected ones.
  void delete_values();
  void toggle_hex();
  /// Starts editing the current value's cell (F2 in Ghidra's table).
  void edit_value();
  void reload();
  /// Show in Data Types.
  void show_in_manager();
  /// The target changed (an edit, undo or redo there): reloaded with nothing staged, else Reload
  /// or Keep Mine offered.
  void target_changed();
  /// The evidence view: the constants the code compares, assigns and switches on.
  void set_evidence_programs(TypeEditorTab::ProgramList programs);
  void toggle_evidence();
  /// What the evidence view shows: the constants' uses, the values seen it doesn't have, and
  /// whether the search is still decompiling; one of those values added.
  [[nodiscard]] const std::vector<edit::TypeAccess>& evidence_accesses() const { return shown_accesses_; }
  [[nodiscard]] const std::vector<edit::EnumSuggestion>& evidence_values() const { return seen_values_; }
  [[nodiscard]] bool evidence_running() const;
  void take_value(int index);
  /// Asks to apply or drop the edits; false if the person canceled.
  [[nodiscard]] bool settle();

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
  void applied(const QString& path);
  void message(const QString& text);
  /// A use in the evidence view to go to: its function's decompiler at the address.
  void open_location(geryon::ui::ProgramDocument* program, geryon::program::Address function, geryon::program::Address at);
  /// Show in Data Types: the enum's path in its program or archive.
  void show_type_requested(const QString& path);

 private:
  void build();
  void refresh();
  void refresh_header();
  void say(const QString& text, bool error = false);
  /// An edit of the session; the row of `focus` (a value's name) kept selected after it.
  /// False where it was refused, which the status line says.
  bool act(const std::function<Result<void>()>& action, const std::optional<std::string>& focus = std::nullopt);
  [[nodiscard]] std::vector<int> selected() const;
  void select_name(const std::string& name);
  void show_bar(const QString& text, bool deleted);
  [[nodiscard]] std::string target_fingerprint() const;
  void open_session(std::unique_ptr<changeset::EnumSession> session);
  [[nodiscard]] bool review();
  /// resolveEquateConflicts: false if canceled; `remove` set if the equates go.
  [[nodiscard]] bool equate_conflicts(bool& remove);
  /// Why the enum can't take a name another type of its category has; empty if it can.
  [[nodiscard]] QString name_taken(const std::string& name) const;
  bool take_c();
  /// stopCellEditing: a value being typed in the table taken first.
  void stop_editing();
  void start_evidence();
  void update_evidence();
  void take_all_values();

  Target target_;
  std::unique_ptr<changeset::EnumSession> session_;
  settings::Store& store_;
  EnumTableModel* model_ = nullptr;
  std::function<void()> stop_editing_;
  QSortFilterProxyModel* sorted_ = nullptr;
  QTableView* table_ = nullptr;
  int column_ = 0;  ///< the current cell's
  CView* c_view_ = nullptr;
  QToolButton* c_toggle_ = nullptr;
  QToolButton* evidence_toggle_ = nullptr;
  class EvidencePane* evidence_ = nullptr;
  class EvidenceSearch* search_ = nullptr;
  TypeEditorTab::ProgramList evidence_programs_;
  std::vector<std::shared_ptr<ProgramDocument>> evidence_candidates_;
  int evidence_program_ = 0;
  std::vector<edit::TypeAccess> shown_accesses_;
  std::vector<edit::EnumSuggestion> seen_values_;
  bool evidence_quiet_ = false;
  QLabel* kind_ = nullptr;
  bool closing_ = false, asked_ = false, dropped_ = false;  ///< Apply asked for by closing: its review shown, and said no to
  QWidget* tools_ = nullptr;  ///< the table's acts, as buttons
  EmptyState* no_values_ = nullptr;
  QLineEdit* name_ = nullptr;
  QLabel* category_ = nullptr;
  QLineEdit* description_ = nullptr;
  QComboBox* size_ = nullptr;
  QLabel* signedness_ = nullptr;
  QLabel* status_ = nullptr;
  QFrame* bar_ = nullptr;
  QLabel* bar_text_ = nullptr;
  QPushButton* bar_keep_ = nullptr;
  QPushButton* apply_button_ = nullptr;
  QToolButton* undo_button_ = nullptr;
  QToolButton* redo_button_ = nullptr;
  std::string seen_;  ///< the target's enum as the session was opened on it
  bool keep_mine_ = false;
  bool hex_ = true;
};

}  // namespace geryon::ui
