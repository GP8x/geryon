#pragma once

#include <QMainWindow>
#include <QPointer>
#include <array>
#include <cstdint>
#include <QStringList>
#include <map>
#include <memory>
#include <set>

#include <filesystem>
#include <functional>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/ui/item_menu.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/diff/program_diff.hh"
#include "geryon/graph/digraph.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/type_editor_tab.hh"
#include "geryon/ui/welcome_page.hh"

namespace geryon::changeset {
class EnumSession;
}

class QAction;
class QGridLayout;
class QJsonObject;
class QLabel;
class QLineEdit;
class QMenu;
class QMenuBar;
class QToolBar;
class QToolButton;
class QVBoxLayout;
class QWidgetAction;
class QTimer;

namespace ads {
class CDockManager;
class CDockWidget;
class CFloatingDockContainer;
}  // namespace ads

namespace geryon::graph {
struct AttributedGraph;
}
namespace geryon::decomp {
enum class PcodeGraphKind;
}
namespace geryon::program {
struct SourceFile;
}

namespace geryon::fallback {
struct GhidraScript;
}

namespace geryon::project {
struct Locator;
}

namespace geryon::ui {

class CommandRegistry;
class AnalysisCommands;
class FidCommands;
class FidTab;
class ProgramDocument;
class ProgramSummaryTab;
class ProgressJob;
struct ProgressEnd;
class ContainerTab;
class AiCommands;
class EditCommands;
class EditorArea;
enum class DropZone;
class FallbackJobs;
class KeymapManager;
class LayoutManager;
class ListingView;
struct ListingContext;
class ProgramPanels;
struct SourceIndex;
class PythonPanel;
class ScriptOutputPanel;
class ScriptManagerPanel;
class CodeEditorTab;
class TasksPanel;
class AnalysisPill;
class AssistantPill;
class KeyCaps;
class GoToPopup;
class TasksChip;
class StatusSegment;
class SettingsWindow;
class BriefTab;
class DecompilerTab;
class FunctionGraphTab;
class HexTab;
class CallGraphTab;
class ProgramCallGraphTab;
class DataGraphTab;
class PcodeGraphTab;
class GraphTab;
class EditorTab;
class ProgramTab;
struct DecompilerContext;
class ProjectPanel;
class ProjectSession;
class Workspace;

/// Where a program opens: as windows.open_programs_in says, the other way, or in a tab or
/// a new window whatever it says.
enum class OpenIn { Default, Other, Tab, NewWindow };

/// The Graph menu's graphs (ProgramGraphPlugin's).
enum class ProgramGraphKind { BlockFlow, CodeFlow, Calls, DataBoth, DataTo, DataFrom };

/// The panels a saved layout (MainWindow::dock_state) has open, by their ids.
[[nodiscard]] QStringList open_in_layout(const QByteArray& docks);

/// A window's shell: a header bar (back/forward, the omnibox, settings), the icon rail, Qt-ADS
/// docking around the tab groups and the status bar. Panels register themselves with add_panel();
/// the rail toggles them. Every action is a command (commands()), keyed by the keymap and listed in
/// the command palette. Windows are equal and share a Workspace; the first one made owns it, and
/// with it the others, for good.
class MainWindow : public QMainWindow {
  Q_OBJECT

 public:
  /// The first window, and its Workspace. `config_dir` is Geryon's configuration directory
  /// (keymaps, keybindings.toml).
  MainWindow(settings::Store& store, const std::filesystem::path& config_dir, RecentProjectsService recent,
             QWidget* parent = nullptr);
  ~MainWindow() override;

  enum class PanelArea { Left, Bottom, Right };
  /// Adds a panel to a dock area, with a command that shows it (view.panel.<id>, or `command`)
  /// and can be its rail button, showing `icon_name`. A panel at the right is a sidebar: its own
  /// area, 400 pixels wide when first opened.
  ads::CDockWidget* add_panel(const QString& id, const QString& title, std::string_view icon_name, QWidget* content,
                              PanelArea area = PanelArea::Left, const QString& command = {});
  /// A panel's command, by the panel's id (or one it had: the AI's old panels are the Assistant).
  [[nodiscard]] QAction* panel_command(const QString& id) const;

  [[nodiscard]] ads::CDockManager* dock_manager() const { return docks_; }
  /// A panel's command: as ui.panel_command says, open and focus it, or hide it when it
  /// has the focus (or whenever, with toggle).
  void panel_pressed(ads::CDockWidget* dock);
  /// view.focus_last (Ctrl+F6, Ghidra's Go To Last Active Component): back to the panel or tab
  /// the focus was in before the one it's in. False where there's none.
  bool focus_last();
  [[nodiscard]] CommandRegistry& commands() const { return *commands_; }
  [[nodiscard]] settings::Store& store() const { return store_; }
  [[nodiscard]] KeymapManager& keymaps() const { return *keymaps_; }
  [[nodiscard]] LayoutManager& layouts() const;
  [[nodiscard]] Workspace& workspace() const { return *workspace_; }
  [[nodiscard]] EditorArea& editor() const { return *editor_; }
  /// The box in the top bar and its list, which is the command palette too.
  [[nodiscard]] GoToPopup& go_to_anything() const { return *go_to_; }
  [[nodiscard]] ProjectSession& session() const { return *session_; }
  [[nodiscard]] ProjectPanel& project_panel() const { return *project_panel_; }
  [[nodiscard]] WelcomePage& welcome() const { return *welcome_; }
  [[nodiscard]] FallbackJobs& jobs() const { return *jobs_; }
  [[nodiscard]] ProgramPanels& program_panels() const { return *panels_; }

  /// Builds the menu bar, the header's command buttons, the rail and the status bar from the
  /// ui.* settings. Runs again when they change; call after registering commands.
  void rebuild_shell();
  /// Trusted scripts that ask for a menu, a key or a toolbar button get them: commands
  /// of their own, "script.<…>", the keymap's say over their keys before their own. Extensions'
  /// actions are commands too, "extension.<module>.<function>", in the menu and on the
  /// key they ask for, and in the listing's or the decompiler's right-click menu.
  void place_scripts();
  /// The favorite types: a Define command each (data.define.<path>), placed again when
  /// data_types.favorites changes.
  void place_favorites();
  /// The AI's commands show while the master switch is on, and are hidden while it's off.
  void update_ai_visibility();
  /// The extensions' actions the listing's or the decompiler's right-click menu ends with.
  [[nodiscard]] QList<QAction*> context_actions(const QString& context) const;

  /// What app.settings (the header's gear, Ctrl+,) opens; the app supplies the editor.
  void set_settings_handler(std::function<SettingsWindow*()> handler) { settings_handler_ = std::move(handler); }
  /// Settings at a page ("keys.keymap").
  void show_settings_page(const QString& page);
  /// Run AI Action on Functions…, at an action where one is named ("name").
  /// A program's project notes as a tab, the one there is or a new one.
  class NotesTab* open_notes(const QString& program);
  /// A tab of the AI's: registered so it closes when the AI goes off.
  void hold_ai_tab(EditorTab* tab, std::string id);
  /// Review as a tab, the one there is or a new one.
  class ReviewTab* open_review_tab();
  /// The AI's batch dialog; `functions` (entries) chosen already, as from a table.
  void open_ai_batch(const QString& action = {}, std::vector<std::string> functions = {});
  /// A program's brief as a tab, the one there already if it's open.
  BriefTab* open_brief(const QString& program);
  /// Settings at Your changes: "mine", "project" or "both".
  void show_settings_changes(const QString& view);
  /// What About Geryon's Copy for a Bug Report adds to its text (the doctor's checks).
  void set_about_extra(std::function<QString()> more) { about_extra_ = std::move(more); }
  /// Opens Settings on the keys starting with `key`.
  void show_setting(const QString& key);
  /// Settings at the listing fields' options for the field under the cursor, editable for its
  /// program (Field Settings…).
  void open_field_settings();
  /// A legacy Ghidra script run on the program in front, as EditCommands runs it.
  bool run_ghidra_script(const fallback::GhidraScript& script);
  /// Program Diff of a program against a version of it a save kept.
  void diff_against_backup(const std::shared_ptr<ProgramDocument>& document, int version);
  /// An AI run's answer, shown in the AI panel.
  void reveal_ai_answer(int id);
  /// Range stepping in the listing in front: to the next or previous range of the
  /// selection ("selection"), the highlight or any overlay layer, by its id, as
  /// navigation.range_ends and navigation.wrap say. False, with the reason in the status bar,
  /// where it didn't move.
  bool step_range(const std::string& layer, bool forward);
  /// Following an external from a listing, as navigation.external says, or `mode`: its
  /// linkage (a pointer or thunk here) or its library's program, opened in a tab of its own; ask
  /// offers both in a menu, which `chooser` answers for tests (the index, -1 for none). False,
  /// with why in the status bar, where it went nowhere.
  bool follow_external(ListingView* view, program::Address external, std::optional<std::string> mode = std::nullopt);
  void set_external_chooser(std::function<int(const QStringList&)> chooser) { external_chooser_ = std::move(chooser); }
  /// Follows a comment annotation's target: "url:<url>", asked first where
  /// navigation.annotations.confirm_urls says, then the browser; "program:<path>[@<symbol>]", the
  /// project's program in a tab of its own, at the symbol. False if nothing was opened.
  bool follow_annotation(const QString& target);
  /// For tests: what asks about a URL (true to open it), and what opens one, in place of the
  /// question and the browser.
  void set_url_hooks(std::function<bool(const QString&)> ask, std::function<bool(const QString&)> open) {
    url_asker_ = std::move(ask);
    url_opener_ = std::move(open);
  }

  /// The import dialog for the open project, with these files and folder filled in.
  void import_files(const QString& folder = {}, const QStringList& files = {});
  /// Add to Program: a file loaded into the program in front, after asking which.
  void add_to_program(const QString& file = {});
  /// Load Libraries for the program in front: the sheet, then its libraries loaded and saved,
  /// the program linked to them as one step of undo and left unsaved, as Ghidra leaves it.
  void load_libraries();
  /// The same without the sheet: with `options` (the plan's when empty); "" or why not.
  QString load_libraries_with(const std::shared_ptr<ProgramDocument>& document, std::optional<std::vector<loaders::Option>> options);
  /// Load Libraries for programs of the project (the project panel's): each read, open or
  /// not, then one sheet over them all; those not open in a tab are saved after.
  void load_libraries_for(const QStringList& paths);
  /// For tests: Load Libraries shows no results box.
  void set_quiet_load_libraries(bool quiet) { quiet_load_libraries_ = quiet; }
  /// Parse C Source: the dialog, for the program in front if there is one.
  void parse_c_source();
  /// Shows a text file read-only at a line, in a tab of its own (one a file).
  void open_text_file(const std::filesystem::path& file, int line);
  /// A container's files in a tab: `where` a file on disk or an FSRL, `path` a folder in
  /// it; the tab already showing it brought to the front.
  ContainerTab* open_container(const QString& where, const QString& path = {});
  /// A Function ID database in a tab, one already open brought to the front.
  FidTab* open_fid(const std::filesystem::path& file);
  /// A file in the built-in editor, at a line: its tab if it has one. `parse_again`: a
  /// header a parse read, with Save and Parse Again.
  CodeEditorTab* open_code_editor(const std::filesystem::path& file, int line, std::function<void()> parse_again = {});
  /// Open Source: a program's source file at a line, read where its transforms say, in
  /// Geryon's source tab linked to the program's listing (or the editor, sources.viewer).
  void open_source(const std::shared_ptr<ProgramDocument>& document, const program::SourceFile& file, int line);
  /// The Program Summary of a program, in a tab.
  ProgramSummaryTab* open_summary(const std::shared_ptr<ProgramDocument>& document);
  /// Rename Symbol on a program graph's vertex: the symbol at its address renamed (a label
  /// made where there's none), `name` instead of asking. An error, or empty.
  QString rename_graph_symbol(class GraphTab* tab, const std::shared_ptr<ProgramDocument>& doc, graph::Vertex drawn, QString name = {});
  /// The Source Map entry at the listing's cursor opened (a pick list where there are several).
  void open_source_at_cursor();
  /// Find in Sources: where the name at the cursor is defined, in the sources.roots folders. The
  /// folders are read on a worker, a row in the task list with Stop; the Search panel shows what
  /// was found when it's done. A new search stops the one under way.
  void find_in_sources();
  /// A structure's, union's or enum's editor tab, one a type: of the program or archive given.
  void open_type_editor(class ProgramDocument* program, class ArchiveDocument* archive, std::int64_t id);
  /// An editor of a new type, "struct", "union" or "enum", in a category of the program or archive.
  void new_type_editor(class ProgramDocument* program, class ArchiveDocument* archive, const QString& kind, const QString& category);
  /// Two types side by side in a Compare tab, one tab a pair.
  void open_type_compare(class ProgramDocument* left_program, class ArchiveDocument* left_archive, std::int64_t left_id, class ProgramDocument* right_program,
                         class ArchiveDocument* right_archive, std::int64_t right_id);
  /// The Duplicates view of a program's or archive's types under a category, one tab each.
  void open_duplicates(class ProgramDocument* program, class ArchiveDocument* archive, const QString& category);
  /// Compare Functions…: the function at the cursor against one chosen from any open program.
  void compare_with();
  /// A Compare tab of two functions; its tab, for tests.
  class CompareTab* open_compare(std::shared_ptr<ProgramDocument> a, program::Address fa, std::shared_ptr<ProgramDocument> b, program::Address fb);
  /// Diff Against…: the listing's program diffed against what the dialog chooses, `chosen`
  /// (a project path) chosen in it at first where given.
  void diff_against(const QString& chosen = {});
  /// A Program Diff of `a` against `b`, in a Diff tab and the Differences panel, diffed in the
  /// background. None unless both programs are loaded.
  class ProgramDiffTab* open_diff(std::shared_ptr<ProgramDocument> a, std::shared_ptr<ProgramDocument> b, diff::DiffAlign align, std::vector<diff::DiffKind> kinds);
  [[nodiscard]] class DifferencesPanel* differences() const { return differences_; }
  /// Match Programs…: the listing's program matched with another open one, in a Matches tab.
  void match_programs();
  class MatchesTab* open_matches(std::shared_ptr<ProgramDocument> a, std::shared_ptr<ProgramDocument> b);
  /// The copies of a type whose fields were renamed, offered in the bar above the editors,
  /// renamed at once or left, by data_types.rename_in_copies.
  void offer_rename_in_copies(const TypeEditorTab::Target& where, std::int64_t type, const std::vector<TypeEditorTab::FieldRename>& renames);
  /// The bar offering a rename in a type's copies.
  [[nodiscard]] class CopiesBar* copies_bar() const { return copies_bar_; }
  /// A bar under the editors (live vtable sync's): what's in them doesn't move as it comes and goes.
  void add_editor_bar(QWidget* bar);
  /// A type's AI proposals staged in its editor, opened if it isn't: how many staged.
  [[nodiscard]] Result<int> stage_type_proposals(const ReviewRun::TypeTarget& target, const std::vector<ai::Proposal>& proposals);
  /// Ask AI on the type of an editor: its evidence to the model, the answer to review.
  void ask_ai_on_type(class EditorTab* tab);
  /// The enum editor open on a type, if one is.
  [[nodiscard]] class EnumEditorTab* enum_editor_for(class ProgramDocument* program, class ArchiveDocument* archive, std::int64_t id) const;
  /// The type editor tab with the focus, else the one in front.
  [[nodiscard]] class TypeEditorTab* current_type_editor() const;
  /// The structure or union editor open on a type, if one is.
  [[nodiscard]] class TypeEditorTab* type_editor_for(class ProgramDocument* program, class ArchiveDocument* archive, std::int64_t id) const;
  /// An evidence view's access: the program's listing at it, its decompiler beside.
  void show_evidence_location(class ProgramDocument* program, geryon::program::Address function, geryon::program::Address at);
  [[nodiscard]] class EnumEditorTab* current_enum_editor() const;
  /// The Parse C Source dialog, while it's open.
  [[nodiscard]] class ParseCDialog* parse_c_dialog() const;

  /// Where the session is kept: the open project's sidecar, else the user's state
  /// directory.
  [[nodiscard]] std::filesystem::path layout_file() const;
  void save_layout();
  /// Restores the session saved for the open project (or the user's); false if none.
  bool restore_layout();
  /// The docks' state, and going back to one, with the window's place and its tab groups.
  [[nodiscard]] QByteArray dock_state() const;
  bool restore_state(const QByteArray& geometry, const QByteArray& docks, const QJsonObject& tabs);
  /// Lays the docks out as another window has them.
  void copy_docks(const MainWindow& other);
  /// Reset Layout: the docks and panels as a new window has them; the window's place, its
  /// open programs and its editor tabs stay as they are.
  void reset_layout();
  /// The window's layouts, switched in its title bar. Code: the panels and editors as you
  /// arrange them. AI: the threads at the left, the conversation wide beside them, the code at
  /// the right (the decompiler, the graph and the listing in one group) following the run, its
  /// changes under it. Each keeps its own docks and tab groups, with the project's session.
  enum class WindowLayout : std::uint8_t { Code, Ai };
  void set_window_layout(WindowLayout to);
  [[nodiscard]] WindowLayout window_layout() const { return window_layout_; }
  /// The AI layout, or back to Code (the Assistant's head button, View ▸ AI Layout).
  void toggle_agent_view();
  [[nodiscard]] bool agent_view() const { return window_layout_ == WindowLayout::Ai; }
  /// The title bar's Code | AI switch: there while the AI is on.
  [[nodiscard]] QWidget* layout_switch() const { return layout_switch_; }
  /// For the session: the layout in use ("code", "ai"), and the other's docks and tab groups as
  /// they were left (none if it was never used).
  [[nodiscard]] QString window_layout_name() const;
  [[nodiscard]] QByteArray other_layout_docks() const;
  [[nodiscard]] QJsonObject other_layout_tabs() const;
  /// Back with the session: the layout it was left in, and the other's state.
  void restore_window_layouts(const QString& current, const QByteArray& other_docks, const QJsonObject& other_tabs);
  /// Puts a floating panel back where it was docked: beside a panel it shared an area with, else
  /// on the side of the window it was on, else where its side's panels are. It opens as it
  /// was, taking its turn in the left area.
  void dock_panel(ads::CDockWidget* dock);
  /// Every floating panel docked again, the closed ones too.
  void dock_all_panels();

  /// Opens a project or .gar (asking first when Ghidra holds it and project.locked_open is
  /// offer), and remembers it among the recent projects. Problems are shown, not returned.
  bool open_project(const std::filesystem::path& path);
  /// The project open archived to `gar` as it stands on disk. Unless `quiet`, on a worker under a
  /// card that can be hidden, the project's files held meanwhile; a toast (and the task row, once
  /// hidden) says how it went. "" or why it didn't start; `quiet`, here and now: "" or why not.
  QString archive_to(const std::filesystem::path& gar, bool quiet = false);
  /// Whether an archive this window started is being written.
  [[nodiscard]] bool archiving() const;
  /// A Save asked while the project is being archived waits for it: kept, done once the archive
  /// is over, and said in a toast unless `say` is false. False when nothing is being archived
  /// (or the program has nothing to save): save it now.
  bool save_after_archive(const std::shared_ptr<ProgramDocument>& document, bool say = true);
  /// An archive restored as `name` (empty: its own) in `dir` on a worker, under a progress card
  /// without Stop, then opened; "" or why not.
  QString restore_from(const std::filesystem::path& gar, const std::filesystem::path& dir, const std::string& name, bool open = true);
  /// Opens a program of the open project ("/folder/name"), read-only. Unless a new window
  /// is asked for, one that's open already just comes to the front.
  void open_program(const QString& path, OpenIn where = OpenIn::Default);
  /// Whether a tab of this window has a program loaded.
  [[nodiscard]] bool has_program(const QString& path) const;
  /// The listing in front, if a program is.
  [[nodiscard]] ListingView* current_view() const;
  /// The name of the program in front while it is being read; empty when none is.
  [[nodiscard]] QString opening_program() const;
  /// The Edit menu's commands, and where they act.
  [[nodiscard]] EditCommands& edit_commands() const { return *edit_commands_; }
  [[nodiscard]] AnalysisCommands& analysis_commands() const { return *analysis_commands_; }
  /// The AI's commands and panels.
  [[nodiscard]] AiCommands& ai_commands() const { return *ai_commands_; }
  /// The Assistant's pill in the top bar.
  [[nodiscard]] AssistantPill* assistant_pill() const { return assistant_pill_; }
  /// The program in front, if one is.
  [[nodiscard]] std::shared_ptr<ProgramDocument> current_document() const;
  /// Shows an attributed graph in the generic graph tab (Ghidra's default display), styled by
  /// its type: `where` is new, reuse or append, or empty for graph.display.reuse. `activated` is
  /// told the id of a vertex double-clicked. Gives the tab it's in.
  GraphTab* show_graph(std::shared_ptr<const graph::AttributedGraph> g, const QString& where = {}, std::function<void(const QString&)> activated = {});
  /// A Graph menu graph of the program in front (ProgramGraphPlugin), from its selection or
  /// location as Ghidra decides; `model` a subroutine model's name for Calls Using Model.
  void show_program_graph(ProgramGraphKind kind, std::string_view model = {});
  /// A p-code graph in a tab of its own, of the p-code graph in front's function, else
  /// the decompiler's, else the listing's at its cursor, from that one's cursor: `style` its
  /// simplification style, and a slice's varnode by the decompiler's reference. Gives the tab, or
  /// none (and says why) where there's no function. pcode_graph_commands.cc has it.
  PcodeGraphTab* open_pcode_graph(decomp::PcodeGraphKind kind, const std::string& style = "decompile", int varnode_ref = -1, bool forward = true);
  /// The p-code graph the commands act on: the one in front, else the window's first.
  [[nodiscard]] PcodeGraphTab* current_pcode_graph() const;
#ifdef GERYON_SCRIPTING
  /// The Python console.
  [[nodiscard]] PythonPanel* python_panel() const { return python_panel_; }
  /// What script runs print and show.
  [[nodiscard]] ScriptOutputPanel* script_output() const { return script_output_; }
  /// The script manager.
  [[nodiscard]] ScriptManagerPanel* script_manager() const { return script_manager_; }
#endif
  [[nodiscard]] TasksPanel* tasks_panel() const { return tasks_; }
  /// Closes every program tab.
  void close_all_tabs();
  /// Close All Programs: every tab, unsaved programs asked about first; false if that's
  /// declined.
  bool close_all_programs();
  /// Save All: each open program with unsaved work saved. What went wrong, else "".
  QString save_all_programs();
  /// Save As: the program in front, as it is now, saved into the project as `path` (asked
  /// for when empty), which opens in its place; the program itself stays as it was last saved.
  /// What went wrong, else "".
  QString save_program_as(QString path = {});
  /// Go to Program: the open program at `path` (chosen from a list when empty) brought to
  /// the front, in whichever window has it.
  bool go_to_program(QString path = {});
  [[nodiscard]] QToolBar* rail() const { return rail_; }
  /// A panel's bar, out of its layout to ride in its area's title bar (none if bar_layout() made
  /// no first row for it); and a look at the docks for where each goes, soon.
  [[nodiscard]] QWidget* panel_header(ads::CDockWidget* dock);
  void schedule_panel_headers();
  /// The menus, in the top bar beside Go to anything.
  [[nodiscard]] QMenuBar* menu_bar() const { return menu_bar_; }
  /// Says something that happened, or why something didn't: a toast, with nothing to decide.
  /// (notify() says it with an action or Undo, notify_failure() what failed and why.)
  void say(const QString& text);
  /// What can't be done here, and why: a warning's notice, kept nowhere ("Couldn't <act>: <why>"
  /// for an error).
  void refuse(const QString& why);
  void refuse(const QString& act, const Error& error);
  /// What was tried and failed ("Couldn't open zoo"): an error's notice, kept in the list of tasks.
  void failed(const QString& what, const Error& error);
  [[nodiscard]] QLineEdit* omnibox() const { return omnibox_; }

  /// The Hex tab following the listing in front, opened beside it if there's none.
  void open_hex();
  [[nodiscard]] HexTab* current_hex() const;

 Q_SIGNALS:
  /// Code or AI, switched.
  void window_layout_changed();

 protected:
  void closeEvent(QCloseEvent* event) override;
  /// Files dropped anywhere on the window: opened or imported as what they are.
  void dragEnterEvent(QDragEnterEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void dropEvent(QDropEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;
  void changeEvent(QEvent* event) override;
  /// None: the rail is always there, and its own menu chooses its panels.
  QMenu* createPopupMenu() override { return nullptr; }

 private:
  QPointer<class ParseCDialog> parse_c_dialog_;
  std::shared_ptr<const struct ImportServices> parse_c_services_;  ///< the dialog's languages
  friend class Workspace;
  friend class EditCommands;  // an upgrade closes what it replaces
  friend class AnalysisCommands;  // Ghidra's part of analysis closes what it changes
  explicit MainWindow(Workspace& workspace);
  MainWindow(Workspace* workspace, bool first, QWidget* parent);

  ProgramTab* add_program_tab(const QString& path);
  /// Makes a tab this window's: it hears of its view and shows it in front.
  void attach(EditorTab* tab);
  [[nodiscard]] FidTab* make_fid_tab(const std::filesystem::path& file);
  void wire(ProgramTab* tab);
  /// postProgramActivated: the program in front, once loaded, is asked about analyzing, once.
  void offer_analysis();
  void detach(EditorTab* tab);
  void close_tab(EditorTab* tab);
  /// Closes a tab as it is: nothing in it applied or saved, nothing asked (its caller has).
  void close_tab_unasked(EditorTab* tab);
  /// The window's decompiler, opening it to the right if it has none.
  void open_decompiler();
  /// The decompiler tab in front (the keyboard's in it, or it's the page on show), or none.
  [[nodiscard]] DecompilerTab* front_decompiler() const;
  /// What its cursor is about: where a name leads, else its line.
  [[nodiscard]] std::optional<program::Address> decompiler_target() const;
  /// The decompiler the commands act on: the one in front, else the window's first.
  [[nodiscard]] DecompilerTab* current_decompiler() const;
  void open_function_options();
  void toggle_decompiler();
  void update_decompiler_toggle();
  /// The function graph: a tab beside the listing in front, following it.
  void open_function_graph();
  /// Ghidra's Ctrl+Space: from the graph to its listing, or from a listing to its graph.
  void toggle_function_graph();
  /// The function graph the commands act on: the one in front, else the window's first.
  [[nodiscard]] FunctionGraphTab* current_function_graph() const;
  /// The call graph explorer: a tab beside the listing in front, following it; and the
  /// program's call graph, clustered. The ones the commands act on: in front, else the first.
  void open_call_graph();
  void open_program_call_graph();
  [[nodiscard]] CallGraphTab* current_call_graph() const;
  [[nodiscard]] ProgramCallGraphTab* current_program_call_graph() const;
  void add_graph_commands();
  /// The Data Graph: a tab beside the listing in front, from the data at its cursor;
  /// and Display as Graph's type graph of what the Data Types panel has selected (`from_panel`, or
  /// it has the focus), else the type editor in front's, else the type of the data at the
  /// listing's cursor, a graph a type. data_graph_commands.cc has them.
  void open_data_graph();
  void open_type_graph(bool from_panel = false);
  [[nodiscard]] DataGraphTab* current_data_graph() const;
  void add_data_graph_commands();
  void attach_data_graph(DataGraphTab* tab);
  /// The p-code graphs' commands, and what a p-code graph tab is told when it joins the window
  /// (pcode_graph_commands.cc).
  void add_pcode_graph_commands();
  void attach_pcode_graph(PcodeGraphTab* tab);
  void apply_go_to_width();
  /// The window's own controls, in place of the system's title bar.
  void build_window_controls();
  /// The rail's right-click menu: every panel there is, ticked while it's on the rail, and
  /// Reset to Default.
  void show_rail_menu(QPoint global);
  /// A panel's command: checkable, checked while it shows, pressed through panel_pressed.
  QAction* panel_action(ads::CDockWidget* dock, const QString& id, const QString& title, std::string_view icon_name, const QString& command = {});
  /// Raises it and puts the keyboard in its first table or control; false where it has none.
  bool focus_panel(ads::CDockWidget* dock);
  /// Where the keys were is gone to another window, and they went to whatever comes next in this
  /// one: to the code, unless that's in a panel or a tab.
  void keep_keys_in_docks();
  /// The focus moved to `now`: the panel or editor tab it's in becomes the newest place.
  void note_focus(QWidget* now);
  struct FocusPlace {
    QPointer<QWidget> place;    ///< a dock widget, or an editor tab's page
    QPointer<QWidget> focused;  ///< what had the focus there last
  };
  std::array<FocusPlace, 2> focus_places_;
  std::function<int(const QStringList&)> external_chooser_;
  std::function<bool(const QString&)> url_asker_;
  std::function<bool(const QString&)> url_opener_;
  /// A library opened to follow an external: where to go once its listing is there.
  struct PendingExternal {
    QString path;
    std::optional<std::string> address;
    std::string name;
  };
  std::optional<PendingExternal> pending_external_;
  /// The library's program open in a tab of its own, at the external's address there, else its name.
  bool open_external_target(const QString& program, const std::optional<std::string>& address, const std::string& name);
  /// Puts a panel on the rail or takes it off: a left panel among ui.rail.panels, the others
  /// (the decompiler among them) among ui.rail.tools.
  void set_on_rail(const QString& id, bool on);
  /// The rail buttons' states: the panel in front, one open elsewhere, a count of news. At most
  /// every 50 ms.
  void schedule_rail_update();
  /// Each area's panel in front: its bar in the area's title bar while there's room (UI's one row
  /// of chrome), else over the panel. Soon after the docks change.
  void sync_panel_headers();
  QTimer* headers_timer_ = nullptr;
  std::map<const ads::CDockWidget*, QPointer<QWidget>> panel_headers_;
  void update_rail();
  QTimer* rail_timer_ = nullptr;
  QWidgetAction* rail_spacer_ = nullptr;  ///< puts the foot's tools at the rail's bottom
  /// The front program's own bookmarks (Notes), counted again only after a change to bookmarks.
  const ProgramDocument* noted_for_ = nullptr;
  bool noted_stale_ = true;
  int noted_ = 0;
  /// Where each panel was last docked, noted as one is about to float: the panels it
  /// shared an area with, and the side of the editors its area was on (an ads::DockWidgetArea).
  struct DockedPlace {
    QStringList siblings;
    int side = 0;
  };
  std::map<QString, DockedPlace> docked_places_;
  void remember_docked_places();
  void dock_floating(ads::CFloatingDockContainer* floating);
  /// A panel put where its side's others are docked, else on that side of the window.
  void place_by_default(ads::CDockWidget* dock);
  /// A docked panel open and in front in its area, taking its turn there if it's a left one.
  void open_docked(ads::CDockWidget* dock);
  QByteArray default_docks_;  ///< the docks as the window was made, for Reset Layout
  WindowLayout window_layout_ = WindowLayout::Code;
  /// Each layout's docks and tab groups as it was left (its tabs by their references this session).
  struct SavedLayout {
    QByteArray docks;
    QByteArray tabs;  ///< JSON
  };
  std::map<WindowLayout, SavedLayout> saved_layouts_;
  QWidget* layout_switch_ = nullptr;
  /// The AI layout made anew: the side panels closed, the threads, the conversation and the
  /// run's changes docked about the code, which is one group.
  void build_ai_layout();
  /// The switch showing the layout in use.
  void sync_layout_switch();
  /// After `docks` was restored: panels newer than it go back by their side's others, closed, and
  /// the sides it had no panel open on are sized when one is next opened there.
  void settle_docks(const QByteArray& docks);
  void update_window_controls();
  void toggle_maximized();
  void show_decompiler_menu(QPoint global, const DecompilerContext& where);
  /// With no tabs left, a window goes, unless it's the only one, which shows Welcome.
  void after_tabs_changed();
  void split_tab(DropZone side);
  void tear_off(EditorTab* tab, QPoint global);
  void show_tab_menu(EditorTab* tab, QPoint global);
  void register_commands();
  void update_marked_status();
  void new_project();
  void choose_project();
  void relocate_project(bool move);
  /// Archive Project: one form (the .gar's name and folder, what it holds, unsaved programs
  /// saved first or left out), then archive_to().
  void archive_project();
  /// Restore Project: one form (the archive, `archive` or the one browsed filled in; the
  /// project's name and folder; what it holds), then the restore on a worker under a card that
  /// can be hidden. The project open stays open; once done, a toast offers to open the new one.
  void restore_project(const QString& archive = {});
  /// Why an archive into `gar` of the project at `project` failed, in plain words, with the
  /// next thing to try.
  [[nodiscard]] ProgressEnd archive_failure(const std::filesystem::path& gar, const project::Locator& project, const QString& project_name, const QString& why);
  /// The archive is over: the project's files let go of, then the saves asked meanwhile.
  void archive_over();
  /// Asks whether to stop the archive under way (in `only`, else in any window) before `doing`
  /// goes on ("Closing the project"), `accept` the button's words; true when none is under way,
  /// or it was stopped and has ended.
  bool let_archive_go(const QString& doing, const QString& accept, const MainWindow* only = nullptr);
  /// An act that would write the project's files, refused while it's being archived: a toast
  /// says so, `act` naming what to do when it's done ("import"). True if refused.
  bool refused_while_archived(const QString& act);
  /// Find in Sources' hits in the Search panel, which opens.
  struct SourceHit;
  void show_source_hits(const QString& name, const std::shared_ptr<const std::vector<SourceHit>>& hits);
  /// The search under way stops, and waits; its row ends saying `why`.
  void stop_source_search(const QString& why);
  void update_title();
  void update_status();
  /// What the start page shows of the project (ui/start.json beside it): when it was opened and
  /// how many programs it holds; a program read, its architecture and format; where work is now.
  void note_project_opened();
  /// A project that sets settings says so, the first time it opens here.
  void tell_project_settings();
  void note_program(const QString& path);
  void note_place();
  /// The start page's Continue: the project, the program, then the place.
  void continue_at(const QString& project, const QString& program, const QString& address);
  /// Files dropped on the start page: a project opens, an archive restores, the rest import.
  void open_dropped(const QStringList& paths);
  /// The listing's commands, and which apply to what's there.
  [[nodiscard]] ItemMenuSource listing_items(const ListingContext& where) const;
  void show_listing_menu(QPoint global, const ListingContext& where);
  void build_top_bar();
  void center_top_bar();
  /// Go to anything's keys at its right end, while it's empty.
  void place_go_to_keys();
  /// The menus' text level with Go to anything's.
  void fit_menu_bar();
  void build_status_bar();
  void apply_theme();

  Workspace* workspace_;
  settings::Store& store_;
  bool decompiler_opened_ = false;  ///< once, so closing it stays closed
  EditorArea::Place decompiler_place_;  ///< where it was when it was last closed, in Code
  /// The tab whose menu is open, else the one in front: what the tab commands act on.
  [[nodiscard]] EditorTab* menu_tab() const;
  QPointer<EditorTab> menu_tab_;
  /// Closes the tabs `which` picks, asking about their saves once.
  void close_tabs(const std::function<bool(EditorTab*)>& which);
  /// The panels there are, as the menus list them: the rail's in its order, "" between two of its
  /// groups; the others by name.
  struct PanelLists {
    std::vector<QString> rail, others;
  };
  [[nodiscard]] PanelLists panel_lists() const;
  [[nodiscard]] QString panel_title(const QString& id) const;
  /// View ▸ Panels: every panel, ticked while it's open.
  void fill_panels_menu(ItemMenu* menu);
  /// A code view's menu on a default name the AI suggests one for: taking it and the rest, first.
  void add_ghost_actions(ItemMenu& menu, const QString& name);
  bool welcome_asked_ = false;      ///< the start page asked for beside what's open
  /// The status bar's left: where `view`'s cursor is, while it's the one in front.
  void show_location(ListingView* view, const QString& address, const QString& field);
  /// The same for whatever's in front now; nothing where no listing is.
  void follow_location();
  void wire_gestures(ListingView* view);
  /// The panels that aren't the AI layout's own, where their kind goes in it.
  void home_ai_panels();
  bool first_;
  CommandRegistry* commands_ = nullptr;
  KeymapManager* keymaps_ = nullptr;
  RecentProjectsService recent_;
  std::function<SettingsWindow*()> settings_handler_;
  std::function<QString()> about_extra_;
  std::function<void()> update_navigation_;  ///< Back/Forward follow the program in front
  ProjectSession* session_ = nullptr;
  bool quiet_load_libraries_ = false;
  FallbackJobs* jobs_ = nullptr;
  ads::CDockWidget* tasks_dock_ = nullptr;
  class DifferencesPanel* differences_ = nullptr;  ///< Program Diff's
  ads::CDockWidget* differences_dock_ = nullptr;
  PythonPanel* python_panel_ = nullptr;
  ads::CDockWidget* python_dock_ = nullptr;
  ScriptOutputPanel* script_output_ = nullptr;
  ScriptManagerPanel* script_manager_ = nullptr;
  ads::CDockWidget* script_manager_dock_ = nullptr;
  /// The commands of placed scripts, with each one's own key and menu path.
  struct PlacedScript {
    QString id, key, menu;
    bool toolbar = false;
    QString context;  ///< an extension's action's: "listing" or "decompiler"
  };
  /// Extensions' actions for a right-click menu, after what it has.
  void add_context_actions(ItemMenu& menu, const QString& context) const;
  bool reload_asked_ = false;  ///< Reload Extensions was asked for: say how it went
  std::vector<PlacedScript> placed_scripts_;
  std::vector<QString> placed_favorites_;
  QWidget* decompiler_scope_ = nullptr;  ///< the decompiler commands' own keys
  void place_script_menus();
  void fill_script_keys();
  TasksPanel* tasks_ = nullptr;
  ads::CDockWidget* script_output_dock_ = nullptr;
  ProjectPanel* project_panel_ = nullptr;
  ads::CDockWidget* project_dock_ = nullptr;
  ProgramPanels* panels_ = nullptr;
  std::vector<std::pair<QString, PanelArea>> panel_areas_;  ///< each panel's own side, by id
  WelcomePage* welcome_ = nullptr;
  EditorArea* editor_ = nullptr;
  class CopiesBar* copies_bar_ = nullptr;
  QVBoxLayout* editor_bars_ = nullptr;  ///< the bars above the editors, and the editors
  EditCommands* edit_commands_ = nullptr;
  AiCommands* ai_commands_ = nullptr;
  AnalysisCommands* analysis_commands_ = nullptr;
  FidCommands* fid_commands_ = nullptr;
  bool closing_tabs_ = false;  ///< close_all_tabs is under way
  /// What the type editors' commands are scoped to before a tab joins them.
  QWidget* type_editor_scope_ = nullptr;
  QWidget* graph_scope_ = nullptr;  ///< graph views' commands, extended to each graph tab
  QWidget* stack_editor_scope_ = nullptr;  ///< the stack editor's commands: their keys, read by the Function dialog
  QWidget* enum_editor_scope_ = nullptr;
  QWidget* code_editor_scope_ = nullptr;
  QWidget* hex_scope_ = nullptr;
  void add_type_editor_commands();
  void watch_type_editor(class TypeEditorTab* tab);
  void watch_enum_editor(class EnumEditorTab* tab);
  void add_enum_editor_commands();
  void add_code_editor_commands();
  /// What a built-in editor tab is given: the commands, Run, the syntax check, completion, the
  /// external editor, and read-only for a script not the user's.
  void setup_container_tab(ContainerTab* tab);
  void setup_code_editor(CodeEditorTab* tab);
  [[nodiscard]] CodeEditorTab* current_code_editor() const;
  void add_stack_editor_commands();
  void open_enum_editor(class ProgramDocument* program, class ArchiveDocument* archive, std::unique_ptr<changeset::EnumSession> session);
  QLabel* analysis_status_ = nullptr;
  StatusSegment* marked_status_ = nullptr;
  QString marked_state_;  ///< what clicking the status count opens on
  ads::CDockManager* docks_ = nullptr;
  QWidget* top_bar_ = nullptr;
  QWidget* window_controls_ = nullptr;  ///< none under the system's title bar
  QToolButton* maximize_ = nullptr;
  QWidget* window_edge_ = nullptr;
  QGridLayout* top_grid_ = nullptr;
  QMenuBar* menu_bar_ = nullptr;
  QToolBar* header_ = nullptr;
  QToolBar* nav_ = nullptr;  ///< Back and Forward, never folded away
  QToolBar* rail_ = nullptr;
  QLineEdit* omnibox_ = nullptr;
  QWidget* location_ = nullptr;             ///< the segments below, in ui.statusbar.location's order
  StatusSegment* address_status_ = nullptr;  ///< the cursor's address; a click opens Go to anything
  StatusSegment* symbol_status_ = nullptr;   ///< its function or label and the offset; a click goes there
  StatusSegment* field_status_ = nullptr;    ///< the listing field it's in
  StatusSegment* offset_status_ = nullptr;   ///< its block and file offset; a click opens Memory Map
  program::Address symbol_status_at_;
  StatusSegment* fragment_status_ = nullptr;  ///< the cursor's fragment in the Program Trees panel's tree
  StatusSegment* function_status_ = nullptr;     ///< the cursor's function; a click goes to its entry
  StatusSegment* instruction_status_ = nullptr;  ///< the cursor's instruction as SLEIGH prints it
  program::Address function_status_entry_;
  /// Each open program's source files and Source Map, read when first wanted.
  [[nodiscard]] const SourceIndex& source_index(const std::shared_ptr<ProgramDocument>& document);
  std::map<const ProgramDocument*, std::pair<std::weak_ptr<ProgramDocument>, std::shared_ptr<SourceIndex>>> source_indexes_;
  StatusSegment* selection_status_ = nullptr;
  StatusSegment* project_status_ = nullptr;
  StatusSegment* language_status_ = nullptr;  ///< the front program's language and compiler
  StatusSegment* keymap_status_ = nullptr;
  StatusSegment* unsaved_status_ = nullptr;   ///< how many changes Save would write
  /// The status bar's items as shown, left and right, for the hairlines between them.
  std::vector<QWidget*> status_left_, status_right_;
  /// The front program's language and unsaved changes, in the status bar.
  void update_program_status();
  /// A hairline before each segment shown but the first on each side.
  void divide_status();
  /// Where the status bar has no room for everything, what's least needed goes, whole.
  void fit_status();
  /// "8 bytes, 2 instructions selected"; empty where nothing is.
  [[nodiscard]] static QString selection_text(ListingView& view);
  TasksChip* tasks_status_ = nullptr;
  AnalysisPill* analysis_pill_ = nullptr;
  AssistantPill* assistant_pill_ = nullptr;
  KeyCaps* go_to_keys_ = nullptr;
  GoToPopup* go_to_ = nullptr;
  std::vector<QAction*> header_actions_;  ///< the configurable ones, after the spacer
  settings::Store::Subscription shell_subscription_;
  /// The archive under way, under a card that can be hidden; its file, and the saves asked while
  /// it's written.
  QPointer<ProgressJob> archive_job_;
  QString archive_file_;
  std::vector<std::weak_ptr<ProgramDocument>> saves_after_archive_;
  /// Find in Sources' walk on its worker, and how many have been started.
  struct SourceSearch;
  std::unique_ptr<SourceSearch> source_search_;
  std::uint64_t source_search_turn_ = 0;
};

}  // namespace geryon::ui
