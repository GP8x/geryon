#pragma once

#include <QJsonObject>
#include <QObject>
#include <QString>
#include <atomic>
#include <filesystem>
#include <functional>
#include <future>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#ifdef GERYON_SCRIPTING
#include "geryon/changeset/apply.hh"
#include "geryon/script/shared_program.hh"
#endif
#include "geryon/base/error.hh"
#include "geryon/program/address_set.hh"
#include "geryon/project/user_data.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/settings/store.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/decomp/structure.hh"
#include "geryon/program/address.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/more_analyzers.hh"

class QTimer;

namespace geryon::analysis {
class Manager;
}
namespace geryon::edit {
class Editor;
}
namespace geryon::lang {
class LanguageRegistry;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Function;
class GuidNames;
class Program;
}
namespace geryon::project {
class Project;
}
namespace geryon::settings {
class Store;
}


namespace geryon::ui {

class AnalysisRun;

/// A function's decompile, read.
struct DecompiledResult {
  std::shared_ptr<const decomp::DecodedFunction> function;  ///< none if there's only `error`
  QString error;  ///< what the decompiler said
};

/// A program opened from the project, read-only: its database, the Program and its
/// listing. open() reads it on a worker thread; ready() or failed() follows on this one. Every
/// view of the program shares it, and links their cursors through it.
class ProgramDocument : public QObject {
  Q_OBJECT

 public:
  ~ProgramDocument() override;

  /// Starts opening the program at `project_path` ("/folder/name") in `project`.
  [[nodiscard]] static ProgramDocument* open(const settings::Store& store, const project::Project& project,
                                             const std::string& project_path, bool recover = false, QObject* parent = nullptr);
  /// What Program Diff compares a program with besides another program: the item's
  /// last save, a version a Save kept, an older version of a locally versioned file, or a
  /// .gzf. Opened read-only, never saved, and named by the state ("/O2g/hello (backup 3)").
  struct Snapshot {
    enum class Kind { LastSave, Backup, Version, Gzf } kind = Kind::LastSave;
    int number = -1;             ///< the backup's or the version's
    std::filesystem::path file;  ///< a .gzf's
  };
  [[nodiscard]] static ProgramDocument* open_snapshot(const settings::Store& store, const project::Project* project, const std::string& project_path,
                                                      const Snapshot& snapshot, QObject* parent = nullptr);
  /// True if a crash left a recovery snapshot of the program; `dir` is set to its directory.
  [[nodiscard]] static bool recovery_waiting(const project::Project& project, const std::string& project_path, std::filesystem::path& dir);

  /// Reads the install's languages and GUID names on a worker thread, so the first program
  /// opened needn't wait for them (they are read once per install).
  static void prefetch(const settings::Store& store);

  [[nodiscard]] const QString& path() const { return path_; }
  /// The Ghidra install the program's languages are read from.
  [[nodiscard]] const std::filesystem::path& install_root() const { return install_root_; }
  /// It's of an older schema, which reading doesn't mind and an edit does.
  [[nodiscard]] bool needs_upgrade() const { return needs_upgrade_; }
  /// Copies the program's current version to where backups go, before an upgrade replaces it.
  [[nodiscard]] Result<void> back_up();
  [[nodiscard]] QString name() const;
  [[nodiscard]] bool loaded() const { return listing_ != nullptr; }
  /// Valid once ready().
  [[nodiscard]] program::Program& program() const { return *program_; }
  [[nodiscard]] listing::ListingModel& listing() const { return *listing_; }
  /// A listing for a new view, sharing what's read from the program. Valid once ready().
  [[nodiscard]] std::unique_ptr<listing::ListingModel> new_listing() const;
  /// What a view of the program opened on another thread (at the commit this one shows,
  /// program().database()) needs to read it and lay it out as this one does: the install's
  /// languages and GUID names, kept while `install` is held, and how the listing and disassembly
  /// are set here. Taken on this thread once ready(); plain data from then on.
  struct ViewSetup {
    std::shared_ptr<const void> install;
    const lang::LanguageRegistry* languages = nullptr;
    const program::GuidNames* guids = nullptr;
    std::filesystem::path install_root;  ///< the Stack Depth field reads it
    struct Option {
      std::string name, entry, value;  ///< `entry`: a custom option's, else empty
    };
    std::vector<Option> listing_options;  ///< the listing's field options, from the settings
    std::vector<std::string> processor_options;
    bool show_guesses = true;
    std::map<std::int64_t, std::string> plain_names;
    /// Sets that view up so, on the thread that has it.
    void apply(program::Program& program, listing::ListingModel& listing) const;
  };
  [[nodiscard]] ViewSetup view_setup() const;
  /// Decompiles a function (it goes first: read-ahead that hasn't started gives way), and calls
  /// `done` on this thread. One already under way is joined, not started again. What's been done
  /// is kept, as much as decompiler.cache.functions says; an edit clears it, and the functions
  /// last asked for are decompiled again behind everything else. Gives what cancel_decompile
  /// takes; `done` isn't called for what's canceled, and the decompile goes on into what's kept.
  std::uint64_t decompile(const program::Function& function, std::function<void(std::shared_ptr<const DecompiledResult>)> done);
  /// Whether a function's decompile is kept, for decompile() to give at once.
  [[nodiscard]] bool has_decompiled(const program::Function& function) const { return decompiled_.contains(&function); }
  /// The decompiler processes started for the program since it opened.
  [[nodiscard]] int decompiler_processes_started() const { return processes_ended_pools_ + (pool_ != nullptr ? pool_->processes_started() : 0); }
  /// A function's result in another simplification style, kept per style. "decompile"
  /// is decompile() itself.
  std::uint64_t decompile_style(const program::Function& function, const std::string& style, std::function<void(std::shared_ptr<const DecompiledResult>)> done);
  /// A function's kept decompiles, in every style, dropped: the next one decompiles again
  /// (the decompiler's Refresh).
  void forget_decompile(const program::Function& function);
  /// How many decompiles under other styles are kept (at most decompiler.cache.styles).
  [[nodiscard]] std::size_t styled_kept() const { return styled_.size(); }
  /// Decompiles a function behind everything else asked for, for what reads many (the evidence
  /// view): one kept already comes at once, and nothing new is kept. `done` is called on
  /// this thread, not for what's canceled or stopped by an edit. Gives what cancel_decompile takes.
  std::uint64_t decompile_in_background(const program::Function& function, std::function<void(std::shared_ptr<const DecompiledResult>)> done);
  /// Decompiles a function with a setup of its own, keeping nothing.
  std::uint64_t decompile_with(const program::Function& function, std::shared_ptr<const decomp::DecompileSetup> setup, std::function<void(std::shared_ptr<const DecompiledResult>)> done);
  /// Everything a function's decompile asks and is told, as Ghidra's debug XML, on this thread.
  void debug_dump(const program::Function& function, std::function<void(Result<std::string>)> done);
  /// What's standing for every function, to build setups from. Empty until the decompiler starts.
  [[nodiscard]] const std::vector<decomp::DecompileOption>& standing_options() const { return standing_options_; }
  /// The decompiler's structure of a function's flow graph (structureGraph, for the Nested Code
  /// layout): `blocks` blocks and the edges between them in Ghidra's order. Told on this
  /// thread: the structure, or null and why. Kept by the graph, the only thing it depends on.
  /// Gives what cancel_decompile takes; `done` isn't called for what's canceled.
  std::uint64_t structure(const program::Function& function, std::size_t blocks, decomp::StructureEdges edges,
                          std::function<void(std::shared_ptr<const graph::Structure>, QString error)> done);
  void cancel_decompile(std::uint64_t ticket);
  /// Decompiles every function with a body, behind anything that's asked for, and calls `each`
  /// on this thread as they come, then `finished`, saying whether it got through them all.
  /// Results go by; they're not kept in memory.
  using EachDecompiled = std::function<void(const program::Function&, const DecompiledResult&, std::size_t done, std::size_t total)>;
  void decompile_all(EachDecompiled each, std::function<void(bool complete)> finished);
  /// Ends a decompile_all: `finished` is called and `each` no more.
  void cancel_decompile_all();
  /// The decompiler's settings changed: starts over with the new ones.
  void reset_decompiler();
  /// Where the program's settings resolve. Before the decompiler starts.
  void set_settings_context(settings::Context context) { settings_context_ = std::move(context); }
  /// Finds a file of the program's project by its pathname, on this thread (ProjectData.getFile),
  /// for analysis that reads the project's other programs.
  using ProjectLookup = std::function<std::optional<project::FileEntry>(const std::string& path)>;
  void set_project_lookup(ProjectLookup lookup) { project_lookup_ = std::move(lookup); }
  /// The open programs by path, for an item that takes from another (a function_apply's `from`):
  /// what a script's writes and apply_changeset use where they're given none.
  using ProgramSources = std::function<listing::ListingModel*(const std::string&)>;
  void set_program_sources(ProgramSources sources) { program_sources_ = std::move(sources); }
  /// What makes the analyzers an analysis of it has besides the native ones (the extensions'),
  /// asked on this thread as a run starts and as Analysis Options lists them.
  void set_more_analyzers(std::function<MoreAnalyzers()> more) { more_analyzers_ = std::move(more); }
  [[nodiscard]] MoreAnalyzers more_analyzers() const { return more_analyzers_ ? more_analyzers_() : MoreAnalyzers{}; }
  [[nodiscard]] const settings::Context& settings_context() const { return settings_context_; }
  /// What the functions with settings of their own are decompiled with, by address_key.
  void set_function_setups(std::map<std::string, std::shared_ptr<const decomp::DecompileSetup>> setups) { function_setups_ = std::move(setups); }
  /// For C export: the program's decompilers, which the views share, and a function's
  /// own setup, if it has one.
  [[nodiscard]] Result<decomp::DecompilerPool*> export_decompiler() { return pool(); }
  [[nodiscard]] std::shared_ptr<const decomp::DecompileSetup> function_setup(const program::Function& f) const;
  /// Decompiles a function and waits for it, as Ghidra's commands decompile for themselves (a
  /// process of its own, the document's options and the function's setup): for what follows a
  /// value through the decompiler, as Auto Create Structure follows a pointer into calls.
  [[nodiscard]] std::function<Result<decomp::DecodedFunction>(const program::Function&)> synchronous_decompiler();
  /// Why the program can't be changed, or nothing.
  [[nodiscard]] const QString& read_only_reason() const { return read_only_reason_; }
  /// What an edit touched, for views that are slow to read everything again.
  struct Touched {
    bool symbols = false, comments = false, bookmarks = false, functions = false, references = false, equates = false;
    bool types = false;   ///< data types, their categories or members
    bool code = false;    ///< instructions or data made, cleared or changed (flow overrides too)
    bool memory = false;  ///< bytes or memory blocks
    bool colors = false;  ///< the listing's background colors, which graphs' blocks take
    bool provenance = false;  ///< the Geryon Provenance map's records
    bool trees = false;       ///< program trees: their folders, fragments and fragments' addresses
    bool sources = false;     ///< source files and the Source Map
    bool properties = false;  ///< property maps: registered, removed, their values
  };
  /// Runs an edit as one step of undo called `name`, and brings every view up to date. Decompiles
  /// under way stop, since the program under them is changing, and start again afterwards.
  [[nodiscard]] Result<void> edit(const QString& name, const std::function<Result<void>(edit::Editor&)>& body);
  /// Runs an edit that makes its own steps of undo and keeps the listing model up to date as it
  /// goes (Add to Program's loader, whose items join one step), then brings the views up to date
  /// with what it says it changed. Not while analysis runs.
  using StepsBody = std::function<Result<db::Changes>(edit::Editor&, const program::Program&, listing::ListingModel&)>;
  [[nodiscard]] Result<void> edit_in_steps(const StepsBody& body);
  /// Applies a ChangeSet as one step of undo named by its label, all or nothing (an AI's
  /// proposals). Its decompiler ops each have the function decompiled as it is then, by a
  /// decompiler of its own, as this one's is stopped while an edit runs.
  /// `type_sources` names the managers a type_copy or category_copy may take types from (the
  /// Data Types panel's open archives); `program_sources` the open programs a function_apply or
  /// high_apply takes from (a comparison's other side). `results`, given, gets what each item
  /// gave, in order.
  /// The function at `entry` decompiled on a copy-on-write copy of the program as it is now with
  /// `changes` applied (what doesn't apply is left out, and said in the result's error); the
  /// program isn't touched. `done` hears on the window's thread.
  using ProposedDone = std::function<void(Result<std::shared_ptr<const decomp::DecodedFunction>> decoded, QStringList left_out)>;
  [[nodiscard]] Result<void> decompile_proposed(program::Address entry, const changeset::ChangeSet& changes, ProposedDone done);
  [[nodiscard]] Result<void> apply_changeset(const changeset::ChangeSet& changes,
                                             std::function<const program::DataTypeManager*(const std::string&)> type_sources = {},
                                             std::function<listing::ListingModel*(const std::string&)> program_sources = {},
                                             std::vector<changeset::Value>* results = nullptr);
  /// Runs an edit on a thread of its own, the program staying open meanwhile (a header parse):
  /// `body` makes its own step of undo with the editor, and may look at `cancel`. Edits,
  /// undo, redo, Save and analysis wait for it; the views follow once it's done, and `done` is
  /// called on this thread with what `body` returned.
  using BackgroundBody = std::function<Result<void>(edit::Editor&, const std::atomic<bool>& cancel)>;
  [[nodiscard]] Result<void> edit_in_background(BackgroundBody body, std::function<void(Result<void>)> done);
  [[nodiscard]] bool editing_in_background() const { return background_ != nullptr; }
  /// Asks the edit in the background to stop: its body sees `cancel` set.
  void cancel_background();
  /// The editor, for what can be asked of it outside an edit.
  [[nodiscard]] Result<edit::Editor*> editor();
  /// Whether analysis is yet to be offered: true the first time only (AutoAnalysisManager's
  /// alreadyAskedThisSession), whichever window shows it.
  [[nodiscard]] bool take_analysis_offer() { return !std::exchange(offered_, true); }
  /// What import.analyze said of it, just imported: "ask", "always", "never", or empty
  /// for a program opened as any other.
  void set_import_analysis(std::string mode) { import_analysis_ = std::move(mode); }
  [[nodiscard]] const std::string& import_analysis() const { return import_analysis_; }
  [[nodiscard]] bool can_undo() const;
  [[nodiscard]] bool can_redo() const;
  /// What undo and redo would do next, for the menu.
  [[nodiscard]] QString undo_name() const;
  [[nodiscard]] QString redo_name() const;
  [[nodiscard]] Result<void> undo();
  [[nodiscard]] Result<void> redo();
  /// Forgets the step redo would take: a run undone for review and then discarded.
  void discard_redo();
  /// How many steps have committed since the program opened (Editor::commits): a later edit
  /// counts, so what's kept against it can tell whether redo still takes the same step.
  [[nodiscard]] std::uint64_t commits() const;
  /// Which state of its content the program is in: a new number for each change to what it holds
  /// (an edit, an undo or redo, a script's or the AI's apply, a batch of analysis's work, a header
  /// parse), never for a Save, which writes the same content (moving Geryon's notes into the
  /// program first is an edit of its own). On this thread.
  [[nodiscard]] std::uint64_t content_generation() const { return cache_generation_; }
  /// True if there's anything Save would write.
  [[nodiscard]] bool unsaved() const;
  /// How many changes Save would write, as steps of undo or redo from what's saved: 0 if none;
  /// nothing if they can't be counted so (analysis is running, a save is under way, or the
  /// saved state is out of undo's reach).
  [[nodiscard]] std::optional<int> unsaved_steps() const;
  /// The program as a buffer file for a GZF: the latest commit written to `scratch` while
  /// it's being edited, else its saved db.N.gbf.
  [[nodiscard]] Result<std::filesystem::path> export_buffer(const std::filesystem::path& scratch);
  /// Writes the program, on a thread of its own while the window waits. Nothing changes it
  /// meanwhile: an edit is refused, undo and redo aren't offered, and a script's request waits.
  [[nodiscard]] Result<void> save();
  /// Whether guesses show as names with an indicator, or as stored.
  void show_guesses(bool on);
  /// The listing's field options from the settings: applied as it opens, and again by the
  /// workspace as they change.
  void apply_listing_options();
  /// Processor Options: the program's default disassembly context from its setting, set
  /// as it opens, and again by the workspace as the setting changes.
  void apply_processor_options();
  /// Keeps a name ending in `?` plain rather than a guess, or stops, in the sidecar.
  void note_plain_name(std::int64_t symbol, std::string name);
  void forget_plain_name(std::int64_t symbol);
  /// The unsaved work is being thrown away: no recovery snapshot of it stays behind.
  void discard_recovery();
  /// Writes a recovery snapshot beside the work, off this thread, if there's anything new to keep.
  void take_recovery_snapshot();
  [[nodiscard]] bool snapshot_running() const;
  /// Runs the native analyzers on a thread of their own: the program stays open, and what
  /// they find comes in as it's found. `enabled` overrides the program's options, by analyzer.
  /// Edits go ahead of it; undo, redo and Save wait for it.
  [[nodiscard]] Result<void> start_analysis(std::map<std::string, bool> enabled = {}, std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>> restrict_to = std::nullopt,
                                            std::optional<db::Changes> changes = std::nullopt, std::string one_shot = {},
                                            std::function<Result<void>(analysis::Manager&)> worker = {});
  /// Analyzes what an edit brought, code disassembled or a function made, if that's wanted
  /// (analysis.after_edits). A run going on notices them itself.
  [[nodiscard]] Result<void> analyze_changes(const db::Changes& changes);
  /// What the last edit changed.
  [[nodiscard]] const db::Changes& last_changes() const;
  void cancel_analysis();
  /// The user's pause of analysis: it stops at the next point between two steps, and stays there
  /// until let go. Edits and scripts still go ahead of it meanwhile.
  void hold_analysis(bool on);
  /// Whether analysis is held for the user's pause now.
  [[nodiscard]] bool analysis_held() const { return run_ != nullptr && analysis_held_; }
  /// Puts these analyzers' options back as they were in `before`, the program's options then.
  [[nodiscard]] Result<void> restore_analyzers(const std::vector<program::StoredOption>& before, const std::vector<std::string>& names);
  [[nodiscard]] bool analyzing() const { return run_ != nullptr; }
  /// The values analysis has replaced here, and those the policy kept.
  [[nodiscard]] const std::filesystem::path& overwritten_file() const { return overwritten_file_; }
  /// Where the provenance of data types the AI made is kept: the sidecar, as they have no address
  /// for the program to keep it by. A JSON object a line.
  [[nodiscard]] std::filesystem::path type_records_file() const {
    return provenance_file_.empty() ? std::filesystem::path() : std::filesystem::path(provenance_file_).replace_extension(".types.jsonl");
  }
  /// What analysis replaced, and what was put back: the program's and what a
  /// sidecar still holds.
  [[nodiscard]] std::vector<edit::Overwritten> overwritten() const;
  /// Keeps values replaced or put back: in the program, in a step joined to the one that replaced
  /// them, or in the sidecar where project.program_data says so.
  void keep_overwritten(const std::vector<edit::Overwritten>& values);
  /// A function's own decompiler options, kept in the program: its settings as TOML, or
  /// none to take them away. An edit, so undo takes it back.
  [[nodiscard]] Result<void> keep_function_options(program::Address function, const std::string& toml);
  /// What runs before a Save writes the program: what's still in the sidecar moving in.
  void set_before_save(std::function<void()> before) { before_save_ = std::move(before); }
  /// What holds the program's files from being written now (the project being archived): while
  /// it says why, Save is refused with that, and recovery snapshots wait for their next turn.
  void set_write_gate(std::function<QString()> gate) { write_gate_ = std::move(gate); }
#ifdef GERYON_SCRIPTING
  /// The program as scripts see it (gy.program): made when first asked for, told of every change
  /// from then on, and closed with the document. None until the program has loaded.
  [[nodiscard]] std::shared_ptr<script::SharedProgram> script_program();
  /// What a script asks of the program: changes applied through the op table as part of
  /// its run's step of undo, or all of a block's as a step of their own or none; Save, Undo
  /// and Redo as the window does them. On this thread, as `done` is called: at once, or for
  /// changes asked while analysis runs, when analysis is next between two of its steps, where
  /// they go ahead of it as an edit of the user's does, or after a Save that's writing it. Only
  /// the script waits for that.
  /// A request the script has given up by then isn't done. Analyze starts analysis as the
  /// window's own command does, and is answered when it's over.
  void script_request(script::SharedProgram::Request request, script::SharedProgram::Done done);
#endif
  /// Tells the program's linked views where `from` has its cursor now.
  void tell_cursor(const void* from, program::Address a) { Q_EMIT cursor_told(from, a); }

  /// The scope: addresses the program's panels, search, the AI's context and (by
  /// listing.only_scope) its listings keep to, named for its chip ("Program Tree: /.text").
  struct Scope {
    program::AddressSet set;
    QString label;
    /// Ghidra's view (program_trees.view = ghidra): the listing shows only these addresses,
    /// whatever listing.only_scope says, and takes in a fragment it's sent to outside them.
    bool view = false;
    QString tree;  ///< the program tree a view's fragments are taken from as it grows
  };
  void set_scope(std::optional<Scope> scope);
  [[nodiscard]] const std::optional<Scope>& scope() const { return scope_; }

  /// What the window keeps of the program between sessions, by part ("program_trees", "scope",
  /// "highlight", "place"), in the sidecar: an empty object for none, and nothing kept for a
  /// program outside a project.
  [[nodiscard]] QJsonObject ui_state(const QString& part) const;
  void set_ui_state(const QString& part, const QJsonObject& value);

  /// Ghidra's per-user data for the program, read when it opened, if it had any.
  [[nodiscard]] const std::optional<project::UserData>& ghidra_user_data() const { return user_data_; }
  /// Where its source files are read from: Geryon's own transforms (kept with its window
  /// state), then Ghidra's, then the `sources.path_map` setting.
  [[nodiscard]] project::SourcePathMaps source_maps() const;
  /// A file transform of Geryon's own for this program; an empty target takes it away.
  void set_source_transform(const std::string& path, const std::string& target);
  /// A source file's path as it's read here, and whether it's there.
  [[nodiscard]] std::optional<std::filesystem::path> resolve_source(const program::SourceFile& file) const;

 Q_SIGNALS:
  void scope_changed();
  /// Analysis has started: analysis_progress() follows, then analysis_finished().
  void analysis_started();
  /// Analysis is held for the user's pause, or going on after it.
  void analysis_hold_changed(bool held);
  void analysis_progress(const QString& message, quint64 value, quint64 maximum);
  /// `error` says why it stopped, if it wasn't asked to.
  void analysis_finished(const QString& error, bool canceled);
  void ready();
  void failed(const QString& why);
  /// The program's own options for functions changed: an edit, an undo or a redo.
  void function_options_changed();
  void cursor_told(const void* from, geryon::program::Address a);
  /// What's been decompiled is out of date.
  void decompiler_changed();
  /// The program changed: views should show it again.
  void edited(geryon::ui::ProgramDocument::Touched touched);
  /// An edit of the user's (edit()) is done, these its record changes: what follows an edit, not an
  /// undo, a redo or analysis (for live vtable sync).
  void user_edited(const geryon::db::Changes& changes);
  /// unsaved(), can_undo() or can_redo() changed.
  void save_state_changed();

 private:
  explicit ProgramDocument(QString path, QObject* parent);
  struct Loaded;
  void finish(std::shared_ptr<Loaded> loaded);

  [[nodiscard]] Result<decomp::DecompilerPool*> pool();
  [[nodiscard]] Result<void> ensure_editor();
  void read_plain_names();
  void write_plain_names();
  /// Ends the decompiler: what's under way goes with it, unanswered, and nothing is kept.
  void stop_decompiler();
  /// Before the program changes (`clear`) or is saved: the pool stops what's under way and keeps
  /// its processes. What was asked for is asked again after it (after_quiet); with `clear`, what's
  /// kept is dropped, and what was asked for lately decompiled again then.
  void quiet_decompiler(bool clear);
  void after_quiet();
  /// The function's own decompile, for whoever wants it while it's under way.
  void request(decomp::DecompilerPool& pool, const program::Function& function, decomp::DecompilerPool::Priority priority);
  /// One request's answer, or null if it stopped.
  void settled(const program::Function* function, std::uint64_t ticket, std::shared_ptr<const DecompiledResult> result);
  /// Read-ahead that hasn't started, dropped.
  void drop_queued_ahead();
  /// The functions last asked for, decompiled again behind everything else.
  void rewarm();
  /// The pool's results are kept under this now; what was kept of a state that isn't the
  /// program's any more goes.
  void use_cache_key(const std::string& key);
  /// Where results are kept now: the saved program's, a state not saved (its own, gone once
  /// it changes), or none while analysis or a background edit changes the program.
  [[nodiscard]] std::string cache_key_now() const;
  /// The saved program's key.
  [[nodiscard]] std::string saved_cache_key() const;
  /// A decompile under another style kept, the oldest going past decompiler.cache.styles.
  void keep_styled(const std::pair<const program::Function*, std::string>& key, std::shared_ptr<const DecompiledResult> result);
  /// The editor did something: brings the model and markers up to date. `direction` is +1 for a
  /// step taken or redone, -1 for one undone.
  void follow_change(int direction);
  /// The same, for `changes` however they came. `direction` 0 is more of the last step. With
  /// `model_current` the model has them already.
  void follow_changes(const db::Changes& changes, int direction, bool model_current = false);
  /// Takes in what analysis has found, when the decompiler isn't reading the model. `all`: everything
  /// there is, stopping it if need be.
  void take_analysis(bool all);
  void analysis_over(const QString& error, bool canceled);
  [[nodiscard]] Result<decomp::DecompilerPool::Options> decompiler_options();
  void remember(const program::Function* function, std::shared_ptr<const DecompiledResult> result);
  /// `remember`: keep it as the function's result. `setup`: what to use if not its own.
  /// `stopped`: `done` hears of it too, with null.
  std::uint64_t submit(decomp::DecompilerPool& pool, const program::Function& function, decomp::DecompilerPool::Priority priority,
                       std::function<void(std::shared_ptr<const DecompiledResult>)> done, bool remember = true,
                       std::shared_ptr<const decomp::DecompileSetup> setup = nullptr, bool stopped = false);
  /// While idle, what's likely wanted next.
  void read_ahead(const program::Function& function, const decomp::DecodedFunction& decoded);

  QString path_;
  std::shared_ptr<void> keep_;  ///< what the program refers to (languages, GUID names)
  std::unique_ptr<program::Program> program_;
  std::unique_ptr<listing::ListingModel> listing_;
  const settings::Store* store_ = nullptr;  ///< only until the pool starts
  settings::Context settings_context_;
  ProjectLookup project_lookup_;
  ProgramSources program_sources_;
  std::function<MoreAnalyzers()> more_analyzers_;
  std::map<std::string, std::shared_ptr<const decomp::DecompileSetup>> function_setups_;
  std::vector<decomp::DecompileOption> standing_options_;
  std::map<std::uint64_t, std::function<void(Result<std::string>)>> dumps_;  ///< under way
  std::uint64_t last_dump_ = 0;
  struct AllFunctions;
  std::shared_ptr<AllFunctions> all_;
  std::map<std::pair<const program::Function*, std::string>, std::shared_ptr<const DecompiledResult>> styled_;
  std::list<std::pair<const program::Function*, std::string>> styled_order_;  ///< oldest first, as decompiler.cache.styles bounds it
  std::map<std::string, std::shared_ptr<const graph::Structure>> structures_;  ///< by the graph, as encoded
  std::list<std::string> structures_order_;
  std::filesystem::path data_dir_;
  std::filesystem::path install_root_;
  std::filesystem::path backup_dir_;
  bool needs_upgrade_ = false;
  QString read_only_reason_;
  bool offered_ = false;
  std::string import_analysis_;
  std::unique_ptr<edit::Editor> editor_;
  std::unique_ptr<AnalysisRun> run_;  ///< goes before the editor it's using
  bool analysis_held_ = false;        ///< the run is held for the user's pause
  struct Background;
  std::unique_ptr<Background> background_;  ///< edit_in_background's, while it runs
  void background_over();
  [[nodiscard]] Result<void> idle_for_edits() const;
#ifdef GERYON_SCRIPTING
  std::shared_ptr<script::SharedProgram> script_program_;  ///< what scripts have of it, once they've asked
  /// What a script's request finds its way back through, from Python's thread: the document, or
  /// nothing once it has gone. Read and written on this thread alone.
  struct ScriptGuard {
    ProgramDocument* document = nullptr;
  };
  std::shared_ptr<ScriptGuard> script_guard_;
  // A run's writes join one step of undo, until something else changes the program.
  std::unique_ptr<changeset::Target> script_target_;
  std::unique_ptr<changeset::Applier> script_applier_;
  std::uint64_t script_run_ = 0;       ///< the run the applier is for
  std::uint64_t script_commits_ = 0;   ///< the editor's commits after its last item
  bool script_stepped_ = false;        ///< it has made its step
  /// Changes scripts asked for while analysis runs, until it's held between two steps.
  struct ScriptWaiting {
    script::SharedProgram::Request request;
    script::SharedProgram::Done done;
  };
  std::vector<ScriptWaiting> script_waiting_;
  /// Scripts that started analysis and wait to hear how it went.
  std::vector<script::SharedProgram::Done> script_analyses_;
  /// The answer to a request. With `made`, analysis is held for it: what it changed is added,
  /// for analysis to take when it goes on.
  [[nodiscard]] Result<changeset::Value> script_answer(const script::SharedProgram::Request& request, db::Changes* made = nullptr);
  /// Analysis is held between two steps: what scripts wait to change goes ahead of it.
  void script_turn();
  /// Something else changes the program: the run's next write is a step of its own.
  void end_script_step();
#endif
  bool run_stepped_ = false;          ///< what it's done is on the undo stack
  QTimer* run_timer_ = nullptr;
  int steps_from_saved_ = 0;  ///< how far undo and redo have taken it from what's on disk
  bool snapshot_due_ = false;
  bool recovered_ = false;  ///< opened from a recovery snapshot
  bool saving_ = false;     ///< a Save is writing, on its own thread
  bool guesses_shown_ = true;
  std::filesystem::path provenance_file_, overwritten_file_, ui_state_file_;
  /// The folder the project is in: once it's gone (moved or deleted while open), nothing of
  /// the project's .geryon is written, so no folder is made for it again.
  std::filesystem::path project_dir_;
  mutable std::optional<QJsonObject> ui_state_;  ///< the file's, read when first asked
  std::optional<project::UserData> user_data_;
  /// Notes on names go in the program, unless project.program_data says the sidecar.
  [[nodiscard]] bool keeps_notes_in_program() const;
  [[nodiscard]] Result<void> write_plain_note(edit::Editor& e, std::int64_t symbol, const std::string* name);
  /// An edit joined to the step before it: a note that's part of the rename just made.
  [[nodiscard]] Result<void> join_last_step(const std::function<Result<void>(edit::Editor&)>& body);
  /// The sidecar's notes and overwritten values, written into the program as a step of their own
  /// (before a Save).
  [[nodiscard]] Result<void> move_notes_into_program();
  [[nodiscard]] bool sidecar_holds_program_data() const;
  bool moved_overwritten_ = false;
  std::function<void()> before_save_;
  std::function<QString()> write_gate_;
  std::map<std::int64_t, std::string> plain_names_;
  QTimer* snapshot_timer_ = nullptr;
  std::future<void> snapshot_;  ///< the snapshot being written, if one is
  std::optional<decomp::Ids> ids_;
  std::size_t memory_limit_ = 1, read_ahead_limit_ = 0;
  /// A function's own decompile under way (decompile(), read-ahead, re-warming).
  struct Wanted {
    std::uint64_t ticket = 0;  ///< the pool's
    decomp::DecompilerPool::Priority priority = decomp::DecompilerPool::Priority::Prefetch;
    program::Address entry;
    /// Who waits for it, by what cancel_decompile takes.
    std::vector<std::pair<std::uint64_t, std::function<void(std::shared_ptr<const DecompiledResult>)>>> waiting;
  };
  std::map<const program::Function*, Wanted> wanted_;
  /// Stopped by a change while someone waited: asked again after it.
  std::vector<std::pair<const program::Function*, Wanted>> held_;
  std::uint64_t next_waiting_ = 0;
  static constexpr std::uint64_t kWaiting = std::uint64_t{1} << 63;  ///< marks decompile()'s tickets
  std::deque<program::Address> recent_;  ///< decompile() asked for, newest first
  static constexpr std::size_t kRewarmed = 16;
  bool rewarm_due_ = false;
  /// Re-warming waits for the program to be still this long: a run of edits (a script's, a
  /// batch's) would stop it at each, and with it a process.
  static constexpr int kRewarmAfterMs = 1000;
  QTimer* rewarm_timer_ = nullptr;
  bool tell_changed_ = false;  ///< other work was stopped by a change: decompiler_changed after it
  bool after_quiet_due_ = false;
  /// What the program changed by since the pool last followed it.
  std::vector<std::shared_ptr<const db::Changes>> unfollowed_;
  std::size_t unfollowed_records_ = 0;
  std::string cache_binary_, cache_asked_;  ///< of the key: the decompiler as installed, what's asked of it
  std::string cache_key_;  ///< the pool's now
  bool cache_unsaved_ = false;  ///< cache_key_ is a state not saved
  std::uint64_t cache_generation_ = 0;  ///< of the program's states, each change a new one
  std::uint64_t session_ = 0;  ///< this document's own, for what it keeps of states not saved
  int processes_ended_pools_ = 0;  ///< the processes started by pools since ended
  std::unique_ptr<decomp::DecompilerPool> pool_;
  /// Which pool is pool_: the tickets handed out carry it above their pool's own.
  std::uint64_t pool_generation_ = 0;
  static constexpr int kTicketBits = 40;
  [[nodiscard]] std::uint64_t ticket_of(std::uint64_t raw) const { return raw == 0 ? 0 : (pool_generation_ << kTicketBits) | raw; }
  std::map<const program::Function*, std::shared_ptr<const DecompiledResult>> decompiled_;
  std::list<const program::Function*> decompiled_order_;  ///< oldest first
  std::optional<Scope> scope_;
};

/// The program's name where it's named beside `other` (a diff, a match): with its folder when
/// the names alone wouldn't tell the two apart ("O0g/bitops" beside "O2g/bitops").
[[nodiscard]] QString name_beside(const ProgramDocument& program, const ProgramDocument& other);

}  // namespace geryon::ui
