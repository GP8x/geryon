#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "geryon/importer/importer.hh"
#include "geryon/base/error.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/db/writer.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/decomp/seen_pcode.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/project/project.hh"
#include "geryon/script/shared_program.hh"

namespace geryon::script::detail {

struct ProgramView;
}  // namespace geryon::script::detail

namespace geryon::edit {
class Editor;
}  // namespace geryon::edit

namespace geryon::analysis {
class Manager;
}  // namespace geryon::analysis

namespace geryon::project {
struct UserData;
struct SourcePathMaps;
}  // namespace geryon::project

namespace geryon::script::detail {

/// What the application has told of a program it shares with scripts (SharedProgram), waiting for
/// the script's view to take it.
struct Inbox {
  struct Batch {
    std::shared_ptr<const db::Database> snapshot;
    db::Changes changes;
  };
  std::mutex mutex;
  std::deque<Batch> batches;        ///< under mutex
  std::size_t records = 0;          ///< in them, under mutex
  std::atomic<bool> waiting{false};  ///< there are batches, or it closed
  std::atomic<bool> closed{false};
};

/// What a run of analysis did (p.analyze()).
struct Analyzed {
  bool completed = true;              ///< it ran to its end; false if it was stopped
  std::vector<std::string> messages;  ///< what analyzers had to say
  std::vector<std::pair<std::string, double>> times;  ///< each task's milliseconds
};

/// The file gy.load leaves in each directory it makes, with its process's id: what says the
/// directory is one of its own, to be removed with its project.
inline constexpr std::string_view kLoadMarker = ".geryon-load";

/// What gy.load is asked.
struct LoadRequest {
  std::filesystem::path file;
  std::string language, compiler, loader, name;
  std::optional<std::uint64_t> base;
  std::vector<std::pair<std::string, std::string>> options;  ///< the loader's, by their names
};

/// A project a script opened (gy.open_project), and the programs open from it.
struct ProjectHandle {
  std::unique_ptr<project::Project> project;  ///< none once closed
  std::filesystem::path marker;               ///< its .gpr
  std::string name;
  std::string read_only_reason;  ///< why it can't be written; empty if it can
  /// gy.load's: the directory made for it, which goes when it closes, as it closes with its program.
  std::filesystem::path temporary;
  std::map<std::string, std::weak_ptr<ProgramView>, std::less<>> programs;  ///< by project path
  /// The settings as they were when one of its programs first asked, with the project's own
  /// scope and its programs' read into them: a store of the script's side, which the
  /// application's windows hear nothing of.
  std::unique_ptr<settings::Store> settings;

  [[nodiscard]] bool closed() const { return project == nullptr; }
  /// Closes its programs, then the project, giving up its lock.
  void close();
};

/// A program a script reads: the program and the listing's model of it, as an analysis run has
/// them. What the API hands out are handles into it (a function's id, a symbol's), looked up at
/// each use, so one whose function has gone says so rather than reading what isn't there.
struct ProgramView {
  std::shared_ptr<ProjectHandle> project;  ///< kept open while the program is; none for the application's
  std::shared_ptr<Inbox> inbox;            ///< the application's changes to come, for a program of its
  /// What the application does for a script's writes to a program of its; none if it only reads.
  std::function<void(SharedProgram::Request, SharedProgram::Done)> act;
  std::string shared_read_only;            ///< why the application's program can't be changed, if so
  std::string path;                        ///< "/folder/name"
  /// The application's program: its window state and Ghidra's per-user data, for its sources.
  std::filesystem::path ui_state_file;
  std::shared_ptr<const project::UserData> ghidra_user_data;
  /// Shared, where the program, the model and the editor are borrowed: a Python analyzer's view of
  /// an analysis's own, which closes before the analysis goes.
  std::shared_ptr<program::Program> program;
  std::shared_ptr<listing::ListingModel> model;  ///< reads `program`: declared after it
  std::unique_ptr<decomp::DecompilerPool> pool;  ///< reads `model` from its own threads: declared after it
  std::unique_ptr<decomp::Ids> ids;
  std::unique_ptr<decomp::SeenPcode> seen;  ///< raw p-code as a decompile sees it; of `model` as it is, so it goes with the pool
  // Writing. A program a script opened has an editor of its own, made at its first write; every
  // write is a ChangeSet item, applied through the op table.
  std::filesystem::path item_dir;                ///< its database's directory; empty for the application's
  std::shared_ptr<edit::Editor> editor;          ///< uses `program` and `model`: declared after them
  std::unique_ptr<changeset::Target> target;     ///< what the appliers write through
  std::unique_ptr<changeset::Applier> applier;   ///< the run's: its writes join one step of undo
  std::uint64_t applier_run = 0;                 ///< the run it is for
  std::uint64_t saved_commits = 0;               ///< the editor's commits when it was last saved
  std::size_t saved_steps = 0;                   ///< its steps of undo then
  /// What the overwrite policy replaced and kept in analysis not yet saved: the
  /// project's record of it is written with the program.
  std::vector<edit::Overwritten> overwritten;
  bool busy = false;  ///< analysis is writing it from a thread of its own: nothing else reads it
  /// A Python analyzer's view of the analysis it runs in: its writes are the analysis's
  /// steps, and what would be the program's own (undo, save, a block, analysis) is refused.
  bool analysis = false;
  /// A `with p.transaction():` or a dry run that's open: what's written inside is one step
  /// of its own, kept or taken back whole when the block ends. One inside another joins it.
  struct Block {
    int depth = 1;
    bool dry = false;      ///< taken back at its end whatever happens: only its items stay
    std::string name;      ///< its step's; the run's if empty
    bool stepped = false;  ///< it has written
    std::shared_ptr<changeset::ChangeSet> items;  ///< what it wrote, in order
    bool decompiled = false;  ///< an item of it brings a decompile: it holds for the commit it began at alone
  };
  std::optional<Block> block;
  /// A block's own view of one of the application's programs: an editor on a private
  /// store layered over the application's commit, so what the block writes is seen by the
  /// script alone until the block ends and the application is asked to make it all.
  struct Overlay {
    std::shared_ptr<const db::Database> base;  ///< the application's commit it started from
    std::unique_ptr<edit::Editor> editor;
    std::unique_ptr<changeset::Target> target;
    std::unique_ptr<changeset::Applier> applier;
    ~Overlay();
  };
  std::unique_ptr<Overlay> overlay;

  ProgramView();
  ~ProgramView();
  /// A view of an analysis's program, model and editor, on the analysis's thread. `step`
  /// is the analysis's: each write is made as one of its steps. It closes before they go.
  [[nodiscard]] static std::shared_ptr<ProgramView> borrow(std::shared_ptr<program::Program> program, listing::ListingModel& model, edit::Editor& editor,
                                                           std::string path, settings::Context context,
                                                           std::function<Result<void>(const std::string&, const std::function<Result<void>()>&)> step);
  /// Raises gy.Error for what a Python analyzer's program can't do.
  void refuse_in_analysis(std::string_view what) const;
  [[nodiscard]] bool closed() const { return model == nullptr; }
  void close();
  /// The model, or gy.Error raised for a program that's closed.
  [[nodiscard]] listing::ListingModel& live();
  /// Takes what the application has changed since (the inbox's batches), or closes with it. Only
  /// between a script's steps (Host::sync_views): never while an API call holds what it read.
  void follow();
  /// Load Libraries for a program a script opened: its libraries loaded into its project
  /// and saved, it linked to them as one step of undo; `named` are library options by name.
  /// `on_conflict` is what a library whose name the project has gets: "refuse", "replace" or
  /// "keep_both".
  [[nodiscard]] Result<importer::ImportResult> load_libraries(const std::vector<std::pair<std::string, std::string>>& named, const std::string& on_conflict);

  /// Functions and stored symbols by name and by full name ("ns::name"), built on first use.
  struct Names {
    std::unordered_multimap<std::string, std::int64_t> functions, function_paths, symbols, symbol_paths;
  };
  [[nodiscard]] const Names& names();
  /// The program's trees, read once per change (p.trees).
  [[nodiscard]] const std::vector<program::ProgramTree>& trees();

  /// The program's decompiler processes, started when first wanted, with the application's
  /// decompiler settings.
  [[nodiscard]] Result<decomp::DecompilerPool*> decompiler();

  /// Where the program's own settings and its functions' resolve: for the
  /// application's program as the application says, for one a script opened as its project's
  /// sidecar has them. Good once settings_store() has been asked.
  decomp::ProgramScopes scopes;
  /// The store those scopes are read from: the application's, or the project's own copy with
  /// its scopes read in on the first call.
  [[nodiscard]] Result<const settings::Store*> settings_store();
  /// What puts the specs' and the program's fixups into an instruction's raw p-code, as a
  /// decompile is served it. Made when first wanted.
  [[nodiscard]] Result<const decomp::SeenPcode*> seen_pcode();

  /// Why it can't be written, or nothing: asked before the editor is made.
  [[nodiscard]] std::optional<std::string> why_read_only();
  /// Applies an item now, as part of the run's step of undo, and gives what it made (a new
  /// label's id …). Raises gy.ReadOnly, gy.NotFound or gy.Conflict.
  changeset::Value write(changeset::Item item);
  /// A write while the run's writes are an AI's (gy.provenance.ai): its source the AI's and
  /// its provenance record beside it, as a reviewed proposal's are, unless the overwrite policy's AI
  /// row protects what it would replace (gy.Conflict).
  changeset::Value write_as_ai(changeset::Item item, const std::string& record);
  /// Opens a block, or joins the one that's open. `items` collects what it writes.
  void begin_block(std::string name, bool dry, std::shared_ptr<changeset::ChangeSet> items);
  /// Ends it: kept if `ok` and it isn't a dry run, else taken back, all of it.
  void end_block(bool ok);
  /// Applies a ChangeSet's items as one step of undo, all or nothing.
  void apply(const changeset::ChangeSet& changes);
  /// Undo and redo, one step; false where there's none.
  bool undo();
  bool redo();
  [[nodiscard]] bool can_undo();
  [[nodiscard]] bool can_redo();
  /// Whether it has changes that aren't saved, and saving them as the program's next version.
  [[nodiscard]] bool modified();
  /// Whether the application is analyzing it.
  [[nodiscard]] bool analyzing();
  /// Runs the native analyzers over it, as `geryon-cli analyze` does, and waits; for one of the
  /// application's, asks the application to and waits for that. `only` and `disable` name
  /// analyzers, over the program's own options.
  /// With a `worker`, it runs first in place of the analysis of everything, then what it
  /// scheduled (Load PDB's), and the program isn't marked analyzed.
  [[nodiscard]] Analyzed analyze(const std::vector<std::string>& only, const std::vector<std::string>& disable,
                                 std::function<Result<void>(analysis::Manager&)> worker = {});
  void save();
  /// Set Language to another language, as the project tree does it: the program,
  /// saved, changed on disk (importer::set_language) and read again into this view. What the script
  /// held of it from before (addresses, handles) is of the program as it was. A refusal leaves it
  /// as it was, read again.
  void change_language(const std::string& language, const std::string& compiler);
  /// Where a source file the program names is read from, as the window reads it: Geryon's
  /// own transforms, Ghidra's, then sources.path_map; none where none applies.
  [[nodiscard]] std::optional<std::filesystem::path> resolve_source(const program::SourceFile& file);
  /// An editor to read the program's types through (C export's header): the run's, else
  /// one made as a first write makes it. None for the application's own program, or one that
  /// can't be written.
  [[nodiscard]] Result<edit::Editor*> reading_editor();

 private:
  /// Asks the application, and waits for it without Python's lock: what it made, or its error
  /// raised. An interrupt gives the request up if the application hasn't taken it yet.
  /// `all_or_nothing` begins the message of a set the application refused whole (a block at its
  /// end, a ChangeSet), which is a conflict whatever it didn't find.
  changeset::Value ask(SharedProgram::Request request, std::string_view all_or_nothing = {});
  /// The model takes what the editor's last step, undo or redo changed: read anew where every
  /// address may have moved (an image base set, or taken back).
  void model_follows();
  /// The same, with what the application refused given back, not raised.
  [[nodiscard]] Result<changeset::Value> ask_for(SharedProgram::Request request);
  /// A decompiler op's item takes the decompiler's output for its function with it, of the
  /// function as this view has it now: what the op works from wherever it is applied.
  void attach_decompile(changeset::Item& item);
  /// Starts the block's own view of the application's program, at its first write.
  void start_overlay();
  /// One of the application's answers about its program: "can_undo", "can_redo", "modified".
  [[nodiscard]] bool shared_state(const char* what);
  /// The editor, made at the first write; gy.ReadOnly raised where the program can't be written.
  edit::Editor& writer();
  /// The model changes: nothing may be reading it, and what was worked out from it is stale.
  void before_change();
  std::unique_ptr<Names> names_;
  std::optional<std::vector<program::ProgramTree>> trees_;
  const settings::Store* scoped_ = nullptr;
  /// The program as it was before a language change: what the script still holds of it points
  /// into its address spaces.
  std::vector<std::shared_ptr<program::Program>> retired_;
};

/// Opens a project: for writing where that can be (taking Ghidra's lock), else to read, with why
/// in read_only_reason. `read_only` asks for reading alone and takes no lock.
[[nodiscard]] Result<std::shared_ptr<ProjectHandle>> open_project(const std::filesystem::path& path, bool read_only);
/// The project paths of its programs, sorted.
[[nodiscard]] Result<std::vector<std::string>> program_paths(const ProjectHandle& project);
/// Opens a program of the project, or gives the one already open.
[[nodiscard]] Result<std::shared_ptr<ProgramView>> open_program(const std::shared_ptr<ProjectHandle>& project, std::string_view path);
/// gy.load: imports a file natively into a project made for it, in a directory of its own under
/// `scripting.load.directory`, and opens the program. The project and its directory go when the
/// program closes.
[[nodiscard]] Result<std::shared_ptr<ProgramView>> load_file(const LoadRequest& request);


}  // namespace geryon::script::detail
