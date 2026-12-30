#pragma once

#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/analysis/analyzer.hh"
#include "geryon/base/error.hh"
#include "geryon/decomp/computed.hh"
#include "geryon/decomp/inject.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/db/writer.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis {

/// A piece of work waiting its turn (BackgroundCommand).
class Command {
 public:
  virtual ~Command() = default;
  [[nodiscard]] virtual std::string_view name() const = 0;
  /// `manager` is canceled through its monitor. An error is logged, and analysis goes on.
  [[nodiscard]] virtual Result<void> apply(Manager& manager) = 0;
};

struct OpenArchive;

/// AutoAnalysisManager: which analyzers are waiting on what, and the order things happen in.
///
/// Changes go through step(), each one step of undo merged into the run's first, so that what's
/// been written can be read back at once from model(). Analyzers run one at a time, by priority;
/// what happens at the same priority happens in the order it was asked for.
class Manager {
 public:
  /// `model` is the Manager's to keep up to date while it runs. Both must outlive it. `install` is
  /// the Ghidra install, whose data files analyzers read.
  Manager(edit::Editor& editor, listing::ListingModel& model, std::filesystem::path install);
  /// One that only reads: for following values through code, changing nothing.
  Manager(listing::ListingModel& model, std::filesystem::path install);
  ~Manager();
  Manager(const Manager&) = delete;
  Manager& operator=(const Manager&) = delete;

  [[nodiscard]] edit::Editor& editor() { return *editor_; }
  [[nodiscard]] listing::ListingModel& model() { return model_; }
  [[nodiscard]] const program::Program& program() const { return model_.program(); }
  [[nodiscard]] Monitor& monitor() { return *monitor_; }
  [[nodiscard]] const std::filesystem::path& install() const { return install_; }
  /// A data type archive file opened read-only for the run, the first time an analyzer asks (the
  /// DataTypeManagerService's open archives): RTTI, exception handling and Apply Data Archives
  /// share one.
  [[nodiscard]] Result<const OpenArchive*> archive(const std::filesystem::path& file);
  /// What may be replaced.
  void set_overwrite_policy(edit::OverwritePolicy policy) { policy_ = std::move(policy); }
  /// What's been replaced and kept from being replaced since this was last asked.
  [[nodiscard]] std::vector<edit::Overwritten> take_overwritten();
  /// An analyzer's row of the policy for what it writes, until it returns.
  [[nodiscard]] std::pair<const edit::OverwriteRow*, std::string> use_row(const Analyzer* analyzer);
  /// The same for a writer of that kind and name (an importer run outside an analyzer).
  [[nodiscard]] std::pair<const edit::OverwriteRow*, std::string> use_row(edit::OverwriteWriter writer, const std::string& name);
  void restore_row(std::pair<const edit::OverwriteRow*, std::string> row);
  /// Whether the steps are outside the policy: edits that aren't overwrites, for which the
  /// editor writes as a person would. Gives what it was.
  bool set_unpoliced(bool on) { return std::exchange(unpoliced_, on); }
  /// How to run the decompiler, for the analyzers that use it. With none they do nothing.
  void set_decompiler(decomp::DecompilerPool::Options options) { decompiler_ = std::move(options); }
  [[nodiscard]] const decomp::DecompilerPool::Options& decompiler() const { return decompiler_; }
  /// A file loaded in memory as this program was (ImporterUtilities.getLoadSpec: the loader of
  /// its format, its language and compiler spec, the loader's default options), as
  /// ExternalDebugFileSectionProvider loads an external debug file; `owner` keeps it alive.
  struct LoadedFile {
    std::shared_ptr<void> owner;
    listing::ListingModel* model = nullptr;
  };
  using FileLoader = std::function<Result<LoadedFile>(const program::Program& like, const std::filesystem::path& file)>;
  /// The application's importer, for such files. With none, none is loaded.
  void set_file_loader(FileLoader loader) { file_loader_ = std::move(loader); }
  [[nodiscard]] const FileLoader& file_loader() const { return file_loader_; }
  /// The program's place in its project, for what reads the project's other programs
  /// (ExternalSymbolResolver): its pathname (DomainFile.getPathname), and what a project program
  /// exports, by its pathname (the error's message saying why it can't be read).
  struct ProjectFiles {
    std::string path;
    std::function<Result<std::set<std::string>>(const std::string& path)> exports;
  };
  /// With none, the program is in no project folder.
  void set_project_files(std::optional<ProjectFiles> files) { project_files_ = std::move(files); }
  [[nodiscard]] const std::optional<ProjectFiles>& project_files() const { return project_files_; }
  /// Where external debug files are looked for and kept (analysis.debug_files.search and
  /// .storage), in Ghidra's names.
  void set_debug_file_search(std::vector<std::string> search, std::string storage) {
    debug_file_search_ = std::move(search);
    debug_file_storage_ = std::move(storage);
  }
  [[nodiscard]] const std::vector<std::string>& debug_file_search() const { return debug_file_search_; }
  [[nodiscard]] const std::string& debug_file_storage() const { return debug_file_storage_; }
  /// Where PDBs are kept and looked for (analysis.pdb.symbol_storage and .symbol_search), in
  /// Ghidra's names: an empty storage is the program's import location.
  void set_pdb_symbol_search(std::string storage, std::vector<std::string> search) {
    pdb_symbol_storage_ = std::move(storage);
    pdb_symbol_search_ = std::move(search);
  }
  [[nodiscard]] const std::string& pdb_symbol_storage() const { return pdb_symbol_storage_; }
  [[nodiscard]] const std::vector<std::string>& pdb_symbol_search() const { return pdb_symbol_search_; }
  /// The Function ID databases added to the install's and those not used (analysis.function_id
  /// .added and .inactive), in Ghidra's forms: $GHIDRA_HOME or $USER_HOME may start a path.
  void set_function_id_files(std::vector<std::string> added, std::vector<std::string> inactive) {
    function_id_added_ = std::move(added);
    function_id_inactive_ = std::move(inactive);
  }
  [[nodiscard]] const std::vector<std::string>& function_id_added() const { return function_id_added_; }
  [[nodiscard]] const std::vector<std::string>& function_id_inactive() const { return function_id_inactive_; }

  /// Adds an analyzer, if it's for this program.
  void add(std::unique_ptr<Analyzer> analyzer);
  /// The analyzers, in the order they'd run.
  [[nodiscard]] std::vector<const Analyzer*> analyzers() const;
  [[nodiscard]] Analyzer* analyzer(std::string_view name);
  [[nodiscard]] bool enabled(const Analyzer& analyzer) const;
  void set_enabled(std::string_view name, bool on);
  /// Reads every analyzer's settings from the program's "Analyzers" options.
  void read_options();
  /// Analyzers off where the program's options don't say otherwise (analysis.default_off):
  /// read_options leaves them off unless the program stores them on. Set before read_options.
  void set_default_off(std::vector<std::string> names) { default_off_ = std::move(names); }

  // What's new. A restriction of none is the whole program.
  void re_analyze_all(const program::AddressSet* restrict = nullptr);
  void external_added();
  void block_added(const program::AddressSet& set);
  void code_defined(const program::AddressSet& set);
  void data_defined(const program::AddressSet& set);
  void function_defined(const program::AddressSet& set);
  void function_modifier_changed(const program::AddressSet& set);
  void function_signature_changed(const program::AddressSet& set);

  /// schedule(): `command` runs when nothing of a lower priority is waiting.
  void schedule(std::unique_ptr<Command> command, int priority);
  /// scheduleOneTimeAnalysis.
  void schedule_one_time(std::shared_ptr<Analyzer> analyzer, const program::AddressSet& set);
  /// The same, for an analyzer of this Manager's.
  void schedule_one_time(const Analyzer* analyzer, const program::AddressSet& set);
  /// The priority disassembly goes ahead of what's running at (getDisassemblyPriority).
  [[nodiscard]] int disassembly_priority() const;
  [[nodiscard]] int function_priority() const { return disassembly_priority() + 1; }
  /// getProtectedLocations: what's known to be code, which repairs leave be.
  [[nodiscard]] const program::AddressSet& protected_locations() const { return protected_; }
  void protect(const program::AddressSet& set) { protected_.add(set); }
  /// TransientProgramProperties' ANALYSIS_SESSION scope: what analyzers and what they call keep
  /// for the run, by key (the shared GoRttiMapper).
  [[nodiscard]] std::shared_ptr<void>& session(const std::string& key) { return session_[key]; }
  /// An AddressSetPropertyMap for this run: what analyzers leave for each other.
  [[nodiscard]] program::AddressSet& address_map(const std::string& name) { return address_maps_[name]; }
  /// Whether the program moves as it's loaded: the option if it's there, else by its relocations.
  [[nodiscard]] bool relocatable() const;
  /// Where the relocation table has entries.
  [[nodiscard]] const std::set<program::Address>& relocations() const;
  /// The specs' p-code snippets, compiled the first time they're wanted. None if they won't.
  [[nodiscard]] const decomp::InjectLibrary* inject();
  /// What a JVM or Dalvik program's language computes for its dynamic payloads (its
  /// PcodeInjectLibrary), opened the first time it's wanted. None for another language, or if it
  /// won't open.
  [[nodiscard]] const decomp::ComputedPayloads* computed();
  /// Whether changes are left unnoticed.
  bool set_ignore_changes(bool ignore);

  /// startAnalysis: runs what's waiting until there's nothing left, or until the monitor cancels.
  /// Its writes are a step of undo of their own; `joined`, they join the one before it: a worker's
  /// run that this manager made (Load PDB's), or the edit whose changes it's told of by notice().
  [[nodiscard]] Result<void> run(Monitor& monitor, bool joined = false);
  /// Lets what's waiting ahead of the running task go first (startAnalysis from within one).
  [[nodiscard]] Result<void> yield();
  /// Runs everything waiting, whatever its priority, from within a task: what a script's
  /// startAnalysis does while it runs as one (RecoverClassesFromRTTIScript's analyzeChanges).
  [[nodiscard]] Result<void> run_waiting();

  /// Changes the program, and takes in what it did. `body` is one step of undo's worth.
  [[nodiscard]] Result<void> step(const std::string& name, const std::function<Result<void>()>& body);
  /// Called between steps: it can wait, and whoever's using this can change the program meanwhile,
  /// handing over what they did to changed_outside().
  void set_checkpoint(std::function<void()> checkpoint) { checkpoint_ = std::move(checkpoint); }
  /// Whoever made this Manager is inside a step of the editor's, and steps go into that one. They
  /// aren't in the model until it's over.
  void use_callers_step() { callers_step_ = true; }
  /// For as long as it lasts, steps run in the step the caller is in (what one analyzer's step
  /// calls into another's code that makes steps of its own: DWARF's Go fixup and the Go mapper).
  class CallersStep {
   public:
    explicit CallersStep(Manager& m) : m_(m), was_(m.callers_step_) { m.callers_step_ = true; }
    ~CallersStep() { m_.callers_step_ = was_; }
    CallersStep(const CallersStep&) = delete;
    CallersStep& operator=(const CallersStep&) = delete;

   private:
    Manager& m_;
    bool was_;
  };
  [[nodiscard]] bool in_callers_step() const { return callers_step_; }
  using Stepper = std::function<Result<void>(const std::string& name, const std::function<Result<void>()>& body)>;
  /// Whoever made this Manager makes its steps, and brings the model up to date after each.
  void use_steps(Stepper stepper) { stepper_ = std::move(stepper); }
  /// Told of what each step changed.
  void set_published(std::function<void(const db::Changes&)> published) { published_ = std::move(published); }
  /// A change that came from elsewhere: analysis notices it, and it's a step of undo of its own.
  void changed_outside(const db::Changes& changes);
  /// A change that's already in the program and the model: what it brought wants analyzing.
  void notice(const db::Changes& changes) { events_.push_back(changes); }

  /// What analyzers had to say (MessageLog).
  void log(std::string_view analyzer, std::string message);
  /// MessageLog.appendMsg(message): with no originator.
  void log(std::string message);
  [[nodiscard]] const std::vector<std::string>& messages() const { return messages_; }
  /// How long each task has run in all, in milliseconds, by name.
  [[nodiscard]] const std::map<std::string, double>& times() const { return times_; }

 private:
  struct Scheduler;
  struct Queued {
    std::unique_ptr<Command> command;
  };
  class Task;
  class OneShot;
  void notify_added(std::vector<Scheduler*>& list, const program::AddressSet& set);
  void notify_removed(std::vector<Scheduler*>& list, const program::AddressSet& set);
  void schedule(Scheduler& scheduler);
  /// Runs tasks ahead of `limit`, or all of them.
  [[nodiscard]] Result<void> run_tasks(std::optional<int> limit);
  void cancel_queued();
  /// The domain events of what's happened since the last time.
  void flush_events();
  /// What step does after the editor's step: the model kept up, the events kept, the changes published.
  void after_step(const std::vector<edit::Editor::FunctionChange>& function_changes);
  std::vector<edit::Editor::FunctionChange> function_events_;

  edit::OverwritePolicy policy_;
  const edit::OverwriteRow* row_ = nullptr;
  bool unpoliced_ = false;
  std::string row_name_;
  std::function<void()> checkpoint_;
  std::function<void(const db::Changes&)> published_;
  edit::Editor* editor_ = nullptr;
  listing::ListingModel& model_;
  std::filesystem::path install_;
  std::map<std::filesystem::path, std::unique_ptr<OpenArchive>> archives_;
  decomp::DecompilerPool::Options decompiler_;
  FileLoader file_loader_;
  std::optional<ProjectFiles> project_files_;
  std::vector<std::string> debug_file_search_{".", "debuginfod-dir://$DEBUGINFOD_CLIENT_CACHE"};
  std::string debug_file_storage_ = "debuginfod-dir://$DEFAULT";
  std::string pdb_symbol_storage_;
  std::vector<std::string> pdb_symbol_search_;
  std::vector<std::string> function_id_added_, function_id_inactive_;
  Monitor idle_monitor_;
  Monitor* monitor_ = &idle_monitor_;
  std::vector<std::unique_ptr<Scheduler>> schedulers_;
  std::vector<std::string> default_off_;
  std::vector<Scheduler*> byte_, instruction_, function_, modifier_, signature_, data_;
  std::map<int, std::deque<std::unique_ptr<Command>>> queue_;
  std::optional<int> active_priority_;
  bool running_ = false;
  bool ignore_changes_ = false;
  bool callers_step_ = false;
  Stepper stepper_;
  bool merge_steps_ = false;  ///< the run has a step of undo that the next one joins
  std::vector<db::Changes> events_;
  program::AddressSet protected_;
  std::map<std::string, program::AddressSet> address_maps_;
  std::map<std::string, std::shared_ptr<void>> session_;
  mutable std::optional<std::set<program::Address>> relocations_;
  std::optional<decomp::InjectLibrary> inject_;
  bool inject_failed_ = false;
  std::unique_ptr<decomp::ComputedPayloads> computed_;
  bool computed_failed_ = false;
  std::vector<std::string> messages_;
  std::map<std::string, double> times_;
};

/// Every analyzer that's native, for a Manager to add.
[[nodiscard]] std::vector<std::unique_ptr<Analyzer>> native_analyzers();

/// What a run is asked of the native analyzers by name, over a program's own options: with
/// `only`, those on and every other off; then `disable`'s off. InvalidArgument for a name that
/// isn't an analyzer's.
[[nodiscard]] Result<std::map<std::string, bool>> enabled_by(const std::vector<std::string>& only, const std::vector<std::string>& disable);

}  // namespace geryon::analysis
