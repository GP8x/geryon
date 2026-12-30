#pragma once

#include <atomic>
#include <filesystem>
#include <map>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/store.hh"
#include "geryon/lang/language.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/project/project.hh"

namespace geryon::db {
struct Changes;
}
namespace geryon::edit {
class Editor;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class Program;
}

namespace geryon::importer {

/// Where PE ordinal lookup's symbol tables are: each with win16, win32 and win64 below.
struct SymbolDirs {
  std::filesystem::path shipped;      ///< Ghidra's Features/Base/data/symbols
  std::filesystem::path ghidra_user;  ///< Ghidra's user settings' symbols
  std::filesystem::path own;          ///< Geryon's data directory's symbols
  bool write_ghidra = false;          ///< import.exports_files is "ghidra"
};

/// What to import, and how (ProgramLoader's builder, as analyzeHeadless drives it).
struct ImportRequest {
  std::filesystem::path file;
  /// The program's name; empty for the file's.
  std::string name;
  /// The project folder it goes in, made if missing.
  std::string folder = "/";
  /// The loader's name; empty for the first that takes the file.
  std::string loader;
  /// With a language, its spec (the compiler spec, else the language's default); without, the
  /// first preferred one.
  std::string language;
  std::string compiler_spec;
  /// analyzeHeadless's `-loader-<arg> <value>` pairs, applied to the loader's options.
  std::vector<std::pair<std::string, std::string>> loader_args;
  /// Geryon's settings loaders read (import.dbg_parent, import.dbg_comments), by key.
  std::map<std::string, std::string> loader_settings;
  /// Options set by their names, after `loader_args`, as Option.parse reads the value: Geryon's
  /// way to set those with no command-line argument (`geryon-cli import --option`).
  std::vector<std::pair<std::string, std::string>> named_options;
  /// Replace a program already at the name (-overwrite); otherwise that's an error.
  bool overwrite = false;
  /// What a program whose name the project already has gets, decided before anything's saved:
  /// refused, the whole load with it (HeadlessAnalyzer); replaced at its save
  /// (`overwrite` is this); or saved as "name.0", "name.1" … beside it (Loaded.save's names:
  /// "Keep both"), the load's links to it following.
  enum class OnConflict { Refuse, Replace, KeepBoth };
  OnConflict on_conflict = OnConflict::Refuse;
  [[nodiscard]] OnConflict conflict() const { return overwrite ? OnConflict::Replace : on_conflict; }
  /// The choice for libraries the load finds, when it differs (the import dialog keeps both, as
  /// Ghidra's does, where the user chose to skip a taken file).
  std::optional<OnConflict> library_on_conflict;
  [[nodiscard]] OnConflict library_conflict() const { return library_on_conflict.value_or(conflict()); }
  /// analyzeHeadless's import (geryon-cli): a primary program with no initialized memory has
  /// nothing to work with, and nothing the load made is saved (HeadlessAnalyzer's "No memory
  /// blocks were defined"). The import dialog saves it, as Ghidra's does.
  bool headless = false;
  /// Reached by a batch walk (processFS), not named on the command line: what headless reports of
  /// it names it by its fully qualified FSRL, its MD5 included.
  bool walked = false;
  /// analyzeHeadless -librarySearchPaths: the library search paths for this import, in place of
  /// the project's.
  std::optional<std::vector<std::string>> library_search_paths;
  /// The list for a project that keeps none of its own (the import.library_search_paths setting);
  /// Ghidra's defaults when empty.
  std::vector<std::string> default_search_paths;
  /// How many libraries load at once (import.library_jobs); 0 for the host's threads, at most
  /// four.
  int library_jobs = 0;
  /// PE ordinal lookup's tables.
  SymbolDirs symbols;
  /// The import dialog's options, in place of the loader's defaults and `loader_args`, for the
  /// spec `spec` gives.
  std::optional<std::vector<loaders::Option>> options;
  std::optional<loaders::LoadSpec> spec;
  const std::atomic<bool>* canceled = nullptr;
};

struct ImportedProgram {
  std::string path;  ///< in the project
  std::string language;
  std::string compiler_spec;
};

/// What an import did: the programs, how, and what the loader said (the import summary).
struct ImportResult {
  std::string loader;
  loaders::LoadSpec spec;
  std::vector<loaders::Option> options;
  std::vector<ImportedProgram> programs;
  /// Programs whose save failed (Loaded.save's IOException, "Save failed for"), with why: the
  /// others were saved, and their links to these dangle.
  std::vector<std::pair<std::string, std::string>> unsaved;
  /// Files a program replaced (`overwrite`), and programs saved under another name than the one
  /// asked for ("Keep both"), from and to.
  std::vector<std::string> replaced;
  std::vector<std::pair<std::string, std::string>> renamed;
  std::vector<std::string> log;
  /// The loader's MessageLog as its toString gives it (what ProgramLoader echoes to Ghidra's log).
  std::string log_text;
};

/// How a batch import walks what it's given (analyzeHeadless -recursive [depth]).
struct BatchOptions {
  bool recursive = false;
  /// How many containers deep to open; none for 1 under a file, 0 under a directory.
  std::optional<int> depth;
};

/// A file a batch import came to, where it went and what importing it did.
struct BatchItem {
  std::string source;  ///< its path, or a container's file's FSRL
  std::string folder;  ///< the project folder it went in
  bool skipped = false;  ///< left out, `result` saying why
  Result<ImportResult> result;
  /// What ProgramLoader echoed of the load, which an import that fails at its save still has.
  std::string log_text;
};

/// What the import dialog shows of a file: the native loaders that take it with their
/// specs and the one chosen, or why it goes to Ghidra's headless import instead.
struct FilePlan {
  std::filesystem::path file;
  std::vector<loaders::SupportedSpecs> supported;
  std::optional<loaders::LoadSpec> chosen;  ///< the first preferred, as headless picks it
  bool container = false;                   ///< a native file system opens it: what's in it imports
  bool native = false;
  std::string reason;  ///< why it isn't native
  /// One of the Apple inputs left to Ghidra (what it is): the import dialog sends it to
  /// Ghidra's headless import unless told otherwise.
  std::optional<std::string> ghidra;
};

/// A file to import: a path on disk, or an FSRL to a file inside containers, whose bytes
/// are found (each container's MD5 it gives checked). What an import request's `file` may be.
[[nodiscard]] Result<loaders::ByteProvider> open_source(const std::filesystem::path& file);

/// HeadlessAnalyzer.checkValidFilename's test, LocalFileSystem.isValidNameCharacter: a file
/// name's first character a project can't hold (a control character, one past U+00FF, or one of
/// / \ ' ` " * : < > ? |).
[[nodiscard]] std::optional<char32_t> invalid_name_character(std::string_view name);

/// The message of an import stopped by its request's `canceled` (TaskMonitor.checkCancelled's
/// CancelledException), which a load's error ends with.
inline constexpr std::string_view kCanceled = "Operation cancelled";
[[nodiscard]] inline bool is_cancellation(const Error& e) { return e.message == kCanceled || e.message.ends_with(": " + std::string(kCanceled)); }

/// What a program holds, for a loader loading into it.
[[nodiscard]] loaders::ExistingProgram existing_program(const program::Program& program);

/// ExternalSymbolResolver.openLibraryFile: the program a project file (found by its pathname)
/// holds, opened to read, or why it can't be, in Java's words ("Dangling external path: …"
/// where there's no file).
[[nodiscard]] Result<std::unique_ptr<program::Program>> open_library_program(const std::optional<project::FileEntry>& file, const std::string& path,
                                                                             const lang::LanguageRegistry& languages, const compat::Profile& profile);
/// ExternalSymbolResolver.isExportedSymbol's names: the labels and functions in the global
/// namespace at external entry points ("unreadable symbols" where they can't be read).
[[nodiscard]] Result<std::set<std::string>> exported_names(const program::Program& library);

/// Load Libraries for a program already imported: what Ghidra's dialog would load with.
struct LibraryPlan {
  std::string loader;        ///< the loader of the program's format
  loaders::LoadSpec spec;    ///< in the program's language and compiler spec
  /// LoadLibrariesOptionsDialog's options, Only Load Libraries and Load Libraries From Disk on,
  /// and the depth (Ghidra keeps it at 1 unoffered; Geryon offers it).
  std::vector<loaders::Option> options;
};

/// A library a program needs, as Load Libraries would find it now, nothing loaded (its preview).
struct LibraryLookup {
  enum class State { Linked, InProject, OnDisk, WrongArchitecture, Missing };
  std::string name;
  State state = State::Missing;
  std::string where;  ///< the linked path, the project path, or the file on disk
};
[[nodiscard]] std::string_view library_state_name(LibraryLookup::State state);

/// Imports files natively: finds a loader and load spec as Ghidra does, has the
/// loader make its ChangeSets, creates each program, applies them, does what every Ghidra loader
/// does after (program information, processor labels), and saves into the project.
class Importer {
 public:
  Importer(const lang::LanguageRegistry& languages, const lang::OpinionService& opinions, const compat::Profile& profile,
           db::StoreOptions store = {}, std::filesystem::path install = {})
      : languages_(languages), opinions_(opinions), profile_(profile), store_(std::move(store)), install_(std::move(install)) {}

  [[nodiscard]] loaders::Environment environment() const { return {languages_, opinions_, profile_, install_}; }
  /// How what it saves is stored.
  [[nodiscard]] const db::StoreOptions& store() const { return store_; }

  /// Into a project open for writing. `log_text` gets the loader's MessageLog once the load is
  /// done, as ProgramLoader echoes it, whether the save then fails or not (Loaded.save makes the
  /// program's folder and file: a name the project can't hold fails there).
  [[nodiscard]] Result<ImportResult> import(project::Project& project, const ImportRequest& request, std::string* log_text = nullptr) const;
  /// The project path the request's file would be saved at when the project has a file there
  /// already (its folder links followed); none when it hasn't (the conflict preflight: the
  /// primary's name, known before the load).
  [[nodiscard]] std::optional<std::string> taken(const project::Project& project, const ImportRequest& request) const;
  /// The bytes given, not the request's file: a container's file. The program's named for them.
  [[nodiscard]] Result<ImportResult> import(project::Project& project, const ImportRequest& request, const loaders::ByteProvider& provider,
                                            std::string* log_text = nullptr) const;

  /// A load whose programs stay in memory and then go (the whole-load fuzzers): the spec's loader
  /// with its default options, every item applied and what every Ghidra loader does after, but no
  /// libraries, links or save. `language` is the spec's, opened by the caller, who may share it
  /// between loads; `scratch` stands for the programs' item directories, never written to.
  [[nodiscard]] Result<ImportResult> trial_load(const loaders::ByteProvider& provider, const loaders::LoadSpec& spec, const loaders::Language& language,
                                                const std::filesystem::path& scratch) const;
  /// A program to load into in memory (the load-into fuzzers): the provider loaded as
  /// trial_load loads it, its first program kept open with an editor and a listing model.
  /// `language` is kept for the loads into it, so the caller keeps it while the base lives.
  struct TrialBase;
  [[nodiscard]] Result<std::shared_ptr<TrialBase>> trial_base(const loaders::ByteProvider& provider, const loaders::LoadSpec& spec,
                                                               const loaders::Language& language, const std::filesystem::path& scratch) const;
  /// Add to Program into a trial base, with `loader`'s spec in the base's language and its
  /// default options, every item applied, then undone: the base is as it was for the next.
  [[nodiscard]] Result<ImportResult> trial_load_into(TrialBase& base, const loaders::ByteProvider& provider, std::string_view loader) const;
  /// ExternalDebugFileSectionProvider's load: `file` in memory as `like` was imported
  /// (ImporterUtilities.getLoadSpec: from its first file bytes, the loader of its format and the
  /// spec in its language and compiler spec), by the ELF loader with that loader's default options
  /// for `file`. `scratch` is as trial_load's. NotFound where the spec isn't found.
  struct LoadedLike;
  [[nodiscard]] Result<std::shared_ptr<LoadedLike>> load_like(const program::Program& like, const std::filesystem::path& file,
                                                              const std::filesystem::path& scratch) const;
  [[nodiscard]] static listing::ListingModel& model_of(LoadedLike& loaded);
  /// An edit of a trial base's program as one step (the prototype fuzzer's), in the model
  /// after; then undone unless `keep`, so the base is as it was for the next.
  [[nodiscard]] Result<void> trial_edit(TrialBase& base, const std::function<Result<void>(edit::Editor&, listing::ListingModel&)>& edit, bool keep = false) const;
  /// A trial base's program to work on directly (analysis run in memory, Function ID's
  /// populate): its editor and its model, which the base keeps.
  [[nodiscard]] static std::pair<edit::Editor*, listing::ListingModel*> trial_program(TrialBase& base);

  /// analyzeHeadless -import over the request's file or directory (HeadlessAnalyzer's
  /// processWithImport): a directory's files, in a folder named for it, its subdirectories too
  /// when recursive; and when recursive, a file a native container file system opens, as what's
  /// in it, in a folder named for the file, containers `depth` deep. Names starting with a dot
  /// are left out, and files whose names a project can't hold. Every other file is imported as
  /// the request says, named for itself. Each file's outcome, in the order they came.
  [[nodiscard]] std::vector<BatchItem> import_batch(project::Project& project, const ImportRequest& request, const BatchOptions& options) const;

  /// LoaderService.getLoaderClassByName's test for analyzeHeadless -loader: one of Ghidra's loaders
  /// by its class's simple name, or a native loader by its name.
  [[nodiscard]] bool knows_loader(std::string_view name) const;

  /// The dialog's look at a file before importing it.
  [[nodiscard]] FilePlan plan(const std::filesystem::path& file) const;
  /// Add to Program's (AddToProgramDialog): the loaders that can load the file into a program,
  /// each with one spec, in the program's language and compiler spec, the first chosen.
  [[nodiscard]] FilePlan plan_into(const std::filesystem::path& file, const program::Program& program) const;
  [[nodiscard]] FilePlan plan_into(const loaders::ByteProvider& provider, const program::Program& program) const;
  /// A loader's options for a spec, what the project remembers (its state-keyed options) over the
  /// defaults; for loading into a program, with what it holds.
  [[nodiscard]] Result<std::vector<loaders::Option>> options_for(const project::Project& project, const loaders::LoadSpec& spec,
                                                                 const loaders::ByteProvider& provider,
                                                                 const loaders::ExistingProgram* into = nullptr) const;
  /// Add to Program (ImporterUtilities.addContentToProgram): the request's file loaded into an
  /// open program with its spec and options (the loader's defaults for none), as one step of undo
  /// ("Loading - <loader>"), all or nothing. The result has no programs; its log is what the
  /// summary shows. `model` is kept up to date as the items apply; `changed` gets what they did,
  /// for views to follow.
  /// Without the request's options, the loader's defaults for loading into the program take its
  /// `loader_args` and `named_options`. `log_text` gets the loader's MessageLog, failed or not.
  [[nodiscard]] Result<ImportResult> import_into(edit::Editor& editor, const program::Program& program, listing::ListingModel& model,
                                                 const ImportRequest& request, db::Changes* changed = nullptr,
                                                 std::string* log_text = nullptr) const;
  /// The same, of bytes in place of the request's file.
  [[nodiscard]] Result<ImportResult> import_into(edit::Editor& editor, const program::Program& program, listing::ListingModel& model,
                                                 const ImportRequest& request, const loaders::ByteProvider& provider,
                                                 db::Changes* changed = nullptr, std::string* log_text = nullptr) const {
    return load_into(editor, program, model, request, provider, changed, log_text, nullptr);
  }
  /// ImporterUtilities.showLoadLibrariesDialog's checks (Unsupported, in Ghidra's words: no file
  /// bytes, or no loader of the program's format that loads libraries), then the dialog's options.
  [[nodiscard]] Result<LibraryPlan> library_plan(const program::Program& program) const;
  /// Each library the program names (ExternalManager, in the loader's order, less itself and
  /// UNKNOWN) as the queue would find it with `request`'s options (the plan's, as changed): already
  /// linked, in the project's search folders, on disk, there but for another architecture, or not.
  [[nodiscard]] Result<std::vector<LibraryLookup>> library_preview(project::Project& project, const program::Program& program, listing::ListingModel& model,
                                                                   const std::string& path, const ImportRequest& request) const;
  /// Load Libraries (LoadLibrariesOptionsDialog's load, Only Load Libraries): the libraries loaded
  /// and saved as an import's are, to `request.options`' depth; then in the open program the
  /// processor's labels, its source languages and the links (and ELF's external symbols moved to
  /// their libraries), as one step of undo, "Load Libraries", left unsaved as Ghidra leaves it.
  /// The result's programs are the libraries saved; its log the dialog's.
  [[nodiscard]] Result<ImportResult> load_libraries(project::Project& project, edit::Editor& editor, const program::Program& program, listing::ListingModel& model,
                                                    const std::string& path, const ImportRequest& request, db::Changes* changed = nullptr,
                                                    std::string* log_text = nullptr) const;
  /// Has the project remember the state-keyed options' values, as the import dialog does.
  [[nodiscard]] Result<void> remember(const project::Project& project, const std::vector<loaders::Option>& options) const;
  /// The Import Results Summary of an imported program: its project file's name, when it changed
  /// and whether it's read-only, then the metadata its save wrote.
  [[nodiscard]] Result<std::vector<std::pair<std::string, std::string>>> summary(const project::Project& project, const std::string& path) const;
  /// The same of a program open in `editor`, its metadata as it is now (the program's getMetadata).
  [[nodiscard]] Result<std::vector<std::pair<std::string, std::string>>> summary(const project::Project& project, const std::string& path,
                                                                                 const edit::Editor& editor) const;

 private:
  /// import, the RuntimeException a file system throws not yet made the import's error.
  [[nodiscard]] Result<ImportResult> import_bytes(project::Project& project, const ImportRequest& request, const loaders::ByteProvider& provider,
                                                  std::string* log_text) const;
  /// import_into, in `open` when it's the spec's language rather than one opened for the load.
  [[nodiscard]] Result<ImportResult> load_into(edit::Editor& editor, const program::Program& program, listing::ListingModel& model,
                                               const ImportRequest& request, const loaders::ByteProvider& provider, db::Changes* changed,
                                               std::string* log_text, const loaders::Language* open) const;

  const lang::LanguageRegistry& languages_;
  const lang::OpinionService& opinions_;
  const compat::Profile& profile_;
  db::StoreOptions store_;
  std::filesystem::path install_;
};

}  // namespace geryon::importer
