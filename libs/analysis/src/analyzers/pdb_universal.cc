// PdbUniversalAnalyzer: a PE program's PDB, found where PdbAnalyzerCommon.findPdb looks (the
// "PDB File" option, else the symbol store and servers), read and applied.

#include <exception>
#include <filesystem>
#include <new>
#include <regex>
#include <system_error>
#include <utility>

#include "geryon/analysis/pdb_load.hh"
#include "../pdb/applicator.hh"
#include "../pdb/locate.hh"
#include "analyzers.hh"
#include "geryon/compat/compat.hh"
#include "geryon/formats/bytes.hh"
#include "geryon/formats/pdb/pdb.hh"

namespace geryon::analysis {

namespace {

constexpr const char* kName = "PDB Universal";
constexpr const char* kPdbFileOption = "PDB Universal.PDB File";  // PdbAnalyzerCommon.OPTION_NAME_PDB_FILE
constexpr const char* kPdbLoaded = "PDB Loaded";

/// PdbParser.parse and deserialize; a PdbException or IOException as Throwable.toString shows it.
Result<std::unique_ptr<formats::pdb::Pdb>> read_pdb(const std::filesystem::path& file, std::string& error) {
  try {
    auto provider = formats::ByteProvider::open(file);
    if (!provider) {
      error = "java.io.FileNotFoundException: " + file.string() + " (No such file or directory)";
      return nullptr;
    }
    auto pdb = formats::pdb::Pdb::parse(std::move(*provider));
    pdb->deserialize_directory();
    pdb->deserialize_type_streams();
    return pdb;
  } catch (const formats::pdb::PdbError& e) {
    error = std::string("ghidra.app.util.bin.format.pdb2.pdbreader.PdbException: ") + e.what();
  } catch (const formats::IoError& e) {
    error = formats::java_text(e);
  }
  return nullptr;
}

/// The PDB's writes under PDB Universal's row of the overwrite matrix (debug information) where
/// they're made outside its turn: Load PDB's worker and the deferred function internals.
class PdbRow {
 public:
  explicit PdbRow(Manager& manager) : manager_(manager), was_(manager.use_row(edit::OverwriteWriter::DebugInfo, kName)) {}
  ~PdbRow() { manager_.restore_row(std::move(was_)); }
  PdbRow(const PdbRow&) = delete;
  PdbRow& operator=(const PdbRow&) = delete;

 private:
  Manager& manager_;
  std::pair<const edit::OverwriteRow*, std::string> was_;
};

/// ProcessPdbFunctionInternalsCommand: the PDB read again, its deferred work applied.
class FunctionInternals final : public Command {
 public:
  FunctionInternals(std::filesystem::path file, pdb::ApplicatorOptions options, std::shared_ptr<pdb::AnalysisState> state)
      : file_(std::move(file)), options_(std::move(options)), state_(std::move(state)) {}
  [[nodiscard]] std::string_view name() const override { return "PDB Universal Function Internals"; }
  [[nodiscard]] Result<void> apply(Manager& manager) override {
    std::string error;
    auto pdb = read_pdb(file_, error);
    if (!pdb) return std::unexpected(pdb.error());
    if (!*pdb) {
      manager.log(name(), "Issue processing PDB file:  " + file_.string() + ":\n   " + error);
      return {};
    }
    const PdbRow row(manager);
    auto r = pdb::apply_function_internals(manager, **pdb, file_.string(), options_, *state_);
    if (!r) return std::unexpected(r.error());
    return {};
  }

 private:
  std::filesystem::path file_;
  pdb::ApplicatorOptions options_;
  std::shared_ptr<pdb::AnalysisState> state_;
};

class PdbUniversal final : public Analyzer {
 public:
  PdbUniversal()
      : Analyzer(kName,
                 "Platform-independent PDB analyzer (No XML support).\nNOTE: still undergoing development, so options may change.\n"
                 "PDB Symbol Server searching is configured in Edit -> Symbol Server Config.\n",
                 AnalyzerType::Byte) {
    set_default_enabled(true);
    set_priority(priority::kFormat + 1);  // FORMAT_ANALYSIS.after()
    set_one_time();
    // registerOptions: the untrusted servers, PdbReaderOptions' (none outside developer mode),
    // then PdbApplicatorOptions' analyzer options.
    add_option({"Search untrusted symbol servers", false, "If checked, allow searching untrusted symbol servers for PDB files.", {}});
    add_option({"Import Source Line Info", true,
                "Create source map entries containing the source code filename, line number, address, and length at each location provided in the PDB data.",
                {}});
  }

  [[nodiscard]] edit::OverwriteWriter writer() const override { return edit::OverwriteWriter::DebugInfo; }

  /// PdbAnalyzerCommon.canAnalyzeProgram: the PE loader's format.
  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    return p.option("Program Information", "Executable Format").value_or("").find("Portable Executable (PE)") != std::string::npos;
  }

  /// PdbApplicatorOptions' options under ghidra.pdb.developerMode, less Composite Layout Choice
  /// (not ported).
  [[nodiscard]] std::vector<OptionSpec> developer_options() const override {
    return {
        {"Control", std::string("ALL"), "Applicator processing control.", {"ALL", "DATA_TYPES_ONLY", "PUBLIC_SYMBOLS_ONLY"},
         "ghidra.app.util.pdb.pdbapplicator.PdbApplicatorControl"},
        {"Apply Code Scope Block Comments", false, "If checked, pre/post-comments will be applied when code scope blocks are specified.", {}},
        {"Apply Instruction Labels", false, "If checked, labels associated with instructions will be applied.", {}},
        {"Exclude Instruction Labels", std::string("$a"), "Regular expression describing instruction labels to be excluded when \"Apply Instruction Labels\" is enabled.", {}},
        {"Address Remap Using Existing Symbols", false, "If checked, attempts to remap address to those matching existing public symbols.", {}},
        {"Allow demote mangled symbol from primary", true,
         "If checked, allows a mangled symbol to be demoted from primary if a possibly better data type can be laid down with a nonmangled symbol.", {}},
        {"Apply Function Variables", false, "If checked, attempts to apply function parameters and local variables for program functions.", {}},
    };
  }

  void options_changed(const program::Program&) override {
    allow_untrusted_ = option_bool("Search untrusted symbol servers");
    options_.apply_source_lines = option_bool("Import Source Line Info");
    if (!has_option("Control")) return;
    const std::string& control = option_text("Control");
    options_.control = control == "DATA_TYPES_ONLY"       ? pdb::ApplicatorOptions::Control::DataTypesOnly
                       : control == "PUBLIC_SYMBOLS_ONLY" ? pdb::ApplicatorOptions::Control::PublicSymbolsOnly
                                                          : pdb::ApplicatorOptions::Control::All;
    options_.apply_code_scope_block_comments = option_bool("Apply Code Scope Block Comments");
    options_.apply_instruction_labels = option_bool("Apply Instruction Labels");
    // validatePattern: one that doesn't compile goes back to the default (Java also restores the
    // program's stored option, which reading options here can't).
    options_.exclude_instruction_labels = option_text("Exclude Instruction Labels");
    try {
      (void)std::regex(options_.exclude_instruction_labels);
    } catch (const std::regex_error&) {
      options_.exclude_instruction_labels = "$a";
    }
    options_.remap_addresses = option_bool("Address Remap Using Existing Symbols");
    options_.allow_demote_mangled_primary = option_bool("Allow demote mangled symbol from primary");
    options_.apply_function_variables = option_bool("Apply Function Variables");
  }

  void analysis_ended(Manager&) override { ran_ = false; }

  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet& set) override {
    // Once for each transaction, and only for the whole of memory.
    if (ran_) return false;
    ran_ = true;
    const program::AddressSet& memory = manager.model().memory();
    if (set.intersection(memory).count() != memory.count()) return false;
    const program::Program& p = manager.program();
    if (p.option("Program Information", kPdbLoaded) == "true") return true;  // "Skipping PDB analysis since it has previously run."
    const std::optional<std::filesystem::path> file = find(manager);
    if (!file) {
      manager.log(kName, "Warning: Could not find an appropriate PDB file; see log");
      return false;
    }
    std::string error;
    auto pdb = read_pdb(*file, error);
    if (!pdb) return std::unexpected(pdb.error());
    if (!*pdb) {
      manager.log(kName, "Issue processing PDB file:  " + file->string() + ":\n   " + error);
      return false;
    }
    // The analysis state lives as long as this analysis: the command scheduled holds it.
    auto state = pdb::new_analysis_state();
    auto applied = pdb::apply_types_and_main_symbols(manager, **pdb, file->string(), options_, *state);
    if (!applied) return std::unexpected(applied.error());
    if (!*applied) return false;
    // DATA_TYPE_PROPOGATION.after().after().after(); the reporting command after it only logs.
    manager.schedule(std::make_unique<FunctionInternals>(*file, options_, std::move(state)), priority::kDataTypePropagation + 3);
    return true;
  }

 private:
  /// PdbAnalyzerCommon.findPdb.
  std::optional<std::filesystem::path> find(Manager& manager) const {
    const program::Program& p = manager.program();
    const auto info = pdb::symbol_file_info(p);
    if (!info) return std::nullopt;  // "missing PDB information in program metadata"
    std::optional<std::filesystem::path> file;
    if (const auto chosen = p.option("Analyzers", kPdbFileOption)) {
      // A compressed one chosen: what it holds.
      auto unpacked = pdb::uncompressed(std::filesystem::path(*chosen));
      if (!unpacked) return std::nullopt;
      file = *unpacked;
    } else {
      file = pdb::find_pdb(*info, pdb::symbol_search(p, manager.pdb_symbol_storage(), manager.pdb_symbol_search(), allow_untrusted_, info->name()));
      if (!file) return std::nullopt;
    }
    std::error_code ec;
    if (!std::filesystem::is_regular_file(*file, ec)) return std::nullopt;  // "specified file does not exist or is not readable"
    return file;
  }

  bool ran_ = false;
  bool allow_untrusted_ = false;
  pdb::ApplicatorOptions options_;
};

}  // namespace

void add_pdb_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<PdbUniversal>()); }

std::optional<PdbIdentity> pdb_identity(const program::Program& program) {
  const auto info = pdb::symbol_file_info(program);
  if (!info) return std::nullopt;
  PdbIdentity out;
  out.file = info->path;
  out.unique_id = info->unique_name();
  out.age = info->ids.age;
  out.loaded = program.option("Program Information", kPdbLoaded) == "true";
  out.analyzed = program.option("Program Information", "Analyzed") == "true";
  return out;
}

std::vector<PdbFound> find_pdb_files(const program::Program& program, const std::string& storage, const std::vector<std::string>& search, bool allow_untrusted,
                                     bool ignore_age, bool ignore_guid, bool local_only) {
  std::vector<PdbFound> out;
  const auto info = pdb::symbol_file_info(program);
  if (!info) return out;
  for (const pdb::PdbCandidate& c : pdb::find_pdbs(*info, pdb::symbol_search(program, storage, search, allow_untrusted, info->name()), ignore_age, ignore_guid, local_only)) {
    const pdb::SymbolFileInfo found{c.file.string(), c.ids};
    out.push_back({c.file, c.location, found.unique_name(), c.ids.age, std::string(pdb::match_name(c.match)), c.compressed});
  }
  return out;
}

std::optional<PdbFound> pdb_file_identity(const std::filesystem::path& file) {
  // A compressed one's are those of what it holds.
  const auto readable = pdb::uncompressed(file);
  if (!readable) return std::nullopt;
  const auto ids = pdb::pdb_identifiers(*readable);
  if (!ids) return std::nullopt;
  const pdb::SymbolFileInfo found{file.string(), *ids};
  return PdbFound{file, file.parent_path().string(), found.unique_name(), ids->age, {}, pdb::is_compressed(file.filename().string())};
}

void set_cab_unpacker(std::function<Result<std::filesystem::path>(const std::filesystem::path&)> unpacker) {
  pdb::set_cab_unpacker(std::move(unpacker));
}

Result<bool> load_pdb(Manager& manager, const std::filesystem::path& given, const PdbLoadOptions& asked) {
  // A compressed file is read from what it holds, unpacked; the option records the one given.
  auto unpacked = pdb::uncompressed(given);
  if (!unpacked) {
    manager.log(kName, "Issue processing PDB file:  " + given.string() + ":\n   " + unpacked.error().message);
    return false;
  }
  const std::filesystem::path& file = *unpacked;
  const PdbControl control = asked.control;
  const bool record = asked.record;
  // new PdbApplicatorOptions(): Ghidra's defaults, and the dialog's control.
  pdb::ApplicatorOptions options;
  options.apply_source_lines = asked.source_lines;
  options.control = control == PdbControl::DataTypesOnly       ? pdb::ApplicatorOptions::Control::DataTypesOnly
                    : control == PdbControl::PublicSymbolsOnly ? pdb::ApplicatorOptions::Control::PublicSymbolsOnly
                                                               : pdb::ApplicatorOptions::Control::All;
  auto state = pdb::new_analysis_state();
  try {
    std::string error;
    auto pdb = read_pdb(file, error);
    if (!pdb) return std::unexpected(pdb.error());
    if (!*pdb) {
      manager.log(kName, "Issue processing PDB file:  " + file.string() + ":\n   " + error);
      return false;
    }
    // As the analyzer's turn would have it: the PDB may replace imported names.
    const PdbRow row(manager);
    auto applied = pdb::apply_types_and_main_symbols(manager, **pdb, file.string(), options, *state);
    if (!applied) return std::unexpected(applied.error());
    if (!*applied) return false;
  } catch (const std::bad_alloc&) {
    throw;
  } catch (const std::exception& e) {
    // LoadPdbTask: the worker's exception reported; what it applied before it stays, and nothing
    // more is scheduled.
    manager.log(kName, "Error processing PDB file:  " + file.string() + ".\n" + e.what());
    return false;
  }
  manager.schedule(std::make_unique<FunctionInternals>(file, options, std::move(state)), priority::kDataTypePropagation + 3);
  if (record) {
    // PDB Universal.PDB File, a FILE_TYPE option, as the analyzer's options panel stores it.
    const auto type = compat::Profile::lookup(manager.program().profile().option_types, "FILE_TYPE");
    if (!type) return fail(Errc::Unsupported, "the profile has no FILE_TYPE option type");
    if (auto r = manager.step("Record PDB File", [&]() { return manager.editor().set_option("Analyzers", kPdbFileOption, *type, given.string()); }); !r) {
      return std::unexpected(r.error());
    }
  }
  // scheduleAdditionalAnalysis: what the PDB laid down, analyzed where the program has it on.
  const program::AddressSet& memory = manager.model().memory();
  const auto once = [&](const char* name) {
    const Analyzer* registered = manager.analyzer(name);
    // analysisProperties.getBoolean: the program's option, else the analyzer's default.
    if (registered == nullptr || !manager.enabled(*registered)) return;
    // A new analyzer, as LoadPdbTask makes one: its options' defaults, not the program's.
    for (auto& fresh : native_analyzers()) {
      if (fresh->name() == name) {
        manager.schedule_one_time(std::shared_ptr<Analyzer>(std::move(fresh)), memory);
        return;
      }
    }
  };
  if (control == PdbControl::All) once("Disassemble Entry Points");
  if (control != PdbControl::DataTypesOnly) once("Demangler Microsoft");
  return true;
}

Result<void> run_load_pdb(Manager& manager, const std::filesystem::path& file, const PdbLoadOptions& options) {
  auto loaded = load_pdb(manager, file, options);
  if (!loaded) return std::unexpected(loaded.error());
  if (!*loaded) return fail(Errc::Parse, "Load PDB failed: " + (manager.messages().empty() ? file.string() : manager.messages().back()));
  return {};
}

const PdbFound* first_loadable(const std::vector<PdbFound>& found, bool ignore_age, bool ignore_guid) {
  for (const PdbFound& f : found) {
    if (f.match == "exact" || ignore_age || ignore_guid) return &f;
  }
  return nullptr;
}



}  // namespace geryon::analysis
