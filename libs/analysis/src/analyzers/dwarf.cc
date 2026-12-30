// DWARFAnalyzer of Ghidra 12.2: a program's DWARF imported once (types, functions, variables, line
// info), writing as debug info does: the program's own sections, else a Mach-O dSYM's, else
// an external debug file's, found where analysis.debug_files says (local locations only)
// and loaded as the program was, its symbols copied in first.

#include <cstdio>

#include "../dwarf/external.hh"
#include "../dwarf/importer.hh"
#include "../dwarf/program.hh"
#include "../dwarf/sections.hh"
#include "../dwarf/types.hh"
#include "analyzers.hh"
#include "geryon/analysis/beside.hh"
#include "geryon/edit/editor.hh"
#include "geryon/base/paths.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/formats/bytes.hh"

namespace geryon::analysis {

namespace {

constexpr std::string_view kElf = "Executable and Linking Format (ELF)";
constexpr std::string_view kPe = "Portable Executable (PE)";
constexpr std::string_view kMachO = "Mac OS X Mach-O";
constexpr std::string_view kLoaded = "DWARF Loaded";
constexpr std::string_view kExternalFile = "DWARF External Debug File";  // ExternalDebugFileSectionProvider's
constexpr int kBooleanOption = 4;  // OptionType.BOOLEAN_TYPE

/// What DWARFSectionProviderFactory found: the sections, and for an external debug file the
/// program it was loaded as and where it is.
struct Provider {
  dwarf::SectionSet sections;
  std::optional<Manager::LoadedFile> external;
  std::filesystem::path file;
};

class Dwarf final : public Analyzer {
 public:
  Dwarf()
      : Analyzer("DWARF", "Automatically extracts DWARF info from ELF/MachO/PE files.\nCopies symbols from external debug files into the program.", AnalyzerType::Byte) {
    set_default_enabled(true);
    set_priority(priority::kFormat + 1);  // FORMAT_ANALYSIS.after()
    set_one_time();
    // DWARFImportOptions.registerOptions, in its order.
    add_option({"Import Data Types", true, "Import data types defined in the DWARF debug info."});
    add_option({"Import Functions", true, "Import function information defined in the DWARF debug info\n(implies 'Import Data Types' is selected)."});
    add_option({"Output DWARF DIE Info", false, "Include DWARF DIE offset info in comments attached to the Ghidra datatype or function or variable created."});
    add_option({"Add Lexical Block Comments", false, "Add comments to the start of lexical blocks"});
    add_option({"Add Inlined Functions Comments", false, "Add comments to the start of inlined functions"});
    add_option({"Output Source Info", false,
                "Include source code location info (filename:linenumber) in comments attached to the Ghidra datatype or function or variable created."});
    add_option({"Create Function Signatures", true, "Create function signature data types for each function encountered in the DWARF debug data."});
    add_option({"Try To Pack Structs", true, "Try to pack structure/union data types."});
    add_option({"Import Local Variable Info", true, "Import local variable information from DWARF and attempt to create Ghidra local variables."});
    add_option({"Import Source Line Info", true,
                "Create source map entries containing the source code filename, line number, address, and length at each location provided in the DWARF data"});
    add_option({"Ignore Parameter Storage Info", false, "Ignore any function parameter storage info specifed, allow automatic layout."});
    add_option({"Default Calling Convention", std::string(), "Name of default calling convention to assign to functions (e.g. __cdecl, __stdcall, etc), or leave blank."});
    add_option({"Maximum Source Map Entry Length", std::int64_t{2000}, "Maximum length for a source map entry.  Longer lengths will be replaced with 0"});
    add_option({"Copy External Debug File Symbols", true,
                "Copies symbols (which will typically be mangled) from a found external debug file into the main program.  See Edit | DWARF External Debug Config "
                "to control how those external debug files are found."});
    add_option({"Debug Strings Charset", std::string(), "Charset to use when decoding debug strings (symbols, filenames, etc).\nDefault is utf-8.  Typical values will be 'ascii' or 'utf-8'."});
    add_option({"Output Storage Info", false, "Add DWARF storage info for parameters and variables to EOL comments."});
    add_option({"Create Enums from Macros", std::string("IGNORE_COMMAND_LINE"), "Controls which DWARF macro info entries are used to create enums",
                {"NONE", "IGNORE_COMMAND_LINE", "ALL"}, "ghidra.app.util.bin.format.dwarf.DWARFImportOptions$MacroEnumSetting"});
  }

  [[nodiscard]] edit::OverwriteWriter writer() const override { return edit::OverwriteWriter::DebugInfo; }

  /// The default address space is the default data space's.
  [[nodiscard]] bool default_enabled(const program::Program& p) const override { return p.addresses().default_space() == p.default_data_space(); }

  /// DWARFProgram.isDWARF: every ELF and PE (ExternalDebugInfo.fromProgram is never null), and a
  /// Mach-O with DWARF sections or a dSYM.
  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    const std::string format = p.option("Program Information", "Executable Format").value_or("");
    if (format == kElf || format == kPe) return true;
    if (format == kMachO) {
      auto sections = dwarf::program_sections(p);
      return (sections && sections->has_value()) || dwarf::dsym_for(p).has_value();
    }
    return false;
  }

  void options_changed(const program::Program&) override {
    options_.import_data_types = option_bool("Import Data Types");
    options_.import_functions = option_bool("Import Functions");
    options_.output_die_info = option_bool("Output DWARF DIE Info");
    options_.output_lexical_block_comments = option_bool("Add Lexical Block Comments");
    options_.output_inline_function_comments = option_bool("Add Inlined Functions Comments");
    options_.output_source_info = option_bool("Output Source Info");
    options_.create_function_signatures = option_bool("Create Function Signatures");
    options_.try_pack_structs = option_bool("Try To Pack Structs");
    options_.import_local_variables = option_bool("Import Local Variable Info");
    options_.import_source_line_info = option_bool("Import Source Line Info");
    options_.ignore_parameter_storage = option_bool("Ignore Parameter Storage Info");
    options_.default_calling_convention = option_text("Default Calling Convention");
    options_.max_source_map_entry_length = option_int("Maximum Source Map Entry Length");
    options_.copy_external_debug_file_symbols = option_bool("Copy External Debug File Symbols");
    options_.charset = option_text("Debug Strings Charset");
    options_.show_variable_storage_info = option_bool("Output Storage Info");
    options_.macro_enums = option_text("Create Enums from Macros");
  }

  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet&) override {
    const program::Program& p = manager.program();
    if (p.option("Program Information", std::string(kLoaded)) == "true") return false;  // "DWARF already imported, skipping."
    auto found = provider(manager);
    if (!found) return std::unexpected(found.error());
    if (!*found) return false;  // "Unable to find DWARF information, skipping DWARF analysis"
    Provider& dsp = **found;
    if (options_.copy_external_debug_file_symbols && dsp.external) {
      // ExternalDebugFileSymbolImporter, before the DWARF.
      std::optional<std::string> message;
      auto r = manager.step("DWARF", [&]() -> Result<void> {
        auto copied = dwarf::copy_external_symbols(manager.editor(), manager.model(), *dsp.external->model);
        if (!copied) return std::unexpected(copied.error());
        message = std::move(*copied);
        return {};
      });
      if (!r) return std::unexpected(r.error());
      if (message) manager.log(name(), *message);
    }
    try {
      dwarf::DwarfProgram program(p, options_, std::move(dsp.sections));
      if (program.mappings() == nullptr && options_.import_functions) {
        manager.log(name(), "No DWARF to Ghidra register mappings found for this program's language [" + p.language().id +
                                "], function information may be incorrect / incomplete.");
      }
      edit::TypeMaker maker(manager.editor());
      dwarf::TypeManager types(program, maker);
      if (auto r = manager.step("DWARF", [&] { return types.init(); }); !r) return std::unexpected(r.error());
      program.init();
      if (auto r = dwarf::perform_import(program, types, manager); !r) return std::unexpected(r.error());
      if (auto r = manager.step("DWARF", [&]() -> Result<void> {
            if (auto w = manager.editor().set_option("Program Information", kLoaded, kBooleanOption, "true"); !w) return w;
            // updateProgramInfo: an external debug file's location.
            if (!dsp.external) return {};
            const auto string_type = compat::Profile::lookup(p.profile().option_types, "STRING_TYPE");
            if (!string_type) return fail(Errc::Unsupported, "the profile has no option types");
            return manager.editor().set_option("Program Information", kExternalFile, *string_type, dwarf::local_fsrl(dsp.file));
          });
          !r) {
        return std::unexpected(r.error());
      }
      return true;
    } catch (const formats::dwarf::DwarfError& e) {
      manager.log(name(), std::string("Error during DWARFAnalyzer import: ") + e.what());
    } catch (const formats::IoError& e) {
      manager.log(name(), "Error during DWARFAnalyzer import: " + formats::java_text(e));
    }
    return false;
  }

 private:
  /// DWARFSectionProviderFactory.createSectionProviderFor: the program's own sections (plain,
  /// else compressed), a dSYM's beside a Mach-O executable, then an external debug file's. What
  /// finding or loading the file throws is that provider's null.
  Result<std::optional<Provider>> provider(Manager& manager) {
    const program::Program& p = manager.program();
    auto own = dwarf::program_sections(p);
    if (!own) return std::unexpected(own.error());
    if (*own) return std::optional<Provider>(Provider{std::move(**own), std::nullopt, {}});
    const std::string format = p.option("Program Information", "Executable Format").value_or("");
    if (format == kMachO) {
      if (const auto file = dwarf::dsym_for(p)) {
        if (auto sections = dwarf::dsym_sections(*file)) return std::optional<Provider>(Provider{std::move(*sections), std::nullopt, {}});
      }
    }
    // ExternalDebugFileSectionProvider.createExternalSectionProviderFor.
    const std::vector<dwarf::ExternalDebugInfo> infos = dwarf::external_debug_infos(p);
    if (infos.empty() || !manager.file_loader()) return std::optional<Provider>{};
    dwarf::DebugFileSearch search;
    search.providers = manager.debug_file_search();
    search.storage = manager.debug_file_storage();
    if (const auto fsrl = p.option("Program Information", "FSRL"); fsrl && from_container(*fsrl)) {
      // Imported from inside a container: beside it there, the files its infos name.
      std::vector<std::string> names;
      for (const dwarf::ExternalDebugInfo& info : infos) {
        if (const auto* link = std::get_if<dwarf::DebugLink>(&info)) names.push_back(link->filename);
        if (const auto* id = std::get_if<dwarf::BuildId>(&info)) names.push_back(id->hex() + ".debug");
      }
      search.program_dir = beside_in_container(*fsrl, names);
    } else if (const auto exe = p.option("Program Information", "Executable Location")) {
      // FilenameUtils.getFullPath: what's before the last separator.
      const std::size_t slash = exe->rfind('/');
      search.program_dir = std::filesystem::path(slash == std::string::npos ? std::string() : exe->substr(0, slash));
    }
    search.cache_home = paths::cache_home();
    search.geryon_cache = paths::user_cache_dir();
    auto file = dwarf::find_debug_file(infos, search);
    if (!file || !*file) return std::optional<Provider>{};  // an IOException is Msg.info's only
    auto loaded = manager.file_loader()(p, **file);
    if (!loaded) return std::optional<Provider>{};
    auto sections = dwarf::program_sections(loaded->model->program());
    if (!sections || !*sections) return std::optional<Provider>{};
    return std::optional<Provider>(Provider{std::move(**sections), std::move(*loaded), **file});
  }

  dwarf::ImportOptions options_;
};

}  // namespace

void add_dwarf_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<Dwarf>()); }

}  // namespace geryon::analysis
