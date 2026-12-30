// External Symbol Resolver (ExternalSymbolResolverAnalyzer, with ExternalSymbolResolver for the
// one program): the UNKNOWN library's functions moved into the first library, in search order,
// whose project program exports them.

#include <algorithm>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "analyzers.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::AddressSet;

constexpr std::string_view kName = "External Symbol Resolver";
constexpr std::string_view kElf = "Executable and Linking Format (ELF)";  // ElfLoader.ELF_NAME
constexpr std::string_view kMachO = "Mac OS X Mach-O";                    // MachoLoader.MACH_O_NAME
constexpr std::string_view kUnknownLibrary = "<EXTERNAL>";                // Library.UNKNOWN

class ExternalSymbolResolver final : public Analyzer {
 public:
  ExternalSymbolResolver()
      : Analyzer(std::string(kName), "Links unresolved external symbols to the first symbol found in the program's required libraries list (found in program properties).",
                 AnalyzerType::Byte) {
    set_default_enabled(true);
    set_one_time();
    set_priority(priority::kDataTypePropagation - 4);  // DATA_TYPE_PROPOGATION.before() four times
  }

  /// An ELF or Mach-O; that it's in a project folder is asked when it runs (added()).
  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    const std::string format = p.option("Program Information", "Executable Format").value_or("");
    return format == kElf || format == kMachO;
  }

  Result<bool> added(Manager& manager, const AddressSet&) override {
    // getDomainFile().getParent() == null: canAnalyze's no.
    const std::optional<Manager::ProjectFiles>& project = manager.project_files();
    if (!project) return false;
    listing::ListingModel& model = manager.model();
    const program::SymbolTable& symbols = model.symbols();
    // The external manager's libraries in search order: UNKNOWN, then as they were made.
    std::vector<const program::Symbol*> libraries;
    for (const program::Symbol& s : symbols.all()) {
      if (symbols.type_name(s) == "Library") libraries.push_back(&s);
    }
    std::ranges::stable_sort(libraries, [&](const program::Symbol* a, const program::Symbol* b) {
      return std::pair{symbols.name(*a) != kUnknownLibrary, a->id} < std::pair{symbols.name(*b) != kUnknownLibrary, b->id};
    });
    // getUnresolvedExternalFunctionIds: the UNKNOWN library's functions, but default-named ones.
    struct Unresolved {
      std::int64_t id;
      std::string name, imported;
    };
    std::vector<Unresolved> unresolved;
    for (const program::Symbol* library : libraries) {
      if (symbols.name(*library) != kUnknownLibrary) continue;
      for (const program::Symbol& s : symbols.all()) {
        if (s.parent != library->id || symbols.type_name(s) != "Function" || symbols.source_name(s.source) == "DEFAULT") continue;
        unresolved.push_back({s.id, symbols.name(s), s.ext_original_name.value_or(symbols.name(s))});
      }
    }
    const std::size_t total = unresolved.size();
    if (total == 0) return true;
    // getLibsToSearch: each library with its program, if it has a path that opens.
    struct Library {
      std::int64_t id;
      std::string name;
      std::optional<std::string> path, problem;
      std::optional<std::set<std::string>> exports;
      std::size_t resolved = 0;
    };
    std::vector<Library> libs;
    for (const program::Symbol* library : libraries) {
      Library lib{library->id, symbols.name(*library), library->library_path, std::nullopt, std::nullopt, 0};
      if (lib.path) {
        auto exported = project->exports(*lib.path);
        if (exported) {
          lib.exports = std::move(*exported);
        } else {
          lib.problem = exported.error().message;
        }
      }
      libs.push_back(std::move(lib));
    }
    // resolveSymbolsToLibrary, library by library.
    for (Library& lib : libs) {
      if (!lib.exports) continue;
      for (auto it = unresolved.begin(); it != unresolved.end();) {
        if (manager.monitor().canceled()) return false;
        if (!lib.exports->contains(it->imported)) {
          ++it;
          continue;
        }
        const std::int64_t id = it->id, into = lib.id;
        bool moved = false;
        auto r = manager.step("Resolve External Symbols", [&]() -> Result<void> {
          auto set = manager.editor().move_symbol(id, into);
          if (set) {
            moved = true;
            return {};
          }
          // DuplicateNameException and the like: Msg.error, and it stays unresolved.
          if (set.error().code == Errc::Io || set.error().code == Errc::Internal) return set;
          return {};
        });
        if (!r) return std::unexpected(r.error());
        if (!moved) {
          ++it;
          continue;
        }
        ++lib.resolved;
        it = unresolved.erase(it);
      }
    }
    // logInfo(Msg.info, false) goes to the application's log alone; the short summary goes to the
    // analysis log only where a library couldn't be read.
    if (std::ranges::none_of(libs, [](const Library& l) { return l.problem.has_value(); })) return true;
    const bool changed = unresolved.size() != total;
    const bool configured = std::ranges::any_of(libs, [](const Library& l) { return l.problem || l.path; });
    if (!changed && !configured) {
      manager.log("Resolving External Symbols of [" + project->path + "] - " + std::to_string(total) + " unresolved symbols, no external libraries configured - skipping");
      return true;
    }
    manager.log("Resolving External Symbols of [" + project->path + "] - Summary");
    manager.log("\t" + std::to_string(total - unresolved.size()) + " external symbols resolved, " + std::to_string(unresolved.size()) + " remain unresolved");
    for (const Library& lib : libs) {
      if (lib.name == kUnknownLibrary) continue;
      const std::string shown = lib.path.value_or("missing");
      if (lib.problem) {
        manager.log("\t[" + lib.name + "] -> " + shown + ", " + *lib.problem);
      } else if (lib.path) {
        manager.log("\t[" + lib.name + "] -> " + shown + ", " + std::to_string(lib.resolved) + " new symbols resolved");
      } else {
        manager.log("\t[" + lib.name + "] -> " + shown);
      }
    }
    return true;
  }
};

}  // namespace

void add_external_symbol_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<ExternalSymbolResolver>()); }

}  // namespace geryon::analysis
