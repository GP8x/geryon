// ApplyDataArchiveAnalyzer and ApplyFunctionDataTypesCmd: the function definitions of the data
// type archives for the program (the generic C library's, Visual Studio's or Mac OS X's, or one
// the options name) applied to the functions and labels of their names, as IMPORTED: a function
// whose signature is less trusted takes the definition, a label where a function could start
// becomes one first. A name the archives define more than one way gets a bookmark instead.

#include <algorithm>
#include <array>
#include <cctype>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "analyzers.hh"
#include "archives.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/base/java_char.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;
using DataTypePtr = edit::DataTypePtr;

constexpr const char* kName = "Apply Data Archives";
constexpr const char* kBookmarksOption = "Create Analysis Bookmarks";
constexpr const char* kChooserOption = "Archive Chooser";
constexpr const char* kFileOption = "GDT User File Archive Path";
constexpr const char* kProjectOption = "User Project Archive Path";
constexpr const char* kAutoDetect = "[Auto-Detect]";
constexpr const char* kUserFile = "[User-File-Archive]";
constexpr const char* kUserProject = "[User-Project-Archive]";

/// The archives Ghidra 12.2 ships, the chooser's built-in choices (getBuiltInGdts' keys).
constexpr std::array<const char*, 16> kShipped{"rust-common.gdt",
                                               "EmuTesting.gdt",
                                               "generic_clib_64.gdt",
                                               "generic_clib.gdt",
                                               "mac_osx.gdt",
                                               "windows_vs12_32.gdt",
                                               "windows_vs12_64.gdt",
                                               "golang_1.20_anybit_any.gdt",
                                               "golang_1.15_anybit_any.gdt",
                                               "golang_1.19_anybit_any.gdt",
                                               "golang_1.22_anybit_any.gdt",
                                               "golang_1.21_anybit_any.gdt",
                                               "golang_1.23_anybit_any.gdt",
                                               "golang_1.18_anybit_any.gdt",
                                               "golang_1.16_anybit_any.gdt",
                                               "golang_1.17_anybit_any.gdt"};

/// The chooser's choices, the built-in names in their HashMap's keySet order.
std::vector<std::string> chooser_choices() {
  std::vector<std::string> out{kAutoDetect, kUserFile, kUserProject};
  std::vector<std::int32_t> hashes;
  for (const char* name : kShipped) hashes.push_back(java_char::string_hash(name));
  for (const std::size_t i : program::java_hash_set_order(hashes)) out.emplace_back(kShipped[i]);
  return out;
}

/// Character.isJavaIdentifierPart, for the ASCII a symbol's name is made of; anything past ASCII
/// counts as a letter.
bool identifier_part(unsigned char c) { return c >= 0x80 || std::isalnum(c) != 0 || c == '_' || c == '$' || c <= 8 || (c >= 0x0e && c <= 0x1b) || c == 0x7f; }

/// getValidName: the name's last run of identifier characters.
std::string valid_name(const std::string& name) {
  std::size_t pos = name.size();
  while (pos > 0 && identifier_part(static_cast<unsigned char>(name[pos - 1]))) --pos;
  return name.substr(pos);
}

/// ApplyFunctionDataTypesCmd.
class Apply {
 public:
  Apply(Manager& manager, const ApplyFunctionTypes& options) : m_(manager), o_(options) {}
  ~Apply() {
    for (auto& made : made_) edit::release_archive_types(made);
  }
  Apply(const Apply&) = delete;
  Apply& operator=(const Apply&) = delete;

  Result<void> run(const std::vector<DefinitionSource>& from) {
    sym_map();
    // collectFunctionDefinitions: a name the categories define in ways not equivalent has none.
    std::vector<std::string> names;
    std::map<std::string, DataTypePtr> defs;
    for (const DefinitionSource& source : from) {
      made_.emplace_back();
      const std::string& category = source.category.empty() ? std::string("/") : source.category;
      const std::string below = category == "/" ? category : category + "/";
      for (const program::DataTypeRecord* r : source.types->listed()) {
        if (r->kind != program::TypeKind::FunctionDef) continue;
        if (category != "/") {
          const std::string at = source.types->category_path(r->category);
          if (at != category && !at.starts_with(below)) continue;
        }
        auto def = edit::archive_type(*source.types, r->id, made_.back());
        if (!def) return std::unexpected(def.error());
        const auto it = defs.find(r->name);
        if (it == defs.end()) {
          names.push_back(r->name);
          defs.emplace(r->name, *def);
        } else if (it->second != nullptr) {
          auto same = m_.editor().equivalent(*def, it->second);
          if (!same) return std::unexpected(same.error());
          if (!*same) it->second = nullptr;
        }
      }
    }
    // The names as the HashMap's keySet gives them.
    std::vector<std::int32_t> hashes;
    hashes.reserve(names.size());
    for (const std::string& n : names) hashes.push_back(java_char::string_hash(n));
    for (const std::size_t i : program::java_hash_set_order(hashes)) {
      if (m_.monitor().canceled()) return {};
      const std::string& name = names[i];
      const DataTypePtr& def = defs[name];
      for (const char* prefix : {"", "thunk"}) {
        if (auto r = check_for_symbol(name, def, prefix); !r) return r;
      }
    }
    return {};
  }

 private:
  /// A symbol as createSymMap kept it.
  struct Sym {
    std::int64_t id;
    Address address;
    std::string name;
  };

  /// createSymMap: with a set, the functions, then the labels, in it (the externals' space too, on
  /// a first analysis); without, every symbol (getSymbolIterator), then the external ones again
  /// (getExternalSymbols). By their names' identifier part.
  void sym_map() {
    const program::SymbolTable& symbols = m_.model().symbols();
    const auto add = [&](const program::Symbol& s) {
      const std::string name = symbols.name(s);
      symbol_map_[valid_name(name)].push_back({s.id, s.address, name});
    };
    const auto by_address = [](const program::Symbol* a, const program::Symbol* b) { return a->address < b->address || (a->address == b->address && a->id < b->id); };
    if (!o_.set) {
      // Only a symbol in memory or outside the program can be applied to: what's elsewhere (a
      // namespace's, a variable's) comes to nothing in checkDoApplyFunctionDefinition.
      const auto placed = [](const program::Symbol& s) {
        return s.address.space != nullptr && (s.address.space->type == program::SpaceType::External || s.address.space->is_memory());
      };
      std::vector<const program::Symbol*> external;
      for (const program::Symbol& s : symbols.all()) {
        if (!placed(s)) continue;
        add(s);
        if (s.address.space->type == program::SpaceType::External) external.push_back(&s);
      }
      std::ranges::stable_sort(external, by_address);
      for (const program::Symbol* s : external) add(*s);
      return;
    }
    for (const int type : {symbols.function_type, symbols.label_type}) {
      std::vector<const program::Symbol*> found;
      for (const program::Symbol& s : symbols.all()) {
        if (s.type == type && s.address.space != nullptr && o_.set->contains(s.address)) found.push_back(&s);
      }
      std::ranges::stable_sort(found, by_address);
      for (const program::Symbol* s : found) add(*s);
    }
  }

  /// checkForSymbol, through lookupSymbol: the name, else with an underscore before it.
  Result<void> check_for_symbol(const std::string& name, const DataTypePtr& def, const std::string& prefix) {
    if (name.empty()) return {};
    auto it = symbol_map_.find(prefix + name);
    if (it == symbol_map_.end()) it = symbol_map_.find("_" + prefix + name);
    if (it == symbol_map_.end()) return {};
    const std::vector<Sym> symbols = it->second;
    for (const Sym& s : symbols) {
      if (auto r = check_do_apply(def, s); !r) return r;
    }
    return {};
  }

  /// checkDoApplyFunctionDefinition.
  Result<void> check_do_apply(const DataTypePtr& def, const Sym& sym) {
    listing::ListingModel& model = m_.model();
    edit::Editor& ed = m_.editor();
    if (const program::Function* f = model.function_at(sym.address)) {
      // getSignature(true).equals(fdef) is never true: a FunctionDefinitionDataType is only
      // equal to itself.
      if (f->thunked) return {};
      int most = ed.source_priority(f->signature_source());
      for (const program::Variable& p : f->params) most = std::max(most, ed.source_priority(p.source));
      if (o_.always_replace || ed.source_priority(source()) > most) return apply_function(sym, def);
      return {};
    }
    if (model.function_containing(sym.address) != nullptr) return {};
    if (!valid_function_start(sym.address)) return {};
    if (sym.address.space->type == program::SpaceType::External || model.is_instruction(sym.address)) {
      auto made = create_function(m_, sym.address);
      if (!made) return std::unexpected(made.error());
      return apply_function(sym, def);
    }
    const program::MemoryBlock* block = model.program().block_at(sym.address);
    if (block != nullptr && !block->initialized()) return {};
    // getUndefinedDataAt: in memory, and nothing defined there.
    if (!model.containing(sym.address) || model.defined_unit(sym.address)) return {};
    PseudoDisassembler pseudo(model);
    if (!pseudo.is_valid_subroutine(sym.address)) return {};
    AddressSet start;
    start.add(sym.address);
    DisassembleCommand disassemble(start, std::nullopt, true);
    if (auto r = disassemble.apply(m_); !r) return r;
    auto made = create_function(m_, sym.address);
    if (!made) return std::unexpected(made.error());
    return apply_function(sym, def);
  }

  /// isValidFunctionStart: nothing falls into it, and nothing jumps to it.
  bool valid_function_start(Address address) {
    listing::ListingModel& model = m_.model();
    // getInstructionBefore: the instruction before, past those in delay slots.
    std::optional<Address> before;
    std::optional<Address> at = address.offset > 0 ? std::optional<Address>(Address{address.space, address.offset - 1}) : std::nullopt;
    while (at) {
      const auto unit = model.defined_unit(*at);
      if (!unit || !unit->instruction) {
        before.reset();
        break;
      }
      before = unit->first;
      if (!model.in_delay_slot(unit->first)) break;
      at = unit->first.offset > 0 ? std::optional<Address>(Address{address.space, unit->first.offset - 1}) : std::nullopt;
    }
    if (before && model.fall_through(*before) == address) return false;
    // getReferencesTo(address): the table itself, since the listing's index has memory only and
    // an external address can be jumped to (a computed jump through its IAT slot).
    const auto& to = model.references().to();
    const auto sources = to.find(address);
    if (sources == to.end()) return true;
    for (const program::ReferenceTable::Source& s : sources->second) {
      if (!s.from.valid()) continue;  // an entry point's EXTERNAL_REF
      const program::FlowTypeInfo flow = program::flow_type_info(model.ref_type_name(s.type));
      if (flow.call) continue;
      if (flow.jump) return false;
    }
    return true;
  }

  /// applyFunction: ApplyFunctionSignatureCmd(address, fdef, IMPORTED), or for a name with more
  /// than one definition, a bookmark.
  Result<void> apply_function(const Sym& sym, const DataTypePtr& def) {
    edit::Editor& ed = m_.editor();
    if (def == nullptr) {
      // Msg.info: "Multiple function definitions for … found.  No function signature applied."
      if (!o_.bookmarks) return {};
      return m_.step(o_.step, [&]() -> Result<void> {
        return ed.set_bookmark(sym.address, "Analysis", "Multiple Function Signatures", "Found multiple function definitions for: " + sym.name);
      });
    }
    // getFunctionContaining, which for an external address is the external function there.
    const program::Function* f = sym.address.space->type == program::SpaceType::External ? m_.model().function_at(sym.address) : m_.model().function_containing(sym.address);
    if (f == nullptr) return {};  // "No function at …"
    const std::int64_t id = f->id;
    return m_.step(o_.step, [&]() -> Result<void> {
      auto applied = ed.apply_signature(id, *def, source());
      if (!applied) return std::unexpected(applied.error());
      return {};
    });
  }

  int source() { return o_.source >= 0 ? o_.source : m_.editor().user_source(); }

  Manager& m_;
  const ApplyFunctionTypes& o_;
  std::map<std::string, std::vector<Sym>> symbol_map_;
  std::vector<std::map<std::int64_t, DataTypePtr>> made_;  ///< archive_type's, per archive
};

class ApplyDataArchives final : public Analyzer {
 public:
  ApplyDataArchives() : Analyzer(kName, "Apply known data type archives based on program information.", AnalyzerType::Byte) {
    set_priority(priority::kFunctionId + 1);  // FUNCTION_ID_ANALYSIS.after()
    set_default_enabled(true);
    add_option({kBookmarksOption, true, "If checked, an analysis bookmark will be created at each symbol address where multiple function definitions were found and not applied.", {}});
    add_option({kChooserOption, std::string(kAutoDetect), "Specifies the data type archive to apply", chooser_choices()});
    add_option({kFileOption, std::string(), "Path to a user-supplied data type archive .gdt file, only valid when 'Archive Chooser' is '[User-File-Archive]'", {}, {}, true});
    add_option({kProjectOption, std::string(), "Path to a user-supplied data type archive located in the project, only valid when 'Archive Chooser' is '[User-Project-Archive]'", {}});
  }

  /// Off for a Go program (GoRttiMapper.isGolangProgram).
  [[nodiscard]] bool default_enabled(const program::Program& p) const override { return p.compiler_spec_id() != "golang" && Analyzer::default_enabled(p); }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    std::vector<const OpenArchive*> archives = data_type_archives(manager);
    if (archives.empty()) return true;
    // ApplyFunctionDataTypesCmd(managers, set, IMPORTED, false, bookmarks).
    std::vector<DefinitionSource> from;
    for (const OpenArchive* a : archives) from.push_back({&*a->types, "/"});
    ApplyFunctionTypes options;
    options.set = set;
    options.source = manager.editor().imported_source();
    options.always_replace = false;
    options.bookmarks = option_bool(kBookmarksOption);
    options.step = kName;
    if (auto r = apply_function_data_types(manager, from, options); !r) return std::unexpected(r.error());
    return true;
  }

 private:
  /// getDataTypeArchives, by the chooser.
  std::vector<const OpenArchive*> data_type_archives(Manager& manager) {
    const program::Program& p = manager.model().program();
    const std::string& chooser = option_text(kChooserOption);
    std::vector<const OpenArchive*> out;
    const auto open = [&](const std::filesystem::path& file, const std::string& shown, const char* what) {
      auto archive = manager.archive(file);
      if (!archive) {
        manager.log(kName, std::string("Unexpected Error opening ") + what + shown + ": " + archive.error().message);
        return;
      }
      out.push_back(*archive);
    };
    if (chooser == kAutoDetect) {
      // getAutoDTMs: DataTypeArchiveUtility.getArchiveList's names.
      for (const std::string& name : archive_list(p)) {
        const auto file = find_archive_file(manager.install(), name);
        if (!file) {
          manager.log(kName, "Failed to locate data type archive: " + name);
          continue;
        }
        open(*file, name, "archive ");
      }
    } else if (chooser == kUserFile) {
      const std::string& path = option_text(kFileOption);
      if (path.empty()) return out;
      std::error_code ec;
      if (!std::filesystem::is_regular_file(path, ec)) {
        manager.log("Missing archive: " + path);
        return out;
      }
      open(path, path, "archive ");
    } else if (chooser == kUserProject) {
      // A data type archive in the project isn't read yet: none is found.
      const std::string& path = option_text(kProjectOption);
      if (path.empty() || std::all_of(path.begin(), path.end(), [](char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; })) return out;
      manager.log("Missing project archive: " + path);
    } else {
      const auto builtin = builtin_archives(manager.install());
      const auto it = builtin.find(chooser);
      if (it == builtin.end()) {
        manager.log("Unknown built-in archive: " + chooser);
        return out;
      }
      open(it->second, chooser, "archive ");
    }
    return out;
  }

  /// DataTypeArchiveUtility.getArchiveList.
  static std::vector<std::string> archive_list(const program::Program& p) {
    const std::string format = p.option("Program Information", "Executable Format").value_or("");
    const int size = p.addresses().default_space()->bits;
    const auto block_named = [&](std::string_view name) {
      return std::ranges::any_of(p.blocks(), [&](const program::MemoryBlock& b) { return b.name == name; });
    };
    const bool visual_studio = block_named(".drectve") || block_named(".debug$S");
    if (format == "Portable Executable (PE)" || (format == "Common Object File Format (COFF)" && visual_studio)) {
      return {size == 64 ? "windows_vs12_64" : "windows_vs12_32"};
    }
    if (format == "Mac OS X Mach-O") return {"mac_osx"};
    return {size == 64 ? "generic_clib_64" : "generic_clib"};
  }

};

}  // namespace

Result<void> apply_function_data_types(Manager& manager, const std::vector<DefinitionSource>& from, const ApplyFunctionTypes& options) {
  Apply apply(manager, options);
  return apply.run(from);
}

void add_apply_data_archives(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<ApplyDataArchives>()); }

}  // namespace geryon::analysis
