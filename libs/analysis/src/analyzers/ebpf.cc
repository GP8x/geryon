// eBPFSyscallAnalyzer and eBPFHelperDataTypes: an eBPF program calls the kernel's helpers in the
// language's "syscall" space, one address per helper id. A function made there with a default
// name gets the helper's signature, or a bpf_undef_0x name for an id the table doesn't know. The
// helpers' declarations are parsed once an analysis session, as CParser parses them into a
// stand-alone manager ("BPF"), and the two big-endian typedefs they use go into the program then.

#include <array>
#include <cctype>
#include <cstdio>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "analyzers.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;
using DataTypePtr = edit::DataTypePtr;

constexpr const char* kName = "eBPF Syscall Functions";
constexpr const char* kSyscallSpace = "syscall";  // SYSCALL_ADDRSPACE_NAME
constexpr std::int64_t kBigEndian = 2;            // EndianSettingsDefinition.BIG

constexpr std::array<std::string_view, 212> kHelpers{
#include "ebpf_helpers.inc"
};

/// The helpers' declarations as CParser makes them in the "BPF" manager (its default data
/// organization, the types stored as they're made): the typedefs set up first, each struct named
/// without a body an empty placeholder kept for the next to find. Only what the table holds is
/// read; anything else is a parse error.
class Declarations {
 public:
  explicit Declarations(edit::TypeMaker& maker) : maker_(maker) {}

  /// The typedefs parseHelpFunctionDefs adds before it parses (eBPF.cspec's sizes, little-endian).
  Result<void> set_up() {
    const std::array<std::pair<const char*, const char*>, 11> typedefs{{{"u8", "UnsignedCharDataType"},
                                                                         {"u16", "UnsignedShortDataType"},
                                                                         {"u32", "UnsignedIntegerDataType"},
                                                                         {"s32", "IntegerDataType"},
                                                                         {"u64", "UnsignedLongDataType"},
                                                                         {"s64", "LongDataType"},
                                                                         {"__wsum", "IntegerDataType"},
                                                                         {"__sum16", "ShortDataType"},
                                                                         {"size_t", "UnsignedLongDataType"},
                                                                         {"__be16", "UnsignedShortDataType"},
                                                                         {"__be32", "UnsignedIntegerDataType"}}};
    for (const auto& [name, base] : typedefs) {
      auto t = maker_.typedef_type({}, name, maker_.builtin(base));
      if (!t) return std::unexpected(t.error());
      typedefs_[name] = *t;
    }
    return {};
  }

  [[nodiscard]] DataTypePtr typedef_named(const std::string& name) const { return typedefs_.at(name); }

  /// parser.parse(def + ";"): the function definition declared.
  Result<DataTypePtr> parse(std::string_view text) {
    tokens_ = lex(text);
    at_ = 0;
    auto ret = declaration_type();
    if (!ret) return ret;
    auto name = identifier();
    if (!name) return std::unexpected(name.error());
    DataTypePtr f = maker_.function({}, *name);
    if (!expect("(")) return error(text);
    std::vector<edit::DataType::Parameter> params;
    // "()" and "(void)" declare none.
    if (peek() == "void" && peek(1) == ")") ++at_;
    while (peek() != ")") {
      if (!params.empty() || f->varargs) {
        if (!expect(",")) return error(text);
      }
      if (peek() == "...") {
        ++at_;
        f->varargs = true;
        continue;
      }
      auto type = declaration_type();
      if (!type) return type;
      std::optional<std::string> pname;
      if (peek() != "," && peek() != ")") {
        auto n = identifier();
        if (!n) return std::unexpected(n.error());
        pname = *n;
      }
      auto p = maker_.parameter(pname, *type, std::nullopt);
      if (!p) return std::unexpected(p.error());
      params.push_back(std::move(*p));
    }
    ++at_;
    if (at_ != tokens_.size()) return error(text);
    if (auto r = maker_.set_return(*f, *ret); !r) return std::unexpected(r.error());
    maker_.set_arguments(*f, std::move(params));
    return f;
  }

 private:
  static std::vector<std::string> lex(std::string_view text) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < text.size()) {
      const char c = text[i];
      if (std::isspace(static_cast<unsigned char>(c)) != 0) {
        ++i;
      } else if (std::isalpha(static_cast<unsigned char>(c)) != 0 || c == '_') {
        std::size_t j = i;
        while (j < text.size() && (std::isalnum(static_cast<unsigned char>(text[j])) != 0 || text[j] == '_')) ++j;
        out.emplace_back(text.substr(i, j - i));
        i = j;
      } else if (text.substr(i, 3) == "...") {
        out.emplace_back("...");
        i += 3;
      } else {
        out.emplace_back(1, c);
        ++i;
      }
    }
    return out;
  }

  [[nodiscard]] std::string_view peek(std::size_t ahead = 0) const { return at_ + ahead < tokens_.size() ? std::string_view(tokens_[at_ + ahead]) : std::string_view(); }
  bool expect(std::string_view token) {
    if (peek() != token) return false;
    ++at_;
    return true;
  }
  Result<std::string> identifier() {
    const std::string_view t = peek();
    if (t.empty() || (std::isalpha(static_cast<unsigned char>(t[0])) == 0 && t[0] != '_')) return fail(Errc::Parse, "an identifier");
    ++at_;
    return std::string(t);
  }
  static Result<DataTypePtr> error(std::string_view text) { return fail(Errc::Parse, "eBPF datatype parse error: " + std::string(text)); }

  /// The type a declarator starts with, its qualifiers dropped as CParser drops them, then the
  /// pointers of its declarator.
  Result<DataTypePtr> declaration_type() {
    while (peek() == "const") ++at_;
    DataTypePtr type;
    const std::string word(peek());
    ++at_;
    if (word == "void") {
      type = maker_.builtin("VoidDataType");
    } else if (word == "int") {
      type = maker_.builtin("IntegerDataType");
    } else if (word == "char") {
      type = maker_.builtin("CharDataType");
    } else if (word == "long") {
      type = maker_.builtin("LongDataType");
    } else if (word == "unsigned" && peek() == "long") {
      ++at_;
      type = maker_.builtin("UnsignedLongDataType");
    } else if (word == "struct") {
      auto name = identifier();
      if (!name) return std::unexpected(name.error());
      DataTypePtr& placeholder = structs_[*name];
      if (placeholder == nullptr) {
        // A struct with no body: an empty one with packing on, stored for the next to find.
        placeholder = maker_.structure({}, *name, 0);
        maker_.set_default_packing(*placeholder);
      }
      type = placeholder;
    } else if (const auto it = typedefs_.find(word); it != typedefs_.end()) {
      type = it->second;
    } else {
      return fail(Errc::Parse, "eBPF datatype parse error: " + word);
    }
    while (peek() == "const") ++at_;
    while (peek() == "*") {
      ++at_;
      auto p = maker_.pointer(type);
      if (!p) return p;
      type = *p;
      while (peek() == "const") ++at_;
    }
    return type;
  }

  edit::TypeMaker& maker_;
  std::map<std::string, DataTypePtr> typedefs_, structs_;
  std::vector<std::string> tokens_;
  std::size_t at_ = 0;
};

class EbpfSyscallAnalyzer final : public Analyzer {
 public:
  EbpfSyscallAnalyzer() : Analyzer(kName, "Apply eBPF syscall Functions", AnalyzerType::Function) {
    set_priority(priority::kFunctionId - 1);  // FUNCTION_ID_ANALYSIS.before()
    set_default_enabled(true);
  }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return p.language().processor == "eBPF"; }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    const program::AddressSpace* space = model.program().addresses().find(kSyscallSpace);
    if (space == nullptr) return fail(Errc::InvalidArgument, "the eBPF language has no syscall space");
    AddressSet whole;
    whole.add(Address{space, 0}, Address{space, space->max_offset()});
    const AddressSet syscalls = set.intersection(whole);
    if (syscalls.empty()) return true;

    // Clear disassembly errors within syscall space.
    for (const AddressSet::Range& r : syscalls.ranges()) {
      for (const listing::ListingModel::Mark& m : model.marks(r.first, r.last)) {
        if (m.type != "Error" || m.address < r.first || r.last < m.address) continue;
        if (auto gone = manager.step(kName, [&]() -> Result<void> { return manager.editor().remove_bookmark(m.address, m.type, m.category).transform([](bool) {}); }); !gone) {
          return std::unexpected(gone.error());
        }
      }
    }

    auto ready = helper_types(manager);
    if (!ready) return std::unexpected(ready.error());
    if (!*ready) return false;

    std::vector<Address> entries;
    const auto& known = model.functions().entries();
    for (const AddressSet::Range& r : syscalls.ranges()) {
      for (auto it = known.lower_bound(r.first); it != known.end() && it->first <= r.last; ++it) entries.push_back(it->first);
    }
    for (const Address& entry : entries) {
      if (manager.monitor().canceled()) return false;
      const program::Function* f = model.function_at(entry);
      if (f == nullptr) continue;
      const program::Symbol* s = model.symbols().find(f->id);
      if (s == nullptr || s->source != model.symbols().default_source) continue;
      if (auto r = apply(manager, f->id, entry); !r) return std::unexpected(r.error());
    }
    return true;
  }

  void analysis_ended(Manager&) override {
    // TransientProgramProperties' ANALYSIS_SESSION scope: parsed again by the next session.
    parsed_ = false;
    definitions_.clear();
    maker_.reset();
  }

 private:
  /// eBPFHelperDataTypes.get: the declarations parsed the first time a session asks, the
  /// big-endian typedefs added to the program then; false (logged once) if the parse failed.
  Result<bool> helper_types(Manager& manager) {
    if (parsed_) return !definitions_.empty();
    parsed_ = true;
    edit::Editor& ed = manager.editor();
    std::vector<DataTypePtr> defs;
    bool failed = false;
    // The "BPF" manager: what it makes lives as long as the definitions.
    maker_ = std::make_unique<edit::TypeMaker>(ed);
    edit::TypeMaker& maker = *maker_;
    auto made = manager.step(kName, [&]() -> Result<void> {
      Declarations decls(maker);
      if (auto r = decls.set_up(); !r) return r;
      for (std::string_view def : kHelpers) {
        auto parsed = decls.parse(def);
        if (!parsed) {
          if (parsed.error().code != Errc::Parse) return std::unexpected(parsed.error());
          failed = true;  // Msg.error only
          return {};
        }
        defs.push_back(*parsed);
      }
      // Add big-endian datatypes to program and set default setting, since endian settings do not
      // carry through resolve.
      for (const char* name : {"__be16", "__be32"}) {
        auto resolved = maker.resolve(decls.typedef_named(name), edit::ConflictHandler::Default);
        if (!resolved) return std::unexpected(resolved.error());
        if (auto r = ed.set_type_setting(*(*resolved)->program_id, "endian", kBigEndian); !r) return r;
      }
      return {};
    });
    if (!made) return std::unexpected(made.error());
    if (failed) {
      manager.log(name(), "Failed to parse eBPF helper function definitions (see log for details)");
      return false;
    }
    definitions_ = std::move(defs);
    return true;
  }

  /// applySyscallSignature: the helper's signature by ApplyFunctionSignatureCmd, or a name for an
  /// id without one.
  Result<void> apply(Manager& manager, std::int64_t id, Address entry) {
    edit::Editor& ed = manager.editor();
    const auto helper = static_cast<std::int32_t>(entry.offset);
    return manager.step(kName, [&]() -> Result<void> {
      if (helper < 0 || static_cast<std::size_t>(helper) >= definitions_.size()) {
        char hex[16];
        std::snprintf(hex, sizeof hex, "%x", static_cast<std::uint32_t>(helper));
        auto renamed = ed.rename_symbol(id, std::string("bpf_undef_0x") + hex, ed.analysis_source());
        if (!renamed && (renamed.error().code == Errc::Io || renamed.error().code == Errc::Internal)) return renamed;
        return {};  // DuplicateNameException, InvalidInputException: ignored
      }
      auto applied = ed.apply_signature(id, *definitions_[static_cast<std::size_t>(helper)], ed.analysis_source());
      if (!applied) return std::unexpected(applied.error());
      return {};
    });
  }

  bool parsed_ = false;
  std::unique_ptr<edit::TypeMaker> maker_;
  std::vector<DataTypePtr> definitions_;  ///< by helper id
};

}  // namespace

void add_ebpf_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<EbpfSyscallAnalyzer>()); }

}  // namespace geryon::analysis
