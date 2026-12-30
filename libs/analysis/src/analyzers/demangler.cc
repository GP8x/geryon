// AbstractDemanglerAnalyzer and the Demangled classes' applyTo: what a mangled name says about
// what's at its address. GnuDemanglerAnalyzer is this and the process; the names all go to the
// process first, as nothing about the program changes what comes back.

#include <algorithm>
#include <map>
#include <set>
#include <span>
#include <unordered_map>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/base/java_char.hh"
#include "geryon/demangle/gnu.hh"
#include "geryon/demangle/microsoft.hh"
#include "geryon/demangle/rust.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/code_units.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/symbols.hh"
#include "geryon/analysis/pseudo.hh"

namespace geryon::analysis {

namespace {

using demangle::Kind;
using demangle::Node;
using demangle::NodePtr;
using edit::DefinedType;
using edit::TypeSpec;
using program::Address;
using program::AddressSet;

constexpr std::string_view kThisCall = "__thiscall";
constexpr std::size_t kMaxSymbolName = 2000;  // SymbolUtilities.MAX_SYMBOL_NAME_LENGTH
constexpr int kUnknownStackDepth = 0x7fffffff;
constexpr int kInvalidStackDepth = 0x7ffffffe;

struct Options {
  bool apply_signature = true, apply_convention = true;
};

std::string ensure_name_length(const std::string& name) {
  if (name.size() <= kMaxSymbolName) return name;
  return name.substr(0, kMaxSymbolName / 2) + "..." + name.substr(name.size() - 100);
}

/// SymbolUtilities.getAddressAppendedName's value, and getCleanSymbolName with it.
std::string clean_symbol_name(const std::string& name, Address address) {
  const std::size_t at = name.rfind('@'), underscore = name.rfind('_');
  const bool has_at = at != std::string::npos && at >= 1, has_underscore = underscore != std::string::npos && underscore >= 1;
  if (!has_at && !has_underscore) return name;
  const std::size_t split = (at != std::string::npos && (underscore == std::string::npos || at > underscore)) ? at : underscore;
  const std::string base = name.substr(0, split);
  // getAddressString: Address.toString, padded as the space's addresses are ("Unwind@00401520" on
  // 32 bits), its ':' made '_'.
  std::string where = program::ghidra_address_string(address);
  std::ranges::replace(where, ':', '_');
  return name == base + name[split] + where ? base : name;
}

class Applier {
 public:
  Applier(Manager& manager, const Options& options, std::string_view analyzer) : m_(manager), options_(options), analyzer_(analyzer) {}

  /// AbstractDemanglerAnalyzer.apply.
  Result<void> apply(const NodePtr& d, Address address, bool primary) {
    d->primary = primary;
    auto done = apply_to(*d, address, options_);
    if (!done) {
      m_.log(analyzer_, "Apply failure (" + done.error().to_string() + ")\n\t" + d->mangled);
    } else if (!*done) {
      m_.log(analyzer_, "Apply failure (" + (error_.empty() ? "Unknown error at address " + program::ghidra_address_string(address) : error_) + ")\n\t" + d->mangled);
    }
    error_.clear();
    return {};
  }

  /// DemangledObject.applyTo as RustDemanglerAnalyzer calls it: whether it applied, logging
  /// nothing, and the object's primary flag as it is. An error is the exception Java catches.
  Result<bool> try_apply(const NodePtr& d, Address address) {
    auto done = apply_to(*d, address, options_);
    error_.clear();
    return done;
  }

 private:
  [[nodiscard]] listing::ListingModel& model() { return m_.model(); }
  [[nodiscard]] edit::Editor& editor() { return m_.editor(); }
  [[nodiscard]] const program::SymbolTable& symbols() { return model().symbols(); }
  [[nodiscard]] const program::FunctionManager& functions() { return model().functions(); }

  [[nodiscard]] static bool memory_address(Address a) { return a.space != nullptr && a.space->type != program::SpaceType::External; }
  [[nodiscard]] bool in_memory(Address a) { return m_.program().block_at(a) != nullptr; }
  [[nodiscard]] bool external_block(Address a) {
    const program::MemoryBlock* block = m_.program().block_at(a);
    return block != nullptr && block->name == "EXTERNAL";
  }
  [[nodiscard]] int rank(int source) {
    const program::SymbolTable& s = symbols();
    if (source == s.default_source) return 1;
    if (source == s.user_source) return 4;
    return source == s.imported_source ? 3 : 2;
  }
  template <typename Body>
  Result<void> step(std::string_view name, Body&& body) {
    return m_.step(std::string(name), std::function<Result<void>()>(std::forward<Body>(body)));
  }

  [[nodiscard]] Result<bool> apply_to(Node& d, Address a, const Options& options) {
    switch (d.kind) {
      case Kind::Function:
      case Kind::Lambda: return apply_function(d, a, options);
      case Kind::Variable: return apply_variable(d, a);
      case Kind::AddressTable: return apply_table(d, a);
      case Kind::String: return apply_string(d, a);
      case Kind::Label: return apply_name(d, a, d.primary);
      case Kind::Thunk: return apply_thunk(d, a, options);
      case Kind::Unknown:
        if (!d.primary) return true;
        return apply_plate(d, a);
      default: return false;
    }
  }

  // DemangledObject.isAlreadyDemangled.
  [[nodiscard]] bool already_demangled(const Node& d, Address a) {
    const std::string name = ensure_name_length(d.name());
    if (!memory_address(a)) {
      const program::Symbol* s = model().primary_symbol(a);
      return s != nullptr && s->ext_original_name.has_value();
    }
    const auto found = model().symbols_by_address().find(a);
    if (found == model().symbols_by_address().end()) return false;
    for (const program::Symbol* s : found->second) {
      if (symbols().name(*s) == name && symbols().parent_namespace(*s) != 0 && (s->type == symbols().label_type || s->type == symbols().function_type)) return true;
    }
    return false;
  }

  // DemangledObject.applyTo and applyPlateCommentOnly.
  [[nodiscard]] Result<bool> apply_plate(const Node& d, Address a) {
    if (!d.primary) return true;
    if (!d.named_ok) return fail(Errc::InvalidArgument, "Symbol did not demangle at address: " + program::ghidra_address_string(a));
    if (!memory_address(a) || !in_memory(a)) return true;
    std::optional<std::string> comment = model().comment_at(a, static_cast<int>(edit::CommentKind::Plate));
    const std::string added = d.plate_comment();
    if (comment && comment->find(added) != std::string::npos) return true;
    const std::string text = comment ? *comment + '\n' + added : added;
    if (auto r = step("Demangler", [&] { return editor().set_comment(a, edit::CommentKind::Plate, text); }); !r) return std::unexpected(r.error());
    return true;
  }

  [[nodiscard]] std::vector<std::string> namespace_list(const NodePtr& ns) {
    std::vector<std::string> out;
    for (const Node* n = ns.get(); n != nullptr; n = n->ns.get()) out.insert(out.begin(), n->namespace_name());
    return out;
  }

  // DemangledObject.createNamespace.
  [[nodiscard]] Result<std::int64_t> create_namespace(const NodePtr& ns, std::int64_t parent) {
    std::int64_t at = parent;
    for (const std::string& raw : namespace_list(ns)) {
      const std::string name = ensure_name_length(raw);
      // getOrCreateNameSpace.
      std::optional<std::int64_t> found;
      auto s = step("Demangler", [&]() -> Result<void> {
        auto existing = editor().find_namespace(at, name, false);
        if (!existing) return std::unexpected(existing.error());
        if (existing->has_value()) {
          found = **existing;
          return {};
        }
        auto made = editor().create_namespace(at, name, symbols().imported_source);
        if (!made) return std::unexpected(made.error());
        found = *made;
        return {};
      });
      if (!s) {
        m_.log(analyzer_, "Failed to create namespace: " + s.error().to_string());
        break;
      }
      at = *found;
    }
    return at;
  }

  // SymbolUtilities.createPreferredLabelOrFunctionSymbol. None if there's nothing to do.
  [[nodiscard]] Result<std::optional<std::int64_t>> create_preferred_symbol(Address a, std::int64_t ns, const std::string& name, int source) {
    const auto list = model().symbols_by_address().find(a);
    if (list != model().symbols_by_address().end()) {
      for (const program::Symbol* s : list->second) {
        if (symbols().name(*s) == name && symbols().parent_namespace(*s) == ns) return std::optional<std::int64_t>{s->id};
      }
      if (ns == 0) {
        for (const program::Symbol* s : list->second) {
          if (symbols().name(*s) == name) return std::optional<std::int64_t>{};
        }
      } else {
        for (const program::Symbol* s : list->second) {
          if (symbols().name(*s) == name && symbols().parent_namespace(*s) == 0) {
            const std::int64_t id = s->id;
            if (auto r = step("Demangler", [&] { return editor().move_symbol(id, ns); }); !r) return std::unexpected(r.error());
            return std::optional<std::int64_t>{id};
          }
        }
      }
    }
    std::optional<std::int64_t> made;
    auto r = step("Demangler", [&]() -> Result<void> {
      auto id = editor().create_label(a, name, ns, source);
      if (!id) return std::unexpected(id.error());
      made = *id;
      return {};
    });
    if (!r) return std::unexpected(r.error());
    return made;
  }

  // SetLabelPrimaryCmd.
  [[nodiscard]] Result<void> set_label_primary(Address a, const std::string& name, std::int64_t ns) {
    const program::Symbol* old_symbol = model().primary_symbol(a);
    if (old_symbol == nullptr) return {};
    const program::Symbol* symbol = nullptr;
    const auto list = model().symbols_by_address().find(a);
    if (list != model().symbols_by_address().end()) {
      for (const program::Symbol* s : list->second) {
        if (symbols().name(*s) == name && symbols().parent_namespace(*s) == ns) symbol = s;
      }
    }
    if (symbol == nullptr) return {};
    if (old_symbol->type == symbols().function_type) {
      if (old_symbol == symbol) return {};
      const std::string old_name = symbols().name(*old_symbol);
      const int old_source = old_symbol->source, source = symbol->source;
      std::int64_t old_parent = symbols().parent_namespace(*old_symbol), target = ns;
      if (ns == old_symbol->id) {  // a local label promoted: the names change, not the namespaces
        old_parent = ns;
        target = symbols().parent_namespace(*old_symbol);
      }
      const std::int64_t function_id = old_symbol->id, label = symbol->id;
      return step("Demangler", [&]() -> Result<void> {
        if (auto r = editor().remove_symbol(label); !r) return std::unexpected(r.error());
        if (auto r = editor().rename_and_move_symbol(function_id, name, target, source); !r) return r;
        if (old_source != symbols().default_source && source != symbols().default_source) {
          if (auto r = editor().create_label(a, old_name, old_parent, old_source); !r) return std::unexpected(r.error());
        }
        return {};
      });
    }
    const std::int64_t id = symbol->id;
    return step("Demangler", [&]() -> Result<void> {
      auto r = editor().set_primary(id);
      if (!r) return std::unexpected(r.error());
      return {};
    });
  }

  // DemangledObject.applyDemangledName. Whether there's a symbol afterwards.
  [[nodiscard]] Result<bool> apply_name(const Node& d, Address a, bool primary, std::optional<std::string> given = std::nullopt) {
    const std::string name = ensure_name_length(given.value_or(d.name()));
    if (!memory_address(a)) {
      const program::Symbol* s = model().primary_symbol(a);
      if (s == nullptr) {
        m_.log(analyzer_, "No such external address for " + name);
        return true;
      }
      const std::int64_t id = s->id;
      auto ns = create_namespace(d.ns, symbols().parent_namespace(*s));
      if (!ns) return std::unexpected(ns.error());
      const program::Symbol* now = symbols().find(id);
      const bool library = now != nullptr && symbols().find(*ns) != nullptr && symbols().find(*ns)->type == symbols().library_type;
      const int source = library && now->ext_original_name == name ? symbols().imported_source : symbols().imported_source;
      if (auto r = step("Demangler", [&] { return editor().rename_and_move_symbol(id, name, *ns, source); }); !r) {
        m_.log(analyzer_, "Unexpected Exception setting name and namespace for " + name);
      }
      return true;
    }
    auto ns = create_namespace(d.ns, 0);
    if (!ns) return std::unexpected(ns.error());
    auto symbol = create_preferred_symbol(a, *ns, name, symbols().analysis_source);
    if (!symbol) return std::unexpected(symbol.error());
    if (!*symbol) return false;
    if (primary) {
      if (auto r = set_label_primary(a, name, *ns); !r) return std::unexpected(r.error());
    }
    return true;
  }

  // Data at, for what Listing.getDefinedDataAt gives.
  [[nodiscard]] const program::DefinedData* defined_data_at(Address a) {
    const auto it = model().defined_data().find(a);
    return it == model().defined_data().end() ? nullptr : &it->second;
  }
  [[nodiscard]] bool undefined_data(Address a) {
    const program::DefinedData* data = model().defined_data_containing(a);
    return data != nullptr && program::is_undefined_type(model().types(), data->type);
  }

  // ---- Types ----

  [[nodiscard]] std::optional<TypeSpec> builtin(std::string_view name) {
    auto type = editor().builtin_type(name);
    return type ? std::optional<TypeSpec>(*type) : std::nullopt;
  }

  [[nodiscard]] std::optional<TypeSpec> typedef_of(const std::string& name, std::string_view base) {
    auto target = builtin(base);
    if (!target) return std::nullopt;
    DefinedType d;
    d.what = DefinedType::What::Typedef;
    d.name = name;
    d.target = *target;
    return TypeSpec::of(std::move(d));
  }

  // DemangledDataType.getBuiltInType.
  [[nodiscard]] std::optional<TypeSpec> builtin_type(const Node& dt) {
    const std::string name = dt.demangled_name.value_or("");
    const bool u = dt.is_unsigned;
    static const std::map<std::string, std::pair<std::string_view, std::string_view>, std::less<>> kNames = {
        {"bool", {"bool", "bool"}},          {"void", {"void", "void"}},       {"char", {"char", "uchar"}},
        {"wchar_t", {"wchar_t", "wchar_t"}}, {"char16_t", {"wchar16", "wchar16"}}, {"char32_t", {"wchar32", "wchar32"}},
        {"char8_t", {"uchar", "uchar"}},     {"short", {"short", "ushort"}},   {"int", {"int", "uint"}},
        {"long", {"long", "ulong"}},         {"long long", {"longlong", "ulonglong"}}, {"unsigned", {"uint", "uint"}},
        {"float", {"float", "float"}},       {"float2", {"float2", "float2"}}, {"double", {"double", "double"}},
        {"long double", {"longdouble", "longdouble"}}};
    if (const auto it = kNames.find(name); it != kNames.end()) return builtin(u ? it->second.second : it->second.first);
    if (name == "__float128") return typedef_of(name, "float16");
    if (name == "__int8") return typedef_of(u ? "__uint8" : name, u ? "uint8_t" : "int8_t");
    if (name == "__int16") return typedef_of(u ? "__uint16" : name, u ? "uint16_t" : "int16_t");
    if (name == "__int32") return typedef_of(u ? "__uint32" : name, u ? "uint32_t" : "int32_t");
    if (name == "__int64") return typedef_of(u ? "__uint64" : name, u ? "uint64_t" : "int64_t");
    if (name == "__int128") return typedef_of(u ? "__uint128" : name, u ? "uint16" : "int16");
    if (name == "undefined") return TypeSpec::stored(0);
    return std::nullopt;
  }

  [[nodiscard]] static std::vector<std::string> demangler_category(const Node* ns) {
    std::vector<std::string> out;
    for (const Node* n = ns; n != nullptr; n = n->ns.get()) out.insert(out.begin(), n->name());
    out.insert(out.begin(), "Demangler");
    return out;
  }

  [[nodiscard]] static TypeSpec placeholder(const std::string& name, const Node* ns) {
    DefinedType d;
    d.category = demangler_category(ns);
    d.name = name;
    d.description = "PlaceHolder Structure";
    return TypeSpec::of(std::move(d));
  }

  void index_types() {
    if (model().types().all().size() == indexed_) return;
    indexed_ = model().types().all().size();
    by_name_.clear();
    for (const program::DataTypeRecord* t : model().types().listed()) {
      if (t->kind == program::TypeKind::Pointer || t->kind == program::TypeKind::Array || t->kind == program::TypeKind::Builtin) continue;
      by_name_[std::string(program::without_conflict(t->name))].push_back(t->id);
    }
    for (auto& [name, list] : by_name_) {
      std::ranges::stable_sort(list, {}, [&](std::int64_t id) { return model().types().type_category(id); });
    }
  }

  // DemangledDataType.isNamespaceCategoryMatch.
  [[nodiscard]] bool category_matches(const program::DataTypeRecord& t, const Node* ns) {
    std::string path = model().types().category_path(t.category);
    for (const Node* n = ns; n != nullptr; n = n->ns.get()) {
      const std::size_t slash = path.rfind('/');
      if (path == "/" || slash == std::string::npos || path.substr(slash + 1) != n->name()) return false;
      path = slash == 0 ? "/" : path.substr(0, slash);
    }
    return true;
  }

  /// DataType.toString of a stored type: a function definition's prototype, a typedef's
  /// declaration, an enum's path, description and values, otherwise its display name.
  [[nodiscard]] std::string java_string(const program::DataTypeRecord& t) {
    const program::DataTypeManager& types = model().types();
    switch (t.kind) {
      case program::TypeKind::FunctionDef: return types.prototype(t);
      case program::TypeKind::Typedef: return "typedef " + t.name + " " + types.name(t.target);
      case program::TypeKind::Pointer: return types.name(t.id);
      case program::TypeKind::Enum: {
        std::string out = types.path(t.id) + "\n\tDescription: " + t.description.value_or("") + "\nValues: \n";
        for (std::size_t i = 0; i < t.values.size(); ++i) {
          out += "\t" + t.values[i].first + ": " + std::to_string(t.values[i].second);
          if (i < t.value_comments.size() && t.value_comments[i]) out += " comment";
          out += "\n";
        }
        return out;
      }
      default: return types.display_name(t.id);
    }
  }

  // DemangledDataType.findDataType.
  [[nodiscard]] const program::DataTypeRecord* find_type(const Node* ns, const std::string& name) {
    index_types();
    const auto it = by_name_.find(name);
    if (it == by_name_.end()) return nullptr;
    const program::DataTypeRecord* any = nullptr;
    const program::DataTypeRecord* preferred = nullptr;
    for (const std::int64_t id : it->second) {
      const program::DataTypeRecord* t = model().types().find(id);
      if (t == nullptr) continue;
      if (ns == nullptr) {
        if (model().types().category_path(t->category) == "/") return t;
        any = t;
      }
      if (category_matches(*t, ns)) preferred = t;
    }
    return preferred != nullptr ? preferred : any;
  }

  [[nodiscard]] static TypeSpec with_pointers(TypeSpec type, const Node& dt) {
    for (int i = 0; i < dt.pointer_levels; ++i) type = TypeSpec::pointer(std::move(type));
    if (dt.is_reference()) type = TypeSpec::pointer(std::move(type));
    return type;
  }

  // AbstractDemangledFunctionDefinitionDataType.getDataType.
  [[nodiscard]] TypeSpec function_type(const Node& dt) {
    DefinedType d;
    d.what = DefinedType::What::Function;
    d.category = {"Demangler", "!_anon_funcs_"};
    if (dt.return_type != nullptr) d.target = data_type(*dt.return_type);
    const bool single_void = dt.parameters.size() == 1 && dt.parameters[0]->is_void() && dt.parameters[0]->pointer_levels == 0 && !dt.parameters[0]->is_reference();
    if (!single_void) {
      for (const NodePtr& p : dt.parameters) d.parameters.push_back(data_type(*p));
    }
    // DataTypeNamingUtil.generateMangledSignature.
    const auto mangled = [&](const TypeSpec& t) {
      std::string text = editor().type_text(t);
      std::string out;
      for (const char c : text) {
        if (c == ' ') {
          out += '_';
        } else if (c == '*') {
          out += "ptr";
        } else {
          out += c;
        }
      }
      return out;
    };
    d.name = "_func_" + (d.target ? mangled(*d.target) : std::string("undefined"));
    for (const TypeSpec& p : d.parameters) d.name += '_' + mangled(p);
    return with_pointers(TypeSpec::of(std::move(d)), dt);
  }

  // DemangledDataType.getDataType.
  [[nodiscard]] TypeSpec data_type(const Node& dt) {
    if (dt.is_function_definition()) return function_type(dt);
    const std::string name = dt.name();
    std::optional<TypeSpec> found;
    if (dt.ns == nullptr) found = builtin_type(dt);
    if (!found) {
      const program::DataTypeRecord* existing = find_type(dt.ns.get(), name);
      if (existing != nullptr) found = TypeSpec::stored(existing->id);
      const program::DataTypeRecord* base = existing;
      if (existing != nullptr && existing->kind == program::TypeKind::Typedef) base = model().types().find(model().types().typedef_base(existing->id));
      const bool structure = base != nullptr && base->kind == program::TypeKind::Composite && !base->is_union;
      if (dt.is_struct) {
        if (!structure) found = placeholder(name, dt.ns.get());
      } else if (dt.is_union) {
        if (base == nullptr || base->kind != program::TypeKind::Composite || !base->is_union) {
          DefinedType d;
          d.what = DefinedType::What::Union;
          d.category = demangler_category(dt.ns.get());
          d.name = name;
          found = TypeSpec::of(std::move(d));
        }
      } else if (dt.is_enum) {
        if (base == nullptr || base->kind != program::TypeKind::Enum) {
          DefinedType d;
          d.what = DefinedType::What::Enum;
          d.category = demangler_category(dt.ns.get());
          d.name = name;
          const auto& organization = model().types().organization();
          const std::string underlying = dt.enum_type.value_or("int");
          d.length = organization.int_size;
          if (underlying == "char" || underlying == "unsigned char") d.length = organization.char_size;
          if (underlying == "short" || underlying == "unsigned short") d.length = organization.short_size;
          if (underlying == "long" || underlying == "unsigned long") d.length = organization.long_size;
          found = TypeSpec::of(std::move(d));
        }
      } else if (dt.is_class || name == "string") {
        if (!structure) found = placeholder(name, dt.ns.get());
      } else if (!found) {
        if (dt.is_reference() || dt.pointer_levels > 0) {
          found = placeholder(name, dt.ns.get());
        } else {
          DefinedType d;
          d.what = DefinedType::What::Typedef;
          d.category = demangler_category(dt.ns.get());
          d.name = name;
          found = TypeSpec::of(std::move(d));
        }
      }
    }
    return with_pointers(*found, dt);
  }

  // ---- Functions ----

  [[nodiscard]] bool function_already_demangled(const Node& d, Address a) {
    const program::Function* f = model().function_at(a);
    if (f != nullptr && f->symbol->source == symbols().user_source) return true;
    if (f == nullptr || rank(functions().signature_source(*f)) <= rank(symbols().analysis_source)) return false;
    return already_demangled(d, a);
  }

  [[nodiscard]] Result<void> disassemble_at(Address a) {
    AddressSet start;
    start.add(a, a);
    DisassembleCommand command(std::move(start), std::nullopt, true);
    return command.apply(m_);
  }

  // DemangledFunction.createFunction.
  [[nodiscard]] Result<const program::Function*> make_function(Address a, bool disassemble_first) {
    if (const program::Function* f = model().function_at(a)) return f;
    if (!memory_address(a)) {
      const program::Symbol* s = model().primary_symbol(a);
      if (s == nullptr) return fail(Errc::NotFound, "Unable to create function");
      const std::int64_t id = s->id;
      auto r = step("Demangler", [&]() -> Result<void> {
        auto made = editor().create_external_function(id);
        if (!made) return std::unexpected(made.error());
        return {};
      });
      if (!r) return std::unexpected(r.error());
      return model().function_at(a);
    }
    if (disassemble_first && execute_set(m_.program()).contains(a)) {
      if (auto r = disassemble_at(a); !r) return std::unexpected(r.error());
    }
    auto made = create_function(m_, a);
    if (!made) return std::unexpected(made.error());
    if (!*made) return fail(Errc::InvalidArgument, "Unable to create function");
    return model().function_at(a);
  }

  [[nodiscard]] bool should_thunk_be_preserved(const Node& d, const program::Function& f) {
    if (model().is_entry_point(f.entry)) return false;
    const auto list = model().symbols_by_address().find(f.entry);
    if (list != model().symbols_by_address().end() && list->second.size() > 1) return false;
    const program::Function* thunked = &functions().resolved(f);
    if (d.mangled == symbols().name(*thunked->symbol)) return true;
    if (thunked->external) {
      const program::Symbol* parent = symbols().find(symbols().parent_namespace(*thunked->symbol));
      if (parent != nullptr && parent->type == symbols().library_type) return false;
      return thunked->symbol->ext_original_name == d.mangled;
    }
    const auto other = model().symbols_by_address().find(thunked->entry);
    if (other != model().symbols_by_address().end()) {
      for (const program::Symbol* s : other->second) {
        if (symbols().name(*s) == d.mangled && symbols().parent_namespace(*s) == 0) return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool has_void_params(const Node& d) {
    return d.parameters.size() == 1 && d.parameters[0]->is_void() && d.parameters[0]->pointer_levels == 0;
  }

  // Undefined.isUndefined of DataTypeUtilities.getBaseDataType.
  [[nodiscard]] bool base_undefined(const program::VarType& type) {
    switch (type.kind) {
      case program::VarType::Kind::Undefined: return true;
      case program::VarType::Kind::Void:
      case program::VarType::Kind::Placeholder: return false;
      case program::VarType::Kind::Pointer: return type.target == nullptr || base_undefined(*type.target);
      case program::VarType::Kind::Stored: break;
    }
    const program::DataTypeManager& types = model().types();
    std::int64_t id = type.id;
    for (int depth = 0; depth < 64; ++depth) {
      if (id == 0) return true;
      const program::DataTypeRecord* t = types.find(id);
      if (t == nullptr) return true;
      if (t->kind == program::TypeKind::Pointer || t->kind == program::TypeKind::Array) {
        id = t->target;
        continue;
      }
      return program::is_undefined_type(types, id);
    }
    return true;
  }

  [[nodiscard]] bool defined_function_data_types(const Node& d, const program::Function& f) {
    for (const program::Variable& p : functions().parameters(f)) {
      if (p.symbol == 0 || base_undefined(functions().data_type(p))) continue;
      if (rank(p.source) >= rank(symbols().imported_source)) return true;
    }
    return !base_undefined(functions().data_type(functions().return_value(f), true)) && d.return_type != nullptr;
  }

  [[nodiscard]] bool parameter_mismatch(const Node& d, const program::Function& f) {
    // getSignatureSource: the thunk this is asked about answers with its thunked function's.
    if (functions().signature_source(f) == symbols().default_source) return false;
    const auto existing = functions().parameters(f);
    if (existing.empty() && functions().convention_name(f) == kThisCall) return false;
    if (defined_function_data_types(d, f)) return true;
    if (d.ns == nullptr || d.ns->name().starts_with("__")) return false;
    std::size_t count = d.parameters.size();
    if (has_void_params(d)) count = 0;
    bool varargs = false;
    if (count != 0) {
      varargs = d.is_var_args_last();
      if (varargs) --count;
    }
    if (varargs != f.varargs()) return true;
    if (existing.empty() && count > 0) {
      if (d.overloaded_operator && d.parameters.size() <= 2) return false;
      return functions().conventions().names().size() != 1;
    }
    return false;
  }

  // DemangledFunction.isThisCall.
  [[nodiscard]] bool is_this_call(const Node& d, const program::Function& start) {
    const program::Function* f = &start;
    if (d.ns == nullptr || d.ns->name().find_first_not_of(" \t\n\r") == std::string::npos) return false;
    std::string std_name = d.ns->name();
    std::ranges::transform(std_name, std_name.begin(), [](unsigned char c) { return std::tolower(c); });
    if (std_name == "std") return false;
    const std::size_t count = d.parameters.size();
    if (d.overloaded_operator && count <= 1) return true;
    if (d.overloaded_operator && count == 2) return false;
    const std::string name = d.name();
    if (name.starts_with("~") || name.starts_with(d.ns->name())) return true;
    if (defined_data_at(f->entry) != nullptr) {
      if (const auto to = model().pointer_value(f->entry)) {
        if (const program::Function* other = model().function_at(*to)) {
          if (functions().convention_name(*other) == kThisCall) return true;
          f = other;
        }
      }
    }
    return functions().parameters(*f).size() == count + 1;
  }

  // DemangledFunction.maybeUpdateCallingConventionAndCreateClass.
  [[nodiscard]] Result<void> update_convention_and_class(const Node& d, std::int64_t id, Address entry, const Options& options) {
    std::optional<std::string> convention;
    const program::Function* f = model().function_at(entry);
    if (options.apply_convention && d.convention) {
      if (functions().conventions().find(*d.convention) != nullptr) {
        convention = d.convention;
      } else {
        const std::string text = "Could not apply calling convention \"" + *d.convention + "\" not defined in Compiler Spec (.cspec)";
        if (auto r = step("Demangler", [&] { return editor().set_bookmark(entry, "Analysis", "Demangler", text); }); !r) return r;
      }
    }
    if (!convention) {
      if (!is_this_call(d, *f)) return {};
      convention = std::string(kThisCall);
    }
    if (auto r = step("Demangler", [&] { return editor().set_calling_convention(id, *convention); }); !r) return r;
    return create_class_structure(d, entry, *convention);
  }

  // DemangledFunction.maybeCreateClassStructure.
  [[nodiscard]] Result<void> create_class_structure(const Node& d, Address entry, const std::string& convention) {
    if (convention != kThisCall || d.ns == nullptr) return {};
    const program::Function* f = model().function_at(entry);
    const std::string class_name = d.ns->name();
    const program::Symbol* parent = symbols().find(symbols().parent_namespace(*f->symbol));
    if (parent != nullptr && parent->type == symbols().namespace_type) {
      const std::int64_t id = parent->id;
      auto r = step("Demangler", [&]() -> Result<void> {
        auto made = editor().convert_to_class(id);
        if (!made) return std::unexpected(made.error());
        return {};
      });
      if (!r) return r;
    }
    const program::DataTypeRecord* existing = find_type(d.ns->ns.get(), class_name);
    if (existing != nullptr && (existing->kind != program::TypeKind::Composite || existing->is_union)) {
      const std::string text = "Could not create class structure, data type already exists: " + java_string(*existing);
      return step("Demangler", [&] { return editor().set_bookmark(entry, "Analysis", "Demangler", text); });
    }
    if (existing != nullptr) return {};
    return step("Demangler", [&]() -> Result<void> {
      auto id = editor().resolve_type(placeholder(class_name, d.ns->ns.get()));
      if (!id) return std::unexpected(id.error());
      return {};
    });
  }

  // ApplyFunctionSignatureCmd.updateStackPurgeSize.
  [[nodiscard]] Result<void> update_stack_purge(std::int64_t id, Address entry) {
    const program::Function* f = model().function_at(entry);
    if (f == nullptr || (f->purge != kUnknownStackDepth && f->purge != kInvalidStackDepth && f->purge <= 0xffffff)) return {};
    const program::PrototypeModel* convention = functions().convention(*f);
    int purge = 0;
    if (convention != nullptr && convention->extrapop() != program::PrototypeModel::kUnknownExtrapop) {
      purge = 0;
    } else {
      const auto parameters = functions().parameters(*f);
      if (!parameters.empty()) {
        std::int64_t low = 0xfffffff0LL, high = 0;
        for (const program::Variable& p : parameters) {
          if (p.storage.varnodes.empty()) {
            purge = kUnknownStackDepth;
            break;
          }
          const auto& first = p.storage.varnodes.front();
          if (first.address.space == nullptr || first.address.space->type != program::SpaceType::Stack) continue;
          const auto at_value = static_cast<std::int64_t>(first.address.offset);
          low = std::min(low, at_value);
          high = std::max(high, at_value + first.size);
        }
        if (high > low) {
          int diff = static_cast<int>(high - low);
          const int align = convention != nullptr ? convention->stack_parameter_alignment() : 1;
          if (const int rem = diff % align; rem != 0) diff += align - rem;
          purge += diff;
        }
      }
    }
    if (purge < 0 || purge == kUnknownStackDepth) return {};
    return step("Demangler", [&] { return editor().set_stack_purge(id, purge); });
  }

  [[nodiscard]] Result<bool> apply_function(Node& d, Address given, const Options& options) {
    Address a = given;
    if (memory_address(a)) {
      auto target = set_target_context(m_, a);
      if (!target) return std::unexpected(target.error());
      a = *target;
    }
    if (!d.named_ok) return fail(Errc::InvalidArgument, "Symbol did not demangle at address: " + program::ghidra_address_string(a));
    if (function_already_demangled(d, a)) return true;
    bool on_data = false;
    if (memory_address(a)) {
      const auto unit = model().defined_unit(a);
      const bool instruction = unit && unit->instruction;
      if (!instruction) {
        if (!in_memory(a) || (unit && unit->first != a)) return fail(Errc::InvalidArgument, "Address not in memory or is off-cut data/instruction: " + program::ghidra_address_string(a));
        if (unit) return fail(Errc::InvalidArgument, "Defined data at address: " + program::ghidra_address_string(a));
        on_data = true;
      } else if (unit->first != a) {
        return fail(Errc::InvalidArgument, "Address not in memory or is off-cut data/instruction: " + program::ghidra_address_string(a));
      }
    }
    auto plate = apply_plate(d, a);
    if (!plate) return plate;
    if (!*plate) return false;
    const bool disassemble_first = memory_address(a) && !external_block(a) && on_data;
    auto made = make_function(a, disassemble_first);
    if (!made) return std::unexpected(made.error());
    const program::Function* f = *made;
    if (f == nullptr) return false;
    if (f->thunked) {
      if (should_thunk_be_preserved(d, *f)) {
        const std::int64_t id = f->symbol->id;
        if (auto r = step("Demangler", [&] { return editor().rename_symbol(id, "", symbols().default_source); }); !r) return std::unexpected(r.error());
        return true;
      }
      const std::int64_t id = f->symbol->id;
      if (auto r = step("Demangler", [&] { return editor().set_thunked_function(id, std::nullopt); }); !r) return std::unexpected(r.error());
      f = model().function_at(a);
    }
    bool make_primary = d.primary;
    if (f->signature_source() == symbols().user_source) make_primary = false;
    auto named = apply_name(d, f->entry, make_primary);
    if (!named) return named;
    if (!*named) return false;
    f = model().function_at(a);
    if (!options.apply_signature || f->signature_source() == symbols().user_source) return true;
    const std::int64_t id = f->symbol->id;
    // The convention's name goes in the program's whether the compiler spec has it or not
    // (getCallingConventionID(name, false)): Rust's __rustcall where no spec extension adds it.
    const bool has_convention = d.convention && *d.convention != "unknown";
    if (has_convention) {
      if (auto r = step("Demangler", [&] { return editor().add_calling_convention_name(*d.convention); }); !r) return std::unexpected(r.error());
    }
    if (d.signature_source_default) {
      if (has_convention) {
        const std::string convention = *d.convention;
        if (auto r = step("Demangler", [&] { return editor().set_calling_convention(id, convention); }); !r) return std::unexpected(r.error());
      }
      return true;
    }
    if (auto r = update_convention_and_class(d, id, a, options); !r) return std::unexpected(r.error());
    f = model().function_at(a);
    if (f == nullptr) return true;

    std::vector<edit::NewVariable> parameters;
    bool varargs = f->varargs();
    for (const NodePtr& p : d.parameters) {
      if ((p->is_void() && p->pointer_levels == 0) || p->is_var_args) break;
      edit::NewVariable variable;
      variable.type = data_type(*p);
      parameters.push_back(std::move(variable));
    }
    if (d.is_var_args_last()) varargs = true;
    if (!f->external && parameter_mismatch(d, *f)) {
      if (d.parameters.empty()) return true;
      if (auto r = step("Demangler", [&] { return editor().set_bookmark(f->entry, "Analysis", "Demangler", "Couldn't apply demangled signature - mismatch with existing signature"); }); !r) return std::unexpected(r.error());
      return true;
    }
    std::optional<edit::NewVariable> result;
    if (d.return_type != nullptr) {
      result.emplace();
      result->type = data_type(*d.return_type);
    } else if (d.ns != nullptr && functions().convention_name(*f) == "__thiscall") {
      // resolveReturnType: without one, a __thiscall function named as its class is a
      // constructor (the default type), and named "~" and its class a destructor (void). (Java's
      // destructor test reads the namespace without asking whether there is one.)
      const std::string n = d.name();
      if (n == d.ns->name()) {
        result.emplace();
        result->type = TypeSpec::stored(0);
      } else if (const auto v = builtin("void"); v && n == "~" + d.ns->name()) {
        result.emplace();
        result->type = *v;
      }
    }
    // preserveCallingConvention: the function's, while it's one the compiler spec has.
    std::optional<std::string> convention;
    if (functions().known_convention(*f) != nullptr) convention = functions().convention_name(*f);
    if (auto r = step("Demangler", [&]() -> Result<void> {
          // signatureSourceType: IMPORTED where MicrosoftDemanglerUtil sets it (a C++ function's).
          const int source = d.signature_source_imported ? symbols().imported_source : symbols().analysis_source;
          if (auto u = editor().update_function(id, convention, result, std::move(parameters), edit::FunctionUpdate::DynamicFormalParams, false, source); !u) return u;
          return editor().set_varargs(id, varargs);
        });
        !r) {
      return std::unexpected(r.error());
    }
    if (auto r = update_stack_purge(id, a); !r) return std::unexpected(r.error());
    return true;
  }

  // ---- Data ----

  // DataUtilities.createData, with CLEAR_ALL_UNDEFINED_CONFLICT_DATA or else CLEAR_SINGLE_DATA.
  [[nodiscard]] Result<bool> create_data(Address at, const TypeSpec& type, int length, bool clear_all_undefined) {
    const Address last{at.space, at.offset + static_cast<std::uint64_t>(std::max(length, 1) - 1)};
    if (m_.program().block_at(last) == nullptr) return false;
    std::vector<listing::ListingModel::DefinedUnit> units;
    if (const auto holding = model().defined_unit(at); holding && holding->first != at) units.push_back(*holding);
    for (const auto& unit : model().defined_units(at, last)) units.push_back(unit);
    std::vector<listing::ListingModel::DefinedUnit> clear;
    for (const auto& unit : units) {
      if (unit.instruction) return false;
      if (clear_all_undefined ? !undefined_data(unit.first) : unit.first != at) return false;
      clear.push_back(unit);
    }
    if (!clear.empty()) {
      auto cleared = step("Demangler", [&]() -> Result<void> {
        for (const auto& unit : clear) {
          if (auto c = editor().clear_code_units(unit.first, unit.first, false, model()); !c) return c;
        }
        return {};
      });
      if (!cleared) return std::unexpected(cleared.error());
    }
    auto r = step("Demangler", [&] { return editor().create_data(at, type, model(), false, length); });
    if (!r) {
      m_.log(analyzer_, r.error().to_string());
      return false;
    }
    return true;
  }

  [[nodiscard]] Result<bool> create_pointer_at(Address a) {
    auto made = create_data(a, generic_pointer(), m_.program().pointer_size(), true);
    if (made && !*made) {
      error_ = "Failed to create pointer at " + program::ghidra_address_string(a);
      m_.log(analyzer_, error_);
    }
    return made;
  }
  [[nodiscard]] TypeSpec generic_pointer() { return *builtin("pointer"); }

  [[nodiscard]] Result<bool> try_pointer(Address a, std::uint64_t maximum) {
    if (maximum < static_cast<std::uint64_t>(m_.program().pointer_size())) return false;
    const auto indirect = pointer_at(a);
    if (!indirect || !in_memory(*indirect)) return false;
    const program::Symbol* primary = model().primary_symbol(*indirect);
    if (primary != nullptr && primary->source != symbols().default_source) return create_pointer_at(a);
    if (defined_data_at(*indirect) != nullptr) return create_pointer_at(a);
    return false;
  }

  [[nodiscard]] Result<bool> apply_variable(Node& d, Address a) {
    const program::DefinedData* data = defined_data_at(a);
    if (data != nullptr && !undefined_data(a) && already_demangled(d, a)) return true;
    auto plate = apply_plate(d, a);
    if (!plate) return plate;
    if (!*plate) return false;
    auto named = apply_name(d, a, true);
    if (!named) return named;
    std::optional<TypeSpec> type;
    if (d.datatype != nullptr) type = data_type(*d.datatype);
    if (!memory_address(a)) {
      if (type) {
        const program::Symbol* primary = model().primary_symbol(a);
        if (primary == nullptr) return fail(Errc::InvalidArgument, "Undefined external address: " + program::ghidra_address_string(a));
        const std::int64_t id = primary->id;
        if (auto r = step("Demangler", [&] { return editor().set_external_data_type(id, *type); }); !r) return std::unexpected(r.error());
      }
      return true;
    }
    data = defined_data_at(a);
    if (data != nullptr && (!type || !undefined_data(a))) return true;
    if (type) {
      return create_data(a, *type, editor().type_length(*type), true);
    }
    const program::MemoryBlock* block = m_.program().block_at(a);
    if (block == nullptr || (block->flags & program::MemoryBlock::Execute) != 0) return true;
    const auto& by_address = model().symbols_by_address();
    const auto next = by_address.upper_bound(a);
    Address next_location = next != by_address.end() ? next->first : m_.program().blocks().back().end();
    if (next_location.space != a.space) return fail(Errc::InvalidArgument, "Address space not compatible");
    const std::uint64_t maximum = next_location.offset - a.offset;
    if (auto pointer = try_pointer(a, maximum); !pointer) {
      return pointer;
    } else if (*pointer) {
      return true;
    }
    const int size = maximum <= 8 ? static_cast<int>(maximum) : 1;
    // Listing.createData: only where there's room as things are, with nothing cleared for it.
    if (const auto undefined = size >= 1 ? builtin("undefined" + std::to_string(size)) : std::nullopt) {
      (void)step("Demangler", [&] { return editor().create_data(a, *undefined, model()); });
    }
    return true;
  }

  // PointerDataType.getValue over the bytes.
  [[nodiscard]] std::optional<Address> pointer_at(Address a) {
    const program::Program& p = m_.program();
    const int size = p.pointer_size();
    const auto bytes = model().bytes(a, size);
    if (static_cast<int>(bytes.size()) != size) return std::nullopt;
    std::uint64_t stored = 0;
    for (int i = 0; i < size; ++i) stored |= std::uint64_t{bytes[static_cast<std::size_t>(i)]} << ((p.big_endian() ? size - 1 - i : i) * 8);
    return program::pointer_address(p, a, stored, size);
  }

  // DemangledAddressTable.
  [[nodiscard]] int guess_table_length(Address a) {
    const program::MemoryBlock* block = m_.program().block_at(a);
    if (block == nullptr || !block->initialized()) return -1;
    Address end = block->end();
    for (auto it = model().symbols_by_address().upper_bound(a); it != model().symbols_by_address().end(); ++it) {
      if (it->first.space != a.space || it->first >= end) break;
      const bool imported = std::ranges::any_of(it->second, [&](const program::Symbol* s) { return s->source == symbols().imported_source; });
      if (imported) {
        end = it->first;
        break;
      }
    }
    return static_cast<int>(end.offset - a.offset);
  }

  [[nodiscard]] bool undefined_in_range(Address first, Address last) {
    for (const auto& unit : model().defined_units(first, last)) {
      if (unit.instruction) return false;
      const program::DefinedData* data = defined_data_at(unit.first);
      if (data == nullptr || (!program::is_undefined_type(model().types(), data->type) && program::type_kind(data->type) != program::TypeKind::Pointer)) return false;
    }
    return true;
  }

  [[nodiscard]] Result<void> create_pointers(Address start, int count) {
    const int size = m_.program().pointer_size();
    for (int i = 0; i < count; ++i) {
      if (m_.monitor().canceled()) return {};
      const Address at{start.space, start.offset + static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(size)};
      const auto target = pointer_at(at);
      if (!target) return {};
      if (target->offset == 0) continue;
      if (const program::DefinedData* data = defined_data_at(at); data != nullptr && program::is_pointer(model().types(), data->type)) continue;
      if (!in_memory(*target)) return {};
      auto made = create_data(at, generic_pointer(), size, true);
      if (!made) return std::unexpected(made.error());
      if (!*made) return {};
    }
    return {};
  }

  [[nodiscard]] Result<bool> apply_table(Node& d, Address a) {
    if (already_demangled(d, a)) return true;
    auto plate = apply_plate(d, a);
    if (!plate) return plate;
    if (!*plate) return false;
    auto named = apply_name(d, a, d.primary);
    if (!named) return named;
    if (!*named) return false;
    if (!memory_address(a)) return true;
    if (external_block(a)) {
      if (auto r = step("Demangler", [&] { return editor().set_comment(a, edit::CommentKind::Eol, "WARNING: Unable to apply demangled Address Table"); }); !r) return std::unexpected(r.error());
      return true;
    }
    if (d.calculate_length) {
      if (const program::DefinedData* data = defined_data_at(a); data != nullptr && program::is_undefined_type(model().types(), data->type) && program::type_kind(data->type) == program::TypeKind::Array) {
        d.length = data->length;
      } else {
        d.length = guess_table_length(a);
        if (d.length <= 0) return false;
      }
      d.calculate_length = false;
    }
    const Address last{a.space, a.offset + static_cast<std::uint64_t>(d.length - 1)};
    if (undefined_in_range(a, last)) {
      if (auto r = create_pointers(a, d.length / m_.program().pointer_size()); !r) return std::unexpected(r.error());
    }
    return true;
  }

  // DemangledString.buildStringLabel: the name as it is with a special prefix (the only way the GNU
  // parser makes one), else what the string says with an underscore for each char that isn't a
  // visible ASCII one.
  [[nodiscard]] static std::string string_label(const Node& d) {
    if (d.special_prefix) return d.name();
    std::string label = d.unicode ? "u_" : "s_";
    for (const char16_t c : java_char::utf16(d.text)) label += c > 0x20 && c < 0x7f ? static_cast<char>(c) : '_';
    return label;
  }

  // DemangledString.
  [[nodiscard]] Result<bool> apply_string(Node& d, Address a) {
    const std::string label = string_label(d);
    const auto list = model().symbols_by_address().find(a);
    if (list != model().symbols_by_address().end()) {
      for (const program::Symbol* s : list->second) {
        if (symbols().name(*s) == label) return true;
      }
    }
    auto plate = apply_plate(d, a);
    if (!plate) return plate;
    if (!*plate) return false;
    const program::Symbol* primary = model().primary_symbol(a);
    if (primary != nullptr && primary->type == symbols().function_type) {
      error_ = "Failed to demangled string at " + program::ghidra_address_string(a) + " due to existing function";
      m_.log(analyzer_, error_);
      return false;
    }
    // CreateStringCmd: a terminated string (a wide one's a unicode one), over what data's at the address.
    const int char_size = d.unicode ? 2 : 1;
    if (const auto length = string_length(a, char_size); length && m_.program().block_at(a) != nullptr) {
      if (const auto type = builtin(d.unicode ? "unicode" : "TerminatedCString")) (void)create_data(a, *type, *length, false);
    }
    return apply_name(d, a, d.primary, label);
  }

  // The bytes of the string at an address, with its terminator: chars of `char_size` bytes each.
  [[nodiscard]] std::optional<int> string_length(Address a, int char_size) {
    const program::MemoryBlock* block = m_.program().block_at(a);
    if (block == nullptr || !block->initialized()) return std::nullopt;
    const std::uint64_t room = block->end().offset - a.offset + 1;
    const std::uint64_t size = static_cast<std::uint64_t>(char_size);
    for (std::uint64_t i = 0; i < room; i += 64) {
      const auto bytes = model().bytes(Address{a.space, a.offset + i}, static_cast<int>(std::min<std::uint64_t>(64, room - i)));
      if (bytes.empty()) return std::nullopt;
      for (std::uint64_t at = 0; at + size <= bytes.size(); at += size) {
        const auto chars = std::span(bytes).subspan(at, size);
        if (std::ranges::all_of(chars, [](std::uint8_t b) { return b == 0; })) return static_cast<int>(i + at + size);
      }
    }
    return std::nullopt;
  }

  // ---- Thunks ----

  [[nodiscard]] Result<const program::Function*> find_thunked_function(Node& d, Address thunk, const Options& options) {
    const program::MemoryBlock* block = m_.program().block_at(thunk);
    if (block == nullptr) return nullptr;
    std::optional<Address> target;
    std::vector<Address> named;
    for (const auto& [where, list] : model().symbols_by_address()) {
      for (const program::Symbol* s : list) {
        if (symbols().name(*s) == d.mangled && symbols().parent_namespace(*s) == 0 && (s->type == symbols().label_type || s->type == symbols().function_type)) named.push_back(where);
      }
    }
    if (named.size() == 1) {
      target = named.front();
    } else if (const auto to = editor().thunked_address(thunk, model()); to && model().primary_symbol(*to) != nullptr) {
      target = *to;
    }
    if (!target || *target < block->start || block->end() < *target) {
      m_.log(analyzer_, "Unable to find or create thunk for " + d.mangled);
      return nullptr;
    }
    Options sub = options;
    sub.apply_signature = true;
    if (auto r = apply_to(*d.thunked, *target, sub); !r) return std::unexpected(r.error());
    return model().function_at(*target);
  }

  [[nodiscard]] Result<const program::Function*> create_pre_thunk(Address a) {
    if (const program::Function* f = model().function_at(a)) return f;
    if (execute_set(m_.program()).contains(a)) {
      if (auto r = disassemble_at(a); !r) return std::unexpected(r.error());
    }
    edit::Editor::Ranges body;
    std::optional<Address> at = a;
    while (at) {
      const auto unit = model().defined_unit(*at);
      if (!unit || !unit->instruction || unit->first != *at) break;
      const auto fall = model().fall_through(*at);
      const Address end = fall && *fall > *at ? Address{fall->space, fall->offset - 1} : unit->last;
      body.emplace_back(*at, end);
      at = fall;
    }
    if (body.empty()) body.emplace_back(a, a);
    auto r = step("Demangler", [&]() -> Result<void> {
      auto made = editor().create_function(a, body, "", 0, symbols().default_source);
      if (!made) return std::unexpected(made.error());
      return {};
    });
    if (!r) return std::unexpected(r.error());
    return model().function_at(a);
  }

  [[nodiscard]] bool thunk_already_demangled(const Node& d, Address a) {
    const program::Function* f = model().function_at(a);
    if (f == nullptr) return false;
    if (f->symbol->source == symbols().user_source) return true;
    return f->thunked.has_value() && already_demangled(d, a);
  }

  [[nodiscard]] Result<bool> apply_thunk(Node& d, Address a, const Options& options) {
    if (thunk_already_demangled(d, a)) return true;
    auto plate = apply_plate(d, a);
    if (!plate) return plate;
    if (!*plate) return false;
    auto thunked = find_thunked_function(d, a, options);
    if (!thunked) return std::unexpected(thunked.error());
    if (d.covariant_return) return apply_to(*d.thunked, a, options);
    auto made = create_pre_thunk(a);
    if (!made) return std::unexpected(made.error());
    const program::Function* f = *made;
    if (f == nullptr) return false;
    while (f->symbol->source == symbols().default_source && f->thunked) {
      const program::Function* next = functions().find(*f->thunked);
      if (next == nullptr) break;
      f = next;
    }
    if (*thunked != nullptr && d.mangled == symbols().name(*f->symbol) && !f->thunked) {
      const std::int64_t id = f->symbol->id, target = (*thunked)->symbol->id;
      if (auto r = step("Demangler", [&] { return editor().set_thunked_function(id, target); }); !r) return std::unexpected(r.error());
      f = functions().find(id);
    }
    return apply_name(d, a, d.primary && f != nullptr && f->thunked.has_value());
  }

  Manager& m_;
  const Options& options_;
  std::string_view analyzer_;
  std::string error_;
  std::size_t indexed_ = 0;
  std::unordered_map<std::string, std::vector<std::int64_t>> by_name_;  // the types come and go, their ids don't
};

/// AbstractDemanglerAnalyzer.
class DemanglerAnalyzer : public Analyzer {
 public:
  using Analyzer::Analyzer;

  [[nodiscard]] edit::OverwriteWriter writer() const override { return edit::OverwriteWriter::DebugInfo; }

  [[nodiscard]] Result<bool> added(Manager& manager, const AddressSet& set) override {
    options_.apply_signature = apply_signature();
    options_.apply_convention = apply_convention();
    if (!prepare_names(manager)) return false;
    listing::ListingModel& model = manager.model();
    Applier applier(manager, options_, name());
    std::vector<Address> addresses;
    bool externals = false;
    for (const auto& [address, list] : model.symbols_by_address()) {
      if (address.space != nullptr && address.space->type == program::SpaceType::External) {
        externals = true;
        continue;
      }
      if (set.contains(address)) addresses.push_back(address);
    }
    if (auto r = demangle_symbols(manager, applier, addresses); !r) return std::unexpected(r.error());
    if (externals && set_has_externals(model, set)) {
      addresses.clear();
      for (const auto& [address, list] : model.symbols_by_address()) {
        if (address.space != nullptr && address.space->type == program::SpaceType::External) addresses.push_back(address);
      }
      if (auto r = demangle_symbols(manager, applier, addresses); !r) return std::unexpected(r.error());
    }
    names_done();
    return true;
  }

 protected:
  [[nodiscard]] virtual bool apply_signature() const = 0;
  [[nodiscard]] virtual bool apply_convention() const = 0;
  /// What's worth doing for all the names at once. False gives up, having logged why.
  [[nodiscard]] virtual bool prepare_names(Manager& manager) = 0;
  virtual void names_done() {}
  [[nodiscard]] virtual NodePtr demangled(Manager& manager, const std::string& name, Address address) = 0;
  /// AbstractDemanglerAnalyzer.apply, which an analyzer may override.
  [[nodiscard]] virtual Result<void> apply(Applier& applier, const NodePtr& d, Address address, bool primary) { return applier.apply(d, address, primary); }

 private:
  [[nodiscard]] static bool set_has_externals(const listing::ListingModel& model, const AddressSet& set) {
    for (const auto& [address, list] : model.symbols_by_address()) {
      if (address.space != nullptr && address.space->type == program::SpaceType::External) return set.contains(address);
    }
    return false;
  }

  // AbstractDemanglerAnalyzer.skipSymbol.
  [[nodiscard]] static bool skip_symbol(listing::ListingModel& model, const program::Symbol& s) {
    const program::SymbolTable& symbols = model.symbols();
    if (s.source == symbols.default_source) return true;
    const std::int64_t parent = symbols.parent_namespace(s);
    if (symbols.external(s)) {
      const program::Symbol* ns = symbols.find(parent);
      if (ns == nullptr || ns->type != symbols.library_type) return true;
    } else if (parent != 0) {
      return true;
    }
    if (s.type == symbols.function_type) {
      const program::Function* f = model.functions().find(s.id);
      if (f != nullptr && !f->thunked) {
        const int source = f->signature_source();
        if (source == symbols.imported_source || source == symbols.user_source) return true;
      }
    }
    return false;
  }

  [[nodiscard]] Result<void> demangle_symbols(Manager& manager, Applier& applier, const std::vector<Address>& addresses) {
    listing::ListingModel& model = manager.model();
    const program::SymbolTable& symbols = model.symbols();
    std::uint64_t done = 0;
    for (const Address address : addresses) {
      if (manager.monitor().canceled()) return {};
      manager.monitor().set_progress(++done, addresses.size());
      const program::Symbol* primary = model.primary_symbol(address);
      if (primary == nullptr) continue;
      if (!skip_symbol(model, *primary)) {
        NodePtr d = demangled(manager, clean_symbol_name(symbols.name(*primary), address), address);
        if (d != nullptr) {
          if (auto r = apply(applier, d, address, true); !r) return r;
        }
      }
      // demangleNonPrimarySymbols: as they stand once the primary's done.
      const auto list = model.symbols_by_address().find(address);
      if (list == model.symbols_by_address().end()) continue;
      // getSymbols: by id, with the primary swapped into the first place.
      const std::vector<std::int64_t> others = [&] {
        std::vector<std::int64_t> ids;
        for (const program::Symbol* s : list->second) ids.push_back(s->id);
        std::ranges::sort(ids);
        const auto is_primary = std::ranges::find_if(ids, [&](std::int64_t id) { return symbols.primary(*symbols.find(id)); });
        if (is_primary != ids.end()) std::iter_swap(ids.begin(), is_primary);
        return ids;
      }();
      for (const std::int64_t id : others) {
        const program::Symbol* s = symbols.find(id);
        if (s == nullptr || symbols.primary(*s) || skip_symbol(model, *s)) continue;
        NodePtr d = demangled(manager, clean_symbol_name(symbols.name(*s), address), address);
        if (d != nullptr) {
          if (auto r = apply(applier, d, address, false); !r) return r;
        }
      }
    }
    return {};
  }

  Options options_;
};

/// GnuDemanglerAnalyzer.
class GnuDemanglerAnalyzer final : public DemanglerAnalyzer {
 public:
  GnuDemanglerAnalyzer()
      : DemanglerAnalyzer("Demangler GNU", "After a function is created, this analyzer will attempt to demangle the name and apply datatypes to parameters.",
                 AnalyzerType::Byte) {
    set_priority(priority::kDataTypePropagation - 3);
    set_default_enabled(true);
    set_one_time();
    add_option({"Apply Function Signatures", true, "Apply any recovered function signature, in addition to the function name"});
    add_option({"Apply Function Calling Conventions", true, "Apply any recovered function signature calling convention"});
    add_option({"Demangle Only Known Mangled Symbols", false, "Only demangle symbols that follow known compiler mangling patterns. Leaving this option off may cause non-mangled symbols to get demangled."});
    add_option({"Use Standard Text Replacements", true, "Use text simplifications in demangled output, for example to use standard c++ typedefs."});
    add_option({"Use Deprecated Demangler", false, "Signals to use the deprecated demangler when the modern demangler cannot demangle a given string"});
    add_option({"Demangler Format", std::string("AUTO"), "The demangling format to use",
                {"AUTO", "GNU", "LUCID", "ARM", "HP", "EDG", "GNUV3", "JAVA", "GNAT", "DLANG", "RUST"}, "ghidra.app.util.demangler.gnu.GnuDemanglerFormat"});
    add_option({"Timeout (seconds)", std::int64_t{3}, "The maximum amount of seconds to spend demangling a string"});
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override {
    const std::string format = program.option("Program Information", "Executable Format").value_or("");
    if (format.find("Executable and Linking Format") != std::string::npos || format.find("Mach-O") != std::string::npos) return true;
    if (program.option("Program Information", "Compiler").value_or("").find("gcc") != std::string::npos) return true;
    std::string id = program.compiler_spec_id();
    std::ranges::transform(id, id.begin(), [](unsigned char c) { return std::tolower(c); });
    return id.find("windows") == std::string::npos;
  }

 protected:
  [[nodiscard]] bool apply_signature() const override { return option_bool("Apply Function Signatures"); }
  [[nodiscard]] bool apply_convention() const override { return option_bool("Apply Function Calling Conventions"); }
  void names_done() override { answers_.clear(); }

  [[nodiscard]] bool prepare_names(Manager& manager) override {
    listing::ListingModel& model = manager.model();
    gnu_ = demangle::GnuOptions{};
    gnu_.only_known_patterns = option_bool("Demangle Only Known Mangled Symbols");
    gnu_.standard_replacements = option_bool("Use Standard Text Replacements");
    gnu_.deprecated = option_bool("Use Deprecated Demangler");
    gnu_.timeout_seconds = static_cast<int>(option_int("Timeout (seconds)"));
    static const std::map<std::string, std::string, std::less<>> kFormats = {{"GNU", "gnu"}, {"LUCID", "lucid"}, {"ARM", "arm"}, {"HP", "hp"}, {"EDG", "edg"}, {"GNUV3", "gnu-v3"}, {"JAVA", "java"}, {"GNAT", "gnat"}, {"DLANG", "dlang"}, {"RUST", "rust"}};
    if (const auto it = kFormats.find(option_text("Demangler Format")); it != kFormats.end()) gnu_.format = it->second;
    if (replacements_.empty()) replacements_ = demangle::load_replacements(manager.install());

    // The names first: the process answers them all at once, and what it says about a name
    // doesn't depend on what's happened to the program.
    std::vector<std::string> requests;
    std::set<std::string> seen;
    const auto& symbols = model.symbols();
    for (const program::Symbol& s : symbols.all()) {
      if (s.source == symbols.default_source) continue;
      if (s.type != symbols.label_type && s.type != symbols.function_type) continue;
      const std::string name = clean_symbol_name(symbols.name(s), s.address);
      std::string request = demangle::gnu_request(name, gnu_);
      if (!request.empty() && seen.insert(request).second) requests.push_back(std::move(request));
    }
    demangle::GnuProcess process(manager.install(), gnu_);
    auto answers = process.demangle(requests);
    if (!answers) {
      manager.log(name(), answers.error().to_string());
      return false;
    }
    answers_.clear();
    for (std::size_t i = 0; i < requests.size(); ++i) {
      if ((*answers)[i]) answers_.emplace(std::move(requests[i]), std::move(*(*answers)[i]));
    }
    return true;
  }

  [[nodiscard]] NodePtr demangled(Manager& manager, const std::string& name, Address) override {
    const std::string request = demangle::gnu_request(name, gnu_);
    if (request.empty()) return nullptr;
    const auto it = answers_.find(request);
    if (it == answers_.end()) return nullptr;
    try {
      return demangle::finish_gnu(name, it->second, gnu_, replacements_);
    } catch (const demangle::ParseError& e) {
      manager.log(this->name(), "Unable to demangle symbol: " + name + ".  Message: " + e.what());
      return nullptr;
    }
  }

  demangle::GnuOptions gnu_;
  demangle::Replacements replacements_;
  std::unordered_map<std::string, std::string> answers_;
};

/// MicrosoftDemanglerAnalyzer. Ghidra keeps its options in two custom objects; a program that has
/// them says what they hold, and these are what Geryon's own settings for them are called.
class MicrosoftDemanglerAnalyzer final : public DemanglerAnalyzer {
 public:
  MicrosoftDemanglerAnalyzer()
      : DemanglerAnalyzer("Demangler Microsoft", "After a function is created, this analyzer will attempt to demangle the name and apply datatypes to parameters.",
                          AnalyzerType::Byte) {
    set_priority(priority::kDataTypePropagation - 3);
    set_default_enabled(true);
    set_one_time();
    add_option({"Apply Function Signatures", true, "Apply any recovered function signature, in addition to the function name"});
    add_option({"Apply Function Calling Conventions", true, "Apply any recovered function signature calling convention"});
    add_option({"Demangle Only Known Mangled Symbols", true, "Only demangle symbols that follow known compiler mangling patterns"});
    add_option({"C-Style Symbol Interpretation", std::string("FUNCTION_IF_EXISTS"), "Whether a plain C name, with its calling convention decoration, is read as a function's",
                {"FUNCTION", "NON_FUNCTION", "FUNCTION_IF_EXISTS"}, "ghidra.app.util.demangler.microsoft.MsCInterpretation"});
    add_option({"Use Encoded Anonymous Namespace", true, "Name an anonymous namespace by its encoded number, not `anonymous namespace'"});
    add_option({"Apply UDT Argument Type Tag", false, "Show class, struct, union and enum tags on types in template arguments"});
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override {
    const std::string format = program.option("Program Information", "Executable Format").value_or("");
    return format.find("Portable Executable (PE)") != std::string::npos || format.find("MS Common Object File Format (COFF)") != std::string::npos;
  }

  void options_changed(const program::Program& program) override {
    custom_ = program.option("Analyzers", name() + ".msdApplyOptions").value_or("");
    custom_ += program.option("Analyzers", name() + ".msdOutputOptions").value_or("");
    const auto stored = [&](std::string_view field) -> std::optional<std::string> {
      const std::size_t at = custom_.find('"' + std::string(field) + '"');
      if (at == std::string::npos) return std::nullopt;
      const std::size_t value = custom_.find("VALUE=\"", at);
      if (value == std::string::npos) return std::nullopt;
      return custom_.substr(value + 7, custom_.find('"', value + 7) - value - 7);
    };
    const auto use_flag = [&](const std::string& option, std::string_view field) {
      if (program.option("Analyzers", name() + "." + option)) return;
      if (const auto value = stored(field)) set_option(option, *value == "true");
    };
    use_flag("Apply Function Signatures", "applyFunctionSignatures");
    use_flag("Apply Function Calling Conventions", "applyFunctionCallingConventions");
    use_flag("Demangle Only Known Mangled Symbols", "demangleOnlyKnownMangledSymbols");
    use_flag("Use Encoded Anonymous Namespace", "useEncodedAnonymousNamespace");
    use_flag("Apply UDT Argument Type Tag", "applyTagsTemplateArgumentTags");
    if (!program.option("Analyzers", name() + ".C-Style Symbol Interpretation")) {
      if (const auto value = stored("C-StyleSymbolInterpretation")) set_option("C-Style Symbol Interpretation", *value);
    }
  }

 protected:
  [[nodiscard]] bool apply_signature() const override { return option_bool("Apply Function Signatures"); }
  [[nodiscard]] bool apply_convention() const override { return option_bool("Apply Function Calling Conventions"); }

  [[nodiscard]] bool prepare_names(Manager& manager) override {
    ms_ = demangle::MicrosoftOptions{};
    ms_.only_known_patterns = option_bool("Demangle Only Known Mangled Symbols");
    ms_.use_encoded_anonymous_namespace = option_bool("Use Encoded Anonymous Namespace");
    ms_.apply_udt_argument_type_tag = option_bool("Apply UDT Argument Type Tag");
    ms_.architecture_size = manager.program().addresses().default_space()->bits;
    interpretation_ = option_text("C-Style Symbol Interpretation");
    return true;
  }

  [[nodiscard]] NodePtr demangled(Manager& manager, const std::string& name, Address address) override {
    if (interpretation_ == "FUNCTION") {
      ms_.interpret_as_function = true;
    } else if (interpretation_ == "NON_FUNCTION") {
      ms_.interpret_as_function = false;
    } else {
      ms_.interpret_as_function = manager.model().function_at(address) != nullptr;
    }
    try {
      return demangle::parse_microsoft(name, ms_);
    } catch (const demangle::ParseError& e) {
      manager.log(this->name(), "Unable to demangle symbol: " + name + " at " + program::ghidra_address_string(address) + ".  Message: " + e.what());
      return nullptr;
    }
  }

 private:
  demangle::MicrosoftOptions ms_;
  std::string interpretation_, custom_;
};

/// Program.getSourceLanguageIDs().contains(id): the "Source Languages" option split at commas,
/// each trimmed.
bool has_source_language(const program::Program& program, std::string_view id) {
  const std::string value = program.option("Program Information", "Source Languages").value_or("");
  std::size_t at = 0;
  while (at <= value.size()) {
    const std::size_t comma = std::min(value.find(',', at), value.size());
    std::string_view entry(value.data() + at, comma - at);
    while (!entry.empty() && static_cast<unsigned char>(entry.front()) <= ' ') entry.remove_prefix(1);
    while (!entry.empty() && static_cast<unsigned char>(entry.back()) <= ' ') entry.remove_suffix(1);
    if (entry == id) return true;
    at = comma + 1;
  }
  return false;
}

/// RustDemanglerAnalyzer (Features/Rust): RustDemangler over the symbols, each demangled name
/// applied as a function and, where that throws, as a variable.
class RustDemanglerAnalyzer final : public DemanglerAnalyzer {
 public:
  RustDemanglerAnalyzer() : DemanglerAnalyzer("Demangler Rust", "Attempt to demangle any symbols mangled by rustc.", AnalyzerType::Byte) {
    set_priority(priority::kDataTypePropagation - 4);  // one before the other demanglers
    set_default_enabled(true);
    set_one_time();
    add_option({"Apply Function Calling Conventions", true, "Apply any recovered function signature calling convention"});
    add_option({"Demangle Only Known Mangled Symbols", true,
                "Only demangle symbols that follow known compiler mangling patterns. Leaving this option off may cause non-mangled symbols to get demangled."});
    // Java's option editors tie the two (the formats offered follow the deprecated flag) only in
    // its GUI; the options themselves are a boolean and the enum.
    add_option({"Use Deprecated Demangler", false, "Use the deprecated demangler when the modern demangler cannot demangle a given string"});
    add_option({"Demangler Format", std::string("AUTO"), "The demangling format to use", {"AUTO", "LEGACY", "V0"},
                "ghidra.app.plugin.core.analysis.rust.demangler.RustDemanglerFormat"});
  }

  /// RustDemangler.canDemangle: a program with Rust among its source languages.
  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return has_source_language(program, "Rust"); }

  [[nodiscard]] Result<bool> added(Manager& manager, const AddressSet& set) override {
    // getOptions: new RustDemanglerOptions(format, isDeprecated) refuses V0 for the deprecated
    // demangler, and its IllegalArgumentException ends the task before any symbol.
    const demangle::RustFormat format = demangle::rust_format(option_text("Demangler Format")).value_or(demangle::RustFormat::Auto);
    if (!demangle::rust_format_available(format, option_bool("Use Deprecated Demangler"))) {
      return fail(Errc::InvalidArgument, std::string(demangle::rust_format_name(format)) + " is not available");
    }
    return DemanglerAnalyzer::added(manager, set);
  }

 protected:
  /// DemanglerOptions' own: the analyzer has no option for it.
  [[nodiscard]] bool apply_signature() const override { return true; }
  [[nodiscard]] bool apply_convention() const override { return option_bool("Apply Function Calling Conventions"); }

  [[nodiscard]] bool prepare_names(Manager&) override {
    rust_ = demangle::RustOptions{};
    rust_.format = demangle::rust_format(option_text("Demangler Format")).value_or(demangle::RustFormat::Auto);
    rust_.only_known_patterns = option_bool("Demangle Only Known Mangled Symbols");
    rust_.apply_calling_convention = option_bool("Apply Function Calling Conventions");
    return true;
  }

  [[nodiscard]] NodePtr demangled(Manager& manager, const std::string& name, Address address) override {
    try {
      return demangle::demangle_rust(name, rust_);
    } catch (const demangle::ParseError& e) {
      // AbstractDemanglerAnalyzer.demangle catches what's thrown and logs it with no originator.
      manager.log("Unable to demangle symbol: " + name + " at " + program::ghidra_address_string(address) + ".  Message: " + e.what());
      return nullptr;
    }
  }

  /// RustDemanglerAnalyzer.apply: a function applies with the flag it was made with (so a
  /// non-primary symbol's is primary too) and what it returns ignored; where it throws, a
  /// DemangledVariable of its name and namespace goes through AbstractDemanglerAnalyzer.apply.
  [[nodiscard]] Result<void> apply(Applier& applier, const NodePtr& d, Address address, bool primary) override {
    if (d->kind == Kind::Function && applier.try_apply(d, address)) return {};
    NodePtr variable = demangle::make_node(Kind::Variable, d->mangled, d->original, d->name());
    variable->ns = d->ns;
    return applier.apply(variable, address, primary);
  }

 private:
  demangle::RustOptions rust_;
};

}  // namespace

Result<DemangleOutcome> demangle_at(Manager& manager, Address at, std::string_view name) {
  const program::Program& program = manager.program();
  const std::string mangled = clean_symbol_name(std::string(name), at);
  const std::string where = program::ghidra_address_string(at);
  Options options;  // new DemanglerOptions(): signatures and conventions applied
  options.apply_signature = true;
  options.apply_convention = true;
  Applier applier(manager, options, "Demangler");
  DemangleOutcome out;
  // doDemangle: an error stops the search; nothing made (an invalid name too) goes on to the next.
  const auto unable = [&](const std::string& message) {
    out.ok = false;
    out.status = "Unable to demangle symbol: " + mangled + " at " + where + ".  Message: " + message;
    return out;
  };
  const auto applied = [&](const NodePtr& d, std::string_view demangler) -> Result<std::optional<DemangleOutcome>> {
    if (d == nullptr) return std::nullopt;
    auto done = applier.try_apply(d, at);
    if (!done) {
      out.ok = false;
      out.status = "Unable to demangle symbol at " + where + "; name: " + mangled + ".  Message: " + done.error().message;
      return out;
    }
    if (*done) {
      out.result = d->signature(true);
      return out;
    }
    out.ok = false;
    out.status = "Failed to apply mangled symbol at " + where + "; name:  " + mangled + " (" + std::string(demangler) + ")";
    return out;
  };
  // GnuDemangler.canDemangle: ELF or Mach-O, a gcc compiler, or a compiler spec not Windows'.
  const std::string format = program.option("Program Information", "Executable Format").value_or("");
  std::string spec = program.compiler_spec_id();
  std::ranges::transform(spec, spec.begin(), [](unsigned char c) { return std::tolower(c); });
  if (format.find("Executable and Linking Format") != std::string::npos || format.find("Mach-O") != std::string::npos ||
      program.option("Program Information", "Compiler").value_or("").find("gcc") != std::string::npos || spec.find("windows") == std::string::npos) {
    // new GnuDemanglerOptions(options): AUTO, only known patterns, standard replacements.
    demangle::GnuOptions gnu;
    gnu.only_known_patterns = true;
    const std::string request = demangle::gnu_request(mangled, gnu);
    if (!request.empty()) {
      demangle::GnuProcess process(manager.install(), gnu);
      auto answers = process.demangle({request});
      if (!answers) return unable(answers.error().message);
      if ((*answers)[0]) {
        static const demangle::Replacements replacements = demangle::load_replacements(manager.install());
        NodePtr d;
        try {
          d = demangle::finish_gnu(mangled, *(*answers)[0], gnu, replacements);
        } catch (const demangle::ParseError& e) {
          return unable(e.what());
        }
        auto done = applied(d, "GnuDemangler");
        if (!done) return std::unexpected(done.error());
        if (*done) return **done;
      }
    }
  }
  // MicrosoftDemangler.canDemangle: a PE or MS COFF; FUNCTION_IF_EXISTS.
  if (format.find("Portable Executable (PE)") != std::string::npos || format.find("MS Common Object File Format (COFF)") != std::string::npos) {
    demangle::MicrosoftOptions ms;
    ms.architecture_size = program.addresses().default_space()->bits;
    ms.interpret_as_function = manager.model().function_at(at) != nullptr;
    NodePtr d;
    try {
      d = demangle::parse_microsoft(mangled, ms);
    } catch (const demangle::ParseError& e) {
      return unable(e.what());
    }
    auto done = applied(d, "MicrosoftDemangler");
    if (!done) return std::unexpected(done.error());
    if (*done) return **done;
  }
  // RustDemangler.canDemangle: Rust among the source languages.
  if (has_source_language(program, "Rust")) {
    NodePtr d;
    try {
      d = demangle::demangle_rust(mangled, demangle::RustOptions{});
    } catch (const demangle::ParseError& e) {
      return unable(e.what());
    }
    auto done = applied(d, "RustDemangler");
    if (!done) return std::unexpected(done.error());
    if (*done) return **done;
  }
  return out;
}

void add_demangler_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<GnuDemanglerAnalyzer>());
  out.push_back(std::make_unique<MicrosoftDemanglerAnalyzer>());
  out.push_back(std::make_unique<RustDemanglerAnalyzer>());
}

}  // namespace geryon::analysis
