// DWARFFunctionImporter, DWARFFunction, DWARFVariable and the function fixups of Ghidra 12.2. Each
// subprogram, global variable and label is a step of its own; within one, what the step changed is
// read back from the editor, not the listing model (which follows only between steps).

#include "functions.hh"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>

#include "../golang/golang.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/edit/editor.hh"
#include "geryon/formats/bytes.hh"
#include "geryon/program/symbols.hh"
#include "geryon/program/data.hh"

namespace geryon::analysis::dwarf {

namespace {

using edit::DataType;
using edit::DataTypePtr;
using edit::TypeMaker;
using K = DataType::Kind;
using program::Address;

constexpr std::string_view kTreeName = "DWARF";  // DWARFProgram.DWARF_ROOT_NAME
constexpr std::string_view kBookmarkCategory = "DWARF";
constexpr int kLangRust = 0x1c;                     // DWARFSourceLanguage.DW_LANG_Rust
constexpr int kLangGo = 0x16;                       // DWARFSourceLanguage.DW_LANG_Go
constexpr std::string_view kRustCall = "__rustcall";  // RustSourceLanguageSpecExtension.RUSTCALL

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// DataType.getDisplayName: a pointer to a type without its size, an array without a dynamic
/// element's length.
std::string display_name(const DataType* t, int depth = 0) {
  if (t == nullptr || depth > 64) return "undefined";
  if (t->kind == K::Pointer) {
    if (t->target == nullptr) return "pointer" + (t->length > 0 ? std::to_string(8 * t->length) : std::string());
    return display_name(t->target.get(), depth + 1) + " *";
  }
  if (t->kind == K::Array) {
    std::string dims;
    const DataType* a = t;
    for (int i = 0; a != nullptr && a->kind == K::Array && i < 64; ++i) {
      dims += "[" + std::to_string(a->count) + "]";
      a = a->target.get();
    }
    return display_name(a, depth + 1) + dims;
  }
  return TypeMaker::name_of(*t);
}

/// FunctionDefinitionDataType.getPrototypeString.
std::string prototype_string(const DataType& f, bool include_convention) {
  std::string out;
  if (include_convention && f.noreturn) out += "noreturn ";
  out += (f.target != nullptr ? display_name(f.target.get()) : std::string("undefined")) + " ";
  if (include_convention && f.convention != "unknown") out += f.convention + " ";
  out += f.name + "(";
  for (std::size_t i = 0; i < f.parameters.size(); ++i) {
    out += display_name(f.parameters[i].type.get()) + " " + f.parameters[i].name.value_or("");
    if (i + 1 < f.parameters.size() || f.varargs) out += ", ";
  }
  if (f.varargs) {
    out += "...";
  } else if (f.parameters.empty()) {
    out += "void";
  }
  return out + ")";
}

/// AnnotatedStringHandler.escapeAnnotationPart: quoted where it has a quote, a '}' or a space.
std::string annotation_part(std::string s) {
  const bool quote = s.find('"') != std::string::npos;
  if (quote) {
    std::string escaped;
    for (const char c : s) {
      if (c == '"') escaped += '\\';
      escaped += c;
    }
    s = std::move(escaped);
  }
  if (quote || s.find('}') != std::string::npos || s.find(' ') != std::string::npos) s = "\"" + s + "\"";
  return s;
}

/// NameDeduper: names made unique with a numeric suffix.
class NameDeduper {
 public:
  void reserve(const std::vector<std::string>& names) { reserved_.insert(names.begin(), names.end()); }
  void use(const std::vector<std::string>& names) { used_.insert(names.begin(), names.end()); }
  /// getUniqueName: none where the name is free (and now used), else a new one.
  std::optional<std::string> unique(const std::string& name) {
    if (!used_.contains(name)) {
      used_.insert(name);
      return std::nullopt;
    }
    for (int i = 1;; ++i) {
      std::string candidate = name + "_" + std::to_string(i);
      if (!used_.contains(candidate) && !reserved_.contains(candidate)) {
        used_.insert(candidate);
        return candidate;
      }
    }
  }

 private:
  std::set<std::string> reserved_, used_;
};

/// What Java throws in the function import that ends the DIE: logged, the import going on.
class DieError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

}  // namespace

class FunctionImporter::Impl {
 public:
  Impl(DwarfProgram& p, TypeManager& t, Manager& m) : prog_(p), types_(t), m_(m) {}

  Result<void> run() {
    // The DWARF program tree, made the first time.
    if (auto r = m_.step("DWARF", [&]() -> Result<void> {
          auto made = ed().create_tree(kTreeName, false);
          if (!made && made.error().code != Errc::InvalidArgument) return std::unexpected(made.error());
          return {};
        });
        !r) {
      return r;
    }
    for (const Aggregate* a : prog_.dies().all_aggregates()) {
      auto r = m_.step("DWARF", [&]() -> Result<void> {
        try {
          switch (a->tag()) {
            case Tag::DW_TAG_gnu_call_site:
            case Tag::DW_TAG_call_site: {
              // The head is of another tag: the rest is a subprogram.
              if (a->fragments().size() == 1) break;
              const Aggregate rest(a->dies(), std::vector<const Die*>(a->fragments().begin() + 1, a->fragments().end()));
              process_subprogram(&rest);
              break;
            }
            case Tag::DW_TAG_subprogram: process_subprogram(a); break;
            case Tag::DW_TAG_variable:
              if (a->find_ancestor(Tag::DW_TAG_subprogram) == nullptr) output_global(read_global(*a));
              break;
            case Tag::DW_TAG_label: process_label(*a); break;
            default: break;
          }
        } catch (const EditFailure& e) {
          return std::unexpected(e.error);
        } catch (const std::exception& e) {
          types_.log("Error when processing DWARF information for DIE " + hex(a->offset()) + ": " + e.what());
        }
        return {};
      });
      if (!r) return r;
    }
    return {};
  }

 private:
  /// An editor failure that isn't one Java's code would meet: the import stops.
  class EditFailure : public std::runtime_error {
   public:
    explicit EditFailure(Error e) : std::runtime_error(e.to_string()), error(std::move(e)) {}
    Error error;
  };
  template <class T>
  T must(Result<T> r) {
    if (!r) throw EditFailure(r.error());
    return std::move(*r);
  }
  void must(Result<void> r) {
    if (!r) throw EditFailure(r.error());
  }

  edit::Editor& ed() { return m_.editor(); }
  listing::ListingModel& model() { return m_.model(); }
  const program::Program& program() { return m_.program(); }
  int imported() { return ed().imported_source(); }

  bool should_process(std::uint64_t offset) { return processed_.insert(offset).second; }

  void mark_children_processed(const Die& die) {
    for (const Die* child : prog_.dies().children_of(die.index)) {
      processed_.insert(child->offset);
      mark_children_processed(*child);
    }
  }

  // Memory.

  bool executable(Address a) {
    const program::MemoryBlock* b = program().block_at(a);
    return b != nullptr && (b->flags & program::MemoryBlock::Execute) != 0;
  }
  bool loaded_and_initialized(Address a) {
    const program::MemoryBlock* b = program().block_at(a);
    return b != nullptr && b->initialized() && a.space != nullptr && a.space->is_loaded();
  }
  bool in_memory(Address a) { return program().block_at(a) != nullptr; }

  // Comments and bookmarks.

  /// AppendCommentCmd's code unit: the instruction holding the address, the innermost component
  /// of the data there, or the undefined byte; none outside memory.
  std::optional<Address> comment_address(Address a) {
    if (!in_memory(a)) return std::nullopt;
    if (auto unit = model().defined_unit(a)) {
      if (unit->instruction) return unit->first;
      if (unit->first != a) return model().primitive_at(a);
      return a;
    }
    return a;
  }

  /// DWARFUtil.appendComment: not where the comment says it already.
  void append_comment(Address a, edit::CommentKind kind, const std::string& prefix, const std::string& text, const std::string& separator) {
    if (text.find_first_not_of(" \t\r\n") == std::string::npos) return;
    const std::optional<Address> at = comment_address(a);
    if (!at) return;
    const std::optional<std::string> existing = must(ed().unit_comment(a, kind, model()));
    if (existing && existing->find(text) != std::string::npos) return;
    const std::string added = prefix + text;
    must(ed().set_comment(*at, kind, existing ? *existing + separator + added : added));
  }
  void append_plate(Address a, const std::string& prefix, const std::string& text) { append_comment(a, edit::CommentKind::Plate, prefix, text, "\n"); }

  /// DWARFProgram.logWarningAt: a Warning bookmark, its text added to.
  void log_warning(Address a, const std::string& message) {
    if (!prog_.options().use_bookmarks) {
      types_.log("DWARF: " + message + " at " + program::ghidra_address_string(a));
      return;
    }
    const std::string existing = must(ed().bookmark_comment(a, "Warning", kBookmarkCategory)).value_or("");
    if (existing.find(message) != std::string::npos) return;
    must(ed().set_bookmark(a, "Warning", kBookmarkCategory, existing.empty() ? message : existing + "; " + message));
  }

  // Namespaces.

  /// NamespacePath.getNamespace: each part found or made, a class where the part is one.
  std::int64_t namespace_of(const NamePtr& n) {
    if (n == nullptr || n->root()) return 0;
    const std::int64_t parent = namespace_of(n->parent);
    const bool want_class = n->kind() == SymbolKind::Class;
    const std::optional<std::int64_t> existing = must(ed().find_namespace(parent, n->name(), false));
    auto made = [&]() -> Result<std::int64_t> {
      if (!existing) return want_class ? ed().create_class(parent, n->name(), imported()) : ed().create_namespace(parent, n->name(), imported());
      const bool is_class = must(ed().is_class(*existing));
      if (is_class == want_class || is_class) return *existing;  // a class where a namespace is wanted is let be
      return ed().convert_to_class(*existing);
    }();
    if (!made) {
      types_.log("Failed to create Ghidra namespace for " + n->formatted());
      return 0;
    }
    return *made;
  }

  // Program tree.

  /// moveIntoFragment: the module of the file under DWARF's root, the fragment of the name in it.
  void move_into_fragment(const std::string& name, const std::vector<std::pair<Address, Address>>& ranges, const std::optional<std::string>& file) {
    if (!file) return;
    const std::optional<std::string> tree{std::string(kTreeName)};
    const std::int64_t tree_id = must(ed().tree_named(tree));
    if (!must(ed().tree_has_child(tree_id, std::nullopt, *file))) {
      if (auto r = ed().create_tree_module(*file, std::nullopt, tree); !r) {
        types_.log("Error while moving fragment " + name);
        return;
      }
    }
    if (!must(ed().tree_has_child(tree_id, *file, name))) {
      // A fragment's name is the tree's: another of it elsewhere is a DuplicateNameException.
      if (auto r = ed().create_fragment_in(name, *file, tree); !r) return;
    }
    for (const auto& [first, last] : ranges) {
      if (auto r = ed().move_into_fragment(name, first, last, tree); !r) {
        types_.log("Error while moving fragment " + name);
        return;
      }
    }
  }

  // Variables.

  int type_length(const DataTypePtr& t) { return t != nullptr ? types_.maker().length(*t) : 1; }

  Variable variable_of(const Aggregate& a) {
    Variable v;
    v.name = prog_.name_of(a);
    v.type = types_.variable_type(a.type_ref());
    v.external = a.get_bool(Attribute::DW_AT_external, false);
    v.source = source_info(a);
    return v;
  }

  void set_storage(Variable& v, Varnode vn) {
    v.clear_storage();
    if (vn.size == 0) vn.size = type_length(v.type);
    if (vn.is_stack()) {
      v.stack = vn;
    } else {
      v.storage.push_back(vn);
    }
  }

  /// readStorage: the location's expression evaluated at entry.
  bool read_storage(Function& f, Variable& v, const Aggregate& a, const fd::Location& location, bool deref_fixup) {
    v.lexical_offset = location.range ? static_cast<std::int64_t>(location.range->from - f.address.offset) : 0;
    const CompUnit& cu = prog_.dies().unit(a.unit());
    ExpressionEvaluator evaluator(prog_.evaluator_context(cu));
    if (f.frame_base && f.frame_base_value &&
        (!f.frame_base->range || f.frame_base->range->contains(f.entry_pc() + static_cast<std::uint64_t>(v.lexical_offset)))) {
      evaluator.set_frame_base(*f.frame_base_value);
    }
    std::optional<fd::Expression> expression;
    try {
      expression = fd::read_expression(location.expression, cu.pointer_size, prog_.dies().options().little_endian, cu.int_size);
      if (expression->instructions.empty()) return false;
      if (prog_.options().use_static_stack_frame_register_value) evaluator.set_value_reader(static_stack_reader(evaluator));
      if (prog_.options().show_variable_storage_info) v.comment = expression_text(*expression);
      evaluator.evaluate(*expression);
      set_storage(v, evaluator.pop_varnode());
      return true;
    } catch (const TerminalDerefError& e) {
      if (deref_fixup) {
        v.type = types_.pointer_to(v.type);
        set_storage(v, e.varnode);
        return true;
      }
      return false;
    } catch (const ValueError&) {
      if (expression) v.comment = expression_text(*expression);
      return false;
    } catch (const fd::ExpressionError&) {
      return false;
    }
  }

  std::optional<fd::Location> location_at(const Aggregate& a, std::uint64_t pc) {
    for (const fd::Location& l : prog_.dies().location_list(a, Attribute::DW_AT_location)) {
      if (!l.range || l.range->contains(pc)) return l;
    }
    return std::nullopt;
  }

  Variable read_parameter(Function& f, const Aggregate& a, int ordinal) {
    Variable v = variable_of(a);
    v.output_parameter = a.get_bool(Attribute::DW_AT_variable_parameter, false);
    v.is_this = ordinal == 0 && is_this_param(a);
    try {
      if (uses_zero_length(v.type)) {
        log_warning(f.address, "Zero-length function parameter: " + v.name->name() + " : " + TypeMaker::name_of(*v.type));
        return v;
      }
      if (auto location = location_at(a, f.entry_pc())) read_storage(f, v, a, *location, false);
    } catch (const formats::IoError&) {
    }
    return v;
  }

  Variable read_local(Function& f, const Aggregate& a, std::int64_t offset) {
    Variable v = variable_of(a);
    v.lexical_offset = offset;
    try {
      if (auto location = location_at(a, f.entry_pc())) {
        if (v.lexical_offset == 0 && location->range) v.lexical_offset = static_cast<std::int64_t>(location->range->from - f.entry_pc());
        read_storage(f, v, a, *location, true);
      }
    } catch (const formats::IoError&) {
    }
    return v;
  }

  std::optional<Variable> read_global(const Aggregate& a) {
    Variable v = variable_of(a);
    v.name = child_name(v.name->parent, v.name->original, v.name->name(), SymbolKind::None, program().profile());
    try {
      const auto list = prog_.dies().location_list(a, Attribute::DW_AT_location);
      if (list.empty()) return std::nullopt;
      const CompUnit& cu = prog_.dies().unit(a.unit());
      ExpressionEvaluator evaluator(prog_.evaluator_context(cu));
      evaluator.evaluate(std::span<const std::uint8_t>(list.front().expression));
      const Varnode vn = evaluator.pop_varnode();
      if (!vn.is_address()) return std::nullopt;
      if (vn.offset == 0) return std::nullopt;  // a relocation error, or a constant
      set_storage(v, vn);
      return v;
    } catch (const fd::ExpressionError&) {
      return std::nullopt;
    } catch (const formats::IoError&) {
      return std::nullopt;
    }
  }

  bool uses_zero_length(const DataTypePtr& t) {
    if (t == nullptr || !t->zero_length()) return false;
    const DataTypePtr& base = t->kind == K::Typedef ? TypeMaker::typedef_base(t->target) : t;
    if (base == nullptr) return false;
    if (base->kind == K::Array) return true;
    return !TypeMaker::not_yet_defined(*base);
  }
  bool is_zero_byte(const DataTypePtr& t) {
    if (t == nullptr) return false;
    if (t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name == "ghidra.program.model.data.VoidDataType") return true;
    const DataType* at = t.get();
    if (!t->zero_length() && t->kind == K::Array) {
      while (at->kind == K::Array && at->target != nullptr) at = at->target.get();
    }
    return at->zero_length();
  }
  bool is_void(const DataTypePtr& t) {
    return t != nullptr && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name == "ghidra.program.model.data.VoidDataType";
  }

  /// getVarnodes: on little-endian the stack part first, on big-endian last.
  std::vector<Varnode> varnodes(const Variable& v) {
    std::vector<Varnode> out = v.storage;
    if (v.stack) out.insert(program().big_endian() ? out.end() : out.begin(), *v.stack);
    return out;
  }
  /// getVariableStorage: the storage list then the stack (getVarnodesAsArray).
  program::VariableStorage storage_of(const Variable& v) {
    program::VariableStorage s;
    std::vector<Varnode> all = v.storage;
    if (v.stack) all.push_back(*v.stack);
    if (all.empty()) return s;  // UNASSIGNED
    s.kind = program::VariableStorage::Kind::Varnodes;
    for (const Varnode& vn : all) s.varnodes.push_back({program::Address{vn.space, vn.offset}, vn.size});
    return s;
  }

  /// withStaticStackRegisterValues(null, getRegisterMappings().getStackFrameRegisterOffset()): a
  /// language without a mapping file is Java's NullPointerException here.
  ExpressionEvaluator::ValueReader static_stack_reader(const ExpressionEvaluator& evaluator) {
    if (prog_.mappings() == nullptr) throw JavaRuntimeError("java.lang.NullPointerException", "getRegisterMappings() is null");
    return evaluator.static_stack_register_values(std::nullopt, prog_.mappings()->stack_frame_offset);
  }

  /// DWARFExpression.toString(cu): registers by the mapping's names.
  std::string expression_text(const fd::Expression& e) {
    const RegisterMappings* mappings = prog_.mappings();
    return e.text(-1, false, false, [mappings](int dwarf) -> std::optional<std::string> {
      if (mappings == nullptr) return std::nullopt;
      const program::Register* r = mappings->ghidra(dwarf);
      return r != nullptr ? std::optional<std::string>(r->name) : std::nullopt;
    });
  }

  // DWARFDataInstanceHelper.

  /// DataUtilities.isUndefinedRange.
  bool undefined_range(Address start, Address end) {
    const program::MemoryBlock* block = program().block_at(start);
    if (block == nullptr || program().block_at(end) != block || start > end) return false;
    const auto undefined = [&](const listing::ListingModel::DefinedUnit& unit) {
      if (unit.instruction) return false;
      const program::DefinedData* data = model().defined_data_containing(unit.first);
      return data == nullptr || program::is_undefined_type(model().types(), data->type);
    };
    if (const auto here = model().defined_unit(start); here && !undefined(*here)) return false;
    return std::ranges::all_of(model().defined_units(start, end), undefined);
  }
  Address plus(Address a, std::int64_t n) { return Address{a.space, a.offset + static_cast<std::uint64_t>(n)}; }

  /// isDataTypeCompatibleWithAddress.
  bool fits(const DataTypePtr& type, Address at) {
    if (undefined_range(at, plus(at, types_.maker().length(*type) - 1))) return true;
    const program::DefinedData* d = model().defined_data_containing(at);
    if (d == nullptr) {
      // getDataContaining gives undefined data where nothing's defined, which any type is
      // compatible with (!isDefined()) whatever lies past it; null only for an instruction, or
      // no memory.
      const auto unit = model().defined_unit(at);
      return program().block_at(at) != nullptr && !(unit && unit->instruction);
    }
    if (d->address != at) return false;
    return compatible(type, *d);
  }

  /// getBaseDataType of the data's type: through typedefs.
  DataTypePtr stored_base(std::int64_t id) { return TypeMaker::typedef_base(must(types_.maker().stored(id))); }
  static bool builtin_is(const DataTypePtr& t, std::string_view cls) {
    return t != nullptr && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name == std::string("ghidra.program.model.data.") + std::string(cls);
  }
  static bool is_char(const DataTypePtr& t) { return builtin_is(t, "CharDataType") || builtin_is(t, "SignedCharDataType") || builtin_is(t, "UnsignedCharDataType"); }
  static bool is_undefined(const DataTypePtr& t) {
    return t == nullptr || t->kind == K::Default || (t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name.starts_with("ghidra.program.model.data.Undefined"));
  }

  bool compatible(const DataTypePtr& t, const program::DefinedData& d) {
    TypeMaker& maker = types_.maker();
    const DataTypePtr existing = stored_base(d.type);
    switch (t->kind) {
      case K::Array: return array_compatible(t, d, existing);
      case K::Pointer: return existing != nullptr && (existing->kind == K::Pointer || TypeMaker::is_integer(*existing)) && maker.length(*existing) == maker.length(*t);
      case K::Structure: {
        if (existing != nullptr && existing->kind == K::Structure) return must(ed().equivalent(d.type, t));
        for (const DataType::Component& c : t->components) {
          const program::DefinedData* m = model().defined_data_containing(plus(d.address, c.offset));
          if (m != nullptr && m->address == plus(d.address, c.offset) && !compatible(c.type, *m)) return false;
        }
        return true;  // truncating is allowed
      }
      case K::Typedef: return compatible(TypeMaker::typedef_base(t), d);
      case K::Enum:
        if (existing == nullptr || (existing->kind != K::Enum && !TypeMaker::is_integer(*existing))) return false;
        if (builtin_is(existing, "BooleanDataType")) return false;
        return maker.length(*existing) == maker.length(*t);
      case K::BuiltIn: {
        const std::string_view repr = t->builtin->repr;
        const bool simple = TypeMaker::is_integer(*t) || repr == "AbstractFloatDataType" || builtin_is(t, "StringDataType") || builtin_is(t, "WideCharDataType") ||
                            builtin_is(t, "WideChar16DataType") || builtin_is(t, "WideChar32DataType");
        if (!simple) return false;
        const bool same_length = d.length == maker.length(*t) || maker.is_dynamic(*t);
        if (is_char(t) && builtin_is(existing, "StringDataType")) return true;
        if (is_undefined(existing) && same_length) return true;
        return existing != nullptr && existing->kind == K::BuiltIn && existing->builtin == t->builtin && same_length;
      }
      default: return false;
    }
  }

  bool array_compatible(const DataTypePtr& t, const program::DefinedData& d, const DataTypePtr& existing) {
    TypeMaker& maker = types_.maker();
    if (must(ed().equivalent(*existing->program_id, t))) return true;
    DataTypePtr element = TypeMaker::typedef_base(t->target);
    DataTypePtr existing_element = existing->kind == K::Array ? existing->target : nullptr;
    if (is_char(element) && builtin_is(existing, "StringDataType")) existing_element = element;
    if (existing_element != nullptr && existing_element->kind == K::Typedef) existing_element = TypeMaker::typedef_base(existing_element);
    if (existing->kind == K::Array || builtin_is(existing, "StringDataType")) {
      if (existing_element == nullptr || element == nullptr) return false;
      const bool same = existing_element->program_id ? must(ed().equivalent(*existing_element->program_id, element))
                                                       : (element->program_id ? must(ed().equivalent(*element->program_id, existing_element)) : existing_element->builtin == element->builtin);
      if (!same) return false;
      const int length = maker.length(*t);
      if (length <= d.length) return true;  // the same, or truncating, which is allowed
      return undefined_range(plus(d.address, d.length), plus(d.address, length - 1));
    }
    const int element_length = maker.aligned_length(*t->target);
    for (int i = 0; i < t->count; ++i) {
      const Address a = plus(d.address, static_cast<std::int64_t>(element_length) * i);
      const program::DefinedData* m = model().defined_data_containing(a);
      if (m != nullptr && m->address == a && !compatible(element, *m)) return false;
    }
    return true;
  }

  // DWARFFunction.

  std::vector<fd::Range> body_ranges(const Aggregate& a) {
    const fd::Range pc = a.pc_range();
    if (!pc.empty()) return {pc};
    if (a.has(Attribute::DW_AT_ranges)) {
      if (auto list = prog_.dies().range_list(a, Attribute::DW_AT_ranges)) return *list;
    }
    return {};
  }

  std::optional<Function> read_function(const Aggregate& a) {
    if (a.dangling_declaration()) return std::nullopt;
    std::vector<fd::Range> body = body_ranges(a);
    if (body.empty()) return std::nullopt;
    Function f;
    f.aggregate = &a;
    f.name = prog_.name_of(a);
    f.body = std::move(body);
    f.address = prog_.code_address(static_cast<std::int64_t>(f.body.front().from));
    f.ns = namespace_of(f.name->parent);
    f.source = source_info(a);
    f.external = a.get_bool(Attribute::DW_AT_external, false);
    f.noreturn = a.get_bool(Attribute::DW_AT_noreturn, false);
    for (const fd::Location& l : prog_.dies().location_list(a, Attribute::DW_AT_frame_base)) {
      if (l.range && !l.range->contains(f.entry_pc())) continue;
      try {
        const CompUnit& cu = prog_.dies().unit(a.unit());
        ExpressionEvaluator evaluator(prog_.evaluator_context(cu));
        if (prog_.options().use_static_stack_frame_register_value) evaluator.set_value_reader(static_stack_reader(evaluator));
        evaluator.evaluate(std::span<const std::uint8_t>(l.expression));
        f.frame_base_value = evaluator.pop_varnode();
        f.frame_base = l;
      } catch (const fd::ExpressionError&) {
      }
      break;
    }
    f.retval.type = types_.variable_type(a.type_ref());
    int ordinal = 0;
    for (const Aggregate* p : a.function_params()) f.params.push_back(read_parameter(f, *p, ordinal++));
    f.varargs = !a.children(Tag::DW_TAG_unspecified_parameters).empty();
    return f;
  }

  std::vector<std::pair<Address, Address>> body_of(const Function& f) {
    std::vector<std::pair<Address, Address>> out;
    for (const fd::Range& r : f.body) {
      if (r.empty()) continue;
      out.emplace_back(prog_.code_address(static_cast<std::int64_t>(r.from)), prog_.code_address(static_cast<std::int64_t>(r.to - 1)));
    }
    std::ranges::sort(out);
    // AddressSet: overlapping and touching ranges join.
    std::vector<std::pair<Address, Address>> joined;
    for (const auto& r : out) {
      if (!joined.empty() && joined.back().second.space == r.first.space && r.first.offset <= joined.back().second.offset + 1) {
        if (r.second > joined.back().second) joined.back().second = r.second;
      } else {
        joined.push_back(r);
      }
    }
    return joined;
  }

  /// asFunctionDefinition.
  DataTypePtr as_definition(const Function& f, bool include_convention) {
    TypeMaker& maker = types_.maker();
    DataTypePtr def = maker.function(f.name->parent_category_path(), f.name->name());
    if (auto r = maker.set_return(*def, f.retval.type); !r) throw DieError(r.error().message);
    def->noreturn = f.noreturn;
    std::vector<DataType::Parameter> params;
    for (const Variable& p : f.params) {
      auto made = maker.parameter(p.name->name(), p.type, std::nullopt);
      if (!made) throw DieError(made.error().message);
      params.push_back(*made);
    }
    maker.set_arguments(*def, std::move(params));
    if (f.varargs) def->varargs = true;
    if (prog_.options().output_source_info && f.source) def->description = f.source->description();
    if (include_convention && f.convention) def->convention = *f.convention;
    return def;
  }

  /// syncWithExistingGhidraFunction(true).
  bool sync(Function& f) {
    if (!executable(f.address)) return false;
    const program::Function* existing = model().function_at(f.address);
    if (existing != nullptr && existing->noreturn() && !f.noreturn) f.noreturn = true;
    const std::int64_t label = must(ed().create_label(f.address, f.name->name(), f.ns, imported()));
    must(ed().set_label_primary(label));
    must(f.external ? ed().add_entry_point(f.address) : ed().remove_entry_point(f.address));
    if (existing != nullptr) {
      f.id = existing->id;
      return true;
    }
    if (!loaded_and_initialized(f.address)) {
      types_.log("DWARF: unable to create function not contained within loaded memory: " + f.name->name() + "@" + program::ghidra_address_string(f.address));
      return false;
    }
    if (const auto unit = model().defined_unit(f.address); unit && !unit->instruction && unit->first == f.address) {
      log_warning(f.address, "DWARF: unable to create function at location that is marked as data: " + f.name->name());
      return false;
    }
    auto made = ed().create_function(f.address, {{f.address, f.address}}, {}, 0, imported());
    if (!made) {
      if (made.error().code == Errc::InvalidArgument) {
        types_.log("Failed to create function " + f.name->name() + ": " + made.error().message);
        return false;
      }
      throw EditFailure(made.error());
    }
    f.id = *made;
    return true;
  }

  std::vector<std::string> param_names(const Function& f) {
    std::vector<std::string> out;
    for (const Variable& p : f.params) {
      if (!p.name->anonymous()) out.push_back(p.name->name());
    }
    return out;
  }
  std::vector<std::string> local_names(const Function& f) {
    std::vector<std::string> out;
    for (const Variable& v : f.locals) {
      if (!v.name->anonymous()) out.push_back(v.name->name());
    }
    return out;
  }

  /// The fixups, in ClassSearcher's order: priority, then class name.
  void run_fixups(Function& f) {
    // GolangDWARFFunctionFixup: a Go unit's function as Go's ABI passes it; its signature skipped
    // where the pclntab has no record or it's special.
    if (!golang_fixup(f)) return;
    // RustDWARFFunctionFixup (Features/Rust): a Rust unit's functions are __rustcall, whose name
    // the first one puts in the program's calling conventions (getCallingConventionID(name,
    // false), whether a spec extension has it or not), and DWARF's parameter storage is left out;
    // one with no parameters and no return type (a stub rustc emits without -g) keeps the
    // signature it has.
    const Aggregate unit = f.aggregate->dies().root_of(f.aggregate->dies().unit(f.aggregate->unit()));
    if (static_cast<int>(unit.get_unsigned_long(Attribute::DW_AT_language, -1)) == kLangRust) {
      if (!rust_convention_) {
        must(ed().add_calling_convention_name(kRustCall));
        rust_convention_ = true;
      }
      f.convention = std::string(kRustCall);
      f.commit = f.params.empty() && f.aggregate->type_ref() == nullptr ? CommitMode::NoParams : CommitMode::Formal;
    }
    // ThisCallingConventionDWARFFunctionFixup.
    if (!f.params.empty() && !f.convention) {
      Variable& first = f.params.front();
      if (first.is_this) {
        if (!first.name->anonymous() && first.name->original != "this") {
          log_warning(f.address, "Renamed parameter \"" + first.name->name() + "\" to this");
        }
        first.name = child_name(first.name->parent, std::string("this"), "this", first.name->kind(), program().profile());
        f.convention = "__thiscall";
      }
    }
    // OutputParamCheckDWARFFunctionFixup.
    for (const Variable& v : f.params) {
      if (v.output_parameter && v.missing_storage()) log_warning(f.address, "Unsupported output parameter " + v.name->name());
    }
    // ParamSpillDWARFFunctionFixup.
    const bool params_positive = program().stack_grows_negative();
    for (Variable& p : f.params) {
      if (!p.stack_storage()) continue;
      const std::int64_t offset = p.stack_offset();
      const bool local_area = (params_positive && offset < 0) || (!params_positive && offset >= 0);
      if (!local_area) continue;
      const bool there = std::ranges::any_of(f.locals, [&](const Variable& v) { return v.stack_storage() && v.stack_offset() == offset; });
      if (!there) {
        Variable spill;
        spill.type = p.type;
        const std::string name = p.name->name() + "_local";
        spill.name = child_name(p.name->parent, name, name, p.name->kind(), program().profile());
        spill.clear_storage();
        spill.stack = Varnode{program().addresses().stack_space(), static_cast<std::uint64_t>(offset), type_length(p.type)};
        spill.comment = p.comment;
        f.locals.push_back(std::move(spill));
      }
      p.clear_storage();
      p.comment.reset();
    }
    // SanityCheckDWARFFunctionFixup.
    if (f.params.empty() && f.local_var_errors) {
      log_warning(f.address, "Inconsistent function signature information, leaving undefined");
      f.commit = CommitMode::Skip;
      return;
    }
    // ParamNameDWARFFunctionFixup.
    {
      NameDeduper dedup;
      dedup.reserve(param_names(f));
      dedup.reserve(local_names(f));
      dedup.use(non_param_symbol_names(f));
      for (Variable& p : f.params) {
        if (auto n = dedup.unique(p.name->name())) p.name = child_name(p.name->parent, p.name->original, *n, p.name->kind(), program().profile());
      }
      for (Variable& v : f.locals) {
        if (auto n = dedup.unique(v.name->name())) v.name = child_name(v.name->parent, v.name->original, *n, v.name->kind(), program().profile());
      }
    }
    // StorageVerificationDWARFFunctionFixup.
    if (f.commit != CommitMode::NoParams) {
      const RegisterMappings* mappings = prog_.mappings();
      const bool ignore = prog_.options().ignore_parameter_storage || (mappings != nullptr && mappings->use_formal_parameter_storage);
      const bool empty = f.params.empty() && f.retval.missing_storage();
      if (mappings == nullptr || ignore || empty) {
        f.commit = CommitMode::Formal;
      } else {
        for (const Variable& p : f.params) {
          if ((p.missing_storage() && !is_zero_byte(p.type)) || p.lexical_offset != 0) {
            f.commit = CommitMode::Formal;
            break;
          }
        }
      }
    }
  }

  /// GolangDWARFFunctionFixup.fixupDWARFFunction; false where it says to skip the signature, which
  /// ends runFixups.
  bool golang_fixup(Function& f) {
    const Aggregate unit = f.aggregate->dies().root_of(f.aggregate->dies().unit(f.aggregate->unit()));
    if (static_cast<int>(unit.get_unsigned_long(Attribute::DW_AT_language, -1)) != kLangGo) return true;
    // A Go function's DWARF return is always void: its results are output parameters.
    if (!is_void(f.retval.type)) return true;
    // initGoBinaryContext: the run's shared mapper, asked for again while there's none.
    if (go_ == nullptr) go_ = golang::shared_go_binary(m_, "DWARF");
    if (go_ == nullptr) return true;
    TypeMaker& mk = types_.maker();
    // The mapper's edits are this step's, as they're the one transaction in Java.
    const Manager::CallersStep within(m_);
    const golang::GoFuncDataPtr data = go_->function_data(f.address);
    if (data == nullptr) {
      append_plate(f.address, "Golang function info: ", "No function data");
      f.commit = CommitMode::Skip;
      return false;  // runFixups stops at a SKIP
    }
    if (!data->flags_empty()) {
      // Special functions (assembly) take their parameters their own way.
      f.commit = CommitMode::Skip;
      return false;
    }
    golang::StorageAllocator alloc = go_->new_storage_allocator();
    // isGolangAbi0Func: a label at the entry whose name ends in "abi0", as the symbol table has it
    // now: sync's SetLabelPrimaryCmd has just made the loader's "….abi0" function name a label,
    // in this step, which the model doesn't show yet.
    for (const std::string& label : must(ed().label_names_at(f.address))) {
      if (label.ends_with("abi0")) alloc.set_abi0();
    }
    const std::string cc = alloc.is_abi0() ? std::string(golang::kAbi0) : std::string("abi-internal");
    if (go_->has_calling_convention(cc)) f.convention = cc;

    // fixupFormalFuncDef: the output parameters (once each, by name) become the return.
    std::vector<Variable> real, results;
    std::set<std::string> result_names;
    for (Variable& v : f.params) {
      if (v.output_parameter) {
        if (!result_names.insert(v.name->name()).second) continue;  // Go's duplicates (golang/go#61357)
        results.push_back(std::move(v));
      } else {
        real.push_back(std::move(v));
      }
    }
    DataTypePtr return_type = f.retval.type;  // void
    std::optional<golang::MultiReturn> multi;
    if (results.size() == 1) {
      return_type = results.front().type;
    } else if (results.size() > 1) {
      std::vector<edit::DataType::Parameter> defs;
      for (const Variable& v : results) defs.push_back({v.type, v.name->name(), std::nullopt, -1});
      multi = golang::make_multi_return(*go_, golang::kGolangCategory, defs, alloc);
      return_type = multi->structure;
    }
    f.retval = Variable{};
    f.retval.type = return_type;
    f.params = std::move(real);
    f.varargs = false;

    // fixupCustomStorage, as abi-internal.md lays it out.
    const auto register_storage = [&](Variable& v, const std::vector<const program::Register*>& regs) {
      // addRegisterStorage: the registers over the variable's own type's length.
      int remaining = type_length(v.type);
      for (const program::Register* r : regs) {
        const int reg_size = r->min_bytes();
        const int used = std::min(remaining, reg_size);
        std::uint64_t offset = r->offset;
        if (r->big_endian && used < reg_size) offset += static_cast<std::uint64_t>(reg_size - used);
        v.storage.push_back(Varnode{r->space, offset, used});
        remaining -= used;
      }
    };
    const program::AddressSpace* stack = program().addresses().stack_space();
    const auto zerobase = [&]() -> std::uint64_t {
      const std::optional<Address> z = go_->zerobase_address();
      return z ? z->offset : 0;
    };
    const auto empty_array_type = [&](const DataTypePtr& t) {
      DataTypePtr made = mk.structure(t->category, ".empty_" + TypeMaker::name_of(*t), 0);
      mk.set_default_packing(*made);
      return made;
    };
    std::vector<std::size_t> spills;
    for (std::size_t i = 0; i < f.params.size(); ++i) {
      Variable& v = f.params[i];
      const auto regs = alloc.registers_for(mk, v.type);
      if (regs && !regs->empty()) {
        v.clear_storage();
        register_storage(v, *regs);
        spills.push_back(i);
        if (v.type != nullptr && v.type->kind == K::Structure) {
          int size = 0;
          for (const Varnode& vn : varnodes(v)) size += vn.size;
          if (size != type_length(v.type)) {
            log_warning(f.address, "Go known storage allocation problem: param \"" + v.name->name() + "\" register allocation for structs missing inter-field padding.");
          }
        }
      } else if (!is_zero_byte(v.type)) {
        const std::int64_t offset = alloc.stack_allocation(mk, v.type);
        v.clear_storage();
        v.stack = Varnode{stack, static_cast<std::uint64_t>(offset), type_length(v.type)};
      } else {
        if (golang::empty_array(v.type)) v.type = empty_array_type(v.type);
        v.clear_storage();
        v.storage.push_back(Varnode{program().default_data_space(), zerobase(), type_length(v.type)});
      }
    }
    alloc.align_stack();
    alloc.reset();
    // allocateReturnStorage: registers if there are any, else the stack and an alias local.
    const auto allocate_return = [&](const std::string& name, const DataTypePtr& dt, bool endian_fixups) {
      if (auto regs = alloc.registers_for(mk, dt, endian_fixups); regs && !regs->empty()) {
        register_storage(f.retval, *regs);
        return;
      }
      if (is_zero_byte(dt)) return;
      const std::int64_t offset = alloc.stack_allocation(mk, dt);
      const int length = type_length(dt);
      // addStackStorage: one stack varnode, grown over what's added after it.
      if (!f.retval.stack) {
        f.retval.stack = Varnode{stack, static_cast<std::uint64_t>(offset), length};
      } else {
        f.retval.stack->size = static_cast<int>(offset - static_cast<std::int64_t>(f.retval.stack->offset) + length);
      }
      Variable alias;
      alias.type = dt;
      alias.name = child_name(f.name, name, name, SymbolKind::LocalVariable, program().profile());
      alias.stack = Varnode{stack, static_cast<std::uint64_t>(offset), length};
      f.locals.push_back(std::move(alias));
    };
    if (!is_zero_byte(f.retval.type)) {
      f.retval.clear_storage();
      if (multi) {
        for (const edit::DataType::Component& c : golang::MultiReturn::original_order(*multi->structure)) {
          allocate_return(c.name.value_or("") + "_return_result_alias", c.type, false);
        }
        if (!program().big_endian()) {
          // reverseNonStackStorageLocations over getVarnodes (the stack first on little-endian),
          // then setVarnodes: a stack varnode last is the stack storage again.
          std::vector<Varnode> all = varnodes(f.retval);
          std::size_t regs = 0;
          while (regs < all.size() && !all[regs].is_stack()) ++regs;
          std::reverse(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(regs));
          f.retval.clear_storage();
          if (!all.empty() && all.back().is_stack()) {
            f.retval.stack = all.back();
            all.pop_back();
          }
          f.retval.storage = std::move(all);
        }
      } else {
        allocate_return("return_value_alias_variable", f.retval.type, true);
      }
    } else {
      if (golang::empty_array(f.retval.type)) f.retval.type = empty_array_type(f.retval.type);
      if (!is_void(f.retval.type)) {
        f.retval.clear_storage();
        f.retval.storage.push_back(Varnode{program().default_data_space(), zerobase(), type_length(f.retval.type)});
      }
    }
    alloc.align_stack();
    // Each register parameter's spill slot in the caller's frame, as a local.
    for (const std::size_t i : spills) {
      const Variable& p = f.params[i];
      Variable spill;
      spill.type = p.type;
      const std::string name = p.name->name() + "_spill";
      spill.name = child_name(p.name->parent, name, name, p.name->kind(), program().profile());
      spill.stack = Varnode{stack, static_cast<std::uint64_t>(alloc.stack_allocation(mk, spill.type)), type_length(spill.type)};
      f.locals.push_back(std::move(spill));
    }
    f.local_var_errors = false;
    f.commit = CommitMode::Storage;
    return true;
  }

  /// getNonParamSymbolNames: the function's own symbols but its parameters.
  std::vector<std::string> non_param_symbol_names(const Function& f) {
    std::vector<std::string> out;
    if (!f.id) return out;
    for (const std::string& name : must(ed().function_child_names(*f.id))) out.push_back(name);
    return out;
  }

  edit::NewVariable new_variable(const Variable& v, bool include_storage, bool parameter) {
    edit::NewVariable out;
    // The return has no name; an anonymous parameter takes the default one.
    out.name = v.name == nullptr || (parameter && v.name->anonymous()) ? std::string() : v.name->name();
    out.type = type_spec(v.type);
    if (include_storage && !v.missing_storage()) out.storage = storage_of(v);
    out.comment = v.comment;
    if (parameter && v.output_parameter) out.comment = v.comment.value_or("") + "(Output Parameter)";
    out.source = imported();
    return out;
  }

  /// A type as the editor takes it: what's stored as itself, the rest resolved first.
  edit::TypeSpec type_spec(const DataTypePtr& t) {
    if (t == nullptr || t->kind == K::Default) return edit::TypeSpec::stored(0);
    if (t->program_id) return edit::TypeSpec::stored(*t->program_id);
    DataTypePtr stored = must(types_.maker().resolve(t, edit::ConflictHandler::Default));
    return edit::TypeSpec::stored(*stored->program_id);
  }

  /// updateFunctionSignature.
  void update_signature(Function& f) {
    if (f.commit != CommitMode::NoParams) {
      const bool storage = f.commit == CommitMode::Storage;
      if (storage) {
        // asReturnParameter and asParameter build each one's storage first: one it won't take ends it.
        bool ok = is_void(f.retval.type) || f.retval.missing_storage() || storage_ok(storage_of(f.retval));
        for (const Variable& p : f.params) ok = ok && (p.missing_storage() || storage_ok(storage_of(p)));
        if (!ok) {
          types_.log("Error updating function " + f.name->name() + "@" + program::ghidra_address_string(f.address) + " with params: invalid storage");
          return;
        }
      }
      const edit::FunctionUpdate mode = storage ? edit::FunctionUpdate::CustomStorage : edit::FunctionUpdate::DynamicAllParams;
      std::optional<edit::NewVariable> ret = new_variable(f.retval, storage, false);
      if (is_void(f.retval.type)) {
        ret->storage = program::VariableStorage{program::VariableStorage::Kind::Void, {}, {}, false};
      }
      std::vector<edit::NewVariable> params;
      for (const Variable& p : f.params) params.push_back(new_variable(p, storage, true));
      if (storage && !is_zero_byte(f.retval.type) && f.retval.missing_storage()) {
        if (auto r = ed().update_function(*f.id, f.convention, ret, {}, edit::FunctionUpdate::DynamicAllParams, true, imported()); !r) {
          signature_error(f, r.error());
          return;
        }
        ret.reset();
      }
      if (auto r = ed().update_function(*f.id, f.convention, ret, std::move(params), mode, true, imported()); !r) {
        signature_error(f, r.error());
        return;
      }
      must(ed().set_varargs(*f.id, f.varargs));
    } else if (f.convention) {
      if (auto r = ed().set_calling_convention(*f.id, *f.convention); !r) {
        signature_error(f, r.error());
        return;
      }
    }
    must(ed().set_noreturn(*f.id, f.noreturn));
  }

  void signature_error(const Function& f, const Error& e) {
    if (e.code != Errc::InvalidArgument) throw EditFailure(e);
    types_.log("Error updating function " + f.name->name() + "@" + program::ghidra_address_string(f.address) + " with params: " + e.message);
  }

  /// commitLocalVariable.
  void commit_local(Function& f, Variable& v) {
    const program::VariableStorage storage = storage_of(v);
    const auto entry_plus = [&](std::int64_t offset) { return program::Address{f.address.space, f.address.offset + static_cast<std::uint64_t>(offset)}; };
    const std::string decl = v.name->name() + ":" + display_name(v.type.get());
    if (!storage_ok(storage)) {
      // getVariableStorage threw before the storage was known.
      log_warning(entry_plus(v.lexical_offset), "Local omitted variable " + decl + "[UNKNOWN] scope starts here");
      return;
    }
    const std::string storage_text = program::storage_string(storage, program().registers());
    if (v.lexical_offset == 0) {
      for (const Variable& p : f.params) {
        if (intersects(storage_of(p), storage)) {
          log_warning(f.address, "Local variable " + decl + "[" + storage_text + "] conflicts with parameter, skipped.");
          return;
        }
      }
    }
    // hasConflictWithExistingLocalVariableStorage: an undefined local there doesn't count.
    const std::vector<edit::Editor::VariableView> existing = must(ed().function_variables(*f.id));
    const bool conflict = std::ranges::any_of(existing, [&](const edit::Editor::VariableView& e) {
      return e.first_use == v.lexical_offset && intersects(e.storage, storage) && !(e.local && e.undefined_type);
    });
    if (conflict) {
      log_warning(entry_plus(v.lexical_offset), "Local omitted variable " + decl + "[" + storage_text + "] scope starts here");
      return;
    }
    NameDeduper dedup;
    dedup.reserve(local_names(f));
    dedup.use(param_names(f));
    std::vector<std::string> existing_locals;
    for (const edit::Editor::VariableView& e : existing) {
      if (e.local && !e.name.empty() && !e.undefined_type) existing_locals.push_back(e.name);
    }
    dedup.use(existing_locals);
    edit::NewVariable var;
    var.name = v.name->name();
    var.type = type_spec(v.type);
    var.storage = storage;
    var.first_use = !v.stack_storage() ? static_cast<int>(v.lexical_offset) : 0;
    var.comment = v.comment;
    var.source = imported();
    if (auto unique = dedup.unique(var.name)) {
      var.comment = "Original name: " + var.name;
      var.name = *unique;
    }
    // asLocalVariable's new LocalVariableImpl, before there's a function to fit it to:
    // checkDataType (a zero-element array a pointer), then checkStorage, where only a register
    // narrowing to a shorter type makes up for a size that isn't the type's.
    {
      auto checked = ed().checked_variable_type(*var.type, false);
      bool fits = checked.has_value();
      if (fits && storage.kind == program::VariableStorage::Kind::Varnodes) {
        const int length = ed().type_length(*checked);
        const DataTypePtr base = v.type != nullptr && v.type->kind == K::Typedef ? TypeMaker::typedef_base(v.type) : v.type;
        const bool empty_structure = length == 0 && base != nullptr && base->kind == K::Structure;
        const bool floating = base != nullptr && base->kind == K::BuiltIn && base->builtin != nullptr &&
                              (base->builtin->class_name.find("Float") != std::string_view::npos || base->builtin->class_name.find("Double") != std::string_view::npos);
        if (!empty_structure && !floating && length != storage.size()) {
          fits = length < storage.size() && storage.varnodes.size() == 1 && storage.varnodes.front().address.space == program().addresses().register_space();
        }
      }
      if (!fits) {
        log_warning(entry_plus(v.lexical_offset), "Local omitted variable " + decl + "[" + storage_text + "] scope starts here");
        return;
      }
    }
    if (auto r = ed().add_local(*f.id, var, imported()); !r) {
      if (r.error().code != Errc::InvalidArgument) throw EditFailure(r.error());
      log_warning(entry_plus(v.lexical_offset), "Local omitted variable " + decl + "[" + storage_text + "] scope starts here");
    }
  }

  /// VariableStorage.checkVarnodes: whether `new VariableStorage(program, varnodes)` would take them.
  bool storage_ok(const program::VariableStorage& s) {
    if (s.kind != program::VariableStorage::Kind::Varnodes) return true;
    const bool big_endian = program().big_endian();
    const auto& vns = s.varnodes;
    for (std::size_t i = 0; i < vns.size(); ++i) {
      const program::Varnode& vn = vns[i];
      if (vn.size <= 0) return false;
      const program::AddressSpace* space = vn.address.space;
      const bool single = space != nullptr && (space->type == program::SpaceType::Unique || space->type == program::SpaceType::Constant);
      if (single && vns.size() != 1) return false;
      bool is_register = false;
      if (space != nullptr && space->is_stack()) {
        // A stack varnode may not span offset 0: locals and parameters stay apart.
        const auto offset = static_cast<std::int64_t>(space->normal_offset(vn.address.offset));
        if (offset < 0 && -offset < vn.size) return false;
      } else {
        is_register = program().registers().at(space, vn.address.offset, vn.size) != nullptr;
      }
      // Compound storage: registers but for the last varnode on big-endian, the first on little.
      if (big_endian ? (i + 1 < vns.size() && !is_register) : (i > 0 && !is_register)) return false;
    }
    for (std::size_t i = 0; i < vns.size(); ++i) {
      for (std::size_t j = i + 1; j < vns.size(); ++j) {
        program::VariableStorage a, b;
        a.kind = b.kind = program::VariableStorage::Kind::Varnodes;
        a.varnodes = {vns[i]};
        b.varnodes = {vns[j]};
        if (intersects(a, b)) return false;
      }
    }
    return true;
  }

  static bool intersects(const program::VariableStorage& a, const program::VariableStorage& b) {
    for (const program::Varnode& x : a.varnodes) {
      for (const program::Varnode& y : b.varnodes) {
        if (x.address.space != y.address.space) continue;
        const std::uint64_t x_end = x.address.offset + static_cast<std::uint64_t>(std::max(x.size, 1)) - 1;
        const std::uint64_t y_end = y.address.offset + static_cast<std::uint64_t>(std::max(y.size, 1)) - 1;
        if (x.address.offset <= y_end && y.address.offset <= x_end) return true;
      }
    }
    return false;
  }

  // The importer.

  void process_subprogram(const Aggregate* a) {
    if (a == nullptr || !should_process(a->offset())) return;
    std::optional<Function> read = read_function(*a);
    if (!read) {
      mark_children_processed(a->head());
      return;
    }
    Function& f = *read;
    const DataTypePtr original = as_definition(f, true);  // before any fixups
    if (functions_.contains(f.address)) {
      mark_children_processed(a->head());
      if (const program::Function* existing = model().function_at(f.address)) alternate_info(f, existing->id, *original);
      return;
    }
    functions_.insert(f.address);
    process_children(*a, f, 0);
    if (!sync(f)) return;
    run_fixups(f);
    if (!f.convention && !prog_.options().default_calling_convention.empty()) f.convention = prog_.options().default_calling_convention;
    decorate(f, *original);
    if (f.commit != CommitMode::Skip) {
      update_signature(f);
    } else {
      log_warning(f.address, "Failed to get DWARF function signature information, leaving undefined");
    }
    for (Variable& v : f.locals) {
      if (v.ram_storage()) {
        output_global(v);
      } else {
        commit_local(f, v);
      }
    }
    if (prog_.options().create_function_signatures) {
      DataTypePtr def = must(types_.maker().resolve(as_definition(f, false), edit::ConflictHandler::Dwarf));
      std::optional<SourceInfo> dsi = source_info(*a);
      if (!dsi) {
        if (const Aggregate* parent = a->decl_parent()) dsi = source_info(*parent);
      }
      types_.add(a->offset(), def, dsi);
    }
  }

  void alternate_info(const Function& f, std::int64_t id, const DataType& def) {
    const std::string alternate = prototype_string(def, false);
    const std::string current = must(ed().prototype_text(id, false));
    if (current != alternate) append_plate(f.address, "DWARF alternate signature: ", alternate);
  }

  void decorate(Function& f, const DataType& original) {
    if (f.source) {
      std::string name = f.name->name();
      if (f.id) name = must(ed().function_name(*f.id));
      move_into_fragment(name, body_of(f), f.source->filename);
      if (prog_.options().output_source_info) append_plate(f.address, "", f.source->description());
    }
    if (prog_.options().output_die_info) {
      append_plate(f.address, "DWARF DIE: ", hex(f.aggregate->offset()));
      static constexpr std::string_view kModes[] = {"SKIP", "FORMAL", "STORAGE", "NO_PARAMS"};
      append_plate(f.address, "DWARF signature update mode: ", std::string(kModes[static_cast<int>(f.commit)]));
    }
    if (f.name->name_modified()) append_plate(f.address, "DWARF original name: ", f.name->original.value_or("null"));
    const std::string before = prototype_string(original, true);
    if (prototype_string(*as_definition(f, true), true) != before) append_plate(f.address, "DWARF original prototype: ", before);
    const auto ranges = body_of(f);
    if (ranges.size() > 1) {
      const std::string main = "{@address 0x" + hex(f.address.offset) + " " + annotation_part(f.name->name()) + "}";
      int n = 0;
      for (const auto& [first, last] : ranges) {
        const std::string at = "{@address 0x" + hex(first.offset) + " " + annotation_part(program::ghidra_address_string(first)) + "}";
        append_plate(f.address, "DWARF func body range[" + std::to_string(n) + "]: ", at + " (" + std::to_string(last.offset - first.offset + 1) + " bytes)");
        if (n != 0) append_plate(first, "DWARF: ", main + " disjoint block " + std::to_string(n));
        ++n;
      }
    }
  }

  void process_children(const Aggregate& a, Function& f, std::int64_t offset) {
    for (const Die* child : prog_.dies().children_of(a.head().index)) {
      const Aggregate* c = prog_.dies().aggregate(child);
      if (c == nullptr) continue;
      switch (c->tag()) {
        case Tag::DW_TAG_variable: {
          if (offset < 0) break;
          Variable v = read_local(f, *c, offset);
          if (!v.missing_storage()) {
            if (prog_.options().import_local_variables || v.ram_storage()) f.locals.push_back(std::move(v));
          } else {
            const std::string s = TypeMaker::name_of(*v.type) + " " + v.name->name() + "@[" + (v.comment && !v.comment->empty() ? *v.comment : "???") + "]";
            append_comment(program::Address{f.address.space, f.address.offset + static_cast<std::uint64_t>(offset)}, edit::CommentKind::Pre,
                           "Unresolved local var: ", s, "\n");
          }
          break;
        }
        case Tag::DW_TAG_lexical_block: process_lexical_block(*c, f); break;
        case Tag::DW_TAG_label: process_label(*c); break;
        case Tag::DW_TAG_inlined_subroutine: process_inlined(*c, f); break;
        case Tag::DW_TAG_gnu_call_site:
        case Tag::DW_TAG_call_site: {
          // createSkipHead of the function's own aggregate, as Java has it.
          if (a.fragments().size() == 1) break;
          const Aggregate rest(a.dies(), std::vector<const Die*>(a.fragments().begin() + 1, a.fragments().end()));
          process_subprogram(&rest);
          break;
        }
        default: break;
      }
    }
  }

  void process_lexical_block(const Aggregate& a, Function& f) {
    if (!should_process(a.offset())) return;
    std::optional<Address> start;
    const std::vector<fd::Range> ranges = body_ranges(a);
    if (!ranges.empty()) {
      start = prog_.code_address(static_cast<std::int64_t>(ranges.front().from));
      if (prog_.options().output_lexical_block_comments) {
        append_comment(*start, edit::CommentKind::Pre, "", "Begin: " + prog_.name_of(a)->name() + (ranges.size() > 1 ? " - Disjoint" : ""), "\n");
      }
    }
    process_children(a, f, start ? static_cast<std::int64_t>(start->offset - f.address.offset) : -1);
  }

  void process_inlined(const Aggregate& a, Function& f) {
    if (!should_process(a.offset())) return;
    const std::vector<fd::Range> ranges = body_ranges(a);
    if (ranges.empty()) return;
    // getFlattenedRange: from the lowest start to the highest end.
    std::uint64_t from = ranges.front().from, to = ranges.front().to;
    for (const fd::Range& r : ranges) {
      from = std::min(from, r.from);
      to = std::max(to, r.to);
    }
    const Address start = prog_.code_address(static_cast<std::int64_t>(from));
    if (prog_.options().output_inline_function_comments) {
      if (DataTypePtr def = types_.function_signature(a)) {
        const std::string proto = prototype_string(*def, false);
        if (to - from < 8) {
          append_comment(start, edit::CommentKind::Eol, "", "inline " + proto, "; ");
        } else {
          append_comment(start, edit::CommentKind::Pre, "", "Begin: inline " + proto, "\n");
        }
      }
    }
    process_children(a, f, static_cast<std::int64_t>(start.offset - f.address.offset));
  }

  void process_label(const Aggregate& a) {
    if (!should_process(a.offset())) return;
    const std::optional<std::string> name = prog_.entry_name(a);
    const fd::Range pc = a.pc_range();
    if (!name || pc.empty() || pc.from == 0) return;
    const Address at = prog_.code_address(static_cast<std::int64_t>(pc.from));
    if (auto r = ed().create_label(at, *name, 0, imported()); !r) {
      if (r.error().code != Errc::InvalidArgument) throw EditFailure(r.error());
      types_.log("Problem creating label at " + program::ghidra_address_string(at) + " with name " + *name);
      return;
    }
    if (auto info = source_info(a)) append_comment(at, edit::CommentKind::Eol, "", info->description(), "; ");
  }

  void output_global(const std::optional<Variable>& global) {
    if (!global) return;
    const Variable& v = *global;
    const std::int64_t ns = namespace_of(v.name->parent);
    const std::string name = v.name->name();
    const Address at{v.storage.front().space, v.storage.front().offset};
    if (at == prog_.data_address(0)) return;  // isZeroDataAddress
    DataTypePtr type = v.type;
    if (!in_memory(at)) {
      if (!is_zero_byte(type)) types_.log("Invalid location for global variable " + name + ":" + TypeMaker::name_of(*type) + " @" + program::ghidra_address_string(at));
      return;
    }
    std::optional<std::int64_t> label;
    if (is_zero_byte(type) || !variables_.contains(at)) {
      auto made = ed().create_label(at, name, ns, imported());
      if (!made) {
        if (made.error().code != Errc::InvalidArgument) throw EditFailure(made.error());
        types_.log("Error creating label for global variable " + name + " at " + program::ghidra_address_string(at));
        return;
      }
      label = *made;
    }
    if (is_zero_byte(type)) {
      append_comment(at, edit::CommentKind::Pre, "", "Zero length variable: " + name + ": " + display_name(type.get()), "\n");
      return;
    }
    if (variables_.contains(at)) return;
    must(ed().set_primary(*label));
    if (v.external) must(ed().add_entry_point(at));
    if (types_.maker().is_dynamic(*type)) {
      append_comment(at, edit::CommentKind::Eol, "", "Unsupported dynamic data type: " + TypeMaker::name_of(*type), "\n");
      type = must(types_.maker().undefined(1));
    }
    const edit::TypeSpec spec = type_spec(type);
    if (!fits(type, at)) {
      append_comment(at, edit::CommentKind::Eol, "",
                     "Could not place DWARF static variable " + name + ": " + TypeMaker::name_of(*type) + " @" + program::ghidra_address_string(at) + " because existing data type conflicts.", "\n");
    } else {
      if (auto r = ed().apply_data(at, spec, model(), edit::ClearData::All); !r) {
        if (r.error().code != Errc::InvalidArgument) throw EditFailure(r.error());
        types_.log("Error creating global variable " + name + ":" + TypeMaker::name_of(*type) + " @" + program::ghidra_address_string(at) + ": " + r.error().message);
      } else {
        if (v.source) {
          const int length = std::max(1, ed().type_length(spec));
          move_into_fragment(name, {{at, program::Address{at.space, at.offset + static_cast<std::uint64_t>(length) - 1}}}, v.source->filename);
        }
        variables_.insert(at);
      }
    }
    if (v.source) append_comment(at, edit::CommentKind::Eol, "", v.source->description(), "\n");
  }

  DwarfProgram& prog_;
  TypeManager& types_;
  Manager& m_;
  std::set<std::uint64_t> processed_;
  std::set<Address> functions_, variables_;
  bool rust_convention_ = false;  ///< RustDWARFFunctionFixup's rustCC, once got
  std::shared_ptr<golang::Mapper> go_;  ///< GolangDWARFFunctionFixup's goBinary
};

FunctionImporter::FunctionImporter(DwarfProgram& program, TypeManager& types, Manager& manager) : prog_(program), types_(types), m_(manager) {}

Result<void> FunctionImporter::import() { return Impl(prog_, types_, m_).run(); }

}  // namespace geryon::analysis::dwarf
