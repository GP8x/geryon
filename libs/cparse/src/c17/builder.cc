#include "builder.hh"

#include <algorithm>
#include <map>
#include <optional>

#include "geryon/compat/compat.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"

namespace geryon::cparse::c17 {

std::string header_name(std::string_view path) {
  // CParser.getFileName: after the last '/', else the last '\'.
  auto at = path.rfind('/');
  if (at == std::string_view::npos) at = path.rfind('\\');
  return std::string(at == std::string_view::npos ? path : path.substr(at + 1));
}

namespace {

using edit::DataType;
using edit::DataTypePtr;
using K = DataType::Kind;
using Path = edit::TypeMaker::Path;

/// The store failing: the build stops and the caller undoes its step.
struct StoreFailed {
  Error error;
};

/// A type that can't be made as declared (Java's IllegalArgumentException and its kin): noted, and
/// the build goes on.
struct NotMade {
  std::string why;
};

template <typename T>
T must(Result<T> r) {
  if (!r) {
    if (r.error().code == Errc::InvalidArgument || r.error().code == Errc::Unsupported) throw NotMade{r.error().message};
    throw StoreFailed{r.error()};
  }
  return std::move(*r);
}
inline void must(Result<void> r) {
  if (!r) {
    if (r.error().code == Errc::InvalidArgument || r.error().code == Errc::Unsupported) throw NotMade{r.error().message};
    throw StoreFailed{r.error()};
  }
}

class Builder {
 public:
  Builder(edit::TypeMaker& mk, const std::vector<std::string>& files, const Target& t, const BuildOptions& o) : mk_(mk), files_(files), t_(t), o_(o) {}

  Built out;

  void entity(const Entity& e) {
    if (e.invalid) return;
    try {
      switch (e.kind) {
        case Entity::Kind::Record:
          // An anonymous one is made where something made refers to it (as Ghidra's parser makes
          // only what it resolves): a variable's own type isn't.
          if (!anonymous(*e.type->record)) (void)record(*e.type->record);
          break;
        case Entity::Kind::Enum: (void)enumeration(*e.type->enumdef); break;
        case Entity::Kind::Typedef: (void)typedef_of(*e.type); break;
        case Entity::Kind::Function: (void)type_of(e.type); break;
        case Entity::Kind::Object: functions_in(e.type); break;
      }
    } catch (const NotMade& n) {
      out.problems.push_back(e.name + ": " + n.why);
    }
  }

 private:
  edit::TypeMaker& mk_;
  const std::vector<std::string>& files_;
  const Target& t_;
  const BuildOptions& o_;
  std::map<const Record*, std::int64_t> records_;
  std::map<const EnumDef*, std::int64_t> enums_;
  std::map<const CType*, std::int64_t> functions_;
  std::map<const CType*, DataTypePtr> typedefs_;  ///< a typedef's type: the stored typedef, or its base
  std::map<std::string, DataTypePtr> builtins_;
  /// Ghidra's parser's tables of what it made by name: a definition of a name equivalent to the
  /// one made before is that one.
  std::map<std::string, std::int64_t, std::less<>> function_table_, type_table_;

  /// What an anonymous record is called until a typedef names it.
  static bool anonymous(const Record& r) { return r.tag.empty() && (r.name.starts_with("_struct_") || r.name.starts_with("_union_")); }

  // --- Where types go ---------------------------------------------------------------------

  Path category(int file) const {
    if (!o_.categories_by_header || file < 0 || static_cast<std::size_t>(file) >= files_.size()) return {};
    return {header_name(files_[static_cast<std::size_t>(file)])};
  }
  Path functions_category(int file) const {
    Path p = category(file);
    if (o_.functions_category) p.push_back("functions");
    return p;
  }

  DataTypePtr fresh(std::int64_t id) { return must(mk_.stored(id)); }

  /// Resolved replacing one of its path, as Ghidra's parser adds what it makes; an equivalent one
  /// of the name made before is kept.
  std::int64_t add_def(std::map<std::string, std::int64_t, std::less<>>& table, const std::string& name, const DataTypePtr& made) {
    if (const auto it = table.find(name); it != table.end()) {
      if (must(mk_.editor().equivalent(it->second, made))) return it->second;
    }
    const DataTypePtr stored = must(mk_.resolve(made, edit::ConflictHandler::Replace));
    const std::int64_t id = stored->program_id.value_or(0);
    table[name] = id;
    return id;
  }

  // --- C types as Ghidra's ------------------------------------------------------------------

  DataTypePtr builtin(std::string_view cls) {
    auto& slot = builtins_[std::string(cls)];
    if (slot == nullptr) {
      slot = mk_.builtin(cls);
      slot->managed = true;
    }
    return slot;
  }

  /// A basic type's built-in, or one of the compiler's size where the archive measures that one
  /// otherwise (its data organization isn't the compiler's).
  DataTypePtr basic(const CType& c) {
    std::string_view cls;
    switch (c.kind) {
      case CK::Void: return builtin("VoidDataType");
      case CK::Bool: cls = "BooleanDataType"; break;
      case CK::Char: cls = "CharDataType"; break;
      case CK::SChar: cls = "SignedCharDataType"; break;
      case CK::UChar: cls = "UnsignedCharDataType"; break;
      case CK::Short: cls = "ShortDataType"; break;
      case CK::UShort: cls = "UnsignedShortDataType"; break;
      case CK::Int:
      case CK::Error: cls = "IntegerDataType"; break;
      case CK::UInt: cls = "UnsignedIntegerDataType"; break;
      case CK::Long: cls = "LongDataType"; break;
      case CK::ULong: cls = "UnsignedLongDataType"; break;
      case CK::LLong: cls = "LongLongDataType"; break;
      case CK::ULLong: cls = "UnsignedLongLongDataType"; break;
      case CK::Int128: cls = "Integer16DataType"; break;
      case CK::UInt128: cls = "UnsignedInteger16DataType"; break;
      case CK::Float: cls = "FloatDataType"; break;
      case CK::Double: cls = "DoubleDataType"; break;
      case CK::LDouble: cls = "LongDoubleDataType"; break;
      case CK::Float16: cls = "Float2DataType"; break;
      case CK::Float128: cls = "Float16DataType"; break;
      default: cls = "IntegerDataType"; break;
    }
    DataTypePtr b = builtin(cls);
    const auto size = static_cast<int>(size_of(c, t_));
    if (size <= 0 || mk_.length(*b) == size) return b;
    // The archive's own is another size: a fixed-size one of the compiler's.
    DataTypePtr sized;
    if (c.kind == CK::Float || c.kind == CK::Double || c.kind == CK::LDouble || c.kind == CK::Float16 || c.kind == CK::Float128) {
      sized = must(mk_.float_type(size, false));
    } else if (c.is_signed(t_)) {
      sized = must(mk_.signed_integer(size, false));
    } else {
      sized = must(mk_.unsigned_integer(size, false));
    }
    sized->managed = true;
    return sized;
  }

  DataTypePtr type_of(const CTypePtr& type) {
    if (type == nullptr) return builtin("VoidDataType");
    const CType& c = *type;
    switch (c.kind) {
      case CK::Typedef: return typedef_of(c);
      case CK::Record: return fresh(record(*c.record));
      case CK::Enum: return fresh(enumeration(*c.enumdef));
      case CK::Function: return fresh(function(c));
      case CK::Pointer: {
        // __builtin_va_list and the like point at void; a pointer the archive measures as another
        // size is the compiler's.
        DataTypePtr target = c.base != nullptr ? type_of(c.base) : builtin("VoidDataType");
        const int size = c.pointer_size > 0 ? c.pointer_size : t_.ptr.size;
        const int length = size != mk_.organization().pointer_size ? size : -1;
        return must(mk_.pointer(target, length));
      }
      case CK::VaList: return must(mk_.pointer(builtin("VoidDataType"), -1));
      case CK::Array: {
        DataTypePtr element = type_of(c.base);
        const std::int64_t count = std::max<std::int64_t>(0, c.count);
        return must(mk_.array(element, static_cast<int>(count), element_length(*element)));
      }
      case CK::Vector: {
        // A vector is an array of its element, its alignment the compiler's.
        DataTypePtr element = type_of(c.base);
        const int each = std::max(1, element_length(*element));
        return must(mk_.array(element, std::max(1, c.vector_bytes / each), element_length(*element)));
      }
      case CK::Complex: {
        const std::int64_t part = c.base != nullptr ? size_of(*c.base, t_) : t_.double_.size;
        if (part == 4) return builtin("Complex8DataType");
        if (part == 8) return builtin("Complex16DataType");
        if (part == 16) return builtin("Complex32DataType");
        DataTypePtr element = type_of(c.base);
        return must(mk_.array(element, 2, element_length(*element)));
      }
      default: return basic(c);
    }
  }

  int element_length(const DataType& t) {
    const int length = mk_.length(t);
    return length < 0 ? -1 : length;
  }

  /// A function type's pointers, arrays and typedefs walked for the function definitions they hold
  /// (an object's type: Ghidra's parser makes a definition of each function declarator).
  void functions_in(const CTypePtr& type) {
    const CType* at = type.get();
    for (int i = 0; at != nullptr && i < 64; ++i) {
      if (at->kind == CK::Function) {
        (void)function(*at);
        return;
      }
      if (at->kind != CK::Pointer && at->kind != CK::Array) return;
      at = at->base.get();
    }
  }

  // --- Typedefs -------------------------------------------------------------------------------

  DataTypePtr typedef_of(const CType& td) {
    if (const auto it = typedefs_.find(&td); it != typedefs_.end()) {
      const DataTypePtr& t = it->second;
      return t->program_id ? fresh(*t->program_id) : t;
    }
    const CType& base = *td.base;
    DataTypePtr made_base = type_of(td.base);
    // A typedef of its base's own name is the base (typedef struct S S; and the anonymous
    // structures a typedef named).
    if ((base.kind == CK::Record && base.record->name == td.name) || (base.kind == CK::Enum && base.enumdef->name == td.name)) {
      typedefs_[&td] = made_base;
      return made_base;
    }
    DataTypePtr made = must(mk_.typedef_type(category(td.file), td.name, made_base));
    made = must(mk_.typedef_replacement(made, false));
    const std::int64_t id = add_def(type_table_, td.name, made);
    DataTypePtr stored = fresh(id);
    typedefs_[&td] = stored;
    ++out.typedefs;
    return stored;
  }

  // --- Enums ----------------------------------------------------------------------------------

  std::int64_t enumeration(const EnumDef& e) {
    if (const auto it = enums_.find(&e); it != enums_.end()) return it->second;
    const int size = e.complete ? e.size(t_) : t_.int_.size;
    DataTypePtr made = mk_.enumeration(category(e.file), e.name, size);
    for (const auto& [name, value] : e.values) must(mk_.add_value(*made, name, value));
    const DataTypePtr stored = must(mk_.resolve(made, edit::ConflictHandler::Replace));
    const std::int64_t id = stored->program_id.value_or(0);
    enums_[&e] = id;
    ++out.enums;
    return id;
  }

  // --- Function definitions -------------------------------------------------------------------

  std::int64_t function(const CType& f) {
    if (const auto it = functions_.find(&f); it != functions_.end()) return it->second;
    DataTypePtr def = mk_.function(functions_category(f.file), f.name);
    must(mk_.set_return(*def, f.base != nullptr ? type_of(f.base) : builtin("IntegerDataType")));
    std::vector<DataType::Parameter> params;
    for (const Param& p : f.params) {
      params.push_back(must(mk_.parameter(p.name.empty() ? std::nullopt : std::optional<std::string>(p.name), type_of(p.type), std::nullopt)));
    }
    mk_.set_arguments(*def, std::move(params));
    def->varargs = f.variadic;
    def->noreturn = f.noreturn;
    // A convention Ghidra's compiler specs have: one of its generic names (which every spec takes,
    // as FunctionDefinitionDataType.setCallingConvention does) or one the target knows.
    static constexpr std::string_view kGeneric[] = {"__stdcall", "__cdecl", "__fastcall", "__thiscall", "__vectorcall"};
    if (!f.convention.empty() && (std::ranges::find(kGeneric, f.convention) != std::end(kGeneric) || must(mk_.editor().knows_calling_convention(f.convention)))) {
      def->convention = f.convention;
    }
    const std::int64_t id = add_def(function_table_, f.name, def);
    functions_[&f] = id;
    ++out.functions;
    return id;
  }

  // --- Structures and unions ----------------------------------------------------------

  DataTypePtr new_composite(const Record& r) {
    DataTypePtr c = r.is_union ? mk_.union_type(category(r.file), r.name) : mk_.structure(category(r.file), r.name, 0);
    // Packed as Ghidra's parser makes them: #pragma pack's value, else default packing.
    if (r.pack > 0) {
      must(mk_.set_explicit_packing(*c, r.pack));
    } else {
      mk_.set_packing_enabled(*c, true);
    }
    return c;
  }

  std::int64_t record(Record& r) {
    if (const auto it = records_.find(&r); it != records_.end()) return it->second;
    // First an empty one of its name, so the members can point back at it; then its members
    // taken in place.
    const DataTypePtr placeholder = new_composite(r);
    const DataTypePtr stored = must(mk_.resolve(placeholder, edit::ConflictHandler::Replace));
    const std::int64_t id = stored->program_id.value_or(0);
    records_[&r] = id;
    ++(r.is_union ? out.unions : out.structures);
    if (!r.complete) return id;
    if (!r.laid) lay_out(r, t_);
    DataTypePtr full;
    try {
      full = packed(r);
    } catch (const NotMade& n) {
      out.problems.push_back(path(r) + ": " + n.why);
      return id;
    }
    if (auto why = differs(*full, r)) {
      if (o_.compiler_layouts) {
        try {
          DataTypePtr laid = r.is_union ? explicit_union(r) : explicit_layout(r);
          if (auto still = differs(*laid, r)) {
            out.differ.push_back(path(r) + ": " + *why + " (and not packed: " + *still + ")");
          } else {
            full = laid;
            out.laid_out.push_back(path(r) + ": " + *why);
          }
        } catch (const NotMade& n) {
          out.differ.push_back(path(r) + ": " + *why + " (not laid out explicitly: " + n.why + ")");
        }
      } else {
        out.differ.push_back(path(r) + ": " + *why);
      }
    }
    // Resolved replacing the empty one of its path (in place, its id kept), as Ghidra's parser
    // resolves a structure its members pointed at before it was defined: the resolve finishes the
    // pointers it put off.
    const DataTypePtr done = must(mk_.resolve(full, edit::ConflictHandler::Replace));
    if (done->program_id && *done->program_id != id) records_[&r] = *done->program_id;
    return records_[&r];
  }

  std::string path(const Record& r) const {
    std::string p;
    for (const std::string& c : category(r.file)) p += "/" + c;
    return p + "/" + r.name;
  }

  /// The record as Ghidra's parser makes it: packed, its members added in turn.
  DataTypePtr packed(const Record& r) {
    DataTypePtr c = new_composite(r);
    if (r.align > 0) must(mk_.set_explicit_min_alignment(*c, r.align));
    for (const Member& m : r.members) {
      const DataTypePtr type = type_of(m.type);
      const std::optional<std::string> name = m.name.empty() ? std::nullopt : std::optional<std::string>(m.name);
      if (m.bits >= 0) {
        must(mk_.add_bitfield(*c, type, m.bits, name, std::nullopt));
      } else {
        must(mk_.add(*c, type, component_length(*type) == 0 ? 0 : -1, name, std::nullopt));  // -1: its own length, as Ghidra's parser adds it
      }
    }
    return c;
  }

  int component_length(const DataType& t) {
    // A flexible array member is a zero-length array.
    if (t.kind == K::Array && t.count == 0) return 0;
    return mk_.length(t);
  }

  /// A bit's place in allocation order from the start of the structure: a component's, as Ghidra
  /// numbers bits from its storage's least significant one.
  [[nodiscard]] std::int64_t ghidra_bit(const DataType::Component& c) const {
    const auto& b = *c.type;
    if (mk_.organization().big_endian) return std::int64_t{c.offset} * 8 + (c.length * 8 - b.bit_offset - b.bit_size);
    return std::int64_t{c.offset} * 8 + b.bit_offset;
  }

  /// Where Ghidra's packed layout isn't the compiler's: what differs first.
  std::optional<std::string> differs(const DataType& c, const Record& r) {
    const int length = c.components.empty() && c.packing < 0 ? 0 : mk_.length(c);
    const std::int64_t want = r.size;
    if (!(want == 0 && (length == 0 || c.components.empty())) && length != want) {
      return "its size is " + std::to_string(want) + ", Ghidra's packing makes it " + std::to_string(length);
    }
    const int align = mk_.alignment(c);
    if (align != r.alignment) return "its alignment is " + std::to_string(r.alignment) + ", Ghidra's packing makes it " + std::to_string(align);
    // A structure not packed has no component for a zero-width bit-field.
    std::vector<const Member*> members;
    for (const Member& m : r.members) {
      if (m.bits != 0 || c.packing >= 0 || c.kind == K::Union) members.push_back(&m);
    }
    if (c.components.size() != members.size()) return "Ghidra makes " + std::to_string(c.components.size()) + " components of its " + std::to_string(members.size()) + " members";
    for (std::size_t i = 0; i < members.size(); ++i) {
      const Member& m = *members[i];
      const DataType::Component& comp = c.components[i];
      const std::string who = m.name.empty() ? "member " + std::to_string(i + 1) : "'" + m.name + "'";
      if (m.bits == 0) continue;
      if (m.bits > 0) {
        if (comp.type == nullptr || comp.type->kind != K::BitField) return who + " isn't a bit-field in Ghidra's layout";
        const std::int64_t at = m.offset * 8 + m.bit_offset;
        if (ghidra_bit(comp) != at) return who + " is at bit " + std::to_string(at) + ", Ghidra's packing puts it at " + std::to_string(ghidra_bit(comp));
        continue;
      }
      if (comp.offset != m.offset) return who + " is at " + std::to_string(m.offset) + ", Ghidra's packing puts it at " + std::to_string(comp.offset);
    }
    return std::nullopt;
  }

  /// The compiler's layout of a union: not packed (as long as its longest member), its alignment
  /// the compiler's.
  DataTypePtr explicit_union(const Record& r) {
    DataTypePtr u = mk_.union_type(category(r.file), r.name);
    mk_.set_packing_enabled(*u, false);
    for (const Member& m : r.members) {
      const DataTypePtr type = type_of(m.type);
      const std::optional<std::string> name = m.name.empty() ? std::nullopt : std::optional<std::string>(m.name);
      if (m.bits >= 0) {
        must(mk_.add_bitfield(*u, type, m.bits, name, std::nullopt));
      } else {
        must(mk_.add(*u, type, component_length(*type) == 0 ? 0 : -1, name, std::nullopt));
      }
    }
    if (r.alignment > 1) must(mk_.set_explicit_min_alignment(*u, r.alignment));
    return u;
  }

  /// Not packed, each member at the compiler's offset, the size and alignment the compiler's.
  DataTypePtr explicit_layout(const Record& r) {
    DataTypePtr s = mk_.structure(category(r.file), r.name, static_cast<int>(r.size));
    for (const Member& m : r.members) {
      if (m.bits == 0) continue;  // a zero-width bit-field has said where what follows goes
      const DataTypePtr type = type_of(m.type);
      const std::optional<std::string> name = m.name.empty() ? std::nullopt : std::optional<std::string>(m.name);
      if (m.bits > 0) {
        const int bit = t_.big_endian ? m.unit * 8 - m.bit_offset - m.bits : m.bit_offset;
        must(mk_.insert_bitfield_at(*s, static_cast<int>(m.offset), m.unit, bit, type, m.bits, name, std::nullopt));
        continue;
      }
      const int length = component_length(*type);
      if (length == 0) {
        must(mk_.insert_at_offset(*s, static_cast<int>(m.offset), type, 0, name, std::nullopt));
      } else {
        (void)must(mk_.replace_at_offset(*s, static_cast<int>(m.offset), type, length, name, std::nullopt));
      }
    }
    must(mk_.set_explicit_min_alignment(*s, std::max(1, r.alignment)));
    return s;
  }
};

}  // namespace

Result<Built> build_types(edit::TypeMaker& maker, const Unit& unit, const std::vector<std::string>& files, const Target& target,
                          const BuildOptions& options) {
  Builder b(maker, files, target, options);
  try {
    for (const Entity& e : unit.entities) b.entity(e);
  } catch (const StoreFailed& f) {
    return std::unexpected(f.error);
  }
  return std::move(b.out);
}

}  // namespace geryon::cparse::c17
