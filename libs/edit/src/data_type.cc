// Data types outside the program, and an archive's types as resolve takes them.

#include "geryon/edit/data_type.hh"

#include <algorithm>
#include <chrono>
#include <map>

#include "geryon/base/java_int.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/specs.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "type_resolve.hh"
#include "type_util.hh"

namespace geryon::edit {

bool DataType::zero_length() const {
  // isZeroLength: a composite with no length, an array of none, a bit-field of no bits.
  if (is_composite()) return empty;
  if (kind == Kind::Array) return count == 0;
  if (kind == Kind::BitField) return bit_size == 0;
  if (kind == Kind::Typedef) return target != nullptr && target->zero_length();
  return false;
}

std::string DataType::path() const {
  std::string out;
  for (const std::string& part : category) out += "/" + part;
  return out + "/" + name;
}

namespace {

using program::TypeKind;

class Converter {
 public:
  Converter(const program::DataTypeManager& archive, std::map<std::int64_t, DataTypePtr>& made) : archive_(archive), made_(made) {}

  Result<DataTypePtr> type(std::int64_t id) {
    if (const auto it = made_.find(id); it != made_.end()) return it->second;
    if (id == 0) return made(id, DataType{});  // DataType.DEFAULT
    if (id == -2) {
      // BadDataType.dataType, a member whose type was deleted: itself wherever it's resolved.
      DataType bad;
      bad.program_id = -2;
      return made(id, std::move(bad));
    }
    if (program::type_kind(id) == TypeKind::BitField) return bitfield(id);
    const program::DataTypeRecord* t = archive_.find(id);
    if (t == nullptr) return fail(Errc::NotFound, archive_.manager_name() + " has no type " + std::to_string(id));
    DataType shell;
    shell.name = archive_.name(id);
    shell.category = category(t->category);
    shell.universal_id = t->universal_id;
    shell.last_change = t->last_change;
    shell.last_change_in_source = t->source_sync;
    if (auto source = archive_.source_archive_of(*t)) {
      shell.source = SourceArchive{source->id, source->name, static_cast<ArchiveKind>(source->type), source->domain_file_id, source->last_sync, source->dirty};
    }
    shell.measured = archive_.length(id);
    // Made before what it refers to, which may refer back to it.
    DataTypePtr out = made(id, std::move(shell));
    switch (t->kind) {
      case TypeKind::Builtin:
        out->kind = DataType::Kind::BuiltIn;
        out->builtin = t->builtin;
        break;
      case TypeKind::Pointer: {
        out->kind = DataType::Kind::Pointer;
        out->own_category = true;
        out->length = t->length;
        if (t->target != -1) {  // NULL_DATATYPE_ID: a pointer to nothing
          auto target = type(t->target);
          if (!target) return target;
          out->target = *target;
        }
        break;
      }
      case TypeKind::Array: {
        out->kind = DataType::Kind::Array;
        out->own_category = true;
        out->count = t->count;
        out->length = t->length;
        auto element = type(t->target);
        if (!element) return element;
        out->target = *element;
        break;
      }
      case TypeKind::Typedef: {
        out->kind = DataType::Kind::Typedef;
        out->auto_named = (t->flags & 1) != 0;  // TYPEDEF_FLAG_AUTONAME
        out->pointer_type = t->pointer_type;
        out->offset_mask = t->offset_mask;
        out->component_offset = t->component_offset;
        out->settings = t->settings;
        auto base = type(t->target);
        if (!base) return base;
        out->target = *base;
        break;
      }
      case TypeKind::Enum: {
        out->kind = DataType::Kind::Enum;
        out->length = t->length;
        out->description = t->description;
        for (std::size_t i = 0; i < t->values.size(); ++i) {
          out->values.push_back({t->values[i].first, t->values[i].second, i < t->value_comments.size() ? t->value_comments[i] : std::nullopt});
        }
        // EnumValues.getNames: by value, then by name.
        std::ranges::stable_sort(out->values, [](const DataType::EnumValue& a, const DataType::EnumValue& b) {
          return a.value != b.value ? a.value < b.value : a.name < b.name;
        });
        break;
      }
      case TypeKind::Composite: {
        out->kind = t->is_union ? DataType::Kind::Union : DataType::Kind::Structure;
        out->description = t->description;
        out->packing = t->packing;
        out->min_alignment = t->min_alignment;
        out->length = archive_.length(id);
        out->alignment = archive_.alignment(id);
        out->num_components = t->num_components;
        out->not_yet_defined = t->num_components == 0 && t->packing < 0;  // getNumComponents counts undefined bytes
        out->empty = t->length == 0;
        for (const program::TypeComponent& c : t->components) {
          auto member = type(c.type);
          if (!member) return member;
          out->components.push_back({*member, c.offset, c.ordinal, c.length, c.name, c.comment});
        }
        break;
      }
      case TypeKind::FunctionDef: {
        out->kind = DataType::Kind::Function;
        out->description = t->comment;
        out->varargs = (t->flags & 1) != 0;
        out->noreturn = (t->flags & 2) != 0;
        out->convention = archive_.calling_convention_name(t->calling_convention);
        if (t->target != 0) {
          auto result = type(t->target);
          if (!result) return result;
          out->target = *result;
        }
        for (const program::TypeParameter& p : t->params) {
          DataType::Parameter param;
          if (p.type != 0) {
            auto pt = type(p.type);
            if (!pt) return pt;
            param.type = *pt;
          }
          param.name = p.name;
          param.comment = p.comment;
          // ParameterDefinitionDB.getLength: its type's, else what the record says.
          const int measured = p.type == 0 ? 1 : archive_.length(p.type);
          param.length = measured > -1 ? measured : p.length;
          out->parameters.push_back(std::move(param));
        }
        break;
      }
      default: return fail(Errc::Unsupported, "no type kind for " + std::to_string(id));
    }
    return out;
  }

 private:
  DataTypePtr made(std::int64_t id, DataType t) {
    auto out = std::make_shared<DataType>(std::move(t));
    made_.emplace(id, out);
    return out;
  }

  Result<DataTypePtr> bitfield(std::int64_t id) {
    const auto b = archive_.bitfield(id);
    if (!b) return fail(Errc::Parse, "a bit-field id that doesn't decode");
    DataType t;
    t.kind = DataType::Kind::BitField;
    t.bit_size = b->bit_size;
    t.bit_offset = b->bit_offset;
    if (b->base) {
      auto base = type(*b->base);
      if (!base) return base;
      t.target = *base;
      // BitFieldDataType's getMinimumStorageSize(effective bits, bit offset): the bytes its bits
      // take, which may be more than its base's (a bit offset past what the base holds).
      const int effective = std::min(b->bit_size, 8 * archive_.length(*b->base));
      t.storage_size = effective == 0 ? 1 : (effective + b->bit_offset % 8 + 7) / 8;
    }
    return made(id, std::move(t));
  }

  std::vector<std::string> category(std::int64_t id) const {
    std::vector<std::string> parts;
    const std::string path = archive_.category_path(id);
    std::size_t at = 1;
    while (at < path.size()) {
      const std::size_t slash = path.find('/', at);
      parts.push_back(path.substr(at, slash == std::string::npos ? std::string::npos : slash - at));
      if (slash == std::string::npos) break;
      at = slash + 1;
    }
    return parts;
  }

  const program::DataTypeManager& archive_;
  std::map<std::int64_t, DataTypePtr>& made_;
};

}  // namespace

Result<DataTypePtr> archive_type(const program::DataTypeManager& archive, std::int64_t id, std::map<std::int64_t, DataTypePtr>& made) {
  return Converter(archive, made).type(id);
}

void release_archive_types(std::map<std::int64_t, DataTypePtr>& made) {
  for (const auto& [id, t] : made) {
    t->target.reset();
    t->components.clear();
    t->parameters.clear();
  }
  made.clear();
}

namespace {

/// A program's variable types as the types a FunctionDefinitionDataType holds.
class SignatureTypes {
 public:
  SignatureTypes(const CaptureSource& source, std::map<std::int64_t, DataTypePtr>& made) : s_(source), made_(made) {}

  /// The type of a variable: none for DataType.DEFAULT.
  Result<DataTypePtr> of(const program::VarType& t) {
    switch (t.kind) {
      case program::VarType::Kind::Stored: {
        if (t.id == 0) return DataTypePtr{};
        return archive_type(s_.types, t.id, made_);
      }
      case program::VarType::Kind::Undefined: return undefined(t.size);
      case program::VarType::Kind::Void: return builtin("VoidDataType");
      case program::VarType::Kind::Pointer: {
        DataTypePtr target;
        if (t.target != nullptr) {
          auto r = of(*t.target);
          if (!r) return r;
          target = *r;
        }
        return pointer(target, t.size);
      }
      case program::VarType::Kind::Placeholder: {
        // VariableUtilities.findOrCreateClassStruct's new StructureDataType(category, name, 0).
        auto out = std::make_shared<DataType>();
        out->kind = DataType::Kind::Structure;
        out->name = t.name;
        out->category = split(t.category);
        out->universal_id = detail::new_universal_id();
        out->not_yet_defined = true;
        out->empty = true;
        out->length = 0;
        return out;
      }
    }
    return fail(Errc::Internal, "a variable type of no kind");
  }

  /// VariableUtilities.checkDataType on the way into a ParameterDefinitionImpl: a function
  /// definition (a typedef of one too) or an array of nothing becomes a pointer to it.
  Result<DataTypePtr> checked(DataTypePtr t, bool void_ok) {
    if (t == nullptr) return t;
    if (t->kind == DataType::Kind::BitField) return fail(Errc::InvalidArgument, "Bitfield not permitted");
    const DataType* base = t.get();
    if (base->kind == DataType::Kind::Typedef && base->target != nullptr) base = base->target.get();
    if (base->kind == DataType::Kind::Function) return pointer(t, 0);
    if (base->kind == DataType::Kind::Array && base->count == 0) return pointer(base->target, 0);
    if (base->kind == DataType::Kind::BuiltIn && base->builtin != nullptr && base->builtin->class_name.ends_with(".VoidDataType") && !void_ok) {
      return fail(Errc::InvalidArgument, "The void type is not permitted - allowed for function return use only");
    }
    return t;
  }

  /// clone(null): the type as a detached copy (detail::cloned).
  DataTypePtr detached(const DataTypePtr& t) { return detail::cloned(t, detached_); }

  /// getLength of the type cloned with no manager (clone(null)): a built-in's and a language-sized
  /// pointer's under the default data organization; a composite's or an enum's as the program has it.
  int detached_length(const DataTypePtr& t) {
    if (t == nullptr || t->kind == DataType::Kind::Default) return 1;
    const std::optional<std::size_t> org = s_.profile.default_organization();
    switch (t->kind) {
      case DataType::Kind::BuiltIn:
        if (org && t->builtin != nullptr && *org < t->builtin->length.size()) return t->builtin->length[*org];
        return t->measured.value_or(-1);
      case DataType::Kind::Pointer:
        if (t->length > 0) return t->length;
        return org && *org < s_.profile.organizations.size() ? s_.profile.organizations[*org].pointer_size : 4;
      case DataType::Kind::Typedef: return detached_length(t->target);
      case DataType::Kind::Array: {
        if (t->count == 0) return 1;
        const int element = t->length > 0 ? t->length : detached_length(t->target);
        return element > 0 ? java_int::mul(t->count, element) : -1;
      }
      default: return t->measured.value_or(-1);
    }
  }

 private:
  DataTypePtr builtin(std::string_view simple) {
    const std::string full = "ghidra.program.model.data." + std::string(simple);
    const auto& builtins = s_.profile.builtins;
    const auto it = std::ranges::lower_bound(builtins, std::string_view(full), {}, &compat::BuiltinType::class_name);
    if (it == builtins.end() || it->class_name != full) return nullptr;
    auto out = std::make_shared<DataType>();
    out->kind = DataType::Kind::BuiltIn;
    out->builtin = &*it;
    out->name = std::string(it->name);
    out->source = detail::builtin_source();
    return out;
  }

  /// Undefined.getUndefinedDataType.
  Result<DataTypePtr> undefined(int size) {
    if (size < 1) return DataTypePtr{};
    if (size <= 8) return builtin("Undefined" + std::to_string(size) + "DataType");
    auto out = std::make_shared<DataType>();
    out->kind = DataType::Kind::Array;
    out->target = builtin("Undefined1DataType");
    out->count = size;
    return out;
  }

  static DataTypePtr pointer(DataTypePtr target, int length) {
    auto out = std::make_shared<DataType>();
    out->kind = DataType::Kind::Pointer;
    out->target = std::move(target);
    out->length = length > 0 ? length : -1;
    return out;
  }

  static std::vector<std::string> split(const std::string& path) {
    std::vector<std::string> parts;
    std::size_t at = path.starts_with('/') ? 1 : 0;
    while (at < path.size()) {
      const std::size_t slash = path.find('/', at);
      parts.push_back(path.substr(at, slash == std::string::npos ? std::string::npos : slash - at));
      if (slash == std::string::npos) break;
      at = slash + 1;
    }
    return parts;
  }

  const CaptureSource& s_;
  std::map<std::int64_t, DataTypePtr>& made_;
  std::map<const DataType*, DataTypePtr> detached_;
};

}  // namespace

namespace detail {

DataTypePtr cloned(const DataTypePtr& t, std::map<const DataType*, DataTypePtr>& memo) {
  if (t == nullptr) return t;
  if (const auto it = memo.find(t.get()); it != memo.end()) return it->second;
  switch (t->kind) {
    case DataType::Kind::Pointer:
    case DataType::Kind::Array:
    case DataType::Kind::Typedef:
    case DataType::Kind::Structure:
    case DataType::Kind::Union:
    case DataType::Kind::Enum:
    case DataType::Kind::Function: break;
    default: return t;
  }
  auto out = std::make_shared<DataType>(*t);
  out->program_id.reset();
  out->managed = false;
  memo.emplace(t.get(), out);
  switch (t->kind) {
    case DataType::Kind::Pointer:
      out->category = t->target != nullptr ? category_of_type(*t->target) : std::vector<std::string>{};
      out->own_category = true;
      break;
    case DataType::Kind::Array:
      out->target = cloned(t->target, memo);
      out->category = out->target != nullptr ? category_of_type(*out->target) : std::vector<std::string>{};
      out->own_category = true;
      break;
    case DataType::Kind::Typedef:
    case DataType::Kind::Function:
      out->target = cloned(t->target, memo);
      for (DataType::Parameter& p : out->parameters) p.type = cloned(p.type, memo);
      break;
    case DataType::Kind::Structure:
    case DataType::Kind::Union:
      for (DataType::Component& c : out->components) c.type = cloned(c.type, memo);
      break;
    default: break;
  }
  return out;
}

}  // namespace detail

DataTypePtr cloned_type(const DataTypePtr& type) {
  std::map<const DataType*, DataTypePtr> memo;
  return detail::cloned(type, memo);
}

DataTypePtr cloned_type(const DataTypePtr& type, const std::vector<DataTypePtr>& kept) {
  std::map<const DataType*, DataTypePtr> memo;
  for (const DataTypePtr& k : kept) memo.emplace(k.get(), k);
  return detail::cloned(type, memo);
}

Result<DataTypePtr> variable_type(const CaptureSource& source, const program::VarType& type, std::map<std::int64_t, DataTypePtr>& made) {
  SignatureTypes types(source, made);
  return types.of(type);
}

namespace {

DataTypePtr builtin_named(const compat::Profile& profile, std::string_view name) {
  for (const compat::BuiltinType& b : profile.builtins) {
    if (b.name != name) continue;
    auto out = std::make_shared<DataType>();
    out->kind = DataType::Kind::BuiltIn;
    out->builtin = &b;
    out->name = std::string(b.name);
    out->source = detail::builtin_source();
    return out;
  }
  return nullptr;
}

}  // namespace

Result<DataTypePtr> path_type(const CaptureSource& source, std::string_view path, std::map<std::int64_t, DataTypePtr>& made) {
  // DataType.DEFAULT itself: a pointer to it is "undefined *", not a pointer to nothing.
  if (path == "/undefined" || path.empty()) return std::make_shared<DataType>();
  if (const program::DataTypeRecord* t = source.types.listed_named(path)) return archive_type(source.types, t->id, made);
  if (path.ends_with(']')) {
    const std::size_t open = path.rfind('[');
    if (open == std::string_view::npos) return fail(Errc::InvalidArgument, "no type " + std::string(path));
    int count = 0;
    for (const char c : path.substr(open + 1, path.size() - open - 2)) {
      if (c < '0' || c > '9') return fail(Errc::InvalidArgument, "no type " + std::string(path));
      count = count * 10 + (c - '0');
    }
    auto element = path_type(source, path.substr(0, open), made);
    if (!element) return element;
    auto out = std::make_shared<DataType>();
    out->kind = DataType::Kind::Array;
    out->target = *element;
    out->count = count;
    return out;
  }
  // A pointer: " *", or " *N" of N bits.
  if (const std::size_t star = path.rfind(" *"); star != std::string_view::npos) {
    const std::string_view bits = path.substr(star + 2);
    if (std::ranges::all_of(bits, [](char c) { return c >= '0' && c <= '9'; })) {
      auto target = path_type(source, path.substr(0, star), made);
      if (!target) return target;
      auto out = std::make_shared<DataType>();
      out->kind = DataType::Kind::Pointer;
      out->target = *target;
      int length = 0;
      for (const char c : bits) length = length * 10 + (c - '0');
      out->length = bits.empty() ? -1 : length / 8;
      return out;
    }
  }
  const std::string_view name = path.substr(path.rfind('/') + 1);
  if (name == "pointer") {
    auto out = std::make_shared<DataType>();
    out->kind = DataType::Kind::Pointer;
    return out;
  }
  if (DataTypePtr b = builtin_named(source.profile, name)) return b;
  return fail(Errc::NotFound, "no type " + std::string(path) + " in the other program");
}

std::string high_type_path(const compat::Profile& profile, const program::DataTypeManager& types, bool java_names, const decomp::HighType& type) {
  using Kind = decomp::HighType::Kind;
  switch (type.kind) {
    case Kind::Void: return "/void";
    case Kind::Pointer: {
      const bool fits = type.size == types.organization().pointer_size || type.size > 8;
      const std::string target = type.target != nullptr ? high_type_path(profile, types, java_names, *type.target) : "/pointer";
      if (type.target == nullptr) return target;
      return target + " *" + (fits ? std::string() : std::to_string(type.size * 8));
    }
    case Kind::Array: return (type.target != nullptr ? high_type_path(profile, types, java_names, *type.target) : "/undefined") + "[" + std::to_string(type.count) + "]";
    case Kind::Base: break;
  }
  // decodeDataType: a size the decompiler made up comes back as undefined bytes.
  if (type.name.empty() && type.size > 0) return type.size <= 8 ? "/undefined" + std::to_string(type.size) : "/undefined1[" + std::to_string(type.size) + "]";
  // The decompiler's own "code" (CODE_DECOMPILER_ID) is DataType.DEFAULT.
  constexpr std::uint64_t kCodeId = 0xE000000000000001ULL;  // lint:allow(ghidra-constant): CODE_DECOMPILER_ID, not a version
  if (type.id == kCodeId) return "/undefined";
  if (static_cast<std::int64_t>(type.id) > 0 && types.find(static_cast<std::int64_t>(type.id)) != nullptr) return types.path(static_cast<std::int64_t>(type.id));
  if (java_names) {
    for (const compat::BuiltinType& b : profile.builtins) {
      if (decomp::core_type_id(profile, b.name) == type.id) return "/" + std::string(b.name);
    }
  }
  return "/" + type.name;
}

Result<DataTypePtr> captured_signature(const CaptureSource& source, const program::Function& function, const std::optional<std::string>& comment,
                                       const std::vector<std::string>& category, std::map<std::int64_t, DataTypePtr>& made) {
  SignatureTypes types(source, made);
  const program::FunctionManager& functions = source.functions;
  const program::Function& resolved = functions.resolved(function);
  auto def = std::make_shared<DataType>();
  def->kind = DataType::Kind::Function;
  def->name = function.symbol != nullptr ? source.symbols.name(*function.symbol) : std::string();
  if (def->name.empty()) return fail(Errc::InvalidArgument, "Invalid DataType name: " + def->name);
  def->category = category;
  // DataTypeImpl(path, name, dtm): a new identity, made now, never synchronized.
  def->universal_id = detail::new_universal_id();
  def->last_change = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  def->last_change_in_source = 0;
  def->description = comment;
  def->varargs = resolved.varargs();
  def->noreturn = resolved.noreturn();
  def->convention = functions.convention_name(function);

  // getReturn().getFormalDataType(), then setReturnType(clone): void allowed.
  auto returned = types.of(functions.return_value(function).type);
  if (!returned) return std::unexpected(returned.error());
  auto checked_return = types.checked(types.detached(*returned), true);
  if (!checked_return) return std::unexpected(checked_return.error());
  def->target = *checked_return;

  // getParameters() less the auto-parameters, each a ParameterDefinitionImpl of its formal type.
  for (const program::Variable& v : functions.parameters(function)) {
    if (v.symbol == 0) continue;  // an auto-parameter
    auto type = types.of(v.type);
    if (!type) return std::unexpected(type.error());
    auto checked = types.checked(types.detached(*type), false);
    if (!checked) return std::unexpected(checked.error());
    DataType::Parameter p;
    p.type = *checked;
    p.name = v.name;
    if (const program::Symbol* s = source.symbols.find(v.symbol)) p.comment = s->comment;
    p.length = types.detached_length(p.type);
    def->parameters.push_back(std::move(p));
  }
  return def;
}

}  // namespace geryon::edit
