// The editor's own descriptions of types (TypeSpec, DefinedType, TypeDefinition) as resolve is
// given them: the DataTypeImpl kinds their makers in Java build (the C parser's, the
// demangler's, the editors'), each made now with no source archive, and the program's own types
// as themselves.

#include <algorithm>
#include <charconv>
#include <chrono>
#include <map>

#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "type_layout.hh"
#include "type_resolve.hh"

namespace geryon::edit::detail {

namespace {

using What = DefinedType::What;

std::int64_t now_ms() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

/// A DataTypeImpl's constructor: its path, and the time it was made as its last change.
DataTypePtr made_now(DataType::Kind kind, const std::string& name, const std::vector<std::string>& category) {
  auto out = std::make_shared<DataType>();
  out->kind = kind;
  out->name = name;
  out->category = category;
  out->last_change = now_ms();
  return out;
}

}  // namespace

Result<DataTypePtr> Resolver::of(const TypeSpec& type) {
  switch (type.kind) {
    case TypeSpec::Kind::Stored: return view(type.id);
    case TypeSpec::Kind::Builtin: {
      if (type.builtin->kind == "pointer") {
        // PointerDataType.dataType and Pointer32DataType's like: resolveBuiltIn treats a built-in
        // pointer as one without a source, a row of Pointers to nothing ("pointer" of the
        // language's length, "pointer32" of 4 bytes), not a built-in.
        auto out = std::make_shared<DataType>();
        out->kind = DataType::Kind::Pointer;
        out->length = -1;
        const std::string_view name = type.builtin->name;
        int bits = 0;
        if (name.size() > 7) std::from_chars(name.data() + 7, name.data() + name.size(), bits);
        if (bits > 0) out->length = bits / 8;
        return out;
      }
      // The built-in's own instance (IntegerDataType.dataType and its like).
      auto out = std::make_shared<DataType>();
      out->kind = DataType::Kind::BuiltIn;
      out->builtin = type.builtin;
      out->name = std::string(type.builtin->name);
      out->source = builtin_source();
      return out;
    }
    case TypeSpec::Kind::Pointer: {
      // new PointerDataType(target, length, dtm): -1 for the language's length.
      auto out = std::make_shared<DataType>();
      out->kind = DataType::Kind::Pointer;
      out->length = type.count != 0 ? type.count : -1;
      if (type.target != nullptr) {
        auto target = of(*type.target);
        if (!target) return target;
        out->target = *target;
      }
      return out;
    }
    case TypeSpec::Kind::Array: {
      auto element = of(*type.target);
      if (!element) return element;
      auto out = std::make_shared<DataType>();
      out->kind = DataType::Kind::Array;
      out->count = type.count;
      out->target = *element;
      return out;
    }
    case TypeSpec::Kind::Defined: return of(*type.defined);
  }
  return fail(Errc::Internal, "unknown kind of type");
}

Result<DataTypePtr> Resolver::of(const DefinedType& type) {
  switch (type.what) {
    case What::Structure:
    case What::Union: {
      // new StructureDataType(path, name, 0) or UnionDataType(path, name), its packing set: none
      // of its own components, and a description of "" until one is set.
      auto out = made_now(type.what == What::Union ? DataType::Kind::Union : DataType::Kind::Structure, type.name, type.category);
      out->description = type.description;
      out->packing = type.packing;
      out->length = 0;
      out->empty = true;
      out->not_yet_defined = type.packing < 0;
      return out;
    }
    case What::Enum: {
      // new EnumDataType(path, name, length).
      auto out = made_now(DataType::Kind::Enum, type.name, type.category);
      out->description = type.description;
      out->length = type.length;
      return out;
    }
    case What::Typedef: {
      // new TypedefDataType(path, name, base): undefined where none is given.
      auto out = made_now(DataType::Kind::Typedef, type.name, type.category);
      if (type.target) {
        auto base = of(*type.target);
        if (!base) return base;
        out->target = *base;
      } else {
        out->target = std::make_shared<DataType>();
      }
      return out;
    }
    case What::Function: {
      // new FunctionDefinitionDataType(path, name) with its signature set: a comment of none
      // unless given, each argument a ParameterDefinitionImpl, whose getName gives "" for none.
      auto out = made_now(DataType::Kind::Function, type.name, type.category);
      if (!type.description.empty()) out->description = type.description;
      if (type.target) {
        auto result = of(*type.target);
        if (!result) return result;
        out->target = *result;
      }
      const DefinedType::Signature& sig = type.signature;
      for (std::size_t i = 0; i < type.parameters.size(); ++i) {
        auto p = of(type.parameters[i]);
        if (!p) return p;
        DataType::Parameter param;
        param.type = *p;
        param.name = i < sig.names.size() ? sig.names[i] : std::string();
        out->parameters.push_back(std::move(param));
      }
      out->varargs = sig.varargs;
      out->noreturn = sig.noreturn;
      out->convention = sig.convention;
      return out;
    }
  }
  return fail(Errc::Internal, "unknown kind of type");
}

Result<DataTypePtr> Resolver::of(const TypeDefinition& def) {
  if (def.name.empty()) return fail(Errc::InvalidArgument, "Data type must have a valid name");
  switch (def.what) {
    case What::Function: {
      // new FunctionDefinitionDataType(path, name): returning undefined, no parameters.
      if (!def.members.empty() || !def.values.empty()) return fail(Errc::InvalidArgument, "a function definition is made empty, its members after");
      auto out = made_now(DataType::Kind::Function, def.name, def.category);
      if (!def.description.empty()) out->description = def.description;
      return out;
    }
    case What::Typedef: {
      auto out = made_now(DataType::Kind::Typedef, def.name, def.category);
      if (def.target) {
        auto base = of(*def.target);
        if (!base) return base;
        out->target = *base;
      } else {
        out->target = std::make_shared<DataType>();
      }
      out->auto_named = def.auto_named;
      out->pointer_type = def.pointer_type;
      out->offset_mask = def.offset_mask;
      out->component_offset = def.component_offset;
      return out;
    }
    case What::Enum: {
      // EnumDataType.add: unique names, values the size holds (checkValue, as values come in).
      if (def.length != 1 && def.length != 2 && def.length != 4 && def.length != 8) return fail(Errc::InvalidArgument, "an enum is 1, 2, 4 or 8 bytes");
      auto out = made_now(DataType::Kind::Enum, def.name, def.category);
      out->description = def.description;
      out->length = def.length;
      std::map<std::string, std::int64_t> names;
      std::int64_t lowest = 0, highest = 0;
      for (const EnumMember& v : def.values) {
        if (def.length != 8) {
          const int bits = def.length * 8;
          const bool any = !names.empty();
          const bool signed_ = any && lowest < 0;
          const bool unsigned_ = any && highest > (std::int64_t{1} << (bits - 1)) - 1 && lowest >= 0;
          const std::int64_t min = unsigned_ ? 0 : -(std::int64_t{1} << (bits - 1));
          const std::int64_t max = signed_ ? (std::int64_t{1} << (bits - 1)) - 1 : (std::int64_t{1} << bits) - 1;
          if (v.value < min || v.value > max) {
            return fail(Errc::InvalidArgument, "Attempted to add a value outside the range for this enum: (" + std::to_string(min) + ", " + std::to_string(max) +
                                                   "): " + std::to_string(v.value));
          }
        }
        if (!names.emplace(v.name, v.value).second) return fail(Errc::InvalidArgument, v.name + " already exists in this enum");
        lowest = names.size() == 1 ? v.value : std::min(lowest, v.value);
        highest = names.size() == 1 ? v.value : std::max(highest, v.value);
        out->values.push_back({v.name, v.value, comment_of(v.comment)});
      }
      // getNames: by value, then by name.
      std::ranges::sort(out->values, [](const DataType::EnumValue& a, const DataType::EnumValue& b) { return a.value != b.value ? a.value < b.value : a.name < b.name; });
      return out;
    }
    case What::Structure:
    case What::Union: break;
  }

  // A structure or union made as Java makes one: new StructureDataType(path, name, length) or
  // UnionDataType, its packing set (setPackingEnabled, setExplicitPackingValue), then each member
  // added (Composite.add, or addBitField), a structure that isn't packed first grown to a member's
  // offset. Everything else about the layout is StructureDataType's and UnionDataType's own.
  const bool is_union = def.what == What::Union;
  TypeMaker& maker = this->maker();
  DataTypePtr out = is_union ? maker.union_type(def.category, def.name) : maker.structure(def.category, def.name, std::max(def.length, 0));
  out->description = def.description;
  if (def.packing == 0) {
    maker.set_default_packing(*out);
  } else if (def.packing > 0) {
    if (auto r = maker.set_explicit_packing(*out, def.packing); !r) return std::unexpected(r.error());
  }
  for (const TypeMember& m : def.members) {
    auto type = of(m.type);
    if (!type) return std::unexpected(type.error());
    const std::optional<std::string> name = field_name(m.name), comment = comment_of(m.comment);
    if (m.bits) {
      if (auto r = maker.add_bitfield(*out, *type, *m.bits, name, comment); !r) return std::unexpected(r.error());
      continue;
    }
    if (!is_union && m.offset) {
      if (def.packing >= 0) return fail(Errc::InvalidArgument, "a packed structure's components have no offsets");
      // Where it ends now: an empty structure's getLength is 1, but nothing's in it.
      const int end = out->not_yet_defined ? 0 : maker.length(*out);
      if (*m.offset < end) return fail(Errc::InvalidArgument, "a component of " + def.name + " overlaps the one before it");
      const int grow = *m.offset - end;
      if (grow > 0) {
        if (auto r = maker.grow(*out, grow); !r) return std::unexpected(r.error());
      }
    }
    if (auto r = maker.add(*out, *type, m.length > 0 ? m.length : -1, name, comment); !r) return std::unexpected(r.error());
  }
  return out;
}

}  // namespace geryon::edit::detail
