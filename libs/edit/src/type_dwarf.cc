// DWARFDataTypeConflictHandler, what DWARF's types resolve with: composites match when one
// is laid out as part of the other or either is empty, typedefs are looked through, and the rest
// is isEquivalent. Its subsequent handler is itself, and it never updates.

#include <map>

#include "geryon/base/java_int.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "type_resolve.hh"
#include "type_util.hh"

namespace geryon::edit::detail {

namespace {

using K = DataType::Kind;
using Component = DataType::Component;

/// The undefined type a function definition's missing return or parameter is.
const DataTypePtr& undefined() {
  static const DataTypePtr kUndefined = std::make_shared<DataType>();
  return kUndefined;
}

const DataTypePtr& or_undefined(const DataTypePtr& t) { return t != nullptr ? t : undefined(); }

/// What Java's identity is for a type: a stored one is the one object its manager keeps.
std::pair<const DataType*, std::int64_t> identity(const DataTypePtr& t) {
  if (t != nullptr && t->program_id) return {nullptr, *t->program_id};
  return {t.get(), -1};
}

/// TypeDef.getBaseDataType: through every typedef, undefined at the end of one with none.
const DataTypePtr& typedef_base(const DataTypePtr& t) {
  const DataTypePtr* at = &t;
  for (int i = 0; *at != nullptr && (*at)->kind == K::Typedef && i < 64; ++i) at = &(*at)->target;
  return or_undefined(*at);
}

/// isCompositeDefault: not yet defined, or no defined components.
bool composite_default(const DataType& c) { return c.not_yet_defined || c.components.empty(); }

/// StructureDB.getComponentsContaining, the defined ones (the undefined one it may add never
/// matches what DWARF looks for).
std::vector<const Component*> components_containing(const DataType& s, int offset) {
  std::vector<const Component*> out;
  if (offset > s.length || offset < 0) return out;
  int index = search(s.components, offset);
  if (index < 0) return out;
  for (index = first_containing(s.components, index, offset); index < static_cast<int>(s.components.size()); ++index) {
    const Component& c = s.components[static_cast<std::size_t>(index)];
    if (!contains(c, offset)) break;
    out.push_back(&c);
  }
  return out;
}

/// The index of StructureDB.getComponentContaining's defined component; none where that's an
/// undefined one or nothing.
std::optional<std::size_t> component_containing(const DataType& s, int offset) {
  if (offset > s.length || offset < 0) return std::nullopt;
  int index = search(s.components, offset);
  if (index < 0) return std::nullopt;
  // indexOfFirstNonZeroLenComponentContainingOffset.
  index = first_containing(s.components, index, offset);
  while (s.components[static_cast<std::size_t>(index)].length == 0 && index < static_cast<int>(s.components.size()) - 1) {
    if (!contains(s.components[static_cast<std::size_t>(index + 1)], offset)) break;
    ++index;
  }
  if (s.components[static_cast<std::size_t>(index)].length == 0) return std::nullopt;
  return static_cast<std::size_t>(index);
}

/// getBestMatchingDTC.
const Component* best_matching(const DataType& s, const Component& criteria) {
  for (const Component* c : components_containing(s, criteria.offset)) {
    if (c->offset == criteria.offset && c->type != nullptr && !c->type->zero_length()) return c;
  }
  return nullptr;
}

}  // namespace

int Resolver::java_length(const DataType& t) {
  if (t.kind == K::BitField) return t.storage_size;
  if (t.measured) return *t.measured;
  if (t.program_id) return e_.type_length(TypeSpec::stored(*t.program_id));
  switch (t.kind) {
    case K::Default: return 1;
    case K::BuiltIn: return t.builtin != nullptr ? e_.types().builtin_metrics(t.builtin->class_name).length : -1;
    case K::Pointer: return t.length > 0 ? t.length : e_.types().organization().pointer_size;
    case K::Array: {
      if (t.count == 0) return 1;
      return java_int::mul(t.count, t.length >= 0 ? t.length : t.target != nullptr ? java_length(*t.target) : 1);
    }
    case K::Typedef: return t.target != nullptr ? java_length(*t.target) : 1;
    case K::Enum: return t.length;
    case K::Structure:
    case K::Union: return t.empty ? 1 : t.length;
    case K::Function: return -1;
    case K::BitField: break;
  }
  return -1;
}

Result<ConflictResult> Resolver::dwarf_relaxed(const DataTypePtr& added, const DataTypePtr& existing, DwarfVisited& visited) {
  // doRelaxedCompare: typedefs unwrapped, the added side's first.
  if (added != nullptr && added->kind == K::Typedef) return dwarf_relaxed(typedef_base(added), existing, visited);
  if (existing != nullptr && existing->kind == K::Typedef) return dwarf_relaxed(added, typedef_base(existing), visited);
  return dwarf_strict(added, existing, visited);
}

Result<bool> Resolver::dwarf_part(const DataType& full, const DataType& part, DwarfVisited& visited) {
  // isCompositePart.
  const auto compatible = [&](const Component& f, const Component& p) -> Result<bool> {
    // isMemberFieldPartiallyCompatible.
    auto r = dwarf_relaxed(or_undefined(p.type), or_undefined(f.type), visited);
    if (!r) return std::unexpected(r.error());
    if (*r == ConflictResult::RenameAndAdd) return false;
    if (*r == ConflictResult::ReplaceExisting) return f.length >= p.length;
    return true;
  };
  if (full.kind == K::Structure && part.kind == K::Structure) {
    // isStructurePart: as long, and each of part's defined components at its offset in full.
    if (java_length(full) != java_length(part)) return false;
    for (const Component& p : part.components) {
      if (p.type == nullptr || p.type->zero_length() || (p.type->kind == K::BitField && p.type->bit_size == 0)) continue;
      const Component* f = nullptr;
      if (p.type->kind == K::BitField) {
        // getBitfieldByOffsets: from the one there, through the bit-fields after it.
        if (const auto start = component_containing(full, p.offset)) {
          const int effective = std::min(p.type->bit_size, p.type->target != nullptr ? 8 * java_length(*p.type->target) : p.type->bit_size);
          for (std::size_t i = *start; i < full.components.size(); ++i) {
            const Component& c = full.components[i];
            // An ordinal skipped is an undefined component between, which isn't a bit-field.
            if (i > *start && c.ordinal != full.components[i - 1].ordinal + 1) break;
            if (c.type == nullptr || c.type->kind != K::BitField || c.offset > p.offset) break;
            const int bits = std::min(c.type->bit_size, c.type->target != nullptr ? 8 * java_length(*c.type->target) : c.type->bit_size);
            if (c.offset == p.offset && c.type->bit_offset == p.type->bit_offset && bits == effective) {
              f = &c;
              break;
            }
          }
        }
      } else {
        f = best_matching(full, p);
      }
      if (f == nullptr || f->offset != p.offset || f->name != p.name) return false;
      auto ok = compatible(*f, p);
      if (!ok || !*ok) return ok;
    }
    return true;
  }
  if (full.kind == K::Union && part.kind == K::Union) {
    // isUnionPart: each of part's components a component of full of its name.
    if (java_length(full) < java_length(part)) return false;
    const auto name_of = [](const Component& c) -> std::optional<std::string> {
      if (c.name) return c.name;
      if (c.type != nullptr && c.type->kind == K::BitField && c.type->bit_size == 0) return std::nullopt;  // isZeroBitFieldComponent
      return "field" + std::to_string(c.ordinal);
    };
    std::map<std::optional<std::string>, const Component*> by_name;
    for (const Component& f : full.components) by_name[name_of(f)] = &f;
    for (const Component& p : part.components) {
      const auto it = by_name.find(name_of(p));
      if (it == by_name.end()) return false;
      auto r = dwarf_relaxed(or_undefined(p.type), or_undefined(it->second->type), visited);
      if (!r) return std::unexpected(r.error());
      if (*r == ConflictResult::RenameAndAdd) return false;
    }
    return true;
  }
  return false;
}

Result<ConflictResult> Resolver::dwarf_strict(const DataTypePtr& added_type, const DataTypePtr& existing_type, DwarfVisited& visited) {
  // doStrictCompare.
  if (identity(added_type) == identity(existing_type) || !visited.emplace(identity(existing_type), identity(added_type)).second) return ConflictResult::UseExisting;
  // A pointer to nothing against one to something (where Java's isEquivalent of null would throw).
  if (added_type == nullptr || existing_type == nullptr) return ConflictResult::RenameAndAdd;
  const DataType& added = *added_type;
  const DataType& existing = *existing_type;
  if (existing.is_composite() && added.is_composite()) {
    // isSizeCompatible(src, target): the target not yet defined, or as long.
    const auto size_compatible = [&](const DataType& src, const DataType& target) { return target.not_yet_defined || java_length(src) == java_length(target); };
    if (composite_default(added) && size_compatible(existing, added)) return ConflictResult::UseExisting;
    if (composite_default(existing) && size_compatible(added, existing)) return ConflictResult::ReplaceExisting;
    auto part = dwarf_part(existing, added, visited);
    if (!part) return std::unexpected(part.error());
    if (*part) return ConflictResult::UseExisting;
    part = dwarf_part(added, existing, visited);
    if (!part) return std::unexpected(part.error());
    if (*part) return ConflictResult::ReplaceExisting;
    return ConflictResult::RenameAndAdd;
  }
  if (existing.kind == K::Typedef && added.kind == K::Typedef) {
    return dwarf_relaxed(typedef_base(added_type), typedef_base(existing_type), visited);
  }
  if (existing.kind == K::Array && added.kind == K::Array) {
    const auto element_length = [&](const DataType& a) { return a.length >= 0 ? a.length : a.target != nullptr ? java_length(*a.target) : 1; };
    if (added.count != existing.count || element_length(added) != element_length(existing)) return ConflictResult::RenameAndAdd;
    return dwarf_relaxed(or_undefined(added.target), or_undefined(existing.target), visited);
  }
  if (existing.kind == K::Pointer && added.kind == K::Pointer) return dwarf_relaxed(added.target, existing.target, visited);
  if (existing.kind == K::Function && added.kind == K::Function) {
    // compareFuncDef: the returns, then each argument, compared loosely.
    auto r = dwarf_relaxed(or_undefined(added.target), or_undefined(existing.target), visited);
    if (!r) return r;
    if (*r == ConflictResult::RenameAndAdd || added.parameters.size() != existing.parameters.size()) return ConflictResult::RenameAndAdd;
    for (std::size_t i = 0; i < added.parameters.size(); ++i) {
      auto p = dwarf_relaxed(or_undefined(added.parameters[i].type), or_undefined(existing.parameters[i].type), visited);
      if (!p) return p;
      if (*p == ConflictResult::RenameAndAdd) return ConflictResult::RenameAndAdd;
    }
    return ConflictResult::UseExisting;
  }
  if (existing.kind == K::BitField && added.kind == K::BitField) {
    if (existing.bit_size != added.bit_size) return ConflictResult::RenameAndAdd;
    // getPrimitiveBaseDataType: the base through its typedefs, an enum the unsigned integer of
    // its size (AbstractIntegerDataType.getUnsignedDataType), compared as built-ins are.
    const auto primitive = [&](const DataType& b) -> std::string_view {
      const DataTypePtr& base = typedef_base(b.target);
      if (base->kind == K::BuiltIn) return base->builtin != nullptr ? base->builtin->class_name : std::string_view();
      if (base->kind != K::Enum) return {};
      const compat::DataOrganization& org = e_.types().organization();
      const int size = base->length;
      std::string_view name;
      if (size == org.int_size) {
        name = "uint";
      } else if (size == org.short_size) {
        name = "ushort";
      } else if (size == org.long_size) {
        name = "ulong";
      } else if (size == org.long_long_size) {
        name = "ulonglong";
      } else if (size >= 1 && size <= 8) {
        static constexpr std::string_view kFixed[] = {"byte", "word", "uint3", "dword", "uint5", "uint6", "uint7", "qword"};
        name = kFixed[size - 1];
      } else {
        return {};
      }
      for (const compat::BuiltinType& t : e_.profile().builtins) {
        if (t.name == name) return t.class_name;
      }
      return {};
    };
    const std::string_view a = primitive(existing), b = primitive(added);
    return !a.empty() && a == b ? ConflictResult::UseExisting : ConflictResult::RenameAndAdd;
  }
  auto same = equivalent(existing_type, added_type, std::nullopt);
  if (!same) return std::unexpected(same.error());
  return *same ? ConflictResult::UseExisting : ConflictResult::RenameAndAdd;
}

}  // namespace geryon::edit::detail
