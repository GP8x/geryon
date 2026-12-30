// A type applied to a member of structure or union data in the listing changes the structure or
// union: Ghidra 12.2's CreateDataInStructureCmd, CreateDataInStructureBackgroundCmd and
// DataUtilities.reconcileAppliedDataType.

#include <algorithm>

#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"

namespace geryon::edit {

namespace {

using program::DataTypeManager;
using program::DataTypeRecord;
using program::TypeKind;

/// A type's built-in, through typedefs, or none.
const compat::BuiltinType* builtin_under(const DataTypeManager& types, const TypeSpec& t) {
  if (t.kind == TypeSpec::Kind::Builtin) return t.builtin;
  if (t.kind != TypeSpec::Kind::Stored || t.id == 0) return nullptr;
  const DataTypeRecord* r = types.find(types.typedef_base(t.id));
  return r != nullptr ? r->builtin : nullptr;
}

/// FunctionDefinition, or a typedef of one.
bool function_definition(const DataTypeManager& types, const TypeSpec& t) {
  if (t.kind == TypeSpec::Kind::Defined) return t.defined != nullptr && t.defined->what == DefinedType::What::Function;
  if (t.kind != TypeSpec::Kind::Stored || t.id == 0) return false;
  const DataTypeRecord* r = types.find(types.typedef_base(t.id));
  return r != nullptr && r->kind == TypeKind::FunctionDef;
}

/// A pointer (not a typedef of one): its target, and its stored length (-1 for the default).
struct PointerOf {
  std::optional<TypeSpec> target;  ///< none for a default pointer
  int length = -1;
};
std::optional<PointerOf> pointer_of(const DataTypeManager& types, const TypeSpec& t) {
  if (t.kind == TypeSpec::Kind::Pointer) {
    PointerOf p;
    if (t.target != nullptr && !(t.target->kind == TypeSpec::Kind::Stored && t.target->id == 0)) p.target = *t.target;
    p.length = t.count != 0 ? t.count : -1;
    return p;
  }
  if (t.kind == TypeSpec::Kind::Builtin && t.builtin != nullptr && t.builtin->kind == "pointer") return PointerOf{};
  if (t.kind != TypeSpec::Kind::Stored || t.id == 0) return std::nullopt;
  const DataTypeRecord* r = types.find(t.id);
  if (r == nullptr || r->kind != TypeKind::Pointer) return std::nullopt;
  PointerOf p;
  if (r->target > 0) p.target = TypeSpec::stored(r->target);
  p.length = r->length;
  return p;
}

/// Pointer.newPointer: a pointer of this one's length to `to`.
TypeSpec new_pointer(const PointerOf& p, TypeSpec to) { return TypeSpec::pointer(std::move(to), p.length > 0 ? p.length : 0); }

/// DataUtilities.stackPointers: the innermost thing pointed to replaced.
TypeSpec stack_pointers(const DataTypeManager& types, const PointerOf& p, const TypeSpec& type) {
  if (p.target) {
    if (const auto inner = pointer_of(types, *p.target)) return new_pointer(p, stack_pointers(types, *inner, type));
  }
  return new_pointer(p, type);
}

/// The ordinal of the structure's member holding an offset, an undefined byte's where none is
/// defined (StructureDB numbers each undefined byte).
int ordinal_at(const DataTypeRecord& s, int offset) {
  int end = 0, ordinal = -1;
  std::vector<const program::TypeComponent*> by_offset;
  for (const program::TypeComponent& c : s.components) by_offset.push_back(&c);
  std::ranges::stable_sort(by_offset, {}, &program::TypeComponent::offset);
  for (const program::TypeComponent* c : by_offset) {
    if (offset >= c->offset && offset < c->offset + std::max(1, c->length)) return c->ordinal;
    if (c->offset > offset) break;
    end = c->offset + c->length;
    ordinal = c->ordinal;
  }
  return ordinal + 1 + (offset - end);
}

}  // namespace

TypeSpec Editor::reconcile_applied_type(std::int64_t original, const TypeSpec& type, bool stack) {
  // DataUtilities.reconcileAppliedDataType.
  if (type.kind == TypeSpec::Kind::Stored && type.id == 0) return type;  // DataType.DEFAULT
  const DataTypeManager& t = types();
  const std::optional<PointerOf> existing = original != 0 ? pointer_of(t, TypeSpec::stored(original)) : std::nullopt;
  const std::optional<PointerOf> applied = pointer_of(t, type);
  if (stack && applied && existing) {
    // A default pointer applied to a pointer wraps it (char * becomes char **).
    if (!applied->target) return new_pointer(*existing, TypeSpec::stored(original));
    return type;
  }
  if (stack && existing) return stack_pointers(t, *existing, type);
  if (function_definition(t, type)) return TypeSpec::pointer(type);
  return type;
}

Result<void> Editor::create_data_in_structure(program::Address top, const std::vector<int>& path, const TypeSpec& given, listing::ListingModel& model,
                                              std::optional<int> length, bool stack) {
  const bool range = length.has_value();
  const auto unit = path.empty() ? std::nullopt : model.data_unit(top, path);
  if (!unit) return fail(Errc::NotFound, "Component data not found");
  const DataTypeRecord* parent = unit->parent_composite ? types().find(types().typedef_base(*unit->parent_composite)) : nullptr;
  if (range && (parent == nullptr || parent->kind != TypeKind::Composite || parent->is_union)) {
    return fail(Errc::InvalidArgument, "Range based operation only supported within Structures");
  }
  if (parent == nullptr || parent->kind != TypeKind::Composite) return fail(Errc::InvalidArgument, "Invalid command usage");
  const std::int64_t composite = parent->id;
  const DataTypeManager& t = types();
  if (const compat::BuiltinType* b = builtin_under(t, given); b != nullptr && b->class_name.find("Factory") != std::string_view::npos) {
    return fail(Errc::InvalidArgument, std::string(range ? "Factory data-type not allowed in structure: " : "Factory data-type not allowed in structure or union: ") +
                                           type_text(given));
  }
  const TypeSpec type = reconcile_applied_type(unit->type, given, stack);
  const compat::BuiltinType* b = builtin_under(t, type);
  const bool dynamic = b != nullptr && t.builtin_metrics(b->class_name).length < 0;
  const bool sizable = dynamic && !b->string_layout.empty();  // Dynamic.canSpecifyLength: the strings
  if (dynamic && !range) return fail(Errc::InvalidArgument, "Dynamically sized data-type not allowed: " + type_text(type));
  if (dynamic && !sizable) return fail(Errc::InvalidArgument, "Non-sizable Dynamic data-type not allowed in structure: " + type_text(type));
  const bool undefined = type.kind == TypeSpec::Kind::Stored && type.id == 0;
  if (!range) {
    if (!parent->is_union) {
      if (undefined) return clear_struct_component(composite, unit->ordinal);
      // DataTypeInstance.getDataTypeInstance(dt, -1, false): its own length; replace's name and
      // comment none.
      return replace_composite_component(composite, unit->ordinal, type, type_length(type), std::nullopt, std::nullopt);
    }
    // A union's member put in its place, its name and comment kept.
    std::optional<std::string> name, comment;
    for (const program::TypeComponent& c : parent->components) {
      if (c.ordinal == unit->ordinal) {
        name = c.name;
        comment = c.comment;
      }
    }
    if (auto r = insert_composite_component(composite, unit->ordinal, type, -1, name, comment); !r) return r;
    return delete_composite_components(composite, {unit->ordinal + 1});
  }
  // The range: the members it covers cleared, the last first; then the type over it, as many as
  // fit (a string the rest of it).
  std::vector<int> parent_path(path.begin(), path.end() - 1);
  const auto holder = model.data_unit(top, parent_path);
  if (!holder) return fail(Errc::NotFound, "Component data not found");
  const int start = static_cast<int>(unit->address.offset - holder->address.offset);
  const int last = start + *length - 1;
  if (*length <= 0 || last >= t.length(composite)) return fail(Errc::InvalidArgument, "Component data not found");
  // A type that can't be placed even once leaves the structure as it was (Ghidra's command clears
  // the range first, and keeps it cleared).
  if (!undefined) {
    const int first_size = dynamic ? *length : type_length(type);
    if (first_size < 0 || first_size > *length) return fail(Errc::InvalidArgument, "Not enough space");
  }
  const int first_ordinal = unit->ordinal;
  for (int i = ordinal_at(*parent, last); i >= first_ordinal; --i) {
    if (auto r = clear_struct_component(composite, i); !r) return r;
  }
  if (undefined) return {};
  int left = *length, index = first_ordinal, made = 0;
  while (left > 0) {
    const int size = dynamic ? left : type_length(type);
    if (size < 0 || size > left) break;
    if (auto r = replace_composite_component(composite, index, type, size, std::nullopt, std::nullopt); !r) return r;
    // The member made: as long as it came out (the store as it is mid-step).
    int got = size;
    if (auto now = view_now(composite)) {
      for (const DataType::Component& c : (*now)->components) {
        if (c.ordinal == index) got = std::max(1, c.length);
      }
    }
    left -= got;
    ++made;
    ++index;
  }
  if (made == 0) return fail(Errc::InvalidArgument, "Not enough space");
  return {};
}

}  // namespace geryon::edit
