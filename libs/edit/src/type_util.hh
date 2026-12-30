#pragma once

// What Java's DataTypeImpl kinds, their DB counterparts and the resolver share of a type graph:
// names and paths as getName and getPathName make them, zero-length tests, and the binary search
// of a composite's components by offset (CompositeInternal.OffsetComparator).

#include <map>
#include <string>
#include <vector>

#include "geryon/edit/data_type.hh"

namespace geryon::edit::detail {

inline bool is_pointer_or_array(const DataType& t) { return t.kind == DataType::Kind::Pointer || t.kind == DataType::Kind::Array; }

/// DataTypeComponent.usesZeroLengthComponent: a zero-length array, or a zero-length type that's
/// defined (one not yet defined is taken to be going to have a length).
inline bool uses_zero_length(const DataType& t) {
  if (!t.zero_length()) return false;
  const DataType* base = &t;
  for (int i = 0; base->kind == DataType::Kind::Typedef && base->target != nullptr && i < 64; ++i) base = base->target.get();
  if (base->kind == DataType::Kind::Array) return true;
  return !base->not_yet_defined;
}

/// DataTypeUtilities.getBaseDataType: through pointers and arrays.
inline const DataType* base_of(const DataType& t) {
  const DataType* at = &t;
  for (int depth = 0; at != nullptr && is_pointer_or_array(*at) && depth < 64; ++depth) at = at->target.get();
  return at;
}

/// java_name: DataType.getName, a pointer's and an array's made from what they hold.
inline std::string java_name(const DataType* t, int depth = 0);

inline std::string array_name(const DataType& t, int depth) {
  std::string dims;
  const DataType* a = &t;
  int element_length = t.length;
  for (int i = 0; a != nullptr && a->kind == DataType::Kind::Array && i < 64; ++i) {
    dims += "[" + std::to_string(a->count) + "]";
    element_length = a->length;
    if (a->target == nullptr || a->target->kind != DataType::Kind::Array) {
      std::string base = java_name(a->target.get(), depth + 1);
      const bool dynamic = a->target != nullptr && a->target->kind == DataType::Kind::BuiltIn && a->target->builtin != nullptr && a->target->length == -2;
      if (dynamic) base += " {" + std::to_string(element_length) + "} ";
      return base + dims;
    }
    a = a->target.get();
  }
  return "?";
}

inline std::string java_name(const DataType* t, int depth) {
  if (t == nullptr || depth > 64) return "undefined";
  switch (t->kind) {
    case DataType::Kind::Default: return "undefined";
    case DataType::Kind::Pointer: {
      const std::string bits = t->length > 0 ? std::to_string(8 * t->length) : std::string();
      if (t->target == nullptr) return "pointer" + bits;
      return java_name(t->target.get(), depth + 1) + " *" + bits;
    }
    case DataType::Kind::Array: return array_name(*t, depth);
    case DataType::Kind::BitField: return (t->target == nullptr ? std::string("int") : java_name(t->target.get(), depth + 1)) + ":" + std::to_string(t->bit_size);
    default: return t->name;
  }
}

/// getCategoryPath: a stored pointer's or array's own (PointerDB's); a new one's what it holds' (a
/// PointerDataType takes its referenced type's at construction).
inline const std::vector<std::string>& category_of_type(const DataType& t) {
  static const std::vector<std::string> root;
  const DataType* at = &t;
  for (int depth = 0; at != nullptr && is_pointer_or_array(*at) && depth < 64; ++depth) {
    if (at->own_category) return at->category;
    at = at->target.get();
  }
  if (at == nullptr || at->kind == DataType::Kind::Default || at->kind == DataType::Kind::BitField) return root;
  return at->category;
}

/// DataType.clone(dtm) for another manager, or none: a copy holding clones of what it holds. A
/// pointer is a new PointerDataType of what it points to (which isn't cloned), in that one's
/// category; an array is in its cloned element's; a built-in and the default type are themselves.
/// `memo` keeps each type's clone, so one held twice is cloned once.
[[nodiscard]] DataTypePtr cloned(const DataTypePtr& t, std::map<const DataType*, DataTypePtr>& memo);
/// Whether setCategoryPath moves it: a composite, an enum, a function definition or a typedef
/// (GenericDataType, TypedefDataType); for the rest it's not applicable.
inline bool takes_category(const DataType& t) {
  return t.kind == DataType::Kind::Structure || t.kind == DataType::Kind::Union || t.kind == DataType::Kind::Enum || t.kind == DataType::Kind::Function ||
         t.kind == DataType::Kind::Typedef;
}

inline std::string path_of(const DataType& t) {
  std::string out;
  for (const std::string& part : category_of_type(t)) out += "/" + part;
  return out + "/" + java_name(&t);
}

using Component = DataType::Component;

/// DataTypeComponentDB.containsOffset and getEndOffset.
inline bool contains(const Component& c, int offset) { return offset == c.offset || (offset > c.offset && offset < c.offset + c.length); }
inline int end_offset(const Component& c) { return c.length == 0 ? c.offset : c.offset + c.length - 1; }

/// Collections.binarySearch of the defined components with CompositeInternal.OffsetComparator.
inline int search(const std::vector<Component>& components, int offset) {
  int low = 0, high = static_cast<int>(components.size()) - 1;
  while (low <= high) {
    const int mid = static_cast<int>(static_cast<unsigned>(low + high) >> 1);
    const Component& c = components[static_cast<std::size_t>(mid)];
    const int cmp = offset < c.offset ? 1 : offset > end_offset(c) ? -1 : 0;
    if (cmp < 0) {
      low = mid + 1;
    } else if (cmp > 0) {
      high = mid - 1;
    } else {
      return mid;
    }
  }
  return -(low + 1);
}

/// Collections.binarySearch of the defined components with CompositeInternal.OrdinalComparator.
inline int search_ordinal(const std::vector<Component>& components, int ordinal) {
  int low = 0, high = static_cast<int>(components.size()) - 1;
  while (low <= high) {
    const int mid = static_cast<int>(static_cast<unsigned>(low + high) >> 1);
    const int at = components[static_cast<std::size_t>(mid)].ordinal;
    if (at < ordinal) {
      low = mid + 1;
    } else if (at > ordinal) {
      high = mid - 1;
    } else {
      return mid;
    }
  }
  return -(low + 1);
}

/// advanceToLastComponentContainingOffset.
inline int last_containing(const std::vector<Component>& components, int index, int offset) {
  while (index < static_cast<int>(components.size()) - 1 && contains(components[static_cast<std::size_t>(index + 1)], offset)) ++index;
  return index;
}

/// backupToFirstComponentContainingOffset.
inline int first_containing(const std::vector<Component>& components, int index, int offset) {
  while (index != 0 && contains(components[static_cast<std::size_t>(index - 1)], offset)) --index;
  return index;
}

}  // namespace geryon::edit::detail
