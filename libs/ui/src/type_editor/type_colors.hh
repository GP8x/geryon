#pragma once

// The color a type is shown in, by its kind: a theme token of the [types] section.

#include <cstdint>
#include <string_view>

#include "geryon/program/data_types.hh"

namespace geryon::ui {

/// The kind a type's color is, its theme token.
inline std::string_view kind_token(const program::DataTypeManager& types, std::int64_t id) {
  using program::TypeKind;
  if (id == 0) return "types.undefined";
  if (types.bitfield(id)) return "types.bitfield";
  const program::DataTypeRecord* r = types.find(id);
  if (r == nullptr) return "types.other";
  switch (r->kind) {
    case TypeKind::Composite: return r->is_union ? "types.union" : "types.structure";
    case TypeKind::Enum: return "types.enum";
    case TypeKind::Pointer: return "types.pointer";
    case TypeKind::Array: return "types.array";
    case TypeKind::Typedef: return "types.typedef";
    case TypeKind::FunctionDef: return "types.function";
    case TypeKind::Builtin: {
      if (r->builtin == nullptr) return "types.other";
      const std::string_view c = r->builtin->class_name;
      if (c.find("Undefined") != std::string_view::npos) return "types.undefined";
      if (c.find("String") != std::string_view::npos || c.find("Unicode") != std::string_view::npos) return "types.string";
      if (c.find("Char") != std::string_view::npos) return "types.character";
      if (c.find("Float") != std::string_view::npos || c.find("Double") != std::string_view::npos) return "types.float";
      if (c.find("Pointer") != std::string_view::npos) return "types.pointer";
      const std::string_view repr = r->builtin->repr;
      if (repr.find("Integer") != std::string_view::npos || c.find("Integer") != std::string_view::npos || c.find("Byte") != std::string_view::npos ||
          c.find("Word") != std::string_view::npos || c.find("Long") != std::string_view::npos || c.find("Short") != std::string_view::npos) {
        return "types.integer";
      }
      return "types.other";
    }
    default: return "types.other";
  }
}

}  // namespace geryon::ui
