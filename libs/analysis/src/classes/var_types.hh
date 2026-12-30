#pragma once

// A function's variable's type as a data type of the type maker's (Variable.getDataType): what
// the class recovery's header export and vtable sync read signatures with.

#include "geryon/edit/data_type.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/functions.hh"

namespace geryon::analysis::classes {

/// None for the default (undefined) type.
inline edit::DataTypePtr var_type_of(edit::TypeMaker& tm, const program::VarType& t) {
  switch (t.kind) {
    case program::VarType::Kind::Stored: {
      if (t.id == 0) return nullptr;
      auto s = tm.stored(t.id);
      return s ? *s : nullptr;
    }
    case program::VarType::Kind::Undefined: {
      auto u = tm.undefined(t.size);
      return u ? *u : nullptr;
    }
    case program::VarType::Kind::Pointer: {
      const edit::DataTypePtr target = t.target != nullptr ? var_type_of(tm, *t.target) : nullptr;
      auto p = tm.pointer(target, t.size > 0 ? t.size : -1);
      return p ? *p : nullptr;
    }
    case program::VarType::Kind::Void: return tm.builtin("ghidra.program.model.data.VoidDataType");
    case program::VarType::Kind::Placeholder: {
      // A class's `this` structure not in the program: a plain pointer.
      auto p = tm.pointer(nullptr);
      return p ? *p : nullptr;
    }
  }
  return nullptr;
}

}  // namespace geryon::analysis::classes
