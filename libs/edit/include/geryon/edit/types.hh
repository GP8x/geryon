#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/compat/compat.hh"
#include "geryon/program/functions.hh"

namespace geryon::edit {

/// A data type to give something: one the program holds, a built-in it may not hold yet, or a
/// pointer or array of another. resolve_type() makes the records it needs, as Ghidra's
/// DataTypeManager.resolve does (kept to the program's types and the built-ins).
struct DefinedType;
struct TypeSpec {
  enum class Kind : std::uint8_t { Stored, Builtin, Pointer, Array, Defined };
  Kind kind = Kind::Stored;
  std::int64_t id = 0;                           ///< Stored: 0 is "undefined"
  const compat::BuiltinType* builtin = nullptr;  ///< Builtin
  std::shared_ptr<const TypeSpec> target;        ///< Pointer, Array; a pointer may have none
  std::shared_ptr<const DefinedType> defined;    ///< Defined
  int count = 0;                                 ///< Array: elements; Pointer: an explicit length, or 0

  [[nodiscard]] static TypeSpec stored(std::int64_t id);
  [[nodiscard]] static TypeSpec of(const compat::BuiltinType& builtin);
  [[nodiscard]] static TypeSpec pointer(TypeSpec target, int length = 0);
  [[nodiscard]] static TypeSpec array(TypeSpec element, int count);
  [[nodiscard]] static TypeSpec of(DefinedType type);
};

/// A named type that may not be in the program yet: resolve_type finds it where it would go, or
/// makes it, or makes it with a .conflict name if something else has that place.
struct DefinedType {
  enum class What : std::uint8_t { Structure, Union, Enum, Typedef, Function };
  What what = What::Structure;
  std::vector<std::string> category;  ///< from the root
  std::string name, description;
  int length = 0;                 ///< Enum
  std::optional<TypeSpec> target;  ///< Typedef: its base; Function: its return. None is undefined.
  std::vector<TypeSpec> parameters;  ///< Function
  /// Function: the rest of a FunctionDefinitionDataType, compared whole when resolved.
  struct Signature {
    std::vector<std::string> names;  ///< by parameter; "" for none
    bool varargs = false, noreturn = false;
    std::string convention = "unknown";
  };
  Signature signature;
  int packing = -1;  ///< Structure, Union: < 0 not packed, 0 default packing
};

/// A structure's or union's component, as StructureDataType.add takes it.
struct TypeMember {
  TypeSpec type;
  int length = 0;  ///< a dynamic type's (a string's); 0 for a fixed type, which has its own
  std::optional<int> offset;  ///< a structure's: where it goes, at or past the end; none appends
  std::string name, comment;  ///< empty for none
  std::optional<int> bits;    ///< a bit-field of `type` (addBitField), its declared size
};

struct EnumMember {
  std::string name;
  std::int64_t value = 0;
  std::string comment;  ///< empty for none
};

/// A whole type to resolve (DataTypeManager.resolve of a StructureDataType, UnionDataType,
/// EnumDataType or TypedefDataType, with the default conflict handler). Structures and unions
/// are laid out as written (no packing).
struct TypeDefinition {
  DefinedType::What what = DefinedType::What::Structure;  ///< Structure, Union, Enum or Typedef
  std::vector<std::string> category;  ///< from the root
  std::string name, description;
  int length = 0;  ///< Structure: undefined bytes before the first member; Enum: its size
  std::vector<TypeMember> members;  ///< Structure, Union
  std::vector<EnumMember> values;   ///< Enum
  std::optional<TypeSpec> target;   ///< Typedef: its base
  bool auto_named = false;          ///< Typedef: named from its base and settings (a PointerTypedef's)
  int pointer_type = 0;               ///< Typedef: PointerTypeSettingsDefinition's (1 image-base-relative), 0 for none
  std::int64_t offset_mask = -1;      ///< Typedef: OffsetMaskSettingsDefinition's, -1 for none
  std::int64_t component_offset = 0;  ///< Typedef: ComponentOffsetSettingsDefinition's, 0 for none
  int packing = -1;                   ///< Structure: < 0 not packed, 0 default packing, > 0 an explicit pack value
};

/// DataUtilities.ClearDataMode: what creating data may clear out of its way. Space is
/// CHECK_FOR_SPACE: only the unit at the address, once the rest is known to be free.
enum class ClearData : std::uint8_t { None, Space, Single, Undefined, Default, All };

/// A variable to make or to replace one with (Variable).
struct NewVariable {
  std::string name;
  std::optional<TypeSpec> type;  ///< none: undefined, sized from the storage
  program::VariableStorage storage;
  int first_use = 0;
  std::optional<std::string> comment;
  int source = -1;  ///< a SourceType storage id; -1 is what the call was given
};

/// A parameter or the return as the function editor holds it (ParamInfo).
struct EditedVariable {
  std::string name;  ///< empty: the default name
  TypeSpec type;     ///< the formal type
  program::VariableStorage storage;  ///< what custom storage gives it
  bool automatic = false;  ///< an auto-parameter, which shows but can't be changed
};

/// What Edit Function holds (FunctionData): a function's signature and how it's called, changed
/// freely and applied as one.
struct FunctionEdit {
  std::string name;
  std::int64_t parent = 0;  ///< the namespace
  std::vector<std::string> new_namespace;  ///< a path made on applying, from the global namespace
  std::string convention;
  bool custom_storage = false, varargs = false, is_inline = false, noreturn = false;
  std::optional<std::string> call_fixup;
  EditedVariable result;
  std::vector<EditedVariable> params;  ///< the auto-parameters first
};

/// Function.FunctionUpdateType.
enum class FunctionUpdate : std::uint8_t { DynamicFormalParams, DynamicAllParams, CustomStorage };

}  // namespace geryon::edit
