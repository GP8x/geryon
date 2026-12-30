#pragma once

// Data types outside the program, as DataTypeManager.resolve is given them (DataTypeImpl and its
// kinds): ones being made (DWARF's, PDB's) or an archive's. Types refer to each other by pointer,
// so a structure can hold a pointer to itself.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"

namespace geryon::decomp {
struct HighType;
}
namespace geryon::program {
class DataTypeManager;
class FunctionManager;
class SymbolTable;
struct Function;
struct VarType;
}

namespace geryon::edit {

/// ArchiveType, by its ordinal.
enum class ArchiveKind : std::uint8_t { BuiltIn = 0, File = 1, Project = 2, Program = 3, Temporary = 4 };

/// SourceArchive: where a type came from.
struct SourceArchive {
  std::int64_t id = 0;  ///< its UniversalID
  std::string name;
  ArchiveKind kind = ArchiveKind::File;
  std::optional<std::string> domain_file_id;
  std::int64_t last_sync = 0;
  bool dirty = false;
};

/// The DataTypeConflictHandler resolve goes by.
enum class ConflictHandler : std::uint8_t {
  Default,              ///< DEFAULT_HANDLER: rename and add
  Replace,              ///< REPLACE_HANDLER: replace the existing type
  Keep,                 ///< KEEP_HANDLER: use the existing type
  ReplaceEmptyStructs,  ///< REPLACE_EMPTY_STRUCTS_OR_RENAME_AND_ADD_HANDLER
  Dwarf,                ///< DWARFDataTypeConflictHandler.INSTANCE
};

/// What an edit of a stored composite tells the types that hold it: of a new size, whatever it is
/// (notifySizeChanged), of a new size or alignment only where there is one (repack(false, true)),
/// or nothing (dataTypeChanged alone).
enum class SizeNotice : std::uint8_t { Always, IfChanged, None };

struct DataType;
using DataTypePtr = std::shared_ptr<DataType>;

struct DataType {
  enum class Kind : std::uint8_t { Default, BuiltIn, Pointer, Array, Typedef, Enum, Structure, Union, Function, BitField };

  struct EnumValue {
    std::string name;
    std::int64_t value = 0;
    std::optional<std::string> comment;
  };
  /// A defined component (DataTypeComponent), in ordinal order.
  struct Component {
    DataTypePtr type;
    int offset = 0;  ///< a structure's; 0 in a union
    int ordinal = 0;
    int length = 0;
    std::optional<std::string> name, comment;
    /// The stored record it was read from, 0 for one an edit made: a DB object's edit keeps the
    /// records of the members it leaves, and with them their default settings.
    std::int64_t key = 0;
  };
  struct Parameter {
    DataTypePtr type;  ///< none for the default (undefined)
    std::optional<std::string> name, comment;
    int length = -1;  ///< ParameterDefinition.getLength as its manager measures it; -1 for its type's here
  };

  Kind kind = Kind::Default;
  std::string name;
  std::vector<std::string> category;  ///< from the root
  std::optional<SourceArchive> source;  ///< none: made here, with no source
  std::int64_t universal_id = 0;        ///< 0 for none
  std::int64_t last_change = 0, last_change_in_source = 0;  ///< what one made here sets to the time it was made (DataTypeImpl)
  std::optional<std::string> description;
  /// A type the program already has, given as itself (contains(dataType)): resolve gives it back.
  std::optional<std::int64_t> program_id;
  /// getLength as its own manager measured it (an archive's, under its data organization); none
  /// for one measured here.
  std::optional<int> measured;
  /// Made in the program's own manager (TypeMaker): clone(dtm) of it is itself, so a function
  /// definition's parameters and a composite's components are this very type.
  bool managed = false;

  const compat::BuiltinType* builtin = nullptr;  ///< BuiltIn
  /// Pointer: what it points to (none: to nothing, void *); Array: the element; Typedef: the base;
  /// Function: the return (none: undefined); BitField: the base.
  DataTypePtr target;
  int length = -1;  ///< Pointer: -1 for the language's size; Array: the element's (-1 unless dynamic); Enum: its size; Structure: not packed, its length
  int count = 0;    ///< Array: elements
  /// Pointer, Array: `category` is its own, a stored one's (PointerDB.getCategoryPath); otherwise
  /// it's what it holds' (a new PointerDataType's).
  bool own_category = false;

  // Typedef: its flags and default settings (TypedefDBAdapter, POINTER_TYPEDEF_SETTINGS_DEFS).
  bool auto_named = false;
  int pointer_type = 0;
  std::int64_t offset_mask = -1;
  std::int64_t component_offset = 0;
  /// Typedef: its default settings as stored, by name, a long or a string each: what
  /// copyTypeDefSettings copies whole (an explicit default and the address space and offset shift
  /// among them). Empty for one made here, which has the fields above.
  std::vector<std::pair<std::string, std::variant<std::int64_t, std::string>>> settings;

  std::vector<EnumValue> values;  ///< Enum, in getNames' order

  // Structure, Union.
  int packing = -1;       ///< getStoredPackingValue: < 0 none, 0 default, > 0 explicit
  int min_alignment = 0;  ///< getStoredMinimumAlignment: 0 default, -1 machine, > 0 explicit
  bool not_yet_defined = false;  ///< isNotYetDefined: no components (undefined bytes count) and not packed
  bool empty = false;            ///< isZeroLength: a stored length of 0
  int alignment = 1;             ///< getAlignment, as its own manager measured it
  int num_components = 0;        ///< getNumComponents, undefined bytes included where not packed
  std::vector<Component> components;

  // Function.
  std::vector<Parameter> parameters;
  bool varargs = false, noreturn = false;
  std::string convention = "unknown";

  // BitField: bits of its storage (BitFieldDataType).
  int bit_size = 0, bit_offset = 0, storage_size = 0;

  [[nodiscard]] bool is_composite() const { return kind == Kind::Structure || kind == Kind::Union; }
  /// isZeroLength: an empty composite, or no elements.
  [[nodiscard]] bool zero_length() const;
  /// getPathName.
  [[nodiscard]] std::string path() const;
};

/// An archive's type as resolve takes it (a DataTypeDB of a FileDataTypeManager): what it holds,
/// its source archive the archive itself for its own types, the types it refers to made too.
/// `made` keeps them by id, so each is made once and a type can refer to itself.
[[nodiscard]] Result<DataTypePtr> archive_type(const program::DataTypeManager& archive, std::int64_t id, std::map<std::int64_t, DataTypePtr>& made);
/// What archive_type made, let go: each type's links cut (a recursive type's shared pointers would
/// keep its graph alive) and the map emptied.
void release_archive_types(std::map<std::int64_t, DataTypePtr>& made);

/// DataType.clone(dtm) of another manager's type: a copy holding clones of what it holds, a
/// pointer in its target's category (what DataPlugin's createData resolves of a type from another
/// archive).
[[nodiscard]] DataTypePtr cloned_type(const DataTypePtr& type);
/// As cloned_type, the types in `kept` held as they are wherever they're held (a type editor's
/// copy holding its own composite for the original's).
[[nodiscard]] DataTypePtr cloned_type(const DataTypePtr& type, const std::vector<DataTypePtr>& kept);

/// A program's function, where CaptureFunctionDataTypesCmd reads it from.
struct CaptureSource {
  const compat::Profile& profile;
  const program::SymbolTable& symbols;
  const program::FunctionManager& functions;
  const program::DataTypeManager& types;
};
/// What CaptureFunctionDataTypesCmd makes of a function, new FunctionDefinitionDataType(category,
/// name, function.getSignature(true)): its formal signature (the auto-parameters left out) with
/// `comment` (Function.getComment, its plate comment), its parameters' names and comments, its
/// convention by name, varargs and noreturn; an identity of its own and no source. The types it
/// refers to are the program's, as archive_type makes them (kept in `made`), and each parameter's
/// length is what Ghidra's detached copy of its type measures (clone(null): the built-ins and
/// pointers under the default data organization).
[[nodiscard]] Result<DataTypePtr> captured_signature(const CaptureSource& source, const program::Function& function, const std::optional<std::string>& comment,
                                                     const std::vector<std::string>& category, std::map<std::int64_t, DataTypePtr>& made);


/// A variable's type as the program it belongs to has it, as another manager's type (the
/// Variable.getDataType that Function Comparison's applies take across): a stored type as
/// archive_type makes it (none for DataType.DEFAULT), an undefined, void or pointer as the
/// program's VarType says, the types it refers to kept in `made`.
[[nodiscard]] Result<DataTypePtr> variable_type(const CaptureSource& source, const program::VarType& type, std::map<std::int64_t, DataTypePtr>& made);

/// Another program's type as high_type_path names it, read back: the stored type at that path
/// (DataType.getPathName: "/category/name", a stored pointer's or array's too), else a pointer
/// ("… *", or "… *32" of 4 bytes) or an array ("…[n]") of the type before it, or the built-in of
/// that name ("/int"); "/undefined" is DataType.DEFAULT (of the Default kind).
[[nodiscard]] Result<DataTypePtr> path_type(const CaptureSource& source, std::string_view path, std::map<std::int64_t, DataTypePtr>& made);
/// The path of a type the decompiler gives, in the program it came from: what PcodeDataTypeManager
/// .decodeDataType makes of it (a stored type by its id, a built-in by its name, undefined bytes of
/// a size it made up, a new pointer or array of another), as path_type reads it back.
[[nodiscard]] std::string high_type_path(const compat::Profile& profile, const program::DataTypeManager& types, bool java_names, const decomp::HighType& type);
}  // namespace geryon::edit
