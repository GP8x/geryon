#pragma once

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/compat/compat.hh"
#include "geryon/program/data_types.hh"

// The data types CParser works with: the program's own, the built-ins, and what a
// declaration makes up. Each Type is one Java object: the parser compares some by identity.
namespace geryon::edit::cparser {

struct Function;
struct Type;
using TypeRef = std::shared_ptr<Type>;

struct Type {
  enum class Kind : std::uint8_t {
    Default,    ///< DataType.DEFAULT, "undefined"
    Builtin,    ///< a BuiltInDataType
    Stored,     ///< one of the program's
    Pointer,    ///< PointerDataType: of `target`, or of nothing
    Array,      ///< ArrayDataType of `target`
    Structure,  ///< StructureDataType: an empty, packed placeholder named `name`
    Union,      ///< UnionDataType: likewise
    Enum,       ///< EnumDataType of `length` bytes and no values
    Function,   ///< FunctionDefinitionDataType
  };
  Kind kind = Kind::Default;
  const compat::BuiltinType* builtin = nullptr;  ///< Builtin
  /// Builtin: cloned into the program's manager, so sized by its data organization; else the
  /// built-in manager's own, sized by the default organization.
  bool cloned = false;
  std::int64_t id = 0;   ///< Stored
  TypeRef target;        ///< Pointer, Array
  int count = 0;         ///< Array: elements
  int element_length = 0;  ///< Array
  std::string name;      ///< Structure, Union, Enum
  int length = 0;        ///< Enum
  std::shared_ptr<Function> function;  ///< Function

  Type() = default;
  Type(const Type&) = delete;
  Type& operator=(const Type&) = delete;
  /// Takes apart what only it holds a node at a time: a chain of any length goes without recursing.
  ~Type();
};

struct Argument {
  std::string name;  ///< "" for none
  TypeRef type;      ///< validated: never null
};

/// A FunctionDefinitionDataType, as ApplyFunctionSignatureCmd reads one.
struct Function {
  std::string name;
  std::vector<std::string> category{"functions"};
  TypeRef result;  ///< null until set; validated: DataType.DEFAULT for none
  std::vector<Argument> arguments;
  bool varargs = false;
  bool noreturn = false;
  std::string convention = "unknown";
};

/// What the parser reads of the program: its types (ProgramDataTypeManager), the built-in
/// manager's, and the calling conventions it knows.
struct Environment {
  const program::DataTypeManager* types = nullptr;
  std::span<const compat::BuiltinType> builtins;
  std::optional<std::size_t> builtin_organization;  ///< DataOrganizationImpl.getDefaultOrganization()'s index
  /// DataTypeManager.getKnownCallingConventionNames contains it.
  std::function<bool(std::string_view)> knows_convention;
};

/// Why a declaration isn't taken: one Ghidra rejects (a ParseException or a Java exception, all
/// "Unable to parse function definition"), or one outside the prototype subset.
struct Rejected {
  bool unsupported = false;
  std::string why;
};

[[nodiscard]] TypeRef make(Type::Kind kind);
[[nodiscard]] TypeRef stored(std::int64_t id);
[[nodiscard]] TypeRef builtin(const compat::BuiltinType& b, bool cloned);
[[nodiscard]] TypeRef pointer_to(TypeRef target);
[[nodiscard]] TypeRef default_type();

/// The built-in of a Java class (ghidra.program.model.data.<simple name>).
[[nodiscard]] const compat::BuiltinType* builtin_class(const Environment& env, std::string_view simple_name);

// What Java's instanceof and getters say of a type.
[[nodiscard]] bool is_function(const Environment& env, const TypeRef& t);
[[nodiscard]] bool is_typedef(const Environment& env, const TypeRef& t);
[[nodiscard]] bool is_pointer(const Environment& env, const TypeRef& t);
[[nodiscard]] bool is_array(const Environment& env, const TypeRef& t);
[[nodiscard]] bool is_void(const Environment& env, const TypeRef& t);
[[nodiscard]] bool is_composite(const Environment& env, const TypeRef& t);
[[nodiscard]] bool is_enum(const Environment& env, const TypeRef& t);
/// A Dynamic or FactoryDataType: a built-in with no fixed length.
[[nodiscard]] bool is_dynamic(const Environment& env, const TypeRef& t);
/// AbstractIntegerDataType, and whether it's signed.
[[nodiscard]] bool is_integer(const TypeRef& t);
[[nodiscard]] bool is_signed(const Environment& env, const TypeRef& t);
/// TypeDef.getDataType, and getBaseDataType (through every typedef).
[[nodiscard]] TypeRef typedef_target(const Environment& env, const TypeRef& t);
[[nodiscard]] TypeRef typedef_base(const Environment& env, const TypeRef& t);
/// Pointer.getDataType, Array.getDataType; Array.getNumElements.
[[nodiscard]] TypeRef element(const Environment& env, const TypeRef& t);
[[nodiscard]] int elements(const Environment& env, const TypeRef& t);
[[nodiscard]] int length(const Environment& env, const TypeRef& t);
[[nodiscard]] int aligned_length(const Environment& env, const TypeRef& t);
[[nodiscard]] std::string name(const Environment& env, const TypeRef& t);
/// How deep a type nests: 0 for one that holds none, else one more than the deepest it holds (a
/// pointer's or array's target, a function's return and parameters), a type met again below
/// itself counting as one that holds none; and whether any is. Worked out without recursing.
struct Nesting {
  int depth = 0;
  bool holds_itself = false;
};
[[nodiscard]] Nesting nesting(const TypeRef& t);
/// Every type `from` is or holds, however deep.
[[nodiscard]] std::set<const Type*> reachable(const TypeRef& from);
/// DataType.clone(the program's manager): a built-in becomes the program's, and an array of one
/// is made again over the cloned element; the rest are theirs.
[[nodiscard]] TypeRef clone(const Environment& env, const TypeRef& t);
/// getOppositeSignednessDataType, cloned into the same manager.
[[nodiscard]] TypeRef opposite_signedness(const Environment& env, const TypeRef& t);

/// DataTypeManagerDB.getSortedDataTypes on the program's manager: every type of every category
/// by DataTypeComparator, sorted once for the lookups that follow.
class SortedTypes {
 public:
  explicit SortedTypes(const Environment& env);
  /// findDataTypes(name): from where a root typedef of the name (no .conflict) would go, while
  /// names match without .conflict.
  [[nodiscard]] std::vector<std::int64_t> find(std::string_view name) const;

 private:
  struct Entry {
    std::string name, plain, category;  ///< plain: the name without .conflict
    int conflict = -1;
    const program::DataTypeRecord* type = nullptr;
  };
  std::vector<Entry> sorted_;
};
/// BuiltInDataTypeManager.findDataTypes(name)'s first: "undefined" is DataType.DEFAULT.
[[nodiscard]] TypeRef find_builtin(const Environment& env, std::string_view name);

/// DataTypeUtilities.equalsIgnoreConflict: the names without .conflict, their pointer and array
/// decorations (" *", " *32", "[n]") kept.
[[nodiscard]] bool equals_ignore_conflict(std::string_view a, std::string_view b);
/// a.isEquivalent(b), where a is the program's (a DataTypeDB) or the parser's: false where they
/// nest too deeply to follow or take too long to compare.
[[nodiscard]] bool equivalent(const Environment& env, const TypeRef& a, const TypeRef& b);
/// The same, or why not: they nest too deeply to follow (where Java runs out of stack), or the
/// comparison goes on past a limit (where Java's takes its time over every order of a definition's
/// pointers to itself).
[[nodiscard]] std::expected<bool, std::string> equivalent_within_depth(const Environment& env, const TypeRef& a, const TypeRef& b);
/// DataTypeUtilities.isSameOrEquivalentDataType.
[[nodiscard]] bool same_or_equivalent(const Environment& env, const TypeRef& a, const TypeRef& b);

/// VariableUtilities.checkDataType(dt, voidOK, -1, the program's manager): the type a parameter or
/// a return takes, or why not (an IllegalArgumentException).
[[nodiscard]] std::optional<TypeRef> check_type(const Environment& env, const TypeRef& t, bool void_ok, std::string& why);

}  // namespace geryon::edit::cparser
