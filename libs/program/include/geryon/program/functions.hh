#pragma once

#include <cstdint>
#include <list>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <set>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::db {
struct Changes;
struct Record;
}

namespace geryon::program {

class CallingConventions;
class DataTypeManager;
class Program;
class PrototypeModel;
class RegisterModel;
class SymbolTable;
struct Symbol;

struct Varnode {
  Address address;
  int size = 0;
};

/// VariableStorage: a list of varnodes, or one of Ghidra's special storages. Dynamic
/// storage (assigned by a prototype model) may be an auto-parameter's or forced indirect.
struct VariableStorage {
  enum class Kind { Varnodes, Unassigned, Void, Bad };
  enum class Auto { None, This, ReturnStoragePtr };
  Kind kind = Kind::Unassigned;
  std::vector<Varnode> varnodes;
  Auto auto_param = Auto::None;
  bool forced_indirect = false;

  [[nodiscard]] int size() const;
  [[nodiscard]] bool is_stack() const;  ///< one varnode, on the stack
  [[nodiscard]] bool is_hash() const;
  [[nodiscard]] std::optional<std::int64_t> stack_offset() const;  ///< first, else last varnode's
};

/// VariableStorage.deserialize: "<UNASSIGNED>", "<VOID>", "<BAD>" or "addr:size,…" with
/// addresses as Address.toString(true) writes them ("Stack[-0x10]", "register:00000008").
[[nodiscard]] VariableStorage parse_storage(std::string_view text, const AddressFactory& factory);
/// SymbolUtilities.getDefaultLocalName.
[[nodiscard]] std::string default_local_name(const Program& program, const VariableStorage& storage, int first_use);
/// SymbolUtilities.isDefaultParameterName and isDefaultLocalName.
[[nodiscard]] bool is_default_parameter_name(std::string_view name);
[[nodiscard]] bool is_default_local_name(const Program& program, std::string_view name, const VariableStorage& storage);
/// Storage as a person writes it, as storage_string shows it: `x0`, `x0:4`, `Stack[-0x10]:8`,
/// joined by commas. A register's size is its own unless given.
[[nodiscard]] Result<VariableStorage> parse_storage_text(const Program& program, std::string_view text);
/// VariableStorage.getSerializationString, what parse_storage reads back.
[[nodiscard]] std::string serialize_storage(const VariableStorage& storage);
/// VariableStorage.toString: each varnode as its register's name, else its address.
[[nodiscard]] std::string storage_string(const VariableStorage& s, const RegisterModel& registers);

/// A variable's data type as Ghidra's variable code sees it: a stored type, or one it makes
/// up (undefinedN, void, a pointer to another, an empty placeholder class structure).
struct VarType {
  enum class Kind { Stored, Undefined, Void, Pointer, Placeholder };
  Kind kind = Kind::Stored;
  std::int64_t id = 0;  ///< Stored: the type (0 is "undefined")
  int size = 0;         ///< Undefined: its length; Pointer: an explicit length (0: the default)
  std::shared_ptr<const VarType> target;  ///< Pointer: what it points to (none: "pointer")
  int metatype = -1;  ///< Undefined: what it's standing in for, if that's a type too new to read
  int aligned = -1;   ///< Undefined: its aligned length, the same way
  bool zero_length = false;  ///< Undefined: likewise, standing in for a zero-length type (an empty composite)
  std::string category, name;             ///< Placeholder: where it would be, and its name

  [[nodiscard]] static VarType stored(std::int64_t id);
  /// Undefined.getUndefinedDataType: undefined1..8, an undefined1 array beyond, the default
  /// type below one byte.
  [[nodiscard]] static VarType undefined(int size);
  [[nodiscard]] static VarType void_type();
  /// DataTypeManager.getPointer(target[, size]).
  [[nodiscard]] static VarType pointer(VarType target, int size = 0);
  [[nodiscard]] static VarType pointer_to_nothing();
  [[nodiscard]] static VarType placeholder(std::string category, std::string name);
  [[nodiscard]] bool is_void() const { return kind == Kind::Void; }
  /// The same type (Java's reference equality on resolved types).
  [[nodiscard]] bool same(const VarType& o) const;
};
/// VoidDataType.isVoidDataType for a stored type (through typedefs).
[[nodiscard]] bool is_void_type(const DataTypeManager& types, std::int64_t id);
[[nodiscard]] std::string var_type_path(const DataTypeManager& types, const VarType& t);
[[nodiscard]] std::string var_type_display(const DataTypeManager& types, const VarType& t);
/// DataType.getName (a pointer keeps an explicit size).
[[nodiscard]] std::string var_type_name(const DataTypeManager& types, const VarType& t);

struct Variable {
  std::int64_t symbol = 0;  ///< 0 for auto-parameters and the return
  std::string name;
  VarType type;
  VariableStorage storage;
  int first_use = 0;
  int ordinal = 0;
  int source = 0;  ///< SourceType storage id
};

/// Program.getPreferredRootNamespaceCategoryPath as a category path prefix: "" for the root, none
/// when the option is blank or not a category path (ProgramDB ignores it then).
[[nodiscard]] std::optional<std::string> preferred_root_category(const Program& program);
/// The same of the option's stored text.
[[nodiscard]] std::optional<std::string> preferred_root_category_of(std::string text);

/// Sorts local variables as VariableUtilities.compare does (FunctionDB's locals order).
void sort_locals(std::vector<Variable>& locals);

/// A function (FunctionDB) as stored: Function Data, its body (SCOPE ADDRESSES), tags,
/// thunk link and its symbol-based variables.
struct Function {
  const Symbol* symbol = nullptr;
  /// Its Function Data record's key, its symbol's id: what the manager finds it by while a change
  /// that removes its symbol is still being taken up.
  std::int64_t id = 0;
  Address entry;
  bool external = false;
  std::int64_t return_type = 0;
  int purge = 0;
  int return_offset = 0;
  int local_size = 0;
  int flags = 0;
  int convention = 0;  ///< calling convention id
  std::optional<std::string> return_storage;
  std::optional<std::int64_t> thunked;  ///< the thunked function's symbol id
  std::vector<std::pair<Address, Address>> body;
  std::vector<std::string> tags;  ///< sorted
  std::vector<Variable> params;   ///< symbol-based, by stored ordinal (with dynamic storage)
  std::vector<Variable> locals;
  std::optional<std::string> call_fixup;
  /// Without custom storage: what the calling convention assigns (FunctionVariables
  /// .updateParametersAndReturn): the return's storage and the auto-parameters.
  std::optional<VariableStorage> dynamic_return;
  std::vector<Variable> auto_params;

  [[nodiscard]] bool varargs() const { return (flags & 0x1) != 0; }
  [[nodiscard]] bool is_inline() const { return (flags & 0x2) != 0; }
  [[nodiscard]] bool noreturn() const { return (flags & 0x4) != 0; }
  [[nodiscard]] bool custom_storage() const { return (flags & 0x8) != 0; }
  [[nodiscard]] int signature_source() const { return (flags & 0x70) >> 4; }
};

/// The program's functions (FunctionManagerDB), read-only.
class FunctionManager {
 public:
  [[nodiscard]] static Result<FunctionManager> load(const Program& program, const SymbolTable& symbols,
                                                    const DataTypeManager& types);

  /// getFunctions(true) then getExternalFunctions(): memory functions by entry, then
  /// external ones by their EXTERNAL address.
  [[nodiscard]] const std::list<Function>& all() const { return functions_; }
  [[nodiscard]] const Function* find(std::int64_t symbol_id) const;
  /// Memory functions by entry, and external ones by their EXTERNAL address.
  [[nodiscard]] const std::map<Address, const Function*>& entries() const { return entries_; }
  [[nodiscard]] const std::map<Address, const Function*>& external_entries() const { return external_entries_; }
  /// The ranges of the memory functions' bodies, by first address.
  struct Body {
    Address first, last;
    const Function* function = nullptr;
  };
  [[nodiscard]] const std::map<Address, Body>& bodies() const { return bodies_; }
  /// getFunctionContaining.
  [[nodiscard]] const Function* containing(Address a) const;
  [[nodiscard]] const CallingConventions& conventions() const { return *conventions_; }
  /// The functions either side of one, in `all()`'s order.
  [[nodiscard]] std::pair<const Function*, const Function*> neighbors(const Function& function) const;
  /// The program changed: reads again what `changes` touched, which the symbol table has already
  /// taken in. Functions stay where they are unless they're gone.
  [[nodiscard]] Result<void> apply(const db::Changes& changes);
  /// The types changed: the variables read again, as a fresh load reads them, of each function
  /// with a variable or return of these types (none: of every function, as after the calling
  /// conventions changed), for dynamic storage follows its types' sizes (a typedef given a smaller
  /// base) and a variable whose type is gone takes one made up from its storage.
  /// `composites_named`: the names of the structures made, gone, renamed or moved, whose class's
  /// `this` is looked for again.
  void types_changed(const std::set<std::int64_t>* affected, const std::set<std::string>* composites_named = nullptr);
  /// The program's Preferred Root Namespace Category changed: each class's `this` again.
  void class_root_changed();
  /// Thunks take their signature, variables, frame, convention, purge, call fixup and flags
  /// from the function they thunk, transitively.
  [[nodiscard]] const Function& resolved(const Function& f) const;
  /// getSignatureSource: a thunk's is its thunked function's.
  [[nodiscard]] int signature_source(const Function& f) const { return resolved(f).signature_source(); }
  /// getCallingConventionName: "unknown", "default" or a stored name.
  [[nodiscard]] std::string convention_name(const Function& f) const;
  /// getCallingConvention, falling back to the default model.
  [[nodiscard]] const PrototypeModel* convention(const Function& f) const;
  /// Function.getCallingConvention: none while it's unknown.
  [[nodiscard]] const PrototypeModel* known_convention(const Function& f) const;
  /// The compiler spec's default convention.
  [[nodiscard]] const PrototypeModel* default_convention() const;
  /// CompilerSpec.matchConvention: that one, else the default.
  [[nodiscard]] const PrototypeModel* match_convention(const std::string& name) const;
  /// The default model's (DecompileCallback.default_extrapop).
  [[nodiscard]] int default_extrapop() const;
  /// The compiler spec's default convention's own name ("__stdcall" …).
  [[nodiscard]] std::string default_convention_name() const;

  /// The return (ReturnParameterDB): its formal type and its storage, stored or dynamic.
  [[nodiscard]] Variable return_value(const Function& f) const;
  /// getLocalVariables(): none for a thunk; sorted as VariableUtilities.compare sorts them.
  [[nodiscard]] std::vector<Variable> local_variables(const Function& f) const;
  /// getParameters(): the auto-parameters, then the stored ones. A thunk has its thunked
  /// function's, with `this` typed for the thunk's own class.
  [[nodiscard]] std::vector<Variable> parameters(const Function& f) const;
  /// Variable.getDataType: a forced-indirect parameter or return is a pointer to its formal
  /// type; an indirect void return is void.
  [[nodiscard]] VarType data_type(const Variable& v, bool is_return = false) const;

  /// StackFrame: sizes from the stack variables, the parameter offset from the convention.
  struct Frame {
    int size = 0, local_size = 0, param_offset = 0, return_offset = 0;
  };
  [[nodiscard]] Frame frame(const Function& f) const;

  FunctionManager();
  ~FunctionManager();
  FunctionManager(FunctionManager&&) noexcept;
  FunctionManager& operator=(FunctionManager&&) noexcept;

  /// VariableUtilities.findOrCreateClassStruct: the structure of the function's class, or a
  /// placeholder Ghidra would make up; none outside a class (or when the name is taken).
  [[nodiscard]] std::optional<VarType> class_struct(const Function& f) const;

 private:
  void assign_dynamic_storage(Function& f) const;
  /// VariableUtilities.getAutoDataType.
  [[nodiscard]] VarType auto_type(const Function& f, const VarType& return_formal, const VariableStorage& s) const;
  /// FunctionVariables' load: the function's stored parameters and locals, with their names and,
  /// without custom storage, what the convention assigns; then their types indexed.
  void read_variables(Function& f);
  /// The same without the index: it writes only the function. A convention with an auto `this`
  /// looks for the class's structure through the types' caches made on first use.
  void take_variables(Function& f) const;
  [[nodiscard]] Function make_function(const db::Record& data, const Symbol& symbol) const;
  void index(const Function& f);
  void unindex(const Function& f);
  /// Which types a function's variables and return use, and the class its auto `this` is for, so
  /// a type change reads again only the functions it reaches (types_changed).
  void index_types(const Function& f);
  void unindex_types(std::int64_t id);
  void index_body(const Function& f);
  void unindex_body(const Function& f);

  const Program* program_ = nullptr;
  const SymbolTable* symbols_ = nullptr;
  const DataTypeManager* types_ = nullptr;
  std::unique_ptr<CallingConventions> conventions_;
  std::list<Function> functions_;
  std::map<std::int64_t, std::list<Function>::iterator> by_id_;
  std::map<Address, const Function*> entries_, external_entries_;
  std::map<Address, Body> bodies_;
  std::map<std::int64_t, std::vector<std::pair<Address, Address>>> scope_ranges_;  // as stored, by namespace
  std::map<Address, std::string> fixups_;                     // the CallFixup property map
  std::map<std::int64_t, std::string> storages_;              // Variable Storage: key -> serialized
  std::map<std::int64_t, std::vector<std::int64_t>> variables_;  // a function's parameters and locals
  std::unordered_map<std::int64_t, std::unordered_set<std::int64_t>> type_users_;   // type id -> functions using it
  std::unordered_map<std::int64_t, std::vector<std::int64_t>> types_used_;          // function -> the types it's under
  std::unordered_map<std::string, std::unordered_set<std::int64_t>> this_by_class_;  // class name -> functions with its `this`
  std::unordered_map<std::int64_t, std::string> class_of_this_;                     // function -> its `this` class's name
  std::unordered_set<std::int64_t> thunks_;  // a thunk's return is its thunked function's, so it's always looked at
};

/// Whether a Property Table key is a specification extension's prototype, which is a calling
/// convention too (installPrototypeExtensions).
[[nodiscard]] inline bool is_prototype_extension(std::string_view key) {
  return key.starts_with("Specification Extensions.prototype") || key.starts_with("Specification Extensions.resolveprototype");
}

}  // namespace geryon::program
