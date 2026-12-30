#pragma once

#include <cstdint>
#include <map>
#include <set>
#include <string>

#include "geryon/decomp/marshal.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"

namespace geryon::decomp {

/// PcodeDataTypeManager's encoding: data types as the decompiler reads them.
class TypeEncoder {
 public:
  TypeEncoder(const compat::Profile& profile, const program::DataTypeManager& types, const program::FunctionManager& functions, bool java);

  /// encodeTypeRef and encodeType, by stored id. `size` is what's wanted where the type has no
  /// length of its own.
  void reference(Encoder& e, std::int64_t id, int size) const;
  void full(Encoder& e, std::int64_t id, int size) const;
  /// The same for a type Ghidra's variable code made up.
  void reference(Encoder& e, const program::VarType& type, int size) const;
  /// encodeCompositePlaceholder: a structure or union by name, for what refers to it.
  void placeholder(Encoder& e, std::int64_t id) const;
  /// Where the stored types referred to go, while something wants to know.
  void set_referenced(std::set<std::int64_t>* referenced) { referenced_ = referenced; }
  /// findBaseType: the type an id the decompiler holds stands for, if any, then encodeType.
  [[nodiscard]] bool by_id(Encoder& e, std::string_view name, std::int64_t id) const;
  /// DataType.getLength of a made-up type.
  [[nodiscard]] int length(const program::VarType& type) const;
  /// A core type by its name in C.
  void core(Encoder& e, std::string_view name) const { core_reference(e, name); }
  /// FunctionPrototype of a signature, then encodePrototype. `id` may be a typedef of one, and
  /// is none if it's neither. C leaves a void parameter list open unless `void_locked`.
  [[nodiscard]] bool prototype(Encoder& e, std::int64_t id, bool void_locked, int first_vararg) const;
  /// Undefined.isUndefined.
  [[nodiscard]] bool is_undefined(const program::VarType& type) const;
  /// `instanceof AbstractFloatDataType`.
  [[nodiscard]] bool is_float(const program::VarType& type) const;
  /// What a string of the decompiler's type `id` has for characters, in bytes
  /// (coerceToStringDataType); typically 1.
  [[nodiscard]] int char_size(std::uint64_t id) const;

 private:
  mutable std::set<std::int64_t>* referenced_ = nullptr;
  void name_id(Encoder& e, const program::DataTypeRecord& t) const;
  void pointer(Encoder& e, const program::DataTypeRecord& t, int size) const;
  void array(Encoder& e, const program::DataTypeRecord& t, int size) const;
  void structure(Encoder& e, const program::DataTypeRecord& t) const;
  void onion(Encoder& e, const program::DataTypeRecord& t) const;
  void enumeration(Encoder& e, const program::DataTypeRecord& t) const;
  void type_def(Encoder& e, const program::DataTypeRecord& t, int size) const;
  void builtin(Encoder& e, const program::DataTypeRecord& t, int size) const;
  void function_definition(Encoder& e, const program::DataTypeRecord& t) const;
  void opaque(Encoder& e, const program::DataTypeRecord& t, int size) const;
  void character_reference(Encoder& e, int size) const;
  void core_reference(Encoder& e, std::string_view name) const;
  [[nodiscard]] std::string_view java_class(const program::DataTypeRecord& t) const;

  [[nodiscard]] std::uint64_t decompiler_id(std::string_view name) const;
  /// getDecompilerDisplayName: the program's output language has its own for some.
  [[nodiscard]] std::string_view shown_name(std::string_view name) const;

  const compat::Profile& profile_;
  bool java_ = false;  ///< the program's output language is Java
  const program::DataTypeManager& types_;
  const program::FunctionManager& functions_;
  std::map<std::uint64_t, std::int64_t> builtin_ids_;  ///< decompiler id -> stored id
};

}  // namespace geryon::decomp
