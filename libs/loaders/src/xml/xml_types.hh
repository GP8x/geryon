#pragma once

// DtParser: the data type an XML attribute names, as DataTypeParser reads it in the mode
// the XML managers use (an exact category and name, then pointer and array modifiers), with what
// the managers ask of it and how a change set's item names it.

#include <memory>
#include <optional>
#include <string>

#include "program_xml.hh"

namespace geryon::loaders::xml {

struct TypeRef {
  using Kind = ProgramSink::TypeInfo::Kind;
  Kind kind = Kind::Builtin;
  /// What an item calls it: the base's path and its dimensions, then any pointer marks.
  std::string text;
  /// For an array, the part of `text` before its dimensions and the dimensions themselves.
  std::string base_text, dims;
  std::string name, display_name, path_name;
  int length = 0, aligned_length = 0;
  /// What a pointer or an array made of it measures it by: the program's (a clone in its manager).
  int program_length = 0, program_aligned_length = 0;
  bool zero_length = false, dynamic = false, factory = false;
  std::string java_class;
  std::shared_ptr<const TypeRef> target;  ///< a pointer's or an array's element
  int count = 0;                          ///< an array's elements
  int pointer_bytes = 0;                  ///< a pointer's explicit size, 0 for the data organization's

  [[nodiscard]] bool terminated_string() const { return java_class == "ghidra.program.model.data.TerminatedStringDataType"; }
  [[nodiscard]] bool terminated_unicode() const { return java_class == "ghidra.program.model.data.TerminatedUnicodeDataType"; }
};

/// new CategoryPath(p): "/" for none, else IllegalArgumentException for a bad path.
[[nodiscard]] std::string category_path(const std::string* p);
/// A category's path and a name: the type's path.
[[nodiscard]] std::string type_path(const std::string& category, const std::string& name);

/// DtParser.parseDataType: nothing where DataTypeParser says it isn't a type; with `size` > 0
/// pointers (and arrays of them) made that size. What else it throws, it throws.
[[nodiscard]] std::optional<TypeRef> parse_data_type(Context& ctx, const std::string* name, const std::string& category, int size);
/// A built-in by its name, made as `new StringDataType()` and its kin make one.
[[nodiscard]] TypeRef builtin_ref(Context& ctx, const std::string& name);
/// findDataType(element): DATATYPE (or DATATYPE_NAME) in DATATYPE_NAMESPACE, sized by SIZE, and a
/// foreign typedef (ascii, tbyte, 3byte) made in the root where that's what's missing.
[[nodiscard]] std::optional<TypeRef> find_data_type(Context& ctx, const Event& e);

}  // namespace geryon::loaders::xml
