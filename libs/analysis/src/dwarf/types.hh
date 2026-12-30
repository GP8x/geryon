#pragma once

// DWARFDataTypeManager and DWARFDataTypeImporter: the types DIEs describe, made as Ghidra 12.2
// makes them (DataTypeImpl kinds, edit::TypeMaker), resolved into the program with DWARF's
// conflict handler, and remembered by the offsets of the DIEs that gave them
// (DataTypeGraphComparator walks what was made beside what was stored).

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/type_maker.hh"
#include "program.hh"

namespace geryon::analysis::dwarf {

/// DataTypePath.
struct TypePath {
  std::vector<std::string> category;
  std::string name;
  auto operator<=>(const TypePath&) const = default;
  /// getPath: the category path, then the name.
  [[nodiscard]] std::string text() const;
};
[[nodiscard]] TypePath path_of(const edit::DataType& t);

/// DWARFSourceInfo.
struct SourceInfo {
  std::string filename;
  int line = 0;
  /// getDescriptionStr.
  [[nodiscard]] std::string description() const { return filename + ":" + std::to_string(line); }
};
/// DWARFSourceInfo.create: the file of the DIE or the nearest parent with one, and the line of
/// the DIE or its first formal parameter with one; none without both.
[[nodiscard]] std::optional<SourceInfo> source_info(const Aggregate& a);

/// DWARFUtil.isThisParam: artificial, named "this", the function's object pointer, or an unnamed
/// pointer to the class the function's in.
[[nodiscard]] bool is_this_param(const Aggregate& param);

class TypeImporter;

class TypeManager {
 public:
  /// Runs `body` as one of the program's steps.
  using Stepper = std::function<Result<void>(const std::function<Result<void>()>& body)>;

  TypeManager(DwarfProgram& program, edit::TypeMaker& maker);
  ~TypeManager();
  TypeManager(const TypeManager&) = delete;
  TypeManager& operator=(const TypeManager&) = delete;

  /// initBaseDataTypes: void, the integers, chars, floats and bool, and a void pointer resolved.
  [[nodiscard]] Result<void> init();
  /// importAllDataTypes: each type DIE's made and resolved, a step for each.
  [[nodiscard]] Result<void> import_all(const Stepper& step);

  /// doGetDataType: the DIE's type made and resolved. Java's exceptions are thrown.
  edit::DataTypePtr make(const Aggregate& a);
  /// getDataType(diea, default): what the DIE's offset gave, else made; `fallback` where it can't
  /// be (an IOException or DWARFExpressionException logged).
  edit::DataTypePtr data_type(const Aggregate* a, const edit::DataTypePtr& fallback);
  /// getDataType(offset, default): only what the offset gave already.
  edit::DataTypePtr data_type(std::uint64_t offset, const edit::DataTypePtr& fallback);
  /// getDataTypeForVariable: void for none, a pointer for a function definition.
  edit::DataTypePtr variable_type(const Aggregate* a);
  /// getPtrTo: a new pointer (the program's size for -1).
  edit::DataTypePtr pointer_to(const edit::DataTypePtr& t, int size = -1);
  /// getFunctionSignature: a subprogram's or call site's definition, none for another DIE.
  edit::DataTypePtr function_signature(const Aggregate& a);

  [[nodiscard]] const edit::DataTypePtr& void_type() const { return void_; }
  /// getOffsetType: the untyped type of that size (void, byte, word, dword, qword).
  [[nodiscard]] edit::DataTypePtr offset_type(int size) const;
  /// getUnspecifiedArrayType: /DWARF/.unknown_array, made the first time.
  edit::DataTypePtr unspecified_array();
  /// getBaseType(name): one of the names it starts with, or made since.
  [[nodiscard]] edit::DataTypePtr base_type(const std::string& name);
  /// getBaseType(name, size, encoding, ...): a type of that name, size and encoding, a typedef of
  /// one of the built-ins where the name isn't one, added to the program.
  edit::DataTypePtr base_type(const std::optional<std::string>& name, int size, int encoding, bool explicit_size);
  /// forAllConflicts: the types of a path's base name and its .conflicts.
  std::vector<edit::DataTypePtr> conflicts(const TypePath& path);

  /// getImportedTypes, in getImportedTypes' order.
  [[nodiscard]] std::vector<TypePath> imported_types() const;
  [[nodiscard]] std::optional<SourceInfo> source_info(const edit::DataType& t) const;
  /// offsetToDTP.
  [[nodiscard]] const std::map<std::uint64_t, TypePath>& offsets() const { return offsets_; }
  /// What Msg.error, warn and info would have said, in order.
  [[nodiscard]] std::vector<std::string>& messages() { return messages_; }
  /// DWARFImportSummary.typeRemappings.
  [[nodiscard]] const std::vector<std::string>& remappings() const { return remappings_; }

  [[nodiscard]] DwarfProgram& program() { return prog_; }
  [[nodiscard]] edit::TypeMaker& maker() { return maker_; }
  void add(std::uint64_t offset, const edit::DataTypePtr& t, const std::optional<SourceInfo>& dsi);
  void log(std::string message) { messages_.push_back(std::move(message)); }

 private:
  friend class TypeImporter;
  edit::DataTypePtr find_ghidra_type(const std::string& name);
  edit::DataTypePtr stored(const TypePath& path);
  void cache(std::uint64_t offset, const edit::DataType& t);
  void save_source_info(const edit::DataType& t, const std::optional<SourceInfo>& dsi);
  /// A stored type's view as it is now, a built-in's instance as it was.
  edit::DataTypePtr fresh(const edit::DataTypePtr& t);
  edit::DataTypePtr function_definition(const Aggregate& a, const NamePtr& name);

  DwarfProgram& prog_;
  edit::TypeMaker& maker_;
  std::map<std::uint64_t, TypePath> offsets_;  ///< offsetToDTP
  std::map<TypePath, SourceInfo> sources_;     ///< dtpToSourceInfo
  std::vector<TypePath> source_order_;         ///< dtpToSourceInfo's keys as they came
  std::map<std::string, edit::DataTypePtr> base_;  ///< baseDataTypes
  edit::DataTypePtr void_, null_pointer_, bool_, char_, uchar_, undefined1_;
  std::vector<edit::DataTypePtr> untyped_, chars_;
  std::vector<std::string> messages_, remappings_;
};

}  // namespace geryon::analysis::dwarf
