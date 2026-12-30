#pragma once

// Export C Header: Ghidra 12.2's DataTypeWriter, and a header a compiler
// takes.

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/program/address.hh"

namespace geryon::compat {
struct BuiltinType;
struct DataOrganization;
}
namespace geryon::program {
class DataTypeManager;
}

namespace geryon::edit {

class Editor;

struct CHeaderOptions {
  /// A header a compiler takes, rather than Ghidra's output.
  bool compilable = false;
  /// DataTypeWriter's EOL, System.getProperty("line.separator").
  std::string eol = "\n";
  /// The compilable header's include guard, made an identifier (a file name will do:
  /// "types.h" makes TYPES_H); none makes GERYON_TYPES_H.
  std::string guard;
  /// The compilable header's prefix for a name C reserves for the implementation (__x and _X
  /// anywhere, _x for a tag, a type or an enumerator), which its headers may define; empty keeps
  /// them as they are. Letters, digits and underscores, a letter first.
  std::string reserved_prefix = "g";
  /// The listed types are another manager's (an archive's, with a program in front): each is
  /// cloned into the program's data organization as DataTypeWriter's doWrite clones it
  /// (DataType.clone(dtm)), what it holds laid out again.
  bool other_manager = false;
  /// The compilable header as C++ takes it too (for the C++ header export): no name C++ keeps for
  /// itself (this, class, new …), static_assert for C's _Static_assert.
  bool cpp = false;
};

/// DataTypeWriter over the program's manager `program` (the program in front's, else the
/// exported archive's own): its built-ins as they are first make the preamble (the writer's
/// constructor writes it), its data organization lays the types out, and its isEquivalent settles
/// a name written twice. `listed` then gives the exported types in the tree's order: the
/// program's own (archive_type of them), or another manager's with `other_manager`.
[[nodiscard]] Result<std::string> write_c_header(Editor& program, const std::function<Result<std::vector<DataTypePtr>>()>& listed,
                                                 const CHeaderOptions& options = {});

/// The compilable header of the listed types, for something written beside it (the C++ header
/// export): its text, then further declarations spelled as it names the types. A type declared
/// must be listed, or be reached from one that is.
class CompilableTypes {
 public:
  [[nodiscard]] static Result<CompilableTypes> write(Editor& program, const std::vector<DataTypePtr>& listed, const CHeaderOptions& options);
  CompilableTypes(CompilableTypes&&) noexcept;
  CompilableTypes& operator=(CompilableTypes&&) noexcept;
  ~CompilableTypes();
  [[nodiscard]] const std::string& text() const { return text_; }
  /// `name` declared as being of `type` ("uint32_t count", "struct Shape *owner", "int (*f)[4]").
  [[nodiscard]] std::string declare(const DataTypePtr& type, const std::string& name);

 private:
  struct Impl;
  CompilableTypes(std::unique_ptr<Impl> impl, std::string text);
  std::unique_ptr<Impl> impl_;
  std::string text_;
};

/// Export Data Types (ISF): IsfDataTypeWriter's JSON, Volatility's Intermediate
/// Symbol Format.
struct IsfOptions {
  /// The program's symbols too (genSymbols), as Ghidra writes them for a program's manager.
  bool symbols = true;
  /// The producer's datetime; empty: the program's creation date as Ghidra formats it.
  std::string datetime;
  /// The listed types are another manager's (an archive's): each cloned into the program's data
  /// organization first, as getIsfObject's dt.clone(dtm).
  bool other_manager = false;
  /// getPrimarySymbol's dynamic symbol where nothing's stored ("PTR_IsDebuggerPresent_180d12000"),
  /// as the listing model names it; none without one.
  std::function<std::optional<std::string>(const program::Address&)> dynamic_name;
};
/// IsfDataTypeWriter over the program's manager: `listed` (none, or giving none: every type of the
/// program's, with the "pointer" and "undefined" singletons), the program's metadata, its symbols.
[[nodiscard]] Result<std::string> write_isf(Editor& program, const std::function<Result<std::vector<DataTypePtr>>()>& listed, const IsfOptions& options = {});

/// A variable to declare: a global of the program's, by its data's type and length.
struct CVariable {
  std::string name;
  DataTypePtr type;
  int length = 0;
};
/// DataTypeWriter's declarations of these (getTypeDeclaration: "u32 crc_table[16]",
/// "struct entry registry[2]"), each type named as write_c_header names it in Ghidra's output (not
/// the compilable header's), without a ';'. The types are the program's own (archive_type of them).
[[nodiscard]] Result<std::vector<std::string>> c_declarations(Editor& program, const std::vector<CVariable>& variables);

/// BuiltIn.getCTypeDeclaration of a built-in of that length under a data organization: its
/// typedef line, or none where it has none (char, int, void, a pointer, a dynamic or factory type).
[[nodiscard]] std::optional<std::string> builtin_c_declaration(const compat::BuiltinType& type, int length, const compat::DataOrganization& org);
/// DataTypeNameComparator.compare: names without their .conflict suffix, case aside, then the rest.
[[nodiscard]] int compare_type_names(std::string_view a, std::string_view b);
/// The Data Types tree's order of the types under a category (CategoryNode.generateChildren, the
/// root's "/" by default): each category's sub-categories first, by name case aside, then its
/// types by DataTypeNameComparator, arrays and pointers left out as the tree's filter leaves them.
[[nodiscard]] std::vector<std::int64_t> tree_order(const program::DataTypeManager& types, const std::string& category = "/");

}  // namespace geryon::edit
