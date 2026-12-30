#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/marshal.hh"

namespace geryon::decomp {

/// The decompiler's syntax colors (its syntax_highlight, ClangToken's *_COLOR). Its markup
/// leaves out a plain token's.
namespace syntax {
inline constexpr int kKeyword = 0, kComment = 1, kType = 2, kFunction = 3, kVariable = 4, kConstant = 5, kParameter = 6,
                     kGlobal = 7, kPlain = 8, kError = 9, kSpecial = 10;
}  // namespace syntax

/// A token of C (ClangToken and its kinds).
struct CToken {
  enum class Kind : std::uint8_t { Syntax, Variable, Op, FunctionName, Type, Field, BitField, Label, Comment, Case };
  Kind kind = Kind::Syntax;
  int color = syntax::kPlain;  ///< its syntax color
  std::string text;
  int op = -1;       ///< its high p-code op's uniq, if the syntax tree has one
  int varnode = -1;  ///< a variable's varnode's ref, likewise
  std::uint64_t symbol = 0;  ///< a declaration's symbol
  int open = -1, close = -1;  ///< a bracket's partner shares this
  std::optional<program::Address> address;  ///< a label's, or where a comment came from
  std::uint64_t type = 0;     ///< a type's, field's or bit-field's data type, by decompiler id
  std::string type_name;      ///< a field's structure
  std::int64_t offset = 0;    ///< a field's offset, a bit-field's id or a case's value
};

/// A line of C (ClangLine): how far it's indented, and its tokens.
struct CLine {
  int indent = 0;
  std::vector<CToken> tokens;
};

/// A decompile's output, read.
struct DecodedFunction {
  std::vector<CLine> lines;  ///< empty if it has no C
  std::optional<HighTree> tree;  ///< if it was asked for
  HighLocals locals;
};

/// The decompiler's token tree as lines (DecompilerUtils.toLines), and its syntax tree. `spaces`
/// reads their addresses. Without `lines`, the C is passed over.
[[nodiscard]] Result<DecodedFunction> decode_function(const Ids& ids, const program::AddressFactory& spaces, std::string_view output, bool lines = true);
/// HighFunction's JumpTable: a switch the decompiler worked out.
struct JumpTable {
  struct Load {
    program::Address at;
    int size = 0, count = 0;
  };
  program::Address branch;
  std::vector<program::Address> cases;
  std::vector<std::int32_t> labels;  ///< of the cases that have one, from the first
  std::vector<Load> loads;
};
/// The jump tables of a decompile's output.
[[nodiscard]] Result<std::vector<JumpTable>> decode_jump_tables(const Ids& ids, const program::AddressFactory& spaces, std::string_view output);

/// DecompiledFunction.getC: the lines as text, with names made fit for C.
[[nodiscard]] std::string c_text(const std::vector<CLine>& lines);
/// A name made fit for C as c_text makes the names it writes (IllegalCharCppTransformer).
[[nodiscard]] std::string c_name(std::string_view name);

}  // namespace geryon::decomp
