#pragma once

#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <vector>

#include "geryon/decomp/high.hh"

namespace geryon::decomp {

/// A type's name as the program shows it ("char * *"); one the decompiler made up is "undefined4".
[[nodiscard]] std::string high_type_name(const HighType& type);

/// How a tree's varnodes read: what only the program knows, and how much to show.
struct HighFormat {
  std::function<std::string(program::Address, int)> register_name;  ///< empty if it isn't one
  std::function<std::string(std::uint64_t)> symbol_name;            ///< by a variable's symbol
  bool raw = false;      ///< (space, offset, size), whatever they are
  bool ids = false;      ///< each varnode's index, which tells the copies of a register apart
  bool flags = false;    ///< input, persists, tied, unaffected, volatile
  bool names = true;     ///< the variable's name, where it has one
};

/// A piece of a varnode's or an op's text, by what it is, to color it by.
struct HighRun {
  enum class Kind { Plain, Operation, Register, Number, Unique, Address, Variable };
  Kind kind = Kind::Plain;
  std::string text;
};

[[nodiscard]] std::string high_varnode(const HighTree& tree, int varnode, const HighFormat& format);
/// `OUT = OP IN, IN`.
[[nodiscard]] std::string high_op(const HighTree& tree, int op, const HighFormat& format);
/// high_op's text in its pieces.
[[nodiscard]] std::vector<HighRun> high_op_runs(const HighTree& tree, int op, const HighFormat& format);
/// Every block and op, as text.
[[nodiscard]] std::string high_text(const HighTree& tree, const HighFormat& format);
/// The same as structured data, for scripts and models.
[[nodiscard]] std::string high_json(const HighTree& tree, const HighFormat& format);

/// What flows from a varnode, or into it.
struct HighSlice {
  std::set<int> varnodes, ops;
};
[[nodiscard]] HighSlice high_slice(const HighTree& tree, int varnode, bool forward);

/// Two lists of lines, as one: what's in both, what only the first has, and what only the second.
struct DiffLine {
  enum class Kind { Same, Removed, Added };
  Kind kind = Kind::Same;
  std::string text;
};
[[nodiscard]] std::vector<DiffLine> diff_lines(const std::vector<std::string>& a, const std::vector<std::string>& b);

}  // namespace geryon::decomp
