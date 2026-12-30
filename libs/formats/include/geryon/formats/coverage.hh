#pragma once

// Coverage files: what a run executed, as DynamoRIO's drcov logs (versions 2 and 3),
// module+offset text ("libc.so.6+0x1a2b" a line) and plain address lists say it, and the
// expressions that combine named coverage sets ("(A|B)-C"). Each reads untrusted input: what it
// can't read is an error that says where, a count in the file is never what memory is set aside
// for, and nothing it reads is applied. Matching a file's modules to a program and turning its
// blocks into the program's addresses is analysis::coverage's.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::formats::coverage {

enum class Format : std::uint8_t { Drcov, ModuleOffsets, Addresses, Tenet };
/// "drcov", "module+offset", "addresses" or "tenet".
[[nodiscard]] std::string_view format_name(Format format);
/// A format by format_name's name, or by "modoff" for module+offset.
[[nodiscard]] std::optional<Format> format_by_name(std::string_view name);

/// A module of a drcov module table, or a module module+offset text names.
struct Module {
  std::int64_t id = 0;              ///< its id in the table (drcov's), else its index
  std::int64_t containing_id = -1;  ///< the module a segment is of (table version 3 on), else -1
  /// Where it was mapped in the run (table version 2 on, `mapped`); version 1 gives only its size,
  /// as `end`.
  std::uint64_t base = 0, end = 0, entry = 0;
  std::uint64_t offset = 0;          ///< the segment's offset in its file (version 4 on)
  std::uint64_t preferred_base = 0;  ///< the base it asked for (version 5)
  bool mapped = false;
  std::string path;  ///< as the file has it
  std::string name;  ///< the path's last part, after either kind of slash
};

/// A stretch the run executed: a basic block, or one instruction where the file gives no size.
struct Block {
  std::uint64_t offset = 0;  ///< from its module's base; an address list's address
  std::uint32_t size = 0;    ///< in bytes; 0 where the file doesn't say (one instruction)
  std::int32_t module = -1;  ///< an index into File::modules, or -1 (an address list's)
  std::int32_t space = -1;   ///< an address list's space, an index into File::spaces; -1 the default
};

/// A coverage file, read.
struct File {
  Format format = Format::Addresses;
  int version = 0;               ///< drcov's DRCOV VERSION
  std::string flavor;            ///< drcov's DRCOV FLAVOR
  int module_table_version = 0;  ///< drcov's: 1 for the old "Module Table: N", which has no columns
  std::vector<std::string> columns;  ///< the module table's, as its Columns line names them
  std::vector<Module> modules;
  std::vector<std::string> spaces;  ///< the spaces an address list names ("ram" in "ram:00401000")
  std::vector<Block> blocks;
  std::uint64_t claimed_blocks = 0;   ///< what drcov's BB Table line says it holds
  /// A Tenet trace's: where the program was in the run (its "slide=" line), its blocks' offsets
  /// from there, which go at the program's image base (as TenetLoader maps the trace); none: they
  /// are the program's own addresses. And the register its program counter was read from.
  std::optional<std::uint64_t> slide;
  std::string pc_register;
  std::vector<std::string> warnings;  ///< what was read past: a short BB table, blocks of no module
};

/// What a file's first bytes say it is: drcov by its "DRCOV VERSION:" line, a Tenet trace by a
/// first line of "name=0x…" pairs, module+offset text by a '+' in its first line that isn't a
/// comment, else an address list. None for an empty file.
[[nodiscard]] std::optional<Format> detect(std::span<const std::byte> bytes);
/// A drcov log: its version (2 or 3) and flavor, its module table in any of its layouts (the old
/// one of version 1, and versions 2 to 5 by their Columns line), then its BB table, binary
/// records of start (u32), size (u16) and module id (u16), little-endian, or their text form.
/// Fewer records than the table claims is a warning, the records there kept.
[[nodiscard]] Result<File> read_drcov(std::span<const std::byte> bytes);
/// module+offset text, as Lighthouse reads it: a line each, the module's name, '+', the offset in
/// hex (0x or not), and optionally a size after a space or a comma. Empty lines and those that
/// start with '#' or ';' are skipped.
[[nodiscard]] Result<File> read_module_offsets(std::string_view text);
/// A plain address list: a line each, an address in hex (0x or not, "ram:" or another space's
/// name before it or not), optionally a size after a space or a comma. Comments as above.
[[nodiscard]] Result<File> read_addresses(std::string_view text);
/// A Tenet trace (TenetLoader's form): a line an instruction, comma-separated
/// "register=0x…" pairs (and "mr=" and "mw=" memory accesses, which coverage doesn't need), the
/// first line "slide=0x…" where the program was moved. Each instruction's program counter is
/// read from `pc` (the program's register, any case), else from the first of rip, eip, pc and ip
/// the first instruction has; each address once, a block of one instruction. A line without it
/// is a warning, as TenetLoader skips one.
[[nodiscard]] Result<File> read_tenet(std::string_view text, std::string_view pc = {});
/// Any of them: `format`, or what detect() says. `pc` is a Tenet trace's program counter.
[[nodiscard]] Result<File> read(std::span<const std::byte> bytes, std::optional<Format> format = std::nullopt, std::string_view pc = {});

/// The module a drcov segment is part of: the index of its containing module where the table has
/// one (version 3 on), else its own.
[[nodiscard]] std::size_t family_of(const File& file, std::size_t module);

// --- Set expressions ---------------------------------------------------------------------------

/// An expression over named coverage sets, as Lighthouse composes them: names, `*` for every set,
/// `|` union, `&` intersection, `-` difference and `^` symmetric difference, with parentheses.
/// The operators bind as Python's set operators do: `-` tightest, then `&`, then `^`, then `|`,
/// each from left to right, so `A|B-C` is `A|(B-C)` and `(A|B)-C` needs its parentheses. A name
/// is letters, digits, '_' and '.', or anything but a quote between quotes ('…' or "…").
struct Expression {
  enum class Op : std::uint8_t { Name, All, Union, Intersection, Difference, SymmetricDifference };
  struct Node {
    Op op = Op::Name;
    std::int32_t left = -1, right = -1;  ///< operands, for an operator
    std::string name;                     ///< a Name's
  };
  /// Each node after its operands (post-order), the whole expression last.
  std::vector<Node> nodes;

  /// The names it uses, each once, in the order they appear.
  [[nodiscard]] std::vector<std::string> names() const;
  /// It written out again: operators spaced, names quoted where they must be, and only the
  /// parentheses the operators' binding needs.
  [[nodiscard]] std::string text() const;
};

/// How long an expression can be, and how deeply its parentheses nest.
inline constexpr std::size_t kMaxExpressionLength = 4096;
inline constexpr int kMaxExpressionDepth = 64;

/// Parses an expression; an error says what was wrong and at which character (from 1).
[[nodiscard]] Result<Expression> parse_expression(std::string_view text);
/// Whether `name` can stand in an expression unquoted.
[[nodiscard]] bool plain_name(std::string_view name);
/// A name as an expression writes it: as it is, or quoted.
[[nodiscard]] std::string quoted_name(std::string_view name);

/// Evaluates an expression over sets of any kind that has add(const Set&), remove(const Set&) and
/// intersection(const Set&) as program::AddressSet does. `lookup(name)` gives a set by its name
/// (null: there's none) and `all()` the union of every set, for `*`. A stack of sets, as deep as
/// the parentheses nest, and no recursion.
template <class Set, class Lookup, class All>
[[nodiscard]] Result<Set> evaluate(const Expression& e, Lookup&& lookup, All&& all) {
  if (e.nodes.empty()) return fail(Errc::InvalidArgument, "the expression is empty");
  std::vector<Set> stack;
  for (const Expression::Node& n : e.nodes) {
    switch (n.op) {
      case Expression::Op::Name: {
        const Set* found = lookup(std::string_view(n.name));
        if (found == nullptr) return fail(Errc::NotFound, "there's no coverage set named " + quoted_name(n.name));
        stack.push_back(*found);
        break;
      }
      case Expression::Op::All: stack.push_back(all()); break;
      default: {
        if (stack.size() < 2) return fail(Errc::Internal, "the expression's operators and operands don't match");
        Set right = std::move(stack.back());
        stack.pop_back();
        Set& left = stack.back();
        if (n.op == Expression::Op::Union) {
          left.add(right);
        } else if (n.op == Expression::Op::Intersection) {
          left = left.intersection(right);
        } else if (n.op == Expression::Op::Difference) {
          left.remove(right);
        } else {
          Set both = left.intersection(right);
          left.add(right);
          left.remove(both);
        }
      }
    }
  }
  if (stack.size() != 1) return fail(Errc::Internal, "the expression's operators and operands don't match");
  return std::move(stack.back());
}

}  // namespace geryon::formats::coverage
