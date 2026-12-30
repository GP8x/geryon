#pragma once

// Comparison: which p-code of one decompiled function is which of another's. A port
// of Ghidra 12.2's Pinning (CodeCompare's graphanalysis): n-grams over each function's data-flow
// graph (PTRSUBs from the base and casts collapsed out), matched where one hash comes once from
// each side, ties broken by the control-flow graph's n-grams and then by order within a block;
// and the C's tokens put in bins by the op and varnode each stands for, a bin paired with its
// match's. It works across architectures: nothing in it reads an address.

#include <map>
#include <optional>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::program {
struct AddressSpace;
}
namespace geryon::decomp {
struct HighTree;
struct DecodedFunction;
}

namespace geryon::compare {

/// One side: a decompile's syntax tree, and what of its program Pinning reads.
struct PinSide {
  const decomp::HighTree* tree = nullptr;
  int pointer_size = 4;  ///< the program's default pointer size
  /// The program's VARIABLE space, where Java puts a join varnode (PcodeSyntaxTree.getJoinAddress:
  /// each storage of pieces at the next 16-byte offset, in the order they're decoded).
  const program::AddressSpace* variable_space = nullptr;
};

/// Pinning.makePinning's choices: the Decompiler Diff View's are constants matched loosely,
/// sizes collapsed only between languages of different sizes, and symmetry broken by order.
struct PinOptions {
  bool exact_constants = false;  ///< matchConstantsExactly
  bool size_collapse = false;    ///< sizeCollapse: varnodes over 4 bytes hashed as 4
  bool break_symmetry = true;    ///< breakSym
  int depth = 24;                ///< NGRAM_DEPTH
};

/// What was paired, by the trees' own indices: the left's op or varnode, the right's.
struct Pinned {
  std::map<int, int> ops;
  std::map<int, int> varnodes;
};

/// Pinning of `left` and `right`.
[[nodiscard]] Result<Pinned> pin(const PinSide& left, const PinSide& right, const PinOptions& options = {});

/// buildTokenMap: each side's C tokens put in bins by the op and varnode they stand for (spaces,
/// commas and type names left out), and each bin's partner on the other side, where the pinning
/// paired what the bin stands for. Tokens are (line, index in the line) of DecodedFunction.lines.
struct TokenBins {
  struct Bin {
    std::vector<std::pair<int, int>> tokens;
    std::optional<int> partner;  ///< the other side's bin, by index
  };
  std::vector<Bin> left, right;
};
[[nodiscard]] TokenBins token_bins(const decomp::DecodedFunction& left, const decomp::DecodedFunction& right, const Pinned& pinned);

}  // namespace geryon::compare
