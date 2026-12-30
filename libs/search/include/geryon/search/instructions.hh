#pragma once

// The Search panel's Instructions mode: instruction sequences by their text, and Find
// Similar Code, a selection's instructions as a pattern with chosen parts masked (Ghidra's
// Instruction Pattern Search and Search For Matching Instructions, as one).

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/search/bytes.hh"
#include "geryon/search/search.hh"
#include "geryon/search/text.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::search {

/// Instructions in a row, a line each, matched against each instruction's text as the listing
/// shows it ("MOV RAX, qword ptr [RBP + -0x8]"). A glob line is the whole text ("call *"); a
/// regex or contains line is found in it. A line of "..." (or "…") lets up to `gap` instructions
/// come between the lines around it.
struct SequenceQuery {
  std::vector<std::string> lines;
  TextMatch match = TextMatch::Glob;
  bool case_sensitive = false;
  int gap = 8;
};

/// A sequence search over the scope's instructions in address order. A match is the first
/// instruction; its length runs to the last one's end; its text the instructions' texts joined
/// by "; ".
[[nodiscard]] Result<std::unique_ptr<Search>> find_sequence(listing::ListingModel& model, const SequenceQuery& query, const Scope& scope, std::size_t max);

/// A selection as a pattern (InstructionSearchData's rows): each instruction with its instruction
/// mask and each operand's mask (SleighDebugLogger's), each data item whole, each undefined byte a
/// row of its own.
struct PatternRow {
  program::Address address;
  bool instruction = false;
  std::string text;  ///< the mnemonic, or the data as the listing shows it
  std::vector<std::uint8_t> bytes;
  std::vector<std::uint8_t> mask;  ///< the instruction mask; a data row's all set
  struct Operand {
    std::vector<std::uint8_t> mask;
    std::string text;
    /// Ghidra's OperandType: SCALAR (a constant), ADDRESS (a memory address, or its primary
    /// reference to the stack, an external or memory).
    bool scalar = false, address = false;
    bool masked = false;
  };
  std::vector<Operand> operands;
  /// The mnemonic masked (the instruction mask left out), or a data row left out whole.
  bool masked = false;
};
struct InstructionPattern {
  std::vector<PatternRow> rows;
};

/// The rows of the code units starting in [first, last] (the last taken whole). `instructions_only`
/// leaves data and undefined bytes out (Search For Matching Instructions). Fails if an instruction
/// doesn't parse or memory can't be read, or past `max_bytes` of pattern.
[[nodiscard]] Result<InstructionPattern> instruction_pattern(listing::ListingModel& model, program::Address first, program::Address last,
                                                             bool instructions_only = false, std::size_t max_bytes = 4096);

/// What's masked, each added to what is: every operand, the scalars, the addresses, the data rows.
enum class PatternMask { Operands, Scalars, Addresses, Data };
void mask(InstructionPattern& pattern, PatternMask what);
void unmask_all(InstructionPattern& pattern);

/// The rows combined (InstructionSearchData.getAllMasks): each row's instruction mask unless its
/// mnemonic is masked, with each unmasked operand's.
[[nodiscard]] BytePattern combined(const InstructionPattern& pattern);

/// InstructionSearchApi's strings: getBinarySearchString (a character a bit, "." for a masked one,
/// no spaces) and getHexSearchString (a byte "xx" or with "." for a nibble holding a masked bit,
/// each followed by a space).
[[nodiscard]] std::string ghidra_binary(const BytePattern& pattern);
[[nodiscard]] std::string ghidra_hex(const BytePattern& pattern);
/// InstructionSearchApi_Yara's string ("85 ?? 5? 6A "), and the Yara Search String Generator's
/// rule around it.
[[nodiscard]] std::string yara_string(const BytePattern& pattern);
[[nodiscard]] std::string yara_rule(const BytePattern& pattern, std::string_view name);

}  // namespace geryon::search
