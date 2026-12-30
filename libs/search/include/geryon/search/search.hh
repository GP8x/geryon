#pragma once

// The Search panel's searches: what's common to every mode. Each search is run a
// slice at a time, so the window can run it on its own thread between edits and scripts and the
// command line can run it to the end; none keeps a lock on the program between slices.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"

namespace geryon::program {
class Program;
}

namespace geryon::search {

/// Which of memory's blocks a search looks in, Ghidra's Loaded Blocks and All Other Blocks: the
/// initialized blocks of loaded spaces, the initialized rest (file headers, debug sections,
/// comments), or both. Loaded by default.
enum class Regions : std::uint8_t { Loaded = 1, Other = 2, All = 3 };

/// Where a search looks.
struct Scope {
  Regions regions = Regions::Loaded;
  /// Only within this when given: a selection, a block, a function's body, another search's
  /// results.
  std::optional<program::AddressSet> within;
};

/// The initialized memory a scope covers (Memory's getLoadedAndInitializedAddressSet and
/// getAllInitializedAddressSet), within its set.
[[nodiscard]] program::AddressSet memory_in(const program::Program& program, const Scope& scope);
/// Every address of the program's blocks a scope covers, initialized or not: the blocks of loaded
/// spaces, the others, or both, within its set. What a text search walks.
[[nodiscard]] program::AddressSet addresses_in(const program::Program& program, const Scope& scope);

/// One thing a search found.
struct Match {
  program::Address address;
  std::uint64_t length = 1;  ///< the bytes it covers (at least one)
  /// A text search's field ("EOL Comment", "Label", "Operands" …); empty for the others.
  std::string field;
  /// The field's text, a line of it; a memory search's match value (its bytes as the query's format
  /// reads them); a description for the other modes.
  std::string text;
  std::size_t start = 0, size = 0;  ///< the match within `text`, in bytes of its UTF-8
  /// A memory search's bytes, as they were when found.
  std::vector<std::uint8_t> bytes;
  /// What else a mode says of it: a scalar's value, bits and sign; a possible reference's target
  /// (and value 1 when that reference is stored already); a table's entries.
  std::optional<std::int64_t> value;
  int bits = 0;
  bool is_signed = false;
  std::optional<program::Address> to;
  /// A string's: whether the word model takes it for text (Is Word); none without a model.
  std::optional<bool> word;
};

/// What a search has found so far.
struct Results {
  std::vector<Match> matches;
  /// Stopped at the limit with more to find (a match past the limit was seen).
  bool more = false;
  /// Why it stopped early, if it did: a read that failed, a pattern that went wrong.
  std::string problem;
};

/// A search run a slice at a time.
class Search {
 public:
  virtual ~Search() = default;
  /// Searches on for about `budget`. False once it's done: everything found, the limit reached,
  /// or something went wrong (results().problem).
  virtual bool step(std::chrono::milliseconds budget) = 0;
  /// Runs it to the end.
  void run();
  [[nodiscard]] const Results& results() const { return results_; }
  /// How far it has got, 0 to 100.
  [[nodiscard]] int percent() const { return percent_; }
  /// What it's doing before it can search, where that takes a while ("Assembling line 2 of
  /// 3…"); empty once it's searching.
  [[nodiscard]] virtual std::string activity() const { return {}; }

 protected:
  Results results_;
  int percent_ = 0;
};

/// How a new search's results go with the ones there (Ghidra's memory search combiners): every
/// one by start address only; where both have an address the longer match is kept, the one
/// there on a tie.
enum class Combine { Replace, Union, Intersect, Xor, AMinusB, BMinusA };
/// `a` the results there, `b` the new ones; the combination in address order.
[[nodiscard]] std::vector<Match> combine(const std::vector<Match>& a, const std::vector<Match>& b, Combine how);

}  // namespace geryon::search
