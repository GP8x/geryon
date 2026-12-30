#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis {

/// What a <pattern> tells to do (MatchAction). `kind` is its element's name.
struct PatternAction {
  std::string kind;  ///< funcstart, possiblefuncstart, codeboundary, setcontext
  std::string after;
  int valid_min = 0, valid_max = -1;  ///< -1: a subroutine, for min; no limit, for max
  bool contiguous = true;
  std::optional<std::string> label;
  bool thunk = false, no_return = false, valid_function = false;
  std::string section;  ///< a regular expression for the block's name
  std::string context_register;
  std::uint64_t context_value = 0;
};

/// Pattern: bits to look for, some of them don't-cares, and where in them the match is.
struct BytePattern {
  std::vector<std::uint8_t> bits, mask;
  int mark = 0;
  struct Align {
    int mark = 0, mask = 0;
  };
  std::vector<Align> align;  ///< post rules
  std::vector<PatternAction> actions;
  int index = 0;

  [[nodiscard]] int fixed_bits() const;
  [[nodiscard]] bool check_post_rules(std::int64_t offset) const;
};

/// Pattern.readPatterns: `file`'s patterns, added to `out`.
[[nodiscard]] Result<void> read_patterns(const std::filesystem::path& file, std::vector<BytePattern>& out);

/// A Pattern of one DittedBitSequence.
[[nodiscard]] Result<BytePattern> parse_ditted_bits(const std::string& text);

/// BulkPatternSearcher: a state machine over patterns, so that memory's searched in one pass.
class PatternSearcher {
 public:
  explicit PatternSearcher(std::vector<BytePattern> patterns);
  /// ProgramMemorySearcher.search: each match in `set`, as Java comes across them. `at` is where
  /// its mark falls.
  void search(const program::Program& program, const program::AddressSet& set, const std::function<bool(const BytePattern&, program::Address at)>& match) const;
  [[nodiscard]] bool empty() const { return patterns_.empty(); }

 private:
  struct State {
    std::vector<int> completed;
    std::array<int, 256> next;
  };
  void search_range(const program::Program& program, const program::MemoryBlock& block, const program::AddressSet::Range& range,
                    const std::function<bool(const BytePattern&, program::Address)>& match) const;

  std::vector<BytePattern> patterns_;
  std::vector<State> states_;
  int longest_ = 0;
};

}  // namespace geryon::analysis
