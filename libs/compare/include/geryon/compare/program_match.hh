#pragma once

// The program match: the functions of two programs paired by a cascade of matchers,
// each finding what the ones before it left: identical bytes and identical masked instructions
// (Ghidra's ExactBytesFunctionHasher and ExactInstructionsFunctionHasher, as Version Tracking's
// exact correlators use them, unique on both sides), the same name, the same strings and imports
// referred to, calls (the callees and callers of matched pairs), and the same structure. Each
// pair has a similarity (the instruction correlation's) and a confidence; data referred to by
// matched instructions is paired too.

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::compare {

/// The matchers, in the order they run; Manual is the user's own pairing, Imported another
/// tool's (a `.BinDiff` result's).
enum class Matcher : std::uint8_t { ExactBytes, ExactInstructions, Names, References, Calls, Structure, Manual, Imported };
inline constexpr int kMatchers = 6;  ///< the automatic ones
/// Its name in settings (`match.<id>`), scripts and the CLI: "exact_bytes", "exact_instructions",
/// "names", "references", "calls", "structure", "manual", "imported".
[[nodiscard]] std::string_view matcher_id(Matcher m);
[[nodiscard]] std::optional<Matcher> matcher_named(std::string_view id);

struct FunctionMatch {
  program::Address a, b;  ///< the functions' entries
  Matcher by = Matcher::ExactBytes;
  double similarity = 0;  ///< matched instructions over both functions' (0 to 1)
  double confidence = 0;  ///< how sure the matcher is (0 to 1)
};

/// Data the two programs' matched instructions refer to alike.
struct DataMatch {
  program::Address a, b;
};

struct MatchOptions {
  /// Which matchers run (match.<id>).
  std::array<bool, kMatchers> enabled{true, true, true, true, true, true};
  /// The exact matchers' smallest function, in addresses (Version Tracking's Function Minimum
  /// Size; match.min_function_size).
  int min_function_size = 10;
  /// The exact and structure matchers leave linker stubs alone (a few instructions ending in a
  /// computed jump, as a PLT entry is): their bytes say where an import's pointer is kept, not
  /// which import it is (match.skip_stubs). The names matcher still takes them.
  bool skip_stubs = true;
  /// Each pair's similarity worked out (the instruction correlation); without, it's 0.
  bool similarity = true;
  /// The user's decisions, kept from before: pairs taken as they are before any matcher runs
  /// (a manual one's confidence is 1, an imported one's what it came with; the calls matcher works
  /// out from them as from any), and pairs no matcher makes. A pair whose function is gone is left
  /// out.
  std::vector<FunctionMatch> fixed;
  std::vector<std::pair<program::Address, program::Address>> excluded;
};

struct ProgramMatch {
  std::vector<FunctionMatch> functions;      ///< by a's entry
  std::vector<DataMatch> data;               ///< by a's address
  std::vector<program::Address> only_a, only_b;  ///< the functions left unmatched, by entry
  /// How many pairs each matcher found.
  std::array<int, kMatchers> found{};
  int fixed = 0;  ///< how many of the fixed pairs were taken
};

/// The functions of `a` and `b` paired, as `options` says. External functions take no part.
/// `stop`, asked now and then, gives up with Errc::Canceled.
[[nodiscard]] Result<ProgramMatch> match_programs(listing::ListingModel& a, listing::ListingModel& b, const MatchOptions& options = {},
                                                  const std::function<bool()>& stop = {});

}  // namespace geryon::compare
