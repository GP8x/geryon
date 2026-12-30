#pragma once

// Kept matches: a program match kept in the project's sidecar, keyed by both
// programs, with the user's decisions about its pairs (accepted, rejected, or made by hand), so
// matching again keeps them: the accepted and manual pairs are taken first and the rejected never
// made (MatchOptions::fixed and excluded). Version Tracking's session files are left alone.

#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compare/program_match.hh"

namespace geryon::program {
class Program;
}

namespace geryon::compare {

enum class PairState : std::uint8_t { Found, Accepted, Rejected };
[[nodiscard]] std::string_view pair_state_id(PairState s);  ///< "found", "accepted", "rejected"

struct KeptPair {
  FunctionMatch match;
  PairState state = PairState::Found;
};

struct KeptMatches {
  /// The programs as the host knows them (a project's file id, or another project's path and the
  /// program's id in it), the key; and their names, as shown.
  std::string a_id, b_id, a_name, b_name;
  /// What each program was when it was matched, as the host tells (its version and changes):
  /// where it's not what it is now, the matches may be stale.
  std::string a_state, b_state;
  std::int64_t created = 0;  ///< Unix time
  std::vector<KeptPair> pairs;  ///< the rejected ones too, by a's entry
  std::vector<DataMatch> data;
  std::vector<program::Address> only_a, only_b;
  std::array<int, kMatchers> found{};
  /// How many pairs read back without a function at both ends, which reading leaves out.
  int dropped = 0;

  /// The pairs matched, the rejected left out: what Port and the Matches tab take.
  [[nodiscard]] std::vector<FunctionMatch> matched() const;
  /// The options to match again with these decisions kept: accepted, manual and imported pairs
  /// fixed, rejected ones excluded.
  [[nodiscard]] MatchOptions decided(MatchOptions options) const;
  /// A fresh match, with these decisions carried over: a pair that's here accepted or rejected
  /// keeps its state.
  [[nodiscard]] KeptMatches rematched(const ProgramMatch& fresh) const;
};

/// A program's key in kept matches: its file id where it's in the first program's project
/// (`first_gpr`), else its project's .gpr, made canonical, "::" and the id; a file outside any
/// project (an empty `project_gpr`) is its canonical path, `file_id`.
[[nodiscard]] std::string program_key(const std::filesystem::path& project_gpr, const std::string& file_id, const std::filesystem::path& first_gpr);

/// A fresh match as kept: every pair found, none decided.
[[nodiscard]] KeptMatches kept_from(const ProgramMatch& match, std::string a_id, std::string b_id);

/// Where the sidecar keeps the matches of `a_id` and `b_id`.
[[nodiscard]] std::filesystem::path matches_file(const std::filesystem::path& sidecar, const std::string& a_id, const std::string& b_id);
[[nodiscard]] Result<void> keep_matches(const std::filesystem::path& sidecar, const KeptMatches& kept);
/// The matches kept for `a_id` and `b_id`, their addresses read in each program; NotFound where
/// there are none.
[[nodiscard]] Result<KeptMatches> read_matches(const std::filesystem::path& sidecar, const std::string& a_id, const std::string& b_id, const program::Program& a,
                                               const program::Program& b);
/// What's kept, newest first, without the pairs: ids, names, states, when, and how many pairs.
struct KeptSummary {
  std::string a_id, b_id, a_name, b_name, a_state, b_state;
  std::int64_t created = 0;
  int pairs = 0, accepted = 0, rejected = 0;
};
[[nodiscard]] std::vector<KeptSummary> list_matches(const std::filesystem::path& sidecar);
[[nodiscard]] Result<void> forget_matches(const std::filesystem::path& sidecar, const std::string& a_id, const std::string& b_id);

}  // namespace geryon::compare
