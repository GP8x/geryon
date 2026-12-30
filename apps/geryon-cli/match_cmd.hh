#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "geryon/settings/store.hh"

namespace geryon::cli {

struct MatchArgs {
  std::string target;    ///< a project (.gpr), or a .gzf (`a` empty)
  std::string a, b;      ///< the programs' paths
  std::string b_target;  ///< b's project or .gzf, where it isn't `target`'s
  std::vector<std::string> only;  ///< just these matchers; none: those the settings turn on
  int min_function_size = -1;     ///< -1: match.min_function_size
  bool no_similarity = false;
  bool json = false;
  std::string output;
  /// Port: where to write the ChangeSet of what b's matched functions and data carry
  /// into a; empty: none.
  std::string port;
  bool port_all = false;       ///< every pair, not just the confident ones (port.confident_only)
  std::string port_signature;  ///< none, skeleton or full; empty: port.signature
  std::string port_variables;  ///< none, skeleton or full; empty: port.variables
  /// Kept matches: the first program's project keeps them in its sidecar. Matching
  /// takes the decisions kept for the two programs unless `fresh`; `keep` writes the result back.
  bool keep = false;
  bool fresh = false;
  /// Decisions to add, each "<a entry>=<b entry>": a pair accepted, rejected, or made by hand.
  std::vector<std::string> accept, reject, manual;
  /// BinDiff: a `.BinDiff` result whose pairs are taken first, as imported; and one to
  /// write of the pairs matched.
  std::string import_bindiff, bindiff;
  /// Triage the Changes: the changed pairs (similarity under 1, none rejected) through the
  /// AI, as a batch on `triage_profile` (the batch role's where empty).
  bool triage = false;
  std::string triage_profile, profiles_file;
  bool yes = false;
  std::int64_t max_tokens = 0;
  double max_cost = 0;
  int concurrency = 0;
};

/// `geryon-cli match`: the functions of two programs paired by the matchers.
[[nodiscard]] int run_match(const settings::Store& store, const MatchArgs& args);

}  // namespace geryon::cli
