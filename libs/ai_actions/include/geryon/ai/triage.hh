#pragma once

// Triage the Changes: a matched pair of functions that changed, sorted by the
// AI: the change's kind, its interest to a reviewer, a line saying what changed, and how sure it
// is. Asked with compare_triage on Explain the Change's context, as a batch on the batch role's
// profile, kept in the sidecar; hidden by the AI master switch.

#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/graph_ai.hh"
#include "geryon/base/error.hh"

namespace geryon::decomp {
struct DecodedFunction;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Function;
}

namespace geryon::ai {

struct TriageAnswer {
  std::string kind;  ///< "cosmetic", "refactor", "behavior", "security"
  int interest = 0;  ///< 0 (nothing to see) to 3 (look at this first)
  std::string line;  ///< what changed
  double confidence = 0;  ///< 0 to 1
};
/// The kinds, least to most a reviewer's business.
[[nodiscard]] const std::vector<std::string_view>& triage_kinds();
/// An answer read, as compare_triage asks for it; an error says what's wrong with it.
[[nodiscard]] Result<TriageAnswer> triage_answer(const nlohmann::json& answer);
[[nodiscard]] nlohmann::json triage_json(const TriageAnswer& answer);

/// The action (`compare.triage`): a JSON answer of TriageAnswer's shape, its schema given to an
/// endpoint that keeps to one.
[[nodiscard]] const ActionSpec& triage_action();

/// A pair's context for compare_triage, Explain the Change's (compare_context): the instruction
/// rows and blocks the CFG diff makes of them, and their decompiles where there are some.
[[nodiscard]] Result<nlohmann::json> pair_context(listing::ListingModel& a, const program::Function& fa, const decomp::DecodedFunction* da, listing::ListingModel& b,
                                                  const program::Function& fb, const decomp::DecodedFunction* db, const GraphContextOptions& options);

}  // namespace geryon::ai
