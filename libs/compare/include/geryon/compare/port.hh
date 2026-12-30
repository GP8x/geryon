#pragma once

// Port: what one program's matched functions and data carry into the other's, as a
// ChangeSet for the Review panel: each pair's name and signature as Function Comparison's Apply
// writes them (FunctionUtility), the comments and labels at its matched instructions, its tags,
// and matched data's labels and types. Origin source types are kept. The Review panel ticks what
// the overwrite policy lets it replace and leaves a name the user wrote unticked.

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/compare/program_match.hh"

namespace geryon::decomp {
struct DecodedFunction;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Function;
}

namespace geryon::compare {

struct PortOptions {
  bool names = true;
  enum class Signature : std::uint8_t { None, Skeleton, Full } signature = Signature::Skeleton;
  /// The comments taken at matched instructions: 0 EOL, 1 PRE, 2 POST, 3 PLATE, 4 REPEATABLE.
  std::vector<int> comments = {0, 1, 2, 3, 4};
  bool keep_comments = true;  ///< none over a comment the target has
  bool labels = true;         ///< at matched instructions inside each function
  bool tags = true;
  bool data_labels = true;    ///< matched data's names
  bool data_types = true;     ///< matched data's types, cloned from the origin
  /// Each variable Pinning matches, its name and type where the origin's database holds them (the
  /// types as skeletons, or whole), not the decompiler's own: both functions decompiled, so none
  /// by default.
  enum class Variables : std::uint8_t { None, Skeleton, Full } variables = Variables::None;
};

/// A function decompiled with its syntax tree, as the host decompiles; an error leaves the pair's
/// variables out.
using PortDecompile = std::function<Result<std::shared_ptr<const decomp::DecodedFunction>>(const listing::ListingModel&, const program::Function&)>;

struct Ported {
  changeset::ChangeSet changes;
  /// What was left out and why, a line each: a pair whose variables couldn't be matched.
  std::vector<std::string> skipped;
};

/// What `from`'s side of `pairs` (each FunctionMatch's b) and of `data` carries into `to`'s (a):
/// one ChangeSet, its items grouped by pair in the pairs' order. `from_name` is what the host
/// calls the origin, for the items' `from`; `decompile` is needed for the variables alone.
[[nodiscard]] Result<Ported> port(listing::ListingModel& to, listing::ListingModel& from, const std::vector<FunctionMatch>& pairs, const std::vector<DataMatch>& data,
                                  const std::string& from_name, const PortOptions& options = {}, const PortDecompile& decompile = {},
                                  const std::function<bool()>& stop = {});

}  // namespace geryon::compare
