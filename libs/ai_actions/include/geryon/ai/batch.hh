#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/client.hh"
#include "geryon/base/error.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::ai {

/// A batch: an action run over a set of functions, kept in the project's sidecar as it goes
/// (`ai/batches/<id>.json`), so a paused or stopped one can be taken up again, after a
/// restart too. The window's and `geryon-cli ai batch`'s alike.
struct BatchState {
  enum class State { Running, Paused, Stopped, Done };
  /// What one function came to.
  struct Done {
    bool failed = false;
    std::string error;
    std::string name;  ///< the function's, when it ran
    std::string text;  ///< a text action's answer
    nlohmann::json items = nlohmann::json::array();  ///< a proposals action's: review items as the queue keeps them
    std::vector<std::string> dropped;
    Usage usage;
  };

  std::string id;      ///< "batch-…"
  std::string action;  ///< "name", "explain" …
  std::string title;   ///< "Name 120 functions"
  std::string program;
  std::string profile, model;
  std::string created, time;
  std::vector<std::string> functions;  ///< their entries, as the program writes addresses ("ram:101190")
  std::map<std::string, Done> done;    ///< by entry
  State state = State::Running;
  std::string why;  ///< why it stopped: "the token budget", "stopped"
  /// What it may spend, all functions together: none for no limit.
  std::int64_t max_tokens = 0;
  double max_cost = 0;
  int concurrency = 0;  ///< at once: 0 for the profile's own
  Usage usage;
  double cost = -1;      ///< what it has cost, where prices are known; -1 where not
  std::string review;    ///< the review run its proposals went to, once they did
  /// A batch over matched pairs (Triage): the other program, as its project knows it, and
  /// each pair's other function, by `functions`' entries; empty for a batch over functions alone.
  std::string other_program;
  std::map<std::string, std::string> others;

  [[nodiscard]] std::vector<std::string> pending() const;
  [[nodiscard]] int failed() const;
  /// Whether it may start another function: its budget not spent.
  [[nodiscard]] std::optional<std::string> over_budget() const;
  [[nodiscard]] nlohmann::json to_json() const;
  [[nodiscard]] static Result<BatchState> from_json(const nlohmann::json& j);
};

[[nodiscard]] std::string state_name(BatchState::State state);
[[nodiscard]] std::filesystem::path batches_dir(const std::filesystem::path& sidecar);
[[nodiscard]] Result<void> keep_batch(const std::filesystem::path& sidecar, const BatchState& batch);
[[nodiscard]] Result<BatchState> read_batch(const std::filesystem::path& sidecar, const std::string& id);
/// The batches kept, the newest first.
[[nodiscard]] std::vector<BatchState> list_batches(const std::filesystem::path& sidecar);

/// The functions a batch runs over: their entries.
enum class FunctionSet { DefaultNames, Named, All };
/// `filter` for Named: a function whose name has it (any case). External functions and thunks are
/// left out; `limit` caps how many (0 for no cap).
[[nodiscard]] std::vector<std::string> pick_functions(const listing::ListingModel& model, FunctionSet set, const std::string& filter = {}, std::size_t limit = 0);

/// The function at `entry`, then every one it calls and they call, nearest first: at most `limit`,
/// external functions and thunks left out.
[[nodiscard]] std::vector<std::string> pick_called(const listing::ListingModel& model, const std::string& entry, std::size_t limit = 5000);

}  // namespace geryon::ai
