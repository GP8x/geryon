#pragma once

// The AI in the graphs: what each graph asks, the code it sends, and the answers kept so the same
// question about the same code isn't asked twice.

#include <cstddef>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/actions.hh"
#include "geryon/ai/client.hh"
#include "geryon/ai/context.hh"
#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"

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

/// What the graphs ask, each an action whose answer is text for the AI panel:
/// graph.blocks, a folded region's, a group's or some blocks' summary (prompt graph_blocks);
/// graph.block_path, a path through a function's blocks explained (graph_block_path);
/// graph.call_path, a call path explained (graph_call_path); graph.card, a function's one
/// line for its card in the call graph (graph_card); and the Compare tab's compare.explain, what
/// changed between two versions of a function (compare_explain), asked and kept as they are.
[[nodiscard]] const std::vector<ActionSpec>& graph_actions();
[[nodiscard]] const ActionSpec* find_graph_action(std::string_view id);

/// How much a graph's prompt has (ai.graph.*).
struct GraphContextOptions {
  int lines = 300;       ///< the most lines of disassembly, and of C, of the blocks (of each function on a call path)
  int card_length = 80;  ///< the most characters of a card's summary
  [[nodiscard]] static GraphContextOptions from(const settings::Store& store, const settings::Context& context = {});
};

/// A block of a function's flow graph as a prompt tells of it: its first and last address, and
/// the blocks it goes to, each with how ("true", "false", "fall", "jump", "computed", "call").
struct BlockSpan {
  program::Address first, last;
  std::vector<std::pair<program::Address, std::string>> next;
};

/// What a template is given about some blocks of a function (a folded region, a group, a
/// selection): `program`; `function` (name, entry, signature); `blocks`: `kind` (loop, if,
/// switch, region, group, blocks), `what` (the kind in words), `label`, `text` (their ranges),
/// `first` (the lowest address), `count`, `list` (each {start, end, next: [{to, how}],
/// disassembly}), `c` and `c_with_addresses` (the decompile's lines whose first address of the
/// function's is in the blocks, as the graph's C view places them, a line without one going with
/// the line before it; "…" where lines between are left out); `truncated`, what options.lines cut.
/// Addresses are written as the listing writes them (00101190).
[[nodiscard]] nlohmann::json blocks_context(listing::ListingModel& model, const program::Function& f, const decomp::DecodedFunction* c, const std::vector<BlockSpan>& blocks,
                                            const std::string& kind, const std::string& label, const GraphContextOptions& options);
/// A path through a function's blocks: blocks_context's of the blocks on any path from `from` to
/// `to` (`blocks` with them), and `path` {from, to}.
[[nodiscard]] nlohmann::json block_path_context(listing::ListingModel& model, const program::Function& f, const decomp::DecodedFunction* c, const std::vector<BlockSpan>& blocks,
                                                program::Address from, program::Address to, const GraphContextOptions& options);

/// A function on a call path, and its decompile if there is one.
struct PathStep {
  const program::Function* function = nullptr;
  const decomp::DecodedFunction* decompiled = nullptr;
};
/// What a template is given about a call path: `program`; `path`: `text` ("main → corpus_main →
/// is_even"), `count`, `functions` (each {name, entry, signature, c, c_with_addresses,
/// disassembly where there's no C, calls: {name, sites} of the next on the path, the call sites
/// joined by ", "}); `truncated`.
[[nodiscard]] nlohmann::json call_path_context(listing::ListingModel& model, const std::vector<PathStep>& path, const GraphContextOptions& options);

/// What a template is given for a function's card: function_context's, with `length`.
[[nodiscard]] nlohmann::json card_context(listing::ListingModel& model, const program::Function& f, const decomp::DecodedFunction* c, const ContextOptions& options,
                                          const GraphContextOptions& graph);
/// A card's answer as its line: the first line that says something, without Markdown's marks or
/// quotes around it, cut at `length` characters (not bytes) with "…".
[[nodiscard]] std::string card_line(std::string_view answer, int length);

/// A side of Explain the Change: a function of a program and its decompile, if there is one.
struct CompareSide {
  listing::ListingModel* model = nullptr;
  const program::Function* function = nullptr;
  const decomp::DecodedFunction* decompiled = nullptr;
};
/// What the comparison counted: its instructions (the function diff's rows), and its blocks where
/// the CFG diff was made.
struct CompareCounts {
  int same = 0, changed = 0, only_a = 0, only_b = 0;
  double similarity = 0;  ///< 0 to 1
  struct Blocks {
    int identical = 0, changed = 0, only_a = 0, only_b = 0;
  };
  std::optional<Blocks> blocks;
};
/// What compare_explain is given: `compare`: `a` and `b`, each {program, function (name, entry,
/// signature), c, lines}; `c_diff`, their C as a unified diff (" " both, "-" A's alone or as it
/// was, "+" B's), and `c_changed`, its lines that aren't the same; `instructions` {same, changed,
/// only_a, only_b, similarity, a percentage}; `blocks` {identical, changed, only_a, only_b} where
/// there are counts. And `truncated`. Each side's C is at most options.lines lines.
[[nodiscard]] nlohmann::json compare_context(const CompareSide& a, const CompareSide& b, const CompareCounts& counts, const GraphContextOptions& options);

/// Cuts a graph's context (blocks_context's, block_path_context's, call_path_context's) until
/// `measure` (tokens in the prompt it makes) is within `budget`: the blocks' disassembly first,
/// then the C from its end; a call path's functions' C, the longest first; a comparison's two C
/// texts, the longer first, then its diff from the end. What went is named in
/// `truncated`. Fails if even a few lines of each are too many.
[[nodiscard]] Result<nlohmann::json> fit_graph_context(nlohmann::json context, int budget, const std::function<Result<int>(const nlohmann::json&)>& measure);

/// The cache's key: what was asked (the action), the code it was about (the context the
/// prompt is made from, before it's cut to fit), the profile and its model, as SHA-256 in hex.
[[nodiscard]] std::string cache_key(std::string_view ask, const nlohmann::json& code, std::string_view profile, std::string_view model);

/// An answer kept: by its key, and by what it's about (`subject`: "card:<entry>", …) in its program.
struct CachedAnswer {
  std::string key, ask, program, subject, title, text, model, profile;
  std::string run;   ///< the run that asked it: its transcript's
  std::string time;  ///< when, ISO 8601, UTC
  Usage usage;
};

/// The graphs' answers, kept in the project's sidecar (ai/answers.json) as they come, the
/// oldest going past a limit; in memory alone without a file. What's damaged in the file reads as
/// if it weren't there.
class AnswerCache {
 public:
  AnswerCache() = default;
  explicit AnswerCache(std::filesystem::path file, std::size_t limit = 2000);

  [[nodiscard]] const CachedAnswer* find(std::string_view key) const;
  /// The newest answer about `subject` in `program`, whatever code it was about.
  [[nodiscard]] const CachedAnswer* latest(std::string_view program, std::string_view subject) const;
  /// Kept in place of one of its key, the newest; written to the file.
  void put(CachedAnswer answer);
  void set_limit(std::size_t limit);
  [[nodiscard]] std::size_t size() const { return answers_.size(); }
  [[nodiscard]] const std::filesystem::path& file() const { return file_; }

 private:
  void trim();
  void write() const;
  void index();

  std::filesystem::path file_;
  std::size_t limit_ = 2000;
  std::vector<CachedAnswer> answers_;  ///< oldest first
  std::unordered_map<std::string, std::size_t> by_key_;                    ///< into answers_
  std::map<std::pair<std::string, std::string>, std::size_t> by_subject_;  ///< (program, subject): the newest's
};

/// Where a project's graph answers are kept: <sidecar>/ai/answers.json.
[[nodiscard]] std::filesystem::path answers_file(const std::filesystem::path& sidecar);

}  // namespace geryon::ai
