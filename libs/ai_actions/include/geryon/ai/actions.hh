#pragma once

#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/client.hh"
#include "geryon/ai/context.hh"
#include "geryon/ai/probe.hh"
#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/program/address.hh"

namespace geryon::ai {

class Prompts;

/// One of the AI's actions on a function: the prompt it asks with, and what comes of the answer:
/// text for the AI panel, proposals for review, or JSON of its schema for the host to read
/// (Triage's).
struct ActionSpec {
  enum class Answer { Text, Proposals, Json };
  std::string id;      ///< "explain", "name" …; the command is ai.action.<id>
  std::string title;   ///< "Explain"
  std::string prompt;  ///< its template's name
  Answer answer = Answer::Text;
  bool addresses = false;  ///< the C goes with each line's address
  bool target = false;     ///< it's about a variable: the one the cursor's on
  nlohmann::json schema;   ///< a Proposals action's answer, as a JSON schema
  bool graph = false;      ///< its context is a graph's (graph_ai.hh), cut to fit by fit_graph_context
  bool lenient = false;    ///< an answer not of its shape, twice, is kept as its words rather than failing (a card's)
};

/// Explain, summarize, name, retype, comment, struct, vulnerabilities and tags, in that order.
[[nodiscard]] const std::vector<ActionSpec>& actions();
/// An action by its id, or by an id it had before it was renamed ("summarise").
[[nodiscard]] const ActionSpec* find_action(std::string_view id);
/// Explain's and Vulnerabilities' cards: the action answering in JSON of a shape of its own, each
/// line of its C after its address so its claims can cite them, and lenient. None for the rest.
[[nodiscard]] const ActionSpec* card_action(std::string_view id);
/// A card's answer as Markdown: for Copy, a plate comment and a batch's report. Its citation
/// marks stay as "[1]".
[[nodiscard]] std::string card_markdown(std::string_view id, const nlohmann::json& answer);

/// One change an AI proposes, with what its provenance record needs.
struct Proposal {
  changeset::Item item;                 ///< what applies it, its source the AI's
  std::vector<changeset::Item> before;  ///< what it needs applied first (a structure's definition)
  std::string kind;                     ///< "Rename function", "Rename variable", "Retype variable", "Set signature", "EOL comment" …
  program::Address at;                  ///< where it is, and where its record goes
  std::string about;                    ///< what its record is about (listing::provenance_content)
  std::string where;                    ///< as review shows it: "00101190", "corpus_main: pcVar1"
  std::string now, proposed;
  int confidence = -1;  ///< percent; -1 for none given
  std::string reason;
  bool checked = true;  ///< ticked to begin with: not if it replaces what the AI row protects
  std::string warning;  ///< why it isn't: "replaces a name you wrote"
  std::string missing_type;     ///< the type it takes that the program hasn't got ("session_t"): it can't be applied till it has
  std::string previous_source;  ///< what made what it replaces, for Revert: "default", "analysis", "imported", "user", "ai"
  /// A structure member's offset, which its type's editor finds it by when it stages the change:
  /// the item's ordinal is the type's as the run saw it.
  std::optional<std::int64_t> member_offset;
};

/// What to look at before a proposal's accepted: the type it takes that isn't there, or what it
/// replaces; "" for nothing.
[[nodiscard]] std::string caution(const Proposal& p);

/// A proposal as the review queue keeps it (the window's, a batch's in the sidecar): with where it
/// is as the program reads it back, and its function's entry.
[[nodiscard]] nlohmann::json proposal_to_json(const Proposal& p, const std::string& at, const std::string& entry);
struct KeptProposal {
  Proposal proposal;
  std::string at, entry;
};
[[nodiscard]] std::optional<KeptProposal> proposal_from_json(const nlohmann::json& j);

/// What a function is to an action: the model it's read from, its decompile if there is one, and
/// the variable an action about one is about.
struct ActionSubject {
  const listing::ListingModel* model = nullptr;
  const program::Function* function = nullptr;
  const decomp::DecodedFunction* decompiled = nullptr;
  std::string target;  ///< a variable's name, as the decompile has it
};

/// The variable a struct action is about, for its prompt: {"name", "type", "storage"}; null
/// where there's no such variable.
[[nodiscard]] nlohmann::json target_context(const ActionSubject& subject);

/// A Proposals action's answer read into proposals: what doesn't fit the function (a variable it
/// hasn't, an address outside it, a name that isn't a C identifier, the same change twice) is
/// left out and said in `dropped`. `row` is the overwrite policy's AI row: what it wouldn't let
/// the AI replace arrives unchecked, with a warning.
struct ReadAnswer {
  std::vector<Proposal> proposals;
  std::vector<std::string> dropped;
};
[[nodiscard]] ReadAnswer read_answer(const ActionSpec& action, const nlohmann::json& answer, const ActionSubject& subject, const edit::OverwriteRow& row);

/// An agent's writes as proposals for review: an item each, with what its record is
/// about, what it replaces now and whether the overwrite policy's AI row protects that,
/// in the program as it is now. An item with nothing for a record to be about (a tag, a type's
/// definition) is a proposal with none.
/// `own_sources`: each item keeps its own source, for a ChangeSet that isn't the AI's.
[[nodiscard]] ReadAnswer proposals_from_changeset(const changeset::ChangeSet& changes, const listing::ListingModel& model, const edit::OverwriteRow& row,
                                                  bool own_sources = false);

/// Who made a run, for its records.
struct RunInfo {
  std::string run;      ///< its id, which its transcript is kept by
  std::string model;    ///< as the endpoint named it
  std::string profile;
  std::string client;   ///< "built-in", an MCP client's name, a script's path
  std::string time;     ///< ISO 8601, UTC
};

/// A proposal and the run it's of.
struct RunProposal {
  const Proposal* proposal = nullptr;
  const RunInfo* run = nullptr;
};
/// Proposals as one ChangeSet: each one's items, its source the AI's, then its provenance record
/// (provenance_set, its hash worked out as it applies), reviewed or not. In an order that lets
/// each find what it's about: a signature, whose text has the names there are now, then types,
/// then the rest, and last the variables' names; a signature's record is of what they all left.
[[nodiscard]] changeset::ChangeSet proposals_changeset(std::vector<RunProposal> proposals, bool reviewed, std::string label);
/// One run's.
[[nodiscard]] changeset::ChangeSet proposals_changeset(const std::vector<const Proposal*>& proposals, const RunInfo& run, bool reviewed, std::string label);

/// Items that mark what an AI applied as reviewed, or as a person's ("Mark as mine": the record
/// goes), from the records the program has: none where there's no AI record of it.
[[nodiscard]] changeset::ChangeSet review_changeset(const listing::ListingModel& model, const std::vector<std::pair<program::Address, std::string>>& items,
                                                  bool reviewed, const std::string& reviewer, std::string label);

/// Items that put back what an AI's changes replaced, as their records have it (the value, and
/// for a name what made it), and forget the records: Revert. What has no record, or no value
/// before it, is left as it is.
[[nodiscard]] changeset::ChangeSet revert_changeset(const listing::ListingModel& model, const std::vector<std::pair<program::Address, std::string>>& items, std::string label);

/// A chat about a function, from its prompt to its answer: the messages rendered and fitted to
/// the budget, and for a Proposals action, its answer as JSON, asked for again once with what
/// was wrong if it isn't JSON of the action's shape.
struct ActionRequest {
  const ActionSpec* action = nullptr;
  nlohmann::json context;  ///< function_context's, with `target` for an action about a variable
  const Prompts* prompts = nullptr;
  Capabilities capabilities;
  int context_window = 0;  ///< the profile's or the probe's; 0: not known, so not fitted
  ContextOptions options;
  bool stream = true;
  /// The thread's conversation before it, for an action run in one: after the system prompt,
  /// before the action's own message, and counted in the budget.
  nlohmann::json history = nlohmann::json::array();
  std::string also = {};  ///< what the user said with it ("/explain the error path"): after the action's own message
};
struct ActionResult {
  std::string text;       ///< a Text action's answer; a Proposals action's as it came
  std::string reasoning;
  nlohmann::json answer;  ///< a Proposals action's, as JSON
  nlohmann::json messages;
  Usage usage;
  std::string model;
  int attempts = 0;  ///< chats it took: 2 when the first answer wasn't of the shape asked
  std::vector<std::string> truncated;  ///< what was left out of the context to fit
};

/// The messages an action's prompt makes, fitted to the budget: and what was left out.
[[nodiscard]] Result<std::pair<nlohmann::json, std::vector<std::string>>> action_messages(const ActionRequest& request);

/// Runs an action on `client`, on its thread: `on_delta` streams the answer, `done` says how it
/// ended (Errc::Canceled when cancel() stopped it).
class ActionRun {
 public:
  /// How it ended, and what it spent over every attempt: an answer that failed (not of the shape
  /// asked, cut off at its limit) cost its tokens too, which a budget has to count.
  using Done = std::function<void(Result<ActionResult>, const Usage& spent)>;
  static std::shared_ptr<ActionRun> start(std::shared_ptr<Client> client, ActionRequest request, Client::OnDelta on_delta, Done done);
  void cancel();

 private:
  struct State;
  std::shared_ptr<State> state_;
};

/// The JSON in an answer: the whole of it, or the first object in it (after a ```json fence or
/// some words before it).
[[nodiscard]] Result<nlohmann::json> answer_json(std::string_view text);
/// Whether JSON is of a Proposals action's shape: why not, if it isn't.
[[nodiscard]] Result<void> check_shape(const ActionSpec& action, const nlohmann::json& answer);

}  // namespace geryon::ai
