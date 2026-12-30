#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/client.hh"
#include "geryon/base/error.hh"

namespace geryon::ai {

/// What a chat shows, an entry at a time: what the user said, an answer, a tool call, a note.
struct ChatEntry {
  std::string kind;  ///< "user", "assistant", "tool", "note"
  std::string text, reasoning, arguments, result;
  bool failed = false;
  std::string function, selection;  ///< a user's message's context chips
  std::string changes;              ///< a note's: the run whose changes it tells of
  std::string navigate;             ///< a navigation tool's suggestion, as JSON
  std::vector<std::string> mentions = {};  ///< a user's message's: what it mentioned with @
  std::vector<std::string> filed = {};     ///< a user's message's: the functions (entries) it's filed under
  std::string when = {};                   ///< an answer's: when it was given
  bool earlier = false;                    ///< an answer asked again: folded above the next
  int steer = -1;                          ///< a message sent while a run went: the step the run saw it at
  int in = 0, out = 0, cached = 0;         ///< an answer's tokens, or a run's that stopped at a limit
  int ms = -1;                             ///< how long an answer or a tool call took; -1 not known
  int history = -1;                        ///< an answer's: how many messages there were once it was said; a message's: before it
  std::vector<std::string> follow_ups = {};  ///< an answer's: the questions to ask next
  bool writes = false;                     ///< a tool's: it changes the program
  bool agent = false;                      ///< a user's message's: sent in Agent
  std::string ended = {};                  ///< a note's: what its turn ended short at ("tokens", "steps", "length", "you"), "nothing" or "unshaped"
  std::int64_t of = 0;                     ///< and how much a limit was
  std::vector<std::string> with = {};      ///< a user's message's: what else of the program went with it
  int steps = 0;                           ///< and the tool calls made by then
  int staged = -1;                         ///< a tool's that writes: how many changes it staged; -1 not known
  std::string along = {};                  ///< a user's message's: what the app told the model with it, to ask it again
  std::string by = {};                     ///< a user's message's: what answered it ("Explain · local"; a question's, the profile)
};

/// What an agent turn changed, kept with its conversation to review again.
struct KeptChanges {
  std::string run;    ///< the turn's run id
  std::string title;  ///< "Chat: rename the globals"
  std::string time;
  std::string model, profile;
  nlohmann::json changes;  ///< the ChangeSet document, as `geryon-cli changeset apply` reads it
  std::vector<std::string> again = {};  ///< the runs it was sent to Review again as, since
};

/// How many changes there are in all of them.
[[nodiscard]] int changes_in(const std::vector<KeptChanges>& kept);

/// A conversation as it's kept in the project's sidecar (`ai/transcripts/<chat>.json`): the
/// messages as the model had them, what the chat showed, and each agent turn's changes.
struct ChatTranscript {
  std::string chat;     ///< "chat-…"
  std::string program;  ///< the program's path in the project
  std::string title;    ///< its own, where it has one (an action's: "Explain · parse_record"); else what was said first
  std::string profile, model;
  std::string started, time;  ///< its first turn's and its last's
  nlohmann::json messages = nlohmann::json::array();  ///< the last turn's system prompt, then the conversation
  std::vector<ChatEntry> entries;
  Usage usage;
  int tool_calls = 0;
  std::vector<KeptChanges> changes;
  bool pinned = false;  ///< first in History
  bool agent = false;   ///< its mode: Agent, which may change the program, rather than Ask
  std::string scope;    ///< how much of the program goes with its messages (selection, function, callees, program); empty as the settings say
  bool report = false;  ///< a batch's report: to read
  nlohmann::json context = nullptr;  ///< what of the program goes with its messages, as the window has it

  /// The conversation without its system prompt, which each turn makes anew.
  [[nodiscard]] nlohmann::json history() const;
  [[nodiscard]] nlohmann::json to_json() const;
  [[nodiscard]] static Result<ChatTranscript> from_json(const nlohmann::json& j);
};

/// A kept conversation, as a list of them shows it.
struct ChatSummary {
  std::string chat, program, time, first;  ///< `first`: what the user said first
  std::string title;                       ///< its own, where it has one
  int turns = 0;                           ///< the user's messages
  int changes = 0;                         ///< what its agent turns changed, all together
  bool pinned = false;
  std::vector<std::string> functions;      ///< the functions its messages went with, as first named
  std::int64_t tokens = 0;                 ///< what all its turns sent and got back
  std::vector<std::string> entries = {};   ///< the functions it's filed under, by entry
};

[[nodiscard]] std::filesystem::path transcripts_dir(const std::filesystem::path& sidecar);
/// Keeps it, as `<chat>.json` in the sidecar's transcripts.
[[nodiscard]] Result<std::filesystem::path> keep_chat(const std::filesystem::path& sidecar, const ChatTranscript& transcript);
[[nodiscard]] Result<ChatTranscript> read_chat(const std::filesystem::path& sidecar, const std::string& chat);
/// A short note pinned to every chat message in a project: what it's about ("Naming") and what it
/// says ("snake_case; globals start g_").
struct PinnedNote {
  std::string label;
  std::string text;
  bool operator==(const PinnedNote&) const = default;
};
/// The project's pinned notes (`ai/pinned.json` in the sidecar); none without the file.
[[nodiscard]] std::vector<PinnedNote> read_pinned(const std::filesystem::path& sidecar);
[[nodiscard]] Result<void> keep_pinned(const std::filesystem::path& sidecar, const std::vector<PinnedNote>& notes);
/// Pinned notes as a prompt's context has them: [{"label", "text"}].
[[nodiscard]] nlohmann::json pinned_context(const std::vector<PinnedNote>& notes);

/// Forgets a kept conversation: its file goes (and with it the changes kept to review again).
[[nodiscard]] Result<void> forget_chat(const std::filesystem::path& sidecar, const std::string& chat);
/// The kept conversations, newest first.
[[nodiscard]] std::vector<ChatSummary> list_chats(const std::filesystem::path& sidecar);
/// A turn's changes by its run id, from whichever conversation kept them.
[[nodiscard]] std::optional<KeptChanges> find_changes(const std::filesystem::path& sidecar, const std::string& run);

/// Changes on their way to review that wait for their program to be opened: what a
/// headless MCP server's clients submit, or a window's for a program it no longer has open. Kept in
/// the sidecar, a file each (`ai/review-incoming/<run>.json`), taken into the review queue when the
/// project and that program are next open.
struct Incoming {
  std::string run;      ///< "run-…"
  std::string program;  ///< the program's path in the project
  std::string client;   ///< who made them: an MCP client's name
  std::string title;
  std::string time;
  nlohmann::json changes;  ///< the ChangeSet document
  std::filesystem::path file;  ///< where it's kept, once read
};
[[nodiscard]] std::filesystem::path incoming_dir(const std::filesystem::path& sidecar);
[[nodiscard]] Result<std::filesystem::path> keep_incoming(const std::filesystem::path& sidecar, const Incoming& incoming);
/// What waits, the oldest first.
[[nodiscard]] std::vector<Incoming> read_incoming(const std::filesystem::path& sidecar);

/// An agent turn, or the changes an MCP client sent, as the AI's runs list them once ended: kept
/// in the sidecar (`ai/runs.json`) for a week.
struct RunRecord {
  std::string kind = "agent";  ///< "agent", "mcp"
  std::string run;      ///< its run id: its changes' and its records'
  std::string client;   ///< an MCP client's name
  std::string chat;     ///< the conversation it's in
  std::string program;  ///< the program's path in the project
  std::string title;    ///< what the user said, cut short
  std::string started, time;  ///< when it began and when it ended
  int steps = 0, max_steps = 0;              ///< tool calls made, and allowed
  std::int64_t tokens = 0, max_tokens = 0;   ///< spent, and its budget
  /// How it ended. An agent turn: "answered", "stopped" (by the user), "limit" (its steps or
  /// budget ran out), "failed". MCP changes: "sent" (to review), "applied", "waiting" (for their
  /// program to be opened), "none" (none fit the program).
  std::string ended;
  std::string why;   ///< a failure's or a limit's words
  int changes = 0;   ///< the changes it proposed
  int steers = 0;    ///< an agent turn's: the steers that reached it
  int from = 0, to = 0;  ///< an agent turn's entries in its conversation (what the chat showed): [from, to)

  [[nodiscard]] nlohmann::json to_json() const;
  [[nodiscard]] static RunRecord from_json(const nlohmann::json& j);
};

/// Keeps a run's record, in place of any it had, with those since `since` (a time as utc_now
/// writes it); older ones go.
[[nodiscard]] Result<void> keep_run(const std::filesystem::path& sidecar, const RunRecord& turn, const std::string& since);
/// The records kept, those that ended since `since`, the newest first.
[[nodiscard]] std::vector<RunRecord> kept_runs(const std::filesystem::path& sidecar, const std::string& since);
/// The time `days` ago, as utc_now writes it.
[[nodiscard]] std::string utc_days_ago(int days);

/// The time now, as transcripts and records write it: "2026-11-17T09:30:00Z".
[[nodiscard]] std::string utc_now();

}  // namespace geryon::ai
