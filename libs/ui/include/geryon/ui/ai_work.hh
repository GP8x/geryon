#pragma once

#include <array>
#include <QObject>
#include <QDate>
#include <QString>
#include <QTimer>
#include <QStringList>

#include <chrono>
#include <cstdint>
#include <functional>

#include <filesystem>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <string_view>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/context.hh"
#include "geryon/ai/actions.hh"
#include "geryon/ai/batch.hh"
#include "geryon/ai/external_tools.hh"
#include "geryon/ai/graph_ai.hh"
#include "geryon/ai/brief.hh"
#include "geryon/ai/transcript.hh"
#include "geryon/ai/type_action.hh"
#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/answer_blocks.hh"

namespace geryon::program {
struct Function;
}
namespace geryon::decomp {
struct DecodedFunction;
}
namespace geryon::listing {
class ListingModel;
}

namespace geryon::ai {
struct AgentEvent;
struct AgentResult;
}

namespace geryon::ui {

class AiHost;
struct DecompiledResult;
class ProgramDocument;
class Workspace;

/// An answer in the AI panel: one run of an action, as it streams in.
struct AiAnswer {
  enum class State { Running, Done, Failed, Stopped };
  int id = 0;
  QString action;    ///< "explain"
  QString title;     ///< "Explain corpus_main"
  QString program;   ///< the program's path in the project
  program::Address entry;
  QString text;      ///< Markdown, as it comes; a proposals action's summary; a card's, as Markdown
  QString card;      ///< a card's answer (Explain's, Vulnerabilities'), its JSON
  bool unshaped = false;  ///< asked as a card, answered otherwise: its words as they came
  QString reasoning;
  State state = State::Running;
  QString error;
  QString model, profile;
  int prompt_tokens = 0, completion_tokens = 0, cached_tokens = 0;
  QStringList truncated;  ///< what was left out of the prompt to fit
  QStringList dropped;    ///< what was left out of a proposals answer
  int proposals = 0;
  QString thread;  ///< the thread it opened, which shows it
  /// Done: what was asked and answered, without the system prompt: its thread's history, for a
  /// follow-up there.
  nlohmann::json history = nlohmann::json::array();
  bool reopened = false;  ///< a kept transcript or batch shown again: its thread is to read, not kept
  bool report = false;    ///< a text batch's report: its thread opens behind, for History and Runs
  bool kept = false;      ///< proposed as its comment already (Keep)
  bool applied = false;   ///< its proposals were applied without review
  QString run;            ///< its run's id: its transcript's, and its records'
  QString transcript;     ///< where its transcript is kept, if it is
  /// A graph's answer: kept from when it was asked before (`asked`), nothing sent; where
  /// Keep as Pre-comment puts a summary; and whether Ask Afresh can ask it again.
  bool cached = false;
  QString asked;
  std::optional<program::Address> comment_at;
  bool afresh = false;
};

/// A run's proposals waiting for review, kept in the project's sidecar.
struct ReviewRun {
  struct Item {
    ai::Proposal proposal;
    QString at;     ///< where, as the program reads it back ("ram:101190"); none for a type
    QString entry;  ///< its function's, where the run's changes are of many (a chat's)
  };
  /// A type's run: where the type is, its proposals staged in its editor when taken.
  struct TypeTarget {
    QString program;  ///< the program's path in the project; none for an archive's type
    QString archive;  ///< the archive's location; none for a program's
    std::string path;  ///< the type's path when it ran
    std::int64_t universal_id = 0;  ///< found by it where the path's gone
    bool is_enum = false;
  };
  QString id;      ///< the run's
  QString title;   ///< "Name corpus_main"
  QString source;  ///< "AI action · mock-model on local"
  /// The AI's: accepted with its provenance records. Else another's (Port's, Program Diff's),
  /// accepted as its items are, and shown whether or not the AI is on.
  bool ai = true;
  QString program;
  QString entry;  ///< its function's, as the program reads it back; none for a chat's run
  ai::RunInfo info;
  std::vector<Item> items;
  std::optional<TypeTarget> type;  ///< a type's run's
};

/// What Ask AI on a type runs with: where the type is, what the model's given (its
/// pointers good while the editor that made it is), and the answer's title.
struct AiTypeSubject {
  ReviewRun::TypeTarget target;
  ai::TypeSubject subject;
  QString title;
};

/// An entry of the chat: what the user said, what the AI answered, a tool it called, or a note
/// (the changes it made, why it stopped).
struct AiChatEntry {
  enum class Kind { User, Assistant, Tool, Note };
  Kind kind = Kind::Note;
  QString text;         ///< the user's words, the answer's Markdown, the tool's name, the note's Markdown
  QString reasoning;    ///< an answer's, where the model gave it apart
  QString arguments;    ///< a tool call's, as JSON
  QString result;       ///< a tool's, as JSON or its words, cut short where it's very long; a failed turn's raw message
  bool failed = false;  ///< a tool that gave an error; a turn that failed
  bool writes = false;  ///< a tool's: it changes the program (staged, for review)
  int staged = -1;      ///< and how many changes it staged; -1 not known
  bool agent = false;   ///< a user's message's: sent in Agent
  QString function;     ///< a user's message's: the function whose context went with it
  QString selection;    ///< a user's message's: the selection whose context went with it
  QStringList mentions = {};  ///< a user's message's: what it mentioned with @
  QStringList filed = {};     ///< a user's message's: the functions (entries) it's filed under
  QString changes;      ///< a note's: the run whose changes it tells of, to review again
  QString navigate;     ///< a navigation tool's call, suggested rather than done: its action, as JSON
  int ask = 0;          ///< a note asking to let an external tool run, while it waits
  int answer = 0;       ///< an action's answer it shows, or asked for (an AiAnswer's id), while this session has it
  int in = 0, out = 0, cached = 0;  ///< an answer's tokens: its turn's
  int ms = -1;                      ///< how long it took, an answer or a tool's call; -1 not known
  qint64 began = 0;                 ///< a tool's call under way: when it began (ms since the epoch)
  /// A note's: what its turn ended short at ("tokens", "steps", "length", "you"), "nothing" where
  /// the model said nothing, or "unshaped", an answer that should have been a card and came as
  /// words; with a limit, how much it was, and the tool calls made (its tokens are `in` and `out`).
  QString ended = {};
  std::int64_t of = 0;
  int steps = 0;
  int history = -1;                 ///< an answer's: the history's length once it was said, where Branch from here cuts it; a message's: before it, where Retry does
  QStringList follow_ups = {};      ///< the questions the model suggests asking next
  QString when = {};                ///< an answer's: when it was given (UTC)
  bool earlier = false;             ///< asked again: folded above the answer that followed
  int steer = -1;                   ///< a message sent while an agent run went (a steer): the step the run saw it at; -1 not one
  bool steer_waiting = false;       ///< a steer the run hasn't seen yet
  QStringList with = {};  ///< a user's message's: what else of the program went with it, as its chips said
  QString along = {};     ///< a user's message's: what the app told the model with it (attach_text())
  QString by = {};        ///< a user's message's: what answers it ("Explain · local-vllm"; a question's, the profile)
};

/// What a graph asks the AI: a region's or blocks' summary, a path explained, cards'
/// lines. Each item is one question: its context made once the functions it needs are
/// decompiled, then answered from the cache (the same question about the same code, profile and
/// model) or asked.
struct GraphAsk {
  struct Item {
    QString subject;  ///< what the cache keeps its newest answer by: "card:<entry>", "blocks:<entry>:<starts>" …
    QString name;     ///< its section's heading where the ask has many (a function's name)
    std::vector<program::Address> decompile;  ///< the functions whose decompiles it needs, by entry
    /// Its context, made on the window's thread once they're decompiled (a decompile that failed
    /// is none): why not, if it can't be made.
    std::function<Result<nlohmann::json>(listing::ListingModel& model, const std::vector<const decomp::DecodedFunction*>& decompiled)> context;
  };
  QString action;  ///< a graph action's id (ai::graph_actions): graph.blocks, graph.card …
  QString title;   ///< "Summarize loop at 00101190 of ackermann"
  std::shared_ptr<ProgramDocument> document;
  program::Address entry;  ///< the function it's about, if one is
  std::vector<Item> items;
  bool batch = false;  ///< on the batch role's profile, at its concurrency (cards, several at once)
  bool fresh = false;  ///< asked anew, not from the cache
  QString thread = {};  ///< asked again in this thread: its answer comes under the earlier one
  QString profile = {};  ///< the profile it's asked on; empty: the actions' (the batch role's)
  std::optional<program::Address> comment_at;  ///< where Keep as Pre-comment puts a summary
  /// Told each item's answer as it comes, from the cache too, on the window's thread: its text,
  /// and the model and profile that gave it.
  std::function<void(const Item& item, const QString& text, const QString& model, const QString& profile)> answered;
};

/// Blocks of a function's graph the chat is told of: the function, by its entry, and each
/// block, with where it goes.
struct AiBlocks {
  program::Address function;
  std::vector<ai::BlockSpan> spans;
};

/// The chat: one conversation at a time, about the program in front at its first message.
/// How much of the program a thread's messages take in, each wider than the one before: the
/// selection; the function the cursor is in; its callees' C too; the program's overview too.
enum class ChatScope { Selection, Function, Callees, Program };

/// Something of the program that goes with a thread's messages, added to them with +.
struct ContextItem {
  enum class Kind { Function, Type, String, Range, Callers, Callees, References, Overview, Notes };
  Kind kind = Kind::Function;
  QString name;        ///< as its chip says it
  std::string at;      ///< the address it's about, as the program writes it; a range's first
  std::string to;      ///< a range's last
  std::int64_t type = 0;                           ///< a type's id
  ai::FunctionForm form = ai::FunctionForm::Both;  ///< a function's
  std::string told = {};  ///< what was said of it last in the thread, not to say it again as it was
  [[nodiscard]] bool same(const ContextItem& o) const { return kind == o.kind && at == o.at && to == o.to && type == o.type; }
};

/// What of the program goes with a thread's messages: the function the cursor is in, while it
/// follows, the selection, and what was added.
struct ChatContext {
  std::vector<ContextItem> items = {};
  bool follow = true;                              ///< the cursor's function goes (as the scope says)
  std::optional<ai::FunctionForm> form = std::nullopt;  ///< the cursor's function's; none: the setting's
  /// The function and the selection whose chip × or + turned the other way than they'd be, and
  /// their program.
  std::optional<program::Address> function_flipped = std::nullopt;
  std::optional<program::AddressSet> selection_flipped = std::nullopt;
  QString flipped_program = {};
  [[nodiscard]] nlohmann::json to_json() const;
  [[nodiscard]] static ChatContext from_json(const nlohmann::json& j);
};

struct AiChat {
  QString id;       ///< "chat-…", which its transcript is kept by
  QString program;  ///< the program's path in the project; none for a chat with nothing open
  std::vector<AiChatEntry> entries;
  std::vector<QString> queued = {};  ///< messages waiting for its answer to end, sent then, the first first
  bool running = false;
  QString model, profile;
  QString chosen;  ///< the profile picked for it, if one was; else the chat role's (ai.chat.profile)
  QString asking;  ///< the host a message waits on, asked about in the thread before it's sent
  int prompt_tokens = 0, completion_tokens = 0, cached_tokens = 0;
  int tool_calls = 0;
  QString transcript;  ///< where it's kept, if it is
  QString started;     ///< its first turn's time
  QString time;        ///< its last turn's
  QString title;       ///< its own, where it has one (an action's); else what was said first names it
  /// The conversation as the model has it, without the system prompt, which each turn makes anew.
  nlohmann::json history = nlohmann::json::array();
  /// What its agent turns changed, kept to review again.
  std::vector<ai::KeptChanges> kept;
  /// The system prompt its last turn was sent, kept with its transcript.
  nlohmann::json system = nlohmann::json::array();
  /// What it said of a function and of a selection last, not to say them again as they were.
  std::string last_function_context, last_selection_context, last_overview_context;
  /// The action it was opened for (an AiAnswer's id), while this session has it: it streams in
  /// as the thread's first answer; Stop stops it; Keep and Ask afresh act on it.
  int answer = 0;
  bool settled = false;  ///< that answer ended, and the thread says how
  bool read_only = false;  ///< a kept transcript's or a batch's report: to read, not to carry on or keep
  bool report = false;     ///< a batch's report: to read, and kept so History has it after a restart
  bool pinned = false;     ///< first in History
  bool agent = false;      ///< its mode: Agent, which may change the program; a new one starts in Ask
  std::optional<ChatScope> scope = std::nullopt;  ///< none: as the chip settings say
  QString brief = {};      ///< a program whose brief goes with its next message (Ask about this)
  QString along = {}, along_name = {};  ///< what the app tells the model with its next message, and the chip that says so
  ChatContext context = {};
};

/// The AI's work in a workspace: actions run on functions, their answers for the AI panel,
/// the chat, and the proposals waiting for review, or applied at once while review is off
/// (ai.review.enabled) or auto-applied for the session.
class AiWork : public QObject {
  Q_OBJECT

 public:
  AiWork(Workspace& workspace, AiHost& host);
  ~AiWork() override;
  [[nodiscard]] AiHost& host() const { return host_; }

  /// Starts an action on a function of a program that's open: what it says goes to the AI panel,
  /// what it proposes to review. `target` is the variable a struct action is about. `thread`:
  /// the thread it's asked in, with that thread's conversation before it (an action from `/`,
  /// with what was typed after it as `also`);
  /// none, a thread of its own. The answer's id, or why it can't start (the AI's off, the
  /// profile's not allowed, the thread's answering …). On `profile`, where it isn't the actions'.
  [[nodiscard]] Result<int> run(const std::shared_ptr<ProgramDocument>& document, const program::Function& function, const QString& action, const QString& target = {},
                                const QString& thread = {}, const QString& also = {}, const QString& profile = {});
  void stop(int answer);
  /// The program's triage: the functions that matter most decompiled, then one request with an
  /// overview of the program fitted to the budget, on the actions profile. Its answer is a card
  /// (a brief's), kept as the program's brief. In `thread` and on `profile` as run() does.
  [[nodiscard]] Result<int> triage(const std::shared_ptr<ProgramDocument>& document, const QString& thread = {}, const QString& profile = {});
  /// A program's brief, as kept: none before its first triage.
  [[nodiscard]] std::optional<ai::Brief> brief(const QString& program) const;
  /// The thread in front's next message takes the program's brief with it (none: it doesn't).
  void attach_brief(const QString& program);
  /// The same with a text of the app's own (a document to change, and how to answer): it's told
  /// to the model, the message stays the user's words, with `name` as a chip. For the next send()
  /// alone, whether it's sent or refused.
  void attach_text(const QString& name, const QString& text);
  /// Ask AI on a type: the type's context made now from `subject` (its
  /// pointers only read during the call), the answer read into proposals for its editor, to
  /// review or staged at once while review is off. The answer's id, or why it can't start. On
  /// `profile` as run() is.
  [[nodiscard]] Result<int> run_type(const ReviewRun::TypeTarget& target, const ai::TypeSubject& subject, const QString& title, const QString& profile = {});
  /// Translate with the AI: the strings starting in `where` (at most
  /// ai.translate.max_strings) translated into ai.translate.language; the translations apply at
  /// once, marked the AI's, unless ai.review.translations sends them through review. The answer's
  /// id, or why it can't start (no strings there). On `profile` as run() is.
  [[nodiscard]] Result<int> run_translate(const std::shared_ptr<ProgramDocument>& document, const program::AddressSet& where, const QString& profile = {});
  /// Stages a type's proposals in its editor (opened if it isn't), in the window in front: how
  /// many were staged.
  [[nodiscard]] Result<int> stage_type(const ReviewRun::TypeTarget& target, const std::vector<ai::Proposal>& proposals);

  [[nodiscard]] const std::vector<AiAnswer>& answers() const { return answers_; }
  [[nodiscard]] const AiAnswer* answer(int id) const;
  /// Keep: an Explain's or Summarize's answer as the function's plate comment, a graph's summary as
  /// its region's pre-comment, proposed (applied with review off); its thread says so, its card
  /// while it waits in Review.
  Result<void> keep_answer(int id);
  /// A card's finding (Vulnerabilities', by its place in the answer) kept as a bookmark at the
  /// first line it rests on, or as that line's end-of-line comment: proposed, as a kept answer
  /// is; the thread says so.
  Result<void> propose_finding(int answer, int finding, bool bookmark);
  /// An explain or summarize answer as a proposal of the function's plate comment.
  [[nodiscard]] Result<void> propose_plate_comment(int answer);

  /// What a graph asks, on request: one answer in the AI panel for the whole ask (a
  /// section an item where it has many), each item's from the cache where the same was asked of
  /// the same code with the same profile and model (ai.graph.cache, unless `fresh`), else asked,
  /// its transcript and its cost kept as an action's are. The answer's id, or why it can't start.
  [[nodiscard]] Result<int> ask_graph(GraphAsk ask);
  /// The graph's question an answer came from, asked again, not from the cache: the new answer's id.
  [[nodiscard]] Result<int> ask_afresh(int answer);
  /// The newest answer kept about `subject` in a program (a card's summary), whatever code it was
  /// about; none if there isn't one.
  [[nodiscard]] std::optional<QString> kept_answer(const QString& program, const QString& subject) const;
  /// A graph's answer: where it's kept, for tests.
  [[nodiscard]] const ai::AnswerCache& answer_cache() const { return cache_; }
  /// A pre-comment at `at` from an AI's summary (a folded region's), as a proposal: to
  /// review, or applied at once while review is off, as other proposals are.
  [[nodiscard]] Result<void> propose_pre_comment(const std::shared_ptr<ProgramDocument>& document, program::Address at, const QString& text, const QString& title,
                                                 const QString& model, const QString& profile);
  /// An answer's summary (Keep as Pre-comment in the AI panel) at its comment_at.
  [[nodiscard]] Result<void> propose_pre_comment(int answer);

  [[nodiscard]] const std::vector<ReviewRun>& review() const { return review_; }
  [[nodiscard]] int pending() const;
  /// A ChangeSet that isn't the AI's, for review: Port's, Program Diff's. Each item is a
  /// proposal as proposals_from_changeset makes it, one the overwrite policy's AI row protects
  /// unticked; accepted, it applies as its items are, with no AI record. Gives what
  /// the Review panel now holds of it.
  [[nodiscard]] Result<QString> review_changes(ProgramDocument& document, const changeset::ChangeSet& changes, const QString& title, const QString& source);
  /// Whether a run that isn't the AI's waits for review.
  [[nodiscard]] bool has_other_runs() const;
  void set_checked(const QString& run, int item, bool checked);
  struct Tick {
    QString run;
    int item = 0;
    bool on = false;
  };
  /// Several ticked or unticked as one change.
  void set_checked(const std::vector<Tick>& ticks);
  /// Applies a run's items (by index) to their program, which has to be open, as one step of
  /// undo, marked AI · reviewed; they leave the queue. How many applied.
  [[nodiscard]] Result<int> accept(const QString& run, const std::vector<int>& items);
  /// Several runs' items, each by its run and its index in it: what they change in one program is
  /// one step of undo all the same.
  [[nodiscard]] Result<int> accept(const std::vector<std::pair<QString, int>>& items);
  /// Takes a run's items (by index) out of the queue, not applied. The AI's are kept with their
  /// run in rejected(), to restore.
  void reject(const QString& run, const std::vector<int>& items);
  void reject(const std::vector<std::pair<QString, int>>& items);
  /// Defines what a proposal needs first (a structure), as proposed, one step of undo, and keeps
  /// the proposal waiting without it: Accept then applies the rest with the type as it stands.
  /// The type's id.
  [[nodiscard]] Result<std::int64_t> define_first(const QString& run, int item);
  /// What was rejected of the AI's runs, in the sidecar with the queue until cleared, the
  /// newest run last. What a port or a diff brought isn't kept.
  [[nodiscard]] const std::vector<ReviewRun>& rejected() const { return rejected_; }
  /// Puts rejected items (by index) back in review, in their run.
  void restore(const QString& run, const std::vector<int>& items);
  void clear_rejected();
  /// Those cleared, back (Undo), before what was rejected since.
  void restore_rejected(std::vector<ReviewRun> runs);
  /// Proposals apply without review for the rest of the session.
  [[nodiscard]] bool auto_apply() const { return auto_apply_; }
  void set_auto_apply(bool on);
  /// The proposals waiting at a function of a program, with their runs: what the inline diff shows.
  struct Pending {
    const ReviewRun* run;
    int index;
  };
  [[nodiscard]] std::vector<Pending> pending_in(const QString& program, program::Address entry) const;

  /// Sends a message in the chat, about `document`'s program (the chat's own, once it has one).
  /// `function` and `selection` are its context chips': the function whose context goes
  /// with it, or none, and the addresses whose listing does, or none. The tools read the program;
  /// with `agent`, the write tools are offered too, and what they change goes to
  /// review when the turn ends, or applies while review is off. Why it can't be sent, if it
  /// can't (it's answering already, the AI's off …). With `blocks`, the selection is blocks of a
  /// function's graph (Ask AI About the Selected Blocks): their disassembly and C go with
  /// it, not the selection's listing.
  /// What a message mentions with @ (`@parse_record`, `@"handshake failed"`, `@0010167a`): its
  /// context goes with it.
  struct Mention {
    answer::Entity entity = answer::Entity::None;
    QString name;
    program::Address at;
    std::int64_t type = 0;  ///< a type's id
  };
  [[nodiscard]] Result<void> send(const std::shared_ptr<ProgramDocument>& document, const program::Function* function, const program::AddressSet& selection,
                                  const QString& text, bool agent, std::optional<AiBlocks> blocks = std::nullopt, std::vector<Mention> mentions = {});
  /// Stops the turn under way in that thread: what its tools changed is dropped.
  void stop_chat(const QString& chat, bool keep = false);
  /// Stops the agent turn of that run.
  void stop_turn(const QString& run, bool keep = false);
  /// A message waits on the question about `host` (host[:port]), or none does now.
  void set_asking(const QString& host);
  /// A new thread in front. The one that was stays for the session (History lists it), a turn
  /// answering in it going on; it's kept in its transcript as before.
  void new_chat();
  /// The profile the chat's next message goes to: the one picked for it, else the chat role's.
  [[nodiscard]] QString chat_profile() const;
  /// Picks the chat's profile, for it alone.
  void set_chat_profile(const QString& name);
  /// Sets the chat's mode, kept with it: Agent, or Ask.
  void set_chat_agent(bool agent);
  /// A function's summary as kept: the newest Explain or Summarize answer's first sentence.
  struct FunctionSummary {
    QString text, model, time;
  };
  [[nodiscard]] std::optional<FunctionSummary> summary_of(const QString& program, program::Address entry) const;
  /// Ghost names: the function in front, asked about in the background when they're on (the
  /// setting and the batch profile's flag), one at a time; a later one waits for the one under
  /// way, the newest only. Nothing if what's kept is of the same code.
  void want_ghosts(const std::shared_ptr<ProgramDocument>& document, const program::Function& function, std::shared_ptr<const DecompiledResult> decompiled);
  /// The default names of a function and what's suggested for each, as kept.
  [[nodiscard]] std::map<QString, QString> ghosts_of(const QString& program, program::Address entry) const;
  /// A ghost taken (applied as reviewed) or dropped (not shown again for that code).
  [[nodiscard]] Result<void> take_ghost(const QString& program, program::Address entry, const QString& name);
  /// Every ghost of the function at once, as one change; how many.
  [[nodiscard]] Result<int> take_ghosts(const QString& program, program::Address entry);
  /// Why the AI suggests what it does for `name`; empty where it didn't say.
  [[nodiscard]] QString ghost_reason(const QString& program, program::Address entry, const QString& name) const;
  void drop_ghost(const QString& program, program::Address entry, const QString& name);
  /// A program's project notes, and kept again (notes_changed).
  [[nodiscard]] ai::Notes notes(const QString& program) const;
  /// Kept, each section's author as `by` changed it (a section as it was keeps its own).
  [[nodiscard]] Result<void> set_notes(const QString& program, const ai::Notes& notes, const ai::SectionAuthor& by = {});
  /// An answer filed in a program's notes, as a section of its own.
  [[nodiscard]] Result<void> add_to_notes(const QString& program, const QString& title, const QString& markdown, const QString& model = {});
  /// Whether ghost names may be asked now: on, and the batch profile allows them.
  [[nodiscard]] bool ghosts_on() const;
  /// Ghost names' background requests today, in this session: the functions asked about, and
  /// their tokens in and out together (Runs' line).
  struct GhostTally {
    int functions = 0;
    std::int64_t tokens = 0;
  };
  [[nodiscard]] GhostTally ghost_tally() const;
  /// What the sidecar says of a data type the AI defined (a type has no address for the program
  /// to keep its record by): the latest record for the type of that path, or of that name.
  struct TypeRecord {
    std::string path;
    bool ai = false, reviewed = false;
    std::string model, run, time, reason;
  };
  [[nodiscard]] std::optional<TypeRecord> type_record(const ProgramDocument& document, std::string_view name) const;
  /// One of them marked reviewed (an AI record, reviewed) or yours (none of the AI's): a record
  /// added to the sidecar, the newest saying.
  [[nodiscard]] Result<void> mark_type(ProgramDocument& document, const std::string& path, bool reviewed);
  /// What a batch would send, without sending: each function's prompt as the batch makes it
  /// (from its disassembly where its C isn't in hand), measured on up to `most` of them and the
  /// rest taken to be like them; an answer allowance; the cost at the profile's prices.
  struct BatchEstimate {
    int functions = 0, measured = 0;
    std::int64_t average = 0, largest = 0, total_in = 0, out = 0;
    QString largest_name;
    int too_big = 0;  ///< over the context window: cut to fit
    int window = 0;
    std::optional<double> cost;
    double seconds = 0;  ///< at the chosen concurrency, at a stated speed
  };
  [[nodiscard]] BatchEstimate estimate_batch(const std::shared_ptr<ProgramDocument>& document, const QString& action, const std::vector<std::string>& entries,
                                             const std::string& profile, int concurrency, std::size_t most = 200) const;
  /// The threads about the function at `entry` of `program`, the newest first.
  [[nodiscard]] std::vector<QString> threads_about(const QString& program, program::Address entry) const;
  /// The thread's scope, and a new one for it (kept with it).
  [[nodiscard]] ChatScope chat_scope() const;
  void set_chat_scope(ChatScope scope);
  /// What of the program goes with the thread in front's messages, changed; kept with the thread.
  void set_chat_context(ChatContext context);
  /// The form the cursor's function is sent in: the thread's, else the setting's.
  [[nodiscard]] ai::FunctionForm chat_form() const;
  /// What a function would take, in tokens, in each form (both, listing, decompilation).
  [[nodiscard]] std::array<int, 3> form_costs(ProgramDocument& document, const program::Function& function, const decomp::DecodedFunction* decompiled) const;
  /// The functions whose C the thread's items need: to decompile, and to count.
  [[nodiscard]] std::vector<const program::Function*> functions_attached(const ProgramDocument& document) const;
  /// The thread in front's last message asked again, what came after it gone (a failed or stopped
  /// turn), on `profile` where one is named (a chat message's; an action's is the actions
  /// profile's).
  Result<void> retry(const QString& profile = {}, std::vector<Mention> mentions = {});
  /// A new thread, in front, of the thread in front up to and including its answer at `entry`:
  /// what was said till then, and the history the model had then.
  Result<void> branch(std::size_t entry);
  /// A new thread that has what the one in front says as its background: for one that's to read.
  Result<void> ask_about_thread();
  /// The project's pinned notes, sent with every chat message in it (not actions or batches).
  [[nodiscard]] const std::vector<ai::PinnedNote>& pinned_notes() const { return pinned_; }
  Result<void> set_pinned_notes(std::vector<ai::PinnedNote> notes);
  /// What the next message in the thread in front would send, roughly, by part, and the context
  /// window it goes to (0: not known): the composer's meter. `decompiled`: the function's C where
  /// it's at hand (none: counted without it).
  struct ContextPart {
    QString what;
    int tokens = 0;
  };
  struct ContextEstimate {
    int window = 0;
    std::vector<ContextPart> parts;
    [[nodiscard]] int total() const;
  };
  [[nodiscard]] ContextEstimate estimate(const std::shared_ptr<ProgramDocument>& document, const program::Function* function, const decomp::DecodedFunction* decompiled,
                                         const program::AddressSet& selection, const QString& text, bool agent, const std::vector<Mention>& mentions = {},
                                         const std::map<std::int64_t, std::shared_ptr<const DecompiledResult>>& c = {}) const;
  /// A thread's turn as it goes, for its state: when it began (ms since the epoch), the tokens it
  /// sent (estimated; 0 while not known), how many characters have come, and how long they took
  /// to (the tools' time isn't in it).
  struct Progress {
    qint64 started = 0;
    int sent = 0;
    int streamed = 0;
    qint64 writing = 0;
    qint64 last = 0;  ///< when the last words came, while they are coming
    /// Words came, at `now`: so many more characters.
    void wrote(std::size_t characters, qint64 now) {
      if (last > 0) writing += now - last;
      last = now;
      streamed += static_cast<int>(characters);
    }
  };
  [[nodiscard]] std::optional<Progress> progress(const QString& thread) const;
  [[nodiscard]] const AiChat& chat() const { return chat_; }
  /// This session's thread by its id: the one in front or one put away.
  [[nodiscard]] AiChat* find_thread(const QString& id);
  [[nodiscard]] const AiChat* find_thread(const QString& id) const;
  /// An agent turn under way, as the AI's runs show it.
  struct AgentTurn {
    QString run, chat, title, program;
    int steps = 0, max_steps = 0;              ///< tool calls made, and allowed
    std::int64_t tokens = 0, max_tokens = 0;   ///< spent, and its budget
    std::chrono::steady_clock::time_point started;
    std::size_t from = 0;  ///< its entries in its thread, from what the user said
    bool waiting = false;  ///< for another agent turn on its program to end
  };
  /// Under way, the oldest first; a thread has one at most.
  [[nodiscard]] std::vector<AgentTurn> agent_turns() const;
  [[nodiscard]] std::optional<AgentTurn> agent_turn(const QString& run) const;
  /// The threads an Ask turn is answering in.
  [[nodiscard]] std::vector<QString> answering() const;
  /// Stops what answers in the thread in front: its turn, or the action it was opened for. `keep`:
  /// what an agent run has staged so far goes to review, rather than being dropped.
  void stop_thread(bool keep = false);
  /// The changes the agent run going in a thread has staged so far.
  [[nodiscard]] int staged_in(const QString& thread) const;
  /// Goes on from where the thread in front stopped (at a limit), in its mode: a message that says
  /// so, with budgets of its own.
  [[nodiscard]] Result<void> carry_on();
  /// Whether the thread in front has an agent run going, to steer.
  [[nodiscard]] bool steerable() const;
  /// Your words to that run (a steer): in the thread at once, and to the model before its next
  /// request, or (`interrupt`) at once, the request in flight cut off. A steer the run never sees
  /// goes as the thread's next message once it ends, or, the run stopped by you, back to the
  /// composer (steer_returned).
  [[nodiscard]] Result<void> steer(const QString& text, bool interrupt = false);
  /// While an answer comes in the thread in front: a message that waits for it to end, after
  /// those that do already. The thread keeps them: they go when it's in front (by whoever asked
  /// for them, with take_queued).
  void queue(const QString& text);
  /// Takes back one that waits; the first of them, to send; or all.
  void unqueue(std::size_t index);
  [[nodiscard]] std::optional<QString> take_queued();
  [[nodiscard]] std::vector<QString> take_all_queued();
  /// A thread's own title, kept with it, as History shows it (what was said first when empty).
  /// Neither this nor pinning changes when it was last talked in.
  Result<void> rename_thread(const QString& id, const QString& title);
  /// Pinned, it's first in History.
  Result<void> pin_thread(const QString& id, bool pinned);
  /// Gone, from the session and the project, with the changes kept with it to review again
  /// (what it changed in the program stays). Not while it answers.
  Result<void> delete_thread(const QString& id);
  /// Agent turns that ended and MCP clients' changes taken in the last week, the newest first:
  /// this session's, and those kept in the project's sidecar (an agent turn's while its thread is,
  /// ai.transcripts).
  [[nodiscard]] const std::vector<ai::RunRecord>& run_records() const { return records_; }
  /// The conversations kept in the project's sidecar, newest first.
  [[nodiscard]] std::vector<ai::ChatSummary> saved_chats() const;
  /// The threads History lists: this session's (the one in front, those put away, kept or not)
  /// and those kept in the sidecar, newest first.
  [[nodiscard]] std::vector<ai::ChatSummary> threads() const;
  /// Brings a thread to the front, to read it or carry on from where it ended: one of this
  /// session's as it is (still answering, maybe), else as it was kept.
  [[nodiscard]] Result<void> open_chat(const QString& id);
  /// Sends what an agent turn of the chat changed to review again, on `document` (the
  /// chat's program, or another: a newer build), with no model involved. How many proposals.
  [[nodiscard]] Result<int> review_again(const QString& run, const std::shared_ptr<ProgramDocument>& document);
  /// What a run (an AI change's record names it) came from, shown: a chat's conversation
  /// reopened (0), or an answer with an action's prompt and answer, or a batch's for that function
  /// (its id). NotFound where none is kept.
  [[nodiscard]] Result<int> open_transcript(const QString& run);
  /// Whether a run's proposals are waiting for review.
  [[nodiscard]] bool waiting(const QString& run) const;

  /// What does a navigation tool's action in the window: {"op": "goto" | "highlight" |
  /// "open_view", "program", …}, on the GUI's thread; what it did, or why not. A window sets it.
  using Navigator = std::function<Result<std::string>(const nlohmann::json& action)>;
  void set_navigator(Navigator navigator) { navigator_ = std::move(navigator); }
  /// Does a navigation tool's action (a suggestion followed, an MCP client's call).
  [[nodiscard]] Result<std::string> navigate(const nlohmann::json& action) const;

  /// An MCP client's changes: to review as one run, or applied at once where review is off
  /// or ai.mcp.server.auto_apply names the client; for a program that isn't open, kept in the
  /// sidecar for when it is. What came of them.
  [[nodiscard]] Result<QString> take_changes(const ai::Incoming& changes);
  /// Takes into review what waits in the sidecar for the programs open now.
  void adopt_incoming();

  /// The external MCP servers' tools the chat offers: those mcp.toml enables, while the
  /// master switch and ai.mcp.client.enabled allow; none without. Read again when the file changes.
  [[nodiscard]] std::shared_ptr<ai::ExternalTools> external_tools();
  /// Answers an external tool's request to run, asked in the chat.
  void answer_ask(int ask, ai::ExternalTools::Answer answer);

  /// A batch: an action over functions of a program, a few at a time on the batch role's
  /// profile (ai.batch.profile), kept in the sidecar as it goes. Its proposals go to review
  /// as one run when it's done or finished early; a text action's answers into one AI answer.
  struct BatchOptions {
    std::int64_t max_tokens = 0;  ///< none for no limit
    double max_cost = 0;          ///< dollars; none for no limit (where prices are known)
    int concurrency = 0;          ///< 0: the profile's own
    std::string profile;          ///< a profile or role in place of the batch role's (ai.batch.profile)
  };
  [[nodiscard]] Result<QString> start_batch(const std::shared_ptr<ProgramDocument>& document, const QString& action, const std::vector<std::string>& entries,
                                            BatchOptions options);
  /// Triage the Changes as a batch: each pair (a's function by its entry, b's) through
  /// compare_triage with both decompiled, its answer the checked JSON (`done`'s text); kept in the
  /// project as any batch is, the other program in other_program, each pair's other in `others`.
  [[nodiscard]] Result<QString> start_triage(const std::shared_ptr<ProgramDocument>& a, const std::shared_ptr<ProgramDocument>& b,
                                             const std::vector<std::pair<program::Address, program::Address>>& pairs, BatchOptions options);
  /// No more functions start; those under way finish.
  void pause_batch(const QString& id);
  /// What a stopped batch may spend, anew (0 for no limit), and on with it.
  [[nodiscard]] Result<void> raise_batch_budget(const QString& id, std::int64_t max_tokens, double max_cost);
  /// Pause All AI Work: every batch paused (one started or resumed meanwhile too) and every new
  /// request held, the chat's included, which says so in its thread; requests under way finish.
  /// Switched off, the batches it paused go on and the held requests start. Not kept.
  void set_all_paused(bool paused);
  [[nodiscard]] bool all_paused() const { return pause_.on; }
  /// Goes on with what it hasn't done: its program has to be open.
  [[nodiscard]] Result<void> resume_batch(const QString& id);
  /// Stops what's under way, which stays to do: it can be resumed later.
  void stop_batch(const QString& id);
  /// Ends it with what it has done: its proposals to review now.
  [[nodiscard]] Result<void> finish_batch(const QString& id);
  /// This project's batches, the newest first.
  [[nodiscard]] const std::vector<ai::BatchState>& batches() const { return batches_; }
  /// The functions (entries) of `program` that a batch of `action` has answered already.
  [[nodiscard]] std::set<std::string> answered_in_batches(const QString& program, const QString& action) const;
  [[nodiscard]] const ai::BatchState* batch(const QString& id) const;
  /// How many of its functions are under way now, and which (their entries).
  [[nodiscard]] int batch_running(const QString& id) const;
  [[nodiscard]] std::vector<std::string> batch_under_way(const QString& id) const;
  /// How far it has gone since it last started: functions finished, and over how long.
  struct BatchSpeed {
    std::int64_t done = 0;
    std::chrono::seconds elapsed{0};
  };
  [[nodiscard]] std::optional<BatchSpeed> batch_speed(const QString& id) const;

  /// Where the queue is kept: the project's sidecar (ai/review.json), none outside a project.
  void load();
  void save() const;

 Q_SIGNALS:
  void answer_added(int id);
  void answer_changed(int id);
  /// A program's brief was written again.
  void brief_changed(const QString& program);
  /// A function's ghost names changed (came, or one was taken or dropped).
  void ghosts_changed(const QString& program, quint64 entry);
  /// A program's notes were kept again.
  void notes_changed(const QString& program);
  /// The records of the types the AI defined in a program changed.
  void type_records_changed(const QString& program);
  /// A steer the run never saw, the run stopped by you: its words, for the composer.
  void steer_returned(const QString& text);
  void review_changed();
  /// Proposals asked for from a window (a port's, a diff's) are waiting for review: the run's id.
  void review_asked(const QString& run);
  void chat_changed();
  /// An agent turn started or ended, or an MCP client's changes came in.
  void runs_changed();
  /// What ai_facts says of functions may have changed: a summary came, what waits did, or a thread
  /// has a turn more.
  void facts_changed();
  /// Pause All AI Work was switched.
  void all_paused_changed();
  void batch_changed(const QString& id);
  /// Something to say in the status bar.
  void message(const QString& text);

 private:
  struct Running;
  struct ChatTurn;
  /// Puts a run in the queue, what its model isn't sure of (under ai.review.confident) unticked.
  void wait_for_review(ReviewRun run);
  /// Takes a run's items (by index) out of the queue: accepted, staged or rejected.
  void take_out(const QString& run, const std::vector<int>& items);
  /// Those of `threads` about the function at `entry` of `program`, the newest first.
  [[nodiscard]] std::vector<QString> about(const std::vector<ai::ChatSummary>& threads, const QString& program, program::Address entry) const;
  std::optional<std::vector<ai::ChatSummary>> filed_threads_;  ///< threads(), kept for the functions' facts until one changes
  /// What ai_facts says has changed: says so once, however much did.
  void note_facts();
  QTimer facts_timer_;
  /// What a run proposes, to review as one run, or applied (what the overwrite policy allows)
  /// while review is off: what came of it, as Markdown, and whether any was applied.
  struct Taken {
    QString text;
    bool applied = false;
  };
  /// `apply_now`: applied without review whatever review's settings say (an MCP client allowed to).
  [[nodiscard]] Result<Taken> take(ProgramDocument& document, std::vector<ai::Proposal> proposals, const ai::RunInfo& info, const QString& title, const QString& source,
                                   const QString& entry, const settings::Context& scope, bool apply_now = false);
  /// `spent`: what every attempt cost, a failed run's too.
  void finish(int id, Result<ai::ActionResult> result, const ai::Usage& spent = {});
  /// Starts a turn, once its function's decompile and Python are ready and no other agent turn
  /// is changing its program.
  void start_turn(const std::shared_ptr<ChatTurn>& turn);
  void chat_event(int serial, const ai::AgentEvent& e);
  /// It ended: said in its thread, and an agent turn waiting for its program goes on.
  void finish_turn(std::shared_ptr<ChatTurn> turn, Result<ai::AgentResult> result);
  void settle_turn(const std::shared_ptr<ChatTurn>& turn, Result<ai::AgentResult> result);
  [[nodiscard]] std::shared_ptr<ChatTurn> turn_by(int serial) const;
  [[nodiscard]] std::shared_ptr<ChatTurn> turn_in(const QString& chat) const;
  void note_in(AiChat& chat, const QString& markdown, bool failed = false);
  /// A turn that failed, with its raw message apart, for the card that says what helps.
  /// The model said nothing: a note of it, with what it cost.
  void nothing_in(AiChat& chat, int in, int out);
  void failed_in(AiChat& chat, const Error& error);
  /// An action's answer, added: a thread of its own in front, what was asked, then the answer.
  void open_answer_thread(int id);
  /// It changed: its thread follows it, and says how it ended.
  void sync_thread(int id);
  /// A triage's functions all decompiled: its request.
  void triage_ask(int id);
  /// Ghost names: the request under way, and the one waiting for it.
  struct GhostAsk {
    std::weak_ptr<ProgramDocument> document;
    program::Address entry;
    std::shared_ptr<const DecompiledResult> decompiled;
  };
  std::shared_ptr<ai::ActionRun> ghost_run_;
  std::optional<GhostAsk> ghost_next_;
  /// Functions whose ghosts were taken, and the program's state right after: while that's its
  /// state, what's left of the answer stands for the code as it is now, and isn't asked for again.
  std::map<std::pair<QString, std::uint64_t>, std::uint64_t> ghosts_settled_;
  [[nodiscard]] Result<int> take(const QString& program, program::Address entry, const std::optional<QString>& name);
  GhostTally ghost_tally_;
  /// Each program's type records as last read, by its file, and when that file was written.
  struct TypeRecords {
    std::filesystem::file_time_type written;
    std::vector<TypeRecord> records;
  };
  mutable std::map<std::string, TypeRecords> type_records_;
  QDate ghost_day_;  ///< the day the tally is of
  void ask_ghosts(GhostAsk ask);
  /// The kept answer's key for a function's code as it is now.
  [[nodiscard]] std::string ghost_key(ProgramDocument& document, const program::Function& f, const decomp::DecodedFunction* decompiled) const;
  /// The pinned notes for a chat about `program`: the project's, and its notes while they're pinned.
  [[nodiscard]] std::vector<ai::PinnedNote> pinned_for(const QString& program) const;
  std::optional<std::size_t> again_;  ///< Retry: the message asked again, which the new answer comes under
  /// The answer to the message at `asked`, asked again: what came after it folds (or goes, where
  /// nothing answered).
  static void fold_earlier_in(AiChat& c, std::size_t asked);
  /// Keeps `words`' first sentence as the function's summary.
  void keep_summary(const QString& program, program::Address entry, const QString& title, const QString& words, const QString& model, const QString& profile, const QString& run);
  /// What a message's mentions and (`callees`) the chip's function's callees say, the chip's
  /// function left out: each one's context, sharing `budget` (0: as they are), the largest cut
  /// first.
  struct SharedPart {
    QString name;         ///< as the meter says it: "@parse_record"; a callee's its name
    bool callee = false;
    std::string text;
    int item = -1;        ///< the thread's item it's of, by index
  };
  [[nodiscard]] std::vector<SharedPart> shared_contexts(ProgramDocument& document, const std::vector<Mention>& mentions, const std::vector<ContextItem>& items, const program::Function* chip, bool callees,
                                                        const std::map<std::int64_t, std::shared_ptr<const DecompiledResult>>& c, const ai::Prompts& prompts,
                                                        const ai::ContextOptions& options, int budget) const;
  void keep_chat_transcript(AiChat& chat);
  std::map<QString, Progress> progress_;  ///< the turns under way, by thread
  std::vector<ai::PinnedNote> pinned_;     ///< the project's pinned notes
  /// A kept thread's file changed as it is, its time as it was.
  Result<void> edit_kept_thread(const QString& id, const std::function<void(ai::ChatTranscript&)>& change);
  /// The thread in front goes behind, if there's anything in it; a new one is in front.
  void put_away();
  /// Keeps an agent turn's record as it ends: how, its steps and tokens, the changes it proposed.
  void end_agent_turn(const AiChat& chat, const ChatTurn& turn, const std::string& ended, const std::string& why, int steps, std::int64_t tokens, int changes);
  /// A run's record: listed, in place of any it had, and kept in the sidecar if `keep`.
  void add_record(ai::RunRecord record, bool keep);
  /// Keeps a run's prompt and answer in the sidecar (ai.transcripts).
  void keep_transcript(AiAnswer& a, const ai::ActionResult& result);
  /// Likewise, of one question of a graph's: where it's kept, or none.
  [[nodiscard]] QString keep_graph_transcript(const std::string& run, const AiAnswer& a, const QString& title, const ai::ActionResult& result);
  /// A comment proposed from an AI's answer (`kind` "plate" or "pre", the listing's column), to
  /// One proposal of a kept answer's, to review or applied (review off).
  [[nodiscard]] Result<void> propose(const std::shared_ptr<ProgramDocument>& document, ai::Proposal p, const QString& title, const QString& model, const QString& profile);
  /// review or applied, as propose_plate_comment does.
  [[nodiscard]] Result<void> propose_comment(const std::shared_ptr<ProgramDocument>& document, program::Address at, const std::string& kind, const QString& text,
                                             const QString& title, const QString& model, const QString& profile);
  // A graph's ask under way.
  struct GraphJob;
  void pump_graph(int id);
  void start_graph_item(int id, std::size_t item);
  void graph_item_ready(int id, std::size_t item);
  void graph_item_done(int id, std::size_t item, Result<QString> text, const ai::Usage& spent, const ai::CachedAnswer* hit = nullptr, QString model = {});
  void graph_item_answered(int id, std::size_t item, Result<ai::ActionResult> result, const ai::Usage& spent);
  void finish_graph(int id);
  void compose_graph_answer(const GraphJob& job, AiAnswer& a) const;
  /// Stops a graph's ask, if `id` is one's answer: whether it was.
  bool stop_graph(int id);
  void cancel_graphs();
  [[nodiscard]] AiAnswer* find(int id);
  [[nodiscard]] Result<void> apply(ProgramDocument& document, const std::vector<const ai::Proposal*>& proposals, const ai::RunInfo& info, bool reviewed, const QString& label);
  [[nodiscard]] Result<void> apply(ProgramDocument& document, const std::vector<ai::RunProposal>& proposals, bool reviewed, const QString& label);
  /// A run's items as its program reads them now, to apply.
  struct Chosen {
    std::shared_ptr<ProgramDocument> document;
    std::vector<ai::Proposal> proposals;
    std::vector<int> taken;  ///< their indices, each once
    std::string missing = {};  ///< the type of one left out: the program hasn't got it
  };
  [[nodiscard]] Result<Chosen> choose(const ReviewRun& run, const std::vector<int>& indices) const;

  /// Pause All AI Work's hold, given back when this goes: first here, so after the clients
  /// (theirs waiting go with them, unsent).
  struct PauseHold {
    bool on = false;
    PauseHold() = default;
    PauseHold(const PauseHold&) = delete;
    PauseHold& operator=(const PauseHold&) = delete;
    ~PauseHold();
  } pause_;
  Workspace& workspace_;
  AiHost& host_;
  std::vector<AiAnswer> answers_;
  std::map<int, std::shared_ptr<Running>> running_;
  std::vector<ReviewRun> review_;
  std::vector<ReviewRun> rejected_;
  int next_id_ = 1;
  bool auto_apply_ = false;
  AiChat chat_;
  std::vector<AiChat> live_;  ///< this session's threads behind the one in front
  std::vector<std::shared_ptr<ChatTurn>> turns_;  ///< under way, one a thread at most
  int next_turn_ = 1;
  Navigator navigator_;
  // Batches.
  struct BatchJob;
  [[nodiscard]] ai::BatchState* find_batch(const QString& id);
  /// A pair of a batch over pairs started: both sides decompiled, then asked.
  void start_pair(const QString& id, const std::string& entry, program::Address function_entry, const std::string& other_entry);
  void pump(const QString& id);
  void start_batch_function(const QString& id, const std::string& entry);
  void finish_batch_function(const QString& id, const std::string& entry, Result<ai::ActionResult> result, const ai::Usage& spent = {});
  void complete_batch(const QString& id);
  void keep_batch(const ai::BatchState& batch);
  [[nodiscard]] Result<std::shared_ptr<BatchJob>> batch_job(ai::BatchState& batch);
  std::vector<ai::BatchState> batches_;
  std::map<QString, std::shared_ptr<BatchJob>> batch_jobs_;
  std::vector<ai::RunRecord> records_;
  std::set<QString> paused_for_all_;  ///< the batches Pause All AI Work paused, to go on after it
  std::shared_ptr<ai::ExternalTools> external_;
  std::filesystem::file_time_type external_stamp_{};
  std::map<int, std::shared_ptr<std::promise<ai::ExternalTools::Answer>>> asks_;
  int next_ask_ = 1;
  // The graphs' questions: those under way, those Ask Afresh can ask again (the newest),
  // and the answers kept.
  std::map<int, std::shared_ptr<GraphJob>> graph_jobs_;
  std::map<int, GraphAsk> asked_;
  ai::AnswerCache cache_;
};

}  // namespace geryon::ui
