#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include <nlohmann/json.hpp>

#include "geryon/ai/client.hh"
#include "geryon/ai/probe.hh"
#include "geryon/base/error.hh"

namespace geryon::ai {

/// What the agent's tools are called through: the scripting runtime's `@gy.tool`
/// functions in the application and on the command line, a test's own. Called on the agent's
/// thread, one call at a time.
class ToolHost {
 public:
  virtual ~ToolHost() = default;
  /// The tools: `[{"name", "description", "parameters", "writes"}...]`.
  [[nodiscard]] virtual Result<nlohmann::json> tools() = 0;
  /// Opens a session of calls; with `writes`, its write tools write into one dry run.
  [[nodiscard]] virtual Result<void> begin(const std::string& session, const std::string& label, bool writes) = 0;
  /// Calls a tool: `{"result": …}`, or `{"error": "…"}`, which the model is told and may act on.
  [[nodiscard]] virtual Result<nlohmann::json> call(const std::string& session, const std::string& name, const nlohmann::json& arguments) = 0;
  /// Closes a session: its writes as a ChangeSet's JSON, or empty for none. Called however the
  /// run ended, canceled too.
  [[nodiscard]] virtual Result<std::string> end(const std::string& session) = 0;
  /// Interrupts a call under way, and refuses those after it: the run was stopped. From any thread.
  virtual void cancel() {}
  /// Interrupts the call under way, and no more: a request given up (MCP's cancellation). From any thread.
  virtual void interrupt() {}
};

struct AgentOptions {
  int max_steps = 25;        ///< tool calls a run may make (ai.agent.max_steps)
  int max_tokens = 200'000;  ///< prompt and answer tokens a run may spend, over all its chats (ai.agent.max_tokens)
  int answer_tokens = 16384;  ///< each chat's answer, at most (ai.context.answer_tokens; at most half a known context window)
  int result_chars = 16'000; ///< a tool's result, as the model is told it, at most
  bool writes = false;       ///< write tools offered: Agent on
  bool stream = true;
};

/// What the chat shows as a run goes.
struct AgentEvent {
  /// Steered: a steer reached the model (`text`). Dropped: the answer being written was cut off
  /// for a steer that interrupted it (what streamed of it isn't in the conversation).
  enum class Kind { Text, Reasoning, ToolCall, ToolResult, Steered, Dropped };
  Kind kind = Kind::Text;
  std::string text;          ///< what streamed in; a tool's name
  nlohmann::json arguments;  ///< a tool call's
  nlohmann::json result;     ///< a tool's: {"result"} or {"error"}
  Usage usage;               ///< the run's tokens so far, as of this event
  bool writes = false;       ///< a tool call's: the tool changes the program (staged, for review)
  int staged = -1;           ///< and a tool's result: how many changes it staged; -1 not known
};

/// What a run ended short of an answer at.
enum class Limit : std::uint8_t {
  None,
  Tokens,  ///< its token budget (ai.agent.max_tokens)
  Steps,   ///< the tool calls it may make (ai.agent.max_steps)
  Length,  ///< its answer was cut off at an answer's limit (ai.context.answer_tokens)
  You,     ///< you stopped it, keeping what it had staged
};

struct AgentResult {
  nlohmann::json messages;  ///< the conversation as it now stands: the tool calls and their results in it
  std::string answer;
  std::string changes;      ///< what its write tools would do, as a ChangeSet's JSON; empty for nothing
  Usage usage;
  std::string model;
  int steps = 0;            ///< tool calls made
  int steers = 0;           ///< steers that reached the model
  Limit limit = Limit::None;  ///< what it stopped at, where it stopped short
  std::string stopped;      ///< the same in words: "the step limit", "the token budget"; empty for an answer
};

/// The agent's loop: ask, call the tools the answer asks for, tell the model what they
/// gave, ask again, until an answer or a limit. Tool calls are the endpoint's own where it parses
/// them (Capabilities::tools), else a prompted JSON protocol: an answer that is a JSON object
/// `{"tool": name, "arguments": {...}}` is a call. Runs on a thread of its own.
class AgentRun {
 public:
  using OnEvent = std::function<void(const AgentEvent&)>;
  using Done = std::function<void(Result<AgentResult>)>;

  /// `messages` is the conversation so far, ending with the user's turn. `session` names the
  /// tool session, `label` the dry run's step.
  [[nodiscard]] static std::shared_ptr<AgentRun> start(std::shared_ptr<Client> client, std::shared_ptr<ToolHost> host, nlohmann::json messages, Capabilities capabilities,
                                                       AgentOptions options, std::string session, std::string label, OnEvent on_event, Done done);
  /// Stops it: done() says Errc::Canceled, with what it wrote kept from being applied.
  void cancel();
  /// Stops it, keeping what its write tools staged: the request in flight is cut off, and done()
  /// gives what there is, its limit Limit::You. From any thread.
  void finish_early();
  /// Your words while it runs: they reach the model before its next request, as your message
  /// ("While you work: …"), several together in order; one that comes while it writes its answer
  /// keeps the run going after it, within its limits. `interrupt`: the request in flight is cut
  /// off (what it had said dropped) and asked again at once with them; a tool call in flight
  /// finishes first. From any thread.
  void steer(std::string text, bool interrupt = false);
  ~AgentRun();

  struct State;

 private:
  std::shared_ptr<State> state_;
};

/// The prompted protocol's instructions, for an endpoint that doesn't parse tool calls: the tools
/// as JSON and how to call one.
[[nodiscard]] std::string prompted_tools(const nlohmann::json& tools);
/// A prompted answer's tool call, if it is one.
[[nodiscard]] std::optional<std::pair<std::string, nlohmann::json>> prompted_call(std::string_view answer);

}  // namespace geryon::ai
