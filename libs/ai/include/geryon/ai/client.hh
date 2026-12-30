#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/transport.hh"
#include "geryon/base/error.hh"

namespace geryon::ai {

/// A tool call the model asked for: its arguments as the model wrote them (JSON, to be checked).
struct ToolCall {
  std::string id;
  std::string name;
  std::string arguments;
};

struct Usage {
  int prompt_tokens = 0;
  int completion_tokens = 0;
  int cached_tokens = 0;  ///< of the prompt's, from the server's prefix cache, where it says
};

/// A chat completion's request: the OpenAI API's fields, JSON as it is sent.
struct ChatRequest {
  nlohmann::json messages = nlohmann::json::array();
  nlohmann::json tools;            ///< null for none
  nlohmann::json tool_choice;      ///< null: the server's default
  nlohmann::json response_format;  ///< null for none
  std::optional<int> max_tokens;
  std::optional<double> temperature;
  bool stream = true;
  /// More of the body, over the endpoint's extra_body (a guided-decoding field …).
  nlohmann::json extra = nlohmann::json::object();
};

/// What streams in: the answer's text and its reasoning, a piece at a time.
struct ChatDelta {
  std::string content;
  std::string reasoning;
};

struct ChatResult {
  std::string content;
  std::string reasoning;  ///< reasoning_content (vLLM, SGLang) or reasoning (OpenRouter)
  std::vector<ToolCall> tool_calls;
  std::string finish_reason;
  Usage usage;
  std::string model;  ///< as the server names it
  int attempts = 1;   ///< how many it took
};

/// An OpenAI-compatible endpoint as a request is sent to it: what a profile says, its key resolved.
struct Endpoint {
  std::string base_url;  ///< up to and with the version: "http://host:8000/v1"
  std::string model;
  std::string api_key;               ///< sent as a bearer token; empty for none
  std::vector<std::string> headers;  ///< more of them, "Name: value" (a gateway's)
  /// Fields every chat request's body has, under the request's own (vLLM's
  /// chat_template_kwargs, OpenRouter's provider routing …).
  nlohmann::json extra_body = nlohmann::json::object();
  int max_concurrency = 4;  ///< requests at once; the rest wait their turn
  std::chrono::milliseconds connect_timeout{10'000};
  std::chrono::milliseconds idle_timeout{120'000};
  int max_attempts = 4;                       ///< a 429, a 5xx or a failed connection is tried again …
  std::chrono::milliseconds backoff{1'000};  ///< … after this, doubled each time (or its Retry-After)
  /// Told of each chat as it ends, before its caller is (the audit log): the body sent, how it
  /// ended, how long it took. Not for one whose client has gone.
  std::function<void(std::string_view body, const Result<ChatResult>& outcome, std::chrono::milliseconds took)> on_finished;
};

/// What the server said when it refused: its status and its error's message.
[[nodiscard]] std::string error_message(long status, std::string_view body);

/// Pause All AI Work, for the whole process: while held, no request starts (each waits its turn
/// in its client's queue, as one past the endpoint's concurrency does); those under way, and a
/// retry's wait, go on. Released, the waiting start. Not kept: a process starts released.
void hold_requests(bool held);
[[nodiscard]] bool requests_held();

/// A client of an OpenAI-compatible endpoint (vLLM, SGLang, OpenRouter …), on the shared
/// transport. Calls come back on the transport's thread. It may go while requests are under way:
/// they are canceled.
class Client {
 public:
  using Ticket = std::uint64_t;
  using OnDelta = std::function<void(const ChatDelta& delta)>;
  using OnChat = std::function<void(Result<ChatResult> result)>;

  explicit Client(Endpoint endpoint, Transport& transport = Transport::shared());
  ~Client();
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;

  [[nodiscard]] const Endpoint& endpoint() const;
  /// /chat/completions. With stream, on_delta has the text as it comes; on_done has it all.
  Ticket chat(ChatRequest request, OnDelta on_delta, OnChat on_done);
  /// The same, waited for.
  [[nodiscard]] Result<ChatResult> chat_now(ChatRequest request);
  void cancel(Ticket ticket);
  /// GET of a path under the base URL ("/models"), its JSON.
  [[nodiscard]] Result<nlohmann::json> get(std::string_view path);
  /// POST of JSON to a path, its JSON; `root` puts the path under the server's root, not the
  /// version's (vLLM's /tokenize).
  [[nodiscard]] Result<nlohmann::json> post(std::string_view path, const nlohmann::json& body, bool root = false);

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};

/// The URL of a path under the base URL, or under the server's root (the base without its last
/// "/v1"-like part).
[[nodiscard]] std::string url_of(std::string_view base_url, std::string_view path, bool root = false);

}  // namespace geryon::ai
