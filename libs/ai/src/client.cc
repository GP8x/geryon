#include "geryon/ai/client.hh"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

#include "geryon/ai/sse.hh"
#include "geryon/base/json_field.hh"

namespace geryon::ai {

namespace {

using nlohmann::json;
using Clock = std::chrono::steady_clock;

/// Raw bytes kept of a stream that hasn't sent an event yet: a server that ignored `stream`.
constexpr std::size_t kMostUnstreamed = 1 << 20;

[[nodiscard]] Errc errc_of(long status) {
  if (status == 401 || status == 403) return Errc::PermissionDenied;
  if (status == 404) return Errc::NotFound;
  if (status == 400 || status == 413 || status == 422) return Errc::InvalidArgument;
  return Errc::Io;
}

[[nodiscard]] bool retried(long status) { return status == 408 || status == 429 || (status >= 500 && status != 501 && status != 505); }

[[nodiscard]] std::string text_of(const json& j) {
  if (j.is_string()) return j.get<std::string>();
  if (j.is_null()) return {};
  return j.dump();
}

/// The fields of a request's body: the endpoint's extra ones, then the request's own over them.
[[nodiscard]] json body_of(const Endpoint& e, const ChatRequest& r) {
  json body = e.extra_body.is_object() ? e.extra_body : json::object();
  body["model"] = e.model;
  body["messages"] = r.messages;
  body["stream"] = r.stream;
  if (r.stream) body["stream_options"] = {{"include_usage", true}};
  if (!r.tools.is_null()) body["tools"] = r.tools;
  if (!r.tool_choice.is_null()) body["tool_choice"] = r.tool_choice;
  if (!r.response_format.is_null()) body["response_format"] = r.response_format;
  if (r.max_tokens) body["max_tokens"] = *r.max_tokens;
  if (r.temperature) body["temperature"] = *r.temperature;
  if (r.extra.is_object()) {
    for (const auto& [k, v] : r.extra.items()) body[k] = v;
  }
  return body;
}

[[nodiscard]] std::vector<std::string> headers_of(const Endpoint& e, bool stream) {
  std::vector<std::string> h = {"Content-Type: application/json", stream ? "Accept: text/event-stream" : "Accept: application/json"};
  if (!e.api_key.empty()) h.push_back("Authorization: Bearer " + e.api_key);
  for (const std::string& extra : e.headers) h.push_back(extra);
  return h;
}

void take_usage(ChatResult& result, const json& usage) {
  if (!usage.is_object()) return;
  // A server may send null, or a count of another kind, for one it doesn't know.
  result.usage.prompt_tokens = json_field(usage, "prompt_tokens", result.usage.prompt_tokens);
  result.usage.completion_tokens = json_field(usage, "completion_tokens", result.usage.completion_tokens);
  if (const auto details = usage.find("prompt_tokens_details"); details != usage.end() && details->is_object()) {
    result.usage.cached_tokens = json_field(*details, "cached_tokens", 0);
  }
}

/// The reasoning a message or a delta carries: vLLM's and SGLang's reasoning_content, or
/// OpenRouter's reasoning.
[[nodiscard]] std::string reasoning_of(const json& m) {
  if (const auto r = m.find("reasoning_content"); r != m.end() && r->is_string()) return r->get<std::string>();
  if (const auto r = m.find("reasoning"); r != m.end() && r->is_string()) return r->get<std::string>();
  return {};
}

/// A whole (not streamed) answer.
[[nodiscard]] Result<ChatResult> parse_whole(const json& j) {
  if (j.contains("error")) return fail(Errc::Io, error_message(200, j.dump()));
  ChatResult result;
  result.model = json_field(j, "model", "");
  take_usage(result, json_field<json>(j, "usage", json()));
  const auto choices = j.find("choices");
  if (choices == j.end() || !choices->is_array() || choices->empty()) return fail(Errc::Parse, "the answer has no choices");
  const json& choice = (*choices)[0];
  result.finish_reason = text_of(json_field<json>(choice, "finish_reason", json()));
  const json message = json_object(choice, "message");
  result.content = text_of(json_field<json>(message, "content", json()));
  result.reasoning = reasoning_of(message);
  for (const json& call : json_array(message, "tool_calls")) {
    const json function = json_object(call, "function");
    result.tool_calls.push_back({json_field(call, "id", ""), json_field(function, "name", ""), text_of(json_field<json>(function, "arguments", json()))});
  }
  return result;
}

}  // namespace

std::string error_message(long status, std::string_view body) {
  std::string message;
  try {
    const json j = json::parse(body);
    if (const auto e = j.find("error"); e != j.end()) {
      message = e->is_object() ? text_of(e->value("message", json(e->dump()))) : text_of(*e);
    } else if (const auto m = j.find("message"); m != j.end()) {
      message = text_of(*m);
    } else if (const auto d = j.find("detail"); d != j.end()) {
      message = text_of(*d);
    }
  } catch (const json::exception&) {
  }
  if (message.empty()) message = std::string(body.substr(0, 300));
  return status == 200 ? message : "HTTP " + std::to_string(status) + (message.empty() ? std::string() : ": " + message);
}

std::string url_of(std::string_view base_url, std::string_view path, bool root) {
  std::string base(base_url);
  while (!base.empty() && base.back() == '/') base.pop_back();
  if (root) {
    // Off a last part like "/v1": vLLM's /tokenize is the server's, not the API version's.
    const std::size_t slash = base.rfind('/');
    const std::string_view last = slash == std::string::npos ? std::string_view() : std::string_view(base).substr(slash + 1);
    const bool version = last.size() >= 2 && last.front() == 'v' &&
                         std::ranges::all_of(last.substr(1), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; });
    if (version) base.resize(slash);
  }
  return base + (path.starts_with('/') ? std::string(path) : "/" + std::string(path));
}

namespace {

/// Pause All AI Work: whether requests are held, and how to start those waiting once they aren't
/// (a client's, while it's there).
struct Hold {
  std::mutex mutex;
  bool held = false;
  std::vector<std::function<void()>> waiting;
};

Hold& the_hold() {
  static Hold hold;
  return hold;
}

}  // namespace

struct Client::Impl : std::enable_shared_from_this<Impl> {
  struct Job {
    Ticket ticket = 0;
    ChatRequest request;
    std::string body;
    Clock::time_point started{};
    OnDelta on_delta;
    OnChat on_done;
    int attempt = 0;
    bool delivered = false;  ///< something streamed to the caller: it isn't tried again
    bool canceled = false;  ///< under the mutex: cancel() was asked
    Transport::Ticket transport_ticket = 0;
    // A stream's answer, as it comes.
    std::unique_ptr<SseParser> parser;
    ChatResult result;
    std::map<int, ToolCall> calls;
    std::optional<Error> stream_error;
    bool any_event = false;
    std::string unstreamed;
  };

  Impl(Endpoint e, Transport& t) : endpoint(std::move(e)), transport(t) {}

  Endpoint endpoint;
  Transport& transport;
  std::mutex mutex;
  int active = 0;
  bool closing = false;
  std::map<Ticket, std::shared_ptr<Job>> jobs;  ///< under mutex: waiting or under way
  std::deque<std::shared_ptr<Job>> queue;       ///< under mutex: waiting for a turn
  std::atomic<Ticket> next{1};

  void submit(const std::shared_ptr<Job>& job) {
    job->started = Clock::now();
    {
      // The hold's lock first, then the client's: a release can't come between seeing it held
      // and asking to be started.
      Hold& hold = the_hold();
      std::lock_guard held(hold.mutex);
      std::lock_guard lock(mutex);
      jobs.emplace(job->ticket, job);
      if (hold.held) {
        queue.push_back(job);
        wait_for_release(hold);
        return;
      }
      if (active >= std::max(1, endpoint.max_concurrency)) {
        queue.push_back(job);
        return;
      }
      ++active;
    }
    send(job, Clock::time_point{});
  }

  /// Under the hold's lock: started again once it's released, if it's there then.
  void wait_for_release(Hold& hold) {
    hold.waiting.push_back([self = weak_from_this()] {
      if (const std::shared_ptr<Impl> impl = self.lock()) impl->start_waiting();
    });
  }

  /// Released: as many waiting as its concurrency lets start.
  void start_waiting() {
    std::vector<std::shared_ptr<Job>> start;
    {
      std::lock_guard lock(mutex);
      while (!queue.empty() && !closing && active < std::max(1, endpoint.max_concurrency)) {
        start.push_back(queue.front());
        queue.pop_front();
        ++active;
      }
    }
    for (const auto& job : start) send(job, Clock::time_point{});
  }

  void send(const std::shared_ptr<Job>& job, Clock::time_point not_before) {
    ++job->attempt;
    job->parser.reset();
    job->result = ChatResult{};
    job->calls.clear();
    job->stream_error.reset();
    job->any_event = false;
    job->unstreamed.clear();
    HttpRequest http;
    http.url = url_of(endpoint.base_url, "/chat/completions");
    http.headers = headers_of(endpoint, job->request.stream);
    http.body = job->body;
    http.connect_timeout = endpoint.connect_timeout;
    http.idle_timeout = endpoint.idle_timeout;
    http.not_before = not_before;
    Transport::OnData on_data;
    if (job->request.stream) {
      // The job owns its parser: a pointer to it, not a share of it, which would keep both for ever.
      job->parser = std::make_unique<SseParser>([this, owner = job.get()](std::string_view, std::string_view data) { take_event(*owner, data); });
      on_data = [job](std::string_view bytes) {
        if (!job->any_event && job->unstreamed.size() < kMostUnstreamed) job->unstreamed.append(bytes);
        job->parser->feed(bytes);
      };
    }
    const Transport::Ticket t = transport.start(std::move(http), std::move(on_data), [self = shared_from_this(), job](Result<HttpResponse> r) {
      self->done(job, std::move(r));
    });
    bool canceled = false;
    {
      std::lock_guard lock(mutex);
      job->transport_ticket = t;
      canceled = job->canceled;
    }
    if (canceled) transport.cancel(t);  // canceled as it was sent again
  }

  void take_event(Job& job, std::string_view data) {
    job.any_event = true;
    if (data == "[DONE]") return;
    json chunk;
    try {
      chunk = json::parse(data);
    } catch (const json::exception&) {
      job.stream_error = Error{Errc::Parse, "the stream sent what isn't JSON: " + std::string(data.substr(0, 200))};
      return;
    }
    if (chunk.contains("error")) {
      job.stream_error = Error{Errc::Io, error_message(200, data)};
      return;
    }
    if (const auto m = chunk.find("model"); m != chunk.end() && m->is_string()) job.result.model = m->get<std::string>();
    take_usage(job.result, json_field<json>(chunk, "usage", json()));
    const auto choices = chunk.find("choices");
    if (choices == chunk.end() || !choices->is_array() || choices->empty()) return;
    const json& choice = (*choices)[0];
    if (const auto f = choice.find("finish_reason"); f != choice.end() && f->is_string()) job.result.finish_reason = f->get<std::string>();
    const json delta = json_object(choice, "delta");
    ChatDelta out;
    out.content = text_of(json_field<json>(delta, "content", json()));
    out.reasoning = reasoning_of(delta);
    job.result.content += out.content;
    job.result.reasoning += out.reasoning;
    for (const json& call : json_array(delta, "tool_calls")) {
      ToolCall& c = job.calls[json_field(call, "index", 0)];
      if (const auto id = call.find("id"); id != call.end() && id->is_string()) c.id = id->get<std::string>();
      const json function = json_object(call, "function");
      if (const auto name = function.find("name"); name != function.end() && name->is_string()) c.name += name->get<std::string>();
      c.arguments += text_of(json_field<json>(function, "arguments", json()));
    }
    if ((!out.content.empty() || !out.reasoning.empty()) && job.on_delta) {
      job.delivered = true;
      job.on_delta(out);
    }
  }

  void done(const std::shared_ptr<Job>& job, Result<HttpResponse> response) {
    bool stopped = false;
    {
      std::lock_guard lock(mutex);
      stopped = closing || !jobs.contains(job->ticket);
    }
    if (stopped) return finish(job, std::nullopt);
    const bool can_retry = !job->delivered && job->attempt < std::max(1, endpoint.max_attempts);
    const auto backoff = endpoint.backoff * static_cast<long>(std::pow(2, job->attempt - 1));
    bool canceled = false;
    {
      std::lock_guard lock(mutex);
      canceled = job->canceled;
    }
    if (canceled) return finish(job, fail(Errc::Canceled, "canceled"));
    if (!response) {
      if (response.error().code != Errc::Canceled && can_retry) return send(job, Clock::now() + backoff);
      return finish(job, std::unexpected(response.error()));
    }
    const long status = response->status;
    if (status >= 400) {
      if (retried(status) && can_retry) {
        // A Retry-After of seconds is the server's say; a date isn't worth reading.
        auto wait = backoff;
        if (const std::string after = response->header("retry-after"); !after.empty() && after.find_first_not_of("0123456789") == std::string::npos) {
          wait = std::chrono::seconds(std::stoll(after));
        }
        return send(job, Clock::now() + wait);
      }
      return finish(job, fail(errc_of(status), error_message(status, response->body)));
    }
    Result<ChatResult> result = fail(Errc::Internal, "no answer");
    if (job->request.stream && job->any_event) {
      job->parser->finish();
      if (job->stream_error) {
        result = std::unexpected(*job->stream_error);
      } else {
        for (auto& [index, call] : job->calls) job->result.tool_calls.push_back(std::move(call));
        result = std::move(job->result);
      }
    } else {
      // A whole answer, or a stream the server didn't stream.
      const std::string& text = job->request.stream ? job->unstreamed : response->body;
      try {
        result = parse_whole(json::parse(text));
        if (result && job->on_delta && (!result->content.empty() || !result->reasoning.empty())) job->on_delta({result->content, result->reasoning});
      } catch (const json::exception&) {
        result = fail(Errc::Parse, "the answer isn't JSON: " + text.substr(0, 200));
      }
    }
    if (result) result->attempts = job->attempt;
    finish(job, std::move(result));
  }

  /// Its end: the caller told (none, if the client has gone or it was dropped), and a turn given
  /// to the next.
  void finish(const std::shared_ptr<Job>& job, std::optional<Result<ChatResult>> result) {
    std::shared_ptr<Job> next_job;
    OnChat on_done;
    bool told = false;
    {
      Hold& hold = the_hold();
      std::lock_guard held(hold.mutex);
      std::lock_guard lock(mutex);
      const bool known = jobs.erase(job->ticket) > 0;
      told = known && !closing;
      if (told) on_done = std::move(job->on_done);
      if (!queue.empty() && !closing && !hold.held) {
        next_job = queue.front();
        queue.pop_front();
      } else {
        --active;
        if (!queue.empty() && !closing) wait_for_release(hold);
      }
    }
    if (next_job) send(next_job, Clock::time_point{});
    if (result && told && endpoint.on_finished) {
      endpoint.on_finished(job->body, *result, std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - job->started));
    }
    if (on_done && result) on_done(std::move(*result));
  }
};

Client::Client(Endpoint endpoint, Transport& transport) : impl_(std::make_shared<Impl>(std::move(endpoint), transport)) {}

void hold_requests(bool held) {
  std::vector<std::function<void()>> waiting;
  {
    Hold& hold = the_hold();
    std::lock_guard lock(hold.mutex);
    hold.held = held;
    if (!held) waiting.swap(hold.waiting);
  }
  for (const auto& start : waiting) start();
}

bool requests_held() {
  Hold& hold = the_hold();
  std::lock_guard lock(hold.mutex);
  return hold.held;
}

Client::~Client() {
  std::vector<Transport::Ticket> running;
  {
    std::lock_guard lock(impl_->mutex);
    impl_->closing = true;
    for (const auto& [ticket, job] : impl_->jobs) {
      if (job->transport_ticket != 0) running.push_back(job->transport_ticket);
    }
    impl_->jobs.clear();
    impl_->queue.clear();
  }
  for (const Transport::Ticket t : running) impl_->transport.cancel(t);
}

const Endpoint& Client::endpoint() const { return impl_->endpoint; }

Client::Ticket Client::chat(ChatRequest request, OnDelta on_delta, OnChat on_done) {
  auto job = std::make_shared<Impl::Job>();
  job->ticket = impl_->next.fetch_add(1);
  job->body = body_of(impl_->endpoint, request).dump();
  job->request = std::move(request);
  job->on_delta = std::move(on_delta);
  job->on_done = std::move(on_done);
  impl_->submit(job);
  return job->ticket;
}

Result<ChatResult> Client::chat_now(ChatRequest request) {
  auto promise = std::make_shared<std::promise<Result<ChatResult>>>();
  auto future = promise->get_future();
  chat(std::move(request), nullptr, [promise](Result<ChatResult> r) { promise->set_value(std::move(r)); });
  return future.get();
}

void Client::cancel(Ticket ticket) {
  std::shared_ptr<Impl::Job> job;
  bool queued = false;
  {
    std::lock_guard lock(impl_->mutex);
    const auto it = impl_->jobs.find(ticket);
    if (it == impl_->jobs.end()) return;
    job = it->second;
    job->canceled = true;
    const auto in_queue = std::ranges::find(impl_->queue, job);
    queued = in_queue != impl_->queue.end();
    if (queued) {
      impl_->queue.erase(in_queue);
      impl_->jobs.erase(it);
    }
  }
  if (queued) {
    if (job->on_done) job->on_done(fail(Errc::Canceled, "canceled"));
    return;
  }
  // Under way: the transport's end of it tells the caller (or a retry's wait is cut short).
  impl_->transport.cancel(job->transport_ticket);
}

Result<nlohmann::json> Client::get(std::string_view path) {
  HttpRequest http;
  http.method = "GET";
  http.url = url_of(impl_->endpoint.base_url, path);
  http.headers = headers_of(impl_->endpoint, false);
  http.connect_timeout = impl_->endpoint.connect_timeout;
  http.idle_timeout = impl_->endpoint.idle_timeout;
  auto response = impl_->transport.perform(std::move(http));
  if (!response) return std::unexpected(response.error());
  if (response->status >= 400) return fail(errc_of(response->status), error_message(response->status, response->body));
  try {
    return json::parse(response->body);
  } catch (const json::exception&) {
    return fail(Errc::Parse, "the answer isn't JSON: " + response->body.substr(0, 200));
  }
}

Result<nlohmann::json> Client::post(std::string_view path, const nlohmann::json& body, bool root) {
  HttpRequest http;
  http.url = url_of(impl_->endpoint.base_url, path, root);
  http.headers = headers_of(impl_->endpoint, false);
  http.body = body.dump();
  http.connect_timeout = impl_->endpoint.connect_timeout;
  http.idle_timeout = impl_->endpoint.idle_timeout;
  auto response = impl_->transport.perform(std::move(http));
  if (!response) return std::unexpected(response.error());
  if (response->status >= 400) return fail(errc_of(response->status), error_message(response->status, response->body));
  try {
    return json::parse(response->body);
  } catch (const json::exception&) {
    return fail(Errc::Parse, "the answer isn't JSON: " + response->body.substr(0, 200));
  }
}

}  // namespace geryon::ai
