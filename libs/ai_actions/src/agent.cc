#include "geryon/ai/agent.hh"

#include <atomic>
#include <future>
#include <mutex>
#include <set>
#include <string>
#include <thread>

#include "geryon/ai/actions.hh"
#include "geryon/base/json_field.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;

std::string cut(std::string text, int most) {
  if (most > 0 && static_cast<int>(text.size()) > most) {
    text.resize(static_cast<std::size_t>(most));
    text += "… (cut short)";
  }
  return text;
}

}  // namespace

std::string prompted_tools(const nlohmann::json& tools) {
  std::string out =
      "You can call tools to look at the program and, where they're offered, to change it. To call one, answer with a JSON object alone, "
      "nothing before or after it: {\"tool\": \"<name>\", \"arguments\": {...}}. You will be told what it gave, and can call another. "
      "When you have what you need, answer in words, not JSON.\n\nThe tools:\n";
  for (const json& t : tools) {
    out += "- " + json_field(t, "name", "") + ": " + json_field(t, "description", "") + "\n  arguments: " + json_object(t, "parameters").dump(-1, ' ', false, json::error_handler_t::replace) + "\n";
  }
  return out;
}

std::optional<std::pair<std::string, nlohmann::json>> prompted_call(std::string_view answer) {
  auto parsed = answer_json(answer);
  if (!parsed || !parsed->is_object() || !parsed->contains("tool") || !(*parsed)["tool"].is_string()) return std::nullopt;
  json arguments = parsed->value("arguments", json::object());
  if (!arguments.is_object()) arguments = json::object();
  return std::pair{(*parsed)["tool"].get<std::string>(), std::move(arguments)};
}

struct AgentRun::State {
  std::shared_ptr<Client> client;
  std::shared_ptr<ToolHost> host;
  json messages;
  Capabilities capabilities;
  AgentOptions options;
  std::string session, label;
  OnEvent on_event;
  Done done;
  std::atomic<bool> canceled = false;
  std::atomic<bool> finishing = false;  ///< stopped, but what it staged is kept
  std::mutex mutex;
  Client::Ticket ticket = 0;
  std::thread thread;
  Usage spent;  ///< the run's tokens so far: on its thread alone
  std::vector<std::string> steers;  ///< your words waiting for the next request (under `mutex`)
  std::atomic<bool> interrupting = false;  ///< a steer interrupts: the request in flight is cut off

  /// The steers waiting, as your messages, before the next request: whether there were any.
  bool deliver_steers(int& delivered) {
    std::vector<std::string> waiting;
    {
      std::lock_guard lock(mutex);
      waiting.swap(steers);
    }
    for (std::string& text : waiting) {
      messages.push_back({{"role", "user"}, {"content", "While you work: " + text}});
      ++delivered;
      event({AgentEvent::Kind::Steered, std::move(text), {}, {}, {}, false});
    }
    if (!waiting.empty()) interrupting = false;  // said before the next request: nothing to cut off
    return !waiting.empty();
  }
  [[nodiscard]] bool steered() {
    std::lock_guard lock(mutex);
    return !steers.empty();
  }

  void event(AgentEvent e) const {
    e.usage = spent;
    if (on_event) on_event(e);
  }

  /// One chat, waited for here; its answer streams to the events.
  Result<ChatResult> ask(const json& tools) {
    ChatRequest request;
    request.messages = messages;
    request.stream = options.stream;
    request.max_tokens = answer_budget(options.answer_tokens, capabilities.context_window.value_or(0));
    if (capabilities.tools && !tools.empty()) {
      request.tools = tools;
      request.tool_choice = "auto";
    }
    std::promise<Result<ChatResult>> answered;
    auto future = answered.get_future();
    const Client::Ticket started = client->chat(
        std::move(request),
        [this](const ChatDelta& d) {
          if (!d.reasoning.empty()) event({AgentEvent::Kind::Reasoning, d.reasoning, {}, {}, {}, false});
          if (!d.content.empty()) event({AgentEvent::Kind::Text, d.content, {}, {}, {}, false});
        },
        [&answered](Result<ChatResult> r) { answered.set_value(std::move(r)); });
    {
      std::lock_guard lock(mutex);
      ticket = started;
    }
    if (canceled || finishing || interrupting) client->cancel(started);
    Result<ChatResult> r = future.get();
    std::lock_guard lock(mutex);
    ticket = 0;
    return r;
  }

  Result<AgentResult> run() {
    AgentResult out;
    // The tools offered: the write tools only with Agent on.
    auto described = host->tools();
    if (!described) return std::unexpected(described.error());
    json offered = json::array(), native = json::array();
    std::set<std::string> writers;  // the tools that change the program
    for (const json& t : *described) {
      // A tool says it writes; one that says so in some other way than true or false is taken at it.
      if (t.contains("writes") && json_field(t, "writes", true) && !options.writes) continue;
      if (t.contains("writes") && json_field(t, "writes", true)) writers.insert(json_field(t, "name", ""));
      offered.push_back({{"name", json_field(t, "name", "")}, {"description", json_field(t, "description", "")}, {"parameters", json_object(t, "parameters")}});
      native.push_back({{"type", "function"}, {"function", offered.back()}});
    }
    if (!capabilities.tools && !offered.empty()) {
      // The prompted protocol, told before the conversation: in its system message, where it has
      // one (some chat templates take only one, first).
      const std::string told = prompted_tools(offered);
      if (!messages.empty() && json_field(messages.front(), "role", "") == "system" && messages.front()["content"].is_string()) {
        messages.front()["content"] = messages.front()["content"].get<std::string>() + "\n\n" + told;
      } else {
        messages.insert(messages.begin(), json{{"role", "system"}, {"content", told}});
      }
    }
    int rounds_over = 0;  // rounds the model asked for calls past the limit
    if (auto begun = host->begin(session, label, options.writes); !begun) return std::unexpected(begun.error());
    const auto finish = [&](Result<AgentResult> r) -> Result<AgentResult> {
      auto changes = host->end(session);
      if (!r) return r;
      if (!changes) return std::unexpected(changes.error());
      r->changes = std::move(*changes);
      return r;
    };
    while (true) {
      if (canceled) return finish(fail(Errc::Canceled, "the agent was stopped"));
      if (finishing) {
        out.limit = Limit::You;
        out.stopped = "your word";
        break;
      }
      if (out.usage.prompt_tokens + out.usage.completion_tokens > options.max_tokens) {
        out.limit = Limit::Tokens;
        out.stopped = "the token budget";
        break;
      }
      deliver_steers(out.steers);
      auto answer = ask(native);
      if (!answer && finishing && !canceled) continue;  // cut off for it: above says so
      if (!answer && interrupting && !canceled) {
        // Cut off for a steer: what it was saying goes, and it's asked again with your words.
        interrupting = false;
        event({AgentEvent::Kind::Dropped, {}, {}, {}, {}, false});
        continue;
      }
      if (!answer) return finish(std::unexpected(answer.error()));
      out.usage.prompt_tokens += answer->usage.prompt_tokens;
      out.usage.completion_tokens += answer->usage.completion_tokens;
      out.usage.cached_tokens += answer->usage.cached_tokens;
      spent = out.usage;
      out.model = answer->model;
      // The calls it asks for: the endpoint's own, or a prompted one.
      std::vector<ToolCall> calls = answer->tool_calls;
      bool prompted = false;
      if (calls.empty() && !capabilities.tools && !offered.empty()) {
        if (auto call = prompted_call(answer->content)) {
          calls.push_back({"call_" + std::to_string(out.steps), call->first, call->second.dump()});
          prompted = true;
        }
      }
      if (calls.empty()) {
        out.answer = answer->content;
        messages.push_back({{"role", "assistant"}, {"content", answer->content}});
        if (steered()) continue;  // your words came as it answered: it goes on, after them
        if (answer->finish_reason == "length") {
          out.limit = Limit::Length;
          out.stopped = "its answer's length limit";
        }
        break;
      }
      if (prompted) {
        messages.push_back({{"role", "assistant"}, {"content", answer->content}});
      } else {
        json asked = json::array();
        for (const ToolCall& c : calls) asked.push_back({{"id", c.id}, {"type", "function"}, {"function", {{"name", c.name}, {"arguments", c.arguments}}}});
        messages.push_back({{"role", "assistant"}, {"content", answer->content.empty() ? json(nullptr) : json(answer->content)}, {"tool_calls", std::move(asked)}});
      }
      bool refused = false;
      for (const ToolCall& c : calls) {
        if (canceled) return finish(fail(Errc::Canceled, "the agent was stopped"));
        json arguments = json::parse(c.arguments.empty() ? std::string("{}") : c.arguments, nullptr, false);
        json result;
        if (finishing) {
          result = {{"error", "the user stopped the run"}};  // the calls left aren't made, but are answered
        } else if (out.steps >= options.max_steps) {
          result = {{"error", "the run has made as many tool calls as it may; answer with what you have"}};
          refused = true;
        } else if (arguments.is_discarded() || !arguments.is_object()) {
          result = {{"error", "the arguments aren't a JSON object"}};
        } else {
          const bool writes = writers.contains(c.name);
          event({AgentEvent::Kind::ToolCall, c.name, arguments, {}, {}, writes});
          auto called = host->call(session, c.name, arguments);
          result = called ? *called : json{{"error", called.error().message}};
          ++out.steps;
          // What it staged is for who watches, not for the model.
          const int staged = json_field(result, "staged", -1);
          if (result.is_object()) result.erase("staged");
          event({AgentEvent::Kind::ToolResult, c.name, arguments, result, {}, writes, staged});
        }
        const std::string told = cut(result.dump(-1, ' ', false, json::error_handler_t::replace), options.result_chars);
        if (prompted) {
          messages.push_back({{"role", "user"}, {"content", "The tool " + c.name + " gave: " + told}});
        } else {
          messages.push_back({{"role", "tool"}, {"tool_call_id", c.id}, {"content", told}});
        }
      }
      // Told it may call no more, it has one more round to answer in.
      if (refused && ++rounds_over > 1) {
        out.limit = Limit::Steps;
        out.stopped = "the step limit";
        break;
      }
    }
    out.messages = messages;
    return finish(std::move(out));
  }
};

std::shared_ptr<AgentRun> AgentRun::start(std::shared_ptr<Client> client, std::shared_ptr<ToolHost> host, nlohmann::json messages, Capabilities capabilities, AgentOptions options,
                                          std::string session, std::string label, OnEvent on_event, Done done) {
  auto run = std::make_shared<AgentRun>();
  auto state = std::make_shared<State>();
  state->client = std::move(client);
  state->host = std::move(host);
  state->messages = std::move(messages);
  state->capabilities = std::move(capabilities);
  state->options = options;
  state->session = std::move(session);
  state->label = std::move(label);
  state->on_event = std::move(on_event);
  state->done = std::move(done);
  run->state_ = state;
  state->thread = std::thread([state] {
    Result<AgentResult> r = state->run();
    if (state->done) state->done(std::move(r));
  });
  return run;
}

void AgentRun::steer(std::string text, bool interrupt) {
  if (state_ == nullptr || text.empty()) return;
  Client::Ticket ticket = 0;
  {
    std::lock_guard lock(state_->mutex);
    state_->steers.push_back(std::move(text));
    if (interrupt) {
      state_->interrupting = true;
      ticket = state_->ticket;
    }
  }
  if (ticket != 0) state_->client->cancel(ticket);  // a tool call in flight isn't: it finishes
}

void AgentRun::cancel() {
  if (state_ == nullptr) return;
  state_->canceled = true;
  state_->host->cancel();
  Client::Ticket ticket = 0;
  {
    std::lock_guard lock(state_->mutex);
    ticket = state_->ticket;
  }
  if (ticket != 0) state_->client->cancel(ticket);
}

void AgentRun::finish_early() {
  if (state_ == nullptr) return;
  state_->finishing = true;
  Client::Ticket ticket = 0;
  {
    std::lock_guard lock(state_->mutex);
    ticket = state_->ticket;
  }
  if (ticket != 0) state_->client->cancel(ticket);  // a tool call in flight isn't: it finishes
}

AgentRun::~AgentRun() {
  if (state_ == nullptr || !state_->thread.joinable()) return;
  // Gone from its own done(): it ends by itself.
  if (state_->thread.get_id() == std::this_thread::get_id()) {
    state_->thread.detach();
    return;
  }
  cancel();
  state_->thread.join();
}

}  // namespace geryon::ai
