#include "geryon/ui/script_tool_host.hh"

#ifdef GERYON_SCRIPTING

#include <chrono>
#include <future>

#include "geryon/base/json_field.hh"
#include "geryon/base/log.hh"
#include "geryon/ui/ai_work.hh"

namespace geryon::ui {

using json = nlohmann::json;

ScriptToolHost::ScriptToolHost(script::Runtime& runtime, std::shared_ptr<script::SharedProgram> program, std::string label, QPointer<AiWork> work, std::string navigation)
    : runtime_(runtime), work_(std::move(work)), navigation_(std::move(navigation)) {
  context_.label = std::move(label);
  context_.program = std::move(program);
  context_.front_here = true;  // where the user is, while it's this program they're looking at
  context_.output = [](std::string_view text, bool error) {
    if (error) log_warn("ai", "a tool printed: {}", text);
  };
  context_.ui = [this](std::string_view kind, std::string_view payload) -> std::optional<std::string> {
    if (kind != "navigate") return std::nullopt;
    return navigate(payload);
  };
}

Result<json> ScriptToolHost::tools() {
  auto text = runtime_.tools();
  if (!text) return std::unexpected(text.error());
  json parsed = json::parse(*text, nullptr, false);
  if (!parsed.is_array()) return fail(Errc::Parse, "the tools aren't a list");
  if (navigation_ != "off") return parsed;
  json offered = json::array();
  for (const json& t : parsed) {
    if (!(t.contains("navigates") && json_field(t, "navigates", true))) offered.push_back(t);
  }
  return offered;
}

Result<void> ScriptToolHost::begin(const std::string& session, const std::string& label, bool writes) {
  return runtime_.begin_tools(json{{"session", session}, {"label", label}, {"writes", writes}}.dump(), context_);
}

Result<json> ScriptToolHost::call(const std::string& session, const std::string& name, const json& arguments) {
  script::RunControl control;
  {
    std::lock_guard lock(mutex_);
    if (stopped_) return json{{"error", "stopped"}};
    current_ = &control;
  }
  auto text = runtime_.call_tool(json{{"session", session}, {"name", name}, {"arguments", arguments}}.dump(-1, ' ', false, json::error_handler_t::replace), context_, control);
  {
    std::lock_guard lock(mutex_);
    current_ = nullptr;
  }
  if (!text) return std::unexpected(text.error());
  json parsed = json::parse(*text, nullptr, false);
  if (parsed.is_discarded()) return fail(Errc::Parse, "a tool's result isn't JSON");
  return parsed;
}

Result<std::string> ScriptToolHost::end(const std::string& session) { return runtime_.end_tools(session, context_); }

void ScriptToolHost::cancel() {
  std::lock_guard lock(mutex_);
  stopped_ = true;
  if (current_ != nullptr) runtime_.cancel(*current_);
}

void ScriptToolHost::interrupt() {
  std::lock_guard lock(mutex_);
  if (current_ != nullptr) runtime_.cancel(*current_);
}

bool ScriptToolHost::given_up() const {
  std::lock_guard lock(mutex_);
  return stopped_ || (current_ != nullptr && current_->canceled());
}

std::string ScriptToolHost::navigate(std::string_view payload) {
  if (navigation_ == "suggest") return R"({"suggested": true})";
  const json action = json::parse(payload, nullptr, false);
  auto done = std::make_shared<std::promise<std::string>>();
  auto answer = done->get_future();
  QMetaObject::invokeMethod(
      work_.data(),
      [work = work_, action, done] {
        if (work == nullptr) return done->set_value(json{{"error", "the window closed"}}.dump());
        auto r = work->navigate(action);
        done->set_value(r ? json{{"done", *r}}.dump() : json{{"error", r.error().message}}.dump());
      },
      Qt::QueuedConnection);
  while (answer.wait_for(std::chrono::milliseconds(50)) != std::future_status::ready) {
    if (given_up()) return json{{"error", "stopped"}}.dump();
  }
  try {
    return answer.get();
  } catch (const std::future_error&) {
    return json{{"error", "the window closed"}}.dump();
  }
}

}  // namespace geryon::ui

#endif
