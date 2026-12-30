// gy.ai's native half: a chat with a profile's model, through the application's AI
// service or, outside it, one of the script's own that reaches only trusted or allowed hosts; the
// agent's loop on the registry's tools; and the AI provenance a run's writes carry.

#include <chrono>
#include <ctime>
#include <future>
#include <map>
#include <mutex>
#include <random>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nlohmann/json.hpp>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/ai/actions.hh"
#include "geryon/ai/agent.hh"
#include "geryon/ai/batch.hh"
#include "geryon/ai/context.hh"
#include "geryon/ai/graph_ai.hh"
#include "geryon/ai/prompts.hh"
#include "geryon/ai/triage.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/keys.hh"
#include "geryon/ai/probe.hh"
#include "geryon/ai/service.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "host.hh"
#include "view.hh"

namespace geryon::script::detail {

namespace {

using json = nlohmann::json;

std::mutex g_mutex;
/// The script's own services, by project, with when ai.toml was written as each was made.
std::map<std::string, std::pair<std::shared_ptr<ai::Service>, std::filesystem::file_time_type>> g_services;

/// What a script's gy.ai asks through: the application's service, else one of the script's own
/// for the project (none: the user's settings alone), whose hosts are those trusted or allowed.
Result<std::shared_ptr<ai::Service>> service_for(const std::string& project) {
  if (auto app = Host::get().ai_service(); app != nullptr) return app;
  std::lock_guard lock(g_mutex);
  std::error_code ec;
  const auto written = std::filesystem::last_write_time(ai::profiles_path(), ec);
  if (const auto it = g_services.find(project); it != g_services.end() && it->second.second == written) return it->second.first;
  auto profiles = ai::load_profiles();
  if (!profiles) return std::unexpected(profiles.error());
  auto store = Host::get().store();
  if (!store) return std::unexpected(store.error());
  ai::ServiceOptions options;
  options.store = *store;
  static std::shared_ptr<ai::KeyStore> keys = ai::secret_service();
  options.keys = keys.get();
  if (!project.empty()) {
    auto locator = project::Locator::from_path(project);
    if (!locator) return std::unexpected(locator.error());
    options.context.project = locator->marker().string();
    options.sidecar = locator->sidecar();
  }
  // Never asked in the middle of a script: a host not trusted or allowed is refused.
  options.confirm = [](const ai::Profile&, const std::string&) { return false; };
  auto service = std::make_shared<ai::Service>(std::move(*profiles), std::move(options));
  g_services[project] = {service, written};
  return service;
}

/// The master switch, and scripts' own toggle: gy.AIDisabled where they're off.
void check_enabled() {
  auto store = Host::get().store();
  if (!store) raise(store.error());
  if (auto ok = ai::allowed(**store, ai::Surface::Scripts); !ok) raise_error("AIDisabled", ok.error().message);
}

/// A failure as the script sees it: the switch's as gy.AIDisabled, the rest as Geryon's errors.
[[noreturn]] void raise_ai(const Error& e) {
  if (e.code == Errc::PermissionDenied) {
    auto store = Host::get().store();
    if (store && !ai::allowed(**store, ai::Surface::Scripts)) raise_error("AIDisabled", e.message);
    // A host neither trusted nor allowed: a script doesn't ask, and says how to allow it.
    const bool host = e.message.find("wasn't allowed") != std::string::npos || e.message.find("trusted") != std::string::npos;
    raise_error("Error", e.message + (host ? ": a script doesn't ask; allow the host once from Geryon's window, or with geryon-cli ai --project … probe --yes, or add "
                                             "it to ai.trusted_hosts"
                                           : ""));
  }
  raise(e);
}

json usage_json(const ai::Usage& u) { return {{"prompt_tokens", u.prompt_tokens}, {"completion_tokens", u.completion_tokens}, {"cached_tokens", u.cached_tokens}}; }

/// The registry's tools, called on the agent's thread with Python's lock taken for each call.
class PythonTools final : public ai::ToolHost {
 public:
  explicit PythonTools(nb::object program) : program_(std::move(program)) {}
  Result<json> tools() override { return with_python("described", {}); }
  Result<void> begin(const std::string& session, const std::string& label, bool writes) override {
    nb::gil_scoped_acquire gil;
    try {
      nb::module_::import_("geryon._tools").attr("begin")(session, label, writes, program_);
    } catch (const nb::python_error& e) {
      return fail(Errc::Internal, e.what());
    }
    return {};
  }
  Result<json> call(const std::string& session, const std::string& name, const json& arguments) override {
    if (stopped_.load()) return json{{"error", "stopped"}};
    return with_python("call", {session, name, arguments.dump()});
  }
  Result<std::string> end(const std::string& session) override {
    nb::gil_scoped_acquire gil;
    try {
      return nb::cast<std::string>(nb::module_::import_("geryon._tools").attr("end")(session));
    } catch (const nb::python_error& e) {
      return fail(Errc::Internal, e.what());
    }
  }
  void cancel() override { stopped_ = true; }

 private:
  Result<json> with_python(const char* what, const std::vector<std::string>& args) {
    nb::gil_scoped_acquire gil;
    try {
      nb::module_ tools = nb::module_::import_("geryon._tools");
      nb::module_ js = nb::module_::import_("json");
      nb::object out;
      if (std::string_view(what) == "described") {
        out = tools.attr("described")();
      } else {
        out = tools.attr("call")(args[0], args[1], js.attr("loads")(args[2]));
      }
      const std::string text = nb::cast<std::string>(js.attr("dumps")(out, nb::arg("default") = nb::module_::import_("builtins").attr("str")));
      return json::parse(text);
    } catch (const nb::python_error& e) {
      return fail(Errc::Internal, e.what());
    }
  }
  nb::object program_;
  std::atomic<bool> stopped_{false};
};

}  // namespace

std::vector<TriageResult> triage_pairs(const PyProgram& a, const PyProgram& b, const std::vector<std::pair<program::Address, program::Address>>& pairs,
                                       const std::string& profile, std::int64_t max_tokens, double max_cost) {
  check_enabled();
  auto store = Host::get().store();
  if (!store) raise(store.error());
  const bool kept_in_project = a.view->project && !a.view->project->closed();
  const std::string project = kept_in_project ? a.view->project->project->locator().marker().string() : std::string();
  settings::Context scope;
  scope.project = project;
  auto service = service_for(project);
  if (!service) raise_ai(service.error());
  const std::string chosen = profile.empty() ? (*store)->get(ai::keys::batch_profile, scope) : profile;
  auto client = (*service)->client(ai::Surface::Scripts, chosen, "script triage");
  if (!client) raise_ai(client.error());
  const ai::Profile* p = (*service)->profile(chosen);
  // What's known of the endpoint, as gy.ai's profile lookup has it: a script doesn't probe.
  const ai::Capabilities caps =
      p != nullptr ? ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities) : ai::Capabilities{};
  const int window = p != nullptr && p->context_window ? *p->context_window : caps.context_window.value_or(0);
  const std::optional<ai::Prices> prices = p != nullptr ? ai::prices_of(*p) : std::nullopt;
  const std::filesystem::path sidecar = kept_in_project ? a.view->project->project->locator().sidecar() : std::filesystem::path();
  const ai::Prompts prompts(ai::user_prompts_dir(), !sidecar.empty() && (*store)->get(ai::keys::prompts_project, scope) ? ai::project_prompts_dir(sidecar) : std::filesystem::path());
  const ai::ContextOptions options = ai::ContextOptions::from(**store, scope);
  const ai::GraphContextOptions graph_options = ai::GraphContextOptions::from(**store, scope);
  // The batch, as geryon-cli match --triage keeps one.
  ai::BatchState batch;
  {
    std::random_device random;
    std::uniform_int_distribution<std::uint64_t> any;
    char id[32];
    std::snprintf(id, sizeof id, "batch-%016llx", static_cast<unsigned long long>(any(random)));
    batch.id = id;
  }
  const auto now = [] {
    const std::time_t t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{};
    gmtime_r(&t, &tm);
    char out[32];
    std::strftime(out, sizeof out, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return std::string(out);
  };
  batch.action = ai::triage_action().id;
  batch.title = ai::triage_action().title + ": " + std::to_string(pairs.size()) + (pairs.size() == 1 ? " pair" : " pairs");
  batch.program = a.view->path;
  batch.other_program = b.view->path;
  batch.profile = chosen;
  batch.model = p != nullptr ? p->model : std::string();
  batch.created = now();
  batch.max_tokens = max_tokens;
  batch.max_cost = max_cost;
  if (prices) batch.cost = 0;
  for (const auto& [x, y] : pairs) {
    batch.functions.push_back(x.str());
    batch.others[x.str()] = y.str();
  }
  const auto keep = [&] {
    if (sidecar.empty()) return;
    batch.time = now();
    (void)ai::keep_batch(sidecar, batch);
  };
  keep();
  std::vector<TriageResult> out;
  for (const auto& [x, y] : pairs) {
    if (auto why = batch.over_budget()) {
      batch.state = ai::BatchState::State::Stopped;
      batch.why = *why;
      break;
    }
    TriageResult r;
    r.a = x;
    r.b = y;
    listing::ListingModel& ma = a.view->live();
    listing::ListingModel& mb = b.view->live();
    const program::Function* fa = ma.function_at(x);
    const program::Function* fb = mb.function_at(y);
    ai::BatchState::Done done;
    if (fa == nullptr || fb == nullptr || fa->symbol == nullptr || fb->symbol == nullptr) {
      r.failed = true;
      r.error = "a function of the pair is gone";
    } else {
      done.name = ma.symbols().name(*fa->symbol);
      // Each side's C where it decompiles; the pair goes without where it doesn't.
      const auto decoded = [](const PyFunction& f) -> std::shared_ptr<const decomp::DecodedFunction> {
        try {
          return decoded_function(f);
        } catch (const nb::python_error&) {
          return nullptr;
        }
      };
      const auto da = decoded(PyFunction{a.view, fa->symbol->id});
      const auto db = decoded(PyFunction{b.view, fb->symbol->id});
      auto context = ai::pair_context(ma, *fa, da.get(), mb, *fb, db.get(), graph_options);
      if (!context) {
        r.failed = true;
        r.error = context.error().message;
      } else {
        ai::ActionRequest request;
        request.action = &ai::triage_action();
        request.capabilities = caps;
        request.context_window = window;
        request.options = options;
        request.stream = false;
        request.prompts = &prompts;
        request.context = std::move(*context);
        std::promise<std::pair<Result<ai::ActionResult>, ai::Usage>> promise;
        auto future = promise.get_future();
        auto run = ai::ActionRun::start(*client, std::move(request), {}, [&promise](Result<ai::ActionResult> res, const ai::Usage& spent) {
          promise.set_value({std::move(res), spent});
        });
        std::pair<Result<ai::ActionResult>, ai::Usage> answered{fail(Errc::Internal, "no answer"), {}};
        {
          nb::gil_scoped_release release;  // others' Python goes on while the endpoint answers
          answered = future.get();
        }
        done.usage = answered.second;
        batch.usage.prompt_tokens += answered.second.prompt_tokens;
        batch.usage.completion_tokens += answered.second.completion_tokens;
        batch.usage.cached_tokens += answered.second.cached_tokens;
        if (prices) batch.cost += ai::cost_of(answered.second, *prices);
        if (!answered.first) {
          if (answered.first.error().code == Errc::PermissionDenied) raise_ai(answered.first.error());
          r.failed = true;
          r.error = answered.first.error().message;
        } else if (auto read = ai::triage_answer(answered.first->answer); !read) {
          r.failed = true;
          r.error = read.error().message;
        } else {
          r.kind = read->kind;
          r.interest = read->interest;
          r.line = read->line;
          r.confidence = read->confidence;
          done.text = ai::triage_json(*read).dump();
        }
      }
    }
    done.failed = r.failed;
    done.error = r.error;
    batch.done[x.str()] = std::move(done);
    keep();
    out.push_back(std::move(r));
  }
  if (batch.pending().empty()) batch.state = ai::BatchState::State::Done;
  keep();
  return out;
}

void bind_ai(nb::module_& m) {
  m.def("_ai_enabled", [] {
    auto store = Host::get().store();
    return store && ai::allowed(**store, ai::Surface::Scripts).has_value();
  });

  m.def(
      "_ai_profile",
      [](const std::string& name, const std::string& project) {
        check_enabled();
        auto service = service_for(project);
        if (!service) raise_ai(service.error());
        const ai::Profile* p = (*service)->profile(name);
        if (p == nullptr) raise_error("NotFound", "there's no AI profile or role " + name);
        json out = {{"name", p->name}, {"model", p->model}, {"base_url", p->base_url}};
        const ai::Capabilities caps = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);
        out["capabilities"] = caps.to_json();
        if (auto prices = ai::prices_of(*p)) out["prices"] = prices->to_json();
        return out.dump();
      },
      nb::arg("name"), nb::arg("project") = "");

  m.def(
      "_ai_chat",
      [](const std::string& request_text) {
        check_enabled();
        const json request = json::parse(request_text, nullptr, false);
        if (!request.is_object()) throw nb::value_error("a chat request is a JSON object");
        const std::string profile = request.value("profile", std::string("chat"));
        auto service = service_for(request.value("project", std::string()));
        if (!service) raise_ai(service.error());
        auto client = (*service)->client(ai::Surface::Scripts, profile, request.value("client", std::string("script")));
        if (!client) raise_ai(client.error());
        ai::ChatRequest chat;
        chat.messages = request.value("messages", json::array());
        chat.stream = false;
        if (request.contains("max_tokens")) chat.max_tokens = request["max_tokens"].get<int>();
        if (request.contains("response_format")) chat.response_format = request["response_format"];
        if (request.contains("tools")) {
          chat.tools = request["tools"];
          chat.tool_choice = "auto";
        }
        Result<ai::ChatResult> answer = fail(Errc::Internal, "no answer");
        {
          nb::gil_scoped_release release;  // others' Python goes on while the endpoint answers
          answer = (*client)->chat_now(std::move(chat));
        }
        if (!answer) raise_ai(answer.error());
        json calls = json::array();
        for (const ai::ToolCall& c : answer->tool_calls) calls.push_back({{"id", c.id}, {"name", c.name}, {"arguments", c.arguments}});
        const ai::Profile* p = (*service)->profile(profile);
        json out = {{"content", answer->content}, {"reasoning", answer->reasoning}, {"model", answer->model}, {"profile", p != nullptr ? p->name : profile},
                    {"usage", usage_json(answer->usage)}, {"tool_calls", std::move(calls)}};
        if (p != nullptr) {
          if (auto prices = ai::prices_of(*p)) out["cost"] = ai::cost_of(answer->usage, *prices);
        }
        return out.dump(-1, ' ', false, json::error_handler_t::replace);
      },
      nb::arg("request"), "A chat with a profile's model (gy.ai's own); the answer as JSON.");

  m.def(
      "_ai_agent",
      [](const std::string& request_text, nb::object program) {
        check_enabled();
        const json request = json::parse(request_text, nullptr, false);
        if (!request.is_object()) throw nb::value_error("an agent request is a JSON object");
        const std::string profile = request.value("profile", std::string("chat"));
        auto service = service_for(request.value("project", std::string()));
        if (!service) raise_ai(service.error());
        auto client = (*service)->client(ai::Surface::Scripts, profile, request.value("client", std::string("script")));
        if (!client) raise_ai(client.error());
        ai::Capabilities caps;
        if (const ai::Profile* p = (*service)->profile(profile)) caps = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);
        ai::AgentOptions options;
        options.writes = request.value("writes", false);
        options.stream = false;
        auto store = Host::get().store();
        if (store) {
          options.max_steps = static_cast<int>((*store)->get(ai::keys::agent_max_steps));
          options.max_tokens = static_cast<int>(std::min<std::int64_t>((*store)->get(ai::keys::agent_max_tokens), std::numeric_limits<int>::max()));
        }
        if (request.contains("max_steps")) options.max_steps = request["max_steps"].get<int>();
        auto host = std::make_shared<PythonTools>(std::move(program));
        std::promise<Result<ai::AgentResult>> done;
        auto finished = done.get_future();
        Result<ai::AgentResult> result = fail(Errc::Internal, "no answer");
        {
          nb::gil_scoped_release release;  // the tools take it, call by call, on the agent's thread
          auto run = ai::AgentRun::start(*client, host, request.value("messages", json::array()), caps, options, request.value("session", std::string("gy.ai.agent")),
                                         request.value("label", std::string("AI agent")), {}, [&done](Result<ai::AgentResult> r) { done.set_value(std::move(r)); });
          while (finished.wait_for(std::chrono::milliseconds(50)) != std::future_status::ready) {
            if (Host::get().cancel_requested()) run->cancel();
          }
          result = finished.get();
        }
        if (!result) raise_ai(result.error());
        return json{{"answer", result->answer},
                    {"changes", result->changes},
                    {"steps", result->steps},
                    {"stopped", result->stopped},
                    {"model", result->model},
                    {"usage", usage_json(result->usage)}}
            .dump(-1, ' ', false, json::error_handler_t::replace);
      },
      nb::arg("request"), nb::arg("program").none(), "The agent's loop on the registry's tools (gy.ai's own); its result as JSON.");

  m.def(
      "_ai_project",
      [](const PyProgram& p) -> std::string {
        // The project a program a script opened is of: its policy, consent and audit log.
        if (p.view != nullptr && p.view->project != nullptr && p.view->project->temporary.empty()) return p.view->project->marker.string();
        return {};
      },
      nb::arg("program"), "The .gpr a program a script opened is of; none for the application's or gy.load's.");

  m.def(
      "_ai_provenance",
      [](const std::optional<std::string>& record) {
        // The thread's run's writes from now on are the AI's, with this record, or not.
        Host::current().ai_record = record;
      },
      nb::arg("record").none(), "What the run's writes are recorded as from now on: an AI's (a record as JSON), or nobody's.");
}

}  // namespace geryon::script::detail
