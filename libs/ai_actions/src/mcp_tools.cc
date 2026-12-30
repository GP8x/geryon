#include "geryon/ai/mcp_tools.hh"

#include <algorithm>
#include <atomic>
#include <thread>

#include "geryon/ai/actions.hh"
#include "geryon/base/json_field.hh"
#include "geryon/mcp/client.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;

std::string text_of(const json& j, const char* key) {
  const auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string();
}

json draft_property() {
  return {{"type", "string"},
          {"description", "A draft's id: to see the program as the draft has it and, for a write, to add to it. A write without one starts a draft, whose id its result gives."}};
}

json program_property() { return {{"type", "string"}, {"description", "The program's path in the project, as list_programs gives it; the default one if left out"}}; }

json no_parameters() { return {{"type", "object"}, {"properties", json::object()}}; }

std::string percent_decoded(std::string_view in) {
  std::string out;
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] == '%' && i + 2 < in.size() && std::isxdigit(static_cast<unsigned char>(in[i + 1])) && std::isxdigit(static_cast<unsigned char>(in[i + 2]))) {
      out.push_back(static_cast<char>(std::stoi(std::string(in.substr(i + 1, 2)), nullptr, 16)));
      i += 2;
    } else {
      out.push_back(in[i]);
    }
  }
  return out;
}

/// What each action asks of the agent as an MCP prompt.
std::string asks(const std::string& id) {
  if (id == "explain") return "Explain what it does, step by step, citing addresses.";
  if (id == "summarize") return "Summarize what it does in a few sentences.";
  if (id == "name") return "Propose better names for it, its parameters and its local variables, and make them with rename and rename_variable.";
  if (id == "retype") return "Propose better types for its parameters and variables, and its signature, and make them with retype_variable and set_signature.";
  if (id == "comment") return "Comment its interesting lines with set_comment.";
  if (id == "struct") return "Recover the structure a pointer in it points to: define it with create_struct and retype the variable with retype_variable.";
  if (id == "vulnerabilities") return "Look for risky patterns (unchecked lengths, integer overflows, format strings, use after free) and explain each. This is advice only: change nothing.";
  return "Look at it.";
}

}  // namespace

McpTools::McpTools(Hooks hooks) : hooks_(std::move(hooks)) {}

McpTools::~McpTools() = default;

Result<std::shared_ptr<ToolHost>> McpTools::host_of(const std::string& program) {
  {
    std::lock_guard lock(mutex_);
    if (const auto it = hosts_.find(program); it != hosts_.end()) return it->second.host;
  }
  auto host = hooks_.host(program);
  if (!host) return std::unexpected(host.error());
  std::lock_guard lock(mutex_);
  hosts_[program].host = *host;
  return *host;
}

Result<json> McpTools::registry() {
  std::lock_guard lock(registry_mutex_);
  if (!registry_.is_null()) return registry_;
  const std::string program = hooks_.default_program ? hooks_.default_program() : std::string();
  if (program.empty()) return fail(Errc::InvalidArgument, "no program is open");
  auto host = host_of(program);
  if (!host) return std::unexpected(host.error());
  auto described = (*host)->tools();
  if (!described) return std::unexpected(described.error());
  registry_ = std::move(*described);
  return registry_;
}

json McpTools::tools() {
  json out = json::array();
  if (auto reg = registry()) {
    for (const json& t : *reg) {
      const bool writes = t.contains("writes") && json_field(t, "writes", true), navigates = t.contains("navigates") && json_field(t, "navigates", true);
      if (navigates && !hooks_.navigation) continue;
      json schema = json_field<json>(t, "parameters", no_parameters());
      if (!schema.is_object()) schema = no_parameters();
      schema["properties"]["draft"] = draft_property();
      schema["properties"]["program"] = program_property();
      std::string description = text_of(t, "description");
      if (writes) description += " It changes nothing yet: the change goes into a draft for the user to review (pass `draft` to add to one), which submit_changes sends.";
      if (navigates) description += " It moves the user's view in Geryon's window, while the program is the one in front.";
      out.push_back({{"name", text_of(t, "name")},
                     {"description", description},
                     {"inputSchema", std::move(schema)},
                     {"annotations", {{"readOnlyHint", !writes && !navigates}, {"destructiveHint", false}, {"idempotentHint", !writes}, {"openWorldHint", false}}}});
    }
  }
  out.push_back({{"name", "submit_changes"},
                 {"description", "Sends a draft's changes to the user's review, as one run; the draft is gone after. Do it when the changes are complete."},
                 {"inputSchema",
                  {{"type", "object"},
                   {"properties", {{"draft", {{"type", "string"}, {"description", "The draft's id"}}}, {"title", {{"type", "string"}, {"description", "What the changes are, for the review"}}}}},
                   {"required", json::array({"draft"})}}},
                 {"annotations", {{"readOnlyHint", false}, {"destructiveHint", false}, {"idempotentHint", false}, {"openWorldHint", false}}}});
  out.push_back({{"name", "discard_changes"},
                 {"description", "Drops a draft and its changes, which never reach the program or the review."},
                 {"inputSchema", {{"type", "object"}, {"properties", {{"draft", {{"type", "string"}, {"description", "The draft's id"}}}}}, {"required", json::array({"draft"})}}},
                 {"annotations", {{"readOnlyHint", false}, {"destructiveHint", true}, {"idempotentHint", true}, {"openWorldHint", false}}}});
  out.push_back({{"name", "list_drafts"},
                 {"description", "The drafts not yet submitted: their ids, programs, and how many changes each holds."},
                 {"inputSchema", no_parameters()},
                 {"annotations", {{"readOnlyHint", true}, {"openWorldHint", false}}}});
  out.push_back({{"name", "list_programs"},
                 {"description", "The programs the tools can work on, by their paths in the project, and which one a call that names none is on."},
                 {"inputSchema", no_parameters()},
                 {"annotations", {{"readOnlyHint", true}, {"openWorldHint", false}}}});
  return out;
}

Result<json> McpTools::run(const mcp::CallContext& context, const std::string& name, json arguments, bool as_resource) {
  auto reg = registry();
  if (!reg) return std::unexpected(reg.error());
  const auto spec = std::ranges::find_if(*reg, [&](const json& t) { return text_of(t, "name") == name; });
  // A tool that says it writes or navigates in some other way than true or false is taken at it.
  if (spec == reg->end() || (spec->contains("navigates") && json_field(*spec, "navigates", true) && !hooks_.navigation)) return fail(Errc::NotFound, "there's no tool " + name);
  const bool writes = spec->contains("writes") && json_field(*spec, "writes", true);
  std::string draft_id = text_of(arguments, "draft");
  std::string program = text_of(arguments, "program");
  arguments.erase("draft");
  arguments.erase("program");
  const auto said = [&](const std::string& text) { return mcp::tool_result(json(text), true); };

  // Which draft, if any; which program.
  std::string key;
  bool started = false;
  {
    std::lock_guard lock(mutex_);
    // A legacy session's calls are in its own draft, once it has one.
    if (draft_id.empty() && !context.session.empty()) {
      if (const auto it = sessions_.find(context.session); it != sessions_.end()) draft_id = it->second;
    }
    if (!draft_id.empty()) {
      const auto it = drafts_.find(draft_id);
      if (it == drafts_.end()) return said("There's no draft " + draft_id + ": it was submitted or discarded. Leave draft out to start another.");
      if (!program.empty() && program != it->second.program) return said("The draft " + draft_id + " is of " + it->second.program + ", not " + program + ".");
      program = it->second.program;
      key = draft_id;
    }
  }
  if (program.empty()) program = hooks_.default_program ? hooks_.default_program() : std::string();
  if (program.empty()) return said("No program is open.");
  if (hooks_.programs) {
    const std::vector<std::string> known = hooks_.programs();
    if (std::ranges::find(known, program) == known.end()) return said("There's no program " + program + " open: list_programs gives those there are.");
  }
  auto host = host_of(program);
  if (!host) return said(host.error().message);
  if (key.empty() && writes) {
    // A write without a draft starts one: the legacy session's own, if it's in one.
    draft_id = mcp::new_id("draft");
    const std::string label = "MCP: " + (context.client.empty() ? std::string("a client") : context.client);
    if (auto begun = (*host)->begin(draft_id, label, true); !begun) return said(begun.error().message);
    std::lock_guard lock(mutex_);
    drafts_[draft_id] = {draft_id, program, context.client, label, context.session, 0, 0, Clock::now()};
    if (!context.session.empty()) sessions_[context.session] = draft_id;
    key = draft_id;
    started = true;
  }
  if (key.empty()) {
    // Reads with no draft: the program as it is, in a read session of its own.
    key = "mcp-read:" + program;
    bool opened = false;
    {
      std::lock_guard lock(mutex_);
      opened = hosts_[program].read_session;
    }
    if (!opened) {
      if (auto begun = (*host)->begin(key, "MCP", false); !begun) return said(begun.error().message);
      std::lock_guard lock(mutex_);
      hosts_[program].read_session = true;
    }
  }

  // A request given up interrupts its call.
  std::atomic<bool> done = false;
  std::thread watcher([&] {
    while (!done.load()) {
      if (context.canceled && context.canceled()) {
        (*host)->interrupt();
        return;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
  });
  auto called = (*host)->call(key, name, arguments);
  done = true;
  watcher.join();
  if (!called) return said(called.error().message);
  const bool failed = called->contains("error");
  bool in_draft = false;
  {
    std::lock_guard lock(mutex_);
    if (const auto it = drafts_.find(key); it != drafts_.end()) {
      in_draft = true;
      ++it->second.calls;
      if (writes && !failed) ++it->second.writes;
      it->second.used = Clock::now();
    }
  }
  if (failed) {
    const json& e = (*called)["error"];
    return said(e.is_string() ? e.get<std::string>() : e.dump());
  }
  json value = json_field<json>(*called, "result", json());
  if (as_resource) return value;
  json out = mcp::tool_result(value);
  if (in_draft) {
    const std::string note = std::string(started ? "This started draft " : "In draft ") + key + ": pass draft=\"" + key +
                             "\" to later calls to build on it, and call submit_changes with it when the changes are complete; they go to the user's review.";
    out["content"].push_back({{"type", "text"}, {"text", note}});
    out["structuredContent"] = {{"result", value}, {"draft", key}};
  }
  return out;
}

Result<json> McpTools::call_tool(const mcp::CallContext& context, const std::string& name, const json& arguments) {
  std::lock_guard calls(calls_);
  if (name == "list_programs") {
    json out = json::array();
    const std::string chosen = hooks_.default_program ? hooks_.default_program() : std::string();
    for (const std::string& p : hooks_.programs ? hooks_.programs() : std::vector<std::string>{}) out.push_back({{"path", p}, {"default", p == chosen}});
    return mcp::tool_result(json{{"programs", std::move(out)}});
  }
  if (name == "list_drafts") {
    json out = json::array();
    for (const Draft& d : drafts()) out.push_back({{"draft", d.id}, {"program", d.program}, {"changes", d.writes}, {"calls", d.calls}});
    return mcp::tool_result(json{{"drafts", std::move(out)}});
  }
  if (name == "submit_changes" || name == "discard_changes") {
    const std::string draft = text_of(arguments, "draft");
    if (name == "submit_changes") {
      auto r = submit_locked(draft, text_of(arguments, "title"));
      return mcp::tool_result(json(r ? *r : r.error().message), !r);
    }
    std::string program;
    {
      std::lock_guard lock(mutex_);
      const auto it = drafts_.find(draft);
      if (it == drafts_.end()) return mcp::tool_result(json("There's no draft " + draft + "."), true);
      program = it->second.program;
      std::erase_if(sessions_, [&](const auto& s) { return s.second == draft; });
      drafts_.erase(it);
    }
    if (auto host = host_of(program)) (void)(*host)->end(draft);
    return mcp::tool_result(json("Discarded draft " + draft + "."));
  }
  return run(context, name, arguments, false);
}

Result<std::string> McpTools::submit_locked(const std::string& draft_id, const std::string& title) {
  Draft d;
  {
    std::lock_guard lock(mutex_);
    const auto it = drafts_.find(draft_id);
    if (it == drafts_.end()) return fail(Errc::NotFound, "there's no draft " + draft_id);
    d = it->second;
    drafts_.erase(it);
    std::erase_if(sessions_, [&](const auto& s) { return s.second == draft_id; });
  }
  auto host = host_of(d.program);
  if (!host) return std::unexpected(host.error());
  auto changes = (*host)->end(draft_id);
  if (!changes) return std::unexpected(changes.error());
  if (changes->empty()) return std::string("The draft " + draft_id + " changed nothing: nothing goes to review.");
  if (!hooks_.submit) return fail(Errc::Unsupported, "this server has nowhere to send changes");
  return hooks_.submit({draft_id, d.program, d.client, title.empty() ? d.title : title, std::move(*changes)});
}

Result<std::string> McpTools::submit(const std::string& draft, const std::string& title) {
  std::lock_guard calls(calls_);
  return submit_locked(draft, title);
}

std::vector<McpTools::Draft> McpTools::drafts() const {
  std::lock_guard lock(mutex_);
  std::vector<Draft> out;
  for (const auto& [id, d] : drafts_) out.push_back(d);
  return out;
}

void McpTools::submit_idle(Clock::duration idle) {
  std::unique_lock calls(calls_, std::try_to_lock);
  if (!calls.owns_lock()) return;  // a call under way: next time
  const auto now = Clock::now();
  for (const Draft& d : drafts()) {
    if (now - d.used >= idle) (void)submit_locked(d.id, d.title + " (idle)");
  }
}

void McpTools::submit_all() {
  std::lock_guard calls(calls_);
  for (const Draft& d : drafts()) (void)submit_locked(d.id, d.title);
  std::map<std::string, Opened> hosts;
  {
    std::lock_guard lock(mutex_);
    hosts.swap(hosts_);
  }
  for (const auto& [program, opened] : hosts) {
    if (opened.read_session) (void)opened.host->end("mcp-read:" + program);
  }
}

void McpTools::forget_program(const std::string& program) {
  std::lock_guard calls(calls_);
  for (const Draft& d : drafts()) {
    if (d.program == program) (void)submit_locked(d.id, d.title);
  }
  Opened opened;
  {
    std::lock_guard lock(mutex_);
    const auto it = hosts_.find(program);
    if (it == hosts_.end()) return;
    opened = it->second;
    hosts_.erase(it);
  }
  if (opened.read_session) (void)opened.host->end("mcp-read:" + program);
}

void McpTools::session_ended(const std::string& session) {
  std::string draft;
  {
    std::lock_guard lock(mutex_);
    const auto it = sessions_.find(session);
    if (it == sessions_.end()) return;
    draft = it->second;
  }
  // The session's own draft goes to review as it ends.
  std::lock_guard calls(calls_);
  (void)submit_locked(draft, {});
}

json McpTools::resources() {
  json out = json::array();
  for (const std::string& p : hooks_.programs ? hooks_.programs() : std::vector<std::string>{}) {
    out.push_back({{"uri", "geryon://program" + p}, {"name", p}, {"description", "The program's functions: names, entry points, signatures"}, {"mimeType", "application/json"}});
  }
  if (hooks_.navigation) out.push_back({{"uri", "geryon://location"}, {"name", "location"}, {"description", "Where the user is: the program in front, the cursor's address and function"}, {"mimeType", "application/json"}});
  return out;
}

json McpTools::resource_templates() {
  return json::array({{{"uriTemplate", "geryon://function/{function}"}, {"name", "function"}, {"description", "A function of the default program: its signature, callers, callees, strings"}, {"mimeType", "application/json"}},
                      {{"uriTemplate", "geryon://function/{function}/decompiled"}, {"name", "decompiled"}, {"description", "A function of the default program, decompiled to C"}, {"mimeType", "text/x-c"}},
                      {{"uriTemplate", "geryon://function/{function}/cfg"},
                       {"name", "cfg"},
                       {"description", "A function of the default program's control flow graph: its blocks, edges, loops and regions (get_cfg's)"},
                       {"mimeType", "application/json"}}});
}

Result<json> McpTools::read_resource(const mcp::CallContext& context, const std::string& uri) {
  std::lock_guard calls(calls_);
  const auto contents = [&](const json& value, const char* mime) -> json {
    return json::array({{{"uri", uri}, {"mimeType", mime}, {"text", value.is_string() ? value.get<std::string>() : value.dump(1, ' ', false, json::error_handler_t::replace)}}});
  };
  Result<json> value = fail(Errc::NotFound, "there's no resource " + uri);
  if (uri == "geryon://location" && hooks_.navigation) {
    value = run(context, "current_location", json::object(), true);
  } else if (uri.starts_with("geryon://program/")) {
    value = run(context, "list_functions", {{"limit", 2000}, {"program", uri.substr(16)}}, true);
  } else if (uri.starts_with("geryon://function/")) {
    std::string rest = uri.substr(18);
    const bool decompiled = rest.ends_with("/decompiled");
    const bool cfg = rest.ends_with("/cfg");
    if (decompiled) rest.resize(rest.size() - 11);
    if (cfg) rest.resize(rest.size() - 4);
    value = run(context, decompiled ? "decompile" : cfg ? "get_cfg" : "get_function", {{"function", percent_decoded(rest)}}, true);
    if (value && decompiled && value->is_object()) return contents(json_field(*value, "c", ""), "text/x-c");
  }
  if (!value) return std::unexpected(value.error());
  if (json_field(*value, "isError", false)) return fail(Errc::NotFound, mcp::result_text(*value));
  return contents(*value, "application/json");
}

json McpTools::prompts() {
  json out = json::array();
  for (const ActionSpec& a : actions()) {
    out.push_back({{"name", a.id},
                   {"title", a.title},
                   {"description", a.title + " a function of the program, with Geryon's tools"},
                   {"arguments", json::array({{{"name", "function"}, {"description", "The function, by name or by an address in it"}, {"required", true}},
                                              {{"name", "program"}, {"description", "The program's path, if not the default one"}, {"required", false}}})}});
  }
  return out;
}

Result<json> McpTools::get_prompt(const mcp::CallContext&, const std::string& name, const json& arguments) {
  const ActionSpec* action = find_action(name);
  if (action == nullptr) return fail(Errc::NotFound, "there's no prompt " + name);
  const std::string function = text_of(arguments, "function");
  if (function.empty()) return fail(Errc::InvalidArgument, "the prompt " + name + " takes a function");
  std::string program = text_of(arguments, "program");
  if (program.empty() && hooks_.default_program) program = hooks_.default_program();
  std::string text = action->title + " the function " + function + (program.empty() ? std::string() : " of " + program) +
                     ". Read it with Geryon's tools first (decompile, get_function, xrefs_to and the rest). " + asks(action->id);
  if (action->answer == ActionSpec::Answer::Proposals) text += " Your changes go into a draft: submit it with submit_changes when you're done, for the user to review.";
  return json{{"description", action->title + " " + function}, {"messages", json::array({{{"role", "user"}, {"content", {{"type", "text"}, {"text", text}}}}})}};
}

std::string McpTools::instructions() {
  return "Geryon's tools for reverse engineering programs (" + hooks_.where +
         "). Reads see a program as it is, or as a draft has it. Writes change nothing at once: they go into a draft, whose id the result gives; pass it as "
         "`draft` to later calls to build on your changes, and call submit_changes with it when they're complete, which sends them to the user's review. "
         "list_programs shows the programs, and `program` picks one.";
}

}  // namespace geryon::ai
