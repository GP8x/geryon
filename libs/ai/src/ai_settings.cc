#include "geryon/ai/ai_settings.hh"

#include <algorithm>
#include <cstdlib>

namespace geryon::ai {

namespace {

[[nodiscard]] int rank(Policy p) { return static_cast<int>(p); }

[[nodiscard]] Policy policy_of(std::string_view text) {
  if (text == "off") return Policy::Off;
  if (text == "allow_listed") return Policy::AllowListed;
  return Policy::Any;
}

/// GERYON_DISABLE_AI set to anything but empty or 0.
[[nodiscard]] bool disabled_by_environment() {
  const char* v = std::getenv("GERYON_DISABLE_AI");
  return v != nullptr && *v != '\0' && std::string_view(v) != "0";
}

}  // namespace

Result<void> register_settings(settings::Registry& registry) {
  using settings::Spec;
  using settings::Type;
  const auto add = [&](std::string_view key, Type type, settings::Value fallback, std::string doc, settings::ScopeMask scopes = settings::kSystemAndUser,
                       settings::Level level = settings::Level::Basic) {
    Spec s;
    s.key = std::string(key);
    s.type = type;
    s.default_value = std::move(fallback);
    s.doc = std::move(doc);
    s.category = "AI";
    s.scopes = scopes;
    s.level = level;
    return registry.add(std::move(s));
  };
  const auto with = [&](Spec s) { return registry.add(std::move(s)); };
  if (auto r = add(keys::enabled.name, Type::Bool, true,
                   "Off, everything of the AI and MCP is hidden and turned off: the chat, AI actions, the review "
                   "panel, the MCP server and client, gy.ai; no connection is opened to any AI endpoint. A system configuration can lock it off, "
                   "and GERYON_DISABLE_AI=1 holds it off whatever is set.");
      !r) {
    return r;
  }
  if (auto r = add(keys::builtin_enabled.name, Type::Bool, true, "With AI on: the application's own AI, its chat, AI actions and the agent."); !r) return r;
  if (auto r = add(keys::mcp_server_enabled.name, Type::Bool, true, "With AI on: Geryon's MCP server, which external agents use (geryon-cli mcp)."); !r) return r;
  if (auto r = add(keys::mcp_client_enabled.name, Type::Bool, true, "With AI on: the chat and the agent using other MCP servers' tools."); !r) return r;
  if (auto r = add(keys::scripts_enabled.name, Type::Bool, true, "With AI on: scripts may use the AI through gy.ai."); !r) return r;
  {
    Spec s;
    s.key = std::string(keys::policy.name);
    s.type = Type::Enum;
    s.default_value = std::string("any");
    s.enum_values = {"off", "allow_listed", "any"};
    s.doc = "What a project lets the AI use: off, only the profiles ai.policy.profiles names, or any profile. A project's setting narrows "
            "the user's and never widens it.";
    s.category = "AI";
    s.scopes = settings::kUpToProject;
    if (auto r = with(std::move(s)); !r) return r;
  }
  if (auto r = add(keys::policy_profiles.name, Type::List, settings::StringList{}, "The profiles ai.policy.mode's allow_listed lets the AI use, by name.",
                   settings::kUpToProject);
      !r) {
    return r;
  }
  if (auto r = add(keys::sensitive.name, Type::Bool, false,
                   "A sensitive project: the AI is off for it unless the project's own ai.policy.mode turns it on.", settings::ScopeMask{settings::Scope::Project});
      !r) {
    return r;
  }
  if (auto r = add(keys::trusted_hosts.name, Type::List, settings::StringList{},
                   "Hosts of AI endpoints trusted as this machine is (host, or host:port): no confirmation is asked before a project's first "
                   "request to them. Every other host but the loopback is confirmed once per project, private addresses included.");
      !r) {
    return r;
  }
  if (auto r = add(keys::audit_enabled.name, Type::Bool, true,
                   "Keeps an audit log of AI requests in the project's sidecar (ai/audit.jsonl): each request's profile, endpoint, model, "
                   "token counts and time.",
                   settings::kUpToProject);
      !r) {
    return r;
  }
  if (auto r = add(keys::audit_bodies.name, Type::Bool, false, "The audit log keeps each request's and answer's whole body too.", settings::kUpToProject); !r) {
    return r;
  }
  {
    Spec s;
    s.key = std::string(keys::connect_timeout.name);
    s.type = Type::Duration;
    s.default_value = std::int64_t{10'000};
    s.min = 100;
    s.max = 600'000;
    s.doc = "How long connecting to an AI endpoint is waited for.";
    s.category = "AI";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = with(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::idle_timeout.name);
    s.type = Type::Duration;
    s.default_value = std::int64_t{120'000};
    s.min = 1'000;
    s.max = 3'600'000;
    s.doc = "How long an AI request waits with nothing coming before it gives up; a streamed answer's tokens keep it going.";
    s.category = "AI";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = with(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::max_attempts.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{4};
    s.min = 1;
    s.max = 20;
    s.doc = "How many times a request an endpoint refused as too many (429), or failed (5xx), or that couldn't connect, is tried.";
    s.category = "AI";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = with(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::backoff.name);
    s.type = Type::Duration;
    s.default_value = std::int64_t{1'000};
    s.min = 10;
    s.max = 600'000;
    s.doc = "The wait before a request is tried again, doubled each time after; an endpoint's own Retry-After comes first.";
    s.category = "AI";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = with(std::move(s)); !r) return r;
  }
  // What a prompt about a function is given.
  const auto count = [&](std::string_view key, std::int64_t fallback, std::int64_t most, std::string doc, settings::Level level = settings::Level::Basic) {
    Spec s;
    s.key = std::string(key);
    s.type = Type::Int;
    s.default_value = fallback;
    s.min = 0;
    s.max = most;
    s.doc = std::move(doc);
    s.category = "AI";
    s.scopes = settings::kUpToProject;
    s.level = level;
    return with(std::move(s));
  };
  if (auto r = count(keys::context_callers.name, 10, 500, "How many of a function's callers a prompt about it names, with their signatures."); !r) return r;
  if (auto r = count(keys::context_callees.name, 20, 500, "How many of the functions a function calls a prompt about it names, with their signatures."); !r) return r;
  if (auto r = count(keys::context_strings.name, 30, 1000, "How many of the strings a function refers to a prompt about it quotes."); !r) return r;
  if (auto r = count(keys::context_string_length.name, 200, 10'000, "Each quoted string is cut at this many characters.", settings::Level::Advanced); !r) return r;
  if (auto r = add(keys::context_disassembly.name, Type::Bool, false, "An action's prompt about a function (Explain, Name …) has its instructions too, after the C.", settings::kUpToProject); !r) return r;
  {
    Spec s;
    s.key = std::string(keys::context_function_form.name);
    s.type = Type::Enum;
    s.default_value = std::string("both");
    s.enum_values = {"both", "listing", "decompilation"};
    s.doc = "How a function goes with a chat message until its chip says otherwise: both (its listing and its C), listing, decompilation.";
    s.category = "AI";
    s.scopes = settings::kUpToProject;
    if (auto r = with(std::move(s)); !r) return r;
  }
  if (auto r = count(keys::context_disassembly_lines.name, 400, 100'000, "The most instructions a prompt has, with ai.context.disassembly.", settings::Level::Advanced); !r) return r;
  if (auto r = count(keys::context_max_tokens.name, 0, 10'000'000,
                     "A prompt's budget in tokens: 0 for the profile's context window less the answer's. Over it, a prompt leaves out "
                     "the disassembly, then callers, callees, strings, the locals' list, then the C from its end.",
                     settings::Level::Advanced);
      !r) {
    return r;
  }
  if (auto r = count(keys::context_answer_tokens.name, 16384, 1'000'000,
                     "Tokens kept back for each answer, out of the context window: a reasoning model's thinking counts in them. "
                     "At most half a context window that's known, the prompt keeping the rest.",
                     settings::Level::Advanced);
      !r) {
    return r;
  }
  if (auto r = count(keys::context_type_lines_around.name, 2, 50,
                     "Ask AI on a type: the lines of C sent each side of every access the evidence view found.");
      !r) {
    return r;
  }
  if (auto r = count(keys::context_type_functions.name, 40, 10'000,
                     "Ask AI on a type: the most functions whose accesses are sent, those using the type in their signatures "
                     "first; the budget may leave out more.");
      !r) {
    return r;
  }
  if (auto r = add(keys::transcripts.name, Type::Bool, true,
                   "Each AI run's prompt and answer are kept in the project's .geryon/ai/transcripts, by the run's id, which the AI's records "
                   "name.",
                   settings::kUpToProject);
      !r) {
    return r;
  }
  if (auto r = add(keys::chat_profile.name, Type::String, std::string("chat"), "The profile, or role, the chat and the agent use.", settings::kUpToProject); !r) return r;
  if (auto r = add(keys::chat_chip_function.name, Type::Bool, true,
                   "The function the cursor is in attaches to the chat's message as a chip by itself; off, it's added with the chips' +.");
      !r) {
    return r;
  }
  if (auto r = add(keys::chat_chip_selection.name, Type::Bool, true,
                   "What's selected attaches to the chat's message as a chip by itself; off, it's added with the chips' +.");
      !r) {
    return r;
  }
  {
    Spec s;
    s.key = std::string(keys::chat_navigation.name);
    s.type = Type::Enum;
    s.default_value = std::string("act");
    s.enum_values = {"act", "suggest", "off"};
    s.doc = "What the chat's navigation tools (goto, highlight, open_view) do: act moves the view while the chat's program is in "
            "front; suggest shows a button in the chat that does it; off leaves them out.";
    s.category = "AI";
    s.scopes = settings::kSystemAndUser;
    if (auto r = with(std::move(s)); !r) return r;
  }
  if (auto r = count(keys::agent_max_steps.name, 25, 1000, "How many tool calls an agent's run, or a chat's turn, may make."); !r) return r;
  if (auto r = count(keys::review_tab_threshold.name, 20, 100000, "A run that brings more proposals than this opens review as a tab of its own; 0 never does."); !r) return r;
  if (auto r = count(keys::review_confident.name, 80, 100, "The confidence, in per cent, review counts as sure: a change under it arrives unticked, and the review tab's threshold starts here."); !r) return r;
  if (auto r = add(keys::mcp_server_socket.name, Type::Bool, true,
                   "With the MCP server on: the window listens on a Unix socket of the user's own while a project is open, which geryon-cli mcp relays "
                   "an agent to. Off, geryon-cli mcp runs headless.");
      !r) {
    return r;
  }
  if (auto r = add(keys::mcp_server_http.name, Type::Bool, false,
                   "With the MCP server on: the window also serves MCP over HTTP on 127.0.0.1, each request needing the bearer token Settings "
                   "shows under AI ▸ MCP, made anew each time it starts.");
      !r) {
    return r;
  }
  {
    Spec s;
    s.key = std::string(keys::mcp_server_port.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{0};
    s.min = 0;
    s.max = 65535;
    s.doc = "The port the MCP server's HTTP listens on, on 127.0.0.1; 0 for one the system picks each time.";
    s.category = "AI";
    s.scopes = settings::kSystemAndUser;
    if (auto r = with(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::mcp_server_navigation.name);
    s.type = Type::Enum;
    s.default_value = std::string("act");
    s.enum_values = {"act", "off"};
    s.doc = "Whether MCP clients get the navigation tools (goto, highlight, open_view), which move the window's view while their program is in "
            "front.";
    s.category = "AI";
    s.scopes = settings::kSystemAndUser;
    if (auto r = with(std::move(s)); !r) return r;
  }
  if (auto r = count(keys::mcp_server_draft_idle.name, 30, 24 * 60,
                     "Minutes an MCP client's draft may go unused before its changes go to review by themselves; 0 for never.");
      !r) {
    return r;
  }
  if (auto r = add(keys::mcp_server_auto_apply.name, Type::List, settings::StringList{},
                   "MCP clients, by the name they give, whose changes apply at once as AI · unreviewed, as far as the overwrite policy's AI row "
                   "allows, rather than waiting for review.",
                   settings::kUpToProject);
      !r) {
    return r;
  }
  if (auto r = count(keys::agent_max_tokens.name, 200'000, 100'000'000, "How many tokens, prompts and answers together, an agent's run may spend.", settings::Level::Advanced);
      !r) {
    return r;
  }
  if (auto r = add(keys::actions_profile.name, Type::String, std::string("chat"), "The profile, or role, the AI's actions on a function (Explain, Name …) use.",
                   settings::kUpToProject);
      !r) {
    return r;
  }
  if (auto r = add(keys::batch_one_page.name, Type::Bool, false,
                   "Run AI Action on Functions as one page (every choice at once), not in four steps.");
      !r) {
    return r;
  }
  if (auto r = add(keys::ghost_enabled.name, Type::Bool, false,
                   "Ghost names: each function you open is asked about in the background, and its default "
                   "names show the AI's suggestion after them; Tab takes one. On a local endpoint that costs time and power; on a remote one it costs money and "
                   "sends each function's code. The profile used for batch work is asked, once Allow ghost names is ticked on it in AI ▸ Profiles.");
      !r) {
    return r;
  }
  if (auto r = add(keys::code_lens.name, Type::Bool, true,
                   "A line of the AI's actions above the function in the decompiler (Explain · Name · Retype · Comment · Vulnerabilities · Ask…), with how many proposals wait in it.");
      !r) {
    return r;
  }
  if (auto r = add(keys::code_selection_toolbar.name, Type::Bool, true,
                   "A small toolbar of AI actions over a selection of more than a word, once the mouse rests on it: Explain, Name, Comment, Add to Chat. A key or a click elsewhere hides it.");
      !r) {
    return r;
  }
  if (auto r = add(keys::chat_follow_ups.name, Type::Bool, true,
                   "Under the newest answer, two or three questions to ask next, as the model suggests them (a chat answer's last line, a card's list); off, they're neither asked for nor shown.");
      !r) {
    return r;
  }
  if (auto r = add(keys::actions_structured.name, Type::Bool, true,
                   "Explain and Vulnerabilities answer as cards (JSON of a set shape, their claims citing the lines they rest on) with a profile that keeps to a JSON schema; off, in Markdown.");
      !r) {
    return r;
  }
  if (auto r = add(keys::batch_profile.name, Type::String, std::string("batch"),
                   "The profile, or role, a batch of AI actions over functions uses; a role no profile has is the first profile's.", settings::kUpToProject);
      !r) {
    return r;
  }
  if (auto r = add(keys::prompts_project.name, Type::Bool, true,
                   "A project's own prompts (<name>.mustache in its .geryon/prompts folder) take the place of the user's and the built-in ones.");
      !r) {
    return r;
  }
  // The AI in the graphs.
  {
    Spec s;
    s.key = std::string(keys::graph_context_lines.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{300};
    s.min = 1;
    s.max = 100'000;
    s.doc = "The most lines of disassembly, and of C, a graph's question to the AI sends of the blocks it's about (a folded region, a group, the "
            "selected blocks, a path), or of each function on a call path; the prompt's budget may cut them further.";
    s.category = "AI";
    s.scopes = settings::kUpToProject;
    if (auto r = with(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::graph_card_length.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{80};
    s.min = 8;
    s.max = 1000;
    s.doc = "The most characters of a function's AI summary on its card in the call graph; a longer answer is cut.";
    s.category = "AI";
    s.scopes = settings::kUpToProject;
    if (auto r = with(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::graph_max_cards.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{20};
    s.min = 1;
    s.max = 10'000;
    s.doc = "The most cards of the call graph summarized at once (the selected ones, or those in view); more are left out and said. Several go "
            "on the batch role's profile (ai.batch.profile), at its concurrency.";
    s.category = "AI";
    s.scopes = settings::kUpToProject;
    if (auto r = with(std::move(s)); !r) return r;
  }
  if (auto r = add(keys::graph_cache.name, Type::Bool, true,
                   "The graphs' AI answers are reused: asked again about code that hasn't changed, with the same profile and model, the "
                   "answer kept in the project's sidecar (ai/answers.json) is shown and nothing is sent. Off, every question is sent; answers are "
                   "still kept, for the cards to show. Ask Afresh asks again whatever this says.",
                   settings::kUpToProject);
      !r) {
    return r;
  }
  {
    Spec s;
    s.key = std::string(keys::graph_cache_entries.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{2000};
    s.min = 1;
    s.max = 1'000'000;
    s.doc = "How many of the graphs' AI answers a project keeps; the oldest go first.";
    s.category = "AI";
    s.scopes = settings::kUpToProject;
    s.level = settings::Level::Advanced;
    if (auto r = with(std::move(s)); !r) return r;
  }
  // Review.
  if (auto r = add(keys::review_enabled.name, Type::Bool, true,
                   "AI changes wait for review before they apply. Off, they apply at once, marked AI · unreviewed, one step of undo for each run.",
                   settings::kUpToProject);
      !r) {
    return r;
  }
  if (auto r = add(keys::review_translations.name, Type::Bool, false,
                   "The AI's string translations wait for review as its other changes do (while ai.review.enabled is on). Off, they apply at once, "
                   "marked the AI's.",
                   settings::kUpToProject);
      !r) {
    return r;
  }
  if (auto r = add(keys::translate_language.name, Type::String, std::string("English"),
                   "The language Translate with the AI translates strings into, as the model is to read it (\"English\", \"French\", \"ja\" …).",
                   settings::kUpToProject);
      !r) {
    return r;
  }
  {
    Spec s;
    s.key = std::string(keys::translate_max_strings.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{200};
    s.min = 1;
    s.max = 10000;
    s.doc = "The most strings one run of Translate with the AI asks about; the rest of a selection waits for the next.";
    s.category = "AI";
    s.scopes = settings::kUpToProject;
    s.level = settings::Level::Advanced;
    if (auto r = with(std::move(s)); !r) return r;
  }
  if (auto r = add(keys::review_inline_decompiler.name, Type::Bool, true, "Proposals show in the decompiler as a diff, with buttons to accept or reject each."); !r) {
    return r;
  }
  if (auto r = add(keys::review_inline_listing.name, Type::Bool, true, "Proposals show in the listing as a diff, with buttons to accept or reject each."); !r) return r;
  if (auto r = add(keys::review_accept_glyph.name, Type::String, std::string("✓"), "What the inline diff's accept button shows.", settings::kSystemAndUser,
                   settings::Level::Advanced);
      !r) {
    return r;
  }
  if (auto r = add(keys::review_reject_glyph.name, Type::String, std::string("✗"), "What the inline diff's reject button shows.", settings::kSystemAndUser,
                   settings::Level::Advanced);
      !r) {
    return r;
  }
  return {};
}

bool ai_enabled(const settings::Store& store) { return !disabled_by_environment() && store.get(keys::enabled); }

Result<void> allowed(const settings::Store& store, Surface surface) {
  if (disabled_by_environment()) return fail(Errc::PermissionDenied, "AI is turned off: GERYON_DISABLE_AI is set");
  if (!store.get(keys::enabled)) return fail(Errc::PermissionDenied, "AI is turned off (ai.enabled)");
  switch (surface) {
    case Surface::Builtin:
      if (!store.get(keys::builtin_enabled)) return fail(Errc::PermissionDenied, "the application's AI is turned off (ai.builtin.enabled)");
      break;
    case Surface::McpServer:
      if (!store.get(keys::mcp_server_enabled)) return fail(Errc::PermissionDenied, "the MCP server is turned off (ai.mcp.server.enabled)");
      break;
    case Surface::McpClient:
      if (!store.get(keys::mcp_client_enabled)) return fail(Errc::PermissionDenied, "the MCP client is turned off (ai.mcp.client.enabled)");
      break;
    case Surface::Scripts:
      if (!store.get(keys::scripts_enabled)) return fail(Errc::PermissionDenied, "scripts' AI is turned off (ai.scripts.enabled)");
      break;
  }
  return {};
}

EffectivePolicy effective_policy(const settings::Store& store, const settings::Context& context) {
  // The user's, as the system and the user have it.
  EffectivePolicy out;
  out.policy = policy_of(store.get(keys::policy));
  out.profiles = store.get(keys::policy_profiles);
  if (out.policy != Policy::Any) out.by = keys::policy.name;
  if (context.project.empty()) return out;
  // The project's own say, if it has one; a sensitive project is off without one.
  const auto own = store.resolve(keys::policy.name, context);
  const bool project_says = own && own->origin.scope == settings::Scope::Project;
  Policy project = Policy::Any;
  if (project_says) {
    project = policy_of(std::get<std::string>(own->value));
  } else if (store.get(keys::sensitive, context)) {
    project = Policy::Off;
  }
  if (rank(project) < rank(out.policy)) {
    out.policy = project;
    out.by = project_says ? keys::policy.name : keys::sensitive.name;
    out.project = true;
  }
  // Allow-listed by both: the profiles both name, where the user's allow-lists too.
  const auto own_profiles = store.resolve(keys::policy_profiles.name, context);
  if (own_profiles && own_profiles->origin.scope == settings::Scope::Project) {
    const auto& project_list = std::get<settings::StringList>(own_profiles->value);
    out.project = out.project || out.policy == Policy::AllowListed;
    if (out.policy == Policy::AllowListed && policy_of(store.get(keys::policy)) == Policy::AllowListed) {
      settings::StringList both;
      for (const std::string& p : project_list) {
        if (std::ranges::find(out.profiles, p) != out.profiles.end()) both.push_back(p);
      }
      out.profiles = std::move(both);
    } else {
      out.profiles = project_list;
    }
  }
  return out;
}

Result<void> profile_allowed(const EffectivePolicy& policy, std::string_view profile) {
  switch (policy.policy) {
    case Policy::Off:
      if (policy.by == keys::sensitive.name) return fail(Errc::PermissionDenied, "the AI is off: this project is marked as sensitive (ai.sensitive)");
      return fail(Errc::PermissionDenied, policy.project ? "the AI is off for this project (ai.policy.mode)" : "the AI is off: your settings let it use no profile (ai.policy.mode)");
    case Policy::AllowListed:
      if (std::ranges::find(policy.profiles, profile) == policy.profiles.end()) {
        return fail(Errc::PermissionDenied, "the profile " + std::string(profile) + " isn't one " + (policy.project ? "this project allows" : "your settings allow") + " (ai.policy.profiles)");
      }
      return {};
    case Policy::Any: return {};
  }
  return {};
}

}  // namespace geryon::ai
