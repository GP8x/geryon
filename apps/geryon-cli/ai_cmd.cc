#include "ai_cmd.hh"

#include <signal.h>
#include <termios.h>
#include <unistd.h>

#include <chrono>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <ctime>
#include <future>
#include <map>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>

#include "geryon/ai/actions.hh"
#include "geryon/ai/agent.hh"
#include "geryon/ai/batch.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/context.hh"
#include "geryon/ai/prompts.hh"
#include "geryon/ai/service.hh"
#include "geryon/ai/transcript.hh"
#include "geryon/ai/triage.hh"
#include "geryon/ai/graph_ai.hh"
#include "geryon/ai/mcp_tools.hh"
#include "geryon/ai/external_tools.hh"
#include "geryon/ai/keys.hh"
#include "geryon/mcp/client.hh"
#include "geryon/base/json_field.hh"
#include "geryon/base/version.hh"
#include "geryon/mcp/server.hh"
#include "geryon/mcp/transport.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/layout.hh"
#include "geryon/db/store.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/store.hh"

#ifdef GERYON_SCRIPTING
#include "geryon/script/extension_paths.hh"
#include "geryon/script/runtime.hh"
#endif

namespace geryon::cli {

namespace {

constexpr int kUsage = 64;        // EX_USAGE
constexpr int kUnavailable = 69;  // EX_UNAVAILABLE: refused, or nothing there
constexpr int kSoftware = 70;     // EX_SOFTWARE

int said(const char* what, const Error& e, int code = 1) {
  std::fprintf(stderr, "geryon-cli ai %s: %s\n", what, e.message.c_str());
  return code;
}

/// A key typed on the terminal, not shown; or a line of what's piped in.
std::string read_secret(const std::string& prompt) {
  const bool tty = isatty(STDIN_FILENO) != 0;
  termios before{};
  if (tty) {
    std::fprintf(stderr, "%s", prompt.c_str());
    std::fflush(stderr);
    tcgetattr(STDIN_FILENO, &before);
    termios quiet = before;
    quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
  }
  std::string key;
  std::getline(std::cin, key);
  if (tty) {
    tcsetattr(STDIN_FILENO, TCSANOW, &before);
    std::fprintf(stderr, "\n");
  }
  while (!key.empty() && (key.back() == '\r' || key.back() == ' ')) key.pop_back();
  return key;
}

/// The AI service as geryon-cli's AI commands have it: the profiles (ai.toml, or `profiles_file`),
/// the keys, the project's policy, consent and audit log, and a host that isn't trusted asked about
/// on a terminal, or let by `yes`.
Result<std::unique_ptr<ai::Service>> service_for(const settings::Store& store, ai::KeyStore* keys, const std::string& project, const std::string& profiles_file,
                                                 bool yes) {
  auto profiles = profiles_file.empty() ? ai::load_profiles() : ai::load_profiles(profiles_file);
  if (!profiles) return std::unexpected(profiles.error());
  ai::ServiceOptions options;
  options.store = &store;
  options.keys = keys;
  if (!project.empty()) {
    auto locator = project::Locator::from_path(project);
    if (!locator) return fail(Errc::InvalidArgument, locator.error().message);
    options.context.project = locator->marker().string();
    options.sidecar = locator->sidecar();
  }
  options.confirm = [yes, project](const ai::Profile& profile, const std::string& host) {
    if (yes) return true;
    if (isatty(STDIN_FILENO) == 0) {
      std::fprintf(stderr, "geryon-cli ai: %s (%s) isn't a trusted host: --yes lets it\n", host.c_str(), profile.name.c_str());
      return false;
    }
    std::fprintf(stderr, "Send %s's data to %s (profile %s)? [y/N] ", project.empty() ? "this" : project.c_str(), host.c_str(), profile.name.c_str());
    std::string answer;
    std::getline(std::cin, answer);
    return answer == "y" || answer == "Y" || answer == "yes";
  };
  return std::make_unique<ai::Service>(std::move(*profiles), std::move(options));
}

/// A run's id: random, so transcripts and records from many machines don't collide.
std::string new_run_id() {
  std::random_device random;
  std::uniform_int_distribution<std::uint64_t> any;
  char out[24];
  std::snprintf(out, sizeof out, "run-%016llx", static_cast<unsigned long long>(any(random)));
  return out;
}

std::string utc_now() {
  const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  std::tm t{};
  gmtime_r(&now, &t);
  char out[32];
  std::strftime(out, sizeof out, "%Y-%m-%dT%H:%M:%SZ", &t);
  return out;
}

void print_proposals(const ai::ReadAnswer& read) {
  for (const ai::Proposal& p : read.proposals) {
    std::printf("%s %-16s %-24s %s -> %s", p.checked ? "[x]" : "[ ]", p.kind.c_str(), p.where.c_str(), p.now.empty() ? "(none)" : p.now.c_str(), p.proposed.c_str());
    if (p.confidence >= 0) std::printf("  %d%%", p.confidence);
    if (!p.reason.empty()) std::printf("  %s", p.reason.c_str());
    if (!p.warning.empty()) std::printf("  (%s)", p.warning.c_str());
    std::printf("\n");
  }
  for (const std::string& d : read.dropped) std::fprintf(stderr, "left out of the answer: %s\n", d.c_str());
  if (read.proposals.empty()) std::printf("no proposals\n");
}

nlohmann::json proposal_json(const ai::Proposal& p) {
  nlohmann::json out = {{"kind", p.kind}, {"where", p.where}, {"now", p.now}, {"proposed", p.proposed}, {"checked", p.checked}, {"reason", p.reason}};
  if (p.confidence >= 0) out["confidence"] = p.confidence;
  if (!p.warning.empty()) out["warning"] = p.warning;
  return out;
}

/// A program of a project, opened as `geryon-cli edit` opens one: to read, or to change and save.
/// Its members in the order they're made, so they go in the order they must.
/// What usage cost, where the profile's prices are known: ", $0.0123", or nothing.
std::string spent_text(const ai::Profile* profile, const ai::Usage& usage) {
  if (profile == nullptr) return {};
  const auto prices = ai::prices_of(*profile);
  return prices ? ", " + ai::cost_text(ai::cost_of(usage, *prices)) : std::string();
}

struct OpenedProgram {
  project::Locator locator;
  std::unique_ptr<project::Project> project;
  std::vector<project::FileEntry> files;
  const project::FileEntry* file = nullptr;
  ghidra_env::Install install;
  std::optional<lang::LanguageRegistry> languages;
  std::optional<program::GuidNames> guids;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
  std::unique_ptr<edit::Editor> editor;  ///< opened to change it
  std::unique_ptr<decomp::DecompilerPool> pool;

  /// A function by name, or the one an address is in.
  [[nodiscard]] const program::Function* function(const std::string& which) const {
    for (const program::Function& f : model->functions().all()) {
      if (!f.external && f.symbol != nullptr && model->symbols().name(*f.symbol) == which) return &f;
    }
    if (auto a = changeset::parse_address(*program, which)) return model->function_containing(*a);
    return nullptr;
  }

  /// The decompiler's view of the function at an entry, as it is now.
  [[nodiscard]] Result<decomp::DecodedFunction> decompile(program::Address entry) {
    const program::Function* f = model->function_at(entry);
    if (f == nullptr) return fail(Errc::NotFound, "no function at " + entry.str());
    std::promise<Result<decomp::Decompiled>> done;
    auto got = done.get_future();
    pool->submit(*f, decomp::DecompilerPool::Priority::Interactive, [&done](const program::Function&, Result<decomp::Decompiled> r) { done.set_value(std::move(r)); });
    Result<decomp::Decompiled> r = got.get();
    if (!r) return std::unexpected(r.error());
    if (r->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, "the decompiler: " + r->error);
    return decomp::decode_function(decomp::Ids(program->profile()), program->addresses(), r->output);
  }

  /// Applies a ChangeSet and saves, with the project's backups.
  [[nodiscard]] Result<void> apply_and_save(const settings::Store& store, const changeset::ChangeSet& changes) {
    if (editor == nullptr) return fail(Errc::PermissionDenied, "the program was opened to read");
    changeset::Target target{*editor, *program, model.get(), {}, {}, {}, {}};
    target.decompile = [this](program::Address a) { return decompile(a); };
    if (auto done = changeset::apply(target, changes); !done) return std::unexpected(done.error());
    const db::SaveOptions save{.backup_dir = project->backup_dir(*file), .backups_kept = static_cast<int>(store.get(db::keys::backups_kept))};
    if (auto saved = editor->save(save); !saved) return std::unexpected(saved.error());
    return {};
  }
};

[[nodiscard]] Result<std::unique_ptr<OpenedProgram>> open_program(const settings::Store& store, const std::string& project_path, const std::string& program_path, bool write) {
  if (project_path.empty()) return fail(Errc::InvalidArgument, "--project is needed");
  if (program_path.empty()) return fail(Errc::InvalidArgument, "--program is needed");
  auto locator = project::Locator::from_path(project_path);
  if (!locator) return std::unexpected(locator.error());
  auto o = std::make_unique<OpenedProgram>(OpenedProgram{*locator, {}, {}, nullptr, {}, {}, {}, {}, {}, {}, {}});
  auto project = write ? project::Project::open_for_write(o->locator) : project::Project::open(o->locator);
  if (!project) return std::unexpected(project.error());
  o->project = std::move(*project);
  const auto [folder, name] = project::split_path(program_path);
  auto files = o->project->files(folder);
  if (!files) return std::unexpected(files.error());
  o->files = std::move(*files);
  for (const project::FileEntry& f : o->files) {
    if (f.name == name) o->file = &f;
  }
  if (o->file == nullptr) return fail(Errc::NotFound, "no file " + program_path);
  if (write) {
    if (auto why = o->project->why_read_only(*o->file)) return fail(Errc::PermissionDenied, program_path + " can't be changed: " + *why);
  }
  auto found = ghidra_env::discover(store);
  if (!found.selected) return std::unexpected(found.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  o->install = *found.selected;
  const compat::Profile* profile = o->install.profile;
  if (profile == nullptr) return fail(Errc::Unsupported, "no compatibility profile for this Ghidra");
  auto languages = lang::LanguageRegistry::scan(o->install.root / "Ghidra" / "Processors");
  if (!languages) return std::unexpected(languages.error());
  o->languages = std::move(*languages);
  auto guids = program::GuidNames::load(o->install.root);
  if (!guids) return std::unexpected(guids.error());
  o->guids = std::move(*guids);
  auto database = db::Database::open(o->file->item.data_dir, db::unpack_options(store));
  if (!database) return std::unexpected(database.error());
  if (write) {
    const db::WriteGate gate = program::write_gate(**database, *profile, *o->languages);
    if (gate.verdict != db::WriteGate::Verdict::Writable) return fail(Errc::PermissionDenied, program_path + " can't be changed: " + gate.reason);
  }
  auto program = program::Program::open(std::move(*database), name, *o->languages, *profile);
  if (!program) return std::unexpected(program.error());
  o->program = std::move(*program);
  auto config = listing::ListingModel::default_config(*o->program);
  config.guids = &*o->guids;
  auto model = listing::ListingModel::open(*o->program, std::move(config));
  if (!model) return std::unexpected(model.error());
  o->model = std::move(*model);
  if (write) {
    auto editor = edit::Editor::open(*o->program, o->file->item.data_dir, db::store_options(store));
    if (!editor) return std::unexpected(editor.error());
    o->editor = std::move(*editor);
    o->editor->use_model(o->model.get());
  }
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(o->install, tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) return fail(Errc::NotFound, "the install has no decompile");
  decomp::DecompilerPool::Options pool_options = decomp::pool_options(store);
  pool_options.binary = binary;
  pool_options.processes = 1;
  auto pool = decomp::DecompilerPool::open(*o->model, std::move(pool_options));
  if (!pool) return std::unexpected(pool.error());
  o->pool = std::move(*pool);
  return o;
}

/// geryon-cli ai action: an action on a function, as the GUI runs it, from the command line.
int run_action(const settings::Store& store, const AiArgs& args, ai::Service& service) {
  const ai::ActionSpec* action = ai::find_action(args.act);
  if (action == nullptr) {
    std::string known;
    for (const ai::ActionSpec& a : ai::actions()) known += (known.empty() ? "" : ", ") + a.id;
    return std::fprintf(stderr, "geryon-cli ai action: no action %s (%s)\n", args.act.c_str(), known.c_str()), kUsage;
  }
  if (args.project.empty()) return std::fprintf(stderr, "geryon-cli ai action: --project is needed\n"), kUsage;
  if (action->target && args.target.empty()) return std::fprintf(stderr, "geryon-cli ai action %s: --target names the variable it's about\n", action->id.c_str()), kUsage;
  const bool apply = args.apply && action->answer == ai::ActionSpec::Answer::Proposals;

  auto opened = open_program(store, args.project, args.program, apply);
  if (!opened) return said("action", opened.error(), opened.error().code == Errc::NotFound || opened.error().code == Errc::InvalidArgument ? kUsage : 1);
  OpenedProgram& o = **opened;
  const program::Function* function = o.function(args.function);
  if (function == nullptr) return said("action", Error{Errc::NotFound, "no function " + args.function + " in " + args.program}, kUsage);
  const auto decompile = [&o](program::Address entry) { return o.decompile(entry); };
  auto decoded = decompile(function->entry);
  if (!decoded) std::fprintf(stderr, "geryon-cli ai action: no decompile (%s): the prompt has the function without its C\n", decoded.error().message.c_str());

  // The endpoint.
  auto client = service.client(ai::Surface::Builtin, args.profile, "geryon-cli");
  if (!client) return said("action", client.error(), kUnavailable);
  ai::ActionRequest request;
  request.action = action;
  if (auto caps = service.capabilities(ai::Surface::Builtin, args.profile, false)) request.capabilities = *caps;
  const ai::Profile* chosen = service.profile(args.profile);
  request.context_window = chosen != nullptr && chosen->context_window ? *chosen->context_window : request.capabilities.context_window.value_or(0);
  settings::Context scope;
  scope.project = o.locator.marker().string();
  request.options = ai::ContextOptions::from(store, scope);
  request.stream = !args.no_stream;
  const ai::Prompts prompts(ai::user_prompts_dir(), store.get(ai::keys::prompts_project, scope) ? ai::project_prompts_dir(o.locator.sidecar()) : std::filesystem::path());
  for (const std::string& problem : prompts.problems()) std::fprintf(stderr, "geryon-cli ai action: a prompt isn't used: %s\n", problem.c_str());
  request.prompts = &prompts;
  const ai::ActionSubject subject{o.model.get(), function, decoded ? &*decoded : nullptr, args.target};
  request.context = ai::function_context(*o.model, *function, subject.decompiled, request.options);
  if (action->target) {
    request.context["target"] = ai::target_context(subject);
    if (request.context["target"].is_null()) return said("action", Error{Errc::NotFound, "no variable " + args.target + " in " + args.function}, kUsage);
  }

  // The run: the answer streamed (a text action's to stdout), then what came of it.
  std::promise<Result<ai::ActionResult>> finished;
  auto result_future = finished.get_future();
  ai::Usage spent;
  const bool text = action->answer == ai::ActionSpec::Answer::Text;
  auto run = ai::ActionRun::start(
      *client, request,
      [&](const ai::ChatDelta& d) {
        if (text && !args.json && !d.content.empty()) {
          std::fputs(d.content.c_str(), stdout);
          std::fflush(stdout);
        }
      },
      [&finished, &spent](Result<ai::ActionResult> r, const ai::Usage& used) {
        spent = used;
        finished.set_value(std::move(r));
      });
  Result<ai::ActionResult> result = result_future.get();
  if (!result) {
    // What it cost though it failed (an answer not of the shape asked still spent its tokens).
    if (spent.prompt_tokens + spent.completion_tokens > 0) {
      std::fprintf(stderr, "(%d tokens in, %d out%s)\n", spent.prompt_tokens, spent.completion_tokens, spent_text(chosen, spent).c_str());
    }
    return said("action", result.error(), result.error().code == Errc::Io ? kUnavailable : 1);
  }
  for (const std::string& t : result->truncated) std::fprintf(stderr, "left out to fit: %s\n", t.c_str());

  nlohmann::json out = {{"action", action->id}, {"function", args.function}, {"model", result->model}, {"attempts", result->attempts},
                        {"usage", {{"prompt_tokens", result->usage.prompt_tokens}, {"completion_tokens", result->usage.completion_tokens}, {"cached_tokens", result->usage.cached_tokens}}},
                        {"truncated", result->truncated}};
  if (text) {
    out["text"] = result->text;
    if (args.json) {
      std::printf("%s\n", out.dump().c_str());
    } else {
      std::printf("%s", result->text.ends_with('\n') ? "" : "\n");
    }
    std::fflush(stdout);
    std::fprintf(stderr, "(%d tokens in, %d out%s)\n", result->usage.prompt_tokens, result->usage.completion_tokens, spent_text(chosen, result->usage).c_str());
    return 0;
  }

  const ai::ReadAnswer read = ai::read_answer(*action, result->answer, subject, analysis::overwrite_policy(store, scope).ai);
  out["proposals"] = nlohmann::json::array();
  for (const ai::Proposal& p : read.proposals) out["proposals"].push_back(proposal_json(p));
  out["dropped"] = read.dropped;
  if (!args.json) print_proposals(read);
  if (apply) {
    std::vector<const ai::Proposal*> chosen_ones;
    for (const ai::Proposal& p : read.proposals) {
      if (p.checked || args.all) chosen_ones.push_back(&p);
    }
    int applied = 0;
    if (!chosen_ones.empty()) {
      const ai::RunInfo info{new_run_id(), result->model, chosen != nullptr ? chosen->name : args.profile, "geryon-cli", utc_now()};
      changeset::ChangeSet changes = ai::proposals_changeset(chosen_ones, info, false, "AI: " + action->title + " " + args.function);
      if (auto done = o.apply_and_save(store, changes); !done) return said("action --apply", done.error());
      applied = static_cast<int>(chosen_ones.size());
    }
    out["applied"] = applied;
    if (!args.json) std::printf("applied %d of %zu, as AI · unreviewed\n", applied, read.proposals.size());
  }
  if (args.json) std::printf("%s\n", out.dump().c_str());
  std::fprintf(stderr, "(%d tokens in, %d out%s)\n", result->usage.prompt_tokens, result->usage.completion_tokens, spent_text(chosen, result->usage).c_str());
  return 0;
}

#ifdef GERYON_SCRIPTING
/// The @gy.tool functions, through this process's interpreter, on a program of a project
/// that each session opens by its path.
class CliTools final : public ai::ToolHost {
 public:
  CliTools(script::Runtime& runtime, std::string project, std::string program) : runtime_(runtime), project_(std::move(project)), program_(std::move(program)) {
    context_.label = "AI chat";
    // Standard output may be MCP's (geryon-cli mcp): what a tool prints goes to standard error.
    context_.output = [](std::string_view text, bool) { std::fwrite(text.data(), 1, text.size(), stderr); };
  }
  Result<nlohmann::json> tools() override {
    auto text = runtime_.tools();
    if (!text) return std::unexpected(text.error());
    nlohmann::json parsed = nlohmann::json::parse(*text, nullptr, false);
    if (!parsed.is_array()) return fail(Errc::Parse, "the tools aren't a list");
    // The navigation tools move a window's view: none here.
    nlohmann::json offered = nlohmann::json::array();
    for (const nlohmann::json& t : parsed) {
      if (!(t.contains("navigates") && json_field(t, "navigates", true))) offered.push_back(t);
    }
    return offered;
  }
  Result<void> begin(const std::string& session, const std::string& label, bool writes) override {
    return runtime_.begin_tools(nlohmann::json{{"session", session}, {"label", label}, {"writes", writes}, {"project", project_}, {"program", program_}}.dump(), context_);
  }
  Result<nlohmann::json> call(const std::string& session, const std::string& name, const nlohmann::json& arguments) override {
    script::RunControl control;  // each call's own: one interrupted leaves the next alone
    {
      std::lock_guard lock(mutex_);
      if (stopped_) return nlohmann::json{{"error", "stopped"}};
      current_ = &control;
    }
    auto text = runtime_.call_tool(nlohmann::json{{"session", session}, {"name", name}, {"arguments", arguments}}.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace), context_,
                                   control);
    {
      std::lock_guard lock(mutex_);
      current_ = nullptr;
    }
    if (!text) return std::unexpected(text.error());
    nlohmann::json parsed = nlohmann::json::parse(*text, nullptr, false);
    if (parsed.is_discarded()) return fail(Errc::Parse, "a tool's result isn't JSON");
    return parsed;
  }
  Result<std::string> end(const std::string& session) override { return runtime_.end_tools(session, context_); }
  void cancel() override {
    std::lock_guard lock(mutex_);
    stopped_ = true;
    if (current_ != nullptr) runtime_.cancel(*current_);
  }
  void interrupt() override {
    std::lock_guard lock(mutex_);
    if (current_ != nullptr) runtime_.cancel(*current_);
  }

 private:
  script::Runtime& runtime_;
  std::string project_, program_;
  script::RunContext context_;
  std::mutex mutex_;
  bool stopped_ = false;
  script::RunControl* current_ = nullptr;
};
#endif

#ifdef GERYON_SCRIPTING
/// This process's interpreter, with the extensions the application would import, for
/// their tools: those that couldn't be imported are said, and left out.
Result<std::unique_ptr<script::Runtime>> tools_runtime(const settings::Store& store, const std::string& project, const char* what) {
  // What it prints goes to standard error: standard output may be MCP's (geryon-cli mcp).
  auto runtime = script::Runtime::start({.program_name = "geryon-cli",
                                         .signal_handlers = false,
                                         .settings = &store,
                                         .ambient = {},
                                         .output = [](std::string_view text, bool) { std::fwrite(text.data(), 1, text.size(), stderr); }});
  if (!runtime) return std::unexpected(runtime.error());
  std::filesystem::path marker, sidecar;
  if (!project.empty()) {
    if (auto locator = project::Locator::from_path(project)) {
      marker = locator->marker();
      sidecar = locator->sidecar();
    }
  }
  const std::vector<std::filesystem::path> paths = script::extension_paths(store, marker, sidecar);
  if (paths.empty()) return runtime;
  auto loaded = (*runtime)->load_extensions(paths);
  if (!loaded) {
    std::fprintf(stderr, "geryon-cli ai %s: the extensions weren't imported: %s\n", what, loaded.error().message.c_str());
    return runtime;
  }
  const nlohmann::json said_of = nlohmann::json::parse(*loaded, nullptr, false);
  if (said_of.is_object()) {
    for (const nlohmann::json& e : json_array(said_of, "extensions")) {
      const std::string error = json_field(e, "error", "");
      if (!error.empty()) std::fprintf(stderr, "geryon-cli ai %s: the extension %s wasn't imported: %s\n", what, json_field(e, "path", "").c_str(), error.c_str());
    }
  }
  return runtime;
}
#endif

std::string cut_line(std::string text, std::size_t most) {
  for (char& c : text) {
    if (c == '\n' || c == '\r' || c == '\t') c = ' ';
  }
  if (text.size() > most) text = text.substr(0, most) + "…";
  return text;
}

/// geryon-cli ai chat --program: the chat's turn, as the GUI's, on a program of a project: the
/// read tools, the write tools with --agent, whose changes are proposals, applied
/// with --apply.
int run_chat_on_program(const settings::Store& store, const AiArgs& args, ai::Service& service, const std::string& prompt) {
#ifndef GERYON_SCRIPTING
  (void)store, (void)service, (void)prompt;
  return said("chat", Error{Errc::Unsupported, "this geryon-cli was built without Python, which the tools are"}, kUnavailable);
#else
  // The program, read here for its context and what its changes would be; the tools' session
  // opens it for itself, for its dry run, and closes it at its end.
  auto opened = open_program(store, args.project, args.program, false);
  if (!opened) return said("chat", opened.error(), opened.error().code == Errc::NotFound || opened.error().code == Errc::InvalidArgument ? kUsage : 1);
  OpenedProgram* o = opened->get();
  settings::Context scope;
  scope.project = o->locator.marker().string();
  const ai::Prompts prompts(ai::user_prompts_dir(), store.get(ai::keys::prompts_project, scope) ? ai::project_prompts_dir(o->locator.sidecar()) : std::filesystem::path());
  for (const std::string& problem : prompts.problems()) std::fprintf(stderr, "geryon-cli ai chat: a prompt isn't used: %s\n", problem.c_str());
  const ai::ContextOptions options = ai::ContextOptions::from(store, scope);
  auto client = service.client(ai::Surface::Builtin, args.profile, "geryon-cli");
  if (!client) return said("chat", client.error(), kUnavailable);
  ai::Capabilities capabilities;
  if (auto caps = service.capabilities(ai::Surface::Builtin, args.profile, false)) capabilities = *caps;
  const ai::Profile* chosen = service.profile(args.profile);
  const int window = chosen != nullptr && chosen->context_window ? *chosen->context_window : capabilities.context_window.value_or(0);

  // What's said: the system prompt, then the message, after the function's context if asked.
  auto system = prompts.messages("chat", {{"tools", true}, {"writes", args.agent}, {"program", ai::program_context(*o->model)}});
  if (!system) return said("chat", system.error());
  std::string content = prompt;
  if (!args.function.empty()) {
    const program::Function* f = o->function(args.function);
    if (f == nullptr) return said("chat", Error{Errc::NotFound, "no function " + args.function + " in " + args.program}, kUsage);
    auto decoded = o->decompile(f->entry);
    if (!decoded) std::fprintf(stderr, "geryon-cli ai chat: no decompile (%s): the function goes without its C\n", decoded.error().message.c_str());
    nlohmann::json context = ai::function_context(*o->model, *f, decoded ? &*decoded : nullptr, options);
    context["with_addresses"] = true;
    const auto render = [&](const nlohmann::json& c) { return prompts.render("chat_function", c); };
    const int budget = options.max_tokens > 0 ? options.max_tokens : window > 0 ? window / 2 : 0;
    if (budget > 0) {
      auto fitted = ai::fit_context(std::move(context), budget, [&](const nlohmann::json& c) -> Result<int> {
        auto text = render(c);
        if (!text) return std::unexpected(text.error());
        return ai::estimate_tokens(*text);
      });
      if (!fitted) return said("chat", fitted.error());
      context = std::move(*fitted);
    }
    auto told = render(context);
    if (!told) return said("chat", told.error());
    std::string about = *told;
    while (!about.empty() && (about.back() == '\n' || about.back() == ' ')) about.pop_back();
    content = about + "\n\n---\n\n" + prompt;
  }
  if (!args.selection.empty()) {
    // Addresses whose listing goes with the message, as the chat's selection chip sends it.
    program::AddressSet picked;
    for (const std::string& given : args.selection) {
      const std::size_t dash = given.find('-');
      auto first = changeset::parse_address(*o->program, given.substr(0, dash));
      auto last = dash == std::string::npos ? first : changeset::parse_address(*o->program, given.substr(dash + 1));
      if (!first || !last || first->space != last->space || *last < *first) return said("chat", Error{Errc::InvalidArgument, "--selection " + given + ": START-END, or one address"}, kUsage);
      picked.add(*first, *last);
    }
    auto told = prompts.render("chat_selection", {{"selection", ai::selection_context(*o->model, picked, options)}});
    if (!told) return said("chat", told.error());
    std::string about = *told;
    while (!about.empty() && (about.back() == '\n' || about.back() == ' ')) about.pop_back();
    content = about + "\n\n" + (args.function.empty() ? "---\n\n" + prompt : content);
  }
  // A kept conversation, carried on: its history, then the message.
  ai::ChatTranscript kept;
  if (!args.continue_chat.empty()) {
    auto read = ai::read_chat(o->locator.sidecar(), args.continue_chat);
    if (!read) return said("chat --continue", read.error(), kUsage);
    if (!read->program.empty() && read->program != args.program) {
      return said("chat --continue", Error{Errc::InvalidArgument, args.continue_chat + " is about " + read->program + ", not " + args.program}, kUsage);
    }
    kept = std::move(*read);
  } else {
    kept.chat = "chat-" + new_run_id().substr(4);
    kept.program = args.program;
    kept.started = utc_now();
  }
  nlohmann::json messages = *system;
  for (const nlohmann::json& m : kept.history()) messages.push_back(m);
  messages.push_back({{"role", "user"}, {"content", content}});
  {
    ai::ChatEntry said_entry{"user", prompt, {}, {}, {}, false, args.function, {}, {}, {}};
    for (const std::string& given : args.selection) said_entry.selection += (said_entry.selection.empty() ? "" : ", ") + given;
    kept.entries.push_back(std::move(said_entry));
  }

  // The tools, through Python.
  auto runtime = tools_runtime(store, args.project, "chat");
  if (!runtime) return said("chat", runtime.error(), kSoftware);
  std::shared_ptr<ai::ToolHost> tools = std::make_shared<CliTools>(**runtime, args.project, args.program);
  // The external MCP servers' tools beside them: asked about on the terminal.
  if (ai::allowed(store, ai::Surface::McpClient)) {
    auto servers = mcp::load_servers();
    if (!servers) {
      std::fprintf(stderr, "geryon-cli ai chat: mcp.toml isn't used: %s\n", servers.error().message.c_str());
    } else if (std::ranges::any_of(servers->servers, [](const mcp::ServerConfig& c) { return c.enabled; })) {
      ai::ExternalTools::Options external;
      external.servers = std::move(*servers);
      external.file = mcp::servers_path();
      external.secret = [](std::string_view reference) -> Result<std::string> {
        auto keys = ai::secret_service();
        return ai::resolve_key(reference, *keys);
      };
      if (store.get(ai::keys::audit_enabled, scope)) external.audit = std::make_shared<ai::AuditLog>(o->locator.sidecar() / "ai" / "audit.jsonl", store.get(ai::keys::audit_bodies, scope));
      external.client = "geryon-cli";
      external.self = {"geryon", "cli"};
      const bool allow = args.allow_tools;
      external.approve = [allow](const ai::ExternalTools::Ask& ask, const std::function<bool()>&) {
        if (allow) return ai::ExternalTools::Answer::Once;
        if (isatty(STDIN_FILENO) == 0) {
          std::fprintf(stderr, "geryon-cli ai chat: %s's %s needs asking, and there's no terminal: --allow-tools lets it\n", ask.server.c_str(), ask.tool.c_str());
          return ai::ExternalTools::Answer::Deny;
        }
        std::fprintf(stderr, "Let %s run its tool %s with %s? [o]nce, [a]lways, [N]o: ", ask.server.c_str(), ask.tool.c_str(), cut_line(ask.arguments.dump(), 200).c_str());
        std::string answer;
        std::getline(std::cin, answer);
        if (answer == "o" || answer == "once" || answer == "y" || answer == "yes") return ai::ExternalTools::Answer::Once;
        if (answer == "a" || answer == "always") return ai::ExternalTools::Answer::Always;
        return ai::ExternalTools::Answer::Deny;
      };
      tools = std::make_shared<ai::CombinedToolHost>(tools, std::make_shared<ai::ExternalTools>(std::move(external)));
    }
  }
  ai::AgentOptions agent;
  agent.max_steps = static_cast<int>(store.get(ai::keys::agent_max_steps, scope));
  agent.max_tokens = static_cast<int>(std::min<std::int64_t>(store.get(ai::keys::agent_max_tokens, scope), std::numeric_limits<int>::max()));
  agent.answer_tokens = options.answer_tokens;
  agent.writes = args.agent;
  // A prompted tool call comes as the answer's text: only the endpoint's own are streamed past.
  const bool streamed = !args.no_stream && capabilities.tools && !args.json;
  agent.stream = !args.no_stream;
  const std::string run_id = new_run_id();
  std::promise<Result<ai::AgentResult>> finished;
  auto result_future = finished.get_future();
  bool reasoned = false;
  auto run = ai::AgentRun::start(
      *client, tools, std::move(messages), capabilities, agent, run_id, "AI chat: " + cut_line(prompt, 40),
      [&](const ai::AgentEvent& e) {
        switch (e.kind) {
          case ai::AgentEvent::Kind::Text:
            if (streamed) {
              if (reasoned) std::fputs("\n\n", stderr);
              reasoned = false;
              std::fputs(e.text.c_str(), stdout);
              std::fflush(stdout);
            }
            break;
          case ai::AgentEvent::Kind::Reasoning:
            if (!args.json) {
              std::fputs(e.text.c_str(), stderr);
              reasoned = true;
            }
            break;
          case ai::AgentEvent::Kind::ToolCall:
            std::fprintf(stderr, "%s> %s %s\n", reasoned ? "\n" : "", e.text.c_str(), cut_line(e.arguments.dump(), 200).c_str());
            reasoned = false;
            kept.entries.push_back({"tool", e.text, {}, e.arguments.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace), {}, false, {}, {}, {}, {}});
            break;
          case ai::AgentEvent::Kind::ToolResult: {
            const bool failed = e.result.contains("error");
            const nlohmann::json& shown = failed ? e.result["error"] : e.result.contains("result") ? e.result["result"] : e.result;
            const std::string text = shown.is_string() ? shown.get<std::string>() : shown.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
            std::fprintf(stderr, "  %s %s\n", failed ? "error:" : "=", cut_line(text, 200).c_str());
            if (!kept.entries.empty() && kept.entries.back().kind == "tool") {
              kept.entries.back().result = cut_line(text, 400);
              kept.entries.back().failed = failed;
            }
            break;
          }
          case ai::AgentEvent::Kind::Steered:  // the command line doesn't steer
          case ai::AgentEvent::Kind::Dropped:
            break;
        }
      },
      [&finished](Result<ai::AgentResult> r) { finished.set_value(std::move(r)); });
  Result<ai::AgentResult> result = result_future.get();
  if (!result) return said("chat", result.error(), result.error().code == Errc::Io ? kUnavailable : 1);
  if (!args.json) {
    if (!streamed) std::fputs(result->answer.c_str(), stdout);
    std::printf("%s", result->answer.ends_with('\n') ? "" : "\n");
    std::fflush(stdout);
  }
  if (!result->stopped.empty()) std::fprintf(stderr, "stopped at %s (%d tool calls)\n", result->stopped.c_str(), result->steps);

  nlohmann::json out = {{"answer", result->answer}, {"model", result->model}, {"steps", result->steps}, {"stopped", result->stopped}, {"run", run_id},
                        {"usage", {{"prompt_tokens", result->usage.prompt_tokens}, {"completion_tokens", result->usage.completion_tokens}, {"cached_tokens", result->usage.cached_tokens}}}};
  // The conversation, kept in the project's sidecar with what this turn changed.
  if (!result->answer.empty()) kept.entries.push_back({"assistant", result->answer, {}, {}, {}, false, {}, {}, {}, {}});
  kept.messages = result->messages;
  kept.model = result->model.empty() ? kept.model : result->model;
  kept.profile = chosen != nullptr ? chosen->name : args.profile;
  kept.usage.prompt_tokens += result->usage.prompt_tokens;
  kept.usage.completion_tokens += result->usage.completion_tokens;
  kept.usage.cached_tokens += result->usage.cached_tokens;
  kept.tool_calls += result->steps;
  kept.time = utc_now();
  if (!result->changes.empty()) {
    const std::string title = "Chat: " + cut_line(prompt, 48);
    kept.changes.push_back({run_id, title, kept.time, kept.model, kept.profile, nlohmann::json::parse(result->changes, nullptr, false)});
    kept.entries.push_back({"note", "What it changed, from the command line (run " + run_id + ")", {}, {}, {}, false, {}, {}, run_id, {}});
  }
  if (store.get(ai::keys::transcripts, scope)) {
    if (auto file = ai::keep_chat(o->locator.sidecar(), kept); file) {
      out["chat"] = kept.chat;
      if (!args.json) std::fprintf(stderr, "kept as %s: --continue %s carries it on\n", kept.chat.c_str(), kept.chat.c_str());
    } else {
      std::fprintf(stderr, "geryon-cli ai chat: the conversation wasn't kept: %s\n", file.error().message.c_str());
    }
  }
  // What the write tools did: proposals, applied with --apply.
  if (!result->changes.empty()) {
    auto changes = changeset::from_json(result->changes);
    if (!changes) return said("chat", changes.error());
    const ai::ReadAnswer read = ai::proposals_from_changeset(*changes, *o->model, analysis::overwrite_policy(store, scope).ai);
    out["proposals"] = nlohmann::json::array();
    for (const ai::Proposal& p : read.proposals) out["proposals"].push_back(proposal_json(p));
    out["dropped"] = read.dropped;
    if (!args.json) print_proposals(read);
    if (args.apply) {
      std::vector<const ai::Proposal*> chosen_ones;
      for (const ai::Proposal& p : read.proposals) {
        if (p.checked || args.all) chosen_ones.push_back(&p);
      }
      int applied = 0;
      if (!chosen_ones.empty()) {
        const ai::RunInfo info{run_id, result->model, chosen != nullptr ? chosen->name : args.profile, "geryon-cli", utc_now()};
        const changeset::ChangeSet set = ai::proposals_changeset(chosen_ones, info, false, "AI chat: " + cut_line(prompt, 40));
        // Read here, then opened to change and save.
        opened->reset();
        auto writable = open_program(store, args.project, args.program, true);
        if (!writable) return said("chat --apply", writable.error());
        if (auto done = (*writable)->apply_and_save(store, set); !done) return said("chat --apply", done.error());
        applied = static_cast<int>(chosen_ones.size());
      }
      out["applied"] = applied;
      if (!args.json) std::printf("applied %d of %zu, as AI · unreviewed\n", applied, read.proposals.size());
    }
  }
  if (args.json) std::printf("%s\n", out.dump().c_str());
  std::fflush(stdout);
  std::string spent;
  if (chosen != nullptr) {
    if (auto prices = ai::prices_of(*chosen)) spent = ", " + ai::cost_text(ai::cost_of(result->usage, *prices));
  }
  std::fprintf(stderr, "(%d tokens in, %d out, %d tool calls%s)\n", result->usage.prompt_tokens, result->usage.completion_tokens, result->steps, spent.c_str());
  return 0;
#endif
}


std::atomic<bool> g_batch_stop{false};

/// geryon-cli ai batch: an action over a program's functions, a few at a time, kept in
/// the project's sidecar as it goes; its proposals wait for review in the window, or apply.
int run_batch(const settings::Store& store, const AiArgs& args, ai::Service& service) {
  if (args.project.empty()) return std::fprintf(stderr, "geryon-cli ai batch: --project is needed\n"), kUsage;
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return said("batch", locator.error(), kUsage);
  const std::filesystem::path sidecar = locator->sidecar();
  settings::Context scope;
  scope.project = locator->marker().string();
  ai::BatchState b;
  if (!args.resume.empty()) {
    auto kept = ai::read_batch(sidecar, args.resume);
    if (!kept) return said("batch --resume", kept.error(), kUsage);
    b = std::move(*kept);
    if (b.state == ai::BatchState::State::Done) return std::fprintf(stderr, "geryon-cli ai batch: %s is done\n", b.id.c_str()), 0;
  } else {
    if (args.act.empty() || args.program.empty()) return std::fprintf(stderr, "geryon-cli ai batch: an action and --program, or --resume\n"), kUsage;
  }
  const ai::ActionSpec* action = ai::find_action(args.resume.empty() ? args.act : b.action);
  if (action == nullptr || action->target) return std::fprintf(stderr, "geryon-cli ai batch: no batch action %s\n", args.act.c_str()), kUsage;
  auto opened = open_program(store, args.project, args.resume.empty() ? args.program : b.program, false);
  if (!opened) return said("batch", opened.error(), opened.error().code == Errc::NotFound || opened.error().code == Errc::InvalidArgument ? kUsage : 1);
  OpenedProgram& o = **opened;
  if (args.resume.empty()) {
    ai::FunctionSet set = ai::FunctionSet::DefaultNames;
    std::string filter;
    if (args.on == "all") {
      set = ai::FunctionSet::All;
    } else if (args.on.starts_with("name:")) {
      set = ai::FunctionSet::Named;
      filter = args.on.substr(5);
    } else if (args.on != "default") {
      return std::fprintf(stderr, "geryon-cli ai batch: --on is default, all or name:TEXT\n"), kUsage;
    }
    b.id = "batch-" + new_run_id().substr(4);
    b.action = action->id;
    b.functions = ai::pick_functions(*o.model, set, filter, static_cast<std::size_t>(std::max(0, args.limit)));
    if (b.functions.empty()) return std::fprintf(stderr, "geryon-cli ai batch: no functions to run on\n"), kUsage;
    b.title = action->title + " " + std::to_string(b.functions.size()) + (b.functions.size() == 1 ? " function" : " functions");
    b.program = args.program;
    b.profile = !args.batch_profile.empty() ? args.batch_profile : store.get(ai::keys::batch_profile, scope);
    b.created = utc_now();
    b.max_tokens = args.max_tokens;
    b.max_cost = args.max_cost;
    b.concurrency = args.concurrency;
  }
  auto client = service.client(ai::Surface::Builtin, b.profile, "geryon-cli batch");
  if (!client) return said("batch", client.error(), kUnavailable);
  const ai::Profile* profile = service.profile(b.profile);
  ai::Capabilities caps;
  if (auto c = service.capabilities(ai::Surface::Builtin, b.profile, false)) caps = *c;
  const int window = profile != nullptr && profile->context_window ? *profile->context_window : caps.context_window.value_or(0);
  const std::optional<ai::Prices> prices = profile != nullptr ? ai::prices_of(*profile) : std::nullopt;
  if (prices && b.cost < 0) b.cost = 0;
  if (b.model.empty() && profile != nullptr) b.model = profile->model;
  const int most = std::max(1, b.concurrency > 0 ? b.concurrency : profile != nullptr ? profile->max_concurrency : 4);
  const ai::Prompts prompts(ai::user_prompts_dir(), store.get(ai::keys::prompts_project, scope) ? ai::project_prompts_dir(sidecar) : std::filesystem::path());
  const ai::ContextOptions options = ai::ContextOptions::from(store, scope);
  const edit::OverwriteRow row = analysis::overwrite_policy(store, scope).ai;
  b.state = ai::BatchState::State::Running;
  b.why.clear();
  const auto keep = [&] {
    b.time = utc_now();
    if (auto kept = ai::keep_batch(sidecar, b); !kept) std::fprintf(stderr, "geryon-cli ai batch: not kept: %s\n", kept.error().message.c_str());
  };
  keep();
  std::fprintf(stderr, "geryon-cli ai batch %s: %s, %zu to do (Ctrl+C stops it: --resume %s goes on)\n", b.id.c_str(), b.title.c_str(), b.pending().size(), b.id.c_str());

  // Ctrl+C: what's under way is given up and stays to do.
  g_batch_stop = false;
  struct sigaction stop{}, before{};
  stop.sa_handler = [](int) { g_batch_stop = true; };
  sigemptyset(&stop.sa_mask);
  sigaction(SIGINT, &stop, &before);

  struct Flying {
    std::shared_ptr<ai::ActionRun> run;
    std::optional<decomp::DecodedFunction> decoded;
    program::Address entry;
  };
  std::map<std::string, Flying> flying;
  std::mutex mutex;
  std::condition_variable ready;
  struct Finished {
    std::string entry;
    Result<ai::ActionResult> result;
    ai::Usage spent;
  };
  std::deque<Finished> finished;
  std::deque<std::string> todo;
  for (const std::string& f : b.pending()) todo.push_back(f);
  const std::size_t total = b.functions.size();
  const auto progress = [&](const std::string& name, const std::string& what) {
    const std::string cost = b.cost >= 0 ? ", " + ai::cost_text(b.cost) : std::string();
    std::fprintf(stderr, "[%zu/%zu] %s: %s (%d tokens%s so far)\n", b.done.size(), total, name.c_str(), what.c_str(), b.usage.prompt_tokens + b.usage.completion_tokens, cost.c_str());
  };
  const auto take = [&](const std::string& entry, Result<ai::ActionResult> result, const ai::Usage& spent) {
    Flying f = std::move(flying[entry]);
    flying.erase(entry);
    // What it spent counts though it failed or was stopped: the budget is what the endpoint billed.
    b.usage.prompt_tokens += spent.prompt_tokens;
    b.usage.completion_tokens += spent.completion_tokens;
    b.usage.cached_tokens += spent.cached_tokens;
    if (prices) b.cost += ai::cost_of(spent, *prices);
    if (!result && result.error().code == Errc::Canceled) return;  // stays to do
    ai::BatchState::Done d;
    const program::Function* fn = o.model->function_at(f.entry);
    d.name = fn != nullptr && fn->symbol != nullptr ? o.model->symbols().name(*fn->symbol) : program::ghidra_address_string(f.entry);
    d.usage = spent;
    if (!result) {
      d.failed = true;
      d.error = result.error().message;
    } else {
      if (!result->model.empty()) b.model = result->model;
      if (action->answer == ai::ActionSpec::Answer::Text) {
        d.text = result->text;
        if (!args.json) std::printf("## %s (%s)\n\n%s\n\n", d.name.c_str(), entry.c_str(), result->text.c_str());
      } else if (fn != nullptr) {
        const ai::ActionSubject subject{o.model.get(), fn, f.decoded ? &*f.decoded : nullptr, {}};
        ai::ReadAnswer read = ai::read_answer(*action, result->answer, subject, row);
        if (!args.json) {
          std::printf("## %s (%s)\n", d.name.c_str(), entry.c_str());
          print_proposals(read);
        }
        for (const ai::Proposal& p : read.proposals) d.items.push_back(ai::proposal_to_json(p, p.at.valid() ? p.at.str() : std::string(), entry));
        d.dropped = std::move(read.dropped);
      }
    }
    const std::string name = d.name;
    const std::string what = d.failed ? "failed: " + d.error : d.items.empty() ? std::string("done") : std::to_string(d.items.size()) + " proposals";
    b.done[entry] = std::move(d);
    progress(name, what);
    if (auto why = b.over_budget(); why && b.state == ai::BatchState::State::Running) {
      b.state = ai::BatchState::State::Stopped;
      b.why = *why;
    }
    keep();
  };
  while (true) {
    while (!g_batch_stop && b.state == ai::BatchState::State::Running && static_cast<int>(flying.size()) < most && !todo.empty()) {
      if (auto why = b.over_budget()) {
        b.state = ai::BatchState::State::Stopped;
        b.why = *why;
        break;
      }
      const std::string entry = todo.front();
      todo.pop_front();
      auto at = changeset::parse_address(*o.program, entry);
      const program::Function* fn = at ? o.model->function_at(*at) : nullptr;
      if (fn == nullptr) {
        b.done[entry] = {true, "the function is gone", entry, {}, nlohmann::json::array(), {}, {}};
        continue;
      }
      Flying& f = flying[entry];
      f.entry = fn->entry;
      if (auto decoded = o.decompile(fn->entry)) f.decoded = std::move(*decoded);
      ai::ActionRequest request;
      request.action = action;
      request.capabilities = caps;
      request.context_window = window;
      request.options = options;
      request.stream = false;
      request.prompts = &prompts;
      request.context = ai::function_context(*o.model, *fn, f.decoded ? &*f.decoded : nullptr, options);
      f.run = ai::ActionRun::start(*client, std::move(request), {}, [&mutex, &ready, &finished, entry](Result<ai::ActionResult> r, const ai::Usage& spent) {
        std::lock_guard lock(mutex);
        finished.push_back({entry, std::move(r), spent});
        ready.notify_one();
      });
    }
    if (g_batch_stop && b.state == ai::BatchState::State::Running) {
      b.state = ai::BatchState::State::Stopped;
      b.why = "stopped";
      for (auto& [entry, f] : flying) f.run->cancel();
    }
    if (flying.empty() && (todo.empty() || b.state != ai::BatchState::State::Running)) break;
    std::unique_lock lock(mutex);
    ready.wait_for(lock, std::chrono::milliseconds(200), [&] { return !finished.empty(); });
    while (!finished.empty()) {
      Finished one = std::move(finished.front());
      finished.pop_front();
      lock.unlock();
      take(one.entry, std::move(one.result), one.spent);
      lock.lock();
    }
  }
  sigaction(SIGINT, &before, nullptr);

  int status = 0;
  if (b.pending().empty()) {
    b.state = ai::BatchState::State::Done;
    if (args.apply && action->answer == ai::ActionSpec::Answer::Proposals) {
      std::vector<ai::Proposal> chosen;
      for (const std::string& f : b.functions) {
        const auto d = b.done.find(f);
        if (d == b.done.end()) continue;
        for (const nlohmann::json& i : d->second.items) {
          auto kept = ai::proposal_from_json(i);
          if (!kept || (!kept->proposal.checked && !args.all)) continue;
          if (!kept->at.empty()) {
            auto at = changeset::parse_address(*o.program, kept->at);
            if (!at) continue;
            kept->proposal.at = *at;
          }
          chosen.push_back(std::move(kept->proposal));
        }
      }
      std::vector<const ai::Proposal*> pointers;
      for (const ai::Proposal& p : chosen) pointers.push_back(&p);
      if (!pointers.empty()) {
        const ai::RunInfo info{"run-" + b.id.substr(6), b.model, b.profile, "geryon-cli batch", utc_now()};
        const changeset::ChangeSet set = ai::proposals_changeset(pointers, info, false, "AI batch: " + b.title);
        opened->reset();
        auto writable = open_program(store, args.project, b.program, true);
        if (!writable) {
          status = said("batch --apply", writable.error());
        } else if (auto done = (*writable)->apply_and_save(store, set); !done) {
          status = said("batch --apply", done.error());
        } else {
          b.review = info.run;  // applied: nothing waits for review
          std::fprintf(stderr, "applied %zu changes, as AI · unreviewed\n", pointers.size());
        }
      }
    } else if (action->answer == ai::ActionSpec::Answer::Proposals) {
      std::fprintf(stderr, "its proposals wait for review in Geryon's window, the next time it opens %s\n", args.project.c_str());
    }
  } else {
    std::fprintf(stderr, "stopped (%s): geryon-cli ai --project %s batch --resume %s goes on\n", b.why.c_str(), args.project.c_str(), b.id.c_str());
  }
  keep();
  if (args.json) std::printf("%s\n", b.to_json().dump().c_str());
  const std::string cost = b.cost >= 0 ? ", " + ai::cost_text(b.cost) : std::string();
  std::fprintf(stderr, "(%zu of %zu done, %d failed; %d tokens in, %d out%s)\n", b.done.size(), total, b.failed(), b.usage.prompt_tokens, b.usage.completion_tokens, cost.c_str());
  return status != 0 ? status : b.state == ai::BatchState::State::Done ? 0 : 1;
}

}  // namespace

int run_triage(const settings::Store& store, const TriageArgs& args, listing::ListingModel& ma, listing::ListingModel& mb, const std::vector<compare::FunctionMatch>& pairs,
               const TriageDecompile& decompile) {
  if (args.project.empty()) return std::fprintf(stderr, "geryon-cli match --triage: the first program is to be in a project, which keeps the batch\n"), kUsage;
  if (pairs.empty()) {
    std::fprintf(stderr, "no changed pairs to triage\n");
    return 0;
  }
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return said("triage", locator.error(), kUsage);
  const std::filesystem::path sidecar = locator->sidecar();
  settings::Context scope;
  scope.project = locator->marker().string();
  auto keys = ai::secret_service();
  auto made = service_for(store, keys.get(), args.project, args.profiles_file, args.yes);
  if (!made) return said("triage", made.error(), made.error().code == Errc::InvalidArgument ? kUsage : 1);
  ai::Service& service = **made;
  const ai::ActionSpec& action = ai::triage_action();
  ai::BatchState b;
  b.id = "batch-" + new_run_id().substr(4);
  b.action = action.id;
  b.program = args.program;
  b.other_program = args.other_program;
  std::map<std::string, const compare::FunctionMatch*> pair_of;
  for (const compare::FunctionMatch& p : pairs) {
    const std::string entry = p.a.str();
    if (pair_of.emplace(entry, &p).second) {
      b.functions.push_back(entry);
      b.others[entry] = p.b.str();
    }
  }
  b.title = action.title + ": " + std::to_string(b.functions.size()) + (b.functions.size() == 1 ? " pair" : " pairs");
  b.profile = !args.profile.empty() ? args.profile : store.get(ai::keys::batch_profile, scope);
  b.created = utc_now();
  b.max_tokens = args.max_tokens;
  b.max_cost = args.max_cost;
  b.concurrency = args.concurrency;
  auto client = service.client(ai::Surface::Builtin, b.profile, "geryon-cli triage");
  if (!client) return said("triage", client.error(), kUnavailable);
  const ai::Profile* profile = service.profile(b.profile);
  ai::Capabilities caps;
  if (auto c = service.capabilities(ai::Surface::Builtin, b.profile, false)) caps = *c;
  const int window = profile != nullptr && profile->context_window ? *profile->context_window : caps.context_window.value_or(0);
  const std::optional<ai::Prices> prices = profile != nullptr ? ai::prices_of(*profile) : std::nullopt;
  if (prices) b.cost = 0;
  if (profile != nullptr) b.model = profile->model;
  const int most = std::max(1, b.concurrency > 0 ? b.concurrency : profile != nullptr ? profile->max_concurrency : 4);
  const ai::Prompts prompts(ai::user_prompts_dir(), store.get(ai::keys::prompts_project, scope) ? ai::project_prompts_dir(sidecar) : std::filesystem::path());
  const ai::ContextOptions options = ai::ContextOptions::from(store, scope);
  const ai::GraphContextOptions graph_options = ai::GraphContextOptions::from(store, scope);
  const auto keep = [&] {
    b.time = utc_now();
    if (auto kept = ai::keep_batch(sidecar, b); !kept) std::fprintf(stderr, "geryon-cli match --triage: not kept: %s\n", kept.error().message.c_str());
  };
  keep();
  std::fprintf(stderr, "%s %s: %s (Ctrl+C stops it)\n", action.title.c_str(), b.id.c_str(), b.title.c_str());

  g_batch_stop = false;
  struct sigaction stop{}, before{};
  stop.sa_handler = [](int) { g_batch_stop = true; };
  sigemptyset(&stop.sa_mask);
  sigaction(SIGINT, &stop, &before);
  std::map<std::string, std::shared_ptr<ai::ActionRun>> flying;
  std::mutex mutex;
  std::condition_variable ready;
  struct Finished {
    std::string entry;
    Result<ai::ActionResult> result;
    ai::Usage spent;
  };
  std::deque<Finished> finished;
  std::deque<std::string> todo(b.functions.begin(), b.functions.end());
  const auto name_of = [](const listing::ListingModel& m, program::Address at) {
    const program::Function* f = m.function_at(at);
    return f != nullptr && f->symbol != nullptr ? m.symbols().name(*f->symbol) : at.str();
  };
  const auto take = [&](const std::string& entry, Result<ai::ActionResult> result, const ai::Usage& spent) {
    flying.erase(entry);
    b.usage.prompt_tokens += spent.prompt_tokens;
    b.usage.completion_tokens += spent.completion_tokens;
    b.usage.cached_tokens += spent.cached_tokens;
    if (prices) b.cost += ai::cost_of(spent, *prices);
    if (!result && result.error().code == Errc::Canceled) return;  // stays to do
    const compare::FunctionMatch& p = *pair_of.at(entry);
    ai::BatchState::Done d;
    d.name = name_of(ma, p.a);
    d.usage = spent;
    if (!result) {
      d.failed = true;
      d.error = result.error().message;
    } else if (auto answer = ai::triage_answer(result->answer); !answer) {
      d.failed = true;
      d.error = answer.error().message;
    } else {
      if (!result->model.empty()) b.model = result->model;
      d.text = ai::triage_json(*answer).dump();
    }
    if (args.json) {
      nlohmann::json line = {{"t", "triage"}, {"a", p.a.str()}, {"b", p.b.str()}, {"a_name", d.name}, {"b_name", name_of(mb, p.b)}};
      if (d.failed) {
        line["error"] = d.error;
      } else {
        line.update(nlohmann::json::parse(d.text));
      }
      std::printf("%s\n", line.dump().c_str());
    } else if (d.failed) {
      std::printf("%s %s  %s %s  failed: %s\n", p.a.str().c_str(), d.name.c_str(), p.b.str().c_str(), name_of(mb, p.b).c_str(), d.error.c_str());
    } else {
      const nlohmann::json j = nlohmann::json::parse(d.text);
      std::printf("%s %s  %s %s  %s %d %.2f  %s\n", p.a.str().c_str(), d.name.c_str(), p.b.str().c_str(), name_of(mb, p.b).c_str(),
                  j["kind"].get<std::string>().c_str(), j["interest"].get<int>(), j["confidence"].get<double>(), j["line"].get<std::string>().c_str());
    }
    std::fflush(stdout);
    b.done[entry] = std::move(d);
    if (auto why = b.over_budget(); why && b.state == ai::BatchState::State::Running) {
      b.state = ai::BatchState::State::Stopped;
      b.why = *why;
    }
    keep();
  };
  while (true) {
    while (!g_batch_stop && b.state == ai::BatchState::State::Running && static_cast<int>(flying.size()) < most && !todo.empty()) {
      if (auto why = b.over_budget()) {
        b.state = ai::BatchState::State::Stopped;
        b.why = *why;
        break;
      }
      const std::string entry = todo.front();
      todo.pop_front();
      const compare::FunctionMatch& p = *pair_of.at(entry);
      const program::Function* fa = ma.function_at(p.a);
      const program::Function* fb = mb.function_at(p.b);
      if (fa == nullptr || fb == nullptr) {
        b.done[entry] = {true, "a function of the pair is gone", entry, {}, nlohmann::json::array(), {}, {}};
        continue;
      }
      // Each side's C where it decompiles; the pair goes without where it doesn't.
      auto da = decompile ? decompile(ma, *fa) : Result<std::shared_ptr<const decomp::DecodedFunction>>(nullptr);
      auto db = decompile ? decompile(mb, *fb) : Result<std::shared_ptr<const decomp::DecodedFunction>>(nullptr);
      auto context = ai::pair_context(ma, *fa, da ? da->get() : nullptr, mb, *fb, db ? db->get() : nullptr, graph_options);
      if (!context) {
        b.done[entry] = {true, context.error().message, name_of(ma, p.a), {}, nlohmann::json::array(), {}, {}};
        continue;
      }
      ai::ActionRequest request;
      request.action = &action;
      request.capabilities = caps;
      request.context_window = window;
      request.options = options;
      request.stream = false;
      request.prompts = &prompts;
      request.context = std::move(*context);
      flying[entry] = ai::ActionRun::start(*client, std::move(request), {}, [&mutex, &ready, &finished, entry](Result<ai::ActionResult> r, const ai::Usage& spent) {
        std::lock_guard lock(mutex);
        finished.push_back({entry, std::move(r), spent});
        ready.notify_one();
      });
    }
    if (g_batch_stop && b.state == ai::BatchState::State::Running) {
      b.state = ai::BatchState::State::Stopped;
      b.why = "stopped";
      for (auto& [entry, run] : flying) run->cancel();
    }
    if (flying.empty() && (todo.empty() || b.state != ai::BatchState::State::Running)) break;
    std::unique_lock lock(mutex);
    ready.wait_for(lock, std::chrono::milliseconds(200), [&] { return !finished.empty(); });
    while (!finished.empty()) {
      Finished one = std::move(finished.front());
      finished.pop_front();
      lock.unlock();
      take(one.entry, std::move(one.result), one.spent);
      lock.lock();
    }
  }
  sigaction(SIGINT, &before, nullptr);
  if (b.pending().empty()) b.state = ai::BatchState::State::Done;
  keep();
  const std::string cost = b.cost >= 0 ? ", " + ai::cost_text(b.cost) : std::string();
  std::fprintf(stderr, "(%zu of %zu triaged, %d failed; %d tokens in, %d out%s)\n", b.done.size(), b.functions.size(), b.failed(), b.usage.prompt_tokens,
               b.usage.completion_tokens, cost.c_str());
  return b.state == ai::BatchState::State::Done ? 0 : 1;
}

int run_ai(const settings::Store& store, const AiArgs& args) {
  auto keys = ai::secret_service();
  if (args.action == "key") {
    if (args.name.empty()) return std::fprintf(stderr, "geryon-cli ai key: a key's name is needed\n"), kUsage;
    if (auto ok = keys->available(); !ok) return said("key", ok.error(), kUnavailable);
    if (args.key_action == "forget") {
      if (auto ok = keys->forget(args.name); !ok) return said("key forget", ok.error());
      std::printf("forgot %s\n", args.name.c_str());
      return 0;
    }
    const std::string key = read_secret("The key for " + args.name + " (not shown): ");
    if (key.empty()) return std::fprintf(stderr, "geryon-cli ai key set: no key was given\n"), kUsage;
    if (auto ok = keys->store(args.name, key); !ok) return said("key set", ok.error());
    std::printf("kept %s in the Secret Service: a profile names it as api_key = \"secret:%s\"\n", args.name.c_str(), args.name.c_str());
    return 0;
  }

  if (args.action == "transcripts" || args.action == "changes") {
    if (args.project.empty()) return std::fprintf(stderr, "geryon-cli ai %s: --project names the project whose conversations they are\n", args.action.c_str()), kUsage;
    auto locator = project::Locator::from_path(args.project);
    if (!locator) return said(args.action.c_str(), locator.error(), kUsage);
    if (args.action == "changes") {
      auto found = ai::find_changes(locator->sidecar(), args.run);
      if (!found) return said("changes", Error{Errc::NotFound, "no conversation of the project kept changes of " + args.run}, kUsage);
      std::printf("%s\n", found->changes.dump(1).c_str());
      return 0;
    }
    const std::vector<ai::ChatSummary> chats = ai::list_chats(locator->sidecar());
    if (args.json) {
      nlohmann::json out = nlohmann::json::array();
      for (const ai::ChatSummary& c : chats) {
        nlohmann::json runs = nlohmann::json::array();
        if (c.changes > 0) {
          if (auto t = ai::read_chat(locator->sidecar(), c.chat)) {
            for (const ai::KeptChanges& k : t->changes) runs.push_back({{"run", k.run}, {"title", k.title}, {"time", k.time}, {"items", json_array(k.changes, "items").size()}});
          }
        }
        out.push_back({{"chat", c.chat}, {"program", c.program}, {"time", c.time}, {"first", c.first}, {"turns", c.turns}, {"changes", std::move(runs)}});
      }
      std::printf("%s\n", out.dump().c_str());
      return 0;
    }
    if (chats.empty()) std::printf("no conversations are kept in %s\n", args.project.c_str());
    for (const ai::ChatSummary& c : chats) {
      std::printf("%-26s %-20s %-24s %2d %s%s\n", c.chat.c_str(), c.time.c_str(), c.program.c_str(), c.turns, cut_line(c.first, 60).c_str(),
                  c.changes > 0 ? ("  (" + std::to_string(c.changes) + " with changes)").c_str() : "");
    }
    return 0;
  }
  auto made = service_for(store, keys.get(), args.project, args.profiles_file, args.yes);
  if (!made) return said(args.action.c_str(), made.error(), made.error().code == Errc::InvalidArgument ? kUsage : 1);
  ai::Service& service = **made;

  if (args.action == "profiles") {
    nlohmann::json out = nlohmann::json::array();
    for (const ai::Profile& p : service.profiles().profiles) {
      std::string roles;
      for (const auto& [role, name] : service.profiles().roles) {
        if (name == p.name) roles += (roles.empty() ? "" : ",") + role;
      }
      const auto known = ai::cached_capabilities(p.base_url, p.model);
      if (args.json) {
        out.push_back({{"name", p.name}, {"base_url", p.base_url}, {"model", p.model}, {"api_key", p.api_key}, {"roles", roles},
                       {"capabilities", known ? known->with(p.capabilities).to_json() : nlohmann::json()}});
        continue;
      }
      std::printf("%-16s %-40s %-28s %s%s%s\n", p.name.c_str(), p.base_url.c_str(), p.model.c_str(), p.api_key.empty() ? "(no key)" : p.api_key.c_str(),
                  roles.empty() ? "" : "  roles: ", roles.c_str());
    }
    if (args.json) std::printf("%s\n", out.dump().c_str());
    if (!args.json && service.profiles().profiles.empty()) std::printf("no AI profiles: %s\n", ai::profiles_path().c_str());
    return 0;
  }

  if (args.action == "probe") {
    const std::string name = args.name.empty() ? std::string("chat") : args.name;
    auto found = service.capabilities(ai::Surface::Builtin, name, true);
    if (!found) return said("probe", found.error(), kUnavailable);
    if (args.json) {
      std::printf("%s\n", found->to_json().dump().c_str());
      return 0;
    }
    const ai::Profile* p = service.profile(name);
    std::printf("%s (%s at %s)\n", p->name.c_str(), p->model.c_str(), p->base_url.c_str());
    std::printf("  context window   %s\n", found->context_window ? std::to_string(*found->context_window).c_str() : "unknown");
    std::printf("  tool calls       %s\n", found->tools ? "the server parses them" : "no: offered as a prompted JSON protocol");
    std::printf("  JSON schemas     %s\n", found->json_schema ? "kept to" : "no: answers are checked and asked again");
    std::printf("  /tokenize        %s\n", found->tokenize ? "yes: exact counts" : "no: counts are estimated");
    std::printf("  reasoning apart  %s\n", found->reasoning ? "yes" : "no");
    for (const std::string& note : found->notes) std::printf("  note: %s\n", note.c_str());
    return 0;
  }

  if (args.action == "chat") {
    std::string prompt;
    for (const std::string& word : args.prompt) prompt += (prompt.empty() ? "" : " ") + word;
    if (prompt.empty()) return std::fprintf(stderr, "geryon-cli ai chat: say something\n"), kUsage;
    if (!args.program.empty()) return run_chat_on_program(store, args, service, prompt);
    if (args.agent || args.apply || !args.function.empty() || !args.selection.empty()) {
      return std::fprintf(stderr, "geryon-cli ai chat: --agent, --apply, --function and --selection need --program\n"), kUsage;
    }
    auto client = service.client(ai::Surface::Builtin, args.profile, "geryon-cli");
    if (!client) return said("chat", client.error(), kUnavailable);
    ai::ChatRequest request;
    request.messages = nlohmann::json::array({{{"role", "user"}, {"content", prompt}}});
    request.stream = !args.no_stream;
    // The answer as it comes: its reasoning on stderr, the answer on stdout.
    auto done = std::make_shared<std::promise<Result<ai::ChatResult>>>();
    auto over = done->get_future();
    bool reasoned = false;
    (*client)->chat(
        std::move(request),
        [&](const ai::ChatDelta& delta) {
          if (!delta.reasoning.empty()) {
            std::fputs(delta.reasoning.c_str(), stderr);
            reasoned = true;
          }
          if (!delta.content.empty()) {
            if (reasoned) std::fputs("\n\n", stderr);
            reasoned = false;
            std::fputs(delta.content.c_str(), stdout);
            std::fflush(stdout);
          }
        },
        [done](Result<ai::ChatResult> r) { done->set_value(std::move(r)); });
    auto result = over.get();
    if (!result) return said("chat", result.error(), result.error().code == Errc::Io ? kUnavailable : 1);
    std::printf("\n");
    std::fflush(stdout);
    std::fprintf(stderr, "(%d tokens in, %d out%s%s)\n", result->usage.prompt_tokens, result->usage.completion_tokens,
                 result->usage.cached_tokens > 0 ? (", " + std::to_string(result->usage.cached_tokens) + " cached").c_str() : "",
                 spent_text(service.profile(args.profile), result->usage).c_str());
    return 0;
  }
  if (args.action == "action") return run_action(store, args, service);
  if (args.action == "batch") return run_batch(store, args, service);
  if (args.action == "tools") {
#ifndef GERYON_SCRIPTING
    return said("tools", Error{Errc::Unsupported, "this geryon-cli was built without Python, which the tools are"}, kUnavailable);
#else
    auto runtime = tools_runtime(store, args.project, "tools");
    if (!runtime) return said("tools", runtime.error(), kSoftware);
    auto text = (*runtime)->tools();
    if (!text) return said("tools", text.error());
    const nlohmann::json tools = nlohmann::json::parse(*text, nullptr, false);
    if (!tools.is_array()) return said("tools", Error{Errc::Parse, "the tools aren't a list"});
    if (args.json) {
      std::printf("%s\n", tools.dump().c_str());
      return 0;
    }
    for (const nlohmann::json& t : tools) {
      std::string description = json_field(t, "description", "");
      description = description.substr(0, description.find('\n'));
      const std::string from = json_field(t, "path", "");
      const bool writes = t.contains("writes") && json_field(t, "writes", true);
      std::printf("%-20s %-5s %s%s\n", json_field(t, "name", "").c_str(), writes ? "write" : "read", description.c_str(),
                  from.empty() ? "" : ("  (" + from + ")").c_str());
    }
    return 0;
#endif
  }
  return std::fprintf(stderr, "geryon-cli ai: profiles, probe, key, chat, action, batch, tools, transcripts or changes\n"), kSoftware;
}

int run_mcp(const settings::Store& store, const McpArgs& args) {
  ::signal(SIGPIPE, SIG_IGN);  // a client gone is a write that fails, not the end of this
  if (args.project.empty()) return std::fprintf(stderr, "geryon-cli mcp: --project names the project\n"), kUsage;
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return said("mcp", locator.error(), kUsage);
  if (auto ok = ai::allowed(store, ai::Surface::McpServer); !ok) return said("mcp", ok.error(), kUnavailable);
  // The window that has the project open serves it: the request is relayed to it.
  const std::filesystem::path socket = mcp::socket_path(locator->marker());
  if (!args.headless && !args.http && mcp::listening(socket)) {
    std::fprintf(stderr, "geryon-cli mcp: relaying to the Geryon window that has %s open\n", args.project.c_str());
    if (auto relayed = mcp::relay(socket, STDIN_FILENO, STDOUT_FILENO); !relayed) return said("mcp", relayed.error(), kUnavailable);
    return 0;
  }
#ifndef GERYON_SCRIPTING
  return said("mcp", Error{Errc::Unsupported, "this geryon-cli was built without Python, which the tools are"}, kUnavailable);
#else
  // Headless: the project's programs, read here; their changes wait in its review queue.
  std::vector<std::string> programs;
  {
    auto project = project::Project::open(*locator);
    if (!project) return said("mcp", project.error(), kUsage);
    auto walked = (*project)->walk([&](std::string_view, const std::vector<project::FileEntry>& files) {
      for (const project::FileEntry& f : files) {
        if (f.item.content_type == "Program" && !f.link) programs.push_back(f.path);
      }
    });
    if (!walked) return said("mcp", walked.error());
  }
  if (!args.program.empty() && std::ranges::find(programs, args.program) == programs.end()) {
    return said("mcp", Error{Errc::NotFound, "there's no program " + args.program + " in " + args.project}, kUsage);
  }
  const std::string chosen = !args.program.empty() ? args.program : programs.size() == 1 ? programs.front() : std::string();
  auto runtime = tools_runtime(store, args.project, "mcp");
  if (!runtime) return said("mcp", runtime.error(), kSoftware);
  script::Runtime& python = **runtime;
  settings::Context scope;
  scope.project = locator->marker().string();
  const std::filesystem::path sidecar = locator->sidecar();
  std::atomic<int> submitted = 0;
  ai::McpTools::Hooks hooks;
  hooks.programs = [programs] { return programs; };
  hooks.default_program = [chosen] { return chosen; };
  hooks.host = [&python, project = args.project](const std::string& program) -> Result<std::shared_ptr<ai::ToolHost>> {
    return std::make_shared<CliTools>(python, project, program);
  };
  hooks.submit = [&](const ai::McpTools::Submitted& sub) -> Result<std::string> {
    const nlohmann::json changes = nlohmann::json::parse(sub.changes, nullptr, false);
    if (!changes.is_object()) return fail(Errc::Parse, "the draft's changes can't be read");
    const ai::Incoming in{mcp::new_id("run"), sub.program, sub.client, sub.title, ai::utc_now(), changes, {}};
    if (auto kept = ai::keep_incoming(sidecar, in); !kept) return std::unexpected(kept.error());
    ++submitted;
    const std::size_t count = changes.value("items", nlohmann::json::array()).size();
    std::fprintf(stderr, "geryon-cli mcp: %zu change%s from %s wait for review in %s\n", count, count == 1 ? "" : "s", sub.client.empty() ? "a client" : sub.client.c_str(), args.project.c_str());
    return std::to_string(count) + (count == 1 ? " change waits" : " changes wait") +
           " in the project's review queue: they're reviewed in Geryon's window when it next opens the project (geryon-cli mcp is headless here).";
  };
  hooks.where = "geryon-cli, headless: submitted changes wait for review in Geryon's window";
  auto tools = std::make_shared<ai::McpTools>(std::move(hooks));
  const mcp::Server server(tools, {"geryon", std::string(geryon_version())});

  // Drafts left unused go to review by themselves.
  const auto idle_after = std::chrono::minutes(store.get(ai::keys::mcp_server_draft_idle, scope));
  std::mutex mutex;
  std::condition_variable wake;
  bool quit = false;
  std::thread idle([&] {
    std::unique_lock lock(mutex);
    while (!quit) {
      wake.wait_for(lock, std::chrono::seconds(30));
      if (quit || idle_after.count() == 0) continue;
      lock.unlock();
      tools->submit_idle(idle_after);
      lock.lock();
    }
  });
  int status = 0;
  if (args.http) {
    std::string token = std::getenv("GERYON_MCP_TOKEN") != nullptr ? std::getenv("GERYON_MCP_TOKEN") : std::string();
    if (token.empty()) token = mcp::new_token();
    // Signals waited for here, not delivered: the server's threads go on meanwhile.
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, nullptr);
    auto listening = mcp::HttpServer::start(server, {.port = args.port, .token = token});
    if (!listening) {
      status = said("mcp", listening.error(), kUnavailable);
    } else {
      std::fprintf(stderr, "geryon-cli mcp: serving %s headless at %s\n  bearer token: %s\n(Ctrl+C stops it)\n", args.project.c_str(), (*listening)->url().c_str(),
                   std::getenv("GERYON_MCP_TOKEN") != nullptr ? "$GERYON_MCP_TOKEN" : token.c_str());
      int got = 0;
      sigwait(&signals, &got);
    }
  } else {
    std::fprintf(stderr, "geryon-cli mcp: serving %s headless on standard input and output\n", args.project.c_str());
    mcp::serve_stream(STDIN_FILENO, STDOUT_FILENO, server);
  }
  {
    std::lock_guard lock(mutex);
    quit = true;
  }
  wake.notify_all();
  idle.join();
  tools->submit_all();
  if (submitted > 0) std::fprintf(stderr, "geryon-cli mcp: %d run%s of changes wait for review in the project\n", submitted.load(), submitted == 1 ? "" : "s");
  return status;
#endif
}

}  // namespace geryon::cli
