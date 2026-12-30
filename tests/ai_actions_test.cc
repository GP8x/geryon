// The AI's actions on a function: the context a prompt is given, the prompts it makes, answers
// read into proposals, and the ChangeSets that apply them with their records, against a copy of
// the corpus's hello and the mock server.

#include <doctest/doctest.h>

#include <condition_variable>
#include <filesystem>
#include <mutex>

#include "ai_mock.hh"
#include "geryon/ai/actions.hh"
#include "geryon/ai/brief.hh"
#include "geryon/ai/agent.hh"
#include "geryon/ai/batch.hh"
#include "geryon/ai/context.hh"
#include "geryon/ai/graph_ai.hh"
#include "geryon/ai/prompts.hh"
#include "geryon/ai/transcript.hh"
#include "geryon/ai/triage.hh"
#include "geryon/ai/translate_action.hh"
#include "geryon/ai/type_action.hh"
#include "geryon/analysis/flow_graph.hh"
#include "geryon/compat/compat.hh"
#include "geryon/edit/create.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/db/database.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"

using namespace geryon;
using nlohmann::json;

namespace {

/// A writable copy of the corpus's hello (x86-64, -O2 -g), a listing model, an editor and a
/// decompiler for it.
struct Hello {
  test::TempDir dir;
  std::optional<lang::LanguageRegistry> languages;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
  std::unique_ptr<edit::Editor> editor;
  std::unique_ptr<decomp::DecompilerPool> pool;

  [[nodiscard]] bool open() {
    const auto& install = test::real_ghidra();
    const char* env = std::getenv("GERYON_CORPUS_DIR");
    const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
    const std::filesystem::path gpr = corpus / "projects/ghidra-12.2-8ca90770/programs-x86_64-linux-gnu-96217183.gpr";
    if (!install || !std::filesystem::exists(gpr)) return false;
    auto locator = project::Locator::from_path(gpr);
    REQUIRE(locator);
    auto project = project::Project::open(*locator);
    REQUIRE(project);
    const auto [folder, name] = project::split_path("/programs-x86_64-linux-gnu-96217183/O2g/hello");
    auto found = (*project)->file_system("idata")->item(folder, name);
    REQUIRE(found);
    const std::filesystem::path item_dir = dir.path() / found->data_dir.filename();
    std::filesystem::copy(found->data_dir, item_dir, std::filesystem::copy_options::recursive);
    auto opened = db::Database::open(item_dir, {});
    REQUIRE(opened);
    auto registry = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
    REQUIRE(registry);
    languages = std::move(*registry);
    auto read = program::Program::open(std::move(*opened), "hello", *languages, *install->profile);
    REQUIRE(read);
    program = std::move(*read);
    auto listed = listing::ListingModel::open(*program, listing::ListingModel::default_config(*program));
    REQUIRE(listed);
    model = std::move(*listed);
    auto e = edit::Editor::open(*program, item_dir, {});
    REQUIRE(e);
    editor = std::move(*e);
    editor->use_model(model.get());
    std::filesystem::path binary;
    for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
      if (tool.name == "decompile") binary = ghidra_env::find_native(*install, tool).path.value_or(std::filesystem::path());
    }
    REQUIRE_FALSE(binary.empty());
    decomp::DecompilerPool::Options options;
    options.binary = binary;
    options.processes = 1;
    auto made = decomp::DecompilerPool::open(*model, options);
    REQUIRE(made);
    pool = std::move(*made);
    return true;
  }

  [[nodiscard]] const program::Function& function(std::string_view name) const {
    for (const program::Function& f : model->functions().all()) {
      if (f.symbol != nullptr && model->symbols().name(*f.symbol) == name) return f;
    }
    FAIL("no function " << name);
    throw std::logic_error("unreachable");
  }

  [[nodiscard]] Result<decomp::DecodedFunction> decompile(program::Address entry) {
    const program::Function* f = model->function_at(entry);
    if (f == nullptr) return fail(Errc::NotFound, "no function at " + entry.str());
    std::mutex mutex;
    std::condition_variable cv;
    std::optional<Result<decomp::Decompiled>> done;
    pool->submit(*f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> r) {
      std::lock_guard lock(mutex);
      done = std::move(r);
      cv.notify_all();
    });
    std::unique_lock lock(mutex);
    cv.wait(lock, [&] { return done.has_value(); });
    if (!*done) return std::unexpected(done->error());
    if ((*done)->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, (*done)->error);
    return decomp::decode_function(decomp::Ids(program->profile()), program->addresses(), (*done)->output);
  }

  [[nodiscard]] changeset::Target target() {
    changeset::Target t{*editor, *program, model.get(), {}, {}, {}, {}};
    t.decompile = [this](program::Address a) { return decompile(a); };
    return t;
  }
};

ai::Endpoint mock_endpoint(const test::AiMock& mock) {
  ai::Endpoint e;
  e.base_url = mock.base_url();
  e.model = "mock-model";
  e.backoff = std::chrono::milliseconds(10);
  return e;
}

/// Waits for an action run's end.
struct Finished {
  std::mutex mutex;
  std::condition_variable cv;
  std::optional<Result<ai::ActionResult>> result;
  ai::Usage spent;  ///< what every attempt cost, as the run said at its end
  std::string streamed;

  ai::ActionRun::Done done() {
    return [this](Result<ai::ActionResult> r, const ai::Usage& used) {
      std::lock_guard lock(mutex);
      result = std::move(r);
      spent = used;
      cv.notify_all();
    };
  }
  ai::Client::OnDelta delta() {
    return [this](const ai::ChatDelta& d) {
      std::lock_guard lock(mutex);
      streamed += d.content;
    };
  }
  Result<ai::ActionResult> wait() {
    std::unique_lock lock(mutex);
    cv.wait_for(lock, std::chrono::seconds(30), [&] { return result.has_value(); });
    REQUIRE(result.has_value());
    return std::move(*result);
  }
};

const edit::OverwriteRow kAiRow = edit::OverwritePolicy{}.ai;

}  // namespace

TEST_CASE("a function's context: its C with and without addresses, callers, callees, strings and variables") {
  Hello hello;
  if (!hello.open()) return;
  const program::Function& f = hello.function("corpus_main");
  auto c = hello.decompile(f.entry);
  REQUIRE(c);
  ai::ContextOptions options;
  const json context = ai::function_context(*hello.model, f, &*c, options);
  CHECK(context["program"]["name"] == "hello");
  CHECK(context["program"]["language"] == "x86:LE:64:default");
  CHECK(context["program"]["format"].get<std::string>().find("ELF") != std::string::npos);
  const json& fn = context["function"];
  CHECK(fn["name"] == "corpus_main");
  const std::string entry = program::ghidra_address_string(f.entry);
  CHECK(entry == "00101190");
  CHECK(fn["entry"] == entry);
  CHECK(fn["signature"] == hello.model->signature(f));
  const std::string code = fn["c"];
  CHECK(code.find("puts(\"Hello from the Geryon corpus\");") != std::string::npos);
  CHECK(code.find("if (n < 4)") != std::string::npos);
  // Each line of C after the address it comes from; the declaration's is the entry.
  const std::string addressed = fn["c_with_addresses"];
  CHECK(addressed.find(entry + "  int corpus_main(int n)") != std::string::npos);
  CHECK(addressed.find("  if (n < 4) {") != std::string::npos);
  REQUIRE(fn["parameters"].size() == 1);
  CHECK(fn["parameters"][0]["name"] == "n");
  CHECK(fn["parameters"][0]["type"] == "int");
  bool has_local = false;
  for (const json& v : fn["locals"]) has_local = has_local || v["name"] == "pcVar1";
  CHECK(has_local);
  bool from_main = false;
  for (const json& caller : fn["callers"]) from_main = from_main || caller["name"] == "main";
  CHECK(from_main);
  std::set<std::string> callees;
  for (const json& callee : fn["callees"]) callees.insert(callee["name"]);
  CHECK(callees.contains("puts"));
  CHECK(callees.contains("__printf_chk"));
  bool greeting = false;
  for (const json& s : fn["strings"]) greeting = greeting || s["value"] == "Hello from the Geryon corpus";
  CHECK(greeting);
  CHECK(fn["disassembly"] == "");
  CHECK(fn["truncated"].empty());

  // Limits: what's left out is said.
  options.callees = 1;
  options.disassembly = true;
  options.disassembly_lines = 3;
  const json less = ai::function_context(*hello.model, f, &*c, options);
  CHECK(less["function"]["callees"].size() == 1);
  CHECK(std::ranges::count(less["function"]["disassembly"].get<std::string>(), '\n') == 2);
  CHECK(less["function"]["truncated"] == json::array({std::to_string(callees.size() - 1) + " more callees", "the rest of the disassembly"}));

  // Without a decompile: the variables as stored, and no C.
  const json bare = ai::function_context(*hello.model, f, nullptr, ai::ContextOptions{});
  CHECK(bare["function"]["c"] == "");
  CHECK(bare["function"]["parameters"].size() == 1);
}

TEST_CASE("an action asked in a thread carries what was said before it, in its budget") {
  Hello hello;
  if (!hello.open()) return;
  const program::Function& f = hello.function("corpus_main");
  auto c = hello.decompile(f.entry);
  REQUIRE(c);
  ai::ContextOptions options;
  options.disassembly = true;
  test::TempDir none;
  const ai::Prompts prompts(none.path(), {});
  ai::ActionRequest request;
  request.action = ai::find_action("explain");
  request.prompts = &prompts;
  request.context = ai::function_context(*hello.model, f, &*c, options);
  request.options = options;
  auto alone = ai::action_messages(request);
  REQUIRE(alone);
  CHECK(alone->second.empty());
  int tokens = 0;
  for (const json& m : alone->first) tokens += ai::estimate_tokens(m["content"].get<std::string>()) + 8;
  // After the system prompt, before the action's own message.
  request.history = json::array({{{"role", "user"}, {"content", "What is this program?"}}, {{"role", "assistant"}, {"content", "A greeting, by the look of it."}}});
  auto carried = ai::action_messages(request);
  REQUIRE(carried);
  REQUIRE(carried->first.size() == alone->first.size() + 2);
  CHECK(carried->first[0]["role"] == "system");
  CHECK(carried->first[0] == alone->first[0]);
  CHECK(carried->first[1] == request.history[0]);
  CHECK(carried->first[2] == request.history[1]);
  CHECK(carried->first.back() == alone->first.back());
  CHECK(carried->second.empty());
  // A budget the action fits alone: with what was said before it, the disassembly goes.
  request.options.max_tokens = tokens + 4;
  auto fitted = ai::action_messages(request);
  REQUIRE(fitted);
  CHECK(fitted->second == std::vector<std::string>{"the disassembly"});
  CHECK(fitted->first.size() == carried->first.size());
  request.history = json::array();
  CHECK(ai::action_messages(request)->second.empty());
}

TEST_CASE("Explain's and Vulnerabilities' cards: their shapes, lenient, as Markdown") {
  const ai::ActionSpec* explain = ai::card_action("explain");
  REQUIRE(explain != nullptr);
  CHECK(explain->answer == ai::ActionSpec::Answer::Json);
  CHECK(explain->prompt == "explain_card");
  CHECK(explain->addresses);  // its claims cite lines by their addresses
  CHECK(explain->lenient);
  REQUIRE(ai::card_action("vulnerabilities") != nullptr);
  CHECK(ai::card_action("name") == nullptr);
  CHECK(ai::card_action("summarize") == nullptr);
  // The shapes.
  CHECK(ai::check_shape(*explain, json{{"summary", "Reads a record."}}));
  CHECK_FALSE(ai::check_shape(*explain, json{{"detail", "no sentence"}}));
  const ai::ActionSpec& vulns = *ai::card_action("vulnerabilities");
  CHECK(ai::check_shape(vulns, json{{"findings", json::array({{{"severity", "high"}, {"title", "Out of bounds"}}})}}));
  CHECK(ai::check_shape(vulns, json{{"summary", "Nothing of note."}, {"findings", json::array()}}));
  CHECK_FALSE(ai::check_shape(vulns, json{{"findings", json::array({{{"title", "no severity"}}})}}));
  // As Markdown.
  const json said = {{"summary", "Reads one record [1]."},
                     {"takes", json::array({{{"name", "buf"}, {"what", "packet bytes"}}})},
                     {"returns", json::array({{{"value", "0"}, {"means", "ok"}}})},
                     {"calls", json::array({"malloc", "memcpy"})},
                     {"worth_a_look", "body_len is never checked."},
                     {"detail", "First it checks the magic."},
                     {"citations", json::array({{{"n", 1}, {"at", json::array({"0010119e"})}}})}};
  CHECK(ai::card_markdown("explain", said) ==
        "Reads one record [1].\n\n**Takes:** `buf` packet bytes\n\n**Returns:** `0` ok\n\n**Calls:** `malloc`; `memcpy`\n\n> [!WARNING]\n> body_len is never checked.\n\nFirst it checks the magic.");
  const json found = {{"summary", "One finding."},
                      {"findings", json::array({{{"severity", "high"}, {"title", "Out-of-bounds read"}, {"detail", "body_len isn't checked."}, {"at", json::array({"0010119e", "001011cb"})}}})}};
  CHECK(ai::card_markdown("vulnerabilities", found) == "One finding.\n\n### HIGH: Out-of-bounds read\n\nbody_len isn't checked. (at `0010119e`, `001011cb`)");
}

TEST_CASE("a project's pinned notes: kept in its sidecar, read back, as a prompt's context") {
  test::TempDir d;
  CHECK(ai::read_pinned(d.path()).empty());
  const std::vector<ai::PinnedNote> notes{{"Naming", "snake_case; globals start g_"}, {"", "records start with GRYN"}};
  REQUIRE(ai::keep_pinned(d.path(), notes));
  CHECK(ai::read_pinned(d.path()) == notes);
  CHECK(ai::pinned_context(notes) == json::array({{{"label", "Naming"}, {"text", "snake_case; globals start g_"}}, {{"label", ""}, {"text", "records start with GRYN"}}}));
}

TEST_CASE("a program's triage: its functions, its overview cut to fit, its brief kept and gone stale") {
  Hello hello;
  if (!hello.open()) return;
  const listing::ListingModel& model = *hello.model;
  // Which functions' C goes with it: main first.
  const std::vector<program::Address> chosen = ai::triage_functions(model, 4);
  REQUIRE_FALSE(chosen.empty());
  CHECK(chosen.size() <= 4);
  CHECK(model.symbols().name(*model.function_at(chosen.front())->symbol) == "main");
  // The overview: the program's facts, and the C given.
  const program::Function& f = hello.function("corpus_main");
  auto c = hello.decompile(f.entry);
  REQUIRE(c);
  const json overview = ai::program_overview(model, {{&f, &*c}});
  CHECK(overview["functions"]["count"].get<int>() > 0);
  CHECK_FALSE(overview["functions"]["largest"].empty());
  CHECK_FALSE(overview["imports"].empty());
  REQUIRE(overview["code"].size() == 1);
  CHECK(overview["code"][0]["name"] == "corpus_main");
  CHECK(overview["code"][0]["c"].get<std::string>().find("puts") != std::string::npos);
  // Cut to fit: the C first.
  const auto measure = [](const json& o) -> Result<int> { return ai::estimate_tokens(o.dump()); };
  const int whole = *measure(overview);
  auto cut = ai::fit_overview(overview, whole - 10, measure);
  REQUIRE(cut);
  CHECK((*cut)["code"].empty());
  CHECK((*cut)["truncated"] == json::array({"the C of corpus_main"}));
  CHECK_FALSE(ai::fit_overview(overview, 5, measure));
  // Its prompt renders it.
  test::TempDir none;
  const ai::Prompts prompts(none.path() / "user", {});
  auto messages = prompts.messages(ai::program_triage_action().prompt, overview);
  REQUIRE(messages);
  const std::string asked = (*messages)[1]["content"].get<std::string>();
  CHECK(asked.find("Decompiled C:") != std::string::npos);
  CHECK(asked.find("Imports, by library:") != std::string::npos);
  // Its shape; the brief kept, read back; renamed since.
  CHECK(ai::check_shape(ai::program_triage_action(), json{{"summary", "A greeting."}}));
  CHECK_FALSE(ai::check_shape(ai::program_triage_action(), json{{"traits", json::array()}}));
  CHECK(ai::program_triage_action().lenient);
  ai::Brief brief;
  brief.program = "/projects/hello";
  brief.written = "2026-12-18T12:00:00Z";
  brief.answer = {{"summary", "It greets."}, {"where_to_start", json::array({{{"function", "corpus_main"}, {"role", "greets"}}})}, {"open_questions", json::array({"Who calls it?"})}};
  brief.names = ai::function_names(model);
  REQUIRE(ai::keep_brief(none.path(), brief));
  const std::optional<ai::Brief> back = ai::read_brief(none.path(), "/projects/hello");
  REQUIRE(back);
  CHECK(back->answer == brief.answer);
  CHECK(back->names == brief.names);
  CHECK(ai::renamed_since(*back, ai::function_names(model)) == 0);
  std::map<std::string, std::string> renamed = brief.names;
  renamed.begin()->second = "renamed_one";
  CHECK(ai::renamed_since(*back, renamed) == 1);
  CHECK_FALSE(ai::read_brief(none.path(), "/projects/other"));
  // Edited: who wrote each section is kept with it. An edit kept without them is yours.
  ai::Brief edited = brief;
  edited.model = "m1";
  const std::string written = ai::brief_text(edited);
  CHECK(written == ai::written_text(edited));
  ai::edit_brief(edited, written + "\n\n## Mine\n\nA note.", {.author = "you"}, "2026-12-19T08:00:00Z");
  ai::edit_brief(edited, ai::brief_text(edited) + "\n\n## More\n\nAnother.", {.author = "ai", .model = "m2"}, "2026-12-20T08:00:00Z");
  REQUIRE(ai::keep_brief(none.path(), edited));
  std::optional<ai::Brief> read = ai::read_brief(none.path(), "/projects/hello");
  REQUIRE(read);
  CHECK(read->authors == edited.authors);
  const auto by = [](const ai::Brief& b) {
    std::vector<std::string> out;
    for (const ai::SectionAuthor& a : ai::brief_authors(b)) out.push_back(a.author + " " + a.model + " " + a.date);
    return out;
  };
  const std::string first = "ai m1 2026-12-18";
  CHECK(by(*read) == std::vector<std::string>{first, first, first, "you  2026-12-19", "ai m2 2026-12-20"});
  read->authors.clear();
  CHECK(by(*read) == std::vector<std::string>{first, first, first, "you  2026-12-20", "you  2026-12-20"});
  CHECK(ai::brief_markdown(brief.answer, "hello") == "# What hello does\n\nIt greets.\n\n## Where to start\n\n- `corpus_main`: greets\n\n## Open questions\n\n- Who calls it?");
}

TEST_CASE("what a program reads, from its imports") {
  using ai::Reads;
  CHECK(ai::what_it_reads({}) == Reads::Neither);
  CHECK(ai::what_it_reads({"puts", "__libc_start_main", "readdir"}) == Reads::Neither);
  CHECK(ai::what_it_reads({"printf", "fopen", "fgets"}) == Reads::Files);
  CHECK(ai::what_it_reads({"__isoc99_fscanf"}) == Reads::Files);
  CHECK(ai::what_it_reads({"_ReadFile@20", "CreateFileW"}) == Reads::Files);
  CHECK(ai::what_it_reads({"fopen", "recv"}) == Reads::Network);  // the network first
  CHECK(ai::what_it_reads({"_WSARecv@28"}) == Reads::Network);
  CHECK(ai::what_it_reads({"recv_hook", "openssl"}) == Reads::Neither);
}

TEST_CASE("a prompt fits its budget, leaving out what matters least first") {
  Hello hello;
  if (!hello.open()) return;
  const program::Function& f = hello.function("corpus_main");
  auto c = hello.decompile(f.entry);
  REQUIRE(c);
  ai::ContextOptions options;
  options.disassembly = true;
  test::TempDir none;
  const ai::Prompts prompts(none.path(), {});
  ai::ActionRequest request;
  request.action = ai::find_action("explain");
  request.prompts = &prompts;
  request.context = ai::function_context(*hello.model, f, &*c, options);
  request.options = options;
  auto whole = ai::action_messages(request);
  REQUIRE(whole);
  CHECK(whole->second.empty());
  CHECK(whole->first[1]["content"].get<std::string>().find("Disassembly:") != std::string::npos);
  int tokens = 0;
  for (const json& m : whole->first) tokens += ai::estimate_tokens(m["content"].get<std::string>()) + 8;
  // A budget a little under it: the disassembly goes first.
  request.options.max_tokens = tokens - 20;
  auto fitted = ai::action_messages(request);
  REQUIRE(fitted);
  CHECK(fitted->second == std::vector<std::string>{"the disassembly"});
  CHECK(fitted->first[1]["content"].get<std::string>().find("Disassembly:") == std::string::npos);
  CHECK(fitted->first[1]["content"].get<std::string>().find("(Left out to fit: the disassembly.)") != std::string::npos);
  // A little more than the prompt with no lists at all, less the note of what went (some 40
  // tokens here): the lists go, then the end of the C.
  json bare = request.context;
  for (const char* key : {"callers", "callees", "strings", "locals"}) bare["function"][key] = json::array();
  bare["function"]["disassembly"] = "";
  int without = 0;
  const auto bare_messages = prompts.messages("explain", bare);  // kept: a temporary's * wouldn't outlive the loop before C++23
  REQUIRE(bare_messages);
  for (const json& m : *bare_messages) without += ai::estimate_tokens(m["content"].get<std::string>()) + 8;
  request.options.max_tokens = without + 20;
  auto tight = ai::action_messages(request);
  REQUIRE_MESSAGE(tight.has_value(), (tight ? std::string() : tight.error().message));
  CHECK(tight->second == std::vector<std::string>{"the disassembly", "its callers", "the functions it calls", "the strings it refers to", "its locals' list", "the end of the C"});
  CHECK(tight->first[1]["content"].get<std::string>().find("/* … the rest is left out to fit */") != std::string::npos);
  // Nothing fits in a handful.
  request.options.max_tokens = 10;
  CHECK_FALSE(ai::action_messages(request));
  // A context window and the answer's share, with no budget of its own.
  request.options.max_tokens = 0;
  request.context_window = tokens + options.answer_tokens + 100;
  CHECK(ai::action_messages(request)->second.empty());
  // 16k kept back for the answer by default, but at most half a window that's known: a small
  // model's prompt keeps the rest.
  CHECK(ai::ContextOptions{}.answer_tokens == 16384);
  CHECK(ai::answer_budget(16384, 0) == 16384);
  CHECK(ai::answer_budget(16384, 1'000'000) == 16384);
  CHECK(ai::answer_budget(16384, 8192) == 4096);
}

TEST_CASE("an answer is read into proposals for the function; what doesn't fit it is left out, and what's protected arrives unchecked") {
  Hello hello;
  if (!hello.open()) return;
  const program::Function& f = hello.function("corpus_main");
  auto c = hello.decompile(f.entry);
  REQUIRE(c);
  const ai::ActionSubject subject{hello.model.get(), &f, &*c, {}};

  // Names: corpus_main's name came with the debug information, which the AI row doesn't replace.
  const json names = {{"function", {{"name", "report_size"}, {"confidence", 0.79}, {"reason", "prints a report"}}},
                      {"variables",
                       json::array({{{"old", "pcVar1"}, {"new", "size_word"}, {"confidence", 85}, {"reason", "big or small"}},
                                    {{"old", "nope"}, {"new", "x"}},
                                    {{"old", "n"}, {"new", "not a name"}},
                                    {{"old", "n"}, {"new", "n"}}})}};
  ai::ReadAnswer read = ai::read_answer(*ai::find_action("name"), names, subject, kAiRow);
  REQUIRE(read.proposals.size() == 2);
  const ai::Proposal& fn = read.proposals[0];
  CHECK(fn.kind == "Rename function");
  CHECK(fn.now == "corpus_main");
  CHECK(fn.proposed == "report_size");
  CHECK(fn.confidence == 79);
  CHECK(fn.item.op == "rename");
  CHECK(fn.item.source == changeset::Source::Ai);
  CHECK(fn.about == program::about_name(f.symbol->id));
  CHECK_FALSE(fn.checked);
  CHECK(fn.warning == "replaces an imported name");
  const ai::Proposal& var = read.proposals[1];
  CHECK(var.kind == "Rename variable");
  CHECK(var.item.op == "high_rename");
  CHECK(var.where == "corpus_main: pcVar1");
  CHECK(var.confidence == 85);
  CHECK(var.checked);
  CHECK(var.about.starts_with("var:"));
  CHECK(read.dropped.size() == 2);

  // Types, comments and a structure.
  const json types = {{"return_type", {{"type", "long"}, {"reason", "wide"}}}, {"variables", json::array({{{"name", "n"}, {"type", "unsigned int"}}})}};
  read = ai::read_answer(*ai::find_action("retype"), types, subject, kAiRow);
  REQUIRE(read.proposals.size() == 2);
  CHECK(read.proposals[0].kind == "Set return type");
  CHECK(read.proposals[0].proposed == "long corpus_main(int n)");
  CHECK(read.proposals[1].item.op == "high_retype");
  CHECK(read.proposals[1].now == "int");

  program::Address cmp = f.entry;
  cmp.offset += 0x13;  // the CMP of `if (n < 4)`
  const std::string inside = program::ghidra_address_string(cmp);
  const json comments = {{"comments",
                          json::array({{{"address", "0x" + inside}, {"kind", "pre"}, {"text", "Under 4 counts as small"}, {"confidence", 0.61}},
                                       {{"address", "00000010"}, {"kind", "eol"}, {"text", "outside"}},
                                       {{"address", inside}, {"kind", "sideways"}, {"text", "x"}}})}};
  read = ai::read_answer(*ai::find_action("comment"), comments, subject, kAiRow);
  REQUIRE(read.proposals.size() == 1);
  CHECK(read.proposals[0].kind == "Pre-comment");
  CHECK(read.proposals[0].where == inside);
  CHECK(read.proposals[0].about == "comment:pre");
  CHECK(read.dropped.size() == 2);

  ai::ActionSubject on_variable = subject;
  on_variable.target = "pcVar1";
  CHECK(ai::target_context(on_variable)["name"] == "pcVar1");
  const json structure = {{"name", "size_label"},
                          {"size", 16},
                          {"fields", json::array({{{"offset", 8}, {"name", "count"}, {"type", "int"}}, {{"offset", 0}, {"name", "text"}, {"type", "char *"}}})},
                          {"confidence", 0.4}};
  read = ai::read_answer(*ai::find_action("struct"), structure, on_variable, kAiRow);
  REQUIRE(read.proposals.size() == 1);
  CHECK(read.proposals[0].before.size() == 1);
  CHECK(read.proposals[0].before[0].op == "type_define");
  CHECK(read.proposals[0].proposed == "struct size_label { char * text; int count; } *");

  // Suggest Tags: a function_tag item for each new tag; repeats and blanks go.
  const json tags = {{"tags", json::array({{{"tag", "REPORT"}, {"confidence", 0.7}, {"reason", "prints sizes"}}, {{"tag", "REPORT"}}, {{"tag", "  "}}})}};
  read = ai::read_answer(*ai::find_action("tags"), tags, subject, kAiRow);
  REQUIRE(read.proposals.size() == 1);
  CHECK(read.proposals[0].kind == "Add tag");
  CHECK(read.proposals[0].item.op == "function_tag");
  CHECK(read.proposals[0].proposed == "REPORT");
  CHECK(read.dropped.size() == 1);
  // The prompt has the program's tags in it.
  const json context = ai::function_context(*hello.model, f, &*c, {});
  CHECK(context["function"]["program_tags"].is_array());
  CHECK(ai::check_shape(*ai::find_action("tags"), tags));
  CHECK_FALSE(ai::check_shape(*ai::find_action("tags"), json{{"tags", json::array({json::object()})}}));
}

TEST_CASE("accepted proposals apply with their records: AI, reviewed or not, until someone changes them") {
  Hello hello;
  if (!hello.open()) return;
  const program::Function& f = hello.function("corpus_main");
  auto c = hello.decompile(f.entry);
  REQUIRE(c);
  const std::int64_t symbol = f.symbol->id;
  const program::Address entry = f.entry;
  const ai::ActionSubject subject{hello.model.get(), &f, &*c, {}};
  const json names = {{"function", {{"name", "report_size"}, {"confidence", 0.79}, {"reason", "prints a report"}}},
                      {"variables", json::array({{{"old", "pcVar1"}, {"new", "size_word"}, {"confidence", 0.85}}})}};
  ai::ReadAnswer read = ai::read_answer(*ai::find_action("name"), names, subject, kAiRow);
  REQUIRE(read.proposals.size() == 2);
  const ai::RunInfo run{"run-1", "mock-model", "local", "built-in", "2026-11-16T20:00:00Z"};
  changeset::ChangeSet accepted = ai::proposals_changeset({&read.proposals[0], &read.proposals[1]}, run, false, "AI: name corpus_main");
  CHECK(accepted.items.size() == 4);
  changeset::Target target = hello.target();
  auto applied = changeset::apply(target, accepted);
  REQUIRE_MESSAGE(applied.has_value(), (applied ? std::string() : applied.error().message));
  // The function's name, and its record.
  const program::Symbol* s = hello.model->symbols().find(symbol);
  REQUIRE(s != nullptr);
  CHECK(hello.model->symbols().name(*s) == "report_size");
  CHECK(hello.model->symbols().provenance(*s) == program::Provenance::AiUnreviewed);
  const program::ProvenanceRecord* r = hello.model->provenance_records().find(entry, program::about_name(symbol));
  REQUIRE(r != nullptr);
  CHECK(r->run == "run-1");
  CHECK(r->previous == "corpus_main");
  CHECK(r->confidence == 79);
  // The variable's, by its storage, as the decompile now names it.
  auto again = hello.decompile(entry);
  REQUIRE(again);
  CHECK(decomp::c_text(again->lines).find("size_word") != std::string::npos);
  CHECK(listing::recorded_provenance(*hello.model, entry, read.proposals[1].about) == program::Provenance::AiUnreviewed);

  // Accepted in review afterwards: reviewed.
  auto reviewed = changeset::apply(target, ai::review_changeset(*hello.model, {{entry, program::about_name(symbol)}, {entry, read.proposals[1].about}}, true, {}, "Mark reviewed"));
  REQUIRE(reviewed);
  CHECK(hello.model->symbols().provenance(*s) == program::Provenance::AiReviewed);
  CHECK(listing::recorded_provenance(*hello.model, entry, read.proposals[1].about) == program::Provenance::AiReviewed);
  // Revert: the variable's name back, the record gone.
  auto reverted = changeset::apply(target, ai::revert_changeset(*hello.model, {{entry, read.proposals[1].about}}, "Revert"));
  REQUIRE_MESSAGE(reverted.has_value(), (reverted ? std::string() : reverted.error().message));
  CHECK_FALSE(listing::recorded_provenance(*hello.model, entry, "var:@size_word"));
  CHECK(std::ranges::any_of(hello.model->function_at(entry)->locals, [](const program::Variable& v) { return v.name == "pcVar1"; }));
  REQUIRE(hello.editor->undo());
  hello.model->apply(hello.editor->changes());
  CHECK(listing::recorded_provenance(*hello.model, entry, "var:@size_word") == program::Provenance::AiReviewed);
  // The function's name back as it was: with the source it had (the debug information's).
  CHECK(hello.model->provenance_records().find(entry, program::about_name(symbol))->previous_source == "imported");
  auto named_back = changeset::apply(target, ai::revert_changeset(*hello.model, {{entry, program::about_name(symbol)}}, "Revert"));
  REQUIRE_MESSAGE(named_back.has_value(), (named_back ? std::string() : named_back.error().message));
  CHECK(hello.model->symbols().name(*s) == "corpus_main");
  CHECK(hello.model->symbols().provenance(*s) == program::Provenance::Imported);
  REQUIRE(hello.editor->undo());
  hello.model->apply(hello.editor->changes());
  // Mark as mine: a person's.
  auto mine = changeset::apply(target, ai::review_changeset(*hello.model, {{entry, program::about_name(symbol)}}, false, {}, "Mark as mine"));
  REQUIRE(mine);
  CHECK(hello.model->symbols().provenance(*s) == program::Provenance::Human);
  CHECK(hello.model->provenance_records().find(entry, program::about_name(symbol)) == nullptr);

  // A structure: its type, then the variable pointing to it.
  ai::ActionSubject on_variable{hello.model.get(), hello.model->function_at(entry), &*again, "size_word"};
  const json structure = {{"name", "size_label"}, {"fields", json::array({{{"offset", 0}, {"name", "text"}, {"type", "char"}}})}};
  read = ai::read_answer(*ai::find_action("struct"), structure, on_variable, kAiRow);
  REQUIRE(read.proposals.size() == 1);
  auto defined = changeset::apply(target, ai::proposals_changeset({&read.proposals[0]}, run, true, "AI: a structure"));
  REQUIRE_MESSAGE(defined.has_value(), (defined ? std::string() : defined.error().message));
  auto third = hello.decompile(entry);
  REQUIRE(third);
  CHECK(decomp::c_text(third->lines).find("size_label *size_word") != std::string::npos);
  CHECK(listing::recorded_provenance(*hello.model, entry, read.proposals[0].about) == program::Provenance::AiReviewed);
}

TEST_CASE("an agent's writes become proposals, an item each, judged by the overwrite policy as an action's are") {
  Hello hello;
  if (!hello.open()) return;
  const program::Function& f = hello.function("corpus_main");
  const program::Address entry = f.entry;
  const std::string at = program::ghidra_address_string(entry);
  program::Address cmp = entry;
  cmp.offset += 0x2e;
  const auto item = [](std::string op, std::vector<std::pair<std::string, std::string>> fields) {
    changeset::Item i;
    i.op = std::move(op);
    for (auto& [name, value] : fields) i.fields.emplace_back(std::move(name), changeset::Value::text(std::move(value)));
    return i;
  };
  changeset::ChangeSet written;
  written.items = {item("rename", {{"address", at}, {"name", "corpus_main"}, {"new_name", "report_size"}}),
                   item("high_rename", {{"entry", at}, {"name", "pcVar1"}, {"new_name", "size_word"}}),
                   item("comment", {{"address", program::ghidra_address_string(cmp)}, {"kind", "PRE"}, {"text", "Under 4 counts as small"}}),
                   item("type_define", {{"kind", "struct"}, {"path", "/size_label"}}),
                   item("function_tag", {{"entry", at}, {"tag", "REPORT"}}),
                   item("comment", {{"address", "nowhere"}, {"kind", "EOL"}, {"text", "lost"}}),
                   item("function_return", {{"entry", at}, {"type", "char *"}})};
  written.items[4].fields.emplace_back("on", changeset::Value::boolean(true));
  ai::ReadAnswer read = ai::proposals_from_changeset(written, *hello.model, kAiRow);
  REQUIRE(read.proposals.size() == 6);
  // What it returns, as the function would read then.
  CHECK(read.proposals[5].kind == "Set return type");
  CHECK(read.proposals[5].now == "int corpus_main(int n)");
  CHECK(read.proposals[5].proposed == "char *corpus_main(int n)");
  CHECK(read.proposals[5].about == "signature");
  read.proposals.pop_back();
  REQUIRE(read.dropped.size() == 1);
  CHECK(read.dropped[0].find("nowhere") != std::string::npos);
  // The function's name came with its debug information, which the AI row protects.
  const ai::Proposal& renamed = read.proposals[0];
  CHECK(renamed.kind == "Rename function");
  CHECK(renamed.about == program::about_name(f.symbol->id));
  CHECK(renamed.now == "corpus_main");
  CHECK_FALSE(renamed.checked);
  CHECK(renamed.warning.find("imported") != std::string::npos);
  const ai::Proposal& variable = read.proposals[1];
  CHECK(variable.kind == "Rename variable");
  CHECK(variable.where == "corpus_main: pcVar1");
  CHECK(variable.about == "var:@size_word");
  CHECK(variable.checked);
  const ai::Proposal& comment = read.proposals[2];
  CHECK(comment.kind == "Pre-comment");
  CHECK(comment.at == cmp);
  CHECK(comment.about == program::about_comment("pre"));
  CHECK(comment.item.source == changeset::Source::Ai);
  CHECK(read.proposals[3].kind == "Define type");
  CHECK(read.proposals[3].where == "/size_label");
  CHECK_FALSE(read.proposals[3].at.valid());
  CHECK(read.proposals[3].about.empty());
  CHECK(read.proposals[3].proposed == "struct size_label");
  CHECK(read.proposals[4].kind == "Add tag");
  CHECK(read.proposals[4].where == "corpus_main");
  CHECK(read.proposals[4].proposed == "REPORT");
  CHECK(read.proposals[4].at == entry);
  CHECK(read.proposals[4].about.empty());

  // Those accepted apply with their records; one with nothing to record about, without one.
  const ai::RunInfo run{"run-agent", "mock-model", "local", "built-in", "2026-11-16T20:00:00Z"};
  const changeset::ChangeSet accepted = ai::proposals_changeset({&read.proposals[1], &read.proposals[2], &read.proposals[4]}, run, true, "AI: chat");
  CHECK(std::ranges::count(accepted.items, std::string("provenance_set"), &changeset::Item::op) == 2);
  changeset::Target target = hello.target();
  auto applied = changeset::apply(target, accepted);
  REQUIRE_MESSAGE(applied.has_value(), (applied ? std::string() : applied.error().message));
  CHECK(listing::recorded_provenance(*hello.model, entry, "var:@size_word") == program::Provenance::AiReviewed);
  CHECK(hello.model->comment_at(cmp, 1) == "Under 4 counts as small");
  CHECK(listing::recorded_provenance(*hello.model, cmp, program::about_comment("pre")) == program::Provenance::AiReviewed);
  CHECK(hello.model->provenance_records().find(entry, *listing::resolve_about(*hello.model, entry, "var:@size_word"))->run == "run-agent");
}

TEST_CASE("an agent's tags, bookmarks, structures, data and bytes are proposed in words, not as their records") {
  Hello hello;
  if (!hello.open()) return;
  using changeset::Value;
  const program::Address entry = hello.function("corpus_main").entry;
  const std::string at = program::ghidra_address_string(entry);
  const auto item = [](std::string op, std::vector<std::pair<std::string, Value>> fields) {
    changeset::Item i;
    i.op = std::move(op);
    i.fields = std::move(fields);
    return i;
  };
  const auto member = [](const char* type, const char* name) { return Value::object({{"type", Value::text(type)}, {"name", Value::text(name)}}); };
  changeset::ChangeSet written;
  written.items = {item("function_tag", {{"entry", Value::text(at)}, {"tag", Value::text("parser")}, {"on", Value::boolean(false)}}),
                   item("bookmark", {{"address", Value::text(at)}, {"type", Value::text("Note")}, {"category", Value::text("AI")}, {"comment", Value::text("Start here")}}),
                   item("type_define", {{"kind", Value::text("struct")}, {"path", Value::text("/net/header")}, {"members", Value::list({member("uint", "len"), member("char *", "name")})}}),
                   item("create_data", {{"address", Value::text(at)}, {"type", Value::text("/net/header")}}),
                   item("patch", {{"address", Value::text(at)}, {"hex", Value::bytes({0x90, 0xc3})}})};
  const ai::ReadAnswer read = ai::proposals_from_changeset(written, *hello.model, kAiRow);
  REQUIRE(read.proposals.size() == 5);
  const auto says = [&](std::size_t i, const char* kind, const std::string& where, const std::string& now, const std::string& proposed) {
    CAPTURE(i);
    CHECK(read.proposals[i].kind == kind);
    CHECK(read.proposals[i].where == where);
    CHECK(read.proposals[i].now == now);
    CHECK(read.proposals[i].proposed == proposed);
  };
  says(0, "Remove tag", "corpus_main", "parser", "");
  says(1, "Add bookmark", at, "", "Start here");
  says(2, "Define type", "/net/header", "", "struct header { uint len; char *name; }");
  says(3, "Apply type", at, "", "header");
  says(4, "Patch bytes", at, changeset::to_hex(hello.model->bytes(entry, 2)), "90c3");
}

TEST_CASE("a function's cross references count and list its thunks, which follow it as functions change") {
  Hello hello;
  if (!hello.open()) return;
  const program::Address main = hello.function("corpus_main").entry;
  // Two functions that aren't thunks, the later one made a thunk first.
  std::vector<program::Address> plain;
  for (const program::Function& f : hello.model->functions().all()) {
    if (f.entry != main && !f.thunked && !f.external) plain.push_back(f.entry);
  }
  REQUIRE(plain.size() >= 2);
  const program::Address first = plain.front(), last = plain.back();
  // The XRef Header's count, and the addresses the XRef field shows as thunks ("(T)").
  const auto header = [&] {
    auto layout = hello.model->layout(main, false);
    REQUIRE(layout);
    for (const listing::Field& f : layout->fields) {
      if (f.name == "XRef Header") return f.text();
    }
    return std::string();
  };
  const auto thunks = [&] {
    std::vector<program::Address> out;
    auto layout = hello.model->layout(main, false);
    REQUIRE(layout);
    for (const listing::Field& f : layout->fields) {
      if (f.name != "XRef") continue;
      for (const listing::Element& e : f.elements) {
        for (std::size_t i = 0; i + 1 < e.runs.size(); ++i) {
          if (e.runs[i].link.valid() && e.runs[i + 1].text == "(T)") out.push_back(e.runs[i].link);
        }
      }
    }
    return out;
  };
  const auto count = [](const std::string& text) {
    const auto open = text.find('['), end = text.find_first_of(",]", open);
    return open == std::string::npos ? 0 : std::stoi(text.substr(open + 1, end - open - 1));
  };
  const int before = count(header());
  CHECK(thunks().empty());
  const auto make_thunk = [&](program::Address entry) {
    changeset::Item i;
    i.op = "function_thunk";
    i.fields.emplace_back("entry", changeset::Value::text(program::ghidra_address_string(entry)));
    i.fields.emplace_back("to", changeset::Value::text(program::ghidra_address_string(main)));
    changeset::ChangeSet set;
    set.items = {std::move(i)};
    changeset::Target target = hello.target();
    auto applied = changeset::apply(target, set);
    REQUIRE_MESSAGE(applied.has_value(), (applied ? std::string() : applied.error().message));
  };
  make_thunk(last);
  make_thunk(first);
  CHECK(count(header()) == before + 2);
  CHECK(thunks() == std::vector<program::Address>{first, last});
  // One stops being a thunk: it's gone from both.
  REQUIRE(hello.editor->undo());
  hello.model->apply(hello.editor->changes());
  CHECK(count(header()) == before + 1);
  CHECK(thunks() == std::vector<program::Address>{last});
}

TEST_CASE("a thunk's signature is judged by its thunked function's source, as getSignatureSource answers") {
  Hello hello;
  if (!hello.open()) return;
  const program::Function& main = hello.function("corpus_main");
  const program::FunctionManager& functions = hello.model->functions();
  REQUIRE(functions.signature_source(main) == hello.model->symbols().imported_source);
  // A function whose own signature is DEFAULT, made a thunk of corpus_main.
  const program::Function* plain = nullptr;
  for (const program::Function& f : functions.all()) {
    if (&f != &main && !f.thunked && !f.external && f.signature_source() == hello.model->symbols().default_source) plain = &f;
  }
  REQUIRE(plain != nullptr);
  const program::Address entry = plain->entry;
  const auto item = [](std::string op, std::vector<std::pair<std::string, std::string>> fields) {
    changeset::Item i;
    i.op = std::move(op);
    for (auto& [name, value] : fields) i.fields.emplace_back(std::move(name), changeset::Value::text(std::move(value)));
    return i;
  };
  changeset::ChangeSet thunk;
  thunk.items = {item("function_thunk", {{"entry", program::ghidra_address_string(entry)}, {"to", program::ghidra_address_string(main.entry)}})};
  changeset::Target target = hello.target();
  auto applied = changeset::apply(target, thunk);
  REQUIRE_MESSAGE(applied.has_value(), (applied ? std::string() : applied.error().message));
  const program::Function* now = hello.model->function_at(entry);
  REQUIRE(now != nullptr);
  REQUIRE(now->thunked);
  CHECK(now->signature_source() == hello.model->symbols().default_source);
  // Its signature is corpus_main's, which the AI row protects.
  changeset::ChangeSet written;
  written.items = {item("signature", {{"entry", program::ghidra_address_string(entry)}, {"text", "int report(void)"}})};
  const ai::ReadAnswer read = ai::proposals_from_changeset(written, *hello.model, kAiRow);
  REQUIRE(read.proposals.size() == 1);
  CHECK(read.proposals[0].kind == "Set signature");
  CHECK_FALSE(read.proposals[0].checked);
  CHECK(read.proposals[0].warning.find("imported") != std::string::npos);
}

TEST_CASE("an action runs against the endpoint: text streams, and a proposals answer not of its shape is asked for once more") {
  test::AiMock mock;
  auto client = std::make_shared<ai::Client>(mock_endpoint(mock));
  test::TempDir none;
  const ai::Prompts prompts(none.path(), {});
  const json context = {{"program", {{"name", "hello"}, {"language", "x86:LE:64:default"}}},
                        {"function", {{"name", "corpus_main"}, {"entry", "00101190"}, {"signature", "int corpus_main(int n)"}, {"c", "int corpus_main(int n) { return 0; }"}}}};

  // Explain: text, streamed.
  mock.answer(json::array({{{"content", "It prints a greeting, then n."}}}));
  ai::ActionRequest explain;
  explain.action = ai::find_action("explain");
  explain.prompts = &prompts;
  explain.context = context;
  Finished first;
  auto run = ai::ActionRun::start(client, explain, first.delta(), first.done());
  auto said = first.wait();
  REQUIRE(said);
  CHECK(said->text == "It prints a greeting, then n.");
  CHECK(first.streamed == said->text);
  CHECK(said->attempts == 1);
  CHECK(said->messages.size() == 2);
  json asked = mock.requests().back()["body"];
  CHECK(asked["messages"][0]["role"] == "system");
  CHECK(asked["messages"][1]["content"].get<std::string>().find("Function corpus_main at 00101190") != std::string::npos);
  CHECK_FALSE(asked.contains("response_format"));

  // Name, with a server that keeps to a schema: asked with it. The first answer isn't JSON of
  // the shape, so it's asked again, told why.
  mock.answer(json::array({{{"content", "Sure! Here are some names."}},
                           {{"content", "```json\n{\"function\": null, \"variables\": [{\"old\": \"pcVar1\", \"new\": \"size_word\"}]}\n```"}}}));
  ai::ActionRequest name = explain;
  name.action = ai::find_action("name");
  name.capabilities.json_schema = true;
  Finished second;
  run = ai::ActionRun::start(client, name, second.delta(), second.done());
  auto proposed = second.wait();
  REQUIRE_MESSAGE(proposed.has_value(), (proposed ? std::string() : proposed.error().message));
  CHECK(proposed->attempts == 2);
  CHECK(proposed->answer["variables"][0]["new"] == "size_word");
  const json requests = mock.requests();
  const json retry = requests.back()["body"];
  CHECK(retry["response_format"]["type"] == "json_schema");
  CHECK(retry["response_format"]["json_schema"]["name"] == "name");
  REQUIRE(retry["messages"].size() == 4);
  CHECK(retry["messages"][2]["role"] == "assistant");
  CHECK(retry["messages"][3]["content"].get<std::string>().find("isn't JSON of the shape asked for") != std::string::npos);

  // Twice wrong is an error, which still cost both answers' tokens (the OpenRouter run's find:
  // a batch's budget saw $0 for a function that failed).
  mock.answer(json::array({{{"content", "no"}, {"prompt_tokens", 100}, {"completion_tokens", 7}},
                           {{"content", "{\"variables\": 3}"}, {"prompt_tokens", 120}, {"completion_tokens", 9}}}));
  Finished third;
  run = ai::ActionRun::start(client, name, third.delta(), third.done());
  auto wrong = third.wait();
  REQUIRE_FALSE(wrong);
  CHECK(wrong.error().message.find("\"variables\" isn't a list") != std::string::npos);
  CHECK(third.spent.prompt_tokens == 220);
  CHECK(third.spent.completion_tokens == 16);

  // Cut off at the answer's limit, the reasoning taking it: an error saying so, not asked again
  // (it would end the same way). Qwen 3.7 Flash on OpenRouter did this to every function.
  const std::size_t asked_before = mock.requests().size();
  mock.answer(json::array({{{"content", "{\"function\": null, \"variables\": ["}, {"reasoning", "Let me think about every variable at length..."},
                            {"finish_reason", "length"}, {"prompt_tokens", 500}, {"completion_tokens", 2048}}}));
  name.options.answer_tokens = 2048;
  Finished cut;
  run = ai::ActionRun::start(client, name, cut.delta(), cut.done());
  auto cut_off = cut.wait();
  REQUIRE_FALSE(cut_off);
  CHECK(cut_off.error().message == "the answer was cut off at its limit of 2048 tokens (ai.context.answer_tokens) before its JSON was whole, the model's reasoning taking most of them");
  CHECK(mock.requests().size() == asked_before + 1);
  CHECK(cut.spent.completion_tokens == 2048);

  // A card's answer is asked for once more too, told why; wrapped in an object of its own, it's
  // what's inside. Wrong twice, its words are kept as they came.
  ai::ActionRequest card = explain;
  card.action = ai::card_action("explain");
  const std::size_t before_card = mock.requests().size();
  mock.answer(json::array({{{"content", "It prints a greeting."}}, {{"content", R"({"explanation": {"summary": "It prints a greeting."}})"}}}));
  Finished again;
  run = ai::ActionRun::start(client, card, again.delta(), again.done());
  auto carded = again.wait();
  REQUIRE(carded);
  CHECK(carded->attempts == 2);
  CHECK(carded->answer == json{{"summary", "It prints a greeting."}});
  CHECK(mock.requests().size() == before_card + 2);
  mock.answer(json::array({{{"content", "{oh"}}, {{"content", "It prints { a greeting."}}}));
  Finished words;
  run = ai::ActionRun::start(client, card, words.delta(), words.done());
  auto kept = words.wait();
  REQUIRE(kept);
  CHECK(kept->attempts == 2);
  CHECK(kept->answer.is_null());
  CHECK(kept->text == "It prints { a greeting.");

  // What's asked for is 16k by default, at most half a context window that's known.
  mock.answer(json::array({{{"content", "Short."}}}));
  ai::ActionRequest roomy = explain;
  CHECK(roomy.options.answer_tokens == 16384);
  Finished fifth;
  run = ai::ActionRun::start(client, roomy, fifth.delta(), fifth.done());
  REQUIRE(fifth.wait());
  CHECK(mock.requests().back()["body"]["max_tokens"] == 16384);
  mock.answer(json::array({{{"content", "Short."}}}));
  ai::ActionRequest small = explain;
  small.context_window = 8192;
  Finished sixth;
  run = ai::ActionRun::start(client, small, sixth.delta(), sixth.done());
  REQUIRE(sixth.wait());
  CHECK(mock.requests().back()["body"]["max_tokens"] == 4096);

  // Stopped: canceled.
  mock.configure({{"delay", 0.2}, {"chunk", 1}});
  mock.answer(json::array({{{"content", "A long answer that takes its time to stream in."}}}));
  Finished fourth;
  run = ai::ActionRun::start(client, explain, fourth.delta(), fourth.done());
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  run->cancel();
  auto stopped = fourth.wait();
  REQUIRE_FALSE(stopped);
  CHECK(stopped.error().code == Errc::Canceled);
}

TEST_CASE("an answer's JSON is found in what the model said, and checked against its action's shape") {
  CHECK(*ai::answer_json(R"({"a": 1})") == json{{"a", 1}});
  CHECK(*ai::answer_json("Here you go:\n```json\n{\"a\": {\"b\": \"}\"}}\n```\nThanks.") == json{{"a", {{"b", "}"}}}});
  CHECK_FALSE(ai::answer_json("no JSON here"));
  CHECK_FALSE(ai::answer_json("{\"a\": "));
  // What models do around and inside it: braces in the words before it, a fence that says it's
  // JSON after another object, backslashes that start no escape, a raw line break in a string,
  // a comma too many.
  const auto found = [](const char* text) { return ai::answer_json(text).value_or(json("not found")); };
  CHECK(found("main() { return 0; } is short.\n{\"summary\": \"It greets.\"}") == json{{"summary", "It greets."}});
  CHECK(found("The shape is {\"summary\": \"…\"}.\n```json\n{\"summary\": \"It greets.\"}\n```") == json{{"summary", "It greets."}});
  CHECK(found(R"({"summary": "Reads C:\Program Files and \x1b[0m", "n": "\u0041"})") == json{{"summary", "Reads C:\\Program Files and \\x1b[0m"}, {"n", "A"}});
  CHECK(found("{\"summary\": \"One\ntwo\"}") == json{{"summary", "One\ntwo"}});
  CHECK(found(R"({"summary": "Two, and a list: [1, ]", "traits": ["a", "b",], })") == json{{"summary", "Two, and a list: [1, ]"}, {"traits", {"a", "b"}}});
  const ai::ActionSpec& name = *ai::find_action("name");
  CHECK(ai::check_shape(name, {{"variables", json::array()}}));
  CHECK_FALSE(ai::check_shape(name, json::array()));
  CHECK_FALSE(ai::check_shape(name, {{"variables", json::array({{{"old", "a"}}})}}));
  CHECK(ai::check_shape(*ai::find_action("struct"), {{"name", "s"}, {"fields", json::array()}}));
  CHECK_FALSE(ai::check_shape(*ai::find_action("struct"), {{"fields", json::array()}}));
  // Every action has a prompt that's built in.
  test::TempDir none;
  const ai::Prompts prompts(none.path(), {});
  for (const ai::ActionSpec& a : ai::actions()) {
    CAPTURE(a.id);
    CHECK(prompts.find(a.prompt) != nullptr);
    CHECK((a.answer == ai::ActionSpec::Answer::Proposals) == a.schema.is_object());
  }
  // An action renamed is still found by the id it had.
  REQUIRE(ai::find_action("summarize") != nullptr);
  CHECK(ai::find_action("summarise") == ai::find_action("summarize"));
}

namespace {

/// Tools a test answers itself: decompile reads, rename writes.
struct FakeTools : ai::ToolHost {
  std::vector<std::pair<std::string, json>> called;
  std::vector<std::string> sessions;
  bool writes = false;
  Result<json> tools() override {
    json decompile = {{"name", "decompile"}, {"description", "A function decompiled."}, {"writes", false}};
    decompile["parameters"] = json::parse(R"({"type": "object", "properties": {"function": {"type": "string"}}, "required": ["function"]})");
    json rename = {{"name", "rename"}, {"description", "Renames."}, {"writes", true}};
    rename["parameters"] = json::parse(R"({"type": "object", "properties": {}})");
    return json::array({decompile, rename});
  }
  Result<void> begin(const std::string& session, const std::string&, bool w) override {
    sessions.push_back(session);
    writes = w;
    return {};
  }
  Result<json> call(const std::string&, const std::string& name, const json& arguments) override {
    called.emplace_back(name, arguments);
    if (name == "decompile") return json{{"result", {{"c", "int main(void) { return 0; }"}}}};
    if (name == "rename" && writes) return json{{"result", "renamed"}};
    return json{{"error", "no such tool here"}};
  }
  Result<std::string> end(const std::string&) override { return writes && !called.empty() ? std::string(R"({"changeset": 1, "items": []})") : std::string(); }
};

struct AgentDone {
  std::mutex mutex;
  std::condition_variable cv;
  std::optional<Result<ai::AgentResult>> result;
  std::vector<ai::AgentEvent> events;
  ai::AgentRun::OnEvent on_event() {
    return [this](const ai::AgentEvent& e) {
      std::lock_guard lock(mutex);
      events.push_back(e);
    };
  }
  ai::AgentRun::Done done() {
    return [this](Result<ai::AgentResult> r) {
      std::lock_guard lock(mutex);
      result = std::move(r);
      cv.notify_all();
    };
  }
  Result<ai::AgentResult> wait() {
    std::unique_lock lock(mutex);
    cv.wait_for(lock, std::chrono::seconds(30), [&] { return result.has_value(); });
    REQUIRE(result.has_value());
    return std::move(*result);
  }
};

const json kAsk = json::array({{{"role", "system"}, {"content", "You help."}}, {{"role", "user"}, {"content", "What does main do?"}}});

}  // namespace

TEST_CASE("the agent calls tools the endpoint parses, tells the model what they gave, and answers") {
  test::AiMock mock;
  auto client = std::make_shared<ai::Client>(mock_endpoint(mock));
  auto tools = std::make_shared<FakeTools>();
  ai::Capabilities caps;
  caps.tools = true;
  mock.answer(json::array({{{"content", ""}, {"tool_calls", json::array({{{"name", "decompile"}, {"arguments", R"({"function": "main"})"}}})}},
                           {{"content", "main returns 0."}}}));
  AgentDone done;
  auto run = ai::AgentRun::start(client, tools, kAsk, caps, ai::AgentOptions{}, "s1", "AI agent", done.on_event(), done.done());
  auto r = done.wait();
  REQUIRE_MESSAGE(r.has_value(), (r ? std::string() : r.error().message));
  CHECK(r->answer == "main returns 0.");
  CHECK(r->steps == 1);
  CHECK(r->changes.empty());
  REQUIRE(tools->called.size() == 1);
  CHECK(tools->called[0] == std::pair<std::string, json>{"decompile", {{"function", "main"}}});
  CHECK_FALSE(tools->writes);
  // Without Agent, the write tool isn't offered; the second chat has the tool's result.
  const json requests = mock.requests();
  REQUIRE(requests.size() == 2);
  const json offered = requests[0]["body"]["tools"];
  REQUIRE(offered.size() == 1);
  CHECK(offered[0]["function"]["name"] == "decompile");
  const json second = requests[1]["body"]["messages"];
  CHECK(second[2]["role"] == "assistant");
  CHECK(second[2]["tool_calls"][0]["function"]["name"] == "decompile");
  CHECK(second[3]["role"] == "tool");
  CHECK(second[3]["content"].get<std::string>().find("return 0") != std::string::npos);
  CHECK(r->messages.back() == json{{"role", "assistant"}, {"content", "main returns 0."}});
  // The chat saw the call and its result, and the answer as it came.
  std::string streamed;
  bool saw_call = false, saw_result = false;
  for (const auto& e : done.events) {
    if (e.kind == ai::AgentEvent::Kind::Text) streamed += e.text;
    saw_call = saw_call || (e.kind == ai::AgentEvent::Kind::ToolCall && e.text == "decompile");
    saw_result = saw_result || (e.kind == ai::AgentEvent::Kind::ToolResult && e.result.contains("result"));
  }
  CHECK(streamed == "main returns 0.");
  CHECK(saw_call);
  CHECK(saw_result);
}

TEST_CASE("without a tool parser, tools are a prompted JSON protocol; Agent offers the write tools, and the run's writes come back") {
  test::AiMock mock;
  mock.configure({{"tool_parser", false}});
  auto client = std::make_shared<ai::Client>(mock_endpoint(mock));
  auto tools = std::make_shared<FakeTools>();
  mock.answer(json::array({{{"content", R"({"tool": "rename", "arguments": {"target": "main", "new_name": "start"}})"}}, {{"content", "Renamed it."}}}));
  ai::AgentOptions options;
  options.writes = true;
  AgentDone done;
  auto run = ai::AgentRun::start(client, tools, kAsk, ai::Capabilities{}, options, "s2", "AI agent", done.on_event(), done.done());
  auto r = done.wait();
  REQUIRE_MESSAGE(r.has_value(), (r ? std::string() : r.error().message));
  CHECK(r->answer == "Renamed it.");
  CHECK(tools->writes);
  REQUIRE(tools->called.size() == 1);
  CHECK(tools->called[0].first == "rename");
  CHECK(r->changes == R"({"changeset": 1, "items": []})");
  const json requests = mock.requests();
  REQUIRE(requests.size() == 2);
  CHECK_FALSE(requests[0]["body"].contains("tools"));
  // One system message, the protocol's added to it, with both tools.
  const std::string system = requests[0]["body"]["messages"][0]["content"];
  CHECK(system.starts_with("You help."));
  CHECK(system.find("- rename: Renames.") != std::string::npos);
  CHECK(requests[0]["body"]["messages"][1]["role"] == "user");
  CHECK(requests[1]["body"]["messages"].back()["content"].get<std::string>().starts_with("The tool rename gave: "));
  CHECK(ai::prompted_call("Sure: {\"tool\": \"x\", \"arguments\": 3}")->second == json::object());
  CHECK_FALSE(ai::prompted_call("no call here"));
}

TEST_CASE("an agent stops at its step limit, and when it's canceled") {
  test::AiMock mock;
  auto client = std::make_shared<ai::Client>(mock_endpoint(mock));
  auto tools = std::make_shared<FakeTools>();
  ai::Capabilities caps;
  caps.tools = true;
  const json call = {{"content", ""}, {"tool_calls", json::array({{{"name", "decompile"}, {"arguments", R"({"function": "main"})"}}})}};
  mock.answer(json::array({call, call, call, call}));
  ai::AgentOptions options;
  options.max_steps = 1;
  AgentDone limited;
  auto run = ai::AgentRun::start(client, tools, kAsk, caps, options, "s3", "AI agent", limited.on_event(), limited.done());
  auto r = limited.wait();
  REQUIRE(r);
  CHECK(r->stopped == "the step limit");
  CHECK(r->limit == ai::Limit::Steps);
  CHECK(r->steps == 1);
  CHECK(tools->called.size() == 1);

  mock.configure({{"delay", 0.2}, {"chunk", 1}});
  mock.answer(json::array({{{"content", "A long answer that takes its time to come."}}}));
  AgentDone stopped;
  run = ai::AgentRun::start(client, tools, kAsk, caps, ai::AgentOptions{}, "s4", "AI agent", stopped.on_event(), stopped.done());
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  run->cancel();
  auto c = stopped.wait();
  REQUIRE_FALSE(c);
  CHECK(c.error().code == Errc::Canceled);
  CHECK(tools->sessions.back() == "s4");
}

TEST_CASE("an agent says which calls write and what cut its answer off, and stopped early gives what it had staged") {
  test::AiMock mock;
  auto client = std::make_shared<ai::Client>(mock_endpoint(mock));
  auto tools = std::make_shared<FakeTools>();
  ai::Capabilities caps;
  caps.tools = true;
  ai::AgentOptions options;
  options.writes = true;
  const auto call = [](const char* name) { return json{{"content", ""}, {"tool_calls", json::array({{{"name", name}, {"arguments", "{}"}}})}}; };
  // An answer cut off at its limit: the answer as far as it got, and that it was.
  mock.answer(json::array({call("decompile"), call("rename"), {{"content", "It starts by"}, {"finish_reason", "length"}}}));
  AgentDone cut;
  auto run = ai::AgentRun::start(client, tools, kAsk, caps, options, "s5", "AI agent", cut.on_event(), cut.done());
  auto r = cut.wait();
  REQUIRE(r);
  CHECK(r->limit == ai::Limit::Length);
  CHECK(r->answer == "It starts by");
  std::vector<std::pair<std::string, bool>> called;
  for (const ai::AgentEvent& e : cut.events) {
    if (e.kind == ai::AgentEvent::Kind::ToolCall) called.emplace_back(e.text, e.writes);
  }
  CHECK(called == std::vector<std::pair<std::string, bool>>{{"decompile", false}, {"rename", true}});

  // Stopped early, in the middle of an answer: not an error, its changes with it.
  mock.configure({{"delay", 0.2}, {"chunk", 1}});
  mock.answer(json::array({call("rename"), {{"content", "A long answer that takes its time to come."}}}));
  AgentDone early;
  run = ai::AgentRun::start(client, tools, kAsk, caps, options, "s6", "AI agent", early.on_event(), early.done());
  for (int k = 0; k < 200; ++k) {
    {
      std::lock_guard lock(early.mutex);
      if (std::ranges::any_of(early.events, [](const ai::AgentEvent& e) { return e.kind == ai::AgentEvent::Kind::Text; })) break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  run->finish_early();
  auto kept = early.wait();
  REQUIRE(kept);
  CHECK(kept->limit == ai::Limit::You);
  CHECK_FALSE(kept->changes.empty());
  CHECK(kept->steps == 1);
}

TEST_CASE("a steer reaches the model before its next request, as your message; one that comes as it answers keeps the run going; one that interrupts cuts the answer off") {
  test::AiMock mock;
  auto client = std::make_shared<ai::Client>(mock_endpoint(mock));
  auto tools = std::make_shared<FakeTools>();
  ai::Capabilities caps;
  caps.tools = true;
  // During the first request: it reaches the second, after the tool's result.
  mock.configure({{"delay", 0.05}, {"chunk", 1}});
  mock.answer(json::array({{{"content", "Looking at main first."}, {"tool_calls", json::array({{{"name", "decompile"}, {"arguments", R"({"function": "main"})"}}})}},
                           {{"content", "main returns 0; drain loops."}}}));
  AgentDone done;
  auto run = ai::AgentRun::start(client, tools, kAsk, caps, ai::AgentOptions{}, "s5", "AI agent", done.on_event(), done.done());
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  run->steer("look at drain too");
  run->steer("and say why");
  auto r = done.wait();
  REQUIRE_MESSAGE(r.has_value(), (r ? std::string() : r.error().message));
  CHECK(r->steers == 2);
  json requests = mock.requests();
  REQUIRE(requests.size() == 2);
  json second = requests[1]["body"]["messages"];
  REQUIRE(second.size() == 6);  // system, you, its call, the tool's result, then both steers
  CHECK(second[3]["role"] == "tool");
  CHECK(second[4] == json{{"role", "user"}, {"content", "While you work: look at drain too"}});
  CHECK(second[5] == json{{"role", "user"}, {"content", "While you work: and say why"}});
  CHECK(std::ranges::count_if(done.events, [](const ai::AgentEvent& e) { return e.kind == ai::AgentEvent::Kind::Steered; }) == 2);
  // During its answer: the answer stands, the steer follows, and it asks again.
  mock.answer(json::array({{{"content", "main returns 0, and that's all it does."}}, {{"content", "drain loops over the list."}}}));
  AgentDone again;
  run = ai::AgentRun::start(client, tools, kAsk, caps, ai::AgentOptions{}, "s6", "AI agent", again.on_event(), again.done());
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  run->steer("what about drain?");
  auto a = again.wait();
  REQUIRE(a);
  CHECK(a->answer == "drain loops over the list.");
  CHECK(a->steers == 1);
  requests = mock.requests();
  REQUIRE(requests.size() == 4);
  second = requests[3]["body"]["messages"];
  CHECK(second[second.size() - 2] == json{{"role", "assistant"}, {"content", "main returns 0, and that's all it does."}});
  CHECK(second.back() == json{{"role", "user"}, {"content", "While you work: what about drain?"}});
  // Interrupting: the answer being written is cut off and dropped; it's asked again at once.
  mock.answer(json::array({{{"content", "A long answer about main, which will be cut off before it's done."}}, {{"content", "drain, then."}}}));
  AgentDone cut;
  run = ai::AgentRun::start(client, tools, kAsk, caps, ai::AgentOptions{}, "s7", "AI agent", cut.on_event(), cut.done());
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  run->steer("stop that: drain instead", true);
  auto c = cut.wait();
  REQUIRE_MESSAGE(c.has_value(), (c ? std::string() : c.error().message));
  CHECK(c->answer == "drain, then.");
  CHECK(c->steers == 1);
  requests = mock.requests();
  REQUIRE(requests.size() == 6);
  second = requests[5]["body"]["messages"];
  REQUIRE(second.size() == 3);  // system, you, the steer: nothing of what was cut off
  CHECK(second.back() == json{{"role", "user"}, {"content", "While you work: stop that: drain instead"}});
  CHECK(std::ranges::count_if(cut.events, [](const ai::AgentEvent& e) { return e.kind == ai::AgentEvent::Kind::Dropped; }) == 1);
}

TEST_CASE("agent turns' records: kept newest first, one per run, those older than the cut-off dropped") {
  geryon::test::TempDir d;
  namespace ai = geryon::ai;
  CHECK(ai::kept_runs(d.path(), "").empty());
  const auto record = [](std::string run, std::string time) {
    ai::RunRecord t;
    t.run = std::move(run);
    t.chat = "chat-0001";
    t.title = "name the parser";
    t.started = t.time = std::move(time);
    t.steps = 9;
    t.max_steps = 25;
    t.tokens = 18200;
    t.max_tokens = 200000;
    t.ended = "answered";
    t.changes = 3;
    t.from = 4;
    t.to = 9;
    return t;
  };
  REQUIRE(ai::keep_run(d.path(), record("run-old", "2026-12-01T09:00:00Z"), ""));
  REQUIRE(ai::keep_run(d.path(), record("run-a", "2026-12-17T09:00:00Z"), ""));
  REQUIRE(ai::keep_run(d.path(), record("run-b", "2026-12-18T09:00:00Z"), ""));
  std::vector<ai::RunRecord> kept = ai::kept_runs(d.path(), "2026-12-11T00:00:00Z");
  REQUIRE(kept.size() == 2);
  CHECK(kept[0].run == "run-b");
  CHECK(kept[1].run == "run-a");
  CHECK(kept[0].steps == 9);
  CHECK(kept[0].max_tokens == 200000);
  CHECK(kept[0].ended == "answered");
  CHECK(kept[0].changes == 3);
  CHECK(kept[0].from == 4);
  CHECK(kept[0].to == 9);
  CHECK(kept[0].kind == "agent");
  CHECK(ai::kept_runs(d.path(), "").size() == 3);
  // An MCP client's changes: its kind and client kept.
  ai::RunRecord mcp = record("run-mcp", "2026-12-18T11:00:00Z");
  mcp.kind = "mcp";
  mcp.client = "cli-agent";
  mcp.ended = "sent";
  REQUIRE(ai::keep_run(d.path(), mcp, ""));
  kept = ai::kept_runs(d.path(), "");
  REQUIRE(kept.size() == 4);
  CHECK(kept[0].kind == "mcp");
  CHECK(kept[0].client == "cli-agent");
  CHECK(kept[0].ended == "sent");
  std::filesystem::remove(d.path() / "ai" / "runs.json");
  REQUIRE(ai::keep_run(d.path(), record("run-old", "2026-12-01T09:00:00Z"), ""));
  REQUIRE(ai::keep_run(d.path(), record("run-a", "2026-12-17T09:00:00Z"), ""));
  REQUIRE(ai::keep_run(d.path(), record("run-b", "2026-12-18T09:00:00Z"), ""));
  // Kept again, a run is one record; and keeping drops what's older than the cut-off.
  ai::RunRecord again = record("run-a", "2026-12-18T10:00:00Z");
  again.ended = "stopped";
  REQUIRE(ai::keep_run(d.path(), again, "2026-12-11T00:00:00Z"));
  kept = ai::kept_runs(d.path(), "");
  REQUIRE(kept.size() == 2);
  CHECK(kept[0].run == "run-a");
  CHECK(kept[0].ended == "stopped");
  CHECK(kept[1].run == "run-b");
  CHECK(ai::utc_days_ago(7) < ai::utc_now());
  CHECK(ai::utc_days_ago(7).size() == ai::utc_now().size());
}

TEST_CASE("chat transcripts: kept, listed newest first, read back, and an agent turn's changes found by run") {
  geryon::test::TempDir d;
  using nlohmann::json;
  geryon::ai::ChatTranscript first;
  first.chat = "chat-0001";
  first.program = "/p/hello";
  first.model = "m";
  first.profile = "local";
  first.started = first.time = "2026-11-17T09:00:00Z";
  first.messages = json::array({{{"role", "system"}, {"content", "be brief"}}, {{"role", "user"}, {"content", "rename it"}}, {{"role", "assistant"}, {"content", "done"}}});
  first.entries.push_back({"user", "rename it", {}, {}, {}, false, "corpus_main", {}, {}, {}});
  first.entries.push_back({"tool", "goto", {}, R"({"address":"main"})", "{}", false, {}, {}, {}, R"({"op":"goto"})"});
  first.entries.push_back({"note", "1 proposal", {}, {}, {}, false, {}, {}, "run-01", {}});
  first.usage = {10, 5, 2};
  first.tool_calls = 1;
  first.changes.push_back({"run-01", "Chat: rename it", first.time, "m", "local", json{{"changeset", 1}, {"items", json::array({{{"op", "rename"}}})}}});
  REQUIRE(geryon::ai::keep_chat(d.path(), first));
  geryon::ai::ChatTranscript second;
  second.chat = "chat-0002";
  second.time = "2026-11-17T10:00:00Z";
  second.entries.push_back({"user", "hello", {}, {}, {}, false, {}, {}, {}, {}});
  REQUIRE(geryon::ai::keep_chat(d.path(), second));
  CHECK_FALSE(geryon::ai::keep_chat(d.path(), geryon::ai::ChatTranscript{.chat = "../escape"}));

  const auto chats = geryon::ai::list_chats(d.path());
  REQUIRE(chats.size() == 2);
  CHECK(chats[0].chat == "chat-0002");
  CHECK(chats[1].first == "rename it");
  CHECK(chats[1].turns == 1);
  CHECK(chats[1].changes == 1);
  CHECK(chats[1].functions == std::vector<std::string>{"corpus_main"});
  CHECK(chats[1].tokens == 15);  // in and out
  CHECK_FALSE(chats[1].pinned);
  auto back = geryon::ai::read_chat(d.path(), "chat-0001");
  REQUIRE(back);
  CHECK(back->history().size() == 2);  // without its system prompt
  CHECK(back->entries.size() == 3);
  CHECK(back->entries[0].function == "corpus_main");
  CHECK(back->entries[1].navigate == R"({"op":"goto"})");
  CHECK(back->entries[2].changes == "run-01");
  CHECK(back->changes.front().again.empty());
  CHECK(back->usage.cached_tokens == 2);
  // What an answer and a call took, and what a turn ended short at; a file from before them reads
  // as not known.
  CHECK(back->entries[1].ms == -1);
  CHECK(back->entries[0].history == -1);
  {
    geryon::ai::ChatTranscript more = *back;
    more.chat = "chat-0000";
    more.entries[0].agent = true;
    more.entries[1].ms = 12;
    more.entries[1].writes = true;
    more.entries[2].ended = "tokens";
    more.entries[2].of = 200'000;
    more.entries[2].in = 210'000;
    more.entries[2].steps = 14;
    geryon::ai::ChatEntry answer;
    answer.kind = "assistant";
    answer.text = "Done.";
    answer.out = 80;
    answer.history = 3;
    answer.follow_ups = {"Who calls it?"};
    more.entries.push_back(answer);
    auto read = geryon::ai::ChatTranscript::from_json(more.to_json());
    REQUIRE(read);
    CHECK(read->entries[0].agent);
    CHECK(read->entries[1].ms == 12);
    CHECK(read->entries[1].writes);
    CHECK(read->entries[2].ended == "tokens");
    CHECK(read->entries[2].of == 200'000);
    CHECK(read->entries[2].in == 210'000);
    CHECK(read->entries[2].steps == 14);
    CHECK(read->entries[3].out == 80);
    CHECK(read->entries[3].history == 3);
    CHECK(read->entries[3].follow_ups == std::vector<std::string>{"Who calls it?"});
  }
  CHECK(back->started == first.started);
  const auto found = geryon::ai::find_changes(d.path(), "run-01");
  REQUIRE(found);
  CHECK(found->changes["items"][0]["op"] == "rename");

  // Pinned, kept so; forgotten, gone, and nothing outside the transcripts can be named.
  CHECK_FALSE(back->agent);
  back->pinned = true;
  back->agent = true;
  REQUIRE(geryon::ai::keep_chat(d.path(), *back));
  CHECK(geryon::ai::read_chat(d.path(), "chat-0001")->pinned);
  CHECK(geryon::ai::read_chat(d.path(), "chat-0001")->agent);
  CHECK(geryon::ai::read_chat(d.path(), "chat-0001")->scope.empty());  // as the settings say
  back->scope = "callees";
  REQUIRE(geryon::ai::keep_chat(d.path(), *back));
  CHECK(geryon::ai::read_chat(d.path(), "chat-0001")->scope == "callees");
  back->changes.front().again = {"run-02"};  // sent to Review again
  REQUIRE(geryon::ai::keep_chat(d.path(), *back));
  CHECK(geryon::ai::read_chat(d.path(), "chat-0001")->changes.front().again == std::vector<std::string>{"run-02"});
  CHECK_FALSE(geryon::ai::read_chat(d.path(), "chat-0001")->report);
  back->report = true;  // a batch's report
  REQUIRE(geryon::ai::keep_chat(d.path(), *back));
  CHECK(geryon::ai::read_chat(d.path(), "chat-0001")->report);
  // An entry's mentions, time and fold.
  back->entries.front().mentions = {"main", "\"Hello\""};
  back->entries.front().when = "2026-12-18T14:02:00.000Z";
  back->entries.front().earlier = true;
  REQUIRE(geryon::ai::keep_chat(d.path(), *back));
  const auto folded = geryon::ai::read_chat(d.path(), "chat-0001");
  REQUIRE(folded);
  CHECK(folded->entries.front().mentions == std::vector<std::string>{"main", "\"Hello\""});
  CHECK(folded->entries.front().when == "2026-12-18T14:02:00.000Z");
  CHECK(folded->entries.front().earlier);
  // Filed under its functions by entry, which the list says.
  back->entries.front().filed = {"00101139"};
  REQUIRE(geryon::ai::keep_chat(d.path(), *back));
  CHECK(geryon::ai::read_chat(d.path(), "chat-0001")->entries.front().filed == std::vector<std::string>{"00101139"});
  bool listed = false;
  for (const geryon::ai::ChatSummary& c : geryon::ai::list_chats(d.path())) listed |= c.chat == "chat-0001" && c.entries == std::vector<std::string>{"00101139"};
  CHECK(listed);
  CHECK(geryon::ai::list_chats(d.path())[1].pinned);
  REQUIRE(geryon::ai::forget_chat(d.path(), "chat-0002"));
  CHECK(geryon::ai::list_chats(d.path()).size() == 1);
  CHECK_FALSE(geryon::ai::read_chat(d.path(), "chat-0002"));
  CHECK(geryon::ai::forget_chat(d.path(), "chat-0002"));  // already gone: nothing to do
  CHECK_FALSE(geryon::ai::forget_chat(d.path(), "../chat-0001"));
  CHECK_FALSE(geryon::ai::find_changes(d.path(), "run-02"));
  CHECK_FALSE(geryon::ai::read_chat(d.path(), "chat-0003"));
}

TEST_CASE("the sidecar's JSON of the wrong kind reads as if the field weren't there, never thrown") {
  // The MCP fuzzer's: a batch whose usage counts are strings. A thrown type error ended the
  // program (a window opening the project, geryon-cli ai batch).
  const json batch = json::parse(R"({"batch": "batch-0", "action": "name", "functions": ["ram:1", 5], "max_tokens": "5", "max_cost": [1],
    "concurrency": 2.5, "cost": "1", "usage": {"prompt_tokens": "x", "completion_tokens": 3}, "state": 4,
    "done": {"ram:1": {"failed": "no", "name": 5, "items": "x", "dropped": [7, "kept"], "usage": {"prompt_tokens": "1"}}, "ram:2": "x"}})");
  auto b = ai::BatchState::from_json(batch);
  REQUIRE(b);
  CHECK(b->functions == std::vector<std::string>{"ram:1"});
  CHECK(b->max_tokens == 0);
  CHECK(b->max_cost == 0.0);
  CHECK(b->concurrency == 0);
  CHECK(b->cost == -1.0);
  CHECK(b->usage.prompt_tokens == 0);
  CHECK(b->usage.completion_tokens == 3);
  CHECK(b->state == ai::BatchState::State::Stopped);
  REQUIRE(b->done.size() == 1);
  CHECK_FALSE(b->done.at("ram:1").failed);
  CHECK(b->done.at("ram:1").items == json::array());
  CHECK(b->done.at("ram:1").dropped == std::vector<std::string>{"kept"});
  CHECK(ai::BatchState::from_json(json::parse(R"({"batch": "b", "done": [], "usage": 5})")));

  const json chat = json::parse(R"({"chat": "chat-0001", "messages": [{"role": 5, "content": "hi"}, "x"],
    "entries": [{"kind": "user", "text": "hi", "failed": "yes"}, 5], "usage": {"prompt_tokens": null, "cached_tokens": "2"},
    "tool_calls": "3", "changes": [{"run": 5, "changes": {"items": []}}, "x"]})");
  auto t = ai::ChatTranscript::from_json(chat);
  REQUIRE(t);
  CHECK(t->history().size() == 1);  // the message whose role isn't a string is kept; the string isn't a message
  REQUIRE(t->entries.size() == 1);
  CHECK_FALSE(t->entries[0].failed);
  CHECK(t->usage.prompt_tokens == 0);
  CHECK(t->usage.cached_tokens == 0);
  CHECK(t->tool_calls == 0);
  REQUIRE(t->changes.size() == 1);
  CHECK(t->changes[0].run.empty());

  // A review item: its change read, the rest as if not said.
  const json item = json::parse(changeset::item_to_json(changeset::Item{.op = "rename_symbol"}));
  const json kept = {{"item", item}, {"before", "x"}, {"kind", 5}, {"confidence", "high"}, {"checked", "yes"}, {"reason", json::array()}};
  auto p = ai::proposal_from_json(kept);
  REQUIRE(p);
  CHECK(p->proposal.kind.empty());
  CHECK(p->proposal.confidence == -1);
  CHECK(p->proposal.checked);
  CHECK(p->proposal.reason.empty());
  CHECK(p->proposal.before.empty());

  // Listed from the sidecar: a transcript whose entries and changes are of the wrong kind.
  geryon::test::TempDir d;
  REQUIRE(write_file_atomic(ai::transcripts_dir(d.path()) / "chat-0009.json", R"({"chat": "chat-0009", "entries": "x", "changes": 5, "time": 7})"));
  const auto listed = ai::list_chats(d.path());
  REQUIRE(listed.size() == 1);
  CHECK(listed[0].turns == 0);
  CHECK(listed[0].changes == 0);
  REQUIRE(write_file_atomic(ai::batches_dir(d.path()) / "batch-0.json", batch.dump()));
  CHECK(ai::list_batches(d.path()).size() == 1);
}

// Ask AI on a type.

namespace {

/// An archive of its own, with these type ops applied.
std::unique_ptr<edit::Editor> archive_of(const std::string& items) {
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  auto changes = changeset::from_json(R"({"changeset": 1, "label": "Types", "items": [)" + items + "]}");
  REQUIRE_MESSAGE(changes, (changes ? "" : changes.error().message));
  auto applied = changeset::apply_to_archive(**editor, *changes);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().message));
  return std::move(*editor);
}

/// Proposals' items applied to the archive, their befores first.
void apply_proposals(edit::Editor& ed, const std::vector<ai::Proposal>& proposals) {
  changeset::ChangeSet changes;
  changes.label = "AI";
  for (const ai::Proposal& p : proposals) {
    for (const changeset::Item& b : p.before) changes.items.push_back(b);
    changes.items.push_back(p.item);
  }
  auto applied = changeset::apply_to_archive(ed, changes);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().message));
}

/// A type's subject with no code: the type alone.
ai::TypeSubject subject_of(edit::Editor& ed, const std::string& path) {
  ai::TypeSubject s;
  s.types = &ed.types();
  s.id = ed.types().listed_named(path)->id;
  s.path = path;
  return s;
}

std::vector<std::string> members_of(edit::Editor& ed, const std::string& path) {
  std::vector<std::string> out;
  const program::DataTypeRecord* t = ed.types().listed_named(path);
  if (t == nullptr) return out;
  for (const program::TypeComponent& c : t->components) {
    if (c.type == 0) continue;
    out.push_back(std::format("{}:{}:{}{}", c.offset, c.name.value_or("-"), ed.types().display_name(c.type), c.comment ? " // " + *c.comment : std::string()));
  }
  return out;
}

}  // namespace

TEST_CASE("Ask AI on a type: the type and the code around its uses, cut to the budget, and the answer read into its editor's changes") {
  auto ed = archive_of(R"({"op": "type_define", "kind": "struct", "path": "/T/point", "members": [{"type": "int", "name": "x"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "char"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}]},
    {"op": "type_define", "kind": "union", "path": "/T/u", "members": [{"type": "int", "name": "i"}, {"type": "float", "name": "f"}]},
    {"op": "type_define", "kind": "enum", "path": "/T/mode", "length": 4, "values": [{"name": "A", "value": 0}, {"name": "B", "value": 1}]})");
  const program::DataTypeManager& types = ed->types();
  const program::AddressSpace ram{.name = "ram"};
  const program::Address f{&ram, 0x1000};
  ai::TypeSubject subject;
  subject.types = &types;
  subject.id = types.listed_named("/T/point")->id;
  subject.path = "/T/point";
  edit::TypeAccess read;
  read.kind = edit::TypeAccess::Kind::Read;
  read.function = f;
  read.offset = 0;
  read.size = 4;
  read.line = 4;
  edit::TypeAccess write = read;
  write.kind = edit::TypeAccess::Kind::Write;
  write.offset = 4;
  write.size = 2;
  write.line = 5;
  subject.accesses = {read, write};
  subject.access_types = {"int", "short"};
  subject.code[f] = {"", "int f(point *p)", "", "{", "  int a = p->x;", "  *(short *)(p + 4) = 1;", "  return a;", "}"};
  subject.names[f] = "f";
  ai::ContextOptions options;
  options.type_lines_around = 1;
  json context = ai::type_context(subject, options);
  const json& type = context["type"];
  CHECK(type["kind"] == "structure");
  CHECK(type["length"] == 12);
  CHECK(type["gaps"] == json::array({{{"offset", 4}, {"length", 4}}, {{"offset", 9}, {"length", 3}}}));
  CHECK(type["members"].size() == 2);
  REQUIRE(context["functions"].size() == 1);
  const json& fn = context["functions"][0];
  CHECK(fn["name"] == "f");
  CHECK(fn["signature"] == "int f(point *p)");
  CHECK(fn["code"] == "    4: {\n    5:   int a = p->x;\n    6:   *(short *)(p + 4) = 1;\n    7:   return a;");
  CHECK(fn["accesses"] == json::array({{{"line", 5}, {"what", "reads 4 bytes at offset 0x0 (member x) as int"}},
                                       {{"line", 6}, {"what", "writes 2 bytes at offset 0x4 (undefined bytes) as short"}}}));
  // Fewer functions than there are: the rest said to be left out.
  options.type_functions = 0;
  json none = ai::type_context(subject, options);
  CHECK(none["functions"].empty());
  CHECK(none["truncated"] == json::array({"the accesses in 1 more function (ai.context.type_functions)"}));

  // The prompt, and the budget taking the functions from the last.
  test::TempDir prompts_dir;
  const ai::Prompts prompts(prompts_dir.path(), {});
  ai::ActionRequest request;
  request.action = &ai::type_action();
  request.prompts = &prompts;
  request.context = context;
  auto whole = ai::action_messages(request);
  REQUIRE_MESSAGE(whole, (whole ? "" : whole.error().message));
  const std::string user = whole->first[1]["content"].get<std::string>();
  CHECK(user.find("The structure /T/point, 12 bytes:") != std::string::npos);
  CHECK(user.find("f: int f(point *p)") != std::string::npos);
  CHECK(user.find("- line 6: writes 2 bytes at offset 0x4 (undefined bytes) as short") != std::string::npos);
  CHECK(whole->first[0]["content"].get<std::string>().find("\"offset\": 0") != std::string::npos);
  int tokens = 0;
  for (const json& m : whole->first) tokens += ai::estimate_tokens(m["content"].get<std::string>()) + 8;
  request.options.max_tokens = tokens - 10;
  auto fitted = ai::action_messages(request);
  REQUIRE_MESSAGE(fitted, (fitted ? "" : fitted.error().message));
  CHECK(fitted->second == std::vector<std::string>{"the accesses in 1 more function to fit the budget"});
  CHECK(fitted->first[1]["content"].get<std::string>().find("No code using it was found.") != std::string::npos);
  request.options.max_tokens = 10;
  CHECK_FALSE(ai::action_messages(request));

  // The answer: what renames a name arrives unticked; what doesn't fit is said.
  const json answer = json::parse(R"({"name": "point2d", "reason": "two coordinates", "members": [
    {"offset": 0, "name": "x_pos", "type": null, "comment": "left", "confidence": 0.9},
    {"offset": "0x4", "name": "flags", "type": "short"},
    {"offset": 8, "name": "tag", "comment": "kind"},
    {"offset": 2, "name": "bad"},
    {"offset": 20, "name": "far", "type": "int"},
    {"offset": 9, "name": "9bad"},
    {"offset": 0, "name": "again"}]})");
  REQUIRE(ai::check_shape(ai::type_action(), answer));
  const ai::ReadAnswer read_back = ai::read_type_answer(answer, type);
  // Names and comments first, then layout changes, then the type's name (the items apply in order).
  REQUIRE(read_back.proposals.size() == 4);
  const ai::Proposal& rename = read_back.proposals[3];
  CHECK(rename.kind == "Rename type");
  CHECK_FALSE(rename.checked);
  CHECK(rename.warning == "replaces the type's name");
  CHECK(rename.reason == "two coordinates");
  const ai::Proposal& x = read_back.proposals[0];
  CHECK(x.kind == "Rename member");
  CHECK(x.item.op == "type_member_edit");
  CHECK(x.where == "point.x");
  CHECK(x.now == "int x");
  CHECK(x.proposed == "int x_pos // left");
  CHECK(x.confidence == 90);
  CHECK(x.member_offset == std::optional<std::int64_t>(0));
  CHECK_FALSE(x.checked);
  const ai::Proposal& flags = read_back.proposals[2];
  CHECK(flags.kind == "New field");
  CHECK(flags.item.op == "type_member_replace");
  CHECK(flags.checked);
  const ai::Proposal& tag = read_back.proposals[1];
  CHECK(tag.kind == "Rename member");
  CHECK(tag.checked);  // it had no name
  CHECK(read_back.dropped == std::vector<std::string>{"0x2 is inside the member x", "0x14 is past the end of point", "the name \"9bad\" isn't a C identifier",
                                                       "the member at 0x0 was proposed twice"});
  // Kept in the review queue with what finds the member again.
  auto kept = ai::proposal_from_json(ai::proposal_to_json(x, "", ""));
  REQUIRE(kept);
  CHECK(kept->proposal.member_offset == std::optional<std::int64_t>(0));
  // They're changes a type's editor can make: here, made to the archive.
  apply_proposals(*ed, read_back.proposals);
  CHECK(ed->types().listed_named("/T/point") == nullptr);
  CHECK(members_of(*ed, "/T/point2d") == std::vector<std::string>{"0:x_pos:int // left", "4:flags:short", "8:tag:char // kind"});

  // A union's members by ordinal; a retype there.
  json u_context = ai::type_context(subject_of(*ed, "/T/u"), {});
  CHECK(u_context["type"]["kind"] == "union");
  CHECK(u_context["type"]["gaps"].empty());
  const ai::ReadAnswer u = ai::read_type_answer(json::parse(R"({"members": [{"ordinal": 1, "name": "real", "type": "double"}, {"name": "lost"}, {"ordinal": 5, "name": "none"}]})"), u_context["type"]);
  REQUIRE(u.proposals.size() == 1);
  CHECK(u.proposals[0].kind == "Retype member");
  CHECK_FALSE(u.proposals[0].checked);
  CHECK(u.dropped == std::vector<std::string>{"the member \"lost\" has no ordinal", "the union has no member 5"});
  apply_proposals(*ed, u.proposals);
  CHECK(members_of(*ed, "/T/u") == std::vector<std::string>{"0:i:int", "0:real:double"});

  // An enum's values: renamed (unticked), new (ticked), a name another value has (left out).
  json e_context = ai::type_context(subject_of(*ed, "/T/mode"), {});
  CHECK(e_context["type"]["is_enum"] == true);
  const ai::ReadAnswer e = ai::read_type_answer(
      json::parse(R"({"name": "mode_t", "values": [{"value": 1, "name": "B_ON"}, {"value": "0x2", "name": "C", "comment": "new"}, {"value": 3, "name": "A"}]})"), e_context["type"]);
  REQUIRE(e.proposals.size() == 3);
  CHECK(e.proposals[0].kind == "Rename value");
  CHECK_FALSE(e.proposals[0].checked);
  CHECK(e.proposals[1].kind == "New value");
  CHECK(e.proposals[1].checked);
  CHECK(e.proposals[2].kind == "Rename type");
  CHECK_FALSE(e.proposals[2].checked);
  CHECK(e.dropped == std::vector<std::string>{"A is already the name of 0"});
  apply_proposals(*ed, e.proposals);
  const program::DataTypeRecord* mode = ed->types().listed_named("/T/mode_t");
  REQUIRE(mode != nullptr);
  CHECK(mode->values == std::vector<std::pair<std::string, std::int64_t>>{{"A", 0}, {"B_ON", 1}, {"C", 2}});

  // The names Ghidra and Auto Create give a type are anyone's to replace.
  CHECK(ai::default_type_name("struct"));
  CHECK(ai::default_type_name("struct_3"));
  CHECK(ai::default_type_name("astruct_12.conflict"));
  CHECK_FALSE(ai::default_type_name("point"));
  CHECK_FALSE(ai::default_type_name("struct_x"));
  CHECK_FALSE(ai::check_shape(ai::type_action(), json::parse(R"({"members": [{"offset": 0}]})")));
  CHECK(ai::check_shape(ai::type_action(), json::parse(R"({"name": null})")));
}

TEST_CASE("graph contexts: blocks with their disassembly and C, a path through them, a call path, a card; their prompts") {
  Hello hello;
  if (!hello.open()) return;
  listing::ListingModel& model = *hello.model;
  const program::Function& f = hello.function("corpus_main");
  auto c = hello.decompile(f.entry);
  REQUIRE(c);
  auto flow = analysis::function_flow_graph(model, f);
  REQUIRE(flow);
  const auto span_of = [](const analysis::FlowGraph& g, graph::Vertex v) {
    ai::BlockSpan s{g.blocks[v].first, g.blocks[v].last, {}};
    for (const graph::EdgeId e : g.graph.out(v)) s.next.emplace_back(g.blocks[g.graph.edge(e).to].first, "fall");
    return s;
  };
  const auto span = [&](graph::Vertex v) { return span_of(*flow, v); };
  std::vector<ai::BlockSpan> all;
  for (graph::Vertex v = 0; v < flow->blocks.size(); ++v) all.push_back(span(v));
  const std::string entry = program::ghidra_address_string(f.entry);

  // Every block: the function's every line of C, each block's instructions after their addresses.
  ai::GraphContextOptions options;
  const json whole = ai::blocks_context(model, f, &*c, all, "region", "the whole function", options);
  CHECK(whole["function"]["name"] == "corpus_main");
  CHECK(whole["function"]["entry"] == entry);
  CHECK(whole["blocks"]["count"] == flow->blocks.size());
  CHECK(whole["blocks"]["what"] == "single-entry, single-exit region");
  CHECK(whole["blocks"]["first"] == entry);
  const std::string all_c = whole["blocks"]["c"];
  CHECK(all_c.find("int corpus_main(int n)") != std::string::npos);  // what comes before an address is the entry's
  CHECK(all_c.find("puts(\"Hello from the Geryon corpus\");") != std::string::npos);
  CHECK(all_c.find("…") == std::string::npos);
  CHECK(whole["blocks"]["c_with_addresses"].get<std::string>().find(entry + "  ") != std::string::npos);
  CHECK(whole["truncated"].empty());
  const graph::Vertex first = flow->entry;
  REQUIRE(first != graph::kNoVertex);
  const std::string first_block = whole["blocks"]["list"][0]["disassembly"];
  CHECK(first_block.starts_with(entry + "  "));
  CHECK(std::ranges::count(first_block, '\n') + 1 >= 1);

  // One block of a function of several that isn't its entry's: its lines of C only, the rest left
  // out between them.
  const program::Function* several = nullptr;
  std::optional<analysis::FlowGraph> several_flow;
  std::optional<decomp::DecodedFunction> several_c;
  for (const program::Function& g : model.functions().all()) {
    if (several != nullptr || g.external || !model.is_instruction(g.entry)) continue;
    auto gf = analysis::function_flow_graph(model, g);
    if (!gf || gf->blocks.size() < 3) continue;
    auto gc = hello.decompile(g.entry);
    if (!gc || gc->lines.size() < 4) continue;
    several = &g;
    several_flow = std::move(*gf);
    several_c = std::move(*gc);
  }
  REQUIRE(several != nullptr);
  graph::Vertex other = graph::kNoVertex;
  std::size_t own = 0;
  for (graph::Vertex v = 0; v < several_flow->blocks.size(); ++v) {
    if (v == several_flow->entry) continue;
    const json try_one = ai::blocks_context(model, *several, &*several_c, {span_of(*several_flow, v)}, "blocks", {}, options);
    const std::size_t n = try_one["blocks"]["c"].get<std::string>().size();
    if (n > own) {
      own = n;
      other = v;
    }
  }
  REQUIRE(other != graph::kNoVertex);
  const std::string other_start = program::ghidra_address_string(several_flow->blocks[other].first);
  const json one = ai::blocks_context(model, *several, &*several_c, {span_of(*several_flow, other)}, "blocks", {}, options);
  std::vector<ai::BlockSpan> every;
  for (graph::Vertex v = 0; v < several_flow->blocks.size(); ++v) every.push_back(span_of(*several_flow, v));
  const json all_of_it = ai::blocks_context(model, *several, &*several_c, every, "region", {}, options);
  CHECK(one["blocks"]["count"] == 1);
  CHECK(one["blocks"]["what"] == "blocks");
  CHECK(one["blocks"]["first"] == other_start);
  CHECK(one["blocks"]["c"].get<std::string>().size() < all_of_it["blocks"]["c"].get<std::string>().size());
  CHECK(one["blocks"]["c"].get<std::string>().find(several->symbol != nullptr ? model.symbols().name(*several->symbol) + "(" : std::string("(")) == std::string::npos);
  CHECK(one["blocks"]["list"][0]["disassembly"].get<std::string>().starts_with(other_start + "  "));
  CHECK(one["blocks"]["list"][0]["next"].size() == several_flow->graph.out(other).size());

  // At most so many lines: what's cut is said.
  ai::GraphContextOptions few;
  few.lines = 2;
  const json cut = ai::blocks_context(model, f, &*c, all, "region", {}, few);
  std::size_t lines = 0;
  for (const json& b : cut["blocks"]["list"]) lines += b["disassembly"].get<std::string>().empty() ? 0 : static_cast<std::size_t>(std::ranges::count(b["disassembly"].get<std::string>(), '\n')) + 1;
  CHECK(lines == 2);
  CHECK(std::ranges::count(cut["blocks"]["c"].get<std::string>(), '\n') == 1);
  CHECK(cut["truncated"] == json::array({"the rest of the disassembly", "the rest of the C"}));

  // A path through blocks: the blocks on it, from and to.
  const json path = ai::block_path_context(model, *several, &*several_c, every, several_flow->blocks[several_flow->entry].first, several_flow->blocks[other].first, options);
  CHECK(path["path"]["from"] == program::ghidra_address_string(several->entry));
  CHECK(path["path"]["to"] == other_start);
  CHECK(path["blocks"]["kind"] == "path");

  // A call path: main calls corpus_main, at its call sites.
  const program::Function& main_function = hello.function("main");
  auto main_c = hello.decompile(main_function.entry);
  REQUIRE(main_c);
  const json calls = ai::call_path_context(model, {{&main_function, &*main_c}, {&f, &*c}}, options);
  CHECK(calls["path"]["text"] == "main → corpus_main");
  CHECK(calls["path"]["count"] == 2);
  CHECK(calls["path"]["functions"][0]["calls"]["name"] == "corpus_main");
  CHECK_FALSE(calls["path"]["functions"][0]["calls"]["sites"].get<std::string>().empty());
  CHECK(calls["path"]["functions"][1]["c"].get<std::string>().find("puts(") != std::string::npos);
  CHECK_FALSE(calls["path"]["functions"][1].contains("calls"));
  // Without a decompile: its instructions instead.
  const json bare = ai::call_path_context(model, {{&main_function, nullptr}}, options);
  CHECK(bare["path"]["functions"][0]["c"] == "");
  CHECK(bare["path"]["functions"][0]["disassembly"].get<std::string>().starts_with(program::ghidra_address_string(main_function.entry) + "  "));

  // A card: the function's context, and how long its line may be.
  const json card = ai::card_context(model, f, &*c, ai::ContextOptions{}, options);
  CHECK(card["function"]["name"] == "corpus_main");
  CHECK(card["length"] == 80);

  // Each graph action's prompt renders its context: a system message, then the code.
  test::TempDir none;
  const ai::Prompts prompts(none.path(), {});
  CHECK(prompts.problems().empty());
  const auto user_message = [&](const char* action, const json& context) {
    ai::ActionRequest r;
    r.action = ai::find_graph_action(action);
    REQUIRE(r.action != nullptr);
    r.context = context;
    r.prompts = &prompts;
    auto made = ai::action_messages(r);
    REQUIRE_MESSAGE(made.has_value(), (made ? std::string() : made.error().message));
    REQUIRE(made->first.size() == 2);
    CHECK(made->first[0]["role"] == "system");
    return made->first[1]["content"].get<std::string>();
  };
  const std::string region = user_message("graph.blocks", whole);
  CHECK(region.find("The single-entry, single-exit region (the whole function) is") != std::string::npos);
  CHECK(region.find("Block " + entry + "-") != std::string::npos);
  CHECK(region.find(first_block) != std::string::npos);
  CHECK(region.find(entry + "  int corpus_main(int n)") != std::string::npos);  // the C with its addresses
  CHECK(user_message("graph.block_path", path).find("The blocks on a path from " + program::ghidra_address_string(several->entry) + " to " + other_start) != std::string::npos);
  const std::string call_path = user_message("graph.call_path", calls);
  CHECK(call_path.find("The call path: main → corpus_main (2 functions).") != std::string::npos);
  CHECK(call_path.find("It calls corpus_main at ") != std::string::npos);
  CHECK(user_message("graph.card", card).find("Function corpus_main at " + entry) != std::string::npos);
  CHECK(prompts.render("chat_blocks", one)->find("The user has selected 1 blocks of " + one["function"]["name"].get<std::string>()) != std::string::npos);

  // A budget too small for it all: the disassembly goes, then the C from its end.
  ai::ActionRequest tight;
  tight.action = ai::find_graph_action("graph.blocks");
  tight.context = whole;
  tight.prompts = &prompts;
  auto roomy = ai::action_messages(tight);
  REQUIRE(roomy);
  CHECK(roomy->second.empty());
  int tokens = 0;
  for (const json& m : roomy->first) tokens += ai::estimate_tokens(m["content"].get<std::string>()) + 8;
  tight.options.max_tokens = tokens - 10;
  auto fitted = ai::action_messages(tight);
  REQUIRE_MESSAGE(fitted.has_value(), (fitted ? std::string() : fitted.error().message));
  CHECK(std::ranges::find(fitted->second, "the disassembly") != fitted->second.end());
  CHECK(fitted->first[1]["content"].get<std::string>().find(first_block) == std::string::npos);
  tight.options.max_tokens = 10;
  CHECK_FALSE(ai::action_messages(tight));
}

TEST_CASE("Explain the Change's context: both functions' C and their diff, the counts, its prompt, the C cut before the diff") {
  Hello hello;
  if (!hello.open()) return;
  listing::ListingModel& model = *hello.model;
  const program::Function& f = hello.function("corpus_main");
  const program::Function& g = hello.function("main");
  auto fc = hello.decompile(f.entry);
  auto gc = hello.decompile(g.entry);
  REQUIRE(fc);
  REQUIRE(gc);
  ai::CompareCounts counts;
  counts.same = 10;
  counts.changed = 2;
  counts.only_a = 1;
  counts.similarity = 0.875;
  counts.blocks = ai::CompareCounts::Blocks{3, 1, 0, 0};
  ai::GraphContextOptions options;
  // Itself: every line the same, none changed.
  const json self = ai::compare_context({&model, &f, &*fc}, {&model, &f, &*fc}, counts, options);
  CHECK(self["compare"]["a"]["function"]["name"] == "corpus_main");
  CHECK(self["compare"]["c_changed_count"] == 0);
  CHECK(self["compare"]["c_changed"] == "");
  CHECK_FALSE(self["compare"]["c_diff"].get<std::string>().empty());
  for (char mark : self["compare"]["c_diff"].get<std::string>().substr(0, 1)) CHECK(mark == ' ');
  CHECK(self["compare"]["instructions"]["similarity"] == 88);
  CHECK(self["compare"]["blocks"]["identical"] == 3);
  // Two functions: lines of each side alone, A's marked "-" and B's "+".
  const json two = ai::compare_context({&model, &f, &*fc}, {&model, &g, &*gc}, counts, options);
  const std::string changed = two["compare"]["c_changed"].get<std::string>();
  CHECK(two["compare"]["c_changed_count"].get<int>() > 0);
  CHECK(changed.find("- ") != std::string::npos);
  CHECK(changed.find("+ ") != std::string::npos);
  CHECK(two["compare"]["b"]["function"]["name"] == "main");
  // No decompile on a side: its C is empty, and the diff all the other's.
  const json bare = ai::compare_context({&model, &f, nullptr}, {&model, &f, &*fc}, counts, options);
  CHECK(bare["compare"]["a"]["c"] == "");
  CHECK(bare["compare"]["c_changed_count"].get<int>() == bare["compare"]["b"]["lines"].get<int>());
  // Its prompt: both functions named, the counts and the diff.
  test::TempDir none;
  const ai::Prompts prompts(none.path(), {});
  ai::ActionRequest r;
  r.action = ai::find_graph_action("compare.explain");
  REQUIRE(r.action != nullptr);
  CHECK(r.action->title == "Explain the Change");
  r.context = two;
  r.prompts = &prompts;
  auto made = ai::action_messages(r);
  REQUIRE_MESSAGE(made.has_value(), (made ? std::string() : made.error().message));
  REQUIRE(made->first.size() == 2);
  const std::string user = made->first[1]["content"].get<std::string>();
  CHECK(user.find("function corpus_main at " + program::ghidra_address_string(f.entry)) != std::string::npos);
  CHECK(user.find("function main at " + program::ghidra_address_string(g.entry)) != std::string::npos);
  CHECK(user.find("88% matched; 10 the same, 2 changed, 1 only in A, 0 only in B") != std::string::npos);
  CHECK(user.find("Their blocks: 3 identical, 1 changed") != std::string::npos);
  CHECK(user.find("```diff") != std::string::npos);
  // A tight budget: the whole C goes first, the diff after.
  int tokens = 0;
  for (const json& m : made->first) tokens += ai::estimate_tokens(m["content"].get<std::string>()) + 8;
  r.options.max_tokens = tokens - 20;
  auto fitted = ai::action_messages(r);
  REQUIRE_MESSAGE(fitted.has_value(), (fitted ? std::string() : fitted.error().message));
  CHECK(std::ranges::find(fitted->second, "the end of the functions' C") != fitted->second.end());
  CHECK(std::ranges::find(fitted->second, "the end of the C's diff") == fitted->second.end());
  r.options.max_tokens = 10;
  CHECK_FALSE(ai::action_messages(r));
}

TEST_CASE("the graphs' answers are kept by what was asked, the code, the profile and the model, in the sidecar") {
  const json code = json::parse(R"({"blocks": {"c": "x = 1;", "count": 1}, "function": {"name": "f"}})");
  const std::string key = ai::cache_key("graph.blocks", code, "mock", "mock-model");
  CHECK(key.size() == 64);
  CHECK(key == ai::cache_key("graph.blocks", json::parse(R"({"function": {"name": "f"}, "blocks": {"count": 1, "c": "x = 1;"}})"), "mock", "mock-model"));
  CHECK(key != ai::cache_key("graph.card", code, "mock", "mock-model"));
  CHECK(key != ai::cache_key("graph.blocks", json::parse(R"({"blocks": {"c": "x = 2;", "count": 1}, "function": {"name": "f"}})"), "mock", "mock-model"));
  CHECK(key != ai::cache_key("graph.blocks", code, "other", "mock-model"));
  CHECK(key != ai::cache_key("graph.blocks", code, "mock", "other-model"));

  test::TempDir d;
  const std::filesystem::path file = ai::answers_file(d.path());
  CHECK(file == d.path() / "ai" / "answers.json");
  CHECK(ai::answers_file({}).empty());
  const auto answer = [](std::string k, std::string subject, std::string text) {
    ai::CachedAnswer a;
    a.key = std::move(k);
    a.ask = "graph.card";
    a.program = "/p/hello";
    a.subject = std::move(subject);
    a.text = std::move(text);
    a.model = "mock-model";
    a.profile = "mock";
    a.run = "run-1";
    a.time = "2026-11-21T10:00:00Z";
    a.usage = {120, 9, 0};
    return a;
  };
  {
    ai::AnswerCache cache(file, 3);
    cache.put(answer(key, "card:ram:00101190", "Prints a greeting."));
    REQUIRE(cache.find(key) != nullptr);
    CHECK(cache.find(key)->text == "Prints a greeting.");
    CHECK(cache.find("no such key") == nullptr);
  }
  // Kept in the file, read again.
  CHECK(std::filesystem::exists(file));
  ai::AnswerCache again(file, 3);
  REQUIRE(again.find(key) != nullptr);
  CHECK(again.find(key)->usage.prompt_tokens == 120);
  CHECK(again.find(key)->run == "run-1");
  // The newest answer about a subject, whatever code it was of; the same key again replaces.
  again.put(answer("k2", "card:ram:00101190", "Prints a greeting, then n."));
  CHECK(again.latest("/p/hello", "card:ram:00101190")->text == "Prints a greeting, then n.");
  CHECK(again.latest("/p/other", "card:ram:00101190") == nullptr);
  again.put(answer(key, "card:ram:00101190", "Greets."));
  CHECK(again.size() == 2);
  CHECK(again.latest("/p/hello", "card:ram:00101190")->text == "Greets.");
  // The oldest go past the limit.
  again.put(answer("k3", "card:ram:00101200", "c"));
  again.put(answer("k4", "card:ram:00101300", "d"));
  CHECK(again.size() == 3);
  CHECK(again.find("k2") == nullptr);
  again.set_limit(1);
  CHECK(again.size() == 1);
  CHECK(ai::AnswerCache(file, 10).size() == 1);
  // A damaged file reads as nothing kept; one of the wrong kinds keeps what's whole.
  d.write("ai/answers.json", "not json");
  CHECK(ai::AnswerCache(file).size() == 0);
  d.write("ai/answers.json", R"({"answers": [3, {"key": 5}, {"key": "k", "text": "kept", "usage": "lots"}]})");
  ai::AnswerCache damaged(file);
  CHECK(damaged.size() == 1);
  CHECK(damaged.find("k")->text == "kept");
  CHECK(damaged.find("k")->usage.prompt_tokens == 0);
  // Without a file, in memory only.
  ai::AnswerCache memory;
  memory.put(answer(key, "s", "t"));
  CHECK(memory.find(key) != nullptr);
  CHECK(memory.file().empty());
}

TEST_CASE("a card's line: the first that says something, without Markdown, cut at its length in characters") {
  CHECK(ai::card_line("  **Computes Fibonacci numbers.**\n\nMore text.", 80) == "Computes Fibonacci numbers.");
  CHECK(ai::card_line("\"Prints a greeting\"", 80) == "Prints a greeting");
  CHECK(ai::card_line("\n\n# Summary\nignored", 80) == "Summary");
  CHECK(ai::card_line("```c\nint x;\n```\nChecks the `size` first", 80) == "Checks the size first");
  CHECK(ai::card_line("- Sorts the table by key, then writes it out to the file it was given", 30) == "Sorts the table by key, then…");
  CHECK(ai::card_line("-1 means it failed", 80) == "-1 means it failed");
  CHECK(ai::card_line("ééééé", 3) == "éé…");
  CHECK(ai::card_line("", 80).empty());
  CHECK(ai::find_graph_action("graph.card") != nullptr);
  CHECK_FALSE(ai::find_graph_action("graph.card")->graph);
  CHECK(ai::find_graph_action("graph.blocks")->graph);
  CHECK(ai::find_graph_action("explain") == nullptr);
  CHECK(ai::find_action("graph.blocks") == nullptr);  // not a function's action, nor in the AI menu
}

TEST_CASE("Triage reads a pair's kind, interest, line and confidence, asks with its schema, and asks once more for an answer not of its shape") {
  // The answer's checks.
  auto good = ai::triage_answer(json{{"kind", "security"}, {"interest", 3}, {"line", "adds a length check"}, {"confidence", 0.9}});
  REQUIRE(good);
  CHECK(good->kind == "security");
  CHECK(good->interest == 3);
  CHECK(ai::triage_json(*good)["line"] == "adds a length check");
  // An answer kept when the kind was spelled "behaviour" reads as the kind it is now.
  auto kept = ai::triage_answer(json{{"kind", "behaviour"}, {"interest", 2}, {"line", "calls a new helper"}, {"confidence", 0.7}});
  REQUIRE(kept);
  CHECK(kept->kind == "behavior");
  for (const json& bad : {json{{"kind", "huge"}, {"interest", 1}, {"line", "x"}, {"confidence", 0.5}}, json{{"kind", "cosmetic"}, {"interest", 4}, {"line", "x"}, {"confidence", 0.5}},
                          json{{"kind", "cosmetic"}, {"interest", 1.5}, {"line", "x"}, {"confidence", 0.5}}, json{{"kind", "cosmetic"}, {"interest", 1}, {"confidence", 0.5}},
                          json{{"kind", "cosmetic"}, {"interest", 1}, {"line", "x"}, {"confidence", 2}}, json::array()}) {
    CHECK_FALSE(ai::triage_answer(bad));
  }
  CHECK(ai::find_graph_action("compare.triage") == &ai::triage_action());
  CHECK(ai::triage_action().answer == ai::ActionSpec::Answer::Json);

  // A pair's context: two functions of a corpus program, decompiled.
  Hello hello;
  if (!hello.open()) return;
  const program::Function& fa = hello.function("corpus_main");
  const program::Function& fb = hello.function("main");
  auto da = hello.decompile(fa.entry);
  auto db = hello.decompile(fb.entry);
  REQUIRE(da);
  REQUIRE(db);
  auto context = ai::pair_context(*hello.model, fa, &*da, *hello.model, fb, &*db, {});
  REQUIRE_MESSAGE(context, (context ? "" : context.error().message));
  CHECK((*context)["compare"]["a"]["function"]["name"] == "corpus_main");
  CHECK((*context)["compare"]["b"]["function"]["name"] == "main");
  CHECK((*context)["compare"].contains("blocks"));
  CHECK_FALSE((*context)["compare"]["c_diff"].get<std::string>().empty());

  // Asked with the schema; a first answer of another kind is asked for again.
  test::AiMock mock;
  auto client = std::make_shared<ai::Client>(mock_endpoint(mock));
  test::TempDir none;
  const ai::Prompts prompts(none.path(), {});
  mock.answer(json::array({{{"content", "{\"kind\": \"maybe\", \"interest\": 2, \"line\": \"?\", \"confidence\": 0.5}"}},
                           {{"content", "{\"kind\": \"behavior\", \"interest\": 2, \"line\": \"calls a new helper\", \"confidence\": 0.7}"}}}));
  ai::ActionRequest request;
  request.action = &ai::triage_action();
  request.prompts = &prompts;
  request.context = *context;
  request.capabilities.json_schema = true;
  request.stream = false;
  Finished finished;
  auto run = ai::ActionRun::start(client, request, finished.delta(), finished.done());
  auto answered = finished.wait();
  REQUIRE_MESSAGE(answered, (answered ? "" : answered.error().message));
  CHECK(answered->attempts == 2);
  auto read = ai::triage_answer(answered->answer);
  REQUIRE(read);
  CHECK(read->kind == "behavior");
  CHECK(read->line == "calls a new helper");
  const json asked = mock.requests().back()["body"];
  CHECK(asked["response_format"]["json_schema"]["name"] == "compare.triage");
  CHECK(asked["response_format"]["json_schema"]["schema"]["required"].size() == 4);
  const std::string prompt = asked["messages"][1]["content"].get<std::string>();
  CHECK(prompt.find("function corpus_main") != std::string::npos);
  CHECK(prompt.find("```diff") != std::string::npos);
  CHECK(asked["messages"][3]["content"].get<std::string>().find("\"kind\" is none of") != std::string::npos);

  // A batch over pairs keeps each pair's other function.
  ai::BatchState b;
  b.id = "batch-triage";
  b.action = "compare.triage";
  b.functions = {fa.entry.str()};
  b.other_program = "/other";
  b.others[fa.entry.str()] = fb.entry.str();
  auto again = ai::BatchState::from_json(b.to_json());
  REQUIRE(again);
  CHECK(again->other_program == "/other");
  CHECK(again->others == b.others);
}

TEST_CASE("Translate with the AI: its prompt lists the strings, its answer becomes string_translate items, a person's translation kept unless ticked") {
  using json = nlohmann::json;
  // The prompt: the program, then each string with its type, charset and translation now.
  const json context = {{"program", {{"name", "hello"}, {"language", "x86:LE:64:default"}}},
                        {"language", "English"},
                        {"strings", json::array({{{"address", "00102004"}, {"text", "Bonjour"}, {"type", "string"}, {"charset", "UTF-8"}},
                                                 {{"address", "00102010"}, {"text", "Hallo"}, {"type", "string"}, {"translation", "Hi"}}})}};
  test::TempDir none;
  ai::Prompts builtin(none.path() / "user", {});
  auto messages = builtin.messages("translate", context);
  REQUIRE_MESSAGE(messages.has_value(), (messages ? std::string() : messages.error().message));
  REQUIRE(messages->size() == 2);
  CHECK((*messages)[0]["content"].get<std::string>().find("into English") != std::string::npos);
  const std::string user = (*messages)[1]["content"];
  CAPTURE(user);
  CHECK(user.starts_with("Program: hello\n"));
  CHECK(user.find("- 00102004 (string, UTF-8): Bonjour\n") != std::string::npos);
  CHECK(user.ends_with("- 00102010 (string): Hallo\n  translated now as: Hi"));

  // The answer.
  std::vector<ai::StringToTranslate> strings(2);
  strings[0].address = program::Address{nullptr, 0x102004};
  strings[0].id = "00102004";
  strings[0].text = "Bonjour";
  strings[1].address = program::Address{nullptr, 0x102010};
  strings[1].id = "00102010";
  strings[1].text = "Hallo";
  strings[1].translation = "Hi";
  const json answer = {{"translations", json::array({{{"address", "00102004"}, {"translation", "Hello"}, {"confidence", 0.9}, {"reason", "French"}},
                                                     {{"address", "00102004"}, {"translation", "Good day"}},
                                                     {{"address", "00102010"}, {"translation", "Hello"}, {"language", "German"}},
                                                     {{"address", "00109999"}, {"translation", "Nowhere"}},
                                                     {{"address", "00102010"}, {"translation", "Hi"}}})}};
  REQUIRE(ai::check_shape(ai::translate_action(), answer));
  const ai::ReadAnswer read = ai::read_translations(answer, strings, nullptr);
  REQUIRE(read.proposals.size() == 2);
  const ai::Proposal& first = read.proposals[0];
  CHECK(first.item.op == "string_translate");
  CHECK(first.item.source == changeset::Source::Ai);
  CHECK(first.about == program::kAboutTranslation);
  CHECK(first.now == "Bonjour");
  CHECK(first.proposed == "Hello");
  CHECK(first.confidence == 90);
  CHECK(first.checked);
  // One that replaces a translation someone wrote waits to be ticked.
  const ai::Proposal& second = read.proposals[1];
  CHECK(second.now == "Hi");
  CHECK_FALSE(second.checked);
  CHECK(second.warning == "replaces a translation you wrote");
  CHECK(second.reason == "German");
  // A second for the same string, and one for a string not asked about, are said; "Hi" again changes nothing.
  CHECK(read.dropped.size() == 2);
}

TEST_CASE("a document's sections, and who wrote each: kept as they were, the changer's where changed or new, known again when read back") {
  using ai::SectionAuthor;
  const std::string before = "Intro line.\n\n## Calls\nmain calls greet.\n\n## Strings\n```\n# not a heading in code\n```\n";
  const std::vector<std::string> sections = ai::document_sections(before);
  REQUIRE(sections.size() == 3);
  CHECK(sections[0] == "Intro line.\n\n");
  CHECK(sections[1].starts_with("## Calls"));
  CHECK(sections[2].find("# not a heading in code") != std::string::npos);  // inside a fence, it's code
  CHECK(ai::section_hash("  ## Calls\nx\n\n") == ai::section_hash("## Calls\nx"));  // spaces at either end aside
  CHECK(ai::section_hash("## Calls\nx") != ai::section_hash("## Calls\ny"));
  const std::vector<SectionAuthor> was{{"", "", "", ""}, {"", "ai", "m1", "2026-12-18"}, {"", "you", "", "2026-12-17"}};
  // You change the strings and add a section: the calls stay the AI's, the intro stays unknown.
  const std::string after = "Intro line.\n\n## Calls\nmain calls greet.\n\n## Strings\nNone kept.\n\n## Mine\nA note.\n";
  const std::vector<SectionAuthor> now = ai::authors_after(before, was, after, {.author = "you", .date = "2026-12-19"});
  REQUIRE(now.size() == 4);
  CHECK(now[0].author.empty());
  CHECK((now[1].author == "ai" && now[1].model == "m1" && now[1].date == "2026-12-18"));
  CHECK((now[2].author == "you" && now[2].date == "2026-12-19"));
  CHECK((now[3].author == "you" && now[3].date == "2026-12-19"));
  CHECK(now[3].hash == ai::section_hash("## Mine\nA note.\n"));
  // Kept and read back; the file edited outside, a section it doesn't know has no author.
  test::TempDir sidecar;
  REQUIRE(ai::keep_notes(sidecar.path(), "/p/hello", {after, true, now}));
  const ai::Notes read = ai::read_notes(sidecar.path(), "/p/hello");
  CHECK(read.pinned);
  CHECK(read.authors == now);
  std::filesystem::path md;
  for (const auto& e : std::filesystem::directory_iterator(sidecar.path() / "ai" / "notes")) {
    if (e.path().extension() == ".md") md = e.path();
  }
  REQUIRE_FALSE(md.empty());
  REQUIRE(write_file_atomic(md, "## Calls\nmain calls greet.\n\n## New\nfrom outside\n"));
  const ai::Notes outside = ai::read_notes(sidecar.path(), "/p/hello");
  REQUIRE(outside.authors.size() == 2);
  CHECK(outside.authors[0].author == "ai");
  CHECK(outside.authors[1].author.empty());
}

TEST_CASE("fitting: a function sent as its listing alone keeps the listing longest") {
  nlohmann::json context = {{"function",
                             {{"name", "f"}, {"c", ""}, {"c_with_addresses", ""}, {"callers", nlohmann::json::array({"a", "b"})}, {"callees", nlohmann::json::array({"c"})}, {"strings", nlohmann::json::array()},
                              {"locals", nlohmann::json::array()}, {"truncated", nlohmann::json::array()}}}};
  std::string listing;
  for (int i = 0; i < 100; ++i) listing += "00101000  NOP\n";
  context["function"]["disassembly"] = listing;
  const auto measure = [](const nlohmann::json& c) -> geryon::Result<int> { return static_cast<int>(c["function"]["disassembly"].get<std::string>().size() + 100 * c["function"]["callers"].size()); };
  const auto fitted = geryon::ai::fit_context(context, 700, measure);
  REQUIRE(fitted);
  const nlohmann::json& f = (*fitted)["function"];
  CHECK_FALSE(f["disassembly"].get<std::string>().empty());
  CHECK(f["callers"].empty());
  CHECK(f["truncated"].dump().find("the end of the listing") != std::string::npos);
}
