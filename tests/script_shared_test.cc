// A program the application shares with scripts (gy.program): the script's own view of it, which
// follows what the application changes. The "application" here is an editor on the sample.

#include <doctest/doctest.h>

#include <algorithm>
#include <map>
#include <vector>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <mutex>
#include <thread>

#include "geryon/analysis/manager.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/program/functions.hh"
#include "geryon/script/shared_program.hh"
#include "script_fixture.hh"

using namespace geryon;
using geryon::script::Outcome;
using geryon::test::captured;
using geryon::test::runtime;
using geryon::test::sample_project;

namespace {

/// Runs Python; a failed assertion in it fails the test with its traceback.
bool passes(const char* source) {
  captured().clear();
  const Outcome o = runtime().run_source(source, "shared_test.py");
  const std::string err = captured().take_err();
  CHECK(o.error == "");
  CHECK(err == "");
  return o.ok();
}

/// The application's side: its own view of the sample and an editor on it. Nothing is saved.
struct Application {
  std::unique_ptr<project::Project> project;
  std::filesystem::path item_dir;
  lang::LanguageRegistry languages;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
  std::unique_ptr<edit::Editor> editor;
  std::unique_ptr<changeset::Target> target;
  std::unique_ptr<changeset::Applier> applier;
  std::uint64_t applier_run = 0;
  std::uint64_t applier_commits = 0;
  std::weak_ptr<script::SharedProgram> shared;  ///< told of what requests change
  int requests = 0;
  int applies = 0;  ///< of them, those that asked for changes
  std::vector<std::map<std::string, bool>> analyses;  ///< what each Analyze asked of the analyzers
  bool analyzing = false;                             ///< what it says of itself
  int moved_on = 0;                                   ///< requests refused for a commit it had left
  bool move_on_first = false;                         ///< the next request with a basis finds the program changed
  settings::Context settings;                         ///< where it says the program's settings resolve

  static std::unique_ptr<Application> open(const test::SampleProject& sample) {
    auto app = std::make_unique<Application>();
    auto locator = project::Locator::from_path(sample.gpr);
    REQUIRE(locator.has_value());
    auto project = project::Project::open(*locator);
    REQUIRE(project.has_value());
    app->project = std::move(*project);
    auto file = app->project->real_file("/sample");
    REQUIRE(file.has_value());
    app->item_dir = file->item.data_dir;
    const auto& ghidra = test::real_ghidra();
    auto languages = lang::LanguageRegistry::scan(ghidra->root / "Ghidra" / "Processors");
    REQUIRE(languages.has_value());
    app->languages = std::move(*languages);
    auto database = db::Database::open(app->item_dir);
    REQUIRE(database.has_value());
    auto program = program::Program::open(std::move(*database), "sample", app->languages, *ghidra->profile);
    REQUIRE_MESSAGE(program.has_value(), (program ? std::string() : program.error().message));
    app->program = std::move(*program);
    auto editor = edit::Editor::open(*app->program, app->item_dir);
    REQUIRE_MESSAGE(editor.has_value(), (editor ? std::string() : editor.error().message));
    app->editor = std::move(*editor);
    auto model = listing::ListingModel::open(*app->program, listing::ListingModel::default_config(*app->program));
    REQUIRE(model.has_value());
    app->model = std::move(*model);
    app->editor->use_model(app->model.get());
    app->target = std::make_unique<changeset::Target>(changeset::Target{*app->editor, *app->program, app->model.get(), {}, {}, {}, {}});
    return app;
  }

  [[nodiscard]] program::Address at(std::uint64_t offset) const { return {program->addresses().default_space(), offset}; }

  /// Adds a label as one step, and gives the commit and what it changed: what the application
  /// tells a shared program.
  void label(std::uint64_t offset, const char* name, script::SharedProgram* tell) {
    auto step = editor->step("Add Label", [&]() -> Result<void> {
      auto id = editor->create_label(at(offset), name, 0, editor->user_source());
      if (!id) return std::unexpected(id.error());
      return {};
    });
    REQUIRE_MESSAGE(step.has_value(), (step ? std::string() : step.error().message));
    if (tell != nullptr) tell->changed(snapshot(), editor->changes());
  }

  /// What an application does with a script's request: here at once, on the thread that asks.
  void act(script::SharedProgram::Request request, const script::SharedProgram::Done& done) {
    using Kind = script::SharedProgram::Request::Kind;
    int untaken = 0;
    if (!request.claim->compare_exchange_strong(untaken, 1)) return;
    ++requests;
    const auto tell = [&] {
      if (auto s = shared.lock()) s->changed(snapshot(), editor->changes());
    };
    if (request.kind == Kind::State) {
      return done(changeset::Value::object({{"can_undo", changeset::Value::boolean(editor->can_undo())},
                                            {"can_redo", changeset::Value::boolean(editor->can_redo())},
                                            {"modified", changeset::Value::boolean(editor->changed())},
                                            {"analyzing", changeset::Value::boolean(analyzing)}}));
    }
    if (request.kind == Kind::Analyze) {
      // The stand-in analyzes nothing: it says what an application says when its analysis is over.
      if (analyzing) return done(fail(Errc::InvalidArgument, "analysis is already running"));
      analyses.push_back(request.analyzers);
      return done(changeset::Value::object({{"completed", changeset::Value::boolean(request.analyzers.empty())},
                                            {"messages", changeset::Value::list({changeset::Value::text("said by an analyzer")})},
                                            {"times", changeset::Value::object({{"Stand-in", changeset::Value::real(1.5)}})}}));
    }
    if (request.kind == Kind::Undo || request.kind == Kind::Redo) {
      applier.reset();
      auto moved = request.kind == Kind::Undo ? editor->undo() : editor->redo();
      if (!moved) return done(std::unexpected(moved.error()));
      if (*moved) {
        model->apply(editor->changes());
        tell();
      }
      return done(changeset::Value::boolean(*moved));
    }
    if (request.kind == Kind::Save) return done(changeset::Value());  // the stand-in keeps nothing
    // Worked out against a commit this program has moved on from: the script makes it again.
    if (request.basis != nullptr && move_on_first) {
      move_on_first = false;  // a user's edit lands just before the request is taken up
      label(0x401003, "landed_first", shared.lock().get());
    }
    if (request.basis != nullptr && request.basis.get() != static_cast<const void*>(snapshot().get())) {
      ++moved_on;
      return done(fail(Errc::Locked, std::string(script::kMovedOn)));
    }
    ++applies;
    // A run's items join one step, until something else has changed the program.
    if (request.atomic || applier == nullptr || applier_run != request.run || applier_commits != editor->commits()) {
      applier.reset();
      changeset::ApplyOptions options;
      options.steps = changeset::ApplyOptions::Steps::One;
      options.name = request.name;
      options.collect_changes = true;
      applier = std::make_unique<changeset::Applier>(*target, std::move(options));
      applier_run = request.run;
    }
    changeset::Value made;
    std::optional<Error> failed;
    db::Changes changes;  // of every item: the applier gives each one's as it applies
    for (const changeset::Item& item : request.changes.items) {
      auto one = applier->apply(item);
      db::Changes did = applier->take_changes();
      changes.everything = changes.everything || did.everything;
      changes.records.insert(changes.records.end(), std::make_move_iterator(did.records.begin()), std::make_move_iterator(did.records.end()));
      if (!one) {
        failed = one.error();
        break;
      }
      made = std::move(*one);
    }
    if (changes.everything || !changes.records.empty()) {
      if (auto s = shared.lock()) s->changed(snapshot(), changes);
    }
    applier_commits = editor->commits();
    if (request.atomic) {
      applier.reset();
      // All or nothing: what the block's earlier items did goes back, and can't be redone.
      if (failed && (changes.everything || !changes.records.empty())) {
        auto undone = editor->undo();
        REQUIRE(undone.has_value());
        if (*undone) {
          model->apply(editor->changes());
          tell();
          editor->discard_undone();
        }
      }
    }
    if (failed) return done(std::unexpected(*failed));
    done(std::move(made));
  }

  /// An edit of the application's own, as a user's: renames the symbol at an address.
  void rename(std::uint64_t offset, const char* from, const char* to) {
    applier.reset();
    changeset::ChangeSet one;
    changeset::Item item;
    item.op = "rename";
    item.fields = {{"address", changeset::Value::text(at(offset).str())}, {"name", changeset::Value::text(from)}, {"new_name", changeset::Value::text(to)}};
    one.items.push_back(std::move(item));
    changeset::ApplyOptions options;
    options.name = "Rename";
    options.collect_changes = true;
    changeset::Applier by_user(*target, std::move(options));
    auto done = by_user.apply(one.items.front());
    REQUIRE_MESSAGE(done.has_value(), (done ? std::string() : done.error().message));
    if (auto s = shared.lock()) s->changed(snapshot(), by_user.take_changes());
  }

  /// Shares the program with scripts, writes and all.
  [[nodiscard]] std::shared_ptr<script::SharedProgram> share(std::string read_only_reason = {}) {
    script::SharedProgram::Source source{"sample", "/sample", item_dir, snapshot(), std::move(read_only_reason), settings, {}};
    source.act = [this](script::SharedProgram::Request request, script::SharedProgram::Done done) { act(std::move(request), done); };
    auto made = script::SharedProgram::make(std::move(source));
    shared = made;
    return made;
  }

  [[nodiscard]] std::shared_ptr<const db::Database> snapshot() {
    auto latest = editor->snapshot();
    REQUIRE(latest.has_value());
    return *latest;
  }
};

}  // namespace

TEST_CASE("with no application around, there's no program in front") {
  test::ambient().set({});
  CHECK(passes("assert gy.program is None and gy.here is None and gy.selection is None\n"
               "assert {'program', 'here', 'selection', 'open_project'} <= set(dir(gy))\n"
               "try:\n    gy.no_such_thing\n    raise AssertionError('an attribute that is not there')\nexcept AttributeError as e:\n    assert 'no_such_thing' in str(e)\n"
               // gy.selection is set in the window; here there's none, and reading it still works.
               "try:\n    gy.selection = None\n    raise AssertionError('set with no window')\nexcept RuntimeError as e:\n    assert 'window' in str(e)\n"
               "assert gy.selection is None\n"));
}

TEST_CASE("gy.program is the program in front, gy.here the cursor, gy.selection what's selected") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  auto shared = script::SharedProgram::make({"sample", "/sample", app->item_dir, nullptr, {}, {}});
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x401004}, {{{"ram", 0x401000}, {"ram", 0x40100a}}, {{"ram", 0x401010}, {"ram", 0x401010}}}});
  CHECK(passes(R"py(
p = gy.program
assert isinstance(p, gy.Program) and (p.name, p.path, p.language) == ("sample", "/sample", "x86:LE:64:default") and not p.closed
assert gy.program == p and len(p.functions) == 2                    # one view, however often it's asked for

here = gy.here
assert isinstance(here, gy.Location) and repr(here) == "<Location 00401004 in main>"
assert here.program == p and here.address == 0x401004 and p.address(here) == 0x401004     # address-like
assert here.function.name == "main" and here.instruction.mnemonic == "CALL" and here.data is None and here.symbol is None

sel = gy.selection
assert isinstance(sel, gy.AddressSet) and len(sel) == 12 and [(r.first, r.last) for r in sel] == [(0x401000, 0x40100a), (0x401010, 0x401010)]
assert p.functions["main"].body.ranges[0] == sel.ranges[0]
)py"));

  // The cursor moves: on a symbol, in data, then nowhere in particular; nothing's selected.
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x402001}, {}});
  CHECK(passes("h = gy.here\n"
               "assert h.address == 0x402001 and h.function is None and h.instruction is None and h.data.address == 0x402000 and h.symbol is None, h\n"
               "assert repr(h) == '<Location 00402001>' and len(gy.selection) == 0 and not gy.selection\n"));
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x401010}, {}});
  CHECK(passes("assert gy.here.symbol.name == 'helper' and gy.here.function.name == 'helper'\n"));
  test::ambient().set({shared, std::nullopt, {}});
  CHECK(passes("assert gy.program is not None and gy.here is None and len(gy.selection) == 0\n"));
  test::ambient().set({});
  CHECK(passes("assert gy.program is None\n"));
  shared->close();
}

TEST_CASE("the script's view follows what the application changes, and closes with it") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  auto shared = script::SharedProgram::make({"sample", "/sample", app->item_dir, nullptr, {}, {}});
  test::ambient().set({shared, std::nullopt, {}});
  runtime().reset_console();
  captured().clear();

  // The console holds the program across inputs, as a person would.
  CHECK_FALSE(runtime().console("p = gy.program; (len(p.symbols), 'from_the_app' in p.symbols)").incomplete);
  CHECK(captured().take_out() == "(7, False)\n");

  // The application adds a label. The next input sees it, through the handle it already has.
  app->label(0x401015, "from_the_app", shared.get());
  CHECK_FALSE(runtime().console("(len(p.symbols), p.symbols['from_the_app'].address, p.address('from_the_app'))").incomplete);
  CHECK(captured().take_out() == "(8, Address('00401015'), Address('00401015'))\n");
  CHECK_FALSE(runtime().console("[s.name for s in p.symbols.at(0x401015)], str(p.instructions.at(0x401015))").incomplete);
  CHECK(captured().take_out() == "(['from_the_app'], 'RET')\n");

  // While Python code runs, too: a loop waiting for a label sees it arrive.
  std::thread late([&] {
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    app->label(0x401009, "late_label", shared.get());
  });
  CHECK(passes(R"py(
import time
p = gy.program
assert "late_label" not in p.symbols
deadline = time.time() + 10
while "late_label" not in p.symbols and time.time() < deadline:
    time.sleep(0.005)
assert p.symbols["late_label"].address == 0x401009 and len(p.symbols) == 9
)py"));
  late.join();

  // An undo in the application goes the same way.
  auto undone = app->editor->undo();
  REQUIRE(undone.has_value());
  shared->changed(app->snapshot(), app->editor->changes());
  CHECK(passes("assert 'late_label' not in gy.program.symbols and 'from_the_app' in gy.program.symbols and len(gy.program.symbols) == 8\n"));

  // A second sharing of the program, made now: what isn't saved is in the commit it's given.
  auto second = script::SharedProgram::make({"sample", "/sample", app->item_dir, app->snapshot(), {}, {}});
  test::ambient().set({second, std::nullopt, {}});
  CHECK(passes("q = gy.program\nassert 'from_the_app' in q.symbols and len(q.symbols) == 8 and q.symbols['from_the_app'].source == 'USER_DEFINED'\n"));
  // And on disk there's still only what was saved.
  CHECK(passes(test::with_project("with gy.open_project({project}, read_only=True) as proj:\n    assert 'from_the_app' not in proj.programs['/sample'].symbols\n", *sample).c_str()));

  // The application closes the program: what the console holds says so, and nothing's in front.
  test::ambient().set({shared, std::nullopt, {}});
  shared->close();
  captured().clear();
  CHECK_FALSE(runtime().console("(p.closed, gy.program)").incomplete);
  CHECK(captured().take_out() == "(True, None)\n");
  CHECK_FALSE(runtime().console("len(p.symbols)").incomplete);
  CHECK(captured().take_err().find("the program /sample is closed") != std::string::npos);
  test::ambient().set({});
  second->close();
}

TEST_CASE("a script writes to the application's program through the application") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  auto shared = app->share();
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x401004}, {}});
  runtime().reset_console();
  captured().clear();

  // The application makes the change; the script's view has it before the write returns.
  CHECK(passes(R"py(
p = gy.program
assert not p.read_only and p.read_only_reason is None and not p.can_undo and not p.modified
helper = p.functions["helper"]
helper.name = "answer"
assert helper.name == "answer" and p.functions["answer"] == helper and str(p.instructions.at("main+4")) == "CALL answer"
s = p.symbols.create(gy.here, "the_call")
assert isinstance(s, gy.Symbol) and s.address == 0x401004 and p.address("the_call") == 0x401004      # what it made comes back
p.functions["main"].comment = "from a script"
assert p.can_undo and p.modified
)py"));
  // It is the application's program that changed: its own view reads the same.
  CHECK(app->model->symbols_at(app->at(0x401004)).size() == 1);
  CHECK(app->model->comment_at(app->at(0x401000), 3) == std::optional<std::string>("from a script"));
  // One run, one step of undo, by the run's name.
  REQUIRE(app->editor->undo_names().size() == 1);
  CHECK(app->editor->undo_names().front() == "Python: shared_test.py");

  // Another run is another step; the script undoes and redoes through the application too.
  CHECK(passes(R"py(
p = gy.program
p.functions["answer"].name = "again"
assert p.undo() and [f.name for f in p.functions] == ["main", "answer"] and p.can_redo
assert p.undo() and [f.name for f in p.functions] == ["main", "helper"] and "the_call" not in p.symbols and not p.can_undo and not p.undo()
assert p.redo() and p.redo() and not p.redo() and [f.name for f in p.functions] == ["main", "again"]
p.save()
)py"));
  CHECK(app->editor->undo_names().size() == 2);

  // What the application's rules refuse is a conflict here as anywhere, and changes nothing.
  CHECK(passes(R"py(
p = gy.program
try:
    p.functions.create("main")
    raise AssertionError("a second function at main")
except gy.Conflict as e:
    assert "already" in str(e).lower()
assert len(p.functions) == 2
)py"));

  // A program the application can't change says why.
  auto locked = Application::open(*sample);
  auto reading = locked->share("it is checked out by someone else");
  test::ambient().set({reading, std::nullopt, {}});
  CHECK(passes(R"py(
p = gy.program
assert p.read_only and p.read_only_reason == "it is checked out by someone else"
try:
    p.functions["main"].name = "x"
    raise AssertionError("a program that can't be changed was")
except gy.ReadOnly as e:
    assert "checked out by someone else" in str(e)
)py"));
  CHECK(locked->requests == 0);
  test::ambient().set({});
  shared->close();
  reading->close();
}

TEST_CASE("the cookbook's recipes run on the program in front, with the cursor for their place") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  auto shared = app->share();
  const std::filesystem::path scripts = GERYON_EXAMPLE_SCRIPTS;
  // Runs one with nothing after its path, as the application runs a script; what it printed.
  const auto run = [&](const char* file) {
    captured().clear();
    const Outcome o = runtime().run_file(scripts / file);
    CHECK(o.error == "");
    CHECK(captured().take_err() == "");
    return captured().take_out();
  };

  // The cursor is in helper: that is the function asked about.
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x401012}, {}});
  CHECK(run("who_calls.py") == "00401004  main                      CALL helper\n1 calls to helper\n");
  CHECK(app->applies == 0);
  // A decorated recipe takes the program in front, its other parameters at their defaults.
  CHECK(run("functions_matching.py") == "Functions matching *: 2\naddress   name    size\n--------  ------  ----\n00401000  main      11\n00401010  helper     6\n");

  // A recipe's transaction is one request of the application, and one step of its undo; a dry
  // run asks nothing of it until it is applied.
  CHECK(run("comment_calls.py") == "1 calls commented\n");
  CHECK(app->applies == 1);
  CHECK(run("tag_roots.py") == "00401000  main\n1 roots\n");
  CHECK(app->applies == 2);
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x401004}, {}});
  CHECK(run("nop_out.py") == "00401004: CALL helper -> 5 NOP\n");
  CHECK(app->applies == 3);
  CHECK(run("rename_by_pattern.py").ends_with("renamed: 0\n"));
  CHECK(app->applies == 3);
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x402008}, {}});
  CHECK(run("define_struct.py") == "00402008: pair, 8 bytes\n  +0  dword    first\n  +4  dword    second\n");
  CHECK(app->applies == 4);

  // A recipe's lines pasted into the console run as the file does; one with no place to work
  // on says so there, and the console goes on.
  const auto enter = [&](const std::string& source) {
    captured().clear();
    const script::ConsoleResult entered = runtime().console(source);
    CHECK(entered.error == "");
    CHECK_FALSE(entered.incomplete);
    return captured().take_out() + captured().take_err();
  };
  const auto paste = [&](const char* file) {
    std::ifstream in(scripts / file);
    const std::string source((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    REQUIRE(!source.empty());
    return enter(source);
  };
  runtime().reset_console();
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x401012}, {}});
  CHECK(paste("constant_returns.py") == "00401010  helper returns 0x2a\n");
  CHECK(paste("functions_by_size.py").ends_with("2 functions\n"));
  test::ambient().set({shared, std::nullopt, {}});
  CHECK(paste("who_calls.py") == "put the cursor in a function, or name one after the program\n");
  CHECK(enter("len(p.functions)") == "2\n");

  // None of them saved: the program is the application's to save. Each is a step to take back.
  CHECK(passes(R"py(
p = gy.program
assert p.modified and str(p.instructions.at(0x401004)) == "NOP" and "ROOT" in p.functions["main"].tags
assert p.data.at(0x402008).type == "pair" and p.undo() and p.data.at(0x402008).type == "dword" and "/recipes/pair" not in p.types
assert p.undo() and str(p.instructions.at(0x401004)) == "CALL helper" and p.comments.get(0x401004, "post") == "undefined helper()"
assert p.undo() and "ROOT" not in p.functions["main"].tags and not any(b.category == "roots" for b in p.bookmarks)
assert p.undo() and p.comments.get(0x401004, "post") is None and not p.can_undo
)py"));
  test::ambient().set({});
}

TEST_CASE("a declared script runs on the program in front with a dialog's values, the cursor for what isn't given") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  auto shared = app->share();
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x401012}, {}});
  const std::filesystem::path scripts = GERYON_EXAMPLE_SCRIPTS;
  test::TempDir dir;
  dir.write("where.py",
            "import geryon as gy\n"
            "@gy.script\n"
            "def where(p: gy.Program, fn: gy.Function, at: gy.Address, note: str = 'none', times: int = 1):\n"
            "    print(p.name, fn.name, at, note * times)\n"
            "    fn.comment = note\n");
  // Run as the application runs one: on a thread of its own, with what its dialog gave.
  const auto run = [&](const std::filesystem::path& file, std::string values) {
    std::string out;
    std::mutex mutex;
    script::RunControl control;
    const script::RunContext context{.label = "Dialog run",
                                     .output = [&](std::string_view text, bool) {
                                       std::lock_guard lock(mutex);
                                       out.append(text);
                                     },
                                     .values = std::move(values)};
    script::Outcome outcome;
    std::thread running([&] { outcome = runtime().run_file(file, {}, context, control); });
    running.join();
    CHECK(outcome.error == "");
    return out;
  };
  CHECK(run(scripts / "functions_matching.py", R"({"pattern": "h*", "least": 1})") ==
        "Functions matching h*: 1\naddress   name    size\n--------  ------  ----\n00401010  helper     6\n");
  // A function and an address left out are where the cursor is; given, anything address-like.
  CHECK(run(dir.path() / "where.py", R"({"note": "ab", "times": 2})") == "sample helper 00401012 abab\n");
  CHECK(app->applies == 1);  // its write, through the application, named for the run
  CHECK(run(dir.path() / "where.py", R"({"fn": "main", "at": "main+4"})") == "sample main 00401004 none\n");
  CHECK(passes(R"py(
p = gy.program
assert p.functions["helper"].comment == "ab" and p.functions["main"].comment == "none"
)py"));
  test::ambient().set({});
}

TEST_CASE("the application's program is decompiled as the application's settings have it, function by function") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  // Where the application says the program's settings resolve, and what its windows have read
  // into the store for it: the program's own, and main's.
  const decomp::ProgramScopes scopes = decomp::program_scopes({}, "/projects/fixture.gpr", "/sample");
  const settings::Context of_main = scopes.of(std::string("ram-0000000000401000"));
  app->settings = scopes.context;
  settings::Store& store = test::settings_store();
  REQUIRE(store.set("decompiler.display.comment_style", std::string("cplusplus"), settings::Scope::Program, scopes.context.program));
  REQUIRE(store.set("decompiler.display.comments.eol", false, settings::Scope::Function, of_main.function));
  REQUIRE(store.set("decompiler.expert.group.deadcode", std::string("off"), settings::Scope::Function, scopes.of(std::string("ram-0000000000401010")).function));
  auto shared = app->share();
  test::ambient().set({shared, script::Ambient::Place{"ram", 0x401004}, {}});
  CHECK(passes(R"py(
p = gy.program
main, helper = p.functions["main"], p.functions["helper"]
d = gy.decompiler
style, comments, dead = d.options["commentstyle"], d.options["commentinstruction"], d.groups["deadcode"]
assert style.sent() == [] and style.sent(p) == style.sent(main) == [("cplusplus",)]
assert ("user1", "on") in comments.sent(p) and ("user1", "on") not in comments.sent(main)
assert (dead.value(), dead.value(p), dead.value(main), dead.value(helper)) == ("default", "default", "default", "off")
assert dead.enabled(main) and not dead.enabled(helper) and not d.rules["earlyremoval"].enabled(helper)

c = main.decompile().c
assert "// Where it all starts." in c and "calls the helper" not in c
assert "unaff_retaddr" in helper.decompile().c and "unaff_retaddr" not in helper.decompile(groups={"deadcode": True}).c
assert {x.function.name: x.c for x in p.decompile_many()} == {"main": c, "helper": helper.decompile().c}
)py"));

  // The application changes a setting: the next decompile has it, with nothing told to the script.
  REQUIRE(store.set("decompiler.display.comments.eol", true, settings::Scope::Function, of_main.function));
  CHECK(passes(R"py(
assert "// calls the helper" in gy.program.functions["main"].decompile().c
)py"));

  test::ambient().set({});
  store.replace_layers(settings::Scope::Program, scopes.context.program, {});
  store.replace_layers(settings::Scope::Function, of_main.function, {});
  store.replace_layers(settings::Scope::Function, scopes.of(std::string("ram-0000000000401010")).function, {});
}

TEST_CASE("a block on the application's program is the script's own until it ends, then all or nothing") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  auto shared = app->share();
  test::ambient().set({shared, std::nullopt, {}});

  // Inside, the script sees what it wrote and the application has none of it; at the end the
  // application is asked once, for all of it, as one step by the block's name.
  CHECK(passes(R"py(
p = gy.program
main, helper = p.functions["main"], p.functions["helper"]
with p.transaction("Name things"):
    helper.name = "answer"
    assert helper.name == "answer" and str(p.instructions.at("main+4")) == "CALL answer"
    s = p.symbols.create(0x401009, "after_call")
    assert s.address == 0x401009 and p.address("after_call") == 0x401009
    main.comment = "inside"
    with p.transaction("inner"):
        main.add_tag("SEEN")
    assert main.tags == ["SEEN", "START"] and helper.decompile().c.startswith("\nundefined8 answer(void)")
    for whole in (p.undo, p.redo, p.save):                # a block is all or nothing
        try:
            whole()
            raise AssertionError(f"{whole.__name__} inside a transaction")
        except ValueError:
            pass
assert (helper.name, main.comment, main.tags, p.address("after_call")) == ("answer", "inside", ["SEEN", "START"], 0x401009)
assert p.can_undo
)py"));
  CHECK(app->applies == 1);
  REQUIRE(app->editor->undo_names().size() == 1);
  CHECK(app->editor->undo_names().front() == "Name things");
  CHECK(app->model->comment_at(app->at(0x401000), 3) == std::optional<std::string>("inside"));

  // An exception leaving it asks the application for nothing, and the script's view is as before.
  CHECK(passes(R"py(
p = gy.program
helper = p.functions["answer"]
try:
    with p.transaction("Half done"):
        helper.name = "half"
        p.symbols.create(0x401001, "half_label")
        assert helper.name == "half"
        raise RuntimeError("stop")
except RuntimeError:
    pass
assert helper.name == "answer" and "half_label" not in p.symbols
with p.transaction("Nothing"):
    pass
)py"));
  CHECK(app->applies == 1);
  CHECK(app->editor->undo_names().size() == 1);

  // What the application changes meanwhile waits for the block's end; a block whose changes the
  // program no longer takes raises a conflict and applies none of them.
  captured().when_printed([&](std::string_view text) {
    if (text.find("the user renames it") != std::string_view::npos) app->rename(0x401010, "answer", "renamed_by_the_user");
  });
  CHECK(passes(R"py(
p = gy.program
helper = p.functions["answer"]
try:
    with p.transaction("Too late"):
        helper.name = "by_the_script"
        p.functions["main"].comment = "not kept"
        print("the user renames it")                       # and the application does, here
        assert helper.name == "by_the_script"              # which the block doesn't see
    raise AssertionError("a block was applied over a program that had moved on")
except gy.Conflict as e:
    assert str(e) == "none of the transaction's changes were made: rename: no symbol answer at ram:401010", str(e)
assert helper.name == "renamed_by_the_user" and p.functions["main"].comment == "inside"
)py"));
  captured().when_printed({});
  CHECK(app->model->comment_at(app->at(0x401000), 3) == std::optional<std::string>("inside"));
  CHECK(app->editor->undo_names().size() == 2);  // the user's rename, and nothing of the block

  // A dry run asks the application for nothing; applied, it is one request and one step.
  const int before = app->applies;
  CHECK(passes(R"py(
p = gy.program
helper = p.functions["renamed_by_the_user"]
with gy.dry_run(label="Suggested") as cs:               # of the program in front
    helper.name = "suggested"
    p.bookmarks.add(helper, "suggested name")
    assert helper.name == "suggested" and len(p.bookmarks.at(helper)) == 1
assert helper.name == "renamed_by_the_user" and p.bookmarks.at(helper) == [] and len(cs) == 2 and cs.label == "Suggested"
)py"));
  CHECK(app->applies == before);
  CHECK(passes(R"py(
p = gy.program
with p.dry_run("Suggested") as cs:
    p.functions["renamed_by_the_user"].name = "suggested"
cs.apply()
assert p.functions.get("suggested") is not None and p.undo() and p.functions.get("suggested") is None
)py"));
  CHECK(app->applies == before + 1);
  test::ambient().set({});
  shared->close();
}

TEST_CASE("p.analyze() on the application's program is the application's analysis, and the script waits for it") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  auto shared = app->share();
  test::ambient().set({shared, std::nullopt, {}});
  CHECK(passes(R"py(
p = gy.program
assert not p.analyzing
done = p.analyze()
assert done and done.completed and done.messages == ["said by an analyzer"] and done.times == {"Stand-in": 1.5}, repr(done)
)py"));
  REQUIRE(app->analyses.size() == 1);
  CHECK(app->analyses[0].empty());  // the program's own options, and nothing over them

  // `only` turns every other analyzer off; `disable` those it names. One the window stopped isn't complete.
  CHECK(passes(R"py(
p = gy.program
stopped = p.analyze(only=["Function Start Search"], disable=["Function Start Search"])
assert not stopped and not stopped.completed and repr(stopped).startswith("<Analysis stopped: ")
p.analyze(disable=["Decompiler Parameter ID"])
)py"));
  REQUIRE(app->analyses.size() == 3);
  CHECK(app->analyses[1].size() > 10);
  CHECK(std::ranges::none_of(app->analyses[1], [](const auto& a) { return a.second; }));
  CHECK(app->analyses[2] == std::map<std::string, bool>{{"Decompiler Parameter ID", false}});

  // A name that isn't an analyzer's never reaches the application; one already analyzing is a conflict.
  app->analyzing = true;
  CHECK(passes(R"py(
p = gy.program
try:
    p.analyze(only=["No Such Analyzer"])
    raise AssertionError("an analyzer that isn't was taken")
except ValueError:
    pass
assert p.analyzing
try:
    p.analyze()
    raise AssertionError("two analyses at once")
except gy.Conflict as e:
    assert str(e) == "analysis is already running", str(e)
)py"));
  CHECK(app->analyses.size() == 3);
  test::ambient().set({});
  shared->close();
}

// What scripts' writes during analysis found: the editor moves between the window's view of the
// program and an analysis run's, and a run's view goes when the run is over.
TEST_CASE("an editor that goes on with another view of the program keeps nothing read through one that's gone") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  const auto signature = [](const char* entry, const char* parameter) {
    changeset::Item item;
    item.op = "function_update";
    item.fields = {{"entry", changeset::Value::text(entry)},
                   {"params", changeset::Value::list({changeset::Value::object({{"name", changeset::Value::text(parameter)}, {"type", changeset::Value::text("int")}})})},
                   {"return", changeset::Value::text("void")}};
    return item;
  };
  // Custom storage on keeps each parameter where the calling convention had put it: the editor
  // works that out from the conventions and the types, which it reads through the view it has.
  const auto custom = [](const char* entry, bool on) {
    changeset::Item item;
    item.op = "function_flag";
    item.fields = {{"entry", changeset::Value::text(entry)}, {"flag", changeset::Value::text("custom")}, {"on", changeset::Value::boolean(on)}};
    return item;
  };
  changeset::ApplyOptions options;
  options.collect_changes = true;
  {
    // A second view, as an analysis run has one.
    auto database = db::Database::open(app->editor->writer().shared_store());
    REQUIRE(database.has_value());
    auto view = program::Program::open(std::move(*database), "sample", app->languages, *test::real_ghidra()->profile);
    REQUIRE_MESSAGE(view.has_value(), (view ? std::string() : view.error().message));
    auto model = listing::ListingModel::open(**view, listing::ListingModel::default_config(**view));
    REQUIRE(model.has_value());
    app->editor->use_program(**view);
    app->editor->use_model(model->get());
    changeset::Target target{*app->editor, **view, model->get(), {}, {}, {}, {}};
    changeset::Applier through_view(target, options);
    db::Changes changes;
    // The signatures bring `int` into the program, and what's been read of the types is read
    // again after a step that changes them; the flag changes none, and leaves what it read through
    // this view in the editor.
    for (const changeset::Item& item : {signature("ram:00401000", "count"), signature("ram:00401010", "value"), custom("ram:00401000", true)}) {
      auto made = through_view.apply(item);
      REQUIRE_MESSAGE(made.has_value(), (made ? std::string() : made.error().message));
      db::Changes did = through_view.take_changes();
      changes.records.insert(changes.records.end(), std::make_move_iterator(did.records.begin()), std::make_move_iterator(did.records.end()));
    }
    // Back to the first view, which takes what was done; then the second goes.
    app->editor->use_program(*app->program);
    app->editor->use_model(app->model.get());
    edit::Editor::follow(*app->program, app->snapshot(), changes);
    app->model->apply(changes);
  }
  // Through the first view, the same of the other function: read through a view that's there.
  changeset::Applier through_first(*app->target, options);
  auto made = through_first.apply(custom("ram:00401010", true));
  REQUIRE_MESSAGE(made.has_value(), (made ? std::string() : made.error().message));
  // Both parameters are kept where the convention puts a first int.
  for (const std::uint64_t entry : {0x401000ULL, 0x401010ULL}) {
    const auto found = app->model->functions().entries().find(app->at(entry));
    REQUIRE(found != app->model->functions().entries().end());
    REQUIRE(found->second->params.size() == 1);
    CHECK(found->second->custom_storage());
    CHECK(program::storage_string(found->second->params[0].storage, app->program->registers()) == "EDI:4");
  }
}

TEST_CASE("a decompiler edit of the application's program brings its decompile, good for the commit it was made of") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  auto shared = app->share();
  test::ambient().set({shared, std::nullopt, {}});
  const auto locals_of_main = [&] {
    std::vector<std::string> names;
    const auto found = app->model->functions().entries().find(app->at(0x401000));
    REQUIRE(found != app->model->functions().entries().end());
    for (const program::Variable& v : app->model->functions().local_variables(*found->second)) names.push_back(v.name);
    return names;
  };

  // The script decompiles its own view; the application, which decompiles nothing, makes the edit
  // from what the item brought.
  CHECK(passes(R"py(
p = gy.program
main, helper = p.functions["main"], p.functions["helper"]
helper.signature = "int helper(void)"
main.return_type = "int"
main.decompile().rename("iVar1", "result")
assert [v.name for v in main.locals] == ["result"] and "result = helper();" in main.decompile().c
)py"));
  CHECK(app->moved_on == 0);
  CHECK(locals_of_main() == std::vector<std::string>{"result"});

  // The program changes between the decompile and the application's taking the edit up: the
  // application says so, and the script makes it again of the program as it is.
  app->move_on_first = true;
  CHECK(passes(R"py(
p = gy.program
main = p.functions["main"]
main.decompile().retype("result", "long")
assert [(v.name, v.type) for v in main.locals] == [("result", "long")] and "landed_first" in p.symbols
)py"));
  CHECK(app->moved_on == 1);

  // In a block the edits are the script's own until the end, then one request for the commit the
  // block began at.
  const int before = app->applies;
  CHECK(passes(R"py(
p = gy.program
main = p.functions["main"]
with p.transaction("Decompiler names"):
    main.decompile().rename("result", "in_block")
    main.comment = "with a comment"
    assert [v.name for v in main.locals] == ["in_block"]
assert [v.name for v in main.locals] == ["in_block"] and main.comment == "with a comment"
)py"));
  CHECK(app->applies == before + 1);
  CHECK(locals_of_main() == std::vector<std::string>{"in_block"});
  CHECK(app->editor->undo_names().front() == "Decompiler names");  // the latest step, and one step

  // A block the program moved under makes none of its changes: its decompiles were of the
  // program as it was.
  captured().when_printed([&](std::string_view text) {
    if (text.find("the user labels it") != std::string_view::npos) app->label(0x401005, "meanwhile", shared.get());
  });
  CHECK(passes(R"py(
p = gy.program
main = p.functions["main"]
try:
    with p.transaction("Too late"):
        main.decompile().rename("in_block", "never")
        print("the user labels it")
    raise AssertionError("a block's decompiler edit was applied over a program that had moved on")
except gy.Conflict as e:
    assert "decompiler edits" in str(e), str(e)
assert [v.name for v in main.locals] == ["in_block"] and "meanwhile" in p.symbols
)py"));
  captured().when_printed({});
  CHECK(locals_of_main() == std::vector<std::string>{"in_block"});
  test::ambient().set({});
  shared->close();
}

TEST_CASE("an extension's column is computed for its table's program, not the one in front") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  auto shared = script::SharedProgram::make({"sample", "/sample", app->item_dir, nullptr, {}, {}});
  test::ambient().set({});  // no program in front: the table's is the one
  test::TempDir dir;
  dir.write("cols.py", R"py(
import geryon as gy


@gy.column("Size", numeric=True)
def size(fn):
    return fn.size


@gy.column("Loud", table="symbol_table")
def loud(symbol):
    return symbol.name.upper()


@gy.column("Bad")
def bad(fn):
    raise ValueError("no " + fn.name)


@gy.column("Where")
def where(fn):
    return f"{gy.program.name} {gy.here} {fn.name}"


@gy.column("Plain", table="data")
def plain(data):
    return data.is_string


@gy.annotation("Kind")
def kind(unit):
    return type(unit).__name__ if unit.address != 0x401004 else None


@gy.annotation("Loud")
def loud(unit):
    if isinstance(unit, gy.Instruction) and unit.mnemonic == "RET":
        raise RuntimeError("no returns")
    return getattr(unit, "mnemonic", "data").lower()


@gy.annotation("Calls", where="decompiler")
def calls(fn):
    return {fn.address: "starts " + fn.name, fn.address + 4: None, "helper": "it calls"} if fn.name == "main" else None
)py");
  REQUIRE(runtime().load_extensions({dir.path() / "cols.py"}).has_value());
  captured().clear();
  const auto cells = [&](const std::string& request) {
    auto computed = runtime().compute_cells(request, shared);
    REQUIRE(computed.has_value());
    return *computed;
  };
  // A row of each: its function, none at an address without one; a number is one.
  CHECK(cells(R"({"column": "cols.size", "rows": [{"address": "ram:401000"}, {"address": "ram:401010"}, {"address": "ram:402000"}]})") ==
        R"([{"text": "11", "number": 11}, {"text": "6", "number": 6}, {"text": ""}])");
  CHECK(cells(R"({"column": "cols.where", "rows": [{"address": "ram:401010"}]})") == R"([{"text": "sample None helper"}])");
  // A symbol by its full name among those at its address.
  CHECK(cells(R"({"column": "cols.loud", "rows": [{"address": "ram:401010", "name": "dup"}, {"address": "ram:401010", "name": "helper"}]})") ==
        R"([{"text": "DUP"}, {"text": "HELPER"}])");
  CHECK(cells(R"({"column": "cols.plain", "rows": [{"address": "ram:402000"}, {"address": "ram:401000"}]})") == R"([{"text": "yes"}, {"text": ""}])");
  CHECK(captured().take_err() == "");
  // One that raises: each cell says so, and the first is reported.
  CHECK(cells(R"({"column": "cols.bad", "rows": [{"address": "ram:401000"}, {"address": "ram:401010"}]})") ==
        R"([{"text": "ValueError: no main", "error": true}, {"text": "ValueError: no helper", "error": true}])");
  const std::string errors = captured().take_err();
  CHECK(errors.find("The column cols.bad failed at ram:401000:\nTraceback") != std::string::npos);
  CHECK(errors.find("ram:401010") == std::string::npos);
  // The listing's annotations of each code unit together; one hidden; one that raises says so.
  CHECK(cells(R"({"column": "@listing", "rows": [{"address": "ram:401000"}, {"address": "ram:401004"}, {"address": "ram:402000"}]})") ==
        R"([{"text": "Instruction  \u00b7  push"}, {"text": "call"}, {"text": "Data  \u00b7  data"}])");
  CHECK(cells(R"({"column": "@listing", "hidden": ["cols.kind"], "rows": [{"address": "ram:40100a"}, {"address": "ram:403000"}]})") ==
        R"([{"text": "Loud: RuntimeError: no returns", "error": true}, {"text": ""}])");
  CHECK(captured().take_err().find("The annotation cols.loud failed at ram:40100a:\nTraceback") != std::string::npos);
  // The decompiler's: texts by the address each is of, None left out.
  CHECK(cells(R"({"column": "@decompiler", "rows": [{"address": "ram:401000"}, {"address": "ram:401010"}]})") ==
        R"([{"text": "[[\"ram:401000\", \"starts main\"], [\"ram:401010\", \"it calls\"]]"}, {"text": "[]"}])");
  // A column that's gone: empty cells; and gy.program is the one in front again after.
  CHECK(cells(R"({"column": "cols.gone", "rows": [{"address": "ram:401000"}]})") == R"([{"text": ""}])");
  CHECK(passes("assert gy.program is None\n"));
  REQUIRE(runtime().load_extensions({}).has_value());
  shared->close();
}

TEST_CASE("an extension's analyzer works on the analysis's own program, its writes the analysis's steps") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  auto app = Application::open(*sample);
  test::ambient().set({});
  test::TempDir dir;
  dir.write("an.py", R"py(
import geryon as gy


@gy.analyzer("Comment functions", kind="functions", priority="function+1")
def comment(p, addresses):
    """Comments each new function."""
    print("given", p.name, [(str(r.first), str(r.last)) for r in addresses])
    for fn in p.functions.where(within=addresses):
        fn.comment = "seen by Python"
        print("now", fn.name, fn.comment)  # what it wrote, read back at once
    for what in (p.undo, p.save, lambda: p.analyze(), p.dry_run().__enter__):
        try:
            what()
        except gy.Error as e:
            print("refused:", str(e).rpartition("which ")[2])
    global kept
    kept = p


@gy.analyzer("Fails", kind="data", priority=42, default=False, description="It fails.")
def fails(p, addresses):
    raise RuntimeError("an analyzer's mistake")
)py");
  auto loaded = runtime().load_extensions({dir.path() / "an.py"});
  REQUIRE(loaded.has_value());
  CHECK(loaded->find(R"("id": "an.comment", "path": )") != std::string::npos);
  CHECK(loaded->find(R"("kind": "functions", "priority": 501, "default": true, "description": "Comments each new function.")") != std::string::npos);
  CHECK(loaded->find(R"("kind": "data", "priority": 42, "default": false, "description": "It fails.")") != std::string::npos);

  analysis::Manager manager(*app->editor, *app->model, test::real_ghidra()->root);
  std::vector<std::string> published;
  manager.set_published([&](const db::Changes& changes) {
    for (const db::RecordChange& c : changes.records) published.push_back(c.table);
  });
  script::AnalysisView view;
  view.program = std::shared_ptr<program::Program>(app->program.get(), [](program::Program*) {});
  view.model = app->model.get();
  view.editor = app->editor.get();
  view.path = "/sample";
  view.step = [&](const std::string& name, const std::function<Result<void>()>& body) { return manager.step(name, body); };
  captured().clear();
  script::RunControl control;
  const Outcome outcome = runtime().run_analyzer("an.comment", view, {{"ram", 0x401000, 0x40100f}}, {}, control);
  CHECK(outcome.error == "");
  CHECK(outcome.ok());
  CHECK(captured().take_out() ==
        "given sample [('00401000', '0040100f')]\nnow main seen by Python\n"
        "refused: an undo can't be in\nrefused: a save can't be in\nrefused: another analysis can't be in\nrefused: a dry run can't be in\n");
  // Made as the analysis's steps: in the editor, in the model, and published as its own are.
  const program::Function* main = nullptr;
  for (const program::Function& f : app->model->functions().all()) {
    if (f.entry == app->at(0x401000)) main = &f;
  }
  REQUIRE(main != nullptr);
  CHECK_FALSE(published.empty());
  CHECK(app->editor->changed());
  // Its view closed as it ended: what Python kept of it says so.
  captured().clear();
  CHECK_FALSE(runtime().console("len(gy._extensions.points['analyzers']['an.comment']['function'].__globals__['kept'].functions)").incomplete);
  const std::string closed = captured().take_err();
  const std::string said = closed + captured().take_out();
  CHECK_MESSAGE(closed.find("the program /sample is closed") != std::string::npos, said);
  // One that raises ends as a script does; one there isn't, says so.
  script::RunControl second;
  const Outcome failed = runtime().run_analyzer("an.fails", view, {{"ram", 0x402000, 0x402003}}, {}, second);
  CHECK(failed.exit_code == 1);
  CHECK(failed.error.find("RuntimeError: an analyzer's mistake") != std::string::npos);
  CHECK(failed.error.find("an.py") != std::string::npos);
  script::RunControl third;
  CHECK(runtime().run_analyzer("an.gone", view, {}, {}, third).error.find("no extension has an analyzer an.gone") != std::string::npos);
  REQUIRE(runtime().load_extensions({}).has_value());
  runtime().reset_console();
}
