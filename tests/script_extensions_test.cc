// Extensions: modules imported from extensions folders, what they declare, and their actions run
// as script runs.

#include <doctest/doctest.h>

#include <mutex>
#include <string>
#include <string_view>

#include "geryon/settings/store.hh"
#include "script_fixture.hh"

using namespace geryon;
using geryon::script::Outcome;
using geryon::test::captured;
using geryon::test::runtime;

namespace {

/// What the console prints of an expression, run there.
std::string console_value(const std::string& source) {
  captured().clear();
  CHECK_FALSE(runtime().console(source).incomplete);
  return captured().take_out();
}

/// What a run of its own printed.
struct Sink {
  std::mutex mutex;
  std::string out, err;
  [[nodiscard]] std::function<void(std::string_view, bool)> fn() {
    return [this](std::string_view text, bool error) {
      std::lock_guard lock(mutex);
      (error ? err : out).append(text);
    };
  }
};

constexpr const char* kSizes = R"py(
import geryon as gy

print("sizes imported")
fewest = gy.setting("fewest", 3, doc="The fewest to count.")


@gy.action("Count functions", context="listing", menu="Tools/Count", key="Ctrl+Alt+Shift+K")
def count(times: int = 1, who: str = "you"):
    """Counts, for someone."""
    for _ in range(times):
        print("counted for", who, gy.settings[fewest])


@gy.action("Fail")
def fail():
    raise RuntimeError("it went wrong")


@gy.action("On a function")
def on_function(fn: gy.Function):
    print(fn.name)


@gy.on("program.opened")
def opened(event):
    print("opened", event)
)py";

}  // namespace

TEST_CASE("extensions are imported, and say what they declared or why they failed") {
  test::TempDir dir;
  dir.write("ext/sizes.py", kSizes);
  dir.write("ext/broken.py", "import geryon as gy\n\n@gy.action('Never')\ndef never():\n    pass\n\nraise ValueError('broken on purpose')\n");
  dir.write("ext/odd.py", "import geryon as gy\n\n@gy.action('Odd')\ndef odd(x: dict):\n    pass\n");
  dir.write("ext/pkg/__init__.py", "import geryon as gy\nfrom . import sub\ndepth = gy.setting('depth', 2, doc='How deep.')\n\n@gy.action('Top')\ndef top():\n    print('top', gy.settings[depth])\n");
  dir.write("ext/pkg/sub.py", "import geryon as gy\n\n@gy.action('Deep', context='decompiler')\ndef deep():\n    print('deep')\n");
  captured().clear();
  auto loaded = runtime().load_extensions({dir.path() / "ext/sizes.py", dir.path() / "ext/broken.py", dir.path() / "ext/odd.py", dir.path() / "ext/pkg"});
  REQUIRE(loaded.has_value());
  const std::string& json = *loaded;
  // What each printed as it was imported goes to the runtime's output, and why one failed.
  CHECK(captured().take_out() == "sizes imported\n");
  const std::string errors = captured().take_err();
  CHECK(errors.find("broken.py wasn't loaded:") != std::string::npos);
  CHECK(errors.find("ValueError: broken on purpose") != std::string::npos);
  CHECK(errors.find("odd.py wasn't loaded:") != std::string::npos);
  CHECK(errors.find("isn't one a dialog or the command line can take") != std::string::npos);
  // The loader's frames and the import machinery's aren't the extension's: its own come first.
  CHECK(errors.find("importlib") == std::string::npos);
  CHECK(errors.find("Traceback (most recent call last):\n  File \"" + (dir.path() / "ext/broken.py").string()) != std::string::npos);
  // Each action, by its module and function, with what its decorator said; one that failed declared nothing.
  CHECK(json.find(R"("id": "sizes.count")") != std::string::npos);
  CHECK(json.find(R"("context": "listing")") != std::string::npos);
  CHECK(json.find(R"("menu": "Tools/Count")") != std::string::npos);
  CHECK(json.find(R"("description": "Counts, for someone.")") != std::string::npos);
  CHECK(json.find(R"("id": "pkg.top")") != std::string::npos);
  CHECK(json.find(R"("id": "pkg.sub.deep")") != std::string::npos);
  CHECK(json.find("broken.never") == std::string::npos);
  CHECK(console_value("sorted(gy._extensions.points['actions'])") == "['pkg.sub.deep', 'pkg.top', 'sizes.count', 'sizes.fail', 'sizes.on_function']\n");
  CHECK(console_value("[h['event'] for h in gy._extensions.points['hooks'].values()]") == "['program.opened']\n");
  // Their settings are their module's: a package's by its own name.
  CHECK(test::settings_store().registry().find("scripts.sizes.fewest") != nullptr);
  CHECK(test::settings_store().registry().find("scripts.pkg.depth") != nullptr);

  // A decorator anywhere else (the console, a script) leaves its function be, and adds nothing.
  CHECK(console_value("@gy.action('Here')\ndef here(): return 7\n\n") == "");
  CHECK(console_value("here(), sorted(gy._extensions.points['actions']) == ['pkg.sub.deep', 'pkg.top', 'sizes.count', 'sizes.fail', 'sizes.on_function']") ==
        "(7, True)\n");
  CHECK(console_value("try:\n    gy.action('x', context='graph')\nexcept ValueError as e:\n    print(e)\n\n") ==
        "an action's context is \"listing\" or \"decompiler\", or None: not 'graph'\n");

  // Imported again, those of the new list alone: the rest are forgotten, modules and all.
  loaded = runtime().load_extensions({dir.path() / "ext/pkg"});
  REQUIRE(loaded.has_value());
  CHECK(loaded->find("sizes.count") == std::string::npos);
  CHECK(console_value("sorted(gy._extensions.points['actions']), any(n.endswith('.sizes') for n in __import__('sys').modules)") ==
        "(['pkg.sub.deep', 'pkg.top'], False)\n");
  loaded = runtime().load_extensions({});
  REQUIRE(loaded.has_value());
  CHECK(console_value("gy._extensions.points['actions']") == "{}\n");
  runtime().reset_console();
}

TEST_CASE("an extension's action runs as a script run does, its parameters as a script's") {
  test::TempDir dir;
  dir.write("sizes.py", kSizes);
  REQUIRE(runtime().load_extensions({dir.path() / "sizes.py"}).has_value());
  captured().clear();

  // Its own output, its values as a dialog gives them: what isn't given has its default.
  Sink sink;
  script::RunControl control;
  Outcome outcome = runtime().run_action("sizes.count", {.label = "Count functions", .output = sink.fn(), .values = R"({"times": 2})"}, control);
  CHECK(outcome.error == "");
  CHECK(outcome.ok());
  CHECK(sink.out == "counted for you 3\ncounted for you 3\n");
  CHECK(captured().take_out() == "");

  // One that raises ends as a script that raises: its traceback, from its own frame on.
  Sink failed;
  script::RunControl second;
  outcome = runtime().run_action("sizes.fail", {.output = failed.fn()}, second);
  CHECK(outcome.exit_code == 1);
  CHECK(outcome.error.find("RuntimeError: it went wrong") != std::string::npos);
  CHECK(outcome.error.find("sizes.py") != std::string::npos);
  CHECK(outcome.error.find("_host.py") == std::string::npos);

  // A Function it takes is in a program: none here.
  script::RunControl third;
  outcome = runtime().run_action("sizes.on_function", {.output = failed.fn(), .values = R"({"fn": "ram:401000"})"}, third);
  CHECK(outcome.exit_code == 1);
  CHECK(outcome.error.find("fn is in a program, and none was given") != std::string::npos);

  // An action the extensions no longer have, and a run canceled before it starts.
  script::RunControl fourth;
  outcome = runtime().run_action("sizes.gone", {.output = failed.fn()}, fourth);
  CHECK(outcome.error.find("no extension has an action sizes.gone") != std::string::npos);
  script::RunControl early;
  runtime().cancel(early);
  outcome = runtime().run_action("sizes.count", {.output = failed.fn()}, early);
  CHECK(outcome.canceled);
  REQUIRE(runtime().load_extensions({}).has_value());
}

TEST_CASE("an extension's hooks are called on the events given them, in order; one that raises is reported and the rest called") {
  test::TempDir dir;
  dir.write("watch.py", R"py(
import geryon as gy


@gy.on("program.opened")
def opened(event):
    print("opened", event["program"], sorted(event))


@gy.on("location.changed")
def moved(event):
    event["address"] = "changed"  # a copy: the next hook sees it as it was
    print("at", event["program"], event.get("address"))


@gy.on("location.changed")
def moved_too(event):
    print("too", event["address"])


@gy.on("program.closed")
def closed(event):
    raise RuntimeError("closing went wrong")


@gy.on("program.closed")
def closed_after(event):
    print("closed", event["program"])


# Two of one name: each is called.
for word in ("one", "two"):
    gy.on("program.opened")(lambda event, word=word: print("lambda", word))
)py");
  REQUIRE(runtime().load_extensions({dir.path() / "watch.py"}).has_value());
  captured().clear();
  REQUIRE(runtime().fire_hooks(R"([{"event": "program.opened", "program": "/a"},
                                   {"event": "location.changed", "program": "/a", "address": "ram:401000"},
                                   {"event": "analysis.done", "program": "/a", "error": null, "canceled": false},
                                   {"event": "program.closed", "program": "/a"}])"));
  CHECK(captured().take_out() == "opened /a ['event', 'program']\nlambda one\nlambda two\nat /a changed\ntoo ram:401000\nclosed /a\n");
  const std::string errors = captured().take_err();
  CHECK(errors.find("The hook watch.closed on program.closed failed:\nTraceback (most recent call last):\n  File \"" + (dir.path() / "watch.py").string()) !=
        std::string::npos);
  CHECK(errors.find("RuntimeError: closing went wrong") != std::string::npos);
  CHECK(errors.find("_extensions.py") == std::string::npos);
  CHECK(console_value("[k for k in gy._extensions.points['hooks'] if 'lambda' in k]") == "['watch.<lambda>', 'watch.<lambda>#2']\n");
  // Nothing is called once the extensions are gone, and what isn't JSON is the caller's mistake.
  REQUIRE(runtime().load_extensions({}).has_value());
  REQUIRE(runtime().fire_hooks(R"([{"event": "program.opened", "program": "/a"}])"));
  CHECK(captured().take_out() == "");
  CHECK_FALSE(runtime().fire_hooks("not json"));
  CHECK(console_value("gy.on('nothing')") == "");
  CHECK(captured().take_err().find("a hook is on one of program.opened, program.closed") != std::string::npos);
  runtime().reset_console();
}
