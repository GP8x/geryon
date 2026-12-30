// Scripts that say what they are: @gy.script read without running it, called with its parameters
// from the command line, and gy.ui outside the application.

#include <doctest/doctest.h>

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/decomp/decomp_settings.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/script/graphs.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/sections.hh"
#include "script_fixture.hh"

using namespace geryon;
using geryon::script::Outcome;
using geryon::test::captured;
using geryon::test::runtime;
using geryon::test::sample_project;

namespace {

/// A script that lists the functions of at least so many bytes, and can tag them.
constexpr const char* kBig = R"py("""Big functions, as a table."""
import enum
from typing import Literal

import geryon as gy


class Order(enum.Enum):
    size = 1
    name = 2


@gy.script(category="Examples/Sizes", menu="Tools/Big functions", key="Ctrl+Alt+B")
def big(p: gy.Program, least: int = 8, order: Order = Order.size, mark: bool = False,
        style: Literal["plain", "fancy"] = "plain", near: gy.Address | None = None, tag: str = "BIG"):
    """Lists the functions of at least `least` bytes, and tags them with `mark`."""
    found = [fn for fn in p.functions if not fn.is_external and fn.size >= least]
    found.sort(key=(lambda fn: -fn.size) if order is Order.size else (lambda fn: fn.name))
    for fn in found:
        print(fn.name, fn.size, style)
        if mark:
            fn.add_tag(tag)
    if near is not None:
        print("near", near, p.functions.containing(near).name)
    return len(found)
)py";

Outcome run(const std::filesystem::path& file, const std::vector<std::string>& args) {
  captured().clear();
  return runtime().run_file(file, args);
}

/// What a run of its own printed, from whichever thread.
struct Printed {
  std::mutex mutex;
  std::string out, err;
  /// Told of all it has printed so far, on the run's thread, each time it prints: print() writes
  /// a line's text and its end apart.
  std::function<void(std::string_view)> on_out;
  [[nodiscard]] std::function<void(std::string_view, bool)> sink() {
    return [this](std::string_view text, bool error) {
      std::function<void(std::string_view)> hook;
      std::string so_far;
      {
        std::lock_guard lock(mutex);
        (error ? err : out).append(text);
        hook = on_out;
        so_far = out;
      }
      if (hook && !error) hook(so_far);
    };
  }
  [[nodiscard]] std::string get_out() {
    std::lock_guard lock(mutex);
    return out;
  }
};

}  // namespace

TEST_CASE("a script says what it is without being run: decorated or plain") {
  test::TempDir dir;
  dir.write("big.py", kBig);
  dir.write("plain.py", "\"\"\"Count the functions.\n\nPrints how many there are.\n\"\"\"\nimport sys\nraise SystemExit('ran')\n");
  dir.write("bare.py", "import os\n");
  dir.write("broken.py", "def (:\n");
  dir.write("two.py", "import geryon as gy\n@gy.script\ndef a(): pass\n@gy.script()\ndef b(): pass\n");
  dir.write("computed.py", "import geryon as gy\nNAME = 'x'\n@gy.script(title=NAME)\ndef a(): pass\n");
  dir.write("odd.py", "import geryon as gy\n@gy.script\ndef a(n: list): pass\n");
  dir.write("aliased.py",
            "from geryon import script as declare, Program, Function\n"
            "@declare('Rename it', toolbar=True)\n"
            "def go(p: 'Program', fn: Function, new: str, count: 'int | None' = None, where: 'Optional[str]' = None): pass\n");
  dir.write("unknown_arg.py", "import geryon as gy\n@gy.script(color='red')\ndef a(): pass\n");
  dir.write("describe.py", R"py(
import os, sys
from geryon import _scripts
d = sys.argv[1]
def described(name):
    return _scripts.describe(os.path.join(d, name))

big = described("big.py")
assert (big["kind"], big["function"], big["title"], big["category"], big["menu"], big["key"], big["toolbar"], big["error"]) == \
    ("script", "big", "Big", "Examples/Sizes", "Tools/Big functions", "Ctrl+Alt+B", False, None), big
assert big["description"].startswith("Lists the functions of at least") and big["path"] == os.path.join(d, "big.py")
params = {p["name"]: (p["kind"], p["required"], p["default"], p["choices"], p["optional"]) for p in big["params"]}
assert params == {
    "p": ("program", False, None, None, False),
    "least": ("int", False, 8, None, False),
    "order": ("choice", False, "size", ["size", "name"], False),
    "mark": ("bool", False, False, None, False),
    "style": ("choice", False, "plain", ["plain", "fancy"], False),
    "near": ("address", False, None, None, True),
    "tag": ("str", False, "BIG", None, False),
}, params
assert [p["name"] for p in big["params"]] == ["p", "least", "order", "mark", "style", "near", "tag"]

# A plain script is titled by its docstring's first line; one with none by its file's name. Neither ran.
plain = described("plain.py")
assert (plain["kind"], plain["title"], plain["function"], plain["params"], plain["error"]) == ("plain", "Count the functions", None, [], None)
assert plain["description"] == "Count the functions.\n\nPrints how many there are."
assert (described("bare.py")["title"], described("bare.py")["kind"]) == ("Bare", "plain")

# What can't be run as it says, says why.
assert described("broken.py")["error"].startswith("SyntaxError") and described("broken.py")["title"] == "Broken"
assert described("two.py")["error"] == "a script declares one @gy.script function, not a, b"
assert described("computed.py")["error"] == "what @gy.script is given is read without running the script, so each is a literal"
assert described("odd.py")["error"] == "a: a parameter of type list isn't one a dialog or the command line can take"
assert described("unknown_arg.py")["error"] == "@gy.script has no argument 'color'"

# The decorator under another name, its title given, string annotations, Optional.
aliased = described("aliased.py")
assert (aliased["kind"], aliased["title"], aliased["toolbar"], aliased["error"]) == ("script", "Rename it", True, None), aliased
assert [(p["name"], p["kind"], p["required"], p["optional"]) for p in aliased["params"]] == \
    [("p", "program", False, False), ("fn", "function", False, False), ("new", "str", True, False), ("count", "int", False, True), ("where", "str", False, True)]
print("ok")
)py");
  const Outcome o = run(dir.path() / "describe.py", {dir.path().string()});
  CHECK(o.error == "");
  CHECK(captured().take_out() == "ok\n");
  CHECK(captured().take_err() == "");
}

TEST_CASE("a declared script runs with its project and program first, the rest as flags") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  test::TempDir dir;
  dir.write("big.py", kBig);
  const std::filesystem::path big = dir.path() / "big.py";
  const std::string gpr = copy.gpr.string();

  // Its defaults, then flags: a number in any base, an enum's member, a Literal's, a bool, an address.
  Outcome o = run(big, {gpr, "/sample"});
  CHECK(o.error == "");
  CHECK(o.exit_code == 0);
  CHECK(captured().take_out() == "main 11 plain\n1\n");  // what the function gives is shown
  o = run(big, {gpr, "/sample", "--least", "0x4", "--order", "name", "--style", "fancy", "--near", "main+4"});
  CHECK(o.error == "");
  CHECK(captured().take_out() == "helper 6 fancy\nmain 11 fancy\nnear 00401004 main\n2\n");
  CHECK(captured().take_err() == "");

  // What it changed is saved once its function has returned.
  o = run(big, {gpr, "/sample", "--least", "1", "--mark", "--tag", "SIZED"});
  CHECK(o.error == "");
  CHECK(captured().take_out() == "main 11 plain\nhelper 6 plain\n2\n");
  CHECK(runtime().run_source(copy.with("p = gy.open_project({project}).programs['/sample']\n"
                                       "assert 'SIZED' in p.functions['main'].tags and 'SIZED' in p.functions['helper'].tags and not p.modified\n")).ok());
  CHECK(captured().take_err() == "");

  // One that fails keeps nothing, and its traceback starts at the script's own code.
  dir.write("fails.py",
            "import geryon as gy\n@gy.script\ndef fail(p: gy.Program):\n    p.functions['main'].name = 'renamed'\n    raise RuntimeError('on purpose')\n");
  o = run(dir.path() / "fails.py", {gpr, "/sample"});
  CHECK(o.exit_code == 1);
  CHECK(o.error.find("RuntimeError: on purpose") != std::string::npos);
  CHECK(o.error.find("_scripts.py") == std::string::npos);
  CHECK(o.error.find("fails.py\", line 5, in fail") != std::string::npos);
  CHECK(captured().take_err().find("closed with unsaved changes") != std::string::npos);
  CHECK(runtime().run_source(copy.with("p = gy.open_project({project}).programs['/sample']\nassert 'main' in p.functions and 'renamed' not in p.functions\n")).ok());

  // A file's path in place of the project: imported and analyzed for the run, in a project that goes with it.
  o = run(big, {(sample->dir.path() / "sample").string(), "--least", "1"});
  CHECK(o.error == "");
  CHECK(o.exit_code == 0);
  // The ELF's entry point and the function it calls, which analysis found and gave their bodies.
  CHECK(captured().take_out() == "entry 11 plain\nFUN_00401010 6 plain\n2\n");

  // What the command line gets wrong: argparse's usage and exit code 2, or why in a line.
  o = run(big, {gpr, "/sample", "--least", "x"});
  CHECK(o.exit_code == 2);
  CHECK(captured().take_err().find("argument --least: invalid int value: 'x'") != std::string::npos);
  o = run(big, {gpr, "/sample", "--order", "color"});
  CHECK(o.exit_code == 2);
  CHECK(captured().take_err().find("invalid choice: 'color'") != std::string::npos);
  o = run(big, {});
  CHECK(o.exit_code == 1);
  CHECK(captured().take_err() == "big.py: give the project and the program, or a file: PROJECT PROGRAM | FILE\n");
  o = run(big, {gpr, "/sample", "/extra"});
  CHECK(o.exit_code == 1);
  CHECK(captured().take_err().find("the project and the program come first, or a file's path, then flags") != std::string::npos);
  o = run(big, {gpr, "/sample", "--near", "nowhere_at_all"});
  CHECK(o.exit_code == 1);
  CHECK(o.error.find("NotFound") != std::string::npos);
  o = run(big, {"--help"});
  CHECK(o.exit_code == 0);
  const std::string help = captured().take_out();
  CHECK(help.find("usage: big.py [-h] [--least N] [--order {size,name}] [--mark | --no-mark]") != std::string::npos);
  CHECK(help.find("Lists the functions of at least `least` bytes") != std::string::npos);

  // One that takes no program has no positionals; a required parameter is a required flag.
  dir.write("hello.py", "import geryon as gy\n@gy.script\ndef hello(who: str, times: int = 1):\n    print(('hello ' + who + ' ') * times)\n");
  o = run(dir.path() / "hello.py", {"--who", "you", "--times", "2"});
  CHECK(o.error == "");
  CHECK(captured().take_out() == "hello you hello you \n");
  o = run(dir.path() / "hello.py", {});
  CHECK(o.exit_code == 2);
  CHECK(captured().take_err().find("the following arguments are required: --who") != std::string::npos);

  // Two declared in one file is a mistake the run says.
  dir.write("two.py", "import geryon as gy\n@gy.script\ndef a(): pass\n@gy.script\ndef b(): pass\n");
  o = run(dir.path() / "two.py", {});
  CHECK(o.exit_code == 1);
  CHECK(o.error.find("a script declares one @gy.script function, not a, b") != std::string::npos);
  // A plain script is as it was: nothing is called, and its arguments are its own.
  dir.write("plain.py", "import sys\nprint(sys.argv[1:])\n");
  o = run(dir.path() / "plain.py", {"--least", "x"});
  CHECK(o.error == "");
  CHECK(captured().take_out() == "['--least', 'x']\n");
}

TEST_CASE("outside the application gy.ui prints, and asks through flags or the terminal") {
  test::TempDir dir;
  dir.write("show.py", R"py(
import sys
import geryon as gy
gy.ui.table([(1, "one", 1.5), (200, "two hundred", None)], columns=["n", "name", "x"], title="Numbers")
gy.ui.table([{"a": 1, "b": "x"}, {"a": 22, "b": "yy"}])
gy.ui.table([3, 4])
class Thing:
    def __init__(self, name, size): self.name, self.size = name, size
gy.ui.table([Thing("big", 100), Thing("small", 2)], columns=["name", "size"])
gy.ui.addresses([(0x401000, "start"), 0x402000], title="Places")
gy.ui.markdown("# Report\n\nAll **fine**.", title="Summary")
print(gy.ui.ask("How many?", default=3, name="how_many"), gy.ui.ask("Which?", choices=["a", "b"], name="pick"), gy.ui.ask("On?", kind=bool, name="on"))
try:
    gy.ui.ask("Name?", name="not_given")
except gy.Error as e:
    print(e)
try:
    gy.ui.ask("Which?", choices=["a", "b"], name="bad")
except gy.Error as e:
    print(e)
gy.ui.progress.every = 0
with gy.ui.progress("Counting", total=4) as bar:
    for i in range(2):
        bar.step(2, message=f"at {i}")
with gy.ui.progress("Open-ended") as bar:
    bar.set(7)
)py");
  const Outcome o = run(dir.path() / "show.py", {"--how-many", "0x10", "--pick", "b", "--on=yes", "--bad", "c"});
  CHECK(o.error == "");
  CHECK(captured().take_out() ==
        "Numbers\n"
        "  n  name           x\n"     // a column of numbers is right-aligned, its name too
        "---  -----------  ---\n"
        "  1  one          1.5\n"
        "200  two hundred\n"
        " a  b\n"
        "--  --\n"
        " 1  x\n"
        "22  yy\n"
        "value\n"
        "-----\n"
        "    3\n"
        "    4\n"
        "name   size\n"
        "-----  ----\n"
        "big     100\n"
        "small     2\n"
        "Places\n"
        "0x401000  start\n"
        "0x402000\n"
        "Summary\n\n# Report\n\nAll **fine**.\n"
        "16 b True\n"
        "'Name?' can't be asked: there is no terminal to ask on: give --not-given\n"
        "Which?: one of a, b, not 'c'\n");
  CHECK(captured().take_err() == "Counting: 2/4 (50%) at 0\nCounting: 4/4 (100%) at 1\nCounting: done\nOpen-ended: 7\nOpen-ended: done\n");
}

TEST_CASE("gy.ui shows what has an address by it, and gy.Canceled is an interrupt") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  captured().clear();
  const Outcome o = runtime().run_source(test::with_project(R"py(
p = gy.open_project({project}).programs["/sample"]
gy.ui.addresses([p.functions["main"], p.symbols["greeting"], p.instructions.at("main+4"), p.address("helper"), gy.Location if False else p.address(0x402008)])
gy.ui.table([fn for fn in p.functions], columns=["address", "name", "size", "is_thunk"])
assert issubclass(gy.Canceled, KeyboardInterrupt) and not issubclass(gy.Canceled, Exception)
assert gy.Cancelled is gy.Canceled  # its first spelling still names it
try:
    try:
        raise gy.Canceled("stop")
    except Exception:
        raise AssertionError("except Exception caught it")
except KeyboardInterrupt as e:
    print(type(e).__name__, e)
)py",
                                                                    *sample));
  CHECK(o.error == "");
  CHECK(captured().take_out() ==
        "00401000  main\n00402000  greeting\n00401004  CALL helper\n00401010\n00402008\n"
        "address   name    size  is_thunk\n"
        "--------  ------  ----  --------\n"
        "00401000  main      11  False\n"
        "00401010  helper     6  False\n"
        "Canceled stop\n");
}

TEST_CASE("a script runs beside the console, printing and canceled apart from it") {
  test::TempDir dir;
  dir.write("loop.py",
            "import time\nimport geryon as gy\n"
            "try:\n    print('started', flush=True)\n    while True:\n        time.sleep(0.01)\nexcept gy.Canceled:\n    print('canceled')\n    raise\n");
  Printed printed;
  script::RunControl control;
  const script::RunContext context{.label = "Looping", .output = printed.sink()};
  // Once it has started, the console takes inputs, and its interrupt leaves the run be; then
  // the run's own Cancel ends it. All of that on the run's thread, as it prints.
  std::string console_saw;
  bool console_interrupted_run = true;
  printed.on_out = [&](std::string_view so_far) {
    if (so_far != "started\n") return;
    runtime().reset_console();
    captured().clear();
    (void)runtime().console("21 * 2");
    runtime().cancel();  // the console's: nothing of it runs now
    (void)runtime().console("'still'");
    console_saw = captured().take_out();
    console_interrupted_run = control.canceled();
    runtime().cancel(control);
  };
  Outcome outcome;
  std::thread running([&] { outcome = runtime().run_file(dir.path() / "loop.py", {}, context, control); });
  running.join();
  printed.on_out = nullptr;
  CHECK(outcome.canceled);
  CHECK(outcome.exit_code == 130);
  CHECK(outcome.error == "");
  CHECK(printed.get_out() == "started\ncanceled\n");  // gy.Canceled, which the script saw and raised again
  CHECK(console_saw == "42\n'still'\n");
  CHECK_FALSE(console_interrupted_run);
  CHECK(captured().take_out() == "");  // nothing of the run's went to the runtime's output

  // A control canceled before its run starts ends it as it starts: nothing of it runs.
  script::RunControl early;
  runtime().cancel(early);
  Printed nothing;
  outcome = runtime().run_file(dir.path() / "loop.py", {}, {.output = nothing.sink()}, early);
  CHECK(outcome.canceled);
  CHECK(nothing.get_out() == "");

  // A run's own context, canceled through the console's cancel: no; with none, the console's: yes.
  dir.write("print.py", "import sys\nprint('to its own', sys.argv[1:])\nprint('and its errors', file=sys.stderr)\n");
  Printed own;
  script::RunControl fresh;
  outcome = runtime().run_file(dir.path() / "print.py", {"a"}, {.output = own.sink()}, fresh);
  CHECK(outcome.ok());
  CHECK(own.get_out() == "to its own ['a']\n");
  CHECK(own.err == "and its errors\n");
  CHECK(captured().take_out() == "");
}

TEST_CASE("a run's writes are steps named for it, and the console's for the console") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  test::TempDir dir;
  dir.write("label.py", copy.with("import geryon as gy\np = gy.open_project({project}).programs['/sample']\n"
                                  "with p.dry_run() as cs:\n    p.functions['main'].comment = 'x'\nprint(cs.label)\n"));
  Printed printed;
  script::RunControl control;
  Outcome outcome;
  std::thread running([&] { outcome = runtime().run_file(dir.path() / "label.py", {}, {.label = "Annotate", .output = printed.sink()}, control); });
  running.join();
  CHECK(outcome.ok());
  CHECK(printed.get_out() == "Annotate\n");
  outcome = run(dir.path() / "label.py", {});
  CHECK(outcome.ok());
  CHECK(captured().take_out() == "Python: label.py\n");
  runtime().reset_console();
  CHECK_FALSE(runtime().console(copy.with("q = gy.open_project({project}, read_only=True).programs['/sample']\nwith q.dry_run() as cs: q.functions['main'].comment = 'y'\n")).incomplete);
  captured().clear();
  CHECK_FALSE(runtime().console("cs.label").incomplete);
  CHECK(captured().take_out() == "'Python console'\n");
  runtime().reset_console();
}

TEST_CASE("what a run shows through gy.ui reaches the application's handler as JSON, and asks wait for its answer") {
  test::TempDir dir;
  dir.write("show.py", R"py(
import geryon as gy
gy.ui.table([(1, "a")], columns=["n", "s"], title="T")
gy.ui.addresses([(0x10, "x")], title="A")
gy.ui.markdown("# M")
print(gy.ui.ask("Name?", default="d"), gy.ui.ask("N?", default=3), gy.ui.ask("Which?", choices=["x", "y"]))
with gy.ui.progress("P", total=2) as bar:
    bar.step()
    bar.step(message="m")
try:
    gy.ui.ask("Unanswered?")
except gy.Canceled as e:
    print("canceled:", e)
)py");
  std::vector<std::pair<std::string, std::string>> shown;
  Printed printed;
  const script::RunContext context{
      .output = printed.sink(),
      .ui = [&](std::string_view kind, std::string_view payload) -> std::optional<std::string> {
        shown.emplace_back(kind, payload);
        if (kind != "ask") return std::nullopt;
        if (payload.find("\"Name?\"") != std::string_view::npos) return "\"given\"";
        if (payload.find("\"N?\"") != std::string_view::npos) return "7";
        if (payload.find("\"Which?\"") != std::string_view::npos) return "\"y\"";
        return std::nullopt;  // not answered: the dialog's Cancel
      }};
  script::RunControl control;
  const Outcome outcome = runtime().run_file(dir.path() / "show.py", {}, context, control);
  CHECK(outcome.error == "");
  CHECK(outcome.ok());
  CHECK(printed.get_out() == "given 7 y\ncanceled: Unanswered?: not answered\n");
  const std::vector<std::pair<std::string, std::string>> expected = {
      {"table", R"({"title": "T", "columns": ["n", "s"], "rows": [[{"text": "1", "address": null, "number": true}, {"text": "a", "address": null, "number": false}]]})"},
      {"addresses", R"({"title": "A", "items": [{"address": null, "shown": "0x10", "text": "x"}]})"},
      {"markdown", R"({"title": null, "text": "# M"})"},
      {"ask", R"({"question": "Name?", "default": "d", "choices": null, "kind": "str"})"},
      {"ask", R"({"question": "N?", "default": 3, "choices": null, "kind": "int"})"},
      {"ask", R"({"question": "Which?", "default": null, "choices": ["x", "y"], "kind": "str"})"},
      {"progress", R"({"title": "P", "total": 2, "value": 0, "message": null, "phase": "start"})"},
      {"progress", R"({"title": "P", "total": 2, "value": 1, "message": null, "phase": "step"})"},
      {"progress", R"({"title": "P", "total": 2, "value": 2, "message": "m", "phase": "step"})"},
      {"progress", R"({"title": "P", "total": 2, "value": 2, "message": "m", "phase": "end"})"},
      {"ask", R"({"question": "Unanswered?", "default": null, "choices": null, "kind": "str"})"},
  };
  CHECK(shown == expected);

  // Without a handler of its own a run's gy.ui prints, as outside the application.
  Printed plain;
  script::RunControl again;
  dir.write("table.py", "import geryon as gy\ngy.ui.table([(1, 'a')], columns=['n', 's'])\n");
  CHECK(runtime().run_file(dir.path() / "table.py", {}, {.output = plain.sink()}, again).ok());
  CHECK(plain.get_out() == "n  s\n-  -\n1  a\n");
}

TEST_CASE("what has an address goes to the application as a link") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  test::TempDir dir;
  dir.write("links.py", test::with_project(R"py(
import geryon as gy
p = gy.open_project({project}).programs["/sample"]
gy.ui.addresses([p.functions["main"], p.address(0x402000), (p.address("helper"), "the helper")])
gy.ui.table([fn for fn in p.functions], columns=["address", "name"])
)py",
                                          *sample));
  std::vector<std::string> shown;
  Printed printed;
  script::RunControl control;
  const Outcome outcome = runtime().run_file(dir.path() / "links.py", {},
                                             {.output = printed.sink(),
                                              .ui = [&](std::string_view, std::string_view payload) -> std::optional<std::string> {
                                                shown.emplace_back(payload);
                                                return std::nullopt;
                                              }},
                                             control);
  CHECK(outcome.error == "");
  REQUIRE(shown.size() == 2);
  CHECK(shown[0] == R"({"title": null, "items": [{"address": "ram:401000", "shown": "00401000", "text": "main"}, {"address": "ram:402000", "shown": "00402000", "text": ""}, {"address": "ram:401010", "shown": "00401010", "text": "the helper"}]})");
  CHECK(shown[1] == R"({"title": null, "columns": ["address", "name"], "rows": [[{"text": "00401000", "address": "ram:401000", "number": false}, {"text": "main", "address": null, "number": false}], [{"text": "00401010", "address": "ram:401010", "number": false}, {"text": "helper", "address": null, "number": false}]]})");
}

TEST_CASE("the runtime reads a script without running it, for the application") {
  test::TempDir dir;
  dir.write("big.py", kBig);
  dir.write("plain.py", "\"\"\"Just a plain one.\"\"\"\nraise SystemExit('ran')\n");
  auto described = runtime().describe(dir.path() / "big.py");
  REQUIRE(described.has_value());
  CHECK(described->find("\"kind\": \"script\"") != std::string::npos);
  CHECK(described->find("\"menu\": \"Tools/Big functions\"") != std::string::npos);
  CHECK(described->find("{\"name\": \"least\", \"kind\": \"int\", \"required\": false, \"default\": 8, \"choices\": null, \"optional\": false}") != std::string::npos);
  described = runtime().describe(dir.path() / "plain.py");
  REQUIRE(described.has_value());
  CHECK(described->find("\"kind\": \"plain\", \"title\": \"Just a plain one\"") != std::string::npos);
  described = runtime().describe(dir.path() / "missing.py");
  REQUIRE(described.has_value());
  CHECK(described->find("\"error\": \"FileNotFoundError: ") != std::string::npos);
}

TEST_CASE("a script environment's packages are importable, ahead of the system's, if it is of this Python") {
  test::TempDir dir;
  // One of another version, and something that isn't one: refused, with why.
  std::filesystem::create_directories(dir.path() / "old");
  dir.write("old/pyvenv.cfg", "home = /usr/bin\nversion = 3.1.0\n");
  auto used = runtime().use_environment(dir.path() / "old");
  REQUIRE_FALSE(used.has_value());
  CHECK(used.error().message.find("is Python 3.1.0, and Geryon's is 3.") != std::string::npos);
  used = runtime().use_environment(dir.path() / "nothing");
  REQUIRE_FALSE(used.has_value());
  CHECK(used.error().message.find("isn't a virtual environment") != std::string::npos);

  // A real one, as the application makes it, with a package of its own in it.
  const std::filesystem::path venv = dir.path() / "venv";
  const std::string make = "\"" + script::python_executable().string() + "\" -I -m venv --without-pip \"" + venv.string() + "\"";
  REQUIRE(std::system(make.c_str()) == 0);
  captured().clear();
  REQUIRE(runtime().run_source("import sys\nprint(f'{sys.version_info.major}.{sys.version_info.minor}')").ok());
  std::string version = captured().take_out();
  version.pop_back();
  const std::filesystem::path packages = venv / "lib" / ("python" + version) / "site-packages";
  REQUIRE(std::filesystem::is_directory(packages));
  {
    std::ofstream out(packages / "geryon_env_probe.py");
    out << "VALUE = 'from the venv'\n";
  }
  CHECK(runtime().run_source("import importlib.util\nassert importlib.util.find_spec('geryon_env_probe') is None").ok());
  used = runtime().use_environment(venv);
  CHECK(used.has_value());
  captured().clear();
  CHECK(runtime().run_source("import sys, geryon_env_probe\nprint(geryon_env_probe.VALUE)\n"
                             "system = [i for i, p in enumerate(sys.path) if p.endswith('dist-packages') or (p.endswith('site-packages') and '" +
                             venv.string() + "' not in p)]\n"
                             "ours = sys.path.index('" + packages.string() + "')\n"
                             "assert not system or ours < min(system), (ours, system)\n")
            .ok());
  CHECK(captured().take_err() == "");
  CHECK(captured().take_out() == "from the venv\n");
  // Taken twice, it is there once.
  CHECK(runtime().use_environment(venv).has_value());
  CHECK(runtime().run_source("import sys\nassert sys.path.count('" + packages.string() + "') == 1").ok());
}

TEST_CASE("gy.ui.form asks several things at once: flags outside the application, a dialog in it") {
  test::TempDir dir;
  dir.write("form.py", R"py(
import geryon as gy
try:
    got = gy.ui.form({"prefix": "sub_", "max_size": 4096, "thunks": False, "order": ["size", "name"], "note": None}, title="Rename")
except gy.Canceled as e:
    print("canceled:", e)
except gy.Error as e:
    print("error:", e)
else:
    print(sorted(got.items()))
)py");
  // Outside the application: each field a flag; one missing, with no terminal to ask on, is refused.
  Outcome o = run(dir.path() / "form.py", {"--prefix", "fn_", "--max-size", "0x20", "--thunks", "yes", "--order", "name", "--note", "hi"});
  CHECK(o.error == "");
  CHECK(captured().take_out() == "[('max_size', 32), ('note', 'hi'), ('order', 'name'), ('prefix', 'fn_'), ('thunks', True)]\n");
  o = run(dir.path() / "form.py", {"--prefix", "fn_"});
  CHECK(o.error == "");
  CHECK(captured().take_out() == "error: 'Max size?' can't be asked: there is no terminal to ask on: give --max-size\n");

  // In the application: its fields as a dialog's, and the answers back by name.
  std::vector<std::string> asked;
  Printed printed;
  int answers = 0;
  script::RunControl control;
  const script::RunContext context{.output = printed.sink(), .ui = [&](std::string_view kind, std::string_view payload) -> std::optional<std::string> {
                                     asked.emplace_back(std::string(kind) + " " + std::string(payload));
                                     if (++answers == 1) return R"({"prefix": "x_", "max_size": 10.0, "order": "name", "note": "n"})";
                                     return std::nullopt;  // the second time, Cancel
                                   }};
  CHECK(runtime().run_file(dir.path() / "form.py", {}, context, control).ok());
  CHECK(printed.get_out() == "[('max_size', 10), ('note', 'n'), ('order', 'name'), ('prefix', 'x_'), ('thunks', False)]\n");
  REQUIRE(asked.size() == 1);
  CHECK(asked[0] ==
        R"(form {"title": "Rename", "params": [{"name": "prefix", "kind": "str", "required": false, "default": "sub_", "choices": null, "optional": false}, )"
        R"({"name": "max_size", "kind": "int", "required": false, "default": 4096, "choices": null, "optional": false}, )"
        R"({"name": "thunks", "kind": "bool", "required": false, "default": false, "choices": null, "optional": false}, )"
        R"({"name": "order", "kind": "choice", "required": false, "default": "size", "choices": ["size", "name"], "optional": false}, )"
        R"({"name": "note", "kind": "str", "required": true, "default": null, "choices": null, "optional": false}]})");
  Printed again;
  script::RunControl second;
  const script::RunContext canceling{.output = again.sink(), .ui = context.ui};
  CHECK(runtime().run_file(dir.path() / "form.py", {}, canceling, second).ok());
  CHECK(again.get_out() == "canceled: Rename: not answered\n");
}

TEST_CASE("a script declares settings of its own, read as they stand for the program") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  test::TempDir dir;
  dir.write("sizes.py", copy.with(R"py(
import geryon as gy
least = gy.setting("least", 10, doc="The least size a function is listed at.", minimum=1, title="Least size listed")
mode = gy.setting("mode", "fast", doc="How to look.", choices=["fast", "slow"])
names = gy.setting("names", ["a"], doc="Names to look for.")
on = gy.setting("on", True, doc="Whether to.")
p = gy.open_project({project}).programs["/sample"]
print(least, gy.settings[least], gy.settings[mode], gy.settings[names], gy.settings[on], gy.settings.get(least, program=p))
for call, error in ((lambda: gy.setting("Bad Name", 1, doc="x"), ValueError), (lambda: gy.setting("x", {}, doc="x"), TypeError),
                    (lambda: gy.setting("y", "z", doc="y", choices=["a"]), ValueError), (lambda: gy.settings["scripts.nope.x"], gy.NotFound)):
    try:
        call()
        print("taken")
    except error:
        pass
print(gy.settings.get("scripts.nope.x", "its default"))
)py"));
  Outcome o = run(dir.path() / "sizes.py", {});
  CHECK(o.error == "");
  CHECK(captured().take_out() == "scripts.sizes.least 10 fast ['a'] True 10\nits default\n");
  // Declared in the settings, on a card of the script's own, set at any scope up to a program's.
  settings::Store& store = test::settings_store();
  const settings::Spec* spec = store.registry().find("scripts.sizes.least");
  REQUIRE(spec != nullptr);
  CHECK(spec->category == "Scripts/sizes");
  CHECK(settings::title(*spec) == "Least size listed");
  CHECK(settings::title(*store.registry().find("scripts.sizes.mode")) == "Sizes ▸ Mode");  // none given
  const settings::Place place = settings::place(*spec);
  CHECK(place.page->id == "scripting.python");
  CHECK(place.group == "sizes");
  CHECK(spec->doc == "The least size a function is listed at.");
  CHECK(spec->min == 1.0);
  CHECK(spec->scopes.contains(settings::Scope::Program));
  CHECK(store.registry().find("scripts.sizes.mode")->enum_values == std::vector<std::string>{"fast", "slow"});
  // Set for the user, and for the program in its project's sidecar: each is read where it applies.
  REQUIRE(store.set("scripts.sizes.least", std::int64_t{20}, settings::Scope::User));
  const decomp::ProgramScopes scopes = decomp::program_scopes(copy.dir.path() / "fixture.geryon", copy.gpr.string(), "/sample");
  {
    settings::Store writer(test::settings_registry());
    REQUIRE(writer.set("scripts.sizes.least", std::int64_t{64}, settings::Scope::Program, scopes.context.program));
    REQUIRE(settings::save_scope(writer, settings::Scope::Program, scopes.dir, scopes.context.program));
  }
  o = run(dir.path() / "sizes.py", {});
  CHECK(o.error == "");
  CHECK(captured().take_out() == "scripts.sizes.least 20 fast ['a'] True 64\nits default\n");
  REQUIRE(store.reset("scripts.sizes.least", settings::Scope::User));
}

TEST_CASE("gy.settings.show asks the window for a setting's row; a key that isn't one, or no window, it says so") {
  using nlohmann::json;
  test::TempDir dir;
  dir.write("show.py", R"py(
import geryon as gy
least = gy.setting("least", 10, doc="The least size a function is listed at.", minimum=1)
gy.settings.show(least)
gy.settings.show("listing.hover.delay")
for key, error in (("scripts.nope.x", gy.NotFound), (3, TypeError)):
    try:
        gy.settings.show(key)
        print("shown", key)
    except error as e:
        print(type(e).__name__, e)
)py");
  std::vector<std::pair<std::string, json>> shown;
  Printed printed;
  script::RunControl control;
  const script::RunContext context{.output = printed.sink(), .ui = [&](std::string_view kind, std::string_view payload) -> std::optional<std::string> {
                                     shown.emplace_back(kind, json::parse(payload));
                                     return std::nullopt;
                                   }};
  const Outcome o = runtime().run_file(dir.path() / "show.py", {}, context, control);
  CHECK_MESSAGE(o.error == "", o.error);
  CHECK(shown == std::vector<std::pair<std::string, json>>{{"settings.show", {{"key", "scripts.show.least"}}}, {"settings.show", {{"key", "listing.hover.delay"}}}});
  CHECK(printed.get_out() == "NotFound no setting is called scripts.nope.x\nTypeError gy.settings.show() takes a setting's key\n");
  // Outside the window there's no Settings window: it says so.
  captured().clear();
  const Outcome headless = runtime().run_source("import geryon as gy\ngy.settings.show('listing.hover.delay')\n", "headless.py");
  CHECK(headless.error.find("RuntimeError: gy.settings.show() needs Geryon's window") != std::string::npos);
}

TEST_CASE("gy.graph.show hands the window a graph and hears what the user does in it; open_view opens graphs") {
  using nlohmann::json;
  test::TempDir dir;
  dir.write("show.py", R"py(
import geryon as gy
g = gy.graph.Graph("demo", type="Call Graph")
g.add_edge("a", "b")
g.add_edge("b", "c", EdgeType="Unconditional Call")
def selected(vertices):
    print("selected", [v.id for v in vertices])
    if not vertices:
        raise ValueError("nothing selected")
d = gy.graph.show(g, title="Demo", where="new", arrangement="tree", on_select=selected, on_focus=lambda v: print("focused", v.id),
                  on_activate=lambda v: print("activated", v.name), on_close=lambda: print("closed"))
g.add_vertex("later")                       # what changes after isn't shown
d.select(["a", g.vertex("c")])
d.focus("b")
print(d.closed, d.selected, d.focused, d.graph is g)
for call, error in ((lambda: gy.graph.show("g"), TypeError), (lambda: gy.graph.show(g, where="elsewhere"), ValueError), (lambda: gy.graph.show(g, arrangement="spiral"), ValueError)):
    try:
        call()
        raise AssertionError("taken")
    except error:
        pass
)py");
  std::vector<std::pair<std::string, json>> shown;
  Printed printed;
  script::RunControl control;
  const script::RunContext context{.output = printed.sink(), .ui = [&](std::string_view kind, std::string_view payload) -> std::optional<std::string> {
                                     shown.emplace_back(kind, json::parse(payload));
                                     return std::nullopt;
                                   }};
  const Outcome outcome = runtime().run_file(dir.path() / "show.py", {}, context, control);
  CHECK(outcome.error == "");
  CHECK(printed.get_out() == "False [] None True\n");
  REQUIRE(shown.size() == 3);
  CHECK(shown[0].first == "graph");
  const json& asked = shown[0].second;
  const int display = asked["display"].get<int>();
  CHECK(asked == json{{"display", display}, {"graph", asked["graph"]}, {"where", "new"}, {"arrangement", "tree"}, {"label", nullptr}, {"color", nullptr},
                      {"navigate", true}, {"program", nullptr}, {"focus", nullptr}, {"select", json::array()}});
  CHECK(shown[1] == std::pair<std::string, json>{"graph.select", {{"display", display}, {"vertices", {"a", "c"}}}});
  CHECK(shown[2] == std::pair<std::string, json>{"graph.focus", {{"display", display}, {"vertex", "b"}}});

  // The graph as it was shown, the window's to take once.
  const std::shared_ptr<graph::AttributedGraph> g = script::take_shown_graph(asked["graph"].get<std::uint64_t>());
  REQUIRE(g != nullptr);
  CHECK(g->name == "Demo");
  CHECK(g->type == "Call Graph");
  CHECK(g->vertices.size() == 3);
  CHECK(g->edges.size() == 2);
  CHECK(g->edges[1].get("EdgeType") == "Unconditional Call");
  CHECK(script::take_shown_graph(asked["graph"].get<std::uint64_t>()) == nullptr);
  CHECK(script::take_shown_graph(0) == nullptr);

  // What the user does there comes back to the callbacks, on the console's run; one that raises
  // is reported, the rest go on; a closed display hears no more.
  const auto event = [&](json e) {
    e["display"] = display;
    return e;
  };
  const json events = json::array({event({{"event", "selected"}, {"vertices", {"b", "nowhere"}}}), event({{"event", "selected"}, {"vertices", json::array()}}),
                                   event({{"event", "focused"}, {"vertex", "c"}}), event({{"event", "activated"}, {"vertex", "a"}}),
                                   event({{"event", "focused"}, {"vertex", "nowhere"}}), event({{"event", "closed"}}),
                                   event({{"event", "activated"}, {"vertex", "b"}}), {{"display", display + 1000}, {"event", "closed"}}});
  captured().clear();
  CHECK(runtime().graph_events(events.dump()).has_value());
  CHECK(captured().take_out() == "selected ['b']\nselected []\nfocused c\nactivated a\nclosed\n");
  CHECK(captured().take_err().find("The graph 'demo''s selected callback failed:\nTraceback") == 0);

  // Outside the window there's no graph tab: it says so.
  captured().clear();
  const Outcome headless = runtime().run_source("import geryon as gy\ngy.graph.show(gy.graph.Graph())\n", "headless.py");
  CHECK(headless.error.find("RuntimeError: gy.graph.show() needs Geryon's window") != std::string::npos);

  // A program's graph tells the window how the Graph menu shows it, and what it's of; open_view
  // opens graphs as the window's other views.
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  dir.write("program.py", copy.with(R"py(
import geryon as gy
from geryon import _tools
p = gy.open_project({project}).programs["/sample"]
gy.graph.show(p.graph("code_flow", location="main"), where="reuse", navigate=False)
gy.graph.show(p.functions["main"].call_graph())
_tools.begin("nav", "graphs", False, program=p)
for view in ("function_graph", "call_graph", "block_flow_graph"):
    print(_tools.call("nav", "open_view", {"view": view, "address": "main"}))
_tools.end("nav")
)py"));
  shown.clear();
  Printed again;
  script::RunControl second;
  const script::RunContext navigating{.output = again.sink(), .ui = [&](std::string_view kind, std::string_view payload) -> std::optional<std::string> {
                                        shown.emplace_back(kind, json::parse(payload));
                                        if (kind == "navigate") return json{{"done", "opened the " + json::parse(payload)["view"].get<std::string>()}}.dump();
                                        return std::nullopt;
                                      }};
  const Outcome ran = runtime().run_file(dir.path() / "program.py", {}, navigating, second);
  CHECK(ran.error == "");
  CHECK(again.get_out() == "{'result': 'opened the function_graph'}\n{'result': 'opened the call_graph'}\n{'result': 'opened the block_flow_graph'}\n");
  REQUIRE(shown.size() == 5);
  const json& code = shown[0].second;
  CHECK(code["where"] == "reuse");
  CHECK(code["label"] == "Code");
  CHECK(code["focus"] == "00401000");
  CHECK(code["program"] == "/sample");
  CHECK(code["navigate"] == false);
  const std::shared_ptr<graph::AttributedGraph> flow = script::take_shown_graph(code["graph"].get<std::uint64_t>());
  REQUIRE(flow != nullptr);
  CHECK(flow->name == "Code Flow Graph: main");
  CHECK(shown[1].second["focus"] == "00401000");  // the call graph's center
  CHECK(shown[2] == std::pair<std::string, json>{"navigate", {{"op", "open_view"}, {"view", "function_graph"}, {"address", "ram:401000"}, {"shown", "00401000"}, {"program", "/sample"}}});
  CHECK(shown[4].second["view"] == "block_flow_graph");
}

TEST_CASE("gy.overlay hands the window a script's layers, coverage files and expressions, and needs the window") {
  using nlohmann::json;
  test::TempDir dir;
  dir.write("layers.py", R"py(
import geryon as gy
gy.overlay.add("hot", name="Hot", addresses=[0x401000, (0x401010, 0x40101f)], values={0x401020: 3, (0x401030, 0x40103f): 1.5},
               functions={0x401000: 7}, color="overlay.script_2", order=250, unit="hits", log_scale=True, program="/sample")
gy.overlay.change("hot", on=False)
gy.overlay.remove("hot")
gy.overlay.coverage("/tmp/run.drcov", name="run1", format="drcov")
gy.overlay.expression("(A|B)-C")
for call, error in ((lambda: gy.overlay.add(""), ValueError), (lambda: gy.overlay.add("x", addresses=[True]), TypeError),
                    (lambda: gy.overlay.coverage("f", format="lcov"), ValueError), (lambda: gy.overlay.add("x", program=3), TypeError)):
    try:
        call()
        raise AssertionError("taken")
    except error:
        pass
)py");
  std::vector<std::pair<std::string, json>> shown;
  Printed printed;
  script::RunControl control;
  const script::RunContext context{.output = printed.sink(), .ui = [&](std::string_view kind, std::string_view payload) -> std::optional<std::string> {
                                     shown.emplace_back(kind, json::parse(payload));
                                     return std::nullopt;
                                   }};
  const Outcome outcome = runtime().run_file(dir.path() / "layers.py", {}, context, control);
  CHECK(outcome.error == "");
  REQUIRE(shown.size() == 5);
  CHECK(shown[0].first == "overlay.add");
  CHECK(shown[0].second == json{{"id", "hot"},
                                {"program", "/sample"},
                                {"name", "Hot"},
                                {"addresses", {{"", "401000", "401000"}, {"", "401010", "40101f"}}},
                                {"values", {{"", "401020", "401020", 3.0}, {"", "401030", "40103f", 1.5}}},
                                {"functions", {{"", "401000", 7.0}}},
                                {"color", "overlay.script_2"},
                                {"unit", "hits"},
                                {"order", 250},
                                {"on", true},
                                {"log_scale", true}});
  CHECK(shown[1] == std::pair<std::string, json>{"overlay.change", {{"id", "hot"}, {"program", nullptr}, {"on", false}}});
  CHECK(shown[2] == std::pair<std::string, json>{"overlay.remove", {{"id", "hot"}, {"program", nullptr}}});
  CHECK(shown[3] == std::pair<std::string, json>{"overlay.coverage", {{"path", "/tmp/run.drcov"}, {"name", "run1"}, {"format", "drcov"}, {"program", nullptr}}});
  CHECK(shown[4] == std::pair<std::string, json>{"overlay.expression", {{"text", "(A|B)-C"}, {"program", nullptr}}});

  // Outside the window there's nothing to draw on.
  dir.write("outside.py", R"py(
import geryon as gy
try:
    gy.overlay.add("hot", addresses=[0x401000])
    raise AssertionError("taken")
except RuntimeError as e:
    print(e)
)py");
  Printed alone;
  script::RunControl second;
  const Outcome ran = runtime().run_file(dir.path() / "outside.py", {}, script::RunContext{.output = alone.sink()}, second);
  CHECK(ran.error == "");
  CHECK(alone.get_out() == "gy.overlay.add() needs Geryon's window: overlays are drawn there\n");
}
