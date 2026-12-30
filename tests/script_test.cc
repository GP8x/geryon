// The embedded Python runtime: the interpreter starts once in the process, carries the
// `geryon` package inside it, and runs scripts as `python script.py` would.

#include <doctest/doctest.h>

#include <algorithm>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <chrono>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "geryon/base/version.hh"
#include "geryon/script/runtime.hh"
#include "script_fixture.hh"
#include "test_support.hh"

using namespace geryon;
using geryon::script::Outcome;
using geryon::script::Runtime;
using geryon::test::captured;
using geryon::test::runtime;

TEST_CASE("the interpreter is the system's, 3.12 or newer") {
  const std::string version = runtime().python_version();
  auto parsed = Version::parse(version);
  REQUIRE(parsed.has_value());
  CHECK(*parsed >= *Version::parse("3.12"));
  captured().clear();
  CHECK(runtime().run_source("import sys\nprint(sys.version_info >= (3, 12), sys.flags.isolated, sys.flags.utf8_mode)").ok());
  CHECK(captured().take_out() == "True 1 1\n");
}

TEST_CASE("the geryon package is built in, and scripts have it as gy") {
  captured().clear();
  const Outcome o = runtime().run_source("import geryon\nprint(gy is geryon, gy.api_version, gy.__version__)\nprint(geryon.__spec__.origin)");
  CHECK(o.ok());
  CHECK(o.error == "");
  CHECK(captured().take_out() == "True " + std::string(script::api_version()) + " " + std::string(geryon_version()) + "\n<geryon>/geryon/__init__.py\n");
}

TEST_CASE("a second interpreter can't be started") {
  (void)runtime();
  auto again = Runtime::start();
  REQUIRE(!again.has_value());
  CHECK(again.error().code == Errc::Unsupported);
}

TEST_CASE("an exception nothing catches ends the run with its traceback") {
  captured().clear();
  const Outcome o = runtime().run_source("def f():\n    return 1 / 0\n\nf()\n", "boom.py");
  CHECK(o.exit_code == 1);
  CHECK(!o.canceled);
  // The script's frames, and none of the runtime's.
  CHECK(o.error == "Traceback (most recent call last):\n"
                   "  File \"boom.py\", line 4, in <module>\n"
                   "  File \"boom.py\", line 2, in f\n"
                   "ZeroDivisionError: division by zero\n");
  CHECK(captured().take_err() == "");
}

TEST_CASE("a syntax error says where") {
  const Outcome o = runtime().run_source("x = (1,\nprint('never')\ny = ]\n", "bad.py");
  CHECK(o.exit_code == 1);
  CHECK(o.error.find("File \"bad.py\", line") != std::string::npos);
  CHECK(o.error.find("SyntaxError") != std::string::npos);
}

TEST_CASE("sys.exit gives the script's exit code") {
  captured().clear();
  CHECK(runtime().run_source("import sys\nsys.exit(3)").exit_code == 3);
  CHECK(runtime().run_source("import sys\nsys.exit()").exit_code == 0);
  const Outcome said = runtime().run_source("import sys\nsys.exit('no input')");
  CHECK(said.exit_code == 1);
  CHECK(said.error == "");
  CHECK(captured().take_err() == "no input\n");
}

TEST_CASE("stdout and stderr go where the application said") {
  captured().clear();
  CHECK(runtime().run_source("import sys\nprint('to out')\nprint('to err', file=sys.stderr)\nsys.stdout.write('h\\u00e9llo \\u2603')\n").ok());
  CHECK(captured().take_out() == "to out\nh\xc3\xa9llo \xe2\x98\x83");
  CHECK(captured().take_err() == "to err\n");
}

TEST_CASE("each run has a namespace of its own, as __main__") {
  captured().clear();
  CHECK(runtime().run_source("leftover = 41\nimport sys\nprint(__name__, sys.modules['__main__'].leftover)").ok());
  CHECK(captured().take_out() == "__main__ 41\n");
  const Outcome o = runtime().run_source("print(leftover)");
  CHECK(o.exit_code == 1);
  CHECK(o.error.find("NameError: name 'leftover' is not defined") != std::string::npos);
}

TEST_CASE("a script file runs as python would run it") {
  test::TempDir dir;
  dir.write("helper.py", "def twice(x):\n    return 2 * x\n");
  dir.write("main.py",
            "import os, sys\n"
            "import helper\n"  // beside the script
            "print(os.path.basename(__file__), sys.argv[1:], helper.twice(21))\n"
            "print(os.path.basename(sys.argv[0]), sys.path[0] == os.path.dirname(os.path.abspath(__file__)))\n");
  captured().clear();
  const Outcome o = runtime().run_file(dir.path() / "main.py", {"--flag", "value with spaces"});
  CHECK(o.error == "");
  CHECK(o.ok());
  CHECK(captured().take_out() == "main.py ['--flag', 'value with spaces'] 42\nmain.py True\n");
  // Its directory and arguments are gone again afterwards.
  CHECK(runtime().run_source("import sys\nprint(" + ('"' + dir.path().string() + '"') + " in sys.path, len(sys.argv))").ok());
  CHECK(captured().take_out() == "False 1\n");
  // No __pycache__ beside the user's scripts.
  CHECK(!std::filesystem::exists(dir.path() / "__pycache__"));
}

TEST_CASE("a script that isn't there fails as an exception would") {
  const Outcome o = runtime().run_file("/nonexistent/geryon/script.py");
  CHECK(o.exit_code == 1);
  CHECK(o.error.find("FileNotFoundError") != std::string::npos);
}

TEST_CASE("any thread can run code") {
  captured().clear();
  Outcome o;
  std::thread worker([&o] { o = runtime().run_source("import threading\nprint(threading.current_thread() is not threading.main_thread())"); });
  worker.join();
  CHECK(o.ok());
  CHECK(captured().take_out() == "True\n");
}

TEST_CASE("the environment doesn't change the application's Python") {
  // Isolated: PYTHONPATH and the user's site directory are ignored. (The variable is set for the
  // test's process before the interpreter starts only if this test happens to run first, so what's
  // checked is the flag that makes Python ignore it.)
  captured().clear();
  CHECK(runtime().run_source("import sys\nprint(sys.flags.ignore_environment, sys.flags.no_user_site, sys.dont_write_bytecode)").ok());
  CHECK(captured().take_out() == "1 1 True\n");
}

TEST_CASE("the console keeps its names, shows values, and knows when an input wants more") {
  runtime().reset_console();
  captured().clear();
  // A value shows as its repr; an assignment shows nothing; names stay.
  CHECK_FALSE(runtime().console("1 + 1").incomplete);
  CHECK(captured().take_out() == "2\n");
  CHECK_FALSE(runtime().console("x = 20").incomplete);
  CHECK(captured().take_out() == "");
  CHECK_FALSE(runtime().console("x * 2 + _").incomplete);  // _ is the last value shown
  CHECK(captured().take_out() == "42\n");
  CHECK_FALSE(runtime().console("gy.api_version").incomplete);
  CHECK(captured().take_out() == "'" + std::string(script::api_version()) + "'\n");

  // A block wants more until a blank line ends it; an open bracket until it closes.
  CHECK(runtime().console("def twice(n):").incomplete);
  CHECK(runtime().console("def twice(n):\n    return 2 * n").incomplete);
  CHECK_FALSE(runtime().console("def twice(n):\n    return 2 * n\n").incomplete);
  CHECK(runtime().console("twice(").incomplete);
  CHECK_FALSE(runtime().console("twice(\n21)").incomplete);
  CHECK(captured().take_out() == "42\n");
  CHECK(captured().take_err() == "");

  // Several statements at once, as pasted: all run, the last one's value shows.
  CHECK_FALSE(runtime().console("a = 1\nb = 2\na + b").incomplete);
  CHECK(captured().take_out() == "3\n");
  CHECK_FALSE(runtime().console("for i in range(2):\n    print(i)\nprint('done')").incomplete);
  CHECK(captured().take_out() == "0\n1\ndone\n");

  // An error shows its traceback, with the input's own line, and the console goes on.
  CHECK_FALSE(runtime().console("1 / 0").incomplete);
  const std::string error = captured().take_err();
  CHECK(error.find("Traceback (most recent call last):\n  File \"<console:") == 0);
  CHECK(error.find("    1 / 0\n") != std::string::npos);
  CHECK(error.find("ZeroDivisionError: division by zero\n") != std::string::npos);
  CHECK(error.find("_host.py") == std::string::npos);
  CHECK_FALSE(runtime().console("x = = 3").incomplete);
  CHECK(captured().take_err().find("SyntaxError") != std::string::npos);
  CHECK_FALSE(runtime().console("x").incomplete);
  CHECK(captured().take_out() == "20\n");

  // An application hears when an input is taken to run, before what it prints, and not for
  // one that wants more: that's when it echoes the input.
  std::string order;
  const auto accepted = [&] { order += "accepted;" + captured().take_out(); };
  CHECK_FALSE(runtime().console("print('after')", accepted).incomplete);
  CHECK(order == "accepted;");
  CHECK(captured().take_out() == "after\n");
  order.clear();
  CHECK(runtime().console("for i in range(3):", accepted).incomplete);
  CHECK(order.empty());
  CHECK_FALSE(runtime().console("y = = 1", accepted).incomplete);
  CHECK(order == "accepted;");
  CHECK(captured().take_err().find("SyntaxError") != std::string::npos);

  // Leaving is the window's to do.
  CHECK_FALSE(runtime().console("raise SystemExit(3)").incomplete);
  CHECK(captured().take_err().find("console stays open") != std::string::npos);
  CHECK_FALSE(runtime().console("exit()").incomplete);
  CHECK(captured().take_err().find("console stays open") != std::string::npos);
  // What a pasted script says as it gives up is said, and the console is still there.
  CHECK_FALSE(runtime().console("raise SystemExit('name a function')").incomplete);
  CHECK(captured().take_err() == "name a function\n");
  CHECK_FALSE(runtime().console("x").incomplete);
  CHECK(captured().take_out() == "20\n");

  // Scripts don't see the console's names, nor it theirs.
  CHECK(runtime().run_source("print('x' in globals())").ok());
  CHECK(captured().take_out() == "False\n");
  runtime().reset_console();
  CHECK_FALSE(runtime().console("x").incomplete);
  CHECK(captured().take_err().find("NameError: name 'x' is not defined") != std::string::npos);
}

TEST_CASE("the console completes names and attributes from its live objects") {
  runtime().reset_console();
  captured().clear();
  CHECK_FALSE(runtime().console("value = 'text'; values = [1, 2]").incomplete);

  script::Completion names = runtime().complete("print(val");
  CHECK(names.replaces == 3);
  CHECK(names.candidates == std::vector<std::string>{"value", "values"});

  script::Completion attributes = runtime().complete("y = value.sta");
  CHECK(attributes.replaces == 3);
  CHECK(attributes.candidates == std::vector<std::string>{"startswith"});

  // After a dot, everything it has but the private names; those when asked for.
  script::Completion all = runtime().complete("gy.");
  CHECK(all.replaces == 0);
  CHECK(std::ranges::find(all.candidates, "open_project") != all.candidates.end());
  CHECK(std::ranges::find(all.candidates, "Address") != all.candidates.end());
  CHECK(std::ranges::none_of(all.candidates, [](const std::string& n) { return n.starts_with("_"); }));
  script::Completion hidden = runtime().complete("gy.__ver");
  CHECK(hidden.candidates == std::vector<std::string>{"__version__"});

  CHECK(runtime().complete("gy.open_p").candidates == std::vector<std::string>{"open_project"});
  CHECK(runtime().complete("no_such_name.").candidates.empty());
  CHECK(runtime().complete("1 + ").candidates.empty());
  CHECK(runtime().complete("").candidates.empty());
  CHECK(runtime().complete("impor").candidates == std::vector<std::string>{"import"});
  CHECK(captured().take_err() == "");
}

TEST_CASE("what's running can be interrupted from another thread") {
  runtime().reset_console();
  captured().clear();
  script::ConsoleResult result;
  std::thread running([&result] { result = runtime().console("import time\nwhile True:\n    time.sleep(0.01)\n"); });
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  runtime().cancel();
  running.join();
  CHECK(result.canceled);
  CHECK_FALSE(result.incomplete);
  CHECK(captured().take_err() == "KeyboardInterrupt\n");
  // And the next input runs as ever.
  CHECK_FALSE(runtime().console("'still here'").incomplete);
  CHECK(captured().take_out() == "'still here'\n");

  // A script's run, the same.
  Outcome outcome;
  std::thread script([&outcome] { outcome = runtime().run_source("while True:\n    pass\n"); });
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  runtime().cancel();
  script.join();
  CHECK(outcome.canceled);
  CHECK(outcome.exit_code == 130);
}

namespace {

// debugpy as far as Debug Script uses it: what's called, in order; a client that attaches
// when `attach` is set.
constexpr const char* kDebugpyStub = R"py(
import threading
calls = []
connected = False
attach = threading.Event()


def listen(where):
    if where[1] == 1:
        raise OSError("in use")
    calls.append(("listen", tuple(where)))


def debug_this_thread():
    calls.append("debug_this_thread")


def trace_this_thread(on):
    calls.append(("trace", on))


def is_client_connected():
    return connected


def wait_for_client():
    global connected
    calls.append("wait_for_client")
    attach.wait()
    connected = True


def _cancel():
    calls.append("cancel")
    attach.set()


wait_for_client.cancel = _cancel
)py";

struct DebugSink {
  std::mutex mutex;
  std::string out, err;
  [[nodiscard]] std::function<void(std::string_view, bool)> fn() {
    return [this](std::string_view text, bool error) {
      std::lock_guard lock(mutex);
      (error ? err : out).append(text);
    };
  }
};

}  // namespace

namespace {

/// A Debug Adapter Protocol client, as VS Code's attach is: initialize, attach, configurationDone.
class DapClient {
 public:
  explicit DapClient(int port) {
    // The adapter starts as the script begins: tried until it listens.
    for (int tries = 0; tries < 300 && fd_ < 0; ++tries) {
      const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
      sockaddr_in at{};
      at.sin_family = AF_INET;
      at.sin_port = htons(static_cast<std::uint16_t>(port));
      at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      if (::connect(fd, reinterpret_cast<sockaddr*>(&at), sizeof at) == 0) {
        fd_ = fd;
      } else {
        ::close(fd);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
    }
  }
  ~DapClient() {
    if (fd_ >= 0) ::close(fd_);
  }
  [[nodiscard]] bool connected() const { return fd_ >= 0; }
  void send(const std::string& json) {
    const std::string message = "Content-Length: " + std::to_string(json.size()) + "\r\n\r\n" + json;
    (void)::write(fd_, message.data(), message.size());
  }
  /// The next message's body, or empty when the connection's gone.
  std::string next() {
    std::string head;
    char c = 0;
    while (head.find("\r\n\r\n") == std::string::npos) {
      if (::read(fd_, &c, 1) != 1) return {};
      head.push_back(c);
    }
    const std::size_t at = head.find("Content-Length:");
    if (at == std::string::npos) return {};
    std::string body(static_cast<std::size_t>(std::stoul(head.substr(at + 15))), '\0');
    std::size_t got = 0;
    while (got < body.size()) {
      const ssize_t n = ::read(fd_, body.data() + got, body.size() - got);
      if (n <= 0) return {};
      got += static_cast<std::size_t>(n);
    }
    return body;
  }
  /// Messages until one that has `text`.
  bool until(std::string_view text) {
    for (int i = 0; i < 100; ++i) {
      const std::string m = next();
      if (m.empty()) return false;
      if (m.find(text) != std::string::npos) return true;
    }
    return false;
  }

 private:
  int fd_ = -1;
};

int free_port() {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in at{};
  at.sin_family = AF_INET;
  at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  (void)::bind(fd, reinterpret_cast<sockaddr*>(&at), sizeof at);
  socklen_t length = sizeof at;
  (void)::getsockname(fd, reinterpret_cast<sockaddr*>(&at), &length);
  const int port = ntohs(at.sin_port);
  ::close(fd);
  return port;
}

}  // namespace

TEST_CASE("Debug Script with a real debugpy: a client attaches as VS Code does, and the script runs on" * doctest::timeout(120)) {
  // Only where GERYON_TEST_DEBUGPY names a folder holding debugpy (pip install --target), and in a
  // process of its own: debugpy listens once a process.
  const char* where = std::getenv("GERYON_TEST_DEBUGPY");
  if (where == nullptr || !std::filesystem::exists(std::filesystem::path(where) / "debugpy")) return;
  REQUIRE(runtime().run_source(std::string("import sys\nsys.modules.pop('debugpy', None)\nsys.path.insert(0, ") + '"' + where + '"' +
                               ")\nimport geryon._host as h\nh._debug_listening = None\nimport debugpy\nprint(debugpy.__version__)\n")
              .ok());
  CHECK_FALSE(captured().take_out().empty());
  test::TempDir dir;
  dir.write("debugged.py", "x = 6 * 7\nprint('answer', x)\n");
  const int port = free_port();
  std::atomic<bool> attached{false}, done{false};
  std::thread client([&] {
    DapClient dap(port);
    if (!dap.connected()) return;
    dap.send(R"({"seq": 1, "type": "request", "command": "initialize", "arguments": {"clientID": "geryon-test", "adapterID": "debugpy", "pathFormat": "path", "linesStartAt1": true, "columnsStartAt1": true}})");
    if (!dap.until("\"initialize\"")) return;  // its response
    dap.send(R"({"seq": 2, "type": "request", "command": "attach", "arguments": {"justMyCode": true}})");
    if (!dap.until("initialized")) return;
    dap.send(R"({"seq": 3, "type": "request", "command": "configurationDone"})");
    attached = true;
    while (!done) std::this_thread::sleep_for(std::chrono::milliseconds(20));
  });
  DebugSink sink;
  script::RunControl control;
  const Outcome outcome = runtime().run_file((dir.path() / "debugged.py").string(), {},
                                             {.output = sink.fn(), .debug = "{\"host\": \"127.0.0.1\", \"port\": " + std::to_string(port) + ", \"wait\": true}"}, control);
  done = true;
  client.join();
  CHECK(attached);
  CHECK_MESSAGE(outcome.ok(), sink.err);
  CHECK_MESSAGE(sink.out.find("Debugger attached.") != std::string::npos, sink.out);
  CHECK_MESSAGE(sink.out.find("answer 42") != std::string::npos, sink.out);
}

TEST_CASE("Debug Script: debugpy listens once, the thread is traced while the script runs, and a client is waited for") {
  test::TempDir stub;
  stub.write("debugpy/__init__.py", kDebugpyStub);
  test::TempDir dir;
  dir.write("debugged.py", "import debugpy\nprint(debugpy.calls)\n");
  const std::string path = (dir.path() / "debugged.py").string();
  REQUIRE(runtime().run_source("import sys\nsys.path.insert(0, " + ('"' + stub.path().string() + '"') + ")\n").ok());

  // A port it can't listen on: said, with the settings that choose it.
  {
    DebugSink sink;
    script::RunControl control;
    const Outcome outcome = runtime().run_file(path, {}, {.output = sink.fn(), .debug = R"({"port": 1, "wait": false})"}, control);
    CHECK(outcome.exit_code == 1);
    CHECK(sink.err.find("debugpy can't listen on 127.0.0.1:1: in use (scripting.debug.host and scripting.debug.port)") != std::string::npos);
    CHECK(sink.out.empty());
  }

  // Not waiting: listening, this thread traced, then the script.
  {
    DebugSink sink;
    script::RunControl control;
    const Outcome outcome = runtime().run_file(path, {}, {.output = sink.fn(), .debug = R"({"host": "127.0.0.1", "port": 5679, "wait": false})"}, control);
    CHECK(outcome.error == "");
    CHECK(outcome.ok());
    CHECK(sink.out == "[('listen', ('127.0.0.1', 5679)), 'debug_this_thread', ('trace', True)]\n");
  }
  // Once it has ended, the thread isn't traced.
  captured().clear();
  REQUIRE(runtime().run_source("import debugpy\nprint(debugpy.calls[-1])\ndebugpy.calls.clear()\n").ok());
  CHECK(captured().take_out() == "('trace', False)\n");

  // Waiting: for the client, which attaches; listening isn't asked for again.
  {
    REQUIRE(runtime().run_source("import debugpy\ndebugpy.attach.set()\n").ok());
    DebugSink sink;
    script::RunControl control;
    const Outcome outcome = runtime().run_file(path, {}, {.output = sink.fn(), .debug = R"({"host": "127.0.0.1", "port": 5679, "wait": true, "name": "Attach here"})"}, control);
    CHECK(outcome.ok());
    CHECK(sink.out ==
          "Waiting for a debugger on 127.0.0.1:5679 (VS Code: Run and Debug, Attach here)…\nDebugger attached.\n"
          "['debug_this_thread', ('trace', True), 'wait_for_client']\n");
  }

  // Stop while it waits: the wait ends, and so does the run, canceled.
  {
    REQUIRE(runtime().run_source("import debugpy\ndebugpy.attach.clear()\ndebugpy.connected = False\ndebugpy.calls.clear()\n").ok());
    DebugSink sink;
    script::RunControl control;
    Outcome outcome;
    std::thread waiting([&] { outcome = runtime().run_file(path, {}, {.output = sink.fn(), .debug = R"({"port": 5679})"}, control); });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    runtime().cancel(control);
    waiting.join();
    CHECK(outcome.canceled);
    captured().clear();
    REQUIRE(runtime().run_source("import debugpy, time\ntime.sleep(0.2)\nprint('cancel' in debugpy.calls)\n").ok());
    CHECK(captured().take_out() == "True\n");
  }

  // Another port once it listens: said, and the first kept.
  {
    REQUIRE(runtime().run_source("import debugpy\ndebugpy.calls.clear()\n").ok());
    DebugSink sink;
    script::RunControl control;
    const Outcome outcome = runtime().run_file(path, {}, {.output = sink.fn(), .debug = R"({"port": 5680, "wait": false})"}, control);
    CHECK(outcome.ok());
    CHECK(sink.err.find("debugpy listens on 127.0.0.1:5679 from the first Debug Script") != std::string::npos);
    CHECK(sink.out == "['debug_this_thread', ('trace', True)]\n");
  }

  // Without debugpy: what to do, and no traceback.
  REQUIRE(runtime().run_source("import sys\nsys.path.remove(" + ('"' + stub.path().string() + '"') + ")\nsys.modules.pop('debugpy', None)\n").ok());
  stub.write("none/debugpy.py", "raise ImportError('not here')\n");
  REQUIRE(runtime().run_source("import sys\nsys.path.insert(0, " + ('"' + (stub.path() / "none").string() + '"') + ")\n").ok());
  {
    DebugSink sink;
    script::RunControl control;
    const Outcome outcome = runtime().run_file(path, {}, {.output = sink.fn(), .debug = R"({"wait": false})"}, control);
    CHECK(outcome.exit_code == 1);
    CHECK(outcome.error == "");
    CHECK(sink.err.find("debugpy isn't installed for scripts: Install Python Package") != std::string::npos);
    CHECK(sink.out.empty());
  }
  REQUIRE(runtime().run_source("import sys\nsys.path.remove(" + ('"' + (stub.path() / "none").string() + '"') + ")\nsys.modules.pop('debugpy', None)\n").ok());
}
