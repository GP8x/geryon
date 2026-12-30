#pragma once

#include <atomic>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/script/shared_program.hh"

namespace geryon::settings {
class Store;
}
namespace geryon::program {
class Program;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::edit {
class Editor;
}

namespace geryon::ai {
class Service;
}

namespace geryon::script {

/// The version of the scripting API (`gy.api_version`), which follows semantic versioning.
[[nodiscard]] std::string_view api_version();

/// The system's Python the runtime embeds, as a program: what makes a script environment's venv,
/// and what scripts see as sys.executable.
[[nodiscard]] std::filesystem::path python_executable();

/// How a run of Python code ended.
struct Outcome {
  int exit_code = 0;       ///< 0; what SystemExit carried; 1 for an exception nothing caught
  std::string error;       ///< the traceback as Python formats it, if an exception ended the run
  bool canceled = false;  ///< it was interrupted (KeyboardInterrupt)
  [[nodiscard]] bool ok() const { return exit_code == 0 && error.empty() && !canceled; }
};

/// What the console made of an input.
struct ConsoleResult {
  bool incomplete = false;  ///< it wants more lines: a block not yet ended, an open bracket
  bool canceled = false;   ///< it was interrupted
  std::string error;        ///< the runtime's own failure, not the input's (that goes to stderr)
};

/// What `gy.ui` shows and asks for, handed to the application: `kind` is "table",
/// "addresses", "markdown", "ask" or "progress", and `payload` says what of it as JSON (a table's
/// columns and rows, each cell its text and, for what has one, its address as "space:offset").
/// For "ask" what comes back is the answer as JSON, or nothing for one not given; for the rest it
/// is ignored. It is called on the run's thread, without Python's lock, and may wait for the user.
using UiHandler = std::function<std::optional<std::string>(std::string_view kind, std::string_view payload)>;

/// What one run has of its own: a script beside the console prints, shows and is named
/// apart from it. A run is on one thread, and this is that thread's while it runs.
struct RunContext {
  /// What its undo steps are called; "Python: <file name>" if empty.
  std::string label = {};
  /// Where what it prints goes; none sends it to the runtime's output.
  std::function<void(std::string_view text, bool error)> output = {};
  /// Where what gy.ui shows goes; none prints it, as outside the application.
  UiHandler ui = {};
  /// For a script with a @gy.script function, its parameters' values by name, as JSON (a
  /// dialog's), in place of its command line.
  std::optional<std::string> values = {};
  /// For a script run under the debugger: where debugpy listens and whether the run waits
  /// for a client, as JSON ({"host", "port", "wait", "name"}). run_file only.
  std::optional<std::string> debug = {};
  /// The program it is about, in place of the one in front: what `gy.program` is in it, with no
  /// `gy.here` or `gy.selection`. An extension's column is computed for its table's program.
  std::shared_ptr<SharedProgram> program = {};
  /// With `program`: `gy.here` and `gy.selection` are the application's after all, while that
  /// program is the one in front (the chat's tools, on the program the user is looking at).
  bool front_here = false;
};

/// Cancels a run from any thread: gy.Canceled is raised in it, and what it waits on in
/// native code (the decompiler, analysis, the application) is taken back. One for each run.
class RunControl {
 public:
  [[nodiscard]] bool canceled() const { return canceled_.load(); }

 private:
  friend class Runtime;
  std::atomic<bool> canceled_{false};
  std::atomic<unsigned long> thread_{0};  ///< Python's id of the thread it runs on, while it runs
};

/// What a Python analyzer works on: an analysis's own program, its model and its editor,
/// on the analysis's thread, and the analysis's steps, each of the analyzer's writes one of them.
struct AnalysisView {
  std::shared_ptr<program::Program> program;
  listing::ListingModel* model = nullptr;
  edit::Editor* editor = nullptr;
  std::string path;            ///< the program's, "/folder/name"
  settings::Context settings;  ///< where its own settings resolve
  std::function<Result<void>(const std::string& name, const std::function<Result<void>()>& body)> step;
};

/// What could finish the name at the end of some text.
struct Completion {
  std::size_t replaces = 0;  ///< how many characters at the text's end a candidate takes the place of
  std::vector<std::string> candidates;
};

struct Options {
  /// What the interpreter calls itself in messages.
  std::string program_name = "geryon";
  /// Ctrl+C raises KeyboardInterrupt in the thread that started the interpreter (the command line).
  /// Off, signals stay the application's.
  bool signal_handlers = false;
  /// The application's settings, which outlive the runtime: where the Ghidra install is found
  /// from and how databases are read. Without them scripts can't open projects or programs.
  const settings::Store* settings = nullptr;
  /// The application's state of the moment: `gy.program`, `gy.here`, `gy.selection`. None of it
  /// for the command line, where they are None.
  Ambient ambient;
  /// Where what scripts write to sys.stdout and sys.stderr goes, from whichever thread wrote it.
  /// None leaves them as Python sets them up: the process's own.
  std::function<void(std::string_view text, bool error)> output;
  /// Where what gy.ui shows goes for a run that has no handler of its own (the console's); none
  /// prints it.
  UiHandler ui = {};
  /// The application's AI service, which gy.ai asks through; none: a script's own, which
  /// reaches only trusted hosts and those a project allowed.
  std::function<std::shared_ptr<ai::Service>()> ai_service = {};
};

/// The embedded Python interpreter: the system's CPython, with the `geryon` package built
/// in. A process has one, and one that has stopped can't be started again, since extension
/// modules don't survive it. Any thread can run code; Python's lock makes them take turns.
class Runtime {
 public:
  [[nodiscard]] static Result<std::unique_ptr<Runtime>> start(Options options = {});
  /// Stops the interpreter. Nothing may be running.
  ~Runtime();
  Runtime(const Runtime&) = delete;
  Runtime& operator=(const Runtime&) = delete;

  /// Runs a script as `python script.py` would: as `__main__` in a namespace of its own, its
  /// directory first on the module path, `args` after its path in sys.argv. `gy` is there already.
  [[nodiscard]] Outcome run_file(const std::filesystem::path& path, const std::vector<std::string>& args = {});
  /// The same as a run of its own: named, printing and showing as `context` says, and
  /// canceled through `control`, which outlives it. Its gy.Canceled ends it as canceled.
  [[nodiscard]] Outcome run_file(const std::filesystem::path& path, const std::vector<std::string>& args, const RunContext& context, RunControl& control);
  /// What a script file says of itself, read without running it, as JSON: geryon's
  /// `_scripts.describe`. Its `error` says why it can't run as it says.
  [[nodiscard]] Result<std::string> describe(const std::filesystem::path& path);
  /// Makes a virtual environment's packages importable, ahead of the system's, if it is
  /// of this Python's major and minor version; the error says why not.
  [[nodiscard]] Result<void> use_environment(const std::filesystem::path& venv);
  /// Imports extensions, each a .py file or a package's folder, in place of those imported
  /// before: what they print goes to the runtime's output, and cancel() stops it. Gives, as JSON,
  /// `{"extensions": [{"path", "module", "error", "declared"}...], "points": {...}}`: what each
  /// declared or why it failed, and everything they declared (geryon's `_extensions.described`).
  [[nodiscard]] Result<std::string> load_extensions(const std::vector<std::filesystem::path>& paths);
  /// Calls the extensions' hooks on events, given as a JSON list of objects, each with its
  /// `event` and what it says of it, as the console's run: what they print goes to the runtime's
  /// output, and cancel() stops them. A hook that raises is reported there, and the rest called.
  [[nodiscard]] Result<void> fire_hooks(std::string_view events);
  /// Tells the scripts what the user did in the graphs they showed (gy.graph.show), as hooks
  /// are told of events: a JSON list of `{"display", "event", ...}`, the event "selected" with
  /// its `vertices` (ids), "focused" or "activated" with its `vertex`, or "closed". On the
  /// console's run: what the callbacks print goes to the runtime's output, and cancel() stops them.
  [[nodiscard]] Result<void> graph_events(std::string_view events);
  /// Computes an extension's column's cells for rows of a program: the request
  /// `{"column", "rows": [{"address", "name"}...]}` and the cells `[{"text", "number", "error"}...]`
  /// as JSON. On the console's run, so cancel() stops it; what it prints goes to the output.
  [[nodiscard]] Result<std::string> compute_cells(std::string_view request, std::shared_ptr<SharedProgram> program);
  /// Runs an extension's analyzer over addresses of an analysis's program, as a run of
  /// its own on the analysis's thread: `gy.program` is the analysis's, `ranges` the set's (space,
  /// first, last), and what it writes is the analysis's. The view closes before this returns.
  [[nodiscard]] Outcome run_analyzer(std::string_view id, const AnalysisView& view, const std::vector<std::tuple<std::string, std::uint64_t, std::uint64_t>>& ranges,
                                     const RunContext& context, RunControl& control);
  /// Runs an extension's action as a run of its own, as run_file does a script: its
  /// parameters as a @gy.script function's, `context.values` those asked for in a dialog.
  [[nodiscard]] Outcome run_action(std::string_view id, const RunContext& context, RunControl& control);
  /// Runs source text the same way; `name` is what tracebacks call it.
  [[nodiscard]] Outcome run_source(std::string_view source, std::string_view name = "<script>");

  /// The console: runs an input as Python's own prompt would, in a namespace that stays from one
  /// input to the next. A block is whole once a blank line ends it; several statements at once
  /// (a paste) run together. What it prints, a value's repr and a traceback included, goes to
  /// the output.
  /// `accepted`, if given, is called once the input is known to be whole, before anything it
  /// prints: an application echoes the input then. It isn't called for one that wants more.
  [[nodiscard]] ConsoleResult console(std::string_view source, const std::function<void()>& accepted = {});
  /// Completions for the name or attribute path at the end of `text`, from the console's live
  /// objects (and jedi, where it's installed).
  [[nodiscard]] Completion complete(std::string_view text);
  /// The built-in editor's: what could finish the name at `line` (1-based) and `column`
  /// (0-based) of `source`, a script at `path`: jedi over the buffer where it's installed.
  [[nodiscard]] Completion complete_in(std::string_view source, int line, int column, std::string_view path);
  /// A syntax error in `source`: its line, column and message; none where it parses.
  struct SyntaxProblem {
    int line = 1, column = 0;
    std::string message;
  };
  [[nodiscard]] std::optional<SyntaxProblem> check_syntax(std::string_view source, std::string_view path);
  /// Forgets what the console defined.
  void reset_console();
  /// Other settings than it started with (another window's, a test's): only while nothing runs.
  /// None leaves scripts unable to open projects and programs.
  void set_settings(const settings::Store* settings);
  /// Where scripts declare settings of their own (gy.setting): a store that may grow.
  /// None: what they declare isn't registered anywhere, and their defaults stand.
  void set_declarable(settings::Store* settings);
  /// Interrupts what's running but a run with a control of its own (the console, a script run
  /// without one), from any thread: KeyboardInterrupt is raised in it, and what it was waiting on
  /// (the decompiler) is taken back.
  void cancel();
  /// Cancels a run that has a control of its own: gy.Canceled is raised in it. From any thread,
  /// before it starts (it ends as soon as it starts) or while it runs.
  void cancel(RunControl& control);

  /// The AI's tools: Geryon's own and the extensions' `@gy.tool` functions, as JSON
  /// `[{"name", "description", "parameters", "writes", "path"}...]`.
  [[nodiscard]] Result<std::string> tools();
  /// Opens a session of tool calls (an agent's run, a chat's turn): `request` is
  /// `{"session", "label", "writes"}`, and `context.program` the program its tools work on. With
  /// `writes`, its write tools write into one dry run; without, they're refused.
  [[nodiscard]] Result<void> begin_tools(std::string_view request, const RunContext& context);
  /// Calls a tool in a session: `{"session", "name", "arguments"}` gives `{"result"}` or
  /// `{"error"}`, as JSON. What it prints goes to the context's output, or the runtime's. Its
  /// own control cancels it (the agent was stopped), and the calls after it.
  [[nodiscard]] Result<std::string> call_tool(std::string_view request, const RunContext& context, RunControl& control);
  /// Closes a session: what its writes would do, as a ChangeSet's JSON, or empty for nothing.
  /// It closes, its dry run with it, whether or not its calls were canceled.
  [[nodiscard]] Result<std::string> end_tools(std::string_view session, const RunContext& context);

  /// The interpreter's version, as "3.14.4".
  [[nodiscard]] std::string python_version() const;

 private:
  Runtime() = default;
  [[nodiscard]] Outcome call_host(const char* function, std::string_view first, std::string_view second, const std::vector<std::string>& args,
                                  const RunContext* context, RunControl& control);
  /// Calls `body` with Python's lock held, as a run of its own on this thread named
  /// `label`: false, without calling it, for a run canceled before it started.
  bool in_run(std::string label, const RunContext* context, RunControl& control, const std::function<void()>& body);
  /// Inside a run: calls geryon._host's `function` with two texts and a list, for how it ended.
  [[nodiscard]] Outcome call_function(const char* function, std::string_view first, std::string_view second, const std::vector<std::string>& args);
  /// Calls geryon._host's `function` with text, as a run of `control` (the console's, if none),
  /// for the text it gives.
  [[nodiscard]] Result<std::string> call_text(const char* function, std::string_view argument, std::string label, const RunContext* context = nullptr,
                                              RunControl* control = nullptr);

  void* thread_state_ = nullptr;  ///< the starting thread's, while no one runs anything
  void* host_ = nullptr;          ///< geryon._host
  void* canceled_ = nullptr;     ///< geryon.Canceled
  RunControl console_;            ///< what cancel() cancels: the console's, and runs without their own
};

}  // namespace geryon::script
