#pragma once

#include <QElapsedTimer>
#include <QJsonValue>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QStringList>

#include <atomic>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/script/runtime.hh"
#include "geryon/script/shared_program.hh"

namespace geryon::ui {

class GraphTab;
class Workspace;
struct ScriptLink;

namespace detail {
class PythonThread;
struct AskReply;
}

/// A script run in the application: on a Python thread of its own beside the console,
/// one at a time in the process, the rest waiting their turn.
struct ScriptRun {
  enum class State { Queued, Running, Succeeded, Failed, Canceled };
  int id = 0;
  QString title;    ///< the script's, as the script manager shows it
  QString path;     ///< its file: an action's extension's
  QString action;   ///< the extension's action it runs, if it is one
  QString program;  ///< the program in front when it was asked for: where its addresses are
  State state = State::Queued;
  QString status;    ///< what its progress says last
  int percent = -1;  ///< how far it has got, where it says
  QElapsedTimer timer;
  qint64 elapsed_ms = 0;
  int exit_code = 0;
  QString error;  ///< the traceback that ended it, if one did
  /// A run outside Python (a Ghidra script by the fallback): what stops it.
  std::function<void()> cancel;
  [[nodiscard]] bool active() const { return state == State::Queued || state == State::Running; }
};

/// Python in the application. The process has one interpreter, on a thread of its own,
/// started when first wanted. A ScriptHost is a workspace's hold on it: what the console is given
/// to run, what comes back, and the workspace's state of the moment for `gy.program`, `gy.here`
/// and `gy.selection`. Nothing of Python is touched on the thread the windows live on.
class ScriptHost : public QObject {
  Q_OBJECT

 public:
  explicit ScriptHost(Workspace& workspace);
  /// Interrupts what's running, and waits for the interpreter to let go of this workspace.
  ~ScriptHost() override;

  /// Gives the console an input. If it's whole, accepted() follows, then what it prints as
  /// output(), then finished(); if it wants more lines, finished() alone.
  void submit(const QString& source);
  /// Asks what could finish the name at the end of `text`. completed() follows, with the ticket
  /// this gives.
  int complete(const QString& text);
  /// The built-in editor's: completion at `line` (1-based) and `column` of a script's text,
  /// and its syntax check. completed() and checked() follow, with the ticket these give.
  int complete_in(const QString& source, int line, int column, const QString& path);
  int check_syntax(const QString& source, const QString& path);
  /// Interrupts what's running.
  void interrupt();
  /// Forgets what the console defined.
  void reset();

  /// Queues a script to run. `values` are a @gy.script function's parameters by name, as
  /// JSON, from its dialog. What it prints and shows comes as run_output() and run_shown(), what
  /// it asks as run_asked(). Gives its id. With `debug` (debug_request's JSON) it runs
  /// under debugpy.
  int run_script(const QString& path, const QString& title, const std::optional<QString>& values = std::nullopt,
                 const std::optional<QString>& debug = std::nullopt);
  /// Queues an extension's action to run, as a script run: `path` is its extension's,
  /// `values` its parameters by name, as JSON, those its dialog asked for and where it was.
  int run_action(const QString& id, const QString& title, const QString& path, const QString& values);
  /// Imports extensions on Python's thread, in place of those before: what they print goes
  /// to the console's output, and interrupt() stops it. extensions_loaded() follows.
  void load_extensions(const std::vector<std::filesystem::path>& paths);
  /// Calls the extensions' hooks on events, a JSON list, on the console's thread:
  /// hooks_fired() follows.
  void fire_hooks(const QString& events);
  /// Computes an extension's column's cells for rows of a program on the console's thread:
  /// cells_computed() follows, with this ticket.
  int compute_cells(std::shared_ptr<script::SharedProgram> program, const QString& request);
  /// Cancels a run: one waiting is dropped, one running has gy.Canceled raised in it.
  void cancel_run(int id);
  [[nodiscard]] const ScriptRun* script_run(int id) const;
  /// A run that isn't Python's (a Ghidra script in headless Ghidra), shown in the Script
  /// output as the others are: what it prints and how it ends come from whoever runs it. `cancel`
  /// stops it. Gives its id.
  int add_external_run(const QString& title, const QString& path, const QString& program, std::function<void()> cancel);
  void external_output(int id, const QString& text, bool error);
  void end_external_run(int id, ScriptRun::State state, const QString& status);
  /// Every run of this workspace, the oldest first.
  [[nodiscard]] std::vector<const ScriptRun*> script_runs() const;
  /// Answers what a run asked (its dialog's OK); nothing is its Cancel.
  void answer(int ticket, const std::optional<QString>& answer);
  /// What a script says of itself, read without running it: described() follows with
  /// the JSON, and this ticket.
  int describe(const QString& path);
  /// Makes a virtual environment's packages importable: environment_used() follows, with
  /// why not if they aren't.
  void use_environment(const std::filesystem::path& venv);
  /// Something was submitted and hasn't finished.
  [[nodiscard]] bool busy() const { return busy_ > 0; }
  /// "3.14.4", once started(); empty before.
  [[nodiscard]] const QString& python_version() const { return version_; }
  /// Why Python didn't start, if it didn't.
  [[nodiscard]] const QString& failure() const { return failure_; }

  /// Stops the process's interpreter. At the application's end, once every workspace has gone.
  static void shutdown();
  /// The process's interpreter, for a thread that runs Python of its own (an analysis's, for an
  /// extension's analyzer); none until it has started, or if it couldn't.
  [[nodiscard]] static script::Runtime* runtime();

 Q_SIGNALS:
  /// The interpreter is up.
  void started(const QString& version);
  /// It couldn't be started; nothing will run.
  void failed(const QString& why);
  void accepted();
  void output(const QString& text, bool error);
  void finished(bool incomplete, bool canceled);
  void completed(int ticket, int replaces, const QStringList& candidates);
  /// A syntax check's answer: `ok`, or the line, column and message of what's wrong.
  void checked(int ticket, bool ok, int line, int column, const QString& message);
  void busy_changed(bool busy);
  /// A run was queued, started, got further or ended.
  void run_changed(int id);
  void run_output(int id, const QString& text, bool error);
  /// What it showed through gy.ui: `kind` is "table", "addresses" or "markdown", with its JSON.
  void run_shown(int id, const QString& kind, const QString& payload);
  /// It asks something, and waits for answer(ticket, …).
  void run_asked(int id, int ticket, const QString& payload);
  void described(int ticket, const QString& json);
  void environment_used(const QString& venv, const QString& why_not);
  /// Extensions were imported: what each declared and everything declared, as JSON (the
  /// runtime's load_extensions), or why none could be.
  void extensions_loaded(const QString& json, const QString& failure);
  /// The hooks were called on what fire_hooks() gave them; why not, if they couldn't be.
  void hooks_fired(const QString& failure);
  /// A column's cells, as JSON (the runtime's compute_cells), or why there are none.
  void cells_computed(int ticket, const QString& json, const QString& failure);
  /// What a console input showed through gy.ui: "table", "addresses" or "markdown", with
  /// its JSON, after what it printed before it. What it asks comes as run_asked(0, …).
  void console_shown(const QString& kind, const QString& payload);

 private:
  friend class detail::PythonThread;
  /// The workspace's state of the moment, on this thread.
  [[nodiscard]] script::Ambient::State current_state() const;
  /// An open program's shared program by its path (Ambient::program_at), on this thread; none if it isn't open.
  [[nodiscard]] std::shared_ptr<script::SharedProgram> open_program(const std::string& path) const;
  void drain_output();
  void set_started(const QString& version, const QString& failure);
  void done(bool incomplete, bool canceled);
  /// What the run's thread said of it, on this one.
  void run_started(int id);
  void run_ended(int id, int exit_code, const QString& error, bool canceled);
  void run_progress(int id, const QString& payload);
  void run_ask(int id, const QString& payload, std::shared_ptr<detail::AskReply> reply);
  [[nodiscard]] ScriptRun* find_run(int id);
  /// What gy.graph.show asks of the window: "graph" opens a script's graph in the generic
  /// graph tab, "graph.select", "graph.focus" and "graph.close" act on one shown; what the user
  /// does in it goes back to the script's callbacks as graph events.
  void script_graph(const QString& kind, const QString& payload);
  /// What gy.overlay asks: a layer added, changed or removed, coverage imported or its
  /// expression set, in a program (the one in front unless it names one). What fails is printed
  /// to the run's output as an error.
  void script_overlay(int run, const QString& kind, const QString& payload);
  /// What gy.settings.show asks: the Settings window at a setting's row, the window in front's.
  void script_setting(const QString& payload);
  /// Tells the scripts' graphs of an event, on the console's thread.
  void graph_event(int display, const QString& event, const QJsonValue& what = {});
  /// What a run does on its thread, once it has its context.
  using Runner = std::function<script::Outcome(script::Runtime& runtime, const script::RunContext& context, script::RunControl& control)>;
  int queue_run(std::unique_ptr<ScriptRun> run, const std::optional<QString>& values, Runner runner);

  Workspace& workspace_;
  std::shared_ptr<ScriptLink> link_;  ///< what the interpreter's thread reaches this through
  int busy_ = 0;
  int next_ticket_ = 1;
  std::vector<std::unique_ptr<ScriptRun>> runs_;
  std::map<int, std::shared_ptr<detail::AskReply>> asks_;  ///< by ticket, waiting for answer()
  /// The tab each script's graph is in, by its display's number, with what hears it: a child of
  /// the tab, gone with it or when another display takes the tab.
  struct ShownGraph {
    QPointer<GraphTab> tab;
    QPointer<QObject> watcher;
  };
  std::map<int, ShownGraph> graphs_;
  bool announced_ = false;
  QString version_, failure_;
};

}  // namespace geryon::ui
