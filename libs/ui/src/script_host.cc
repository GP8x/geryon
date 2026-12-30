#include "geryon/ui/script_host.hh"
#include "geryon/base/log.hh"

#include "geryon/ai/service.hh"
#include "geryon/ui/ai_host.hh"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <thread>

#include "geryon/graph/attributed.hh"
#include "geryon/program/address_set.hh"
#include "geryon/script/graphs.hh"
#include "geryon/script/runtime.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/graph_tab.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/script_environment.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

/// What the interpreter's thread reaches a ScriptHost through. The host may go while that thread
/// is in the middle of something: everything it sends goes by way of this, which outlives both.
struct ScriptLink {
  std::mutex mutex;
  ScriptHost* host = nullptr;         ///< under mutex; none once the host has gone
  /// The workspace's AI service, which gy.ai asks through; under mutex, none once it's gone.
  std::function<std::shared_ptr<ai::Service>()> ai;
  std::atomic<bool> leaving{false};   ///< the host is going: nothing waits on it any more

  // What scripts printed, waiting for the windows' thread to show it.
  std::vector<std::pair<bool, std::string>> printed;  ///< under mutex: (is an error, text), in order
  std::size_t printed_bytes = 0;
  std::condition_variable shown;  ///< some of it was taken

  /// Runs `call` on the host's thread, if there's still a host.
  template <class Call>
  void post(Call call) {
    std::lock_guard lock(mutex);
    if (host != nullptr) QMetaObject::invokeMethod(host, std::move(call), Qt::QueuedConnection);
  }
};

namespace detail {

/// Past this much printed and not yet shown, whatever is printing waits for the windows' thread.
constexpr std::size_t kMostPrinted = 1 << 20;

/// What a run asked, and the answer the windows' thread gives it.
struct AskReply {
  std::mutex mutex;
  std::condition_variable ready;
  bool done = false;
  std::optional<std::string> answer;
  void give(std::optional<std::string> given) {
    std::lock_guard lock(mutex);
    if (done) return;
    answer = std::move(given);
    done = true;
    ready.notify_all();
  }
};

/// A script run waiting its turn on the runs' thread, or taking it.
struct QueuedRun {
  int id = 0;
  std::shared_ptr<ScriptLink> link;  ///< the workspace it is for
  std::shared_ptr<script::RunControl> control;
  std::function<void(script::Runtime* runtime, const std::string& failure, script::RunControl& control)> job;
};

/// What a run printed and the windows' thread hasn't shown yet, as print() keeps the console's.
struct RunPrinted {
  std::mutex mutex;
  std::condition_variable shown;
  std::vector<std::pair<bool, std::string>> pending;  ///< (is an error, text), in order
  std::size_t bytes = 0;
  /// Takes what is pending: to show it, before what the run shows next.
  [[nodiscard]] std::vector<std::pair<bool, std::string>> take() {
    std::vector<std::pair<bool, std::string>> out;
    {
      std::lock_guard lock(mutex);
      out.swap(pending);
      bytes = 0;
    }
    shown.notify_all();
    return out;
  }
};

/// The process's interpreter, on its own thread: started with the first thing asked of it, and
/// serving whichever workspace holds it.
class PythonThread {
 public:
  /// Run on the interpreter's thread. None of a runtime where Python couldn't be started, with why.
  using Job = std::function<void(script::Runtime* runtime, const std::string& failure)>;

  [[nodiscard]] static PythonThread& instance() {
    static PythonThread* const thread = new PythonThread;  // stopped by shutdown(), never destroyed
    return *thread;
  }

  void post(Job job) {
    std::lock_guard lock(mutex_);
    if (stopping_) return;
    if (!thread_.joinable()) thread_ = std::thread([this] { main(); });
    jobs_.push_back(std::move(job));
    changed_.notify_all();
  }

  /// The workspace the interpreter serves from now on, and its settings.
  void attach(std::shared_ptr<ScriptLink> link, settings::Store* settings) {
    {
      std::lock_guard lock(client_mutex_);
      client_ = std::move(link);
    }
    post([settings](script::Runtime* runtime, const std::string&) {
      if (runtime == nullptr) return;
      runtime->set_settings(settings);
      runtime->set_declarable(settings);  // scripts declare their own settings in the workspace's
    });
  }

  /// Lets go of a workspace: once this returns, nothing of it is used, its settings included.
  /// What's running is interrupted and waited for, a while.
  void detach(const std::shared_ptr<ScriptLink>& link) {
    {
      std::lock_guard lock(client_mutex_);
      if (client_ != link) return;
      client_ = nullptr;
    }
    interrupt();
    // Its script runs: those waiting go, the one running is canceled and waited for, a while.
    {
      std::lock_guard lock(mutex_);
      std::erase_if(runs_, [&](const QueuedRun& r) { return r.link == link; });
    }
    {
      std::unique_lock lock(runtime_mutex_);
      if (current_link_ == link && runtime_ != nullptr && current_ != nullptr) runtime_->cancel(*current_);
      run_done_.wait_for(lock, std::chrono::seconds(10), [&] { return current_link_ != link; });
    }
    {
      std::lock_guard lock(mutex_);
      if (stopping_ || !thread_.joinable()) return;  // nothing runs, or will
    }
    auto cleared = std::make_shared<std::atomic<bool>>(false);
    post([this, cleared](script::Runtime* runtime, const std::string&) {
      if (runtime != nullptr) {
        runtime->set_settings(nullptr);
        runtime->set_declarable(nullptr);
      }
      cleared->store(true);
      std::lock_guard lock(mutex_);
      changed_.notify_all();
    });
    std::unique_lock lock(mutex_);
    // A script that won't be interrupted keeps the settings it has: better that than waiting on
    // it for ever. In the application they outlive every workspace.
    changed_.wait_for(lock, std::chrono::seconds(10), [&] { return cleared->load(); });
  }

  void interrupt() {
    std::lock_guard lock(runtime_mutex_);
    if (runtime_ != nullptr) runtime_->cancel();
  }

  [[nodiscard]] script::Runtime* runtime() {
    std::lock_guard lock(runtime_mutex_);
    return runtime_;
  }

  /// Queues a script run, for the runs' thread: one at a time in the process.
  void post_run(QueuedRun run) {
    {
      std::lock_guard lock(mutex_);
      if (stopping_) return;
      if (!runs_thread_.joinable()) runs_thread_ = std::thread([this] { runs_main(); });
      runs_.push_back(std::move(run));
      changed_.notify_all();
    }
    post([](script::Runtime*, const std::string&) {});  // Python starts, if it hasn't
  }

  /// Cancels a run: true if it was waiting, and is dropped; one running has gy.Canceled raised.
  bool cancel_run(int id) {
    {
      std::lock_guard lock(mutex_);
      const auto it = std::ranges::find_if(runs_, [&](const QueuedRun& r) { return r.id == id; });
      if (it != runs_.end()) {
        runs_.erase(it);
        return true;
      }
    }
    std::lock_guard lock(runtime_mutex_);
    if (current_id_ == id && runtime_ != nullptr && current_ != nullptr) runtime_->cancel(*current_);
    return false;
  }

  void shutdown() {
    {
      std::lock_guard lock(mutex_);
      stopping_ = true;
      jobs_.clear();
      runs_.clear();
      changed_.notify_all();
    }
    interrupt();
    {
      std::lock_guard lock(runtime_mutex_);
      if (runtime_ != nullptr && current_ != nullptr) runtime_->cancel(*current_);
    }
    if (thread_.joinable()) thread_.join();  // which waits for the runs' thread first
  }

 private:
  [[nodiscard]] std::shared_ptr<ScriptLink> client() {
    std::lock_guard lock(client_mutex_);
    return client_;
  }

  void main() {
    std::unique_ptr<script::Runtime> runtime;
    std::string failure;
    bool tried = false;
    for (;;) {
      Job job;
      {
        std::unique_lock lock(mutex_);
        changed_.wait(lock, [&] { return stopping_ || !jobs_.empty(); });
        if (stopping_) break;
        job = std::move(jobs_.front());
        jobs_.pop_front();
      }
      if (!tried) {
        tried = true;
        auto started = script::Runtime::start({.program_name = "geryon",
                                               .signal_handlers = false,
                                               .settings = nullptr,  // the workspace's, by attach()'s job
                                               .ambient = {.state = [this] { return state(); }, .program_at = [this](const std::string& path) { return program_at(path); }},
                                               .output = [this](std::string_view text, bool error) { print(text, error); },
                                               .ui = [this](std::string_view kind, std::string_view payload) { return console_ui(kind, payload); },
                                               // gy.ai asks through the window's AI: its consent dialogs, policy and audit log.
                                               .ai_service = [this]() -> std::shared_ptr<ai::Service> {
                                                 std::shared_ptr<ScriptLink> link = client();
                                                 if (link == nullptr) return nullptr;
                                                 std::function<std::shared_ptr<ai::Service>()> ai;
                                                 {
                                                   std::lock_guard lock(link->mutex);
                                                   ai = link->ai;
                                                 }
                                                 return ai ? ai() : nullptr;
                                               }});
        if (started) {
          runtime = std::move(*started);
          std::lock_guard lock(runtime_mutex_);
          runtime_ = runtime.get();
        } else {
          failure = started.error().message;
          std::lock_guard lock(runtime_mutex_);
          failure_ = failure;
        }
        std::lock_guard lock(mutex_);
        started_known_ = true;
        changed_.notify_all();
      }
      job(runtime.get(), failure);
    }
    // The runs' thread goes before the interpreter: what it runs is canceled, and waited for.
    {
      std::lock_guard lock(runtime_mutex_);
      if (runtime_ != nullptr && current_ != nullptr) runtime_->cancel(*current_);
    }
    if (runs_thread_.joinable()) runs_thread_.join();
    {
      std::lock_guard lock(runtime_mutex_);
      runtime_ = nullptr;
    }
    runtime.reset();  // on the thread that started it
  }

  /// The runs' thread: script runs, one at a time, beside the console's thread.
  void runs_main() {
    for (;;) {
      QueuedRun run;
      {
        std::unique_lock lock(mutex_);
        changed_.wait(lock, [&] { return stopping_ || (!runs_.empty() && started_known_); });
        if (stopping_) break;
        run = std::move(runs_.front());
        runs_.pop_front();
      }
      script::Runtime* runtime = nullptr;
      std::string failure;
      {
        std::lock_guard lock(runtime_mutex_);
        runtime = runtime_;
        failure = failure_;
        current_ = run.control;
        current_id_ = run.id;
        current_link_ = run.link;
      }
      run.job(runtime, failure, *run.control);
      {
        std::lock_guard lock(runtime_mutex_);
        current_.reset();
        current_id_ = 0;
        current_link_.reset();
      }
      run_done_.notify_all();
    }
  }

  /// The workspace's state of the moment: asked of its thread, and waited for unless it's going.
  [[nodiscard]] script::Ambient::State state();
  [[nodiscard]] std::shared_ptr<script::SharedProgram> program_at(const std::string& path);
  void print(std::string_view text, bool error);
  /// What the console shows through gy.ui, and asks: the runs without a handler of their own.
  [[nodiscard]] std::optional<std::string> console_ui(std::string_view kind, std::string_view payload);

  std::mutex mutex_;
  std::condition_variable changed_;
  std::deque<Job> jobs_;
  bool stopping_ = false;
  std::thread thread_;
  std::mutex client_mutex_;
  std::shared_ptr<ScriptLink> client_;
  std::mutex runtime_mutex_;
  script::Runtime* runtime_ = nullptr;  ///< under runtime_mutex_, for interrupt()
  std::string failure_;                 ///< under runtime_mutex_: why Python didn't start
  bool started_known_ = false;          ///< under mutex_: Python was started, or tried to be
  // Script runs, on a thread of their own.
  std::deque<QueuedRun> runs_;  ///< under mutex_, waiting
  std::thread runs_thread_;
  std::shared_ptr<script::RunControl> current_;  ///< under runtime_mutex_: the run running
  int current_id_ = 0;
  std::shared_ptr<ScriptLink> current_link_;
  std::condition_variable_any run_done_;  ///< with runtime_mutex_: a run ended
};

}  // namespace detail

using detail::PythonThread;

ScriptHost::ScriptHost(Workspace& workspace) : workspace_(workspace), link_(std::make_shared<ScriptLink>()) {
  link_->host = this;
  link_->ai = [&workspace] { return workspace.ai().service(); };
  PythonThread::instance().attach(link_, &workspace_.store());
  // The script environment's packages, once Python is up: one that can't be used says
  // why in the console, as an error would.
  if (const std::filesystem::path venv = script_environment(workspace_.store()); !venv.empty() && std::filesystem::exists(venv / "pyvenv.cfg")) {
    use_environment(venv);
    connect(this, &ScriptHost::environment_used, this, [this](const QString& path, const QString& why) {
      if (!why.isEmpty()) Q_EMIT output(tr("The script environment %1 isn't used: %2\n").arg(path, why), true);
    }, Qt::SingleShotConnection);
  }
  // The first thing asked starts Python: this says how that went.
  PythonThread::instance().post([link = link_](script::Runtime* runtime, const std::string& failure) {
    const QString version = runtime != nullptr ? QString::fromStdString(runtime->python_version()) : QString();
    const QString why = QString::fromStdString(failure);
    link->post([link, version, why] {
      if (link->host != nullptr) link->host->set_started(version, why);
    });
  });
}

ScriptHost::~ScriptHost() {
  link_->leaving.store(true);
  for (auto& [ticket, reply] : asks_) reply->give(std::nullopt);
  asks_.clear();
  {
    std::lock_guard lock(link_->mutex);
    link_->host = nullptr;
    link_->ai = nullptr;
    link_->printed.clear();
    link_->printed_bytes = 0;
  }
  link_->shown.notify_all();
  PythonThread::instance().detach(link_);
}

void ScriptHost::shutdown() { PythonThread::instance().shutdown(); }

void ScriptHost::set_started(const QString& version, const QString& failure) {
  if (announced_) return;
  announced_ = true;
  version_ = version;
  failure_ = failure;
  if (failure.isEmpty()) {
    Q_EMIT started(version);
  } else {
    Q_EMIT failed(failure);
  }
}

void ScriptHost::done(bool incomplete, bool canceled) {
  drain_output();  // what it printed comes before its end
  busy_ = std::max(0, busy_ - 1);
  Q_EMIT finished(incomplete, canceled);
  if (busy_ == 0) Q_EMIT busy_changed(false);
}

void ScriptHost::submit(const QString& source) {
  if (++busy_ == 1) Q_EMIT busy_changed(true);
  PythonThread::instance().post([link = link_, text = source.toStdString()](script::Runtime* runtime, const std::string& failure) {
    if (runtime == nullptr) {
      link->post([link, why = QString::fromStdString(failure)] {
        if (link->host == nullptr) return;
        Q_EMIT link->host->accepted();
        Q_EMIT link->host->output(tr("Python didn't start: %1\n").arg(why), true);
        link->host->done(false, false);
      });
      return;
    }
    const script::ConsoleResult result = runtime->console(text, [&] {
      link->post([link] {
        if (link->host != nullptr) Q_EMIT link->host->accepted();
      });
    });
    link->post([link, result] {
      if (link->host == nullptr) return;
      if (!result.error.empty()) Q_EMIT link->host->output(QString::fromStdString(result.error), true);
      link->host->done(result.incomplete, result.canceled);
    });
  });
}

int ScriptHost::complete(const QString& text) {
  const int ticket = next_ticket_++;
  PythonThread::instance().post([link = link_, ticket, given = text.toStdString()](script::Runtime* runtime, const std::string&) {
    script::Completion completion;
    if (runtime != nullptr) completion = runtime->complete(given);
    QStringList candidates;
    for (const std::string& c : completion.candidates) candidates.push_back(QString::fromStdString(c));
    link->post([link, ticket, replaces = static_cast<int>(completion.replaces), candidates] {
      if (link->host != nullptr) Q_EMIT link->host->completed(ticket, replaces, candidates);
    });
  });
  return ticket;
}

int ScriptHost::complete_in(const QString& source, int line, int column, const QString& path) {
  const int ticket = next_ticket_++;
  PythonThread::instance().post([link = link_, ticket, text = source.toStdString(), line, column, file = path.toStdString()](script::Runtime* runtime, const std::string&) {
    script::Completion completion;
    if (runtime != nullptr) completion = runtime->complete_in(text, line, column, file);
    QStringList candidates;
    for (const std::string& c : completion.candidates) candidates.push_back(QString::fromStdString(c));
    link->post([link, ticket, replaces = static_cast<int>(completion.replaces), candidates] {
      if (link->host != nullptr) Q_EMIT link->host->completed(ticket, replaces, candidates);
    });
  });
  return ticket;
}

int ScriptHost::check_syntax(const QString& source, const QString& path) {
  const int ticket = next_ticket_++;
  PythonThread::instance().post([link = link_, ticket, text = source.toStdString(), file = path.toStdString()](script::Runtime* runtime, const std::string&) {
    std::optional<script::Runtime::SyntaxProblem> problem;
    if (runtime != nullptr) problem = runtime->check_syntax(text, file);
    link->post([link, ticket, problem] {
      if (link->host == nullptr) return;
      if (problem) {
        Q_EMIT link->host->checked(ticket, false, problem->line, problem->column, QString::fromStdString(problem->message));
      } else {
        Q_EMIT link->host->checked(ticket, true, 0, 0, QString());
      }
    });
  });
  return ticket;
}

void ScriptHost::interrupt() { PythonThread::instance().interrupt(); }

void ScriptHost::reset() {
  PythonThread::instance().post([](script::Runtime* runtime, const std::string&) {
    if (runtime != nullptr) runtime->reset_console();
  });
}

namespace {

[[nodiscard]] QString qtext(std::string_view text) { return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size())); }

/// The process's run ids: unique across workspaces, as the runs' queue is the process's.
std::atomic<int> g_next_run{1};

}  // namespace

int ScriptHost::run_script(const QString& path, const QString& title, const std::optional<QString>& values, const std::optional<QString>& debug) {
  auto run = std::make_unique<ScriptRun>();
  run->title = title;
  run->path = path;
  std::optional<std::string> under;
  if (debug) under = debug->toStdString();
  return queue_run(std::move(run), values, [file = path.toStdString(), under](script::Runtime& runtime, const script::RunContext& context, script::RunControl& control) {
    if (!under) return runtime.run_file(file, {}, context, control);
    script::RunContext debugged = context;
    debugged.debug = under;
    return runtime.run_file(file, {}, debugged, control);
  });
}

int ScriptHost::run_action(const QString& id, const QString& title, const QString& path, const QString& values) {
  auto run = std::make_unique<ScriptRun>();
  run->title = title;
  run->path = path;
  run->action = id;
  return queue_run(std::move(run), values, [action = id.toStdString()](script::Runtime& runtime, const script::RunContext& context, script::RunControl& control) {
    return runtime.run_action(action, context, control);
  });
}

void ScriptHost::load_extensions(const std::vector<std::filesystem::path>& paths) {
  PythonThread::instance().post([link = link_, paths](script::Runtime* runtime, const std::string& failure) {
    QString json, why;
    if (runtime == nullptr) {
      why = tr("Python didn't start: %1").arg(QString::fromStdString(failure));
    } else if (auto loaded = runtime->load_extensions(paths)) {
      json = QString::fromStdString(*loaded);
    } else {
      why = QString::fromStdString(loaded.error().message);
    }
    link->post([link, json, why] {
      if (link->host != nullptr) Q_EMIT link->host->extensions_loaded(json, why);
    });
  });
}

void ScriptHost::fire_hooks(const QString& events) {
  PythonThread::instance().post([link = link_, events = events.toStdString()](script::Runtime* runtime, const std::string& failure) {
    QString why;
    if (runtime == nullptr) {
      why = tr("Python didn't start: %1").arg(QString::fromStdString(failure));
    } else if (auto fired = runtime->fire_hooks(events); !fired) {
      why = QString::fromStdString(fired.error().message);
    }
    link->post([link, why] {
      if (link->host != nullptr) Q_EMIT link->host->hooks_fired(why);
    });
  });
}

script::Runtime* ScriptHost::runtime() { return PythonThread::instance().runtime(); }

int ScriptHost::compute_cells(std::shared_ptr<script::SharedProgram> program, const QString& request) {
  const int ticket = next_ticket_++;
  PythonThread::instance().post(
      [link = link_, ticket, program = std::move(program), request = request.toStdString()](script::Runtime* runtime, const std::string& failure) {
        QString json, why;
        if (runtime == nullptr) {
          why = tr("Python didn't start: %1").arg(QString::fromStdString(failure));
        } else if (auto computed = runtime->compute_cells(request, program)) {
          json = QString::fromStdString(*computed);
        } else {
          why = QString::fromStdString(computed.error().message);
        }
        link->post([link, ticket, json, why] {
          if (link->host != nullptr) Q_EMIT link->host->cells_computed(ticket, json, why);
        });
      });
  return ticket;
}

int ScriptHost::queue_run(std::unique_ptr<ScriptRun> run, const std::optional<QString>& values, Runner runner) {
  const int id = g_next_run.fetch_add(1);
  run->id = id;
  const QString title = run->title;
  if (const MainWindow* window = workspace_.active_window()) {
    if (const std::shared_ptr<ProgramDocument> document = window->current_document()) run->program = document->path();
  }
  runs_.push_back(std::move(run));
  Q_EMIT run_changed(id);

  std::optional<std::string> given;
  if (values) given = values->toStdString();
  detail::QueuedRun queued;
  queued.id = id;
  queued.link = link_;
  queued.control = std::make_shared<script::RunControl>();
  queued.job = [link = link_, id, runner = std::move(runner), label = title.toStdString(), given](script::Runtime* runtime, const std::string& failure,
                                                                                                    script::RunControl& control) {
    if (runtime == nullptr) {
      link->post([link, id, why = QString::fromStdString(failure)] {
        if (link->host != nullptr) link->host->run_ended(id, 1, tr("Python didn't start: %1\n").arg(why), false);
      });
      return;
    }
    link->post([link, id] {
      if (link->host != nullptr) link->host->run_started(id);
    });
    auto printed = std::make_shared<detail::RunPrinted>();
    // What it printed until now goes up with what comes next, so the two keep their order.
    const auto with_printed = [link, id, printed](auto then) {
      link->post([link, id, text = printed->take(), then = std::move(then)]() mutable {
        if (link->host == nullptr) return;
        for (const auto& [error, chunk] : text) Q_EMIT link->host->run_output(id, qtext(chunk), error);
        then(*link->host);
      });
    };
    script::RunContext context;
    context.label = label;  // its writes' undo steps are named for it
    context.values = given;
    context.output = [link, id, printed](std::string_view text, bool error) {
      if (text.empty()) return;
      bool first = false;
      {
        std::unique_lock lock(printed->mutex);
        // One that prints faster than it can be shown waits its turn, unless the host is going.
        printed->shown.wait(lock, [&] { return printed->bytes < detail::kMostPrinted || link->leaving.load(); });
        if (link->leaving.load()) return;
        first = printed->pending.empty();
        if (!first && printed->pending.back().first == error) {
          printed->pending.back().second.append(text);
        } else {
          printed->pending.emplace_back(error, std::string(text));
        }
        printed->bytes += text.size();
      }
      if (first) {
        link->post([link, id, printed] {
          if (link->host == nullptr) return;
          for (const auto& [is_error, chunk] : printed->take()) Q_EMIT link->host->run_output(id, qtext(chunk), is_error);
        });
      }
    };
    context.ui = [link, id, &control, with_printed](std::string_view kind, std::string_view payload) -> std::optional<std::string> {
      const QString what = qtext(kind), json = qtext(payload);
      if (what == QLatin1String("ask") || what == QLatin1String("form")) {
        auto reply = std::make_shared<detail::AskReply>();
        with_printed([id, json, reply](ScriptHost& host) { host.run_ask(id, json, reply); });
        std::unique_lock lock(reply->mutex);
        while (!reply->done) {
          // Canceled meanwhile, or the workspace going: it isn't answered.
          if (control.canceled() || link->leaving.load()) return std::nullopt;
          reply->ready.wait_for(lock, std::chrono::milliseconds(50));
        }
        return reply->answer;
      }
      if (what == QLatin1String("progress")) {
        with_printed([id, json](ScriptHost& host) { host.run_progress(id, json); });
        return std::nullopt;
      }
      if (what.startsWith(QLatin1String("graph"))) {
        with_printed([what, json](ScriptHost& host) { host.script_graph(what, json); });
        return std::nullopt;
      }
      if (what.startsWith(QLatin1String("overlay.")) || what == QLatin1String("select") || what == QLatin1String("highlight")) {
        with_printed([id, what, json](ScriptHost& host) { host.script_overlay(id, what, json); });
        return std::nullopt;
      }
      if (what == QLatin1String("settings.show")) {
        with_printed([json](ScriptHost& host) { host.script_setting(json); });
        return std::nullopt;
      }
      with_printed([id, what, json](ScriptHost& host) { Q_EMIT host.run_shown(id, what, json); });
      return std::nullopt;
    };
    const script::Outcome outcome = runner(*runtime, context, control);
    with_printed([id, outcome](ScriptHost& host) { host.run_ended(id, outcome.exit_code, QString::fromStdString(outcome.error), outcome.canceled); });
  };
  PythonThread::instance().post_run(std::move(queued));
  return id;
}

int ScriptHost::add_external_run(const QString& title, const QString& path, const QString& program, std::function<void()> cancel) {
  auto run = std::make_unique<ScriptRun>();
  run->id = g_next_run++;
  run->title = title;
  run->path = path;
  run->program = program;
  run->state = ScriptRun::State::Running;
  run->cancel = std::move(cancel);
  run->timer.start();
  const int id = run->id;
  runs_.push_back(std::move(run));
  Q_EMIT run_changed(id);
  return id;
}

void ScriptHost::external_output(int id, const QString& text, bool error) {
  if (find_run(id) != nullptr) Q_EMIT run_output(id, text, error);
}

void ScriptHost::end_external_run(int id, ScriptRun::State state, const QString& status) {
  ScriptRun* run = find_run(id);
  if (run == nullptr) return;
  run->state = state;
  run->status = status;
  run->elapsed_ms = run->timer.elapsed();
  run->cancel = nullptr;
  Q_EMIT run_changed(id);
}

void ScriptHost::cancel_run(int id) {
  ScriptRun* run = find_run(id);
  if (run == nullptr || !run->active()) return;
  if (run->cancel) {
    run->cancel();  // it ends through end_external_run
    return;
  }
  if (PythonThread::instance().cancel_run(id)) {
    // It was waiting: it never ran.
    run->state = ScriptRun::State::Canceled;
    Q_EMIT run_changed(id);
  }
}

ScriptRun* ScriptHost::find_run(int id) {
  const auto it = std::ranges::find_if(runs_, [&](const std::unique_ptr<ScriptRun>& r) { return r->id == id; });
  return it != runs_.end() ? it->get() : nullptr;
}

const ScriptRun* ScriptHost::script_run(int id) const { return const_cast<ScriptHost*>(this)->find_run(id); }

std::vector<const ScriptRun*> ScriptHost::script_runs() const {
  std::vector<const ScriptRun*> out;
  for (const auto& run : runs_) out.push_back(run.get());
  return out;
}

void ScriptHost::run_started(int id) {
  ScriptRun* run = find_run(id);
  if (run == nullptr) return;
  run->state = ScriptRun::State::Running;
  run->timer.start();
  Q_EMIT run_changed(id);
}

void ScriptHost::run_ended(int id, int exit_code, const QString& error, bool canceled) {
  ScriptRun* run = find_run(id);
  if (run == nullptr) return;
  if (!error.isEmpty()) Q_EMIT run_output(id, error, true);
  run->exit_code = exit_code;
  run->error = error;
  run->elapsed_ms = run->timer.isValid() ? run->timer.elapsed() : 0;
  run->state = canceled ? ScriptRun::State::Canceled : exit_code == 0 && error.isEmpty() ? ScriptRun::State::Succeeded : ScriptRun::State::Failed;
  Q_EMIT run_changed(id);
}

void ScriptHost::run_progress(int id, const QString& payload) {
  ScriptRun* run = find_run(id);
  if (run == nullptr) return;
  const QJsonObject bar = QJsonDocument::fromJson(payload.toUtf8()).object();
  const QString title = bar.value(QStringLiteral("title")).toString();
  const double value = bar.value(QStringLiteral("value")).toDouble();
  const QJsonValue total = bar.value(QStringLiteral("total"));
  const QString message = bar.value(QStringLiteral("message")).toString();
  if (total.isDouble() && total.toDouble() > 0) {
    run->percent = std::clamp(static_cast<int>(100.0 * value / total.toDouble()), 0, 100);
    run->status = QStringLiteral("%1: %2/%3").arg(title).arg(value).arg(total.toDouble());
  } else {
    run->percent = -1;
    run->status = QStringLiteral("%1: %2").arg(title).arg(value);
  }
  if (!message.isEmpty()) run->status += QLatin1Char(' ') + message;
  if (bar.value(QStringLiteral("phase")).toString() == QLatin1String("end")) run->status = title + tr(": done");
  Q_EMIT run_changed(id);
}

void ScriptHost::run_ask(int id, const QString& payload, std::shared_ptr<detail::AskReply> reply) {
  const int ticket = next_ticket_++;
  asks_[ticket] = std::move(reply);
  Q_EMIT run_asked(id, ticket, payload);
}

void ScriptHost::answer(int ticket, const std::optional<QString>& answer) {
  const auto it = asks_.find(ticket);
  if (it == asks_.end()) return;
  it->second->give(answer ? std::optional(answer->toStdString()) : std::nullopt);
  asks_.erase(it);
}

int ScriptHost::describe(const QString& path) {
  const int ticket = next_ticket_++;
  PythonThread::instance().post([link = link_, ticket, file = path.toStdString()](script::Runtime* runtime, const std::string& failure) {
    QString json;
    if (runtime == nullptr) {
      json = QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("error"), tr("Python didn't start: %1").arg(QString::fromStdString(failure))}}).toJson(QJsonDocument::Compact));
    } else if (auto described = runtime->describe(file)) {
      json = QString::fromStdString(*described);
    } else {
      json = QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("error"), QString::fromStdString(described.error().message)}}).toJson(QJsonDocument::Compact));
    }
    link->post([link, ticket, json] {
      if (link->host != nullptr) Q_EMIT link->host->described(ticket, json);
    });
  });
  return ticket;
}

void ScriptHost::use_environment(const std::filesystem::path& venv) {
  PythonThread::instance().post([link = link_, venv](script::Runtime* runtime, const std::string& failure) {
    QString why;
    if (runtime == nullptr) {
      why = tr("Python didn't start: %1").arg(QString::fromStdString(failure));
    } else if (auto used = runtime->use_environment(venv); !used) {
      why = QString::fromStdString(used.error().message);
    }
    link->post([link, path = QString::fromStdString(venv.string()), why] {
      if (link->host != nullptr) Q_EMIT link->host->environment_used(path, why);
    });
  });
}

void ScriptHost::script_setting(const QString& payload) {
  const QString key = QJsonDocument::fromJson(payload.toUtf8()).object().value(QStringLiteral("key")).toString();
  if (MainWindow* window = workspace_.active_window(); window != nullptr && !key.isEmpty()) window->show_setting(key);
}

void ScriptHost::script_graph(const QString& kind, const QString& payload) {
  const QJsonObject asked = QJsonDocument::fromJson(payload.toUtf8()).object();
  const int display = asked.value(QStringLiteral("display")).toInt();
  // What a script asks of a graph it showed acts once the graph is laid out.
  const auto when_shown = [](GraphTab* tab, auto act) {
    if (tab->busy()) {
      connect(tab, &GraphTab::shown, tab, [tab, act] { act(tab); }, Qt::SingleShotConnection);
    } else {
      act(tab);
    }
  };
  const auto drawn = [](GraphTab* tab, const QJsonArray& ids) {
    std::vector<graph::Vertex> out;
    const graph::AttributedGraph& g = tab->graph();
    for (const QJsonValue& id : ids) {
      const std::string wanted = id.toString().toStdString();
      for (graph::Vertex v = 0; v < g.vertices.size(); ++v) {
        if (g.vertices[v].id != wanted) continue;
        if (const graph::Vertex d = tab->drawn_of(v); d != graph::kNoVertex) out.push_back(d);
        break;
      }
    }
    return out;
  };
  if (kind != QLatin1String("graph")) {
    const auto it = graphs_.find(display);
    GraphTab* tab = it != graphs_.end() ? it->second.tab.data() : nullptr;
    if (tab == nullptr) return;
    if (kind == QLatin1String("graph.select")) {
      const QJsonArray ids = asked.value(QStringLiteral("vertices")).toArray();
      when_shown(tab, [drawn, ids](GraphTab* t) { t->view()->set_selected(drawn(t, ids)); });
    } else if (kind == QLatin1String("graph.focus")) {
      const QJsonArray ids{asked.value(QStringLiteral("vertex"))};
      when_shown(tab, [drawn, ids](GraphTab* t) {
        if (const std::vector<graph::Vertex> d = drawn(t, ids); !d.empty()) t->view()->set_focused(d.front(), true);
      });
    } else if (kind == QLatin1String("graph.close")) {
      // As its tab's close button closes it, in the window it's in.
      if (auto* holder = qobject_cast<MainWindow*>(tab->window())) Q_EMIT holder->editor().close_requested(tab);
    }
    return;
  }
  // gy.graph.show: the graph the script handed over, in the generic graph tab.
  std::shared_ptr<graph::AttributedGraph> g = script::take_shown_graph(static_cast<std::uint64_t>(asked.value(QStringLiteral("graph")).toInteger()));
  MainWindow* window = workspace_.active_window();
  GraphTab* tab = g != nullptr && window != nullptr ? window->show_graph(g, asked.value(QStringLiteral("where")).toString()) : nullptr;
  if (tab == nullptr) {
    graph_event(display, QStringLiteral("closed"));
    return;
  }
  // A tab another display had is this one's now: that one's graph has gone from it. Its
  // watcher going tells its script, and takes it out of graphs_.
  std::vector<QPointer<QObject>> replaced;
  for (const auto& [number, shown] : graphs_) {
    if (shown.tab == tab && number != display) replaced.push_back(shown.watcher);
  }
  for (const QPointer<QObject>& old : replaced) delete old.data();
  auto* watcher = new QObject(tab);
  graphs_[display] = {tab, watcher};
  if (const QString label = asked.value(QStringLiteral("label")).toString(); !label.isEmpty()) tab->set_label_attribute(label.toStdString());
  if (const QString color = asked.value(QStringLiteral("color")).toString(); !color.isEmpty()) tab->set_color_attribute(color.toStdString());
  if (const QString arrangement = asked.value(QStringLiteral("arrangement")).toString(); !arrangement.isEmpty()) tab->set_arrangement(arrangement);
  // The id of the graph's vertex a drawn one is.
  const auto id_of = [tab](graph::Vertex drawn_vertex) -> QString {
    const graph::Vertex v = tab->vertex_of(drawn_vertex);
    return v == graph::kNoVertex ? QString() : QString::fromStdString(tab->graph().vertices[v].id);
  };
  // The watcher is the tab's, so the host may go first.
  const QPointer<ScriptHost> self(this);
  connect(tab, &GraphTab::selection_changed, watcher, [self, display](const QStringList& ids) {
    if (self != nullptr) self->graph_event(display, QStringLiteral("selected"), QJsonArray::fromStringList(ids));
  });
  connect(tab->view(), &GraphView::focus_changed, watcher, [self, display, id_of](graph::Vertex v) {
    if (const QString id = id_of(v); self != nullptr && !id.isEmpty()) self->graph_event(display, QStringLiteral("focused"), id);
  });
  // An opened vertex goes to the listing too, as the Graph menu's do, where it names a place of
  // the program in front (the program the graph is of, if it says).
  const bool navigate = asked.value(QStringLiteral("navigate")).toBool(true);
  const QString program = asked.value(QStringLiteral("program")).toString();
  connect(tab, &GraphTab::vertex_activated, watcher, [self, display, tab, navigate, program](const QString& id) {
    if (self == nullptr) return;
    self->graph_event(display, QStringLiteral("activated"), id);
    MainWindow* front = self->workspace_.active_window();
    if (!navigate || front == nullptr) return;
    const std::shared_ptr<ProgramDocument> document = front->current_document();
    ListingView* view = front->current_view();
    if (document == nullptr || !document->loaded() || view == nullptr || (!program.isEmpty() && document->path() != program)) return;
    std::string place = id.toStdString();
    for (const graph::AttributedGraph::Item& item : tab->graph().vertices) {
      if (item.id != place) continue;
      if (const auto address = item.get("Address")) place = std::string(*address);
      break;
    }
    if (const std::optional<program::Address> a = document->listing().find(place)) view->go_to(*a);
  });
  connect(watcher, &QObject::destroyed, this, [this, display] {
    graphs_.erase(display);
    graph_event(display, QStringLiteral("closed"));
  });
  // Where Ghidra's graph tasks focus and select, once it's laid out.
  const QJsonArray selected = asked.value(QStringLiteral("select")).toArray();
  const QJsonArray focus{asked.value(QStringLiteral("focus"))};
  if (!selected.isEmpty() || asked.value(QStringLiteral("focus")).isString()) {
    connect(tab, &GraphTab::shown, watcher, [tab, drawn, selected, focus] {
      if (const std::vector<graph::Vertex> d = drawn(tab, selected); !d.empty()) tab->view()->set_selected(d);
      if (const std::vector<graph::Vertex> d = drawn(tab, focus); !d.empty()) tab->view()->set_focused(d.front(), true);
    }, Qt::SingleShotConnection);
  }
}

void ScriptHost::graph_event(int display, const QString& event, const QJsonValue& what) {
  QJsonObject told{{QStringLiteral("display"), display}, {QStringLiteral("event"), event}};
  if (event == QLatin1String("selected")) told.insert(QStringLiteral("vertices"), what);
  if (event == QLatin1String("focused") || event == QLatin1String("activated")) told.insert(QStringLiteral("vertex"), what);
  const std::string events = QJsonDocument(QJsonArray{told}).toJson(QJsonDocument::Compact).toStdString();
  PythonThread::instance().post([events](script::Runtime* runtime, const std::string&) {
    if (runtime != nullptr) (void)runtime->graph_events(events);
  });
}

void ScriptHost::drain_output() {
  std::vector<std::pair<bool, std::string>> printed;
  {
    std::lock_guard lock(link_->mutex);
    printed.swap(link_->printed);
    link_->printed_bytes = 0;
  }
  link_->shown.notify_all();
  for (const auto& [error, text] : printed) Q_EMIT output(QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size())), error);
}

script::Ambient::State ScriptHost::current_state() const {
  script::Ambient::State state;
  const MainWindow* window = workspace_.active_window();
  if (window == nullptr) return state;
  const std::shared_ptr<ProgramDocument> document = window->current_document();
  if (document == nullptr || !document->loaded()) return state;
  state.program = document->script_program();
  if (const ListingView* view = window->current_view()) {
    if (const program::Address cursor = view->cursor_address(); cursor.valid()) state.here = script::Ambient::Place{cursor.space->name, cursor.offset};
    for (const program::AddressSet::Range& range : view->selection().ranges()) {
      state.selection.push_back({{range.first.space->name, range.first.offset}, {range.last.space->name, range.last.offset}});
    }
  }
  if (ProgramOverlays* overlays = workspace_.overlays().of(document)) {
    for (const program::AddressSet::Range& range : overlays->highlight().ranges()) {
      state.highlight.push_back({{range.first.space->name, range.first.offset}, {range.last.space->name, range.last.offset}});
    }
  }
  return state;
}

std::shared_ptr<script::SharedProgram> ScriptHost::open_program(const std::string& path) const {
  const std::shared_ptr<ProgramDocument> document = workspace_.opened(QString::fromStdString(path));
  return document != nullptr && document->loaded() ? document->script_program() : nullptr;
}

namespace detail {

std::shared_ptr<script::SharedProgram> PythonThread::program_at(const std::string& path) {
  const std::shared_ptr<ScriptLink> link = client();
  if (link == nullptr) return nullptr;
  // Asked of the windows' thread, and waited for here, as state() is.
  struct Answer {
    std::mutex mutex;
    std::condition_variable ready;
    bool done = false;
    std::shared_ptr<script::SharedProgram> program;
  };
  auto answer = std::make_shared<Answer>();
  link->post([link, answer, path] {
    std::shared_ptr<script::SharedProgram> program;
    if (link->host != nullptr) program = link->host->open_program(path);
    std::lock_guard lock(answer->mutex);
    answer->program = std::move(program);
    answer->done = true;
    answer->ready.notify_all();
  });
  std::unique_lock lock(answer->mutex);
  while (!answer->done) {
    if (link->leaving.load()) return nullptr;
    answer->ready.wait_for(lock, std::chrono::milliseconds(50));
  }
  return std::move(answer->program);
}

script::Ambient::State PythonThread::state() {
  const std::shared_ptr<ScriptLink> link = client();
  if (link == nullptr) return {};
  // Asked of the windows' thread, and waited for here; a host that's going answers nothing.
  struct Answer {
    std::mutex mutex;
    std::condition_variable ready;
    bool done = false;
    script::Ambient::State state;
  };
  auto answer = std::make_shared<Answer>();
  link->post([link, answer] {
    script::Ambient::State state;
    if (link->host != nullptr) state = link->host->current_state();
    std::lock_guard lock(answer->mutex);
    answer->state = std::move(state);
    answer->done = true;
    answer->ready.notify_all();
  });
  std::unique_lock lock(answer->mutex);
  while (!answer->done) {
    if (link->leaving.load()) return {};
    answer->ready.wait_for(lock, std::chrono::milliseconds(50));
  }
  return std::move(answer->state);
}

std::optional<std::string> PythonThread::console_ui(std::string_view kind, std::string_view payload) {
  const std::shared_ptr<ScriptLink> link = client();
  if (link == nullptr) return std::nullopt;
  const QString what = QString::fromUtf8(kind.data(), static_cast<qsizetype>(kind.size()));
  const QString json = QString::fromUtf8(payload.data(), static_cast<qsizetype>(payload.size()));
  if (what == QLatin1String("progress")) return std::nullopt;  // the console's own line says it's busy
  // What it printed until now goes first.
  std::vector<std::pair<bool, std::string>> printed;
  {
    std::lock_guard lock(link->mutex);
    printed.swap(link->printed);
    link->printed_bytes = 0;
  }
  link->shown.notify_all();
  const auto emit_printed = [](ScriptHost& host, const std::vector<std::pair<bool, std::string>>& text) {
    for (const auto& [error, chunk] : text) Q_EMIT host.output(QString::fromUtf8(chunk.data(), static_cast<qsizetype>(chunk.size())), error);
  };
  if (what != QLatin1String("ask") && what != QLatin1String("form")) {
    link->post([link, printed, what, json, emit_printed] {
      if (link->host == nullptr) return;
      emit_printed(*link->host, printed);
      if (what.startsWith(QLatin1String("graph"))) {
        link->host->script_graph(what, json);
      } else if (what.startsWith(QLatin1String("overlay.")) || what == QLatin1String("select") || what == QLatin1String("highlight")) {
        link->host->script_overlay(0, what, json);
      } else if (what == QLatin1String("settings.show")) {
        link->host->script_setting(json);
      } else {
        Q_EMIT link->host->console_shown(what, json);
      }
    });
    return std::nullopt;
  }
  auto reply = std::make_shared<AskReply>();
  link->post([link, printed, json, reply, emit_printed] {
    if (link->host == nullptr) {
      reply->give(std::nullopt);
      return;
    }
    emit_printed(*link->host, printed);
    link->host->run_ask(0, json, reply);
  });
  std::unique_lock lock(reply->mutex);
  while (!reply->done) {
    if (link->leaving.load()) return std::nullopt;
    reply->ready.wait_for(lock, std::chrono::milliseconds(50));
  }
  return reply->answer;
}

void PythonThread::print(std::string_view text, bool error) {
  const std::shared_ptr<ScriptLink> link = client();
  if (link == nullptr || text.empty()) return;
  bool first = false;
  {
    std::unique_lock lock(link->mutex);
    // A script that prints faster than it can be shown waits its turn, unless the host is going.
    link->shown.wait(lock, [&] { return link->printed_bytes < kMostPrinted || link->leaving.load() || link->host == nullptr; });
    if (link->host == nullptr) return;
    first = link->printed.empty();
    if (!first && link->printed.back().first == error) {
      link->printed.back().second.append(text);
    } else {
      link->printed.emplace_back(error, std::string(text));
    }
    link->printed_bytes += text.size();
  }
  if (first) {
    link->post([link] {
      if (link->host != nullptr) link->host->drain_output();
    });
  }
}

}  // namespace detail

}  // namespace geryon::ui
