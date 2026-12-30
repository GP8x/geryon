#include "geryon/ui/background_copy.hh"

#include <QCoreApplication>
#include <QMetaObject>
#include <QObject>
#include <QPointer>
#include <QTimer>

#include <algorithm>
#include <cmath>
#include <exception>
#include <mutex>
#include <set>
#include <thread>

#include "geryon/db/database.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"

namespace geryon::ui {

namespace detail {

/// What a running task's thread and the window's share: the stop, what the body says of its
/// progress, and in the end its result, read once the thread is joined.
struct CopyRun {
  std::atomic<bool> stop = false;
  std::mutex mutex;  ///< over the progress
  std::int64_t done = 0, total = 0;
  std::string status;
  bool fresh = false;  ///< said since the window last looked
  Result<std::shared_ptr<void>> result = fail(Errc::Internal, "the task didn't run");
};

/// Which state of its content each program was in as the task's copies were taken, by program.
struct CopyCommits {
  struct Taken {
    QPointer<ProgramDocument> document;
    std::uint64_t generation = 0;  ///< ProgramDocument::content_generation then
  };
  std::vector<Taken> taken;
};

/// How the thread makes what it hands the body.
struct CopyAccess {
  using Spaces = std::map<std::string, const program::AddressSpace*, std::less<>>;
  /// A copy whose spaces map to the document's spaces of the same names.
  static ProgramCopy copy(program::Program& program, listing::ListingModel& listing, const Spaces& document_spaces) {
    ProgramCopy c;
    c.program_ = &program;
    c.listing_ = &listing;
    for (const auto& space : program.addresses().spaces()) {
      if (space->name.empty()) continue;  // an overlay taken away
      const auto it = document_spaces.find(space->name);
      if (it == document_spaces.end()) continue;
      c.to_document_.emplace(space.get(), it->second);
      c.from_document_.emplace(it->second, space.get());
    }
    return c;
  }
  static CopyWork work(CopyRun& run, std::vector<ProgramCopy>& copies) { return CopyWork(run, copies); }
};

}  // namespace detail

namespace {

using Body = std::function<Result<std::shared_ptr<void>>(CopyWork&)>;

/// How often the rows take in what the bodies said of their progress.
constexpr int kProgressMs = 100;

/// One program's part of a task: what its copy is opened from, taken on the window's thread as
/// the task starts. Plain data from then on.
struct Source {
  std::string shown;  ///< the program as the window names it
  std::shared_ptr<const db::Database> commit;
  std::string name;  ///< as Program::open takes it
  const compat::Profile* profile = nullptr;
  ProgramDocument::ViewSetup setup;
  listing::Formats formats;
  detail::CopyAccess::Spaces spaces;  ///< the document's, by name
};

/// A task, from start_copy_task until its `done` (or until it's dropped).
struct Job {
  CopyTaskId id = 0;
  detail::ErasedTask task;
  std::vector<QPointer<ProgramDocument>> documents;
  bool has_context = false;
  QPointer<QObject> context;
  QMetaObject::Connection context_gone;
  TaskRegistry* tasks = nullptr;  ///< the list its row went in
  TaskRegistry::Id row = 0;
  bool running = false;
  bool stop_asked = false;  ///< by Stop: `done` hears it was stopped
  std::shared_ptr<detail::CopyRun> run;
  /// What the copies are opened from, and the programs' states then: taken when the task is
  /// asked for, so one that waits its turn still has the program as it was at the click.
  std::vector<Source> sources;
  std::shared_ptr<detail::CopyCommits> basis;
  std::thread thread;

  Job() = default;
  Job(const Job&) = delete;
  Job& operator=(const Job&) = delete;
  ~Job() {
    // Never left running on its own.
    if (thread.joinable()) {
      run->stop = true;
      thread.join();
    }
  }
};

/// Every task asked for, on the window's thread.
struct Service {
  std::map<CopyTaskId, std::unique_ptr<Job>> jobs;  ///< by id: the order they were asked in
  CopyTaskId next = 1;
  QPointer<QTimer> poll;  ///< takes in progress while a task runs
  bool schedule_due = false;
};

Service& service() {
  // Never destroyed: a task's thread is joined by what ends it, not by the process's exit.
  static auto* const s = new Service;
  return *s;
}

void schedule();

/// The row's list while it's there: the workspace's, which goes with the workspace.
TaskRegistry* rows_of(const Job& job) {
  return job.tasks != nullptr && job.row != 0 && job.tasks == kept_notifications() ? job.tasks : nullptr;
}

/// Whether what `done` works on is all still there.
bool reachable(const Job& job) {
  if (job.has_context && job.context == nullptr) return false;
  return std::ranges::all_of(job.documents, [](const QPointer<ProgramDocument>& d) { return d != nullptr; });
}

void take_progress(Job& job) {
  std::int64_t done = 0, total = 0;
  std::string status;
  {
    const std::lock_guard lock(job.run->mutex);
    if (!std::exchange(job.run->fresh, false)) return;
    done = job.run->done;
    total = job.run->total;
    status = job.run->status;
  }
  TaskRegistry* tasks = rows_of(job);
  if (tasks == nullptr) return;
  // Stopping, the row says so whatever the body says.
  tasks->progress(job.row, done, total, job.stop_asked ? std::string() : std::move(status));
}

/// The progress timer runs while a task does.
void poll_while_running() {
  Service& s = service();
  const bool running = std::ranges::any_of(s.jobs, [](const auto& entry) { return entry.second->running; });
  if (!running) {
    if (s.poll != nullptr) s.poll->stop();
    return;
  }
  if (s.poll == nullptr) {
    QCoreApplication* app = QCoreApplication::instance();
    if (app == nullptr) return;
    s.poll = new QTimer(app);
    s.poll->setInterval(kProgressMs);
    QObject::connect(s.poll, &QTimer::timeout, [] {
      std::vector<CopyTaskId> running_now;
      for (const auto& [id, job] : service().jobs) {
        if (job->running) running_now.push_back(id);
      }
      // By id, as a row's listeners may end a task meanwhile.
      for (const CopyTaskId id : running_now) {
        const auto it = service().jobs.find(id);
        if (it != service().jobs.end() && it->second->running) take_progress(*it->second);
      }
    });
  }
  if (!s.poll->isActive()) s.poll->start();
}

/// Starts the queued tasks that can, once the event loop next turns (not inside a teardown).
void schedule_soon() {
  Service& s = service();
  QCoreApplication* app = QCoreApplication::instance();
  if (app == nullptr || std::exchange(s.schedule_due, true)) return;
  QMetaObject::invokeMethod(
      app,
      [] {
        service().schedule_due = false;
        schedule();
      },
      Qt::QueuedConnection);
}

/// Ends a task whose program or context has gone: stopped and waited for, its row says so (a queued
/// one's goes), and nothing is called back.
void abandon(CopyTaskId id, const QString& why) {
  Service& s = service();
  const auto it = s.jobs.find(id);
  if (it == s.jobs.end()) return;
  const std::unique_ptr<Job> job = std::move(it->second);
  s.jobs.erase(it);
  QObject::disconnect(job->context_gone);
  if (job->running) {
    job->run->stop = true;
    job->thread.join();
  }
  if (TaskRegistry* tasks = rows_of(*job)) {
    if (job->running) {
      tasks->finish(job->row, TaskState::Canceled, why.toStdString());
    } else {
      tasks->dismiss(job->row);  // it never ran: it isn't kept as a task that's over
      tasks->finish(job->row, TaskState::Canceled);
    }
  }
  poll_while_running();
}

/// The row as the task came to: done, failed, or stopped, and what `done` said of it.
void finish_row(const Job& job, const detail::ErasedDone& done) {
  TaskRegistry* tasks = rows_of(job);
  if (tasks == nullptr) return;
  std::string said = done.said.toStdString();
  TaskState state = done.failed ? TaskState::Failed : TaskState::Succeeded;
  if (!done.result) {
    state = done.result.error().code == Errc::Canceled ? TaskState::Canceled : TaskState::Failed;
    if (said.empty() && state == TaskState::Failed) said = done.result.error().message;
  }
  if (state == TaskState::Succeeded && !job.task.action.isEmpty()) {
    tasks->update(job.row, [&](Task& t) { t.action = job.task.action.toStdString(); });
  }
  tasks->finish(job.row, state, std::move(said));
}

/// The task's thread is through: on the window's thread, its result to `done`, then the next
/// tasks start.
void over(CopyTaskId id) {
  Service& s = service();
  const auto it = s.jobs.find(id);
  if (it == s.jobs.end() || !it->second->running) return;  // ended meanwhile
  const std::unique_ptr<Job> job = std::move(it->second);
  s.jobs.erase(it);
  job->thread.join();
  QObject::disconnect(job->context_gone);
  take_progress(*job);
  detail::ErasedDone done;
  if (job->stop_asked) {
    done.result = fail(Errc::Canceled, "stopped");  // whatever the body gave on seeing it
  } else {
    done.result = std::move(job->run->result);
  }
  done.basis = job->basis;
  if (job->task.done && reachable(*job)) job->task.done(done);
  finish_row(*job, done);
  poll_while_running();
  schedule();
}

/// On the task's thread: the copies opened, the body run over them, and the copies closed.
Result<std::shared_ptr<void>> run_over_copies(detail::CopyRun& run, std::vector<Source>& sources, const Body& body) {
  struct Opened {
    std::unique_ptr<program::Program> program;
    std::unique_ptr<listing::ListingModel> listing;  ///< goes first: it reads the program
  };
  std::vector<Opened> opened;
  opened.reserve(sources.size());
  std::vector<ProgramCopy> copies;
  for (Source& source : sources) {
    if (run.stop) return fail(Errc::Canceled, "stopped");
    const auto cant = [&](const Error& e) { return fail(e.code, "a copy of " + source.shown + " can't be opened: " + e.message); };
    if (source.setup.languages == nullptr || source.profile == nullptr) return cant(Error{Errc::Internal, "its languages aren't read"});
    // The commit the window shows, whatever has been committed since.
    auto program = program::Program::open(std::make_unique<db::Database>(*source.commit), source.name, *source.setup.languages, *source.profile);
    if (!program) return cant(program.error());
    auto config = listing::ListingModel::default_config(**program);
    config.formats = std::move(source.formats);
    config.guids = source.setup.guids;
    auto listing = listing::ListingModel::open(**program, std::move(config));
    if (!listing) return cant(listing.error());
    source.setup.apply(**program, **listing);
    opened.push_back({std::move(*program), std::move(*listing)});
    copies.push_back(detail::CopyAccess::copy(*opened.back().program, *opened.back().listing, source.spaces));
  }
  if (run.stop) return fail(Errc::Canceled, "stopped");
  CopyWork work = detail::CopyAccess::work(run, copies);
  return body(work);
}

void run_task(CopyTaskId id, std::shared_ptr<detail::CopyRun> run, std::vector<Source> sources, const Body* body) {
  Result<std::shared_ptr<void>> result = fail(Errc::Internal, "the task didn't run");
  try {
    result = run_over_copies(*run, sources, *body);
  } catch (const std::exception& e) {
    result = fail(Errc::Internal, e.what());
  } catch (...) {
    result = fail(Errc::Internal, "the task failed");
  }
  run->result = std::move(result);
  // Told on the window's thread, where a task that has ended meanwhile is nothing to tell.
  if (QCoreApplication* app = QCoreApplication::instance()) QMetaObject::invokeMethod(app, [id] { over(id); }, Qt::QueuedConnection);
}

/// Takes the copies' sources from the documents as they are now, and starts the thread.
/// The programs as they are now: what the copies will be opened from, and their states.
void take_sources(Job& job) {
  auto basis = std::make_shared<detail::CopyCommits>();
  for (ProgramDocument* d : job.task.programs) {
    Source source;
    source.shown = d->name().toStdString();
    source.commit = d->program().database();
    source.name = d->program().name();
    source.profile = &d->program().profile();
    source.setup = d->view_setup();
    source.formats = d->listing().formats();
    for (const auto& space : d->program().addresses().spaces()) {
      if (!space->name.empty()) source.spaces.emplace(space->name, space.get());
    }
    basis->taken.push_back({QPointer<ProgramDocument>(d), d->content_generation()});
    job.sources.push_back(std::move(source));
  }
  job.basis = std::move(basis);
}

/// Starts the task's thread over the sources taken when it was asked for.
void launch(Job& job) {
  job.running = true;
  job.run = std::make_shared<detail::CopyRun>();
  if (TaskRegistry* tasks = rows_of(job)) tasks->run(job.row);
  job.thread = std::thread(run_task, job.id, job.run, std::exchange(job.sources, {}), &job.task.body);
  poll_while_running();
}

/// Starts what can start, in the order asked: a task whose programs no running task has, and no
/// task asked before it waits for.
void schedule() {
  Service& s = service();
  std::set<const ProgramDocument*> taken;
  for (const auto& [id, job] : s.jobs) {
    if (job->running) taken.insert(job->task.programs.begin(), job->task.programs.end());
  }
  std::vector<Job*> ready;
  for (const auto& [id, job] : s.jobs) {
    if (job->running) continue;
    const bool free = std::ranges::none_of(job->task.programs, [&](const ProgramDocument* d) { return taken.contains(d); });
    taken.insert(job->task.programs.begin(), job->task.programs.end());
    if (free) ready.push_back(job.get());
  }
  for (Job* job : ready) launch(*job);
}

}  // namespace

// --- What the body has ---------------------------------------------------------------------

std::optional<program::Address> ProgramCopy::to_document(program::Address in_copy) const {
  const auto it = to_document_.find(in_copy.space);
  if (!in_copy.valid() || it == to_document_.end()) return std::nullopt;
  return program::Address{it->second, in_copy.offset};
}

program::AddressSet ProgramCopy::to_document(const program::AddressSet& in_copy) const {
  program::AddressSet out;
  for (const program::AddressSet::Range& r : in_copy.ranges()) {
    const auto first = to_document(r.first), last = to_document(r.last);
    if (first && last) out.add(*first, *last);
  }
  return out;
}

std::vector<program::Address> ProgramCopy::to_document(const std::vector<program::Address>& in_copy) const {
  std::vector<program::Address> out;
  out.reserve(in_copy.size());
  for (const program::Address a : in_copy) {
    if (const auto there = to_document(a)) out.push_back(*there);
  }
  return out;
}

std::optional<program::Address> ProgramCopy::from_document(program::Address in_document) const {
  const auto it = from_document_.find(in_document.space);
  if (!in_document.valid() || it == from_document_.end()) return std::nullopt;
  return program::Address{it->second, in_document.offset};
}

program::AddressSet ProgramCopy::from_document(const program::AddressSet& in_document) const {
  program::AddressSet out;
  for (const program::AddressSet::Range& r : in_document.ranges()) {
    const auto first = from_document(r.first), last = from_document(r.last);
    if (first && last) out.add(*first, *last);
  }
  return out;
}

bool CopyWork::stopped() const { return run_->stop.load(); }

const std::atomic<bool>& CopyWork::stop_flag() const { return run_->stop; }

void CopyWork::progress(std::int64_t done, std::int64_t total, const std::string& status) {
  const std::lock_guard lock(run_->mutex);
  run_->done = done;
  run_->total = total;
  if (!status.empty()) run_->status = status;
  run_->fresh = true;
}

void CopyWork::progress(double fraction, const std::string& status) {
  constexpr std::int64_t kWhole = 1000;
  progress(static_cast<std::int64_t>(std::llround(std::clamp(fraction, 0.0, 1.0) * kWhole)), kWhole, status);
}

void CopyWork::status(const std::string& line) {
  const std::lock_guard lock(run_->mutex);
  run_->status = line;
  run_->fresh = true;
}

// --- The window's side ---------------------------------------------------------------------

bool CopyBasis::changed_since(std::size_t i) const {
  if (taken_ == nullptr || i >= taken_->taken.size()) return true;
  const detail::CopyCommits::Taken& t = taken_->taken[i];
  // What it holds, not the commit: a Save writes the same content as a commit of its own.
  return t.document == nullptr || !t.document->loaded() || t.document->content_generation() != t.generation;
}

CopyTaskId detail::start_copy_task(ErasedTask task) {
  if (task.programs.empty() || !task.body) return 0;
  if (!std::ranges::all_of(task.programs, [](const ProgramDocument* d) { return d != nullptr && d->loaded(); })) return 0;
  Service& s = service();
  auto job = std::make_unique<Job>();
  const CopyTaskId id = s.next++;
  job->id = id;
  for (ProgramDocument* d : task.programs) job->documents.emplace_back(d);
  if (task.context != nullptr) {
    job->has_context = true;
    job->context = task.context;
    // Its going takes the task with it: there's nobody left to tell.
    job->context_gone = QObject::connect(task.context, &QObject::destroyed, [id] {
      abandon(id, QString());
      schedule_soon();
    });
  }
  job->tasks = task.quiet ? nullptr : kept_notifications();
  if (job->tasks != nullptr) {
    Task row;
    row.kind = task.kind;
    row.title = task.title.toStdString();
    row.subject = task.programs.front()->path().toStdString();
    row.origin = "copy:" + std::to_string(id);
    row.state = TaskState::Queued;
    TaskRegistry::Controls controls;
    controls.cancel = [id] { stop_copy_task(id); };
    controls.act = task.act;
    job->row = job->tasks->add(std::move(row), std::move(controls));
  }
  job->task = std::move(task);
  take_sources(*job);
  s.jobs.emplace(id, std::move(job));
  schedule();
  return id;
}

void stop_copy_task(CopyTaskId id) {
  Service& s = service();
  const auto it = s.jobs.find(id);
  if (it == s.jobs.end()) return;
  Job& job = *it->second;
  if (job.running) {
    // Its body sees the flag and returns; `done` hears it was stopped.
    if (std::exchange(job.stop_asked, true)) return;
    job.run->stop = true;
    if (TaskRegistry* tasks = rows_of(job)) tasks->update(job.row, [](Task& t) { t.status = QObject::tr("Stopping…").toStdString(); });
    return;
  }
  // Waiting its turn: taken out without running.
  const std::unique_ptr<Job> owned = std::move(it->second);
  s.jobs.erase(it);
  QObject::disconnect(owned->context_gone);
  if (TaskRegistry* tasks = rows_of(*owned)) {
    tasks->dismiss(owned->row);
    tasks->finish(owned->row, TaskState::Canceled);
  }
  if (owned->task.done && reachable(*owned)) {
    detail::ErasedDone done;
    done.result = fail(Errc::Canceled, "stopped");
    owned->task.done(done);
  }
  schedule();
}

std::optional<TaskState> copy_task_state(CopyTaskId id) {
  const Service& s = service();
  const auto it = s.jobs.find(id);
  if (it == s.jobs.end()) return std::nullopt;
  return it->second->running ? TaskState::Running : TaskState::Queued;
}

void stop_copy_tasks(const ProgramDocument& document) {
  Service& s = service();
  std::vector<CopyTaskId> over_it;
  for (const auto& [id, job] : s.jobs) {
    if (std::ranges::find(job->task.programs, &document) != job->task.programs.end()) over_it.push_back(id);
  }
  if (over_it.empty()) return;
  const QString why = QObject::tr("%1 was closed").arg(document.name());
  for (const CopyTaskId id : over_it) abandon(id, why);
  // What waited behind them starts once the event loop turns, not inside the document's going.
  schedule_soon();
}

}  // namespace geryon::ui
