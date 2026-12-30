#include "task_feeds.hh"

#include <QPointer>
#include <algorithm>

#include "geryon/ai/batch.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fallback_jobs.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/runs_view.hh"
#include "geryon/ui/words.hh"
#ifdef GERYON_SCRIPTING
#include "geryon/ui/script_host.hh"
#endif

namespace geryon::ui {

namespace {

/// The same five states that jobs and script runs have.
template <class State>
TaskState state_of(State s) {
  switch (s) {
    case State::Queued: return TaskState::Queued;
    case State::Running: return TaskState::Running;
    case State::Succeeded: return TaskState::Succeeded;
    case State::Failed: return TaskState::Failed;
    case State::Canceled: return TaskState::Canceled;
  }
  return TaskState::Running;
}

/// The last line of a traceback or a log: what went wrong, said once.
std::string last_line(const QString& text) {
  const QStringList lines = text.trimmed().split(QLatin1Char('\n'), Qt::SkipEmptyParts);
  return lines.isEmpty() ? std::string() : lines.back().trimmed().toStdString();
}

}  // namespace

TaskFeeds::TaskFeeds(TaskRegistry& tasks, QObject* parent) : QObject(parent), tasks_(tasks) {}

void TaskFeeds::watch(ProgramDocument& document, const QString& path) {
  const QPointer<ProgramDocument> doc(&document);
  const auto running = [this, path]() -> TaskRegistry::Id {
    const auto it = analyses_.find(path);
    return it == analyses_.end() ? 0 : it->second;
  };
  const auto begin = [this, doc, path] {
    if (doc == nullptr) return;
    Task task;
    task.kind = TaskKind::Analysis;
    task.title = tr("Analyzing %1").arg(doc->name()).toStdString();
    task.subject = path.toStdString();
    task.origin = "analysis:" + task.subject;
    task.state = TaskState::Running;
    TaskRegistry::Controls controls;
    controls.cancel = [doc] {
      if (doc != nullptr) doc->cancel_analysis();
    };
    // It holds at the next point between two of its steps, and is paused from then.
    controls.pause = [doc] {
      if (doc != nullptr) doc->hold_analysis(true);
    };
    controls.resume = [this, doc, path] {
      if (doc == nullptr) return;
      doc->hold_analysis(false);
      if (const auto it = analyses_.find(path); it != analyses_.end()) tasks_.run(it->second);
    };
    analyses_[path] = tasks_.add(std::move(task), std::move(controls));
  };
  if (document.analyzing() && running() == 0) begin();
  connect(&document, &ProgramDocument::analysis_started, this, begin);
  connect(&document, &ProgramDocument::analysis_progress, this, [this, running](const QString& message, quint64 value, quint64 maximum) {
    const TaskRegistry::Id id = running();
    if (id == 0 || message.isEmpty()) return;
    tasks_.step(id, message.toStdString(), static_cast<std::int64_t>(value), static_cast<std::int64_t>(maximum));
  });
  connect(&document, &ProgramDocument::analysis_hold_changed, this, [this, running](bool held) {
    const TaskRegistry::Id id = running();
    if (id == 0) return;
    if (held) {
      tasks_.paused(id);
    } else {
      tasks_.run(id);
    }
  });
  connect(&document, &ProgramDocument::analysis_finished, this, [this, doc, path](const QString& error, bool canceled) {
    const auto it = analyses_.find(path);
    if (it == analyses_.end()) return;
    const TaskRegistry::Id id = it->second;
    analyses_.erase(it);
    // What it came to: how many functions the program has now.
    QString result = error;
    if (error.isEmpty() && !canceled && doc != nullptr && doc->loaded()) result = count_text(static_cast<std::int64_t>(doc->listing().functions().all().size()), "function(s)");
    tasks_.finish(id, !error.isEmpty() ? TaskState::Failed : canceled ? TaskState::Canceled : TaskState::Succeeded, result.toStdString());
  });
  connect(&document, &QObject::destroyed, this, [this, path] {
    const auto it = analyses_.find(path);
    if (it == analyses_.end()) return;
    const TaskRegistry::Id id = it->second;
    analyses_.erase(it);
    tasks_.finish(id, TaskState::Canceled, tr("The program was closed").toStdString());
  });
}

void TaskFeeds::watch(FallbackJobs& jobs) {
  connect(&jobs, &FallbackJobs::job_changed, this, [this, &jobs](int number) {
    const FallbackJobs::Job* job = jobs.job(number);
    if (job == nullptr) return;
    const std::string origin = "job:" + std::to_string(number);
    const TaskState state = state_of(job->state);
    const Task* task = tasks_.from(origin);
    if (task == nullptr) {
      Task made;
      made.kind = TaskKind::GhidraJob;
      made.title = job->title.toStdString();
      made.origin = origin;
      made.subject = !job->analyze.empty() ? job->analyze : job->upgrade;
      made.state = state == TaskState::Queued ? TaskState::Queued : TaskState::Running;
      TaskRegistry::Controls controls;
      controls.cancel = [&jobs, number] { jobs.cancel(number); };
      task = tasks_.find(tasks_.add(std::move(made), std::move(controls)));
    }
    const TaskRegistry::Id id = task->id;
    if (is_over(task->state)) return;
    if (is_over(state)) {
      tasks_.finish(id, state, job->status.toStdString());
      return;
    }
    if (state == TaskState::Running) tasks_.run(id);
    tasks_.update(id, [&](Task& t) { t.status = job->status.toStdString(); });
  });
}

void TaskFeeds::watch(ScriptHost& scripts) {
#ifdef GERYON_SCRIPTING
  connect(&scripts, &ScriptHost::run_changed, this, [this, &scripts](int number) {
    const ScriptRun* run = scripts.script_run(number);
    // One outside Python is a Ghidra script, a job of Ghidra's already listed.
    if (run == nullptr || run->cancel) return;
    const std::string origin = "run:" + std::to_string(number);
    const TaskState state = state_of(run->state);
    const Task* task = tasks_.from(origin);
    if (task == nullptr) {
      Task made;
      made.kind = TaskKind::Script;
      made.title = run->title.toStdString();
      made.origin = origin;
      made.subject = run->program.toStdString();
      made.state = state == TaskState::Queued ? TaskState::Queued : TaskState::Running;
      TaskRegistry::Controls controls;
      controls.cancel = [&scripts, number] { scripts.cancel_run(number); };
      task = tasks_.find(tasks_.add(std::move(made), std::move(controls)));
    }
    const TaskRegistry::Id id = task->id;
    if (is_over(task->state)) return;
    if (is_over(state)) {
      tasks_.finish(id, state, state == TaskState::Failed ? last_line(run->error.isEmpty() ? run->status : run->error) : run->status.toStdString());
      return;
    }
    if (state == TaskState::Running) tasks_.run(id);
    if (run->percent >= 0) {
      tasks_.progress(id, std::clamp(run->percent, 0, 100), 100, run->status.toStdString());
    } else {
      tasks_.update(id, [&](Task& t) { t.status = run->status.toStdString(); });
    }
  });
#else
  (void)scripts;
#endif
}

void TaskFeeds::watch(AiWork& work, ProjectSession& session) {
  const auto changed = [this, &work](const QString& name) {
    const ai::BatchState* batch = work.batch(name);
    const std::string origin = "batch:" + name.toStdString();
    const Task* task = tasks_.from(origin);
    if (batch == nullptr) {
      if (task != nullptr && !is_over(task->state)) tasks_.finish(task->id, TaskState::Canceled);
      return;
    }
    const bool going = batch->state == ai::BatchState::State::Running || batch->state == ai::BatchState::State::Paused;
    if (task == nullptr || (going && is_over(task->state))) {
      if (!going) return;  // one from before, as it was
      Task made;
      made.kind = TaskKind::AiBatch;
      made.title = batch->title;
      made.origin = origin;
      made.subject = batch->program;
      made.state = TaskState::Running;
      TaskRegistry::Controls controls;
      controls.cancel = [&work, name] { work.stop_batch(name); };
      controls.pause = [&work, name] { work.pause_batch(name); };
      controls.resume = [&work, name] { (void)work.resume_batch(name); };
      task = tasks_.find(tasks_.add(std::move(made), std::move(controls)));
    }
    const TaskRegistry::Id id = task->id;
    const auto total = static_cast<std::int64_t>(batch->functions.size());
    const auto done = static_cast<std::int64_t>(batch->done.size());
    const int failed = batch->failed();
    const QString status = failed > 0 ? tr("%1 of %2 · %3 failed").arg(done - failed).arg(total).arg(failed) : tr("%1 of %2").arg(done).arg(total);
    switch (batch->state) {
      case ai::BatchState::State::Running:
        tasks_.run(id);
        tasks_.progress(id, done, total, status.toStdString());
        break;
      case ai::BatchState::State::Paused:
        tasks_.paused(id);
        tasks_.progress(id, done, total, status.toStdString());
        break;
      case ai::BatchState::State::Stopped:
        tasks_.progress(id, done, total, status.toStdString());
        tasks_.finish(id, TaskState::Canceled, batch->why.empty() ? status.toStdString() : tr("Stopped: %1").arg(QString::fromStdString(batch->why)).toStdString());
        break;
      case ai::BatchState::State::Done:
        tasks_.progress(id, done, total, status.toStdString());
        tasks_.finish(id, failed > 0 && failed == done ? TaskState::Failed : TaskState::Succeeded, status.toStdString());
        break;
    }
  };
  connect(&work, &AiWork::batch_changed, this, changed);
  // The project's batches that wait to be resumed (one running when Geryon closed among them)
  // are tasks too, from when it opens; and go when it closes.
  const auto adopt = [&work, changed] {
    for (const ai::BatchState& b : work.batches()) {
      if (b.state == ai::BatchState::State::Paused || b.state == ai::BatchState::State::Running) changed(QString::fromStdString(b.id));
    }
  };
  connect(&session, &ProjectSession::opened, this, adopt);
  // Agent turns: a task while one runs, which Stop stops; ended as the turn ended. MCP clients'
  // changes: a task done as they come in.
  since_ = ai::utc_now();
  const auto runs = [this, &work] {
    for (const AiWork::AgentTurn& one : work.agent_turns()) {
      const AiWork::AgentTurn* turn = &one;
      const std::string origin = "turn:" + turn->run.toStdString();
      const Task* task = tasks_.from(origin);
      if (task == nullptr) {
        Task made;
        made.kind = TaskKind::AiAgent;
        made.title = turn->title.toStdString();
        made.origin = origin;
        made.subject = turn->program.toStdString();
        made.state = TaskState::Running;
        TaskRegistry::Controls controls;
        controls.cancel = [&work, run = turn->run] { work.stop_turn(run); };
        task = tasks_.find(tasks_.add(std::move(made), std::move(controls)));
      }
      const QString steps = turn->max_steps > 0 ? tr("step %1 of %2").arg(turn->steps).arg(turn->max_steps) : tr("step %1").arg(turn->steps);
      const std::string status = (turn->max_tokens > 0 ? tr("%1 · %2 of %3 tokens").arg(steps, short_count(turn->tokens), short_count(turn->max_tokens))
                                                       : tr("%1 · %2 tokens").arg(steps, short_count(turn->tokens)))
                                     .toStdString();
      if (task->done != turn->steps || task->status != status) tasks_.progress(task->id, turn->steps, std::max(turn->max_steps, 1), status);
    }
    for (const ai::RunRecord& r : work.run_records()) {
      if (r.time < since_) continue;
      const std::string line = run_line(r).toStdString();
      if (r.kind == "mcp") {
        const std::string origin = "mcp:" + r.run;
        if (const Task* t = tasks_.from(origin)) {
          // Waiting changes taken in later: the same run, as it is now.
          if (t->result != line) tasks_.update(t->id, [&](Task& task) { task.result = line; });
          continue;
        }
        Task made;
        made.kind = TaskKind::AiMcp;
        made.title = (r.client.empty() ? std::string("client") : r.client) + ": " + r.title;
        made.origin = origin;
        made.subject = r.program;
        made.state = TaskState::Running;
        const TaskRegistry::Id id = tasks_.add(std::move(made), {});
        tasks_.finish(id, r.ended == "none" ? TaskState::Failed : TaskState::Succeeded, line);
        continue;
      }
      const Task* t = tasks_.from("turn:" + r.run);
      if (t == nullptr || is_over(t->state)) continue;
      const TaskState state = r.ended == "failed" ? TaskState::Failed : r.ended == "answered" ? TaskState::Succeeded : TaskState::Canceled;
      tasks_.finish(t->id, state, line);
    }
  };
  connect(&work, &AiWork::runs_changed, this, runs);
  connect(&work, &AiWork::chat_changed, this, runs);
  connect(&session, &ProjectSession::closed, this, [this] {
    std::vector<TaskRegistry::Id> going;
    for (const Task* t : tasks_.tasks()) {
      if ((t->kind == TaskKind::AiBatch || t->kind == TaskKind::AiAgent) && !is_over(t->state)) going.push_back(t->id);
    }
    for (const TaskRegistry::Id id : going) {
      tasks_.finish(id, TaskState::Canceled, tr("The project was closed").toStdString());
      tasks_.dismiss(id);
    }
  });
  adopt();
}

}  // namespace geryon::ui
