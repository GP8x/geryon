#include "geryon/ui/fallback_jobs.hh"

#include <QProcessEnvironment>
#include <QTimer>

#include <algorithm>
#include <chrono>
#include <fstream>
#include <utility>

#include "geryon/base/log.hh"
#include "geryon/base/paths.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/project_session.hh"

namespace geryon::ui {

FallbackJobs::FallbackJobs(settings::Store& store, ProjectSession& session, QObject* parent)
    : QObject(parent), store_(store), session_(session) {
  // What waited on a native import.
  connect(&session_, &ProjectSession::idle, this, [this] {
    if (std::exchange(take_back_waiting_, false)) take_back();
    for (const int id : std::exchange(finished_waiting_, {})) Q_EMIT job_finished(id);
    start_next();
  });
}

FallbackJobs::~FallbackJobs() {
  for (auto& j : jobs_) {
    if (j->process != nullptr && j->process->state() != QProcess::NotRunning) {
      j->process->kill();
      j->process->waitForFinished(5000);
    }
  }
}

const FallbackJobs::Job* FallbackJobs::job(int id) const {
  for (const auto& j : jobs_) {
    if (j->id == id) return j.get();
  }
  return nullptr;
}

int FallbackJobs::running() const {
  int n = 0;
  for (const auto& j : jobs_) n += j->state == Job::State::Running ? 1 : 0;
  return n;
}

int FallbackJobs::import_files(fallback::ImportRequest request) {
  auto job = std::make_unique<Job>();
  job->id = next_id_++;
  job->title = request.files.size() == 1
                   ? tr("Import %1").arg(QString::fromStdString(request.files.front().filename().string()))
                   : tr("Import %n files", nullptr, static_cast<int>(request.files.size()));
  job->request = std::move(request);
  job->status = tr("Waiting");
  const int id = job->id;
  jobs_.push_back(std::move(job));
  Q_EMIT job_changed(id);
  start_next();
  return id;
}

int FallbackJobs::upgrade_program(const std::string& project_path, const project::Locator& project) {
  auto job = std::make_unique<Job>();
  job->id = next_id_++;
  job->title = tr("Upgrade %1").arg(QString::fromStdString(project_path));
  job->request.project = project;
  job->upgrade = project_path;
  const int id = job->id;
  jobs_.push_back(std::move(job));
  Q_EMIT job_changed(id);
  start_next();
  return id;
}

int FallbackJobs::set_language(const std::string& project_path, const project::Locator& project, const std::string& language, const std::string& compiler) {
  auto job = std::make_unique<Job>();
  job->id = next_id_++;
  job->title = tr("Set Language of %1").arg(QString::fromStdString(project_path));
  job->request.project = project;
  job->relanguage = project_path;
  job->language = language;
  job->compiler = compiler;
  const int id = job->id;
  jobs_.push_back(std::move(job));
  Q_EMIT job_changed(id);
  start_next();
  return id;
}

int FallbackJobs::run_script(fallback::ScriptRun run, const QString& title) {
  auto job = std::make_unique<Job>();
  job->id = next_id_++;
  job->title = title;
  job->request.project = run.project;
  job->script = std::move(run);
  const int id = job->id;
  jobs_.push_back(std::move(job));
  Q_EMIT job_changed(id);
  start_next();
  return id;
}

int FallbackJobs::analyze_program(const std::string& project_path, const project::Locator& project, std::vector<std::string> off, const QString& title) {
  auto job = std::make_unique<Job>();
  job->id = next_id_++;
  job->title = title;
  job->request.project = project;
  job->analyze = project_path;
  job->analyzers_off = std::move(off);
  const int id = job->id;
  jobs_.push_back(std::move(job));
  Q_EMIT job_changed(id);
  start_next();
  return id;
}

void FallbackJobs::start_next() {
  if (session_.busy()) return;
  const auto limit = static_cast<int>(store_.get(fallback::keys::max_jobs));
  for (auto& j : jobs_) {
    if (running() >= limit) return;
    if (j->state == Job::State::Queued) start(*j);
  }
}

void FallbackJobs::start(Job& job) {
  const auto discovery = ghidra_env::discover(store_);
  if (!discovery.selected) {
    return finish(job, Job::State::Failed,
                  tr("No Ghidra install found: %1")
                      .arg(QString::fromStdString(discovery.error ? discovery.error->message : std::string("set ghidra.install_dir"))));
  }
  std::optional<std::filesystem::path> java_home;
  if (auto java = ghidra_env::find_java(store_)) java_home = java->executable.parent_path().parent_path();
  const auto stamp = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  const std::filesystem::path dir = paths::user_state_dir() / "fallback";
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  job.log_file = dir / ("import-" + std::to_string(stamp) + "-" + std::to_string(job.id) + ".log");
  const std::int64_t heap = fallback::heap_mib(store_, fallback::available_memory_mib());
  auto cmd = job.upgrade.empty() ? fallback::import_command(*discovery.selected, job.request, heap, job.log_file, java_home)
                                 : fallback::upgrade_command(*discovery.selected, job.request.project, job.upgrade, heap, job.log_file, java_home);
  if (!job.analyze.empty()) {
    const std::filesystem::path off = dir / ("off-" + std::to_string(stamp) + "-" + std::to_string(job.id) + ".txt");
    std::ofstream list(off, std::ios::trunc);
    for (const std::string& name : job.analyzers_off) list << name << '\n';
    list.close();
    if (auto written = fallback::write_analyzers_script(dir / "scripts"); !written) return finish(job, Job::State::Failed, QString::fromStdString(written.error().message));
    cmd = fallback::analyze_command(*discovery.selected, job.request.project, job.analyze, dir / "scripts", off, heap, job.log_file, java_home);
  }
  if (!job.relanguage.empty()) {
    if (auto written = fallback::write_language_script(dir / "scripts"); !written) return finish(job, Job::State::Failed, QString::fromStdString(written.error().message));
    cmd = fallback::language_command(*discovery.selected, job.request.project, job.relanguage, dir / "scripts", job.language, job.compiler, heap, job.log_file, java_home);
  }
  if (job.script) {
    if (auto written = fallback::write_state_script(dir / "scripts"); !written) return finish(job, Job::State::Failed, QString::fromStdString(written.error().message));
    fallback::ScriptRun run = *job.script;
    if (!run.properties.empty()) {
      run.properties_dir = dir / ("properties-" + std::to_string(stamp) + "-" + std::to_string(job.id));
      if (auto written = fallback::write_properties(run.properties_dir, run.script, run.properties); !written) {
        return finish(job, Job::State::Failed, QString::fromStdString(written.error().message));
      }
    }
    const std::filesystem::path script_log = dir / ("script-" + std::to_string(stamp) + "-" + std::to_string(job.id) + ".log");
    cmd = fallback::script_command(*discovery.selected, run, dir / "scripts", heap, job.log_file, script_log, java_home);
  }
  if (!cmd) return finish(job, Job::State::Failed, QString::fromStdString(cmd.error().message));

  // The project is Ghidra's while it works, when it's the one open here.
  if (running() == 0 && session_.writable() && session_.holds(job.request.project)) {
    if (auto r = session_.hand_over(job.script ? tr("Ghidra is running a script on a program in this project; it is read-only until that finishes.")
                                    : !job.relanguage.empty() ? tr("Ghidra is setting a program's language in this project; it is read-only until that finishes.")
                                    : !job.analyze.empty() ? tr("Ghidra is analyzing a program in this project; it is read-only until that finishes.") : job.upgrade.empty() ? tr("Ghidra is importing into this project; it is read-only until that finishes.")
                                                                  : tr("Ghidra is upgrading a program in this project; it is read-only until that finishes.")); !r) {
      return finish(job, Job::State::Failed, QString::fromStdString(r.error().message));
    }
    handed_over_ = job.request.project;
  }
  job.state = Job::State::Running;
  job.status = tr("Starting Ghidra (%1 MiB heap)").arg(heap);
  job.timer.start();
  job.process = new QProcess(this);
  job.process->setProcessChannelMode(QProcess::MergedChannels);
  QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
  for (const auto& [k, v] : cmd->env) env.insert(QString::fromStdString(k), QString::fromStdString(v));
  job.process->setProcessEnvironment(env);
  QStringList args;
  for (const std::string& a : cmd->args) args << QString::fromStdString(a);
  const int id = job.id;
  connect(job.process, &QProcess::readyReadStandardOutput, this, [this, id] {
    for (auto& j : jobs_) {
      if (j->id == id) read_output(*j);
    }
  });
  connect(job.process, &QProcess::finished, this, [this, id](int code, QProcess::ExitStatus status) {
    for (auto& j : jobs_) {
      if (j->id != id) continue;
      read_output(*j);
      if (j->state == Job::State::Canceled) return finish(*j, Job::State::Canceled, tr("Canceled"));
      bool ok = status == QProcess::NormalExit && code == 0 && j->failed.isEmpty() && !j->saved.isEmpty();
      // A Ghidra script: done where it ran without a script error, saved or read-only.
      if (j->script) {
        const bool errored = std::ranges::any_of(j->log, [](const QString& line) {
          return line.contains(QLatin1String("SCRIPT ERROR")) || line.contains(QLatin1String("Script not found")) || line.contains(QLatin1String("Invalid script"));
        });
        const bool ran = status == QProcess::NormalExit && code == 0 && !errored;
        return finish(*j, ran ? Job::State::Succeeded : Job::State::Failed,
                      ran ? tr("Done") : tr("The script failed (exit code %1); see its output").arg(code));
      }
      // Set Language: done only where the script says the program has the language now.
      if (!j->relanguage.empty()) {
        const QString marker = QStringLiteral("GERYON-LANGUAGE %1 %2").arg(QString::fromStdString(j->language), QString::fromStdString(j->compiler));
        ok = ok && std::ranges::any_of(j->log, [&](const QString& line) { return line.contains(marker); });
      }
      finish(*j, ok ? Job::State::Succeeded : Job::State::Failed,
             ok ? (j->upgrade.empty() && j->analyze.empty() && j->relanguage.empty() ? tr("Imported %n file(s)", nullptr, static_cast<int>(j->saved.size())) : tr("Done"))
             : !j->relanguage.empty() ? tr("Ghidra didn't set the language (exit code %1); see the log").arg(code)
                : tr("%1 imported, %2 failed (exit code %3); see the log").arg(j->saved.size()).arg(j->failed.size()).arg(code));
    }
  });
  connect(job.process, &QProcess::errorOccurred, this, [this, id](QProcess::ProcessError e) {
    if (e != QProcess::FailedToStart) return;
    for (auto& j : jobs_) {
      if (j->id == id) finish(*j, Job::State::Failed, tr("Ghidra's analyzeHeadless didn't start"));
    }
  });
  log_info("fallback", "job {}: {} {}", job.id, cmd->program.string(), args.join(' ').toStdString());
  job.process->start(QString::fromStdString(cmd->program.string()), args);
  Q_EMIT job_changed(job.id);
}

void FallbackJobs::read_output(Job& job) {
  if (job.process == nullptr) return;
  while (job.process->canReadLine()) {
    const QString line = QString::fromUtf8(job.process->readLine()).trimmed();
    if (line.isEmpty()) continue;
    job.log << line;
    Q_EMIT log_appended(job.id, line);
    const fallback::OutputLine o = fallback::classify(line.toStdString());
    const QString subject = QString::fromStdString(o.subject);
    switch (o.kind) {
      case fallback::OutputLine::Kind::Importing: job.status = tr("Importing %1").arg(subject); break;
      case fallback::OutputLine::Kind::Analyzing: job.status = tr("Analyzing %1").arg(subject); break;
      case fallback::OutputLine::Kind::Saved: job.saved << subject; break;
      case fallback::OutputLine::Kind::Failed: job.failed << subject; break;
      default: continue;
    }
    Q_EMIT job_changed(job.id);
  }
}

void FallbackJobs::cancel(int id) {
  for (auto& j : jobs_) {
    if (j->id != id) continue;
    if (j->state == Job::State::Queued) return finish(*j, Job::State::Canceled, tr("Canceled"));
    if (j->state == Job::State::Running && j->process != nullptr) {
      j->state = Job::State::Canceled;
      j->process->terminate();
      QProcess* p = j->process;
      QTimer::singleShot(5000, p, [p] {
        if (p->state() != QProcess::NotRunning) p->kill();
      });
    }
  }
}

void FallbackJobs::take_back() {
  const std::optional<project::Locator> handed = std::exchange(handed_over_, std::nullopt);
  if (!handed || !session_.holds(*handed) || session_.writable()) return;
  if (auto r = session_.take_back(); !r) log_warn("fallback", "can't take the project back: {}", r.error().message);
}

void FallbackJobs::finish(Job& job, Job::State state, const QString& status) {
  const bool was_running = job.process != nullptr;
  job.state = state;
  job.status = status;
  if (job.timer.isValid()) job.elapsed_ms = job.timer.elapsed();
  if (job.process != nullptr) {
    job.process->deleteLater();
    job.process = nullptr;
  }
  // The project comes back once no job needs it, if it's still the one open.
  if (was_running && running() == 0) {
    if (session_.busy()) {
      take_back_waiting_ = true;
    } else {
      take_back();
    }
  }
  Q_EMIT job_changed(job.id);
  // What watches for the end opens programs, which reads the project: not while a native import
  // writes to it.
  if (session_.busy()) {
    finished_waiting_.push_back(job.id);
  } else {
    Q_EMIT job_finished(job.id);
  }
  start_next();
}

}  // namespace geryon::ui
