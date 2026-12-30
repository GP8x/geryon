#pragma once

#include <QElapsedTimer>
#include <QObject>
#include <QProcess>
#include <QString>
#include <QStringList>

#include <filesystem>
#include <memory>
#include <optional>
#include <vector>

#include "geryon/fallback/fallback.hh"
#include "geryon/fallback/ghidra_scripts.hh"
#include "geryon/settings/store.hh"

namespace geryon::ui {

class ProjectSession;

/// Headless Ghidra jobs for the open project: queued, run fallback.max_jobs at a
/// time, with the project handed over by its lock meanwhile.
class FallbackJobs : public QObject {
  Q_OBJECT

 public:
  struct Job {
    enum class State { Queued, Running, Succeeded, Failed, Canceled };
    int id = 0;
    QString title;
    fallback::ImportRequest request;
    std::string upgrade;  ///< a program to upgrade, instead of an import
    std::string analyze;  ///< a program to analyze, instead of an import
    std::vector<std::string> analyzers_off;  ///< what's left out of that
    std::string relanguage;  ///< a program whose language Ghidra sets, instead of an import
    std::string language, compiler;  ///< what to
    std::optional<fallback::ScriptRun> script;  ///< a Ghidra script to run on a program, instead of an import
    State state = State::Queued;
    QString status;  ///< the latest progress, e.g. "Analyzing /fw.bin"
    QStringList log;
    QStringList saved, failed;  ///< what Ghidra reported per file
    std::filesystem::path log_file;
    QProcess* process = nullptr;
    QElapsedTimer timer;
    qint64 elapsed_ms = 0;
  };

  FallbackJobs(settings::Store& store, ProjectSession& session, QObject* parent = nullptr);
  ~FallbackJobs() override;

  /// Queues an import into the open project; returns the job's id.
  int import_files(fallback::ImportRequest request);
  /// Queues opening a program in Ghidra, which upgrades and saves it; returns the job's id.
  int upgrade_program(const std::string& project_path, const project::Locator& project);
  /// Queues Ghidra's Set Language on a program (ProgramDB.setLanguage), which saves it; returns the
  /// job's id.
  int set_language(const std::string& project_path, const project::Locator& project, const std::string& language, const std::string& compiler);
  /// Queues a legacy Ghidra script run on a program in headless Ghidra, which saves what it
  /// changes unless the run is read-only; returns the job's id. Its log lines come as
  /// log_appended().
  int run_script(fallback::ScriptRun run, const QString& title);
  /// Queues analyzing a program in Ghidra, without the analyzers named; returns the job's id.
  int analyze_program(const std::string& project_path, const project::Locator& project, std::vector<std::string> off, const QString& title);
  void cancel(int id);
  [[nodiscard]] const std::vector<std::unique_ptr<Job>>& jobs() const { return jobs_; }
  [[nodiscard]] const Job* job(int id) const;
  [[nodiscard]] int running() const;

 Q_SIGNALS:
  void job_changed(int id);
  void log_appended(int id, const QString& line);
  /// A job ended (succeeded, failed or canceled) and the project is back.
  void job_finished(int id);

 private:
  void start_next();
  void start(Job& job);
  void read_output(Job& job);
  void finish(Job& job, Job::State state, const QString& status);
  void take_back();

  settings::Store& store_;
  ProjectSession& session_;
  std::vector<std::unique_ptr<Job>> jobs_;
  int next_id_ = 1;
  /// The project handed over to Ghidra, to take back once no job needs it.
  std::optional<project::Locator> handed_over_;
  bool take_back_waiting_ = false;  ///< a native import had the project when the last job ended
  std::vector<int> finished_waiting_;  ///< job_finished held back meanwhile: its watchers open programs
};

}  // namespace geryon::ui
