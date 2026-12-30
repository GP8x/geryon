#pragma once

#include <QObject>
#include <QString>
#include <map>

#include "geryon/ui_core/tasks.hh"

namespace geryon::ui {

class AiWork;
class FallbackJobs;
class ProgramDocument;
class ProjectSession;
class ScriptHost;

/// Turns what each kind of long-running work says into the registry's tasks: a program's
/// analysis, Ghidra's jobs, script runs and the AI's batches.
class TaskFeeds : public QObject {
  Q_OBJECT

 public:
  explicit TaskFeeds(TaskRegistry& tasks, QObject* parent = nullptr);

  /// A program's analysis, as it starts, goes, is held and ends. `path` is the program's.
  void watch(ProgramDocument& document, const QString& path);
  void watch(FallbackJobs& jobs);
  void watch(ScriptHost& scripts);
  void watch(AiWork& work, ProjectSession& session);

 private:
  TaskRegistry& tasks_;
  std::map<QString, TaskRegistry::Id> analyses_;  ///< running, by program
  std::string since_;  ///< when this session began: AI runs' records from before it aren't tasks
};

}  // namespace geryon::ui
