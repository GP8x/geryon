#pragma once

#include <QWidget>

#include <set>
#include <string>
#include <vector>

#include "geryon/ui_core/tasks.hh"

class QPlainTextEdit;
class QToolButton;
class QTimer;
class QVBoxLayout;

namespace geryon::ui {

class AiWork;
class EmptyStack;
class FallbackJobs;
class ScriptHost;
class TableFooter;
class TaskRow;

/// The Tasks panel (bottom dock): every task the window knows of, running, waiting and over, the
/// rows the status bar's list has, with their progress, time and buttons. The chosen one's log
/// unfolds under it as it arrives.
class TasksPanel : public QWidget {
  Q_OBJECT
 public:
  TasksPanel(TaskRegistry& tasks, FallbackJobs& jobs, ScriptHost* scripts = nullptr, QWidget* parent = nullptr);
  /// The tasks listed, in their rows' order: each its title and its state's text.
  [[nodiscard]] QStringList rows();
  /// Stops the task in a row.
  void cancel_row(int row);
  /// The AI's batches: their log of what each function came to, and Finish Now.
  void set_ai(AiWork* work);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void refresh();
  void update_buttons();
  /// Unfolds a task's log under its row; 0 folds the one there is.
  void choose(TaskRegistry::Id id);
  void show_log();
  void fit_log();
  [[nodiscard]] const Task* chosen() const { return tasks_.find(chosen_); }
  /// The AI batch Finish now ends: the chosen one, else one that runs.
  [[nodiscard]] const Task* batch() const;

  TaskRegistry& tasks_;
  TaskRegistry::Subscription subscription_;
  FallbackJobs& jobs_;
  ScriptHost* scripts_ = nullptr;
  AiWork* ai_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the tasks, or with none listed the empty state
  QVBoxLayout* rows_layout_ = nullptr;
  std::vector<TaskRow*> rows_;  ///< in the registry's order
  TaskRegistry::Id chosen_ = 0;
  QPlainTextEdit* log_ = nullptr;
  TableFooter* footer_ = nullptr;
  QToolButton* finish_ = nullptr;
  QToolButton* clear_ = nullptr;
  QTimer* coalesce_ = nullptr;
  bool stale_ = true;
  std::set<TaskRegistry::Id> seen_;  ///< tasks listed before: a new one that runs is chosen
  std::string log_origin_;           ///< whose log is shown
};

}  // namespace geryon::ui
