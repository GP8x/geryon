#pragma once

#include <QAbstractButton>
#include <QPointer>
#include <QString>
#include <QWidget>
#include <functional>
#include <memory>

#include "geryon/ui/components.hh"
#include "geryon/ui_core/tasks.hh"

class QLabel;
class QPushButton;
class QTimer;
class QVBoxLayout;

class QPainter;
class QRectF;
class QColor;

namespace geryon::ui {

class Popover;
class ProgramDocument;
class ProgressMark;
class Chip;

/// A task's state in words: "Running", "Paused", "Failed" …
[[nodiscard]] QString task_state_text(TaskState state);
/// The same, or what it has been asked and is about to do: "Pausing", "Stopping".
[[nodiscard]] QString task_state_text(const Task& task);
/// How many tasks are in a state, in the same words: "2 done", "1 stopped".
[[nodiscard]] QString task_count_text(TaskState state, int n);
/// The icon and the color token a task's state is shown with, wherever it is.
struct TaskLook {
  const char* icon;
  const char* color;
};
[[nodiscard]] TaskLook task_look(TaskState state);
/// How long, as the task lists say it: "0.8 s", "42 s", "3:05", "1:02:10".
[[nodiscard]] QString task_duration(TaskClock::duration d);
/// The icon a kind of task is shown with (icon() names).
[[nodiscard]] const char* task_icon(TaskKind kind);
/// How long a task runs before anything shows it: a flash of progress is worse than none.
inline constexpr int kTaskShowAfterMs = 300;

/// One task as a row of the task list: its icon, title, how far, a stop button, its line under;
/// once over, what came of it, its action and a dismiss button.
class TaskRow : public QWidget {
  Q_OBJECT
 public:
  TaskRow(TaskRegistry& tasks, TaskRegistry::Id id, QWidget* parent = nullptr);
  [[nodiscard]] TaskRegistry::Id id() const { return id_; }
  /// Shows the task as it is now.
  void refresh();
  /// Drawn as a card: its kind's icon in its state's color, the bar under its line, and once over
  /// its state in a chip where its buttons were.
  void set_card(bool card);
  [[nodiscard]] bool card() const { return card_; }

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  TaskRegistry& tasks_;
  TaskRegistry::Id id_;
  QLabel* icon_ = nullptr;
  ProgressMark* mark_ = nullptr;
  QLabel* title_ = nullptr;
  QLabel* amount_ = nullptr;
  QLabel* line_ = nullptr;
  QPushButton* action_ = nullptr;
  QAbstractButton* pause_ = nullptr;
  QAbstractButton* stop_ = nullptr;
  QAbstractButton* dismiss_ = nullptr;
  Chip* state_ = nullptr;  ///< a card's, once over: "done", "failed", "stopped"
  double fraction_ = -1;  ///< the bar under the title; none below 0
  bool card_ = false;
};

/// A pill's outline and fill in the top bar: the tone's color, tinted on the surface.
void paint_pill(QPainter& p, const QRectF& r, const QColor& tone, const QColor& surface, bool hover);

/// The analysis pill at the right of the top bar: how analysis of the program in front stands
/// (analyzed, analyzing, paused, stopped, failed, not analyzed), and on a click a popover with its
/// steps, Pause and Stop.
class AnalysisPill : public QAbstractButton {
  Q_OBJECT
 public:
  static constexpr int kAnalyzedShownMs = 4000;  ///< how long it says Analyzed once a run has ended
  enum class Look : std::uint8_t { None, NotAnalyzed, Analyzing, Paused, Stopped, Failed, Analyzed };
  explicit AnalysisPill(TaskRegistry& tasks, QWidget* parent = nullptr);

  /// The program in front, or none.
  void set_program(const std::shared_ptr<ProgramDocument>& document);
  /// What the popover's buttons do: Analyze and Options… of a program that isn't analyzed, and
  /// Open Tasks Panel.
  struct Actions {
    std::function<void()> analyze, options, open_tasks;
  };
  void set_actions(Actions actions) { actions_ = std::move(actions); }
  /// The name of the program in front; empty for none.
  [[nodiscard]] QString program() const;
  [[nodiscard]] Look look() const { return look_; }
  /// The popover, while it's open.
  [[nodiscard]] Popover* popover() const { return popover_; }
  /// The analysis task of the program in front, the newest; none if it has had none.
  [[nodiscard]] const Task* task() const;
  /// Its mark without its words, where the top bar has no room for them.
  void set_short(bool on);
  [[nodiscard]] bool is_short() const { return short_; }
  /// How wide those words are now: nothing while it isn't shown.
  [[nodiscard]] int spare() const;
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;
  void enterEvent(QEnterEvent* event) override;
  void leaveEvent(QEvent* event) override;

 private:
  void update_look();
  void open_popover();
  [[nodiscard]] QString label() const;

  TaskRegistry& tasks_;
  TaskRegistry::Subscription subscription_;
  std::weak_ptr<ProgramDocument> document_;
  std::string path_;
  Look look_ = Look::None;
  [[nodiscard]] int said_width() const;
  bool hover_ = false;
  bool short_ = false;
  QString laid_out_;  ///< the words it has room for
  double fraction_ = -1;
  ProgressMark* mark_ = nullptr;
  QTimer* show_after_ = nullptr;  ///< a run shows as running once it has run kTaskShowAfterMs
  QTimer* linger_ = nullptr;  ///< while it still says how a run ended, of an analyzed program
  QTimer* coalesce_ = nullptr;
  QPointer<Popover> popover_;
  Actions actions_;
};

/// The status bar's tasks: the busiest running task with how far it is and how many run, or once
/// all are over how many finished; a click opens the list of every task.
class TasksChip : public StatusSegment {
  Q_OBJECT
 public:
  static constexpr int kDoneShownMs = 10000;  ///< how long it says a task is done
  explicit TasksChip(TaskRegistry& tasks, QWidget* parent = nullptr);
  void set_open_panel(std::function<void()> open_panel) { open_panel_ = std::move(open_panel); }
  /// The list, while it's open.
  [[nodiscard]] Popover* popover() const { return popover_; }
  /// What the chip says now.
  [[nodiscard]] QString label() const;
  [[nodiscard]] QSize sizeHint() const override;
  /// Opens the list of tasks above the chip.
  void open_list();

 protected:
  [[nodiscard]] bool has_content() const override { return any_; }
  void paintEvent(QPaintEvent* event) override;

 private:
  struct Counts {
    int going = 0, paused = 0, failed = 0, warned = 0, stopped = 0, done = 0;
    int soon = kNotSoon;  ///< ms until the next one just started shows, or one that's done goes
  };
  [[nodiscard]] Counts counts() const;
  void update_state();

  TaskRegistry& tasks_;
  TaskRegistry::Subscription subscription_;
  static constexpr int kNotSoon = 1 << 30;
  bool any_ = false, going_ = false;
  TaskLook look_ = task_look(TaskState::Succeeded);  ///< of what it says, while nothing is going
  std::uint64_t seen_ = 0;  ///< the newest task there was when the list was last opened
  ProgressMark* mark_ = nullptr;
  QTimer* coalesce_ = nullptr;
  QPointer<Popover> popover_;
  std::function<void()> open_panel_;
};

}  // namespace geryon::ui
