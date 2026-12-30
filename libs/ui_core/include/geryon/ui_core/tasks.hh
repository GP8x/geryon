#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace geryon::ui {

/// What a task is: its icon, and where it shows. Analysis shows in its own place as well as the
/// list of tasks; everything else shows in the list.
enum class TaskKind : std::uint8_t { Analysis, Import, GhidraJob, Script, AiBatch, FunctionId, ParseC, Search, Export, Archive, Compare, AiAgent, AiMcp, Other };

enum class TaskState : std::uint8_t { Queued, Running, Paused, Succeeded, Failed, Canceled };

/// Whether a task in this state is over: it has its result, and waits to be dismissed.
[[nodiscard]] constexpr bool is_over(TaskState state) {
  return state == TaskState::Succeeded || state == TaskState::Failed || state == TaskState::Canceled;
}

/// What a task has been asked and hasn't done yet: it pauses or stops between two of its stages,
/// which can take a while.
enum class TaskAsked : std::uint8_t { Nothing, Pause, Stop };

using TaskClock = std::chrono::steady_clock;

/// One stage of a task, such as an analyzer's turn. A stage that comes round again is the same
/// stage, moved to the end, its time added up.
struct TaskStep {
  std::string name;
  std::int64_t done = 0;
  std::int64_t total = 0;  ///< 0: no count
  bool over = false;
  bool cut = false;                 ///< over before it was done: its task was stopped, or failed, in it
  bool resting = false;             ///< its task is paused: its time stands still
  TaskClock::duration spent{};      ///< in the turns before this one
  TaskClock::time_point started{};  ///< of this turn
  [[nodiscard]] TaskClock::duration time(TaskClock::time_point now) const { return over || resting ? spent : spent + (now - started); }
};

/// Something that takes a while, as the window shows it.
struct Task {
  std::uint64_t id = 0;
  TaskKind kind = TaskKind::Other;
  std::string title;    ///< what is done to what: "Analyzing heap_lists"
  std::string subject;  ///< what it works on, so a view of that thing can find it (a program's path); may be empty
  std::string origin;   ///< where it comes from, as its feed names it ("job:3"), for a view that shows more of it
  TaskState state = TaskState::Queued;
  TaskAsked asked = TaskAsked::Nothing;
  std::string status;  ///< the line under the title: the stage, or what the work said last
  std::int64_t done = 0;
  std::int64_t total = 0;  ///< of the whole task; 0 when there is no count for the whole
  std::vector<TaskStep> steps;
  std::string result;  ///< once over: what came of it, or why it failed
  std::string action;  ///< once over: what the result's button says ("Show in Folder"); empty for none
  TaskClock::time_point queued{}, started{}, ended{};
  TaskClock::time_point paused_at{};  ///< while it's paused: since when
  TaskClock::duration rested{};       ///< in the pauses before
  bool can_cancel = false, can_pause = false;
  bool warned = false;  ///< once over: it did what it could, and something in it wants a look
  int times = 1;        ///< once over: how often it has ended just so, one after another

  /// How far, from 0 to 1: of the whole where there is a count for the whole, else of the stage
  /// in hand; none where neither has a count.
  [[nodiscard]] std::optional<double> fraction() const;
  /// How long it has run: until now or its end, without its pauses.
  [[nodiscard]] TaskClock::duration time(TaskClock::time_point now) const;
  /// The stage in hand: the last, while it isn't over.
  [[nodiscard]] const TaskStep* current_step() const;
};

/// Everything long-running that the window shows: what runs, how far it is, a way to stop or pause
/// it, and once over what came of it, until dismissed. Each kind of work tells it of its own tasks;
/// the analysis pill, the status bar's tasks and the Tasks panel read it. One thread only, the
/// window's.
class TaskRegistry {
 public:
  using Id = std::uint64_t;
  /// What a task can be asked to do. Those left empty are not offered.
  struct Controls {
    std::function<void()> cancel, pause, resume;
    std::function<void()> act;  ///< the result's button, once over
  };
  enum class Change : std::uint8_t { Added, Changed, Removed };
  using Listener = std::function<void(Id, Change)>;

  /// Tasks over that are kept, the newest, until dismissed.
  static constexpr std::size_t kKeptOver = 50;

  using Listeners = std::map<std::uint64_t, Listener>;
  /// Ends a listener's subscription as it goes; it may outlive the registry.
  class Subscription {
   public:
    Subscription() = default;
    Subscription(Subscription&&) noexcept = default;
    Subscription& operator=(Subscription&& other) noexcept {
      if (this != &other) {
        reset();
        listeners_ = std::move(other.listeners_);
        id_ = other.id_;
      }
      return *this;
    }
    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;
    ~Subscription() { reset(); }
    void reset();

   private:
    friend class TaskRegistry;
    Subscription(const std::shared_ptr<Listeners>& listeners, std::uint64_t id) : listeners_(listeners), id_(id) {}
    std::weak_ptr<Listeners> listeners_;
    std::uint64_t id_ = 0;
  };

  TaskRegistry() = default;
  TaskRegistry(const TaskRegistry&) = delete;
  TaskRegistry& operator=(const TaskRegistry&) = delete;
  ~TaskRegistry();

  /// The clock the registry reads, for tests.
  void set_clock(std::function<TaskClock::time_point()> clock) { clock_ = std::move(clock); }
  [[nodiscard]] TaskClock::time_point now() const { return clock_ ? clock_() : TaskClock::now(); }

  /// Adds a task, queued or running as its state says; its id and times are the registry's.
  Id add(Task task, Controls controls = {});
  /// Changes a task as `change` does, and tells the listeners. False if there is no such task.
  bool update(Id id, const std::function<void(Task&)>& change);
  /// The task is running (again, after a pause).
  void run(Id id);
  /// The task is paused, as its pause control or its own work asked.
  void paused(Id id);
  /// The stage in hand and how far it is: a stage of a new name closes the last and starts, and
  /// one that came before moves to the end and goes on from its time.
  void step(Id id, const std::string& name, std::int64_t done = 0, std::int64_t total = 0);
  /// How far the whole is.
  void progress(Id id, std::int64_t done, std::int64_t total, std::string status = {});
  /// The task is over: its state (succeeded, failed or canceled) and what came of it.
  void finish(Id id, TaskState state, std::string result = {});
  /// Takes a task out of the list. One still running is taken out only once it is over.
  void dismiss(Id id);
  /// Takes out every task that is over.
  void dismiss_over();

  /// Asks the task to stop, pause, go on, or do its result's action. False where it can't. What it
  /// was asked shows at once (Task::asked), whenever it gets to it.
  bool cancel(Id id);
  bool pause(Id id);
  bool resume(Id id);
  bool act(Id id);

  [[nodiscard]] const Task* find(Id id) const;
  /// In the order a list shows them: those not over, newest first, then those over, newest first.
  [[nodiscard]] std::vector<const Task*> tasks() const;
  /// How many are not over.
  [[nodiscard]] int unfinished() const;
  /// The one a single place shows for them all: the longest-running of those running, else a
  /// paused one, else a queued one; none when all are over.
  [[nodiscard]] const Task* busiest() const;
  /// The newest task of a kind and subject; prefers one not over.
  [[nodiscard]] const Task* latest(TaskKind kind, std::string_view subject) const;
  /// The task that came from `origin`, the newest if more than one.
  [[nodiscard]] const Task* from(std::string_view origin) const;

  [[nodiscard]] Subscription subscribe(Listener listener);

 private:
  struct Entry {
    Task task;
    Controls controls;
    bool dismissed = false;  ///< dismissed while running: goes once over
  };
  void notify(Id id, Change change);
  void trim();

  std::map<Id, Entry> entries_;
  std::shared_ptr<Listeners> listeners_ = std::make_shared<Listeners>();
  Id next_ = 1;
  std::uint64_t next_listener_ = 1;
  std::function<TaskClock::time_point()> clock_;
};

}  // namespace geryon::ui
