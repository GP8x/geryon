#include "geryon/ui_core/tasks.hh"

#include <algorithm>
#include <ranges>

namespace geryon::ui {

std::optional<double> Task::fraction() const {
  const auto of = [](std::int64_t d, std::int64_t n) { return std::clamp(static_cast<double>(d) / static_cast<double>(n), 0.0, 1.0); };
  if (total > 0) return of(done, total);
  if (const TaskStep* step = current_step(); step != nullptr && step->total > 0) return of(step->done, step->total);
  return std::nullopt;
}

TaskClock::duration Task::time(TaskClock::time_point now) const {
  return (is_over(state) ? ended : state == TaskState::Paused ? paused_at : now) - started - rested;
}

const TaskStep* Task::current_step() const {
  if (steps.empty() || steps.back().over) return nullptr;
  return &steps.back();
}

namespace {

/// A paused task goes on, or ends: its clock runs again from `t`.
void wake(Task& task, TaskClock::time_point t) {
  if (task.state != TaskState::Paused) return;
  task.rested += t - task.paused_at;
  if (!task.steps.empty() && task.steps.back().resting) {
    task.steps.back().resting = false;
    task.steps.back().started = t;
  }
}

/// The stage in hand is over at `t`.
void close(TaskStep& step, TaskClock::time_point t) {
  step.spent = step.time(t);
  step.over = true;
  step.resting = false;
}

}  // namespace

void TaskRegistry::Subscription::reset() {
  if (const std::shared_ptr<Listeners> listeners = listeners_.lock()) listeners->erase(id_);
  listeners_.reset();
}

TaskRegistry::~TaskRegistry() = default;

TaskRegistry::Id TaskRegistry::add(Task task, Controls controls) {
  const Id id = next_++;
  task.id = id;
  task.queued = now();
  if (task.state == TaskState::Running || task.state == TaskState::Paused) task.started = task.queued;
  if (task.state == TaskState::Paused) task.paused_at = task.queued;
  task.can_cancel = static_cast<bool>(controls.cancel);
  task.can_pause = static_cast<bool>(controls.pause) && static_cast<bool>(controls.resume);
  entries_.emplace(id, Entry{std::move(task), std::move(controls)});
  notify(id, Change::Added);
  trim();
  return id;
}

bool TaskRegistry::update(Id id, const std::function<void(Task&)>& change) {
  const auto it = entries_.find(id);
  if (it == entries_.end()) return false;
  change(it->second.task);
  it->second.task.id = id;
  notify(id, Change::Changed);
  return true;
}

void TaskRegistry::run(Id id) {
  const TaskClock::time_point t = now();
  update(id, [&](Task& task) {
    if (is_over(task.state)) return;
    if (task.state == TaskState::Queued) task.started = t;
    wake(task, t);
    task.state = TaskState::Running;
    if (task.asked == TaskAsked::Pause) task.asked = TaskAsked::Nothing;
  });
}

void TaskRegistry::paused(Id id) {
  const TaskClock::time_point t = now();
  update(id, [&](Task& task) {
    if (is_over(task.state) || task.state == TaskState::Paused) return;
    if (task.state == TaskState::Queued) task.started = t;
    task.state = TaskState::Paused;
    task.paused_at = t;
    if (task.asked == TaskAsked::Pause) task.asked = TaskAsked::Nothing;
    if (task.steps.empty() || task.steps.back().over) return;
    task.steps.back().spent = task.steps.back().time(t);
    task.steps.back().resting = true;
  });
}

void TaskRegistry::step(Id id, const std::string& name, std::int64_t done, std::int64_t total) {
  const TaskClock::time_point t = now();
  update(id, [&](Task& task) {
    if (task.state == TaskState::Queued) {
      task.state = TaskState::Running;
      task.started = t;
    }
    if (!task.steps.empty() && !task.steps.back().over && task.steps.back().name == name) {
      task.steps.back().done = done;
      task.steps.back().total = total;
    } else {
      if (!task.steps.empty() && !task.steps.back().over) {
        close(task.steps.back(), t);
      }
      TaskStep next;
      if (const auto before = std::ranges::find(task.steps, name, &TaskStep::name); before != task.steps.end()) {
        next = std::move(*before);
        task.steps.erase(before);
      }
      next.name = name;
      next.done = done;
      next.total = total;
      next.over = next.cut = false;
      next.started = t;
      next.resting = task.state == TaskState::Paused;
      task.steps.push_back(std::move(next));
    }
    task.status = name;
  });
}

void TaskRegistry::progress(Id id, std::int64_t done, std::int64_t total, std::string status) {
  const TaskClock::time_point t = now();
  update(id, [&](Task& task) {
    if (task.state == TaskState::Queued) {
      task.state = TaskState::Running;
      task.started = t;
    }
    task.done = done;
    task.total = total;
    if (!status.empty()) task.status = std::move(status);
  });
}

void TaskRegistry::finish(Id id, TaskState state, std::string result) {
  const auto it = entries_.find(id);
  if (it == entries_.end()) return;
  Task& task = it->second.task;
  const TaskClock::time_point t = now();
  wake(task, t);
  task.state = is_over(state) ? state : TaskState::Succeeded;
  task.ended = t;
  if (task.started == TaskClock::time_point{}) task.started = t;
  if (!task.steps.empty() && !task.steps.back().over) {
    close(task.steps.back(), t);
    task.steps.back().cut = task.state != TaskState::Succeeded;
  }
  task.asked = TaskAsked::Nothing;
  task.result = std::move(result);
  task.can_cancel = task.can_pause = false;
  if (it->second.dismissed) {
    entries_.erase(it);
    notify(id, Change::Removed);
    return;
  }
  notify(id, Change::Changed);
  trim();
}

void TaskRegistry::dismiss(Id id) {
  const auto it = entries_.find(id);
  if (it == entries_.end()) return;
  if (!is_over(it->second.task.state)) {
    it->second.dismissed = true;
    return;
  }
  entries_.erase(it);
  notify(id, Change::Removed);
}

void TaskRegistry::dismiss_over() {
  std::vector<Id> over;
  for (const auto& [id, e] : entries_) {
    if (is_over(e.task.state)) over.push_back(id);
  }
  for (Id id : over) dismiss(id);
}

bool TaskRegistry::cancel(Id id) {
  const auto it = entries_.find(id);
  if (it == entries_.end() || is_over(it->second.task.state) || !it->second.controls.cancel) return false;
  if (it->second.task.asked == TaskAsked::Stop) return true;
  auto call = it->second.controls.cancel;  // it may finish, and so change, the task
  update(id, [](Task& task) { task.asked = TaskAsked::Stop; });
  call();
  return true;
}

bool TaskRegistry::pause(Id id) {
  const auto it = entries_.find(id);
  if (it == entries_.end() || it->second.task.state != TaskState::Running || !it->second.task.can_pause) return false;
  if (it->second.task.asked != TaskAsked::Nothing) return false;
  auto call = it->second.controls.pause;
  update(id, [](Task& task) { task.asked = TaskAsked::Pause; });
  call();
  return true;
}

bool TaskRegistry::resume(Id id) {
  const auto it = entries_.find(id);
  if (it == entries_.end() || it->second.task.state != TaskState::Paused || !it->second.task.can_pause) return false;
  auto call = it->second.controls.resume;
  call();
  return true;
}

bool TaskRegistry::act(Id id) {
  const auto it = entries_.find(id);
  if (it == entries_.end() || !is_over(it->second.task.state) || !it->second.controls.act) return false;
  auto call = it->second.controls.act;
  call();
  return true;
}

const Task* TaskRegistry::find(Id id) const {
  const auto it = entries_.find(id);
  return it == entries_.end() ? nullptr : &it->second.task;
}

std::vector<const Task*> TaskRegistry::tasks() const {
  std::vector<const Task*> out;
  out.reserve(entries_.size());
  for (const auto& [id, e] : entries_) out.push_back(&e.task);
  std::ranges::stable_sort(out, [](const Task* a, const Task* b) {
    const bool a_over = is_over(a->state), b_over = is_over(b->state);
    if (a_over != b_over) return !a_over;
    if (a_over) return a->ended != b->ended ? a->ended > b->ended : a->id > b->id;
    return a->queued != b->queued ? a->queued > b->queued : a->id > b->id;
  });
  return out;
}

int TaskRegistry::unfinished() const {
  return static_cast<int>(std::ranges::count_if(entries_, [](const auto& p) { return !is_over(p.second.task.state); }));
}

const Task* TaskRegistry::busiest() const {
  const Task* best = nullptr;
  const auto rank = [](TaskState s) {
    switch (s) {
      case TaskState::Running: return 0;
      case TaskState::Paused: return 1;
      case TaskState::Queued: return 2;
      default: return 3;
    }
  };
  for (const auto& [id, e] : entries_) {
    const Task& t = e.task;
    if (is_over(t.state)) continue;
    if (best == nullptr || rank(t.state) < rank(best->state) ||
        (rank(t.state) == rank(best->state) && (t.started != best->started ? t.started < best->started : t.id < best->id))) {
      best = &t;
    }
  }
  return best;
}

const Task* TaskRegistry::latest(TaskKind kind, std::string_view subject) const {
  const Task* best = nullptr;
  for (const auto& [id, e] : entries_) {
    const Task& t = e.task;
    if (t.kind != kind || t.subject != subject) continue;
    if (best == nullptr || (is_over(best->state) && !is_over(t.state)) || (is_over(best->state) == is_over(t.state) && t.id > best->id)) best = &t;
  }
  return best;
}

const Task* TaskRegistry::from(std::string_view origin) const {
  const Task* best = nullptr;
  for (const auto& [id, e] : entries_) {
    if (e.task.origin == origin) best = &e.task;  // ids grow: the last is the newest
  }
  return best;
}

TaskRegistry::Subscription TaskRegistry::subscribe(Listener listener) {
  const std::uint64_t id = next_listener_++;
  listeners_->emplace(id, std::move(listener));
  return Subscription(listeners_, id);
}

void TaskRegistry::notify(Id id, Change change) {
  // A listener may subscribe or unsubscribe, or change tasks, as it is told.
  std::vector<std::uint64_t> ids;
  const std::shared_ptr<Listeners> listeners = listeners_;
  ids.reserve(listeners->size());
  for (const auto& [lid, l] : *listeners) ids.push_back(lid);
  for (std::uint64_t lid : ids) {
    const auto it = listeners->find(lid);
    if (it == listeners->end()) continue;
    Listener copy = it->second;
    copy(id, change);
  }
}

void TaskRegistry::trim() {
  std::vector<std::pair<TaskClock::time_point, Id>> over;
  for (const auto& [id, e] : entries_) {
    if (is_over(e.task.state)) over.emplace_back(e.task.ended, id);
  }
  if (over.size() <= kKeptOver) return;
  std::ranges::sort(over);
  for (std::size_t i = 0; i + kKeptOver < over.size(); ++i) {
    entries_.erase(over[i].second);
    notify(over[i].second, Change::Removed);
  }
}

}  // namespace geryon::ui
