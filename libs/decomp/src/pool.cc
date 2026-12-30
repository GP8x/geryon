#include "geryon/decomp/pool.hh"

#include <algorithm>
#include <utility>

#include "geryon/base/process.hh"

namespace geryon::decomp {

namespace {

/// What a dynamically linked program needs to reach to start.
ConfineSpec confine_spec(const DecompilerPool::Options& options) {
  ConfineSpec spec;
  spec.memory_limit = options.memory_limit;
  spec.readable = {options.binary, "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib", "/etc/ld.so.cache"};
  return spec;
}

}  // namespace

DecompilerPool::DecompilerPool(const listing::ListingModel& model, Options options) : model_(model), options_(std::move(options)) {}

Result<std::unique_ptr<DecompilerPool>> DecompilerPool::open(const listing::ListingModel& model, Options options) {
  std::unique_ptr<DecompilerPool> pool(new DecompilerPool(model, std::move(options)));
  if (pool->options_.confine) {
    auto confinement = Confinement::prepare(confine_spec(pool->options_));
    if (!confinement) return std::unexpected(confinement.error());
    pool->confinement_ = std::move(*confinement);
  }
  // What the decompilers share is read by the first work that needs it, on its worker: a whole
  // program's names, comments and equates take long enough on a large one to hold up the window.
  if (!pool->options_.cache_key.empty() && pool->options_.cache_limit != 0) {
    pool->cache_ = std::make_shared<DecompileCache>(pool->options_.cache_dir, pool->options_.cache_key, pool->options_.cache_limit);
  }
  int count = pool->options_.processes;
  if (count <= 0) count = std::max(usable_cpus() - 1, 1);
  for (int i = 0; i < count; ++i) pool->workers_.push_back(std::make_unique<Worker>());
  for (const auto& worker : pool->workers_) worker->thread = std::thread([p = pool.get(), w = worker.get()] { p->work(*w); });
  return pool;
}

DecompilerPool::~DecompilerPool() {
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    closing_ = true;
    for (auto& queue : queues_) queue.clear();
    for (const auto& worker : workers_) {
      if (worker->decompiler != nullptr) worker->decompiler->stop();
    }
  }
  wake_.notify_all();
  shared_read_.notify_all();
  for (const auto& worker : workers_) worker->thread.join();
}

std::uint64_t DecompilerPool::submit(const program::Function& function, Priority priority, Done done, std::shared_ptr<const DecompileSetup> setup) {
  return enqueue({0, &function, priority, std::move(done), std::move(setup), {}});
}

std::uint64_t DecompilerPool::submit_task(const program::Function& function, Priority priority, Task task, Done done) {
  return enqueue({0, &function, priority, std::move(done), nullptr, std::move(task)});
}

std::uint64_t DecompilerPool::enqueue(Job job) {
  std::uint64_t ticket = 0;
  const Priority priority = job.priority;
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    ticket = next_ticket_++;
    job.ticket = ticket;
    queues_[static_cast<int>(priority)].push_back(std::move(job));
    if (priority == Priority::Interactive) make_room();
  }
  // Not every worker can take it, so waking just one could wake the wrong one.
  wake_.notify_all();
  return ticket;
}

void DecompilerPool::make_room() {
  // What's asked for now doesn't wait behind what can be done later.
  if (std::ranges::any_of(workers_, [](const auto& w) { return !w->running; })) return;
  Worker* victim = nullptr;
  for (const auto& w : workers_) {
    if (w->running->priority != Priority::Interactive && !w->taken_over && (victim == nullptr || w->running->priority > victim->running->priority)) victim = w.get();
  }
  if (victim != nullptr && victim->decompiler != nullptr) {
    victim->taken_over = true;
    victim->decompiler->stop();
  }
}

std::optional<DecompilerPool::Job> DecompilerPool::take_queued(std::uint64_t ticket) {
  for (auto& queue : queues_) {
    auto it = std::ranges::find(queue, ticket, &Job::ticket);
    if (it == queue.end()) continue;
    Job job = std::move(*it);
    queue.erase(it);
    return job;
  }
  return std::nullopt;
}

namespace {

void report_stopped(const program::Function& function, const DecompilerPool::Done& done) {
  if (!done) return;
  Decompiled stopped;
  stopped.status = Decompiled::Status::Stopped;
  done(function, std::move(stopped));
}

}  // namespace

void DecompilerPool::cancel(std::uint64_t ticket) {
  std::optional<Job> queued;
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    queued = take_queued(ticket);
    if (!queued) {
      for (const auto& w : workers_) {
        if (!w->running || w->running->ticket != ticket) continue;
        w->canceled = true;  // looked at before and after a process is opened for it
        if (w->decompiler != nullptr) w->decompiler->stop();
      }
    }
    idle_.notify_all();
  }
  if (queued) report_stopped(*queued->function, queued->done);
}

bool DecompilerPool::cancel_queued(std::uint64_t ticket) {
  std::optional<Job> queued;
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    queued = take_queued(ticket);
    idle_.notify_all();
  }
  if (!queued) return false;
  report_stopped(*queued->function, queued->done);
  return true;
}

void DecompilerPool::reprioritize(std::uint64_t ticket, Priority priority) {
  bool moved = false;
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (std::optional<Job> job = take_queued(ticket)) {
      job->priority = priority;
      queues_[static_cast<int>(priority)].push_back(std::move(*job));
      if (priority == Priority::Interactive) make_room();
      moved = true;
    } else {
      for (const auto& w : workers_) {
        if (w->running && w->running->ticket == ticket) w->running->priority = priority;
      }
    }
  }
  if (moved) wake_.notify_all();
}

std::vector<std::uint64_t> DecompilerPool::quiesce() {
  std::vector<std::uint64_t> stopped;
  std::vector<Job> dropped;
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    for (auto& queue : queues_) {
      for (Job& job : queue) {
        stopped.push_back(job.ticket);
        dropped.push_back(std::move(job));
      }
      queue.clear();
    }
    for (const auto& w : workers_) {
      if (!w->running) continue;
      stopped.push_back(w->running->ticket);
      w->canceled = true;
      if (w->decompiler != nullptr) w->decompiler->stop();
    }
  }
  for (const Job& job : dropped) report_stopped(*job.function, job.done);
  std::unique_lock<std::mutex> lock(mutex_);
  idle_.wait(lock, [&] { return std::ranges::none_of(workers_, [](const auto& w) { return w->running.has_value(); }); });
  return stopped;
}

void DecompilerPool::follow(const std::vector<std::shared_ptr<const db::Changes>>& changes) {
  const std::lock_guard<std::mutex> lock(mutex_);
  shared_.reset();  // read again by the next work that needs it
  ++shared_generation_;
  for (const auto& w : workers_) {
    // One that hasn't opened yet opens with what's shared then.
    if (w->decompiler == nullptr) continue;
    w->unfollowed.insert(w->unfollowed.end(), changes.begin(), changes.end());
  }
}

std::shared_ptr<const DecompilerShared> DecompilerPool::shared() const {
  const std::lock_guard<std::mutex> lock(mutex_);
  return shared_;
}

std::shared_ptr<const DecompilerShared> DecompilerPool::current_shared(Error& error) {
  std::unique_lock<std::mutex> lock(mutex_);
  for (;;) {
    if (shared_ != nullptr) return shared_;
    if (closing_) {
      error = Error{Errc::Canceled, "the decompilers are closing"};
      return nullptr;
    }
    if (sharing_) {
      shared_read_.wait(lock);
      continue;
    }
    // Under no lock: this reads the whole program, which doesn't change while work runs.
    sharing_ = true;
    const std::uint64_t generation = shared_generation_;
    lock.unlock();
    auto made = Decompiler::share(model_);
    lock.lock();
    sharing_ = false;
    shared_read_.notify_all();
    if (closing_) {
      error = Error{Errc::Canceled, "the decompilers are closing"};
      return nullptr;
    }
    if (!made) {
      error = made.error();
      return nullptr;
    }
    if (generation == shared_generation_) shared_ = std::move(*made);  // else the program changed meanwhile: again
  }
}

void DecompilerPool::use_cache(const std::string& key) {
  const std::lock_guard<std::mutex> lock(mutex_);
  options_.cache_key = key;
  cache_ = key.empty() || options_.cache_limit == 0 ? nullptr : std::make_shared<DecompileCache>(options_.cache_dir, key, options_.cache_limit);
}

std::filesystem::path DecompilerPool::cache_directory() const {
  const std::lock_guard<std::mutex> lock(mutex_);
  return cache_ != nullptr ? cache_->directory() : std::filesystem::path();
}

int DecompilerPool::processes_started() const {
  const std::lock_guard<std::mutex> lock(mutex_);
  int started = retired_starts_;
  for (const auto& w : workers_) started += w->decompiler != nullptr ? w->decompiler->starts() : 0;
  return started;
}

bool DecompilerPool::idle() const {
  const std::lock_guard<std::mutex> lock(mutex_);
  return std::ranges::all_of(queues_, [](const auto& q) { return q.empty(); }) && std::ranges::none_of(workers_, [](const auto& w) { return w->running.has_value(); });
}

void DecompilerPool::wait() {
  std::unique_lock<std::mutex> lock(mutex_);
  idle_.wait(lock, [&] {
    return std::ranges::all_of(queues_, [](const auto& q) { return q.empty(); }) && std::ranges::none_of(workers_, [](const auto& w) { return w->running.has_value(); });
  });
}

bool DecompilerPool::pop(Job& job) {
  // Work for later leaves a process free for what's asked for now, if wanted, unless there's
  // only one.
  const auto busy = static_cast<std::size_t>(std::ranges::count_if(workers_, [](const auto& w) { return w->running.has_value(); }));
  const bool last_free = options_.keep_one_free && workers_.size() > 1 && busy + 1 >= workers_.size();
  for (int priority = 0; priority < 3; ++priority) {
    auto& queue = queues_[priority];
    if (queue.empty()) continue;
    if (priority != static_cast<int>(Priority::Interactive) && last_free) return false;
    job = std::move(queue.front());
    queue.pop_front();
    return true;
  }
  return false;
}

bool DecompilerPool::may_take(const Worker& worker, std::chrono::steady_clock::time_point now) const {
  // A process that's running takes work before one is started: that costs more than the wait.
  if (!worker.live && std::ranges::any_of(workers_, [&](const auto& w) { return w.get() != &worker && w->live && !w->running; })) return false;
  if (worker.decompiler != nullptr || !queues_[static_cast<int>(Priority::Interactive)].empty()) return true;
  return !starting_ && (!started_ || now >= next_start_);
}

void DecompilerPool::work(Worker& worker) {
  Decompiler::Options opened;
  opened.binary = options_.binary;
  opened.confinement = confinement_ ? &*confinement_ : nullptr;
  opened.max_output = options_.max_output;
  opened.syntax_tree = options_.syntax_tree;
  opened.options = options_.options;
  opened.hold_pcode = options_.hold_pcode;
  for (;;) {
    Job job;
    std::shared_ptr<DecompileCache> cache;
    {
      std::unique_lock<std::mutex> lock(mutex_);
      for (;;) {
        if (closing_) return;
        if (may_take(worker, std::chrono::steady_clock::now()) && pop(job)) break;
        if (started_ && !starting_ && std::ranges::any_of(queues_, [](const auto& q) { return !q.empty(); })) {
          wake_.wait_until(lock, next_start_);
        } else {
          wake_.wait(lock);
        }
      }
      worker.running = Job{job.ticket, job.function, job.priority, {}};
      worker.taken_over = false;
      worker.canceled = false;
      starting_ = starting_ || worker.decompiler == nullptr;
      cache = cache_;
    }
    Result<Decompiled> result = fail(Errc::Internal, "not decompiled");
    std::optional<Decompiled> cached;
    const std::string variant = job.setup != nullptr ? job.setup->fingerprint() : std::string();
    const bool dumping = job.setup != nullptr && job.setup->debug_dump;
    // A result kept from before needs nothing read from the program.
    if (cache != nullptr && !dumping && !job.task) cached = cache->find(job.function->entry, variant);
    std::shared_ptr<const DecompilerShared> shared;
    if (!cached) {
      Error why{Errc::Internal, "not decompiled"};
      shared = current_shared(why);
      if (shared == nullptr) result = std::unexpected(why);
    }
    if (!cached && shared != nullptr && worker.canceled) {
      // Stopped while what's shared was read: no process is started for it.
      Decompiled stopped;
      stopped.status = Decompiled::Status::Stopped;
      result = std::move(stopped);
      shared.reset();
    }
    // What the program changed by since its last work, taken in on this thread.
    if (shared != nullptr && worker.decompiler != nullptr && worker.has != shared) {
      std::vector<std::shared_ptr<const db::Changes>> unfollowed;
      {
        const std::lock_guard<std::mutex> lock(mutex_);
        unfollowed = std::move(worker.unfollowed);
        worker.unfollowed.clear();
      }
      if (auto followed = worker.decompiler->follow(unfollowed, shared); followed) {
        worker.has = shared;
      } else {
        const std::lock_guard<std::mutex> lock(mutex_);
        retired_starts_ += worker.decompiler->starts();
        worker.decompiler.reset();  // opened again, as the program is now
        worker.has.reset();
        starting_ = true;
      }
    }
    const bool opens = worker.decompiler == nullptr;
    if (cached) {
      result = std::move(*cached);
    } else if (shared != nullptr && worker.decompiler == nullptr) {
      // Under no lock: this reads the program's instructions.
      const auto began = std::chrono::steady_clock::now();
      auto opening = Decompiler::open(model_, opened, shared);
      if (opening) {
        const std::lock_guard<std::mutex> lock(mutex_);
        worker.decompiler = std::move(*opening);
        worker.has = shared;
        worker.unfollowed.clear();  // it read the program as it is now
        if (options_.trace) worker.decompiler->set_trace(options_.trace);
        const auto now = std::chrono::steady_clock::now();
        next_start_ = now + (now - began);
        started_ = true;
      } else {
        result = std::unexpected(opening.error());
      }
    }
    if (!result && worker.decompiler != nullptr && worker.canceled) {
      Decompiled stopped;  // canceled while its process opened
      stopped.status = Decompiled::Status::Stopped;
      result = std::move(stopped);
    }
    if (!result && worker.decompiler != nullptr) {
      const auto timeout = job.setup != nullptr && job.setup->timeout ? *job.setup->timeout : options_.timeout;
      if (job.task) {
        result = job.task(*worker.decompiler, timeout);
      } else if (dumping) {
        auto dump = worker.decompiler->debug_dump(*job.function, timeout);
        if (dump) {
          Decompiled done;
          done.output = std::move(*dump);
          result = std::move(done);
        } else {
          result = std::unexpected(dump.error());
        }
      } else {
        result = worker.decompiler->decompile(*job.function, timeout, job.setup.get());
        if (cache != nullptr && result && result->status == Decompiled::Status::Ok) cache->store(job.function->entry, *result, variant);
      }
    }
    bool again = false;
    if (opens) {
      {
        const std::lock_guard<std::mutex> lock(mutex_);
        starting_ = false;
      }
      wake_.notify_all();
    }
    {
      const std::lock_guard<std::mutex> lock(mutex_);
      const bool stopped = result && result->status == Decompiled::Status::Stopped;
      again = stopped && worker.taken_over && !closing_ && !worker.canceled;
      if (again) {
        job.priority = worker.running->priority;  // as it's wanted now
        queues_[static_cast<int>(job.priority)].push_front(job);
      }
    }
    if (again) {
      wake_.notify_all();
    } else if (!closing_ && job.done) {
      job.done(*job.function, std::move(result));
    }
    const bool live = worker.decompiler != nullptr && worker.decompiler->alive();
    {
      const std::lock_guard<std::mutex> lock(mutex_);
      worker.running.reset();
      worker.live = live;
    }
    // A worker held back for this one, or for a process free, may go now.
    wake_.notify_all();
    idle_.notify_all();
  }
}

}  // namespace geryon::decomp
