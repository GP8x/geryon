#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <thread>
#include <vector>

#include "geryon/base/confine.hh"
#include "geryon/base/error.hh"
#include "geryon/decomp/cache.hh"
#include "geryon/decomp/decompiler.hh"

namespace geryon::decomp {

/// A program's decompiler processes, each with its own thread, started when first wanted and
/// again after a crash, and confined. Work goes by priority: what's asked for now takes a process
/// from anything lower, which is put back and done again later. A process that's running takes
/// work before one is started.
class DecompilerPool {
 public:
  enum class Priority { Interactive, Prefetch, Batch };
  struct Options {
    std::filesystem::path binary;
    int processes = 0;  ///< 0: one fewer than the CPUs this process may run on (usable_cpus())
    std::chrono::milliseconds timeout{std::chrono::seconds(30)};
    std::size_t max_output = 50 * 1024 * 1024;
    std::uint64_t memory_limit = 0;  ///< of each process's address space, in bytes
    bool confine = true;
    bool syntax_tree = true;  ///< outputs hold it, for what follows the C back to addresses
    std::vector<DecompileOption> options;
    /// Each instruction's p-code kept for the next decompile that asks (bounded): for a caller that
    /// decompiles the same functions again and again.
    bool hold_pcode = false;
    /// Whose results to keep, if any, and how much the cache directory may hold.
    std::filesystem::path cache_dir;
    std::string cache_key;
    std::uint64_t cache_limit = 0;
    /// Told of each query, from any thread.
    std::function<void(std::string_view)> trace;
    /// Work for later never takes the last free process, which is kept for what's asked for now:
    /// a view's pool. Off, everything queued goes to every process.
    bool keep_one_free = false;
  };
  /// Called on one of the pool's threads. Stopped work isn't reported unless it was canceled.
  using Done = std::function<void(const program::Function&, Result<Decompiled>)>;

  /// `model` must outlive the pool, and every function given to it must belong to the model.
  [[nodiscard]] static Result<std::unique_ptr<DecompilerPool>> open(const listing::ListingModel& model, Options options);
  ~DecompilerPool();
  DecompilerPool(const DecompilerPool&) = delete;
  DecompilerPool& operator=(const DecompilerPool&) = delete;

  /// Queues a function; the ticket can cancel it. `setup`, if any, replaces the pool's options
  /// for this function: whichever process takes it is told.
  std::uint64_t submit(const program::Function& function, Priority priority, Done done, std::shared_ptr<const DecompileSetup> setup = nullptr);
  /// Something else a process does for a function (Decompiler::structure_graph), queued and
  /// canceled as a decompile is, never cached; given the pool's timeout.
  using Task = std::function<Result<Decompiled>(Decompiler&, std::chrono::milliseconds)>;
  std::uint64_t submit_task(const program::Function& function, Priority priority, Task task, Done done);
  /// Takes it off the queue or stops its process. Its Done still says so, with status Stopped.
  void cancel(std::uint64_t ticket);
  /// Takes it off the queue if it hasn't started (its Done says Stopped); what's running goes
  /// on. Whether it was queued.
  bool cancel_queued(std::uint64_t ticket);
  /// Work queued or running is now wanted at `priority`: queued, it moves to that queue; running,
  /// it's weighed as that when something wanted now needs a process.
  void reprioritize(std::uint64_t ticket, Priority priority);
  /// Before the program changes: what's queued is dropped and what's running is stopped, each
  /// reported as canceled work is; returns once nothing runs, with their tickets. The processes
  /// stay, to follow() the change.
  std::vector<std::uint64_t> quiesce();
  /// The program changed by these (in order) while nothing ran: what its decompilers share is
  /// read again, on a worker, before the next work that needs it, and each process's decompiler
  /// takes the changes in before its next work; its process is kept unless what registered the
  /// program changed.
  void follow(const std::vector<std::shared_ptr<const db::Changes>>& changes);
  /// Keeps results under this key from now, none if it's empty.
  void use_cache(const std::string& key);
  /// The directory the results are kept in, if any.
  [[nodiscard]] std::filesystem::path cache_directory() const;
  /// The decompiler processes started so far.
  [[nodiscard]] int processes_started() const;
  /// Until nothing is queued or running.
  void wait();
  /// Nothing is queued or running.
  [[nodiscard]] bool idle() const;
  [[nodiscard]] int processes() const { return static_cast<int>(workers_.size()); }
  /// What it was opened with: what a decompile is asked unless its setup says otherwise.
  [[nodiscard]] const Options& options() const { return options_; }
  /// What the program's decompilers share: read from the program by the first work that needs it
  /// (a result from the cache doesn't), and again after a change; none until then.
  [[nodiscard]] std::shared_ptr<const DecompilerShared> shared() const;

 private:
  struct Job {
    std::uint64_t ticket = 0;
    const program::Function* function = nullptr;
    Priority priority = Priority::Batch;
    Done done;
    std::shared_ptr<const DecompileSetup> setup = {};
    Task task = {};
  };
  struct Worker {
    std::thread thread;
    std::unique_ptr<Decompiler> decompiler;  ///< set and reset under mutex_
    std::optional<Job> running;     ///< under mutex_
    std::atomic<bool> taken_over = false;  ///< it's to go back on the queue
    std::atomic<bool> canceled = false;
    bool live = false;  ///< its process was running after its last work; under mutex_
    /// What its decompiler hasn't taken in yet; under mutex_.
    std::vector<std::shared_ptr<const db::Changes>> unfollowed;
    /// What its decompiler shares; on its own thread.
    std::shared_ptr<const DecompilerShared> has;
  };

  DecompilerPool(const listing::ListingModel& model, Options options);
  std::uint64_t enqueue(Job job);
  void work(Worker& worker);
  [[nodiscard]] bool pop(Job& job);
  /// Under mutex_: what's wanted now waits for no process, so the least wanted running work stops.
  void make_room();
  /// Under mutex_: the queued work's, taken off the queue.
  [[nodiscard]] std::optional<Job> take_queued(std::uint64_t ticket);
  /// Under mutex_. Whether the worker can take what's queued, and otherwise when to look again.
  [[nodiscard]] bool may_take(const Worker& worker, std::chrono::steady_clock::time_point now) const;
  /// What's shared as the program is now: read on this worker's thread if no one has since the
  /// last change, else waited for if another worker is reading it. None if it couldn't be read
  /// (`error` says why).
  [[nodiscard]] std::shared_ptr<const DecompilerShared> current_shared(Error& error);

  const listing::ListingModel& model_;
  Options options_;
  std::optional<Confinement> confinement_;
  std::shared_ptr<const DecompilerShared> shared_;  ///< under mutex_; none until read, and after a change
  bool sharing_ = false;                            ///< a worker is reading it; under mutex_
  std::uint64_t shared_generation_ = 0;             ///< counts follow()s; under mutex_
  std::condition_variable shared_read_;
  std::shared_ptr<DecompileCache> cache_;  ///< under mutex_
  int retired_starts_ = 0;  ///< of decompilers since dropped
  std::vector<std::unique_ptr<Worker>> workers_;
  mutable std::mutex mutex_;
  std::condition_variable wake_, idle_;
  std::deque<Job> queues_[3];  ///< by priority
  std::uint64_t next_ticket_ = 1;
  bool closing_ = false;
  // A process is worth starting once the work has waited as long as starting one takes: that's
  // never much worse than knowing how long the work will take, which nobody does.
  bool starting_ = false;
  bool started_ = false;
  std::chrono::steady_clock::time_point next_start_;
};

}  // namespace geryon::decomp
