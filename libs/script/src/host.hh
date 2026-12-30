#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/program/data.hh"
#include "geryon/script/runtime.hh"
#include "geryon/script/shared_program.hh"
#include "geryon/settings/store.hh"

namespace geryon::ai {
class Service;
}
namespace geryon::listing {
class ListingModel;
}

namespace geryon::script::detail {

struct ProjectHandle;
struct ProgramView;

/// While one of these lives on a thread, the script's views aren't brought up to date there: an
/// API call is in the middle of something that can run Python (an object's own `address`, an
/// iterable given to it, a wait that looks for signals) and holds what it read of a view.
struct NoSync {
  NoSync() { ++depth(); }
  ~NoSync() { --depth(); }
  NoSync(const NoSync&) = delete;
  NoSync& operator=(const NoSync&) = delete;
  [[nodiscard]] static int& depth() {
    thread_local int count = 0;
    return count;
  }
};

/// What the API needs of the application around it: its settings, and from them the Ghidra
/// install whose languages programs are read with. One per process, as the interpreter is.
class Host {
 public:
  [[nodiscard]] static Host& get();

  /// The application's settings, from when the runtime starts until it stops.
  void set_store(const settings::Store* store);
  /// Where scripts declare settings of their own, or none.
  void set_declarable(settings::Store* store) {
    std::lock_guard lock(mutex_);
    declarable_ = store;
  }
  [[nodiscard]] settings::Store* declarable() const {
    std::lock_guard lock(mutex_);
    return declarable_;
  }
  [[nodiscard]] Result<const settings::Store*> store() const;

  /// The application's AI service, which gy.ai asks through; none outside the application.
  void set_ai_service(std::function<std::shared_ptr<ai::Service>()> service) {
    std::lock_guard lock(mutex_);
    ai_service_ = std::move(service);
  }
  [[nodiscard]] std::shared_ptr<ai::Service> ai_service() const {
    std::function<std::shared_ptr<ai::Service>()> service;
    {
      std::lock_guard lock(mutex_);
      service = ai_service_;
    }
    return service ? service() : nullptr;
  }

  /// The application's state of the moment, as the runtime was given it.
  void set_ambient(Ambient ambient) { ambient_ = std::move(ambient); }
  [[nodiscard]] const Ambient& ambient() const { return ambient_; }

  /// The Ghidra install in use, with what's read from it once.
  struct Ghidra {
    ghidra_env::Install install;
    lang::LanguageRegistry languages;
    program::GuidNames guids;
    const compat::Profile* profile = nullptr;
    std::filesystem::path decompiler;  ///< the install's `decompile`; empty if it has none
  };
  /// Found on first use and kept; an install that can't be used fails the same way each time.
  [[nodiscard]] Result<const Ghidra*> ghidra();
  /// The install's loader opinions, read on first use: which language a file's loader takes it
  /// for. What importing a file needs, and loading an external debug file as its program was.
  [[nodiscard]] Result<const lang::OpinionService*> opinions();

  /// A project a script opened. Those still open when the runtime stops are closed then, so a
  /// script that forgot one, or failed before closing it, leaves no lock behind.
  void track(const std::shared_ptr<ProjectHandle>& project);
  void close_projects();

  /// A view of a program the application shares. Its changes come to it between a script's
  /// steps: when a run or a console input starts, when `gy.program` is asked for, and, while
  /// Python code runs, at the next step after the application says something changed.
  void track_view(const std::shared_ptr<ProgramView>& view);
  /// The model of a program a script has open, by its path in the project ("/folder/name"), or its
  /// project's .gpr and its path ("<.gpr>::/folder/name"): what a ChangeSet item's `from` names (a
  /// function comparison's applies). None if none is open.
  [[nodiscard]] listing::ListingModel* model_of(std::string_view name);
  /// Brings the shared views up to date. With Python's lock held, and no NoSync alive.
  void sync_views();
  /// Asks Python to sync at its next step. From any thread.
  void schedule_sync();
  /// Whether there's an interpreter to ask: between the runtime's start and its stop.
  void set_running(bool running);

  /// A run: a script, or one input of the console. Its writes to a program are one step of undo,
  /// named for it. A run is on one thread, so the run is the thread's: a script beside
  /// the console is a run of its own, named, canceled and shown apart from it. A thread that is
  /// no run's (one a script started) is the "Python" run, numbered 0.
  struct Run {
    std::uint64_t id = 0;
    std::string label = "Python";
    RunControl* control = nullptr;       ///< what cancels it
    const RunContext* context = nullptr;  ///< where what it prints and shows goes; none: the runtime's
    /// A Python analyzer's run: the analysis's program, which is gy.program in it.
    std::shared_ptr<ProgramView> analysis;
    /// Its writes are an AI's from now on (gy.provenance.ai): the record, as JSON.
    std::optional<std::string> ai_record;
  };
  [[nodiscard]] static Run& current() {
    thread_local Run run;
    return run;
  }
  /// Makes a run this thread's, and gives back the one it was.
  Run start_run(std::string label, RunControl* control, const RunContext* context) {
    Run started{++runs_, std::move(label), control, context, nullptr, std::nullopt};
    return std::exchange(current(), std::move(started));
  }
  [[nodiscard]] std::uint64_t run() const { return current().id; }
  [[nodiscard]] const std::string& run_label() const { return current().label; }

  /// What the console calls when it takes an input to run, just before it runs it.
  void set_console_accepted(std::function<void()> accepted) { console_accepted_ = std::move(accepted); }
  void console_accepted() const {
    if (console_accepted_) console_accepted_();
  }

  /// The runtime was asked to cancel this thread's run: what waits in native code looks at this,
  /// since Python's own interrupt only reaches Python code.
  [[nodiscard]] bool cancel_requested() const {
    const RunControl* control = current().control;
    return control != nullptr && control->canceled();
  }

 private:
  mutable std::mutex mutex_;
  const settings::Store* store_ = nullptr;
  settings::Store* declarable_ = nullptr;
  Ambient ambient_;  ///< set before any Python runs, and cleared once none can
  std::function<std::shared_ptr<ai::Service>()> ai_service_;
  std::optional<Ghidra> ghidra_;
  std::optional<Error> ghidra_error_;
  std::optional<lang::OpinionService> opinions_;
  std::vector<std::weak_ptr<ProjectHandle>> projects_;
  std::atomic<std::uint64_t> runs_{0};  ///< the last run's number
  std::function<void()> console_accepted_;  ///< set around a console input, on the thread that runs it
  std::vector<std::weak_ptr<ProgramView>> views_;
  bool running_ = false;            ///< under mutex_
  std::atomic<bool> sync_scheduled_{false};
};

}  // namespace geryon::script::detail
