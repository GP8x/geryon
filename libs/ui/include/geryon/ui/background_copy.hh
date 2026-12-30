#pragma once

// Work over a copy of a program, in the background.
//
// A long task that reads a program (Organize, Match, Port, Program Diff, Export) runs on a thread
// of its own over a private copy: a second Program and ListingModel opened at the commit the
// document shows when the task is asked for, laid out as the window's listing is (its field options,
// formats, guesses, Processor Options). Edits go on meanwhile, even while the task waits its turn;
// the result is the program as it was when it was asked for. A copy costs about what opening the program does, so a program has one such task
// at a time: the others wait in the task list, Queued, and start in turn. A task over two programs
// waits for both.
//
// The task has a row in the workspace's task list ("copy:<id>" its origin) with Stop and what the
// body says of its progress. Its program closing, or the object it reports to going, stops it and
// waits for its thread; `done` isn't called then.
//
// Everything here is the window's thread's, but CopyWork and ProgramCopy, which are the body's.

#include <QString>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/ui_core/tasks.hh"

class QObject;

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class Program;
}

namespace geryon::ui {

class ProgramDocument;

namespace detail {
struct CopyAccess;
struct CopyRun;
struct CopyCommits;
}  // namespace detail

/// One program's copy, as the body has it on its thread. Its addresses are the copy's own: what
/// goes back to the window is translated first, while the copy is open.
class ProgramCopy {
 public:
  [[nodiscard]] program::Program& program() const { return *program_; }
  [[nodiscard]] listing::ListingModel& listing() const { return *listing_; }

  /// An address of the copy's as the document's program has it (the space of the same name);
  /// none where the document has no such space.
  [[nodiscard]] std::optional<program::Address> to_document(program::Address in_copy) const;
  /// Ranges in a space the document doesn't have are left out.
  [[nodiscard]] program::AddressSet to_document(const program::AddressSet& in_copy) const;
  /// In order; what doesn't translate is left out.
  [[nodiscard]] std::vector<program::Address> to_document(const std::vector<program::Address>& in_copy) const;

  /// The other way: what the task was given from the window (a selection, the cursor) as the
  /// copy has it.
  [[nodiscard]] std::optional<program::Address> from_document(program::Address in_document) const;
  [[nodiscard]] program::AddressSet from_document(const program::AddressSet& in_document) const;

 private:
  friend struct detail::CopyAccess;
  program::Program* program_ = nullptr;
  listing::ListingModel* listing_ = nullptr;
  /// Each space to the space of its name on the other side.
  std::map<const program::AddressSpace*, const program::AddressSpace*> to_document_, from_document_;
};

/// What a task's body is given on its thread: its copies, whether it's asked to stop, and where
/// to say how far it is.
class CopyWork {
 public:
  /// The copies, one per program the task was started over, in that order.
  [[nodiscard]] ProgramCopy& copy(std::size_t i = 0) const { return copies_->at(i); }
  [[nodiscard]] std::size_t copies() const { return copies_->size(); }

  /// True once the task is asked to stop (its Stop, its program closing, the object it reports to
  /// going). The body looks often and returns soon after; what it gives then is dropped.
  [[nodiscard]] bool stopped() const;
  /// The same flag, for what takes one.
  [[nodiscard]] const std::atomic<bool>& stop_flag() const;

  /// How far the whole is, `done` of `total` or a fraction from 0 to 1, and the line under the
  /// row's title (empty keeps the last). As often as the body likes: the row takes the latest.
  void progress(std::int64_t done, std::int64_t total, const std::string& status = {});
  void progress(double fraction, const std::string& status = {});
  /// The line under the row's title alone.
  void status(const std::string& line);

 private:
  friend struct detail::CopyAccess;
  CopyWork(detail::CopyRun& run, std::vector<ProgramCopy>& opened) : run_(&run), copies_(&opened) {}
  detail::CopyRun* run_;
  std::vector<ProgramCopy>* copies_;
};

/// Which state of their content a task's programs were in as its copies were taken, for asking
/// later whether a program has changed since. Cheap to keep and to copy.
class CopyBasis {
 public:
  CopyBasis() = default;
  explicit CopyBasis(std::shared_ptr<const detail::CopyCommits> taken) : taken_(std::move(taken)) {}
  /// Whether what the program (the i-th the task was over) holds has changed since its copy was
  /// taken (ProgramDocument::content_generation): an edit, an undo or redo, a script's or the AI's
  /// apply, analysis's work taken in. A Save isn't a change: it writes the same content. True for
  /// a program that's gone, and for a task that never ran. On the window's thread; cheap.
  [[nodiscard]] bool changed_since(std::size_t i = 0) const;

 private:
  std::shared_ptr<const detail::CopyCommits> taken_;
};

/// What a task came to, for its `done` on the window's thread.
template <class R>
struct CopyDone {
  /// What the body gave, or why there's nothing: a copy couldn't be opened, the body failed, or
  /// (Errc::Canceled) the task was stopped.
  Result<R> result;
  CopyBasis basis{};
  /// What the task's row says it came to, set by `done`; empty: Done, the error, or Stopped.
  QString said{};
  /// The row says it failed though the body gave a result: what `done` did with it didn't work.
  bool failed = false;

  /// Whether the program (the i-th) has changed since its copy was taken: a result that changes
  /// the program applies only if not.
  [[nodiscard]] bool changed_since(std::size_t i = 0) const { return basis.changed_since(i); }
};

/// A task over copies of one program, or two (a diff, a match).
template <class R>
struct CopyTask {
  /// Loaded. Not held: one closing stops the task.
  std::vector<ProgramDocument*> programs{};
  QString title{};  ///< the row's: "Organizing heap_lists by Dominance"
  TaskKind kind = TaskKind::Other;
  /// What `done` works on (a tab, a panel): `done` is called only while it lives, and its going
  /// stops the task. None: the programs are all it needs.
  QObject* context = nullptr;
  /// On a thread of its own, its copies open. It captures plain data only (never a document or a
  /// widget), never waits for the window's thread, and translates what it gives back
  /// (ProgramCopy::to_document) before it returns: the copies close as it does.
  std::function<Result<R>(CopyWork&)> body{};
  /// On the window's thread, once the body is over, or once the task is stopped (for one that was
  /// queued, without running). Not called if a program or the context went first. The programs
  /// are free for the next task once it returns.
  std::function<void(CopyDone<R>&)> done{};
  /// The row's button once it's done ("Show in Folder"), and what it does; none by default.
  QString action{};
  std::function<void()> act{};
  /// No row in the task list: for work the view shows in place, such as a result kept current
  /// after each edit. It still waits its turn, and stops as any other.
  bool quiet = false;
};

using CopyTaskId = std::uint64_t;

namespace detail {

/// What CopyTask<R> becomes, its result held without its type.
struct ErasedDone {
  Result<std::shared_ptr<void>> result;
  std::shared_ptr<const CopyCommits> basis;
  QString said;
  bool failed = false;
};
struct ErasedTask {
  std::vector<ProgramDocument*> programs;
  QString title;
  TaskKind kind = TaskKind::Other;
  QObject* context = nullptr;
  std::function<Result<std::shared_ptr<void>>(CopyWork&)> body;
  std::function<void(ErasedDone&)> done;
  QString action;
  std::function<void()> act;
  bool quiet = false;
};
CopyTaskId start_copy_task(ErasedTask task);

}  // namespace detail

/// Starts `task`: now if its programs are free, else Queued until they are (in the order asked).
/// Its id, or 0 if a program isn't loaded (nothing runs then, and `done` isn't called).
template <class R>
CopyTaskId start_copy_task(CopyTask<R> task) {
  detail::ErasedTask erased;
  erased.programs = std::move(task.programs);
  erased.title = std::move(task.title);
  erased.kind = task.kind;
  erased.context = task.context;
  erased.action = std::move(task.action);
  erased.act = std::move(task.act);
  erased.quiet = task.quiet;
  if (task.body) {
    erased.body = [body = std::move(task.body)](CopyWork& work) -> Result<std::shared_ptr<void>> {
      auto r = body(work);
      if (!r) return std::unexpected(r.error());
      if constexpr (std::is_void_v<R>) {
        return std::shared_ptr<void>();
      } else {
        return std::shared_ptr<void>(std::make_shared<R>(std::move(*r)));
      }
    };
  }
  if (task.done) {
    erased.done = [done = std::move(task.done)](detail::ErasedDone& over) {
      const auto typed_result = [&over]() -> Result<R> {
        if (!over.result) return std::unexpected(over.result.error());
        if constexpr (std::is_void_v<R>) {
          return {};
        } else {
          return std::move(*std::static_pointer_cast<R>(*over.result));
        }
      };
      CopyDone<R> typed{typed_result(), CopyBasis(over.basis)};
      done(typed);
      over.said = std::move(typed.said);
      over.failed = typed.failed;
    };
  }
  return detail::start_copy_task(std::move(erased));
}

/// Asks a task to stop, as its row's Stop does: a running one's body sees stopped(), a queued one
/// is taken out of the list without running. `done` hears Errc::Canceled either way.
void stop_copy_task(CopyTaskId id);

/// Queued or Running; none once it's over (its `done` called) or gone, or for an id never given.
[[nodiscard]] std::optional<TaskState> copy_task_state(CopyTaskId id);

/// Stops the tasks over `document` and waits for their threads, queued ones dropped; nothing is
/// called back. The document calls this as it goes, before anything of it does.
void stop_copy_tasks(const ProgramDocument& document);

}  // namespace geryon::ui
