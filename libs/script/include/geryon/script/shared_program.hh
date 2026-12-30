#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/settings/store.hh"
#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"

namespace geryon::db {
class Database;
struct Changes;
}  // namespace geryon::db

namespace geryon::analysis {
class Manager;
}  // namespace geryon::analysis

namespace geryon::project {
struct UserData;
}  // namespace geryon::project

namespace geryon::script {

namespace detail {
struct Inbox;
struct ProgramView;
}  // namespace detail

/// What the application answers (as Errc::Locked) to a request whose `basis` its program has
/// moved on from: the script makes it again of the program as it is.
inline constexpr std::string_view kMovedOn = "the program has changed since the change was worked out";

/// A program the application has open, as scripts see it (`gy.program`). Scripts read a view of
/// their own, on their own thread, as an analysis run does: the application says where
/// the program's database is and tells this of every change its own view takes, and the script's
/// view takes them at its next step. So a script never reads what the application is in the
/// middle of changing, and never keeps it waiting.
class SharedProgram {
 public:
  /// What a script asks of the application's program.
  struct Request {
    /// Apply makes changes: at once, or while the application analyzes the program, when
    /// analysis is next between two of its steps. Save, Undo and Redo are the application's own;
    /// Undo and Redo give whether there was a step. State gives {"can_undo", "can_redo",
    /// "modified", "analyzing"}. Analyze starts the application's analysis of the program and is
    /// answered when that's over: {"completed" (false if it was stopped), "messages", "times"
    /// (each task's milliseconds)}. A script that stops waiting for it leaves it running.
    enum class Kind { Apply, Save, Undo, Redo, State, Analyze } kind = Kind::Apply;
    /// Apply: the changes, in order.
    changeset::ChangeSet changes;
    /// Apply: the step of undo's name.
    std::string name;
    /// Apply: the run that asks. A run's writes join one step, until something else changes the
    /// program in between.
    std::uint64_t run = 0;
    /// Apply: a block's changes: a step of their own, all of them or none.
    bool atomic = false;
    /// Analyze: what's asked of the analyzers by name, over the program's own options.
    std::map<std::string, bool> analyzers;
    /// Analyze: run first, in place of the analysis of everything, then what it scheduled; the
    /// program isn't marked analyzed (Load PDB's worker).
    std::function<Result<void>(analysis::Manager&)> worker;
    /// Apply: the commit the changes were worked out against, where they hold only for it (a
    /// decompiler op brings the decompile it works from, made of the script's view of that
    /// commit). The application refuses with kMovedOn if its program is at another by then.
    std::shared_ptr<const void> basis;
    /// Whoever takes the request up claims it first (0 to 1), when it is about to do it; a
    /// script that stops waiting gives it up (0 to 2), and then it isn't to be done.
    std::shared_ptr<std::atomic<int>> claim = std::make_shared<std::atomic<int>>(0);
  };
  using Done = std::function<void(Result<changeset::Value>)>;

  struct Source {
    std::string name;                ///< the program's file name in its project
    std::string path;                ///< "/folder/name"
    std::filesystem::path item_dir;  ///< its database's directory
    /// The commit the application's view is at, where that's ahead of what the directory holds
    /// (edits not saved yet).
    std::shared_ptr<const db::Database> snapshot;
    /// Why the program can't be changed, if it can't: scripts' writes say so.
    std::string read_only_reason;
    /// Where the program's settings resolve in the application's store: its project's
    /// and its own scope, which its functions' are named from. Empty: the user's alone.
    settings::Context settings{};
    /// What a script asks the application to do to the program, on whatever thread the
    /// application does such things. `done` is called once, from any thread, with what a single
    /// item made (null for the rest) or why it couldn't be done; it needn't be called at all if
    /// the program closes first. None: scripts can only read it.
    std::function<void(Request, Done)> act = {};
    /// Where its source files are read from: its window state (Geryon's own transforms,
    /// as the window keeps them) and Ghidra's per-user data, read when it opened.
    std::filesystem::path ui_state_file = {};
    std::shared_ptr<const project::UserData> ghidra_user_data = {};
  };
  [[nodiscard]] static std::shared_ptr<SharedProgram> make(Source source);
  ~SharedProgram();

  /// The application's view took these changes, which `snapshot` holds. From any thread.
  void changed(std::shared_ptr<const db::Database> snapshot, const db::Changes& changes);
  /// The application closed the program: what scripts hold of it says so from now on.
  void close();

  /// The script's view, made when first asked for; for the runtime's own use, on the thread that
  /// runs Python.
  [[nodiscard]] std::shared_ptr<detail::ProgramView> view();
  /// What it was made with, for the view's writes.
  [[nodiscard]] const Source& source() const { return source_; }

 private:
  explicit SharedProgram(Source source);
  Source source_;
  std::shared_ptr<detail::Inbox> inbox_;
  std::shared_ptr<detail::ProgramView> view_;
  std::string failed_;  ///< why the view couldn't be made, to say again
};

/// The application's state of the moment (`gy.program`, `gy.here`, `gy.selection`): asked for
/// from the thread that runs Python, without Python's lock, and answered however the application
/// reaches its own state, all of it at one moment.
struct Ambient {
  /// An address of the program in front, by its space's name.
  struct Place {
    std::string space;
    std::uint64_t offset = 0;
  };
  struct State {
    std::shared_ptr<SharedProgram> program;               ///< the program in front, or none
    std::optional<Place> here;                             ///< where the cursor is in it
    std::vector<std::pair<Place, Place>> selection;        ///< what's selected in it: first and last of each range
    std::vector<std::pair<Place, Place>> highlight;        ///< its Program Highlight, likewise
  };
  std::function<State()> state;  ///< none where there's no such state (the command line)
  /// One of the application's open programs by its path in the project (another than the one in
  /// front: a comparison's other side), or none; it opens none that isn't open.
  std::function<std::shared_ptr<SharedProgram>(const std::string& path)> program_at;
};

}  // namespace geryon::script
