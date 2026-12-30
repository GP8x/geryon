// Work over a copy of a program in the background: the copy is the program as it was when the
// task started, the result comes back on the window's thread, one task runs per program while
// the others wait in the task list, Stop and closing the program end it, and what it found
// translates back to the program's own addresses.
#include <doctest/doctest.h>

#include <QCoreApplication>
#include <QObject>
#include <QPointer>
#include <QThread>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "geryon/db/database.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/tasks.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::wait_until;

namespace {

/// A copy of a corpus project in `into`: its .gpr, or empty without the corpus or a Ghidra to read
/// its languages from.
std::filesystem::path copy_project(const std::string& stem, const std::filesystem::path& into) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return {};
  std::filesystem::copy(projects / (stem + ".gpr"), into / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), into / (stem + ".rep"), std::filesystem::copy_options::recursive);
  return into / (stem + ".gpr");
}

/// Opens a program of the window's project and waits until its tab shows it.
std::shared_ptr<ui::ProgramDocument> open_program(Gui& gui, const QString& path) {
  gui.window->open_program(path);
  const auto shown = [&] {
    const ui::ProgramTab* tab = gui.window->workspace().find_tab(path);
    return tab != nullptr && tab->document() != nullptr && tab->document()->loaded() && tab->view() != nullptr;
  };
  REQUIRE(wait_until(shown));
  return gui.window->workspace().find_tab(path)->document();
}

/// A named function of the program's own: not an external or a thunk.
const program::Function* some_function(const ui::ProgramDocument& doc) {
  for (const program::Function& f : doc.listing().functions().all()) {
    if (!f.external && !f.thunked && f.symbol != nullptr && doc.listing().containing(f.entry)) return &f;
  }
  return nullptr;
}

/// A pre comment, as one step of undo.
void comment(ui::ProgramDocument& doc, program::Address at, const std::string& text) {
  REQUIRE(doc.edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(at, edit::CommentKind::Pre, text); }));
}

std::optional<std::string> pre_comment(const listing::ListingModel& listing, program::Address at) {
  return listing.comment_at(at, static_cast<int>(edit::CommentKind::Pre));
}

/// A task's row in the workspace's task list, or null.
const ui::Task* row_of(const Gui& gui, ui::CopyTaskId id) { return gui.window->workspace().tasks().from("copy:" + std::to_string(id)); }

/// On a task's thread: waits for `flag`, for a minute at most, or until the task is asked to stop.
void wait_for(const std::atomic<bool>& flag, const ui::CopyWork& work) {
  using namespace std::chrono_literals;
  for (int i = 0; i < 12000 && !flag && !work.stopped(); ++i) std::this_thread::sleep_for(5ms);
}

/// On a task's thread: waits until the task is asked to stop, for a minute at most.
void wait_for_stop(const ui::CopyWork& work) {
  using namespace std::chrono_literals;
  for (int i = 0; i < 12000 && !work.stopped(); ++i) std::this_thread::sleep_for(5ms);
}

const std::string kStem = "programs-xtensa-elf-4fd76447";
QString program_path(const char* which) { return QString::fromStdString("/" + kStem + "/" + which + "/strings.o"); }

}  // namespace

TEST_CASE("A task over a copy sees the program as it was when it started, and its result lands on the window's thread" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, program_path("O2g"));
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  comment(*doc, at, "before the task");

  std::atomic<bool> started = false, edited = false;
  std::optional<Result<std::string>> seen;
  bool on_window_thread = false, changed = false;
  // Declared after what the task reads, so it goes first: the task is stopped and waited for.
  QObject context;
  const ui::CopyTaskId id = ui::start_copy_task<std::string>({
      .programs = {doc.get()},
      .title = QStringLiteral("Reading strings.o"),
      .context = &context,
      .body = [&](ui::CopyWork& work) -> Result<std::string> {
        started = true;
        wait_for(edited, work);
        const auto here = work.copy().from_document(at);
        if (!here) return fail(Errc::NotFound, "the copy has no such address");
        return pre_comment(work.copy().listing(), *here).value_or("");
      },
      .done =
          [&](ui::CopyDone<std::string>& done) {
            on_window_thread = QThread::currentThread() == QCoreApplication::instance()->thread();
            changed = done.changed_since();
            seen = std::move(done.result);
          },
  });
  REQUIRE(id != 0);
  REQUIRE(wait_until([&] { return started.load(); }, 60000));
  CHECK(ui::copy_task_state(id) == ui::TaskState::Running);
  // An edit while it runs: the program has it, the copy doesn't.
  comment(*doc, at, "made while it ran");
  edited = true;
  REQUIRE(wait_until([&] { return seen.has_value(); }, 60000));
  CHECK(on_window_thread);
  REQUIRE(seen->has_value());
  CHECK(**seen == "before the task");
  CHECK(pre_comment(doc->listing(), at) == std::optional<std::string>("made while it ran"));
  CHECK(changed);
  CHECK_FALSE(ui::copy_task_state(id).has_value());
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  CHECK(row->state == ui::TaskState::Succeeded);
  CHECK(row->title == "Reading strings.o");
}

TEST_CASE("A task that waits its turn still has the program as it was when it was asked for" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, program_path("O2g"));
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  comment(*doc, at, "when it was asked for");

  std::atomic<bool> first_started = false, go = false;
  std::optional<Result<std::string>> seen;
  QObject context;
  const ui::CopyTaskId first = ui::start_copy_task<void>({
      .programs = {doc.get()},
      .title = QStringLiteral("Holding strings.o"),
      .context = &context,
      .body = [&](ui::CopyWork& work) -> Result<void> {
        first_started = true;
        wait_for(go, work);
        return {};
      },
  });
  REQUIRE(first != 0);
  REQUIRE(wait_until([&] { return first_started.load(); }, 60000));
  const ui::CopyTaskId second = ui::start_copy_task<std::string>({
      .programs = {doc.get()},
      .title = QStringLiteral("Reading strings.o"),
      .context = &context,
      .body = [&](ui::CopyWork& work) -> Result<std::string> {
        const auto here = work.copy().from_document(at);
        if (!here) return fail(Errc::NotFound, "the copy has no such address");
        return pre_comment(work.copy().listing(), *here).value_or("");
      },
      .done = [&](ui::CopyDone<std::string>& done) { seen = std::move(done.result); },
  });
  REQUIRE(second != 0);
  CHECK(ui::copy_task_state(second) == ui::TaskState::Queued);
  // Made while the second waits: it isn't in what the second reads.
  comment(*doc, at, "made while it waited");
  go = true;
  REQUIRE(wait_until([&] { return seen.has_value(); }, 60000));
  REQUIRE(seen->has_value());
  CHECK(**seen == "when it was asked for");
}

TEST_CASE("A second task over a program waits its turn in the task list, one over another program runs at once, and one over both waits for both" *
          doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O2g"));
  std::shared_ptr<ui::ProgramDocument> b = open_program(gui, program_path("O0g"));

  std::atomic<bool> first_running = false, release_first = false, first_over = false;
  std::atomic<bool> second_ran = false, second_after_first = false, other_ran = false, both_after_second = false;
  std::atomic<std::size_t> both_copies = 0;
  std::vector<std::string> landed;
  QObject context;
  const auto lands = [&](const char* name) { return [&landed, name](ui::CopyDone<int>&) { landed.emplace_back(name); }; };
  const ui::CopyTaskId first = ui::start_copy_task<int>({
      .programs = {a.get()},
      .title = QStringLiteral("First"),
      .context = &context,
      .body = [&](ui::CopyWork& work) -> Result<int> {
        first_running = true;
        wait_for(release_first, work);
        first_over = true;
        return 1;
      },
      .done = lands("first"),
  });
  const ui::CopyTaskId second = ui::start_copy_task<int>({
      .programs = {a.get()},
      .title = QStringLiteral("Second"),
      .context = &context,
      .body = [&](ui::CopyWork&) -> Result<int> {
        second_after_first = first_over.load();
        second_ran = true;
        return 2;
      },
      .done = lands("second"),
  });
  const ui::CopyTaskId other = ui::start_copy_task<int>({
      .programs = {b.get()},
      .title = QStringLiteral("Other"),
      .context = &context,
      .body = [&](ui::CopyWork&) -> Result<int> {
        other_ran = true;
        return 3;
      },
      .done = lands("other"),
  });
  const ui::CopyTaskId both = ui::start_copy_task<int>({
      .programs = {a.get(), b.get()},
      .title = QStringLiteral("Both"),
      .context = &context,
      .body = [&](ui::CopyWork& work) -> Result<int> {
        both_after_second = second_ran.load();
        both_copies = work.copies();
        return 4;
      },
      .done = lands("both"),
  });
  REQUIRE(first != 0);
  REQUIRE(second != 0);
  REQUIRE(other != 0);
  REQUIRE(both != 0);
  REQUIRE(wait_until([&] { return first_running.load(); }, 60000));
  // The other program's task doesn't wait for the first's.
  REQUIRE(wait_until([&] { return std::ranges::find(landed, "other") != landed.end(); }, 60000));
  CHECK(other_ran.load());
  CHECK_FALSE(second_ran.load());
  CHECK(ui::copy_task_state(first) == ui::TaskState::Running);
  CHECK(ui::copy_task_state(second) == ui::TaskState::Queued);
  CHECK(ui::copy_task_state(both) == ui::TaskState::Queued);
  const ui::Task* waiting = row_of(gui, second);
  REQUIRE(waiting != nullptr);
  CHECK(waiting->state == ui::TaskState::Queued);
  CHECK(waiting->can_cancel);
  // The first done, the rest go in the order they were asked.
  release_first = true;
  REQUIRE(wait_until([&] { return landed.size() == 4; }, 60000));
  CHECK(landed == std::vector<std::string>{"other", "first", "second", "both"});
  CHECK(second_after_first.load());
  CHECK(both_after_second.load());
  CHECK(both_copies.load() == 2);
  for (const ui::CopyTaskId id : {first, second, other, both}) {
    const ui::Task* row = row_of(gui, id);
    REQUIRE(row != nullptr);
    CHECK(row->state == ui::TaskState::Succeeded);
  }
}

TEST_CASE("Stop ends a running task, whose row says it was stopped, and takes a waiting one out without running it" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, program_path("O2g"));
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();

  std::atomic<bool> running = false, saw_stop = false, waiting_ran = false;
  std::optional<Result<int>> running_got, waiting_got;
  QObject context;
  const ui::CopyTaskId first = ui::start_copy_task<int>({
      .programs = {doc.get()},
      .title = QStringLiteral("Runs until stopped"),
      .context = &context,
      .body = [&](ui::CopyWork& work) -> Result<int> {
        work.progress(1, 4, "Looking");
        running = true;
        wait_for_stop(work);
        saw_stop = work.stopped();
        return 1;
      },
      .done = [&](ui::CopyDone<int>& done) { running_got = std::move(done.result); },
  });
  const ui::CopyTaskId second = ui::start_copy_task<int>({
      .programs = {doc.get()},
      .title = QStringLiteral("Waits"),
      .context = &context,
      .body = [&](ui::CopyWork&) -> Result<int> {
        waiting_ran = true;
        return 2;
      },
      .done = [&](ui::CopyDone<int>& done) { waiting_got = std::move(done.result); },
  });
  REQUIRE(first != 0);
  REQUIRE(second != 0);
  REQUIRE(wait_until([&] { return running.load(); }, 60000));
  // What the body says of its progress reaches its row.
  REQUIRE(wait_until([&] {
    const ui::Task* row = row_of(gui, first);
    return row != nullptr && row->total == 4;
  }));
  CHECK(row_of(gui, first)->done == 1);
  CHECK(row_of(gui, first)->status == "Looking");

  // Stop on the waiting one: it leaves the list without running, and `done` hears it was stopped.
  const ui::Task* waiting = row_of(gui, second);
  REQUIRE(waiting != nullptr);
  const ui::TaskRegistry::Id waiting_row = waiting->id;
  CHECK(tasks.cancel(waiting_row));
  CHECK(tasks.find(waiting_row) == nullptr);
  CHECK_FALSE(ui::copy_task_state(second).has_value());
  REQUIRE(waiting_got.has_value());
  REQUIRE_FALSE(waiting_got->has_value());
  CHECK(waiting_got->error().code == Errc::Canceled);

  // Stop on the running one: its body sees it, and its row says it was stopped.
  const ui::Task* row = row_of(gui, first);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id running_row = row->id;
  CHECK(tasks.cancel(running_row));
  REQUIRE(wait_until([&] { return running_got.has_value(); }, 60000));
  CHECK(saw_stop.load());
  REQUIRE_FALSE(running_got->has_value());
  CHECK(running_got->error().code == Errc::Canceled);
  const ui::Task* stopped = tasks.find(running_row);
  REQUIRE(stopped != nullptr);
  CHECK(stopped->state == ui::TaskState::Canceled);
  CHECK(ui::task_state_text(stopped->state) == QStringLiteral("Stopped"));
  CHECK_FALSE(ui::copy_task_state(first).has_value());
  // The program is free now, and the one taken out still doesn't run.
  wait_until([] { return false; }, 300);
  CHECK_FALSE(waiting_ran.load());
}

TEST_CASE("Closing a program stops its tasks and waits for them, drops the waiting ones, and calls nothing back" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, program_path("O2g"));
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();

  std::atomic<bool> running = false, saw_stop = false, waiting_ran = false;
  bool called = false;
  QObject context;
  const ui::CopyTaskId first = ui::start_copy_task<int>({
      .programs = {doc.get()},
      .title = QStringLiteral("Runs until stopped"),
      .context = &context,
      .body = [&](ui::CopyWork& work) -> Result<int> {
        running = true;
        wait_for_stop(work);
        saw_stop = work.stopped();
        return 1;
      },
      .done = [&](ui::CopyDone<int>&) { called = true; },
  });
  const ui::CopyTaskId second = ui::start_copy_task<int>({
      .programs = {doc.get()},
      .title = QStringLiteral("Waits"),
      .context = &context,
      .body = [&](ui::CopyWork&) -> Result<int> {
        waiting_ran = true;
        return 2;
      },
      .done = [&](ui::CopyDone<int>&) { called = true; },
  });
  REQUIRE(first != 0);
  REQUIRE(second != 0);
  REQUIRE(wait_until([&] { return running.load(); }, 60000));
  const ui::Task* first_row = row_of(gui, first);
  const ui::Task* second_row = row_of(gui, second);
  REQUIRE(first_row != nullptr);
  REQUIRE(second_row != nullptr);
  const ui::TaskRegistry::Id running_row = first_row->id, waiting_row = second_row->id;

  // The program closes with its tab, once nothing holds it.
  const QPointer<ui::ProgramDocument> closing(doc.get());
  doc.reset();
  gui.window->close_all_tabs();
  REQUIRE(wait_until([&] {
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    return closing == nullptr;
  }));
  CHECK(saw_stop.load());
  CHECK_FALSE(ui::copy_task_state(first).has_value());
  CHECK_FALSE(ui::copy_task_state(second).has_value());
  // Nothing comes back from either, now or later.
  wait_until([&] { return called; }, 500);
  CHECK_FALSE(called);
  CHECK_FALSE(waiting_ran.load());
  const ui::Task* stopped = tasks.find(running_row);
  REQUIRE(stopped != nullptr);
  CHECK(stopped->state == ui::TaskState::Canceled);
  CHECK(stopped->result == "strings.o was closed");
  CHECK(tasks.find(waiting_row) == nullptr);
}

TEST_CASE("An address and a set from a copy translate to the same ones in the program, and the program's into the copy" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, program_path("O2g"));
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  program::AddressSet body;
  for (const auto& [first, last] : f->body) body.add(first, last);
  REQUIRE_FALSE(body.empty());

  /// What the copy's function at `at` is, as the program has it.
  struct Found {
    bool own_space = false;  ///< the copy's addresses are its own
    bool found = false;
    std::optional<program::Address> entry;
    program::AddressSet body, body_from_program;
    std::vector<program::Address> entries;
  };
  std::optional<Result<Found>> got;
  QObject context;
  const ui::CopyTaskId id = ui::start_copy_task<Found>({
      .programs = {doc.get()},
      .title = QStringLiteral("Finding a function"),
      .context = &context,
      .body = [&](ui::CopyWork& work) -> Result<Found> {
        const ui::ProgramCopy& copy = work.copy();
        const auto here = copy.from_document(at);
        if (!here) return fail(Errc::NotFound, "the copy has no such address");
        Found out;
        out.own_space = here->space != at.space;
        for (const program::Function& g : copy.listing().functions().all()) {
          if (g.entry != *here) continue;
          out.found = true;
          out.entry = copy.to_document(g.entry);
          program::AddressSet in_copy;
          for (const auto& [first, last] : g.body) in_copy.add(first, last);
          out.body = copy.to_document(in_copy);
          out.entries = copy.to_document(std::vector<program::Address>{g.entry, program::Address{}, g.entry});
        }
        // The program's set into the copy and back.
        out.body_from_program = copy.to_document(copy.from_document(body));
        return out;
      },
      .done = [&](ui::CopyDone<Found>& done) { got = std::move(done.result); },
  });
  REQUIRE(id != 0);
  REQUIRE(wait_until([&] { return got.has_value(); }, 60000));
  REQUIRE(got->has_value());
  const Found& found = **got;
  CHECK(found.own_space);
  CHECK(found.found);
  CHECK(found.entry == std::optional<program::Address>(at));
  CHECK(found.body == body);
  CHECK(found.body_from_program == body);
  CHECK(found.entries == std::vector<program::Address>{at, at});
}

TEST_CASE("Whether a program changed since its copy was taken: not without an edit, and yes after one" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, program_path("O2g"));
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;

  std::optional<bool> changed_when_done;
  ui::CopyBasis kept;
  QObject context;
  const ui::CopyTaskId id = ui::start_copy_task<void>({
      .programs = {doc.get()},
      .title = QStringLiteral("Looking"),
      .context = &context,
      .body = [](ui::CopyWork&) -> Result<void> { return {}; },
      .done =
          [&](ui::CopyDone<void>& done) {
            CHECK(done.result.has_value());
            changed_when_done = done.changed_since();
            kept = done.basis;
          },
  });
  REQUIRE(id != 0);
  REQUIRE(wait_until([&] { return changed_when_done.has_value(); }, 60000));
  CHECK_FALSE(*changed_when_done);
  CHECK_FALSE(kept.changed_since());
  comment(*doc, at, "an edit");
  CHECK(kept.changed_since());
  // A program no task was over, or one past those it was over, counts as changed.
  CHECK(kept.changed_since(1));
  CHECK(ui::CopyBasis().changed_since());
}

TEST_CASE("A Save after a task's copy was taken isn't a change to the program, and an edit after it is" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, program_path("O2g"));
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  comment(*doc, at, "to be saved");  // something for Save to write

  std::atomic<bool> started = false, saved = false;
  std::optional<bool> changed_when_done;
  ui::CopyBasis kept;
  QObject context;
  const ui::CopyTaskId id = ui::start_copy_task<void>({
      .programs = {doc.get()},
      .title = QStringLiteral("Waiting for a Save"),
      .context = &context,
      .body = [&](ui::CopyWork& work) -> Result<void> {
        started = true;
        wait_for(saved, work);
        return {};
      },
      .done =
          [&](ui::CopyDone<void>& done) {
            CHECK(done.result.has_value());
            changed_when_done = done.changed_since();
            kept = done.basis;
          },
  });
  REQUIRE(id != 0);
  REQUIRE(wait_until([&] { return started.load(); }, 60000));
  // Saved while it runs: a commit of its own, holding the same content.
  const std::shared_ptr<const db::Database> before = doc->program().database();
  REQUIRE(doc->save());
  CHECK_FALSE(doc->unsaved());
  CHECK(doc->program().database() != before);
  saved = true;
  REQUIRE(wait_until([&] { return changed_when_done.has_value(); }, 60000));
  CHECK_FALSE(*changed_when_done);
  CHECK_FALSE(kept.changed_since());
  // An edit after the Save is a change.
  comment(*doc, at, "after the save");
  CHECK(kept.changed_since());
}
