// Work that goes on in the task list while the window stays live: Find in Sources on a worker
// with Stop, its hits in the Search panel; an archive's card hidden to a task row, a Save asked
// meanwhile kept until it's written; a restore that leaves the project open, its toast offering
// to open what it restored; the Tasks panel's buttons as its bar, and what it says with no task.
#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QLineEdit>
#include <QPushButton>
#include <QTest>
#include <QTimer>

#include <DockAreaTitleBar.h>
#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>

#include <cstdlib>
#include <filesystem>
#include <memory>
#include <string>

#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/archive.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/search_panel.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/tasks_panel.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/tasks.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::answer_modals;
using test::click;
using test::wait_until;

namespace {

const std::string kStem = "programs-x86_64-linux-gnu-96217183";

/// A copy of a corpus project in `d`, open in the window, which is shown and in front; false
/// without the corpus or a Ghidra to read its languages from.
bool open_corpus(Gui& gui, const TempDir& d, const std::string& stem) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return false;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  REQUIRE(gui.window->open_project(d.path() / (stem + ".gpr")));
  gui.window->show();
  gui.window->activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(gui.window.get()));
  return true;
}

/// Opens a program of the open project; its listing once it's loaded and in front.
ui::ListingView* open_listing(Gui& gui, const QString& program) {
  gui.window->open_program(program);
  REQUIRE(wait_until([&] {
    return gui.window->has_program(program) && gui.window->current_view() != nullptr && gui.window->current_document() != nullptr &&
           gui.window->current_document()->loaded();
  }));
  return gui.window->current_view();
}

const program::Function* function_named(const listing::ListingModel& model, const std::string& name) {
  for (const program::Function& f : model.functions().all()) {
    if (!f.external && f.symbol != nullptr && model.symbols().name(*f.symbol) == name) return &f;
  }
  return nullptr;
}

/// A project named Tiny in `d`: a program and a type archive in its index (empty ones: nothing
/// here opens them), and program data in its sidecar. Its .gpr.
std::filesystem::path make_tiny(const TempDir& d) {
  auto made = project::Project::create({d.path(), "Tiny"});
  REQUIRE(made);
  REQUIRE((*made)->create_database_file("/", "hello", "Program"));
  REQUIRE((*made)->create_database_file("/", "types", "Archive"));
  made->reset();  // its lock goes, for the window to take
  d.write("Tiny.geryon/provenance/0.json", R"({"names": {}})");
  return d.path() / "Tiny.gpr";
}

/// The newest row of this kind in the task list, or null.
const ui::Task* newest(const ui::TaskRegistry& tasks, ui::TaskKind kind) {
  const ui::Task* found = nullptr;
  for (const ui::Task* t : tasks.tasks()) {
    if (t->kind == kind && (found == nullptr || t->id > found->id)) found = t;
  }
  return found;
}

/// Whether the row is there and over.
bool over(const ui::TaskRegistry& tasks, ui::TaskRegistry::Id id) {
  const ui::Task* t = tasks.find(id);
  return t != nullptr && ui::is_over(t->state);
}

/// Fills the Archive form with a name and a folder and answers it with Archive; `saved_only`:
/// the unsaved programs left out.
test::Answer archive_into(const std::filesystem::path& folder, const QString& name, bool saved_only = false) {
  return [folder, name, saved_only](QWidget* w) {
    if (saved_only) click(QStringLiteral("Archive what's saved"))(w);
    if (auto* f = w->findChild<QLineEdit*>(QStringLiteral("ArchiveName"))) f->setText(name);
    if (auto* f = w->findChild<QLineEdit*>(QStringLiteral("ArchiveFolder"))) f->setText(QString::fromStdString(folder.string()));
    click(QStringLiteral("Archive"))(w);
  };
}

/// What a run of answers met, for a failure's message.
std::string seen(const test::Met& met) { return met.titles.join(QStringLiteral(" | ")).toStdString(); }

}  // namespace

TEST_CASE("Find in Sources reads the folders on a worker with the window live, fills the Search panel, and Stop ends it" * doctest::timeout(300)) {
  TempDir d;
  Gui gui;
  if (!open_corpus(gui, d, kStem)) return;
  ui::ListingView* view = open_listing(gui, QString::fromStdString("/" + kStem + "/O2g/hello"));
  REQUIRE(view != nullptr);
  const program::Function* main_function = function_named(view->model(), "main");
  REQUIRE(main_function != nullptr);
  view->go_to(main_function->entry);
  // Sources: thousands of files of other code, calls through members that aren't definitions,
  // and three that define main.
  for (int i = 0; i < 4000; ++i) {
    std::string text;
    for (int line = 0; line < 8; ++line) text += "static int helper_" + std::to_string(i) + "_" + std::to_string(line) + "(void) { return main_count; }\n";
    d.write("src/d" + std::to_string(i / 100) + "/f" + std::to_string(i) + ".c", text);
  }
  d.write("src/d0/call.c", "int run(struct app* a) { return a->main(1) + a.main(2); }\n");
  d.write("src/d3/main.c", "#include <stdio.h>\nint main(void) {\n  return 0;\n}\n");
  d.write("src/d17/args.cc", "int main(int argc, char** argv) { return argc; }\n");
  d.write("src/d39/decl.h", "extern int main(void);\n");
  REQUIRE(gui.store->set(ui::keys::sources_roots.name, settings::StringList{(d.path() / "src").string()}, settings::Scope::User));
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();
  ui::SearchPanel& search = *gui.window->program_panels().search();

  // Under way once asked: a row in the task list, with Stop; the window takes events meanwhile.
  gui.window->find_in_sources();
  const ui::Task* row = newest(tasks, ui::TaskKind::Search);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id first = row->id;
  CHECK(row->state == ui::TaskState::Running);
  CHECK(row->title == "Looking for main in your sources");
  CHECK(row->status == "In the folder of sources.roots");
  CHECK(row->can_cancel);
  bool ran = false;
  bool running_then = false;
  QTimer::singleShot(0, gui.window.get(), [&] {
    ran = true;
    const ui::Task* now = tasks.find(first);
    running_then = now != nullptr && now->state == ui::TaskState::Running;
  });
  REQUIRE(wait_until([&] { return ran; }, 10000));
  CHECK(running_then);
  // Done: the three definitions in the Search panel, and the row says so with Show.
  REQUIRE(wait_until([&] { return over(tasks, first); }, 120000));
  CHECK(tasks.find(first)->state == ui::TaskState::Succeeded);
  CHECK(tasks.find(first)->result == "3 places found");
  CHECK(tasks.find(first)->action == "Show");
  CHECK(search.results().shown_rows() == 3);
  CHECK_MESSAGE(search.status().startsWith(QStringLiteral("main in sources: 3 ")), search.status().toStdString());

  // Stop: the row ends stopped, keeping what was found so far.
  gui.window->find_in_sources();
  const ui::TaskRegistry::Id stopped = newest(tasks, ui::TaskKind::Search)->id;
  REQUIRE(stopped != first);
  CHECK(tasks.cancel(stopped));
  REQUIRE(wait_until([&] { return over(tasks, stopped); }, 60000));
  CHECK(tasks.find(stopped)->state == ui::TaskState::Canceled);
  CHECK_MESSAGE(tasks.find(stopped)->result.starts_with("Stopped: "), tasks.find(stopped)->result);
  CHECK(search.results().shown_rows() <= 3);

  // A second search while one runs stops the first, its row saying why; the second goes on.
  gui.window->find_in_sources();
  const ui::TaskRegistry::Id replaced = newest(tasks, ui::TaskKind::Search)->id;
  gui.window->find_in_sources();
  const ui::TaskRegistry::Id last = newest(tasks, ui::TaskKind::Search)->id;
  REQUIRE(last != replaced);
  CHECK(tasks.find(replaced)->state == ui::TaskState::Canceled);
  CHECK(tasks.find(replaced)->result == "Stopped for the search for main");
  CHECK(tasks.find(last)->state == ui::TaskState::Running);
  REQUIRE(wait_until([&] { return over(tasks, last); }, 120000));
  CHECK(tasks.find(last)->state == ui::TaskState::Succeeded);
  CHECK(search.results().shown_rows() == 3);
}

TEST_CASE("Hide on the archive's card gives the window back; the task row goes on and ends with what was written" * doctest::timeout(120)) {
  TempDir d;
  const std::filesystem::path gpr = make_tiny(d);
  const std::filesystem::path out = d.path() / "out";
  std::filesystem::create_directories(out);
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  gui.window->show();
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();
  auto met = answer_modals({archive_into(out, QStringLiteral("hidden"))});
  gui.window->commands().action(QStringLiteral("project.archive"))->trigger();
  CHECK_MESSAGE(met->titles.value(0) == QStringLiteral("Archive Tiny"), seen(*met));
  met.reset();  // the card is this test's to answer

  // Under way behind a modal card with Hide; no row until it's hidden.
  REQUIRE(gui.window->archiving());
  auto* hide = gui.window->findChild<QPushButton*>(QStringLiteral("ProgressHide"));
  REQUIRE(hide != nullptr);
  CHECK(QApplication::activeModalWidget() != nullptr);
  CHECK(newest(tasks, ui::TaskKind::Archive) == nullptr);
  hide->click();
  // The window back at once, the work in a row with Stop.
  CHECK(QApplication::activeModalWidget() == nullptr);
  const ui::Task* row = newest(tasks, ui::TaskKind::Archive);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id id = row->id;
  CHECK(row->state == ui::TaskState::Running);
  CHECK(row->title == "Archiving Tiny");
  CHECK(row->can_cancel);
  // Over: the row says what was written, and offers its folder.
  REQUIRE(wait_until([&] { return over(tasks, id); }, 60000));
  CHECK_FALSE(gui.window->archiving());
  CHECK(tasks.find(id)->state == ui::TaskState::Succeeded);
  CHECK_MESSAGE(tasks.find(id)->result.starts_with("Archived Tiny: "), tasks.find(id)->result);
  CHECK(tasks.find(id)->action == "Show in Folder");
  CHECK(project::inspect_archive(out / "hidden.gar"));
  // The project's files are let go of.
  CHECK(gui.window->session().files_held().isEmpty());
}

TEST_CASE("A Save asked while the project is being archived waits for it, and is done once it's written" * doctest::timeout(600)) {
  TempDir d;
  Gui gui;
  if (!open_corpus(gui, d, kStem)) return;
  ui::ListingView* view = open_listing(gui, QString::fromStdString("/" + kStem + "/O2g/hello"));
  REQUIRE(view != nullptr);
  const std::shared_ptr<ui::ProgramDocument> doc = gui.window->current_document();
  const program::Function* main_function = function_named(view->model(), "main");
  REQUIRE(main_function != nullptr);
  const program::Address at = main_function->entry;
  REQUIRE(doc->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(at, edit::CommentKind::Pre, "kept for later"); }));
  REQUIRE(doc->unsaved());
  const std::filesystem::path out = d.path() / "out";
  std::filesystem::create_directories(out);
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();

  // The archive of what's saved, its card hidden.
  auto met = answer_modals({archive_into(out, QStringLiteral("before"), true)});
  gui.window->commands().action(QStringLiteral("project.archive"))->trigger();
  CHECK_MESSAGE(met->titles.value(0) == QString::fromStdString("Archive " + kStem), seen(*met));
  met.reset();
  REQUIRE(gui.window->archiving());
  auto* hide = gui.window->findChild<QPushButton*>(QStringLiteral("ProgressHide"));
  REQUIRE(hide != nullptr);
  hide->click();
  const ui::Task* row = newest(tasks, ui::TaskKind::Archive);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id id = row->id;

  // Save now: kept, said in a toast, the program still unsaved while the archive reads it.
  QAction* save = gui.window->commands().action(QStringLiteral("project.save"));
  REQUIRE(save != nullptr);
  REQUIRE(save->isEnabled());
  save->trigger();
  CHECK(doc->unsaved());
  const ui::Toast* toast = test::toast_in(gui.window.get());
  REQUIRE(toast != nullptr);
  CHECK_MESSAGE(toast->text().contains(QStringLiteral(" is saved once ")), toast->text().toStdString());
  // Asked again, it's still the one save.
  save->trigger();
  CHECK(doc->unsaved());
  // The archive over: the program saved.
  REQUIRE(wait_until([&] { return over(tasks, id); }, 120000));
  CHECK(tasks.find(id)->state == ui::TaskState::Succeeded);
  CHECK_FALSE(doc->unsaved());
  CHECK(project::inspect_archive(out / "before.gar"));
}

TEST_CASE("Restore Project leaves the project open while it runs; its toast offers Open, which opens what it restored" * doctest::timeout(120)) {
  TempDir d;
  const std::filesystem::path gpr = make_tiny(d);
  const std::filesystem::path out = d.path() / "out";
  const std::filesystem::path gar = out / "tiny.gar";
  {
    auto loc = project::Locator::from_path(gpr);
    REQUIRE(loc);
    std::filesystem::create_directories(out);
    REQUIRE(project::archive_project(*loc, gar));
  }
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  gui.window->show();
  auto met = answer_modals({[&](QWidget* w) {
    if (auto* f = w->findChild<QLineEdit*>(QStringLiteral("RestoreArchive"))) f->setText(QString::fromStdString(gar.string()));
    if (auto* f = w->findChild<QLineEdit*>(QStringLiteral("RestoreName"))) f->setText(QStringLiteral("Back"));
    click(QStringLiteral("Restore"))(w);
  }});
  gui.window->commands().action(QStringLiteral("project.restore"))->trigger();
  CHECK_MESSAGE(met->titles.value(0) == QStringLiteral("Restore a project"), seen(*met));
  met.reset();  // the card is left to come and go
  // Under way, Tiny still open.
  CHECK(gui.window->session().path() == gpr);
  // Done: said in a toast offering Open; Tiny is still the one open until it's pressed.
  REQUIRE(wait_until(
      [&] {
        const ui::Toast* t = test::toast_in(gui.window.get());
        return t != nullptr && t->text() == QStringLiteral("Restored Back");
      },
      60000));
  CHECK(std::filesystem::exists(out / "Back.gpr"));
  CHECK(gui.window->session().path() == gpr);
  REQUIRE(test::press_toast(gui.window.get(), QStringLiteral("Open")));
  CHECK(wait_until([&] { return gui.window->session().path() == out / "Back.gpr"; }, 30000));
}

TEST_CASE("The Tasks panel's buttons are its bar, riding in its area's title bar; with no task listed it says so, and again once they're cleared") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  ads::CDockWidget* dock = window.dock_manager()->findDockWidget(QStringLiteral("tasks"));
  REQUIRE(dock != nullptr);
  dock->toggleView(true);
  REQUIRE(dock->dockAreaWidget() != nullptr);
  dock->dockAreaWidget()->setCurrentDockWidget(dock);
  ui::TasksPanel* panel = window.tasks_panel();
  REQUIRE(panel != nullptr);
  ui::TaskRegistry& tasks = window.workspace().tasks();
  // Whatever the window started with is over and cleared away.
  REQUIRE(wait_until(
      [&] {
        tasks.dismiss_over();
        return panel->rows().isEmpty();
      },
      10000));

  // The bar is the panel's first row: in front with room, it rides beside the tabs, its buttons
  // with it; a lookup by name finds them window-wide.
  QWidget* header = window.panel_header(dock);
  REQUIRE(header != nullptr);
  auto* clear = window.findChild<QAbstractButton*>(QStringLiteral("TaskClear"));
  REQUIRE(clear != nullptr);
  CHECK(header->isAncestorOf(clear));
  ads::CDockAreaTitleBar* title = dock->dockAreaWidget()->titleBar();
  CHECK(wait_until([&] { return title->isAncestorOf(clear); }, 5000));

  // Nothing listed: the empty state in the list's and the log's place, with no button.
  auto* stack = panel->findChild<ui::EmptyStack*>();
  REQUIRE(stack != nullptr);
  CHECK_FALSE(stack->showing_content());
  CHECK(stack->state()->title() == QStringLiteral("No tasks"));
  CHECK(stack->state()->text() == QStringLiteral("Analysis, imports, exports and scripts show here while they run."));
  CHECK(stack->state()->buttons().isEmpty());
  CHECK_FALSE(clear->isEnabled());

  // A task: its row in the empty state's place, whose own button stops it.
  bool stopped = false;
  ui::Task counting;
  counting.title = "Counting the blocks";
  counting.state = ui::TaskState::Running;
  ui::TaskRegistry::Controls controls;
  controls.cancel = [&] { stopped = true; };
  const ui::TaskRegistry::Id id = tasks.add(counting, controls);
  REQUIRE(panel->rows() == QStringList{QStringLiteral("Counting the blocks|Running")});
  CHECK(stack->showing_content());
  QAbstractButton* stop = nullptr;
  for (auto* b : panel->findChildren<QAbstractButton*>(QStringLiteral("TaskButton"))) {
    if (b->toolTip() == QStringLiteral("Stop")) stop = b;
  }
  REQUIRE(stop != nullptr);
  stop->click();
  CHECK(stopped);
  tasks.finish(id, ui::TaskState::Canceled);
  REQUIRE(panel->rows().size() == 1);
  CHECK(clear->isEnabled());
  CHECK(stack->showing_content());

  // Cleared: the empty state again.
  clear->click();
  CHECK(panel->rows().isEmpty());
  CHECK_FALSE(stack->showing_content());
  CHECK(stack->state()->title() == QStringLiteral("No tasks"));
}
