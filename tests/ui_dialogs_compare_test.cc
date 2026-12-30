// Program Diff in the background: a diff asked for has its row in the task list with Stop while the
// window goes on, and finds what diffing on the window's thread finds; Stop and closing a program
// leave it sane; after an edit it's diffed again quietly, what was shown staying, out of date,
// until the new result lands, and of two quick edits only the run after the second lands. With
// no diff the Differences panel says so, offering Diff Against….
#include <doctest/doctest.h>

#include <QComboBox>
#include <QCoreApplication>
#include <QLabel>
#include <QLineEdit>
#include <QObject>
#include <QPointer>
#include <QPushButton>
#include <QTest>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>

#include <DockManager.h>
#include <DockWidget.h>

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/diff/program_diff.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_diff_view.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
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

/// The program as it was last saved, read-only, as Diff Against offers it.
std::shared_ptr<ui::ProgramDocument> last_save(Gui& gui, const ui::ProgramDocument& doc) {
  ui::Workspace& ws = gui.window->workspace();
  std::shared_ptr<ui::ProgramDocument> saved(ui::ProgramDocument::open_snapshot(ws.store(), ws.session().project(), doc.path().toStdString(), {}));
  REQUIRE(wait_until([&] { return saved->loaded(); }));
  return saved;
}

/// The entries of the first `count` named functions of the program's own: not externals or thunks.
std::vector<program::Address> some_functions(const ui::ProgramDocument& doc, std::size_t count) {
  std::vector<program::Address> out;
  for (const program::Function& f : doc.listing().functions().all()) {
    if (out.size() == count) break;
    if (!f.external && !f.thunked && f.symbol != nullptr && doc.listing().containing(f.entry)) out.push_back(f.entry);
  }
  return out;
}

/// A pre comment, as one step of undo; false where it couldn't be made. It doesn't throw, so it
/// can be made in a slot.
bool commented(ui::ProgramDocument& doc, program::Address at, const std::string& text) {
  return doc.edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(at, edit::CommentKind::Pre, text); }).has_value();
}

/// A task's row in the workspace's task list, or null.
const ui::Task* row_of(const Gui& gui, ui::CopyTaskId id) { return gui.window->workspace().tasks().from("copy:" + std::to_string(id)); }

/// The Diff tab's line under its listings, and its Stop.
QString said(const ui::ProgramDiffTab& tab) {
  const auto* line = tab.findChild<QLabel*>(QStringLiteral("DiffSummary"));
  return line != nullptr ? line->text() : QString();
}
QPushButton* stop_button(const ui::ProgramDiffTab& tab) { return tab.findChild<QPushButton*>(QStringLiteral("DiffStop")); }

const std::string kStem = "programs-xtensa-elf-4fd76447";
QString program_path(const char* which) { return QString::fromStdString("/" + kStem + "/" + which + "/strings.o"); }

}  // namespace

TEST_CASE("A diff runs in the background with its row in the task list while the window goes on, and finds what diffing on the window's thread finds" *
          doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O2g"));
  std::shared_ptr<ui::ProgramDocument> b = open_program(gui, program_path("O0g"));

  // The window goes on: an event posted before the diff starts is handled before what it finds
  // lands (diffing on the window's thread, it would have landed first).
  const ui::DiffSession* watched = nullptr;
  std::optional<bool> landed_first;
  QObject watch;
  QTimer::singleShot(0, &watch, [&] {
    if (watched != nullptr) landed_first = watched->result().has_value() || !watched->error().isEmpty();
  });
  ui::ProgramDiffTab* tab = gui.window->open_diff(a, b, diff::DiffAlign::Same, {});
  REQUIRE(tab != nullptr);
  ui::DiffSession& session = *tab->session();
  watched = &session;
  // Asked for: a row with Stop in the task list, and the tab says what's under way.
  REQUIRE(session.diffing());
  const ui::CopyTaskId id = session.running_task();
  REQUIRE(id != 0);
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  CHECK(row->kind == ui::TaskKind::Compare);
  CHECK(row->title == "Diffing O2g/strings.o with O0g/strings.o");
  CHECK(row->can_cancel);
  CHECK(said(*tab) == QStringLiteral("Diffing O2g/strings.o with O0g/strings.o…"));
  REQUIRE(stop_button(*tab) != nullptr);
  CHECK_FALSE(stop_button(*tab)->isHidden());
  REQUIRE(wait_until([&] { return !session.updating(); }));
  REQUIRE(landed_first.has_value());
  CHECK_FALSE(*landed_first);
  REQUIRE_MESSAGE(session.result().has_value(), session.error().toStdString());
  CHECK(session.error().isEmpty());
  CHECK_FALSE(session.out_of_date());
  REQUIRE(row_of(gui, id) != nullptr);
  CHECK(row_of(gui, id)->state == ui::TaskState::Succeeded);
  CHECK_FALSE(ui::copy_task_state(id).has_value());
  CHECK(stop_button(*tab)->isHidden());
  CHECK_FALSE(said(*tab).contains(QStringLiteral("Diffing")));

  // What the diff over the programs themselves finds, on this thread, as it was done before.
  diff::ProgramDiffOptions o;
  o.align = diff::DiffAlign::Same;
  const auto direct = diff::diff_programs(a->listing(), b->listing(), o);
  REQUIRE_MESSAGE(direct.has_value(), (direct ? "" : direct.error().message));
  CHECK_FALSE(direct->all().empty());  // they differ: the comparison isn't of nothing
  const diff::ProgramDiff& got = *session.result();
  for (int k = 0; k < diff::kDiffKinds; ++k) {
    const std::string kind(diff::diff_kind_id(static_cast<diff::DiffKind>(k)));
    CAPTURE(kind);
    CHECK(got.kinds[static_cast<std::size_t>(k)] == direct->kinds[static_cast<std::size_t>(k)]);
  }
  CHECK(got.found == direct->found);
  CHECK(got.in_common == direct->in_common);
  CHECK(got.only_a == direct->only_a);
  CHECK(got.only_b == direct->only_b);
  CHECK(got.warning == direct->warning);
  // In the program's own spaces: the rows are made from them, and B's counterparts found.
  CHECK_FALSE(session.groups().empty());
  const program::Address first = session.shown().first();
  const auto& spaces = a->program().addresses().spaces();
  CHECK(std::ranges::any_of(spaces, [&](const auto& space) { return space.get() == first.space; }));
  CHECK(session.to_b(first).has_value());
}

TEST_CASE("Stop ends a diff, which says it was stopped and shows nothing, and the diff can be asked for again" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O2g"));
  std::shared_ptr<ui::ProgramDocument> b = open_program(gui, program_path("O0g"));
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();

  ui::ProgramDiffTab* tab = gui.window->open_diff(a, b, diff::DiffAlign::Same, {});
  REQUIRE(tab != nullptr);
  ui::DiffSession& session = *tab->session();
  REQUIRE(stop_button(*tab) != nullptr);
  const auto stopped_cleanly = [&] {
    CHECK_FALSE(session.updating());
    CHECK_FALSE(session.result().has_value());
    CHECK(session.error() == QStringLiteral("The diff was stopped"));
    CHECK(session.groups().empty());
    CHECK(session.shown().empty());
    CHECK(said(*tab) == QStringLiteral("The diff was stopped"));
    CHECK(stop_button(*tab)->isHidden());
    // The rows and the marks go with it.
    CHECK(gui.window->differences()->tree()->topLevelItemCount() == 0);
    ui::ProgramOverlays* oa = gui.window->workspace().overlays().of(a);
    REQUIRE(oa != nullptr);
    for (const char* layer : {"diff_code", "diff_symbols", "diff_comments", "diff_other"}) {
      if (const analysis::overlays::Layer* l = oa->stack().find(layer)) CHECK(l->addresses.empty());
    }
  };

  // The row's Stop, at once: the task is stopped wherever it got to.
  const ui::CopyTaskId first = session.running_task();
  REQUIRE(first != 0);
  const ui::Task* row = row_of(gui, first);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id first_row = row->id;
  CHECK(tasks.cancel(first_row));
  REQUIRE(wait_until([&] { return !session.updating(); }));
  stopped_cleanly();
  REQUIRE(tasks.find(first_row) != nullptr);
  CHECK(tasks.find(first_row)->state == ui::TaskState::Canceled);
  CHECK_FALSE(ui::copy_task_state(first).has_value());

  // The tab's Stop does the same.
  session.compute();
  const ui::CopyTaskId second = session.running_task();
  REQUIRE(second != 0);
  REQUIRE(second != first);
  REQUIRE_FALSE(stop_button(*tab)->isHidden());
  stop_button(*tab)->click();
  REQUIRE(wait_until([&] { return !session.updating(); }));
  stopped_cleanly();
  REQUIRE(row_of(gui, second) != nullptr);
  CHECK(row_of(gui, second)->state == ui::TaskState::Canceled);

  // Asked for again, it's done.
  session.compute();
  REQUIRE(wait_until([&] { return !session.updating(); }));
  REQUIRE_MESSAGE(session.result().has_value(), session.error().toStdString());
  CHECK(session.error().isEmpty());
  CHECK_FALSE(session.groups().empty());
}

TEST_CASE("Closing the programs while they're diffed stops the diff and waits for it, and nothing comes back" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O2g"));
  std::shared_ptr<ui::ProgramDocument> b = last_save(gui, *a);
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();

  ui::ProgramDiffTab* tab = gui.window->open_diff(a, b, diff::DiffAlign::Same, {});
  REQUIRE(tab != nullptr);
  const QPointer<ui::DiffSession> session(tab->session().get());
  const ui::CopyTaskId id = session->running_task();
  REQUIRE(id != 0);
  REQUIRE(ui::copy_task_state(id) == ui::TaskState::Running);
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id row_id = row->id;
  int landed = 0;
  QObject watch;
  QObject::connect(session.data(), &ui::DiffSession::changed, &watch, [&] { ++landed; });

  // The tabs close, the diff's with them, and the programs once nothing holds them.
  const QPointer<ui::ProgramDocument> closing_a(a.get()), closing_b(b.get());
  a.reset();
  b.reset();
  gui.window->close_all_tabs();
  REQUIRE(wait_until([&] {
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    return session == nullptr && closing_a == nullptr && closing_b == nullptr;
  }));
  CHECK_FALSE(ui::copy_task_state(id).has_value());
  const ui::Task* stopped = tasks.find(row_id);
  REQUIRE(stopped != nullptr);
  CHECK(stopped->state == ui::TaskState::Canceled);
  // Nothing comes back, now or later.
  wait_until([] { return false; }, 500);
  CHECK(landed == 0);
}

TEST_CASE("An edit has the diff done again in the background, with no row and the window going on, what was shown staying out of date until the new result" *
          doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O2g"));
  std::shared_ptr<ui::ProgramDocument> b = last_save(gui, *a);
  ui::ProgramDiffTab* tab = gui.window->open_diff(a, b, diff::DiffAlign::Same, {});
  REQUIRE(tab != nullptr);
  ui::DiffSession& session = *tab->session();
  REQUIRE(wait_until([&] { return !session.updating(); }));
  REQUIRE_MESSAGE(session.result().has_value(), session.error().toStdString());
  const std::vector<program::Address> at = some_functions(*a, 1);
  REQUIRE(at.size() == 1);
  CHECK_FALSE(session.shown(diff::DiffKind::PreComments).contains(at[0]));
  const std::size_t groups_before = session.groups().size();
  const QString said_before = said(*tab);

  // The run after the edit, as it starts: its task, whether it has a row, and whether an event
  // posted then is handled while it's still under way.
  ui::CopyTaskId run = 0;
  bool had_row = true;
  std::optional<bool> live;
  int landed = 0;
  QObject watch;
  QObject::connect(&session, &ui::DiffSession::working_changed, &watch, [&] {
    const ui::CopyTaskId id = session.running_task();
    if (id == 0 || id == run || session.diffing()) return;
    run = id;
    had_row = row_of(gui, id) != nullptr;
    QTimer::singleShot(0, &watch, [&live, id] { live = ui::copy_task_state(id).has_value(); });
  });
  QObject::connect(&session, &ui::DiffSession::changed, &watch, [&] { ++landed; });

  REQUIRE(commented(*a, at[0], "made after the diff"));
  // Until the new result: the old one stays, said to be out of date; the edits settle first.
  CHECK(session.out_of_date());
  CHECK(session.updating());
  CHECK_FALSE(session.diffing());
  CHECK(session.running_task() == 0);
  CHECK(session.groups().size() == groups_before);
  // The line under the listings says so, after what it said of the diff, if anything.
  const QString again = QStringLiteral("Out of date: diffing again…");
  CHECK(said(*tab) == (said_before.isEmpty() ? again : said_before + QStringLiteral(" · ") + again));
  CHECK(stop_button(*tab)->isHidden());

  REQUIRE(wait_until([&] { return !session.updating(); }));
  REQUIRE(run != 0);
  CHECK_FALSE(had_row);
  CHECK(row_of(gui, run) == nullptr);
  REQUIRE(live.has_value());
  CHECK(*live);
  CHECK(landed == 1);
  REQUIRE(session.result().has_value());
  CHECK_FALSE(session.out_of_date());
  CHECK(session.shown(diff::DiffKind::PreComments).contains(at[0]));
  CHECK_FALSE(said(*tab).contains(QStringLiteral("Out of date")));

  // A Save is no new state of the program: nothing is diffed again.
  REQUIRE(a->save());
  CHECK_FALSE(session.updating());
  QTest::qWait(1200);  // past the 800 ms the edits settle in
  CHECK_FALSE(session.updating());
  CHECK(landed == 1);
}

TEST_CASE("Two quick edits give one result that has both: the run the second edit came during never lands" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O2g"));
  std::shared_ptr<ui::ProgramDocument> b = last_save(gui, *a);
  ui::ProgramDiffTab* tab = gui.window->open_diff(a, b, diff::DiffAlign::Same, {});
  REQUIRE(tab != nullptr);
  ui::DiffSession& session = *tab->session();
  REQUIRE(wait_until([&] { return !session.updating(); }));
  REQUIRE_MESSAGE(session.result().has_value(), session.error().toStdString());
  const std::vector<program::Address> at = some_functions(*a, 2);
  REQUIRE(at.size() == 2);

  // The second edit is made as the run after the first one starts: it can't have landed yet, as
  // nothing lands until the window's thread is back in its event loop.
  std::vector<ui::CopyTaskId> runs;
  std::optional<bool> first_under_way;
  bool second_made = false;
  std::vector<bool> landed_with_both;
  QObject watch;
  QObject::connect(&session, &ui::DiffSession::working_changed, &watch, [&] {
    const ui::CopyTaskId id = session.running_task();
    if (id == 0 || (!runs.empty() && runs.back() == id)) return;
    runs.push_back(id);
    if (runs.size() != 1) return;
    first_under_way = ui::copy_task_state(id).has_value();
    second_made = commented(*a, at[1], "the second edit");
  });
  QObject::connect(&session, &ui::DiffSession::changed, &watch, [&] {
    const program::AddressSet pre = session.shown(diff::DiffKind::PreComments);
    landed_with_both.push_back(pre.contains(at[0]) && pre.contains(at[1]));
  });

  REQUIRE(commented(*a, at[0], "the first edit"));
  REQUIRE(wait_until([&] { return second_made && !session.updating(); }));
  REQUIRE(first_under_way.has_value());
  CHECK(*first_under_way);
  CHECK(runs.size() == 2);
  // One result, and it has both; the first run is over without landing.
  CHECK(landed_with_both == std::vector<bool>{true});
  CHECK_FALSE(session.out_of_date());
  REQUIRE_FALSE(runs.empty());
  CHECK_FALSE(ui::copy_task_state(runs.front()).has_value());
  // Nothing lands over it later.
  wait_until([] { return false; }, 1000);
  CHECK(landed_with_both == std::vector<bool>{true});
  const program::AddressSet pre = session.shown(diff::DiffKind::PreComments);
  CHECK(pre.contains(at[0]));
  CHECK(pre.contains(at[1]));
}

TEST_CASE("A Program Diff isn't made with a program that's still opening" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O2g"));
  // Asked for, not yet read: it has no listing to show or diff.
  std::shared_ptr<ui::ProgramDocument> opening = gui.window->workspace().document(program_path("O0g"));
  REQUIRE(opening != nullptr);
  REQUIRE_FALSE(opening->loaded());
  CHECK(gui.window->open_diff(a, opening, diff::DiffAlign::Same, {}) == nullptr);
  CHECK(gui.window->open_diff(opening, a, diff::DiffAlign::Same, {}) == nullptr);
  REQUIRE(wait_until([&] { return opening->loaded(); }));
  CHECK(gui.window->open_diff(a, opening, diff::DiffAlign::Same, {}) != nullptr);
}

TEST_CASE("A diff with a program that isn't open says it's opening only while it is" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  gui.window->show();
  REQUIRE(gui.window->open_project(gpr));
  REQUIRE(open_program(gui, program_path("O2g")) != nullptr);
  gui.window->diff_against(program_path("O0g"));
  ui::ProgramDiffTab* tab = nullptr;
  REQUIRE(wait_until([&] { return (tab = gui.window->findChild<ui::ProgramDiffTab*>()) != nullptr; }));
  const ui::Toast* toast = test::toast_in(gui.window.get());
  CHECK((toast == nullptr || !toast->isVisible() || !toast->text().startsWith(QStringLiteral("Opening"))));
}

TEST_CASE("With no program the Differences panel says so; with no diff it offers Diff Against…; a diff's rows take its place until its tab closes" * doctest::timeout(300)) {
  TempDir d;
  Gui gui;
  ui::DifferencesPanel* panel = gui.window->differences();
  REQUIRE(panel != nullptr);
  // Its first row is its bar, to ride in its area's title bar: the kinds, the filter, the buttons.
  ads::CDockWidget* dock = gui.window->dock_manager()->findDockWidget(QStringLiteral("differences"));
  REQUIRE(dock != nullptr);
  QWidget* header = gui.window->panel_header(dock);
  REQUIRE(header != nullptr);
  auto* filter = header->findChild<QLineEdit*>(QStringLiteral("PanelFilter"));
  REQUIRE(filter != nullptr);
  CHECK(filter->placeholderText() == QStringLiteral("Filter…"));
  CHECK(header->findChild<ui::ChoiceChip*>() != nullptr);
  QStringList buttons;
  for (auto* b : header->findChildren<QPushButton*>()) buttons << b->text();
  CHECK(buttons == QStringList{QStringLiteral("Apply")});
  QStringList icons;
  for (auto* b : header->findChildren<QToolButton*>()) icons << b->accessibleName();
  CHECK(icons.contains(QStringLiteral("Ignore")));
  CHECK(icons.contains(QStringLiteral("Undo ignore")));
  // No program: the empty state in the rows' place, and nothing to diff yet.
  auto* stack = panel->findChild<ui::EmptyStack*>();
  REQUIRE(stack != nullptr);
  CHECK_FALSE(stack->showing_content());
  CHECK(stack->state()->title() == QStringLiteral("No program open"));
  CHECK(stack->state()->text() == QStringLiteral("Open a program to diff it against another version or program."));
  CHECK(stack->state()->buttons().empty());

  const std::filesystem::path gpr = copy_project(kStem, d.path());
  if (gpr.empty()) return;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O2g"));
  std::shared_ptr<ui::ProgramDocument> b = open_program(gui, program_path("O0g"));
  // A program and no diff: Diff Against… makes one.
  CHECK_FALSE(stack->showing_content());
  CHECK(stack->state()->title() == QStringLiteral("No diff"));
  CHECK(stack->state()->text() == QStringLiteral("Diff this program against another version or program to list what differs."));
  REQUIRE(stack->state()->buttons().size() == 1);
  CHECK(stack->state()->buttons().front()->action() == gui.window->commands().action(QStringLiteral("compare.diff_against")));
  ui::ProgramDiffTab* tab = gui.window->open_diff(a, b, diff::DiffAlign::Same, {});
  REQUIRE(tab != nullptr);
  REQUIRE(wait_until([&] { return !tab->session()->updating(); }));
  REQUIRE(tab->session()->result().has_value());
  // A diff: its rows.
  CHECK(panel->session() == tab->session().get());
  CHECK(stack->showing_content());
  CHECK(panel->tree()->topLevelItemCount() > 0);
  // Its tab closed, the diff goes with it, and so do its rows.
  gui.window->editor().close_requested(tab);
  // The tab goes with deleteLater, which the event loop runs and processEvents doesn't.
  CHECK(wait_until([&] {
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    return !stack->showing_content();
  }, 10000));
  CHECK(panel->session() == nullptr);
  CHECK(panel->tree()->topLevelItemCount() == 0);
  CHECK(stack->state()->title() == QStringLiteral("No diff"));
}
