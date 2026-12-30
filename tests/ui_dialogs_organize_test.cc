// Organize in the Program Trees panel works on a copy of the program in the background: the
// window stays live meanwhile, the tree it makes is the one the synchronous code made, it applies
// only if the program hasn't changed since it started (else a toast offers Run again), it waits
// for analysis to be over, and Stop and closing the program end it.
#include <doctest/doctest.h>

#include <QAction>
#include <QCoreApplication>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QTimer>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "geryon/analysis/manager.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/organize.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/program_trees_panel.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/tasks.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::wait_until;

namespace {

const std::string kStem = "programs-x86_64-linux-gnu-96217183";
const QString kProgram = QString::fromStdString("/" + kStem + "/O2g/hello");
const std::string kByDominance = "Organizing hello by Dominance";

/// A copy of the corpus project in `into`: its .gpr, or empty without the corpus or a Ghidra to
/// read its languages from.
std::filesystem::path copy_project(const std::filesystem::path& into) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  if (!std::filesystem::exists(projects / (kStem + ".gpr")) || !test::real_ghidra()) return {};
  std::filesystem::copy(projects / (kStem + ".gpr"), into / (kStem + ".gpr"));
  std::filesystem::copy(projects / (kStem + ".rep"), into / (kStem + ".rep"), std::filesystem::copy_options::recursive);
  return into / (kStem + ".gpr");
}

/// hello open in a shown window, its Program Trees panel showing its first tree.
struct Opened {
  std::shared_ptr<ui::ProgramDocument> document;
  ui::ListingView* view = nullptr;
  ui::ProgramTreesPanel* panel = nullptr;
};

Opened open_hello(Gui& gui, const std::filesystem::path& gpr) {
  REQUIRE(gui.window->open_project(gpr));
  gui.window->open_program(kProgram);
  const auto shown = [&] {
    const ui::ProgramTab* tab = gui.window->workspace().find_tab(kProgram);
    return tab != nullptr && tab->document() != nullptr && tab->document()->loaded() && tab->view() != nullptr;
  };
  REQUIRE(wait_until(shown));
  gui.window->show();
  Opened o;
  const ui::ProgramTab* tab = gui.window->workspace().find_tab(kProgram);
  o.document = tab->document();
  o.view = tab->view();
  QAction* panel_shown = gui.window->commands().action("view.panel.program_trees");
  REQUIRE(panel_shown != nullptr);
  if (!panel_shown->isChecked()) panel_shown->trigger();
  o.panel = gui.window->program_panels().program_trees();
  REQUIRE(o.panel != nullptr);
  REQUIRE(wait_until([&] { return o.panel->tree() == "Program Tree" && o.panel->paths().contains("/.text"); }, 30000));
  return o;
}

/// A tree as lines, its root first: each node's path, and a fragment's ranges. Empty without
/// such a tree.
std::vector<std::string> shape(const ui::ProgramDocument& doc, const std::string& tree) {
  auto trees = doc.program().program_trees();
  REQUIRE(trees);
  const auto t = std::ranges::find(*trees, tree, &program::ProgramTree::name);
  if (t == trees->end()) return {};
  std::vector<std::string> out;
  std::function<void(std::int64_t, const std::string&, int)> walk = [&](std::int64_t group, const std::string& path, int depth) {
    std::string line = path.empty() ? std::string("/") : path;
    if (group < 0) {
      if (const auto r = t->ranges.find(-group); r != t->ranges.end()) {
        for (const auto& [first, last] : r->second) line += " " + first.str() + "-" + last.str();
      }
    }
    out.push_back(line);
    if (group < 0 || depth > 64) return;
    if (const auto c = t->children.find(group); c != t->children.end()) {
      for (const std::int64_t child : c->second) {
        const auto& names = child < 0 ? t->fragments : t->modules;
        const auto name = names.find(child < 0 ? -child : child);
        walk(child, path + "/" + (name != names.end() ? name->second : std::string("?")), depth + 1);
      }
    }
  };
  walk(0, "", 0);
  return out;
}

bool has_tree(const ui::ProgramDocument& doc, const std::string& tree) {
  auto trees = doc.program().program_trees();
  return trees && std::ranges::find(*trees, tree, &program::ProgramTree::name) != trees->end();
}

/// The ChangeSet Organize made on the window's thread before it moved off it: from the listing in
/// front, as it is now.
changeset::ChangeSet organized_here(listing::ListingModel& model, const changeset::OrganizeOptions& options) {
  auto nodes = changeset::organize(model, options);
  REQUIRE(nodes);
  REQUIRE_FALSE(nodes->empty());
  auto cs = changeset::organize_changeset(model, options, *nodes);
  REQUIRE(cs);
  return std::move(*cs);
}

/// The latest row of that title in the window's task list, or null.
const ui::Task* row_titled(const Gui& gui, const std::string& title) {
  const ui::Task* found = nullptr;
  for (const ui::Task* t : gui.window->workspace().tasks().tasks()) {
    if (t->title == title && (found == nullptr || t->id > found->id)) found = t;
  }
  return found;
}

/// The line over the tree while the program shown is being organized, and what it says.
QWidget* organizing_bar(const ui::ProgramTreesPanel& panel) { return panel.findChild<QWidget*>(QStringLiteral("ProgramTreesOrganizing")); }
QString organizing_text(const ui::ProgramTreesPanel& panel) {
  const auto* label = panel.findChild<QLabel*>(QStringLiteral("ProgramTreesOrganizingText"));
  return label != nullptr ? label->text() : QString();
}

/// A named function of the program's own: not an external or a thunk.
const program::Function* some_function(const ui::ProgramDocument& doc) {
  for (const program::Function& f : doc.listing().functions().all()) {
    if (!f.external && !f.thunked && f.symbol != nullptr && doc.listing().containing(f.entry)) return &f;
  }
  return nullptr;
}

}  // namespace

TEST_CASE("Organize works on a copy while the window stays live, and makes the tree the synchronous code made" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  Opened o = open_hello(gui, gpr);
  ui::ProgramDocument& doc = *o.document;
  REQUIRE_FALSE(has_tree(doc, "By Dominance"));
  changeset::OrganizeOptions options;
  options.kind = changeset::OrganizeKind::Dominance;
  options.counts_in_names = gui.store->get(ui::keys::program_trees_organize_counts);
  const changeset::ChangeSet expected = organized_here(o.view->model(), options);

  REQUIRE(o.panel->select_path("/"));
  o.panel->organize(QStringLiteral("dominance"));
  // Under way, not done: the panel says so over the tree, which is as it was.
  CHECK(o.panel->organizing());
  REQUIRE(organizing_bar(*o.panel) != nullptr);
  CHECK(organizing_bar(*o.panel)->isVisibleTo(o.panel));
  CHECK(organizing_text(*o.panel) == QString::fromStdString(kByDominance));
  CHECK_FALSE(has_tree(doc, "By Dominance"));
  CHECK(o.panel->tree() == "Program Tree");
  // The window takes its events meanwhile: a timer set now fires before the tree is made.
  std::optional<bool> fired_before_tree;
  QTimer::singleShot(0, o.panel, [&] { fired_before_tree = !has_tree(doc, "By Dominance"); });
  REQUIRE(wait_until([&] { return !o.panel->organizing(); }, 120000));
  REQUIRE(fired_before_tree.has_value());
  CHECK(*fired_before_tree);
  CHECK_FALSE(organizing_bar(*o.panel)->isVisibleTo(o.panel));

  // Applied as one step, the new tree shown, the row saying where it went.
  REQUIRE(has_tree(doc, "By Dominance"));
  CHECK(o.panel->tree() == "By Dominance");
  CHECK(doc.undo_name() == QString::fromStdString(expected.label));
  const ui::Task* row = row_titled(gui, kByDominance);
  REQUIRE(row != nullptr);
  CHECK(row->state == ui::TaskState::Succeeded);
  CHECK(row->result == "Organized into By Dominance");
  const std::vector<std::string> made = shape(doc, "By Dominance");
  CHECK(made.size() > 3);

  // The same tree as the ChangeSet made on the window's thread gives.
  REQUIRE(doc.undo());
  REQUIRE_FALSE(has_tree(doc, "By Dominance"));
  REQUIRE(doc.apply_changeset(expected));
  CHECK(shape(doc, "By Dominance") == made);
}

TEST_CASE("Organize in place under a node works on the node's addresses as the copy has them, and makes the tree the synchronous code made" *
          doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  Opened o = open_hello(gui, gpr);
  ui::ProgramDocument& doc = *o.document;
  REQUIRE(gui.store->set(ui::keys::program_trees_organize_in_place.name, true, settings::Scope::User));
  REQUIRE(o.panel->select_path("/.text"));
  const program::AddressSet text = o.panel->selected_addresses();
  REQUIRE_FALSE(text.empty());
  changeset::OrganizeOptions options;
  options.kind = changeset::OrganizeKind::Dominance;
  options.counts_in_names = gui.store->get(ui::keys::program_trees_organize_counts);
  options.in_place = true;
  options.tree = "Program Tree";
  options.within = text;
  const changeset::ChangeSet expected = organized_here(o.view->model(), options);
  const std::vector<std::string> before = shape(doc, "Program Tree");

  o.panel->organize(QStringLiteral("dominance"));
  CHECK(o.panel->organizing());
  REQUIRE(wait_until([&] { return !o.panel->organizing(); }, 120000));
  const std::vector<std::string> made = shape(doc, "Program Tree");
  CHECK(made != before);
  CHECK(o.panel->tree() == "Program Tree");
  const ui::Task* row = row_titled(gui, kByDominance);
  REQUIRE(row != nullptr);
  CHECK(row->state == ui::TaskState::Succeeded);

  REQUIRE(doc.undo());
  REQUIRE(shape(doc, "Program Tree") == before);
  REQUIRE(doc.apply_changeset(expected));
  CHECK(shape(doc, "Program Tree") == made);
}

TEST_CASE("An edit made while Organize runs leaves the program as it is and offers Run again, which then applies" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  Opened o = open_hello(gui, gpr);
  ui::ProgramDocument& doc = *o.document;
  const program::Function* f = some_function(doc);
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;

  REQUIRE(o.panel->select_path("/"));
  o.panel->organize(QStringLiteral("dominance"));
  REQUIRE(o.panel->organizing());
  // An edit after its copy was taken.
  REQUIRE(doc.edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(at, edit::CommentKind::Pre, "made while it ran"); }));
  REQUIRE(wait_until([&] { return !o.panel->organizing(); }, 120000));
  // Nothing applied: the edit is the last step, and there's no new tree.
  CHECK_FALSE(has_tree(doc, "By Dominance"));
  CHECK(doc.undo_name() == "Comment");
  CHECK(o.panel->tree() == "Program Tree");
  const ui::Task* row = row_titled(gui, kByDominance);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id first_row = row->id;
  CHECK(row->state == ui::TaskState::Failed);
  CHECK(row->result == "Not applied: hello changed while it ran");
  REQUIRE(wait_until([&] { return test::toast_in(gui.window.get()) != nullptr; }, 5000));
  ui::Toast* toast = test::toast_in(gui.window.get());
  CHECK(toast->text() == "hello changed while it was being organized, so nothing was applied");
  REQUIRE(toast->action_button() != nullptr);
  CHECK(toast->action_button()->text() == "Run again");

  // Run again: over the program as it is now, with nothing in its way it's applied.
  REQUIRE(test::press_toast(gui.window.get(), QStringLiteral("Run again")));
  CHECK(o.panel->organizing());
  REQUIRE(wait_until([&] { return !o.panel->organizing(); }, 120000));
  CHECK(has_tree(doc, "By Dominance"));
  CHECK(o.panel->tree() == "By Dominance");
  const ui::Task* again = row_titled(gui, kByDominance);
  REQUIRE(again != nullptr);
  CHECK(again->id != first_row);
  CHECK(again->state == ui::TaskState::Succeeded);
  // One step of its own, the edit kept under it.
  REQUIRE(doc.undo());
  CHECK_FALSE(has_tree(doc, "By Dominance"));
  CHECK(doc.undo_name() == "Comment");
  CHECK(doc.listing().comment_at(at, static_cast<int>(edit::CommentKind::Pre)) == std::optional<std::string>("made while it ran"));
}

TEST_CASE("Stop ends an Organize: nothing is applied, its row says it was stopped, and the panel is as it was" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  Opened o = open_hello(gui, gpr);
  ui::ProgramDocument& doc = *o.document;
  const QStringList paths = o.panel->paths();
  const bool could_undo = doc.can_undo();

  REQUIRE(o.panel->select_path("/"));
  o.panel->organize(QStringLiteral("dominance"));
  REQUIRE(o.panel->organizing());
  auto* stop = o.panel->findChild<QPushButton*>(QStringLiteral("ProgramTreesOrganizingStop"));
  REQUIRE(stop != nullptr);
  REQUIRE(stop->isEnabled());
  stop->click();
  CHECK_FALSE(stop->isEnabled());  // until it has stopped
  REQUIRE(wait_until([&] { return !o.panel->organizing(); }, 60000));
  CHECK_FALSE(organizing_bar(*o.panel)->isVisibleTo(o.panel));
  CHECK_FALSE(has_tree(doc, "By Dominance"));
  CHECK(doc.can_undo() == could_undo);
  CHECK(o.panel->tree() == "Program Tree");
  CHECK(o.panel->paths() == paths);
  const ui::Task* row = row_titled(gui, kByDominance);
  REQUIRE(row != nullptr);
  CHECK(row->state == ui::TaskState::Canceled);
  // Nothing lands later, and the panel works on.
  wait_until([] { return false; }, 300);
  CHECK_FALSE(has_tree(doc, "By Dominance"));
  CHECK(o.panel->select_path("/.text"));
  o.panel->new_folder();
  CHECK(o.panel->paths().contains("/New Folder"));
}

TEST_CASE("Closing the program while it's organized stops it, calls nothing back, and leaves the panel showing nothing" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  Opened o = open_hello(gui, gpr);
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();

  REQUIRE(o.panel->select_path("/"));
  o.panel->organize(QStringLiteral("dominance"));
  REQUIRE(o.panel->organizing());
  const ui::Task* row = row_titled(gui, kByDominance);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id row_id = row->id;

  // The program closes with its tab, once nothing holds it.
  const QPointer<ui::ProgramDocument> closing(o.document.get());
  o.document.reset();
  gui.window->close_all_tabs();
  REQUIRE(wait_until([&] {
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    return closing == nullptr;
  }));
  CHECK_FALSE(o.panel->organizing());
  CHECK_FALSE(organizing_bar(*o.panel)->isVisibleTo(o.panel));
  const ui::Task* stopped = tasks.find(row_id);
  REQUIRE(stopped != nullptr);
  CHECK(stopped->state == ui::TaskState::Canceled);
  CHECK(stopped->result == "hello was closed");
  // Nothing comes back later, and the panel shows no program.
  wait_until([] { return false; }, 500);
  CHECK(o.panel->paths().isEmpty());
  CHECK(tasks.find(row_id)->state == ui::TaskState::Canceled);
}

TEST_CASE("Organize asked while the program is analyzed waits for analysis to be over, then applies; Stopped while it waits, it never runs" *
          doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  Opened o = open_hello(gui, gpr);
  ui::ProgramDocument& doc = *o.document;
  const QString waits = QStringLiteral("Organizing hello by Dominance once analysis is done");

  // A run of analysis that goes on until it's let go (for a minute at most).
  std::atomic<bool> working = false, let_go = false;
  bool over = false;
  QObject::connect(&doc, &ui::ProgramDocument::analysis_finished, o.panel, [&](const QString&, bool) { over = true; });
  REQUIRE(doc.start_analysis({}, std::nullopt, std::nullopt, {}, [&](analysis::Manager&) -> Result<void> {
    working = true;
    for (int i = 0; i < 12000 && !let_go; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    return {};
  }));
  REQUIRE(doc.analyzing());

  // Asked and stopped while it waits: nothing runs, then or later.
  REQUIRE(o.panel->select_path("/"));
  o.panel->organize(QStringLiteral("dominance"));
  REQUIRE(o.panel->organizing());
  CHECK(organizing_text(*o.panel) == waits);
  auto* stop = o.panel->findChild<QPushButton*>(QStringLiteral("ProgramTreesOrganizingStop"));
  REQUIRE(stop != nullptr);
  stop->click();
  CHECK_FALSE(o.panel->organizing());
  CHECK_FALSE(organizing_bar(*o.panel)->isVisibleTo(o.panel));

  // Asked again: it waits while analysis goes on, no copy taken and no row yet.
  o.panel->organize(QStringLiteral("dominance"));
  REQUIRE(o.panel->organizing());
  CHECK(organizing_bar(*o.panel)->isVisibleTo(o.panel));
  CHECK(organizing_text(*o.panel) == waits);
  REQUIRE(wait_until([&] { return working.load(); }, 60000));
  wait_until([] { return false; }, 300);
  CHECK(doc.analyzing());
  CHECK(o.panel->organizing());
  CHECK(row_titled(gui, kByDominance) == nullptr);
  CHECK_FALSE(has_tree(doc, "By Dominance"));

  // Analysis over: it starts, and applies.
  let_go = true;
  REQUIRE(wait_until([&] { return over; }, 60000));
  REQUIRE(wait_until([&] { return !o.panel->organizing(); }, 120000));
  CHECK(has_tree(doc, "By Dominance"));
  CHECK(o.panel->tree() == "By Dominance");
  const ui::Task* row = row_titled(gui, kByDominance);
  REQUIRE(row != nullptr);
  CHECK(row->state == ui::TaskState::Succeeded);
  // Only the one asked again ran.
  int rows = 0;
  for (const ui::Task* t : gui.window->workspace().tasks().tasks()) rows += t->title == kByDominance ? 1 : 0;
  CHECK(rows == 1);
  CHECK_FALSE(has_tree(doc, "By Dominance (2)"));
}
