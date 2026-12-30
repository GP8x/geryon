// The Matches tab matches and ports in the background over copies of both programs: the window
// takes events meanwhile, the tab shows the work in place, the result is what a match or a port
// done at once gives, Stop ends it, closing the programs is safe, and an edit of either program
// matches again by itself.
#include <doctest/doctest.h>

#include <QCoreApplication>
#include <QItemSelectionModel>
#include <QPointer>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>

#include <cstdlib>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/changeset/changeset.hh"
#include "geryon/compare/compare_settings.hh"
#include "geryon/compare/match_store.hh"
#include "geryon/compare/port.hh"
#include "geryon/compare/program_match.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/matches_tab.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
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

const std::string kStem = "programs-x86_64-linux-gnu-0c95ea1a";
/// A build of bitops in the project: O0g, the one ported into, or O2g.
QString program_path(const char* build) { return QString::fromStdString("/" + kStem + "/" + build + "/bitops"); }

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

/// A task's row in the workspace's task list, or null.
const ui::Task* row_of(const Gui& gui, ui::CopyTaskId id) { return gui.window->workspace().tasks().from("copy:" + std::to_string(id)); }

/// Waits for the match under way to land.
bool matched(ui::MatchesTab* tab) { return wait_until([tab] { return !tab->matching(); }, 120000); }

/// Every match the tab starts, as it starts.
std::shared_ptr<std::vector<ui::CopyTaskId>> watch_matches(ui::MatchesTab* tab) {
  auto started = std::make_shared<std::vector<ui::CopyTaskId>>();
  QObject::connect(tab, &ui::EditorTab::state_changed, tab, [tab, started] {
    if (tab->matching() && (started->empty() || started->back() != tab->match_task())) started->push_back(tab->match_task());
  });
  return started;
}

/// The function at `entry` of `doc` renamed, as one step of undo.
void rename_function(ui::ProgramDocument& doc, program::Address entry, const std::string& name) {
  const program::Function* f = doc.listing().function_at(entry);
  REQUIRE(f != nullptr);
  REQUIRE(f->symbol != nullptr);
  changeset::ChangeSet rename;
  changeset::Item item;
  item.op = "rename";
  item.fields = {{"address", changeset::Value::text(f->entry.str())},
                 {"name", changeset::Value::text(doc.listing().symbols().name(*f->symbol))},
                 {"new_name", changeset::Value::text(name)}};
  rename.items.push_back(item);
  REQUIRE(doc.apply_changeset(rename));
}

/// The pairs the tab keeps are the ones a match gives, field by field.
void check_same(const compare::KeptMatches& kept, const compare::ProgramMatch& expected) {
  REQUIRE(kept.pairs.size() == expected.functions.size());
  for (std::size_t i = 0; i < expected.functions.size(); ++i) {
    const compare::FunctionMatch& got = kept.pairs[i].match;
    const compare::FunctionMatch& want = expected.functions[i];
    INFO("pair " << i << ": " << want.a.str() << " with " << want.b.str());
    CHECK(got.a == want.a);
    CHECK(got.b == want.b);
    CHECK(got.by == want.by);
    CHECK(got.similarity == want.similarity);
    CHECK(got.confidence == want.confidence);
  }
  CHECK(kept.only_a == expected.only_a);
  CHECK(kept.only_b == expected.only_b);
  REQUIRE(kept.data.size() == expected.data.size());
  for (std::size_t i = 0; i < expected.data.size(); ++i) {
    CHECK(kept.data[i].a == expected.data[i].a);
    CHECK(kept.data[i].b == expected.data[i].b);
  }
}

/// The newest of the Review panel's runs whose title starts so, or null.
const ui::ReviewRun* review_run(const ui::AiWork& work, const QString& title_start) {
  const ui::ReviewRun* found = nullptr;
  for (const ui::ReviewRun& r : work.review()) {
    if (!r.ai && r.title.startsWith(title_start)) found = &r;
  }
  return found;
}

/// The port's items in the Review panel are `expected`'s, as the panel takes them in.
void check_same_review(ui::AiWork& work, ui::ProgramDocument& into, const changeset::ChangeSet& expected) {
  const ui::ReviewRun* ported = review_run(work, QStringLiteral("Port from "));
  REQUIRE(ported != nullptr);
  const QString ported_id = ported->id;
  REQUIRE(work.review_changes(into, expected, QStringLiteral("Expected"), QStringLiteral("Expected")));
  ported = nullptr;
  for (const ui::ReviewRun& r : work.review()) {
    if (r.id == ported_id) ported = &r;
  }
  const ui::ReviewRun* wanted = review_run(work, QStringLiteral("Expected"));
  REQUIRE(ported != nullptr);
  REQUIRE(wanted != nullptr);
  REQUIRE(ported->items.size() == wanted->items.size());
  for (std::size_t i = 0; i < wanted->items.size(); ++i) {
    INFO("item " << i << ": " << changeset::item_to_json(wanted->items[i].proposal.item));
    CHECK(ported->items[i].proposal.item == wanted->items[i].proposal.item);
  }
}

/// Port's choices for names alone.
compare::PortOptions names_only() {
  compare::PortOptions options;
  options.signature = compare::PortOptions::Signature::None;
  options.comments.clear();
  options.labels = options.tags = options.data_labels = options.data_types = false;
  return options;
}

}  // namespace

TEST_CASE("Match Programs matches in the background: the tab shows it in place, the window takes events meanwhile, and the pairs are a match's done at once" *
          doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O0g"));
  std::shared_ptr<ui::ProgramDocument> b = open_program(gui, program_path("O2g"));

  ui::MatchesTab* tab = gui.window->open_matches(a, b);
  REQUIRE(tab != nullptr);
  // Under way as the tab opens: the pairs' place says so, the button is its Stop, the tab works.
  REQUIRE(tab->matching());
  CHECK(tab->working());
  CHECK_FALSE(tab->pairs_view()->showing_content());
  CHECK(tab->pairs_view()->state()->working());
  CHECK(tab->pairs_view()->state()->title() == QStringLiteral("Matching O0g/bitops with O2g/bitops"));
  CHECK(tab->match_button()->text() == QStringLiteral("Stop"));
  const ui::CopyTaskId id = tab->match_task();
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  CHECK(row->kind == ui::TaskKind::Compare);
  CHECK(row->title == "Matching O0g/bitops with O2g/bitops");
  // The window's events go on while it runs.
  std::optional<bool> ticked_while_matching;
  QTimer::singleShot(0, tab, [&] { ticked_while_matching = tab->matching(); });
  REQUIRE(matched(tab));
  REQUIRE(ticked_while_matching.has_value());
  CHECK(*ticked_while_matching);
  CHECK(tab->pairs_view()->showing_content());
  CHECK(tab->match_button()->text() == QStringLiteral("Match Again"));
  CHECK_FALSE(tab->working());
  CHECK_FALSE(tab->out_of_date());
  CHECK(row_of(gui, id)->state == ui::TaskState::Succeeded);
  CHECK(tab->status() == QStringLiteral("%1 pairs").arg(tab->matches().pairs.size()));

  // What the window's own programs give, matched here at once.
  auto expected = compare::match_programs(a->listing(), b->listing(), compare::match_options(*gui.store));
  REQUIRE(expected);
  REQUIRE(expected->functions.size() > 3);
  check_same(tab->matches(), *expected);
  CHECK(tab->table()->rowCount() == static_cast<int>(expected->functions.size()));
}

TEST_CASE("Match Again has a row in the task list over the last pairs shown out of date; an edit matches again by itself, with no row, and a comment doesn't" *
          doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O0g"));
  std::shared_ptr<ui::ProgramDocument> b = open_program(gui, program_path("O2g"));
  ui::MatchesTab* tab = gui.window->open_matches(a, b);
  REQUIRE(tab != nullptr);
  REQUIRE(matched(tab));
  const int rows = tab->table()->rowCount();
  REQUIRE(rows > 3);
  const auto started = watch_matches(tab);

  // By hand: a row, and the pairs stay, out of date, until the new ones land.
  tab->rematch(false);
  REQUIRE(tab->matching());
  const ui::CopyTaskId by_hand = tab->match_task();
  const ui::Task* row = row_of(gui, by_hand);
  REQUIRE(row != nullptr);
  CHECK(row->title == "Matching O0g/bitops with O2g/bitops");
  CHECK(tab->pairs_view()->showing_content());
  CHECK(tab->table()->rowCount() == rows);
  CHECK(tab->out_of_date());
  CHECK(tab->status() == QStringLiteral("Matching O0g/bitops with O2g/bitops: the pairs shown are out of date"));
  REQUIRE(matched(tab));
  CHECK_FALSE(tab->out_of_date());
  CHECK(row_of(gui, by_hand)->state == ui::TaskState::Succeeded);
  started->clear();

  // A pair the user accepted, which the next match takes as it is.
  const compare::KeptPair first = tab->matches().pairs.front();
  REQUIRE(tab->select(first.match.a));
  tab->accept();
  CHECK_FALSE(tab->matching());

  // A comment changes no pair: nothing runs.
  REQUIRE(b->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(first.match.b, edit::CommentKind::Pre, "seen while matching"); }));
  wait_until([] { return false; }, ui::MatchesTab::kRematchAfterEditMs + 1500);
  CHECK(started->empty());
  CHECK_FALSE(tab->matching());

  // A name does: once the edits settle, the match runs again by itself, quietly.
  const std::size_t rows_before = gui.window->workspace().tasks().tasks().size();
  rename_function(*b, first.match.b, "renamed_while_matching");
  REQUIRE(wait_until([&] { return !started->empty(); }, 60000));
  const ui::CopyTaskId quiet = started->front();
  CHECK(quiet != by_hand);
  CHECK(row_of(gui, quiet) == nullptr);
  REQUIRE(matched(tab));
  CHECK(row_of(gui, quiet) == nullptr);
  CHECK(gui.window->workspace().tasks().tasks().size() == rows_before);
  CHECK(started->size() == 1);
  CHECK_FALSE(tab->out_of_date());
  // It matched the program as it is now: B's function has its new name in the table.
  REQUIRE(tab->select(first.match.a));
  CHECK(tab->table()->item(tab->table()->currentRow(), 1)->text() == QStringLiteral("renamed_while_matching"));
}

TEST_CASE("Stop ends a match: the first one stopped says so in place with Match Again, and a later one leaves the last pairs" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O0g"));
  std::shared_ptr<ui::ProgramDocument> b = open_program(gui, program_path("O2g"));
  ui::MatchesTab* tab = gui.window->open_matches(a, b);
  REQUIRE(tab != nullptr);
  REQUIRE(tab->matching());
  const ui::CopyTaskId first = tab->match_task();
  // Its button is its Stop.
  tab->match_button()->click();
  REQUIRE(matched(tab));
  CHECK_FALSE(tab->pairs_view()->showing_content());
  CHECK_FALSE(tab->pairs_view()->state()->working());
  CHECK(tab->pairs_view()->state()->title() == QStringLiteral("The match was stopped"));
  CHECK(tab->status() == QStringLiteral("The match was stopped"));
  CHECK(tab->match_button()->text() == QStringLiteral("Match Again"));
  CHECK(tab->matches().pairs.empty());
  const ui::Task* row = row_of(gui, first);
  REQUIRE(row != nullptr);
  CHECK(row->state == ui::TaskState::Canceled);
  // The way on in its place matches again.
  const QList<ui::ActionButton*> again = tab->pairs_view()->state()->buttons();
  REQUIRE(again.size() == 1);
  CHECK(again.front()->text() == QStringLiteral("Match Again"));
  const auto started = watch_matches(tab);
  again.front()->click();
  REQUIRE(wait_until([&] { return !started->empty(); }, 10000));
  REQUIRE(matched(tab));
  CHECK(tab->pairs_view()->showing_content());
  const std::size_t pairs = tab->matches().pairs.size();
  REQUIRE(pairs > 3);

  // A later one stopped: the last pairs stay, and aren't out of date any more.
  tab->rematch(false);
  REQUIRE(tab->matching());
  CHECK(tab->out_of_date());
  tab->stop_match();
  REQUIRE(matched(tab));
  CHECK(tab->pairs_view()->showing_content());
  CHECK_FALSE(tab->out_of_date());
  CHECK(tab->matches().pairs.size() == pairs);
  CHECK(tab->table()->rowCount() == static_cast<int>(pairs));
  CHECK(tab->status() == QStringLiteral("The match was stopped"));
}

TEST_CASE("Closing the programs while they're matched stops the match and waits for it, and the window goes on" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  QPointer<ui::ProgramDocument> a, b;
  QPointer<ui::MatchesTab> tab;
  ui::CopyTaskId id = 0;
  {
    std::shared_ptr<ui::ProgramDocument> held_a = open_program(gui, program_path("O0g"));
    std::shared_ptr<ui::ProgramDocument> held_b = open_program(gui, program_path("O2g"));
    a = held_a.get();
    b = held_b.get();
    tab = gui.window->open_matches(held_a, held_b);
    REQUIRE(tab != nullptr);
    REQUIRE(tab->matching());
    id = tab->match_task();
    CHECK(ui::copy_task_state(id) == ui::TaskState::Running);
  }
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id row_id = row->id;
  // The tab and the programs close; the programs go once nothing holds them.
  gui.window->close_all_tabs();
  REQUIRE(wait_until([&] {
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    return tab == nullptr && a == nullptr && b == nullptr;
  }));
  CHECK_FALSE(ui::copy_task_state(id).has_value());
  const ui::Task* over = gui.window->workspace().tasks().find(row_id);
  REQUIRE(over != nullptr);
  CHECK(over->state == ui::TaskState::Canceled);
  // The window goes on.
  wait_until([] { return false; }, 300);
  std::shared_ptr<ui::ProgramDocument> again = open_program(gui, program_path("O0g"));
  CHECK(again->loaded());
}

TEST_CASE("Port runs in the background over copies, its changes in the Review panel are a port's done at once, and Stop ends it" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O0g"));
  std::shared_ptr<ui::ProgramDocument> b = open_program(gui, program_path("O2g"));
  ui::MatchesTab* tab = gui.window->open_matches(a, b);
  REQUIRE(tab != nullptr);
  REQUIRE(matched(tab));
  // A name B has that A hasn't, on a pair the user accepted; the match that edit brings lands first.
  const compare::KeptPair renamed = tab->matches().pairs.front();
  REQUIRE(tab->select(renamed.match.a));
  tab->accept();
  const auto started = watch_matches(tab);
  rename_function(*b, renamed.match.b, "ported_in_the_background");
  REQUIRE(wait_until([&] { return !started->empty(); }, 60000));
  REQUIRE(matched(tab));
  const compare::KeptMatches kept = tab->matches();
  std::vector<compare::FunctionMatch> pairs;
  for (const compare::KeptPair& p : kept.pairs) {
    if (p.state != compare::PairState::Rejected) pairs.push_back(p.match);
  }
  REQUIRE_FALSE(pairs.empty());
  const compare::PortOptions options = names_only();

  std::optional<Result<QString>> said;
  const auto port = tab->port_with(ui::MatchesTab::PortPairs::AllNotRejected, options, [&](const Result<QString>& r) { said = r; });
  REQUIRE_MESSAGE(port, (port ? "" : port.error().message));
  REQUIRE(tab->porting());
  CHECK(tab->working());
  CHECK(tab->port_button()->text() == QStringLiteral("Stop"));
  const QString porting = (pairs.size() == 1 ? QStringLiteral("Porting %1 pair from O2g/bitops") : QStringLiteral("Porting %1 pairs from O2g/bitops")).arg(pairs.size());
  CHECK(tab->status() == porting);
  const ui::CopyTaskId id = tab->port_task();
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  CHECK(row->kind == ui::TaskKind::Compare);
  CHECK(row->title == porting.toStdString());
  // One at a time.
  CHECK_FALSE(tab->port_with(ui::MatchesTab::PortPairs::AllNotRejected, options).has_value());
  std::optional<bool> ticked_while_porting;
  QTimer::singleShot(0, tab, [&] { ticked_while_porting = tab->porting(); });
  // What the window's own programs give, ported here at once: they're as the port's copies are.
  auto expected = compare::port(a->listing(), b->listing(), pairs, kept.data, b->path().toStdString(), options);
  REQUIRE(expected);
  REQUIRE_FALSE(expected->changes.items.empty());
  REQUIRE(wait_until([&] { return said.has_value(); }, 120000));
  REQUIRE(ticked_while_porting.has_value());
  CHECK(*ticked_while_porting);
  REQUIRE_MESSAGE(*said, (*said ? "" : said->error().message));
  CHECK(said->value().contains(QStringLiteral("for review")));
  CHECK_FALSE(tab->porting());
  CHECK(tab->port_button()->text() == QStringLiteral("Port…"));
  CHECK(row_of(gui, id)->state == ui::TaskState::Succeeded);
  ui::AiWork& work = gui.window->workspace().ai().work();
  check_same_review(work, *a, expected->changes);

  // Stopped: nothing goes to review, the row says so, and the button is Port… again.
  const std::size_t runs = work.review().size();
  said.reset();
  REQUIRE(tab->port_with(ui::MatchesTab::PortPairs::AllNotRejected, options, [&](const Result<QString>& r) { said = r; }).has_value());
  const ui::CopyTaskId stopped = tab->port_task();
  tab->port_button()->click();
  REQUIRE(wait_until([&] { return said.has_value(); }, 60000));
  REQUIRE_FALSE(said->has_value());
  CHECK(said->error().code == Errc::Canceled);
  CHECK(work.review().size() == runs);
  CHECK(row_of(gui, stopped)->state == ui::TaskState::Canceled);
  CHECK_FALSE(tab->porting());
  CHECK(tab->port_button()->text() == QStringLiteral("Port…"));
}

TEST_CASE("Port with the variables decompiles each pair over the copies' own decompilers, as the programs' own would" * doctest::timeout(600)) {
  TempDir d;
  const std::filesystem::path gpr = copy_project(d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  std::shared_ptr<ui::ProgramDocument> a = open_program(gui, program_path("O0g"));
  std::shared_ptr<ui::ProgramDocument> b = open_program(gui, program_path("O2g"));
  ui::MatchesTab* tab = gui.window->open_matches(a, b);
  REQUIRE(tab != nullptr);
  REQUIRE(matched(tab));
  // Two pairs chosen in the table.
  QTableWidget* table = tab->table();
  REQUIRE(table->rowCount() > 3);
  table->selectionModel()->select(QItemSelection(table->model()->index(0, 0), table->model()->index(1, 0)),
                                  QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
  std::vector<compare::FunctionMatch> pairs;
  for (const int r : {0, 1}) pairs.push_back(tab->matches().pairs[table->item(r, 0)->data(Qt::UserRole).toULongLong()].match);
  compare::PortOptions options = names_only();
  options.names = false;
  options.variables = compare::PortOptions::Variables::Skeleton;

  std::optional<Result<QString>> said;
  const auto port = tab->port_with(ui::MatchesTab::PortPairs::Selected, options, [&](const Result<QString>& r) { said = r; });
  REQUIRE_MESSAGE(port, (port ? "" : port.error().message));
  CHECK(tab->status() == QStringLiteral("Porting 2 pairs from O2g/bitops"));
  std::optional<bool> ticked_while_porting;
  QTimer::singleShot(0, tab, [&] { ticked_while_porting = tab->porting(); });
  REQUIRE(wait_until([&] { return said.has_value(); }, 300000));
  REQUIRE(ticked_while_porting.has_value());
  CHECK(*ticked_while_porting);
  REQUIRE_MESSAGE(*said, (*said ? "" : said->error().message));

  // The same pairs ported at once, each side decompiled by its program's own decompiler.
  auto from_a = a->synchronous_decompiler(), from_b = b->synchronous_decompiler();
  const compare::PortDecompile decompile = [&](const listing::ListingModel& m, const program::Function& f) -> Result<std::shared_ptr<const decomp::DecodedFunction>> {
    auto r = (&m == &a->listing() ? from_a : from_b)(f);
    if (!r) return std::unexpected(r.error());
    return std::make_shared<const decomp::DecodedFunction>(std::move(*r));
  };
  auto expected = compare::port(a->listing(), b->listing(), pairs, tab->matches().data, b->path().toStdString(), options, decompile);
  REQUIRE(expected);
  if (expected->changes.items.empty()) {
    CHECK(said->value().startsWith(QStringLiteral("Nothing to port")));
  } else {
    // Every pair had its decompiles, as at once: none left without its variables that weren't there.
    CHECK(said->value().contains(QStringLiteral("without their variables")) == !expected->skipped.empty());
    check_same_review(gui.window->workspace().ai().work(), *a, expected->changes);
  }
}
