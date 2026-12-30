// Comparisons: what a choice changes and where it's taken from, the bar in a narrow tab, and
// deciding on matched pairs.

#include <doctest/doctest.h>

#include <QAction>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPainter>
#include <QPushButton>
#include <QScrollBar>
#include <QTabBar>
#include <QTableWidget>
#include <QTest>
#include <QToolButton>
#include <QTreeWidget>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "geryon/changeset/changeset.hh"
#include "geryon/compare/function_diff.hh"
#include "geryon/compare/match_store.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/compare_tab.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/matches_tab.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_diff_view.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"
#include "ghidra_fixture.hh"
#include "compare/compare_parts.hh"
#include "overlays/overlay_paint.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::wait_until;

namespace {

/// Two builds of one program open in a window: A its O0, B its O2.
struct TwoBuilds {
  TempDir dir;
  std::unique_ptr<Gui> gui;
  std::array<std::shared_ptr<ui::ProgramDocument>, 2> docs;

  /// False without the corpus, or a Ghidra to read its languages from.
  bool open() {
    const std::string stem = "programs-x86_64-linux-gnu-0c95ea1a";
    const char* env = std::getenv("GERYON_CORPUS_DIR");
    const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
    const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
    if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return false;
    std::filesystem::copy(projects / (stem + ".gpr"), dir.path() / (stem + ".gpr"));
    std::filesystem::copy(projects / (stem + ".rep"), dir.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
    gui = std::make_unique<Gui>();
    REQUIRE(gui->window->open_project(dir.path() / (stem + ".gpr")));
    for (std::size_t side = 0; side < 2; ++side) {
      const QString path = QString::fromStdString("/" + stem + (side == 0 ? "/O0g/bitops" : "/O2g/bitops"));
      gui->window->open_program(path);
      REQUIRE(wait_until([&] {
        const ui::ProgramTab* tab = gui->window->workspace().find_tab(path);
        return tab != nullptr && tab->document() != nullptr && tab->document()->loaded() && tab->view() != nullptr;
      }));
      docs[side] = gui->window->workspace().find_tab(path)->document();
    }
    return true;
  }
  [[nodiscard]] program::Address function(int side, const std::string& name) const {
    const listing::ListingModel& m = docs[static_cast<std::size_t>(side)]->listing();
    for (const program::Function& f : m.functions().all()) {
      if (!f.external && f.symbol != nullptr && m.symbols().name(*f.symbol) == name) return f.entry;
    }
    return {};
  }
  [[nodiscard]] std::string name_at(int side, program::Address entry) const {
    const listing::ListingModel& m = docs[static_cast<std::size_t>(side)]->listing();
    return m.symbols().name(*m.function_at(entry)->symbol);
  }
};

/// A menu's entries as they read, submenus' titles too.
QStringList entries(const QMenu& menu) {
  QStringList out;
  for (const QAction* a : menu.actions()) {
    if (!a->isSeparator()) out << a->text();
  }
  return out;
}

QAction* entry(const QMenu& menu, const QString& start) {
  for (QAction* a : menu.actions()) {
    if (a->text().startsWith(start)) return a;
  }
  return nullptr;
}

}  // namespace

TEST_CASE("A comparison's Apply says which program is changed and from where, and changes that one" * doctest::timeout(300)) {
  TwoBuilds two;
  if (!two.open()) return;
  const std::array<program::Address, 2> at{two.function(0, "corpus_main"), two.function(1, "corpus_main")};
  REQUIRE(at[0].valid());
  REQUIRE(at[1].valid());
  const std::int64_t id = two.docs[0]->listing().function_at(at[0])->symbol->id;
  REQUIRE(two.docs[0]->edit(QStringLiteral("Rename"), [&](edit::Editor& e) { return e.rename_symbol(id, "named_in_a", two.docs[0]->listing().symbols().user_source); }));
  ui::CompareTab* tab = two.gui->window->open_compare(two.docs[0], at[0], two.docs[1], at[1]);
  REQUIRE(tab != nullptr);
  auto* button = tab->findChild<QToolButton*>(QStringLiteral("CompareApply"));
  REQUIRE(button != nullptr);
  REQUIRE(button->menu() != nullptr);
  Q_EMIT button->menu()->aboutToShow();
  // Two ways, each a menu of its own that names both programs, and nothing that doesn't say.
  const QString into_a = QStringLiteral("Take from B (O2g/bitops) into A (O0g/bitops)"), into_b = QStringLiteral("Take from A (O0g/bitops) into B (O2g/bitops)");
  CHECK(entries(*button->menu()) == QStringList{into_a, into_b});
  const QAction* way = entry(*button->menu(), into_b);
  REQUIRE(way != nullptr);
  REQUIRE(way->menu() != nullptr);
  QAction* name = entry(*way->menu(), QStringLiteral("Name"));
  REQUIRE(name != nullptr);
  name->trigger();
  CHECK(two.name_at(1, at[1]) == "named_in_a");
  CHECK(two.name_at(0, at[0]) == "named_in_a");
  CHECK(tab->apply_status() == QStringLiteral("Took the name from O0g/bitops into O2g/bitops"));
  // The other way, once B has a name of its own again.
  REQUIRE(two.docs[1]->undo());
  Q_EMIT button->menu()->aboutToShow();
  const QAction* back = entry(*button->menu(), into_a);
  REQUIRE(back != nullptr);
  REQUIRE(back->menu() != nullptr);
  entry(*back->menu(), QStringLiteral("Name"))->trigger();
  CHECK(two.name_at(0, at[0]) == "corpus_main");
  CHECK(two.name_at(1, at[1]) == "corpus_main");
}

TEST_CASE("In a narrow tab a comparison's views are all in reach, no button's name is cut, and what there's no room for is under the ···" * doctest::timeout(300)) {
  Gui gui;
  QWidget host;
  auto* tab = new ui::CompareTab(*gui.store, host.font(), &host);
  QAction explain(QStringLiteral("Explain the Change"));
  explain.setIconText(QStringLiteral("Explain"));
  tab->add_tool_action(&explain);
  host.show();
  auto* views = tab->findChild<QTabBar*>();
  REQUIRE(views != nullptr);
  QWidget* bar = views->parentWidget();
  auto* more = bar->findChild<QToolButton*>(QStringLiteral("BarMore"));
  REQUIRE(more != nullptr);
  for (const ui::CompareTab::View view : {ui::CompareTab::View::Listing, ui::CompareTab::View::Graph}) {
    tab->show_view(view);
    for (const int width : {1400, 850, 561, 420}) {
      INFO("view " << static_cast<int>(view) << ", " << width << " px");
      host.resize(width, 500);
      tab->resize(width, 500);
      QCoreApplication::processEvents();
      REQUIRE(bar->width() == width);
      CHECK(views->count() == 3);
      if (view == ui::CompareTab::View::Listing) {
        // B's name is over B's rows, wherever the middle is now.
        const auto* rows = tab->findChild<QTableWidget*>();
        const auto* heads = tab->findChild<ui::SideHeads*>();
        REQUIRE(rows != nullptr);
        REQUIRE(heads != nullptr);
        const int second = rows->viewport()->mapTo(tab, QPoint(rows->columnViewportPosition(2), 0)).x();
        CHECK(std::abs(heads->label(1)->mapTo(tab, QPoint()).x() - second - ui::space(ui::Space::S)) <= 1);
      }
      for (int i = 0; i < views->count(); ++i) {
        CHECK(views->rect().contains(views->tabRect(i)));
        CHECK(views->tabRect(i).width() >= views->fontMetrics().horizontalAdvance(views->tabText(i)));
      }
      CHECK(bar->rect().contains(views->geometry()));
      // Every button is whole and in the bar, or its command is in the ···'s menu.
      Q_EMIT more->menu()->aboutToShow();
      const QStringList under = more->isVisible() ? entries(*more->menu()) : QStringList{};
      for (const QToolButton* b : bar->findChildren<QToolButton*>(QString(), Qt::FindDirectChildrenOnly)) {
        const QString name = b->text().isEmpty() ? b->toolTip() : b->text();
        INFO("button " << name.toStdString());
        if (b->isVisible()) {
          CHECK(b->width() >= b->sizeHint().width());
          CHECK(bar->rect().contains(b->geometry()));
        }
      }
      for (const QString& name : {QStringLiteral("Apply"), QStringLiteral("Options"), QStringLiteral("Swap"), QStringLiteral("Explain")}) {
        INFO("command " << name.toStdString());
        const auto buttons = bar->findChildren<QToolButton*>(QString(), Qt::FindDirectChildrenOnly);
        const bool shown = std::ranges::any_of(buttons, [&](const QToolButton* b) { return b->isVisible() && b->text() == name; });
        CHECK((shown || std::ranges::any_of(under, [&](const QString& entry) { return entry.startsWith(name); })));
      }
    }
  }
}

TEST_CASE("Deciding on pairs: every one selected is decided, the next is current and the list stays there; A, R and M work in the tab" * doctest::timeout(300)) {
  TwoBuilds two;
  if (!two.open()) return;
  ui::MainWindow& window = *two.gui->window;
  window.show();
  window.activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(&window));
  ui::MatchesTab* tab = window.open_matches(two.docs[0], two.docs[1]);
  REQUIRE(tab != nullptr);
  REQUIRE(wait_until([&] { return !tab->matching(); }));
  QTableWidget* table = tab->table();
  const int rows = table->rowCount();
  REQUIRE(rows > 8);
  // Each of these does one thing: none looks as if it had a menu.
  int deciding = 0;
  for (const QToolButton* b : tab->findChildren<QToolButton*>()) {
    if (b->text() != QStringLiteral("Accept Pair") && b->text() != QStringLiteral("Reject Pair") && b->text() != QStringLiteral("Pair by Hand")) continue;
    ++deciding;
    CHECK(b->actions().size() == 1);
  }
  CHECK(deciding == 3);
  const auto states = [&](compare::PairState state) {
    return std::ranges::count_if(tab->matches().pairs, [state](const compare::KeptPair& p) { return p.state == state; });
  };
  // Three pairs near the end selected, and rejected at once: the one after them is next, in
  // sight, not the list's first.
  const int first = rows - 5;
  table->setCurrentCell(first, 0);
  table->selectionModel()->select(QItemSelection(table->model()->index(first, 0), table->model()->index(first + 2, table->columnCount() - 1)), QItemSelectionModel::ClearAndSelect);
  const QString after = table->item(first + 3, 0)->text();
  tab->reject();
  CHECK(states(compare::PairState::Rejected) == 3);
  REQUIRE(table->currentRow() >= 0);
  CHECK(table->item(table->currentRow(), 0)->text() == after);
  CHECK(table->currentRow() == first + 3);
  CHECK(table->viewport()->rect().intersects(table->visualItemRect(table->currentItem())));
  // The keys the buttons' tips show, with the table in front, where the window has other commands
  // on two of them.
  table->setFocus();
  QTest::keyClick(table, Qt::Key_A);
  CHECK(states(compare::PairState::Accepted) == 1);
  QTest::keyClick(table, Qt::Key_R);
  CHECK(states(compare::PairState::Rejected) == 4);
  if (tab->only_a()->count() > 0 && tab->only_b()->count() > 0) {
    tab->only_a()->setCurrentRow(0);
    tab->only_b()->setCurrentRow(0);
    tab->only_b()->setFocus();
    QTest::keyClick(tab->only_b(), Qt::Key_M);
    CHECK(tab->matches().pairs.size() == static_cast<std::size_t>(rows) + 1);
  }
}

TEST_CASE("A row under overlays has the topmost's color over it and a bar for each under it, and the cursor's line still shows" * doctest::timeout(300)) {
  // Two layers over a row: the lower one's color isn't mixed in, it's a bar at the left.
  const QColor page(0x11, 0x13, 0x18), red(0xff, 0, 0, 36), blue(0, 0, 0xff, 36);
  QImage drawn(200, 20, QImage::Format_ARGB32_Premultiplied);
  drawn.fill(page);
  {
    QPainter p(&drawn);
    ui::paint_overlays(p, QRectF(0, 0, 200, 20), {red, blue}, 2);
  }
  const QColor over = drawn.pixelColor(150, 10);
  CHECK(over.blue() > page.blue());
  CHECK(over.red() <= page.red());
  CHECK(drawn.pixelColor(0, 10) == QColor(0xff, 0, 0));
  CHECK(drawn.pixelColor(20, 10) == over);
  const QColor ground = ui::overlay_ground({red, blue}, page);
  CHECK(std::abs(ground.blue() - over.blue()) <= 2);
  CHECK(std::abs(ground.red() - over.red()) <= 2);

  // In the listing: the cursor's row is told from the others under the same overlay.
  TwoBuilds two;
  if (!two.open()) return;
  ui::MainWindow& window = *two.gui->window;
  window.resize(1400, 900);
  window.show();
  ui::ListingView* view = window.workspace().find_tab(two.docs[1]->path())->view();
  REQUIRE(view != nullptr);
  REQUIRE(view->overlays() != nullptr);
  const listing::ListingModel& model = two.docs[1]->listing();
  std::array<program::Address, 6> units{two.function(1, "corpus_main")};
  for (std::size_t i = 1; i < units.size(); ++i) units[i] = program::Address{units[0].space, model.unit_end(units[i - 1]).offset + 1};
  program::AddressSet over_some;
  over_some.add(units[2], model.unit_end(units[4]));
  view->overlays()->set_highlight(over_some);
  view->go_to(units[3]);
  // What most of a row is on, right of its text.
  const auto row_color = [&](program::Address unit) {
    const QImage image = view->viewport()->grab().toImage();
    const auto at = view->field_rect(unit, "Address");
    REQUIRE(at.has_value());
    const double dpr = image.devicePixelRatio();
    std::map<QRgb, int> seen;
    for (int x = image.width() / 2; x < image.width() * 9 / 10; ++x) ++seen[image.pixel(x, static_cast<int>(at->center().y() * dpr))];
    return QColor(std::ranges::max_element(seen, {}, [](const auto& s) { return s.second; })->first);
  };
  QCoreApplication::processEvents();
  const QColor plain = row_color(units[5]), covered = row_color(units[2]), current = row_color(units[3]);
  CHECK(covered != plain);
  CHECK(current != covered);
  CHECK(row_color(units[4]) == covered);
}

TEST_CASE("Merge lists what can be merged first and says beside the others why not; none is chosen until you choose, and nothing jumps" * doctest::timeout(300)) {
  TwoBuilds two;
  if (!two.open()) return;
  ui::MainWindow& window = *two.gui->window;
  window.show();
  auto types = changeset::from_json(R"({"changeset": 1, "items": [
      {"op": "type_define", "kind": "enum", "path": "/m/into", "length": 1, "values": [{"name": "A", "value": 1}]},
      {"op": "type_define", "kind": "enum", "path": "/m/a_refused", "length": 1, "values": [{"name": "A", "value": 7}]},
      {"op": "type_define", "kind": "enum", "path": "/m/b_taken", "length": 1, "values": [{"name": "B", "value": 2}]}]})");
  REQUIRE(types);
  REQUIRE(two.docs[1]->apply_changeset(*types));
  window.commands().action(QStringLiteral("view.panel.data_types"))->trigger();
  ui::DataTypesPanel* panel = window.program_panels().data_types();
  REQUIRE(panel != nullptr);
  REQUIRE(wait_until([&] { return panel->select(QStringLiteral("bitops"), "/m/into"); }));
  QStringList order, why;
  bool lit = true, off = false, held = false, taken = false, still = true;
  const auto met = test::answer_modals({[&](QWidget* card) {
    auto* field = card->findChild<QLineEdit*>(QStringLiteral("PickField"));
    auto* list = card->findChild<QTreeWidget*>(QStringLiteral("PickerList"));
    auto* accept = card->findChild<QPushButton*>(QStringLiteral("PickerAccept"));
    if (field == nullptr || list == nullptr || accept == nullptr) return test::press(Qt::Key_Escape)(card);
    lit = list->currentItem() != nullptr;
    off = !accept->isEnabled();
    QTreeWidgetItem *refused = nullptr, *fits = nullptr;
    for (int i = 0; i < list->topLevelItemCount(); ++i) {
      QTreeWidgetItem* row = list->topLevelItem(i);
      order << row->text(0);
      why << row->text(4);
      if (row->text(0) == QStringLiteral("a_refused")) refused = row;
      if (row->text(0) == QStringLiteral("b_taken")) fits = row;
    }
    if (refused == nullptr || fits == nullptr) return test::press(Qt::Key_Escape)(card);
    // From a row that's refused to one that isn't, and to a filter that leaves one: the list and
    // the buttons stay where they are.
    list->setCurrentItem(refused);
    QCoreApplication::processEvents();
    held = !accept->isEnabled();
    const QRect button = accept->geometry();
    const int tall = list->height();
    list->setCurrentItem(fits);
    QCoreApplication::processEvents();
    taken = accept->isEnabled();
    still = still && accept->geometry() == button;
    field->setText(QStringLiteral("b_taken"));
    QCoreApplication::processEvents();
    still = still && accept->geometry() == button && list->height() == tall;
    accept->click();
  }});
  CHECK(panel->merge_selected().isEmpty());
  CHECK(met->stuck == 0);
  CHECK_FALSE(lit);
  CHECK(off);
  CHECK(held);
  CHECK(taken);
  CHECK(still);
  REQUIRE(order.contains(QStringLiteral("a_refused")));
  CHECK(order.indexOf(QStringLiteral("b_taken")) < order.indexOf(QStringLiteral("a_refused")));
  CHECK(why.value(order.indexOf(QStringLiteral("b_taken"))).isEmpty());
  CHECK(why.value(order.indexOf(QStringLiteral("a_refused"))).contains(QStringLiteral("different values")));
  const program::DataTypeRecord* into = two.docs[1]->listing().types().listed_named("/m/into");
  REQUIRE(into != nullptr);
  CHECK(into->values.size() == 2);
}

TEST_CASE("Asking the AI with no model connected says that, and leads to where one is connected" * doctest::timeout(300)) {
  TwoBuilds two;
  if (!two.open()) return;
  ui::MainWindow& window = *two.gui->window;
  window.show();
  REQUIRE(window.workspace().ai().profiles().profiles.empty());
  ui::CompareTab* tab = window.open_compare(two.docs[0], two.function(0, "corpus_main"), two.docs[1], two.function(1, "corpus_main"));
  REQUIRE(tab != nullptr);
  REQUIRE(wait_until([&] { return tab->c_ready(); }));
  window.commands().action(QStringLiteral("compare.ai.explain"))->trigger();
  CHECK(test::said(window).contains(QStringLiteral("No model is connected")));
  REQUIRE(wait_until([&] { return test::toast_in(&window) != nullptr; }));
  CHECK(test::press_toast(&window, QStringLiteral("Connect…")));
  const auto* card = window.ai_commands().assistant()->findChild<QWidget*>(QStringLiteral("AiSetup"));
  REQUIRE(card != nullptr);
  CHECK(wait_until([&] { return card->isVisible(); }));
}

TEST_CASE("Ignoring a difference goes on to the next one, with the rows opened still open; the diff's colors are explained over it" * doctest::timeout(300)) {
  TwoBuilds two;
  if (!two.open()) return;
  ui::MainWindow& window = *two.gui->window;
  window.show();
  ui::ProgramDiffTab* tab = window.open_diff(two.docs[1], two.docs[0], diff::DiffAlign::Same, {});
  REQUIRE(tab != nullptr);
  ui::DiffSession& session = *tab->session();
  REQUIRE(wait_until([&] { return !session.updating(); }));
  REQUIRE(session.result().has_value());
  auto* legend = tab->findChild<QWidget*>(QStringLiteral("DiffLegend"));
  REQUIRE(legend != nullptr);
  CHECK(legend->isVisible());
  // All its words and numbers in a narrow tab too.
  window.resize(1080, 700);
  CHECK(wait_until([&] { return tab->width() < 640 && legend->width() >= legend->sizeHint().width(); }));
  QTreeWidget* tree = window.differences()->tree();
  std::vector<QString> starts;
  const auto rows = [&] {
    std::vector<QTreeWidgetItem*> out;
    for (int g = 0; g < tree->topLevelItemCount(); ++g) {
      for (int r = 0; r < tree->topLevelItem(g)->childCount(); ++r) out.push_back(tree->topLevelItem(g)->child(r));
    }
    return out;
  };
  const std::vector<QTreeWidgetItem*> before = rows();
  REQUIRE(before.size() > 4);
  for (const QTreeWidgetItem* row : before) starts.push_back(row->data(0, Qt::UserRole).toString());
  // A preview's lines: the code's font, on red what only A has, on green what only B has.
  before[3]->setExpanded(true);
  REQUIRE(before[3]->childCount() > 0);
  for (int i = 0; i < before[3]->childCount(); ++i) {
    const QTreeWidgetItem* line = before[3]->child(i);
    const char* on = line->text(0).startsWith(QLatin1Char('-')) ? "compare.only_a" : "compare.only_b";
    CHECK(line->background(0).color() == two.gui->themes->color(on));
    CHECK(line->font(0).family() == ui::code_font().family());
  }
  tree->clearSelection();
  tree->setCurrentItem(before[1]);
  before[1]->setSelected(true);
  window.differences()->ignore_selected();
  QCoreApplication::processEvents();
  const std::vector<QTreeWidgetItem*> after = rows();
  REQUIRE(after.size() == before.size() - 1);
  REQUIRE(tree->currentItem() != nullptr);
  CHECK(tree->currentItem()->data(0, Qt::UserRole).toString() == starts[2]);
  CHECK(after[2]->data(0, Qt::UserRole).toString() == starts[3]);
  CHECK(after[2]->isExpanded());
  CHECK(tab->view(0)->cursor_address().str() == starts[2].toStdString());
}
