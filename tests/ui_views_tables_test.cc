// The table panels: columns that show what they hold, and a place kept through edits, clicks and
// the mouse passing over.
#include <QClipboard>
#include <QHeaderView>
#include <QLineEdit>
#include <QPainter>
#include <QSignalSpy>
#include <QTreeView>
#include <QTreeWidget>

#include "geryon/edit/editor.hh"
#include "DockWidget.h"

#include "geryon/ui/call_trees_panel.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/symbol_tree_panel.hh"
#include "geryon/ui/table_panel.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

struct Tables : Talk {
  ui::ListingView* listing = nullptr;
  program::Address corpus_main;

  explicit Tables(const std::filesystem::path& projects, bool second = false) : Talk(projects, second) {
    window->commands().action(QStringLiteral("assistant.toggle"))->trigger();
    window->resize(1512, 911);
    listing = tab->view();
    corpus_main = *listing->model().find("corpus_main");
    listing->go_to(corpus_main);
    QCoreApplication::processEvents();
  }
  /// A panel's table, opened and in front.
  ui::TablePanel& panel(const char* id) const {
    ui::TablePanel* p = window->program_panels().table(id);
    REQUIRE(p != nullptr);
    if (!p->isVisible()) window->commands().action(QStringLiteral("view.panel.") + QLatin1String(id))->trigger();
    REQUIRE(wait_for([&] { return p->isVisible() && p->shown_rows() > 0; }, 10000));
    QCoreApplication::processEvents();
    return *p;
  }
};

QString title(const ui::TablePanel& panel, int column) { return panel.view()->model()->headerData(column, Qt::Horizontal).toString(); }

/// What a panel's columns cut short, but cells over 40 characters (a size's bar may shorten, its
/// number not): "Type: EXTERNAL_REF".
QStringList cut(const ui::TablePanel& panel) {
  QTreeView* v = panel.view();
  const QHeaderView* h = v->header();
  QStyleOptionViewItem option;
  option.initFrom(v->viewport());
  option.font = v->font();
  QStringList out;
  for (int c = 0; c < h->count(); ++c) {
    for (int r = 0; r < std::min(v->model()->rowCount(), 60); ++r) {
      const QModelIndex at = v->model()->index(r, c);
      const QString text = at.data().toString();
      if (text.size() <= 40 && panel.delegate()->least_width(option, at) > v->columnWidth(c)) out << title(panel, c) + QStringLiteral(": ") + text;
    }
  }
  return out;
}

/// The first and the last column of `picture` where anything is drawn on its ground; -1 where nothing is.
std::pair<int, int> drawn(const QPixmap& picture) {
  const QImage image = picture.toImage();
  const QRgb ground = image.pixel(0, 0);
  std::pair<int, int> at{-1, -1};
  for (int x = 0; x < image.width(); ++x) {
    bool any = false;
    for (int y = 0; y < image.height() && !any; ++y) any = image.pixel(x, y) != ground;
    if (!any) continue;
    if (at.first < 0) at.first = x;
    at.second = x;
  }
  return at;
}

/// The columns whose title doesn't begin where their cells do, or for numbers end there, as drawn:
/// a letter's own margin aside.
QStringList off_its_cells(ui::TablePanel& panel) {
  QTreeView* v = panel.view();
  const QHeaderView* h = v->header();
  QStringList out;
  for (int c = 0; c < h->count(); ++c) {
    const bool number = v->model()->headerData(c, Qt::Horizontal, Qt::TextAlignmentRole).value<Qt::Alignment>().testFlag(Qt::AlignRight);
    if (number && h->isSortIndicatorShown() && h->sortIndicatorSection() == c) continue;  // the arrow is at the end
    const int wide = h->sectionSize(c);
    const auto title_at = drawn(v->header()->grab(QRect(h->sectionViewportPosition(c), 0, wide, h->height() - 2)));
    int cells_at = number ? -1 : wide;
    for (int r = 0; r < std::min(v->model()->rowCount(), 20); ++r) {
      const QModelIndex at = v->model()->index(r, c);
      if (at.siblingAtColumn(0).data(ui::CursorRole).toBool() || at.data().toString().isEmpty()) continue;
      const auto cell = drawn(v->viewport()->grab(v->visualRect(at)));
      if (cell.first >= 0) cells_at = number ? std::max(cells_at, cell.second) : std::min(cells_at, cell.first);
    }
    if (cells_at < 0 || cells_at == wide || title_at.first < 0) continue;  // no cells to stand over
    const int apart = (number ? title_at.second : title_at.first) - cells_at;
    if (std::abs(apart) > 2) out << QStringLiteral("%1 by %2").arg(title(panel, c)).arg(apart);
  }
  return out;
}

}  // namespace

TEST_CASE("Each table gives its spare room to the column of free text, and cuts no other" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects);
  REQUIRE(t.tab->document()->edit(QStringLiteral("Bookmark"), [&](edit::Editor& e) { return e.set_bookmark(t.corpus_main, "Note", "Places to look", "where it starts"); }));
  for (const auto& [id, stretches] : std::initializer_list<std::pair<const char*, const char*>>{{"strings", "String Value"},
                                                                                               {"data", "Data"},
                                                                                               {"references", "Code Unit"},
                                                                                               {"symbol_table", "Name"},
                                                                                               {"memory_map", "Name"},
                                                                                               {"relocations", "Name"},
                                                                                               {"bookmarks", "Description"}}) {
    CAPTURE(id);
    ui::TablePanel& panel = t.panel(id);
    const QHeaderView* h = panel.view()->header();
    QString widths, taking;
    for (int c = 0; c < h->count(); ++c) {
      widths += QStringLiteral("%1 %2%3 | ").arg(title(panel, c)).arg(h->sectionSize(c)).arg(h->sectionResizeMode(c) == QHeaderView::Stretch ? QStringLiteral("*") : QString());
      if (h->sectionResizeMode(c) == QHeaderView::Stretch) taking = title(panel, c);
    }
    CAPTURE(widths.toStdString());
    CHECK(taking.toStdString() == stretches);
    CHECK_FALSE(h->stretchLastSection());
    const QString short_of = cut(panel).join(QStringLiteral(" | "));
    CAPTURE(short_of.toStdString());
    CHECK(short_of.isEmpty());
    // A header sits over its cells: at the right for numbers.
    QStringList apart;
    for (int c = 0; c < h->count(); ++c) {
      const auto cells = panel.view()->model()->index(0, c).data(Qt::TextAlignmentRole).value<Qt::Alignment>();
      const auto head = panel.view()->model()->headerData(c, Qt::Horizontal, Qt::TextAlignmentRole).value<Qt::Alignment>();
      if ((head & Qt::AlignHorizontal_Mask) != (cells & Qt::AlignHorizontal_Mask)) apart << title(panel, c);
    }
    const std::string misplaced = apart.join(QStringLiteral(" | ")).toStdString();
    CHECK(misplaced == std::string());
    const std::string shifted = off_its_cells(panel).join(QStringLiteral(" | ")).toStdString();
    CHECK(shifted == std::string());
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) panel.grab().save(QString::fromLocal8Bit(shots) + QStringLiteral("/table-%1.png").arg(QLatin1String(id)));
  }
}

TEST_CASE("An edit leaves the tables where they were: the rows chosen, the one at the keyboard, the widths; another program's edit leaves them alone" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects, true);
  t.window->open_program(QStringLiteral("/programs-x86_64-linux-gnu-96217183/O2g/hello2"));
  QCoreApplication::processEvents();
  t.window->editor().show_tab(t.tab);
  QCoreApplication::processEvents();
  ui::TablePanel& functions = t.panel("functions");
  QTreeView* v = functions.view();
  REQUIRE(v->model()->rowCount() >= 6);
  v->setCurrentIndex(v->model()->index(3, 0));
  v->selectionModel()->select(v->model()->index(5, 0), QItemSelectionModel::Select | QItemSelectionModel::Rows);
  // A column that isn't the stretching one, dragged.
  const int sized = v->header()->sectionResizeMode(1) == QHeaderView::Interactive ? 1 : 2;
  v->setColumnWidth(sized, v->columnWidth(sized) + 37);
  const std::vector<program::Address> chosen = functions.selected_addresses();
  REQUIRE(chosen.size() == 2);
  const QString current = v->currentIndex().data().toString();
  const int width = v->columnWidth(sized);
  const auto rename = [](ui::ProgramTab* tab, const char* from, const char* to) {
    const auto at = tab->view()->model().find(from);
    REQUIRE(at);
    const program::Function* f = tab->view()->model().function_at(*at);
    REQUIRE(f != nullptr);
    const std::int64_t id = f->symbol->id;
    REQUIRE(tab->document()->edit(QStringLiteral("Rename"), [&](edit::Editor& e) { return e.rename_symbol(id, to, tab->view()->model().symbols().analysis_source); }));
  };
  rename(t.tab, "corpus_main", "renamed_main");
  QCoreApplication::processEvents();
  CHECK(functions.selected_addresses() == chosen);
  CHECK(v->currentIndex().data().toString() == current);
  CHECK(v->columnWidth(sized) == width);

  ui::ProgramTab* other = nullptr;
  for (ui::ProgramTab* tab : t.window->editor().tabs()) {
    if (tab != t.tab) other = tab;
  }
  REQUIRE(other != nullptr);
  if (other->view() == nullptr) {
    t.window->editor().show_tab(other);
    REQUIRE(wait_for([&] { return other->view() != nullptr; }));
    t.window->editor().show_tab(t.tab);
    QCoreApplication::processEvents();
  }
  QSignalSpy again(v->model(), &QAbstractItemModel::modelReset);
  rename(other, "corpus_main", "renamed_there");
  QCoreApplication::processEvents();
  CHECK(again.isEmpty());
}

TEST_CASE("The Memory Map shows a block split or renamed" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects);
  const ui::TablePanel& map = t.panel("memory_map");
  const int blocks = map.shown_rows();
  const program::Address at{t.corpus_main.space, t.corpus_main.offset & ~std::uint64_t{0xf}};
  REQUIRE(t.tab->document()->edit(QStringLiteral("Split"), [&](edit::Editor& e) { return e.split_block_at(at); }));
  QCoreApplication::processEvents();
  CHECK(map.shown_rows() == blocks + 1);
}

TEST_CASE("The References panel keeps its list when one of its rows is clicked" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects);
  ui::ProgramPanels& panels = t.window->program_panels();
  panels.show_references_to(t.corpus_main);
  ui::TablePanel& references = t.panel("references");
  const int rows = references.shown_rows();
  REQUIRE(rows > 0);
  QTreeView* v = references.view();
  const QString first = v->model()->index(0, 0).data().toString();
  // A row that's somewhere in the program: the call in main.
  QModelIndex call;
  for (int r = 0; r < v->model()->rowCount() && !call.isValid(); ++r) {
    for (int c = 0; c < v->model()->columnCount(); ++c) {
      if (v->model()->index(r, c).data().toString() == QStringLiteral("main")) call = v->model()->index(r, c);
    }
  }
  REQUIRE(call.isValid());
  QTest::mouseClick(v->viewport(), Qt::LeftButton, Qt::NoModifier, v->visualRect(call).center());
  QCoreApplication::processEvents();
  CHECK(t.listing->cursor_address() != t.corpus_main);  // it went there
  REQUIRE(panels.references_address());
  CHECK(*panels.references_address() == t.corpus_main);
  CHECK(references.shown_rows() == rows);
  CHECK(v->model()->index(0, 0).data().toString() == first);
}

TEST_CASE("A row's buttons come over its end and move nothing in it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects);
  const ui::TablePanel& map = t.panel("memory_map");
  QTreeView* v = map.view();
  const int last = v->header()->logicalIndex(v->header()->count() - 1);
  const QModelIndex at = v->model()->index(0, last);
  // Where there's ink, by column, with the mouse on the row and not.
  const QSize cell(180, 28);
  const auto inked = [&](bool over) {
    QStyleOptionViewItem option;
    option.initFrom(v->viewport());
    option.font = v->font();
    option.rect = QRect(QPoint(), cell);
    option.widget = v;
    option.state = QStyle::State_Enabled | QStyle::State_Active;
    if (over) option.state |= QStyle::State_MouseOver;
    QImage image(cell, QImage::Format_RGB32);
    image.fill(v->palette().color(QPalette::Base));
    {
      QPainter p(&image);
      map.delegate()->paint(&p, option, at);
    }
    std::vector<bool> out;
    const QColor paper = image.pixelColor(60, 3);
    for (int x = 0; x < cell.width() - 80; ++x) {
      bool ink = false;
      for (int y = 6; y < cell.height() - 6 && !ink; ++y) {
        const QColor c = image.pixelColor(x, y);
        ink = std::abs(c.red() - paper.red()) + std::abs(c.green() - paper.green()) + std::abs(c.blue() - paper.blue()) > 90;
      }
      out.push_back(ink);
    }
    return out;
  };
  CAPTURE(title(map, last).toStdString());
  CHECK(inked(true) == inked(false));
}

TEST_CASE("A column dragged stays where it was let go" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects);
  const ui::TablePanel& strings = t.panel("strings");
  QHeaderView* h = strings.view()->header();
  REQUIRE(h->count() >= 4);
  const auto shown = [&] {
    QStringList out;
    for (int visual = 0; visual < h->count(); ++visual) out << title(strings, h->logicalIndex(visual));
    return out;
  };
  QStringList wanted = shown();
  wanted.move(3, 0);
  h->moveSection(3, 0);
  QCoreApplication::processEvents();
  CHECK(shown() == wanted);
  QCoreApplication::processEvents();
  CHECK(shown() == wanted);
}

TEST_CASE("A table by its keys: Ctrl+F to the filter, Down to the rows, Escape clears then goes back, Ctrl+C copies" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects);
  t.window->show();
  t.window->activateWindow();
  const ui::TablePanel& strings = t.panel("strings");
  QTreeView* v = strings.view();
  QLineEdit* filter = strings.filter_box();
  REQUIRE(filter != nullptr);
  v->setFocus();
  QTest::keyClick(v, Qt::Key_F, Qt::ControlModifier);
  CHECK(filter->hasFocus());
  QTest::keyClicks(filter, QStringLiteral("a"));
  QTest::keyClick(filter, Qt::Key_Down);
  CHECK(v->hasFocus());
  CHECK(v->currentIndex().isValid());
  QTest::keyClick(v, Qt::Key_C, Qt::ControlModifier);
  CHECK_FALSE(strings.selected_text().isEmpty());
  CHECK(QGuiApplication::clipboard()->text() == strings.selected_text());
  filter->setFocus();
  QTest::keyClick(filter, Qt::Key_Escape);
  CHECK(filter->text().isEmpty());
  CHECK(filter->hasFocus());
  QTest::keyClick(filter, Qt::Key_Escape);
  CHECK(v->hasFocus());
}

TEST_CASE("References deleted from the panel say so, with the way back; with no row chosen there's nothing to delete" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects);
  ui::ProgramPanels& panels = t.window->program_panels();
  panels.show_references_to(t.corpus_main);
  const ui::TablePanel& references = t.panel("references");
  const int rows = references.shown_rows();
  QAction* remove = t.window->commands().action(QStringLiteral("references.delete"));
  references.view()->clearSelection();
  references.view()->selectionModel()->setCurrentIndex({}, QItemSelectionModel::Clear);
  CHECK_FALSE(remove->isEnabled());
  QModelIndex call;
  for (int r = 0; r < references.view()->model()->rowCount() && !call.isValid(); ++r) {
    for (int c = 0; c < references.view()->model()->columnCount(); ++c) {
      if (references.view()->model()->index(r, c).data().toString() == QStringLiteral("main")) call = references.view()->model()->index(r, 0);
    }
  }
  REQUIRE(call.isValid());
  references.view()->setCurrentIndex(call);
  REQUIRE(remove->isEnabled());
  remove->trigger();
  QCoreApplication::processEvents();
  CHECK(references.shown_rows() == rows - 1);
  CHECK(said(*t.window) == QStringLiteral("Deleted 1 reference"));
  REQUIRE(press_toast(t.window, QStringLiteral("Undo")));
  CHECK(wait_for([&] { return references.shown_rows() == rows; }, 5000));
}

TEST_CASE("A table is arranged again as it was: sorted by the same column wherever it is, its widths, and so in the next session" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects);
  ui::TablePanel& strings = t.panel("strings");
  QHeaderView* h = strings.view()->header();
  const auto column = [&](const char* name) {
    for (int c = 0; c < h->count(); ++c) {
      if (title(strings, c) == QLatin1String(name)) return c;
    }
    return -1;
  };
  const auto lengths = [&] {
    std::vector<int> out;
    for (int r = 0; r < strings.view()->model()->rowCount(); ++r) out.push_back(strings.view()->model()->index(r, column("Length")).data().toInt());
    return out;
  };
  strings.view()->sortByColumn(column("Length"), Qt::DescendingOrder);
  strings.view()->setColumnWidth(column("Length"), 133);
  REQUIRE(std::ranges::is_sorted(lengths(), std::greater{}));
  // A column before it goes: it's still the length the rows are by.
  const std::string key = "panels.strings.columns";
  settings::StringList ids = t.gui->store->get(settings::Key<settings::StringList>{key});
  std::erase(ids, "location");
  REQUIRE(t.gui->store->set(key, ids, settings::Scope::User));
  QCoreApplication::processEvents();
  CHECK(column("Location") == -1);
  CHECK(std::ranges::is_sorted(lengths(), std::greater{}));
  CHECK(h->sortIndicatorSection() == column("Length"));
  CHECK(strings.view()->columnWidth(column("Length")) == 133);
  const QJsonObject kept = t.window->program_panels().arrangements();
  strings.arrange({});
  CHECK(strings.view()->columnWidth(column("Length")) != 133);
  t.window->program_panels().arrange(kept);
  CHECK(strings.view()->columnWidth(column("Length")) == 133);
  CHECK(std::ranges::is_sorted(lengths(), std::greater{}));
}

TEST_CASE("A row in Call Trees goes there at a click and the trees stay; the Symbol Tree closes again what a filter opened" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Tables t(projects);
  ui::ProgramPanels& panels = t.window->program_panels();
  panels.call_trees_dock()->toggleView(true);
  ui::CallTreesPanel* trees = panels.call_trees();
  REQUIRE(wait_for([&] { return trees->isVisible(); }, 5000));
  QTreeWidget* incoming = trees->incoming();
  REQUIRE(wait_for([&] { return incoming->viewport()->height() > 0; }, 5000));  // the bottom area opens, then gets its height
  REQUIRE(wait_for([&] { return incoming->topLevelItemCount() == 1 && incoming->topLevelItem(0)->childCount() > 0; }, 5000));
  CHECK(incoming->topLevelItem(0)->text(0) == QStringLiteral("Incoming calls"));
  QTreeWidgetItem* caller = incoming->topLevelItem(0)->child(0);
  const QString name = caller->text(0);
  QTest::mouseClick(incoming->viewport(), Qt::LeftButton, Qt::NoModifier, incoming->visualItemRect(caller).center());
  QCoreApplication::processEvents();
  CHECK(t.listing->cursor_address() != t.corpus_main);
  REQUIRE(incoming->topLevelItem(0)->childCount() > 0);
  CHECK(incoming->topLevelItem(0)->child(0)->text(0) == name);

  t.window->commands().action(QStringLiteral("view.panel.symbol_tree"))->trigger();
  ui::SymbolTreePanel* symbols = panels.symbol_tree();
  REQUIRE(symbols != nullptr);
  QTreeView* tree = symbols->view();
  REQUIRE(tree != nullptr);
  REQUIRE(wait_for([&] { return tree->model()->rowCount() > 0; }, 5000));
  const auto open_rows = [&] {
    int n = 0;
    const std::function<void(const QModelIndex&)> walk = [&](const QModelIndex& parent) {
      for (int r = 0; r < tree->model()->rowCount(parent); ++r) {
        const QModelIndex at = tree->model()->index(r, 0, parent);
        if (!tree->isExpanded(at)) continue;
        ++n;
        walk(at);
      }
    };
    walk({});
    return n;
  };
  const int before = open_rows();
  symbols->set_filter(QStringLiteral("corpus"));
  QCoreApplication::processEvents();
  CHECK(open_rows() >= before);
  symbols->set_filter(QString());
  QCoreApplication::processEvents();
  CHECK(open_rows() == before);
}
