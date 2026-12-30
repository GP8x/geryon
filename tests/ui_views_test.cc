// The code views: the listing's and the decompiler's rows, and what they show over them.

#include <doctest/doctest.h>

#include <QAction>
#include <QClipboard>
#include <QCursor>
#include <QFontMetricsF>
#include <QGuiApplication>
#include <QJsonObject>
#include <QLabel>
#include <QLineF>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPainter>
#include <QScrollBar>
#include <QSignalSpy>
#include <QTest>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWidgetAction>

#include <algorithm>
#include <cmath>
#include <set>

#include "geryon/analysis/flow_graph.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/graph/layout.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/function_strip.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/hover_cards.hh"
#include "geryon/ui/hover_popup.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/row_painter.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/value_hints.hh"
#include "geryon/ui/view_rows.hh"
#include "fuzz/trial_program.hh"
#include "ghidra_fixture.hh"
#include "minimal_elf.hh"
#include "test_support.hh"
#include "theme/tips.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;

namespace {

/// Rows as text: "3" a line, "s3" a summary at line 3, "z7.0" zone 7's first row.
std::string shape(const std::vector<ui::ViewRow>& rows) {
  std::string out;
  for (const ui::ViewRow& r : rows) {
    if (!out.empty()) out += ' ';
    if (r.kind == ui::ViewRow::Kind::Line) out += std::to_string(r.line);
    if (r.kind == ui::ViewRow::Kind::Summary) out += "s" + std::to_string(r.line);
    if (r.kind == ui::ViewRow::Kind::Zone) out += "z" + std::to_string(r.id) + "." + std::to_string(r.part);
  }
  return out;
}

/// A function of `n` lines of C, "int vN = N;" each, line N's tokens carrying op N.
std::shared_ptr<const decomp::DecodedFunction> c_lines(int n) {
  auto f = std::make_shared<decomp::DecodedFunction>();
  for (int i = 0; i < n; ++i) {
    decomp::CLine line;
    line.indent = i == 0 ? 0 : 2;
    decomp::CToken type;
    type.color = decomp::syntax::kType;
    type.text = "int";
    type.op = i;
    decomp::CToken space;
    space.text = " ";
    decomp::CToken name;
    name.kind = decomp::CToken::Kind::Variable;
    name.color = decomp::syntax::kVariable;
    name.text = "v" + std::to_string(i);
    name.op = i;
    decomp::CToken rest;
    rest.text = " = " + std::to_string(i) + ";";
    line.tokens = {type, space, name, rest};
    f->lines.push_back(std::move(line));
  }
  return f;
}

/// C of nested blocks: a line per (indent, text), "" a blank line; line N's token at `at` + N.
std::shared_ptr<const decomp::DecodedFunction> c_blocks(const std::vector<std::pair<int, std::string>>& lines, program::Address at = {}) {
  auto f = std::make_shared<decomp::DecodedFunction>();
  for (const auto& [indent, text] : lines) {
    decomp::CLine line;
    line.indent = indent;
    if (!text.empty()) {
      decomp::CToken t;
      t.text = text;
      if (at.valid()) t.address = program::Address{at.space, at.offset + f->lines.size()};
      line.tokens.push_back(t);
    }
    f->lines.push_back(std::move(line));
  }
  return f;
}

/// How many pixels down a column of `image` are `color`.
int pixels_down(const QImage& image, int x, const QColor& color) {
  int n = 0;
  for (int y = 0; y < image.height(); ++y) n += image.pixelColor(x, y).rgb() == color.rgb() ? 1 : 0;
  return n;
}

/// A theme's color.
QColor themed(const char* token) { return ui::ThemeManager::instance()->color(token); }

/// How far apart two colors are: their channels' differences added up.
int color_distance(const QColor& a, const QColor& b) {
  return std::abs(a.red() - b.red()) + std::abs(a.green() - b.green()) + std::abs(a.blue() - b.blue());
}

/// The first code unit with at least `n` rows.
std::optional<program::Address> unit_with_rows(ui::ListingView& view, listing::ListingModel& model, std::size_t n) {
  int seen = 0;
  for (std::optional<program::Address> a = model.first(); a && seen < 500; a = model.after(*a), ++seen) {
    if (!model.functions().entries().contains(*a) && view.unit_rows(*a).size() >= n) return a;  // a title's rows aren't its lines
  }
  return std::nullopt;
}

/// The cursor's row in its code unit, and putting it (and the top) on one.
int cursor_row(const ui::ListingView& view) { return view.save_place()[QStringLiteral("line")].toInt(); }
void put_cursor(ui::ListingView& view, program::Address a, int row) {
  QJsonObject place;
  place[QStringLiteral("cursor")] = QString::fromStdString(a.str());
  place[QStringLiteral("line")] = row;
  place[QStringLiteral("top")] = QString::fromStdString(a.str());
  place[QStringLiteral("top_line")] = 0;
  view.restore_place(place);
}

}  // namespace

TEST_CASE("view rows: runs hide lines and leave a row or none; zones add whole rows after a line") {
  ui::ViewRows rows;
  CHECK(rows.empty());
  CHECK(shape(rows.rows(4)) == "0 1 2 3");
  rows.hide(1, 1, 2, QStringLiteral("2 lines"));
  CHECK(shape(rows.rows(5)) == "0 s1 3 4");
  rows.hide(2, 4, 4);  // leaves nothing
  CHECK(shape(rows.rows(5)) == "0 s1 3");
  ui::Zone two;
  two.rows = 2;
  rows.add_zone(7, 0, two);
  CHECK(shape(rows.rows(5)) == "0 z7.0 z7.1 s1 3");
  // Above the first line; after a hidden line, after what its run leaves.
  ui::Zone one;
  one.rows = 1;
  rows.add_zone(8, -1, one);
  rows.add_zone(9, 2, one);
  CHECK(shape(rows.rows(5)) == "z8.0 0 z7.0 z7.1 s1 z9.0 3");
  // A zone of 0 rows takes its widget's count.
  ui::Zone sized;
  rows.add_zone(10, 3, sized);
  CHECK(shape(rows.rows(5, [](const ui::Zone&) { return 3; })) == "z8.0 0 z7.0 z7.1 s1 z9.0 3 z10.0 z10.1 z10.2");
  CHECK(shape(rows.rows(5)) == "z8.0 0 z7.0 z7.1 s1 z9.0 3 z10.0");
  QPointer<QWidget> taken;
  CHECK(rows.remove_zone(10, &taken));
  CHECK_FALSE(rows.remove_zone(10));
  CHECK(rows.set_zone_rows(7, 1));
  CHECK(shape(rows.rows(5)) == "z8.0 0 z7.0 s1 z9.0 3");
  CHECK(rows.show(1));
  CHECK_FALSE(rows.show(1));
  CHECK(shape(rows.rows(5)) == "z8.0 0 z7.0 1 2 z9.0 3");
  // Past the end: clamped to the text there is.
  rows.hide(3, 3, 40, QStringLiteral("the rest"));
  CHECK(shape(rows.rows(5)) == "z8.0 0 z7.0 1 2 z9.0 s3");
}

TEST_CASE("view rows: nested and overlapping runs leave the row of the run that starts them; showing it shows what's inside") {
  ui::ViewRows rows;
  rows.hide(1, 2, 8, QStringLiteral("outer"));
  rows.hide(2, 4, 5, QStringLiteral("inner"));
  CHECK(shape(rows.rows(10)) == "0 1 s2 9");
  CHECK(rows.hiding(4) == std::vector<int>{1, 2});
  CHECK(rows.hiding(3) == std::vector<int>{1});
  CHECK(rows.hiding(9).empty());
  CHECK(rows.show(1));
  CHECK(shape(rows.rows(10)) == "0 1 2 3 s4 6 7 8 9");
  // Overlapping, not nested: one stretch, the first run's row; adjacent runs: a row each.
  rows.hide(3, 5, 7, QStringLiteral("over"));
  CHECK(shape(rows.rows(10)) == "0 1 2 3 s4 8 9");
  rows.hide(4, 8, 9, QStringLiteral("next"));
  CHECK(shape(rows.rows(10)) == "0 1 2 3 s4 s8");
}

TEST_CASE("view rows: each line's row, a hidden one's the row its run leaves or the next row") {
  ui::ViewRows rows;
  rows.hide(1, 1, 2, QStringLiteral("two"));
  rows.hide(2, 4, 4);
  ui::Zone z;
  z.rows = 2;
  rows.add_zone(5, 4, z);
  ui::RowIndex index;
  index.build(rows.rows(7), 7);
  CHECK(shape(index.rows) == "0 s1 3 z5.0 z5.1 5 6");
  CHECK(index.row_of(0) == 0);
  CHECK(index.row_of(1) == 1);
  CHECK(index.row_of(2) == 1);
  CHECK(index.row_of(3) == 2);
  CHECK(index.row_of(4) == 5);  // hidden, no row of its own: the next line's
  CHECK(index.row_of(5) == 5);
  CHECK(index.row_of(6) == 6);
  CHECK(index.is_hidden(2));
  CHECK_FALSE(index.is_hidden(3));
  CHECK(index.is_hidden(4));
}

TEST_CASE("the decompiler hides lines behind one row: the cursor steps over it, a click or a jump shows them, copy keeps them") {
  Gui gui;
  ui::DecompilerView view(*gui.store);
  view.resize(600, 400);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.show_function(c_lines(30), false);
  view.setFocus();
  QSignalSpy shown(&view, &ui::DecompilerView::lines_shown);
  const int id = view.hide_lines(3, 6, QStringLiteral("4 lines"));
  CHECK(view.line_hidden(5));
  CHECK_FALSE(view.line_hidden(7));
  CHECK(view.row_of_line(5) == 3);
  CHECK(view.row_of_line(7) == 4);
  REQUIRE(view.view_rows().size() == 27);
  CHECK(view.view_rows()[3].kind == ui::ViewRow::Kind::Summary);
  // The cursor steps over: from line 2, down is line 7, and up again line 2.
  QTest::keyClick(&view, Qt::Key_Down);
  QTest::keyClick(&view, Qt::Key_Down);
  CHECK(view.selection_or_line().contains(QStringLiteral("v2 ")));
  QTest::keyClick(&view, Qt::Key_Down);
  CHECK(view.selection_or_line().contains(QStringLiteral("v7 ")));
  QTest::keyClick(&view, Qt::Key_Up);
  CHECK(view.selection_or_line().contains(QStringLiteral("v2 ")));
  // Copy keeps every line, and the row is the C's: the text is the same as with nothing hidden.
  CHECK(view.text().contains(QStringLiteral("v5 = 5;")));
  // A click on the row shows the lines.
  QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, QPoint(80, static_cast<int>(3.5 * view.row_height())));
  CHECK_FALSE(view.line_hidden(5));
  REQUIRE(shown.size() == 1);
  CHECK(shown[0][0].toInt() == id);
  // A jump into hidden lines shows them.
  const int again = view.hide_lines(10, 20, QStringLiteral("11 lines"));
  REQUIRE(view.show_token(15, -1));
  CHECK_FALSE(view.line_hidden(15));
  CHECK(view.selection_or_line().contains(QStringLiteral("v15 ")));
  REQUIRE(shown.size() == 2);
  CHECK(shown[1][0].toInt() == again);
  // A cursor on a line that gets hidden goes to the line above.
  view.hide_lines(14, 16, QStringLiteral("3 lines"));
  CHECK(view.selection_or_line().contains(QStringLiteral("v13 ")));
  // Nothing to show again in another function.
  view.hide_lines(1, 2);
  view.show_function(c_lines(5), false);
  CHECK_FALSE(view.line_hidden(1));
  CHECK(view.view_rows().size() == 5);
}

TEST_CASE("a decompiler zone holds a widget under its line, moves with the view and keeps the keys; another function takes it out") {
  Gui gui;
  ui::DecompilerView view(*gui.store);
  view.resize(600, 400);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.show_function(c_lines(60), false);
  QPointer<QLineEdit> box = new QLineEdit;
  ui::Zone zone;
  zone.rows = 3;
  zone.widget = box;
  const int id = view.add_zone(4, zone);
  QCoreApplication::processEvents();
  // Three rows after line 4: line 5 is four rows below it.
  CHECK(view.row_of_line(5) == view.row_of_line(4) + 4);
  REQUIRE(view.zone_rect(id).has_value());
  const QRect at = *view.zone_rect(id);
  const double line_height = at.height() / 3.0;
  CHECK(at.top() == static_cast<int>(5 * line_height));
  CHECK(box->parentWidget() == view.viewport());
  CHECK(box->isVisible());
  CHECK(box->geometry() == at);
  // It takes the keys.
  box->setFocus();
  QTest::keyClicks(box, QStringLiteral("why?"));
  CHECK(box->text() == QStringLiteral("why?"));
  // Scrolled: it moves with its rows, and out of view it keeps the focus.
  view.verticalScrollBar()->setValue(2);
  QCoreApplication::processEvents();
  CHECK(box->geometry().top() == at.top() - static_cast<int>(2 * line_height));
  view.verticalScrollBar()->setValue(30);
  QCoreApplication::processEvents();
  CHECK(box->geometry().bottom() < 0);
  CHECK(box->hasFocus());
  view.verticalScrollBar()->setValue(0);
  // As many rows as the widget needs, when it doesn't say.
  ui::Zone sized;
  auto* tall = new QWidget;
  tall->setMinimumHeight(static_cast<int>(2.5 * line_height));
  sized.widget = tall;
  const int second = view.add_zone(10, sized);
  CHECK(view.zone_rect(second)->height() == static_cast<int>(3 * line_height));
  // A painted zone draws in its rows.
  int painted = 0;
  ui::Zone drawn;
  drawn.rows = 2;
  drawn.paint = [&painted](QPainter& p, const QRectF& r) {
    ++painted;
    p.fillRect(r, QColor(255, 0, 255));
  };
  const int third = view.add_zone(0, drawn);
  QCoreApplication::processEvents();
  const QImage shot = view.viewport()->grab().toImage();
  const QRect r = *view.zone_rect(third);
  CHECK(painted > 0);
  CHECK(shot.pixelColor(QPoint(r.center().x(), r.center().y()) * shot.devicePixelRatio()) == QColor(255, 0, 255));
  // Another function takes them out, their widgets with them.
  QSignalSpy removed(&view, &ui::DecompilerView::zone_removed);
  view.show_function(c_lines(5), false);
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  CHECK(removed.size() == 3);
  CHECK(box.isNull());
  CHECK_FALSE(view.zone_rect(id).has_value());
  CHECK(view.view_rows().size() == 5);
}

TEST_CASE("the listing hides a code unit's rows behind one row: the cursor steps over it, a click or find shows them, copy keeps them") {
  auto trial = test::TrialProgram::load(test::minimal_elf_x86_64(0x400000, 0x200), "rows-hide", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  ui::ListingView view(*gui.store, trial->model());
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  REQUIRE(trial->edit([&](edit::Editor& e) { return e.set_comment(*trial->model().after(*trial->model().first()), edit::CommentKind::Pre, std::string("one\ntwo\nthree\nfour\nfive")); }));
  view.relayout();
  const std::optional<program::Address> unit = unit_with_rows(view, trial->model(), 4);
  REQUIRE(unit.has_value());
  const int n = static_cast<int>(view.unit_rows(*unit).size());
  const QString all = view.laid_text(*unit);
  QSignalSpy shown(&view, &ui::ListingView::rows_shown);
  const int id = view.hide_rows(*unit, 1, n - 2, QStringLiteral("%1 rows").arg(n - 2));
  std::vector<ui::ViewRow> rows = view.unit_rows(*unit);
  REQUIRE(rows.size() == 3);
  CHECK(rows[0].kind == ui::ViewRow::Kind::Line);
  CHECK(rows[1].kind == ui::ViewRow::Kind::Summary);
  CHECK(rows[2].line == n - 1);
  CHECK(view.laid_text(*unit) == all);  // the text is as it was
  // A cursor on a row that gets hidden goes to the row above.
  view.show_rows(id);
  put_cursor(view, *unit, 2);
  REQUIRE(cursor_row(view) == 2);
  const int hid = view.hide_rows(*unit, 1, n - 2, QStringLiteral("%1 rows").arg(n - 2));
  CHECK(view.cursor_address() == *unit);
  CHECK(cursor_row(view) == 0);
  // The cursor steps over the row: down from the first row is the last, and up again the first.
  put_cursor(view, *unit, 0);
  view.setFocus();
  REQUIRE(cursor_row(view) == 0);
  QTest::keyClick(&view, Qt::Key_Down);
  CHECK(view.cursor_address() == *unit);
  CHECK(cursor_row(view) == 2);
  QTest::keyClick(&view, Qt::Key_Up);
  CHECK(cursor_row(view) == 0);
  // Copy keeps every row.
  program::AddressSet one;
  one.add(*unit);
  view.set_selection(one);
  view.copy_selection();
  const QString copied = QGuiApplication::clipboard()->text();
  for (const QString& line : all.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
    CAPTURE(line.toStdString());
    CHECK(copied.contains(line.trimmed()));
  }
  view.set_selection({});
  // A click on the row shows them; the cursor stays on the row it was on. (The unit is at the top.)
  put_cursor(view, *unit, 0);
  const int row_y = static_cast<int>(1.5 * view.row_height());
  QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, QPoint(view.viewport()->width() / 2, row_y));
  CHECK(view.unit_rows(*unit).size() == static_cast<std::size_t>(n));
  REQUIRE(shown.size() == 1);
  CHECK(shown[0][0].toInt() == hid);
  CHECK(cursor_row(view) == 0);
  // Find into hidden rows shows them.
  const QStringList lines = all.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
  REQUIRE(lines.size() >= 3);
  const int again = view.hide_rows(*unit, 1, n - 2, QStringLiteral("hidden"));
  QString wanted;
  for (const QString& line : lines.mid(1, lines.size() - 2)) {
    if (line.trimmed().size() >= 4 && !lines.first().contains(line.trimmed())) {
      wanted = line.trimmed();
      break;
    }
  }
  REQUIRE_FALSE(wanted.isEmpty());
  ui::FindBar& bar = view.find_bar();
  bar.open();
  bar.field()->setText(wanted);
  put_cursor(view, *unit, 0);
  bar.next(true);
  REQUIRE(QTest::qWaitFor([&] { return shown.size() == 2; }, 3000));
  CHECK(shown[1][0].toInt() == again);
  CHECK(view.unit_rows(*unit).size() == static_cast<std::size_t>(n));
  CHECK(view.cursor_text().contains(wanted.left(4)));
}

TEST_CASE("a listing zone holds a widget under a row, moves with the view and keeps the keys; a painted one draws there") {
  auto trial = test::TrialProgram::load(test::minimal_elf_x86_64(0x400000, 0x200), "rows-zone", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  ui::ListingView view(*gui.store, trial->model());
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  REQUIRE(trial->edit([&](edit::Editor& e) { return e.set_comment(*trial->model().after(*trial->model().first()), edit::CommentKind::Pre, std::string("one\ntwo")); }));
  view.relayout();
  const std::optional<program::Address> unit = unit_with_rows(view, trial->model(), 2);
  REQUIRE(unit.has_value());
  const int n = static_cast<int>(view.unit_rows(*unit).size());
  put_cursor(view, *unit, n - 1);
  QPointer<QLineEdit> box = new QLineEdit;
  ui::Zone zone;
  zone.rows = 3;
  zone.widget = box;
  const int id = view.add_zone(*unit, 0, zone);
  QCoreApplication::processEvents();
  view.viewport()->repaint();
  std::vector<ui::ViewRow> rows = view.unit_rows(*unit);
  REQUIRE(rows.size() == static_cast<std::size_t>(n + 3));
  CHECK(rows[1].kind == ui::ViewRow::Kind::Zone);
  CHECK(rows[3].part == 2);
  CHECK(cursor_row(view) == n - 1 + 3);  // still on its row, three lower
  REQUIRE(view.zone_rect(id).has_value());
  const QRect at = *view.zone_rect(id);
  CHECK(box->parentWidget() == view.viewport());
  CHECK(box->isVisible());
  CHECK(box->geometry() == at);
  box->setFocus();
  QTest::keyClicks(box, QStringLiteral("what's this?"));
  CHECK(box->text() == QStringLiteral("what's this?"));
  // Scrolled a code unit: it moves with it; far off, it's out of view with the focus kept.
  QScrollBar* bar = view.verticalScrollBar();
  bar->setValue(bar->value() + 1);
  view.viewport()->repaint();
  CHECK(box->geometry().top() < at.top());
  bar->setValue(bar->value() + 200);
  view.viewport()->repaint();
  CHECK(box->geometry().bottom() < 0);
  CHECK(box->hasFocus());
  // Taken out: its widget goes, the rows are as they were.
  put_cursor(view, *unit, 0);
  view.remove_zone(id);
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  CHECK(box.isNull());
  CHECK(view.unit_rows(*unit).size() == static_cast<std::size_t>(n));
  // A painted zone draws in its rows.
  int painted = 0;
  ui::Zone drawn;
  drawn.rows = 2;
  drawn.paint = [&painted](QPainter& p, const QRectF& r) {
    ++painted;
    p.fillRect(r, QColor(255, 0, 255));
  };
  const int second = view.add_zone(*unit, 0, drawn);
  view.viewport()->repaint();
  REQUIRE(view.zone_rect(second).has_value());
  const QRect r = *view.zone_rect(second);
  const QImage shot = view.viewport()->grab().toImage();
  CHECK(painted > 0);
  CHECK(shot.pixelColor(r.center() * shot.devicePixelRatio()) == QColor(255, 0, 255));
}

TEST_CASE("a function's title row stands for its banner and signature; its variables fold to a count a click shows; copy and find keep Ghidra's rows" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  test::TempDir d;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  Gui gui;
  gui.window->show();
  REQUIRE(gui.window->open_project(d.path() / (stem + ".gpr")));
  const QString program = QString::fromStdString("/" + stem + "/O2g/hello");
  gui.window->open_program(program);
  REQUIRE(QTest::qWaitFor([&] { return gui.window->has_program(program); }, 120000));
  auto* view = gui.window->findChild<ui::ListingView*>();
  REQUIRE(view != nullptr);
  listing::ListingModel& model = view->model();
  const auto main = model.find("main");
  REQUIRE(main);
  const program::Function* fn = model.functions().entries().at(*main);
  REQUIRE(fn != nullptr);
  REQUIRE_FALSE(model.functions().parameters(*fn).empty());
  const auto texts = [&] {
    QStringList out;
    const int n = static_cast<int>(view->unit_rows(*main).size());
    for (int r = 0; r < n; ++r) out << view->row_text(*main, r);
    return out;
  };
  const auto any = [](const QStringList& rows, const QString& s) { return std::ranges::any_of(rows, [&](const QString& r) { return r.contains(s); }); };
  view->go_to(*main);
  view->setFocus();
  // No banner and no variables; the title: the name first, no default convention.
  QStringList rows = texts();
  CAPTURE(rows.join(QLatin1Char('|')).toStdString());
  CHECK_FALSE(any(rows, QStringLiteral("****")));
  CHECK_FALSE(any(rows, QStringLiteral("FUNCTION")));
  CHECK_FALSE(any(rows, QStringLiteral("<RETURN>")));
  for (int i = 0; i < 40 && !view->cursor_on_title(); ++i) QTest::keyClick(view, Qt::Key_Up);
  REQUIRE(view->cursor_on_title());
  REQUIRE(view->cursor_address() == *main);
  const int title = cursor_row(*view);
  REQUIRE(title < rows.size());
  CHECK(rows[title].startsWith(QStringLiteral("main ")));
  CHECK(rows[title].contains(QStringLiteral("(int ")));
  const QString title_text = rows[title];
  const std::string usual = model.functions().default_convention_name();
  REQUIRE_FALSE(usual.empty());
  CHECK_FALSE(rows[title].contains(QString::fromStdString(usual)));
  const std::size_t folded = rows.size();
  // Copy keeps Ghidra's rows: the banner, the signature as it is, the variables.
  program::AddressSet one;
  one.add(*main);
  view->set_selection(one);
  view->copy_selection();
  const QString copied = QGuiApplication::clipboard()->text();
  CHECK(copied.contains(QStringLiteral("FUNCTION")));
  CHECK(copied.contains(QString::fromStdString(usual + " main(")));
  CHECK(copied.contains(QStringLiteral("<RETURN>")));
  view->set_selection({});
  // A click on the count shows the variables, another folds them.
  view->viewport()->repaint();
  std::optional<QRectF> fold = view->fold_rect(*main);
  REQUIRE(fold.has_value());
  QTest::mouseClick(view->viewport(), Qt::LeftButton, {}, fold->center().toPoint());
  rows = texts();
  CHECK(any(rows, QStringLiteral("<RETURN>")));
  CHECK(static_cast<std::size_t>(rows.size()) > folded);
  view->viewport()->repaint();
  fold = view->fold_rect(*main);
  REQUIRE(fold.has_value());
  QTest::mouseClick(view->viewport(), Qt::LeftButton, {}, fold->center().toPoint());
  CHECK(view->unit_rows(*main).size() == folded);
  // Find into them shows them; it doesn't open the banner.
  ui::FindBar& bar = view->find_bar();
  bool finished = false;
  const auto connection = QObject::connect(view, &ui::ListingView::find_finished, view, [&](bool, bool) { finished = true; });
  bar.open();
  bar.field()->setText(QStringLiteral("<RETURN>"));
  view->go_to(*main);
  for (int i = 0; i < 40 && !view->cursor_on_title(); ++i) QTest::keyClick(view, Qt::Key_Up);
  REQUIRE(view->cursor_on_title());
  bar.next(true);
  REQUIRE(QTest::qWaitFor([&] { return finished; }, 30000));
  CHECK(view->cursor_address() == *main);
  CHECK(any(texts(), QStringLiteral("<RETURN>")));
  CHECK(view->cursor_on_return());
  finished = false;
  bar.field()->setText(QStringLiteral("FUNCTION"));
  bar.next(true);
  REQUIRE(QTest::qWaitFor([&] { return finished; }, 30000));
  CHECK_FALSE(any(texts(), QStringLiteral("****")));
  QObject::disconnect(connection);
  bar.close_bar();
  // A plate comment of one's own keeps its asterisks above the title.
  auto* tab = gui.window->findChild<ui::ProgramTab*>();
  REQUIRE(tab != nullptr);
  REQUIRE(tab->document()->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(*main, edit::CommentKind::Plate, std::string("the start")); }));
  REQUIRE(QTest::qWaitFor([&] { return any(texts(), QStringLiteral("the start")); }, 5000));
  rows = texts();
  CAPTURE(rows.join(QLatin1Char('|')).toStdString());
  int stars = -1;
  for (int r = 0; r < rows.size(); ++r) {
    if (rows[r].contains(QStringLiteral("****"))) stars = r;
  }
  CHECK(stars >= 0);
  CHECK(rows.indexOf(title_text) > stars);
}

TEST_CASE("the decompiler draws a guide per indent level, the block the cursor is in the brighter; its line has the accent's bar") {
  Gui gui;
  ui::DecompilerView view(*gui.store);
  view.resize(600, 400);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  const program::AddressSpace ram{.name = "ram"};
  const program::Address base{&ram, 0x1000};
  view.show_function(c_blocks({{0, "int f(void)"}, {0, "{"}, {2, "int a;"}, {0, ""}, {2, "if (a) {"}, {4, "a = 1;"}, {2, "}"}, {2, "return a;"}, {0, "}"}}, base), false);
  // While the listing has the focus, the block of the line linked to where it is.
  view.clearFocus();
  REQUIRE_FALSE(view.hasFocus());
  view.mark_address(program::Address{&ram, 0x1005});
  ui::DecompilerView::Guides linked = view.guides();
  CHECK((linked.active == 1 && linked.first == 5 && linked.last == 5));
  view.setFocus();
  REQUIRE(QTest::qWaitFor([&] { return view.hasFocus(); }));
  // A level per two columns, the C's smallest indent; the blank line the lesser of its neighbors.
  ui::DecompilerView::Guides g = view.guides();
  CHECK(g.step == 2);
  CHECK(g.levels == std::vector<int>{0, 0, 1, 1, 1, 2, 1, 1, 0});
  int cursor = 0;
  const auto at = [&](int line) {
    for (; cursor < line; ++cursor) QTest::keyClick(&view, Qt::Key_Down);
    return view.guides();
  };
  // On the line that opens a block, that block's; inside it, the same; on its brace, the one it closes.
  g = at(4);
  CHECK((g.active == 1 && g.first == 5 && g.last == 5));
  g = at(5);
  CHECK((g.active == 1 && g.first == 5 && g.last == 5));
  g = at(6);
  CHECK((g.active == 1 && g.first == 5 && g.last == 5));
  // A statement in the body: the body's, blank line and all.
  g = at(7);
  CHECK((g.active == 0 && g.first == 2 && g.last == 7));
  // The cursor's line has the accent's bar down its left edge, a row high.
  const QColor accent = ui::ThemeManager::instance()->color("ui.accent");
  const QImage image = view.viewport()->grab().toImage();
  const int bar = pixels_down(image, 0, accent);
  CHECK(bar > 0);
  CHECK(bar <= static_cast<int>(view.row_height()) + 1);
  CHECK(pixels_down(image, 1, accent) == bar);
  // The name under the cursor is tinted with the accent's tint, the pins keep theirs.
  CHECK(ui::ThemeManager::instance()->color("listing.highlight") == ui::ThemeManager::instance()->color("ui.accent_tint"));
}

TEST_CASE("the listing keeps an instruction's bytes to one row, an export wraps them; the overview's hover names what's there and its bookmarks") {
  // A ten-byte instruction at the entry.
  std::vector<std::byte> elf = test::minimal_elf_x86_64(0x400000, 0x200);
  const unsigned movabs[] = {0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11};
  for (std::size_t i = 0; i < std::size(movabs); ++i) elf[0x1000 + i] = static_cast<std::byte>(movabs[i]);
  auto trial = test::TrialProgram::load(std::move(elf), "rows-bytes", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  listing::ListingModel& model = trial->model();
  ui::ListingView view(*gui.store, model);
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  const program::Address entry = *model.first();
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.disassemble(entry, model); !r) return std::unexpected(r.error());
    return {};
  }));
  view.reload();
  view.go_to(entry);
  view.setFocus();
  QCoreApplication::processEvents();
  // The strip names the cursor's function, its signature, callers and size; a click on its
  // callers asks for References; outside a function, the memory block.
  REQUIRE(view.strip() != nullptr);
  CHECK(view.strip()->isVisible());
  const QString strip = view.strip()->text();
  CAPTURE(strip.toStdString());
  CHECK(strip.contains(QStringLiteral(" (")));
  CHECK(strip.contains(QStringLiteral(") → ")));
  CHECK(strip.contains(QStringLiteral("[4 references]")));  // nothing calls it: what refers to it, as its row counts
  CHECK(strip.contains(QStringLiteral(" byte")));
  QSignalSpy wanted(&view, &ui::ListingView::references_wanted);
  QTest::mouseClick(view.strip(), Qt::LeftButton, {}, view.strip()->chip_rect(0).center());
  REQUIRE(wanted.size() == 1);
  CHECK(wanted[0][0].value<program::Address>() == entry);
  view.go_to(program::Address{entry.space, entry.offset + 0x100});
  CHECK(view.strip()->text().contains(QString::fromStdString(model.program().block_at(entry)->name)));
  CHECK_FALSE(view.strip()->text().contains(QStringLiteral("callers")));
  view.go_to(entry);
  // The view: every byte on the instruction's row, the paint cuts them between bytes.
  QStringList rows;
  for (int r = 0; r < static_cast<int>(view.unit_rows(entry).size()); ++r) rows << view.row_text(entry, r);
  CAPTURE(rows.join(QLatin1Char('|')).toStdString());
  const auto row = std::ranges::find_if(rows, [](const QString& t) { return t.contains(QStringLiteral("48 b8")); });
  REQUIRE(row != rows.end());
  CHECK(row->contains(QStringLiteral("48 b8 88 77 66 55 44 33 22 11")));
  CHECK_FALSE(std::ranges::any_of(rows, [](const QString& t) { return t.trimmed() == QStringLiteral("22 11"); }));
  // An export's painter wraps them, as Ghidra does; the view's keeps them to one line, cut.
  const auto bytes_lines = [&](bool one_line) {
    ui::RowPainter painter;
    painter.set_font(ui::code_font(*gui.store));
    painter.set_bytes_on_one_line(one_line);
    ui::LaidRow laid;
    laid.layout = *model.layout(entry, model.is_gap(entry));
    painter.place(laid);
    for (const ui::RowField& f : laid.placed) {
      if (laid.layout.fields[static_cast<std::size_t>(f.field)].name == "Bytes") return std::pair{static_cast<int>(f.lines.size()), f.clipped};
    }
    return std::pair{0, false};
  };
  CHECK(bytes_lines(false).first > 1);
  CHECK(bytes_lines(true) == std::pair{1, true});
  // The overview's hover: where, the block, and what kind of thing.
  const int h = view.viewport()->height();
  const QPoint bar(view.viewport()->width() - 3, 0);
  const auto hover = [&](program::Address a) {
    const auto index = model.index_of(a);
    REQUIRE(index);
    QPoint at = bar;
    at.setY(static_cast<int>(static_cast<double>(*index) / static_cast<double>(model.index_size()) * h));
    ui::Tips::hide();
    QHelpEvent help(QEvent::ToolTip, at, view.viewport()->mapToGlobal(at));
    QCoreApplication::sendEvent(view.viewport(), &help);
    return ui::Tips::instance()->text();
  };
  // The gutter's glyph on a code unit's row: pixels off the row's own color and nearer `color`,
  // clear of the cursor's bar.
  const auto glyph = [&](program::Address a, const QColor& color) {
    view.go_to(a);
    const int mid = view.cursor_point().y() - static_cast<int>(view.row_height()) - 2;
    const QImage image = view.viewport()->grab().toImage();
    const auto far = [](const QColor& x, const QColor& y) { return std::abs(x.red() - y.red()) + std::abs(x.green() - y.green()) + std::abs(x.blue() - y.blue()); };
    const QColor row = image.pixelColor(18, mid);
    int n = 0;
    for (int y = mid - 6; y <= mid + 6; ++y) {
      for (int x = 3; x < 17; ++x) {
        const QColor c = image.pixelColor(x, y);
        n += far(c, row) > 30 && far(c, color) < far(c, row) ? 1 : 0;
      }
    }
    return n;
  };
  const ui::ThemeManager& themes = *ui::ThemeManager::instance();
  const program::Address ret{entry.space, entry.offset + std::size(movabs)};
  CHECK(glyph(entry, themes.color("ui.accent")) == 0);
  CHECK(glyph(ret, themes.color("ui.secondary_text")) == 0);
  QString tip = hover(entry);
  CAPTURE(tip.toStdString());
  CHECK(tip.contains(QStringLiteral(" · Function")));
  CHECK_FALSE(tip.contains(QStringLiteral("look here")));
  // A bookmark marks the bar and its hover; analysis's own don't.
  REQUIRE(trial->edit([&](edit::Editor& e) { return e.set_bookmark(entry, "Note", "", "look here"); }));
  view.reload();
  view.viewport()->repaint();
  tip = hover(entry);
  CHECK(tip.contains(QStringLiteral("Note: look here")));
  // The Note's glyph in its color; a comment's bubble on its unit.
  CHECK(glyph(entry, themes.color("ui.accent")) > 5);
  REQUIRE(trial->edit([&](edit::Editor& e) { return e.set_comment(ret, edit::CommentKind::Eol, std::string("back")); }));
  view.reload();
  CHECK(glyph(ret, themes.color("ui.secondary_text")) > 5);
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.remove_bookmark(entry, "Note", ""); !r) return std::unexpected(r.error());
    return e.set_bookmark(entry, "Analysis", "", "found it");
  }));
  view.reload();
  view.viewport()->repaint();
  tip = hover(entry);
  CHECK_FALSE(tip.contains(QStringLiteral("found it")));
}

TEST_CASE("the decompiler numbers its lines and folds a block to its line: the chevron, copy and find keep every line") {
  Gui gui;
  ui::DecompilerView view(*gui.store);
  view.resize(600, 400);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  const std::vector<std::pair<int, std::string>> c = {{0, "int f(void)"}, {0, "{"}, {2, "int a;"}, {0, ""}, {2, "if (a) {"}, {4, "a = 1;"}, {2, "}"}, {2, "return a;"}, {0, "}"}};
  view.show_function(c_blocks(c), false);
  view.setFocus();
  // The numbers, left of the code: ink in the gutter on the third line's row (not the cursor's,
  // whose bar is there too, and with no chevron).
  {
    const QImage image = view.viewport()->grab().toImage();
    const int h = static_cast<int>(view.row_height());
    const QColor page = image.pixelColor(1, 2 * h + h / 2);
    int ink = 0;
    for (int y = 2 * h; y < 3 * h; ++y) {
      for (int x = 4; x < 30; ++x) ink += image.pixelColor(x, y) != page ? 1 : 0;
    }
    CHECK(ink > 5);
  }
  // A block folds to its line: the body and its brace go, the rest stays; copy keeps them.
  view.toggle_fold(2);
  CHECK_FALSE(view.folded(2));  // not a block's
  view.toggle_fold(4);
  CHECK(view.folded(4));
  CHECK(view.line_hidden(5));
  CHECK(view.line_hidden(6));
  CHECK_FALSE(view.line_hidden(7));
  CHECK(view.text().contains(QStringLiteral("a = 1;")));
  // A click on its chevron unfolds it; another folds the function's body, closing brace and all.
  QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, view.fold_point(4));
  CHECK_FALSE(view.folded(4));
  CHECK_FALSE(view.line_hidden(5));
  QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, view.fold_point(1));
  CHECK(view.folded(1));
  CHECK(view.line_hidden(2));
  CHECK(view.line_hidden(8));
  // The same C again keeps the fold; C where the line no longer opens a block drops it.
  view.show_function(c_blocks(c), true);
  CHECK(view.folded(1));
  std::vector<std::pair<int, std::string>> changed = c;
  changed.insert(changed.begin() + 1, {0, "/* moved */"});
  view.show_function(c_blocks(changed), true);
  CHECK_FALSE(view.folded(1));
  CHECK_FALSE(view.line_hidden(3));
  // Find lands in a fold and unfolds it.
  view.show_function(c_blocks(c), false);
  view.toggle_fold(4);
  REQUIRE(view.line_hidden(5));
  view.set_find(QStringLiteral("a = 1"), true, false);
  view.find_next(true, true);
  CHECK_FALSE(view.line_hidden(5));
  CHECK(view.selection_or_line().contains(QStringLiteral("a = 1;")));
}

TEST_CASE("the decompiler's strip names the function shown, its parameters and its return, from the C; a message has none") {
  Gui gui;
  ui::DecompilerView view(*gui.store);
  view.resize(600, 400);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  auto f = std::make_shared<decomp::DecodedFunction>();
  decomp::CLine signature;
  for (const auto& [text, kind] : std::vector<std::pair<std::string, decomp::CToken::Kind>>{
           {"int", decomp::CToken::Kind::Type}, {" ", decomp::CToken::Kind::Syntax}, {"f", decomp::CToken::Kind::FunctionName},
           {"(", decomp::CToken::Kind::Syntax}, {"char *", decomp::CToken::Kind::Type}, {"s", decomp::CToken::Kind::Variable}, {")", decomp::CToken::Kind::Syntax}}) {
    decomp::CToken t;
    t.text = text;
    t.kind = kind;
    signature.tokens.push_back(t);
  }
  f->lines.push_back(signature);
  f->locals.return_type.name = "int";
  auto character = std::make_shared<decomp::HighType>();
  character->name = "char";
  decomp::HighSymbol parameter;
  parameter.name = "s";
  parameter.type.kind = decomp::HighType::Kind::Pointer;
  parameter.type.target = character;
  f->locals.symbols.push_back(parameter);
  f->locals.params.push_back(0);
  view.show_function(f, false);
  REQUIRE(view.strip() != nullptr);
  CHECK(view.strip()->isVisible());
  CHECK(view.strip()->text() == QStringLiteral("f (char *s) → int"));
  view.show_message(QStringLiteral("No function here"), {});
  CHECK_FALSE(view.strip()->isVisible());
}

TEST_CASE("the listing shows a code unit's references as a pill at the row's end: the count, a click asks for References, copy keeps the list") {
  // A ten-byte instruction, then zeros, each two an instruction; three of them read the one after
  // the ten-byte one.
  std::vector<std::byte> elf = test::minimal_elf_x86_64(0x400000, 0x200);
  const unsigned movabs[] = {0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11};
  for (std::size_t i = 0; i < std::size(movabs); ++i) elf[0x1000 + i] = static_cast<std::byte>(movabs[i]);
  auto trial = test::TrialProgram::load(std::move(elf), "rows-pills", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  listing::ListingModel& model = trial->model();
  ui::ListingView view(*gui.store, model);
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  const program::Address entry = *model.first();
  const program::Address target{entry.space, entry.offset + 10};
  std::vector<program::Address> from;
  for (std::uint64_t k : {12, 14, 16}) from.push_back({entry.space, entry.offset + k});
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.disassemble(entry, model); !r) return std::unexpected(r.error());
    for (const program::Address& a : from) {
      if (auto r = e.add_memory_reference(a, target, e.ref_type("READ"), e.user_source(), 0); !r) return std::unexpected(r.error());
    }
    return {};
  }));
  view.reload();
  view.go_to(target);
  QCoreApplication::processEvents();
  (void)view.viewport()->grab();
  // No row shows the XREF header or its list; one pill lists all three.
  const std::vector<ui::ViewRow> rows = view.unit_rows(target);
  for (int r = 0; r < static_cast<int>(rows.size()); ++r) {
    const QString text = view.row_text(target, r);
    CAPTURE(text.toStdString());
    CHECK_FALSE(text.contains(QStringLiteral("XREF")));
    for (const program::Address& a : from) CHECK_FALSE(text.contains(QString::fromStdString(program::ghidra_address_string(a))));
  }
  const auto pills = view.pills();
  const auto it = std::ranges::find_if(pills, [&](const auto& p) { return p.first.contains(QString::fromStdString(program::ghidra_address_string(from[1]))); });
  REQUIRE(it != pills.end());
  for (const program::Address& a : from) CHECK(it->first.contains(QString::fromStdString(program::ghidra_address_string(a))));
  CHECK(it->second.right() > view.viewport()->width() * 3 / 4);
  // A click on it asks for References to the code unit.
  QSignalSpy wanted(&view, &ui::ListingView::references_wanted);
  QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, it->second.center());
  REQUIRE(wanted.size() == 1);
  CHECK(wanted[0][0].value<program::Address>() == target);
  // Copy keeps Ghidra's text: the header and every reference.
  program::AddressSet unit;
  unit.add(target);
  view.set_selection(unit);
  view.copy_selection();
  const QString copied = QGuiApplication::clipboard()->text();
  CAPTURE(copied.toStdString());
  CHECK(copied.contains(QStringLiteral("XREF[3]:")));
  for (const program::Address& a : from) CHECK(copied.contains(QString::fromStdString(program::ghidra_address_string(a))));
}

TEST_CASE("a hex constant whose bytes are all printable reads as text, in the program's byte order") {
  CHECK(ui::constant_text("0x6f6c6c6548", false) == QStringLiteral("Hello"));
  CHECK(ui::constant_text("0x48656c6c6f", true) == QStringLiteral("Hello"));
  CHECK(ui::constant_text("0x4e595247", false) == QStringLiteral("GRYN"));
  CHECK(ui::constant_text("0x00004e595247UL", false) == QStringLiteral("GRYN"));  // leading zeros, a suffix
  CHECK_FALSE(ui::constant_text("0x41", false));                                  // one byte
  CHECK_FALSE(ui::constant_text("0x4100", false));                                // a zero byte
  CHECK_FALSE(ui::constant_text("0x7f41", false));                                // not printable
  CHECK_FALSE(ui::constant_text("12336", false));                                 // decimal
  CHECK_FALSE(ui::constant_text("-0x4141", false));
  CHECK_FALSE(ui::constant_text("0x5555555555555555", false));                    // a mask: one byte repeated
  CHECK_FALSE(ui::constant_text("0x2020", false));
  CHECK(ui::constant_text("0x2041", false) == QStringLiteral("A "));
  CHECK(ui::constant_is_zero("0x0"));
  CHECK(ui::constant_is_zero("0"));
  CHECK(ui::constant_is_zero("0UL"));
  CHECK_FALSE(ui::constant_is_zero("0x10"));
}

TEST_CASE("the decompiler shows a constant's text, and NULL for a zero cast to a pointer, in a chip after it; find and copy pass it by") {
  Gui gui;
  ui::DecompilerView view(*gui.store);
  view.resize(700, 300);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  using K = decomp::CToken::Kind;
  const auto line_of = [](const std::vector<std::tuple<std::string, K, int>>& tokens) {
    decomp::CLine line;
    for (const auto& [text, kind, color] : tokens) {
      decomp::CToken t;
      t.text = text;
      t.kind = kind;
      t.color = color;
      line.tokens.push_back(t);
    }
    return line;
  };
  constexpr int c = decomp::syntax::kConstant, plain = decomp::syntax::kPlain, type = decomp::syntax::kType;
  auto f = std::make_shared<decomp::DecodedFunction>();
  f->lines.push_back(line_of({{"if (magic != ", K::Syntax, plain}, {"0x4e595247", K::Variable, c}, {") {", K::Syntax, plain}}));
  f->lines.push_back(line_of({{"if (body == ", K::Syntax, plain}, {"(", K::Syntax, plain}, {"void", K::Type, type}, {" *", K::Syntax, plain}, {")", K::Syntax, plain},
                              {"0x0", K::Variable, c}, {") {", K::Syntax, plain}}));
  f->lines.push_back(line_of({{"n = ", K::Syntax, plain}, {"(", K::Syntax, plain}, {"int", K::Type, type}, {")", K::Syntax, plain}, {"0x0", K::Variable, c}, {";", K::Syntax, plain}}));
  f->lines.push_back(line_of({{"n = ", K::Syntax, plain}, {"0x10", K::Variable, c}, {";", K::Syntax, plain}}));
  view.show_function(f, false);
  CHECK(view.hints(0) == QStringList{QStringLiteral("\"GRYN\"")});
  CHECK(view.hints(1) == QStringList{QStringLiteral("NULL")});
  CHECK(view.hints(2).isEmpty());  // not a pointer
  CHECK(view.hints(3).isEmpty());
  // Find reads the C without them; the line copies as the C.
  view.set_find(QStringLiteral("(void *)0x0) {"), true, false);
  view.find_next(true, true);
  CHECK(view.selection_or_line() == QStringLiteral("if (body == (void *)0x0) {"));
  view.set_find(QString(), true, false);
  view.select_all();
  const QString copied = view.selection_or_line();
  CAPTURE(copied.toStdString());
  CHECK(copied.contains(QStringLiteral("if (magic != 0x4e595247) {")));
  CHECK(copied.contains(QStringLiteral("(void *)0x0) {")));
  CHECK_FALSE(copied.contains(QStringLiteral("GRYN")));
  CHECK_FALSE(copied.contains(QStringLiteral("NULL")));
}

TEST_CASE("the listing shows what a constant operand reads as after the operands, dimmed") {
  // MOVABS RAX,0x6f6c6c6548: "Hello", read low byte first.
  std::vector<std::byte> elf = test::minimal_elf_x86_64(0x400000, 0x200);
  const unsigned movabs[] = {0x48, 0xb8, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00, 0x00, 0x00};
  for (std::size_t i = 0; i < std::size(movabs); ++i) elf[0x1000 + i] = static_cast<std::byte>(movabs[i]);
  auto trial = test::TrialProgram::load(std::move(elf), "rows-hints", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  listing::ListingModel& model = trial->model();
  ui::ListingView view(*gui.store, model);
  view.resize(900, 400);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  const program::Address entry = *model.first();
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.disassemble(entry, model); !r) return std::unexpected(r.error());
    return {};
  }));
  view.reload();
  view.go_to(entry);
  QCoreApplication::processEvents();
  CHECK(view.hints(entry) == QStringList{QStringLiteral("\"Hello\"")});
  // The next instruction, ADD [RAX],AL from the zeros, has none.
  const auto next = model.after(entry);
  REQUIRE(next);
  CHECK(view.hints(*next).isEmpty());
}

TEST_CASE("the decompiler's minimap shows a function taller than the view, its part in view framed; a click scrolls there; a setting turns it off") {
  Gui gui;
  ui::DecompilerView view(*gui.store);
  view.resize(600, 300);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  // Short: no map.
  view.show_function(c_blocks({{0, "int f(void)"}, {0, "{"}, {2, "return 0;"}, {0, "}"}}), false);
  CHECK(view.minimap().isNull());
  // Taller than the view: a map down the right edge, with the C's blocks in it.
  std::vector<std::pair<int, std::string>> tall = {{0, "int f(void)"}, {0, "{"}};
  for (int i = 0; i < 80; ++i) tall.emplace_back(2, "a = a + " + std::to_string(i) + ";");
  tall.emplace_back(0, "}");
  view.show_function(c_blocks(tall), false);
  const QRect map = view.minimap();
  REQUIRE_FALSE(map.isNull());
  CHECK(map.right() == view.viewport()->width() - 1);
  CHECK(map.width() >= 40);
  CHECK(map.width() <= 80);
  {
    const QImage image = view.viewport()->grab().toImage();
    const QColor ground = image.pixelColor(map.right() - 1, map.bottom() - 1);
    int ink = 0;
    for (int y = map.top(); y < map.top() + 40; ++y) {
      for (int x = map.left() + 4; x < map.left() + 30; ++x) ink += image.pixelColor(x, y) != ground ? 1 : 0;
    }
    CHECK(ink > 20);
  }
  // A click low in the map scrolls down.
  REQUIRE(view.verticalScrollBar()->value() == 0);
  const int per = std::min(3, map.height() / 83);
  QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, QPoint(map.center().x(), map.top() + 70 * per));
  CHECK(view.verticalScrollBar()->value() > 0);
  // Off, no map.
  REQUIRE(gui.store->set(ui::keys::decompiler_minimap.name, false, settings::Scope::User));
  QCoreApplication::processEvents();
  CHECK(view.minimap().isNull());
}

TEST_CASE("a function's label row, its name all it holds, gives way to the title: its references go to a pill on the title; another label brings it back") {
  std::vector<std::byte> elf = test::minimal_elf_x86_64(0x400000, 0x200);
  const unsigned movabs[] = {0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11};
  for (std::size_t i = 0; i < std::size(movabs); ++i) elf[0x1000 + i] = static_cast<std::byte>(movabs[i]);
  auto trial = test::TrialProgram::load(std::move(elf), "rows-label", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  listing::ListingModel& model = trial->model();
  ui::ListingView view(*gui.store, model);
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  const program::Address entry = *model.first();
  REQUIRE(model.functions().entries().contains(entry));
  std::vector<program::Address> from;
  for (std::uint64_t k : {12, 14, 16}) from.push_back({entry.space, entry.offset + k});
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.disassemble(entry, model); !r) return std::unexpected(r.error());
    for (const program::Address& a : from) {
      if (auto r = e.add_memory_reference(a, entry, e.ref_type("READ"), e.user_source(), 0); !r) return std::unexpected(r.error());
    }
    return {};
  }));
  view.reload();
  view.go_to(entry);
  QCoreApplication::processEvents();
  const QString name = QString::fromStdString(model.symbols_at(entry).front().shown);
  REQUIRE_FALSE(name.isEmpty());
  const auto label_row = [&] {
    const std::vector<ui::ViewRow> rows = view.unit_rows(entry);
    for (int r = 0; r < static_cast<int>(rows.size()); ++r) {
      if (view.row_text(entry, r) == name) return r;
    }
    return -1;
  };
  CHECK(label_row() < 0);
  // The pill is on the title, left of its fold.
  (void)view.viewport()->grab();
  const auto fold = view.fold_rect(entry);
  REQUIRE(fold);
  const auto pills = view.pills();
  const auto it = std::ranges::find_if(pills, [&](const auto& p) { return p.first.contains(QString::fromStdString(program::ghidra_address_string(from[0]))); });
  REQUIRE(it != pills.end());
  CHECK(std::abs(it->second.center().y() - fold->center().y()) <= 1);
  CHECK(it->second.right() < fold->left());
  // Copy keeps the label and its references.
  program::AddressSet unit;
  unit.add(entry);
  view.set_selection(unit);
  view.copy_selection();
  const QString copied = QGuiApplication::clipboard()->text();
  CAPTURE(copied.toStdString());
  CHECK(copied.contains(QStringLiteral("XREF[")));
  for (const program::Address& a : from) CHECK(copied.contains(QString::fromStdString(program::ghidra_address_string(a))));
  CHECK(std::ranges::any_of(copied.split(QLatin1Char('\n')), [&](const QString& line) { return line.trimmed().startsWith(name); }));
  // A second label at the entry: the row lists them again, its pill with it.
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.create_label(entry, "also_here", 0, e.user_source()); !r) return std::unexpected(r.error());
    return {};
  }));
  view.reload();
  QCoreApplication::processEvents();
  bool listed = false;
  const std::vector<ui::ViewRow> rows = view.unit_rows(entry);
  for (int r = 0; r < static_cast<int>(rows.size()); ++r) listed = listed || view.row_text(entry, r).contains(QStringLiteral("also_here"));
  CHECK(listed);
  (void)view.viewport()->grab();
  const auto again = view.pills();
  const auto moved = std::ranges::find_if(again, [&](const auto& p) { return p.first.contains(QString::fromStdString(program::ghidra_address_string(from[0]))); });
  REQUIRE(moved != again.end());
  CHECK(std::abs(moved->second.center().y() - view.fold_rect(entry)->center().y()) > 1);
}

TEST_CASE("hovering a call shows the function's card, Go and References acting on it, holding still for the mouse; a constant's card reads it every way") {
  // At 0x30, CALL one, CALL two, RET; one and two each MOV EAX,0x4e595247 ("GRYN" low byte
  // first), RET. (The loader makes a function of the entry's first byte, as Ghidra's does.)
  std::vector<std::byte> elf = test::minimal_elf_x86_64(0x400000, 0x200);
  const std::pair<unsigned, std::vector<unsigned>> code[] = {{0x1030, {0xe8, 0xdb, 0xff, 0xff, 0xff, 0xe8, 0xe6, 0xff, 0xff, 0xff, 0xc3}},
                                                             {0x1010, {0xb8, 0x47, 0x52, 0x59, 0x4e, 0xc3}},
                                                             {0x1020, {0xb8, 0x47, 0x52, 0x59, 0x4e, 0xc3}}};
  for (const auto& [at, bytes] : code) {
    for (std::size_t i = 0; i < bytes.size(); ++i) elf[at + i] = static_cast<std::byte>(bytes[i]);
  }
  auto trial = test::TrialProgram::load(std::move(elf), "hover-cards", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  REQUIRE(gui.store->set("listing.hover.delay", std::int64_t{0}, settings::Scope::User));
  listing::ListingModel& model = trial->model();
  const program::Address entry = *model.first();
  const program::Address one{entry.space, entry.offset + 0x10}, two{entry.space, entry.offset + 0x20}, caller{entry.space, entry.offset + 0x30};
  // Disassembly, which makes the functions called; the caller's; then a comment and a tag.
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    for (const program::Address& a : {caller, one, two}) {
      if (model.is_instruction(a)) continue;
      if (auto r = e.disassemble(a, model); !r) return std::unexpected(r.error());
    }
    return {};
  }));
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    for (const program::Address& a : {caller, one, two}) {
      if (model.function_at(a) != nullptr) continue;
      if (auto r = e.create_function_at(a, model); !r) return std::unexpected(r.error());
    }
    return {};
  }));
  const program::Function* tagged = model.function_at(one);
  REQUIRE(tagged != nullptr);
  const std::int64_t id = tagged->id;
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.set_comment(one, edit::CommentKind::Plate, std::string("Checks the magic.\nThe rest of it.")); !r) return r;
    if (auto r = e.create_function_tag("checks", ""); !r) return r;
    return e.add_function_tag(id, "checks");
  }));
  const auto fun = [](program::Address a) { return QStringLiteral("FUN_") + QString::fromStdString(program::ghidra_address_string(a)); };
  // What the card says of a function.
  const auto facts = ui::function_facts(model, one);
  REQUIRE(facts);
  QString signature;
  for (const ui::FunctionStrip::Piece& piece : facts->signature) signature += piece.text;
  CAPTURE(signature.toStdString());
  CHECK(signature.contains(fun(one) + QLatin1Char('(')));
  CHECK(facts->callers == 1);
  CHECK(facts->callees == 0);
  CHECK(facts->bytes == 6);
  CHECK(facts->comment == QStringLiteral("Checks the magic."));
  CHECK(facts->comment_kind == QStringLiteral("plate comment"));
  CHECK(facts->tags == QStringList{QStringLiteral("checks")});
  CHECK(ui::function_facts(model, caller)->callees == 2);
  CHECK(ui::function_facts(model, caller)->bytes == 11);
  CHECK_FALSE(ui::function_facts(model, program::Address{caller.space, caller.offset + 5}));

  ui::ListingView view(*gui.store, model);
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.reload();
  // The mouse along the rows, top to bottom, until `shown`.
  const auto hover_until = [&](const std::function<bool()>& shown) {
    QWidget* rows = view.viewport();
    for (int y = 2; y < rows->height(); y += 4) {
      for (int x = 2; x < rows->width() * 2 / 3; x += 6) {
        QMouseEvent move(QEvent::MouseMove, QPointF(x, y), rows->mapToGlobal(QPointF(x, y)), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
        QCoreApplication::sendEvent(rows, &move);
        QCoreApplication::processEvents();
        if (shown()) return true;
      }
    }
    return false;
  };
  const auto card_for = [&](program::Address f) {
    return [&view, f] {
      ui::HoverPopup* h = view.hover_popup();
      return h != nullptr && h->isVisible() && h->text().contains(QStringLiteral("At: ") + QString::fromStdString(program::ghidra_address_string(f)));
    };
  };
  view.go_to(caller);
  QCoreApplication::processEvents();
  REQUIRE(hover_until(card_for(one)));
  ui::HoverPopup* hover = view.hover_popup();
  ui::HoverCard* card = hover->card();
  const QString said = card->text();
  CAPTURE(said.toStdString());
  CHECK(said.contains(QStringLiteral("Checks the magic. — plate comment")));
  CHECK(said.contains(QStringLiteral("Calls: 1 caller, 0 callees")));
  CHECK(said.contains(QStringLiteral(", 6 bytes")));
  CHECK(said.contains(QStringLiteral("Tags: checks")));
  // References: the panel for the function hovered, not the cursor's; the card goes.
  QSignalSpy wanted(&view, &ui::ListingView::references_wanted);
  QTest::mouseClick(card, Qt::LeftButton, {}, card->hit_rect(QStringLiteral("references")).center().toPoint());
  REQUIRE(wanted.size() == 1);
  CHECK(wanted[0][0].value<program::Address>() == one);
  CHECK_FALSE(hover->isVisible());
  // It holds still while the mouse is on it, and goes once the mouse is elsewhere.
  REQUIRE(hover_until(card_for(one)));
  QCursor::setPos(card->mapToGlobal(card->rect().center()));
  QEvent leave(QEvent::Leave);
  QCoreApplication::sendEvent(view.viewport(), &leave);
  QTest::qWait(450);
  CHECK(hover->isVisible());
  QCursor::setPos(hover->geometry().topLeft() - QPoint(20, 20));
  hover->hide_soon();
  QTest::qWait(450);
  CHECK_FALSE(hover->isVisible());
  // Go: the cursor to the function hovered.
  REQUIRE(hover_until(card_for(two)));
  QTest::mouseClick(card, Qt::LeftButton, {}, card->hit_rect(QStringLiteral("go")).center().toPoint());
  CHECK(view.cursor_address() == two);

  // A constant: hex, decimal in threes, text, float, where it would be; and the other function
  // that has it.
  view.go_to(one);
  QCoreApplication::processEvents();
  REQUIRE(hover_until([&] { return hover->isVisible() && hover->text().startsWith(QStringLiteral("0x4e595247\n")); }));
  ui::HoverCard* constant = hover->card();
  CAPTURE(constant->text().toStdString());
  CHECK(constant->hit_ids().contains(QStringLiteral("edit.convert_hex")));
  CHECK(constant->row(QStringLiteral("Decimal")) == QStringLiteral("1 314 476 615"));
  CHECK(constant->row(QStringLiteral("Text")) == QStringLiteral("\"GRYN\""));
  CHECK(constant->row(QStringLiteral("Float")).startsWith(QStringLiteral("9.1")));
  CHECK(constant->row(QStringLiteral("As address")) == QStringLiteral("not in memory"));
  CHECK(constant->hit_ids().contains(QStringLiteral("edit.equate")));
  const QSize size = hover->size();
  for (int i = 0; i < 500 && hover->searching(); ++i) QTest::qWait(10);
  REQUIRE_FALSE(hover->searching());
  // A click on a row: the cursor to the constant, and the command that shows it so.
  QSignalSpy asked(hover, &ui::HoverPopup::command_wanted);
  const QString also = constant->row(QStringLiteral("Also in"));
  CHECK(hover->size() == size);  // as it was while it was looked for
  QTest::mouseClick(constant, Qt::LeftButton, {}, constant->hit_rect(QStringLiteral("edit.convert_decimal")).center().toPoint());
  REQUIRE(asked.size() == 1);
  CHECK(asked[0][0].toString() == QStringLiteral("edit.convert_decimal"));
  const program::Address here = view.cursor_address();
  REQUIRE((here == one || here == two));
  CHECK(also == fun(here == one ? two : one));
  // Nowhere else, it says so.
  REQUIRE(hover->show_scalar(QStringLiteral("0x4e595248"), view.mapToGlobal(QPoint(10, 10)), one));
  for (int i = 0; i < 500 && hover->searching(); ++i) QTest::qWait(10);
  CHECK(constant->row(QStringLiteral("Also in")) == QStringLiteral("nowhere else"));
  hover->dismiss();
  // Rounded: see-through outside its corners.
  CHECK(hover->testAttribute(Qt::WA_TranslucentBackground));
  REQUIRE(gui.store->reset("listing.hover.delay", settings::Scope::User));
}

TEST_CASE("the values at a byte show on hover with data types as C off: each hover has its own switch") {
  auto trial = test::TrialProgram::load(test::minimal_elf_x86_64(0x400000, 0x200), "hover-values", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  REQUIRE(gui.store->set("listing.hover.delay", std::int64_t{0}, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::hover_types.name, false, settings::Scope::User));
  listing::ListingModel& model = trial->model();
  ui::ListingView view(*gui.store, model);
  int asked = 0;
  view.set_value_hover([&asked](const listing::ListingModel*, program::Address) {
    ++asked;
    ui::CardPart values;
    values.head = {ui::card_words(QStringLiteral("values-at-a-byte"))};
    return std::optional(values);
  });
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.reload();
  view.go_to(*model.first());
  QCoreApplication::processEvents();
  // The mouse along the rows until the values show; the pointer itself out of their way.
  bool shown = false;
  QWidget* rows = view.viewport();
  QCursor::setPos(rows->mapToGlobal(QPoint(rows->width() / 2, rows->height() - 4)));
  for (int y = 2; y < rows->height() && !shown; y += 4) {
    for (int x = 2; x < rows->width() * 2 / 3 && !shown; x += 6) {
      QMouseEvent move(QEvent::MouseMove, QPointF(x, y), rows->mapToGlobal(QPointF(x, y)), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
      QCoreApplication::sendEvent(rows, &move);
      QCoreApplication::processEvents();
      const ui::HoverPopup* h = view.hover_popup();
      shown = h != nullptr && h->isVisible() && h->text().contains(QStringLiteral("values-at-a-byte"));
    }
  }
  CHECK(asked > 0);
  CHECK(shown);
  REQUIRE(gui.store->reset(ui::keys::hover_types.name, settings::Scope::User));
  REQUIRE(gui.store->reset("listing.hover.delay", settings::Scope::User));
}

TEST_CASE("a context menu: its kind's list, then the foot; a row of icons atop; submenus, More; the view's commands, those that apply") {
  Gui gui;  // the shell's style sheet and its menus' shadows
  QWidget host;
  ui::CommandRegistry commands(&host);
  for (const char* id : {"x.one", "x.two", "x.three", "x.four", "x.five", "y.other"}) {
    commands.add(QString::fromLatin1(id), QString::fromLatin1(id).toUpper(), QStringLiteral("Test"), [] {}, "pencil");
  }
  commands.action(QStringLiteral("x.one"))->setProperty("shown_keys", QKeySequence(QKeySequence::Delete));
  ui::ItemMenuSource source;
  source.commands = &commands;
  source.ours = [](const QString& id) { return id.startsWith(QLatin1String("x.")); };
  source.applies = [](const QString& id) { return id != QLatin1String("x.four"); };
  QAction extra(QStringLiteral("Script"));
  ui::ItemMenu menu;
  ui::fill_item_menu(menu, {"Quick/y.other|x.two", "Quick/x.four", "Quick/Sub", "Quick/nothing", "x.one", "x.four", "-", "Sub/x.two", "Sub/Deeper/x.three", "-"},
                     {"-", "x.one", "More/x.three", "More/x.four", "More/y.other", "More/x.five"}, source, {&extra});
  const QList<QAction*> top = menu.actions();
  QStringList shape;
  for (const QAction* a : top) shape << (a->isSeparator() ? QStringLiteral("-") : qobject_cast<const QWidgetAction*>(a) != nullptr ? QStringLiteral("row") : a->text());
  CHECK(shape.join(QLatin1Char(' ')) == QStringLiteral("row X.ONE - Sub - Script - More Actions (1)"));  // the menu draws the row's rule
  // The icons: the first alternative that is the view's; one that doesn't apply dimmed in its
  // place; a submenu of this menu by its name; what there's none of left out.
  auto* row = menu.findChild<ui::QuickRow*>();
  REQUIRE(row != nullptr);
  REQUIRE(row->items().size() == 3);
  CHECK(row->items()[0].action == commands.action(QStringLiteral("x.two")));
  CHECK(row->items()[0].enabled);
  CHECK(row->items()[1].action == commands.action(QStringLiteral("x.four")));
  CHECK_FALSE(row->items()[1].enabled);
  CHECK(row->items()[2].menu == top[3]->menu());
  CHECK(row->items()[2].title == QStringLiteral("Sub"));
  // Submenus by path; each command once, the first place it's named.
  const QMenu* sub = top[3]->menu();
  REQUIRE(sub != nullptr);
  REQUIRE(sub->actions().size() == 2);
  CHECK(sub->actions()[0] == commands.action(QStringLiteral("x.two")));
  REQUIRE(sub->actions()[1]->menu() != nullptr);
  CHECK(sub->actions()[1]->menu()->actions() == QList<QAction*>{commands.action(QStringLiteral("x.three"))});
  CHECK(top.back()->menu()->actions() == QList<QAction*>{commands.action(QStringLiteral("x.five"))});
  // A row's keys show as one cap; the menu is no narrower than its least.
  CHECK(ui::ItemMenu::caps_of(commands.action(QStringLiteral("x.one"))).size() == 1);
  CHECK(menu.sizeHint().width() - menu.contentsMargins().left() - menu.contentsMargins().right() >= 260);
  // A click on an icon runs its command once the menu has gone; a dimmed one does nothing.
  QSignalSpy ran(commands.action(QStringLiteral("x.two")), &QAction::triggered);
  QSignalSpy dimmed(commands.action(QStringLiteral("x.four")), &QAction::triggered);
  row->activate(1);
  row->activate(0);
  QCoreApplication::processEvents();
  CHECK(ran.size() == 1);
  CHECK(dimmed.empty());
  // With nothing for More, there's no More.
  ui::ItemMenu plain;
  ui::fill_item_menu(plain, {"x.one"}, {}, source);
  CHECK(plain.actions().size() == 1);
  CHECK(plain.findChild<ui::QuickRow*>() == nullptr);
  // A menu's rows sit as far in from its border above as below, whatever room its shadow has.
  ui::fill_item_menu(plain, {"x.two", "-", "x.three"}, {}, source);
  plain.popup(QPoint(200, 200));
  REQUIRE(QTest::qWaitForWindowExposed(&plain));
  const QImage image = plain.grab().toImage();
  const QRgb edge = ui::ThemeManager::instance()->color("ui.control_border").rgb();
  int above = -1, below = -1;
  for (int y = 0; y < image.height(); ++y) {
    if (image.pixel(image.width() / 2, y) != edge) continue;
    if (above < 0) above = y;
    below = y;
  }
  REQUIRE(above >= 0);
  const QRect first = plain.actionGeometry(plain.actions().front()), last = plain.actionGeometry(plain.actions().back());
  CAPTURE(above);
  CAPTURE(below);
  CHECK(first.top() - (above + 1) == 4);
  CHECK(below - (last.bottom() + 1) == 4);
  plain.hide();
  // The same for any menu: the menu bar's, a panel's.
  QMenu any;
  any.addAction(QStringLiteral("One"));
  any.addSeparator();
  any.addAction(QStringLiteral("Two"));
  any.popup(QPoint(200, 200));
  REQUIRE(QTest::qWaitForWindowExposed(&any));
  const QImage drawn = any.grab().toImage();
  int upper = -1, lower = -1;
  for (int y = 0; y < drawn.height(); ++y) {
    if (drawn.pixel(drawn.width() / 2, y) != edge) continue;
    if (upper < 0) upper = y;
    lower = y;
  }
  REQUIRE(upper >= 0);
  CAPTURE(upper);
  CAPTURE(lower);
  CHECK(any.actionGeometry(any.actions().front()).top() - (upper + 1) == 4);
  CHECK(lower - (any.actionGeometry(any.actions().back()).bottom() + 1) == 4);
  any.hide();
}

TEST_CASE("the listing tells what the cursor is on, for its context menu: a function, an instruction, a reference, a constant, a comment, bytes, a selection") {
  // At 0x30, CALL one, RET; one PUSHes 0x4e595247, RET. (The keyboard moves by field, to its
  // first token: the operand.)
  std::vector<std::byte> elf = test::minimal_elf_x86_64(0x400000, 0x200);
  const std::pair<unsigned, std::vector<unsigned>> code[] = {{0x1030, {0xe8, 0xdb, 0xff, 0xff, 0xff, 0xc3}}, {0x1010, {0x68, 0x47, 0x52, 0x59, 0x4e, 0xc3}}};
  for (const auto& [at, bytes] : code) {
    for (std::size_t i = 0; i < bytes.size(); ++i) elf[at + i] = static_cast<std::byte>(bytes[i]);
  }
  auto trial = test::TrialProgram::load(std::move(elf), "item-kinds", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  listing::ListingModel& model = trial->model();
  const program::Address entry = *model.first();
  const program::Address one{entry.space, entry.offset + 0x10}, caller{entry.space, entry.offset + 0x30}, loose{entry.space, entry.offset + 0x50};
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    for (const program::Address& a : {caller, one}) {
      if (model.is_instruction(a)) continue;
      if (auto r = e.disassemble(a, model); !r) return std::unexpected(r.error());
    }
    return {};
  }));
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    for (const program::Address& a : {caller, one}) {
      if (model.function_at(a) != nullptr) continue;
      if (auto r = e.create_function_at(a, model); !r) return std::unexpected(r.error());
    }
    return e.set_comment(caller, edit::CommentKind::Eol, std::string("calls one"));
  }));
  ui::ListingView view(*gui.store, model);
  view.resize(1200, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.reload();
  view.setFocus();
  // Along a code unit's first row, a step at a time: each field and what the cursor was on.
  const auto walk = [&](program::Address a) {
    std::vector<std::pair<QString, ui::ItemKind>> seen;
    view.go_to(a);
    QCoreApplication::processEvents();
    for (int i = 0; i < 12 && view.cursor_address() == a; ++i) {
      seen.emplace_back(view.cursor_field_name(), view.cursor_kind());
      QTest::keyClick(view.viewport(), Qt::Key_Right);
    }
    return seen;
  };
  const auto has = [](const std::vector<std::pair<QString, ui::ItemKind>>& seen, const char* field, ui::ItemKind kind) {
    return std::ranges::find(seen, std::pair{QString::fromLatin1(field), kind}) != seen.end();
  };
  const auto kinds_of = [](const std::vector<std::pair<QString, ui::ItemKind>>& seen) {
    std::string out;
    for (const auto& [field, kind] : seen) out += field.toStdString() + "=" + std::string(ui::item_kind_name(kind)) + " ";
    return out;
  };
  const auto at_caller = walk(caller);
  CAPTURE(kinds_of(at_caller));
  CHECK(has(at_caller, "Mnemonic", ui::ItemKind::Instruction));
  CHECK(has(at_caller, "Operands", ui::ItemKind::Reference));
  CHECK(has(at_caller, "EOL Comment", ui::ItemKind::Comment));
  CHECK_FALSE(has(at_caller, "Mnemonic", ui::ItemKind::Comment));
  const auto at_one = walk(one);
  CAPTURE(kinds_of(at_one));
  CHECK(has(at_one, "Operands", ui::ItemKind::Constant));
  CHECK_FALSE(has(at_one, "Mnemonic", ui::ItemKind::Constant));
  CHECK(has(walk(loose), "Mnemonic", ui::ItemKind::Undefined));
  // On the call's operand: where it leads.
  view.go_to(caller);
  for (int i = 0; i < 12 && view.cursor_field_name() != QStringLiteral("Operands"); ++i) QTest::keyClick(view.viewport(), Qt::Key_Right);
  CHECK(view.cursor_link_target() == one);
  // On the comment: its kind, and Copy with nothing selected copies it, as Ghidra's does.
  for (int i = 0; i < 12 && view.cursor_field_name() != QStringLiteral("EOL Comment"); ++i) QTest::keyClick(view.viewport(), Qt::Key_Right);
  CHECK(view.cursor_comment_kind() == 0);
  view.copy_selection();
  CHECK(QGuiApplication::clipboard()->text() == QStringLiteral("calls one"));
  // The function's title row.
  view.go_to(one);
  for (int i = 0; i < 10 && !view.cursor_on_title(); ++i) QTest::keyClick(view.viewport(), Qt::Key_Up);
  REQUIRE(view.cursor_on_title());
  CHECK(view.cursor_kind() == ui::ItemKind::Function);
  // A selection the cursor is in.
  view.go_to(caller);
  QTest::keyClick(view.viewport(), Qt::Key_Down, Qt::ShiftModifier);
  CHECK(view.cursor_kind() == ui::ItemKind::Selection);
}

TEST_CASE("the decompiler tells what the cursor is on: its function's name, a label, a variable, a constant, a type, a comment") {
  Gui gui;
  auto f = std::make_shared<decomp::DecodedFunction>();
  const auto token = [](decomp::CToken::Kind kind, int color, const std::string& text) {
    decomp::CToken t;
    t.kind = kind;
    t.color = color;
    t.text = text;
    return t;
  };
  using K = decomp::CToken::Kind;
  decomp::CLine signature;
  signature.tokens = {token(K::Type, decomp::syntax::kType, "int"), token(K::Syntax, 0, " "), token(K::FunctionName, decomp::syntax::kFunction, "own"), token(K::Syntax, 0, "(void)")};
  decomp::CLine body;
  body.indent = 2;
  decomp::CToken label = token(K::Label, decomp::syntax::kKeyword, "LAB_1");
  label.address = program::Address{nullptr, 0x1000};
  body.tokens = {token(K::Variable, decomp::syntax::kVariable, "local"), token(K::Syntax, 0, " = "), token(K::FunctionName, decomp::syntax::kFunction, "callee"),
                 token(K::Syntax, 0, "("), token(K::Variable, decomp::syntax::kConstant, "0x2a"), token(K::Syntax, 0, "); goto "), label, token(K::Syntax, 0, ";")};
  decomp::CLine said;
  said.indent = 2;
  said.tokens = {token(K::Comment, decomp::syntax::kComment, "/* a note */")};
  f->lines = {signature, body, said};
  ui::DecompilerView view(*gui.store);
  view.resize(700, 300);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.show_function(f, false);
  const auto on = [&](const char* text) {
    view.set_find(QString::fromLatin1(text), true, false);
    view.find_next(true, false);
    view.set_find({}, true, false);
    return view.cursor_kind();
  };
  // A name that leads nowhere is the function's own; a call leads to its callee (from the
  // syntax tree, which this C hasn't).
  CHECK(on("own") == ui::ItemKind::Function);
  CHECK(on("LAB_1") == ui::ItemKind::Label);
  CHECK(on("local") == ui::ItemKind::Variable);
  CHECK(on("0x2a") == ui::ItemKind::Constant);
  CHECK(on("int") == ui::ItemKind::Type);
  CHECK(on("a note") == ui::ItemKind::Comment);
  // A selection is what a menu is for while there is one.
  view.select_all();
  CHECK(view.cursor_kind() == ui::ItemKind::Selection);
}

TEST_CASE("Delete Comment deletes the comment the cursor is on, in the listing or the C; Del on a comment does it too" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  test::TempDir d;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.show();
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  const QString program = QString::fromStdString("/" + stem + "/O2g/hello");
  window.open_program(program);
  REQUIRE(QTest::qWaitFor([&] { return window.has_program(program); }, 120000));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(QTest::qWaitFor([&] { return tab->view() != nullptr; }, 60000));
  ui::ListingView* view = tab->view();
  listing::ListingModel& model = view->model();
  const auto main = model.find("main");
  REQUIRE(main);
  const auto action = [&](const char* id) { return window.commands().action(QString::fromLatin1(id)); };
  REQUIRE(tab->document()->edit(QStringLiteral("Comments"), [&](edit::Editor& e) -> Result<void> {
    if (auto r = e.set_comment(*main, edit::CommentKind::Eol, std::string("at the end")); !r) return r;
    return e.set_comment(*main, edit::CommentKind::Pre, std::string("before it"));
  }));
  view->go_to(*main);
  view->setFocus();
  for (int i = 0; i < 20 && view->cursor_field_name() != QStringLiteral("EOL Comment"); ++i) QTest::keyClick(view->viewport(), Qt::Key_Right);
  REQUIRE(view->cursor_field_name() == QStringLiteral("EOL Comment"));
  action("edit.delete_comment")->trigger();
  CHECK_FALSE(model.comment_at(*main, 0));
  CHECK(model.comment_at(*main, 1) == "before it");
  CHECK(action("edit.undo")->text() == QStringLiteral("Undo Delete Comment"));
  // Del (Remove Label's key) on a comment deletes it and leaves the label.
  view->go_to(*main);
  // Its line (the keys keep to their column, which it isn't in).
  for (int line = 0; line < 40 && !view->cursor_text().contains(QStringLiteral("before it")); ++line) put_cursor(*view, *main, line);
  REQUIRE(view->cursor_field_name() == QStringLiteral("Pre-Comment"));
  action("edit.remove_label")->trigger();
  CHECK_FALSE(model.comment_at(*main, 1));
  CHECK_FALSE(model.symbols_at(*main).empty());
  // Not on a comment, it deletes none.
  view->go_to(*main);
  for (int i = 0; i < 20 && view->cursor_field_name() != QStringLiteral("Mnemonic"); ++i) QTest::keyClick(view->viewport(), Qt::Key_Right);
  REQUIRE(tab->document()->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(*main, edit::CommentKind::Eol, std::string("kept")); }));
  action("edit.delete_comment")->trigger();
  CHECK(model.comment_at(*main, 0) == "kept");

  // In the C: the comment shown there, by its text.
  action("decompiler.open")->trigger();
  ui::DecompilerTab* decompiler = nullptr;
  REQUIRE(QTest::qWaitFor([&] { return (decompiler = window.findChild<ui::DecompilerTab*>()) != nullptr; }, 10000));
  REQUIRE(QTest::qWaitFor([&] { return decompiler->view()->text().contains(QStringLiteral("main")); }, 120000));
  decompiler->view()->set_find(QStringLiteral("return"), true, false);
  decompiler->view()->find_next(true, false);
  const std::optional<program::Address> statement = decompiler->view()->cursor_address();
  REQUIRE(statement);
  REQUIRE(tab->document()->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(*statement, edit::CommentKind::Pre, std::string("said in the C")); }));
  REQUIRE(QTest::qWaitFor([&] { return decompiler->view()->text().contains(QStringLiteral("said in the C")); }, 120000));
  decompiler->view()->set_find(QStringLiteral("said in"), true, false);
  decompiler->view()->find_next(true, false);
  decompiler->view()->set_find({}, true, false);
  window.editor().show_tab(decompiler);
  REQUIRE(decompiler->view()->cursor_kind() == ui::ItemKind::Comment);
  action("edit.delete_comment")->trigger();
  CHECK_FALSE(model.comment_at(*statement, 1));
}

TEST_CASE("a graph's vertices are cards over a dotted canvas, round cornered with a soft shadow; its edges bend round, one marked dotted drawn as dots") {
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_satellite.name, false, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_tools.name, false, settings::Scope::User));  // the corner's canvas bare
  // A branch: a block on top, one under it to each side, its edges bending to them.
  auto scene = std::make_shared<ui::GraphScene>();
  scene->graph = graph::Digraph(3);
  scene->graph.add_edge(0, 1);
  scene->graph.add_edge(0, 2);
  std::vector<QStringList> lines{{QStringLiteral("CMP EAX,0x1"), QStringLiteral("JZ  there")}, {QStringLiteral("MOV EAX,0x2")}, {QStringLiteral("RET")}};
  auto content = std::make_shared<ui::TextGraphContent>(std::move(lines), std::vector<QString>{QStringLiteral("top"), QStringLiteral("left"), QStringLiteral("right")},
                                                        ui::code_font(*gui.store));
  scene->sizes = content->sizes();
  for (graph::Size& size : scene->sizes) size.w = std::max(size.w, 260.0);
  graph::LayoutInput in;
  in.graph = &scene->graph;
  in.sizes = scene->sizes;
  auto layout = graph::layered(in);
  REQUIRE(layout);
  scene->layout = std::move(*layout);
  scene->entries = {true, false, false};
  scene->exits = {false, true, false};
  scene->edge_tokens = {QStringLiteral("graph.edge_false"), QStringLiteral("graph.edge_true")};
  scene->edge_dotted = {true, false};
  ui::GraphView view(*gui.store);
  view.resize(900, 600);
  view.set_scene(scene, content);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.actual_size();
  view.center_on(0);
  const QImage image = view.grab().toImage();
  REQUIRE(view.detail() == ui::GraphDetail::Full);
  const auto at = [&](QPointF p) { return image.pixelColor(static_cast<int>(std::floor(p.x())), static_cast<int>(std::floor(p.y()))); };
  const auto on_screen = [&](graph::Vertex v) { return QRectF(view.to_view(view.vertex_rect(v).topLeft()), view.to_view(view.vertex_rect(v).bottomRight())); };
  const QColor canvas = themed("graph.background"), fill = themed("graph.vertex");

  // The canvas: dots, sparse, where nothing's drawn.
  const QRectF corner(0, 0, 40, 40);
  for (graph::Vertex v = 0; v < 3; ++v) REQUIRE_FALSE(on_screen(v).adjusted(-30, -30, 30, 30).intersects(corner));
  int dots = 0;
  for (int y = 0; y < 40; ++y) {
    for (int x = 0; x < 40; ++x) dots += image.pixelColor(x, y).rgb() != canvas.rgb() ? 1 : 0;
  }
  CHECK(dots > 0);
  CHECK(dots < 40 * 40 / 10);

  // A card: filled inside its border, the canvas where its corner is rounded off, a shadow under it;
  // an exit's strip kept inside the corners.
  const QRectF card = on_screen(2);
  CHECK(at(QPointF(card.left() + 2, card.center().y())).rgb() == fill.rgb());
  const QColor rounded = at(card.topLeft() + QPointF(1, 1));
  CHECK(rounded.rgb() != fill.rgb());
  CHECK(color_distance(rounded, canvas) < color_distance(rounded, fill));
  int darkest = 255;
  const QRectF leaf = on_screen(1);
  for (int dx = -2; dx <= 2; ++dx) darkest = std::min(darkest, qGray(at(QPointF(leaf.center().x() + dx, leaf.bottom() + 5)).rgb()));
  CHECK(darkest < qGray(canvas.rgb()));
  CHECK(at(QPointF(leaf.left() + 1, leaf.center().y())).rgb() == themed("graph.exit").rgb());
  CHECK(at(leaf.topLeft() + QPointF(1, 1)).rgb() != themed("graph.exit").rgb());

  // Edges: a bend's corner cut off by its curve; along a run, the solid edge unbroken, the
  // dotted one in dots.
  const auto point = [&](const graph::Point& p) { return view.to_view(QPointF(p.x, p.y)); };
  int bends = 0;
  for (graph::EdgeId e = 0; e < 2; ++e) {
    const std::vector<graph::Point>& route = scene->layout.routes[e].points;
    const QColor color = themed(e == 0 ? "graph.edge_false" : "graph.edge_true");
    for (std::size_t i = 1; i + 1 < route.size(); ++i) {
      const QPointF a = point(route[i - 1]), b = point(route[i]), c = point(route[i + 1]);
      const QPointF in_run = b - a, out_run = c - b;
      if (QLineF(a, b).length() < 20 || QLineF(b, c).length() < 20 || std::abs(in_run.x() * out_run.y() - in_run.y() * out_run.x()) < 1) continue;
      ++bends;
      int nearest = 1000;
      for (int dy = -1; dy <= 1; ++dy) {
        for (int dx = -1; dx <= 1; ++dx) nearest = std::min(nearest, color_distance(at(b + QPointF(dx, dy)), color));
      }
      CAPTURE(e);
      CHECK(nearest > 150);
    }
  }
  CHECK(bends > 0);
  const auto drawn_along = [&](graph::EdgeId e) {
    const std::vector<graph::Point>& route = scene->layout.routes[e].points;
    const QColor color = themed(e == 0 ? "graph.edge_false" : "graph.edge_true");
    std::size_t longest = 0;
    for (std::size_t i = 1; i < route.size(); ++i) {
      if (QLineF(point(route[i - 1]), point(route[i])).length() > QLineF(point(route[longest]), point(route[longest + 1])).length()) longest = i - 1;
    }
    const QPointF a = point(route[longest]), b = point(route[longest + 1]);
    const double length = QLineF(a, b).length();
    const QPointF along = (b - a) / length, across(-along.y(), along.x());
    std::pair<int, int> drawn_gaps{0, 0};
    for (double t = 12; t < length - 12; t += 1) {
      int nearest = 1000;
      for (int k = -1; k <= 1; ++k) nearest = std::min(nearest, color_distance(at(a + along * t + across * k), color));
      (nearest < 120 ? drawn_gaps.first : drawn_gaps.second) += 1;
    }
    return drawn_gaps;
  };
  const auto [solid, solid_gaps] = drawn_along(1);
  CHECK(solid > 10);
  CHECK(solid_gaps == 0);
  const auto [dotted, dotted_gaps] = drawn_along(0);
  CHECK(dotted > 0);
  CHECK(dotted_gaps > 3);
}

TEST_CASE("an edge's jog too narrow for its two bends is drawn straight, its tip slid over; a wider one keeps its bends") {
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_satellite.name, false, settings::Scope::User));
  auto scene = std::make_shared<ui::GraphScene>();
  scene->graph = graph::Digraph(3);
  scene->graph.add_edge(0, 1);
  scene->graph.add_edge(0, 2);
  scene->graph.add_edge(1, 2);
  std::vector<QStringList> lines{{QStringLiteral("JZ  there")}, {QStringLiteral("MOV EAX,0x2")}, {QStringLiteral("RET")}};
  auto content = std::make_shared<ui::TextGraphContent>(std::move(lines), std::vector<QString>{QStringLiteral("top"), QStringLiteral("left"), QStringLiteral("right")},
                                                        ui::code_font(*gui.store));
  scene->sizes = content->sizes();
  graph::LayoutInput in;
  in.graph = &scene->graph;
  in.sizes = scene->sizes;
  auto layout = graph::layered(in);
  REQUIRE(layout);
  scene->layout = std::move(*layout);
  REQUIRE(scene->layout.routes.size() == 3);
  scene->layout.positions[0] = {60, 10};
  scene->layout.positions[1] = {260, 10};
  scene->sizes[0] = scene->sizes[1] = {90, 40};
  // 4 aside into the tip; 40 aside, room for both bends; 5 aside at the start of a longer route,
  // which goes along its vertex's side.
  scene->layout.routes[0].points = {{100, 50}, {100, 80}, {104, 80}, {104, 120}};
  scene->layout.routes[1].points = {{200, 50}, {200, 80}, {240, 80}, {240, 120}};
  scene->layout.routes[2].points = {{300, 50}, {300, 60}, {305, 60}, {305, 90}, {350, 90}, {350, 120}};
  ui::GraphView view(*gui.store);
  view.resize(600, 400);
  view.set_scene(scene, content);
  CHECK(view.drawn_route(0) == std::vector<graph::Point>{{100, 50}, {100, 120}});
  CHECK(view.drawn_route(1) == scene->layout.routes[1].points);
  CHECK(view.drawn_route(2) == std::vector<graph::Point>{{305, 50}, {305, 90}, {350, 90}, {350, 120}});

  // Two that end at one arrowhead leave it where it is: the start goes over instead. Two that
  // start together too keep their jog.
  auto shared = std::make_shared<ui::GraphScene>(*scene);
  shared->layout.routes[0].points = {{100, 50}, {100, 80}, {104, 80}, {104, 120}};
  shared->layout.routes[1].points = {{140, 50}, {140, 80}, {104, 80}, {104, 120}};
  view.set_scene(shared, content);
  CHECK(view.drawn_route(0) == std::vector<graph::Point>{{104, 50}, {104, 120}});
  CHECK(view.drawn_route(1) == shared->layout.routes[1].points);
  shared = std::make_shared<ui::GraphScene>(*shared);
  shared->layout.routes[1].points = {{100, 50}, {100, 60}, {140, 60}, {140, 80}, {104, 80}, {104, 120}};
  view.set_scene(shared, content);
  CHECK(view.drawn_route(0) == shared->layout.routes[0].points);
}

namespace {

/// A small graph laid out: 0 over 1 and 2, 1 over 3; the cards wide enough to sample.
std::pair<std::shared_ptr<ui::GraphScene>, std::shared_ptr<ui::TextGraphContent>> four_cards(settings::Store& store) {
  auto scene = std::make_shared<ui::GraphScene>();
  scene->graph = graph::Digraph(4);
  scene->graph.add_edge(0, 1);
  scene->graph.add_edge(0, 2);
  scene->graph.add_edge(1, 3);
  std::vector<QStringList> lines{{QStringLiteral("JZ  there")}, {QStringLiteral("MOV EAX,0x2")}, {QStringLiteral("RET")}, {QStringLiteral("RET")}};
  auto content = std::make_shared<ui::TextGraphContent>(
      std::move(lines), std::vector<QString>{QStringLiteral("top"), QStringLiteral("left"), QStringLiteral("right"), QStringLiteral("under")}, ui::code_font(store));
  scene->sizes = content->sizes();
  for (graph::Size& size : scene->sizes) size.w = std::max(size.w, 200.0);
  graph::LayoutInput in;
  in.graph = &scene->graph;
  in.sizes = scene->sizes;
  auto layout = graph::layered(in);
  REQUIRE(layout);
  scene->layout = std::move(*layout);
  scene->edge_tokens = {QStringLiteral("graph.edge_true"), QStringLiteral("graph.edge_false"), QStringLiteral("graph.edge_true")};
  return {scene, content};
}

QToolButton* tool_named(QWidget* bar, const QString& tip) {
  for (auto* b : bar->findChildren<QToolButton*>()) {
    if (b->toolTip() == tip) return b;
  }
  return nullptr;
}

}  // namespace

TEST_CASE("a click on a block lights it: the rest fade, it and its neighbors and edges stay; a move within the graph takes it along; Esc, a click on the canvas, the focus moved from outside or another graph put it out" * doctest::timeout(60)) {
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_satellite.name, false, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_tools.name, false, settings::Scope::User));
  auto [scene, content] = four_cards(*gui.store);
  // Esc, unlit, is for whatever else has it.
  QWidget host;
  auto* layout = new QVBoxLayout(&host);
  layout->setContentsMargins(0, 0, 0, 0);
  auto* view = new ui::GraphView(*gui.store, &host);
  layout->addWidget(view);
  int escaped = 0;
  auto* esc = new QAction(&host);
  esc->setShortcut(Qt::Key_Escape);
  esc->setShortcutContext(Qt::WidgetWithChildrenShortcut);
  QObject::connect(esc, &QAction::triggered, &host, [&] { ++escaped; });
  host.addAction(esc);
  host.resize(900, 600);
  view->set_scene(scene, content);
  host.show();
  host.activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(&host));
  view->actual_size();
  view->center_on(1);

  const auto on_screen = [&](graph::Vertex v) { return QRectF(view->to_view(view->vertex_rect(v).topLeft()), view->to_view(view->vertex_rect(v).bottomRight())); };
  const QColor canvas = themed("graph.background"), fill = themed("graph.vertex");
  // A card's fill, just in from its left.
  const auto fill_of = [&](const QImage& image, graph::Vertex v) {
    const QRectF r = on_screen(v);
    return image.pixelColor(static_cast<int>(r.left() + 3), static_cast<int>(r.center().y()));
  };
  // How near an edge's middle comes to its color.
  const auto edge_ink = [&](const QImage& image, graph::EdgeId e) {
    const std::vector<graph::Point>& route = view->drawn_route(e);
    std::size_t longest = 0;
    for (std::size_t i = 1; i + 1 < route.size(); ++i) {
      if (std::hypot(route[i + 1].x - route[i].x, route[i + 1].y - route[i].y) > std::hypot(route[longest + 1].x - route[longest].x, route[longest + 1].y - route[longest].y)) longest = i;
    }
    const QPointF a = view->to_view(QPointF(route[longest].x, route[longest].y)), b = view->to_view(QPointF(route[longest + 1].x, route[longest + 1].y));
    const QPointF mid = (a + b) / 2;
    const QColor color = themed(e == 1 ? "graph.edge_false" : "graph.edge_true");
    int nearest = 1000;
    for (int dy = -2; dy <= 2; ++dy) {
      for (int dx = -2; dx <= 2; ++dx) nearest = std::min(nearest, color_distance(image.pixelColor(static_cast<int>(mid.x()) + dx, static_cast<int>(mid.y()) + dy), color));
    }
    return nearest;
  };
  const auto center = [&](graph::Vertex v) { return on_screen(v).center().toPoint() + QPoint(0, 4); };
  const auto empty = [&] {
    // A point on the canvas, clear of every card.
    for (int y = 10; y < view->height(); y += 20) {
      for (int x = 10; x < view->width(); x += 20) {
        bool clear = true;
        for (graph::Vertex v = 0; v < 4; ++v) clear = clear && !on_screen(v).adjusted(-20, -20, 20, 20).contains(QPointF(x, y));
        if (clear) return QPoint(x, y);
      }
    }
    FAIL("no bare canvas");
    return QPoint();
  };

  for (graph::Vertex v : {0U, 1U, 2U, 3U}) REQUIRE(view->rect().contains(on_screen(v).toRect()));
  const QImage before = view->grab().toImage();
  CHECK(fill_of(before, 2).rgb() == fill.rgb());
  const int plain_ink = edge_ink(before, 1);
  CHECK(plain_ink < 120);

  // A click on 1: 2 and the edge to it fade, solid still; 1, 0 over it and 3 under it, and their edges, stay.
  QTest::mouseClick(view, Qt::LeftButton, {}, center(1));
  REQUIRE(view->focused() == 1);
  CHECK(view->spotlit());
  QImage lit = view->grab().toImage();
  const QColor faded = fill_of(lit, 2);
  CHECK(faded.rgb() != fill.rgb());
  CHECK(color_distance(faded, canvas) < color_distance(faded, fill));
  CHECK(fill_of(lit, 0).rgb() == fill.rgb());
  CHECK(fill_of(lit, 3).rgb() == fill.rgb());
  CHECK(edge_ink(lit, 1) > plain_ink + 60);
  CHECK(edge_ink(lit, 0) < 120);
  CHECK(edge_ink(lit, 2) < 120);

  // Esc puts it out, taken before the shortcut; unlit, the shortcut has it.
  QTest::keyClick(view, Qt::Key_Escape);
  CHECK_FALSE(view->spotlit());
  CHECK(escaped == 0);
  CHECK(fill_of(view->grab().toImage(), 2).rgb() == fill.rgb());
  QTest::keyClick(view, Qt::Key_Escape);
  CHECK(escaped == 1);

  // The listing following the click to the same block keeps it; a move within the graph takes it along.
  QTest::mouseClick(view, Qt::LeftButton, {}, center(1));
  view->set_focused(1);
  CHECK(view->spotlit());
  view->follow_out();
  CHECK(view->focused() == 3);
  CHECK(view->spotlit());
  // The focus moved from outside to another block puts it out.
  view->set_focused(0);
  CHECK_FALSE(view->spotlit());

  // A click on the bare canvas puts it out; so does another graph.
  QTest::mouseClick(view, Qt::LeftButton, {}, center(1));
  REQUIRE(view->spotlit());
  QTest::mouseClick(view, Qt::LeftButton, {}, empty());
  CHECK_FALSE(view->spotlit());
  QTest::mouseClick(view, Qt::LeftButton, {}, center(1));
  REQUIRE(view->spotlit());
  auto [again, again_content] = four_cards(*gui.store);
  view->set_scene(again, again_content);
  CHECK_FALSE(view->spotlit());
}

TEST_CASE("a graph's floating bar: zoom out, its zoom (a click: actual size), zoom in, fit, and the map's switch, saved; a tab's own controls first; gone when turned off" * doctest::timeout(60)) {
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
  auto [scene, content] = four_cards(*gui.store);
  ui::GraphView view(*gui.store);
  view.resize(900, 600);
  CHECK_FALSE(view.tools()->isVisible());  // nothing to zoom yet
  view.set_scene(scene, content);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  QWidget* bar = view.tools();
  REQUIRE(bar->isVisible());
  CHECK(bar->geometry().topLeft() == QPoint(12, 12));

  auto* zoom = bar->findChild<QToolButton*>(QStringLiteral("GraphToolsZoom"));
  QToolButton* in = tool_named(bar, QStringLiteral("Zoom In"));
  QToolButton* out = tool_named(bar, QStringLiteral("Zoom Out"));
  QToolButton* fit = tool_named(bar, QStringLiteral("Zoom to Window"));
  auto* map = bar->findChild<QToolButton*>(QStringLiteral("GraphToolsMap"));
  REQUIRE(zoom != nullptr);
  REQUIRE(in != nullptr);
  REQUIRE(out != nullptr);
  REQUIRE(fit != nullptr);
  REQUIRE(map != nullptr);
  // In order, left to right.
  CHECK(out->x() < zoom->x());
  CHECK(zoom->x() < in->x());
  CHECK(in->x() < fit->x());
  CHECK(fit->x() < map->x());

  view.actual_size();
  CHECK(zoom->text() == QStringLiteral("100%"));
  in->click();
  CHECK(view.zoom() > 1);
  CHECK(zoom->text() == QStringLiteral("%1%").arg(std::lround(view.zoom() * 100)));
  zoom->click();
  CHECK(view.zoom() == doctest::Approx(1));
  out->click();
  CHECK(view.zoom() < 1);
  fit->click();
  const double fitted = view.zoom();
  view.actual_size();
  view.fit();
  CHECK(fitted == doctest::Approx(view.zoom()));
  // Fitted, the graph clears the bar; so does a block revealed, and the first, opened at actual size.
  const auto top_of = [&](graph::Vertex v) { return view.to_view(view.vertex_rect(v).topLeft()).y(); };
  const auto covered = [&](graph::Vertex v) {
    return QRectF(view.to_view(view.vertex_rect(v).topLeft()), view.to_view(view.vertex_rect(v).bottomRight())).intersects(QRectF(bar->geometry()));
  };
  CHECK(top_of(0) > bar->geometry().bottom());
  // A block under the bar, focused, comes out from under it.
  view.set_zoom(2);
  view.set_origin(QPointF(view.vertex_rect(0).left(), view.vertex_rect(0).top()) - QPointF(30, 30) / 2.0);
  REQUIRE(covered(0));
  REQUIRE(view.rect().contains(QRectF(view.to_view(view.vertex_rect(0).topLeft()), view.to_view(view.vertex_rect(0).bottomRight())).toRect()));
  view.set_focused(0);
  CHECK_FALSE(covered(0));
  REQUIRE(gui.store->set(ui::keys::graph_on_open.name, std::string("actual"), settings::Scope::User));
  QCoreApplication::processEvents();
  auto [reopened, reopened_content] = four_cards(*gui.store);
  view.set_scene(reopened, reopened_content);
  REQUIRE(view.zoom() == 1);
  CHECK(top_of(0) > bar->geometry().bottom());
  const int wide = bar->width();
  view.set_zoom(0.5);
  CHECK(zoom->text() == QStringLiteral("50%"));
  CHECK(bar->width() == wide);  // it doesn't shift as the zoom changes

  // The map's switch shows its setting and sets it. A map there is while not all of the graph is
  // in view.
  view.set_zoom(3);
  const bool shown = gui.store->get(ui::keys::graph_satellite);
  CHECK(map->isChecked() == shown);
  map->click();
  CHECK(gui.store->get(ui::keys::graph_satellite) == !shown);
  CHECK(QTest::qWaitFor([&] { return view.satellite()->isVisible() == !shown; }, 5000));
  CHECK(map->isChecked() == !shown);
  map->click();
  CHECK(gui.store->get(ui::keys::graph_satellite) == shown);
  CHECK(QTest::qWaitFor([&] { return view.satellite()->isVisible() == shown; }, 5000));

  // A graph too narrow for the map has no switch for it.
  view.set_satellite_allowed(false);
  CHECK_FALSE(map->isVisible());
  CHECK_FALSE(view.satellite()->isVisible());
  view.set_satellite_allowed(true);
  CHECK(map->isVisible());

  // A tab's own control goes first.
  auto* own = new QToolButton;
  own->setText(QStringLiteral("Own"));
  view.add_tool(own);
  CHECK(own->parentWidget() == bar);
  REQUIRE(QTest::qWaitFor([&] { return own->isVisible(); }, 5000));  // shown once the bar's laid out again
  bar->layout()->activate();
  CHECK(own->geometry().right() < out->x());
  CHECK(own->x() == ui::metrics::bar_margin);

  // The map in the bar's corner goes under it.
  REQUIRE(gui.store->set(ui::keys::graph_satellite.name, true, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_satellite_corner.name, std::string("top-left"), settings::Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return view.satellite()->isVisible() && view.satellite()->x() == 12; }, 5000));
  CHECK(view.satellite()->y() > bar->geometry().bottom());

  REQUIRE(gui.store->set(ui::keys::graph_tools.name, false, settings::Scope::User));
  CHECK(QTest::qWaitFor([&] { return !bar->isVisible(); }, 5000));
}

TEST_CASE("a graph's map: its blocks as shapes in a rounded frame, the focused one marked, what's in view outlined; a click there moves the view" * doctest::timeout(60)) {
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_satellite.name, true, settings::Scope::User));
  auto [scene, content] = four_cards(*gui.store);
  ui::GraphView view(*gui.store);
  view.resize(900, 600);
  view.set_scene(scene, content);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  QWidget* map = view.satellite();
  // None with all of the graph in view: it would show the same again, over it.
  view.fit();
  CHECK_FALSE(map->isVisible());
  view.set_zoom(3);
  REQUIRE(map->isVisible());
  // In its corner, clear of the view's edges.
  CHECK(map->geometry().right() == view.width() - 1 - 12);
  CHECK(map->geometry().bottom() == view.height() - 1 - 12);

  const QColor focus = themed("graph.focus"), greek = themed("graph.greek"), frame = themed("graph.satellite"), border = themed("graph.vertex_border");
  const auto count = [](const QImage& image, const QColor& c) {
    int n = 0;
    for (int y = 0; y < image.height(); ++y) {
      for (int x = 0; x < image.width(); ++x) n += color_distance(image.pixelColor(x, y), c) < 12 ? 1 : 0;
    }
    return n;
  };
  // Zoomed in, so some blocks are out of view, unwashed.
  view.set_zoom(3);
  view.center_on(0);
  view.set_focused(graph::kNoVertex);
  const QImage plain = map->grab().toImage();
  CHECK(count(plain, frame) > 0);
  CHECK(count(plain, greek) > 0);
  // Its frame's border down its side, its corner rounded off.
  const QImage whole = view.grab().toImage();
  const QPoint corner = map->geometry().topLeft();
  CHECK(color_distance(whole.pixelColor(corner + QPoint(0, map->height() / 2)), border) < 12);
  CHECK(color_distance(whole.pixelColor(corner + QPoint(0, 3)), border) > 24);
  view.set_focused(2);
  const QImage marked = map->grab().toImage();
  CHECK(count(marked, focus) > count(plain, focus) + 20);

  // A click on the map's far corner moves the view there.
  const QPointF was = view.to_scene(QPointF(0, 0));
  QTest::mouseClick(map, Qt::LeftButton, {}, QPoint(map->width() - 10, map->height() - 10));
  CHECK(view.to_scene(QPointF(0, 0)) != was);
}

TEST_CASE("a graph fitted into a view narrower than its margins is drawn small, never mirrored, and its canvas painted" * doctest::timeout(60)) {
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_satellite.name, false, settings::Scope::User));
  auto scene = std::make_shared<ui::GraphScene>();
  scene->graph = graph::Digraph(2);
  scene->graph.add_edge(0, 1);
  std::vector<QStringList> lines{{QStringLiteral("CMP EAX,0x1")}, {QStringLiteral("RET")}};
  auto content = std::make_shared<ui::TextGraphContent>(std::move(lines), std::vector<QString>{QStringLiteral("top"), QStringLiteral("bottom")},
                                                        ui::code_font(*gui.store));
  scene->sizes = content->sizes();
  graph::LayoutInput in;
  in.graph = &scene->graph;
  in.sizes = scene->sizes;
  auto layout = graph::layered(in);
  REQUIRE(layout);
  scene->layout = std::move(*layout);
  ui::GraphView view(*gui.store);
  view.setMinimumSize(1, 1);
  view.resize(30, 20);
  view.set_scene(scene, content);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.fit();
  REQUIRE(view.zoom() > 0);
  CHECK(view.zoom() < 1);
  CHECK_FALSE(view.grab().toImage().isNull());
}

TEST_CASE("a function graph's switch shows its blocks as Assembly, C, P-code, High P-code or Summary, in every function graph, remembered; in C a line shows in every block it has code in, without its indent or braces, a block with none says so, and a branch's edges say its condition where it holds and else" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-0c95ea1a";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  test::TempDir d;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_satellite.name, false, settings::Scope::User));
  REQUIRE(gui.store->get(ui::keys::graph_function_view) == "disassembly");
  ui::MainWindow& window = *gui.window;
  window.resize(2200, 1400);
  window.show();
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  const auto open = [&](const char* path, const char* function) {
    const QString program = QString::fromStdString("/" + stem + path);
    window.open_program(program);
    REQUIRE(QTest::qWaitFor([&] { return window.has_program(program); }, 120000));
    ui::ProgramTab* tab = nullptr;
    for (ui::ProgramTab* t : window.editor().tabs()) {
      if (t->document() != nullptr && t->document()->path() == program) tab = t;
    }
    REQUIRE(tab != nullptr);
    REQUIRE(QTest::qWaitFor([&] { return tab->view() != nullptr; }, 60000));
    window.editor().show_tab(tab);
    const auto at = tab->view()->model().find(function);
    REQUIRE(at);
    tab->view()->go_to(*at);
    return tab;
  };
  ui::ProgramTab* heap = open("/O0g/heap_lists", "vec_push");
  window.commands().action(QStringLiteral("graph.function.open"))->trigger();
  ui::FunctionGraphTab* graph = nullptr;
  for (ui::EditorTab* t : window.editor().all_tabs()) {
    if (auto* g = qobject_cast<ui::FunctionGraphTab*>(t)) graph = g;
  }
  REQUIRE(graph != nullptr);
  window.editor().show_tab(graph);
  ui::GraphView& view = *graph->view();
  const auto settled = [&] {
    REQUIRE(QTest::qWaitFor([&] { return !graph->busy() && view.scene() != nullptr; }, 120000));
  };
  settled();
  const auto vertex_at = [&](const char* where) {
    const auto a = graph->document()->listing().program().addresses().parse(where);  // the program on show's
    REQUIRE(a);
    const graph::Vertex b = graph->block_at(*a);
    REQUIRE(b != graph::kNoVertex);
    return graph->vertex_of(b);
  };
  const auto body = [&](graph::Vertex v) {
    QStringList lines = view.content()->text(v).split(QLatin1Char('\n'));
    lines.removeFirst();  // its header
    while (!lines.isEmpty() && lines.back().isEmpty()) lines.removeLast();
    return lines;
  };
  const auto label = [&](const char* from, const char* to) {
    const graph::Vertex a = vertex_at(from), b = vertex_at(to);
    for (graph::EdgeId e = 0; e < view.scene()->graph.edge_count(); ++e) {
      if (view.scene()->graph.edge(e).from == a && view.scene()->graph.edge(e).to == b) return view.scene()->edge_labels[e];
    }
    FAIL("no edge from " << from << " to " << to);
    return QString();
  };

  // The switch, on the canvas's bar: the five, Assembly showing.
  std::map<QString, QToolButton*> bodies;
  for (auto* b : view.tools()->findChildren<QToolButton*>()) {
    if (b->isCheckable() && b->objectName() != QStringLiteral("GraphToolsMap")) bodies[b->text()] = b;
  }
  REQUIRE(bodies.size() == 5);
  CHECK(bodies[QStringLiteral("Assembly")]->isChecked());
  CHECK(bodies[QStringLiteral("Assembly")]->x() < bodies[QStringLiteral("C")]->x());
  CHECK(bodies[QStringLiteral("C")]->x() < bodies[QStringLiteral("P-code")]->x());
  CHECK(bodies[QStringLiteral("P-code")]->x() < bodies[QStringLiteral("High P-code")]->x());
  CHECK(bodies[QStringLiteral("High P-code")]->x() < bodies[QStringLiteral("Summary")]->x());
  CHECK(label("ram:10126b", "ram:101293").isEmpty());

  // C: remembered for every graph.
  bodies[QStringLiteral("C")]->click();
  CHECK(graph->block_view() == QStringLiteral("c"));
  CHECK(gui.store->get(ui::keys::graph_function_view) == "c");
  settled();
  // The entry: the declarations joined, not the signature; the if without its brace.
  const QStringList entry = body(vertex_at("ram:10126b"));
  REQUIRE_FALSE(entry.isEmpty());
  CHECK(entry.join(QLatin1Char('\n')).contains(QStringLiteral("size_t sVar1; int *piVar2;")));
  CHECK_FALSE(entry.join(QLatin1Char('\n')).contains(QStringLiteral("vec_push(")));
  CHECK(entry.back() == QStringLiteral("if (v->len == v->cap)"));
  for (graph::Vertex v = 0; v < view.scene()->graph.size(); ++v) {
    for (const QString& line : body(v)) {
      CAPTURE(line.toStdString());
      CHECK_FALSE(line.startsWith(QLatin1Char(' ')));
      CHECK_FALSE(line.endsWith(QLatin1Char('{')));
      CHECK(line != QStringLiteral("}"));
      CHECK(line != QStringLiteral("else"));
    }
  }
  CHECK(body(vertex_at("ram:1012b1")) == QStringList{QStringLiteral("cap = 4;")});
  // The exit's return once, though both returns are its RET; a block the decompiler left out says so.
  CHECK(body(vertex_at("ram:101324")) == QStringList{QStringLiteral("return;")});
  CHECK(body(vertex_at("ram:101323")) == QStringList{QStringLiteral("no C of its own")});
  // A branch's edges: its condition where it holds (here the fall-through), else.
  CHECK(label("ram:10126b", "ram:101293") == QStringLiteral("v->len == v->cap"));
  CHECK(label("ram:10126b", "ram:1012f9") == QStringLiteral("else"));
  CHECK(label("ram:101293", "ram:1012b1") == QStringLiteral("v->cap == 0"));
  CHECK(label("ram:101293", "ram:1012a0") == QStringLiteral("else"));
  // Where it holds through a block the decompiler left out.
  CHECK(label("ram:1012b9", "ram:101323") == QStringLiteral("piVar2 == (int *)0x0"));
  CHECK(label("ram:1012b9", "ram:1012e2") == QStringLiteral("else"));
  CHECK(label("ram:1012e2", "ram:1012f9").isEmpty());
  // Labels off, none.
  REQUIRE(gui.store->set(ui::keys::graph_function_edge_labels.name, false, settings::Scope::User));
  QCoreApplication::processEvents();
  settled();
  CHECK(label("ram:10126b", "ram:101293").isEmpty());
  REQUIRE(gui.store->reset(ui::keys::graph_function_edge_labels.name, settings::Scope::User));
  QCoreApplication::processEvents();
  settled();
  CHECK(label("ram:10126b", "ram:101293") == QStringLiteral("v->len == v->cap"));

  // P-code and High P-code; the setting changed elsewhere, the switch follows.
  bodies[QStringLiteral("P-code")]->click();
  CHECK(graph->block_view() == QStringLiteral("raw-pcode"));
  settled();
  CHECK(label("ram:10126b", "ram:101293").isEmpty());
  bodies[QStringLiteral("High P-code")]->click();
  CHECK(graph->block_view() == QStringLiteral("high-pcode"));
  CHECK(gui.store->get(ui::keys::graph_function_view) == "high-pcode");
  settled();
  REQUIRE(gui.store->set(ui::keys::graph_function_view.name, std::string("c"), settings::Scope::User));
  CHECK(QTest::qWaitFor([&] { return bodies[QStringLiteral("C")]->isChecked(); }, 5000));
  CHECK(graph->block_view() == QStringLiteral("c"));
  settled();
  CHECK(label("ram:10126b", "ram:101293") == QStringLiteral("v->len == v->cap"));

  // Another program's function, in C as last chosen: a for's header in each block it has code
  // in; a lone jump says so; a break's edge says its condition.
  (void)heap;
  open("/O0g/control_flow", "loops");
  REQUIRE(QTest::qWaitFor([&] { return graph->function() != nullptr && graph->document() != nullptr && graph->document()->path().endsWith(QStringLiteral("control_flow")); }, 60000));
  window.editor().show_tab(graph);
  settled();
  CHECK(graph->block_view() == QStringLiteral("c"));
  int fors = 0;
  for (graph::Vertex v = 0; v < view.scene()->graph.size(); ++v) {
    for (const QString& line : body(v)) fors += line.startsWith(QStringLiteral("for (i = 0; i < n;")) ? 1 : 0;
  }
  CHECK(fors == 3);
  CHECK(body(vertex_at("ram:1011e3")) == QStringList{QStringLiteral("jump only")});
  CHECK(label("ram:1011db", "ram:10118e") == QStringLiteral("i < n"));
  CHECK(label("ram:1011db", "ram:1011e3") == QStringLiteral("else"));
  CHECK(label("ram:1011b7", "ram:1011e5") == QStringLiteral("1000 < acc"));

  // Set another way, the switch shows it.
  graph->set_block_view(QStringLiteral("summary"));
  for (const auto& [name, b] : bodies) CHECK(b->isChecked() == (name == QStringLiteral("Summary")));
  graph->set_block_view(QStringLiteral("disassembly"));
  CHECK(bodies[QStringLiteral("Assembly")]->isChecked());
  settled();
}

TEST_CASE("a function graph's blocks are cards: the block's label heads it and leaves its rows, Ghidra's rows back when asked; each as wide as it needs, mnemonics in full; a fold is a card its size opens, both where the other was; branches told by color" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-0c95ea1a";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  test::TempDir d;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::graph_satellite.name, false, settings::Scope::User));
  ui::MainWindow& window = *gui.window;
  window.resize(2200, 1400);
  window.show();
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  const QString program = QString::fromStdString("/" + stem + "/O0g/recursion");
  window.open_program(program);
  REQUIRE(QTest::qWaitFor([&] { return window.has_program(program); }, 120000));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(QTest::qWaitFor([&] { return tab->view() != nullptr; }, 60000));
  listing::ListingModel& model = tab->view()->model();
  const auto ackermann = model.find("ackermann");
  REQUIRE(ackermann);
  tab->view()->go_to(*ackermann);
  window.commands().action(QStringLiteral("graph.function.open"))->trigger();
  ui::FunctionGraphTab* graph = nullptr;
  for (ui::EditorTab* t : window.editor().all_tabs()) {
    if (auto* g = qobject_cast<ui::FunctionGraphTab*>(t)) graph = g;
  }
  REQUIRE(graph != nullptr);
  window.editor().show_tab(graph);
  ui::GraphView& view = *graph->view();
  const auto settled = [&] { return !graph->busy() && view.scene() != nullptr; };
  REQUIRE(QTest::qWaitFor(settled, 60000));
  const auto entry = [&] { return graph->vertex_of(graph->flow()->entry); };
  const auto text = [&](graph::Vertex v) { return view.content()->text(v); };

  // The entry: its function's name heads it; Ghidra's banner and signature, and the label row,
  // are left out of its rows.
  CHECK(text(entry()).section(QLatin1Char('\n'), 0, 0) == QStringLiteral("ackermann"));
  CHECK_FALSE(text(entry()).contains(QStringLiteral("FUNCTION")));
  // A block a jump reaches: its label heads it, its rows start with its first instruction.
  int labeled = 0;
  for (graph::Vertex v = 0; v < view.scene()->graph.size(); ++v) {
    const QString title = text(v).section(QLatin1Char('\n'), 0, 0);
    if (!title.startsWith(QStringLiteral("LAB_"))) continue;
    ++labeled;
    CAPTURE(title.toStdString());
    CHECK_FALSE(text(v).section(QLatin1Char('\n'), 1, 1).trimmed().startsWith(title));
  }
  CHECK(labeled > 0);
  // Ghidra's rows back when asked: the entry taller, its banner in it.
  const double plain = view.scene()->sizes[entry()].h;
  REQUIRE(gui.store->set(ui::keys::graph_function_repeated_rows.name, true, settings::Scope::User));
  QCoreApplication::processEvents();
  REQUIRE(QTest::qWaitFor([&] { return settled() && view.scene()->sizes[entry()].h > plain; }, 60000));
  CHECK(text(entry()).contains(QStringLiteral("FUNCTION")));
  REQUIRE(gui.store->reset(ui::keys::graph_function_repeated_rows.name, settings::Scope::User));
  QCoreApplication::processEvents();
  REQUIRE(QTest::qWaitFor([&] { return settled() && view.scene()->sizes[entry()].h == plain; }, 60000));

  // Drawn: its header a band of its own color over the body's.
  view.set_focused(entry(), false);
  view.actual_size();
  view.center_on(entry());
  QCoreApplication::processEvents();
  REQUIRE(view.detail() == ui::GraphDetail::Full);
  {
    const QImage image = view.grab().toImage();
    const QPointF top_left = view.to_view(view.vertex_rect(entry()).topLeft());
    const auto at = [&](double dx, double dy) { return image.pixelColor(static_cast<int>(std::floor(top_left.x() + dx)), static_cast<int>(std::floor(top_left.y() + dy))); };
    REQUIRE(QRectF(image.rect()).contains(top_left + QPointF(4, 27)));
    CHECK(at(4, 12).rgb() == themed("graph.vertex_header").rgb());
    CHECK(at(4, 27).rgb() == themed("graph.vertex").rgb());
  }

  // Each card as wide as it needs: the entry's widest line fills it, and cards differ.
  std::set<double> widths;
  for (graph::Vertex v = 0; v < view.scene()->graph.size(); ++v) widths.insert(view.scene()->sizes[v].w);
  CHECK(widths.size() > 1);
  const std::vector<float> entry_lines = view.content()->row_lengths(entry());
  REQUIRE_FALSE(entry_lines.empty());
  CHECK(*std::ranges::max_element(entry_lines) > 0.999F);
  // Mnemonics in full: ENDBR64's line longer than RET's by what the two words differ (Ghidra's
  // 37 would cut it to "ENDB…").
  REQUIRE(model.field_text(*ackermann, "Mnemonic") == "ENDBR64");
  REQUIRE(text(entry()).section(QLatin1Char('\n'), 1, 1).contains(QStringLiteral("ENDBR64")));
  graph::Vertex leaving = graph::kNoVertex;
  for (graph::Vertex v = 0; v < view.scene()->graph.size(); ++v) {
    if (view.scene()->exits[v] && text(v).trimmed().endsWith(QStringLiteral("RET"))) leaving = v;
  }
  REQUIRE(leaving != graph::kNoVertex);
  const auto line_px = [&](graph::Vertex v, std::size_t line) {
    const std::vector<float> shares = view.content()->row_lengths(v);
    REQUIRE(line < shares.size());
    return shares[line] * (view.scene()->sizes[v].w - 2 * view.content()->inset());
  };
  const QFontMetricsF code(ui::code_font(*gui.store));
  const double endbr = line_px(entry(), 0), ret = line_px(leaving, view.content()->row_lengths(leaving).size() - 1);
  CHECK(std::abs((endbr - ret) - (code.horizontalAdvance(QStringLiteral("ENDBR64")) - code.horizontalAdvance(QStringLiteral("RET")))) < 1.0);

  // A fold: a card headed as its first block was, its size under that, where that block was; a
  // click there opens it, the block back where the card was.
  REQUIRE_FALSE(graph->regions().empty());
  const ui::FunctionGraphTab::Region region = graph->regions().front();
  const auto corner = [&](graph::Vertex v) { return view.to_view(view.vertex_rect(v).topLeft()); };
  const QString head = text(graph->vertex_of(region.blocks.front())).section(QLatin1Char('\n'), 0, 0);
  // Focused, the block is shown whole (a narrow view scrolls to it): where it is then.
  view.set_focused(graph->vertex_of(region.blocks.front()), false);
  QCoreApplication::processEvents();
  REQUIRE(settled());
  const QPointF first_at = corner(graph->vertex_of(region.blocks.front()));
  graph->fold();
  REQUIRE(QTest::qWaitFor([&] { return settled() && view.scene()->groups[graph->vertex_of(region.blocks.front())]; }, 60000));
  const graph::Vertex fold = graph->vertex_of(region.blocks.front());
  CHECK(text(fold).section(QLatin1Char('\n'), 0, 0) == head);
  CHECK(text(fold).section(QLatin1Char('\n'), 1, 1).contains(QStringLiteral(" blocks · ")));
  CHECK(QLineF(corner(fold), first_at).length() < 1);
  view.actual_size();
  view.center_on(fold);
  QCoreApplication::processEvents();
  const QRectF folded = view.vertex_rect(fold);
  const QPointF fold_at = corner(fold);
  QTest::mouseClick(&view, Qt::LeftButton, Qt::NoModifier, view.to_view(QPointF(folded.left() + 30, folded.top() + 24 + 6 + 4)).toPoint());
  REQUIRE(QTest::qWaitFor([&] { return settled() && !view.scene()->groups[graph->vertex_of(region.blocks.front())]; }, 60000));
  CHECK(QLineF(corner(graph->vertex_of(region.blocks.front())), fold_at).length() < 1);

  // A branch's edges say taken and not taken by color, not letters; not taken dotted, if asked.
  const auto edges = [&] { return view.scene(); };
  CHECK(std::ranges::count(edges()->edge_labels, QStringLiteral("T")) == 0);
  CHECK(std::ranges::count(edges()->edge_labels, QStringLiteral("F")) == 0);
  const auto not_taken = std::ranges::count(edges()->edge_tokens, QStringLiteral("graph.edge_false"));
  REQUIRE(not_taken > 0);
  CHECK(std::ranges::count(edges()->edge_dotted, true) == 0);
  REQUIRE(gui.store->set(ui::keys::graph_function_not_taken_dotted.name, true, settings::Scope::User));
  QCoreApplication::processEvents();
  REQUIRE(QTest::qWaitFor([&] { return settled() && std::ranges::count(edges()->edge_dotted, true) == not_taken; }, 60000));
  for (std::size_t e = 0; e < edges()->edge_tokens.size(); ++e) CHECK(edges()->edge_dotted[e] == (edges()->edge_tokens[e] == QStringLiteral("graph.edge_false")));
  REQUIRE(gui.store->reset(ui::keys::graph_function_not_taken_dotted.name, settings::Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return settled() && std::ranges::count(edges()->edge_dotted, true) == 0; }, 60000));

  // While a fold is being laid out, the vertices on screen are still what a click or the focus
  // picks: each its own block, not a vertex of the arrangement on its way.
  graph->unfold_all();
  REQUIRE(QTest::qWaitFor([&] { return settled() && std::ranges::count(view.scene()->groups, true) == 0; }, 60000));
  view.set_focused(graph->vertex_of(region.blocks.front()), false);
  QCoreApplication::processEvents();
  REQUIRE(settled());
  graph->fold();
  REQUIRE(graph->busy());
  for (graph::Vertex v = 0; v < view.scene()->graph.size(); ++v) {
    const std::vector<graph::Vertex> blocks = graph->blocks_of(v);
    CAPTURE(v);
    CHECK(blocks.size() == 1);
    if (!blocks.empty()) CHECK(graph->vertex_of(blocks.front()) == v);
  }
  REQUIRE(QTest::qWaitFor([&] { return settled() && view.scene()->groups[graph->vertex_of(region.blocks.front())]; }, 60000));
}
