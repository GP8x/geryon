// The listing's rows, margins and overview, the Hex view, and the find bar in all the code views.

#include <doctest/doctest.h>

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QHelpEvent>
#include <QImage>
#include <QLineEdit>
#include <QMenu>
#include <QScrollBar>
#include <QSignalSpy>
#include <QTimer>
#include <QToolButton>

#include "fuzz/trial_program.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/markup.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/hex_tab.hh"
#include "geryon/ui/in_place_edit.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/theme_manager.hh"
#include "hex/hex_view.hh"
#include "minimal_elf.hh"
#include "theme/tips.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

using program::Address;

Address plus(const Address& a, std::uint64_t n) { return {a.space, a.offset + n}; }
QColor themed(const char* token) { return ui::ThemeManager::instance()->color(token); }

/// Code at 0x401000, the rest of it zeros (each two of them an instruction).
std::unique_ptr<TrialProgram> code(const std::vector<int>& bytes, const char* name) {
  std::vector<std::byte> elf = minimal_elf_x86_64(0x401000, 0x400);
  for (std::size_t i = 0; i < bytes.size(); ++i) elf[0x1000 + i] = static_cast<std::byte>(bytes[i]);
  return TrialProgram::load(std::move(elf), name, "Executable and Linking Format (ELF)");
}

/// A listing of its own over a program, on screen.
struct Page {
  Gui gui;
  ui::ListingView view;
  Page(TrialProgram& of, int width, int height) : view(*gui.store, of.model()) {
    view.resize(width, height);
    view.show();
    REQUIRE(QTest::qWaitForWindowExposed(&view));
    view.activateWindow();
  }
  /// The page as it's drawn, and with it where its fields are.
  QImage drawn() {
    QCoreApplication::processEvents();
    return view.viewport()->grab().toImage();
  }
  QRectF field(const Address& unit, std::string_view name) {
    const auto rect = view.field_rect(unit, name);
    REQUIRE(rect.has_value());
    return *rect;
  }
};

/// `lines` of C, each "vN = <text>;".
std::shared_ptr<const decomp::DecodedFunction> c_of(const std::vector<std::string>& lines) {
  auto f = std::make_shared<decomp::DecodedFunction>();
  for (const std::string& text : lines) {
    decomp::CLine line;
    line.indent = 2;
    decomp::CToken t;
    t.text = text;
    line.tokens.push_back(t);
    f->lines.push_back(std::move(line));
  }
  return f;
}

/// Something looked for with a code view's find bar, and gone to.
void find(ui::ListingView& view, const QString& text) {
  view.find_bar().open();
  view.find_bar().field()->setText(text);
  QSignalSpy finished(&view, &ui::ListingView::find_finished);
  view.find_bar().next(true);
  REQUIRE(QTest::qWaitFor([&] { return !finished.empty(); }, 5000));
  CAPTURE(text.toStdString());
  REQUIRE(finished[0][0].toBool());
}
void find(ui::DecompilerView& view, const QString& text) {
  view.find_bar().open();
  view.find_bar().field()->setText(text);
  view.find_bar().next(true);
  CAPTURE(text.toStdString());
  REQUIRE(view.find_bar().status().contains(QStringLiteral(" of ")));
}

/// Where the find bar ends, in its view's page.
int bar_bottom(const ui::FindBar& bar, const QAbstractScrollArea& view) { return bar.geometry().bottom() + 1 - view.viewport()->geometry().top(); }

/// How many lines cross a row of an image from `x0` to `x1`: runs of anything but its ground.
int lines_across(const QImage& image, int y, int x0, int x1) {
  const QRgb ground = image.pixelColor(x0, y).rgb();
  int n = 0;
  for (int x = x0 + 1; x < x1; ++x) n += image.pixelColor(x, y).rgb() != ground && image.pixelColor(x - 1, y).rgb() == ground ? 1 : 0;
  return n;
}

}  // namespace

TEST_CASE("a click on the find bar leaves the keyboard in its field, in the listing and in the C") {
  auto trial = code({}, "find-keys");
  if (trial == nullptr) return;
  Page page(*trial, 900, 400);
  ui::DecompilerView c(*page.gui.store);
  c.resize(700, 400);
  c.show_function(c_of({"one", "two"}), false);
  const auto check = [](QWidget& view, ui::FindBar& bar) {
    view.show();
    view.raise();
    view.activateWindow();
    REQUIRE(QTest::qWaitForWindowActive(&view));
    bar.open();
    REQUIRE(bar.field()->hasFocus());
    int buttons = 0;
    for (QToolButton* b : bar.findChildren<QToolButton*>()) {
      if (b->toolTip().startsWith(QStringLiteral("Close"))) continue;
      CAPTURE(b->toolTip().toStdString());
      QTest::mouseClick(b, Qt::LeftButton);
      CHECK(bar.field()->hasFocus());
      ++buttons;
    }
    CHECK(buttons == 4);
    QTest::mouseClick(&bar, Qt::LeftButton, {}, QPoint(2, bar.height() / 2));  // its edge
    CHECK(bar.field()->hasFocus());
    QTest::keyClick(bar.field(), Qt::Key_Escape);
    CHECK(view.hasFocus());
  };
  check(page.view, page.view.find_bar());
  check(c, c.find_bar());
}

TEST_CASE("the find bar says a pattern can't be read, and what's wrong with it, not that nothing matches") {
  auto trial = code({}, "find-pattern");
  if (trial == nullptr) return;
  Page page(*trial, 900, 400);
  ui::DecompilerView c(*page.gui.store);
  c.resize(700, 400);
  c.show_function(c_of({"(one)", "two"}), false);
  for (ui::FindBar* bar : {&page.view.find_bar(), &c.find_bar()}) {
    bar->open();
    for (QToolButton* b : bar->findChildren<QToolButton*>()) {
      if (b->toolTip() == QStringLiteral("Regular Expression")) b->click();
    }
    bar->field()->clear();
    QTest::keyClicks(bar->field(), QStringLiteral("(on"));
    CHECK(bar->status() == QStringLiteral("Not a valid pattern"));
    CHECK(bar->field()->property("error").toBool());
    QTest::keyClick(bar->field(), Qt::Key_Return);
    CHECK(bar->status() == QStringLiteral("Not a valid pattern"));
    // Put right, it's looked for.
    QTest::keyClicks(bar->field(), QStringLiteral(")"));
    CHECK_FALSE(bar->field()->property("error").toBool());
    CHECK(bar->status().isEmpty());
  }
}

TEST_CASE("what Find goes to in the listing is clear of the bar and in the page's width, the first row and a long comment's end too") {
  auto trial = code({}, "find-clear");
  if (trial == nullptr) return;
  const Address first = *trial->model().first(), at = plus(first, 40);
  const std::string comment = std::string(150, 'x') + " farther along";
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.create_label(first, "the_first", 0, e.user_source()); !r) return std::unexpected(r.error());
    if (auto r = e.create_label(at, "a_later_one", 0, e.user_source()); !r) return std::unexpected(r.error());
    return e.set_comment(at, edit::CommentKind::Eol, comment);
  }));
  Page page(*trial, 700, 400);
  ui::ListingView& view = page.view;
  view.reload();
  view.go_to(at);
  // The later label at the very top, then found: down from under the bar.
  QJsonObject place = view.save_place();
  place[QStringLiteral("top")] = QString::fromStdString(at.str());
  place[QStringLiteral("top_line")] = 0;
  view.restore_place(place);
  ui::FindBar& bar = view.find_bar();
  find(view, QStringLiteral("a_later_one"));
  (void)page.drawn();
  CHECK(page.field(at, "Label").top() >= bar_bottom(bar, view));
  // The first row there is.
  find(view, QStringLiteral("the_first"));
  (void)page.drawn();
  CHECK(page.field(first, "Label").top() >= bar_bottom(bar, view));
  CHECK(page.field(first, "Label").bottom() <= view.viewport()->height());
  // Far along a comment, and back at the start of a row.
  REQUIRE(view.horizontalScrollBar()->value() == 0);
  find(view, QStringLiteral("farther along"));
  const int across = view.horizontalScrollBar()->value();
  CHECK(across > 0);
  const QImage image = page.drawn();
  int found = 0;  // the match's own color, clear of both edges
  for (int y = 0; y < image.height(); ++y) {
    for (int x = image.width() / 4; x < image.width() - view.overview_bar_width() - 8; ++x) found += image.pixelColor(x, y).rgb() == themed("listing.find_current").rgb() ? 1 : 0;
  }
  CHECK(found > 100);
  find(view, QStringLiteral("the_first"));
  CHECK(view.horizontalScrollBar()->value() == 0);
  // The bar away, there's no room left over the first row.
  bar.close_bar();
  (void)page.drawn();
  view.go_to(first);
  (void)page.drawn();
  CHECK(page.field(first, "Label").top() < bar_bottom(bar, view) + 2 * view.row_height());
}

TEST_CASE("what Find and the keys go to in the C is clear of the bar and in the code's width, up to the minimap") {
  Gui gui;
  ui::DecompilerView view(*gui.store);
  view.resize(600, 300);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.activateWindow();
  std::vector<std::string> lines;
  for (int i = 0; i < 60; ++i) lines.push_back("v" + std::to_string(i) + "_ = 0;");
  lines[30] = "call(" + std::string(150, 'x') + ", farther);";
  view.show_function(c_of(lines), false);
  const double row = view.cells(1, 0, 1).top() - view.cells(0, 0, 1).top();
  REQUIRE(row > 0);
  view.verticalScrollBar()->setValue(20);
  ui::FindBar& bar = view.find_bar();
  find(view, QStringLiteral("v20_"));
  REQUIRE_FALSE(view.minimap().isNull());
  CHECK_FALSE(bar.geometry().translated(-view.viewport()->pos()).intersects(view.minimap()));
  const auto top_of = [&](int line) { return view.cells(line, 0, 1).top(); };
  CHECK(top_of(20) >= bar_bottom(bar, view));
  find(view, QStringLiteral("v0_"));
  CHECK(top_of(0) >= bar_bottom(bar, view));
  // The match far along its line is in the code's width, and a line's start is back at the start.
  find(view, QStringLiteral("farther"));
  const int start = static_cast<int>(lines[30].find("farther")) + 2;
  const auto in_view = [&](int line, int from, int to) {
    const QRectF cells = view.cells(line, from, to);
    return cells.left() >= 0 && cells.right() <= view.minimap().left();
  };
  CHECK(view.horizontalScrollBar()->value() > 0);
  CHECK(in_view(30, start, start + 7));
  find(view, QStringLiteral("v31_"));
  CHECK(view.horizontalScrollBar()->value() == 0);
  bar.close_bar();
  CHECK(view.verticalScrollBar()->minimum() == 0);
  // The keys: to the end of a long line and back.
  view.verticalScrollBar()->setValue(25);
  QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, QPoint(static_cast<int>(view.cells(30, 3, 4).center().x()), static_cast<int>(top_of(30) + row / 2)));
  const int before = view.verticalScrollBar()->value();
  QTest::keyClick(&view, Qt::Key_End);
  const int end = static_cast<int>(lines[30].size()) + 2;
  CHECK(in_view(30, end - 1, end));
  CHECK(view.verticalScrollBar()->value() == before);
  QTest::keyClick(&view, Qt::Key_Home);
  CHECK(view.horizontalScrollBar()->value() == 0);
}

TEST_CASE("each flow arrow has a lane of its own while there's room for one; the rest show their ends, and the cursor's is whole") {
  // Jumps one after the other, each to the zeros after them all: every one goes past the last.
  for (const int count : {10, 20}) {
    CAPTURE(count);
    std::vector<int> bytes;
    for (int i = 0; i < count; ++i) {
      const int to = 5 * count + 2 * i - 5 * (i + 1);  // from the next instruction
      for (const int b : {0xe9, to & 0xff, (to >> 8) & 0xff, 0, 0}) bytes.push_back(b);
    }
    auto trial = code(bytes, "arrows");
    if (trial == nullptr) return;
    const Address first = *trial->model().first();
    REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
      for (int i = 0; i < count; ++i) {
        if (auto r = e.disassemble(plus(first, static_cast<std::uint64_t>(5 * i)), trial->model()); !r) return std::unexpected(r.error());
      }
      return {};
    }));
    Page page(*trial, 900, 1400);
    ui::ListingView& view = page.view;
    view.reload();
    view.go_to(plus(first, static_cast<std::uint64_t>(7 * count + 20)));  // on none of them
    view.verticalScrollBar()->setValue(0);
    const QImage image = page.drawn();
    const Address last = plus(first, static_cast<std::uint64_t>(5 * (count - 1)));
    const int under = static_cast<int>(page.field(last, "Mnemonic").bottom()) + 3, right = static_cast<int>(page.field(last, "Address").left()) - 8;
    const auto [wanted, ends] = view.arrow_columns();
    CHECK(wanted == count);
    // Past the last jump there are as many lines side by side as arrows drawn whole.
    CHECK(lines_across(image, under, 20, right) == count - ends);
    CHECK((count == 10 ? ends == 0 : ends > 0));
    if (count == 10) continue;
    // One that had none has its lane while the cursor is on it.
    view.go_to(first);
    const QImage on = page.drawn();
    const auto apart = [](const QColor& a, const QColor& b) { return std::abs(a.red() - b.red()) + std::abs(a.green() - b.green()) + std::abs(a.blue() - b.blue()); };
    int active = 0;
    for (int x = 20; x < right; ++x) {
      const QColor c = on.pixelColor(x, under);
      active += apart(c, themed("listing.flow_arrow_active")) < apart(c, themed("listing.flow_arrow")) ? 1 : 0;
    }
    CHECK(active > 0);
    CHECK(active <= 3);  // one line of them
  }
}

TEST_CASE("text in the listing runs on over what's empty beside it, ends clear of its row's pill, and a character from its neighbor") {
  auto trial = code({}, "room");
  if (trial == nullptr) return;
  const Address first = *trial->model().first(), at = plus(first, 40), narrow = plus(first, 46);
  const std::string label = "a_label_" + std::string(80, 'n');
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.create_label(at, label, 0, e.user_source()); !r) return std::unexpected(r.error());
    if (auto r = e.set_comment(at, edit::CommentKind::Eol, "a comment that is longer than the sixty characters its column has, by some"); !r) return std::unexpected(r.error());
    if (auto r = e.set_comment(narrow, edit::CommentKind::Eol, "beside its line"); !r) return std::unexpected(r.error());
    return e.add_memory_reference(plus(first, 100), at, e.ref_type("READ"), e.user_source(), 0);
  }));
  Page page(*trial, 700, 500);
  ui::ListingView& view = page.view;
  view.reload();
  view.go_to(at);
  (void)page.drawn();
  // The one reference, clear of the label it's beside: a count where the label needs the place.
  const auto pills = view.pills();
  REQUIRE(pills.size() == 1);
  const QString from = QString::fromStdString(program::ghidra_address_string(plus(first, 100))) + QStringLiteral(" read");
  CHECK(pills[0].first == from);  // its tip has where it's from either way
  const QRectF name = page.field(at, "Label");
  CHECK(std::abs(name.center().y() - pills[0].second.center().y()) < view.row_height());
  CHECK(name.right() < pills[0].second.left() - 8);
  CHECK(name.right() > pills[0].second.left() - 40);  // and as long as there's room for
  // A comment's column is out of a narrow page: it starts after what its row says.
  const QRectF beside = page.field(narrow, "EOL Comment");
  CHECK(beside.right() < view.viewport()->width() - view.overview_bar_width());
  CHECK(beside.left() > page.field(narrow, "Mnemonic").right() + 8);
  // In a wide one it's in its column, and as long as the row has room for; the reference says
  // where it's from and what it does, the label whole beside it.
  view.resize(1500, 500);
  (void)page.drawn();
  const auto roomy = view.pills();
  REQUIRE(roomy.size() == 1);
  CHECK(roomy[0].first == from);
  const QFontMetricsF metrics(view.viewport()->font());
  CHECK(roomy[0].second.width() > metrics.horizontalAdvance(from));
  CHECK(pills[0].second.width() < metrics.horizontalAdvance(from) / 2);
  CHECK(page.field(at, "Label").right() < roomy[0].second.left() - 8);
  const QRectF wide = page.field(narrow, "EOL Comment");
  CHECK(wide.left() > beside.left());
  CHECK(page.field(at, "EOL Comment").left() == wide.left());
  CHECK(page.field(at, "EOL Comment").width() > 60 * view.row_height() * 0.35);
}

TEST_CASE("addresses too long for their column keep their digits: two rows never read the same") {
  auto trial = code({}, "address-ends");
  if (trial == nullptr) return;
  listing::ListingModel& model = trial->model();
  std::optional<Address> at;
  for (const program::MemoryBlock& b : trial->program().blocks()) {
    if (b.start.space->is_loaded()) continue;
    int units = 0;
    for (std::optional<Address> a = b.start; a && a->space == b.start.space && units < 3; a = model.after(*a)) ++units;
    if (units == 3) at = b.start;
  }
  REQUIRE(at.has_value());  // a section outside memory, with rows enough
  REQUIRE(program::ghidra_address_string(*at).size() > 16);
  Page page(*trial, 900, 400);
  page.view.go_to(*at);
  const QImage image = page.drawn();
  const Address one = *model.after(*at), other = *model.after(one);  // neither the cursor's
  const QRectF a = page.field(one, "Address"), b = page.field(other, "Address");
  const QRect room(0, 0, static_cast<int>(a.right()), static_cast<int>(a.height()));  // up to the bytes
  CHECK(image.copy(room.translated(0, static_cast<int>(a.top()))) != image.copy(room.translated(0, static_cast<int>(b.top()))));
}

TEST_CASE("the overview's legend has the words and the colors the bar has") {
  auto trial = code({}, "legend");
  if (trial == nullptr) return;
  Page page(*trial, 900, 400);
  ui::ListingView& view = page.view;
  const QImage image = page.drawn();
  const int x = view.viewport()->width() - view.overview_bar_width() / 2;
  const std::vector<ui::ListingView::OverviewKey> legend = view.overview_legend();
  // What the pointer says a stretch is, the legend has, in the color it's drawn in there.
  int seen = 0;
  for (int y = 5; y < image.height(); y += 10) {
    ui::Tips::hide();
    QHelpEvent help(QEvent::ToolTip, QPoint(x, y), view.viewport()->mapToGlobal(QPoint(x, y)));
    QCoreApplication::sendEvent(view.viewport(), &help);
    const QString said = ui::Tips::instance()->text();
    CAPTURE(said.toStdString());
    const auto key = std::ranges::find_if(legend, [&](const auto& k) { return k.shape == ui::ListingView::OverviewKey::Shape::Run && said.contains(k.name); });
    REQUIRE(key != legend.end());
    seen += image.pixelColor(x, y).rgb() == key->color.rgb() ? 1 : 0;
  }
  CHECK(seen > image.height() / 20);  // the rest is marks and gaps
  CHECK(std::ranges::count(legend, ui::ListingView::OverviewKey::Shape::Mark, &ui::ListingView::OverviewKey::shape) >= 4);
}

TEST_CASE("a click in the function above leaves the row clicked under the pointer, and a hand's tremble selects nothing" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Talk t(projects);
  ui::ListingView& view = *t.tab->view();
  listing::ListingModel& model = view.model();
  // Two functions, the first short enough to be in view over the second.
  std::vector<const program::Function*> all;
  for (const program::Function& f : model.functions().all()) {
    if (f.entry.space == view.cursor_address().space && model.containing(f.entry).has_value()) all.push_back(&f);
  }
  std::ranges::sort(all, {}, &program::Function::entry);
  const program::Function *above = nullptr, *below = nullptr;
  for (std::size_t i = 0; i + 1 < all.size(); ++i) {
    const std::uint64_t size = all[i + 1]->entry.offset - all[i]->entry.offset;
    if (size >= 12 && size <= 48) above = all[i], below = all[i + 1];
  }
  REQUIRE(above != nullptr);
  view.go_to(above->entry);
  view.go_to(below->entry);
  QCoreApplication::processEvents();
  (void)view.viewport()->grab();
  const Address row = *model.after(above->entry);
  const auto before = view.field_rect(row, "Mnemonic");
  REQUIRE(before.has_value());
  REQUIRE(before->top() > 0);
  const QPoint at = before->center().toPoint();
  QTest::mousePress(view.viewport(), Qt::LeftButton, {}, at);
  QCoreApplication::processEvents();
  (void)view.viewport()->grab();
  CHECK(view.cursor_address() == row);
  CHECK(view.field_rect(row, "Mnemonic")->top() == before->top());
  QTest::mouseMove(view.viewport(), at + QPoint(1, 3));
  QTest::mouseRelease(view.viewport(), Qt::LeftButton, {}, at + QPoint(1, 3));
  QCoreApplication::processEvents();
  CHECK(view.selection().empty());
  CHECK(view.cursor_address() == row);
}

TEST_CASE("Go to and Find leave the keyboard with the Hex view in front, which goes to the byte asked for" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Talk t(projects);
  const auto run = [&](const char* id) {
    t.window->commands().action(QLatin1String(id))->trigger();
    QCoreApplication::processEvents();
  };
  t.window->activateWindow();
  run("view.hex");
  ui::HexTab* tab = t.window->current_hex();
  REQUIRE(tab != nullptr);
  ui::HexView* hex = tab->view();
  hex->setFocus();
  REQUIRE(QTest::qWaitFor([&] { return hex->hasFocus(); }, 5000));
  ui::ListingView* listing = t.tab->view();
  // A byte inside the instruction the listing is on already.
  const Address unit = listing->cursor_address(), byte = plus(unit, 1);
  REQUIRE(listing->model().containing(byte) == std::optional(unit));
  run("app.go_to");
  QLineEdit* box = t.window->omnibox();
  REQUIRE(box->hasFocus());
  QTest::keyClicks(box, QString::fromStdString(program::ghidra_address_string(byte)));
  QTest::keyClick(box, Qt::Key_Return);
  CHECK(QTest::qWaitFor([&] { return hex->hasFocus(); }, 2000));
  CHECK(hex->cursor() == byte);
  // Left with Escape as well.
  run("app.go_to");
  QTest::keyClick(box, Qt::Key_Escape);
  CHECK(QTest::qWaitFor([&] { return hex->hasFocus(); }, 2000));
  // Find: the view's own bar, for bytes.
  run("edit.find");
  ui::FindBar& bar = hex->find_bar();
  CHECK(bar.isVisible());
  CHECK(bar.field()->hasFocus());
  CHECK_FALSE(listing->find_bar().isVisible());
  const auto four_from = [hex](const Address& a) {
    QStringList cells;
    for (std::uint64_t i = 0; i < 4; ++i) cells << hex->cell_text(0, plus(a, i));
    return cells.join(QLatin1Char(' '));
  };
  const QString wanted = four_from(plus(byte, 8));
  bar.field()->clear();
  QTest::keyClicks(bar.field(), wanted);
  QTest::keyClick(bar.field(), Qt::Key_Return);
  CHECK(four_from(hex->cursor()) == wanted);
  CAPTURE(bar.status().toStdString());
  CHECK(bar.status().contains(QStringLiteral(" of ")));
  QTest::keyClick(bar.field(), Qt::Key_Escape);
  CHECK(hex->hasFocus());
}

TEST_CASE("a selection in the Hex view has no holes, over a structure's fields and what's equal to the cursor's byte" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Talk t(projects);
  t.window->commands().action(QStringLiteral("view.hex"))->trigger();
  REQUIRE(t.window->current_hex() != nullptr);
  ui::HexView* hex = t.window->current_hex()->view();
  const Address header = *t.tab->view()->model().first();  // the ELF header, a structure
  const auto unit = t.tab->view()->model().defined_unit(header);
  REQUIRE(unit.has_value());
  REQUIRE_FALSE(unit->instruction);
  hex->go_to(plus(header, 8));  // a zero, as most of them are
  program::AddressSet two_rows;
  two_rows.add(plus(header, 0x10), plus(header, 0x2f));
  hex->set_selection(two_rows);
  QCoreApplication::processEvents();
  const QImage image = hex->viewport()->grab().toImage();
  const QRgb selected = themed("code.selection").rgb(), outline = themed("hex.outline").rgb();
  int top = -1;
  for (int y = 0; y < image.height() && top < 0; ++y) {
    for (int x = 0; x < image.width() && top < 0; ++x) top = image.pixelColor(x, y).rgb() == selected ? y : -1;
  }
  REQUIRE(top >= 0);
  // Over the digits, along the first row selected: one run a column.
  const int y = top + 2;
  int runs = 0;
  bool inside = false;
  for (int x = 0; x < image.width(); ++x) {
    const QRgb c = image.pixelColor(x, y).rgb();
    const bool on = c == selected || (inside && c == outline);
    runs += on && !inside ? 1 : 0;
    inside = on;
  }
  CHECK(runs >= 1);
  CHECK(runs <= static_cast<int>(hex->columns().size()));
}

TEST_CASE("the find bar says which match of how many the listing is at") {
  auto trial = code({}, "find-count");
  if (trial == nullptr) return;
  const Address first = *trial->model().first();
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    for (const std::uint64_t at : {0x10, 0x20, 0x30}) {
      if (auto r = e.create_label(plus(first, at), "spot_" + std::to_string(at), 0, e.user_source()); !r) return std::unexpected(r.error());
    }
    return e.set_comment(plus(first, 0x20), edit::CommentKind::Eol, "a spot_ here, a spot_ there");
  }));
  Page page(*trial, 900, 400);
  ui::ListingView& view = page.view;
  view.reload();
  view.go_to(first);
  ui::FindBar& bar = view.find_bar();
  bar.open();
  bar.field()->setText(QStringLiteral("spot_"));
  QSignalSpy finished(&view, &ui::ListingView::find_finished);
  // Once they're counted, each step says it at once.
  const auto step = [&](bool forward, const char* said, bool counted = true) {
    const auto before = finished.size();
    bar.next(forward);
    CHECK(QTest::qWaitFor([&] { return finished.size() > before; }, 5000));
    if (!counted) CHECK(QTest::qWaitFor([&] { return bar.status() == QLatin1String(said); }, 5000));
    CAPTURE(bar.status().toStdString());
    CHECK(bar.status() == QLatin1String(said));
  };
  step(true, "1 of 4", false);
  step(true, "2 of 4");
  step(true, "3 of 4");  // the comment, once for its line
  CHECK(view.cursor_address() == plus(first, 0x20));
  step(false, "2 of 4");
  step(false, "1 of 4");
  step(false, "4 of 4, wrapped");
  step(true, "1 of 4, wrapped");
  // Counted again after a change.
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.create_label(plus(first, 0x40), "spot_late", 0, e.user_source()); !r) return std::unexpected(r.error());
    return {};
  }));
  view.reload();
  step(true, "2 of 5", false);
}

TEST_CASE("the find bar in a narrow view: its field gives way, and nothing on it covers anything else") {
  const auto trial = code({0x90}, "narrow-find");
  if (trial == nullptr) return;
  for (const int width : {390, 1000}) {
    CAPTURE(width);
    Page page(*trial, width, 400);
    ui::FindBar& bar = page.view.find_bar();
    bar.open();
    QCoreApplication::processEvents();
    CHECK(page.view.viewport()->geometry().contains(bar.geometry()));
    const QList<QWidget*> parts = bar.findChildren<QWidget*>(Qt::FindDirectChildrenOnly);
    REQUIRE(parts.size() >= 6);
    for (const QWidget* a : parts) {
      CHECK(bar.rect().contains(a->geometry()));
      for (const QWidget* b : parts) CHECK((a == b || !a->geometry().intersects(b->geometry())));
    }
  }
}

TEST_CASE("the Hex view's bytes: Copy as their column shows them, the listing's menu, and Copy As of the file's own" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Talk t(projects);
  const auto run = [&](const char* id) {
    t.window->commands().action(QLatin1String(id))->trigger();
    QCoreApplication::processEvents();
  };
  t.window->activateWindow();
  run("view.hex");
  ui::HexTab* tab = t.window->current_hex();
  REQUIRE(tab != nullptr);
  ui::HexView* hex = tab->view();
  ui::ListingView* listing = t.tab->view();
  hex->setFocus();
  REQUIRE(QTest::qWaitFor([&] { return hex->hasFocus(); }, 5000));
  QClipboard* clip = QGuiApplication::clipboard();
  const Address at = listing->cursor_address();
  const auto select_four = [&](const Address& from) {
    program::AddressSet four;
    four.add(from, plus(from, 3));
    hex->set_selection(four);
  };
  QStringList bytes;
  for (std::uint64_t i = 0; i < 4; ++i) bytes << hex->cell_text(0, plus(at, i));
  hex->go_to(at);
  select_four(at);
  clip->setText(QStringLiteral("what it held"));
  QTest::keyClick(hex, Qt::Key_C, Qt::ControlModifier);
  CAPTURE(clip->text().toStdString());
  CHECK(clip->text() == bytes.join(QLatin1Char(' ')));
  // The menu, for the byte the cursor is on.
  const Address later = *listing->model().after(*listing->model().after(at));
  hex->set_selection({});
  hex->go_to(later);
  QStringList rows;
  QTimer::singleShot(200, [&] {
    auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
    if (menu == nullptr) return;
    for (const QAction* a : menu->actions()) rows << a->text().remove(QLatin1Char('&'));
    menu->close();
  });
  QContextMenuEvent key(QContextMenuEvent::Keyboard, QPoint(), hex->mapToGlobal(QPoint(50, 50)));
  QCoreApplication::sendEvent(hex, &key);
  CHECK(QTest::qWaitFor([&] { return !rows.isEmpty(); }, 2000));
  CAPTURE(rows.join(QStringLiteral(" | ")).toStdString());
  CHECK(rows.contains(QStringLiteral("Copy")));
  CHECK(rows.contains(QStringLiteral("Patch Bytes…")));
  CHECK(listing->cursor_address() == later);
  // The file's bytes, chosen by their offsets.
  run("hex.file_mode");
  hex->go_to(at);
  const Address in_file = hex->cursor();
  REQUIRE(in_file.space != at.space);
  select_four(in_file);
  run("copy.as.bytes");
  CHECK(clip->text() == bytes.join(QLatin1Char(' ')));
  // A pointer: Enter follows it, as the listing's does.
  run("hex.file_mode");
  REQUIRE(t.gui->store->set("hex.columns", settings::Value(settings::StringList{"hex", "hex8"}), settings::Scope::User));
  std::optional<Address> pointer;
  for (std::optional<Address> a = listing->model().first(); a && !pointer; a = listing->model().after(*a)) {
    const Address even{a->space, a->offset / 8 * 8};
    if (a->space == at.space && hex->pointer_at(1, even) && hex->pointer_at(1, even) != std::optional(even)) pointer = even;
  }
  REQUIRE(pointer.has_value());
  const Address target = *hex->pointer_at(1, *pointer);
  hex->go_to(*pointer);
  hex->set_current_column(1);
  QTest::keyClick(hex, Qt::Key_Return);
  CHECK(hex->cursor() == target);
  run("hex.file_mode");
  // Some that no memory holds: nothing is copied in their place.
  std::uint64_t gap = 0;
  while (hex->memory_address({in_file.space, gap}) && gap < 0x100000) ++gap;
  if (!hex->file_offset({in_file.space, gap + 3})) return;
  select_four({in_file.space, gap});
  run("copy.as.bytes");
  CHECK(clip->text() == bytes.join(QLatin1Char(' ')));
}

TEST_CASE("a name that won't do: the strip offers the one key that works, right under the field" * doctest::timeout(300)) {
  const auto trial = code({0x90, 0xc3}, "strip-keys");
  if (trial == nullptr) return;
  Page page(*trial, 900, 500);
  const QRect box(200, 100, 60, page.view.fontMetrics().height());
  auto* edit = new ui::InPlaceEdit({page.view.viewport(), box, box.top() + page.view.fontMetrics().ascent(), page.view.font(), {}, {}, QStringLiteral("main")},
                                   QStringLiteral("main"));
  edit->set_check([](const QString& name) { return ui::InPlaceEdit::Verdict{QStringLiteral("as typed"), name.contains(QLatin1Char(' '))}; });
  edit->set_apply_guess([] { return QString(); });
  edit->open();
  QCoreApplication::processEvents();
  const auto keys = [&] {
    for (const QWidget* w : edit->strip()->findChildren<QWidget*>()) {
      if (w->accessibleName().contains(QStringLiteral("Esc"))) return w->accessibleName();
    }
    return QString();
  };
  CHECK(keys() == QStringLiteral("Enter rename, Shift+Enter as a guess, Esc cancel"));
  edit->setText(QStringLiteral("a b"));
  CHECK(edit->refused());
  CHECK(keys() == QStringLiteral("Esc cancel"));
  const QWidget* frame = edit->strip()->parentWidget();
  CHECK(edit->strip()->geometry().top() == edit->mapTo(frame, QPoint(0, 0)).y() + edit->height());
  edit->setText(QStringLiteral("ab"));
  CHECK(keys() == QStringLiteral("Enter rename, Shift+Enter as a guess, Esc cancel"));
  edit->cancel();
}

TEST_CASE("lines further apart in the listing are drawn as they were, with room between them: nothing on them grows") {
  // push rbp; mov rbp,rsp; sub rsp,32; mov eax,1; pop rbp; ret, then references back to it.
  auto trial = code({0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0xb8, 1, 0, 0, 0, 0x5d, 0xc3}, "apart");
  if (trial == nullptr) return;
  const Address entry = *trial->model().first();
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.disassemble(entry, trial->model()); !r) return std::unexpected(r.error());
    for (const std::uint64_t k : {16, 18, 20}) {
      if (auto r = e.add_memory_reference(plus(entry, k), entry, e.ref_type("READ"), e.user_source(), 0); !r) return std::unexpected(r.error());
    }
    if (auto r = e.set_bookmark(plus(entry, 1), "Note", "", "look here"); !r) return std::unexpected(r.error());
    return e.set_comment(plus(entry, 8), edit::CommentKind::Eol, "one");
  }));
  Page page(*trial, 900, 1200);
  ui::ListingView& view = page.view;
  view.reload();
  view.go_to(plus(entry, 8));
  const QImage before = page.drawn();
  const auto top = view.first_in_view();
  const double line = view.row_height();
  // The title's icon, fold and count of references, a bookmark and a comment's mark are all there.
  const auto fold = view.fold_rect(entry);
  REQUIRE(fold);
  REQUIRE(view.pills().size() == 1);
  REQUIRE(fold->bottom() < view.viewport()->height() / 3);
  const double pill = view.pills().front().second.height();
  REQUIRE(page.gui.store->set("appearance.code_font.line_spacing", 3.0, settings::Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return view.row_height() == 3 * line; }, 2000));
  const QImage apart = page.drawn();
  REQUIRE(view.first_in_view() == top);
  CHECK(first_line_drawn_differently(before, apart, static_cast<int>(line), static_cast<int>(fold->right())) == -1);
  CHECK(view.pills().front().second.height() == pill);
}

TEST_CASE("the listing's current line stays in view when the lines get taller") {
  auto trial = code({}, "apart-cursor");
  if (trial == nullptr) return;
  Page page(*trial, 900, 600);
  ui::ListingView& view = page.view;
  const Address entry = *trial->model().first();
  view.go_to(plus(entry, 0x100));
  // On the last line that's whole.
  while (view.cursor_point().y() + 2 * view.row_height() < view.viewport()->height()) QTest::keyClick(&view, Qt::Key_Down);
  const Address at = view.cursor_address();
  const double line = view.row_height();
  REQUIRE(page.gui.store->set("appearance.code_font.line_spacing", 2.0, settings::Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return view.row_height() == 2 * line; }, 2000));
  CHECK(view.cursor_address() == at);
  const auto row = view.field_rect(at, "Address");
  REQUIRE(row);
  CHECK(row->bottom() <= view.viewport()->height());
}
