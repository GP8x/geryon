// Where you are in a view stays where you are: an edit, a move in the view beside, a jump to what
// shows already, Back, and the wheel. So does what's selected.
#include <QContextMenuEvent>
#include <QMouseEvent>
#include <QWheelEvent>

#include "geryon/changeset/changeset.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/program_document.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

struct Beside : Talk {
  ui::DecompilerTab* decompiler = nullptr;
  ui::DecompilerView* c = nullptr;
  ui::ListingView* listing = nullptr;

  /// The listing and the C of corpus_main, in a window `height` tall (short: both scroll).
  Beside(const std::filesystem::path& projects, int height) : Talk(projects) {
    window->commands().action(QStringLiteral("assistant.toggle"))->trigger();
    window->resize(1500, height);
    QCoreApplication::processEvents();
    for (ui::EditorTab* tab_there : window->editor().all_tabs()) {
      if (auto* found = qobject_cast<ui::DecompilerTab*>(tab_there)) decompiler = found;
    }
    if (decompiler == nullptr) {
      window->commands().action(QStringLiteral("view.panel.decompiler"))->trigger();
      for (ui::EditorTab* tab_there : window->editor().all_tabs()) {
        if (auto* found = qobject_cast<ui::DecompilerTab*>(tab_there)) decompiler = found;
      }
    }
    REQUIRE(decompiler != nullptr);
    c = decompiler->view();
    listing = tab->view();
    REQUIRE(wait_for([&] { return c->text().contains(QStringLiteral("corpus_main")) && c->text().contains(QStringLiteral("return 0")); }));
  }
  bool edit(const char* op, const std::vector<std::pair<const char*, std::string>>& fields) const {
    changeset::ChangeSet set;
    changeset::Item item;
    item.op = op;
    for (const auto& [key, value] : fields) item.fields.emplace_back(key, changeset::Value::text(value));
    set.items.push_back(std::move(item));
    return tab->document()->apply_changeset(set).has_value();
  }
  /// What both views show, for a failure to say.
  [[nodiscard]] std::string seen() const {
    const auto [top, off] = listing->first_in_view();
    QStringList rows;
    const int first = c->verticalScrollBar()->value(), page = c->verticalScrollBar()->pageStep();
    for (int i = first; i < std::min(first + page + 1, c->row_count()); ++i) rows << c->row_text(i).trimmed();
    return "listing from " + top.str() + " less " + std::to_string(off) + ", cursor " + listing->cursor_address().str() + ", " + std::to_string(listing->viewport()->height()) + " px; C " +
           std::to_string(c->viewport()->width()) + "x" + std::to_string(c->viewport()->height()) + " from row " + std::to_string(first) + " of " + std::to_string(c->row_count()) + ", cursor line " +
           std::to_string(c->cursor_line()) + ": " + rows.join(QStringLiteral(" / ")).toStdString();
  }
  /// The C's cursor onto a token by its text, on a line that has `on_line` too.
  bool onto(const std::string& token, const QString& on_line) const {
    for (int y = 4; y < c->viewport()->height(); y += 6) {
      for (int x = 30; x < c->viewport()->width(); x += 6) {
        c->place_cursor(c->viewport()->mapToGlobal(QPoint(x, y)));
        const decomp::CToken* t = c->cursor_token();
        if (t != nullptr && t->text == token && c->row_text(c->cursor_line()).contains(on_line)) return true;
      }
    }
    return false;
  }
};

void wheel(QWidget* viewport, QPoint angle, QPoint pixels = {}) {
  const QPointF at(60, 60);
  QWheelEvent event(at, viewport->mapToGlobal(at), pixels, angle, Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
  QApplication::sendEvent(viewport, &event);
}

}  // namespace

TEST_CASE("An edit leaves the decompiler where it was: scrolled as far, the cursor on the same code" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Beside t(projects, 480);
  // As short as a window gets, in large letters: the C doesn't all fit.
  REQUIRE(t.gui->store->set("appearance.code_font.size", 18.0, settings::Scope::User));
  QScrollBar* bar = t.c->verticalScrollBar();
  REQUIRE(wait_for([&] { return bar->maximum() > 2; }, 5000));
  bar->setValue(bar->maximum());
  CAPTURE(t.seen());
  REQUIRE(t.onto("pcVar1", QStringLiteral("small")));
  bar->setValue(bar->maximum());
  const int top = bar->value(), line = t.c->cursor_line();
  REQUIRE(line > 3);
  // A parameter renamed: the same function, decompiled again.
  const program::Function* f = t.tab->document()->listing().function_at(*t.listing->model().find("corpus_main"));
  REQUIRE_FALSE(f->params.empty());
  REQUIRE(t.edit("variable_rename", {{"entry", f->entry.str()}, {"name", f->params.front().name}, {"new_name", "how_many"}}));
  REQUIRE(wait_for([&] { return t.c->text().contains(QStringLiteral("how_many")); }, 20000));
  CHECK(bar->value() == top);
  CHECK(t.c->cursor_line() == line);
  REQUIRE(t.c->cursor_token() != nullptr);
  CHECK(t.c->cursor_token()->text == "pcVar1");
  // A comment on another function: nothing here moves either.
  REQUIRE(t.edit("comment", {{"address", t.listing->model().find("main")->str()}, {"kind", "EOL"}, {"text", "starts here"}}));
  wait_for([] { return false; }, 1500);
  CHECK(bar->value() == top);
  CHECK(t.c->cursor_line() == line);
}

TEST_CASE("Moving in the C takes the listing along quietly: no place in Back, and its rows stay while what's shown is in view" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Beside t(projects, 1400);  // tall: both places are in view
  t.listing->go_to(*t.listing->model().find("corpus_main"));
  QCoreApplication::processEvents();
  const bool back = t.listing->can_go_back();
  REQUIRE(t.onto("puts", QStringLiteral("puts")));
  QCoreApplication::processEvents();
  const auto shown = t.listing->first_in_view();
  const program::Address first = t.listing->cursor_address();
  const std::string was = t.seen();
  CAPTURE(was);
  REQUIRE(t.onto("pcVar1", QStringLiteral("small")));
  QCoreApplication::processEvents();
  const std::string now = t.seen();
  CAPTURE(now);
  CHECK(t.listing->cursor_address() != first);          // it follows
  CHECK(t.listing->can_go_back() == back);              // and Back isn't filled with each line
  CHECK(t.listing->first_in_view() == shown);           // its rows where they were
}

TEST_CASE("The listing doesn't move for what shows already, and Back puts the same rows back" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Beside t(projects, 900);
  const listing::ListingModel& m = t.listing->model();
  const program::Address entry = *m.find("corpus_main");
  t.listing->go_to(entry);
  program::Address near = entry;
  for (int i = 0; i < 4; ++i) near = *m.after(near);
  const auto shown = t.listing->first_in_view();
  t.listing->go_to(near);
  CHECK(t.listing->cursor_address() == near);
  CHECK(t.listing->first_in_view() == shown);
  // Scrolled off somewhere, then far away, then back: as it was left.
  t.listing->scroll_by(3);
  const auto left = t.listing->first_in_view();
  REQUIRE(left != shown);
  t.listing->go_to(*m.find("main"));
  REQUIRE(t.listing->cursor_address() != near);
  t.listing->go_back();
  CHECK(t.listing->cursor_address() == near);
  CHECK(t.listing->first_in_view() == left);
}

TEST_CASE("A selection made stays as it is while the cursor goes elsewhere, and Shift goes on from where it began" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Beside t(projects, 1400);  // tall: all of it in view
  ui::ListingView* view = t.listing;
  QObject::disconnect(view, &ui::ListingView::context_requested, nullptr, nullptr);  // the menu isn't what's tested
  const listing::ListingModel& m = view->model();
  // Eight instructions, and where each one's row is.
  std::vector<program::Address> at{*m.find("corpus_main")};
  view->go_to(at.front());
  while (at.size() < 8) at.push_back(*m.after(at.back()));
  const auto shown = view->first_in_view();
  CAPTURE(t.seen());
  std::vector<QPoint> rows;
  for (const program::Address& a : at) {
    view->go_to(a);
    rows.push_back(view->cursor_point());  // just under the row
  }
  REQUIRE(view->first_in_view() == shown);
  int line = rows[1].y() - rows[0].y();
  for (std::size_t i = 2; i < rows.size(); ++i) line = std::min(line, rows[i].y() - rows[i - 1].y());
  REQUIRE(line > 4);
  for (QPoint& p : rows) p.ry() -= line / 2 + 2;
  QWidget* port = view->viewport();
  const auto mouse = [&](QEvent::Type type, QPoint p, Qt::MouseButton button, Qt::MouseButtons held, Qt::KeyboardModifiers mods = Qt::NoModifier) {
    QMouseEvent e(type, QPointF(p), port->mapToGlobal(QPointF(p)), button, held, mods);
    QApplication::sendEvent(port, &e);
  };
  const auto drag = [&](std::size_t from, std::size_t to) {
    mouse(QEvent::MouseButtonPress, rows[from], Qt::LeftButton, Qt::LeftButton);
    mouse(QEvent::MouseMove, rows[to], Qt::NoButton, Qt::LeftButton);
    mouse(QEvent::MouseButtonRelease, rows[to], Qt::LeftButton, Qt::NoButton);
    return view->selection();
  };
  const auto right_click = [&](QPoint p) {
    mouse(QEvent::MouseButtonPress, p, Qt::RightButton, Qt::RightButton);
    QContextMenuEvent e(QContextMenuEvent::Mouse, p, port->mapToGlobal(p));
    QApplication::sendEvent(port, &e);
    mouse(QEvent::MouseButtonRelease, p, Qt::RightButton, Qt::NoButton);
  };
  // From the first of these to the last, and no more.
  const auto selected = [&](std::size_t from, std::size_t to) {
    program::AddressSet want;
    want.add(at[from], m.unit_end(at[to]));
    return view->selection() == want;
  };

  (void)drag(1, 4);
  REQUIRE(selected(1, 4));
  right_click(rows[2]);  // on it
  CHECK(view->cursor_address() == at[2]);
  CHECK(selected(1, 4));
  (void)drag(1, 4);
  right_click(rows[6]);  // below it
  CHECK(view->cursor_address() == at[6]);
  CHECK(selected(1, 4));
  (void)drag(1, 4);
  view->go_to(*m.find("main"));
  CHECK(selected(1, 4));
  view->go_back();
  CHECK(selected(1, 4));
  REQUIRE(view->first_in_view() == shown);
  (void)drag(4, 1);  // upward: the cursor is at its top
  REQUIRE(t.onto("puts", QStringLiteral("puts")));  // the C's cursor, which the listing's follows
  CHECK(view->cursor_address() != at[1]);
  CHECK(selected(1, 4));

  // Shift goes on from where the drag began, by the mouse and the keys.
  view->go_to(at[0]);
  REQUIRE(view->first_in_view() == shown);
  (void)drag(1, 4);
  mouse(QEvent::MouseButtonPress, rows[6], Qt::LeftButton, Qt::LeftButton, Qt::ShiftModifier);
  CHECK(selected(1, 6));
  mouse(QEvent::MouseButtonRelease, rows[6], Qt::LeftButton, Qt::NoButton, Qt::ShiftModifier);
  mouse(QEvent::MouseButtonPress, rows[3], Qt::LeftButton, Qt::LeftButton, Qt::ShiftModifier);
  CHECK(selected(1, 3));
  mouse(QEvent::MouseButtonRelease, rows[3], Qt::LeftButton, Qt::NoButton, Qt::ShiftModifier);
  QTest::keyClick(view, Qt::Key_Down, Qt::ShiftModifier);
  CHECK(selected(1, 4));
  QTest::keyClick(view, Qt::Key_Down);  // and one without it leaves the selection
  CHECK(selected(1, 4));
  view->clear_selection();
  view->go_to(at[2]);
  QTest::keyClick(view, Qt::Key_End, Qt::ShiftModifier | Qt::ControlModifier);
  CHECK(view->selection().contains(at[2]));
  CHECK(view->selection().contains(*m.last()));
  CHECK_FALSE(view->selection().contains(at[1]));
}

TEST_CASE("A wheel turned a little at a time scrolls as far as one turned at once; sideways it scrolls across" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Beside t(projects, 500);
  t.listing->go_to(*t.listing->model().find("corpus_main"));
  const auto from = t.listing->first_in_view();
  wheel(t.listing->viewport(), {0, -120});
  const auto notch = t.listing->first_in_view();
  REQUIRE(notch != from);
  wheel(t.listing->viewport(), {0, 120});
  REQUIRE(t.listing->first_in_view() == from);
  for (int i = 0; i < 12; ++i) wheel(t.listing->viewport(), {0, -10});
  CHECK(t.listing->first_in_view() == notch);
  QScrollBar* across = t.listing->horizontalScrollBar();
  if (across->maximum() > 40) {
    across->setValue(0);
    wheel(t.listing->viewport(), {-60, 0});
    CHECK(across->value() > 0);
    CHECK(t.listing->first_in_view() == notch);
  }
}
