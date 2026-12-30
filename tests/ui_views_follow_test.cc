// Following and finding your way in the code views: Ctrl and a click, the mouse's Back, the
// graph by its keys, and what's said when there's nowhere to go.
#include <QMouseEvent>

#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/program_document.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

struct Views : Talk {
  ui::ListingView* listing = nullptr;
  program::Address corpus_main, main;

  explicit Views(const std::filesystem::path& projects) : Talk(projects) {
    window->commands().action(QStringLiteral("assistant.toggle"))->trigger();
    listing = tab->view();
    corpus_main = *listing->model().find("corpus_main");
    main = *listing->model().find("main");
  }
  ui::DecompilerTab* decompiler() const {
    for (ui::EditorTab* there : window->editor().all_tabs()) {
      if (auto* found = qobject_cast<ui::DecompilerTab*>(there)) return found;
    }
    return nullptr;
  }
  ui::FunctionGraphTab* graph() const {
    for (ui::EditorTab* there : window->editor().all_tabs()) {
      if (auto* g = qobject_cast<ui::FunctionGraphTab*>(there)) return g;
    }
    return nullptr;
  }
};

void press(QWidget* on, QPoint at, Qt::MouseButton button) {
  QMouseEvent down(QEvent::MouseButtonPress, QPointF(at), QPointF(on->mapToGlobal(at)), button, button, Qt::NoModifier);
  QApplication::sendEvent(on, &down);
  QMouseEvent up(QEvent::MouseButtonRelease, QPointF(at), QPointF(on->mapToGlobal(at)), button, Qt::NoButton, Qt::NoModifier);
  QApplication::sendEvent(on, &up);
}

}  // namespace

TEST_CASE("Ctrl and a click follow a call in the C, the hand over it; the mouse's Back goes back from there" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Views t(projects);
  t.listing->go_to(t.main);
  ui::DecompilerTab* d = t.decompiler();
  REQUIRE(d != nullptr);
  ui::DecompilerView* c = d->view();
  REQUIRE(wait_for([&] { return c->text().contains(QStringLiteral("corpus_main(")); }));
  t.window->editor().show_tab(d);
  QCoreApplication::processEvents();
  std::optional<QPoint> call;
  for (int y = 4; y < c->viewport()->height() && !call; y += 6) {
    for (int x = 30; x < c->viewport()->width() && !call; x += 5) {
      c->place_cursor(c->viewport()->mapToGlobal(QPoint(x, y)));
      if (c->cursor_token() != nullptr && c->cursor_token()->text == "corpus_main") call = QPoint(x, y);
    }
  }
  REQUIRE(call);
  QMouseEvent over(QEvent::MouseMove, QPointF(*call), QPointF(c->viewport()->mapToGlobal(*call)), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
  QApplication::sendEvent(c->viewport(), &over);
  CHECK(c->viewport()->cursor().shape() == Qt::PointingHandCursor);
  const program::Address from = t.listing->cursor_address();
  QTest::mouseClick(c->viewport(), Qt::LeftButton, Qt::ControlModifier, *call);
  QCoreApplication::processEvents();
  CHECK(t.listing->cursor_address() == t.corpus_main);
  REQUIRE(t.listing->can_go_back());
  press(c->viewport(), QPoint(80, 40), Qt::BackButton);
  QCoreApplication::processEvents();
  CHECK(t.listing->cursor_address() == from);
}

TEST_CASE("The function graph by its keys: an arrow goes along an edge, Enter goes there in the listing, the mouse's Back too" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Views t(projects);
  // One that branches (corpus_main's `if` is a conditional move: a single block).
  const auto branching = t.listing->model().find("__do_global_dtors_aux");
  REQUIRE(branching);
  t.listing->go_to(t.main);
  t.listing->go_to(*branching);
  t.window->commands().action(QStringLiteral("graph.function.open"))->trigger();
  REQUIRE(wait_for([&] { return t.graph() != nullptr; }, 10000));
  ui::GraphView* view = t.graph()->findChild<ui::GraphView*>();
  REQUIRE(view != nullptr);
  t.window->editor().show_tab(t.graph());
  const bool laid = wait_for([&] { return view->layout().positions.size() >= 3; }, 10000);
  CAPTURE(view->layout().positions.size());
  CAPTURE(t.graph()->title().toStdString());
  CAPTURE(t.graph()->findChildren<ui::GraphView*>().size());
  CAPTURE(view->isVisible());
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) t.graph()->grab().save(QString::fromLocal8Bit(shots) + "/function-graph-keys.png");
  REQUIRE(laid);
  view->setFocus();
  view->set_focused(0);
  QTest::keyClick(view, Qt::Key_Down);
  const graph::Vertex next = view->focused();
  CHECK(next != 0);
  CHECK(view->vertex_rect(next).top() > view->vertex_rect(0).top());
  QTest::keyClick(view, Qt::Key_Up);
  CHECK(view->focused() == 0);
  view->set_focused(next);
  QTest::keyClick(view, Qt::Key_Return);
  QCoreApplication::processEvents();
  CHECK(t.listing->cursor_address() != *branching);
  CHECK(t.listing->model().function_containing(t.listing->cursor_address())->entry == *branching);
  const program::Address there = t.listing->cursor_address();
  press(view, QPoint(5, 5), Qt::BackButton);
  QCoreApplication::processEvents();
  CHECK(t.listing->cursor_address() != there);
}

TEST_CASE("Somewhere the program has nothing is said, not passed over" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Views t(projects);
  program::Address nowhere = t.corpus_main;
  nowhere.offset = 0x7fffffff0000;
  const program::Address was = t.listing->cursor_address();
  t.listing->go_to(nowhere);
  QCoreApplication::processEvents();
  CHECK(t.listing->cursor_address() == was);
  CHECK(said(*t.window).startsWith(QStringLiteral("There's nothing at ")));
}
