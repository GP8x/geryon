// The same act, the same command in each code view: what's in front takes it, and each view's
// context menu offers what can be done there.
#include <QClipboard>
#include <QContextMenuEvent>
#include <QImage>
#include <QMenu>
#include <QTimer>

#include <algorithm>

#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/function_strip.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/program_panels.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

/// What a context menu held: its rows by name, "Copy As > Bytes" in a submenu, and where it was.
struct Offered {
  QStringList rows;
  QPoint at;
  [[nodiscard]] bool has(const char* row) const { return rows.contains(QString::fromUtf8(row)); }
  [[nodiscard]] std::string all() const { return rows.join(QStringLiteral(" | ")).toStdString(); }
};

void list(const QMenu& menu, const QString& under, QStringList& out) {
  for (const QAction* a : menu.actions()) {
    if (a->isSeparator() || a->text().isEmpty()) continue;
    const QString name = under + a->text().remove(QLatin1Char('&'));
    out << name;
    if (a->menu() != nullptr) list(*a->menu(), name + QStringLiteral(" > "), out);
  }
}

/// The context menu `on` opens, closed again.
Offered menu_of(QWidget* on, QPoint at, QContextMenuEvent::Reason reason = QContextMenuEvent::Mouse) {
  Offered out;
  QTimer look;
  QObject::connect(&look, &QTimer::timeout, &look, [&] {
    auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
    if (menu == nullptr) return;
    list(*menu, {}, out.rows);
    out.at = menu->pos();
    look.stop();
    menu->close();
  });
  look.start(20);
  QContextMenuEvent asked(reason, at, on->mapToGlobal(at));
  QApplication::sendEvent(on, &asked);
  return out;
}

struct Views : Talk {
  ui::ListingView* listing = nullptr;
  program::Address corpus_main, main;

  explicit Views(const std::filesystem::path& projects) : Talk(projects) {
    press("assistant.toggle");
    listing = tab->view();
    corpus_main = *listing->model().find("corpus_main");
    main = *listing->model().find("main");
  }
  void press(const char* id) const {
    QAction* a = window->commands().action(QString::fromLatin1(id));
    REQUIRE(a != nullptr);
    a->trigger();
    QCoreApplication::processEvents();
  }
  /// The decompiler, in front, `main`'s C in it.
  ui::DecompilerView* c() const {
    listing->go_to(main);
    for (ui::EditorTab* there : window->editor().all_tabs()) {
      auto* found = qobject_cast<ui::DecompilerTab*>(there);
      if (found == nullptr) continue;
      REQUIRE(wait_for([&] { return found->view()->text().contains(QStringLiteral("corpus_main(")); }));
      window->editor().show_tab(found);
      found->view()->setFocus();
      QCoreApplication::processEvents();
      return found->view();
    }
    return nullptr;
  }
};

/// Puts the C's cursor on the first token reading `text`.
std::optional<QPoint> onto(ui::DecompilerView* c, const char* text) {
  for (int y = 4; y < c->viewport()->height(); y += 6) {
    for (int x = 30; x < c->viewport()->width(); x += 5) {
      c->place_cursor(c->viewport()->mapToGlobal(QPoint(x, y)));
      if (c->cursor_token() != nullptr && c->cursor_token()->text == text) return QPoint(x, y);
    }
  }
  return std::nullopt;
}

}  // namespace

TEST_CASE("One command an act: pinning, copying an address and finding references act in the code view in front" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Views t(projects);
  ui::CommandRegistry& commands = t.window->commands();
  // The ids each view had of its own are the one command.
  for (const auto& [was, now] : std::initializer_list<std::pair<const char*, const char*>>{{"listing.follow", "code.follow"},
                                                                                             {"decompiler.follow", "code.follow"},
                                                                                             {"decompiler.pin_highlight", "code.pin_highlight"},
                                                                                             {"listing.pin_highlight", "code.pin_highlight"},
                                                                                             {"decompiler.copy", "code.copy"},
                                                                                             {"decompiler.find_references", "nav.show_references"}}) {
    CAPTURE(was);
    REQUIRE(commands.action(QString::fromLatin1(now)) != nullptr);
    CHECK(commands.action(QString::fromLatin1(was)) == commands.action(QString::fromLatin1(now)));
  }
  QStringList titles;
  for (const QAction* a : commands.actions()) titles << a->text().remove(QLatin1Char('&'));
  for (const char* once : {"Follow", "Pin Highlight", "Clear Highlights", "Copy Address", "Show References", "Show Data Type in the Data Types Panel"}) {
    CAPTURE(once);
    CHECK(titles.count(QString::fromLatin1(once)) == 1);
  }

  ui::DecompilerView* c = t.c();
  REQUIRE(c != nullptr);
  REQUIRE(onto(c, "corpus_main"));
  t.press("code.pin_highlight");
  CHECK(c->pins() == std::vector<QString>{QStringLiteral("corpus_main")});
  CHECK(t.listing->pins().empty());
  t.press("code.copy_address");
  REQUIRE(c->cursor_address());
  const QString call = QString::fromStdString(program::ghidra_address_string(*c->cursor_address()));
  CHECK(QGuiApplication::clipboard()->text() == call);
  CHECK(said(*t.window) == QStringLiteral("Copied ") + call);
  t.press("nav.show_references");
  REQUIRE(t.window->program_panels().references_address());
  CHECK(*t.window->program_panels().references_address() == t.corpus_main);
  // Escape: what's marked goes, the last thing marked first.
  c->setFocus();
  t.press("decompiler.def_use");
  const bool sliced = c->marked_tokens() > 0;
  QTest::keyClick(c, Qt::Key_Escape);
  CHECK(c->marked_tokens() == 0);
  CHECK(c->pins().empty() == !sliced);
  QTest::keyClick(c, Qt::Key_Escape);
  CHECK(c->pins().empty());

  // The listing in front: there.
  t.window->editor().show_tab(t.tab);
  t.listing->setFocus();
  t.listing->go_to(t.corpus_main);
  t.press("code.pin_highlight");
  CHECK(t.listing->pins().size() == 1);
  CHECK(c->pins().empty());
  t.press("code.copy_address");
  CHECK(QGuiApplication::clipboard()->text() == QString::fromStdString(program::ghidra_address_string(t.corpus_main)));
}

TEST_CASE("The code views' menus: Clear Highlights once something is highlighted, and an icon of its own for each of two alike" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Views t(projects);
  const auto offers = [](const Offered& menu, const char* row) {
    return std::ranges::any_of(menu.rows, [&](const QString& r) { return r.endsWith(QLatin1String(row)); });
  };
  t.window->editor().show_tab(t.tab);
  t.listing->setFocus();
  t.listing->go_to(t.corpus_main);
  const auto listing_menu = [&] { return menu_of(t.listing->viewport(), t.listing->cursor_place(), QContextMenuEvent::Keyboard); };
  Offered menu = listing_menu();
  CAPTURE(menu.all());
  CHECK(offers(menu, "Pin Highlight"));
  CHECK_FALSE(offers(menu, "Clear Highlights"));
  t.press("code.pin_highlight");
  REQUIRE(t.listing->pins().size() == 1);
  CHECK(offers(listing_menu(), "Clear Highlights"));

  ui::DecompilerView* c = t.c();
  REQUIRE(c != nullptr);
  const auto call = onto(c, "corpus_main");
  REQUIRE(call);
  menu = menu_of(c->viewport(), *call);
  CHECK(offers(menu, "Pin Highlight"));
  CHECK_FALSE(offers(menu, "Clear Highlights"));
  t.press("code.pin_highlight");
  REQUIRE(c->pins().size() == 1);
  CHECK(offers(menu_of(c->viewport(), *call), "Clear Highlights"));

  const auto drawn = [&](const char* id) {
    const QAction* a = t.window->commands().action(QString::fromLatin1(id));
    REQUIRE(a != nullptr);
    REQUIRE_FALSE(a->icon().isNull());
    return a->icon().pixmap(16).toImage();
  };
  CHECK(drawn("edit.disassemble") != drawn("edit.disassemble_static"));
  CHECK(drawn("edit.string") != drawn("edit.unicode"));
  CHECK(drawn("code.copy") != drawn("copy.again"));
}

TEST_CASE("The C's menu comments, bookmarks and copies from any line; the menu key's opens at the cursor and leaves it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Views t(projects);
  ui::DecompilerView* c = t.c();
  REQUIRE(c != nullptr);
  const std::optional<QPoint> keyword = onto(c, "return");
  REQUIRE(keyword);
  const Offered line = menu_of(c->viewport(), *keyword);
  CAPTURE(line.all());
  for (const char* row : {"Comment…", "Bookmark…", "Show References", "Copy Address", "Copy > Copy As", "Select", "Select > Select Function"}) {
    CAPTURE(row);
    CHECK(line.has(row));
  }
  // The menu key: where the cursor is, on either view.
  const QPoint cursor = c->viewport()->mapToGlobal(c->cursor_point());
  const Offered keyed = menu_of(c->viewport(), c->viewport()->rect().center(), QContextMenuEvent::Keyboard);
  CHECK(keyed.has("Copy Address"));
  CHECK(std::abs(keyed.at.y() - cursor.y()) < 40);
  t.window->editor().show_tab(t.tab);
  t.listing->go_to(t.corpus_main);
  const program::Address was = t.listing->cursor_address();
  const Offered listing = menu_of(t.listing->viewport(), t.listing->viewport()->rect().center(), QContextMenuEvent::Keyboard);
  CHECK_FALSE(listing.rows.isEmpty());
  CHECK(t.listing->cursor_address() == was);
}

TEST_CASE("A function graph's menu has what its row has in the listing, then the graph's own" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Views t(projects);
  const auto branching = t.listing->model().find("__do_global_dtors_aux");
  REQUIRE(branching);
  t.listing->go_to(*branching);
  t.press("graph.function.open");
  ui::FunctionGraphTab* graph = nullptr;
  REQUIRE(wait_for([&] {
    for (ui::EditorTab* there : t.window->editor().all_tabs()) {
      if (auto* g = qobject_cast<ui::FunctionGraphTab*>(there)) graph = g;
    }
    return graph != nullptr;
  }, 10000));
  ui::GraphView* view = graph->view();
  t.window->editor().show_tab(graph);
  REQUIRE(wait_for([&] { return view->layout().positions.size() >= 3; }, 20000));
  // A row that goes somewhere: the first block's last.
  view->set_focused(0);
  QCoreApplication::processEvents();
  std::optional<QPoint> row;
  for (int y = 0; y < view->height() && !row; y += 4) {
    for (int x = 0; x < view->width() && !row; x += 12) {
      if (view->vertex_at(view->to_scene(QPointF(x, y))) == 0 && graph->point_at(view->mapToGlobal(QPoint(x, y))) && graph->clicked_target()) row = QPoint(x, y);
    }
  }
  REQUIRE(row);
  const program::Address target = *graph->clicked_target();
  const Offered there = menu_of(view, *row);
  CAPTURE(there.all());
  for (const char* item : {"Follow", "Comment…", "Bookmark…", "Graph > Export Graph Image…"}) {
    CAPTURE(item);
    CHECK(there.has(item));
  }
  CHECK(there.rows.indexOf(QStringLiteral("Follow")) == 0);
  CHECK(t.listing->cursor_address() != target);
  // The menu key's is about the focused block.
  const Offered keyed = menu_of(view, view->rect().center(), QContextMenuEvent::Keyboard);
  CHECK(keyed.has("Comment…"));
}

TEST_CASE("The listing by its keys and its edge: End is the line's last field, a look along the overview is one step back" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Views t(projects);
  ui::ListingView* v = t.listing;
  v->go_to(program::Address{t.corpus_main.space, t.corpus_main.offset + 4});
  v->setFocus();
  QTest::keyClick(v, Qt::Key_Home);
  const QString first = v->cursor_field_name();
  QTest::keyClick(v, Qt::Key_End);
  const QString last = v->cursor_field_name();
  CHECK(first != last);
  QTest::keyClick(v, Qt::Key_Right);
  CHECK(v->cursor_field_name() == last);  // there's no field after it
  // Escape with nothing to clear is the window's: the toast goes.
  t.press("code.copy_address");
  REQUIRE_FALSE(said(*t.window).isEmpty());
  QTest::keyClick(v, Qt::Key_Escape);
  CHECK(wait_for([&] { return said(*t.window).isEmpty(); }, 3000));

  const program::Address from = v->cursor_address();
  const int right = v->viewport()->width() - 3;
  for (const double at : {0.2, 0.5, 0.8}) {
    QTest::mouseClick(v->viewport(), Qt::LeftButton, Qt::NoModifier, QPoint(right, static_cast<int>(v->viewport()->height() * at)));
  }
  QCoreApplication::processEvents();
  REQUIRE(v->cursor_address() != from);
  t.press("nav.back");
  CHECK(v->cursor_address() == from);

  // main is called by nothing in the program, but referred to: the header says what its row does.
  v->go_to(t.main);
  QCoreApplication::processEvents();
  const std::size_t references = v->model().references_to(t.main).size();
  REQUIRE(references > 0);
  CAPTURE(v->strip()->text().toStdString());
  CHECK(v->strip()->text().contains(references == 1 ? QStringLiteral("1 reference") : QStringLiteral("%1 references").arg(references)));
  CHECK_FALSE(v->strip()->text().contains(QStringLiteral("0 callers")));
}
