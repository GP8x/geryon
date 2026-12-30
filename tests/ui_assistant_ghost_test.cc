// The names the AI suggests for default ones, in the code: how they're shown, taken and dropped.
#include <QContextMenuEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QTimer>

#include <map>
#include <set>

#include "geryon/changeset/changeset.hh"
#include "geryon/ui/code_ai.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/hover_cards.hh"
#include "geryon/ui/hover_popup.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

/// The window with corpus_main under its default name, its first parameter too, and an answer
/// ready that names them and one of the C's own variables.
struct Suggested : Talk {
  std::shared_ptr<ui::ProgramDocument> document;
  program::Address entry;
  QString path;

  explicit Suggested(const std::filesystem::path& projects) : Talk(projects) {
    window->resize(2600, 900);  // room for a whole signature beside the Assistant
    document = tab->document();
    path = document->path();
    entry = *tab->view()->model().find("corpus_main");
    REQUIRE(edit("rename", {{"address", entry.str()}, {"name", "corpus_main"}, {"new_name", "FUN_00101190"}}));
    const program::Function* f = document->listing().function_at(entry);
    REQUIRE_FALSE(f->params.empty());
    const std::string param = f->params.front().name;
    REQUIRE(edit("variable_rename", {{"entry", entry.str()}, {"name", param}, {"new_name", "param_1"}}));
  }
  bool edit(const char* op, const std::vector<std::pair<const char*, std::string>>& fields) const {
    changeset::ChangeSet set;
    changeset::Item item;
    item.op = op;
    for (const auto& [key, value] : fields) item.fields.emplace_back(key, changeset::Value::text(value));
    set.items.push_back(std::move(item));
    return document->apply_changeset(set).has_value();
  }
  /// On, with the answer; waits until the names are there.
  void suggest() {
    mock.answer(json::array({{{"content", R"({"function": {"name": "greet", "reason": "It prints a greeting."}, "variables": [
        {"old": "param_1", "new": "count", "reason": "Compared with the number of arguments."}, {"old": "pcVar1", "new": "size_word"}]})"}}}));
    ai::Profiles profiles = ai->profiles();
    profiles.profiles.front().ghost_names = true;
    profiles.roles["batch"] = "mock";
    REQUIRE(ai->save_profiles(profiles));
    set(ai::keys::ghost_enabled, true);
    REQUIRE(wait_for([&] { return work->ghosts_of(path, entry).size() >= 2; }, 15000));
  }
  [[nodiscard]] std::string named() const { return document->listing().symbols().name(*document->listing().function_at(entry)->symbol); }
  [[nodiscard]] std::string first_param() const { return document->listing().function_at(entry)->params.front().name; }
  ui::DecompilerTab* decompiler() const {
    for (ui::EditorTab* t : window->editor().all_tabs()) {
      if (auto* found = qobject_cast<ui::DecompilerTab*>(t)) return found;
    }
    return nullptr;
  }
  void press(const char* command) const { window->commands().action(QLatin1String(command))->trigger(); }
};

/// The mouse over `at`, no button down.
void hover(QWidget* viewport, QPoint at) {
  QMouseEvent move(QEvent::MouseMove, QPointF(at), QPointF(viewport->mapToGlobal(at)), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
  QApplication::sendEvent(viewport, &move);
}

/// Where the hand shows over a view's code, a run of points a row: the suggestions.
std::vector<std::pair<QPoint, QPoint>> hands(QWidget* viewport, int bottom) {
  std::vector<std::pair<QPoint, QPoint>> out;
  std::set<int> seen;
  for (int y = 4; y < bottom; y += 4) {
    std::vector<std::pair<QPoint, QPoint>> row;
    bool on = false;
    for (int x = 60; x < viewport->width() - 40; x += 3) {
      hover(viewport, {x, y});
      const bool hand = viewport->cursor().shape() == Qt::PointingHandCursor;
      if (hand && !on) row.push_back({{x, y}, {x, y}});
      if (hand) row.back().second = {x, y};
      on = hand;
    }
    for (const auto& run : row) {
      const bool again = std::ranges::any_of(out, [&](const auto& o) { return std::abs(o.first.x() - run.first.x()) < 4 && run.first.y() - o.second.y() <= 4; });
      if (again) {
        for (auto& o : out) {
          if (std::abs(o.first.x() - run.first.x()) < 4 && run.first.y() - o.second.y() <= 4) o.second.setY(run.first.y());
        }
      } else {
        out.push_back(run);
      }
    }
  }
  return out;
}

/// The line of the C that has `hint` as a suggestion; -1 for none.
int hinted(const ui::DecompilerView* view, const char* hint, int from = 0) {
  for (int line = from; line < 80; ++line) {
    if (view->hints(line).contains(QLatin1String(hint))) return line;
  }
  return -1;
}

/// The cursor onto a token of the C by its text, off the suggestions.
bool onto(ui::DecompilerView* view, const std::string& name, int nth = 0) {
  std::set<const decomp::CToken*> met;
  for (int y = 6; y < view->viewport()->height(); y += 8) {
    for (int x = 30; x < view->viewport()->width() - 60; x += 6) {
      view->place_cursor(view->viewport()->mapToGlobal(QPoint(x, y)));
      const decomp::CToken* t = view->cursor_token();
      if (t == nullptr || t->text != name || !met.insert(t).second) continue;
      if (static_cast<int>(met.size()) > nth) return true;
    }
  }
  return false;
}

}  // namespace

TEST_CASE("Suggested names in the C: the AI line counts them, the key shows at the cursor, a click takes one, Undo puts it back" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Suggested t(projects);
  if (t.decompiler() == nullptr) t.press("view.panel.decompiler");
  REQUIRE(wait_for([&] { return t.decompiler() != nullptr && t.decompiler()->result() != nullptr; }));
  ui::DecompilerTab* tab = t.decompiler();
  t.window->editor().show_tab(tab);
  ui::DecompilerView* view = tab->view();
  t.suggest();
  REQUIRE(wait_for([&] { return hinted(view, "greet") >= 0 && hinted(view, "count") >= 0; }));
  auto* lens = tab->findChild<ui::LensLine*>(QStringLiteral("AiLensLine"));
  REQUIRE(lens != nullptr);
  CAPTURE(lens->text().toStdString());
  const std::size_t suggested = t.work->ghosts_of(t.path, t.entry).size();
  CHECK(lens->text().contains(QStringLiteral("%1 suggestions · Take all").arg(suggested)));
  // The cursor on a later use shows its suggestion there too, and leaves the code as it was.
  view->setFocus();
  REQUIRE(onto(view, "param_1", 1));
  const std::string at_use = view->cursor_token()->text;
  CHECK(at_use == "param_1");
  REQUIRE(view->ghost_at_cursor().has_value());
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 200);
    tab->grab().save(QString::fromLocal8Bit(shots) + "/suggested-names.png");
  }
  // The hand over a suggestion; its card says why and takes it.
  const auto spots = hands(view->viewport(), 120);
  REQUIRE_FALSE(spots.empty());
  const QPoint first = (spots.front().first + spots.front().second) / 2;
  hover(view->viewport(), {2, 2});
  hover(view->viewport(), first);
  ui::HoverPopup* popup = nullptr;
  CHECK(wait_for([&] {
    for (auto* p : tab->findChildren<ui::HoverPopup*>()) popup = p->isVisible() ? p : popup;
    return popup != nullptr && popup->isVisible();
  }, 3000));
  if (popup != nullptr) {
    CAPTURE(popup->text().toStdString());
    CHECK(popup->text().contains(QStringLiteral("FUN_00101190 → greet")));
    CHECK(popup->text().contains(QStringLiteral("It prints a greeting.")));
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) popup->grab().save(QString::fromLocal8Bit(shots) + "/suggested-name-card.png");
    popup->dismiss();
  }
  // A click takes it, the first with a word that it was and the way back.
  const std::size_t asked = t.mock.requests().size();
  QTest::mouseClick(view->viewport(), Qt::LeftButton, Qt::NoModifier, first);
  CHECK(wait_for([&] { return t.named() == "greet"; }, 3000));
  CHECK(said(*t.window).startsWith(QStringLiteral("Took “greet”")));
  CHECK(t.work->ghosts_of(t.path, t.entry).size() == suggested - 1);
  // The code changed only by that: nothing is asked again, and the others still stand.
  wait_for([] { return false; }, 4000);
  CHECK(t.mock.requests().size() == asked);
  CHECK(hinted(view, "count") >= 0);
  t.press("edit.undo");
  CHECK(wait_for([&] { return t.named() == "FUN_00101190"; }, 3000));
  // Undone, its code is what was asked about: the suggestion is back.
  CHECK(wait_for([&] { return t.work->ghosts_of(t.path, t.entry).contains(QStringLiteral("FUN_00101190")); }, 8000));
  CHECK(t.mock.requests().size() == asked);
}

TEST_CASE("Suggested names by their commands: one dropped, the rest taken as one change" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Suggested t(projects);
  if (t.decompiler() == nullptr) t.press("view.panel.decompiler");
  REQUIRE(wait_for([&] { return t.decompiler() != nullptr && t.decompiler()->result() != nullptr; }));
  ui::DecompilerTab* tab = t.decompiler();
  t.window->editor().show_tab(tab);
  t.suggest();
  REQUIRE(wait_for([&] { return hinted(tab->view(), "greet") >= 0; }));
  tab->view()->setFocus();
  // Off a suggested name there's nothing to take.
  REQUIRE(onto(tab->view(), "return"));
  t.press("ai.ghost.take");
  CHECK(t.named() == "FUN_00101190");
  REQUIRE(onto(tab->view(), "param_1"));
  // Its menu leads with them.
  bool led = false;
  QStringList offered;
  QTimer::singleShot(200, [&] {
    auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
    if (menu == nullptr) return;
    for (const QAction* a : menu->actions()) {
      if (!a->text().isEmpty()) offered << a->text();  // past the row of icons
    }
    led = !offered.isEmpty() && offered.front() == QStringLiteral("Take Suggested Name “count”");
    menu->close();
  });
  QContextMenuEvent asked(QContextMenuEvent::Mouse, tab->view()->cursor_point(), tab->view()->viewport()->mapToGlobal(tab->view()->cursor_point()));
  QApplication::sendEvent(tab->view()->viewport(), &asked);
  CAPTURE(offered.join(QStringLiteral(" | ")).toStdString());
  CHECK(led);
  REQUIRE(onto(tab->view(), "param_1"));
  QTest::keyClick(tab->view(), Qt::Key_Backtab, Qt::ShiftModifier);
  CHECK_FALSE(t.work->ghosts_of(t.path, t.entry).contains(QStringLiteral("param_1")));
  CHECK(t.first_param() == "param_1");
  const QString before = t.document->undo_name();
  t.press("ai.ghost.take_all");
  CHECK(wait_for([&] { return t.named() == "greet"; }, 3000));
  CHECK(t.first_param() == "param_1");
  CHECK(t.work->ghosts_of(t.path, t.entry).empty());
  CHECK(said(*t.window).contains(QStringLiteral("Took ")));
  // One step back undoes them all.
  CHECK(press_toast(t.window, QStringLiteral("Undo")));
  CHECK(wait_for([&] { return t.named() == "FUN_00101190"; }, 3000));
  CHECK(t.document->undo_name() == before);
}

TEST_CASE("Suggested names in the listing: Tab takes the name clicked, not its field's first; a click on a suggestion takes it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Suggested t(projects);
  t.window->editor().show_tab(t.tab);
  ui::ListingView* view = t.tab->view();
  view->go_to(t.entry);
  t.suggest();
  REQUIRE(wait_for([&] { return view->title_text(t.entry).contains(QStringLiteral("param_1 → count")); }));
  CHECK(view->title_text(t.entry).startsWith(QStringLiteral("FUN_00101190 → greet")));
  view->setFocus();
  const auto title = [&] {
    // The row with both suggestions: the function's, then the parameter's.
    std::map<int, std::vector<std::pair<QPoint, QPoint>>> rows;
    for (const auto& spot : hands(view->viewport(), view->viewport()->height())) rows[spot.first.y()].push_back(spot);
    for (const auto& [y, spots] : rows) {
      if (spots.size() >= 2) return spots;
    }
    return std::vector<std::pair<QPoint, QPoint>>{};
  };
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) t.tab->grab().save(QString::fromLocal8Bit(shots) + "/suggested-names-title.png");
  const auto spots = title();
  REQUIRE(spots.size() >= 2);
  const double cell = view->fontMetrics().averageCharWidth();
  const QPoint on_name(spots[1].first.x() - static_cast<int>(3 * cell), (spots[1].first.y() + spots[1].second.y()) / 2);
  QTest::mouseClick(view->viewport(), Qt::LeftButton, Qt::NoModifier, on_name);
  QCoreApplication::processEvents();
  REQUIRE(view->token_at_cursor() == QStringLiteral("param_1"));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 200);
    t.tab->grab().save(QString::fromLocal8Bit(shots) + "/suggested-names-listing.png");
  }
  QTest::keyClick(view, Qt::Key_Tab);
  CHECK(wait_for([&] { return t.first_param() == "count"; }, 3000));
  CHECK(t.named() == "FUN_00101190");
  REQUIRE(wait_for([&] { return !view->title_text(t.entry).contains(QStringLiteral("→ count")); }));
  const auto left = hands(view->viewport(), view->viewport()->height());
  REQUIRE_FALSE(left.empty());
  const auto at = std::ranges::min_element(left, {}, [&](const auto& s) { return std::abs(s.first.y() - on_name.y()); });
  QTest::mouseClick(view->viewport(), Qt::LeftButton, Qt::NoModifier, (at->first + at->second) / 2);
  CHECK(wait_for([&] { return t.named() == "greet"; }, 3000));
}
