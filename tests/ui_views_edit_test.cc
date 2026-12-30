// The small boxes edits open in: what's typed isn't lost, the box stays by its line and in its
// view, and says what it's about.
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QTabBar>

#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/edit_box.hh"
#include "geryon/ui/program_document.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

struct Boxes : Talk {
  ui::ListingView* view = nullptr;
  program::Address entry;

  explicit Boxes(const std::filesystem::path& projects) : Talk(projects) {
    window->commands().action(QStringLiteral("assistant.toggle"))->trigger();
    view = tab->view();
    entry = *view->model().find("corpus_main");
    view->go_to(entry);
    view->setFocus();
    QCoreApplication::processEvents();
  }
  [[nodiscard]] ui::EditBox* box() const {
    for (auto* b : window->findChildren<ui::EditBox*>()) {
      if (b->isVisible()) return b;
    }
    return nullptr;
  }
  void run(const char* command) const {
    window->commands().action(QLatin1String(command))->trigger();
    QCoreApplication::processEvents();
  }
  [[nodiscard]] QString title() const { return box() != nullptr ? box()->findChild<QLabel*>(QStringLiteral("EditBoxTitle"))->accessibleName() : QString(); }
  [[nodiscard]] QString hint() const { return box() != nullptr ? box()->findChild<QWidget*>(QStringLiteral("EditBoxHint"))->accessibleName() : QString(); }
};

}  // namespace

TEST_CASE("A comment half written stays when you look elsewhere; untouched, its box goes; its keys are said and its buttons work" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Boxes t(projects);
  t.run("edit.comment");
  REQUIRE(t.box() != nullptr);
  CHECK(t.hint().contains(QStringLiteral("Shift+Enter new line")));
  // Short, to stay on one line beside the buttons: Escape is said by Cancel.
  CHECK_FALSE(t.hint().contains(QStringLiteral("Esc")));
  CHECK(t.box()->findChild<QPushButton*>(QStringLiteral("EditBoxCancel"))->toolTip().contains(QStringLiteral("Esc")));
  // Nothing typed: a click in the view closes it, as ever.
  t.view->setFocus(Qt::MouseFocusReason);
  QCoreApplication::processEvents();
  CHECK(t.box() == nullptr);
  t.run("edit.comment");
  REQUIRE(t.box() != nullptr);
  auto* text = t.box()->findChild<QPlainTextEdit*>();
  REQUIRE(text != nullptr);
  QTest::keyClicks(text, QStringLiteral("Reads the size"));
  t.view->setFocus(Qt::MouseFocusReason);
  QCoreApplication::processEvents();
  REQUIRE(t.box() != nullptr);  // what was typed is there still
  CHECK(t.box()->findChild<QPlainTextEdit*>()->toPlainText() == QStringLiteral("Reads the size"));
  // Typed under another kind's tab and looked away from: that counts too.
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) t.tab->grab().save(QString::fromLocal8Bit(shots) + "/comment-box.png");
  t.box()->findChild<QTabBar*>()->setCurrentIndex(3);
  t.view->setFocus(Qt::MouseFocusReason);
  QCoreApplication::processEvents();
  REQUIRE(t.box() != nullptr);
  auto* act = t.box()->findChild<QPushButton*>(QStringLiteral("EditBoxAct"));
  REQUIRE(act != nullptr);
  CHECK(act->text() == QStringLiteral("Comment"));
  act->click();
  QCoreApplication::processEvents();
  CHECK(t.box() == nullptr);
  bool kept = false;
  for (int kind = 0; kind < 5; ++kind) kept = kept || t.view->model().comment_at(t.entry, kind).value_or("") == "Reads the size";
  CHECK(kept);
  // Cancel drops it, as Escape does.
  t.run("edit.comment");
  REQUIRE(t.box() != nullptr);
  QTest::keyClicks(t.box()->findChild<QPlainTextEdit*>(), QStringLiteral(" and more"));
  t.box()->findChild<QPushButton*>(QStringLiteral("EditBoxCancel"))->click();
  QCoreApplication::processEvents();
  CHECK(t.box() == nullptr);
}

TEST_CASE("An edit's box fits a narrow view and goes along as the view scrolls, never out of it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Boxes t(projects);
  t.run("edit.comment");
  REQUIRE(t.box() != nullptr);
  const QWidget* over = t.box()->parentWidget();
  const int y = t.box()->y();
  const QPoint before = t.view->cursor_place();
  t.view->scroll_by(9);  // past where a box this tall is held by the view's foot
  t.view->viewport()->repaint();
  wait_for([] { return false; }, 200);
  CAPTURE(before.y());
  CAPTURE(t.view->cursor_place().y());
  CAPTURE(y);
  CAPTURE(t.box()->y());
  CAPTURE(t.box()->height());
  CAPTURE(over->height());
  CHECK(wait_for([&] { return t.box() != nullptr && t.box()->y() < y; }, 3000));  // up with its line
  t.view->scroll_by(400);
  t.view->viewport()->repaint();
  wait_for([] { return false; }, 200);
  REQUIRE(t.box() != nullptr);
  CHECK(over->rect().contains(t.box()->geometry()));
  QTest::keyClick(t.box()->findChild<QPlainTextEdit*>(), Qt::Key_Escape);
  QCoreApplication::processEvents();
  // A view 300 px wide: the box is narrower than it was made to be, and all of it shows.
  QWidget narrow;
  narrow.resize(300, 400);
  narrow.show();
  auto* box = new ui::EditBox(&narrow, {QStringLiteral("Comment at %1"), {QStringLiteral("00401000")}}, QStringLiteral("Comment"));
  box->add_text(QStringLiteral("some words"));
  box->open_at(QPoint(120, 40));
  QCoreApplication::processEvents();
  CHECK(narrow.rect().contains(box->geometry()));
  box->cancel();
}

TEST_CASE("A type's box says what it's the type of, finds a type by any part of its name, and says as you type when it isn't one" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Boxes t(projects);
  // The C's parameter `n`: its type's box names it.
  ui::DecompilerTab* decompiler = nullptr;
  for (ui::EditorTab* there : t.window->editor().all_tabs()) {
    if (auto* d = qobject_cast<ui::DecompilerTab*>(there)) decompiler = d;
  }
  REQUIRE(decompiler != nullptr);
  ui::DecompilerView* c = decompiler->view();
  REQUIRE(wait_for([&] { return c->text().contains(QStringLiteral("int n")); }));
  t.window->editor().show_tab(decompiler);
  c->setFocus();
  bool on = false;
  for (int y = 4; y < 80 && !on; y += 6) {
    for (int x = 30; x < c->viewport()->width() && !on; x += 4) {
      c->place_cursor(c->viewport()->mapToGlobal(QPoint(x, y)));
      on = c->cursor_token() != nullptr && c->cursor_token()->text == "n" && c->cursor_token()->kind == decomp::CToken::Kind::Variable;
    }
  }
  REQUIRE(on);
  t.run("edit.retype");
  REQUIRE(t.box() != nullptr);
  CHECK(t.title() == QStringLiteral("Type of n"));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) decompiler->grab().save(QString::fromLocal8Bit(shots) + "/type-box.png");
  auto* field = t.box()->findChild<QLineEdit*>();
  REQUIRE(field != nullptr);
  CHECK(ui::Completions::of(field) != nullptr);
  field->setText(QStringLiteral("no_such_type_here"));
  auto* why = t.box()->findChild<QLabel*>(QStringLiteral("EditBoxError"));
  CHECK(wait_for([&] { return why->isVisibleTo(t.box()); }, 3000));
  CHECK(why->text() == QStringLiteral("“no_such_type_here” isn't a type this program knows"));
  field->setText(QStringLiteral("int"));
  CHECK(wait_for([&] { return !why->isVisibleTo(t.box()); }, 3000));
  QTest::keyClick(field, Qt::Key_Escape);
}
