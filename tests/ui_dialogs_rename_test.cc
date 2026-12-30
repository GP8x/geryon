// Renaming where the name is drawn: in the decompiler, the listing and the Project tree. Enter
// applies as one step of undo, Escape and a click away leave the name as it was, and a name that
// won't do keeps the field open with why under it.
#include <doctest/doctest.h>

#include <QAction>
#include <QApplication>
#include <QLineEdit>
#include <QRegularExpression>
#include <QSplitter>
#include <QTest>
#include <QTreeView>

#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <string>

#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/edit_box.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/in_place_edit.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_panel.hh"
#include "geryon/ui/project_session.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::contains;
using test::shown;
using test::wait_until;

namespace {

/// The corpus's project `stem` copied into `d` and open in the window, which is shown and active;
/// false without the corpus.
bool open_corpus_project(Gui& gui, TempDir& d, const std::string& stem) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  if (!std::filesystem::exists(projects / (stem + ".gpr"))) return false;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  REQUIRE(gui.window->open_project(d.path() / (stem + ".gpr")));
  gui.window->show();
  gui.window->activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(gui.window.get()));
  return true;
}

/// Opens a program of the open project, and gives its listing once it's loaded.
ui::ListingView* open_listing(Gui& gui, const QString& program) {
  gui.window->open_program(program);
  REQUIRE(wait_until([&] {
    return gui.window->has_program(program) && gui.window->current_view() != nullptr && gui.window->current_document() != nullptr &&
           gui.window->current_document()->loaded();
  }));
  return gui.window->current_view();
}

const program::Function* function_named(const listing::ListingModel& model, const std::string& name) {
  for (const program::Function& f : model.functions().all()) {
    if (!f.external && f.symbol != nullptr && model.symbols().name(*f.symbol) == name) return &f;
  }
  return nullptr;
}

bool has_label(const listing::ListingModel& model, program::Address at, const std::string& name) {
  return std::ranges::any_of(model.symbols_at(at), [&](const listing::ListingModel::StoredSymbol& s) { return s.name == name; });
}

/// Gives `dock` about `width` pixels of the window's width, from its neighbors beside it.
void set_width(ads::CDockWidget* dock, int width) {
  for (QWidget* w = dock->dockAreaWidget(); w != nullptr && w->parentWidget() != nullptr; w = w->parentWidget()) {
    auto* split = qobject_cast<QSplitter*>(w->parentWidget());
    if (split == nullptr || split->orientation() != Qt::Horizontal || split->count() < 2) continue;
    QList<int> sizes = split->sizes();
    const int at = split->indexOf(w);
    int total = 0;
    for (const int size : sizes) total += size;
    const int rest = std::max(0, total - width) / static_cast<int>(sizes.size() - 1);
    for (int i = 0; i < sizes.size(); ++i) sizes[i] = i == at ? width : rest;
    split->setSizes(sizes);
    return;
  }
}

/// Whether the strip stays off the field's line: under it, or over it.
bool clear_of_field(const ui::InPlaceEdit* field) {
  const QWidget* strip = field->strip();
  if (strip == nullptr || !strip->isVisible()) return false;
  QWidget* frame = strip->parentWidget();
  const QRect a(field->mapTo(frame, QPoint(0, 0)), field->size());
  const QRect b = strip->geometry();
  return !a.intersects(b);
}

}  // namespace

TEST_CASE("A local renamed where the decompiler shows it: Escape and a click away keep it, a bad name waits, Enter applies and one undo takes it back" *
          doctest::timeout(300)) {
  const std::string stem = "programs-x86_64-linux-gnu-0c95ea1a";
  if (!test::real_ghidra()) return;
  // The window's layout is its own: not one another test left in the state directory.
  TempDir state_dir;
  const test::ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  TempDir d;
  if (!open_corpus_project(gui, d, stem)) return;
  ui::MainWindow& window = *gui.window;
  ui::ListingView* view = open_listing(gui, QString::fromStdString("/" + stem + "/O0g/tail_calls"));
  REQUIRE(view != nullptr);
  const std::shared_ptr<ui::ProgramDocument> doc = window.current_document();
  ui::DecompilerTab* decompiler = nullptr;
  for (ui::EditorTab* page : window.editor().all_tabs()) {
    if (auto* found = qobject_cast<ui::DecompilerTab*>(page)) decompiler = found;
  }
  REQUIRE(decompiler != nullptr);
  ui::DecompilerView* c = decompiler->view();
  QWidget* host = c->viewport();
  const program::Function* main_function = function_named(view->model(), "main");
  REQUIRE(main_function != nullptr);
  view->go_to(main_function->entry);
  // A local of the decompiler's own making, the cursor on it, once main's C is in (the title
  // can name it while the C before it still shows).
  const QRegularExpression made(QStringLiteral("\\b[iu]Var\\d+\\b"));
  REQUIRE(wait_until([&] {
    return decompiler->title().contains(QStringLiteral("main")) && c->text().contains(QStringLiteral(" main(")) && c->text().contains(made);
  }));
  const QRegularExpressionMatch match = made.match(c->text());
  REQUIRE(match.hasMatch());
  const QString name = match.captured(0);
  const QRegularExpression whole(QStringLiteral("\\b") + name + QStringLiteral("\\b"));
  // The cursor on the local, drawn in view, in the C the commands act on, and no decompile in
  // flight to lay it out again: what L needs to edit it where it is.
  const auto onto_local = [&] {
    REQUIRE(wait_until(
        [&] {
          if (decompiler->working()) return false;
          c->setFocus();
          c->set_find(name, true, false);
          c->find_next(true, true);
          return c->cursor_token() != nullptr && c->cursor_token()->kind == decomp::CToken::Kind::Variable && c->cursor_name_place().has_value() &&
                 window.editor().current_page() == decompiler;
        },
        30000));
  };
  const auto open_field = [&]() -> ui::InPlaceEdit* {
    onto_local();
    QTest::keyClick(host, Qt::Key_L);
    ui::InPlaceEdit* field = ui::InPlaceEdit::over(host);
    REQUIRE(field != nullptr);
    return field;
  };

  // Over the name, on its baseline, with what the rename reaches under it.
  ui::InPlaceEdit* field = open_field();
  CHECK(field->text() == name);
  CHECK(QApplication::focusWidget() == field);
  const std::optional<ui::InPlace> place = c->cursor_name_place();
  REQUIRE(place.has_value());
  CHECK(field->geometry().left() < place->box.left());
  CHECK(field->geometry().right() >= place->box.right());
  CHECK(field->y() + 2 + field->fontMetrics().ascent() == place->baseline);
  CHECK(field->message().startsWith(QStringLiteral("Renames ")));
  CHECK(field->message().contains(QStringLiteral(" in main")));
  CHECK_FALSE(field->refused());
  CHECK(clear_of_field(field));

  // Escape: closed, the name as it was, the focus back on the code.
  QTest::keyClicks(field, "left_alone");
  QTest::keyClick(field, Qt::Key_Escape);
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  CHECK(QApplication::focusWidget() == c);
  CHECK(c->text().contains(whole));
  CHECK_FALSE(c->text().contains(QStringLiteral("left_alone")));

  // A click elsewhere in the code: the same.
  field = open_field();
  QTest::keyClicks(field, "clicked_away");
  QTest::mouseClick(host, Qt::LeftButton, Qt::NoModifier, QPoint(host->width() / 2, host->height() - 4));
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  CHECK_FALSE(c->text().contains(QStringLiteral("clicked_away")));

  // A name that won't do says why, in the error's tone, and Enter waits.
  field = open_field();
  QTest::keyClicks(field, "9lives");
  CHECK(field->refused());
  CHECK(field->message().contains(QStringLiteral("digit")));
  QTest::keyClick(field, Qt::Key_Return);
  CHECK(ui::InPlaceEdit::over(host) == field);
  field->selectAll();
  QTest::keyClicks(field, "two words");
  CHECK(field->refused());
  CHECK(field->message().contains(QStringLiteral("spaces")));
  field->clear();
  CHECK(field->refused());
  CHECK(field->message().contains(QStringLiteral("empty")));
  QTest::keyClick(field, Qt::Key_Return);
  CHECK(ui::InPlaceEdit::over(host) == field);

  // A good one: the field grows with it, and Enter renames every use as one step of undo.
  const int narrow = field->width();
  QTest::keyClicks(field, "count_of_records_seen_so_far");
  CHECK_FALSE(field->refused());
  CHECK(field->width() > narrow);
  QTest::keyClick(field, Qt::Key_Return);
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  REQUIRE(wait_until([&] { return c->text().contains(QStringLiteral("count_of_records_seen_so_far")); }));
  CHECK_FALSE(c->text().contains(whole));
  CHECK(doc->undo_name() == QStringLiteral("Rename Variable"));
  window.commands().action(QStringLiteral("edit.undo"))->trigger();
  REQUIRE(wait_until([&] { return c->text().contains(whole); }));
  CHECK_FALSE(c->text().contains(QStringLiteral("count_of_records_seen_so_far")));
}

TEST_CASE("A label renamed where the listing shows it: Escape, a click away and a name taken leave it, Enter renames; a function's name on its title too" *
          doctest::timeout(300)) {
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  // The window's layout is its own: not one another test left in the state directory.
  TempDir state_dir;
  const test::ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  TempDir d;
  if (!open_corpus_project(gui, d, stem)) return;
  ui::ListingView* view = open_listing(gui, QString::fromStdString("/" + stem + "/O2g/hello"));
  REQUIRE(view != nullptr);
  QWidget* host = view->viewport();
  listing::ListingModel& model = view->model();
  const std::shared_ptr<ui::ProgramDocument> doc = gui.window->current_document();
  const program::Function* main_function = function_named(model, "main");
  REQUIRE(main_function != nullptr);
  const program::Address entry = main_function->entry;
  program::Address inside = model.unit_end(entry);
  ++inside.offset;
  // Two labels on an instruction: the one renamed, and one whose name it can't take.
  REQUIRE(doc->edit(QStringLiteral("Add Label"), [&](edit::Editor& e) -> Result<void> {
    for (const char* label : {"first_name", "taken_name"}) {
      auto made = e.create_label(inside, label, 0, e.user_source());
      if (!made) return std::unexpected(made.error());
    }
    return {};
  }));
  QAction* label_action = gui.window->commands().action(QStringLiteral("edit.label"));
  REQUIRE(label_action != nullptr);
  const auto on_listing = [&] { return qobject_cast<ui::ProgramTab*>(gui.window->editor().current_page()) != nullptr && label_action->isEnabled(); };
  // The cursor on the label's row, on the label, drawn in view, in the listing the commands act
  // on: what L needs to edit it where it is.
  const auto onto_label = [&] {
    REQUIRE(wait_until(
        [&] {
          view->go_to(inside);
          view->setFocus();
          for (int up = 0; up < 6 && view->cursor_text() != QStringLiteral("first_name"); ++up) {
            QTest::keyClick(view, Qt::Key_Up);
            for (int k = 0; k < 8; ++k) QTest::keyClick(view, Qt::Key_Left);
            for (int k = 0; k < 8 && view->cursor_text() != QStringLiteral("first_name"); ++k) QTest::keyClick(view, Qt::Key_Right);
          }
          return view->cursor_text() == QStringLiteral("first_name") && view->cursor_name_place(QStringLiteral("first_name")).has_value() && on_listing();
        },
        30000));
  };
  const auto boxed = [&] {
    return std::ranges::any_of(host->findChildren<ui::EditBox*>(), [](const ui::EditBox* b) { return b->isVisible(); });
  };
  const auto open_field = [&]() -> ui::InPlaceEdit* {
    onto_label();
    label_action->trigger();
    ui::InPlaceEdit* field = ui::InPlaceEdit::over(host);
    INFO("the edit box opened instead: " << boxed());
    REQUIRE(field != nullptr);
    return field;
  };

  ui::InPlaceEdit* field = open_field();
  CHECK(field->text() == QStringLiteral("first_name"));
  CHECK(field->message().contains(QStringLiteral("first_name")));
  CHECK_FALSE(field->refused());
  CHECK(clear_of_field(field));
  const std::optional<ui::InPlace> place = view->cursor_name_place(QStringLiteral("first_name"));
  REQUIRE(place.has_value());
  CHECK(field->geometry().contains(place->box.topLeft()));

  // Escape, and a click away, leave it as it was.
  QTest::keyClicks(field, "escaped");
  QTest::keyClick(field, Qt::Key_Escape);
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  CHECK(QApplication::focusWidget() == view);
  field = open_field();
  QTest::keyClicks(field, "clicked_away");
  QTest::mouseClick(host, Qt::LeftButton, Qt::NoModifier, QPoint(host->width() / 2, host->height() - 4));
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  CHECK(has_label(model, inside, "first_name"));
  CHECK_FALSE(has_label(model, inside, "escaped"));
  CHECK_FALSE(has_label(model, inside, "clicked_away"));

  // A name the address has already, or one with a space, is refused where it's typed.
  field = open_field();
  QTest::keyClicks(field, "taken_name");
  CHECK(field->refused());
  CHECK(field->message().contains(QStringLiteral("already")));
  QTest::keyClick(field, Qt::Key_Return);
  CHECK(ui::InPlaceEdit::over(host) == field);
  field->selectAll();
  QTest::keyClicks(field, "two words");
  CHECK(field->refused());

  // Enter renames it, as one step of undo.
  field->selectAll();
  QTest::keyClicks(field, "second_name");
  CHECK_FALSE(field->refused());
  QTest::keyClick(field, Qt::Key_Return);
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  CHECK(has_label(model, inside, "second_name"));
  CHECK_FALSE(has_label(model, inside, "first_name"));
  CHECK(doc->undo_name() == QStringLiteral("Edit Label"));

  // The function's name on its title row, with what refers to it.
  REQUIRE(wait_until(
      [&] {
        view->go_to(entry);
        view->setFocus();
        for (int up = 0; up < 8 && !view->cursor_on_title(); ++up) QTest::keyClick(view, Qt::Key_Up);
        return view->cursor_on_title() && view->cursor_name_place(QStringLiteral("main")).has_value() && on_listing();
      },
      30000));
  label_action->trigger();
  field = ui::InPlaceEdit::over(host);
  REQUIRE(field != nullptr);
  CHECK(field->text() == QStringLiteral("main"));
  CHECK(field->message().contains(QStringLiteral("main")));
  CHECK(field->message().contains(QStringLiteral("refer")));
  QTest::keyClick(field, Qt::Key_Escape);
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  CHECK(function_named(model, "main") != nullptr);

  // On the instruction's own row, below its labels: the label renamed there is the address's
  // primary one, and the field opens over it on its row above the cursor's.
  view->go_to(inside);
  view->setFocus();
  REQUIRE(view->cursor_address() == inside);
  REQUIRE(view->cursor_field_name() != QStringLiteral("Label"));
  REQUIRE_FALSE(view->cursor_on_title());
  QString primary;
  for (const listing::ListingModel::StoredSymbol& s : model.symbols_at(inside)) {
    if (s.primary) primary = QString::fromStdString(s.name);
  }
  REQUIRE((primary == QStringLiteral("second_name") || primary == QStringLiteral("taken_name")));
  label_action->trigger();
  field = ui::InPlaceEdit::over(host);
  {
    INFO("the edit box opened instead: " << boxed());
    REQUIRE(field != nullptr);
  }
  CHECK_FALSE(boxed());
  CHECK(field->text() == primary);
  const std::optional<ui::InPlace> above = view->cursor_name_place(primary);
  REQUIRE(above.has_value());
  CHECK(field->geometry().contains(above->box.topLeft()));
  CHECK(above->box.bottom() < view->cursor_point().y() - static_cast<int>(view->row_height()));
  QTest::keyClick(field, Qt::Key_Escape);
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  CHECK(has_label(model, inside, "second_name"));
  CHECK(has_label(model, inside, "taken_name"));

  // An address with no name to edit: the edit box, to add one.
  program::Address bare = model.unit_end(inside);
  ++bare.offset;
  for (int step = 0; step < 64 && !model.symbols_at(bare).empty(); ++step) {
    bare = model.unit_end(bare);
    ++bare.offset;
  }
  REQUIRE(model.symbols_at(bare).empty());
  view->go_to(bare);
  view->setFocus();
  label_action->trigger();
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  ui::EditBox* box = nullptr;
  for (ui::EditBox* b : host->findChildren<ui::EditBox*>()) {
    if (b->isVisible()) box = b;
  }
  REQUIRE(box != nullptr);
  box->cancel();
  CHECK(model.symbols_at(bare).empty());
}

TEST_CASE("A program renamed where the Project tree lists it; a click away keeps its name, and a name taken waits" * doctest::timeout(300)) {
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  // The window's layout is its own: not one another test left in the state directory.
  TempDir state_dir;
  const test::ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  TempDir d;
  if (!open_corpus_project(gui, d, stem)) return;
  gui.window->resize(1512, 911);
  ads::CDockWidget* dock = gui.window->dock_manager()->findDockWidget(QStringLiteral("project"));
  REQUIRE(dock != nullptr);
  if (dock->isClosed()) dock->toggleView(true);
  dock->setAsCurrentTab();
  ui::ProjectPanel& panel = gui.window->project_panel();
  QTreeView* tree = panel.tree();
  REQUIRE(wait_until([&] { return tree->isVisible(); }, 10000));
  QWidget* host = tree->viewport();
  const std::string folder = "/" + stem + "/O2g";
  const std::string program = folder + "/hello";
  REQUIRE(contains(shown(tree), program));
  // Another file beside it, whose name it can't take.
  std::string sibling;
  for (const std::string& p : shown(tree)) {
    if (p != program && p.starts_with(folder + "/") && p.find('/', folder.size() + 1) == std::string::npos) sibling = p.substr(folder.size() + 1);
  }
  // A name the tree can't show, nested past its edge: Rename asks in a prompt instead.
  const int indentation = tree->indentation();
  tree->setIndentation(host->width());
  {
    const auto met = test::answer_modals({test::press(Qt::Key_Escape)});
    panel.select_path(program);
    panel.rename_current();
    CHECK(ui::InPlaceEdit::over(host) == nullptr);
    CHECK(met->titles == QStringList{QStringLiteral("Rename hello?")});
    CHECK(contains(shown(tree), program));
  }
  tree->setIndentation(indentation);
  // Wide enough, and the name becomes the field.
  set_width(dock, 480);
  REQUIRE(wait_until([&] { return host->width() >= 300; }, 10000));
  const auto open_field = [&]() -> ui::InPlaceEdit* {
    panel.select_path(program);
    REQUIRE(panel.current_path() == program);
    panel.rename_current();
    ui::InPlaceEdit* field = ui::InPlaceEdit::over(host);
    REQUIRE(field != nullptr);
    return field;
  };

  // The item's name becomes the field, saying what the rename changes.
  ui::InPlaceEdit* field = open_field();
  CHECK(field->text() == QStringLiteral("hello"));
  CHECK(field->message().contains(QStringLiteral("program")));
  CHECK(field->geometry().intersects(tree->visualRect(tree->currentIndex())));
  CHECK(clear_of_field(field));

  // A click away: closed, the name kept.
  QTest::keyClicks(field, "hello_clicked_away");
  QTest::mouseClick(host, Qt::LeftButton, Qt::NoModifier, QPoint(host->width() / 2, host->height() - 4));
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  CHECK(contains(shown(tree), program));
  CHECK_FALSE(contains(shown(tree), folder + "/hello_clicked_away"));

  // A name that won't do, or one taken beside it, keeps the field and says why.
  field = open_field();
  QTest::keyClicks(field, "bad/name");
  CHECK(field->refused());
  QTest::keyClick(field, Qt::Key_Return);
  CHECK(ui::InPlaceEdit::over(host) == field);
  if (!sibling.empty()) {
    field->selectAll();
    QTest::keyClicks(field, sibling.c_str());
    CHECK(field->refused());
    CHECK(field->message().contains(QStringLiteral("already")));
  }

  // Enter renames it, and it stays selected.
  field->selectAll();
  QTest::keyClicks(field, "hello_renamed");
  CHECK_FALSE(field->refused());
  QTest::keyClick(field, Qt::Key_Return);
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
  CHECK(contains(shown(tree), folder + "/hello_renamed"));
  CHECK_FALSE(contains(shown(tree), program));
  CHECK(panel.current_path() == folder + "/hello_renamed");

  // A folder says what it holds.
  panel.select_path(folder);
  panel.rename_current();
  field = ui::InPlaceEdit::over(host);
  REQUIRE(field != nullptr);
  CHECK(field->text() == QStringLiteral("O2g"));
  CHECK(field->message().contains(QStringLiteral(" in it")));
  QTest::keyClick(field, Qt::Key_Escape);
  CHECK(ui::InPlaceEdit::over(host) == nullptr);
}
