// Menus, and what drops down from a field or a combo box: one card, one row.

#include <doctest/doctest.h>

#include <QAction>
#include <QComboBox>
#include <QGuiApplication>
#include <QLineEdit>
#include <QListView>
#include <QMenu>
#include <QMenuBar>
#include <QScreen>
#include <QSignalSpy>
#include <QTest>
#include <QWidgetAction>

#include <functional>
#include <optional>
#include <set>

#include "geryon/decomp/markup.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui_core/keymap.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "fuzz/trial_program.hh"
#include "minimal_elf.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;

namespace {

/// Every menu under `menu`, filled as it would be when it opens.
void walk(QMenu* menu, const std::function<void(QMenu*)>& visit) {
  Q_EMIT menu->aboutToShow();
  visit(menu);
  for (QAction* a : menu->actions()) {
    if (a->menu() != nullptr) walk(a->menu(), visit);
  }
}

QMenu* bar_menu(const Gui& gui, const QString& title) {
  auto* bar = gui.window->findChild<QMenuBar*>();
  REQUIRE(bar != nullptr);
  for (QAction* top : bar->actions()) {
    if (top->text().remove(QLatin1Char('&')) == title) return top->menu();
  }
  return nullptr;
}

/// The card a menu draws, on the screen: its window without the shadow's room.
QRect card_of(const QMenu& menu) {
  const int inset = ui::drop_card_inset();
  return menu.geometry().marginsRemoved(menu.contentsMargins()).adjusted(-inset, -inset, inset, inset);
}

}  // namespace

TEST_CASE("the menu bar's menus: one kind of menu, and in each row's column at most one mark, a tick or an icon") {
  Gui gui;
  auto* bar = gui.window->findChild<QMenuBar*>();
  REQUIRE(bar != nullptr);
  int rows = 0, ticks = 0;
  for (QAction* top : bar->actions()) {
    REQUIRE(top->menu() != nullptr);
    walk(top->menu(), [&](QMenu* menu) {
      CAPTURE(menu->title().toStdString());
      CHECK(qobject_cast<ui::ItemMenu*>(menu) != nullptr);
      for (const QAction* a : menu->actions()) {
        if (a->isSeparator() || qobject_cast<const QWidgetAction*>(a) != nullptr) continue;
        const ui::DropRow row = ui::menu_row(*menu, *a);
        CAPTURE(row.text.toStdString());
        ++rows;
        if (row.tick) ++ticks;
        CHECK_FALSE((a->isCheckable() && !row.icon.isNull()));
        CHECK(row.column);
      }
    });
  }
  CHECK(rows > 100);
  CHECK(ticks > 0);
}

TEST_CASE("View, Panels: a panel that's open has a tick, and one that's closed none") {
  Gui gui;
  gui.window->show();
  QMenu* view = bar_menu(gui, QStringLiteral("View"));
  REQUIRE(view != nullptr);
  Q_EMIT view->aboutToShow();
  QMenu* panels = nullptr;
  for (QAction* a : view->actions()) {
    if (a->menu() != nullptr && a->text().remove(QLatin1Char('&')) == QStringLiteral("Panels")) panels = a->menu();
  }
  REQUIRE(panels != nullptr);
  panels->popup(QPoint(200, 100));
  REQUIRE(QTest::qWaitForWindowExposed(panels));
  const QImage drawn = panels->grab().toImage();
  const qreal scale = drawn.devicePixelRatio();
  // The marks' column of a row: where the tick is.
  const auto mark = [&](const QAction* a) {
    const QRect at = panels->actionGeometry(const_cast<QAction*>(a));
    return drawn.copy(QRect((QPointF(at.topLeft()) * scale).toPoint(), QSize(static_cast<int>(26 * scale), static_cast<int>(at.height() * scale))));
  };
  std::optional<QImage> on, off;
  for (const QAction* a : panels->actions()) {
    if (!a->isCheckable() || a == panels->activeAction()) continue;
    (a->isChecked() ? on : off) = mark(a);
  }
  REQUIRE(on);
  REQUIRE(off);
  CHECK(*on != *off);
  panels->hide();
}

TEST_CASE("a menu with more rows than the screen has room for stays in one column, and scrolls") {
  Gui gui;
  ui::ItemMenu menu;
  for (int i = 0; i < 200; ++i) menu.addAction(QStringLiteral("Row %1").arg(i));
  menu.popup(QPoint(100, 100));
  REQUIRE(QTest::qWaitForWindowExposed(&menu));
  std::set<int> lefts;
  for (QAction* a : menu.actions()) lefts.insert(menu.actionGeometry(a).left());
  CHECK(lefts.size() == 1);
  CHECK(menu.height() <= menu.screen()->geometry().height());
  // The last row can be reached.
  menu.setActiveAction(menu.actions().back());
  QCoreApplication::processEvents();
  CHECK(menu.rect().contains(menu.actionGeometry(menu.actions().back())));
  menu.hide();
}

TEST_CASE("a submenu opens against its menu, its first row level with the row that opens it") {
  Gui gui;
  ui::ItemMenu menu;
  menu.addAction(QStringLiteral("First"));
  menu.addAction(QStringLiteral("Second"));
  QMenu* sub = menu.addMenu(QStringLiteral("More of them"));
  sub->addAction(QStringLiteral("One"));
  sub->addAction(QStringLiteral("Two"));
  menu.popup(QPoint(120, 120));
  REQUIRE(QTest::qWaitForWindowExposed(&menu));
  CHECK(card_of(menu).topLeft() == QPoint(120, 120));  // the card where it was asked for, not the shadow's room
  menu.setActiveAction(sub->menuAction());
  QTest::keyClick(&menu, Qt::Key_Right);
  REQUIRE(QTest::qWaitFor([&] { return sub->isVisible(); }));
  const QRect outer = card_of(menu), inner = card_of(*sub);
  CAPTURE(outer.right());
  CAPTURE(inner.left());
  CHECK(std::abs(inner.left() - outer.right()) <= 4);
  const int row = menu.mapToGlobal(menu.actionGeometry(sub->menuAction()).topLeft()).y();
  const int first = sub->mapToGlobal(sub->actionGeometry(sub->actions().front()).topLeft()).y();
  CHECK(std::abs(row - first) <= 1);
  sub->hide();
  menu.hide();
}

TEST_CASE("no command's key is a letter the menu bar opens a menu with, in any keymap") {
  Gui gui;
  auto* bar = gui.window->findChild<QMenuBar*>();
  REQUIRE(bar != nullptr);
  std::vector<std::string> ids;
  for (const ui::Keymap* k : gui.window->keymaps().presets()) ids.push_back(k->id());
  REQUIRE(ids.size() >= 3);
  for (const std::string& id : ids) {
    CAPTURE(id);
    REQUIRE(gui.store->set(ui::keys::keymap.name, id, settings::Scope::User));
    gui.window->keymaps().reload();
    std::set<QChar> letters;
    for (const QAction* top : bar->actions()) {
      const QString title = top->text();
      CAPTURE(title.toStdString());
      const qsizetype mark = title.indexOf(QLatin1Char('&'));
      REQUIRE(mark >= 0);
      CHECK(letters.insert(title[mark + 1].toUpper()).second);  // each its own
    }
    for (const QAction* a : gui.window->commands().actions()) {
      for (const QKeySequence& key : a->shortcuts()) {
        if (key.count() != 1 || key[0].keyboardModifiers() != Qt::AltModifier) continue;
        CAPTURE(a->text().toStdString());
        CHECK_FALSE(letters.contains(QChar(static_cast<char16_t>(key[0].key()))));
      }
    }
  }
}

TEST_CASE("a combo box's list is the menus' card: the one chosen ticked, under the field") {
  Gui gui;
  QWidget host;
  host.resize(400, 300);
  QComboBox box(&host);
  box.addItems({QStringLiteral("Slow"), QStringLiteral("Normal"), QStringLiteral("Fast")});
  box.setCurrentIndex(1);
  box.setGeometry(20, 20, 160, 28);
  host.show();
  REQUIRE(QTest::qWaitForWindowExposed(&host));
  box.showPopup();
  QWidget* list = box.view()->window();
  REQUIRE(QTest::qWaitForWindowExposed(list));
  CHECK(qobject_cast<ui::DropRows*>(box.view()->itemDelegate()) != nullptr);
  CHECK(list->testAttribute(Qt::WA_TranslucentBackground));
  const int below = box.mapToGlobal(QPoint(0, box.height())).y();
  CHECK(box.view()->mapToGlobal(QPoint()).y() >= below);
  box.hidePopup();
}

TEST_CASE("a field's completions: the best match first and lit, Enter takes it, a whole name goes on to the form") {
  Gui gui;
  QLineEdit field;
  auto* names = new ui::Completions(&field, {QStringLiteral("breakpoint"), QStringLiteral("int"), QStringLiteral("pointer"), QStringLiteral("point"), QStringLiteral("uint")});
  field.resize(200, 28);
  field.show();
  field.activateWindow();
  field.setFocus();
  REQUIRE(QTest::qWaitForWindowExposed(&field));
  CHECK(ui::Completions::of(&field) == names);
  QSignalSpy entered(&field, &QLineEdit::returnPressed);
  QTest::keyClicks(&field, QStringLiteral("po"));
  REQUIRE(names->list()->isVisible());
  REQUIRE(names->list()->rows().size() == 3);
  CHECK(names->list()->rows()[0].text == QStringLiteral("point"));
  CHECK(names->list()->rows()[1].text == QStringLiteral("pointer"));
  CHECK(names->list()->current() == 0);
  QTest::keyClick(&field, Qt::Key_Return);
  CHECK(field.text() == QStringLiteral("point"));
  CHECK_FALSE(names->list()->isVisible());
  CHECK(entered.empty());  // Enter took the name: it didn't also accept the form
  QTest::keyClick(&field, Qt::Key_Return);
  CHECK(entered.size() == 1);
  // The whole name typed: nothing to take, so one Enter is enough.
  field.clear();
  QTest::keyClicks(&field, QStringLiteral("int"));
  QTest::keyClick(&field, Qt::Key_Return);
  CHECK(field.text() == QStringLiteral("int"));
  CHECK(entered.size() == 2);
  // Down in a field that holds one of the names, in any case: all of them, that one lit.
  field.setText(QStringLiteral("POINTER"));
  QTest::keyClick(&field, Qt::Key_Down);
  REQUIRE(names->list()->isVisible());
  REQUIRE(names->list()->rows().size() == 5);
  REQUIRE(names->list()->current() >= 0);
  CHECK(names->list()->rows()[static_cast<std::size_t>(names->list()->current())].text == QStringLiteral("pointer"));
}

TEST_CASE("suggestions for a field that takes anything: nothing lit until an arrow goes to one") {
  Gui gui;
  QLineEdit field;
  auto* names = new ui::Completions(&field, {QStringLiteral("LEFT"), QStringLiteral("RIGHT")}, ui::Completions::Takes::Anything);
  field.show();
  field.activateWindow();
  field.setFocus();
  REQUIRE(QTest::qWaitForWindowExposed(&field));
  QSignalSpy entered(&field, &QLineEdit::returnPressed);
  QTest::keyClicks(&field, QStringLiteral("LE"));
  REQUIRE(names->list()->isVisible());
  CHECK(names->list()->current() == -1);
  QTest::keyClick(&field, Qt::Key_Return);
  CHECK(field.text() == QStringLiteral("LE"));  // what was typed, not the name it resembles
  CHECK(entered.size() == 1);
}

TEST_CASE("a label nobody wrote is a label too, for its menu") {
  // At 0x30: JMP over ten bytes to a RET.
  std::vector<std::byte> elf = test::minimal_elf_x86_64(0x400000, 0x200);
  const std::vector<unsigned> code = {0xeb, 0x0a, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3};
  for (std::size_t i = 0; i < code.size(); ++i) elf[0x1030 + i] = static_cast<std::byte>(code[i]);
  auto trial = test::TrialProgram::load(std::move(elf), "auto-label", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  listing::ListingModel& model = trial->model();
  const program::Address entry = *model.first();
  const program::Address from{entry.space, entry.offset + 0x30}, to{entry.space, entry.offset + 0x3c};
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    for (const program::Address& a : {from}) {
      if (model.is_instruction(a)) continue;
      if (auto r = e.disassemble(a, model); !r) return std::unexpected(r.error());
    }
    return {};
  }));
  ui::ListingView view(*gui.store, model);
  view.resize(1200, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.reload();
  view.setFocus();
  view.go_to(to);
  // On a row of its own over the code: a click on its words.
  const auto on_label = [&] { return view.cursor_address() == to && view.cursor_field_name() == QStringLiteral("Label"); };
  const int below = view.cursor_place().y();
  for (int y = std::max(4, below - 80); y < below && !on_label(); y += 6) {
    for (int x = 60; x < 900 && !on_label(); x += 12) QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, QPoint(x, y));
  }
  REQUIRE(view.cursor_field_name() == QStringLiteral("Label"));
  CHECK(view.cursor_kind() == ui::ItemKind::Label);
}

TEST_CASE("a string in the C is data, a character a constant") {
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
  decomp::CLine line;
  line.tokens = {token(K::FunctionName, decomp::syntax::kFunction, "printf"), token(K::Syntax, 0, "("), token(K::Variable, decomp::syntax::kConstant, "\"total %d\""),
                 token(K::Syntax, 0, ","), token(K::Variable, decomp::syntax::kConstant, "'A'"), token(K::Syntax, 0, ");")};
  f->lines = {line};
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
  CHECK(on("total") == ui::ItemKind::Data);
  CHECK(view.cursor_string() == QStringLiteral("total %d"));
  CHECK(on("'A'") == ui::ItemKind::Constant);
  CHECK_FALSE(view.cursor_string());
}
