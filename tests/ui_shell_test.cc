// The shell's parts: the components and the gallery that shows them in every theme.

#include <doctest/doctest.h>

#include <QAbstractItemView>
#include <QApplication>
#include <QBoxLayout>
#include <QCheckBox>
#include <QGraphicsEffect>
#include <QVariantAnimation>
#include <QGuiApplication>
#include <QHeaderView>
#include <QStyleOptionHeader>
#include <QMimeData>
#include <QDropEvent>
#include <QClipboard>
#include <QDialog>
#include <QElapsedTimer>
#include <QLineEdit>
#include <QKeyEvent>
#include <QLabel>
#include <QListWidget>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSet>
#include <QSignalSpy>
#include <QTest>
#include <QJsonObject>
#include <QMenuBar>
#include <QStatusBar>
#include <QStandardItemModel>
#include <QTabBar>
#include <QTabWidget>
#include <QTableView>
#include <QTreeView>
#include <QTreeWidget>
#include <QToolBar>
#include <QTimer>
#include <QToolButton>
#include <QToolTip>
#include <QHelpEvent>
#include <QAction>
#include <QMainWindow>
#include <QVBoxLayout>

#include <DockAreaTabBar.h>
#include <DockAreaTitleBar.h>
#include <DockAreaWidget.h>
#include <DockWidget.h>
#include <DockManager.h>
#include <DockWidgetTab.h>

#include <array>
#include <cstdlib>
#include <set>

#include "geryon/edit/editor.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/ai_changes_panel.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/analysis_commands.hh"
#include "geryon/ui/classes_panel.hh"
#include "geryon/ui/project_panel.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/script_output_panel.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/finder_rows.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/go_to.hh"
#include "geryon/base/version.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/help_dialogs.hh"
#include "geryon/ui/wordmark.hh"
#include "geryon/ui/welcome_page.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/overlays_panel.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/sarif_panel.hh"
#include "geryon/ui/search_panel.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/symbol_tree_panel.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/value_preview_panel.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/tasks.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/theme.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "theme/focus.hh"
#include "theme/shadow.hh"
#include "theme/tips.hh"
#include "fuzz/trial_program.hh"
#include "minimal_elf.hh"
#include "ghidra_fixture.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;

namespace {

/// A pixel of a widget as drawn with its children, at a point in its own coordinates.
QColor drawn(QWidget* w, QPoint at) {
  const QImage shot = w->grab().toImage();
  return shot.pixelColor(at * shot.devicePixelRatio());
}

bool near(const QColor& a, const QColor& b, int by = 2) {
  return std::abs(a.red() - b.red()) <= by && std::abs(a.green() - b.green()) <= by && std::abs(a.blue() - b.blue()) <= by;
}

}  // namespace

TEST_CASE("a badge shows its count, and 99+ above 99") {
  CHECK(ui::Badge::label(0) == "0");
  CHECK(ui::Badge::label(7) == "7");
  CHECK(ui::Badge::label(99) == "99");
  CHECK(ui::Badge::label(100) == "99+");
  CHECK(ui::Badge::label(-3) == "0");
}

TEST_CASE("key caps split a sequence into its keys, and chords apart") {
  CHECK(ui::KeyCaps::caps(QKeySequence(QStringLiteral("Ctrl+Shift+P"))) == QStringList{"Ctrl", "Shift", "P"});
  CHECK(ui::KeyCaps::caps(QKeySequence(QStringLiteral("G"))) == QStringList{"G"});
  CHECK(ui::KeyCaps::caps(QKeySequence(QStringLiteral("Ctrl+K, Ctrl+S"))) == QStringList{"Ctrl", "K", "", "Ctrl", "S"});
  CHECK(ui::KeyCaps::caps(QKeySequence(Qt::CTRL | Qt::Key_Plus)) == QStringList{"Ctrl", "+"});
}

TEST_CASE("each kind of item has a mark of its own: a letter, in its color") {
  Gui gui;
  QSet<QString> letters;
  std::set<std::string_view> tokens;
  const auto all = {ui::Kind::Function, ui::Kind::Thunk, ui::Kind::Import, ui::Kind::Label, ui::Kind::Data, ui::Kind::String, ui::Kind::Struct,
                    ui::Kind::Enum, ui::Kind::Type, ui::Kind::Parameter, ui::Kind::Variable, ui::Kind::Namespace, ui::Kind::Command};
  for (const ui::Kind k : all) {
    CHECK(ui::kind_letter(k).size() == 1);
    letters.insert(ui::kind_letter(k));
    tokens.insert(ui::kind_token(k));
  }
  CHECK(letters.size() == static_cast<qsizetype>(all.size()));
  CHECK(tokens.size() == all.size());
  ui::KindMark mark(ui::Kind::Data);
  mark.resize(mark.sizeHint());
  CHECK(mark.sizeHint() == QSize(16, 16));
  const QImage shot = mark.grab().toImage();
  const QColor ink = gui.themes->color("kind.data");
  // The square in the kind's color, faint, and the letter in it.
  CHECK(near(shot.pixelColor(QPointF(2 * shot.devicePixelRatio(), 8 * shot.devicePixelRatio()).toPoint()),
             ui::blend(ink, gui.themes->color("ui.panel"), 0.18), 3));
  bool inked = false;
  for (int y = 0; y < shot.height() && !inked; ++y) {
    for (int x = 0; x < shot.width() && !inked; ++x) inked = near(shot.pixelColor(x, y), ink, 40);
  }
  CHECK(inked);
}

namespace {

/// Whether two icons draw the same shape, whatever their colors.
bool same_shape(const QIcon& a, const QIcon& b) {
  const QImage x = a.pixmap(24, 24).toImage().convertToFormat(QImage::Format_ARGB32);
  const QImage y = b.pixmap(24, 24).toImage().convertToFormat(QImage::Format_ARGB32);
  if (x.size() != y.size()) return false;
  for (int row = 0; row < x.height(); ++row) {
    for (int col = 0; col < x.width(); ++col) {
      if (std::abs(qAlpha(x.pixel(col, row)) - qAlpha(y.pixel(col, row))) > 8) return false;
    }
  }
  return true;
}

bool draws_something(const QIcon& icon) {
  const QImage image = icon.pixmap(16, 16).toImage().convertToFormat(QImage::Format_ARGB32);
  for (int row = 0; row < image.height(); ++row) {
    for (int col = 0; col < image.width(); ++col) {
      if (qAlpha(image.pixel(col, row)) > 128) return true;
    }
  }
  return false;
}

}  // namespace

TEST_CASE("the views have icons of their own, and the commands that open them show them") {
  Gui gui;
  const std::array views{"view-listing", "view-decompiler", "view-function-graph", "view-bytes", "view-references", "view-memory-map"};
  for (const char* name : views) {
    INFO(std::string(name));
    CHECK(ui::has_icon(name));
    CHECK(draws_something(ui::icon(name)));
  }
  for (std::size_t i = 0; i < views.size(); ++i) {
    for (std::size_t j = i + 1; j < views.size(); ++j) CHECK_FALSE(same_shape(ui::icon(views[i]), ui::icon(views[j])));
  }
  const std::array opened_by{std::pair{"view.panel.decompiler", "view-decompiler"}, std::pair{"graph.function.open", "view-function-graph"},
                             std::pair{"view.hex", "view-bytes"}, std::pair{"view.panel.references", "view-references"},
                             std::pair{"view.panel.memory_map", "view-memory-map"}};
  for (const auto& [command, view] : opened_by) {
    INFO(std::string(command));
    QAction* action = gui.window->commands().action(QString::fromLatin1(command));
    REQUIRE(action != nullptr);
    CHECK(same_shape(action->icon(), ui::icon(view)));
  }
}

TEST_CASE("the motif draws code as rounded blocks in the logo's colors") {
  Gui gui;
  const std::vector<ui::MotifRow> rows{{0, {{2, "ui.motif_2"}, {1}}}, {1, {{3, "ui.motif_1"}}}};
  // Two rows: one block high and kMotifPitch apart; as wide as the widest, with its indent.
  const QSizeF size = ui::motif_size(rows, 10);
  CHECK(size.width() == doctest::Approx(40));
  CHECK(size.height() == doctest::Approx(30));
  ui::Blocks blocks(rows, 10);
  blocks.resize(blocks.sizeHint());
  const QImage shot = blocks.grab().toImage();
  const qreal dpr = shot.devicePixelRatio();
  const auto at = [&](double x, double y) { return shot.pixelColor(QPointF(x * dpr, y * dpr).toPoint()); };
  CHECK(near(at(10, 5), gui.themes->color("ui.motif_2"), 3));     // the first block's middle
  CHECK(near(at(29, 5), gui.themes->color("ui.motif_plain"), 3));  // the plain one after the gap
  CHECK(near(at(25, 25), gui.themes->color("ui.motif_1"), 3));     // the second row, set in
  CHECK_FALSE(near(at(5, 25), gui.themes->color("ui.motif_1"), 40));  // the indent is empty
  // The defaults are the logo's: amber, cyan and pink in Graphite.
  CHECK(gui.themes->color("ui.motif_1") == gui.themes->color("code.keyword"));
  CHECK(gui.themes->color("ui.motif_3") == gui.themes->color("ui.ai"));
}

TEST_CASE("the progress mark lights its blocks in turn while shown, and stands still with motion none") {
  Gui gui;
  ui::set_current_motion(ui::MotionLevel::Flash);
  QWidget host;
  auto* mark = new ui::ProgressMark(&host);
  CHECK_FALSE(mark->moving());  // not shown: nothing runs
  host.show();
  REQUIRE(QTest::qWaitForWindowExposed(&host));
  CHECK(mark->moving());
  // Over a turn every block is lit at some point and dim at another.
  std::array<double, 3> most{0, 0, 0}, least{1, 1, 1};
  for (int i = 0; i < 30; ++i) {
    QTest::qWait(50);
    const auto now = mark->levels();
    for (std::size_t b = 0; b < 3; ++b) {
      most[b] = std::max(most[b], now[b]);
      least[b] = std::min(least[b], now[b]);
    }
  }
  for (std::size_t b = 0; b < 3; ++b) {
    CHECK(most[b] > 0.8);
    CHECK(least[b] < 0.2);
  }
  host.hide();
  CHECK_FALSE(mark->moving());

  ui::set_current_motion(ui::MotionLevel::None);
  host.show();
  REQUIRE(QTest::qWaitForWindowExposed(&host));
  CHECK_FALSE(mark->moving());
  CHECK(mark->levels() == std::array<double, 3>{1, 1, 1});
  ui::set_current_motion(ui::MotionLevel::Flash);
  CHECK(ui::motion_level("none") == ui::MotionLevel::None);
  CHECK(ui::motion_level("all") == ui::MotionLevel::All);
  CHECK(ui::motion_level("flash") == ui::MotionLevel::Flash);
}

TEST_CASE("a button whose command has keys shows them in its tooltip") {
  Gui gui;
  QWidget host;
  auto* layout = new QVBoxLayout(&host);
  auto* keyed = new QToolButton(&host);
  auto* toggle = new QAction(QStringLiteral("Toggle Decompiler Panel"), keyed);
  toggle->setShortcut(QKeySequence(QStringLiteral("Ctrl+E")));
  keyed->setDefaultAction(toggle);
  auto* plain = new QToolButton(&host);
  plain->setDefaultAction(new QAction(QStringLiteral("Pin"), plain));
  layout->addWidget(keyed);
  layout->addWidget(plain);
  host.show();
  REQUIRE(QTest::qWaitForWindowExposed(&host));
  const auto ask_tip = [](QWidget* w) {
    QHelpEvent help(QEvent::ToolTip, w->rect().center(), w->mapToGlobal(w->rect().center()));
    return QApplication::sendEvent(w, &help);
  };

  CHECK(ask_tip(keyed));
  QWidget* tip = ui::Tips::instance()->shown();
  REQUIRE(tip != nullptr);
  const auto* card = tip->findChild<ui::TipCard*>();
  REQUIRE(card != nullptr);
  CHECK(card->text() == QStringLiteral("Toggle Decompiler Panel"));
  CHECK(card->keys() == QKeySequence(QStringLiteral("Ctrl+E")));
  CHECK(card->findChild<ui::KeyCaps*>() != nullptr);
  // It goes when the pointer leaves, and on a click anywhere.
  QEvent leave(QEvent::Leave);
  QApplication::sendEvent(keyed, &leave);
  CHECK(ui::Tips::instance()->shown() == nullptr);
  CHECK(ask_tip(keyed));
  REQUIRE(ui::Tips::instance()->shown() != nullptr);
  QTest::mouseClick(plain, Qt::LeftButton);
  CHECK(ui::Tips::instance()->shown() == nullptr);

  // No keys: the same card, without them.
  ask_tip(plain);
  tip = ui::Tips::instance()->shown();
  REQUIRE(tip != nullptr);
  CHECK(tip->findChild<ui::TipCard*>()->text() == QStringLiteral("Pin"));
  CHECK(tip->findChild<ui::KeyCaps*>() == nullptr);
  CHECK_FALSE(QToolTip::isVisible());
  ui::Tips::hide();
}

TEST_CASE("a toast floats at the bottom of the window, goes by itself, waits while pointed at, and Undo runs once") {
  Gui gui;
  QMainWindow window;
  window.setCentralWidget(new QWidget(&window));
  window.resize(800, 500);
  window.show();
  REQUIRE(QTest::qWaitForWindowExposed(&window));
  int undone = 0;
  ui::Toast* toast = ui::Toast::pop(&window, QStringLiteral("Saved heap_lists"), ui::Tone::Success, QStringLiteral("Undo"), [&undone] { ++undone; });
  REQUIRE(toast != nullptr);
  CHECK(toast->isVisible());
  CHECK(toast->counting());
  // Centered, its card near the bottom.
  const QRect card = toast->card().translated(toast->pos());
  CHECK(std::abs(card.center().x() - window.width() / 2) <= 2);
  CHECK(window.height() - card.bottom() < 60);
  CHECK(card.top() > window.height() / 2);
  CHECK(toast->action_button()->isVisible());
  CHECK(toast->action_button()->text() == QStringLiteral("Undo"));

  // A second one takes the first one's place.
  QPointer<ui::Toast> first = toast;
  toast = ui::Toast::pop(&window, QStringLiteral("Renamed FUN_00101a20"), ui::Tone::Success, QStringLiteral("Undo"), [&undone] { ++undone; });
  QTest::qWait(1);
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  CHECK(first.isNull());
  CHECK(window.findChildren<ui::Toast*>().size() == 1);

  // Undo does its work once and closes the toast.
  QPointer<ui::Toast> second = toast;
  QTest::mouseClick(toast->action_button(), Qt::LeftButton);
  CHECK(undone == 1);
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  CHECK(second.isNull());

  // It goes by itself; not while the pointer is on it.
  toast = ui::Toast::pop(&window, QStringLiteral("Saved"), ui::Tone::Success);
  CHECK_FALSE(toast->action_button()->isVisible());
  toast->set_duration(150);
  QEnterEvent enter(QPointF(5, 5), QPointF(5, 5), QPointF(5, 5));
  QApplication::sendEvent(toast, &enter);
  CHECK_FALSE(toast->counting());
  QTest::qWait(300);
  CHECK(toast->isVisible());
  QEvent leave(QEvent::Leave);
  QApplication::sendEvent(toast, &leave);
  CHECK(toast->counting());
  QPointer<ui::Toast> third = toast;
  QTest::qWait(400);
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  CHECK(third.isNull());
  CHECK(undone == 1);

  // It follows the window's size.
  toast = ui::Toast::pop(&window, QStringLiteral("Saved"), ui::Tone::Success);
  window.resize(1000, 600);
  QTest::qWait(50);
  CHECK(std::abs(toast->card().translated(toast->pos()).center().x() - 500) <= 2);
}

TEST_CASE("a switch turns on and off by click and by key") {
  Gui gui;
  ui::Switch on_off;
  on_off.show();
  QSignalSpy toggled(&on_off, &QAbstractButton::toggled);
  CHECK_FALSE(on_off.isChecked());
  QTest::mouseClick(&on_off, Qt::LeftButton);
  CHECK(on_off.isChecked());
  on_off.setFocus();
  QTest::keyClick(&on_off, Qt::Key_Space);
  CHECK_FALSE(on_off.isChecked());
  CHECK(toggled.count() == 2);
  CHECK(on_off.sizeHint().width() > on_off.sizeHint().height());
}

TEST_CASE("the gallery builds in every theme, with one default button drawn in the accent") {
  Gui gui;
  for (const char* theme : {"graphite", "midnight", "ink", "paper"}) {
    INFO(std::string(theme));
    REQUIRE(gui.store->set(ui::keys::theme.name, std::string(theme), settings::Scope::User));
    REQUIRE(gui.store->set(ui::keys::accent.name, std::string("theme"), settings::Scope::User));
    QCoreApplication::processEvents();
    CHECK(gui.themes->diagnostics().empty());
    std::unique_ptr<QWidget> gallery(ui::make_component_gallery(gui.window.get()));
    gallery->show();
    QCoreApplication::processEvents();
    int defaults = 0;
    QPushButton* save = nullptr;
    for (QPushButton* b : gallery->findChildren<QPushButton*>()) {
      if (b->isDefault()) {
        ++defaults;
        save = b;
      }
    }
    CHECK(defaults == 1);
    REQUIRE(save != nullptr);
    CHECK(save->text() == "Save");
    // Drawn as the style sheet says: the accent behind the accent's own text.
    const QImage shot = save->grab().toImage();
    const QColor fill = shot.pixelColor(shot.width() / 2, 3 * shot.devicePixelRatio());
    CHECK(fill == gui.themes->color("ui.accent"));
    CHECK_FALSE(gallery->findChildren<ui::Switch*>().isEmpty());
    CHECK_FALSE(gallery->findChildren<ui::Chip*>().isEmpty());
    CHECK_FALSE(gallery->findChildren<ui::KeyCaps*>().isEmpty());
    CHECK(gallery->findChildren<ui::KindMark*>().size() == 13);
    CHECK(gallery->findChildren<ui::ProgressMark*>().size() == 1);
    CHECK(gallery->findChildren<ui::TipCard*>().size() == 1);
    CHECK(gallery->findChildren<ui::Toast*>().size() == 1);
    CHECK(gallery->findChildren<ui::Blocks*>().size() == 2);
    for (const ui::Chip* chip : gallery->findChildren<ui::Chip*>()) CHECK(chip->width() >= chip->sizeHint().width());
  }
}

TEST_CASE("the accent is the theme's own until the user picks another") {
  Gui gui;
  CHECK(gui.store->get(ui::keys::accent) == "theme");
  for (const char* theme : {"graphite", "midnight", "ink", "paper"}) {
    INFO(std::string(theme));
    REQUIRE(gui.store->set(ui::keys::theme.name, std::string(theme), settings::Scope::User));
    QCoreApplication::processEvents();
    const auto own = gui.themes->active().resolve();
    REQUIRE(own);
    const ui::Rgba accent = own->at("ui.accent");
    CHECK(gui.themes->color("ui.accent") == QColor(accent.r, accent.g, accent.b, accent.a));
  }
  // An accent of the user's: its tint is that accent, as faint as the theme's.
  REQUIRE(gui.store->set(ui::keys::theme.name, std::string("graphite"), settings::Scope::User));
  QCoreApplication::processEvents();
  const int faint = gui.themes->color("ui.accent_tint").alpha();
  CHECK(faint < 255);
  REQUIRE(gui.store->set(ui::keys::accent.name, std::string("#e62d42"), settings::Scope::User));
  QCoreApplication::processEvents();
  CHECK(gui.themes->color("ui.accent_tint") == QColor(0xe6, 0x2d, 0x42, faint));
}

TEST_CASE("the focus ring is drawn for the keyboard's focus, not after a click") {
  Gui gui;
  QDialog dialog(gui.window.get());
  auto* layout = new QVBoxLayout(&dialog);
  auto* first = new QPushButton(QStringLiteral("First"));
  auto* field = new QLineEdit;
  auto* list = new QListWidget;
  auto* last = new QPushButton(QStringLiteral("Last"));
  for (QWidget* w : {static_cast<QWidget*>(first), static_cast<QWidget*>(field), static_cast<QWidget*>(list), static_cast<QWidget*>(last)}) {
    layout->addWidget(w);
  }
  dialog.show();
  dialog.activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(&dialog));
  ui::FocusRing* focus = ui::FocusRing::instance();
  REQUIRE(focus != nullptr);

  QTest::mouseClick(first, Qt::LeftButton);  // focus by a click: no ring
  CHECK(first->hasFocus());
  CHECK(focus->ring() == nullptr);

  QTest::keyClick(first, Qt::Key_Tab);  // by the keyboard: round the field, 2 px out past a 2 px gap
  REQUIRE(field->hasFocus());
  CHECK(focus->target() == field);
  REQUIRE(focus->ring() != nullptr);
  const QRect around = QRect(field->mapTo(&dialog, QPoint(0, 0)), field->size()).adjusted(-4, -4, 4, 4);
  CHECK(focus->ring()->geometry() == around);
  CHECK(near(drawn(&dialog, QPoint(around.left() + 1, around.center().y())), gui.themes->color("ui.accent")));

  QTest::keyClick(field, Qt::Key_Tab);  // a list shows its focus by its panel instead
  REQUIRE(list->hasFocus());
  CHECK(focus->ring() == nullptr);
  QTest::keyClick(list, Qt::Key_Tab);
  REQUIRE(last->hasFocus());
  CHECK(focus->target() == last);

  QTest::mouseClick(first, Qt::LeftButton);  // a click takes it away, and focus moved by code after it gets none
  CHECK(focus->ring() == nullptr);
  field->setFocus(Qt::OtherFocusReason);
  CHECK(focus->ring() == nullptr);

  QTest::keyClick(field, Qt::Key_A);  // after a key, focus moved by code shows (a dialog opened by its key)
  first->setFocus(Qt::OtherFocusReason);
  CHECK(focus->target() == first);
  CHECK(field->property("focusRing").isNull());
  first->setProperty("focusRing", false);  // a widget can opt out
  field->setFocus(Qt::OtherFocusReason);
  first->setFocus(Qt::OtherFocusReason);
  CHECK(focus->ring() == nullptr);
}

TEST_CASE("a modal dialog dims the window behind it; a modeless one doesn't") {
  Gui gui;
  gui.window->resize(800, 600);
  gui.window->show();
  REQUIRE(QTest::qWaitForWindowExposed(gui.window.get()));
  ui::DialogScrim* scrims = ui::DialogScrim::instance();
  REQUIRE(scrims != nullptr);
  const QPoint middle = gui.window->rect().center();
  const QColor before = drawn(gui.window.get(), middle);

  QDialog modeless(gui.window.get());
  modeless.show();
  QCoreApplication::processEvents();
  CHECK(scrims->over(gui.window.get()) == nullptr);
  modeless.hide();

  QDialog modal(gui.window.get());
  modal.setModal(true);
  modal.show();
  QCoreApplication::processEvents();
  QWidget* scrim = scrims->over(gui.window.get());
  REQUIRE(scrim != nullptr);
  CHECK(scrim->geometry() == gui.window->rect());
  const QColor dim = gui.themes->color("ui.scrim");
  CHECK(dim.alpha() > 0);
  CHECK(near(drawn(gui.window.get(), middle), ui::blend(dim, before, dim.alphaF())));

  modal.hide();
  QCoreApplication::processEvents();
  CHECK(scrims->over(gui.window.get()) == nullptr);
  CHECK(near(drawn(gui.window.get(), middle), before));

  modal.show();  // it follows the window's size
  gui.window->resize(900, 640);
  QCoreApplication::processEvents();
  REQUIRE(scrims->over(gui.window.get()) != nullptr);
  CHECK(scrims->over(gui.window.get())->geometry() == gui.window->rect());
}

TEST_CASE("the panel with the keys is marked, and only that one") {
  Gui gui;
  gui.window->resize(1200, 800);
  gui.window->show();
  gui.window->activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(gui.window.get()));
  const QList<ui::TabGroup*> groups = gui.window->findChildren<ui::TabGroup*>();
  REQUIRE_FALSE(groups.isEmpty());
  ui::TabGroup* group = groups.front();
  ads::CDockWidget* panel = nullptr;  // a panel beside the center
  for (ads::CDockWidget* dock : gui.window->findChildren<ads::CDockWidget*>()) {
    if (dock->isVisible() && !dock->isAncestorOf(group) && dock->widget() != nullptr) panel = dock;
  }
  REQUIRE(panel != nullptr);

  group->tabBar()->setFocus();
  QCoreApplication::processEvents();
  CHECK(group->property("focused").toBool());

  panel->widget()->setFocus();
  QCoreApplication::processEvents();
  CHECK_FALSE(group->property("focused").toBool());
  REQUIRE(panel->dockAreaWidget() != nullptr);
  CHECK(panel->dockAreaWidget()->property("focused").toBool());

  QDialog dialog(gui.window.get());  // focus in another window leaves the mark where it was
  auto* button = new QPushButton(QStringLiteral("OK"), &dialog);
  dialog.show();
  button->setFocus();
  QCoreApplication::processEvents();
  CHECK(panel->dockAreaWidget()->property("focused").toBool());
  dialog.hide();
  gui.window->activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(gui.window.get()));

  group->tabBar()->setFocus();
  QCoreApplication::processEvents();
  CHECK(group->property("focused").toBool());
  CHECK_FALSE(panel->dockAreaWidget()->property("focused").toBool());
}

TEST_CASE("a menu floats: see-through round its rounded frame, a shadow below it, the frame where it was put") {
  Gui gui;
  gui.window->show();
  REQUIRE(QTest::qWaitForWindowExposed(gui.window.get()));
  QMenu menu(gui.window.get());
  QAction* first = menu.addAction(QStringLiteral("Rename"));
  menu.addAction(QStringLiteral("Show the references to it"));
  menu.popup(QPoint(300, 200));
  QCoreApplication::processEvents();
  CHECK(menu.testAttribute(Qt::WA_TranslucentBackground));
  const QMargins room = ui::kMenuShadowRoom;
  CHECK(menu.pos() == QPoint(300 - room.left(), 200 - room.top()));
  CHECK(menu.actionGeometry(first).left() > room.left());
  CHECK(menu.actionGeometry(first).top() > room.top());

  const qreal dpr = menu.devicePixelRatioF();
  QImage shot((QSizeF(menu.size()) * dpr).toSize(), QImage::Format_ARGB32_Premultiplied);
  shot.setDevicePixelRatio(dpr);
  shot.fill(Qt::transparent);
  menu.render(&shot);
  const auto at = [&](int x, int y) { return shot.pixelColor(QPointF(x * dpr, y * dpr).toPoint()); };
  const QRect frame = menu.rect().marginsRemoved(room);
  CHECK(at(0, 0).alpha() < 16);                                    // clear, beyond the shadow
  CHECK(at(frame.center().x(), frame.bottom() + 3).alpha() > 40);  // the shadow, under the frame
  CHECK(at(frame.left() + 1, frame.top() + 1).alpha() < 255);      // the frame's corner is round
  CHECK(at(frame.left() + 6, frame.center().y()).alpha() == 255);  // and the menu itself solid
  CHECK(at(frame.left() + 6, frame.center().y()) == gui.themes->color("ui.floating"));
  menu.hide();

  menu.show();  // shown again where it was, not moved again
  QCoreApplication::processEvents();
  CHECK(menu.pos() == QPoint(300 - room.left(), 200 - room.top()));
  menu.hide();
}

TEST_CASE("a jump flashes the line it lands on, once; with motion none nothing moves") {
  auto trial = test::TrialProgram::load(test::minimal_elf_x86_64(0x400000, 0x200), "flash-test", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  ui::ListingView view(*gui.store, trial->model());
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  const program::Address base = trial->program().image_base();
  REQUIRE(base.valid());
  const program::Address there{base.space, 0x400010};
  CHECK(view.flash_level() == 0);

  view.go_to(there);
  CHECK(view.flash_level() == doctest::Approx(1.0));
  CHECK(view.flash_address() == view.cursor_address());
  const QImage lit = view.viewport()->grab().toImage();
  REQUIRE(QTest::qWaitFor([&] { return view.flash_level() == 0; }, 3000));
  const QImage settled = view.viewport()->grab().toImage();
  // What the flash drew: one line across the view.
  QRect changed;
  for (int y = 0; y < lit.height(); ++y) {
    for (int x = 0; x < lit.width(); ++x) {
      if (lit.pixel(x, y) != settled.pixel(x, y)) changed |= QRect(x, y, 1, 1);
    }
  }
  REQUIRE_FALSE(changed.isEmpty());
  CHECK(changed.width() > lit.width() / 2);
  CHECK(changed.height() <= 2 * QFontMetrics(view.font()).height() * lit.devicePixelRatio());

  view.go_back();  // back is a jump too
  CHECK(view.flash_level() == doctest::Approx(1.0));
  REQUIRE(gui.store->set(ui::keys::motion.name, std::string("none"), settings::Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return view.flash_level() == 0; }, 3000));
  view.go_forward();
  CHECK(view.flash_level() == 0);
  view.go_to(base);
  CHECK(view.flash_level() == 0);
}

TEST_CASE("analysis shows in the top bar's pill and the tasks list: running, held through an edit, stopped, analyzed" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (!std::filesystem::exists(raw / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir d;
  std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
  const auto wait_for = [](const std::function<bool()>& done, int ms = 120000) {
    QElapsedTimer t;
    t.start();
    while (!done() && t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    return done();
  };
  Gui gui;
  ui::MainWindow& window = *gui.window;
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  const std::shared_ptr<ui::ProgramDocument> document = tab->document();
  ui::TaskRegistry& tasks = window.workspace().tasks();
  auto* pill = window.findChild<ui::AnalysisPill*>(QStringLiteral("AnalysisPill"));
  auto* chip = window.findChild<ui::TasksChip*>(QStringLiteral("TasksChip"));
  REQUIRE(pill != nullptr);
  REQUIRE(chip != nullptr);
  REQUIRE(wait_for([&] { return pill->look() == ui::AnalysisPill::Look::NotAnalyzed; }, 5000));
  CHECK(pill->isVisible());
  CHECK_FALSE(chip->isVisible());  // nothing has run

  // Paused before its first step: it holds there, and an edit made meanwhile doesn't let it go.
  REQUIRE(document->start_analysis());
  const ui::Task* task = tasks.latest(ui::TaskKind::Analysis, path.toStdString());
  REQUIRE(task != nullptr);
  const ui::TaskRegistry::Id id = task->id;
  CHECK(task->state == ui::TaskState::Running);
  CHECK(task->title == "Analyzing strings.o");
  REQUIRE(tasks.pause(id));
  CHECK((tasks.find(id)->asked == ui::TaskAsked::Pause || tasks.find(id)->state == ui::TaskState::Paused));
  REQUIRE(wait_for([&] { return tasks.find(id)->state == ui::TaskState::Paused; }, 5000));
  REQUIRE(wait_for([&] { return document->analysis_held(); }, 30000));
  CHECK(wait_for([&] { return pill->look() == ui::AnalysisPill::Look::Paused; }, 2000));
  const program::Address entry = document->program().blocks().front().start;
  REQUIRE(document->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(entry, edit::CommentKind::Eol, std::string("mine")); }));
  wait_for([] { return false; }, 400);
  CHECK(document->analyzing());
  CHECK(document->analysis_held());
  CHECK(tasks.find(id)->state == ui::TaskState::Paused);
  // The chip shows it, and the list has its row with Resume and Stop.
  REQUIRE(wait_for([&] { return chip->isVisible(); }, 2000));
  CHECK(chip->label().startsWith(QStringLiteral("Paused: Analyzing strings.o")));
  chip->open_list();
  REQUIRE(chip->popover() != nullptr);
  auto rows = chip->popover()->findChildren<ui::TaskRow*>();
  REQUIRE(rows.size() == 1);
  CHECK(rows[0]->id() == id);
  chip->popover()->close();
  QCoreApplication::processEvents();

  // Let go, it runs on to the end: the pill says analyzed, the task keeps its steps and times.
  REQUIRE(tasks.resume(id));
  REQUIRE(wait_for([&] { return !document->analyzing(); }));
  REQUIRE(wait_for([&] { return pill->look() == ui::AnalysisPill::Look::Analyzed; }, 5000));
  task = tasks.find(id);
  REQUIRE(task != nullptr);
  CHECK(task->state == ui::TaskState::Succeeded);
  CHECK_FALSE(task->steps.empty());
  CHECK(std::ranges::all_of(task->steps, [](const ui::TaskStep& s) { return s.over; }));
  CHECK(document->listing().comment_at(entry, 0) == std::optional<std::string>("mine"));
  // The popover tells how it went.
  pill->click();
  REQUIRE(pill->popover() != nullptr);
  CHECK_FALSE(pill->popover()->findChildren<QWidget*>(QStringLiteral("AnalysisStep")).isEmpty());
  pill->popover()->close();
  QCoreApplication::processEvents();

  // Stopped, an analyzed program still says analyzed; the list keeps both until cleared.
  REQUIRE(document->start_analysis());
  const ui::TaskRegistry::Id again = tasks.latest(ui::TaskKind::Analysis, path.toStdString())->id;
  CHECK(again != id);
  REQUIRE(tasks.cancel(again));
  REQUIRE(wait_for([&] { return !document->analyzing(); }));
  CHECK(tasks.find(again)->state == ui::TaskState::Canceled);
  REQUIRE(wait_for([&] { return pill->look() == ui::AnalysisPill::Look::Analyzed; }, 5000));
  REQUIRE(wait_for([&] { return chip->label() == QStringLiteral("1 done · 1 stopped"); }, 2000));
  chip->open_list();
  REQUIRE(chip->popover() != nullptr);
  CHECK(chip->popover()->findChildren<ui::TaskRow*>().size() == 2);
  auto* clear = chip->popover()->findChild<QPushButton*>(QStringLiteral("TaskListClear"));
  REQUIRE(clear != nullptr);
  clear->click();
  CHECK(tasks.tasks().empty());
  REQUIRE(wait_for([&] { return !chip->isVisible(); }, 2000));
  if (chip->popover() != nullptr) chip->popover()->close();
  test::click_later(QStringLiteral("Don't save"));
  window.close();
}

TEST_CASE("the top bar: Go to anything with its keys in the middle, and only Settings at the right") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  QCoreApplication::processEvents();
  auto* box = window.findChild<QLineEdit*>(QStringLiteral("Omnibox"));
  REQUIRE(box != nullptr);
  CHECK(box->placeholderText() == QStringLiteral("Go to anything…"));
  auto* keys = box->findChild<ui::KeyCaps*>(QStringLiteral("GoToKeys"));
  REQUIRE(keys != nullptr);
  CHECK(keys->isVisible());
  CHECK(keys->geometry().right() < box->width());
  box->setText(QStringLiteral("main"));
  CHECK_FALSE(keys->isVisible());  // the clear button's place
  box->clear();
  CHECK(keys->isVisible());
  // 420 px in the true middle of a window wide enough for that beside the menus; else it gives
  // up a third of that to stay in the middle, and where that isn't enough takes the room there is
  // between the menus and the buttons at the right, as near the middle as they let it be.
  auto* menus = window.findChild<QMenuBar*>();
  REQUIRE(menus != nullptr);
  auto* header = window.findChild<QToolBar*>(QStringLiteral("HeaderBar"));
  REQUIRE(header != nullptr);
  const auto left_of = [&](const QWidget* w) { return w->mapTo(&window, QPoint(0, 0)).x(); };
  const auto middle = [&] { return box->mapTo(&window, box->rect().center()).x(); };
  // What's between the menus and the box (Back and Forward), and between the box and the buttons.
  const auto before = [&] { return left_of(box) - left_of(menus) - menus->width(); };
  const QWidget* right = header->parentWidget();  // the layouts' switch and the gear
  const auto after = [&] { return left_of(right) - left_of(box) - box->width(); };
  CHECK(box->width() >= 280);
  CHECK((std::abs(middle() - window.width() / 2) <= 2 || before() < 80));
  window.resize(2000, 900);
  QCoreApplication::processEvents();
  CHECK(box->width() == 420);
  CHECK(std::abs(middle() - window.width() / 2) <= 2);
  // A menu that comes later (a script's) leaves it as wide and in the middle; at 1500, it has all
  // the room there now is.
  QMenu* later = menus->addMenu(QStringLiteral("A Script's Long Menu"));
  for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
  CHECK(box->width() == 420);
  CHECK(std::abs(middle() - window.width() / 2) <= 2);
  window.resize(1500, 900);
  for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
  CHECK(box->width() < 420);
  CHECK(box->width() >= 280);
  CHECK(before() >= 0);
  CHECK(before() < 80);
  CHECK(after() >= 0);
  CHECK(after() < 16);
  menus->removeAction(later->menuAction());
  delete later;
  for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
  // Narrow, it gives up room before the menus fold; narrower, they fold behind their » and it
  // keeps its least width.
  window.resize(1200, 700);
  for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
  CHECK(box->width() < 420);
  CHECK(box->width() >= 160);
  CHECK(menus->width() == menus->sizeHint().width());
  window.resize(720, 700);
  for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
  CHECK(box->width() >= 160);
  CHECK(menus->width() < menus->sizeHint().width());
  CHECK(header->actions().size() == 1);
  CHECK(header->actions().contains(window.commands().action(QStringLiteral("app.settings"))));
  // No program: no pill.
  auto* pill = window.findChild<ui::AnalysisPill*>(QStringLiteral("AnalysisPill"));
  REQUIRE(pill != nullptr);
  CHECK_FALSE(pill->isVisible());
}

TEST_CASE("the status bar: where the cursor is at the left; tasks, language, keymap and the unsaved changes at the right" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (!std::filesystem::exists(raw / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir d;
  std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
  const auto wait_for = [](const std::function<bool()>& done, int ms = 120000) {
    QElapsedTimer t;
    t.start();
    while (!done() && t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    return done();
  };
  Gui gui;
  ui::MainWindow& window = *gui.window;
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.resize(1500, 900);
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  const std::shared_ptr<ui::ProgramDocument> document = tab->document();
  const auto segment = [&](const char* name) { return window.findChild<ui::StatusSegment*>(QLatin1String(name)); };
  for (const char* name : {"StatusAddress", "StatusLanguage", "StatusKeymap", "StatusUnsaved"}) REQUIRE_MESSAGE(segment(name) != nullptr, name);
  ui::StatusSegment* unsaved = segment("StatusUnsaved");
  REQUIRE(wait_for([&] { return unsaved->isVisible(); }, 5000));
  // The program's language without "default", and its compiler; the keymap by name.
  CHECK_FALSE(segment("StatusLanguage")->text().isEmpty());
  CHECK_FALSE(segment("StatusLanguage")->text().endsWith(QStringLiteral(":default")));
  CHECK(segment("StatusLanguage")->quiet() == QString::fromStdString(document->program().compiler_spec_id()));
  CHECK_FALSE(segment("StatusKeymap")->text().isEmpty());
  REQUIRE(gui.store->set(ui::keys::keymap.name, std::string("binary-ninja"), settings::Scope::User));
  CHECK(wait_for([&] { return segment("StatusKeymap")->text() == QStringLiteral("Binary Ninja"); }, 2000));
  CHECK(unsaved->text() == QStringLiteral("Saved"));
  // The location at the left, the rest at the right, a hairline between each two shown.
  const auto x = [&](QWidget* w) { return w->mapTo(&window, QPoint()).x(); };
  CHECK(x(segment("StatusAddress")) < window.width() / 3);
  CHECK(x(unsaved) > window.width() * 2 / 3);
  CHECK(x(segment("StatusLanguage")) < x(segment("StatusKeymap")));
  CHECK(x(segment("StatusKeymap")) < x(unsaved));
  CHECK_FALSE(segment("StatusLanguage")->divided());  // the first at the right while no task shows
  CHECK(segment("StatusKeymap")->divided());
  CHECK(unsaved->divided());
  CHECK_FALSE(segment("StatusProject")->isVisible());  // not in the defaults
  CHECK_FALSE(segment("StatusFunction")->isVisible());  // the location names it

  // Changes are counted as steps of undo from what's saved.
  const program::Address entry = document->program().blocks().front().start;
  const auto comment = [&](const char* text) {
    REQUIRE(document->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(entry, edit::CommentKind::Eol, std::string(text)); }));
    QCoreApplication::processEvents();
  };
  comment("one");
  CHECK(unsaved->text() == QStringLiteral("1 unsaved change"));
  comment("two");
  CHECK(unsaved->text() == QStringLiteral("2 unsaved changes"));
  REQUIRE(document->undo());
  QCoreApplication::processEvents();
  CHECK(unsaved->text() == QStringLiteral("1 unsaved change"));
  REQUIRE(document->undo());
  QCoreApplication::processEvents();
  CHECK(unsaved->text() == QStringLiteral("Saved"));
  REQUIRE(document->redo());
  QCoreApplication::processEvents();
  CHECK(unsaved->text() == QStringLiteral("1 unsaved change"));
  REQUIRE(document->save());
  QCoreApplication::processEvents();
  CHECK(unsaved->text() == QStringLiteral("Saved"));
  // A click offers Save, Undo and Redo.
  unsaved->click();
  QMenu* menu = nullptr;
  REQUIRE(wait_for([&] {
    menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
    return menu != nullptr;
  }, 2000));
  CHECK(menu->actions().contains(window.commands().action(QStringLiteral("project.save"))));
  menu->close();
  window.close();
}

TEST_CASE("the rail: its groups with a line between, the tools at its foot, the panel in front lit, one open elsewhere dotted") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 1000);
  window.show();
  QCoreApplication::processEvents();
  QToolBar* rail = window.rail();
  REQUIRE(rail != nullptr);
  const auto action = [&](const char* id) { return window.commands().action(QStringLiteral("view.panel.") + QLatin1String(id)); };
  const auto button = [&](const char* id) { return qobject_cast<QToolButton*>(rail->widgetForAction(action(id))); };
  // Two lines part three groups; the foot's tools sit at the bottom.
  CHECK(std::ranges::count_if(rail->actions(), [](QAction* a) { return a->isSeparator(); }) == 2);
  REQUIRE(button("decompiler") != nullptr);
  REQUIRE(button("scripts") != nullptr);
  REQUIRE(button("python") != nullptr);
  CHECK(rail->actions().indexOf(action("decompiler")) == 0);
  CHECK(button("python")->geometry().bottom() > rail->height() - 3 * button("python")->height());
  CHECK(button("scripts")->y() - button("data")->geometry().bottom() > 3 * button("data")->height());
  // The panel in front: tinted, a bar at the rail's edge, its icon lit.
  QAction* project = action("project");
  if (!project->isChecked()) project->trigger();
  window.dock_manager()->findDockWidget(QStringLiteral("project"))->setAsCurrentTab();  // whichever of its area's was
  QCoreApplication::processEvents();
  const auto settle = [] {
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < 200) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
  };
  settle();
  CHECK(project->property("rail_front").toBool());
  CHECK(button("project")->property("front").toBool());
  const QImage shot = rail->grab().toImage();
  const QRect at = button("project")->geometry();
  CHECK(shot.pixelColor(at.left() + 1, at.center().y()).rgb() == gui.themes->color("ui.accent").rgb());
  const QColor tint = gui.themes->color("ui.accent_tint");
  CHECK(near(shot.pixelColor(at.center().x() - at.width() / 3, at.top() + 3), ui::blend(QColor(tint.rgb()), gui.themes->color("ui.rail"), tint.alphaF()), 3));
  // Two bottom panels in one place: the one behind is open elsewhere, a dot and no bar.
  for (const char* id : {"references", "bookmarks"}) {
    if (!action(id)->isChecked()) action(id)->trigger();
  }
  settle();
  const bool references_front = action("references")->property("rail_front").toBool();
  const bool bookmarks_front = action("bookmarks")->property("rail_front").toBool();
  CHECK(references_front != bookmarks_front);
  CHECK(action(references_front ? "bookmarks" : "references")->property("rail_elsewhere").toBool());
  // Closed, neither.
  action("references")->trigger();
  if (action("references")->isChecked()) action("references")->trigger();  // a press focuses first, the next closes
  settle();
  CHECK_FALSE(action("references")->property("rail_front").toBool());
  CHECK_FALSE(action("references")->property("rail_elsewhere").toBool());
}

namespace {

/// A tab whose kind and state a test sets.
class StubTab final : public ui::EditorTab {
 public:
  [[nodiscard]] QString title() const override { return QStringLiteral("Stub"); }
  [[nodiscard]] QString tip() const override { return {}; }
  [[nodiscard]] QJsonObject save() const override { return {}; }
  [[nodiscard]] Kind kind() const override { return Kind::Bytes; }
  [[nodiscard]] bool unsaved() const override { return unsaved_; }
  [[nodiscard]] bool working() const override { return working_; }
  void set(bool unsaved, bool working) {
    unsaved_ = unsaved;
    working_ = working;
    Q_EMIT state_changed();
  }
  void quietly_done() { working_ = false; }  // as work ends: nothing said

 private:
  bool unsaved_ = false, working_ = false;
};

}  // namespace

TEST_CASE("tabs: a view's icon in its color, a line over the one in front, a pin, a dot for edits not saved, a spinner for work") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1400, 900);
  window.show();
  QCoreApplication::processEvents();
  ui::EditorArea& editor = window.editor();
  auto* stub = new StubTab;
  editor.add_tab(stub);
  QCoreApplication::processEvents();
  ui::TabGroup* group = editor.group_of(stub);
  REQUIRE(group != nullptr);
  QTabBar* bar = group->tabBar();
  const int at = group->indexOf(stub);
  CHECK_FALSE(bar->tabIcon(at).isNull());
  CHECK(bar->tabText(at) == QStringLiteral("Stub"));
  // In front, its group with the keys: a line in the bytes' color along the tab's top.
  group->setProperty("focused", true);
  bar->update();
  QCoreApplication::processEvents();
  QImage shot = bar->grab().toImage();
  const QRect r = bar->tabRect(at);
  const double dpr = shot.devicePixelRatio();
  CHECK(near(shot.pixelColor(QPointF((r.center().x()) * dpr, (r.top() + 0.5) * dpr).toPoint()), gui.themes->color("view.bytes"), 3));
  // The split and the rest: Split Right, and the tab's menu under ...
  QWidget* corner = group->cornerWidget(Qt::TopRightCorner);
  REQUIRE(corner != nullptr);
  CHECK(corner->findChild<QToolButton*>(QStringLiteral("TabMore")) != nullptr);
  // The list of tabs shows only when they don't fit.
  REQUIRE(corner->findChild<QToolButton*>(QStringLiteral("TabList")) != nullptr);
  CHECK(corner->findChild<QToolButton*>(QStringLiteral("TabList"))->isHidden());
  CHECK(corner->findChildren<QToolButton*>().size() == 4);
  // A view's options only for a view with them.
  REQUIRE(corner->findChild<QToolButton*>(QStringLiteral("TabOptions")) != nullptr);
  CHECK(corner->findChild<QToolButton*>(QStringLiteral("TabOptions"))->isHidden());
  // Pinned: a pin before the icon.
  stub->set_pinned(true);
  editor.update_tab(stub);
  REQUIRE(bar->tabButton(at, QTabBar::LeftSide) != nullptr);
  CHECK(bar->tabButton(at, QTabBar::LeftSide)->objectName() == QStringLiteral("TabPin"));
  stub->set_pinned(false);
  editor.update_tab(stub);
  CHECK(bar->tabButton(at, QTabBar::LeftSide) == nullptr);
  // Edits not saved: a dot where the X is, the X while the mouse is over it.
  auto* close = dynamic_cast<ui::TabCloseButton*>(bar->tabButton(at, QTabBar::RightSide));
  REQUIRE(close != nullptr);
  stub->set(true, false);
  CHECK(close->mark() == ui::TabCloseButton::Mark::Unsaved);
  CHECK(bar->tabText(at) == QStringLiteral("Stub"));
  const QImage dot = close->grab().toImage();
  bool amber = false;
  for (int y = 0; y < dot.height() && !amber; ++y) {
    for (int x = 0; x < dot.width() && !amber; ++x) amber = near(dot.pixelColor(x, y), gui.themes->color("ui.warning"), 6);
  }
  CHECK(amber);
  // At work: a spinner; once the work is over, the dot again, with nothing said.
  stub->set(true, true);
  CHECK(close->mark() == ui::TabCloseButton::Mark::Working);
  stub->quietly_done();
  QElapsedTimer t;
  t.start();
  while (close->mark() == ui::TabCloseButton::Mark::Working && t.elapsed() < 3000) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
  CHECK(close->mark() == ui::TabCloseButton::Mark::Unsaved);
  stub->set(false, false);
  CHECK(close->mark() == ui::TabCloseButton::Mark::None);
  // Panels' tabs say whether they hold a table, whose line is the tables' color.
  ads::CDockWidget* functions = window.dock_manager()->findDockWidget(QStringLiteral("functions"));
  ads::CDockWidget* project = window.dock_manager()->findDockWidget(QStringLiteral("project"));
  REQUIRE(functions != nullptr);
  REQUIRE(project != nullptr);
  CHECK(functions->tabWidget()->property("view").toString() == QStringLiteral("table"));
  CHECK(project->tabWidget()->property("view").toString() == QStringLiteral("other"));
}


TEST_CASE("the first tab meets its panel's edge and takes its rounded corner, line and all; the panels stand off the rail as off each other") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1400, 900);
  window.show();
  QCoreApplication::processEvents();
  const auto settle = [] {
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < 200) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
  };
  QAction* open = window.commands().action(QStringLiteral("view.panel.project"));
  REQUIRE(open != nullptr);
  if (!open->isChecked()) open->trigger();
  settle();
  // The rail's buttons end a gutter before the panels begin, the gap between two panels.
  QToolBar* rail = window.rail();
  REQUIRE(rail != nullptr);
  const QList<ads::CDockAreaWidget*> areas = window.dock_manager()->openedDockAreas();
  REQUIRE_FALSE(areas.isEmpty());
  int panels = window.width();
  for (ads::CDockAreaWidget* area : areas) panels = std::min(panels, area->mapTo(&window, QPoint(0, 0)).x());
  int buttons = 0;
  for (QToolButton* b : rail->findChildren<QToolButton*>()) {
    if (b->isVisible()) buttons = std::max(buttons, b->mapTo(&window, QPoint(b->width(), 0)).x());
  }
  CHECK(panels - buttons == ui::metrics::gutter);
  // A panel's first tab: flush with the area's border, its top left corner rounded as the area's,
  // its line following it; the tabs after it square.
  ads::CDockWidget* project = window.dock_manager()->findDockWidget(QStringLiteral("project"));
  REQUIRE(project != nullptr);
  ads::CDockAreaWidget* area = project->dockAreaWidget();
  REQUIRE(area != nullptr);
  ads::CDockAreaTabBar* tabs = area->titleBar()->tabBar();
  int first = -1;
  for (int i = 0; i < tabs->count() && first < 0; ++i) {
    if (!tabs->tab(i)->isHidden()) first = i;
  }
  REQUIRE(first >= 0);
  area->setCurrentIndex(first);
  settle();
  ads::CDockWidgetTab* tab = tabs->tab(first);
  CHECK(tab->property("first").toBool());
  for (int i = first + 1; i < tabs->count(); ++i) CHECK_FALSE(tabs->tab(i)->property("first").toBool());
  CHECK(tab->mapTo(area, QPoint(0, 0)).x() <= 1);
  const QColor accent = gui.themes->color("ui.accent");
  QImage shot = tab->grab().toImage();
  double dpr = shot.devicePixelRatio();
  // The line's faint while the panel hasn't the keys.
  const QColor line = tab->property("focused").toBool() ? accent : ui::blend(accent, gui.themes->color("ui.tab_active"), 0.45);
  CHECK(near(shot.pixelColor(QPointF(tab->width() / 2.0 * dpr, 0.5 * dpr).toPoint()), line, 6));
  CHECK_FALSE(near(shot.pixelColor(0, 0), line, 20));
  // Its bottom corners are round too, over the panel's square content: outside the curve the
  // window behind, along it the border. So are the editors'.
  const QColor behind = gui.themes->color("ui.window");
  REQUIRE(window.dock_manager()->centralWidget() != nullptr);
  for (ads::CDockAreaWidget* framed : {area, window.dock_manager()->centralWidget()->dockAreaWidget()}) {
    REQUIRE(framed != nullptr);
    shot = window.grab().toImage();
    dpr = shot.devicePixelRatio();
    const QPoint bottom_left = framed->mapTo(&window, QPoint(0, framed->height()));
    const QPoint bottom_right = framed->mapTo(&window, QPoint(framed->width(), framed->height()));
    const auto at = [&](QPoint p) { return shot.pixelColor(static_cast<int>((p.x() + 0.5) * dpr), static_cast<int>((p.y() + 0.5) * dpr)); };
    CHECK(near(at(bottom_left + QPoint(2, -3)), behind, 2));
    CHECK(near(at(bottom_right + QPoint(-3, -3)), behind, 2));
    CHECK_FALSE(near(at(bottom_left + QPoint(3, -4)), behind, 6));
    CHECK_FALSE(near(at(bottom_right + QPoint(-4, -4)), behind, 6));
  }
  // An editor tab in the editors' top left corner: the same, its line painted round the corner.
  ui::EditorArea& editor = window.editor();
  auto* stub = new StubTab;
  editor.add_tab(stub);
  QCoreApplication::processEvents();
  ui::TabGroup* group = editor.group_of(stub);
  REQUIRE(group != nullptr);
  CHECK(group->in_corner());
  QTabBar* bar = group->tabBar();
  bar->moveTab(group->indexOf(stub), 0);
  group->setCurrentWidget(stub);
  group->setProperty("focused", true);
  bar->update();
  settle();
  const QColor bytes = gui.themes->color("view.bytes");
  const auto line_at = [&](QPoint at) {
    shot = bar->grab().toImage();
    dpr = shot.devicePixelRatio();
    return shot.pixelColor(static_cast<int>((at.x() + 0.5) * dpr), static_cast<int>((at.y() + 0.5) * dpr));
  };
  QRect r = bar->tabRect(0);
  CHECK(near(line_at(QPoint(r.center().x(), r.top())), bytes, 3));
  CHECK_FALSE(near(line_at(r.topLeft()), bytes, 40));
  // Split off to the right it's no longer in the corner: its line runs square to its edge.
  editor.split(group, ui::DropZone::Right, stub);
  settle();
  ui::TabGroup* right = editor.group_of(stub);
  REQUIRE(right != nullptr);
  REQUIRE(right != group);
  CHECK(group->in_corner());
  CHECK_FALSE(right->in_corner());
  bar = right->tabBar();
  right->setProperty("focused", true);
  bar->update();
  settle();
  r = bar->tabRect(right->indexOf(stub));
  CHECK(near(line_at(r.topLeft()), bytes, 3));
}

TEST_CASE("a panel's bar keeps the keyboard as it moves from over its panel into the title bar") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  window.activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(&window));
  ads::CDockManager* docks = window.dock_manager();
  ads::CDockWidget* functions = docks->findDockWidget(QStringLiteral("functions"));
  ads::CDockWidget* project = docks->findDockWidget(QStringLiteral("project"));
  REQUIRE(functions != nullptr);
  REQUIRE(project != nullptr);
  const auto settle = [] {
    for (int i = 0; i < 6; ++i) QCoreApplication::processEvents();
  };
  functions->toggleView(true);
  // Beside another tab in the narrow left area: no room, so the bar is over its panel.
  docks->addDockWidgetTabToArea(project, functions->dockAreaWidget());
  functions->dockAreaWidget()->setCurrentDockWidget(functions);
  settle();
  auto* filter = functions->widget()->findChild<QLineEdit*>(QStringLiteral("PanelFilter"));
  REQUIRE(filter != nullptr);
  filter->setFocus(Qt::ShortcutFocusReason);
  settle();
  REQUIRE(filter->hasFocus());
  // Alone in the area, the bar rides beside the tab, and the keys are still in the filter (a
  // widget given another parent loses the focus, which went on to the panel's next control).
  project->toggleView(false);
  settle();
  REQUIRE(functions->dockAreaWidget()->titleBar()->isAncestorOf(filter));
  CHECK(filter->hasFocus());
}

TEST_CASE("Search opened while closed puts the keys in its query, wherever its bar goes") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  window.activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(&window));
  // There's a query to type only with a program open.
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (!std::filesystem::exists(raw / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir d;
  std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.open_program(path);
  REQUIRE(QTest::qWaitFor([&] { return window.has_program(path); }, 120000));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(QTest::qWaitFor([&] { return tab->view() != nullptr; }, 120000));
  ads::CDockWidget* search = window.dock_manager()->findDockWidget(QStringLiteral("search"));
  REQUIRE(search != nullptr);
  const auto settle = [] {
    for (int i = 0; i < 6; ++i) QCoreApplication::processEvents();
  };
  if (!search->isClosed()) {
    search->toggleView(false);
    settle();
  }
  QAction* open = window.commands().action(QStringLiteral("view.panel.search"));
  REQUIRE(open != nullptr);
  open->trigger();  // as its button on the rail does
  settle();
  REQUIRE_FALSE(search->isClosed());
  QWidget* query = search->widget()->focusProxy();
  REQUIRE(query != nullptr);
  const QWidget* now = QApplication::focusWidget();
  CHECK_MESSAGE(now == query, (now != nullptr ? QString::fromLatin1(now->metaObject()->className()) + QLatin1Char(' ') + now->objectName() : QStringLiteral("nothing")).toStdString());
}

TEST_CASE("a panel's bar rides in its area's title bar while the panel is in front and there's room; its rare buttons are under ···") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  ads::CDockManager* docks = window.dock_manager();
  ads::CDockWidget* functions = docks->findDockWidget(QStringLiteral("functions"));
  ads::CDockWidget* trees = docks->findDockWidget(QStringLiteral("call_trees"));
  ads::CDockWidget* project = docks->findDockWidget(QStringLiteral("project"));
  REQUIRE(functions != nullptr);
  REQUIRE(trees != nullptr);
  REQUIRE(project != nullptr);
  const auto settle = [] {
    for (int i = 0; i < 6; ++i) QCoreApplication::processEvents();
  };
  const auto filter_of = [](ads::CDockWidget* dock) {
    // The panel's own filter, wherever it rides: the one whose header's panel is this one.
    for (auto* filter : dock->window()->findChildren<QLineEdit*>(QStringLiteral("PanelFilter"))) {
      for (QObject* p = filter; p != nullptr; p = p->parent()) {
        if (p == dock->widget()) return filter;
      }
      QWidget* header = filter->parentWidget();
      while (header != nullptr && header->objectName() != QLatin1String("PanelHeader")) header = header->parentWidget();
      if (header != nullptr && header->parentWidget() != dock->widget() && dock->dockAreaWidget() != nullptr && dock->dockAreaWidget()->titleBar()->isAncestorOf(header) && dock->dockAreaWidget()->currentDockWidget() == dock) return filter;
    }
    return static_cast<QLineEdit*>(nullptr);
  };
  functions->toggleView(true);
  functions->dockAreaWidget()->setCurrentDockWidget(functions);
  settle();
  // In front: its filter is in the title bar, beside the tabs, on the tabs' row.
  ads::CDockAreaTitleBar* title = functions->dockAreaWidget()->titleBar();
  QLineEdit* filter = filter_of(functions);
  REQUIRE(filter != nullptr);
  CHECK(title->isAncestorOf(filter));
  CHECK(filter->isVisible());
  CHECK(filter->mapTo(title, QPoint(0, 0)).x() > title->tabBar()->geometry().right());
  CHECK(std::abs(filter->mapTo(title, filter->rect().center()).y() - title->height() / 2) <= 2);
  CHECK(filter->width() <= ui::kFilterWidth);
  // The area's own buttons are under its ···, which the bar keeps at the right.
  auto* more = title->findChild<QToolButton*>(QStringLiteral("PanelMore"));
  REQUIRE(more != nullptr);
  CHECK(more->isVisible());
  CHECK(more->geometry().right() > filter->mapTo(title, QPoint(filter->width(), 0)).x());
  // Another panel in front of the area: the first one's bar goes home, over its panel.
  docks->addDockWidgetTabToArea(project, functions->dockAreaWidget());
  functions->dockAreaWidget()->setCurrentDockWidget(project);
  settle();
  CHECK(functions->widget()->isAncestorOf(filter));
  CHECK_FALSE(title->isAncestorOf(filter));
  // Back in front beside another tab, it has no room in this narrow area: still over its panel.
  functions->dockAreaWidget()->setCurrentDockWidget(functions);
  settle();
  CHECK(functions->widget()->isAncestorOf(filter));
  // Alone in the area again, it rides.
  project->toggleView(false);
  settle();
  CHECK(title->isAncestorOf(filter));
  // The keyboard in it: the panel has the keys, for the docks too.
  window.activateWindow();
  QApplication::setActiveWindow(&window);
  filter->setFocus(Qt::OtherFocusReason);
  settle();
  CHECK(docks->focusedDockWidget() == functions);
  CHECK(functions->tabWidget()->property("focused").toBool());
  // Floating alone, its window has no area title bar: over its panel again.
  functions->setFloating();
  settle();
  CHECK(functions->widget()->isAncestorOf(filter));
  CHECK(filter->isVisible());

  // Call trees: Expand, Refresh and Options are rare, under ···; the pin stays.
  trees->toggleView(true);
  trees->dockAreaWidget()->setCurrentDockWidget(trees);
  settle();
  ads::CDockAreaTitleBar* trees_title = trees->dockAreaWidget()->titleBar();
  auto* trees_more = trees_title->findChild<QToolButton*>(QStringLiteral("PanelMore"));
  REQUIRE(trees_more != nullptr);
  QStringList shown;
  for (auto* b : trees_title->findChildren<QToolButton*>()) {
    if (b->isVisible() && !b->toolTip().isEmpty() && b != trees_more) shown << b->toolTip();
  }
  CHECK_FALSE(shown.contains(QStringLiteral("Options")));
  QStringList entries;
  QTimer::singleShot(0, [&] {
    if (auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget())) {
      for (QAction* a : menu->actions()) {
        if (!a->isSeparator()) entries << a->text();
      }
      menu->close();
    }
  });
  trees_more->click();
  CHECK(entries.contains(QStringLiteral("Options")));
  CHECK((entries.contains(QStringLiteral("Close Group")) || entries.contains(QStringLiteral("Close"))));
}

TEST_CASE("the program panels' bars come first, over the panel or beside the tabs; Results and Overlays say when they have nothing to show, and offer what fills them" * doctest::timeout(300)) {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  ads::CDockManager* docks = window.dock_manager();
  ui::ProgramPanels& panels = window.program_panels();
  const auto settle = [] {
    for (int i = 0; i < 6; ++i) QCoreApplication::processEvents();
  };
  // The panel in front of its area, its bar taken out as a header (not left bare).
  const auto front = [&](const char* id) {
    ads::CDockWidget* dock = docks->findDockWidget(QString::fromLatin1(id));
    REQUIRE(dock != nullptr);
    dock->toggleView(true);
    REQUIRE(dock->dockAreaWidget() != nullptr);
    dock->dockAreaWidget()->setCurrentDockWidget(dock);
    settle();
    CHECK_FALSE(dock->property("bare_panel").toBool());
    return dock;
  };
  // A panel's bar wherever it rides: over its panel, or in its area's title bar while in front.
  const auto header_of = [&](const char* id) -> QWidget* {
    ads::CDockWidget* dock = front(id);
    QWidget* header = window.panel_header(dock);
    if (header != nullptr) CHECK((header->parentWidget() == dock->widget() || dock->dockAreaWidget()->titleBar()->isAncestorOf(header)));
    return header;
  };
  const auto tips = [](const QWidget* header) {
    QStringList out;
    for (const auto* w : header->findChildren<QWidget*>()) {
      if (!w->toolTip().isEmpty()) out << w->toolTip();
    }
    return out;
  };

  // Classes: the filter, Recover Classes and the graph; the review banner stays in the panel.
  {
    QWidget* header = header_of("classes");
    REQUIRE(header != nullptr);
    auto* filter = header->findChild<QLineEdit*>(QStringLiteral("PanelFilter"));
    REQUIRE(filter != nullptr);
    CHECK(filter->placeholderText() == QStringLiteral("Filter…"));
    CHECK(tips(header).contains(QStringLiteral("Recover Classes…")));
    CHECK(tips(header).contains(QStringLiteral("Class hierarchy graph")));
    auto* banner = panels.classes()->findChild<QWidget*>(QStringLiteral("classesReviewBanner"));
    REQUIRE(banner != nullptr);
    CHECK_FALSE(header->isAncestorOf(banner));
  }
  // Data Type Preview: its actions as the bar's buttons, still the panel's, and where it reads.
  {
    ui::ValuePreviewPanel* preview = panels.value_preview();
    QWidget* header = header_of("data_type_preview");
    REQUIRE(header != nullptr);
    CHECK(header->isAncestorOf(preview->where()));
    CHECK(preview->where()->text().isEmpty());
    QStringList actions;
    for (const auto* b : header->findChildren<QToolButton*>()) {
      if (b->defaultAction() != nullptr && b->defaultAction()->parent() == preview) actions << b->defaultAction()->objectName();
    }
    actions.sort();
    CHECK(actions == QStringList{QStringLiteral("preview_add"), QStringLiteral("preview_apply"), QStringLiteral("preview_copy"), QStringLiteral("preview_delete"),
                                 QStringLiteral("preview_pin"), QStringLiteral("preview_settings")});
  }
  // Program Trees: the tree shown, the filter, the trees' menu and the follow toggle, one row.
  {
    QWidget* header = header_of("program_trees");
    REQUIRE(header != nullptr);
    CHECK(header->findChild<QLineEdit*>(QStringLiteral("PanelFilter")) != nullptr);
    const QStringList shown = tips(header);
    CHECK(shown.contains(QStringLiteral("The program tree shown")));
    CHECK(shown.contains(QStringLiteral("Trees: make, rename or delete a tree")));
    CHECK(shown.contains(QStringLiteral("Follow the Cursor")));
  }
  // Search: the mode, the text, the history and Search; instructions a line go under the bar.
  {
    ui::SearchPanel* search = panels.search();
    QWidget* header = header_of("search");
    REQUIRE(header != nullptr);
    CHECK(header->findChild<ui::ProgressButton*>() != nullptr);
    CHECK(header->findChild<QLineEdit*>(QStringLiteral("PanelFilter")) != nullptr);
    CHECK(tips(header).contains(QStringLiteral("Search history: the searches kept in this project")));
    search->set_mode(ui::SearchPanel::Mode::Instructions);
    settle();
    auto* lines = search->findChild<QPlainTextEdit*>();
    REQUIRE(lines != nullptr);
    CHECK(lines->isVisible());
    CHECK_FALSE(header->isAncestorOf(lines));
    search->set_mode(ui::SearchPanel::Mode::Bytes);
  }
  // Results and Overlays: their bars, and with no program the empty state says so.
  const auto stack_of = [](const QWidget* panel) {
    auto* stack = panel->findChild<ui::EmptyStack*>();
    REQUIRE(stack != nullptr);
    return stack;
  };
  {
    QWidget* header = header_of("sarif");
    REQUIRE(header != nullptr);
    for (const char* name : {"SarifOpen", "SarifLevel", "PanelFilter"}) CHECK(header->findChild<QWidget*>(QString::fromLatin1(name)) != nullptr);
    const ui::EmptyStack* stack = stack_of(panels.sarif());
    CHECK_FALSE(stack->showing_content());
    CHECK(stack->state()->isVisible());
    CHECK(stack->state()->title() == QStringLiteral("No program open"));
    CHECK(stack->state()->buttons().isEmpty());
  }
  {
    QWidget* header = header_of("overlays");
    REQUIRE(header != nullptr);
    CHECK(tips(header).contains(QStringLiteral("Import Coverage… (drcov, module+offset, address lists)")));
    const ui::EmptyStack* stack = stack_of(panels.overlays());
    CHECK_FALSE(stack->showing_content());
    CHECK(stack->state()->isVisible());
    CHECK(stack->state()->title() == QStringLiteral("No program open"));
  }

  // With a program: Results offers Open SARIF Log until a log is read; Overlays shows its layers.
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (!std::filesystem::exists(raw / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir d;
  std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.open_program(path);
  REQUIRE(QTest::qWaitFor([&] { return window.has_program(path); }, 120000));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(QTest::qWaitFor([&] { return tab->view() != nullptr; }, 120000));
  settle();
  {
    front("sarif");
    ui::SarifPanel* sarif = panels.sarif();
    const ui::EmptyStack* stack = stack_of(sarif);
    REQUIRE(QTest::qWaitFor([&] { return stack->state()->title() == QStringLiteral("No results"); }, 10000));
    CHECK_FALSE(stack->showing_content());
    REQUIRE(stack->state()->buttons().size() == 1);
    CHECK(stack->state()->buttons()[0]->text() == QStringLiteral("Open SARIF Log…"));
    d.write("results.sarif", R"({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "checker"}}, "results": [
      {"ruleId": "N1", "message": {"text": "nowhere"}, "locations": [{"physicalLocation": {"address": {"absoluteAddress": 16, "fullyQualifiedName": "NOSUCH"}}}]}]}]})");
    REQUIRE(sarif->open_log(QString::fromStdString((d.path() / "results.sarif").string())).isEmpty());
    CHECK(stack->showing_content());
    CHECK(sarif->shown_rows() == 1);
    sarif->close_current();
    CHECK_FALSE(stack->showing_content());
    CHECK(stack->state()->title() == QStringLiteral("No results"));
  }
  {
    front("overlays");
    const ui::EmptyStack* stack = stack_of(panels.overlays());
    CHECK(QTest::qWaitFor([&] { return stack->showing_content(); }, 10000));
    CHECK(panels.overlays()->layers()->topLevelItemCount() > 0);
  }
}

TEST_CASE("Go to anything's rows: a function's signature after its name, Alt+Enter to peek, Tab to the next kind" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (!std::filesystem::exists(raw / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir d;
  std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
  const auto wait_for = [](const std::function<bool()>& done, int ms = 120000) {
    QElapsedTimer t;
    t.start();
    while (!done() && t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    return done();
  };
  Gui gui;
  ui::MainWindow& window = *gui.window;
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.resize(1500, 900);
  window.show();
  QApplication::setActiveWindow(&window);
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  ui::ListingView* listing = tab->view();
  auto* go_to = window.findChild<ui::GoToPopup*>();
  REQUIRE(go_to != nullptr);
  QLineEdit* box = window.omnibox();
  box->setFocus();
  const auto type = [&](const QString& text) {
    box->setText(text);
    Q_EMIT box->textEdited(text);
  };
  const auto key = [&](int k, Qt::KeyboardModifiers mods = Qt::NoModifier) {
    QKeyEvent press(QEvent::KeyPress, k, mods);
    QCoreApplication::sendEvent(box, &press);
  };
  // A function by name: its signature quiet after it, without the name.
  std::string name;
  program::Address entry;
  for (const listing::ListingModel::Place& place : listing->model().places()) {
    if (place.kind == listing::ListingModel::Place::Kind::Function && place.name.size() > 4 && !place.name.starts_with("FUN_") && listing->model().function_at(place.address) != nullptr) {
      name = place.name;
      entry = place.address;
      break;
    }
  }
  REQUIRE_FALSE(name.empty());
  type(QString::fromStdString("@" + name));
  REQUIRE(go_to->isVisible());
  const QStringList rows = go_to->rows();
  int at = -1;
  for (int i = 0; i < rows.size(); ++i) {
    if (rows[i] == QStringLiteral("Function\t%1\t%2").arg(QString::fromStdString(name), QString::fromStdString(program::ghidra_address_string(entry)))) at = i;
  }
  REQUIRE(at >= 0);
  const QString signature = go_to->quiet(at);
  CHECK(signature.contains(QLatin1Char('(')));
  CHECK_FALSE(signature.contains(QString::fromStdString(name)));
  // Alt+Enter: the listing goes there; the list and the box stay, the keyboard in it.
  auto* list = go_to->findChild<QListWidget*>();
  REQUIRE(list != nullptr);
  list->setCurrentRow(at);
  listing->go_to(listing->model().functions().all().front().entry == entry ? listing->model().functions().all().back().entry : listing->model().functions().all().front().entry);
  key(Qt::Key_Return, Qt::AltModifier);
  CHECK(listing->cursor_address() == entry);
  CHECK(go_to->isVisible());
  CHECK(box->text() == QString::fromStdString("@" + name));
  // Tab: the first row of the next kind.
  type(QStringLiteral("a"));
  REQUIRE(go_to->isVisible());
  const QStringList mixed = go_to->rows();
  list->setCurrentRow(0);
  const QString first_kind = mixed.front().section(QLatin1Char('\t'), 0, 0);
  int next = -1;
  for (int i = 1; i < mixed.size() && next < 0; ++i) {
    if (const QString kind = mixed[i].section(QLatin1Char('\t'), 0, 0); !kind.isEmpty() && kind != first_kind) next = i;  // the list's own words have none
  }
  key(Qt::Key_Tab);
  CHECK(list->currentRow() == (next < 0 ? 0 : next));
  CHECK(box->hasFocus());
  key(Qt::Key_Escape);
  box->clear();
}

TEST_CASE("About: the icon and the wordmark, the version, the Ghidra it reads; rows for the commands that tell more, and the details copied") {
  Gui gui;
  const auto rows = [](const QDialog& d) {
    QStringList names;
    for (const QPushButton* b : d.findChildren<QPushButton*>(QStringLiteral("AboutRow"))) names << b->accessibleName();
    return names;
  };
  // With no commands, only what it does itself: the details copied (and the licenses, installed).
  ui::AboutDialog bare(*gui.store, "3.14.4", [] { return QStringLiteral("Doctor:\n  ok"); });
  CHECK(bare.findChild<ui::Wordmark*>() != nullptr);
  CHECK_FALSE(bare.findChild<ui::Wordmark*>()->working());
  const std::string_view version = geryon_version();
  auto* shown = bare.findChild<QLabel*>(QStringLiteral("AboutVersion"));
  REQUIRE(shown != nullptr);
  CHECK(shown->text() == "Version " + QString::fromUtf8(version.data(), static_cast<qsizetype>(version.size())));
  REQUIRE(bare.findChild<QLabel*>(QStringLiteral("AboutGhidra")) != nullptr);
  CHECK(bare.findChild<QLabel*>(QStringLiteral("AboutGhidra"))->text().contains("Ghidra"));
  CHECK(rows(bare).contains("Copy version details"));
  CHECK_FALSE(rows(bare).contains("Shortcut cheatsheet"));
  // Copy version details: the bug report's text, as before.
  for (QPushButton* b : bare.findChildren<QPushButton*>(QStringLiteral("AboutRow"))) {
    if (b->accessibleName() == "Copy version details") b->click();
  }
  CHECK(QGuiApplication::clipboard()->text() == bare.report());
  CHECK(bare.report().contains("\nPython: 3.14.4\n"));
  // From the window: the rows run their commands.
  ui::AboutDialog about(*gui.store, "3.14.4", {}, nullptr, &gui.window->commands());
  CHECK(rows(about).contains("Scripting reference"));
  CHECK(rows(about).contains("Shortcut cheatsheet"));
  CHECK(rows(about).contains("Installed processors"));
  bool ran = false;
  QAction* keys = gui.window->commands().action(QStringLiteral("help.shortcuts"));
  REQUIRE(keys != nullptr);
  QObject::disconnect(keys, &QAction::triggered, nullptr, nullptr);
  QObject::connect(keys, &QAction::triggered, keys, [&] { ran = true; });
  for (QPushButton* b : about.findChildren<QPushButton*>(QStringLiteral("AboutRow"))) {
    if (b->accessibleName() == "Shortcut cheatsheet") b->click();
  }
  CHECK(ran);
}

TEST_CASE("the start page: the ways to start, where work stopped, the recent projects as cards with what's in them, the keys worth knowing") {
  using namespace std::chrono_literals;
  // What's kept of a project beside it, and read back.
  TempDir d;
  const project::Locator alpha{d.path(), "alpha"};
  ui::ProjectFacts facts;
  facts.opened = QDateTime::currentDateTime().addDays(-1);
  facts.programs = 3;
  facts.architectures = {"x86-64"};
  facts.formats = {"ELF"};
  facts.recent = {"ls", "cat"};
  facts.last = {"/alpha/ls", "ls", "main+0x10", "00101010", QDateTime::currentDateTime()};
  ui::write_project_facts(alpha, facts);
  CHECK(std::filesystem::exists(alpha.sidecar() / "ui" / "start.json"));
  const ui::ProjectFacts back = ui::read_project_facts(alpha);
  CHECK(back.programs == 3);
  CHECK(back.architectures == QStringList{"x86-64"});
  CHECK(back.formats == QStringList{"ELF"});
  CHECK(back.recent == QStringList{"ls", "cat"});
  CHECK(back.last.where == "main+0x10");
  CHECK(back.last.address == "00101010");
  CHECK(back.opened.date() == facts.opened.date());
  CHECK(ui::read_project_facts(project::Locator{d.path(), "never"}).programs == -1);
  // How the cards name things.
  CHECK(ui::architecture_of("x86:LE:64:default") == "x86-64");
  CHECK(ui::architecture_of("x86:LE:32:default") == "x86");
  CHECK(ui::architecture_of("AARCH64:LE:64:v8A") == "AARCH64");
  CHECK(ui::architecture_of("") == "");
  CHECK(ui::format_of("Executable and Linking Format (ELF)") == "ELF");
  CHECK(ui::format_of("Raw Binary") == "Raw Binary");
  const QDateTime now(QDate(2026, 12, 12), QTime(12, 0));
  CHECK(ui::when_words(now.addSecs(-60), now) == "today");
  CHECK(ui::when_words(now.addDays(-1), now) == "yesterday");
  CHECK(ui::when_words(now.addDays(-3), now) == "3 days ago");
  CHECK(ui::when_words(now.addDays(-8), now) == "last week");
  CHECK(ui::when_words(now.addDays(-20), now) == "2 weeks ago");
  CHECK(ui::when_words(QDateTime(QDate(2026, 3, 1), QTime(9, 0)), now) == "in " + QLocale().monthName(3));
  CHECK(ui::when_words(QDateTime(QDate(2025, 3, 1), QTime(9, 0)), now) == "in " + QLocale().monthName(3) + " 2025");
  CHECK(ui::when_words({}, now).isEmpty());

  // The page: a card for each recent project, the missing one too.
  Gui gui;
  std::vector<project::RecentProject> list{{alpha, false, true}, {project::Locator{d.path(), "gone"}, false, false}};
  ui::RecentProjectsService service{[&] { return list; }, {}, [&](const project::Locator& l) {
                                      std::erase_if(list, [&](const project::RecentProject& r) { return r.locator.name == l.name; });
                                    }};
  ui::WelcomePage page(gui.window->commands(), service);
  page.resize(1400, 1000);
  page.show();
  CHECK(page.cards() == QStringList{"alpha", "gone"});
  CHECK(page.left_off().contains("main+0x10"));
  CHECK(page.left_off().contains("<b>ls</b>"));
  CHECK(page.left_off().contains("alpha"));
  // A card: its formats and architectures, how many programs, the last ones opened.
  QWidget* card = nullptr;
  for (QWidget* w : page.findChildren<QWidget*>(QStringLiteral("ProjectCard"))) {
    if (w->accessibleName() == "alpha") card = w;
  }
  REQUIRE(card != nullptr);
  QStringList chips;
  for (const ui::Chip* c : card->findChildren<ui::Chip*>()) chips << c->text();
  CHECK(chips == QStringList{"x86-64", "ELF"});
  QStringList texts;
  for (const QLabel* l : card->findChildren<QLabel*>()) texts << l->text() << l->toolTip();
  CHECK(texts.contains("3 programs"));
  CHECK(texts.contains("yesterday"));
  CHECK(texts.contains("Last opened: ls, cat"));
  // Filtered as typed.
  auto* filter = page.findChild<QLineEdit*>();
  REQUIRE(filter != nullptr);
  filter->setText("alp");
  CHECK(page.cards() == QStringList{"alpha"});
  filter->clear();
  CHECK(page.cards() == QStringList{"alpha", "gone"});
  // A card opens its project; a missing one doesn't.
  QSignalSpy opened(&page, &ui::WelcomePage::open_requested);
  QCoreApplication::processEvents();  // the cards the filter replaced, gone
  for (QWidget* w : page.findChildren<QWidget*>(QStringLiteral("ProjectCard"))) {
    if (w->accessibleName() == "gone") QTest::mouseClick(w, Qt::LeftButton);
  }
  CHECK(opened.isEmpty());
  for (QWidget* w : page.findChildren<QWidget*>(QStringLiteral("ProjectCard"))) {
    if (w->accessibleName() == "alpha") QTest::mouseClick(w, Qt::LeftButton);
  }
  REQUIRE(opened.size() == 1);
  CHECK(opened[0][0].toString().toStdString() == alpha.marker().string());
  // Continue: the project, the program, the place.
  QSignalSpy resumed(&page, &ui::WelcomePage::continue_requested);
  auto* resume = page.findChild<QPushButton*>(QStringLiteral("StartContinue"));
  REQUIRE(resume != nullptr);
  resume->click();
  REQUIRE(resumed.size() == 1);
  CHECK(resumed[0][0].toString().toStdString() == alpha.marker().string());
  CHECK(resumed[0][1].toString() == "/alpha/ls");
  CHECK(resumed[0][2].toString() == "00101010");
  // The ways to start, as the commands are now: no project, nothing to import into.
  std::map<QString, QPushButton*> starts;
  for (QPushButton* b : page.findChildren<QPushButton*>(QStringLiteral("StartRow"))) starts[b->accessibleName()] = b;
  REQUIRE(starts.size() == 5);
  CHECK(starts.contains(QStringLiteral("New project…")));
  CHECK(starts.contains(QStringLiteral("Restore a Ghidra archive (.gar)…")));
  CHECK(starts.at(QStringLiteral("New project…"))->isEnabled());
  CHECK_FALSE(starts.at(QStringLiteral("Import a file into a project…"))->isEnabled());
  CHECK(starts.at(QStringLiteral("Import a file into a project…"))->toolTip() == QStringLiteral("Open or make a project first"));
  // The keys worth knowing, as bound.
  page.refresh_keys(QStringLiteral("Ghidra"));
  QWidget* keys = page.findChild<QWidget*>(QStringLiteral("StartKeys"));
  REQUIRE(keys != nullptr);
  CHECK_FALSE(keys->findChildren<ui::KeyCaps*>().isEmpty());
  CHECK(page.findChild<QLabel*>(QStringLiteral("StartSection"), Qt::FindChildrenRecursively) != nullptr);
  // Dropped files go to the window to open.
  QSignalSpy dropped(&page, &ui::WelcomePage::files_dropped);
  QMimeData mime;
  mime.setUrls({QUrl::fromLocalFile(QStringLiteral("/somewhere/b.gpr")), QUrl::fromLocalFile(QStringLiteral("/somewhere/a.out"))});
  QDropEvent drop(QPointF(20, 20), Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
  static_cast<QObject&>(page).event(&drop);  // as a drag would bring it: QApplication passes on drops only in a drag
  REQUIRE(dropped.size() == 1);
  CHECK(dropped[0][0].toStringList() == QStringList{"/somewhere/b.gpr", "/somewhere/a.out"});
  // Narrow, one column of cards.
  page.resize(700, 1000);
  QCoreApplication::processEvents();
  QWidget* first = nullptr;
  QWidget* second = nullptr;
  for (QWidget* w : page.findChildren<QWidget*>(QStringLiteral("ProjectCard"))) {
    if (w->accessibleName() == "alpha" && w->isVisible()) first = w;
    if (w->accessibleName() == "gone" && w->isVisible()) second = w;
  }
  REQUIRE(first != nullptr);
  REQUIRE(second != nullptr);
  CHECK(first->x() == second->x());
  CHECK(second->y() > first->y());
}

TEST_CASE("the start page learns of a project as it's used: what it holds, the programs opened, where work stopped; Continue goes back there" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (!std::filesystem::exists(raw / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir d;
  std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const project::Locator here{d.path(), stem};
  const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
  const auto wait_for = [](const std::function<bool()>& done, int ms = 120000) {
    QElapsedTimer t;
    t.start();
    while (!done() && t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    return done();
  };
  std::vector<project::RecentProject> recent;  // outlives the window, which reads it to the end
  Gui gui(ui::RecentProjectsService{[&] { return recent; }, [&](const project::Locator& l) { recent = {{l, false, true}}; }, {}});
  ui::MainWindow& window = *gui.window;
  REQUIRE(window.open_project(here.marker()));
  REQUIRE(recent.size() == 1);
  // Opened: when, and how many programs.
  ui::ProjectFacts facts = ui::read_project_facts(here);
  CHECK(facts.opened.date() == QDate::currentDate());
  CHECK(facts.programs > 1);
  window.resize(1500, 900);
  window.show();
  window.open_program(path);
  // While it's read, the wordmark at work over "Opening"; gone with the reading.
  if (!window.editor().tabs().empty() && window.editor().tabs()[0]->view() == nullptr) {
    const auto* mark = window.editor().tabs()[0]->findChild<ui::Wordmark*>();
    REQUIRE(mark != nullptr);
    CHECK(mark->working());
  }
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  CHECK(tab->findChild<ui::Wordmark*>() == nullptr);
  // Read: its architecture and format, first among the programs opened.
  facts = ui::read_project_facts(here);
  CHECK(facts.architectures == QStringList{"Xtensa"});
  CHECK(facts.formats == QStringList{"ELF"});
  CHECK(facts.recent == QStringList{"strings.o"});
  // Closed: where the cursor was, at a function by its name.
  ui::ListingView* listing = tab->view();
  const listing::ListingModel& model = listing->model();
  std::vector<std::pair<std::string, program::Address>> functions;
  for (const listing::ListingModel::Place& p : model.places()) {
    if (p.kind == listing::ListingModel::Place::Kind::Function) functions.emplace_back(p.name, p.address);
  }
  REQUIRE(functions.size() >= 2);
  listing->go_to(functions[0].second);
  window.commands().action(QStringLiteral("tab.close"))->trigger();
  REQUIRE(wait_for([&] { return window.editor().tabs().empty(); }, 10000));
  facts = ui::read_project_facts(here);
  CHECK(facts.last.program == path);
  CHECK(facts.last.name == "strings.o");
  CHECK(facts.last.where.toStdString() == functions[0].first);
  CHECK(facts.last.address.toStdString() == program::ghidra_address_string(functions[0].second));
  // The page shows it again; Continue opens the program at the place kept (moved here to another
  // function: reopened, the program would be back at the first by itself).
  facts.last.address = QString::fromStdString(program::ghidra_address_string(functions[1].second));
  ui::write_project_facts(here, facts);
  auto* page = qobject_cast<ui::WelcomePage*>(window.editor().welcome());
  REQUIRE(page != nullptr);
  REQUIRE(wait_for([&] { return page->isVisible(); }, 5000));
  page->refresh();
  CHECK(page->left_off().contains("strings.o"));
  page->findChild<QPushButton*>(QStringLiteral("StartContinue"))->click();
  REQUIRE(wait_for([&] { return window.has_program(path) && window.current_view() != nullptr && window.current_view()->cursor_address() == functions[1].second; }));
}

TEST_CASE("at appearance.motion all what opens comes in: a widget, the toast, a popover, a panel, the rail's mark; at the default nothing moves") {
  struct Level {
    ui::MotionLevel was = ui::current_motion();
    ~Level() { ui::set_current_motion(was); }
  } level;
  const auto moving = [](const QWidget* w) { return !w->findChildren<QVariantAnimation*>(QStringLiteral("MotionIn"), Qt::FindDirectChildrenOnly).isEmpty(); };
  const auto settle = [&](const QWidget* w) {
    QElapsedTimer t;
    t.start();
    while (moving(w) && t.elapsed() < 3000) QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    return !moving(w);
  };
  QWidget host;
  host.resize(400, 300);
  host.show();
  // The default: nothing.
  ui::set_current_motion(ui::MotionLevel::Flash);
  auto* still = new QWidget(&host);
  still->setGeometry(5, 5, 50, 20);
  still->show();
  ui::motion_in(still, ui::Motion::Standard, QPoint(0, 10));
  CHECK_FALSE(moving(still));
  CHECK(still->pos() == QPoint(5, 5));
  CHECK(still->graphicsEffect() == nullptr);
  // At all: faded and moved in, and at the end as if it had simply shown.
  ui::set_current_motion(ui::MotionLevel::All);
  auto* in = new QWidget(&host);
  in->setGeometry(5, 5, 50, 20);
  in->show();
  ui::motion_in(in, ui::Motion::Standard, QPoint(0, 10));
  CHECK(moving(in));
  CHECK(in->pos() == QPoint(5, 15));
  CHECK(in->graphicsEffect() != nullptr);
  REQUIRE(settle(in));
  CHECK(in->pos() == QPoint(5, 5));
  CHECK(in->graphicsEffect() == nullptr);
  // Placed again on the way, it stays where it was put.
  ui::motion_in(in, ui::Motion::Standard, QPoint(0, 10));
  in->move(50, 60);
  REQUIRE(settle(in));
  CHECK(in->pos() == QPoint(50, 60));

  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1200, 800);
  window.show();
  QCoreApplication::processEvents();
  ui::set_current_motion(ui::MotionLevel::All);  // the window set it from appearance.motion
  // The toast rises into its place.
  ui::Toast* toast = ui::Toast::pop(&window, QStringLiteral("Saved"));
  CHECK(moving(toast));
  REQUIRE(settle(toast));
  const QPoint landed = toast->pos();
  ui::set_current_motion(ui::MotionLevel::Flash);  // the same toast shown without motion: in the same place
  ui::Toast* plain = ui::Toast::pop(&window, QStringLiteral("Saved"));
  CHECK_FALSE(moving(plain));
  CHECK(plain->pos() == landed);
  ui::set_current_motion(ui::MotionLevel::All);
  // A popover drops in from what opened it.
  auto* anchor = new QPushButton(QStringLiteral("anchor"), &host);
  anchor->show();
  auto* popover = new ui::Popover(anchor);
  popover->body()->addWidget(new QLabel(QStringLiteral("inside")));
  popover->open_at(anchor);
  CHECK(moving(popover));
  REQUIRE(settle(popover));
  CHECK(popover->windowOpacity() == 1.0);
  popover->close();
  // A panel opened from the rail fades in, and the rail's mark for it grows.
  QAction* bookmarks = window.commands().action(QStringLiteral("view.panel.bookmarks"));  // on the rail
  REQUIRE(bookmarks != nullptr);
  ads::CDockWidget* dock = window.dock_manager()->findDockWidget(QStringLiteral("bookmarks"));
  REQUIRE(dock != nullptr);
  REQUIRE(dock->isClosed());
  bookmarks->trigger();
  CHECK(moving(dock->widget()));
  REQUIRE(settle(dock->widget()));
  CHECK(dock->widget()->graphicsEffect() == nullptr);
  QCoreApplication::processEvents();
  bool grew = false;
  QElapsedTimer t;
  t.start();
  while (!grew && t.elapsed() < 2000) {
    for (QWidget* marks : window.findChildren<QWidget*>(QStringLiteral("RailMarks"))) grew = grew || moving(marks);
    QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
  }
  CHECK(grew);
}

TEST_CASE("one row design for the tables: a kind before the name, sizes as bars, other addresses as links, the cursor's row marked, the counts in the footer") {
  Gui gui;
  const ui::ThemeManager& theme = *gui.themes;
  ui::TablePanel panel(*gui.store, "functions", QStringLiteral("nothing yet"));
  panel.set_noun(QStringLiteral("functions"), QStringLiteral("function"));
  program::AddressSpace ram;
  ram.name = "ram";
  struct Row {
    const char* name;
    ui::Kind kind;
    bool generic;
    std::uint64_t at, size, calls;
  };
  // A size far over the rest doesn't squash the others' bars: they're scaled to the 95th percentile.
  const std::vector<Row> rows = {{"parse_record", ui::Kind::Function, false, 0x1000, 100, 0x1300},
                                 {"FUN_00001100", ui::Kind::Function, true, 0x1100, 50, 0x1100},
                                 {"malloc", ui::Kind::Thunk, false, 0x1200, 6, 0},
                                 {"main", ui::Kind::Function, false, 0x1300, 1000, 0x1000},
                                 {"log_error", ui::Kind::Function, false, 0x1400, 80, 0}};
  const auto row = [&rows](int r) -> const Row& { return rows[static_cast<std::size_t>(r)]; };
  const auto address = [&ram](std::uint64_t offset) { return program::Address{&ram, offset}; };
  ui::TableRows t;
  t.count = static_cast<int>(rows.size());
  // The row's buttons take its last cell's end under the mouse: the links before it.
  t.columns = {
      {"name", "Name", [&](int r) { return QString::fromLatin1(row(r).name); }},
      {"location", "Location", [&](int r) { return QString::number(row(r).at, 16); }},
      {"calls", "Calls", [&](int r) { return row(r).calls != 0 ? QString::number(row(r).calls, 16) : QString(); }},
      {"size", "Size", [&](int r) { return QString::number(row(r).size); }, {}, true},
  };
  t.columns[1].look = ui::CellLook::Address;
  t.columns[1].sort_address = [&](int r) { return address(row(r).at); };
  t.columns[2].look = ui::CellLook::Address;
  t.columns[2].sort_address = [&](int r) { return row(r).calls != 0 ? address(row(r).calls) : program::Address{}; };
  t.columns[3].look = ui::CellLook::Bar;
  t.columns[3].sort_number = [&](int r) { return static_cast<std::int64_t>(row(r).size); };
  t.address = [&](int r) { return std::optional(address(row(r).at)); };
  t.kind = [&](int r) { return std::optional(ui::RowKind{row(r).kind, row(r).generic}); };
  t.named = "name";
  t.summary = [] { return QStringList{QStringLiteral("1 unnamed")}; };
  t.all_columns = true;
  t.stretch = "name";
  panel.set_rows(std::move(t));
  panel.resize(640, 300);
  panel.show();
  QCoreApplication::processEvents();
  QTreeView* view = panel.view();
  QAbstractItemModel* m = view->model();
  REQUIRE(m->columnCount() == 4);
  REQUIRE(panel.delegate() != nullptr);
  CHECK(view->itemDelegate() == panel.delegate());

  // Rows as tall as the density: compact by default, and the setting changes them.
  CHECK(ui::current_density() == ui::Density::Compact);
  CHECK(view->visualRect(m->index(0, 0)).height() == ui::row_height(ui::Density::Compact));
  REQUIRE(gui.store->set(ui::keys::density.name, std::string("regular"), settings::Scope::User));
  for (int i = 0; i < 5; ++i) QCoreApplication::processEvents();
  CHECK(ui::current_density() == ui::Density::Regular);
  CHECK(view->visualRect(m->index(0, 0)).height() == ui::row_height(ui::Density::Regular));
  REQUIRE(gui.store->set(ui::keys::density.name, std::string("compact"), settings::Scope::User));
  for (int i = 0; i < 5; ++i) QCoreApplication::processEvents();
  CHECK(view->visualRect(m->index(0, 0)).height() == ui::row_height(ui::Density::Compact));

  // The kind before the name; a name nobody gave is marked so.
  CHECK(m->index(0, 0).data(ui::KindRole).toInt() == static_cast<int>(ui::Kind::Function));
  CHECK(m->index(2, 0).data(ui::KindRole).toInt() == static_cast<int>(ui::Kind::Thunk));
  CHECK_FALSE(m->index(0, 0).data(ui::GenericRole).toBool());
  CHECK(m->index(1, 0).data(ui::GenericRole).toBool());
  CHECK_FALSE(m->index(0, 1).data(ui::KindRole).isValid());  // only in the name's column
  // Sizes as bars, to the 95th percentile: 100 here, so main's 1000 is a full bar and 50 half.
  CHECK(m->index(1, 3).data(ui::BarRole).toDouble() == doctest::Approx(0.5));
  CHECK(m->index(3, 3).data(ui::BarRole).toDouble() == doctest::Approx(1.0));
  CHECK(m->index(2, 3).data(ui::BarRole).toDouble() == doctest::Approx(0.06));
  // Another address is a link; the row's own isn't.
  CHECK(m->index(0, 2).data(ui::LinkRole).toBool());
  CHECK_FALSE(m->index(1, 2).data(ui::LinkRole).toBool());
  CHECK_FALSE(m->index(0, 1).data(ui::LinkRole).toBool());

  // The counts in the footer, not beside the filter, which only says what it is.
  auto* filter = panel.findChild<QLineEdit*>(QStringLiteral("PanelFilter"));
  auto* count = panel.findChild<QLabel*>(QStringLiteral("PanelCount"));
  auto* selected = panel.findChild<QLabel*>(QStringLiteral("PanelSelected"));
  REQUIRE(filter != nullptr);
  REQUIRE(count != nullptr);
  REQUIRE(selected != nullptr);
  CHECK(filter->placeholderText() == QStringLiteral("Filter…"));
  CHECK(count->parentWidget()->objectName() == QStringLiteral("TableFooter"));
  CHECK(count->parentWidget()->isVisible());
  CHECK(count->mapTo(&panel, QPoint(0, 0)).y() > view->mapTo(&panel, QPoint(0, view->height())).y() - 1);
  CHECK(count->text() == QStringLiteral("5 functions · 1 unnamed"));
  CHECK(selected->text().isEmpty());
  view->selectionModel()->select(m->index(0, 0), QItemSelectionModel::Select | QItemSelectionModel::Rows);
  view->selectionModel()->select(m->index(2, 0), QItemSelectionModel::Select | QItemSelectionModel::Rows);
  CHECK(selected->text() == QStringLiteral("2 selected"));
  view->selectionModel()->clearSelection();
  // Filtered: how many of them, and where each matches.
  panel.set_filter(QStringLiteral("ma"));
  CHECK(count->text() == QStringLiteral("2 of 5 functions"));
  int main_row = -1;
  for (int r = 0; r < m->rowCount(); ++r) {
    if (m->index(r, 0).data().toString() == "main") main_row = r;
  }
  REQUIRE(main_row >= 0);
  CHECK(m->index(main_row, 0).data(ui::MatchRole).value<QList<QPoint>>() == QList<QPoint>{QPoint(0, 2)});
  panel.set_filter(QString());
  CHECK_FALSE(m->index(0, 0).data(ui::MatchRole).isValid());
  QCoreApplication::processEvents();

  // A click on another address goes there; on the row's own it only selects.
  QSignalSpy went(&panel, &ui::TablePanel::activated);
  const QRect link = panel.delegate()->link_rect(m->index(0, 2));
  REQUIRE(link.width() > 0);
  QTest::mouseClick(view->viewport(), Qt::LeftButton, {}, link.center());
  REQUIRE(went.size() == 1);
  CHECK(went[0][0].value<program::Address>() == address(0x1300));
  QTest::mouseClick(view->viewport(), Qt::LeftButton, {}, panel.delegate()->link_rect(m->index(1, 2)).center());
  CHECK(went.size() == 1);
  CHECK(view->selectionModel()->isRowSelected(1, {}));

  // The row's buttons at its end: go there, and its menu.
  QSignalSpy menu(&panel, &ui::TablePanel::context_requested);
  const auto [go, more] = panel.delegate()->button_rects(m->index(4, 3));
  REQUIRE(go.width() > 0);
  CHECK(go.right() < more.left());
  CHECK(more.right() <= view->viewport()->width());
  QTest::mouseMove(view->viewport(), go.center());
  QTest::mouseClick(view->viewport(), Qt::LeftButton, {}, go.center());
  REQUIRE(went.size() == 2);
  CHECK(went[1][0].value<program::Address>() == address(0x1400));
  QTest::mouseClick(view->viewport(), Qt::LeftButton, {}, more.center());
  CHECK(menu.size() == 1);
  CHECK(view->selectionModel()->isRowSelected(4, {}));

  // Drawn: the selection a rounded block set in from the edges; the cursor's row an accent bar.
  const QColor highlight = theme.color("ui.highlight");
  const QColor accent = theme.color("ui.accent");
  view->selectionModel()->clearSelection();
  view->selectionModel()->select(m->index(0, 0), QItemSelectionModel::Select | QItemSelectionModel::Rows);
  panel.set_cursor(address(0x1200));
  CHECK(m->index(2, 0).data(ui::CursorRole).toBool());
  CHECK_FALSE(m->index(0, 0).data(ui::CursorRole).isValid());
  QTest::mouseMove(view->viewport(), QPoint(view->viewport()->width() / 2, view->viewport()->height() - 2));
  QCoreApplication::processEvents();
  const QImage shot = view->viewport()->grab().toImage();
  const double dpr = shot.devicePixelRatio();
  const auto px = [&shot, dpr](int x, int y) { return QColor(shot.pixel(static_cast<int>((x + 0.5) * dpr), static_cast<int>((y + 0.5) * dpr))); };
  const QRect first = view->visualRect(m->index(0, 0));
  const int mid = first.center().y();
  const int inset = ui::space(ui::Space::XS);
  CHECK(px(inset + 2, mid) == highlight);  // before the kind's mark
  CHECK(px(inset - 2, mid) != highlight);  // set in from the view's edge
  CHECK(px(inset, first.top() + 1) != highlight);  // and rounded
  CHECK(px(view->viewport()->width() - inset - 2, mid) == highlight);  // past the size's number
  CHECK(px(view->viewport()->width() - inset + 1, mid) != highlight);
  const QRect cursor = view->visualRect(m->index(2, 0));
  CHECK(px(2, cursor.center().y()) == accent);
  CHECK(px(2, first.center().y()) != accent);
  panel.set_cursor(std::nullopt);
  CHECK_FALSE(m->index(2, 0).data(ui::CursorRole).isValid());

  // Kinds off (panels.symbol_colors): no marks.
  REQUIRE(gui.store->set(ui::keys::panel_symbol_colors.name, false, settings::Scope::User));
  for (int i = 0; i < 5; ++i) QCoreApplication::processEvents();
  CHECK_FALSE(m->index(0, 0).data(ui::KindRole).isValid());
}

TEST_CASE("a narrow table gives its names the room: the other columns give way to their cells, and one the user sized stays") {
  Gui gui;
  ui::TablePanel panel(*gui.store, "functions", QStringLiteral("nothing yet"));
  program::AddressSpace ram;
  ram.name = "ram";
  const QStringList names = {"deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux", "frame_dummy", "parse_record_header"};
  const std::vector<std::int64_t> sizes = {10, 60, 110, 160, 12000};  // one far wider than most
  ui::TableRows t;
  t.count = static_cast<int>(names.size());
  t.columns = {
      {"name", "Name", [&](int r) { return names[r]; }, {}, false, true},
      {"location", "Location", [](int r) { return QStringLiteral("%1").arg(0x101000 + r * 0x40, 8, 16, QChar(u'0')); }, {}, false, true},
      {"size", "Size", [&sizes](int r) { return QString::number(sizes[static_cast<std::size_t>(r)]); }, {}, true},
      {"references", "Refs", [](int r) { return QString::number(r); }, {}, true},
  };
  t.columns[1].look = ui::CellLook::Address;
  t.columns[1].sort_address = [&ram](int r) { return program::Address{&ram, static_cast<std::uint64_t>(0x101000 + r * 0x40)}; };
  t.columns[2].look = ui::CellLook::Bar;
  t.columns[2].sort_number = [&sizes](int r) { return sizes[static_cast<std::size_t>(r)]; };
  t.columns[3].look = ui::CellLook::Count;
  t.all_columns = true;
  t.stretch = "signature";  // not shown: the name takes the room
  panel.set_rows(std::move(t));
  QTreeView* view = panel.view();
  QHeaderView* h = view->header();
  QAbstractItemModel* m = view->model();
  REQUIRE(m->columnCount() == 4);
  const auto settle = [&](int width) {
    panel.resize(width, 300);
    panel.show();
    for (int i = 0; i < 5; ++i) QCoreApplication::processEvents();
    std::vector<int> w;
    for (int i = 0; i < 4; ++i) w.push_back(h->sectionSize(i));
    return w;
  };
  QStyleOptionViewItem option;
  option.initFrom(view->viewport());
  option.font = view->font();
  const auto need = [&](int r, int c) { return panel.delegate()->sizeHint(option, m->index(r, c)).width(); };

  // With room, each is as wide as its header and its cells want.
  const std::vector<int> wide = settle(900);
  CHECK(h->sectionResizeMode(0) == QHeaderView::Stretch);
  CHECK(wide[2] >= h->fontMetrics().horizontalAdvance(QStringLiteral("Size")) + 2 * ui::space(ui::Space::M));
  // Narrow, they give way before the name does: a bar shortens; the addresses and the headers
  // stay whole.
  const std::vector<int> narrow = settle(360);
  CAPTURE(wide[0]);
  CAPTURE(narrow[0]);
  CHECK(narrow[2] < wide[2]);
  CHECK(narrow[3] <= wide[3]);  // only the room around a count goes
  for (int r = 0; r < m->rowCount(); ++r) CHECK(narrow[3] >= panel.delegate()->least_width(option, m->index(r, 3)));
  CHECK(narrow[3] >= h->fontMetrics().horizontalAdvance(QStringLiteral("Refs")) + 2 * ui::space(ui::Space::S));
  CHECK(narrow[1] >= need(0, 1));

  // Whole as drawn: a text a fraction of a pixel wider than its rounded advance isn't cut short.
  for (int r = 0; r < m->rowCount(); ++r) {
    const QModelIndex at = m->index(r, 1);
    const QFont font = at.data(Qt::FontRole).value<QFont>();
    CAPTURE(QFontMetricsF(font).horizontalAdvance(at.data().toString()));
    CHECK(panel.delegate()->link_rect(at).width() >= QFontMetrics(font).horizontalAdvance(at.data().toString()));
  }
  CHECK(narrow[0] > view->viewport()->width() - (wide[1] + wide[2] + wide[3]));
  CHECK(narrow[0] >= need(4, 0));
  // Every size keeps its number and a bar, the widest too.
  for (int r = 0; r < m->rowCount(); ++r) CHECK(narrow[2] >= panel.delegate()->least_width(option, m->index(r, 2)));
  // Narrower still, the last ones go and the name keeps its room; those left keep their headers
  // whole.
  const int name_room = 16 * QFontMetrics(m->index(0, 0).data(Qt::FontRole).value<QFont>()).averageCharWidth();
  int left = 3;
  for (const int width : {320, 280, 240, 200}) {
    CAPTURE(width);
    const std::vector<int> few = settle(width);
    CHECK(few[0] >= name_room);
    int shown = 0;
    for (int i = 1; i < 4; ++i) {
      if (h->isSectionHidden(i)) continue;
      ++shown;
      CHECK(shown == i);  // none before it is gone
      QStyleOptionHeader label;
      label.initFrom(h);
      label.orientation = Qt::Horizontal;
      label.section = i;
      label.text = m->headerData(i, Qt::Horizontal).toString();
      CAPTURE(label.text);
      CHECK(few[static_cast<std::size_t>(i)] >= h->style()->sizeFromContents(QStyle::CT_HeaderSection, &label, QSize(), h).width());
    }
    CHECK(shown <= left);
    left = shown;
  }
  CHECK(left < 3);
  // Wide again, as before.
  CHECK(settle(900) == wide);
  // A column the user sizes keeps that width as the panel changes.
  h->resizeSection(2, 120);
  CHECK(settle(600)[2] == 120);
  CHECK(settle(360)[2] == 120);
  CHECK(settle(200)[2] == 120);  // it doesn't go with the others
}

TEST_CASE("a table's nested rows look like a tree's: indented a level each, a guide from each ancestor, a chevron where they open; chips in a group's color") {
  Gui gui;
  QStandardItemModel model(4, 2);
  // Offset cells nest (a structure's members laid out in place); the other cells don't.
  const std::vector<std::pair<int, int>> nesting = {{0, 2}, {1, 1}, {1, 0}, {0, 0}};
  for (int r = 0; r < 4; ++r) {
    auto* offset = new QStandardItem(QStringLiteral("0x%1").arg(r * 4));
    offset->setData(nesting[static_cast<std::size_t>(r)].first, ui::DepthRole);
    offset->setData(nesting[static_cast<std::size_t>(r)].second, ui::ExpandRole);
    model.setItem(r, 0, offset);
    model.setItem(r, 1, new QStandardItem(QStringLiteral("int")));
  }
  // A kind's chip in its overlay group's color.
  const QColor red(220, 40, 40);
  model.item(3, 1)->setData(static_cast<int>(ui::CellLook::Tags), ui::LookRole);
  model.item(3, 1)->setData(QStringList{QStringLiteral("labels")}, ui::TagsRole);
  model.item(3, 1)->setData(QVariantList{red}, ui::ChipColorsRole);
  QTableView table;
  table.setModel(&model);
  table.verticalHeader()->hide();
  table.setShowGrid(false);
  ui::RowDelegate* rows = ui::use_row_design(&table);
  table.setColumnWidth(0, 160);
  table.setColumnWidth(1, 160);
  table.resize(360, 160);
  table.show();
  for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();

  // A level's indent apiece; the text after the chevron's slot; cells that don't nest have none.
  const QRect top = rows->chevron_rect(model.index(0, 0));
  const QRect member = rows->chevron_rect(model.index(1, 0));
  REQUIRE_FALSE(top.isEmpty());
  CHECK(member.left() - top.left() == top.width());
  CHECK(rows->chevron_rect(model.index(2, 0)).left() == member.left());
  CHECK(rows->chevron_rect(model.index(0, 1)).isEmpty());
  CHECK(rows->link_rect(model.index(1, 0)).left() > member.right());
  QStyleOptionViewItem option;
  option.initFrom(table.viewport());
  CHECK(rows->sizeHint(option, model.index(1, 0)).width() - rows->sizeHint(option, model.index(0, 0)).width() == top.width());

  const QImage image = table.viewport()->grab().toImage();
  const QColor panel = image.pixelColor(table.viewport()->width() - 4, table.visualRect(model.index(2, 0)).center().y());
  const auto inked = [&](const QRect& box) {
    for (int x = box.left(); x <= box.right(); ++x) {
      for (int y = box.top(); y <= box.bottom(); ++y) {
        if (image.pixelColor(x, y) != panel) return true;
      }
    }
    return false;
  };
  // A chevron on the rows that open; none on the leaf; a guide down from the member's parent.
  CHECK(inked(top.adjusted(2, 2, -2, -2)));
  CHECK(inked(member.adjusted(2, 2, -2, -2)));
  CHECK_FALSE(inked(rows->chevron_rect(model.index(2, 0)).adjusted(2, 2, -2, -2)));
  const QRect leaf = table.visualRect(model.index(2, 0));
  CHECK(image.pixelColor(member.left() - top.width() / 2, leaf.center().y()) != panel);
  // The chip tinted red over the row, its text the text's color.
  const QRect chip = rows->link_rect(model.index(3, 1));
  const QColor inside = image.pixelColor(chip.left() + 6, table.visualRect(model.index(3, 1)).center().y());
  CAPTURE(inside.name());
  CHECK(inside.red() > inside.green() + 20);
  CHECK(inside.red() > inside.blue() + 20);
}

TEST_CASE("trees share the row design: a guide line down from each ancestor, a chevron, a kind's mark, a folder's count, the block across the row") {
  Gui gui;
  const ui::ThemeManager& theme = *gui.themes;
  QStandardItemModel model;
  auto* functions = new QStandardItem(QStringLiteral("Functions"));
  functions->setData(QStringLiteral("2"), ui::TrailRole);
  auto* parse = new QStandardItem(QStringLiteral("parse_record"));
  parse->setData(static_cast<int>(ui::Kind::Function), ui::KindRole);
  auto* ctx = new QStandardItem(QStringLiteral("ctx"));
  ctx->setData(static_cast<int>(ui::Kind::Parameter), ui::KindRole);
  ctx->setData(QStringLiteral("session *"), ui::TrailRole);
  parse->appendRow(ctx);
  functions->appendRow(parse);
  auto* drain = new QStandardItem(QStringLiteral("FUN_00101326"));
  drain->setData(static_cast<int>(ui::Kind::Function), ui::KindRole);
  drain->setData(true, ui::GenericRole);
  functions->appendRow(drain);
  model.appendRow(functions);
  model.appendRow(new QStandardItem(QStringLiteral("Labels")));
  QTreeView view;
  view.setHeaderHidden(true);
  view.setModel(&model);
  ui::use_row_design(&view);
  view.expandAll();
  view.resize(320, 200);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.selectionModel()->select(model.indexFromItem(parse), QItemSelectionModel::ClearAndSelect);
  QTest::mouseMove(view.viewport(), QPoint(view.viewport()->width() / 2, view.viewport()->height() - 2));
  QCoreApplication::processEvents();
  const QImage shot = view.viewport()->grab().toImage();
  const double dpr = shot.devicePixelRatio();
  const auto px = [&shot, dpr](int x, int y) { return QColor(shot.pixel(static_cast<int>((x + 0.5) * dpr), static_cast<int>((y + 0.5) * dpr))); };
  const auto any = [&shot, dpr](const QRect& r, const std::function<bool(QColor)>& wanted) {
    for (int y = static_cast<int>(r.top() * dpr); y < static_cast<int>((r.bottom() + 1) * dpr); ++y) {
      for (int x = static_cast<int>(r.left() * dpr); x < static_cast<int>((r.right() + 1) * dpr); ++x) {
        if (x >= 0 && y >= 0 && x < shot.width() && y < shot.height() && wanted(QColor(shot.pixel(x, y)))) return true;
      }
    }
    return false;
  };
  const QColor panel = theme.color("ui.panel");
  const QColor highlight = theme.color("ui.highlight");
  const int indent = view.indentation();
  const QRect top = view.visualRect(model.indexFromItem(functions));
  const QRect param = view.visualRect(model.indexFromItem(ctx));
  const QRect labels = view.visualRect(model.indexFromItem(model.item(1)));
  REQUIRE(param.left() == top.left() + 2 * indent);
  // Rows as tall as the density's.
  CHECK(top.height() == ui::row_height(ui::current_density()));
  // A chevron where a row has rows under it; none where it hasn't.
  const QRect chevron(top.left() - indent, top.top(), indent, top.height());
  CHECK(any(chevron, [&](QColor c) { return c != panel; }));
  const QRect none(labels.left() - indent, labels.top(), indent, labels.height());
  CHECK_FALSE(any(none, [&](QColor c) { return c != panel; }));
  // A guide line down from each ancestor, through the parameter's row: none from the style.
  const QColor guide = ui::blend(theme.color("ui.text"), panel, 0.16);
  for (int s = 0; s < 2; ++s) {
    CAPTURE(s);
    CHECK(px(top.left() - indent + s * indent + indent / 2, param.center().y()) == guide);
  }
  // The kind's mark before the name; the count and the type at the right.
  CHECK(any(QRect(param.left() + 4, param.top() + 3, ui::icon_px(ui::IconSize::Row), param.height() - 6), [&](QColor c) { return c != panel; }));
  CHECK(any(QRect(top.right() - 20, top.top() + 2, 16, top.height() - 4), [&](QColor c) { return c != panel; }));
  CHECK(any(QRect(param.right() - 30, param.top() + 2, 26, param.height() - 4), [&](QColor c) { return c != panel; }));
  // The selected row's block takes in its branches, set in from the edge.
  const QRect chosen = view.visualRect(model.indexFromItem(parse));
  const int inset = ui::space(ui::Space::XS);
  CHECK(px(inset + 2, chosen.center().y()) == highlight);
  CHECK(px(inset - 2, chosen.center().y()) != highlight);
  CHECK(px(chosen.left() - indent / 2 + 6, chosen.center().y() - chosen.height() / 2 + 2) == highlight);

  // The Symbol Tree: folders with their icon and count, symbols with their kind's mark.
  auto trial = test::TrialProgram::load(test::minimal_elf_x86_64(0x400000, 0x200), "rows-test", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  ui::SymbolTreePanel tree(*gui.store);
  tree.set_model(&trial->model(), 200);
  QAbstractItemModel* m = tree.view()->model();
  REQUIRE(m->rowCount() > 0);
  CHECK(qobject_cast<ui::RowDelegate*>(tree.view()->itemDelegate()) != nullptr);
  int symbols = 0;
  for (int r = 0; r < m->rowCount(); ++r) {
    const QModelIndex folder = m->index(r, 0);
    CAPTURE(folder.data().toString().toStdString());
    CHECK_FALSE(folder.data(ui::KindRole).isValid());
    CHECK_FALSE(folder.data(Qt::DecorationRole).isNull());
    const int under = m->rowCount(folder);
    if (under == 0) continue;
    CHECK(folder.data(ui::TrailRole).toString() == QString::number(under));
    const QModelIndex first = m->index(0, 0, folder);
    if (first.data(ui::KindRole).isValid()) {
      ++symbols;
      CHECK(first.data(Qt::DecorationRole).isNull());
    }
  }
  CHECK(symbols > 0);
}

TEST_CASE("an empty state: a picture of the logo's blocks, what isn't here, a sentence, and the next action with its keys; a short pane keeps the words") {
  Gui gui;
  QAction bookmark(QStringLiteral("&Bookmark…"));
  bookmark.setShortcut(QKeySequence(QStringLiteral("Ctrl+D")));
  int made = 0;
  QObject::connect(&bookmark, &QAction::triggered, [&made] { ++made; });
  ui::EmptyState state;
  state.set_empty(ui::EmptyPicture::Table, QStringLiteral("No bookmarks"), QStringLiteral("Bookmark a place to come back to it, with a note on why."), {&bookmark});
  state.resize(420, 420);
  state.show();
  QCoreApplication::processEvents();
  CHECK(state.title() == QStringLiteral("No bookmarks"));
  CHECK(state.showing_picture());
  CHECK(state.showing_text());
  // The action as a button: its words without the mnemonic, its keys as caps, filled.
  const QList<ui::ActionButton*> buttons = state.buttons();
  REQUIRE(buttons.size() == 1);
  CHECK(buttons[0]->text() == QStringLiteral("Bookmark…"));
  CHECK(buttons[0]->caps() == ui::KeyCaps::caps(QKeySequence(QStringLiteral("Ctrl+D"))));
  CHECK(buttons[0]->property("primary").toBool());
  CHECK(buttons[0]->sizeHint().width() > QFontMetrics(buttons[0]->font()).horizontalAdvance(buttons[0]->text()) + 30);  // room for the caps
  buttons[0]->click();
  CHECK(made == 1);
  bookmark.setEnabled(false);
  CHECK_FALSE(buttons[0]->isEnabled());
  // The picture is drawn: the accent block at its top left isn't the panel's color.
  const QImage shot = state.grab().toImage();
  bool inked = false;
  const QColor panel = gui.themes->color("ui.panel");
  for (int y = 0; y < shot.height() / 2 && !inked; ++y) {
    for (int x = 0; x < shot.width() && !inked; ++x) inked = !near(shot.pixelColor(x, y), panel, 24);
  }
  CHECK(inked);
  // A short pane: the picture goes first, then the sentence; the title and the action stay.
  state.resize(420, 180);
  QCoreApplication::processEvents();
  CHECK_FALSE(state.showing_picture());
  CHECK(state.showing_text());
  state.resize(420, 60);
  QCoreApplication::processEvents();
  CHECK_FALSE(state.showing_picture());
  CHECK_FALSE(state.showing_text());
  CHECK(state.buttons().size() == 1);
  // At work: the working mark in the picture's place, and no actions.
  state.resize(420, 420);
  state.set_working(QStringLiteral("Opening hello"), QStringLiteral("Reading the program"));
  QCoreApplication::processEvents();
  CHECK(state.working());
  CHECK(state.showing_picture());
  CHECK(state.findChild<ui::ProgressMark*>()->isVisible());
  CHECK(state.buttons().isEmpty());
  // A wide, short pane that was small before it was laid out (a dock's, at start): the sentence
  // gets every line it wraps to, and the picture still fits.
  QWidget pane;
  auto* column = new QVBoxLayout(&pane);
  column->setContentsMargins(0, 0, 0, 0);
  auto* wide = new ui::EmptyState(&pane);
  column->addWidget(wide);
  const QSize hint = wide->sizeHint();
  wide->set_empty(ui::EmptyPicture::Code, QStringLiteral("No instruction here"),
                  QStringLiteral("Put the cursor on an instruction to see its operands, encoding and constructors."));
  pane.resize(1460, 210);
  pane.show();
  QCoreApplication::processEvents();
  auto* sentence = wide->findChild<QLabel*>(QStringLiteral("EmptyText"));
  REQUIRE(sentence != nullptr);
  const QRect words = sentence->fontMetrics().boundingRect(QRect(0, 0, sentence->width(), 1 << 20), int(sentence->alignment()) | Qt::TextWordWrap, sentence->text());
  CHECK(words.height() >= 2 * sentence->fontMetrics().lineSpacing());  // it wraps
  CHECK(sentence->height() == words.height());
  CHECK(wide->showing_picture());
  // What it shows never asks its pane for more room: a scroll area around it (a dock's) settles.
  CHECK_FALSE(wide->hasHeightForWidth());
  CHECK(wide->sizeHint() == hint);
}

TEST_CASE("a table with no rows says what would be here under its header; one its filter empties says so and clears; rows on their way show as placeholders") {
  Gui gui;
  ui::TablePanel panel(*gui.store, "functions", QStringLiteral("nothing yet"));
  panel.set_noun(QStringLiteral("functions"), QStringLiteral("function"));
  QAction make(QStringLiteral("Create Function"));
  panel.set_empty({QStringLiteral("No program open"), QStringLiteral("Open a program to see its functions."), {}},
                  {QStringLiteral("No functions yet"), QStringLiteral("Analysis finds them."), {&make}});
  panel.resize(600, 400);
  panel.show();
  QCoreApplication::processEvents();
  // No program: its words, instead of the table.
  CHECK(panel.empty_page()->isVisible());
  CHECK(panel.empty_page()->title() == QStringLiteral("No program open"));
  CHECK(panel.empty_page()->text() == QStringLiteral("Open a program to see its functions."));
  // A program with none: the header stays, and the words are over the empty rows.
  QStringList names;
  ui::TableRows t;
  t.columns = {{"name", "Name", [&names](int r) { return names[r]; }}};
  t.count = 0;
  panel.set_rows(t);
  QCoreApplication::processEvents();
  auto* view = panel.findChild<QTreeView*>();
  REQUIRE(view != nullptr);
  CHECK(view->isVisible());
  CHECK(view->header()->isVisible());
  CHECK(panel.empty_rows()->isVisible());
  CHECK(panel.empty_rows()->title() == QStringLiteral("No functions yet"));
  REQUIRE(panel.empty_rows()->buttons().size() == 1);
  CHECK(panel.empty_rows()->buttons()[0]->text() == QStringLiteral("Create Function"));
  CHECK(panel.empty_rows()->geometry() == view->viewport()->rect());
  // Rows: nothing over them.
  names = {QStringLiteral("alpha"), QStringLiteral("beta"), QStringLiteral("gamma")};
  t.count = 3;
  panel.set_rows(t);
  QCoreApplication::processEvents();
  CHECK_FALSE(panel.empty_rows()->isVisible());
  // A filter that lets none by: it says so, with the way back.
  panel.set_filter(QStringLiteral("zzz"));
  QCoreApplication::processEvents();
  CHECK(panel.shown_rows() == 0);
  CHECK(panel.empty_rows()->isVisible());
  CHECK(panel.empty_rows()->title().contains(QStringLiteral("zzz")));
  CHECK(panel.empty_rows()->text().contains(QStringLiteral("3 functions")));
  REQUIRE(panel.empty_rows()->buttons().size() == 1);
  CHECK_FALSE(panel.empty_rows()->buttons()[0]->property("primary").toBool());
  panel.empty_rows()->buttons()[0]->click();
  QCoreApplication::processEvents();
  CHECK(panel.shown_rows() == 3);
  CHECK_FALSE(panel.empty_rows()->isVisible());
  // On their way: placeholder rows, not the table; then the rows.
  panel.show_loading(QStringLiteral("Finding… 40%"));
  QCoreApplication::processEvents();
  CHECK(panel.loading());
  CHECK_FALSE(view->isVisible());
  CHECK_FALSE(panel.empty_page()->isVisible());
  panel.set_rows(t);
  QCoreApplication::processEvents();
  CHECK_FALSE(panel.loading());
  CHECK(view->isVisible());
  // A program being read: the working mark and what's being done.
  panel.show_working(QStringLiteral("Opening hello"), QStringLiteral("Reading the program"));
  QCoreApplication::processEvents();
  CHECK(panel.empty_page()->isVisible());
  CHECK(panel.empty_page()->working());
}

TEST_CASE("the decompiler shows the shape of its C while it works, in the syntax colors; with none to show it says why, over the page") {
  Gui gui;
  ui::DecompilerView view(*gui.store);
  view.resize(600, 400);
  view.show();
  view.show_skeleton();
  QCoreApplication::processEvents();
  CHECK(view.showing_skeleton());
  CHECK_FALSE(view.empty_state()->isVisible());
  CHECK(view.text().isEmpty());
  // Blocks where the signature would be, tinted by the type's color; the page's color elsewhere.
  const QImage shot = view.viewport()->grab().toImage();
  const QColor page = gui.themes->color("code.background");
  int inked = 0;
  for (int x = 0; x < shot.width(); ++x) {
    for (int y = 0; y < shot.height() / 4; ++y) inked += near(shot.pixelColor(x, y), page, 6) ? 0 : 1;
  }
  CHECK(inked > 100);
  view.show_message(QStringLiteral("No function here"), QStringLiteral("Put the cursor in a function to see its C."));
  QCoreApplication::processEvents();
  CHECK_FALSE(view.showing_skeleton());
  CHECK(view.empty_state()->isVisible());
  CHECK(view.empty_state()->title() == QStringLiteral("No function here"));
  CHECK(view.empty_state()->geometry() == view.viewport()->rect());
  CHECK(view.text().startsWith(QStringLiteral("No function here")));
}

TEST_CASE("a button that starts work shows how far it has got once it has run 0.3 s, to and fro while that isn't known, and nothing once done") {
  Gui gui;
  ui::ProgressButton button(QStringLiteral("Search"));
  button.resize(160, 32);
  button.show();
  QElapsedTimer t;
  t.start();
  button.set_progress(-1.0);
  QCoreApplication::processEvents();
  CHECK_FALSE(button.showing_progress());  // nothing for the quick ones
  while (!button.showing_progress() && t.elapsed() < 2000) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
  CHECK(t.elapsed() >= 284);  // a coarse timer may fire up to 5% early, its start counted in whole milliseconds
  CHECK(button.showing_progress());
  // Half done: the accent along the foot's first half, the faint track after it.
  button.set_progress(0.5);
  QCoreApplication::processEvents();
  const QImage shot = button.grab().toImage();
  const double dpr = shot.devicePixelRatio();
  const QColor accent = gui.themes->color("ui.accent");
  const int y = static_cast<int>((button.height() - 2) * dpr);
  CHECK(near(shot.pixelColor(static_cast<int>(button.width() * 0.25 * dpr), y), accent, 30));
  CHECK_FALSE(near(shot.pixelColor(static_cast<int>(button.width() * 0.75 * dpr), y), accent, 30));
  button.set_progress(std::nullopt);
  CHECK_FALSE(button.showing_progress());
}

TEST_CASE("an unanalyzed program shows a bar over its listing, not a box: Analyze, Options and Not now, the listing usable under it" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (!std::filesystem::exists(raw / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir d;
  std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
  const auto wait_for = [](const std::function<bool()>& done, int ms = 120000) {
    QElapsedTimer t;
    t.start();
    while (!done() && t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    return done();
  };
  Gui gui;
  ui::MainWindow& window = *gui.window;
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.commands().action(QStringLiteral("view.panel.symbol_tree"))->trigger();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  // While it's read, the panels say so.
  if (tab->view() == nullptr) {
    const ui::EmptyState* tree = window.program_panels().symbol_tree()->shown_empty();
    REQUIRE(tree != nullptr);
    CHECK(tree->working());
    CHECK(tree->title() == QStringLiteral("Opening strings.o"));
    CHECK(window.program_panels().table("functions")->empty_page()->working());
  }
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  CHECK(window.program_panels().symbol_tree()->shown_empty() == nullptr);
  // A C program has no classes: the panel says what would find them, and offers it.
  window.commands().action(QStringLiteral("view.panel.classes"))->trigger();
  QCoreApplication::processEvents();
  const ui::EmptyStack* classes = window.program_panels().classes()->findChild<ui::EmptyStack*>();
  REQUIRE(classes != nullptr);
  CHECK(classes->state()->title() == QStringLiteral("No classes"));
  REQUIRE(classes->state()->buttons().size() == 1);
  CHECK(classes->state()->buttons()[0]->text() == QStringLiteral("Recover Classes…"));
  const std::shared_ptr<ui::ProgramDocument> document = tab->document();
  window.analysis_commands().offer(document, true);
  QCoreApplication::processEvents();
  CHECK(QApplication::activeModalWidget() == nullptr);
  auto* bar = qobject_cast<ui::NoticeBar*>(tab->banner());
  REQUIRE(bar != nullptr);
  CHECK(bar->isVisible());
  CHECK(bar->title() == QStringLiteral("strings.o hasn't been analyzed"));
  CHECK(bar->geometry().bottom() < tab->view()->geometry().top());
  CHECK(tab->view()->isVisible());
  const QList<ui::ActionButton*> buttons = bar->buttons();
  REQUIRE(buttons.size() == 3);
  CHECK(buttons[0]->text() == QStringLiteral("Analyze"));
  CHECK(buttons[0]->property("primary").toBool());
  CHECK(buttons[1]->text() == QStringLiteral("Options…"));
  CHECK(buttons[2]->text() == QStringLiteral("Not now"));
  CHECK(buttons[2]->property("quiet").toBool());
  // Not now: it goes, and the program is as it was.
  buttons[2]->click();
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  QCoreApplication::processEvents();
  CHECK(tab->banner() == nullptr);
  CHECK_FALSE(document->analyzing());
  // Offered again and analysis started (here from elsewhere): it has said what it had to.
  window.analysis_commands().offer(document, true);
  REQUIRE(tab->banner() != nullptr);
  REQUIRE(document->start_analysis());
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  QCoreApplication::processEvents();
  CHECK(tab->banner() == nullptr);
  document->cancel_analysis();
  wait_for([&] { return !document->analyzing(); }, 60000);
}

TEST_CASE("the shell panels' bars come first, Project's read-only line under it; Script Output, AI changes and Review say what would be there" *
          doctest::timeout(300)) {
  TempDir d;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ads::CDockManager* docks = window.dock_manager();
  // Each one's bar is its first row, to ride in its area's title bar.
  QStringList ids{QStringLiteral("project"), QStringLiteral("tasks"), QStringLiteral("differences"), QStringLiteral("assistant")};
  if (window.script_output() != nullptr) ids << QStringLiteral("script_output");
  for (const QString& id : ids) {
    const std::string name = id.toStdString();
    CAPTURE(name);
    ads::CDockWidget* dock = docks->findDockWidget(id);
    REQUIRE(dock != nullptr);
    CHECK(window.panel_header(dock) != nullptr);
    CHECK_FALSE(dock->property("bare_panel").toBool());
  }

  // Script Output before any run: the empty state in the tabs' place, offering Run Script….
  if (ui::ScriptOutputPanel* output = window.script_output()) {
    auto* stack = output->findChild<ui::EmptyStack*>();
    REQUIRE(stack != nullptr);
    CHECK(stack->content() == output->tabs());
    CHECK_FALSE(stack->showing_content());
    CHECK(stack->state()->title() == QStringLiteral("No script output"));
    CHECK(stack->state()->text() == QStringLiteral("What scripts print and show comes here: a tab for each run."));
    REQUIRE(stack->state()->buttons().size() == 1);
    CHECK(stack->state()->buttons().front()->action() == window.commands().action(QStringLiteral("script.quick_launch")));
    CHECK(output->findChild<QLabel*>(QStringLiteral("ScriptOutputEmpty")) == nullptr);
  }
  // AI changes with no program: what it would list for one, and no count under it.
  ui::AiChangesPanel* changes = window.ai_commands().changes();
  REQUIRE(changes != nullptr);
  auto* changed = changes->findChild<ui::EmptyStack*>();
  REQUIRE(changed != nullptr);
  CHECK(changed->content() == changes->tree());
  CHECK_FALSE(changed->showing_content());
  CHECK(changed->state()->title() == QStringLiteral("No program open"));
  CHECK(changed->state()->text() == QStringLiteral("Open a program to see what the Assistant changed in it, to review or revert."));
  CHECK(changed->state()->buttons().isEmpty());
  // Review with nothing waiting: the empty state, and no line under it until something's done.
  ui::ReviewPanel* review = window.ai_commands().review();
  REQUIRE(review != nullptr);
  auto* waiting = review->findChild<ui::EmptyStack*>();
  REQUIRE(waiting != nullptr);
  CHECK(waiting->content() == review->tree());
  CHECK_FALSE(waiting->showing_content());
  CHECK(waiting->state()->title() == QStringLiteral("Nothing to review"));
  CHECK(waiting->state()->text() == QStringLiteral("Changes the Assistant proposes, and those a port or a diff brings, wait here until you accept or reject them."));
  CHECK(review->status().isEmpty());
  auto* status = review->findChild<QLabel*>(QStringLiteral("ReviewStatus"));
  REQUIRE(status != nullptr);
  CHECK(status->isHidden());

  // The Project panel: its bar first, over its panel while the window isn't shown; why a project
  // is read-only comes under it, over the files.
  REQUIRE(window.session().create(d.path(), "Shell"));
  ui::ProjectPanel& project = window.project_panel();
  QWidget* header = window.panel_header(docks->findDockWidget(QStringLiteral("project")));
  auto* banner = project.findChild<QLabel*>(QStringLiteral("ProjectBanner"));
  auto* outer = qobject_cast<QBoxLayout*>(project.layout());
  REQUIRE(header != nullptr);
  REQUIRE(banner != nullptr);
  REQUIRE(outer != nullptr);
  CHECK(header->parentWidget() == &project);
  CHECK(outer->indexOf(header) == 0);
  CHECK(outer->indexOf(banner) == 1);
  CHECK(header->isAncestorOf(project.findChild<QLineEdit*>(QStringLiteral("PanelFilter"))));

  // A program opened: AI changes follows it, and says when an AI has changed nothing in it.
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (!std::filesystem::exists(raw / (stem + ".gpr")) || !test::real_ghidra()) return;
  std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.open_program(path);
  REQUIRE(test::wait_until([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(test::wait_until([&] { return tab->view() != nullptr && tab->document() != nullptr && tab->document()->loaded(); }));
  CHECK(test::wait_until([&] { return changed->state()->title() == QStringLiteral("No AI changes"); }, 10000));
  CHECK_FALSE(changed->showing_content());
  CHECK(changed->state()->text() == QStringLiteral("Names, types and comments the Assistant changes in this program are listed here, to review or revert."));
}

TEST_CASE("every panel has the shared header, every table and tree the row design, and a panel with nothing to show the empty state" * doctest::timeout(300)) {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  ads::CDockManager* docks = window.dock_manager();
  const auto settle = [] {
    for (int i = 0; i < 10; ++i) QCoreApplication::processEvents();
  };
  // A panel's header: over its panel, or riding in its area's title bar while it's in front.
  const auto header_of = [&](ads::CDockWidget* dock) -> QWidget* {
    for (QWidget* header : window.findChildren<QWidget*>(QStringLiteral("PanelHeader"))) {
      if (dock->widget()->isAncestorOf(header)) return header;
      ads::CDockAreaWidget* area = dock->dockAreaWidget();
      if (area != nullptr && area->currentDockWidget() == dock && area->titleBar()->isAncestorOf(header)) return header;
    }
    return nullptr;
  };
  // A pane with something in it: a view showing rows.
  const auto has_rows = [](QWidget* panel) {
    for (auto* view : panel->findChildren<QAbstractItemView*>()) {
      if (qobject_cast<QHeaderView*>(view) == nullptr && view->isVisible() && view->model() != nullptr && view->model()->rowCount() > 0) return true;
    }
    return false;
  };
  const auto empty_shown = [](QWidget* panel) {
    for (auto* state : panel->findChildren<ui::EmptyState*>()) {
      if (state->isVisible()) return true;
    }
    return false;
  };
  // The Assistant's panel and the Python console are conversations: their prompt is always there.
  const QSet<QString> conversations{QStringLiteral("assistant"), QStringLiteral("python")};
  int walked = 0;
  const auto walk = [&](const char* when) {
    INFO(when);
    for (ads::CDockWidget* dock : docks->dockWidgetsMap()) {
      if (dock->widget() == nullptr || dock == docks->centralWidget()) continue;  // the editor area isn't a panel
      const QString id = dock->objectName();
      INFO(id.toStdString());
      dock->toggleView(true);
      if (dock->dockAreaWidget() != nullptr) dock->dockAreaWidget()->setCurrentDockWidget(dock);
      settle();
      CHECK(QTest::qWaitFor([&] { return header_of(dock) != nullptr; }, 2000));
      if (!conversations.contains(id)) CHECK((empty_shown(dock->widget()) || has_rows(dock->widget())));
      ++walked;
    }
  };
  walk("no project");
  CHECK(walked >= 30);

  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path raw = corpus / "work/analysis/raw";
  const std::string stem = "programs-xtensa-elf-4fd76447";
  if (std::filesystem::exists(raw / (stem + ".gpr")) && test::real_ghidra()) {
    TempDir d;
    std::filesystem::copy(raw / (stem + ".gpr"), d.path() / (stem + ".gpr"));
    std::filesystem::copy(raw / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
    const QString path = QString::fromStdString("/" + stem + "/O2g/strings.o");
    REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
    window.open_program(path);
    REQUIRE(QTest::qWaitFor([&] { return window.has_program(path) && window.editor().tabs()[0]->view() != nullptr; }, 120000));
    settle();
    walk("a program open");
  } else {
    MESSAGE("the corpus's xtensa project or Ghidra isn't here: the panels walked with no program only");
  }

  // Every table and tree in the window draws its rows one way. Combo boxes' lists are menus, and
  // Go to anything and the lists like it draw their own (kind marks, matched letters, keys).
  for (auto* view : window.findChildren<QAbstractItemView*>()) {
    if (qobject_cast<QHeaderView*>(view) != nullptr || view->inherits("QComboBoxListView")) continue;
    bool own = false;
    for (QObject* p = view; p != nullptr && !own; p = p->parent()) own = dynamic_cast<ui::GoToPopup*>(p) != nullptr;
    if (own || dynamic_cast<ui::FinderRowDelegate*>(view->itemDelegate()) != nullptr) continue;
    INFO(view->metaObject()->className() << " " << view->objectName().toStdString() << " in " << (view->parentWidget() != nullptr ? view->parentWidget()->objectName().toStdString() : std::string()));
    CHECK(dynamic_cast<ui::RowDelegate*>(view->itemDelegate()) != nullptr);
  }
}
