// The panels' bars, their docks and their footers.

#include <doctest/doctest.h>

#include <QAbstractItemView>
#include <QApplication>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalSpy>
#include <QTest>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>

#include <DockAreaTabBar.h>
#include <DockAreaTitleBar.h>
#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>
#include <DockWidgetTab.h>

#include <algorithm>
#include <functional>

#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/table_panel.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;

namespace {

void settle() {
  for (int i = 0; i < 8; ++i) QCoreApplication::processEvents();
}

/// The place of a part among a bar's: what the panel is about, the filter, chips, the rule, icons,
/// the one button and ···; -1 for what a bar has no place for.
int place_of(const QWidget* w) {
  if (qobject_cast<const ui::PanelAbout*>(w) != nullptr) return 0;
  if (qobject_cast<const QLineEdit*>(w) != nullptr) return 1;
  if (qobject_cast<const ui::ChipButton*>(w) != nullptr) return 2;
  if (w->objectName() == QLatin1String("PanelBarRule")) return 3;
  if (w->objectName() == QLatin1String("PanelMore")) return 6;
  if (const auto* icon = qobject_cast<const QToolButton*>(w)) return icon->property("iconOnly").toBool() && !icon->toolTip().isEmpty() ? 4 : -1;
  return qobject_cast<const QPushButton*>(w) != nullptr ? 5 : -1;
}

/// A bar's parts, from left to right.
QList<QWidget*> parts_of(const QWidget* header) {
  QList<QWidget*> parts = header->findChildren<QWidget*>(Qt::FindDirectChildrenOnly);
  parts.removeIf([](const QWidget* w) { return !w->isVisible() || w->width() == 0; });
  std::ranges::sort(parts, {}, [](const QWidget* w) { return w->x(); });
  return parts;
}

QToolButton* more_of(ads::CDockWidget* dock) { return dock->dockAreaWidget()->titleBar()->findChild<QToolButton*>(QStringLiteral("PanelMore"), Qt::FindDirectChildrenOnly); }

/// The entries of a ··· menu, and what `with` does with them while it's open.
QStringList entries_of(QToolButton* more, const std::function<void(QMenu*)>& with = {}) {
  QStringList entries;
  QTimer::singleShot(0, [&] {
    auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
    if (menu == nullptr) return;
    for (const QAction* a : menu->actions()) {
      if (!a->isSeparator()) entries << a->text();
    }
    if (with) with(menu);
    menu->close();
  });
  more->click();
  return entries;
}

}  // namespace

TEST_CASE("every panel's bar has the same parts in the same order: words, filter, chips, icons and one button at most" * doctest::timeout(300)) {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  int bars = 0;
  for (ads::CDockWidget* dock : window.dock_manager()->dockWidgetsMap()) {
    const std::string id = dock->objectName().toStdString();
    CAPTURE(id);
    // As tall and as wide as its area gives it: a scroll area would fill it with the window's color.
    CHECK(dock->findChild<QScrollArea*>(QStringLiteral("dockWidgetScrollArea")) == nullptr);
    QWidget* header = window.panel_header(dock);
    if (header == nullptr || dock->widget()->property("own_header").toBool()) continue;
    ++bars;
    dock->toggleView(true);
    dock->setAsCurrentTab();
    settle();
    int last = -1, acts = 0;
    for (const QWidget* part : parts_of(header)) {
      const std::string what = std::string(part->metaObject()->className()) + " " + part->objectName().toStdString() + " " + part->toolTip().toStdString();
      CAPTURE(what);
      const int place = place_of(part);
      CHECK(place >= 0);
      CHECK(place >= last);
      CHECK(part->geometry().right() <= header->width());
      last = place;
      acts += place == 5 ? 1 : 0;
      if (place != 1) continue;
      const auto* filter = qobject_cast<const QLineEdit*>(part);
      CHECK(filter->width() >= ui::kLeastFilterWidth);
      if (id != "search") CHECK((filter->placeholderText() == QStringLiteral("Filter…") || filter->placeholderText() == QStringLiteral("Find…")));
      if (id != "search" && header->width() >= 2 * ui::kFilterWidth) CHECK(filter->width() == ui::kFilterWidth);
    }
    CHECK(acts <= 1);
    dock->toggleView(false);
  }
  CHECK(bars > 25);
}

TEST_CASE("a panel's bar is where it will stay: another panel opened or closed elsewhere doesn't move it") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  ads::CDockManager* docks = window.dock_manager();
  ads::CDockWidget* project = docks->findDockWidget(QStringLiteral("project"));
  ads::CDockWidget* functions = docks->findDockWidget(QStringLiteral("functions"));
  ads::CDockWidget* references = docks->findDockWidget(QStringLiteral("references"));
  REQUIRE(project != nullptr);
  REQUIRE(functions != nullptr);
  REQUIRE(references != nullptr);
  // The left panels take turns in their area, as the rail has them: one leaves as the next comes.
  for (const int width : {240, 460}) {
    CAPTURE(width);
    project->toggleView(true);
    settle();
    docks->setSplitterSizes(project->dockAreaWidget(), {width, 1500 - width});
    settle();
    functions->toggleView(true);
    settle();
    REQUIRE(functions->dockAreaWidget() != nullptr);
    const QWidget* header = window.panel_header(functions);
    const bool rides = functions->dockAreaWidget()->titleBar()->isAncestorOf(header);
    CHECK(rides == (width > 400));
    const QPoint at = header->mapTo(&window, QPoint());
    references->toggleView(true);
    settle();
    CHECK(header->mapTo(&window, QPoint()) == at);
    references->toggleView(false);
    settle();
    CHECK(header->mapTo(&window, QPoint()) == at);
    // The panel's own chips keep their distance from what's over them, bar or tabs.
    const auto* chips = functions->widget()->findChild<QWidget*>(QStringLiteral("PanelChips"));
    REQUIRE(chips != nullptr);
    CHECK(chips->contentsMargins().top() == (rides ? ui::metrics::bar_margin : 0));
  }
}

TEST_CASE("what a bar has no room for is under ···, the last icons first, and comes back with the room") {
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1500, 900);
  window.show();
  ads::CDockWidget* tags = window.dock_manager()->findDockWidget(QStringLiteral("function_tags"));
  REQUIRE(tags != nullptr);
  tags->toggleView(true);
  tags->setAsCurrentTab();
  window.dock_manager()->setSplitterSizes(tags->dockAreaWidget(), {600, 900});  // room for all of it
  settle();
  QWidget* header = window.panel_header(tags);
  REQUIRE(header != nullptr);
  const auto icons = [&] {
    QStringList names;
    for (const QWidget* part : parts_of(header)) {
      if (place_of(part) == 4) names << part->accessibleName();
    }
    return names;
  };
  const QStringList all = icons();
  REQUIRE(all.size() == 8);
  CHECK_FALSE(entries_of(more_of(tags)).contains(all.back()));
  // On its own in a narrow window: the filter keeps its least width, the icons at the end give way.
  window.activateWindow();  // it isn't after a menu here, and becoming so would hide a window that floats
  settle();
  tags->setFloating();
  settle();
  REQUIRE(tags->window()->isVisible());
  tags->window()->resize(340, 300);
  settle();
  const QStringList fit = icons();
  CHECK(fit.size() < all.size());
  CHECK(fit == all.first(fit.size()));
  const auto* filter = header->findChild<QLineEdit*>(QStringLiteral("PanelFilter"));
  REQUIRE(filter != nullptr);
  CHECK(filter->width() >= ui::kLeastFilterWidth);
  // Its window has no title bar: the bar has a ··· of its own, with the rest.
  auto* more = header->findChild<QToolButton*>(QStringLiteral("PanelMore"));
  REQUIRE(more != nullptr);
  REQUIRE(more->isVisible());
  // It's settled: showing it doesn't ask for the layout over and over.
  struct Asked final : QObject {
    int times = 0;
    bool eventFilter(QObject* watched, QEvent* event) override {
      if (event->type() == QEvent::LayoutRequest) ++times;
      return QObject::eventFilter(watched, event);
    }
  } asked;
  header->installEventFilter(&asked);
  for (int i = 0; i < 5; ++i) settle();
  CHECK(asked.times == 0);
  header->removeEventFilter(&asked);
  CHECK(entries_of(more) == all.sliced(fit.size()));
  tags->window()->resize(900, 300);
  settle();
  CHECK(icons() == all);
  CHECK_FALSE(more->isVisible());
}

TEST_CASE("a chip that says one of a few opens the list of them, and is lit when it leaves some out") {
  Gui gui;
  QWidget host;
  ui::ChoiceChip chip(QStringLiteral("The kinds shown"), &host);
  chip.add(QStringLiteral("All kinds"), -1);
  chip.add(QStringLiteral("Bytes"), 1);
  chip.add(QStringLiteral("Raw: as the listing has it"), 2, QStringLiteral("Raw"));
  chip.set_plain(0);
  CHECK(chip.text() == QStringLiteral("All kinds"));
  CHECK_FALSE(chip.property("on").toBool());
  QSignalSpy changed(&chip, &ui::ChoiceChip::current_changed);
  QSignalSpy picked(&chip, &ui::ChoiceChip::picked);
  host.show();
  settle();
  QTimer::singleShot(0, [&] {
    auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
    REQUIRE(menu != nullptr);
    REQUIRE(menu->actions().size() == 3);
    CHECK(menu->actions()[0]->isChecked());
    CHECK(menu->actions()[2]->text() == QStringLiteral("Raw: as the listing has it"));
    menu->setActiveAction(menu->actions()[2]);
    QTest::keyClick(menu, Qt::Key_Return);
  });
  chip.click();
  CHECK(chip.current_data().toInt() == 2);
  CHECK(chip.text() == QStringLiteral("Raw"));
  CHECK(chip.property("on").toBool());
  CHECK(changed.count() == 1);
  CHECK(picked.count() == 1);
  chip.set_current(chip.find(1));
  CHECK(changed.count() == 2);
  CHECK(picked.count() == 1);  // the user's choices only
  chip.set_current(chip.find(99));
  CHECK(chip.current_text() == QStringLiteral("Bytes"));
}

TEST_CASE("a list's footer says how many it holds, how many of them are shown, and isn't there with nothing to say") {
  Gui gui;
  CHECK(ui::count_words(1, 1, QStringLiteral("functions"), QStringLiteral("function")) == QStringLiteral("1 function"));
  CHECK(ui::count_words(1234, 1234, QStringLiteral("functions"), QStringLiteral("function")) == QStringLiteral("%1 functions").arg(QLocale().toString(1234)));
  CHECK(ui::count_words(12, 138, QStringLiteral("functions"), QStringLiteral("function")) == QStringLiteral("12 of 138 functions"));
  QWidget host;
  ui::TableFooter footer(&host);
  CHECK(footer.isHidden());
  footer.set_count(2, 3, QStringLiteral("files"), QStringLiteral("file"));
  CHECK_FALSE(footer.isHidden());
  CHECK(footer.text() == QStringLiteral("2 of 3 files"));
  footer.clear();
  CHECK(footer.isHidden());
  footer.set_working(true);
  CHECK_FALSE(footer.isHidden());
}
