// The lists in Settings: a page holds still while one of its lists changes, the keyboard stays
// where it was, what's taken away can come back, and what's wrong is said in plain words.

#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
#include <QDialog>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QTest>
#include <QToolButton>
#include <QTreeView>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/keys.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/mcp/client.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/settings_window.hh"
#include "geryon/ui/workspace.hh"
#include "settings_ai.hh"
#include "settings_editors.hh"
#include "settings_families.hh"
#include "settings_keymap.hh"
#include "settings_rows.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::ScopedEnv;
using geryon::test::TempDir;
using namespace geryon::ui::settings_window;

namespace {

/// The settings window at its first size, over folders of the test's own.
struct Window {
  TempDir home;
  ScopedEnv config_home{"XDG_CONFIG_HOME", (home.path() / "config").string()};
  ScopedEnv cache_home{"XDG_CACHE_HOME", (home.path() / "cache").string()};
  ScopedEnv state_home{"XDG_STATE_HOME", (home.path() / "state").string()};
  ScopedEnv ai_not_off{"GERYON_DISABLE_AI", std::nullopt};
  Gui gui;
  ui::AiHost& ai = gui.window->workspace().ai();
  std::unique_ptr<ui::SettingsWindow> window =
      std::make_unique<ui::SettingsWindow>(*gui.store, settings::StandardDirs{home.path() / "etc", home.path() / "user"}, gui.window->session());

  Window() {
    ai.use_keys(ai::memory_store());  // never the user's own keyring
    window->set_commands(gui.window->commands(), gui.window->keymaps());
    window->set_ai(ai);
    window->show();
  }
  [[nodiscard]] QScrollArea* pane() const { return window->findChild<QScrollArea*>(QStringLiteral("SettingsPane")); }
  [[nodiscard]] int place() const { return pane()->verticalScrollBar()->value(); }
  /// What's posted and the timers behind it, done.
  void settle() const {
    for (int i = 0; i < 4; ++i) {
      QCoreApplication::processEvents();
      test::wait_until([] { return false; }, 10);
    }
  }
  /// Scrolls so `w` stands `down` under the pane's upper edge; where the page is then.
  int bring(const QWidget* w, int down) const {
    settle();
    pane()->verticalScrollBar()->setValue(w->mapTo(pane()->widget(), QPoint(0, 0)).y() - down);
    settle();
    return place();
  }
  template <class T>
  [[nodiscard]] T* find(const char* name) const {
    return window->findChild<T*>(QString::fromLatin1(name));
  }
};

/// The rows of a list still showing, in order.
QList<QWidget*> showing(QWidget* in, const char* name) {
  QList<QWidget*> out;
  const auto all = in->findChildren<QWidget*>(QString::fromLatin1(name));
  for (QWidget* w : all) {
    if (w->isVisible()) out << w;
  }
  return out;
}

/// The button that says `words`, if it shows.
QAbstractButton* button(QWidget* in, const QString& words) {
  const auto all = in->findChildren<QAbstractButton*>();
  for (QAbstractButton* b : all) {
    if (b->isVisible() && b->text() == words) return b;
  }
  return nullptr;
}

void press(QWidget* w) {
  REQUIRE(w != nullptr);
  QTest::mouseClick(w, Qt::LeftButton);
}

/// Writes mcp.toml: servers that run a program, by name.
void keep_servers(const std::vector<std::pair<std::string, std::vector<std::string>>>& servers) {
  mcp::ServersFile file;
  for (const auto& [name, command] : servers) {
    mcp::ServerConfig s;
    s.name = name;
    s.command = command;
    file.servers.push_back(s);
  }
  REQUIRE(mcp::save_servers(file));
}

/// Writes ai.toml: profiles of a model `m`, by name and address.
void keep_profiles(ui::AiHost& ai, const std::vector<std::pair<std::string, std::string>>& profiles) {
  ai::Profiles file;
  for (const auto& [name, address] : profiles) {
    ai::Profile p;
    p.name = name;
    p.base_url = address;
    p.model = "m";
    file.profiles.push_back(p);
  }
  REQUIRE(ai.save_profiles(file));
}

/// `w`'s place on the page.
QRect on_page(const Window& w, const QWidget* what) { return {what->mapTo(w.pane()->widget(), QPoint(0, 0)), what->size()}; }

/// Whether `next` comes after `last` as the page is read: further right on its line, or below it.
bool follows(const Window& w, const QWidget* last, const QWidget* next) {
  if (last->isAncestorOf(next)) return true;  // a row, then what's in it
  const QRect a = on_page(w, last), b = on_page(w, next);
  if (b.top() <= a.center().y() && b.bottom() >= a.center().y()) return b.left() >= a.left();
  return b.center().y() > a.center().y();
}

/// The keymap's row of a command, at a column.
QModelIndex key_row(const QTreeView* table, const QString& title, int column) {
  const QAbstractItemModel* model = table->model();
  for (int r = 0; r < model->rowCount(); ++r) {
    const QModelIndex head = model->index(r, 0);
    for (int c = 0; c < model->rowCount(head); ++c) {
      if (model->index(c, 0, head).data().toString() == title) return model->index(c, column, head);
    }
  }
  return {};
}

}  // namespace

TEST_CASE("Settings: a menu's page stays where it was as entries of its list go, come back and move") {
  Window w;
  w.window->show_page(QStringLiteral("keys.toolbars"));
  SettingRow* row = w.window->row(QStringLiteral("ui.menu.item.function"));
  REQUIRE(row != nullptr);
  auto* list = row->findChild<ListEditor*>(QStringLiteral("ListEditor"));
  REQUIRE(list != nullptr);
  press(button(row, QStringLiteral("Edit")));
  w.settle();
  const QStringList before = list->entries();
  REQUIRE(before.size() > 12);
  // Near the top of a list whose end is far out of view.
  const int at = w.bring(showing(list, "ListEntry").value(2), 200);
  press(showing(list, "ListEntry").value(2)->findChild<QToolButton*>(QStringLiteral("ListEntryRemove")));
  w.settle();
  CHECK(list->entries().size() == before.size() - 1);
  CHECK(w.place() == at);
  // Said by its name, and Undo puts it back where it was.
  REQUIRE(test::toast_in(w.window.get()) != nullptr);
  CHECK(test::toast_in(w.window.get())->text() == QStringLiteral("Removed %1").arg(list->title_of(before[2])));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  w.settle();
  CHECK(list->entries() == before);
  CHECK(w.place() == at);
  // A move keeps the keyboard on what moved.
  QWidget* moving = showing(list, "ListEntry").value(2);
  moving->setFocus();
  QTest::keyClick(moving, Qt::Key_Down, Qt::AltModifier);
  w.settle();
  CHECK(list->entries()[3] == before[2]);
  CHECK(w.place() == at);
  CHECK(w.window->focusWidget() == showing(list, "ListEntry").value(3));
}

TEST_CASE("Settings: a list opened below an open one stays where it was pressed, and both stay open") {
  Window w;
  w.window->show_page(QStringLiteral("keys.toolbars"));
  SettingRow* above = w.window->row(QStringLiteral("ui.rail.panels"));
  SettingRow* below = w.window->row(QStringLiteral("ui.statusbar.location"));
  REQUIRE(above != nullptr);
  REQUIRE(below != nullptr);
  press(button(above, QStringLiteral("Edit")));
  w.settle();
  const int at = w.bring(below, 200);
  press(button(below, QStringLiteral("Edit")));
  w.settle();
  CHECK(w.place() == at);
  CHECK(on_page(w, below).top() - w.place() == 200);
  CHECK(above->findChild<ListEditor*>(QStringLiteral("ListEditor"))->is_open());
  CHECK(below->findChild<ListEditor*>(QStringLiteral("ListEditor"))->is_open());
}

TEST_CASE("Settings: the page and the keyboard stay as a list setting's items, gestures, layers and analyzers go and come") {
  Window w;
  // A list's items: the × beside the one that went, then Undo.
  REQUIRE(w.gui.store->set(ui::keys::start_symbols.name, settings::StringList{"one", "two", "three"}, settings::Scope::User));
  w.window->show_key(QString::fromLatin1(ui::keys::start_symbols.name));
  SettingRow* row = w.window->row(QString::fromLatin1(ui::keys::start_symbols.name));
  REQUIRE(row != nullptr);
  int at = w.bring(row, 100);
  auto* remove = showing(row, "SettingsListItem").value(1)->findChild<QToolButton*>(QStringLiteral("SettingsListRemove"));
  REQUIRE(remove != nullptr);
  remove->setFocus();
  QTest::keyClick(remove, Qt::Key_Space);
  w.settle();
  CHECK(w.gui.store->get(ui::keys::start_symbols) == settings::StringList{"one", "three"});
  CHECK(w.place() == at);
  CHECK(showing(row, "SettingsListItem").value(1)->isAncestorOf(w.window->focusWidget()));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  w.settle();
  CHECK(w.gui.store->get(ui::keys::start_symbols) == settings::StringList{"one", "two", "three"});

  // A gesture.
  w.window->show_page(QStringLiteral("keys.keymap"));
  auto* gestures = w.find<GestureEditor>("GestureEditor");
  REQUIRE(gestures != nullptr);
  const auto count = showing(gestures, "GestureRow").size();
  REQUIRE(count > 2);
  at = w.bring(gestures, 60);
  const QString gone = showing(gestures, "GestureRow").value(0)->property("gesture").toString();
  press(showing(gestures, "GestureRow").value(0)->findChild<QToolButton*>(QStringLiteral("GestureRemove")));
  w.settle();
  CHECK(showing(gestures, "GestureRow").size() == count - 1);
  CHECK(w.place() == std::min(at, w.pane()->verticalScrollBar()->maximum()));  // it was at its end: a row less high now
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  w.settle();
  CHECK(showing(gestures, "GestureRow").value(0)->property("gesture").toString() == gone);

  // A layer, moved by the keyboard.
  w.window->show_page(QStringLiteral("appearance.overlays"));
  auto* layers = w.find<OverlayList>("OverlayList");
  REQUIRE(layers != nullptr);
  QWidget* layer = showing(layers, "OverlayLayerRow").value(0);
  for (QWidget* r : showing(layers, "OverlayLayerRow")) {
    if (r->parentWidget()->property("layer").toString() == QStringLiteral("bookmarks")) layer = r;
  }
  at = w.bring(layer, 200);
  layer->setFocus();
  QTest::keyClick(layer, Qt::Key_Down, Qt::AltModifier);
  w.settle();
  CHECK(w.place() == at);
  CHECK(w.window->focusWidget() == layer);

  // An analyzer's own row.
  REQUIRE(w.gui.store->set("analysis.overwrite.analyzers", settings::StringList{"DWARF: analysis", "Stack: analysis"}, settings::Scope::User));
  w.window->show_page(QStringLiteral("analysis.analysis"));
  auto* grid = w.find<OverwriteGrid>("OverwriteGrid");
  REQUIRE(grid != nullptr);
  at = w.bring(grid, 100);
  press(showing(grid, "OverwriteRemove").value(0));
  w.settle();
  CHECK(grid->analyzers() == QStringList{QStringLiteral("Stack")});
  CHECK(w.place() == at);
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  w.settle();
  CHECK(grid->analyzers() == QStringList{QStringLiteral("DWARF"), QStringLiteral("Stack")});
}

TEST_CASE("Settings: a list of known names is added to from a menu of the ones left, in their words, and Add is off once there are none") {
  Window w;
  const std::string_view key = ui::keys::checksums_algorithms.name;
  settings::StringList now = w.gui.store->get(ui::keys::checksums_algorithms);
  std::erase(now, "crc16");
  std::erase(now, "sha3_256");
  REQUIRE(w.gui.store->set(key, now, settings::Scope::User));
  w.window->show_key(QString::fromLatin1(key));
  SettingRow* row = w.window->row(QString::fromLatin1(key));
  REQUIRE(row != nullptr);
  w.settle();
  const auto add = [&row] { return qobject_cast<QToolButton*>(showing(row, "SettingsListAdd").value(0)); };
  const auto offered = [&]() -> QMenu* {
    REQUIRE(add() != nullptr);
    add()->setFocus();
    QTest::keyClick(add(), Qt::Key_Space);
    CHECK(row->findChild<QLineEdit*>(QStringLiteral("SettingsListField")) == nullptr);  // no word can be typed that isn't one
    for (QMenu* menu : row->findChildren<QMenu*>(QStringLiteral("SettingsListMenu"))) {
      if (menu->isVisible()) return menu;
    }
    return nullptr;
  };
  for (const auto& [left, item] : {std::pair(QStringList{QStringLiteral("CRC-16"), QStringLiteral("SHA3-256")}, "crc16"), std::pair(QStringList{QStringLiteral("SHA3-256")}, "sha3_256")}) {
    QMenu* menu = offered();
    REQUIRE(menu != nullptr);
    QStringList words;
    for (const QAction* a : menu->actions()) words << a->text();
    CHECK(words == left);
    QTest::keyClick(menu, Qt::Key_Down);
    QTest::keyClick(menu, Qt::Key_Return);
    w.settle();
    now.emplace_back(item);
    CHECK(w.gui.store->get(ui::keys::checksums_algorithms) == now);
    CHECK(row->isAncestorOf(w.window->focusWidget()));  // for the next one
  }
  REQUIRE(add() != nullptr);
  CHECK_FALSE(add()->isEnabled());
  CHECK_FALSE(add()->toolTip().isEmpty());
  // One taken out can be put back.
  press(showing(row, "SettingsListItem").value(0)->findChild<QToolButton*>(QStringLiteral("SettingsListRemove")));
  w.settle();
  CHECK(add()->isEnabled());

  // Names the app knows, many of them: a list to search.
  const std::string_view off = analysis::keys::default_off.name;
  w.window->show_key(QString::fromLatin1(off));
  row = w.window->row(QString::fromLatin1(off));
  REQUIRE(row != nullptr);
  w.settle();
  auto met = test::answer_modals({[](QWidget* card) {
    auto* field = card->findChild<QLineEdit*>();
    if (field == nullptr) return;
    field->setText(QStringLiteral("Decompiler Switch"));
    QTest::keyClick(field, Qt::Key_Return);
  }});
  REQUIRE(add() != nullptr);
  add()->click();
  CHECK(met->stuck == 0);
  w.settle();
  const settings::StringList analyzers = w.gui.store->get(analysis::keys::default_off);
  REQUIRE(analyzers.size() == 3);
  CHECK(analyzers.back() == "Decompiler Switch Analysis");
}

TEST_CASE("Settings: a question over it dims the main window behind too, each once, until the last is answered") {
  Window w;
  w.gui.window->resize(1200, 800);
  w.gui.window->show();
  ui::SettingsWindow over(*w.gui.store, settings::StandardDirs{w.home.path() / "etc", w.home.path() / "user"}, w.gui.window->session(), w.gui.window.get());
  over.show();
  w.settle();
  const auto dims = [](const QWidget* window) { return window->findChildren<QWidget*>(QStringLiteral("DialogScrim"), Qt::FindDirectChildrenOnly).size(); };
  CHECK(dims(w.gui.window.get()) == 0);  // it's no question itself
  QDialog first(&over);
  first.setModal(true);
  first.show();
  w.settle();
  CHECK(dims(&over) == 1);
  CHECK(dims(w.gui.window.get()) == 1);
  QDialog second(&first);
  second.setModal(true);
  second.show();
  w.settle();
  CHECK(dims(&first) == 1);
  CHECK(dims(&over) == 1);
  CHECK(dims(w.gui.window.get()) == 1);
  second.hide();
  w.settle();
  CHECK(dims(&first) == 0);
  CHECK(dims(&over) == 1);
  CHECK(dims(w.gui.window.get()) == 1);
  first.hide();
  w.settle();
  CHECK(dims(&over) == 0);
  CHECK(dims(w.gui.window.get()) == 0);
}

TEST_CASE("Settings: Tab goes down a page as it's read, to the chosen one of a row of choices, and a page chosen keeps the keyboard") {
  Window w;
  keep_profiles(w.ai, {{"mine", "http://127.0.0.1:9/v1"}, {"other", "http://127.0.0.1:9/v1"}});
  // With a setting's control beside its name; then, narrow, under it, where the row's ⋯ comes first.
  int under = 0;
  for (const auto& [id, wide] : {std::pair("appearance.overlays", 0), std::pair("code_views.listing", 0), std::pair("code_views.listing", 1080), std::pair("appearance.overlays", 1080),
                                 std::pair("keys.keymap", 1080), std::pair("ai.profiles", 1080)}) {
    CAPTURE(id);
    CAPTURE(wide);
    w.window->resize(wide > 0 ? wide : w.window->minimumWidth(), 760);
    w.window->show_page(QString::fromLatin1(id));
    w.settle();
    // From the sidebar's chosen entry on.
    QWidget* at = nullptr;
    for (QWidget* entry : showing(w.window.get(), "SettingsNav")) {
      if (static_cast<QAbstractButton*>(entry)->isChecked()) at = entry;
    }
    REQUIRE(at != nullptr);
    at->setFocus();
    std::vector<QWidget*> stops;
    for (int i = 0; i < 300; ++i) {
      QTest::keyClick(w.window->focusWidget(), Qt::Key_Tab);
      QWidget* now = w.window->focusWidget();
      REQUIRE(now != nullptr);
      if (!w.pane()->widget()->isAncestorOf(now)) {
        if (stops.empty() && w.find<QWidget>("SettingsSidebar")->isAncestorOf(now)) continue;
        break;
      }
      if (!stops.empty()) {
        CAPTURE(stops.back()->objectName().toStdString());
        CAPTURE(now->objectName().toStdString());
        CHECK(follows(w, stops.back(), now));
      }
      const auto* choice = qobject_cast<QAbstractButton*>(now);
      if (choice != nullptr && choice->group() != nullptr && choice->group()->checkedButton() != nullptr) CHECK(choice->isChecked());
      if (now->objectName() == QStringLiteral("SettingMore")) {
        const auto* its = qobject_cast<RowFrame*>(now->parentWidget());
        if (its != nullptr && its->control() != nullptr && its->control()->y() >= now->geometry().bottom()) ++under;
      }
      stops.push_back(now);
    }
    CHECK(stops.size() > 4);
  }
  CHECK(under > 0);
  // Chosen with Space, an entry of the sidebar keeps the keyboard.
  QWidget* entry = button(w.find<QWidget>("SettingsSidebar"), QStringLiteral("MCP"));
  REQUIRE(entry != nullptr);
  entry->setFocus();
  QTest::keyClick(entry, Qt::Key_Space);
  w.settle();
  REQUIRE(w.window->page() == QStringLiteral("ai.mcp"));
  auto* now = qobject_cast<QAbstractButton*>(w.window->focusWidget());
  REQUIRE(now != nullptr);
  CHECK(now->text() == QStringLiteral("MCP"));
}

TEST_CASE("Appearance ▸ Overlays: a layer switched off looks off at once, as it does when the page is opened again") {
  Window w;
  w.window->show_page(QStringLiteral("appearance.overlays"));
  const auto layer = [&](const char* id) -> QWidget* {
    for (QWidget* item : showing(w.window.get(), "OverlayLayer")) {
      if (item->property("layer").toString() == QString::fromLatin1(id)) return item;
    }
    return nullptr;
  };
  const auto color = [&](const char* id) {
    auto* name = layer(id)->findChild<QLabel*>(QStringLiteral("OverlayName"));
    name->ensurePolished();
    return name->palette().color(QPalette::WindowText);
  };
  w.settle();
  const QColor on = color("highlight");
  press(layer("highlight")->findChild<QAbstractButton*>(QStringLiteral("OverlayShow")));
  w.settle();
  const QColor off = color("highlight");
  CHECK(off != on);
  w.window->show_page(QStringLiteral("analysis.analysis"));
  w.window->show_page(QStringLiteral("appearance.overlays"));
  w.settle();
  CHECK(color("highlight") == off);
}

TEST_CASE("Analysis ▸ Overwrite policy: only an analyzer there is gets rules of its own") {
  Window w;
  w.window->show_page(QStringLiteral("analysis.analysis"));
  auto* grid = w.find<OverwriteGrid>("OverwriteGrid");
  REQUIRE(grid != nullptr);
  auto* add = grid->findChild<QPushButton*>(QStringLiteral("OverwriteAdd"));
  REQUIRE(add != nullptr);
  {
    auto met = test::answer_modals({test::type_in(QStringLiteral("Stak analyser"))});
    add->click();
  }
  CHECK(grid->analyzers().isEmpty());
  {
    auto met = test::answer_modals({test::type_in(QStringLiteral("DWARF"))});
    grid->findChild<QPushButton*>(QStringLiteral("OverwriteAdd"))->click();
  }
  w.settle();
  REQUIRE(grid->analyzers().size() == 1);
  CHECK(grid->analyzers().front() == QStringLiteral("DWARF"));
}

TEST_CASE("Settings: the keymap's and the rules' tables fit the window's first size, with something changed in them") {
  Window w;
  w.window->resize(1080, 760);
  REQUIRE(w.gui.window->keymaps().set_user_bindings({{"app.quit", {"Ctrl+Shift+Q"}}}));
  REQUIRE(w.gui.store->set("decompiler.expert.rule.andmask", std::string("off"), settings::Scope::User));
  for (const double points : {14.0, 11.0}) {
    CAPTURE(points);
    REQUIRE(w.gui.store->set("appearance.ui_font.size", points, settings::Scope::User));
    w.window->show_page(QStringLiteral("keys.keymap"));
    w.settle();
    CHECK(w.pane()->widget()->minimumSizeHint().width() <= w.pane()->viewport()->width());
    w.window->show_key(QStringLiteral("decompiler.expert.rule.andmask"));
    w.settle();
    CHECK(w.pane()->widget()->minimumSizeHint().width() <= w.pane()->viewport()->width());
    // Each rule's group is whole; with no room for them all, they aren't there until there is.
    const auto groups = [&w] { return showing(w.find<RulesTable>("RulesTable"), "RuleGroup"); };
    const auto whole = [](const QWidget* group) { return group->width() >= group->sizeHint().width(); };
    CHECK(std::ranges::all_of(groups(), whole));
    w.window->resize(1500, 760);
    w.settle();
    CHECK_FALSE(groups().isEmpty());
    CHECK(std::ranges::all_of(groups(), whole));
    w.window->resize(1080, 760);
    w.settle();
    CHECK(w.pane()->widget()->minimumSizeHint().width() <= w.pane()->viewport()->width());
  }
  // On and Off in view, so a rule can be switched.
  auto* rules = w.find<RulesTable>("RulesTable");
  REQUIRE(rules != nullptr);
  QAbstractButton* off = button(rules, QStringLiteral("Off"));
  REQUIRE(off != nullptr);
  CHECK(off->mapTo(w.pane()->viewport(), QPoint(off->width(), 0)).x() <= w.pane()->viewport()->width());
}

TEST_CASE("AI ▸ Profiles: an address that isn't one is refused where it's typed") {
  Window w;
  w.window->show_page(QStringLiteral("ai.profiles"));
  auto* page = w.find<AiProfilesPage>("AiProfilesPage");
  REQUIRE(page != nullptr);
  page->add_profile();
  for (const char* wrong : {"localhost:8000/v1", "not an address", "http://", "ftp://host/v1"}) {
    CAPTURE(wrong);
    page->findChild<QLineEdit*>("base_url")->setText(QString::fromLatin1(wrong));
    page->findChild<QLineEdit*>("model")->setText(QStringLiteral("m"));
    CHECK_FALSE(page->save_edit());
    CHECK(w.ai.profiles().profiles.empty());
  }
  page->findChild<QLineEdit*>("base_url")->setText(QStringLiteral("http://127.0.0.1:9/v1"));
  CHECK(page->save_edit());
}

TEST_CASE("AI ▸ Profiles: a probe that fails says why in one plain sentence, as something wrong") {
  Window w;
  keep_profiles(w.ai, {{"nobody", "http://127.0.0.1:9/v1"}});
  w.window->show_page(QStringLiteral("ai.profiles"));
  auto* page = w.find<AiProfilesPage>("AiProfilesPage");
  REQUIRE(page != nullptr);
  page->probe(0);
  REQUIRE(test::wait_until([&] { return !page->probe_text(0).isEmpty() && !page->probe_text(0).startsWith(QStringLiteral("Testing")); }, 20000));
  CHECK(page->probe_text(0) == QStringLiteral("Nothing answers at 127.0.0.1:9"));
  // Turned off by a setting: that by its title, never by its key.
  REQUIRE(w.gui.store->set(ai::keys::builtin_enabled.name, false, settings::Scope::User));
  w.settle();
  page = w.find<AiProfilesPage>("AiProfilesPage");
  REQUIRE(page != nullptr);
  page->probe(0);
  REQUIRE(test::wait_until([&] { return !page->probe_text(0).isEmpty() && !page->probe_text(0).startsWith(QStringLiteral("Testing")); }, 20000));
  CHECK_FALSE(page->probe_text(0).contains(QStringLiteral("ai.")));
}

TEST_CASE("AI ▸ MCP: nothing to copy or take is offered while there's no token, configuration or draft") {
  Window w;  // no project open: the server isn't running
  w.window->show_page(QStringLiteral("ai.mcp"));
  auto* server = w.find<McpServerCard>("McpServerCard");
  REQUIRE(server != nullptr);
  w.settle();
  for (const char* words : {"Show", "Copy", "Take drafts now"}) {
    CAPTURE(words);
    CHECK(button(server, QString::fromLatin1(words)) == nullptr);
  }
}

TEST_CASE("AI ▸ MCP: while a server is being edited the others' switches and Remove wait, and a save forgets its test") {
  Window w;
  keep_servers({{"first", {"/bin/false"}}, {"second", {"/bin/false"}}});
  w.window->show_page(QStringLiteral("ai.mcp"));
  auto* card = w.find<McpServersCard>("McpServersCard");
  REQUIRE(card != nullptr);
  REQUIRE(card->count() == 2);
  card->test(0);
  REQUIRE(test::wait_until([&] { return !card->test_text(0).isEmpty() && !card->test_text(0).startsWith(QStringLiteral("Connecting")); }, 20000));
  card->edit(0);
  w.settle();
  QWidget* other = showing(card, "McpServer").value(1);
  REQUIRE(other != nullptr);
  const auto buttons = other->findChildren<QAbstractButton*>();
  for (QAbstractButton* b : buttons) {
    if (b->objectName() == QStringLiteral("McpServerTest") || !b->isVisible()) continue;
    CAPTURE(b->objectName().toStdString());
    CHECK_FALSE(b->isEnabled());
  }
  CHECK(card->save_edit());
  w.settle();
  CHECK(card->test_text(0).isEmpty());
}

TEST_CASE("Keys ▸ Keymap: the reset of a changed key is in view at the window's first size, in a larger font too") {
  Window w;
  REQUIRE(w.gui.window->keymaps().set_user_bindings({{"app.quit", {"Ctrl+Shift+Q"}}}));
  const QFont usual = QApplication::font();
  w.window->resize(1080, 760);
  for (const int points : {9, 12}) {
    CAPTURE(points);
    QFont font = usual;
    font.setPointSize(points);
    QApplication::setFont(font);
    w.settle();
    w.window->show_page(QStringLiteral("analysis.analysis"));
    w.window->show_command(QStringLiteral("app.quit"));
    w.settle();
    auto* page = w.find<KeymapPage>("KeymapPage");
    auto* table = w.find<QTreeView>("KeymapTable");
    REQUIRE(table != nullptr);
    CHECK(page->width() <= w.pane()->viewport()->width());
    const QRect reset = table->visualRect(key_row(table, QStringLiteral("Quit"), 4));
    REQUIRE(reset.isValid());
    CHECK(reset.right() < table->viewport()->width());
    CHECK(table->viewport()->mapTo(w.pane()->viewport(), reset.topRight()).x() <= w.pane()->viewport()->width());
  }
  QApplication::setFont(usual);
}

TEST_CASE("Keys ▸ Keymap: keys taken away or put back say so with Undo; a search says how many it found, and when nothing") {
  Window w;
  ui::KeymapManager& keymaps = w.gui.window->keymaps();
  const QAction* quit = w.gui.window->commands().action(QStringLiteral("app.quit"));
  REQUIRE(quit != nullptr);
  const QKeySequence usual = quit->shortcut();
  w.window->show_page(QStringLiteral("keys.keymap"));
  auto* page = w.find<KeymapPage>("KeymapPage");
  auto* table = w.find<QTreeView>("KeymapTable");
  REQUIRE(page != nullptr);
  page->remove_keys(QStringLiteral("app.quit"));
  CHECK(quit->shortcuts().isEmpty());
  CHECK(test::said(*w.window) == QStringLiteral("Removed the keys of Quit"));
  // Keys changed since stay as they are.
  ui::Bindings since = keymaps.user_bindings();
  since["app.go_to"] = {"Ctrl+Shift+G"};
  REQUIRE(keymaps.set_user_bindings(since));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK(quit->shortcut() == usual);
  CHECK(keymaps.user_bindings() == ui::Bindings{{"app.go_to", {"Ctrl+Shift+G"}}});
  page->reset(QStringLiteral("app.go_to"));
  CHECK(keymaps.user_bindings().empty());
  CHECK(test::said(*w.window) == QStringLiteral("Go to Anything has Ghidra's keys again"));

  // A search: its groups say how many of theirs it found.
  page->set_search(QStringLiteral("quit"));
  const QModelIndex group = key_row(table, QStringLiteral("Quit"), 0).parent();
  CHECK(group.data(Qt::AccessibleTextRole).toString().contains(QStringLiteral(" of ")));
  QLabel* none = w.find<QLabel>("KeymapNone");
  REQUIRE(none != nullptr);
  CHECK_FALSE(none->isVisible());
  page->set_search(QStringLiteral("nothing is called this"));
  CHECK(none->isVisible());
  CHECK(none->text() == QStringLiteral("No command matches."));
  page->set_search(QStringLiteral("Ctrl+Alt+Shift+F11"), true);
  CHECK(none->isVisible());
  CHECK(none->text() == QStringLiteral("Nothing has Ctrl+Alt+Shift+F11."));
}

TEST_CASE("AI ▸ Profiles and MCP: what's wrong in a form is said under its field, with the keyboard there, until it's changed") {
  Window w;
  w.window->show_page(QStringLiteral("ai.profiles"));
  auto* page = w.find<AiProfilesPage>("AiProfilesPage");
  REQUIRE(page != nullptr);
  keep_profiles(w.ai, {{"mine", "http://127.0.0.1:9/v1"}});
  w.settle();
  page->add_profile();
  const auto fill = [](QWidget* form, const char* field, const char* text) {
    QWidget* f = form->findChild<QWidget*>(QString::fromLatin1(field));
    REQUIRE(f != nullptr);
    if (auto* line = qobject_cast<QLineEdit*>(f)) line->setText(QString::fromUtf8(text));
    else static_cast<QPlainTextEdit*>(f)->setPlainText(QString::fromUtf8(text));
    return f;
  };
  struct Wrong {
    const char* field;
    const char* text;
    const char* why;
    const char* right;
  };
  const auto check = [&](QWidget* form, const Wrong& wrong, const std::function<bool()>& save) {
    CAPTURE(wrong.field);
    QWidget* field = fill(form, wrong.field, wrong.text);
    CHECK_FALSE(save());
    w.settle();
    CHECK(ui::field_problem(field).toStdString() == wrong.why);
    for (const QWidget* line : showing(form, "FieldProblem")) CHECK(line->height() == line->heightForWidth(line->width()));  // no gap under it
    CHECK(w.window->focusWidget() == field);
    CHECK_FALSE(field->visibleRegion().isEmpty());
    fill(form, wrong.field, wrong.right);
    CHECK(ui::field_problem(field).isEmpty());
  };
  fill(page, "base_url", "http://127.0.0.1:9/v1");
  fill(page, "model", "m");
  for (const Wrong& wrong : {Wrong{"name", "", "Give it a name: the chat and the settings show it by that", "other"},
                             Wrong{"name", "mine", "Another profile is called mine", "other"},
                             Wrong{"base_url", "host/v1", "An address starts with http:// or https://", "http://127.0.0.1:9/v1"},
                             Wrong{"model", "", "Name its model, as the endpoint does", "m"},
                             Wrong{"prices", "cheap", "Prices are numbers: prompt / completion, and cached if they cost less", "1 / 2"},
                             Wrong{"extra_body", "{\n  no}", "Extra body isn't valid JSON (line 2, column 4)", ""},
                             Wrong{"headers", "X-Title: a\nmine", "A header is written Name: value", "X-Title: a"},
                             Wrong{"capabilities", "[1]", "Capabilities is a JSON object: {\"name\": value, …}", ""}}) {
    check(page, wrong, [&] { return page->save_edit(); });
  }
  // A box is as tall as its text, with a long line in it too.
  auto* body = static_cast<QPlainTextEdit*>(fill(page, "extra_body", ("{\n\"a\": 1,\n\"b\": 2,\n\"c\": \"" + std::string(400, 'x') + "\"\n}").c_str()));
  w.settle();
  CHECK(body->horizontalScrollBar()->maximum() > 0);
  CHECK(body->verticalScrollBar()->maximum() == 0);
  fill(page, "extra_body", "");
  CHECK(page->save_edit());
  CHECK(w.ai.profiles().profiles.size() == 2);

  keep_servers({{"mine", {"/bin/false"}}});
  w.window->show_page(QStringLiteral("ai.mcp"));
  auto* card = w.find<McpServersCard>("McpServersCard");
  REQUIRE(card != nullptr);
  card->add_server();
  fill(card, "mcp_command", "/bin/false");
  for (const Wrong& wrong : {Wrong{"mcp_name", "two words", "Its name is up to 32 letters, digits, - and _ (not two _ together)", "other"},
                             Wrong{"mcp_name", "mine", "Another server is called mine", "other"},
                             Wrong{"mcp_command", "", "Say which program to run", "/bin/false"},
                             Wrong{"mcp_env", "A=1\nB", "A variable is written NAME=value", "A=1"}}) {
    check(card, wrong, [&] { return card->save_edit(); });
  }
  card->findChild<QComboBox*>(QStringLiteral("mcp_transport"))->setCurrentIndex(1);
  for (const Wrong& wrong : {Wrong{"mcp_url", "http://", "The address has no host: https://example.com/mcp has example.com", "http://127.0.0.1:9/mcp"},
                             Wrong{"mcp_headers", "authorization: x", "Authorization goes in Bearer token", ""},
                             Wrong{"mcp_bearer", "abc", "A token isn't kept in a file: say where it is, secret:<name> or env:<NAME>", ""}}) {
    check(card, wrong, [&] { return card->save_edit(); });
  }
  CHECK(card->save_edit());
}

TEST_CASE("AI ▸ MCP: the keyboard stays on a server's switch as it's turned, and Test is Stop while it's at it") {
  Window w;
  keep_servers({{"waits", {"/bin/sleep", "60"}}, {"ends", {"/bin/false"}}});
  w.window->show_page(QStringLiteral("ai.mcp"));
  auto* card = w.find<McpServersCard>("McpServersCard");
  REQUIRE(card != nullptr);
  const auto part = [&](int row, const char* name) { return showing(card, "McpServer").value(row)->findChild<QAbstractButton*>(QString::fromLatin1(name)); };
  w.settle();
  part(1, "McpServerEnabled")->setFocus();
  for (const bool on : {true, false}) {
    QTest::keyClick(w.window->focusWidget(), Qt::Key_Space);
    w.settle();
    CHECK(mcp::load_servers()->servers[1].enabled == on);
    CHECK(w.window->focusWidget() == part(1, "McpServerEnabled"));
    CHECK(part(1, "McpServerEnabled")->isChecked() == on);
  }
  // One that never answers can be given up.
  press(part(0, "McpServerTest"));
  w.settle();
  CHECK(part(0, "McpServerTest")->text() == QStringLiteral("Stop"));
  press(part(0, "McpServerTest"));
  CHECK(card->test_text(0) == QStringLiteral("Stopped"));
  CHECK(part(0, "McpServerTest")->text() == QStringLiteral("Test"));
  // One that ends at once says so.
  press(part(1, "McpServerTest"));
  REQUIRE(test::wait_until([&] { return part(1, "McpServerTest")->text() == QStringLiteral("Test"); }, 20000));
  CHECK_MESSAGE(card->test_text(1).contains(QStringLiteral("ended")), card->test_text(1).toStdString());
}
