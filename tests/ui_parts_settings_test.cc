// The settings window as somebody using it meets it: rows that fit, values that hold, where changes
// go, and what a font, a theme or a project changes in it.

#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QAbstractSpinBox>
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QCoreApplication>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSpinBox>
#include <QTest>
#include <QToolButton>

#include <algorithm>
#include <array>
#include <cmath>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "fuzz/trial_program.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/sections.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/settings_window.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "minimal_elf.hh"
#include "settings_families.hh"
#include "settings_rows.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::ScopedEnv;
using geryon::test::TempDir;
using settings::Scope;
using ui::settings_window::RowFrame;
using ui::settings_window::RowText;
using ui::settings_window::SettingRow;
using ui::settings_window::SettingsCard;

namespace {

QString qs(std::string_view text) { return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size())); }

/// The settings window over a main window, its size and page in a folder of the test's.
struct Window {
  Gui gui;
  TempDir folder, state_dir;
  ScopedEnv state_home{"XDG_STATE_HOME", state_dir.path().string()};
  settings::StandardDirs dirs{folder.path() / "etc", folder.path() / "user"};
  std::unique_ptr<ui::SettingsWindow> window = std::make_unique<ui::SettingsWindow>(*gui.store, dirs, gui.window->session());

  Window() { window->set_commands(gui.window->commands(), gui.window->keymaps()); }

  /// Opens a new project, and the settings window on it.
  void open_project() {
    { REQUIRE(project::Project::create({folder.path(), "Firmware"})); }
    REQUIRE(gui.window->open_project(folder.path() / "Firmware.gpr"));
    QCoreApplication::processEvents();
  }
  [[nodiscard]] std::string project() const { return gui.window->session().context().project; }
  [[nodiscard]] QScrollArea* pane() const { return window->findChild<QScrollArea*>(QStringLiteral("SettingsPane")); }
  /// What the sidebar offers.
  [[nodiscard]] std::vector<QPushButton*> sidebar() const {
    const auto found = window->findChildren<QPushButton*>(QStringLiteral("SettingsNav"));
    return {found.begin(), found.end()};
  }
  [[nodiscard]] QPushButton* sidebar(const QString& text) const {
    for (QPushButton* b : sidebar()) {
      if (b->text() == text) return b;
    }
    return nullptr;
  }
};

/// Every page's id: Home, Your changes and those of the sections, Expert's too.
std::vector<QString> every_page() {
  std::vector<QString> ids{QStringLiteral("home"), QStringLiteral("changes")};
  for (const settings::Page& p : settings::pages()) ids.push_back(qs(p.id));
  return ids;
}

/// The application's font as it was, once this goes.
struct KeepFont {
  QFont was = QApplication::font();
  ~KeepFont() { QApplication::setFont(was); }
};

/// What of `page` takes more than its share of `room`, part within part, for a message.
std::string widest(const QWidget* page, int room) {
  std::string path;
  for (const QWidget* at = page; at != nullptr;) {
    const QWidget* next = nullptr;
    int most = 0;
    std::string beside;
    for (const QObject* child : at->children()) {
      const auto* w = qobject_cast<const QWidget*>(child);
      if (w == nullptr || w->isHidden() || w->isWindow()) continue;
      const int wants = std::max(w->minimumWidth(), w->minimumSizeHint().width());
      beside += " " + w->objectName().toStdString() + "=" + std::to_string(wants);
      if (wants > most) {
        most = wants;
        next = w;
      }
    }
    if (next == nullptr || most < room * 3 / 4) return path + " [" + beside.substr(0, 400) + " ]";
    path += std::string(" > ") + next->metaObject()->className() + "#" + next->objectName().toStdString() + " " + std::to_string(most);
    at = next;
  }
  return path;
}

}  // namespace

TEST_CASE("every page of the settings window fits it at its smallest, whatever the size of the text") {
  const KeepFont keep;
  // These scroll sideways where they must.
  const QStringList tables{QStringLiteral("keys.keymap"), QStringLiteral("expert.rules"), QStringLiteral("expert.action_groups")};
  for (const double points : {9.0, 11.0, 13.0, 15.0}) {
    QFont font = keep.was;
    font.setPointSizeF(points);
    QApplication::setFont(font);
    Window w;
    w.gui.store->set("listing.hover.delay", std::int64_t{2000}, Scope::User).value();
    w.window->show();
    w.window->show_page(QStringLiteral("expert.options"));
    if (auto* open = w.window->findChild<QPushButton*>(QStringLiteral("ExpertOpen"))) open->click();
    w.window->show_advanced(true);
    w.window->resize(1, 1);
    REQUIRE(w.pane() != nullptr);
    for (const QString& id : every_page()) {
      w.window->show_page(id);
      QCoreApplication::processEvents();
      const int room = w.pane()->viewport()->width();
      QWidget* page = w.pane()->widget();
      const int wants = page->minimumSizeHint().width();
      if (tables.contains(id)) {
        CHECK_MESSAGE((wants <= room || w.pane()->horizontalScrollBar()->maximum() >= wants - room), id.toStdString() << " at " << points << " pt is cut");
        continue;
      }
      CHECK_MESSAGE(wants <= room, id.toStdString() << " at " << points << " pt wants " << wants << " of " << room << ":" << widest(page, room));
      CHECK_MESSAGE(page->width() <= room, id.toStdString() << " at " << points << " pt is " << page->width() << " wide of " << room);
    }
    // As it opens, those fit too.
    w.window->resize(1080, 720);
    for (const QString& id : every_page()) {
      w.window->show_page(id);
      QCoreApplication::processEvents();
      const int room = w.pane()->viewport()->width();
      const int wants = w.pane()->widget()->minimumSizeHint().width();
      if (wants > room && tables.contains(id)) {
        MESSAGE(id.toStdString() << " scrolls sideways at " << points << " pt: " << wants << " of " << room);
        continue;
      }
      CHECK_MESSAGE(wants <= room, id.toStdString() << ", as the window opens, at " << points << " pt wants " << wants << " of " << room << ":" << widest(w.pane()->widget(), room));
    }
    // A search's results too, commands and all.
    for (const char* words : {"hover", "color", "graph", "ai", "ctrl+a"}) {
      w.window->search(QString::fromLatin1(words));
      QCoreApplication::processEvents();
      const int room = w.pane()->viewport()->width();
      const int wants = w.pane()->widget()->minimumSizeHint().width();
      // The mouse gestures' row, one of those that may scroll, is as wide as its four parts.
      if (wants > room && points > 11 && w.window->findChild<QWidget*>(QStringLiteral("GestureEditor")) != nullptr) continue;
      CHECK_MESSAGE(wants <= room, std::string(words) << ", as the window opens, at " << points << " pt wants " << wants << " of " << room << ":" << widest(w.pane()->widget(), room));
    }
    w.window->resize(1, 1);
    // The sidebar shows its names whole, or says them whole on hover.
    for (const QPushButton* b : w.sidebar()) {
      CHECK_MESSAGE((b->width() >= b->sizeHint().width() || !b->toolTip().isEmpty()), b->text().toStdString() << " at " << points << " pt");
    }
  }
}

TEST_CASE("no button in the settings window is narrower than its words, and no title is cut") {
  Window w;
  w.window->show();
  w.window->show_page(QStringLiteral("expert.options"));
  if (auto* open = w.window->findChild<QPushButton*>(QStringLiteral("ExpertOpen"))) open->click();
  std::set<std::string> cut;
  for (const QString& id : every_page()) {
    w.window->show_page(id);
    QCoreApplication::processEvents();
    for (const char* titles : {"SettingsPageTitle", "SettingsCardTitle", "SettingTitle"}) {
      for (const QLabel* title : w.window->findChildren<QLabel*>(QString::fromLatin1(titles))) {
        if (title->isVisible() && title->contentsRect().width() < title->fontMetrics().horizontalAdvance(title->text())) cut.insert(id.toStdString() + ": " + title->text().toStdString());
      }
    }
    for (const QAbstractButton* b : w.window->findChildren<QAbstractButton*>()) {
      if (!b->isVisible() || b->text().isEmpty() || !b->toolTip().isEmpty() || b->text().contains(QLatin1Char('\n'))) continue;
      // A theme's picture narrows, as long as its name fits.
      if (b->objectName() == QLatin1String("ThemeThumb") && b->fontMetrics().horizontalAdvance(b->text()) + 2 * ui::space(ui::Space::XS) <= b->width()) continue;
      if (b->width() < b->sizeHint().width()) {
        cut.insert(id.toStdString() + ": " + b->text().toStdString() + " (" + std::to_string(b->width()) + " of " + std::to_string(b->sizeHint().width()) + ")");
      }
    }
  }
  for (const std::string& one : cut) FAIL_CHECK(one);
}

TEST_CASE("a setting the project sets is off for you, says so, and goes to the project's with a click") {
  Window w;
  w.open_project();
  w.window->show();
  const QString key = QStringLiteral("ai.audit.bodies");
  const settings::Key<bool> bodies{"ai.audit.bodies"};
  const bool usual = w.gui.store->get(bodies);
  REQUIRE(w.gui.store->set(bodies.name, !usual, Scope::Project, w.project()));
  w.window->show_key(key);
  SettingRow* row = w.window->row(key);
  REQUIRE(row != nullptr);
  auto* toggle = qobject_cast<ui::Switch*>(row->control());
  REQUIRE(toggle != nullptr);
  CHECK(toggle->isChecked() == !usual);
  // A click changes nothing, as it looks.
  CHECK_FALSE(toggle->isEnabled());
  QTest::mouseClick(toggle, Qt::LeftButton);
  CHECK(w.gui.store->resolve(bodies.name)->origin.scope == Scope::Default);
  CHECK(row->findChild<QWidget*>(QStringLiteral("SettingOriginBadge")) != nullptr);
  auto* link = row->findChild<QPushButton*>(QStringLiteral("SettingLink"));
  REQUIRE(link != nullptr);
  CHECK(link->isVisible());
  link->click();
  REQUIRE(QTest::qWaitFor([&] { return w.window->edit_scope() == Scope::Project; }, 2000));
  row = w.window->row(key);
  REQUIRE(row != nullptr);
  toggle = qobject_cast<ui::Switch*>(row->control());
  REQUIRE(toggle != nullptr);
  CHECK(toggle->isEnabled());
  toggle->click();
  CHECK(std::get<bool>(w.gui.store->resolve(bodies.name, w.gui.window->session().context())->value) == usual);
  // What the project's file sets to what would apply anyway is no change there either.
  const auto counted = [&] {
    QCoreApplication::processEvents();
    QStringList all;
    for (const auto* b : w.window->findChildren<QAbstractButton*>()) {
      if (b->text().startsWith(QStringLiteral("Project: "))) all << b->text();
    }
    return all;
  };
  CHECK(counted() == QStringList{QStringLiteral("Project: Firmware")});
  REQUIRE(w.gui.store->set(bodies.name, usual, Scope::Project, w.project()));
  CHECK(counted() == QStringList{QStringLiteral("Project: Firmware")});
}

TEST_CASE("what the system locks is off wherever it's shown: Home's themes and keys, an overlay's switch") {
  Window w;
  w.gui.store->set_locks({std::string(ui::keys::theme.name), std::string(ui::keys::keymap.name), "overlays.search.show"});
  w.window->show_page(QStringLiteral("keys.keymap"));  // Home was built before the locks
  w.window->show_page(QStringLiteral("home"));
  w.window->show();
  int themes = 0;
  for (const auto* thumb : w.window->findChildren<QAbstractButton*>(QStringLiteral("ThemeThumb"))) {
    ++themes;
    CHECK_FALSE(thumb->isEnabled());
    CHECK_FALSE(thumb->toolTip().isEmpty());
  }
  CHECK(themes > 2);
  w.window->show_page(QStringLiteral("keys.keymap"));
  auto* preset = w.window->findChild<QWidget*>(QStringLiteral("KeymapPreset"));
  REQUIRE(preset != nullptr);
  CHECK_FALSE(preset->isEnabled());
}

TEST_CASE("a setting put back as it was is no change: not counted, not listed, nothing to reset") {
  Window w;
  w.window->show();
  const int before = w.window->changes_count();
  const QString key = QStringLiteral("listing.hover.enabled");
  w.window->show_key(key);
  SettingRow* row = w.window->row(key);
  REQUIRE(row != nullptr);
  auto* toggle = qobject_cast<ui::Switch*>(row->control());
  REQUIRE(toggle != nullptr);
  toggle->click();
  CHECK(w.window->changes_count() == before + 1);
  CHECK(row->set_here());
  toggle->click();
  CHECK(w.window->changes_count() == before);
  CHECK_FALSE(row->set_here());
  CHECK_FALSE(row->changed());
  w.window->show_changes(QStringLiteral("mine"));
  for (const QWidget* change : w.window->findChildren<QWidget*>(QStringLiteral("SettingsChange"))) CHECK(change->property("settingKey").toString() != key);
}

TEST_CASE("Back goes to a search's results, then to the page behind them; the letters of one search are one step") {
  Window w;
  w.window->show();
  w.window->show_page(QStringLiteral("panels.strings"));
  auto* field = w.window->findChild<QLineEdit*>(QStringLiteral("SettingsSearch"));
  REQUIRE(field != nullptr);
  const auto results = [&](const char* text) { return w.window->search_text() == QLatin1String(text) && w.window->page().isEmpty() && !w.window->cards().empty(); };
  field->setFocus();
  QTest::keyClicks(field, QStringLiteral("hov"));
  REQUIRE(QTest::qWaitFor([&] { return results("hov"); }, 3000));
  QTest::qWait(250);
  QTest::keyClicks(field, QStringLiteral("er"));
  REQUIRE(QTest::qWaitFor([&] { return results("hover"); }, 3000));
  QTest::qWait(250);
  w.window->show_page(QStringLiteral("code_views.listing"));
  CHECK(field->text().isEmpty());
  w.window->back();
  CHECK(results("hover"));
  w.window->back();
  CHECK(w.window->page() == QStringLiteral("panels.strings"));
  CHECK(field->text().isEmpty());
  w.window->forward();
  CHECK(results("hover"));
  // Its text gone, by whatever, the field has nothing to clear.
  w.window->show_page(QStringLiteral("panels.strings"));
  const auto* clear = field->findChild<QToolButton*>();
  REQUIRE(clear != nullptr);
  CHECK(QTest::qWaitFor([&] { return clear->property("opacity").toDouble() == 0 || !clear->isVisible(); }, 2000));
}

TEST_CASE("a color typed as the accent holds with Enter as with Tab, and a word that's no color doesn't get in") {
  Window w;
  w.window->show();
  w.window->show_key(QStringLiteral("appearance.accent"));
  SettingRow* row = w.window->row(QStringLiteral("appearance.accent"));
  REQUIRE(row != nullptr);
  auto* field = row->findChild<QLineEdit*>();
  REQUIRE(field != nullptr);
  const auto type = [&](const char* text, Qt::Key end) {
    field->setFocus();
    field->selectAll();
    QTest::keyClicks(field, QLatin1String(text));
    QTest::keyClick(field, end);
  };
  type("#ff8800", Qt::Key_Return);
  CHECK(w.gui.store->get(ui::keys::accent) == "#ff8800");
  CHECK(field->text() == QStringLiteral("#ff8800"));
  CHECK(row->error().isEmpty());
  type("purple", Qt::Key_Return);
  CHECK(w.gui.store->get(ui::keys::accent) == "#ff8800");
  CHECK(row->error().contains(QStringLiteral("purple")));
  CHECK_FALSE(row->error().contains(QStringLiteral("appearance.accent")));
  // Escape gives it up: the color that's set, and nothing said.
  QTest::keyClick(field, Qt::Key_Escape);
  CHECK(field->text() == QStringLiteral("#ff8800"));
  CHECK(row->error().isEmpty());
}

TEST_CASE("the interface's words take the size chosen at once, headings and small print in proportion, code its own") {
  const KeepFont keep;
  Window w;
  w.gui.window->show();
  w.window->show();
  w.window->show_page(QStringLiteral("code_views.listing"));
  const auto size_of = [&](const char* name) {
    const auto* label = w.window->findChild<QLabel*>(QString::fromLatin1(name));
    REQUIRE(label != nullptr);
    return QFontInfo(label->font()).pointSizeF();
  };
  const double usual = QFontInfo(QApplication::font()).pointSizeF();
  const double heading = size_of("SettingsPageTitle"), title = size_of("SettingTitle"), line = size_of("SettingLine");
  CHECK(title == doctest::Approx(usual).epsilon(0.05));
  REQUIRE(w.gui.store->set(ui::keys::ui_font_size.name, usual * 1.5, Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return QFontInfo(QApplication::font()).pointSizeF() > usual * 1.4; }, 3000));
  QTest::qWait(50);
  CHECK(size_of("SettingTitle") == doctest::Approx(title * 1.5).epsilon(0.05));
  CHECK(size_of("SettingsPageTitle") == doctest::Approx(heading * 1.5).epsilon(0.05));
  CHECK(size_of("SettingLine") == doctest::Approx(line * 1.5).epsilon(0.05));
  REQUIRE(w.gui.store->reset(ui::keys::ui_font_size.name, Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return QFontInfo(QApplication::font()).pointSizeF() < usual * 1.1; }, 3000));
  QTest::qWait(50);
  CHECK(size_of("SettingTitle") == doctest::Approx(title).epsilon(0.05));
}

TEST_CASE("a theme chosen colors every icon in the settings window, those that stand alone too") {
  Window w;
  w.window->show();
  // The colors an icon's strokes have: the full ones, not those its edges fade through.
  const auto inks = [](const QLabel* label) {
    std::set<QRgb> out;
    const QImage image = label->pixmap().toImage().convertToFormat(QImage::Format_ARGB32);
    for (int y = 0; y < image.height(); ++y) {
      for (int x = 0; x < image.width(); ++x) {
        if (qAlpha(image.pixel(x, y)) == 255) out.insert(image.pixel(x, y));
      }
    }
    return out;
  };
  REQUIRE(w.gui.store->set(ui::keys::theme.name, std::string("graphite"), Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return w.gui.themes->active().id() == "graphite"; }, 3000));
  int seen = 0;
  for (const char* id : {"home", "appearance.overlays", "appearance.look", "keys.toolbars", "keys.keymap", "analysis.function_id"}) {
    REQUIRE(w.gui.store->set(ui::keys::theme.name, std::string("graphite"), Scope::User));
    REQUIRE(QTest::qWaitFor([&] { return w.gui.themes->active().id() == "graphite"; }, 3000));
    w.window->show_page(QString::fromLatin1(id));
    QCoreApplication::processEvents();
    const QRgb old = w.gui.themes->color("ui.icon").rgb();
    int drawn = 0;
    for (const auto* label : w.window->findChildren<QLabel*>()) drawn += !label->pixmap().isNull() && inks(label).contains(old) ? 1 : 0;
    seen += drawn;
    REQUIRE(w.gui.store->set(ui::keys::theme.name, std::string("paper"), Scope::User));
    REQUIRE(QTest::qWaitFor([&] { return w.gui.themes->active().id() == "paper"; }, 3000));
    QTest::qWait(20);
    REQUIRE(w.gui.themes->color("ui.icon").rgb() != old);
    for (const auto* label : w.window->findChildren<QLabel*>()) {
      if (label->pixmap().isNull()) continue;
      CHECK_MESSAGE(!inks(label).contains(old), id << ": " << label->objectName().toStdString() << " in " << label->parentWidget()->objectName().toStdString());
    }
  }
  CHECK(seen > 0);
}

TEST_CASE("with the project chosen only what can be set there shows, and Home leaves yours alone") {
  Window w;
  w.open_project();
  w.window->show();
  CHECK(w.sidebar(QStringLiteral("Appearance")) != nullptr);
  w.window->edit_at(Scope::Project);
  QCoreApplication::processEvents();
  // Every page the sidebar leads to has something to set.
  std::vector<QString> sections;
  for (const QPushButton* b : w.sidebar()) {
    if (!b->property("page").toBool() && !b->property("changes").toBool()) sections.push_back(b->text());
  }
  CHECK(sections.size() > 3);
  CHECK(std::ranges::find(sections, QStringLiteral("Appearance")) == sections.end());
  for (const QString& section : sections) {
    REQUIRE(w.sidebar(section) != nullptr);
    w.sidebar(section)->click();
    QCoreApplication::processEvents();
    if (auto* open = w.window->findChild<QPushButton*>(QStringLiteral("ExpertOpen"))) open->click();
    std::vector<QString> pages;
    for (const QPushButton* b : w.sidebar()) {
      if (b->property("page").toBool()) pages.push_back(b->text());
    }
    for (const QString& page : pages) {
      w.sidebar(page)->click();
      QCoreApplication::processEvents();
      CHECK_MESSAGE(w.window->findChild<QWidget*>(QStringLiteral("SettingsOnlyYours")) == nullptr, section.toStdString() << " ▸ " << page.toStdString());
    }
  }
  w.window->show_page(QStringLiteral("home"));
  QCoreApplication::processEvents();
  for (const SettingsCard* card : w.window->cards()) {
    CHECK(card->title() != QStringLiteral("Start from"));
    CHECK(card->title() != QStringLiteral("Recently changed"));
  }
  // One reached all the same says whose it is, with the way to change it.
  w.window->show_page(QStringLiteral("appearance.look"));
  QCoreApplication::processEvents();
  auto* me = w.window->findChild<QPushButton*>(QStringLiteral("SettingsSwitchToMe"));
  REQUIRE(me != nullptr);
  me->click();
  CHECK(QTest::qWaitFor([&] { return w.window->edit_scope() == Scope::User && w.window->row(QStringLiteral("appearance.theme")) != nullptr; }, 2000));
}

TEST_CASE("where changes go is a place's name: a program's, then a function's of it") {
  Window w;
  w.window->show();
  settings::Context context;
  context.program = "a program";
  const auto kept = []() -> Result<void> { return {}; };
  w.window->add_place({Scope::Program, QStringLiteral("This program"), QStringLiteral("the program zoo"), context, kept}, false);
  context.function = "a function";
  w.window->add_place({Scope::Function, QStringLiteral("Function main"), QStringLiteral("the function main"), context, kept}, true);
  const auto says = [&] {
    QCoreApplication::processEvents();
    QStringList all;
    for (const auto* label : w.window->findChildren<QLabel*>()) {
      if (label->isVisible() && label->text().startsWith(QStringLiteral("Changes go to "))) all << label->text();
    }
    return all;
  };
  CHECK(says() == QStringList{QStringLiteral("Changes go to the function main")});
  w.window->edit_at(Scope::Program);
  CHECK(says() == QStringList{QStringLiteral("Changes go to the program zoo")});
  // Another function's takes the last one's place, not one more on the switch.
  context.function = "another";
  w.window->add_place({Scope::Function, QStringLiteral("Function start"), QStringLiteral("the function start"), context, kept}, true);
  QCoreApplication::processEvents();
  QStringList places;
  for (const auto* choice : w.window->findChildren<QWidget*>(QStringLiteral("Segmented"))) {
    if (!choice->property("settingsScopes").toBool() || !choice->isVisible()) continue;
    for (const auto* b : choice->findChildren<QAbstractButton*>()) places << b->text();
  }
  CHECK(places.contains(QStringLiteral("Function start")));
  CHECK_FALSE(places.contains(QStringLiteral("Function main")));
}

TEST_CASE("what a setting does is said whole in the window as it opens") {
  const KeepFont keep;
  QFont font = keep.was;
  font.setPointSizeF(11);
  QApplication::setFont(font);
  Window w;
  w.window->show();
  w.window->show_page(QStringLiteral("expert.options"));
  if (auto* open = w.window->findChild<QPushButton*>(QStringLiteral("ExpertOpen"))) open->click();
  w.window->show_advanced(true);
  w.window->resize(1080, 720);
  std::set<std::string> cut;
  int seen = 0;
  for (const QString& id : every_page()) {
    w.window->show_page(id);
    QCoreApplication::processEvents();
    for (const QLabel* label : w.window->findChildren<QLabel*>(QStringLiteral("SettingLine"))) {
      const auto* line = dynamic_cast<const RowText*>(label);
      if (line == nullptr || !line->isVisible()) continue;
      ++seen;
      if (line->fits(line->contentsRect().width())) continue;
      const QWidget* row = line->parentWidget();
      while (row != nullptr && !row->property("settingKey").isValid()) row = row->parentWidget();
      cut.insert((row != nullptr ? row->property("settingKey").toString().toStdString() : id.toStdString()) + " (" + std::to_string(line->width()) + "): " + line->full().toStdString());
    }
  }
  CHECK(seen > 300);
  // One that's too long gets a shorter one in the settings map; the whole stays on hover.
  for (const std::string& one : cut) FAIL_CHECK(one);
}

TEST_CASE("a row is as tall as its words, whichever font a character of them comes from") {
  const Gui gui;
  // An arrow, Chinese and an emoji: characters the interface's font needn't have.
  for (const char* words : {"What analysis replaced and what was put back (Analysis \u2192 Overwritten Values), the newest", "\u6f22\u5b57 and then some words after them, enough for a second line of them",
                            "words, then \U0001f600", "\u2192"}) {
    CAPTURE(words);
    const QString text = QString::fromUtf8(words);
    RowText row(text, 9, nullptr);
    QLabel plain(text);
    plain.setWordWrap(true);
    for (const int width : {180, 320, 1200}) {
      CAPTURE(width);
      // A line's height is rounded, so a label asks for up to a pixel more a line.
      const int lines = row.heightForWidth(width) / row.fontMetrics().lineSpacing();
      CHECK(row.heightForWidth(width) + lines >= plain.heightForWidth(width - 1));
    }
    CHECK(row.sizeHint().height() + 1 >= plain.fontMetrics().size(Qt::TextSingleLine, text).height());
  }
  // One of the font's own letters is a line's height, and no more.
  const RowText plain(QStringLiteral("Word"), 9, nullptr);
  CHECK(plain.heightForWidth(300) == plain.fontMetrics().lineSpacing());
}

TEST_CASE("a row says its value in words: no number for none, a list's names as they're written") {
  Window w;
  w.window->show();
  w.window->show_key(QStringLiteral("appearance.ui_font.size"));
  SettingRow* row = w.window->row(QStringLiteral("appearance.ui_font.size"));
  REQUIRE(row != nullptr);
  auto* size = row->findChild<QAbstractSpinBox*>();
  REQUIRE(size != nullptr);
  CHECK(size->text() == QStringLiteral("The system's"));
  CHECK(size->width() >= size->sizeHint().width());
  w.window->show_key(QStringLiteral("listing.hover.delay"));
  row = w.window->row(QStringLiteral("listing.hover.delay"));
  REQUIRE(row != nullptr);
  auto* delay = row->findChild<QLineEdit*>();
  REQUIRE(delay != nullptr);
  CHECK(delay->text() == QStringLiteral("500 ms"));
  delay->setFocus();
  delay->selectAll();
  QTest::keyClicks(delay, QStringLiteral("2 s"));
  QTest::keyClick(delay, Qt::Key_Return);
  CHECK(std::get<std::int64_t>(w.gui.store->resolve("listing.hover.delay")->value) == 2000);
  CHECK(delay->text() == QStringLiteral("2 s"));
  w.window->show_key(QStringLiteral("checksums.algorithms"));
  row = w.window->row(QStringLiteral("checksums.algorithms"));
  REQUIRE(row != nullptr);
  QStringList items;
  for (const QWidget* item : row->findChildren<QWidget*>(QStringLiteral("SettingsListItem"))) {
    if (const auto* words = dynamic_cast<const RowText*>(item->findChild<QLabel*>())) items << words->full();
  }
  CHECK(items.contains(QStringLiteral("CRC-16-CCITT")));
  CHECK_FALSE(items.contains(QStringLiteral("crc16_ccitt")));
}

TEST_CASE("no two of the settings' commands have one name") {
  Window w;
  ui::SettingsWindow::add_commands(w.gui.window->commands(), *w.gui.store, w.dirs);
  std::map<QString, QString> named;
  int seen = 0;
  for (const QAction* command : w.gui.window->commands().actions()) {
    const QString id = ui::CommandRegistry::id_of(command);
    if (!id.startsWith(QStringLiteral("settings."))) continue;
    ++seen;
    const auto [at, fresh] = named.emplace(command->text(), id);
    CHECK_MESSAGE(fresh, command->text().toStdString() << ": " << at->second.toStdString() << " and " << id.toStdString());
  }
  CHECK(seen > 100);
}

TEST_CASE("line spacing sets the rows of the listing and of the C apart at once") {
  const auto trial = test::TrialProgram::load(test::minimal_elf_x86_64(0x401000, 0x400), "line-spacing", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  const ui::ListingView listing(*gui.store, trial->model());
  const ui::DecompilerView c(*gui.store);
  const double rows = listing.row_height(), lines = c.row_height();
  REQUIRE(rows > 0);
  REQUIRE(gui.store->set(ui::keys::code_font_line_spacing.name, 1.5, Scope::User));
  CHECK(QTest::qWaitFor([&] { return listing.row_height() > rows * 1.4 && c.row_height() > lines * 1.4; }, 2000));
}
