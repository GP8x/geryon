// The settings window: its pages, rows, folds, search, Expert's door, places, and what it keeps.

#include <doctest/doctest.h>

#include <QSignalSpy>
#include <QAbstractButton>
#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QClipboard>
#include <QDesktopServices>
#include <QFile>
#include <QJsonObject>
#include <QMenu>
#include <QTimer>
#include <QUrl>
#include <QCoreApplication>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QTest>
#include <QToolButton>
#include <QTreeView>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <set>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>

#include "geryon/project/project.hh"
#include "geryon/settings/sections.hh"
#include "geryon/ui/go_to.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/editor_tab.hh"
#include "geryon/ui/first_run.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/settings_window.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui/window_chrome.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "keymap/ghidra_keys.hh"
#include "settings_editors.hh"
#include "settings_families.hh"
#include "setting_links.hh"
#include "view_options.hh"
#include "settings_home.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/history.hh"
#include "geryon/ui_core/overlay_settings.hh"
#include "settings_keymap.hh"
#include "settings_rows.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::ScopedEnv;
using geryon::test::TempDir;
using ui::settings_window::SettingRow;
using ui::settings_window::SettingsCard;

namespace {

/// A window of its own: its state (size, page, Expert opened) in a folder of the test's.
struct Window {
  Gui gui;
  TempDir d;
  TempDir state_dir;
  ScopedEnv state_home{"XDG_STATE_HOME", state_dir.path().string()};
  settings::StandardDirs dirs{d.path() / "etc", d.path() / "user"};
  std::unique_ptr<ui::SettingsWindow> window = std::make_unique<ui::SettingsWindow>(*gui.store, dirs, gui.window->session());
};

/// The button of a segmented choice that says `text`.
QAbstractButton* segment(QWidget* control, const QString& text) {
  for (auto* b : control->findChildren<QAbstractButton*>()) {
    if (b->text() == text) return b;
  }
  return nullptr;
}

}  // namespace

TEST_CASE("Enter in the settings window presses nothing, and no button in it is one Enter takes") {
  Window w;
  w.window->show();
  for (QPushButton* b : w.window->findChildren<QPushButton*>()) {
    CHECK_FALSE(b->autoDefault());
    CHECK_FALSE(b->isDefault());
  }
  QKeyEvent enter(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
  QCoreApplication::sendEvent(w.window.get(), &enter);
  CHECK(w.window->isVisible());
  // Escape clears a search before it closes anything.
  w.window->search(QStringLiteral("hover"));
  QKeyEvent escape(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
  QCoreApplication::sendEvent(w.window.get(), &escape);
  CHECK(w.window->search_text().isEmpty());
  CHECK(w.window->isVisible());
}

TEST_CASE("the settings window shows a page as cards of titled rows, a card's advanced rows folded at its foot") {
  Window w;
  w.window->show_page(QStringLiteral("code_views.listing"));
  CHECK(w.window->page() == QStringLiteral("code_views.listing"));
  REQUIRE_FALSE(w.window->cards().empty());
  // Titles, not keys.
  SettingRow* delay = w.window->row(QStringLiteral("listing.hover.delay"));
  REQUIRE(delay != nullptr);
  auto* title = delay->findChild<QLabel*>(QStringLiteral("SettingTitle"));
  REQUIRE(title != nullptr);
  CHECK(title->text() == QStringLiteral("Delay before a preview"));
  CHECK(title->toolTip().startsWith(QStringLiteral("listing.hover.delay")));
  // A fold that hides its rows until it's opened, and stays open when the page comes back: the
  // first page with one.
  SettingsCard* card = nullptr;
  QString folding_page;
  for (const settings::Page& p : settings::pages()) {
    folding_page = QString::fromUtf8(p.id.data(), static_cast<qsizetype>(p.id.size()));
    w.window->show_page(folding_page);
    const auto folding = std::ranges::find_if(w.window->cards(), [](const SettingsCard* c) { return c->folded_count() > 0; });
    if (folding != w.window->cards().end()) {
      card = *folding;
      break;
    }
  }
  REQUIRE(card != nullptr);
  const QString card_title = card->title();
  const auto folded = std::ranges::find_if(card->rows(), [](const SettingRow* r) { return r->spec().level == settings::Level::Advanced; });
  REQUIRE(folded != card->rows().end());
  const QString folded_key = QString::fromStdString((*folded)->spec().key);
  CHECK((*folded)->isHidden());
  auto* fold = card->findChild<QToolButton*>(QStringLiteral("SettingsFold"));
  REQUIRE(fold != nullptr);
  CHECK(fold->text().startsWith(QStringLiteral("Show ")));
  fold->click();
  CHECK_FALSE((*folded)->isHidden());
  CHECK(fold->text().startsWith(QStringLiteral("Hide ")));
  w.window->show_page(QStringLiteral("home"));
  w.window->show_page(folding_page);
  SettingRow* again = w.window->row(folded_key);
  REQUIRE(again != nullptr);
  CHECK_FALSE(again->isHidden());
}

TEST_CASE("the checksum complements: turning one on turns the other off, its row too") {
  Window w;
  w.window->show_page(QStringLiteral("panels.checksums"));
  const settings::Key<bool> ones{"checksums.ones_complement"}, twos{"checksums.twos_complement"};
  const auto toggle = [&w](const settings::Key<bool>& key) {
    SettingRow* row = w.window->row(QString::fromUtf8(key.name.data(), static_cast<qsizetype>(key.name.size())));
    REQUIRE(row != nullptr);
    auto* s = qobject_cast<ui::Switch*>(row->control());
    REQUIRE(s != nullptr);
    return s;
  };
  CHECK_FALSE(w.gui.store->get(ones));
  CHECK_FALSE(w.gui.store->get(twos));
  toggle(twos)->click();
  QCoreApplication::processEvents();  // rows follow the store a turn later
  CHECK(w.gui.store->get(twos));
  toggle(ones)->click();
  QCoreApplication::processEvents();
  CHECK(w.gui.store->get(ones));
  CHECK_FALSE(w.gui.store->get(twos));
  CHECK_FALSE(toggle(twos)->isChecked());
  toggle(twos)->click();
  QCoreApplication::processEvents();
  CHECK(w.gui.store->get(twos));
  CHECK_FALSE(w.gui.store->get(ones));
  CHECK_FALSE(toggle(ones)->isChecked());
  // Off turns nothing on.
  toggle(twos)->click();
  QCoreApplication::processEvents();
  CHECK_FALSE(w.gui.store->get(ones));
  CHECK_FALSE(w.gui.store->get(twos));
  for (const auto* key : {&ones, &twos}) (void)w.gui.store->reset(key->name, settings::Scope::User);
}

TEST_CASE("AI's Review links to what the AI may replace: the overwrite policy on Analysis") {
  Window w;
  w.window->show_page(QStringLiteral("ai.review"));
  auto* link = w.window->findChild<QPushButton*>(QStringLiteral("SettingsOverwriteLink"));
  REQUIRE(link != nullptr);
  CHECK(link->text() == QStringLiteral("Open Overwrite Policy"));
  link->click();
  QCoreApplication::processEvents();
  CHECK(w.window->page() == QStringLiteral("analysis.analysis"));
}

TEST_CASE("a dialog's last choice: no row, not one of your changes, no palette command; its key finds it") {
  Window w;
  const QString key = QStringLiteral("export.last_format");
  const int before = w.window->changes_count();
  REQUIRE(w.gui.store->set(key.toStdString(), std::string("xml"), settings::Scope::User));
  REQUIRE(w.gui.store->set("listing.hover.enabled", false, settings::Scope::User));
  CHECK(w.window->changes_count() == before + 1);
  w.window->show_page(QStringLiteral("projects.export"));
  CHECK(w.window->row(key) == nullptr);
  CHECK(w.window->row(QStringLiteral("export.xml.instructions")) != nullptr);
  w.window->show_changes(QStringLiteral("mine"));
  QStringList listed;
  for (QWidget* r : w.window->findChildren<QWidget*>(QStringLiteral("SettingsChange"))) listed << r->property("settingKey").toString();
  CHECK_FALSE(listed.contains(key));
  CHECK(listed.contains(QStringLiteral("listing.hover.enabled")));
  // Its key finds it; its title's words don't.
  w.window->search(key);
  CHECK(w.window->row(key) != nullptr);
  w.window->search(QStringLiteral("last_format"));
  CHECK(w.window->row(key) != nullptr);
  w.window->search(QStringLiteral("Export dialog starts with"));
  CHECK(w.window->row(key) == nullptr);
  w.window->search(QStringLiteral("export"));
  CHECK(w.window->row(key) == nullptr);
  // A link to it shows it as its key's search does.
  w.window->show_key(key);
  CHECK(w.window->row(key) != nullptr);
  ui::SettingsWindow::add_commands(w.gui.window->commands(), *w.gui.store, w.dirs);
  CHECK(w.gui.window->commands().action(QStringLiteral("settings.toggle.import.add_to_program_analyze")) == nullptr);
  CHECK(w.gui.window->commands().action(QStringLiteral("settings.toggle.listing.hover.enabled")) != nullptr);
  for (const char* k : {"export.last_format", "listing.hover.enabled"}) (void)w.gui.store->reset(k, settings::Scope::User);
}

TEST_CASE("a setting's row edits it, saves it, shows it changed, and resets it") {
  Window w;
  w.window->show_page(QStringLiteral("code_views.listing"));
  SettingRow* row = w.window->row(QStringLiteral("listing.hover.enabled"));
  REQUIRE(row != nullptr);
  auto* toggle = qobject_cast<ui::Switch*>(row->control());
  REQUIRE(toggle != nullptr);
  CHECK(toggle->isChecked());
  CHECK_FALSE(row->changed());
  toggle->click();
  CHECK_FALSE(w.gui.store->get(settings::Key<bool>{"listing.hover.enabled"}));
  CHECK(row->changed());
  CHECK(row->set_here());
  std::ifstream saved(w.dirs.user / "settings.toml");
  const std::string text{std::istreambuf_iterator<char>(saved), {}};
  CHECK(text.find("enabled = false") != std::string::npos);
  auto* reset = row->findChild<QToolButton*>(QStringLiteral("SettingReset"));
  REQUIRE(reset != nullptr);
  CHECK_FALSE(reset->isHidden());
  reset->click();
  CHECK(w.gui.store->get(settings::Key<bool>{"listing.hover.enabled"}));
  CHECK_FALSE(row->changed());
  CHECK(reset->isHidden());
  // A value set elsewhere shows in the row.
  REQUIRE(w.gui.store->set("listing.hover.enabled", false, settings::Scope::User));
  QCoreApplication::processEvents();
  CHECK_FALSE(toggle->isChecked());
  // Text that doesn't read as a value is said under the row, and changes nothing.
  SettingRow* delay = w.window->row(QStringLiteral("listing.hover.delay"));
  REQUIRE(delay != nullptr);
  auto* field = qobject_cast<QLineEdit*>(delay->control());
  REQUIRE(field != nullptr);
  field->setText(QStringLiteral("soon"));
  Q_EMIT field->editingFinished();
  CHECK_FALSE(delay->error().isEmpty());
  CHECK(w.gui.store->resolve("listing.hover.delay")->origin.scope == settings::Scope::Default);
}

TEST_CASE("a list setting with nothing in it has Add, which puts its first item in") {
  Window w;
  w.window->show_key(QStringLiteral("scripting.directories"));
  SettingRow* row = w.window->row(QStringLiteral("scripting.directories"));
  REQUIRE(row != nullptr);
  REQUIRE(w.gui.store->get(ui::keys::script_directories).empty());
  auto* add = row->findChild<QToolButton*>(QStringLiteral("SettingsListAdd"));
  REQUIRE(add != nullptr);
  CHECK(add->isVisibleTo(row));
  add->click();
  auto* field = row->findChild<QLineEdit*>(QStringLiteral("SettingsListField"));
  REQUIRE(field != nullptr);
  field->setText(QStringLiteral("/opt/scripts, ~/more"));
  QTest::keyClick(field, Qt::Key_Return);
  CHECK(w.gui.store->get(ui::keys::script_directories) == settings::StringList{"/opt/scripts", "~/more"});
}

TEST_CASE("the settings window edits, saves and applies live, a few short choices side by side") {
  Window w;
  w.window->show_key(QStringLiteral("appearance.theme"));
  SettingRow* row = w.window->row(QStringLiteral("appearance.theme"));
  REQUIRE(row != nullptr);
  // Five short choices side by side, in their words.
  QAbstractButton* system = segment(row->control(), QStringLiteral("System"));
  REQUIRE(system != nullptr);
  CHECK(system->isChecked());
  QAbstractButton* paper = segment(row->control(), QStringLiteral("Paper"));
  REQUIRE(paper != nullptr);
  paper->click();
  CHECK(paper->isChecked());
  CHECK(w.gui.store->get(ui::keys::theme) == "paper");
  std::ifstream saved(w.dirs.user / "settings.toml");
  const std::string text{std::istreambuf_iterator<char>(saved), {}};
  CHECK(text.find("theme = \"paper\"") != std::string::npos);
  QCoreApplication::processEvents();  // the theme manager hears about it on its own thread's queue
  CHECK(w.gui.themes->active().id() == "paper");
  // The code font's sample is on Look, above the font's card.
  CHECK(w.window->findChild<QLabel*>(QStringLiteral("SettingsSample")) != nullptr);
  w.window->show_page(QStringLiteral("code_views.listing"));
  CHECK(w.window->findChild<QLabel*>(QStringLiteral("SettingsSample")) == nullptr);
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    w.window->show_page(QStringLiteral("appearance.look"));
    w.window->resize(1100, 720);
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-window.png");
  }
  // Generated palette commands toggle and set at the user layer.
  ui::SettingsWindow::add_commands(w.gui.window->commands(), *w.gui.store, w.dirs);
  QAction* lig = w.gui.window->commands().action("settings.toggle.appearance.code_font.ligatures");
  REQUIRE(lig != nullptr);
  lig->trigger();
  CHECK(w.gui.store->get(ui::keys::code_font_ligatures));
  CHECK(w.gui.window->commands().action("settings.set.appearance.code_font.source.system") != nullptr);
  // The accent: its choices in their words, a choice typed by its words, a color as typed.
  w.window->show_key(QStringLiteral("appearance.accent"));
  SettingRow* accent = w.window->row(QStringLiteral("appearance.accent"));
  REQUIRE(accent != nullptr);
  auto* box = accent->findChild<QComboBox*>();
  REQUIRE(box != nullptr);
  CHECK(box->currentText() == QStringLiteral("Theme"));
  box->lineEdit()->setText(QStringLiteral("system"));
  Q_EMIT box->lineEdit()->editingFinished();
  CHECK(w.gui.store->get(ui::keys::accent) == "system");
  CHECK(box->currentText() == QStringLiteral("System"));
  box->lineEdit()->setText(QStringLiteral("#3366cc"));
  Q_EMIT box->lineEdit()->editingFinished();
  CHECK(w.gui.store->get(ui::keys::accent) == "#3366cc");
  // Another setting a description names, it names by its title.
  SettingRow* light = w.window->row(QStringLiteral("appearance.theme_light"));
  REQUIRE(light != nullptr);
  const QWidget* line = light->findChild<QWidget*>(QStringLiteral("SettingLine"));
  REQUIRE(line != nullptr);
  CHECK(line->toolTip().contains(QStringLiteral("\u201cColor theme\u201d")));
  CHECK_FALSE(line->toolTip().contains(QStringLiteral("appearance.theme ")));
}

TEST_CASE("a value set that none of a setting's choices is still shows, in a list of them") {
  Window w;
  // A theme since deleted, say.
  REQUIRE(w.gui.store->set("appearance.theme", std::string("gone"), settings::Scope::User));
  w.window->show_key(QStringLiteral("appearance.theme"));
  SettingRow* row = w.window->row(QStringLiteral("appearance.theme"));
  REQUIRE(row != nullptr);
  auto* box = qobject_cast<QComboBox*>(row->control());
  REQUIRE(box != nullptr);
  CHECK(box->currentText() == QStringLiteral("Gone"));
  CHECK(box->findText(QStringLiteral("Paper")) >= 0);
}

TEST_CASE("Expert opens behind a door, once; a key asked for opens it, and a place of its own takes one function's edits") {
  Window w;
  w.window->show_page(QStringLiteral("expert.rules"));
  CHECK(w.window->findChild<QWidget*>(QStringLiteral("ExpertDoor")) != nullptr);
  CHECK(w.window->cards().empty());
  // The door names all four pages, the sandbox and the log too.
  const QLabel* door_words = w.window->findChild<QLabel*>(QStringLiteral("ExpertBanner"));
  REQUIRE(door_words != nullptr);
  CHECK(door_words->text().contains(QStringLiteral("sandbox")));
  auto* open = w.window->findChild<QPushButton*>(QStringLiteral("ExpertOpen"));
  REQUIRE(open != nullptr);
  open->click();
  CHECK(w.window->findChild<QWidget*>(QStringLiteral("ExpertDoor")) == nullptr);
  CHECK(w.window->findChild<QLabel*>(QStringLiteral("ExpertBanner")) != nullptr);
  // Rules keep their own names.
  auto* rules = w.window->findChild<ui::settings_window::RulesTable*>();
  REQUIRE(rules != nullptr);
  QWidget* rule = rules->show_key("decompiler.expert.rule.collect_terms");
  REQUIRE(rule != nullptr);
  CHECK(rule->findChild<QLabel*>(QStringLiteral("RuleName"))->text() == QStringLiteral("collect_terms"));
  CHECK_FALSE(rule->isHidden());
  // Every row shows: Expert folds nothing.
  w.window->show_page(QStringLiteral("expert.options"));
  REQUIRE_FALSE(w.window->cards().empty());
  CHECK(std::ranges::all_of(w.window->cards(), [](const SettingsCard* c) { return c->folded_count() == 0; }));
  CHECK(w.window->findChild<QLabel*>(QStringLiteral("ExpertBanner")) != nullptr);
  // The decompiler's warning is on its pages; Sandbox and logging isn't one.
  w.window->show_page(QStringLiteral("expert.sandbox"));
  REQUIRE_FALSE(w.window->cards().empty());
  CHECK(w.window->findChild<QLabel*>(QStringLiteral("ExpertBanner")) == nullptr);
  w.window->show_key(QStringLiteral("appearance.theme"));
  CHECK(w.window->findChild<QLabel*>(QStringLiteral("ExpertBanner")) == nullptr);

  // A new window remembers the door was opened; asked for a rule, it shows it whatever.
  w.window->close();
  ui::SettingsWindow again(*w.gui.store, w.dirs, w.gui.window->session());
  again.show_page(QStringLiteral("expert.rules"));
  CHECK(again.findChild<QWidget*>(QStringLiteral("ExpertDoor")) == nullptr);

  // A place of its own: what's set there stays there, and is saved by whoever offered it.
  settings::Context function;
  function.function = "a function";
  bool saved = false;
  again.add_place({settings::Scope::Function, QStringLiteral("Function main"), QStringLiteral("the function main"), function, [&]() -> Result<void> {
                     saved = true;
                     return {};
                   }}, true);
  CHECK(again.edit_scope() == settings::Scope::Function);
  again.show_key(QStringLiteral("decompiler.expert.rule.collect_terms"));
  auto* table = again.findChild<ui::settings_window::RulesTable*>();
  REQUIRE(table != nullptr);
  QWidget* there = table->show_key("decompiler.expert.rule.collect_terms");
  REQUIRE(there != nullptr);
  QAbstractButton* off = segment(there, QStringLiteral("Off"));
  REQUIRE(off != nullptr);
  off->click();
  CHECK(saved);
  CHECK(w.gui.store->resolve("decompiler.expert.rule.collect_terms", function)->origin.scope == settings::Scope::Function);
  CHECK(w.gui.store->resolve("decompiler.expert.rule.collect_terms", {})->origin.scope == settings::Scope::Default);
  // Settings a function can't have aren't shown while edits go to it.
  again.show_page(QStringLiteral("appearance.look"));
  CHECK(again.row(QStringLiteral("appearance.theme")) == nullptr);
  again.edit_at(settings::Scope::User);
  CHECK(again.row(QStringLiteral("appearance.theme")) != nullptr);
}

TEST_CASE("search finds titles, keys, descriptions and choices, grouped by page; a key asked for is lit on its page") {
  Window w;
  w.window->search(QStringLiteral("delay preview"));
  CHECK(w.window->page().isEmpty());
  CHECK(w.window->row(QStringLiteral("listing.hover.delay")) != nullptr);
  REQUIRE_FALSE(w.window->cards().empty());
  CHECK(w.window->cards().front()->title().contains(QStringLiteral(" ▸ ")));
  // By key, and by a choice's name.
  w.window->search(QStringLiteral("hover.delay"));
  CHECK(w.window->row(QStringLiteral("listing.hover.delay")) != nullptr);
  w.window->search(QStringLiteral("paper"));
  CHECK(w.window->row(QStringLiteral("appearance.theme_light")) != nullptr);
  // Nothing found says so.
  w.window->search(QStringLiteral("no such words anywhere"));
  CHECK(w.window->cards().empty());
  CHECK(w.window->findChild<QLabel*>(QStringLiteral("SettingsResultsTitle"))->text().startsWith(QStringLiteral("No settings match")));
  // A prefix searches; a key goes to its page, the search cleared.
  w.window->show_key(QStringLiteral("decompiler."));
  CHECK(w.window->search_text() == QStringLiteral("decompiler."));
  w.window->show_key(QStringLiteral("listing.hover.delay"));
  CHECK(w.window->search_text().isEmpty());
  CHECK(w.window->page() == QStringLiteral("code_views.listing"));
  CHECK(w.window->row(QStringLiteral("listing.hover.delay")) != nullptr);
  // An advanced row asked for opens its card's fold: the first advanced setting that's a row.
  SettingRow* lit = nullptr;
  const auto all = w.gui.store->registry().all();
  for (const settings::Spec* spec : all) {
    const settings::Place place = settings::place(*spec);
    if (spec->level != settings::Level::Advanced || place.section == nullptr || place.section->id == std::string_view("expert")) continue;
    w.window->show_key(QString::fromStdString(spec->key));
    lit = w.window->row(QString::fromStdString(spec->key));
    if (lit != nullptr) {
      CAPTURE(spec->key);
      CHECK_FALSE(lit->isHidden());
      break;
    }
  }
  REQUIRE(lit != nullptr);
  // Every card's advanced rows, and then only those opened by hand again.
  auto* every = w.window->findChild<QAction*>(QStringLiteral("SettingsShowAdvanced"));
  REQUIRE(every != nullptr);
  const auto opened = [&w] { return std::ranges::count_if(w.window->cards(), [](const auto* card) { return card->is_open(); }); };
  const auto before = opened();
  every->setChecked(true);
  CHECK(opened() == static_cast<std::ptrdiff_t>(w.window->cards().size()));
  every->setChecked(false);
  CHECK(opened() == before);
}

TEST_CASE("the settings window comes back at its page and size, and sections remember their pages") {
  Window w;
  w.window->show_page(QStringLiteral("analysis.function_id"));
  w.window->show();
  w.window->resize(1, 520);  // as narrow as it goes: more than the offscreen screen's 800
  const QSize had = w.window->size().boundedTo(QSize(800, 600));
  w.window->close();
  ui::SettingsWindow again(*w.gui.store, w.dirs, w.gui.window->session());
  CHECK(again.page() == QStringLiteral("analysis.function_id"));
  // As it was left: the frame's room, which it takes again when it's shown, left out.
  CHECK_MESSAGE(again.size() == had, again.size().width() << "x" << again.size().height());
  again.show();
  again.close();
  ui::SettingsWindow third(*w.gui.store, w.dirs, w.gui.window->session());
  CHECK_MESSAGE(third.size() == had, third.size().width() << "x" << third.size().height());
  // A section's button goes back to the page last shown in it.
  again.show_page(QStringLiteral("appearance.overlays"));
  again.show_page(QStringLiteral("general.search"));
  QPushButton* appearance = nullptr;
  for (auto* b : again.findChildren<QPushButton*>(QStringLiteral("SettingsNav"))) {
    if (b->text() == QStringLiteral("Appearance")) appearance = b;
  }
  REQUIRE(appearance != nullptr);
  appearance->click();
  CHECK(again.page() == QStringLiteral("appearance.overlays"));
}

TEST_CASE("the settings window's rows are a line of title and up to two of description, the control under them where it must be, the search wide beside the scopes") {
  Window w;
  w.window->show_page(QStringLiteral("general.windows"));
  w.window->show();
  for (const int width : {1080, 760}) {
    CAPTURE(width);
    w.window->resize(width, 600);
    QCoreApplication::processEvents();
    int rows = 0;
    for (SettingRow* row : w.window->findChildren<SettingRow*>()) {
      if (!row->isVisible()) continue;
      ++rows;
      if (row->spec().type == settings::Type::List) continue;  // a list's items wrap under each other
      auto* line = row->findChild<QLabel*>(QStringLiteral("SettingLine"));
      int below = 0;
      if (line != nullptr) {
        CHECK(line->height() >= line->fontMetrics().height());
        if (row->control()->mapTo(row, QPoint()).y() >= line->mapTo(row, QPoint()).y() + line->height()) below = row->control()->height() + ui::space(ui::Space::S);
      }
      if (width == 1080) CHECK_MESSAGE(below == 0, row->spec().key);
      CHECK_MESSAGE(row->height() <= 4 * row->fontMetrics().height() + below, row->spec().key << ": " << row->height());
    }
    CHECK(rows > 0);
  }
  auto* search = w.window->findChild<QLineEdit*>(QStringLiteral("SettingsSearch"));
  REQUIRE(search != nullptr);
  CHECK(search->width() >= 260);
}

TEST_CASE("a search's chips count what it found and narrow it; a page's matches past four fold; synonyms, marks and near misses") {
  Window w;
  REQUIRE(w.gui.store->set("listing.hover.enabled", false, settings::Scope::User));
  w.window->search(QStringLiteral("hover"));
  const auto chip = [&w](const QString& id) -> QPushButton* {
    for (auto* b : w.window->findChildren<QPushButton*>(QStringLiteral("SettingsFilter"))) {
      if (b->property("filter").toString() == id) return b;
    }
    return nullptr;
  };
  REQUIRE(chip(QStringLiteral("all")) != nullptr);
  CHECK(chip(QStringLiteral("all"))->isChecked());
  REQUIRE(chip(QStringLiteral("changed")) != nullptr);
  CHECK(chip(QStringLiteral("changed"))->text() == QStringLiteral("Changed  1"));
  // Past four of a page's matches, the rest fold under "N more in <page>".
  const auto listing = std::ranges::find_if(w.window->cards(), [](const SettingsCard* c) { return c->title().endsWith(QStringLiteral("▸ Listing")); });
  REQUIRE(listing != w.window->cards().end());
  const int n = static_cast<int>((*listing)->rows().size());
  REQUIRE(n > 5);
  CHECK((*listing)->folded_count() == n - 4);
  auto* fold = (*listing)->findChild<QToolButton*>(QStringLiteral("SettingsFold"));
  REQUIRE(fold != nullptr);
  CHECK(fold->text() == QStringLiteral("%1 more in Listing").arg(n - 4));
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    w.window->resize(1100, 760);
    w.window->show();
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-search.png");
  }
  // What's found is marked.
  SettingRow* previews = w.window->row(QStringLiteral("listing.hover.enabled"));
  REQUIRE(previews != nullptr);
  CHECK(previews->findChild<QLabel*>(QStringLiteral("SettingTitle"))->text().contains(QStringLiteral("background-color")));
  // A chip narrows; a section's chip too, with the kind.
  w.window->set_filter(QStringLiteral("changed"));
  CHECK(w.window->row(QStringLiteral("listing.hover.enabled")) != nullptr);
  CHECK(w.window->row(QStringLiteral("listing.hover.delay")) == nullptr);
  w.window->set_filter(QStringLiteral("all"));
  // Another section than the listing's, whichever the search found.
  QString other;
  for (auto* b : w.window->findChildren<QPushButton*>(QStringLiteral("SettingsFilter"))) {
    const QString id = b->property("filter").toString();
    if (id.startsWith(QStringLiteral("section:")) && id != QStringLiteral("section:code_views")) other = id.mid(8);
  }
  REQUIRE_FALSE(other.isEmpty());
  QString other_title;
  for (const settings::Section& section : settings::sections()) {
    if (QString::fromUtf8(section.id.data(), static_cast<qsizetype>(section.id.size())) == other) {
      other_title = QString::fromUtf8(section.title.data(), static_cast<qsizetype>(section.title.size()));
    }
  }
  w.window->set_filter(QStringLiteral("section:") + other);
  REQUIRE_FALSE(w.window->cards().empty());
  for (const SettingsCard* c : w.window->cards()) CHECK(c->title().startsWith(other_title + QStringLiteral(" ▸ ")));
  // A search cleared lets the chips go.
  w.window->search(QString());
  w.window->search(QStringLiteral("hover"));
  CHECK(w.window->row(QStringLiteral("listing.hover.enabled")) != nullptr);
  // A key's part: the key shows beside the title.
  w.window->search(QStringLiteral("hover.delay"));
  SettingRow* delay = w.window->row(QStringLiteral("listing.hover.delay"));
  REQUIRE(delay != nullptr);
  CHECK(delay->findChild<QLabel*>(QStringLiteral("SettingKey"))->isVisibleTo(delay));
  // A synonym finds, and says so.
  w.window->search(QStringLiteral("tooltip"));
  CHECK(w.window->row(QStringLiteral("listing.hover.enabled")) != nullptr);
  CHECK(w.window->findChild<QLabel*>(QStringLiteral("SettingsResultsHint"))->text().contains(QStringLiteral("hover")));
  // A slip of a letter: the nearest titles are offered.
  w.window->search(QStringLiteral("previw"));
  CHECK(w.window->cards().empty());
  const auto near = w.window->findChildren<QPushButton*>(QStringLiteral("SettingsNear"));
  REQUIRE_FALSE(near.empty());
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-near.png");
  }
  CHECK(std::ranges::any_of(near, [](const QPushButton* b) { return b->text().contains(QStringLiteral("preview"), Qt::CaseInsensitive); }));
}

TEST_CASE("the settings window goes back and forward through the pages shown, and Reset takes a card's or a page's settings out, with Undo") {
  Window w;
  w.window->show();
  const QString first = w.window->page();
  CHECK_FALSE(w.window->can_go_back());
  w.window->show_page(QStringLiteral("code_views.listing"));
  w.window->show_key(QStringLiteral("appearance.theme"));
  CHECK(w.window->page() == QStringLiteral("appearance.look"));
  w.window->back();
  CHECK(w.window->page() == QStringLiteral("code_views.listing"));
  w.window->back();
  CHECK(w.window->page() == first);
  CHECK_FALSE(w.window->can_go_back());
  w.window->forward();
  CHECK(w.window->page() == QStringLiteral("code_views.listing"));
  // A new page after going back: what was ahead is gone.
  w.window->show_page(QStringLiteral("analysis.function_id"));
  CHECK_FALSE(w.window->can_go_forward());

  // Two settings on one card set here: the card's Reset and the page's show.
  REQUIRE(w.gui.store->set("listing.hover.enabled", false, settings::Scope::User));
  REQUIRE(w.gui.store->set("listing.hover.references", false, settings::Scope::User));
  w.window->show_page(QStringLiteral("code_views.listing"));
  SettingRow* previews = w.window->row(QStringLiteral("listing.hover.enabled"));
  REQUIRE(previews != nullptr);
  SettingsCard* card = nullptr;
  for (SettingsCard* c : w.window->cards()) {
    if (std::ranges::find(c->rows(), previews) != c->rows().end()) card = c;
  }
  REQUIRE(card != nullptr);
  auto* reset = card->findChild<QPushButton*>(QStringLiteral("SettingsCardReset"));
  REQUIRE(reset != nullptr);
  CHECK(reset->isVisibleTo(card));
  auto* page_reset = w.window->findChild<QPushButton*>(QStringLiteral("SettingsPageReset"));
  REQUIRE(page_reset != nullptr);
  CHECK(page_reset->isVisibleTo(w.window.get()));
  for (SettingsCard* c : w.window->cards()) {
    if (c == card) continue;
    if (auto* other = c->findChild<QPushButton*>(QStringLiteral("SettingsCardReset"))) CHECK_FALSE(other->isVisibleTo(c));
  }
  reset->click();
  CHECK(w.gui.store->get(ui::keys::hover_enabled));
  ui::Toast* toast = test::toast_in(w.window.get());
  REQUIRE(toast != nullptr);
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-reset.png");
  }
  CHECK(toast->text().startsWith(QStringLiteral("Reset 2 settings on ")));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK_FALSE(w.gui.store->get(ui::keys::hover_enabled));
}

TEST_CASE("the keyboard goes row to row: arrows, Space turns a switch, Enter goes into a control and Escape comes back") {
  Window w;
  w.window->show();
  w.window->activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(w.window.get()));
  w.window->show_page(QStringLiteral("code_views.listing"));
  SettingRow* previews = w.window->row(QStringLiteral("listing.hover.enabled"));
  REQUIRE(previews != nullptr);
  previews->setFocus(Qt::TabFocusReason);
  REQUIRE(previews->hasFocus());
  const bool was = w.gui.store->get(ui::keys::hover_enabled);
  QTest::keyClick(previews, Qt::Key_Space);
  CHECK(w.gui.store->get(ui::keys::hover_enabled) != was);
  QTest::keyClick(previews, Qt::Key_Down);
  auto* below = qobject_cast<SettingRow*>(QApplication::focusWidget());
  REQUIRE(below != nullptr);
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-keys.png");
  }
  CHECK(below != previews);
  QTest::keyClick(below, Qt::Key_Up);
  CHECK(QApplication::focusWidget() == previews);
  // Enter into a choice's control, Escape back out to its row.
  SettingRow* layout = w.window->row(QStringLiteral("listing.layout.preset"));
  REQUIRE(layout != nullptr);
  layout->setFocus(Qt::TabFocusReason);
  QTest::keyClick(layout, Qt::Key_Return);
  QWidget* in = QApplication::focusWidget();
  REQUIRE(in != nullptr);
  CHECK(in != layout);
  CHECK(layout->isAncestorOf(in));
  QTest::keyClick(in, Qt::Key_Escape);
  CHECK(QApplication::focusWidget() == layout);
  CHECK(w.window->isVisible());
}

TEST_CASE("a start-up setting changed shows the restart banner until it's back; a palette command says what it did, with Undo") {
  Window w;
  ui::SettingsWindow::remember_start(*w.gui.store);
  const settings::Spec* restart = nullptr;
  for (const settings::Spec* spec : w.gui.store->registry().all()) {
    if (spec->apply == settings::Apply::Restart && spec->type == settings::Type::Bool && spec->scopes.contains(settings::Scope::User)) {
      restart = spec;
      break;
    }
  }
  REQUIRE(restart != nullptr);
  const bool was = std::get<bool>(w.gui.store->resolve(restart->key)->value);
  auto* banner = w.window->findChild<QWidget*>(QStringLiteral("SettingsRestart"));
  REQUIRE(banner != nullptr);
  CHECK_FALSE(banner->isVisibleTo(w.window.get()));
  REQUIRE(w.gui.store->set(restart->key, !was, settings::Scope::User));
  QCoreApplication::processEvents();
  CHECK(banner->isVisibleTo(w.window.get()));
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    w.window->resize(1100, 760);
    w.window->show();
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-restart.png");
    w.window->hide();
  }
  CHECK(banner->findChild<QAction*>(QStringLiteral("SettingsRestartNow")) != nullptr);
  REQUIRE(w.gui.store->set(restart->key, was, settings::Scope::User));
  QCoreApplication::processEvents();
  CHECK_FALSE(banner->isVisibleTo(w.window.get()));

  // A palette command: a toast says what it did, with Undo and Open Settings.
  w.gui.window->show();
  w.gui.window->activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(w.gui.window.get()));
  ui::SettingsWindow::add_commands(w.gui.window->commands(), *w.gui.store, w.dirs);
  QAction* toggle = w.gui.window->commands().action("settings.toggle.listing.hover.enabled");
  REQUIRE(toggle != nullptr);
  const bool hover = w.gui.store->get(ui::keys::hover_enabled);
  toggle->trigger();
  CHECK(w.gui.store->get(ui::keys::hover_enabled) != hover);
  ui::Toast* toast = test::toast_in(w.gui.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == (hover ? QStringLiteral("Previews on hover turned off") : QStringLiteral("Previews on hover turned on")));
  CHECK(toast->findChildren<QPushButton*>(QStringLiteral("ToastAction")).size() == 2);
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    QCoreApplication::processEvents();
    toast->grab().save(QString::fromLocal8Bit(shots) + "/settings-palette-toast.png");
  }
  CHECK(test::press_toast(w.gui.window.get(), QStringLiteral("Undo")));
  CHECK(w.gui.store->get(ui::keys::hover_enabled) == hover);
}

TEST_CASE("where a value comes from: every layer, Remove on one that sets it, Set Here on you when you don't") {
  Window w;
  w.window->show();
  REQUIRE(w.gui.store->set("listing.hover.enabled", false, settings::Scope::User));
  w.window->show_key(QStringLiteral("listing.hover.enabled"));
  w.window->show_origin(QStringLiteral("listing.hover.enabled"));
  auto* pop = w.window->findChild<ui::Popover*>();
  REQUIRE(pop != nullptr);
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    QCoreApplication::processEvents();
    pop->grab().save(QString::fromLocal8Bit(shots) + "/settings-origin.png");
  }
  auto* remove = pop->findChild<QPushButton*>(QStringLiteral("LayerRemove"));
  REQUIRE(remove != nullptr);
  remove->click();
  CHECK(w.gui.store->get(ui::keys::hover_enabled));
  CHECK(w.gui.store->resolve("listing.hover.enabled")->origin.scope == settings::Scope::Default);
  QCoreApplication::processEvents();
  // Now you don't set it: Set Here puts what's in effect into your layer.
  w.window->show_origin(QStringLiteral("listing.hover.enabled"));
  ui::Popover* again = nullptr;
  for (auto* p : w.window->findChildren<ui::Popover*>()) {
    if (p->isVisible()) again = p;
  }
  REQUIRE(again != nullptr);
  CHECK(again->findChild<QPushButton*>(QStringLiteral("LayerRemove")) == nullptr);
  auto* here = again->findChild<QPushButton*>(QStringLiteral("LayerSetHere"));
  REQUIRE(here != nullptr);
  here->click();
  CHECK(w.gui.store->resolve("listing.hover.enabled")->origin.scope == settings::Scope::User);
  QCoreApplication::processEvents();

  // The badge that says where a value comes from opens the same, in one click.
  REQUIRE(w.gui.store->set("listing.hover.scalars", false, settings::Scope::System));
  QCoreApplication::processEvents();
  w.window->show_key(QStringLiteral("listing.hover.scalars"));
  auto* scalars = w.window->row(QStringLiteral("listing.hover.scalars"));
  REQUIRE(scalars != nullptr);
  QWidget* badge = scalars->findChild<QWidget*>(QStringLiteral("SettingOriginBadge"));
  REQUIRE(badge != nullptr);
  QTest::mouseClick(badge, Qt::LeftButton);
  ui::Popover* stack = nullptr;
  for (auto* p : w.window->findChildren<ui::Popover*>(QStringLiteral("SettingOrigin"))) {
    if (p->isVisible()) stack = p;
  }
  REQUIRE(stack != nullptr);
  auto* mine = stack->findChild<QPushButton*>(QStringLiteral("LayerSetHere"));
  REQUIRE(mine != nullptr);
  // Set Here makes the row anew, its badge too: the stack it opened goes on closing safely.
  mine->click();
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  QCoreApplication::processEvents();
  CHECK(w.gui.store->resolve("listing.hover.scalars")->origin.scope == settings::Scope::User);
  CHECK(scalars->findChild<QWidget*>(QStringLiteral("SettingOriginBadge")) == nullptr);
}

TEST_CASE("Your changes: what you set, old → new by section; a row's and a card's reset with Undo; Reset Everything keeps the file") {
  Window w;
  w.window->show();
  // The fixture sets one of its own (a test can't answer analysis's question).
  const int base = w.window->changes_count();
  REQUIRE(w.gui.store->set("listing.hover.enabled", false, settings::Scope::User));
  REQUIRE(w.gui.store->set("listing.hover.references", false, settings::Scope::User));
  QCoreApplication::processEvents();
  CHECK(w.window->changes_count() == base + 2);
  // The sidebar's count (found anew each time: the sidebar is built again with the page).
  const auto count = [&] {
    auto* label = w.window->findChild<QLabel*>(QStringLiteral("SettingsChangesCount"));
    return label != nullptr ? label->text() : QStringLiteral("none");
  };
  CHECK(count() == QString::number(base + 2));
  w.window->show_changes();
  CHECK(w.window->page() == QStringLiteral("changes"));
  const auto shown_rows = [&] {
    std::vector<QWidget*> out;
    for (QWidget* r : w.window->findChildren<QWidget*>(QStringLiteral("SettingsChange"))) {
      if (r->isVisibleTo(w.window.get())) out.push_back(r);
    }
    return out;
  };
  const auto row_for = [&](const char* key) -> QWidget* {
    for (QWidget* r : shown_rows()) {
      if (r->property("settingKey").toString() == QLatin1String(key)) return r;
    }
    return nullptr;
  };
  REQUIRE(shown_rows().size() == static_cast<std::size_t>(base + 2));
  QWidget* previews = row_for("listing.hover.enabled");
  REQUIRE(previews != nullptr);
  auto* value = previews->findChild<QLabel*>(QStringLiteral("SettingsChangeValue"));
  REQUIRE(value != nullptr);
  CHECK(value->toolTip() == QStringLiteral("On → Off"));
  SettingsCard* card = nullptr;
  for (QWidget* up = previews; up != nullptr && card == nullptr; up = up->parentWidget()) card = qobject_cast<SettingsCard*>(up);
  REQUIRE(card != nullptr);
  auto* card_reset = card->findChild<QPushButton*>(QStringLiteral("SettingsCardReset"));
  REQUIRE(card_reset != nullptr);
  CHECK(card_reset->text() == QStringLiteral("Reset 2"));
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    w.window->resize(1100, 760);
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-changes.png");
  }

  // One row's reset, and Undo.
  auto* reset = previews->findChild<QToolButton*>(QStringLiteral("SettingsChangeReset"));
  REQUIRE(reset != nullptr);
  reset->click();
  CHECK(w.gui.store->get(ui::keys::hover_enabled));
  ui::Toast* toast = test::toast_in(w.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Reset “Previews on hover”"));
  CHECK(test::wait_until([&] { return shown_rows().size() == static_cast<std::size_t>(base + 1); }, 5000));
  CHECK(count() == QString::number(base + 1));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK_FALSE(w.gui.store->get(ui::keys::hover_enabled));
  CHECK(test::wait_until([&] { return shown_rows().size() == static_cast<std::size_t>(base + 2); }, 5000));

  // Everything, after asking: the file kept beside itself first, and Undo.
  auto* everything = w.window->findChild<QPushButton*>(QStringLiteral("SettingsResetEverything"));
  REQUIRE(everything != nullptr);
  test::click_later(QStringLiteral("Reset everything"));
  everything->click();
  CHECK(w.window->changes_count() == 0);
  const std::filesystem::path kept = w.dirs.user / "settings.before-reset.toml";
  REQUIRE(std::filesystem::exists(kept));
  std::ifstream in(kept);
  const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  CHECK(text.find("references") != std::string::npos);
  CHECK(test::wait_until([&] { return shown_rows().empty(); }, 5000));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK(w.window->changes_count() == base + 2);
}

TEST_CASE("an import shows what it would change first: yours kept unless ticked, AI's unticked, what changes nothing folded, a dialog's last choice left out; Apply has Undo") {
  Window w;
  w.window->show();
  REQUIRE(w.gui.store->set("listing.hover.references", false, settings::Scope::User));
  const bool transcripts = std::get<bool>(w.gui.store->resolve("ai.transcripts")->value);
  const bool scalars = std::get<bool>(w.gui.store->resolve("listing.hover.scalars")->value);
  const std::string profile = std::string("[listing.hover]\nenabled = false\nreferences = true\nscalars = ") + (scalars ? "true" : "false") +
                              "\n[ai]\ntranscripts = " + (transcripts ? "false" : "true") +
                              // A dialog's last folder, as another machine's settings.toml has it: not a preference to bring.
                              "\n[panels.export]\ndirectory = \"/elsewhere/exports\"\n[nowhere]\nnothing = 1\n";
  QStringList ticked, unticked;
  QString same, unknown, summary, apply;
  auto met = test::answer_modals({[&](QWidget* box) {
    for (auto* row : box->findChildren<QWidget*>(QStringLiteral("ImportRow"))) {
      if (auto* tick = row->findChild<QCheckBox*>(QStringLiteral("ImportTick"))) (tick->isChecked() ? ticked : unticked) << row->property("settingKey").toString();
    }
    if (auto* fold = box->findChild<QToolButton*>(QStringLiteral("ImportSame"))) same = fold->text();
    if (auto* odd = box->findChild<QLabel*>(QStringLiteral("ImportUnknown"))) unknown = odd->text();
    if (auto* says = box->findChild<QLabel*>(QStringLiteral("ImportSummary"))) summary = says->text();
    if (const char* shots = std::getenv("GERYON_UI_SHOTS")) box->window()->grab().save(QString::fromLocal8Bit(shots) + "/settings-import.png");
    // Yours given up for the profile's: tick it.
    for (auto* row : box->findChildren<QWidget*>(QStringLiteral("ImportRow"))) {
      if (row->property("settingKey").toString() == QStringLiteral("listing.hover.references")) row->findChild<QCheckBox*>()->click();
    }
    for (QAbstractButton* b : box->findChildren<QAbstractButton*>()) {
      if (b->text().startsWith(QStringLiteral("Apply"))) apply = b->text();
    }
    test::click(QStringLiteral("Apply 2"))(box);
  }});
  w.window->import_text(QString::fromStdString(profile), QStringLiteral("/somewhere/profile.toml"));
  CHECK(ticked == QStringList{QStringLiteral("listing.hover.enabled")});
  CHECK(unticked.contains(QStringLiteral("listing.hover.references")));
  CHECK(unticked.contains(QStringLiteral("ai.transcripts")));
  CHECK(same.toStdString() == std::string("1 more that changes nothing"));
  CHECK(unknown.toStdString() == std::string("1 more isn't understood and stays out"));
  CHECK(summary.toStdString() == std::string("1 will change · 1 conflict"));
  CHECK(apply.toStdString() == std::string("Apply 2"));
  CHECK_FALSE(w.gui.store->get(ui::keys::hover_enabled));
  CHECK(std::get<bool>(w.gui.store->resolve("listing.hover.references")->value));
  CHECK(std::get<bool>(w.gui.store->resolve("ai.transcripts")->value) == transcripts);
  ui::Toast* toast = test::toast_in(w.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Imported 2 settings from profile.toml"));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK(w.gui.store->get(ui::keys::hover_enabled));
  CHECK_FALSE(std::get<bool>(w.gui.store->resolve("listing.hover.references")->value));
}

TEST_CASE("a project that sets settings says so the first time it opens; See Them shows Your changes on what it sets") {
  Window w;
  w.gui.window->show();
  w.gui.window->set_settings_handler([&w] { return w.window.get(); });
  TempDir d;
  {
    // Made and let go, so its lock goes with it.
    auto made = project::Project::create({d.path(), "Firmware"});
    REQUIRE(made);
  }
  const std::filesystem::path gpr = d.path() / "Firmware.gpr";
  REQUIRE(w.gui.window->open_project(gpr));
  CHECK(test::toast_in(w.gui.window.get()) == nullptr);
  // It sets one, kept in the project for everyone who opens it.
  REQUIRE(w.gui.store->set("functions.tags.colors", settings::StringList{"CRYPTO=#cc3333"}, settings::Scope::Project, w.gui.window->session().context().project));
  REQUIRE(w.gui.window->session().save_project_settings());
  w.gui.window->session().close();
  REQUIRE(w.gui.window->open_project(gpr));
  ui::Toast* toast = test::toast_in(w.gui.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text().toStdString() == "Firmware sets 1 setting for everyone who opens it");
  CHECK(test::press_toast(w.gui.window.get(), QStringLiteral("See Them")));
  CHECK(w.window->page() == QStringLiteral("changes"));
  bool listed = false;
  for (QWidget* r : w.window->findChildren<QWidget*>(QStringLiteral("SettingsChange"))) listed = listed || r->property("settingKey").toString() == QStringLiteral("functions.tags.colors");
  CHECK(listed);
  // Told once: not again.
  if (ui::Toast* up = test::toast_in(w.gui.window.get())) up->hide();
  w.gui.window->session().close();
  REQUIRE(w.gui.window->open_project(gpr));
  CHECK(test::toast_in(w.gui.window.get()) == nullptr);
}

TEST_CASE("a project's settings file changed outside Geryon applies while the project is open") {
  Window w;
  TempDir d;
  {
    auto made = project::Project::create({d.path(), "Firmware"});
    REQUIRE(made);
  }
  REQUIRE(w.gui.window->open_project(d.path() / "Firmware.gpr"));
  ui::ProjectSession& session = w.gui.window->session();
  const std::string key = "functions.tags.colors";
  const auto colors = [&] { return std::get<settings::StringList>(w.gui.store->resolve(key, session.context())->value); };
  // Set and saved here: the first the project's folder holds.
  REQUIRE(w.gui.store->set(key, settings::StringList{"CRYPTO=#cc3333"}, settings::Scope::Project, session.context().project));
  REQUIRE(session.save_project_settings());
  // Then changed outside, by hand or by a pull of the shared project.
  const std::filesystem::path file = session.project()->locator().sidecar() / "settings.toml";
  std::string text;
  {
    std::ifstream in(file);
    text.assign(std::istreambuf_iterator<char>(in), {});
  }
  const std::size_t at = text.find("#cc3333");
  REQUIRE(at != std::string::npos);
  text.replace(at, 7, "#3333cc");
  {
    std::ofstream out(file, std::ios::trunc);
    out << text;
  }
  CHECK(QTest::qWaitFor([&] { return colors() == settings::StringList{"CRYPTO=#3333cc"}; }, 5000));
  // Closed, the project's file is nobody's to watch: its layer stays gone.
  const settings::Context was = session.context();
  session.close();
  {
    std::ofstream out(file, std::ios::trunc);
    out << "[functions.tags]\ncolors = [\"CRYPTO=#000000\"]\n";
  }
  QTest::qWait(600);
  CHECK(w.gui.store->resolve(key, was)->origin.scope != settings::Scope::Project);
}

TEST_CASE("Recording keys: Enter keeps what's been pressed and Escape gives it up, neither a part of it") {
  using ui::settings_window::KeyRecorder;
  KeyRecorder keeps(2, nullptr);
  QSignalSpy kept(&keeps, &KeyRecorder::recorded);
  keeps.show();
  QTest::keyClick(&keeps, Qt::Key_K, Qt::ControlModifier);
  QTest::keyClick(&keeps, Qt::Key_Return);
  REQUIRE(kept.size() == 1);
  CHECK(kept[0][0].value<QKeySequence>().toString(QKeySequence::PortableText) == "Ctrl+K");
  KeyRecorder drops(2, nullptr);
  QSignalSpy taken(&drops, &KeyRecorder::recorded), gone(&drops, &KeyRecorder::cancelled);
  drops.show();
  QTest::keyClick(&drops, Qt::Key_X);
  QTest::keyClick(&drops, Qt::Key_Escape);
  CHECK(taken.isEmpty());
  CHECK(gone.size() == 1);
}

TEST_CASE("the Keymap page: keys recorded in the row, a key another command has asked about, reset, find by key") {
  Window w;
  ui::CommandRegistry& commands = w.gui.window->commands();
  ui::KeymapManager& keymaps = w.gui.window->keymaps();
  w.window->set_commands(commands, keymaps);
  w.window->resize(1400, 900);
  w.window->show();
  w.window->show_page(QStringLiteral("keys.keymap"));
  auto* page = w.window->findChild<ui::settings_window::KeymapPage*>(QStringLiteral("KeymapPage"));
  REQUIRE(page != nullptr);
  auto* table = page->findChild<QTreeView*>(QStringLiteral("KeymapTable"));
  REQUIRE(table != nullptr);
  CHECK(page->command_count() == static_cast<int>(commands.actions().size()));
  // The preset is the head's, not a row.
  REQUIRE(w.window->findChild<QWidget*>(QStringLiteral("KeymapPreset")) != nullptr);
  CHECK(w.window->row(QStringLiteral("input.keymap")) == nullptr);
  CHECK(segment(w.window->findChild<QWidget*>(QStringLiteral("KeymapPreset")), QStringLiteral("Ghidra"))->isChecked());
  // Categories start folded: the table is as tall as its rows.
  const int folded = table->height();
  QAction* quit = commands.action(QStringLiteral("app.quit"));
  QAction* go_to = commands.action(QStringLiteral("app.go_to"));
  REQUIRE(quit != nullptr);
  REQUIRE(go_to != nullptr);
  const QString go_to_keys = go_to->shortcut().toString(QKeySequence::PortableText);

  // Enter on a row records: the key pressed replaces its keys, and it's yours.
  w.window->show_command(QStringLiteral("app.quit"));
  CHECK(table->height() > folded);
  REQUIRE(table->currentIndex().data(Qt::DisplayRole).toString() == quit->text().remove(QLatin1Char('&')));
  QTest::keyClick(table, Qt::Key_Return);
  auto* recorder = page->findChild<ui::settings_window::KeyRecorder*>(QStringLiteral("KeyRecorder"));
  REQUIRE(recorder != nullptr);
  CHECK(w.window->focusWidget() == recorder);
  QTest::keyClick(recorder, Qt::Key_Q, Qt::ControlModifier | Qt::ShiftModifier);
  CHECK(test::wait_until([&] { return quit->shortcut().toString(QKeySequence::PortableText) == "Ctrl+Shift+Q"; }, 5000));
  CHECK(keymaps.user_bindings().contains("app.quit"));
  CHECK(page->count(QStringLiteral("changed")) == 1);
  CHECK(test::wait_until([&] { return page->findChild<ui::settings_window::KeyRecorder*>(QStringLiteral("KeyRecorder")) == nullptr; }, 2000));

  // Escape cancels: nothing changes.
  w.window->show_command(QStringLiteral("app.go_to"));
  QTest::keyClick(table, Qt::Key_Return);
  recorder = page->findChild<ui::settings_window::KeyRecorder*>(QStringLiteral("KeyRecorder"));
  REQUIRE(recorder != nullptr);
  QTest::keyClick(recorder, Qt::Key_Escape);
  CHECK(go_to->shortcut().toString(QKeySequence::PortableText) == go_to_keys);

  // Quit's new key for Go To: Quit has it where Go To works, so it's asked first.
  page->take_keys(QStringLiteral("app.go_to"), QKeySequence(QStringLiteral("Ctrl+Shift+Q")), false);
  QWidget* note = page->findChild<QWidget*>(QStringLiteral("KeymapNote"));
  REQUIRE(note != nullptr);
  CHECK(note->property("warning").toBool());
  // Asked at the row, not under the whole table.
  QModelIndex asked;
  for (int r = 0; r < table->model()->rowCount() && !asked.isValid(); ++r) {
    const QModelIndex head = table->model()->index(r, 0);
    for (int c = 0; c < table->model()->rowCount(head); ++c) {
      if (table->model()->index(c, 0, head).data(Qt::DisplayRole).toString() == go_to->text().remove(QLatin1Char('&'))) asked = table->model()->index(c, 0, head);
    }
  }
  REQUIRE(asked.isValid());
  const int row_at = table->viewport()->mapToGlobal(table->visualRect(asked).center()).y();
  CHECK(std::abs(note->mapToGlobal(note->rect().center()).y() - row_at) < 160);
  CHECK(go_to->shortcut().toString(QKeySequence::PortableText) == go_to_keys);  // not yet
  test::click(QStringLiteral("Take It"))(note);
  CHECK(go_to->shortcut().toString(QKeySequence::PortableText) == "Ctrl+Shift+Q");
  CHECK(quit->shortcuts().isEmpty());
  REQUIRE(test::toast_in(w.window.get()) != nullptr);
  CHECK(test::toast_in(w.window.get())->text().toStdString() == quit->text().remove(QLatin1Char('&')).toStdString() + " no longer has Ctrl+Shift+Q");
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK(quit->shortcut().toString(QKeySequence::PortableText) == "Ctrl+Shift+Q");
  CHECK(go_to->shortcut().toString(QKeySequence::PortableText) == go_to_keys);

  // The row's reset gives Quit the preset's key again.
  w.window->show_command(QStringLiteral("app.quit"));
  QModelIndex reset;
  for (int r = 0; r < table->model()->rowCount() && !reset.isValid(); ++r) {
    const QModelIndex head = table->model()->index(r, 0);
    for (int c = 0; c < table->model()->rowCount(head); ++c) {
      if (table->model()->index(c, 0, head).data(Qt::DisplayRole).toString() == quit->text().remove(QLatin1Char('&'))) reset = table->model()->index(c, 4, head);
    }
  }
  REQUIRE(reset.isValid());
  QTest::mouseClick(table->viewport(), Qt::LeftButton, {}, table->visualRect(reset).center());
  CHECK(quit->shortcut().toString(QKeySequence::PortableText) == "Ctrl+Q");
  CHECK(keymaps.user_bindings().empty());
  CHECK(page->count(QStringLiteral("changed")) == 0);

  // Find by Key: the key pressed is what's searched for; only what has it shows.
  test::click(QStringLiteral("Find by Key"))(page);
  recorder = page->findChild<ui::settings_window::KeyRecorder*>(QStringLiteral("KeyRecorder"));
  REQUIRE(recorder != nullptr);
  QTest::keyClick(recorder, Qt::Key_Q, Qt::ControlModifier);
  CHECK(test::wait_until([&] { return !page->findChild<QLineEdit*>(QStringLiteral("KeymapSearch"))->text().isEmpty(); }, 5000));
  int shown = 0;
  bool quit_shown = false;
  for (int r = 0; r < table->model()->rowCount(); ++r) {
    const QModelIndex head = table->model()->index(r, 0);
    if (table->isRowHidden(r, {})) continue;
    for (int c = 0; c < table->model()->rowCount(head); ++c) {
      if (table->isRowHidden(c, head)) continue;
      ++shown;
      quit_shown = quit_shown || table->model()->index(c, 0, head).data(Qt::DisplayRole).toString() == quit->text().remove(QLatin1Char('&'));
    }
  }
  CHECK(shown >= 1);
  CHECK(quit_shown);

  // The listing's gestures under the table: one added is yours, and stored as a change to the keymap's.
  auto* gestures = w.window->findChild<ui::settings_window::GestureEditor*>(QStringLiteral("GestureEditor"));
  REQUIRE(gestures != nullptr);
  const auto gesture_rows = [&] {
    int n = 0;
    for (QWidget* r : gestures->findChildren<QWidget*>(QStringLiteral("GestureRow"))) n += r->isVisibleTo(gestures) ? 1 : 0;
    return n;
  };
  CHECK(gesture_rows() == 5);  // double-click, Shift+double-click (Follow Through), back, forward and the pin click
  const auto compose = [&](const char* modifiers, const char* button, const char* kind) {
    for (const auto& [name, data] : {std::pair{"GestureModifiers", modifiers}, std::pair{"GestureButton", button}, std::pair{"GestureKind", kind}}) {
      auto* combo = gestures->findChild<QComboBox*>(QString::fromLatin1(name));
      REQUIRE(combo != nullptr);
      combo->setCurrentIndex(combo->findData(QString::fromLatin1(data)));
    }
  };
  // A plain click selects: refused.
  compose("", "Left", "Click");
  gestures->findChild<QPushButton*>(QStringLiteral("GestureAdd"))->click();
  ui::Toast* refused = test::toast_in(w.window.get());
  REQUIRE(refused != nullptr);
  CHECK(refused->text().startsWith(QStringLiteral("A click, and one with Shift or Ctrl, select")));
  CHECK(w.gui.store->get(ui::keys::mouse_listing).empty());
  compose("Ctrl+Alt+", "Middle", "Click");
  {
    auto met = test::answer_modals({test::type_in(commands.action(QStringLiteral("nav.show_references"))->text().remove(QLatin1Char('&')))});
    gestures->findChild<QPushButton*>(QStringLiteral("GestureAdd"))->click();
  }
  CHECK(w.gui.store->get(ui::keys::mouse_listing) == settings::StringList{"Ctrl+Alt+MiddleClick=nav.show_references"});
  CHECK(test::wait_until([&] { return keymaps.mouse("listing").contains("Ctrl+Alt+MiddleClick"); }, 2000));  // the keymap reloads, queued
  CHECK(keymaps.mouse("listing").at("Ctrl+Alt+MiddleClick") == "nav.show_references");
  QWidget* added = nullptr;
  for (QWidget* r : gestures->findChildren<QWidget*>(QStringLiteral("GestureRow"))) {
    if (r->property("gesture").toString() == QStringLiteral("Ctrl+Alt+MiddleClick")) added = r;
  }
  REQUIRE(added != nullptr);
  CHECK(added->findChild<QLabel*>(QStringLiteral("GestureFrom"))->text() == QStringLiteral("You"));
  added->findChild<QToolButton*>(QStringLiteral("GestureRemove"))->click();
  CHECK(w.gui.store->get(ui::keys::mouse_listing).empty());
  CHECK(test::wait_until([&] { return !keymaps.mouse("listing").contains("Ctrl+Alt+MiddleClick"); }, 2000));
  if (const char* dir = std::getenv("GERYON_UI_SHOTS")) {
    for (ui::Toast* toast : w.window->findChildren<ui::Toast*>()) toast->hide();  // the refused gesture's, said above
    page->set_search({});
    w.window->show_command(QStringLiteral("app.go_to"));
    page->take_keys(QStringLiteral("app.quit"), QKeySequence(QStringLiteral("Ctrl+Shift+Q")), false);
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(dir) + QStringLiteral("/settings-keymap.png"));
    // The page's foot: a key another command has, asked about; the gestures.
    gestures->set_gesture(QStringLiteral("Ctrl+Alt+MiddleClick"), QStringLiteral("nav.show_references"));
    page->take_keys(QStringLiteral("app.go_to"), QKeySequence(QStringLiteral("Ctrl+Shift+Q")), false);
    test::wait_until([&] { return keymaps.mouse("listing").contains("Ctrl+Alt+MiddleClick"); }, 2000);
    QCoreApplication::processEvents();
    for (QScrollArea* area : w.window->findChildren<QScrollArea*>()) {
      if (area->widget() != nullptr && area->widget()->isAncestorOf(page)) area->verticalScrollBar()->setValue(area->verticalScrollBar()->maximum());
    }
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(dir) + QStringLiteral("/settings-keymap-foot.png"));
  }
}

TEST_CASE("your keys are changes too: on Your changes old → new with reset and Undo, in a profile's import, and the window's search finds commands") {
  Window w;
  ui::CommandRegistry& commands = w.gui.window->commands();
  ui::KeymapManager& keymaps = w.gui.window->keymaps();
  w.window->set_commands(commands, keymaps);
  w.window->resize(1400, 900);
  w.window->show();
  QAction* quit = commands.action(QStringLiteral("app.quit"));
  QAction* go_to = commands.action(QStringLiteral("app.go_to"));
  REQUIRE(quit != nullptr);
  REQUIRE(go_to != nullptr);
  const QString quit_title = quit->text().remove(QLatin1Char('&'));
  const QString quit_keys = quit->shortcut().toString(QKeySequence::PortableText);
  const QString go_to_keys = go_to->shortcut().toString(QKeySequence::PortableText);
  REQUIRE(keymaps.set_user_bindings({{"app.quit", {"Ctrl+Shift+Q"}}}));
  CHECK(test::wait_until([&] { return quit->shortcut().toString(QKeySequence::PortableText) == QStringLiteral("Ctrl+Shift+Q"); }, 5000));

  // On Your changes: counted, a card of their own, the preset's keys struck → yours.
  w.window->show_page(QStringLiteral("changes"));
  const auto key_row = [&](const QString& id) -> QWidget* {
    for (auto* r : w.window->findChildren<QWidget*>(QStringLiteral("SettingsChange"))) {
      if (r->property("commandId").toString() == id && r->isVisibleTo(w.window.get())) return r;
    }
    return nullptr;
  };
  CHECK(test::wait_until([&] { return key_row(QStringLiteral("app.quit")) != nullptr; }, 3000));
  QWidget* row = key_row(QStringLiteral("app.quit"));
  REQUIRE(row != nullptr);
  auto* value = row->findChild<QLabel*>(QStringLiteral("SettingsChangeValue"));
  REQUIRE(value != nullptr);
  CHECK(value->toolTip() == QStringLiteral("%1 → %2")
                                .arg(QKeySequence(quit_keys, QKeySequence::PortableText).toString(QKeySequence::NativeText),
                                     QKeySequence(QStringLiteral("Ctrl+Shift+Q"), QKeySequence::PortableText).toString(QKeySequence::NativeText)));
  auto* line = w.window->findChild<QLabel*>(QStringLiteral("SettingsPageLine"));
  REQUIRE(line != nullptr);
  // (The test's window sets one setting itself.)
  CHECK(line->text().toStdString() == std::string("You set 1 setting and the keys of 1 command."));
  CHECK(w.window->findChild<QPushButton*>(QStringLiteral("SettingsChangesExport"))->isEnabled());
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-changes-keys.png");

  // Reset: the preset's keys again, with Undo.
  auto* reset = row->findChild<QToolButton*>(QStringLiteral("SettingsChangeReset"));
  REQUIRE(reset != nullptr);
  reset->click();
  CHECK(keymaps.user_bindings().empty());
  CHECK(test::wait_until([&] { return quit->shortcut().toString(QKeySequence::PortableText) == quit_keys; }, 5000));
  ui::Toast* toast = test::toast_in(w.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Reset the keys of %1").arg(quit_title));
  CHECK(test::wait_until([&] { return key_row(QStringLiteral("app.quit")) == nullptr; }, 3000));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK(keymaps.user_bindings().contains("app.quit"));
  CHECK(test::wait_until([&] { return key_row(QStringLiteral("app.quit")) != nullptr; }, 3000));

  // A profile's [bindings]: previewed with the settings, yours kept unless ticked, a command
  // Geryon doesn't have stays out.
  const std::string profile =
      "[listing.hover]\nenabled = false\n\n[bindings]\n\"app.go_to\" = [\"Ctrl+Alt+G\"]\n\"app.quit\" = [\"Ctrl+Alt+Q\"]\n\"app.nothing_like_it\" = [\"F9\"]\n";
  QStringList ticked, unticked;
  QString unknown, summary;
  auto met = test::answer_modals({[&](QWidget* box) {
    for (auto* r : box->findChildren<QWidget*>(QStringLiteral("ImportRow"))) {
      const QString id = r->property("commandId").toString();
      if (auto* tick = r->findChild<QCheckBox*>(QStringLiteral("ImportTick")); tick != nullptr && !id.isEmpty()) (tick->isChecked() ? ticked : unticked) << id;
    }
    if (auto* odd = box->findChild<QLabel*>(QStringLiteral("ImportUnknown"))) unknown = odd->text();
    if (auto* says = box->findChild<QLabel*>(QStringLiteral("ImportSummary"))) summary = says->text();
    if (const char* shots = std::getenv("GERYON_UI_SHOTS")) box->window()->grab().save(QString::fromLocal8Bit(shots) + "/settings-import-keys.png");
    test::click(QStringLiteral("Apply 2"))(box);
  }});
  w.window->import_text(QString::fromStdString(profile), QStringLiteral("/somewhere/profile.toml"));
  CHECK(ticked == QStringList{QStringLiteral("app.go_to")});
  CHECK(unticked == QStringList{QStringLiteral("app.quit")});
  CHECK(unknown.toStdString() == std::string("1 more isn't understood and stays out"));
  CHECK(summary.toStdString() == std::string("2 will change · 1 conflict"));
  CHECK(test::wait_until([&] { return go_to->shortcut().toString(QKeySequence::PortableText) == QStringLiteral("Ctrl+Alt+G"); }, 5000));
  CHECK(keymaps.user_bindings().at("app.quit") == std::vector<std::string>{"Ctrl+Shift+Q"});
  CHECK_FALSE(w.gui.store->get(ui::keys::hover_enabled));
  toast = test::toast_in(w.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Imported 1 setting and the keys of 1 command from profile.toml"));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK(test::wait_until([&] { return go_to->shortcut().toString(QKeySequence::PortableText) == go_to_keys; }, 5000));
  CHECK_FALSE(keymaps.user_bindings().contains("app.go_to"));

  // The window's search finds commands after the settings, by title or by key; one opens its
  // row on the Keymap page.
  const auto command_row = [&](const QString& id) -> QWidget* {
    for (auto* r : w.window->findChildren<QWidget*>(QStringLiteral("SettingsCommand"))) {
      if (r->property("commandId").toString() == id && r->isVisibleTo(w.window.get())) return r;
    }
    return nullptr;
  };
  w.window->search(QStringLiteral("Ctrl+Shift+Q"));
  CHECK(command_row(QStringLiteral("app.quit")) != nullptr);
  w.window->search(quit_title);
  REQUIRE(w.window->findChild<QWidget*>(QStringLiteral("SettingsCommandsFound")) != nullptr);
  QWidget* found = command_row(QStringLiteral("app.quit"));
  REQUIRE(found != nullptr);
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-search-commands.png");
  found->findChild<QPushButton*>(QStringLiteral("SettingsChangeTitle"))->click();
  CHECK(w.window->page() == QStringLiteral("keys.keymap"));
  auto* page = w.window->findChild<ui::settings_window::KeymapPage*>(QStringLiteral("KeymapPage"));
  REQUIRE(page != nullptr);
  auto* table = page->findChild<QTreeView*>(QStringLiteral("KeymapTable"));
  REQUIRE(table != nullptr);
  CHECK(table->currentIndex().data(Qt::DisplayRole).toString() == quit_title);
}

TEST_CASE("Toolbars and menus: a list says what it holds and opens in place; Add, Alt+Up and Down, Delete, groups") {
  Window w;
  ui::CommandRegistry& commands = w.gui.window->commands();
  w.window->set_commands(commands, w.gui.window->keymaps());
  w.window->resize(1400, 900);
  w.window->show();
  w.window->show_page(QStringLiteral("keys.toolbars"));
  using ui::settings_window::ListEditor;
  const auto list_of = [&](const char* key) -> ListEditor* {
    ui::settings_window::SettingRow* row = w.window->row(QString::fromLatin1(key));
    return row != nullptr ? row->findChild<ListEditor*>(QStringLiteral("ListEditor")) : nullptr;
  };
  const auto stored = [&](const char* key) {
    QStringList out;
    // Held here: GCC 13 ends a range-for's temporaries before the loop.
    const auto resolved = w.gui.store->resolve(key);
    for (const std::string& s : std::get<settings::StringList>(resolved->value)) out << QString::fromStdString(s);
    return out;
  };
  ListEditor* tabs = list_of("ui.menu.tab");
  ListEditor* project = list_of("ui.menu.project");
  REQUIRE(tabs != nullptr);
  REQUIRE(project != nullptr);
  // Closed, a line of what it holds, by title.
  CHECK_FALSE(tabs->is_open());
  const QStringList was = stored("ui.menu.tab");
  CHECK(tabs->entries() == was);
  CHECK(tabs->summary() == QStringLiteral("%1, %2 and %3 more").arg(tabs->title_of(was[0]), tabs->title_of(was[1])).arg(was.size() - 2 - was.count(QStringLiteral("-"))));
  CHECK(tabs->title_of(QStringLiteral("tab.close")) == commands.action(QStringLiteral("tab.close"))->text().remove(QLatin1Char('&')));
  // Every status bar item and location detail it holds has a title.
  for (const char* key : {"ui.statusbar.items", "ui.statusbar.location"}) {
    ListEditor* list = list_of(key);
    REQUIRE(list != nullptr);
    for (const QString& e : list->entries()) CHECK_MESSAGE(list->title_of(e) != e, key << ": " << e.toStdString());
  }

  // Opened in place by its row's button, which then closes it; another one opened leaves it open.
  const auto press = [&](const char* key, const char* words) { test::click(QString::fromLatin1(words))(w.window->row(QString::fromLatin1(key))); };
  press("ui.menu.project", "Edit");
  CHECK(project->is_open());
  press("ui.menu.tab", "Edit");
  CHECK(tabs->is_open());
  CHECK(project->is_open());
  press("ui.menu.project", "Done");
  CHECK_FALSE(project->is_open());
  const auto entry_rows = [](ListEditor* list) {
    QList<QWidget*> rows;
    for (auto* r : list->findChildren<QWidget*>(QStringLiteral("ListEntry"))) {
      if (r->isVisibleTo(list)) rows << r;
    }
    std::ranges::sort(rows, [](QWidget* a, QWidget* b) { return a->property("index").toInt() < b->property("index").toInt(); });
    return rows;
  };
  CHECK(entry_rows(tabs).size() == was.size());
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    test::wait_until([] { return false; }, 200);
    for (QWidget* p = tabs->parentWidget(); p != nullptr; p = p->parentWidget()) {
      if (auto* area = qobject_cast<QScrollArea*>(p)) {
        area->ensureWidgetVisible(tabs, 0, 400);
        break;
      }
    }
    test::wait_until([] { return false; }, 100);
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-toolbars.png");
  }

  // Alt+Down moves the first one down, and it's stored.
  QTest::keyClick(entry_rows(tabs).front(), Qt::Key_Down, Qt::AltModifier);
  CHECK(test::wait_until([&] { return stored("ui.menu.tab").value(1) == was[0]; }, 3000));
  CHECK(stored("ui.menu.tab").value(0) == was[1]);
  CHECK(w.window->focusWidget() == entry_rows(tabs).value(1));
  // Delete takes it away.
  QTest::keyClick(entry_rows(tabs).value(1), Qt::Key_Delete);
  CHECK(test::wait_until([&] { return !stored("ui.menu.tab").contains(was[0]); }, 3000));
  // Add, after the one last focused.
  const QString go_to = commands.action(QStringLiteral("app.go_to"))->text().remove(QLatin1Char('&'));
  {
    auto met = test::answer_modals({test::type_in(go_to)});
    test::click(QStringLiteral("Add Command…"))(tabs);
  }
  CHECK(test::wait_until([&] { return stored("ui.menu.tab").contains(QStringLiteral("app.go_to")); }, 3000));

  // A code view's menu: groups under headings; a step across one puts it in the group.
  ListEditor* function = list_of("ui.menu.item.function");
  REQUIRE(function != nullptr);
  press("ui.menu.item.function", "Edit");
  QStringList headings;
  for (auto* h : function->findChildren<QLabel*>(QStringLiteral("ListEditorHeading"))) {
    if (h->isVisibleTo(function)) headings << h->text();
  }
  CHECK(headings.value(0) == QStringLiteral("Quick: icons on top"));
  CHECK(headings.value(1) == QStringLiteral("In the menu"));
  const QStringList entries = function->entries();
  const auto first_top = std::ranges::find_if(entries, [](const QString& e) { return !e.contains(QLatin1Char('/')); }) - entries.begin();
  REQUIRE(first_top > 0);
  QTest::keyClick(entry_rows(function).value(static_cast<int>(first_top)), Qt::Key_Up, Qt::AltModifier);
  CHECK(test::wait_until([&] { return stored("ui.menu.item.function").value(static_cast<int>(first_top)) == QStringLiteral("Quick/") + entries[first_top]; }, 3000));

  // The row's reset puts the menu back.
  (void)w.gui.store->reset("ui.menu.tab", settings::Scope::User);
  CHECK(test::wait_until([&] { return tabs->entries() == was; }, 3000));
}

TEST_CASE("Ghidra's key bindings export: the keys its user changed come in on the commands that do those actions' jobs") {
  // Java's spellings, as the file and Ghidra's sources have them.
  CHECK(ui::java_key(u"shift ctrl pressed G") == QStringLiteral("Ctrl+Shift+G"));
  CHECK(ui::java_key(u"ctrl-comma") == QStringLiteral("Ctrl+,"));
  CHECK(ui::java_key(u"pressed DELETE") == QStringLiteral("Del"));
  CHECK(ui::java_key(u"alt pressed LEFT") == QStringLiteral("Alt+Left"));
  CHECK(ui::java_key(u"Control Shift D") == QStringLiteral("Ctrl+Shift+D"));
  CHECK(ui::java_key(u"m") == QStringLiteral("M"));
  CHECK(ui::java_key(u"ctrl pressed OPEN_BRACKET") == QStringLiteral("Ctrl+["));
  CHECK(ui::java_key(u"altGraph pressed A").isEmpty());

  // Changed (Go To), Ghidra's own (Auto Analyze), taken away (Clear Code Bytes), an older file's
  // key code (Disassemble, Shift+D), an action Geryon has no command for, and one that isn't the
  // CodeBrowser's.
  const QByteArray kbxml = R"xml(<?xml version="1.0" encoding="UTF-8"?>
<CATEGORY NAME="Key Bindings">
    <WRAPPED_OPTION NAME="Go To Address/Label (GoToAddressLabelPlugin)" CLASS="ghidra.framework.options.WrappedActionTrigger" LAST_REGISTERED="2026-Dec-01">
        <STATE NAME="KeyStroke" TYPE="string" VALUE="ctrl pressed G" />
        <STATE NAME="MouseBinding" TYPE="string" VALUE="" />
    </WRAPPED_OPTION>
    <WRAPPED_OPTION NAME="Auto Analyze (AutoAnalysisPlugin)" CLASS="ghidra.framework.options.WrappedActionTrigger" LAST_REGISTERED="2026-Dec-01">
        <STATE NAME="KeyStroke" TYPE="string" VALUE="pressed A" />
        <STATE NAME="MouseBinding" TYPE="string" VALUE="" />
    </WRAPPED_OPTION>
    <WRAPPED_OPTION NAME="Clear Code Bytes (ClearPlugin)" CLASS="ghidra.framework.options.WrappedActionTrigger" LAST_REGISTERED="2026-Dec-01">
        <CLEARED_VALUE />
    </WRAPPED_OPTION>
    <WRAPPED_OPTION NAME="Disassemble (DisassemblerPlugin)" CLASS="ghidra.framework.options.WrappedKeyStroke">
        <STATE NAME="KeyCode" TYPE="int" VALUE="68" />
        <STATE NAME="Modifiers" TYPE="int" VALUE="64" />
    </WRAPPED_OPTION>
    <WRAPPED_OPTION NAME="Add BSim Database (BSimSearchPlugin)" CLASS="ghidra.framework.options.WrappedActionTrigger" LAST_REGISTERED="2026-Dec-01">
        <STATE NAME="KeyStroke" TYPE="string" VALUE="ctrl alt pressed B" />
    </WRAPPED_OPTION>
    <WRAPPED_OPTION NAME="My Script (Shared)" CLASS="ghidra.framework.options.WrappedActionTrigger" LAST_REGISTERED="2026-Dec-01">
        <STATE NAME="KeyStroke" TYPE="string" VALUE="pressed F9" />
    </WRAPPED_OPTION>
</CATEGORY>
)xml";
  auto read = ui::read_ghidra_keys(kbxml);
  REQUIRE(read);
  CHECK(read->same == 1);
  REQUIRE(read->changes.size() == 4);
  CHECK(read->changes[0].command == QStringLiteral("app.go_to"));
  CHECK(read->changes[0].was == QStringList{QStringLiteral("G")});
  CHECK(read->changes[0].keys == QStringList{QStringLiteral("Ctrl+G")});
  CHECK(read->changes[1].command == QStringLiteral("edit.clear"));
  CHECK(read->changes[1].keys.isEmpty());
  CHECK(read->changes[2].keys == QStringList{QStringLiteral("Shift+D")});
  CHECK(read->changes[3].command.isEmpty());
  CHECK(read->unknown == QStringList{QStringLiteral("My Script (Shared)")});
  CHECK_FALSE(ui::read_ghidra_keys("<settings/>"));
  CHECK_FALSE(ui::read_ghidra_keys("<CATEGORY><WRAPPED_OPTION>"));

  // In the window: previewed like a profile's keys, each command's keys as they are with
  // Ghidra's key for the action out and the file's in.
  Window w;
  ui::CommandRegistry& commands = w.gui.window->commands();
  ui::KeymapManager& keymaps = w.gui.window->keymaps();
  w.window->set_commands(commands, keymaps);
  w.window->resize(1400, 900);
  w.window->show();
  QAction* go_to = commands.action(QStringLiteral("app.go_to"));
  QAction* clear = commands.action(QStringLiteral("edit.clear"));
  QAction* disassemble = commands.action(QStringLiteral("edit.disassemble"));
  REQUIRE(go_to != nullptr);
  REQUIRE(clear != nullptr);
  REQUIRE(disassemble != nullptr);
  const auto keys_of = [](const QAction* a) {
    QStringList out;
    for (const QKeySequence& k : a->shortcuts()) out << k.toString(QKeySequence::PortableText);
    return out;
  };
  const QStringList go_to_before = keys_of(go_to);
  REQUIRE(go_to_before.contains(QStringLiteral("G")));
  QStringList go_to_after = go_to_before;
  go_to_after.removeAll(QStringLiteral("G"));
  go_to_after << QStringLiteral("Ctrl+G");
  QStringList ticked;
  QString unknown, outside;
  auto met = test::answer_modals({[&](QWidget* box) {
    for (auto* r : box->findChildren<QWidget*>(QStringLiteral("ImportRow"))) {
      const QString id = r->property("commandId").toString();
      if (auto* tick = r->findChild<QCheckBox*>(QStringLiteral("ImportTick")); tick != nullptr && tick->isChecked()) ticked << id;
    }
    if (auto* odd = box->findChild<QLabel*>(QStringLiteral("ImportUnknown"))) {
      unknown = odd->text();
      outside = odd->toolTip();
    }
    if (const char* shots = std::getenv("GERYON_UI_SHOTS")) box->window()->grab().save(QString::fromLocal8Bit(shots) + "/settings-import-ghidra.png");
    test::click(QStringLiteral("Apply 3"))(box);
  }});
  w.window->import_ghidra_text(kbxml, QStringLiteral("/somewhere/ghidra.kbxml"));
  CHECK(met->titles == QStringList{QStringLiteral("Import key bindings from ghidra.kbxml?")});
  CHECK(met->stuck == 0);
  ticked.sort();
  CHECK(ticked == QStringList{QStringLiteral("app.go_to"), QStringLiteral("edit.clear"), QStringLiteral("edit.disassemble")});
  CHECK(unknown.toStdString() == std::string("2 more aren't understood and stay out"));
  CHECK(outside.contains(QStringLiteral("Add BSim Database (BSimSearchPlugin): Geryon has no command for it")));
  CHECK(test::wait_until([&] { return keys_of(go_to) == go_to_after; }, 5000));
  CHECK(clear->shortcuts().isEmpty());
  CHECK(keys_of(disassemble) == QStringList{QStringLiteral("Shift+D")});
  ui::Toast* toast = test::toast_in(w.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Imported the keys of 3 commands from ghidra.kbxml"));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK(test::wait_until([&] { return keys_of(go_to) == go_to_before; }, 5000));
  CHECK(keymaps.user_bindings().empty());

  // A file with only Ghidra's own keys brings nothing in, and says so.
  const QByteArray same = R"xml(<CATEGORY NAME="Key Bindings"><WRAPPED_OPTION NAME="Auto Analyze (AutoAnalysisPlugin)" CLASS="ghidra.framework.options.WrappedActionTrigger"><STATE NAME="KeyStroke" TYPE="string" VALUE="pressed A" /></WRAPPED_OPTION></CATEGORY>)xml";
  w.window->import_ghidra_text(same, QStringLiteral("/somewhere/same.kbxml"));
  toast = test::toast_in(w.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("same.kbxml has Ghidra's own keys: nothing to bring in"));
}

TEST_CASE("Expert ▸ Decompiler rules is one table: a filter, the groups, Default / On / Off, what's changed, and Reset All") {
  Window w;
  w.window->resize(1400, 900);
  w.window->show();
  const std::string andmask = "decompiler.expert.rule.andmask";
  const std::string twocomp = "decompiler.expert.rule.2comp2mult";
  w.window->show_key(QString::fromStdString(andmask));  // opens Expert's door, as asked by name
  auto* table = w.window->findChild<ui::settings_window::RulesTable*>(QStringLiteral("RulesTable"));
  REQUIRE(table != nullptr);
  const int rules = static_cast<int>(std::ranges::count_if(w.gui.store->registry().all(), [](const settings::Spec* s) { return s->key.starts_with("decompiler.expert.rule."); }));
  CHECK(rules > 100);
  CHECK(table->shown() == rules);
  CHECK(w.window->row(QString::fromStdString(andmask)) == nullptr);  // a table row, not a setting's row
  const auto rule_row = [&](const std::string& key) -> QWidget* {
    for (auto* r : table->findChildren<QWidget*>(QStringLiteral("RuleRow"))) {
      if (r->property("key").toString().toStdString() == key) return r;
    }
    return nullptr;
  };
  REQUIRE(rule_row(andmask) != nullptr);
  CHECK(rule_row(andmask)->property("lit").toBool());  // gone to, lit
  // Its group taken off what it does: "[cleanup] Cleanup: Convert …" reads "Convert …".
  QWidget* sub = rule_row("decompiler.expert.rule.2comp2sub");
  REQUIRE(sub != nullptr);
  CHECK(sub->findChild<QLabel*>(QStringLiteral("RuleGroup"))->text() == QStringLiteral("cleanup"));
  CHECK(sub->findChild<QLabel*>(QStringLiteral("RuleWhat"))->text().startsWith(QStringLiteral("Convert INT_ADD back to INT_SUB")));

  // By words, and by group.
  table->set_filter(QStringLiteral("2comp"));
  CHECK(table->shown() >= 2);
  CHECK(table->shown() < rules);
  table->set_filter(QStringLiteral("nothing is called this"));
  CHECK(table->shown() == 0);
  table->set_filter({});
  table->set_group(QStringLiteral("cleanup"));
  CHECK(table->shown() > 0);
  for (auto* r : table->findChildren<QWidget*>(QStringLiteral("RuleRow"))) {
    if (!r->isHidden()) CHECK(r->findChild<QLabel*>(QStringLiteral("RuleGroup"))->text() == QStringLiteral("cleanup"));
  }
  table->set_group({});
  CHECK(table->shown() == rules);

  // Off and On set it for you; Default takes it out again.
  const auto state = [&](const std::string& key) { return std::get<std::string>(w.gui.store->resolve(key)->value); };
  const auto yours = [&](const std::string& key) { return w.gui.store->writable_layer(settings::Scope::User)->values.contains(key); };
  segment(rule_row(andmask), QStringLiteral("Off"))->click();
  CHECK(state(andmask) == "off");
  CHECK(yours(andmask));
  CHECK(rule_row(andmask)->findChild<QWidget*>(QStringLiteral("RuleChanged"))->property("on").toBool());
  QPushButton* changed = nullptr;
  for (auto* c : table->findChildren<QPushButton*>(QStringLiteral("SettingsFilter"))) {
    if (c->property("kind").toString() == QStringLiteral("changed")) changed = c;
  }
  REQUIRE(changed != nullptr);
  CHECK(changed->isVisibleTo(w.window.get()));
  CHECK(changed->text() == QStringLiteral("1 changed"));
  segment(rule_row(andmask), QStringLiteral("Default"))->click();
  CHECK(state(andmask) == "default");
  CHECK_FALSE(yours(andmask));
  CHECK_FALSE(changed->isVisibleTo(w.window.get()));

  // What's changed alone, then Reset All with one Undo.
  segment(rule_row(andmask), QStringLiteral("Off"))->click();
  segment(rule_row(twocomp), QStringLiteral("On"))->click();
  table->set_changed_only(true);
  CHECK(table->shown() == 2);
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    table->set_changed_only(false);
    test::wait_until([&] { return !rule_row(andmask)->property("lit").toBool(); }, 3000);  // the light of going there, gone
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-rules.png");
    table->set_changed_only(true);
  }
  auto* reset = table->findChild<QPushButton*>(QStringLiteral("RulesReset"));
  REQUIRE(reset != nullptr);
  CHECK(reset->isVisibleTo(w.window.get()));
  reset->click();
  CHECK(state(andmask) == "default");
  CHECK(state(twocomp) == "default");
  CHECK(test::wait_until([&] { return table->shown() == 0; }, 3000));
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK(state(andmask) == "off");
  CHECK(state(twocomp) == "on");

  // Action groups, the same way.
  w.window->show_key(QStringLiteral("decompiler.expert.group.cleanup"));
  auto* groups = w.window->findChild<ui::settings_window::RulesTable*>(QStringLiteral("RulesTable"));
  REQUIRE(groups != nullptr);
  CHECK(groups != table);
  CHECK(groups->findChildren<QLabel*>(QStringLiteral("RuleGroup")).isEmpty());
  CHECK(groups->shown() == static_cast<int>(std::ranges::count_if(w.gui.store->registry().all(), [](const settings::Spec* s) { return s->key.starts_with("decompiler.expert.group."); })));
}

TEST_CASE("Appearance ▸ Overlays lists the layers topmost first; a move writes the moved layer's order alone") {
  Window w;
  w.window->resize(1400, 1000);
  w.window->show();
  w.window->show_page(QStringLiteral("appearance.overlays"));
  auto* list = w.window->findChild<ui::settings_window::OverlayList*>(QStringLiteral("OverlayList"));
  REQUIRE(list != nullptr);
  CHECK(w.window->row(QStringLiteral("overlays.opacity")) != nullptr);  // the page's own rows stay, above it
  CHECK(w.window->row(QStringLiteral("overlays.coverage.show")) == nullptr);
  const std::vector<std::string> start = list->order();
  REQUIRE(start.size() == ui::builtin_layers().size());
  CHECK(start.front() == "selection");
  CHECK(start.back() == "entropy");
  const auto set_by_you = [&] {
    std::vector<std::string> keys;
    const auto layer = w.gui.store->writable_layer(settings::Scope::User);  // Held here: GCC 13 ends a range-for's temporaries before the loop.
    REQUIRE(layer);
    for (const auto& [key, value] : layer->values) {
      if (key.starts_with("overlays.")) keys.push_back(key);
    }
    return keys;
  };
  const auto order_of = [&](const std::string& id) { return std::get<std::int64_t>(w.gui.store->resolve(ui::overlay_order_key(id))->value); };
  const auto at = [&](const std::string& id) {
    const auto now = list->order();
    return static_cast<int>(std::ranges::find(now, id) - now.begin());
  };

  // Show.
  QWidget* bookmarks = nullptr;
  for (auto* item : list->findChildren<QWidget*>(QStringLiteral("OverlayLayer"))) {
    if (item->property("layer").toString() == QStringLiteral("bookmarks")) bookmarks = item;
  }
  REQUIRE(bookmarks != nullptr);
  bookmarks->findChild<QAbstractButton*>(QStringLiteral("OverlayShow"))->click();
  CHECK(std::get<bool>(w.gui.store->resolve("overlays.bookmarks.show")->value));
  CHECK(set_by_you() == std::vector<std::string>{"overlays.bookmarks.show"});

  // Between two with room, under Search hits (90) and over the AI highlight (85): 87, one key.
  list->move_to("entropy", 2);
  CHECK(at("entropy") == 2);
  CHECK(order_of("entropy") == 87);
  CHECK(set_by_you() == std::vector<std::string>{"overlays.bookmarks.show", "overlays.entropy.order"});
  // To the top: over the selection.
  list->move_to("coverage", 0);
  CHECK(list->order().front() == "coverage");
  CHECK(order_of("coverage") > 100);
  CHECK(set_by_you().size() == 3);

  // Alt+Up and Alt+Down on a row.
  QWidget* search_row = nullptr;
  for (auto* item : list->findChildren<QWidget*>(QStringLiteral("OverlayLayer"))) {
    if (item->property("layer").toString() == QStringLiteral("search")) search_row = item->findChild<QWidget*>(QStringLiteral("OverlayLayerRow"));
  }
  REQUIRE(search_row != nullptr);
  const int search_was = at("search");
  QTest::keyClick(search_row, Qt::Key_Down, Qt::AltModifier);
  CHECK(at("search") == search_was + 1);

  // No room between (the diffs are 81 to 84): all numbered again, the order kept.
  std::vector<std::string> want = list->order();
  std::erase(want, std::string("heat_calls"));
  const int between = static_cast<int>(std::ranges::find(want, std::string("diff_comments")) - want.begin());
  want.insert(want.begin() + between, "heat_calls");
  list->move_to("heat_calls", between);
  CHECK(list->order() == want);
  for (std::size_t i = 1; i < want.size(); ++i) CHECK(order_of(want[i - 1]) > order_of(want[i]));

  // A layer's own settings behind its gear; going to one opens it.
  w.window->show_key(QStringLiteral("overlays.coverage.frontier"));
  list = w.window->findChild<ui::settings_window::OverlayList*>(QStringLiteral("OverlayList"));  // the page, built again
  REQUIRE(list != nullptr);
  CHECK(list->order() == want);
  QWidget* coverage_options = nullptr;
  for (auto* item : list->findChildren<QWidget*>(QStringLiteral("OverlayLayer"))) {
    if (item->property("layer").toString() == QStringLiteral("coverage")) coverage_options = item->findChild<QWidget*>(QStringLiteral("OverlayOptions"));
  }
  REQUIRE(coverage_options != nullptr);
  CHECK(coverage_options->isVisibleTo(w.window.get()));
  CHECK(coverage_options->findChildren<ui::settings_window::SettingRow*>().size() == 4);

  // Reset Page takes the lot out.
  auto* reset = w.window->findChild<QPushButton*>(QStringLiteral("SettingsPageReset"));
  REQUIRE(reset != nullptr);
  CHECK(reset->isVisibleTo(w.window.get()));
  reset->click();
  CHECK(set_by_you().empty());
  CHECK(list->order() == start);

  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    for (ui::Toast* toast : w.window->findChildren<ui::Toast*>()) toast->hide();  // Reset Page's
    list->open_options("heat_instructions", true);
    QCoreApplication::processEvents();
    if (auto* scroll = w.window->findChild<QScrollArea*>()) scroll->verticalScrollBar()->setValue(0);
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-overlays.png");
    if (auto* scroll = w.window->findChild<QScrollArea*>()) scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->maximum());
    QTest::qWait(1500);  // the light of going to the frontier marks, gone
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-overlays-end.png");
  }
}

TEST_CASE("Code views ▸ Listing fields: the fields down the left, the chosen one's settings, Ghidra's name for it, Reset Field") {
  Window w;
  w.window->resize(1400, 900);
  w.window->show();
  // Listing keeps its own cards, the fields' gone from it.
  w.window->show_page(QStringLiteral("code_views.listing"));
  for (auto* card : w.window->findChildren<ui::settings_window::SettingsCard*>()) CHECK_FALSE(card->title().contains(QStringLiteral("field")));
  CHECK(w.window->findChild<ui::settings_window::FieldList*>() == nullptr);

  w.window->show_page(QStringLiteral("code_views.listing_fields"));
  auto* fields = w.window->findChild<ui::settings_window::FieldList*>(QStringLiteral("FieldList"));
  REQUIRE(fields != nullptr);
  CHECK(fields->findChildren<QPushButton*>(QStringLiteral("FieldEntry")).size() == 15);
  CHECK(fields->selected() == QStringLiteral("Address"));
  const auto shown_cards = [&] {
    QStringList out;
    for (auto* card : w.window->findChildren<ui::settings_window::SettingsCard*>()) {
      if (card->isVisibleTo(w.window.get())) out << card->title();
    }
    return out;
  };
  CHECK(shown_cards() == QStringList{QStringLiteral("Address")});

  // Going to a field's setting chooses its field; Ghidra's name beside it.
  w.window->show_key(QStringLiteral("listing.bytes.upper_case"));
  fields = w.window->findChild<ui::settings_window::FieldList*>(QStringLiteral("FieldList"));
  REQUIRE(fields != nullptr);
  CHECK(fields->selected() == QStringLiteral("Bytes"));
  CHECK(shown_cards() == QStringList{QStringLiteral("Bytes")});
  const auto note = [&](const QString& card_title) {
    for (auto* card : w.window->findChildren<ui::settings_window::SettingsCard*>()) {
      if (card->title() == card_title) return card->findChild<QLabel*>(QStringLiteral("SettingsCardNote"))->text();
    }
    return QString();
  };
  CHECK(note(QStringLiteral("Bytes")) == QStringLiteral("Ghidra: Bytes Field"));
  CHECK(note(QStringLiteral("Plate comments")) == QStringLiteral("Ghidra: Plate Comments Field, Format Code"));

  // A field's settings by their prefix, as the listing's Field Settings… asks: the page at it.
  w.window->show_key(QStringLiteral("listing.xrefs."));
  fields = w.window->findChild<ui::settings_window::FieldList*>(QStringLiteral("FieldList"));
  REQUIRE(fields != nullptr);
  CHECK(fields->selected() == QStringLiteral("XREFs"));
  CHECK(w.window->page() == QStringLiteral("code_views.listing_fields"));

  // A change marks its field; Reset Field takes it out.
  w.window->show_key(QStringLiteral("listing.bytes.upper_case"));
  fields = w.window->findChild<ui::settings_window::FieldList*>(QStringLiteral("FieldList"));
  ui::settings_window::SettingRow* upper = w.window->row(QStringLiteral("listing.bytes.upper_case"));
  REQUIRE(upper != nullptr);
  upper->findChild<ui::Switch*>()->click();
  CHECK(std::get<bool>(w.gui.store->resolve("listing.bytes.upper_case")->value));
  QWidget* bytes_entry = nullptr;
  for (auto* e : fields->findChildren<QPushButton*>(QStringLiteral("FieldEntry"))) {
    if (e->accessibleName() == QStringLiteral("Bytes")) bytes_entry = e;
  }
  REQUIRE(bytes_entry != nullptr);
  QWidget* bytes_changed = bytes_entry->findChild<QWidget*>(QStringLiteral("FieldChanged"));
  CHECK(test::wait_until([&] { return bytes_changed->isVisibleTo(w.window.get()); }, 3000));
  QPushButton* reset_field = nullptr;
  for (auto* card : w.window->findChildren<ui::settings_window::SettingsCard*>()) {
    if (card->title() == QStringLiteral("Bytes")) reset_field = card->findChild<QPushButton*>(QStringLiteral("SettingsCardReset"));
  }
  REQUIRE(reset_field != nullptr);
  CHECK(reset_field->text() == QStringLiteral("Reset Field"));
  CHECK(reset_field->isVisibleTo(w.window.get()));
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    QTest::qWait(1500);  // the light of going there, gone
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-listing-fields.png");
  }
  reset_field->click();
  CHECK_FALSE(std::get<bool>(w.gui.store->resolve("listing.bytes.upper_case")->value));
  CHECK(test::wait_until([&] { return !bytes_changed->isVisibleTo(w.window.get()); }, 3000));

  // Up and Down go through the fields.
  bytes_entry->setFocus();
  QTest::keyClick(bytes_entry, Qt::Key_Down);
  CHECK(fields->selected() == QStringLiteral("EOL comments"));

  // Which fields show is the layout's, said, with the field header a click away.
  auto* header = w.window->findChild<QPushButton*>(QStringLiteral("FieldsShowHeader"));
  if (!std::get<bool>(w.gui.store->resolve("listing.field_header.show")->value)) {
    REQUIRE(header != nullptr);
    header->click();
    CHECK(std::get<bool>(w.gui.store->resolve("listing.field_header.show")->value));
    CHECK_FALSE(header->isVisibleTo(w.window.get()));
  } else {
    CHECK(header == nullptr);
  }
}

TEST_CASE("Appearance ▸ Indicators is a matrix: where a mark shows by kind, each cell its setting, a sample name each kind") {
  Window w;
  w.window->resize(1400, 1000);
  w.window->show();
  w.window->show_key(QStringLiteral("indicators.guess.underline"));
  auto* matrix = w.window->findChild<ui::settings_window::IndicatorMatrix*>(QStringLiteral("IndicatorMatrix"));
  REQUIRE(matrix != nullptr);
  CHECK(w.window->row(QStringLiteral("indicators.show")) != nullptr);  // stays a row, above it
  CHECK(w.window->row(QStringLiteral("indicators.guess.underline")) == nullptr);
  CHECK(matrix->findChildren<QWidget*>(QStringLiteral("IndicatorCell")).size() == 27);
  CHECK(matrix->findChildren<QWidget*>(QStringLiteral("IndicatorSample")).size() == 3);
  for (auto* c : matrix->findChildren<QWidget*>(QStringLiteral("IndicatorCell"))) {
    if (c->property("key").toString() == QStringLiteral("indicators.guess.underline")) CHECK(c->property("lit").toBool());
  }
  const auto value = [&](const char* key) { return w.gui.store->resolve(key)->value; };
  // A switch, a choice, a character.
  auto* tint = qobject_cast<QAbstractButton*>(matrix->cell("indicators.ai_unreviewed.tint"));
  REQUIRE(tint != nullptr);
  tint->click();
  CHECK(std::get<bool>(value("indicators.ai_unreviewed.tint")));
  auto* line = qobject_cast<QComboBox*>(matrix->cell("indicators.ai_unreviewed.underline"));
  REQUIRE(line != nullptr);
  line->setCurrentIndex(line->findData(QStringLiteral("wavy")));
  Q_EMIT line->activated(line->currentIndex());
  CHECK(std::get<std::string>(value("indicators.ai_unreviewed.underline")) == "wavy");
  auto* glyph = qobject_cast<QComboBox*>(matrix->cell("indicators.guess.glyph"));
  REQUIRE(glyph != nullptr);
  CHECK(glyph->currentText() == QStringLiteral("Raised"));
  auto* symbol = qobject_cast<QLineEdit*>(matrix->cell("indicators.ai_reviewed.symbol"));
  REQUIRE(symbol != nullptr);
  CHECK(symbol->text() == QStringLiteral("✧"));
  symbol->setText(QStringLiteral("†"));
  Q_EMIT symbol->editingFinished();
  CHECK(std::get<std::string>(value("indicators.ai_reviewed.symbol")) == "†");
  auto* background = qobject_cast<QAbstractButton*>(matrix->cell("indicators.ai_reviewed.background"));
  REQUIRE(background != nullptr);
  background->click();
  // Changed cells marked; set back to its default, a cell's setting is taken out.
  for (auto* c : matrix->findChildren<QWidget*>(QStringLiteral("IndicatorCell"))) {
    const bool changed = QStringList{QStringLiteral("indicators.ai_unreviewed.tint"), QStringLiteral("indicators.ai_unreviewed.underline"),
                                     QStringLiteral("indicators.ai_reviewed.symbol"), QStringLiteral("indicators.ai_reviewed.background")}
                             .contains(c->property("key").toString());
    CHECK(c->findChild<QWidget*>(QStringLiteral("IndicatorReset"))->isVisibleTo(w.window.get()) == changed);
  }
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    QTest::qWait(1600);  // the light of going there, gone
    if (auto* scroll = w.window->findChild<QScrollArea*>()) scroll->verticalScrollBar()->setValue(0);
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-indicators.png");
  }
  tint->click();
  CHECK_FALSE(w.gui.store->writable_layer(settings::Scope::User)->values.contains("indicators.ai_unreviewed.tint"));
}

TEST_CASE("Analysis ▸ Analysis has the overwrite policy as a grid: who writes by what's there, analyzers of their own, a cell read as a sentence") {
  Window w;
  w.window->resize(1400, 1000);
  w.window->show();
  w.window->show_page(QStringLiteral("analysis.analysis"));
  auto* grid = w.window->findChild<ui::settings_window::OverwriteGrid*>(QStringLiteral("OverwriteGrid"));
  REQUIRE(grid != nullptr);
  CHECK(w.window->row(QStringLiteral("analysis.overwrite.kept")) != nullptr);  // the card's other row stays
  CHECK(w.window->row(QStringLiteral("analysis.overwrite.ai")) == nullptr);
  const auto list = [&](const char* key) { return std::get<settings::StringList>(w.gui.store->resolve(key)->value); };
  // As the defaults have it; a default can always be replaced.
  CHECK(grid->tick(QStringLiteral("debug_info"), "ai_unreviewed")->isChecked());
  CHECK_FALSE(grid->tick(QStringLiteral("ai"), "human")->isChecked());
  CHECK(grid->tick(QStringLiteral("analysis"), "default")->isChecked());
  CHECK_FALSE(grid->tick(QStringLiteral("analysis"), "default")->isEnabled());
  CHECK(grid->sentence(QStringLiteral("debug_info"), "ai_unreviewed") == QStringLiteral("Debug information may replace what the AI changed and nobody has reviewed."));
  CHECK(grid->sentence(QStringLiteral("ai"), "human") == QStringLiteral("The AI, applying without review, may not replace what a person put there."));

  // A tick writes its row.
  grid->tick(QStringLiteral("analysis"), "imported")->click();
  CHECK(list("analysis.overwrite.analysis") == settings::StringList{"analysis", "imported"});
  CHECK(grid->said() == QStringLiteral("Analyzers may replace what came with the file."));

  // An analyzer of its own: as Analysis has it, then its own ticks; removed, gone.
  grid->add_analyzer(QStringLiteral("Demangler GNU"));
  CHECK(list("analysis.overwrite.analyzers") == settings::StringList{"Demangler GNU: analysis, imported"});
  CHECK(test::wait_until([&] { return grid->tick(QStringLiteral("Demangler GNU"), "analysis") != nullptr; }, 3000));
  CHECK(grid->tick(QStringLiteral("Demangler GNU"), "imported")->isChecked());
  grid->tick(QStringLiteral("Demangler GNU"), "ai_unreviewed")->click();
  CHECK(list("analysis.overwrite.analyzers") == settings::StringList{"Demangler GNU: analysis, imported, ai_unreviewed"});
  grid->add_analyzer(QStringLiteral("DWARF"));
  CHECK(test::wait_until([&] { return grid->tick(QStringLiteral("DWARF"), "analysis") != nullptr; }, 3000));
  CHECK(grid->analyzers() == QStringList{QStringLiteral("Demangler GNU"), QStringLiteral("DWARF")});
  // An analyzer's row, with its button, as tall as the others.
  {
    QCoreApplication::processEvents();
    const auto heads = grid->findChildren<QWidget*>(QStringLiteral("OverwriteWriter"));
    REQUIRE(heads.size() == 5);
    for (const QWidget* head : heads) {
      CAPTURE(head->property("writer").toString().toStdString());
      CHECK(head->height() == heads.front()->height());
    }
  }
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) {
    if (auto* scroll = w.window->findChild<QScrollArea*>()) scroll->ensureWidgetVisible(grid, 0, 200);
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-overwrite.png");
  }
  grid->remove_analyzer(QStringLiteral("DWARF"));
  CHECK(list("analysis.overwrite.analyzers") == settings::StringList{"Demangler GNU: analysis, imported, ai_unreviewed"});
  CHECK(test::wait_until([&] { return grid->tick(QStringLiteral("DWARF"), "analysis") == nullptr; }, 3000));

  // The card's Reset takes the grid's settings out too.
  QPushButton* reset = nullptr;
  for (auto* card : w.window->findChildren<ui::settings_window::SettingsCard*>()) {
    if (card->title() == QStringLiteral("Overwrite policy")) reset = card->findChild<QPushButton*>(QStringLiteral("SettingsCardReset"));
  }
  REQUIRE(reset != nullptr);
  CHECK(test::wait_until([&] { return reset->isVisibleTo(w.window.get()); }, 3000));
  reset->click();
  CHECK(list("analysis.overwrite.analysis") == settings::StringList{"analysis"});
  CHECK(list("analysis.overwrite.analyzers").empty());
  CHECK(test::wait_until([&] { return grid->analyzers().isEmpty() && grid->tick(QStringLiteral("Demangler GNU"), "analysis") == nullptr; }, 3000));
  CHECK_FALSE(grid->tick(QStringLiteral("analysis"), "imported")->isChecked());
}

TEST_CASE("Home is the first page: the look, windows, keys, AI and what changed last, each a way into its section") {
  Window w;
  settings::History history(*w.gui.store, w.state_dir.path() / "history.toml");
  w.window->set_commands(w.gui.window->commands(), w.gui.window->keymaps());
  w.window->set_history(history);
  w.window->resize(1320, 900);  // Home scrolls at this height: room for the bar too
  w.window->show();
  CHECK(w.window->page() == QStringLiteral("home"));
  QStringList titles;
  for (SettingsCard* c : w.window->findChildren<SettingsCard*>(QStringLiteral("HomeCard"))) titles << c->title();
  CHECK(titles == QStringList{QStringLiteral("Look"), QStringLiteral("Windows and navigation"), QStringLiteral("Keys"), QStringLiteral("AI"),
                              QStringLiteral("Recently changed"), QStringLiteral("Start from")});
  CHECK(w.window->row(QStringLiteral("appearance.code_font.size"))->accessibleName() == QStringLiteral("Code font size"));
  for (const char* key : {"appearance.code_font.size", "appearance.ui_font.size", "appearance.density", "windows.open_programs_in", "navigation.start.at",
                          "panels.single_click", "editing.style", "ai.enabled", "ai.chat.profile", "ai.actions.profile", "ai.review.enabled"}) {
    CAPTURE(key);
    CHECK(w.window->row(QString::fromLatin1(key)) != nullptr);
  }
  // The themes: System first, then each, drawn in its own colors.
  auto* strip = w.window->findChild<ui::settings_window::ThemeStrip*>();
  REQUIRE(strip != nullptr);
  REQUIRE(ui::ThemeManager::instance() != nullptr);
  CHECK(strip->themes().size() == static_cast<qsizetype>(ui::ThemeManager::instance()->themes().size()) + 1);
  CHECK(strip->themes().front() == QStringLiteral("system"));
  // The presets, each with its keys for Go To, Rename and Comment; the one in use chosen.
  auto* presets = w.window->findChild<ui::settings_window::PresetCards*>();
  REQUIRE(presets != nullptr);
  const auto cards = presets->findChildren<QPushButton*>(QStringLiteral("PresetCard"));
  REQUIRE(cards.size() == 3);
  CHECK(cards[0]->property("preset").toString() == QStringLiteral("ghidra"));
  CHECK(cards[0]->isChecked());
  CHECK(cards[0]->accessibleDescription().contains(QStringLiteral("Go To G")));
  CHECK(cards[1]->accessibleDescription().contains(QStringLiteral("Rename N")));
  CHECK(presets->yours().contains(QStringLiteral("Ghidra")));
  // Nothing changed yet.
  auto* recent = w.window->findChild<ui::settings_window::RecentList*>();
  REQUIRE(recent != nullptr);
  CHECK(recent->lines().isEmpty());
  // Changes, however made, show newest first, old → new: the last three.
  auto* size = w.window->row(QStringLiteral("appearance.code_font.size"));
  REQUIRE(size != nullptr);
  REQUIRE(w.gui.store->set("appearance.code_font.size", 11.0, settings::Scope::User));
  REQUIRE(w.gui.store->set("editing.style", std::string("dialog"), settings::Scope::User));
  REQUIRE(w.gui.store->set("panels.single_click", false, settings::Scope::User));
  REQUIRE(w.gui.store->set("appearance.density", std::string("comfortable"), settings::Scope::User));
  CHECK(test::wait_until([&] { return recent->lines().size() == 3; }, 3000));
  const QStringList lines = recent->lines();
  REQUIRE(lines.size() == 3);
  const std::string said = lines.join(QStringLiteral(" | ")).toStdString();
  INFO(said);
  CHECK(lines[0] == QStringLiteral("Row height: Compact → Comfortable"));
  CHECK(recent->findChild<QLabel*>(QStringLiteral("RecentWhere"))->text() == QStringLiteral("· Interface"));
  CHECK(lines[1].endsWith(QStringLiteral("On → Off")));
  CHECK(lines[2].endsWith(QStringLiteral("Cursor → Dialog")));
  CHECK(history.entries().size() == 4);
  auto* changes = w.window->findChild<QPushButton*>(QStringLiteral("HomeChanges"));
  REQUIRE(changes != nullptr);
  CHECK(changes->text() == QStringLiteral("Your changes (%1)").arg(w.window->changes_count()));
  // Side by side where both columns fit; one above the other where they don't, never wider than the page.
  auto* columns = w.window->findChild<ui::settings_window::HomeColumns*>();
  REQUIRE(columns != nullptr);
  auto* scroll = w.window->findChild<QScrollArea*>();
  REQUIRE(scroll != nullptr);
  CHECK(test::wait_until([&] { return columns->side_by_side(); }, 3000));
  CHECK(scroll->widget()->width() <= scroll->viewport()->width());
  const char* shots = std::getenv("GERYON_UI_SHOTS");
  if (shots != nullptr) {
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-home.png");
  }
  w.window->resize(1000, 900);
  CHECK(test::wait_until([&] { return !columns->side_by_side(); }, 3000));
  CHECK(scroll->widget()->width() <= scroll->viewport()->width());
  if (shots != nullptr) {
    QCoreApplication::processEvents();
    w.window->grab().save(QString::fromLocal8Bit(shots) + "/settings-home-narrow.png");
  }
  w.window->resize(1300, 900);
  // A preset chosen by its card.
  cards[1]->click();
  CHECK(w.gui.store->get(ui::keys::keymap) == "ida");
  CHECK(test::wait_until([&] { return cards[1]->isChecked() && !cards[0]->isChecked(); }, 3000));
  // A change goes to its setting.
  // The newest, the preset just chosen: the list's lines as they are now, not the ones going.
  CHECK(test::wait_until([&] { return recent->lines().size() == 3 && recent->lines().front().startsWith(QStringLiteral("Keymap")); }, 3000));
  QPushButton* first = nullptr;
  for (QPushButton* b : recent->findChildren<QPushButton*>(QStringLiteral("RecentTitle"))) {
    if (!b->isHidden() && !b->parentWidget()->isHidden()) {
      first = b;
      break;
    }
  }
  REQUIRE(first != nullptr);
  const std::string first_title = first->text().toStdString();
  INFO(first_title);
  first->click();
  CHECK(w.window->page().toStdString() == "keys.keymap");
  w.window->show_page(QStringLiteral("home"));
  // The Look card's link opens Appearance; Your changes (N), Your changes.
  for (QPushButton* more : w.window->findChildren<QPushButton*>(QStringLiteral("HomeMore"))) {
    if (more->text() == QStringLiteral("All of Appearance")) {
      more->click();
      break;
    }
  }
  CHECK(w.window->page().startsWith(QStringLiteral("appearance.")));
  w.window->show_page(QStringLiteral("home"));
  w.window->findChild<QPushButton*>(QStringLiteral("HomeChanges"))->click();
  CHECK(w.window->page() == QStringLiteral("changes"));
}

TEST_CASE("the settings window is a card as the dialogs are: rounded with its shadow round it, its own header, Close") {
  Window w;
  w.window->show();
  w.window->resize(1, 520);  // as narrow as it goes: more than the offscreen screen's 800
  const QSize had = w.window->size().boundedTo(QSize(800, 600));
  CHECK(w.window->windowFlags().testFlag(Qt::FramelessWindowHint));
  CHECK(w.window->testAttribute(Qt::WA_TranslucentBackground));
  // No title bar over its own header.
  CHECK(ui::DialogChrome::title_bar(w.window.get()) == nullptr);
  CHECK(w.window->findChild<QLabel*>(QStringLiteral("SettingsTitle"))->text() == QStringLiteral("Settings"));
  QCoreApplication::processEvents();
  const QImage face = w.window->grab().toImage();
  const qreal dpr = face.devicePixelRatio();
  const QMargins room = w.window->contentsMargins();
  const auto alpha = [&](int x, int y) { return face.pixelColor(static_cast<int>(x * dpr), static_cast<int>(y * dpr)).alpha(); };
  // Nothing in the window's corner, the card's corner cut away by its rounding, its top edge solid.
  CHECK(alpha(0, 0) == 0);
  CHECK(alpha(room.left(), room.top()) < 255);
  CHECK(alpha(w.window->width() / 2, room.top() + 1) == 255);
  // The size kept is the card's: the window comes back at the same size.
  auto* close = w.window->findChild<QToolButton*>(QStringLiteral("SettingsClose"));
  REQUIRE(close != nullptr);
  close->click();
  CHECK_FALSE(w.window->isVisible());
  ui::SettingsWindow again(*w.gui.store, w.dirs, w.gui.window->session());
  CHECK_MESSAGE(again.size() == had, again.size().width() << "x" << again.size().height());
}

TEST_CASE("Settings, Keyboard Shortcuts, Customize, AI Profiles and MCP all open one settings window, each at its page") {
  Gui gui;
  TempDir d;
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  ui::SettingsWindow::install(*gui.window, *gui.store, settings::StandardDirs{d.path() / "etc", d.path() / "user"});
  const auto open = [&] { return gui.window->findChildren<ui::SettingsWindow*>(); };
  const auto run = [&](const char* id) {
    QAction* a = gui.window->commands().action(QString::fromLatin1(id));
    REQUIRE_MESSAGE(a != nullptr, id);
    a->trigger();
    QCoreApplication::processEvents();
  };
  run("app.settings");
  REQUIRE(open().size() == 1);
  ui::SettingsWindow* first = open().front();
  CHECK(first->isVisible());
  for (const auto& [id, page] : {std::pair{"app.keymap", "keys.keymap"}, std::pair{"app.customize", "keys.toolbars"},
                                 std::pair{"ai.profiles", "ai.profiles"}, std::pair{"ai.mcp", "ai.mcp"}}) {
    run(id);
    const QList<ui::SettingsWindow*> now = open();
    CHECK_MESSAGE(now.size() == 1, id);
    CHECK_MESSAGE(now.value(0) == first, id);
    CHECK_MESSAGE(first->page() == QString::fromLatin1(page), id);
  }
  // Settings again brings the same one forward, at the page it was on.
  run("app.settings");
  CHECK(open().size() == 1);
  CHECK(first->page() == QStringLiteral("ai.mcp"));
  // Closed, it goes; the next command makes it again, still one.
  first->close();
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  CHECK(open().isEmpty());
  run("app.keymap");
  REQUIRE(open().size() == 1);
  CHECK(open().front()->page() == QStringLiteral("keys.keymap"));
}

TEST_CASE("a link to a setting opens the window at its row; rows copy their link, Your changes copies all, the palette names settings") {
  Window w;
  w.gui.window->set_settings_handler([&w] { return w.window.get(); });
  // The link, and only such a link names a setting (the AI's address links are others).
  CHECK(ui::setting_link("listing.hover.delay") == QStringLiteral("geryon://settings/listing.hover.delay"));
  CHECK(ui::linked_setting(QUrl(QStringLiteral("geryon://settings/listing.hover.delay"))) == QStringLiteral("listing.hover.delay"));
  CHECK_FALSE(ui::linked_setting(QUrl(QStringLiteral("geryon:00401000"))).has_value());
  CHECK_FALSE(ui::linked_setting(QUrl(QStringLiteral("https://settings/listing.hover.delay"))).has_value());
  // Opened anywhere in the application (a label's or a browser's link goes through here).
  w.window->show_page(QStringLiteral("general.windows"));
  CHECK(QDesktopServices::openUrl(QUrl(QStringLiteral("geryon://settings/listing.hover.delay"))));
  CHECK(w.window->page() == QStringLiteral("code_views.listing"));
#ifdef GERYON_SCRIPTING
  // A script's gy.settings.show(key) opens it as well.
  {
    w.window->show_page(QStringLiteral("general.windows"));
    ui::ScriptHost& host = w.gui.window->workspace().scripts();
    const std::filesystem::path script = w.d.path() / "show.py";
    std::ofstream(script) << "import geryon as gy\ngy.settings.show('listing.hover.delay')\n";
    const int id = host.run_script(QString::fromStdString(script.string()), QStringLiteral("Show"));
    REQUIRE(QTest::qWaitFor(
        [&] {
          const ui::ScriptRun* run = host.script_run(id);
          return run != nullptr && !run->active();
        },
        120000));
    CHECK_MESSAGE(host.script_run(id)->state == ui::ScriptRun::State::Succeeded, host.script_run(id)->error.toStdString());
    QCoreApplication::processEvents();
    CHECK(w.window->page() == QStringLiteral("code_views.listing"));
  }
#endif
  SettingRow* delay = w.window->row(QStringLiteral("listing.hover.delay"));
  REQUIRE(delay != nullptr);

  // The row's ⋯: Copy Link.
  QStringList entries;
  QTimer::singleShot(0, [&] {
    if (auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget())) {
      for (QAction* a : menu->actions()) {
        if (a->isSeparator()) continue;
        entries << a->text();
        if (a->text() == QStringLiteral("Copy Link")) a->trigger();
      }
      menu->close();
    }
  });
  auto* more = delay->findChild<QToolButton*>(QStringLiteral("SettingMore"));
  REQUIRE(more != nullptr);
  more->click();
  CHECK(entries.contains(QStringLiteral("Copy Link")));
  CHECK(QGuiApplication::clipboard()->text() == QStringLiteral("geryon://settings/listing.hover.delay"));

  // Your changes, as TOML and as commands.
  REQUIRE(w.gui.store->set("listing.hover.delay", std::int64_t{800}, settings::Scope::User));
  REQUIRE(w.gui.store->set("appearance.density", std::string("comfortable"), settings::Scope::User));
  w.window->show_changes(QStringLiteral("mine"));
  auto* as_toml = w.window->findChild<QAction*>(QStringLiteral("SettingsCopyToml"));
  auto* as_commands = w.window->findChild<QAction*>(QStringLiteral("SettingsCopyCommands"));
  REQUIRE(as_toml != nullptr);
  REQUIRE(as_commands != nullptr);
  as_toml->trigger();
  const QString toml = QGuiApplication::clipboard()->text();
  INFO(toml.toStdString());
  CHECK(toml.contains(QStringLiteral("density = \"comfortable\"")));
  CHECK(toml.contains(QStringLiteral("delay = ")));
  as_commands->trigger();
  const QString commands = QGuiApplication::clipboard()->text();
  INFO(commands.toStdString());
  CHECK(commands.contains(QStringLiteral("geryon-cli config set appearance.density comfortable\n")));
  CHECK(commands.contains(QStringLiteral("geryon-cli config set listing.hover.delay ")));

  // The palette's setting commands by title, the key at the row's end and still found by it.
  ui::SettingsWindow::add_commands(w.gui.window->commands(), *w.gui.store, w.dirs);
  QAction* toggle = w.gui.window->commands().action("settings.toggle.listing.hover.enabled");
  REQUIRE(toggle != nullptr);
  CHECK(toggle->text() == QStringLiteral("Toggle: Previews on hover"));
  QAction* set = w.gui.window->commands().action("settings.set.appearance.density.comfortable");
  REQUIRE(set != nullptr);
  CHECK(set->text() == QStringLiteral("Set: Row height → Comfortable"));
  ui::GoToPopup& finder = w.gui.window->go_to_anything();
  const auto titles = [&] {
    QStringList out;
    const QStringList rows = finder.rows();
    for (const QString& row : rows) out << row.section(QLatin1Char('\t'), 1, 1);
    return out;
  };
  finder.open(QStringLiteral(">listing.hover.enabled"));
  INFO(titles().join(QLatin1Char('|')).toStdString());
  CHECK(titles().contains(QStringLiteral("Toggle: Previews on hover")));
  finder.open(QStringLiteral(">previews on hover"));
  CHECK(titles().contains(QStringLiteral("Toggle: Previews on hover")));
  finder.hide();
}

TEST_CASE("the first start's page: picks apply as they're made, Skip puts them back, Start keeps them; once") {
  Window w;
  w.gui.window->show();
  CHECK(ui::first_run_due(w.dirs));
  const auto value = [&w](const char* key) { return w.gui.store->resolve(key)->value; };
  const settings::Value theme = value("appearance.theme");
  const settings::Value keymap = value("input.keymap");
  const settings::Value code = value("appearance.code_font.size");
  // The picks, made on the page while it's open; then Skip or Start.
  QStringList cards;
  bool ghidra_card = false;
  const auto pick_then = [&](const QString& last) {
    QTimer::singleShot(0, [&, last] {
      auto* page = qobject_cast<ui::FormDialog*>(QApplication::activeModalWidget());
      if (page == nullptr || page->objectName() != QStringLiteral("FirstRun")) return;
      cards.clear();
      for (auto* c : page->findChildren<QFrame*>(QStringLiteral("FirstRunCard"))) {
        for (auto* l : c->findChildren<QLabel*>()) {
          if (l->text().isEmpty()) continue;  // the glyph
          cards << l->text();
          break;
        }
      }
      ghidra_card = page->findChild<QFrame*>(QStringLiteral("FirstRunGhidra")) != nullptr;
      page->findChild<ui::settings_window::ThemeStrip*>()->choose(QStringLiteral("paper"));
      page->findChild<ui::settings_window::PresetCards*>()->choose(QStringLiteral("ida"));
      segment(page->findChild<QWidget*>(QStringLiteral("FirstRunTextSize")), QStringLiteral("Larger"))->click();
      segment(page->findChild<QWidget*>(QStringLiteral("FirstRunAi")), QStringLiteral("Never"))->click();
      // Applied already, before Start.
      CHECK(std::get<std::string>(w.gui.store->resolve("appearance.theme")->value) == "paper");
      CHECK_FALSE(std::get<bool>(w.gui.store->resolve("ai.enabled")->value));
      if (const char* shots = std::getenv("GERYON_UI_SHOTS"); shots != nullptr && last == QStringLiteral("Start")) {
        QCoreApplication::processEvents();
        page->grab().save(QString::fromLocal8Bit(shots) + "/settings-first-run.png");
      }
      if (last == QStringLiteral("Skip")) {
        page->findChild<QPushButton*>(QStringLiteral("FirstRunSkip"))->click();
      } else {
        page->accept_button()->click();
      }
    });
  };
  pick_then(QStringLiteral("Skip"));
  ui::FirstRunGhidra ghidra;
  ghidra.missing = true;
  ui::show_first_run(*w.gui.window, *w.gui.store, w.dirs, ghidra);
  CHECK(cards == QStringList{QStringLiteral("Look"), QStringLiteral("Keys"), QStringLiteral("Text size"), QStringLiteral("AI")});
  CHECK(ghidra_card);
  // Skipped: as it was, and not due again.
  CHECK(value("appearance.theme") == theme);
  CHECK(value("input.keymap") == keymap);
  CHECK(value("appearance.code_font.size") == code);
  CHECK(std::get<bool>(value("ai.enabled")));
  CHECK_FALSE(ui::first_run_due(w.dirs));

  pick_then(QStringLiteral("Start"));
  ui::show_first_run(*w.gui.window, *w.gui.store, w.dirs);
  CHECK_FALSE(ghidra_card);  // Ghidra found: no card
  CHECK(std::get<std::string>(value("appearance.theme")) == "paper");
  CHECK(std::get<std::string>(value("input.keymap")) == "ida");
  CHECK(std::get<double>(value("appearance.code_font.size")) == 12.0);
  CHECK(std::get<double>(value("appearance.ui_font.size")) > 0.0);
  CHECK_FALSE(std::get<bool>(value("ai.enabled")));
  // Your settings, saved.
  CHECK(std::filesystem::exists(w.dirs.user / "settings.toml"));
}

TEST_CASE("starting points: each known whole and setting the same keys; one opens as an import that replaces yours, with Undo") {
  Window w;
  w.window->show();
  // Each reads whole (no key or value this build doesn't know), and all set the same keys but
  // the keymap and the theme, so going from one to another changes what the first changed.
  std::map<QString, std::set<std::string>> keys_of;
  for (const QString& id : ui::SettingsWindow::starting_points()) {
    QFile f(QStringLiteral(":/geryon/starting-points/%1.toml").arg(id));
    REQUIRE(f.open(QIODevice::ReadOnly));
    const settings::ParsedLayer parsed = settings::parse_layer(f.readAll().toStdString(), id.toStdString(), settings::Scope::User, w.gui.store->registry(), false);
    const std::string name = id.toStdString();
    INFO(name);
    CHECK(parsed.diagnostics.empty());
    for (const auto& [key, value] : parsed.layer.values) {
      if (key != "input.keymap" && key != "appearance.theme") keys_of[id].insert(key);
    }
  }
  REQUIRE(keys_of.size() == 5);
  for (const auto& [id, keys] : keys_of) CHECK(keys == keys_of.begin()->second);

  // Like IDA over a value of yours: ticked, since a starting point replaces it.
  REQUIRE(w.gui.store->set("decompiler.display.indent", std::int64_t{8}, settings::Scope::User));
  bool indent_ticked = false;
  QString note;
  auto met = test::answer_modals({[&](QWidget* box) {
    for (auto* row : box->findChildren<QWidget*>(QStringLiteral("ImportRow"))) {
      if (row->property("settingKey").toString() != QStringLiteral("decompiler.display.indent")) continue;
      indent_ticked = row->findChild<QCheckBox*>()->isChecked();
      if (auto* l = row->findChild<QLabel*>(QStringLiteral("ImportConflict"))) note = l->text();
    }
    for (QAbstractButton* b : box->findChildren<QAbstractButton*>()) {
      if (b->text().startsWith(QStringLiteral("Apply"))) {
        b->click();
        break;
      }
    }
  }});
  w.window->start_from(QStringLiteral("ida"));
  CHECK(met->titles == QStringList{QStringLiteral("Start from Like IDA?")});
  CHECK(indent_ticked);
  CHECK(note.contains(QStringLiteral("replaces")));
  const auto value = [&w](const char* key) { return w.gui.store->resolve(key)->value; };
  CHECK(std::get<std::string>(value("input.keymap")) == "ida");
  CHECK(std::get<std::string>(value("listing.layout.preset")) == "ida");
  CHECK(std::get<std::string>(value("decompiler.display.braces.if_else")) == "next");
  CHECK(std::get<std::int64_t>(value("decompiler.display.indent")) == 2);
  CHECK(test::press_toast(w.window.get(), QStringLiteral("Undo")));
  CHECK(std::get<std::int64_t>(value("decompiler.display.indent")) == 8);

  // Home offers all five, at its foot: below both columns.
  w.window->show_page(QStringLiteral("home"));
  CHECK(w.window->findChildren<QPushButton*>(QStringLiteral("HomeStartPoint")).size() == 5);
  QWidget* card = nullptr;
  for (SettingsCard* c : w.window->findChildren<SettingsCard*>(QStringLiteral("HomeCard"))) {
    if (c->title() == QStringLiteral("Start from")) card = c;
  }
  auto* columns = w.window->findChild<ui::settings_window::HomeColumns*>();
  REQUIRE(card != nullptr);
  REQUIRE(columns != nullptr);
  CHECK(card->parentWidget() == columns->parentWidget());
  CHECK(card->y() > columns->geometry().bottom());
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) card->grab().save(QString::fromLocal8Bit(shots) + "/settings-start-from.png");
}

namespace {

/// A tab of a view with options, and nothing else.
class OptionsTab final : public ui::EditorTab {
 public:
  explicit OptionsTab(std::string_view view) : view_(view) {}
  [[nodiscard]] QString title() const override { return QStringLiteral("Options"); }
  [[nodiscard]] QString tip() const override { return {}; }
  [[nodiscard]] QJsonObject save() const override { return {}; }
  [[nodiscard]] std::string_view options_view() const override { return view_; }

 private:
  std::string_view view_;
};

}  // namespace

TEST_CASE("a view's options: its tab row's button, rows that set yours, All … Settings, choosing what shows in place and from the window") {
  TempDir config_home;
  ScopedEnv config{"XDG_CONFIG_HOME", config_home.path().string()};
  Gui gui;
  gui.window->resize(1000, 560);
  gui.window->show();
  // The button, on a tab of a view with options only.
  auto* plain = new OptionsTab({});
  gui.window->editor().add_tab(plain);
  const auto button = [&] {
    for (auto* b : gui.window->editor().findChildren<QToolButton*>(QStringLiteral("TabOptions"))) {
      if (b->parentWidget()->parentWidget() == gui.window->editor().group_of(plain)) return b;
    }
    return static_cast<QToolButton*>(nullptr);
  };
  REQUIRE(button() != nullptr);
  CHECK(button()->isHidden());
  auto* listing = new OptionsTab("listing");
  gui.window->editor().add_tab(listing);
  CHECK_FALSE(button()->isHidden());

  // Its rows: the list's settings, in order, each setting yours as it's changed.
  button()->click();
  const auto popover = [] {
    for (QWidget* top : QApplication::topLevelWidgets()) {
      if (top->objectName() == QStringLiteral("ViewOptionsPopover") && top->isVisible()) return top;
    }
    return static_cast<QWidget*>(nullptr);
  };
  REQUIRE(test::wait_until([&] { return popover() != nullptr; }, 5000));
  QWidget* pop = popover();
  const auto keys_shown = [&pop] {
    QStringList keys;
    for (auto* row : pop->findChildren<SettingRow*>()) keys << row->property("settingKey").toString();
    return keys;
  };
  const QStringList shown = keys_shown();
  CHECK(shown.size() == 10);
  CHECK(shown.value(0) == QStringLiteral("listing.layout.preset"));
  for (auto* row : pop->findChildren<SettingRow*>()) {
    if (auto* m = row->findChild<QToolButton*>(QStringLiteral("SettingMore"))) CHECK(m->isHidden());
  }
  SettingRow* colors = nullptr;
  for (auto* row : pop->findChildren<SettingRow*>()) {
    if (row->property("settingKey").toString() == QStringLiteral("listing.show_colors")) colors = row;
  }
  REQUIRE(colors != nullptr);
  const bool before = std::get<bool>(gui.store->resolve("listing.show_colors")->value);
  auto* toggle = qobject_cast<QAbstractButton*>(colors->control());
  REQUIRE(toggle != nullptr);
  toggle->click();
  const auto mine = gui.store->resolve("listing.show_colors");
  CHECK(std::get<bool>(mine->value) == !before);
  CHECK(mine->origin.scope == settings::Scope::User);
  CHECK(std::filesystem::exists(config_home.path() / "geryon" / "settings.toml"));
  auto* more = pop->findChild<QLabel*>(QStringLiteral("ViewOptionsMore"));
  REQUIRE(more != nullptr);
  CHECK(more->text().endsWith(QStringLiteral(" more")));
  CHECK(pop->findChild<QPushButton*>(QStringLiteral("ViewOptionsCommand")) != nullptr);
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) pop->grab().save(QString::fromLocal8Bit(shots) + "/view-options.png");

  // Choosing what shows, in place: one out, Done shows the rest; Reset puts Geryon's list back.
  auto* choose = pop->findChild<QPushButton*>(QStringLiteral("ViewOptionsChoose"));
  REQUIRE(choose != nullptr);
  choose->click();
  ui::settings_window::ListEditor* list = nullptr;
  REQUIRE(test::wait_until([&] { return (list = pop->findChild<ui::settings_window::ListEditor*>(QStringLiteral("ViewOptionsList"))) != nullptr; }, 5000));
  CHECK(list->entries().size() == 10);
  if (const char* shots = std::getenv("GERYON_UI_SHOTS")) pop->grab().save(QString::fromLocal8Bit(shots) + "/view-options-choose.png");
  list->remove(0);
  const auto listed = [&gui] { return std::get<settings::StringList>(gui.store->resolve("ui.view_options.listing")->value); };
  CHECK(listed().size() == 9);
  CHECK(listed().front() == "listing.field_header.show");
  auto* done = pop->findChild<QPushButton*>(QStringLiteral("ViewOptionsDone"));
  REQUIRE(done != nullptr);
  done->click();
  CHECK(test::wait_until([&] { return keys_shown().size() == 9; }, 5000));
  CHECK_FALSE(keys_shown().contains(QStringLiteral("listing.layout.preset")));
  pop->findChild<QPushButton*>(QStringLiteral("ViewOptionsChoose"))->click();
  QPushButton* reset = nullptr;
  REQUIRE(test::wait_until([&] { return (reset = pop->findChild<QPushButton*>(QStringLiteral("ViewOptionsReset"))) != nullptr; }, 5000));
  CHECK(reset->isEnabled());
  reset->click();
  CHECK(listed().size() == 10);
  CHECK_FALSE(reset->isEnabled());
  pop->close();

  // From the window: a listing setting's ⋯ has Show in Listing Options.
  settings::StandardDirs dirs{config_home.path() / "etc", config_home.path() / "geryon"};
  ui::SettingsWindow window(*gui.store, dirs, gui.window->session());
  window.show();
  window.show_key(QStringLiteral("listing.hover.delay"));
  SettingRow* delay = window.row(QStringLiteral("listing.hover.delay"));
  REQUIRE(delay != nullptr);
  bool offered = false;
  QTimer::singleShot(0, [&] {
    if (auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget())) {
      for (QAction* a : menu->actions()) {
        if (a->text() == QStringLiteral("Show in Listing Options")) {
          offered = a->isCheckable() && !a->isChecked();
          a->trigger();
        }
      }
      menu->close();
    }
  });
  delay->findChild<QToolButton*>(QStringLiteral("SettingMore"))->click();
  CHECK(offered);
  CHECK(listed().back() == "listing.hover.delay");
  // And the list itself, on Toolbars and menus, is the same list editor.
  window.show_key(QStringLiteral("ui.view_options.listing"));
  SettingRow* lists = window.row(QStringLiteral("ui.view_options.listing"));
  REQUIRE(lists != nullptr);
  CHECK(lists->findChild<ui::settings_window::ListEditor*>() != nullptr);
  CHECK(ui::view_options_of(*gui.store->registry().find("decompiler.minimap")) == ui::view_options("decompiler"));
  CHECK(ui::view_options_of(*gui.store->registry().find("graph.calls.externals")) == ui::view_options("call_graph"));
  CHECK(ui::view_options_of(*gui.store->registry().find("ai.enabled")) == nullptr);
}
