// The Assistant: the AI's home in the window, and the registry of the AI's surfaces that its
// master switch turns off and on.

#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCoreApplication>
#include <QLocale>
#include <QLineEdit>
#include <QComboBox>
#include <QDialog>
#include <QCheckBox>
#include <QElapsedTimer>
#include <QFontMetrics>
#include <QImage>
#include <QKeySequence>
#include <QLabel>
#include <QListWidget>
#include <fstream>
#include <sstream>
#include <QBoxLayout>
#include <QButtonGroup>
#include <QMenu>
#include <QFontDatabase>
#include <QClipboard>
#include <QPlainTextEdit>
#include <QPoint>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QPushButton>
#include <QTest>
#include <QTextBlock>
#include <QTextLayout>
#include <QTreeWidgetItemIterator>
#include <QToolBar>
#include <QToolButton>
#include <QTreeWidget>
#include <QWidget>

#include <DockAreaTabBar.h>
#include <DockAreaTitleBar.h>
#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>

#include <algorithm>
#include <ranges>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <set>
#include <string>
#include <vector>

#include "ai_mock.hh"
#include "ghidra_fixture.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/batch.hh"
#include "geryon/ai/client.hh"
#include "geryon/ai/transcript.hh"
#include "geryon/project/project.hh"
#include "geryon/ai/keys.hh"
#include "geryon/base/file.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/notes_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/review_tab.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/code_ai.hh"
#include "geryon/ui/review_bar.hh"
#include "geryon/ui/hover_cards.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/ai_batch_dialog.hh"
#include "geryon/ui/ai_setup_card.hh"
#include "geryon/ui/ai_trust_card.hh"
#include "geryon/ui/help_dialogs.hh"
#include "geryon/ui/hover_popup.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/run_changes.hh"
#include "geryon/ui/run_follow.hh"
#include "geryon/ui/runs_view.hh"
#include "geryon/ui/thread_list.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/answer_cards.hh"
#include "geryon/ui/answer_view.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/assistant_pill.hh"
#include "geryon/ui/chat_transcript.hh"
#include "geryon/ui/brief_tab.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/mcp_service.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/settings_window.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ui_support.hh"

using namespace geryon;
using namespace geryon::test;
using geryon::ui::AiSurfaceKind;
using geryon::ui::AiSurfaces;

namespace {

bool wait_for(const std::function<bool()>& done, int ms = 60000) {
  QElapsedTimer t;
  t.start();
  while (!done() && t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
  return done();
}

/// What looks like the AI's by its id, whether or not it registered: this test's own reading,
/// apart from the window's, so a command added without registering is found.
bool looks_like_ai(const QString& id) {
  static const QRegularExpression ai(QStringLiteral("(^|[._])ai([._]|$)"));
  return ai.match(id).hasMatch() || id.startsWith(QLatin1String("assistant."));
}

/// What stays with the AI off: the marks of AI work already in the program and what acts on
/// them, and the switch itself.
bool stays(const QString& id) {
  static const QStringList kept{QStringLiteral("ai.mark_reviewed"),         QStringLiteral("ai.mark_mine"),
                                QStringLiteral("ai.revert"),                QStringLiteral("ai.next_unreviewed"),
                                QStringLiteral("ai.previous_unreviewed"),   QStringLiteral("nav.next_range.ai_reviewed"),
                                QStringLiteral("nav.next_range.ai_unreviewed"), QStringLiteral("nav.previous_range.ai_reviewed"),
                                QStringLiteral("nav.previous_range.ai_unreviewed"), QStringLiteral("settings.toggle.ai.enabled")};
  for (const char* marks : {"settings.set.indicators.ai_", "settings.toggle.indicators.ai_", "settings.toggle.overlays.ai_reviewed.", "settings.toggle.overlays.ai_unreviewed."}) {
    if (id.startsWith(QLatin1String(marks))) return true;
  }
  return kept.contains(id);
}

/// The widgets that look like the AI's: its panels' parts ("Ai…"), the Assistant's, an "Ask AI"
/// ("…Ai"), and what carries its tone; the first start's AI card is the switch, and stays.
bool looks_like_ai(const QWidget* w) {
  const QString name = w->objectName();
  if (name.startsWith(QLatin1String("FirstRunAi"))) return false;
  return name.startsWith(QLatin1String("Ai")) || name.endsWith(QLatin1String("Ai")) || name.contains(QLatin1String("Assistant")) ||
         w->property("tone").toString() == QLatin1String("ai");
}

}  // namespace

TEST_CASE("the master switch, off: the registry finds none of the AI's surfaces showing, and nothing of the AI's escaped it" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  const settings::StandardDirs dirs{d.path() / "etc", d.path() / "user"};
  ui::SettingsWindow::install(window, *gui.store, dirs);
  ui::SettingsWindow::add_commands(window.commands(), *gui.store, dirs);
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  REQUIRE(wait_for([&] { return ai.mcp().running(); }, 10000));
  window.commands().action(QStringLiteral("app.settings"))->trigger();
  QCoreApplication::processEvents();
  const QList<ui::SettingsWindow*> opened = window.findChildren<ui::SettingsWindow*>();
  REQUIRE(opened.size() == 1);
  ui::SettingsWindow& settings_window = *opened.front();
  settings_window.show_page(QStringLiteral("ai.profiles"));
  REQUIRE(settings_window.page() == QStringLiteral("ai.profiles"));
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  REQUIRE_FALSE(window.ai_commands().assistant_dock()->isClosed());

  // On: every kind has registered, and much of it shows.
  AiSurfaces& surfaces = ai.surfaces();
  REQUIRE(surfaces.on());
  std::set<AiSurfaceKind> kinds;
  int shown = 0;
  for (const AiSurfaces::State& s : surfaces.states()) {
    kinds.insert(s.kind);
    shown += s.showing ? 1 : 0;
  }
  CHECK(kinds.contains(AiSurfaceKind::Command));
  CHECK(kinds.contains(AiSurfaceKind::Panel));
  CHECK(kinds.contains(AiSurfaceKind::Decoration));
  CHECK(kinds.contains(AiSurfaceKind::Settings));
  CHECK(kinds.contains(AiSurfaceKind::Service));
  CHECK_MESSAGE(surfaces.size() >= 50, surfaces.size());
  CHECK_MESSAGE(shown >= 40, shown);

  // Off.
  REQUIRE(gui.store->set(ai::keys::enabled.name, false, settings::Scope::User));
  REQUIRE(wait_for([&] { return !surfaces.on(); }, 5000));
  // The graphs' cards are drawn again a moment later.
  wait_for([&] { return surfaces.showing().empty(); }, 2000);
  for (const std::string& id : surfaces.showing()) FAIL_CHECK("still shows with the AI off: " << id);

  // Nothing of the AI's escaped the registry: no command that looks like the AI's shows, but for
  // what stays; and every one of the AI's category registered.
  int commands = 0;
  for (QAction* a : window.commands().actions()) {
    const QString id = ui::CommandRegistry::id_of(a);
    const bool ai_category = ui::CommandRegistry::category_of(a) == QLatin1String("AI");
    if (!looks_like_ai(id) && !ai_category) continue;
    ++commands;
    if (stays(id)) {
      CHECK_MESSAGE(a->isVisible(), "hidden with the AI off, though it stays: " << id.toStdString());
    } else {
      CHECK_FALSE_MESSAGE(a->isVisible(), "shows with the AI off: " << id.toStdString());
    }
  }
  CHECK_MESSAGE(commands >= 60, commands);
  // No widget that looks like the AI's shows, in any window.
  int widgets = 0;
  // A closed panel is a window of its own, hidden: walked too.
  for (QWidget* top : QApplication::topLevelWidgets()) {
    QList<QWidget*> all = top->findChildren<QWidget*>();
    all.prepend(top);
    for (const QWidget* w : all) {
      if (!looks_like_ai(w)) continue;
      ++widgets;
      CHECK_FALSE_MESSAGE(ui::shows(w), "shows with the AI off: " << w->objectName().toStdString() << " in " << top->objectName().toStdString());
    }
  }
  CHECK_MESSAGE(widgets >= 10, widgets);
  // The Assistant, and its commands that aren't the AI's alone, with nothing else waiting.
  ads::CDockWidget* dock = window.ai_commands().assistant_dock();
  CHECK(dock->isClosed());
  CHECK_FALSE(dock->toggleViewAction()->isVisible());
  for (const char* id : {"assistant.toggle", "assistant.review", "assistant.float"}) CHECK_FALSE(window.commands().action(QLatin1String(id))->isVisible());
  // The Settings window: from the AI's page to Home, no AI section, no AI row found by a search,
  // and on Home the switch alone.
  CHECK(settings_window.page() == QStringLiteral("home"));
  settings_window.show_page(QStringLiteral("ai.assistant"));
  CHECK(settings_window.page() == QStringLiteral("home"));
  CHECK(settings_window.row(QStringLiteral("ai.enabled")) != nullptr);
  CHECK(settings_window.row(QStringLiteral("ai.chat.profile")) == nullptr);
  for (QAbstractButton* b : settings_window.findChildren<QAbstractButton*>()) {
    CHECK_MESSAGE(b->text() != QLatin1String("AI"), "the AI's section shows");
    CHECK_MESSAGE(b->text() != QLatin1String("All of AI"), "Home links the AI's section");
    CHECK_MESSAGE(b->text() != QLatin1String("Profiles"), "Home links the AI's profiles");
  }
  settings_window.search(QStringLiteral("profile"));
  CHECK(settings_window.row(QStringLiteral("ai.chat.profile")) == nullptr);
  CHECK(settings_window.row(QStringLiteral("ai.actions.profile")) == nullptr);
  settings_window.show_key(QStringLiteral("ai.chat.profile"));
  CHECK(settings_window.page() == QStringLiteral("home"));
  CHECK_FALSE(ai.mcp().running());
  CHECK(mock.requests().empty());

  // On again: all of it is back.
  REQUIRE(gui.store->set(ai::keys::enabled.name, true, settings::Scope::User));
  REQUIRE(wait_for([&] { return surfaces.on(); }, 5000));
  REQUIRE(wait_for([&] { return ai.mcp().running(); }, 5000));
  CHECK(window.commands().action(QStringLiteral("assistant.toggle"))->isVisible());
  CHECK(window.commands().action(QStringLiteral("assistant.chat"))->isVisible());
  CHECK(window.commands().action(QStringLiteral("edit.translate_ai"))->isVisible());
  settings_window.show_page(QStringLiteral("ai.assistant"));
  CHECK(settings_window.page() == QStringLiteral("ai.assistant"));
  CHECK(settings_window.row(QStringLiteral("ai.chat.profile")) != nullptr);
  int back = 0;
  for (const AiSurfaces::State& s : surfaces.states()) back += s.showing ? 1 : 0;
  CHECK(back >= shown);
}

TEST_CASE("a command of the AI's goes with the switch whenever it's registered, one added after the window too") {
  TempDir state;
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  Gui gui;
  ui::MainWindow& window = *gui.window;
  AiSurfaces& surfaces = window.workspace().ai().surfaces();
  const std::size_t before = surfaces.size();
  QAction* late = window.commands().add(QStringLiteral("ai.late"), QStringLiteral("Late"), QStringLiteral("AI"), [] {});
  QAction* elsewhere = window.commands().add(QStringLiteral("view.late"), QStringLiteral("Not the AI's"), QStringLiteral("View"), [] {});
  CHECK(surfaces.size() == before + 1);
  CHECK(late->isVisible());
  REQUIRE(gui.store->set(ai::keys::enabled.name, false, settings::Scope::User));
  REQUIRE(wait_for([&] { return !surfaces.on(); }, 5000));
  CHECK_FALSE(late->isVisible());
  CHECK(elsewhere->isVisible());
  // Gone with its action.
  window.commands().remove(QStringLiteral("ai.late"));
  CHECK(surfaces.size() == before);
  // Started with GERYON_DISABLE_AI, a window's AI is off from the first.
  {
    const ScopedEnv held("GERYON_DISABLE_AI", std::string("1"));
    Gui off;
    CHECK_FALSE(off.window->workspace().ai().surfaces().on());
    CHECK_FALSE(off.window->commands().action(QStringLiteral("assistant.chat"))->isVisible());
    CHECK_FALSE(off.window->commands().action(QStringLiteral("assistant.toggle"))->isVisible());
  }
}

TEST_CASE("the Assistant: a sidebar at the window's right, closed at first, opened at its width by one key, floated and docked again") {
  TempDir state;
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.resize(1512, 911);
  window.show();
  REQUIRE(QTest::qWaitForWindowExposed(&window));
  ads::CDockWidget* dock = window.ai_commands().assistant_dock();
  ui::Assistant* assistant = window.ai_commands().assistant();
  REQUIRE(dock != nullptr);
  CHECK(dock->isClosed());
  CHECK(dock->windowTitle() == QStringLiteral("Assistant"));
  const auto action = [&](const char* id) {
    QAction* a = window.commands().action(QLatin1String(id));
    REQUIRE(a != nullptr);
    return a;
  };
  // One command shows it, by the same key in every keymap; Review has its own.
  QAction* toggle = action("assistant.toggle");
  CHECK(toggle->text() == QStringLiteral("Toggle Assistant"));
  CHECK(toggle->shortcuts().contains(QKeySequence(QStringLiteral("Ctrl+Alt+A"))));
  CHECK(action("assistant.review")->shortcuts().contains(QKeySequence(QStringLiteral("Ctrl+Alt+R"))));
  toggle->trigger();
  REQUIRE_FALSE(dock->isClosed());
  ads::CDockAreaWidget* area = dock->dockAreaWidget();
  REQUIRE(area != nullptr);
  // At the right of the editors, 400 pixels wide once laid out, or what it needs where the font
  // is wider: nothing in it scrolled out of sight, its header whole (each section's icon drawn).
  const int needs = assistant->minimumSizeHint().width();
  CHECK(wait_for([&] { return area->width() >= 430 && area->width() <= 480; }, 2000));  // wider than other sidebars
  CHECK(wait_for([&] { return assistant->width() >= needs; }, 2000));
  for (int s = 0; s < 4; ++s) {
    QAbstractButton* tab = assistant->section_button(static_cast<ui::Assistant::Section>(s));
    CHECK_MESSAGE(tab->width() >= tab->sizeHint().width(), tab->text().toStdString());
  }
  // In its tab's place: no tab while it's alone in its area, and its row as tall as the other
  // panels' title bars.
  CHECK_FALSE(area->titleBar()->tabBar()->isVisible());
  int compared = 0;
  for (ads::CDockAreaWidget* other : window.dock_manager()->openedDockAreas()) {
    if (other == area || other == window.dock_manager()->centralWidget()->dockAreaWidget() || !other->titleBar()->isVisible()) continue;
    CHECK(area->titleBar()->height() == other->titleBar()->height());
    ++compared;
  }
  CHECK(compared > 0);
  const auto right_of_editors = [&] {
    const ads::CDockAreaWidget* center = window.dock_manager()->centralWidget()->dockAreaWidget();
    const ads::CDockAreaWidget* now = dock->dockAreaWidget();
    return center != nullptr && now != nullptr && now->mapTo(&window, QPoint(0, 0)).x() >= center->mapTo(&window, QPoint(0, 0)).x() + center->width();
  };
  CHECK(right_of_editors());
  // At Chat, the set-up's first field its control: no model is connected here.
  CHECK(assistant->section() == ui::Assistant::Section::Chat);
  auto* endpoint = assistant->chat()->findChild<QWidget*>(QStringLiteral("AiSetupEndpoint"));
  REQUIRE(endpoint != nullptr);
  CHECK(window.focusWidget() == endpoint);
  // Each section is a command.
  action("assistant.review")->trigger();
  CHECK(assistant->section() == ui::Assistant::Section::Review);
  CHECK(assistant->review_page() == ui::Assistant::ReviewPage::Waiting);
  CHECK(assistant->focusProxy() == assistant->waiting()->tree());
  action("assistant.applied")->trigger();
  CHECK(assistant->review_page() == ui::Assistant::ReviewPage::Applied);
  action("assistant.runs")->trigger();
  CHECK(assistant->section() == ui::Assistant::Section::Runs);
  CHECK(assistant->runs_count() == 0);  // a batch's card: in its own case below
  auto* clear = window.findChild<QAbstractButton*>(QStringLiteral("AssistantClearRuns"));  // under the title bar's ···
  REQUIRE(clear != nullptr);
  CHECK_FALSE(clear->isEnabled());
  action("assistant.history")->trigger();
  CHECK(assistant->section() == ui::Assistant::Section::History);
  CHECK(assistant->focusProxy() == assistant->history_filter());
  action("assistant.chat")->trigger();
  CHECK(assistant->section() == ui::Assistant::Section::Chat);
  // Floated with one click, and docked again at the right.
  // Its bar rides in its area's title bar where there's room: found in the window.
  auto* float_button = window.findChild<QAbstractButton*>(QStringLiteral("AssistantFloat"));
  REQUIRE(float_button != nullptr);
  CHECK(float_button->isVisible());
  float_button->click();
  CHECK(dock->isInFloatingContainer());
  CHECK_FALSE(dock->isClosed());
  action("assistant.float")->trigger();
  CHECK_FALSE(dock->isInFloatingContainer());
  CHECK_FALSE(dock->isClosed());
  QCoreApplication::processEvents();
  CHECK(right_of_editors());
  // The same command hides it.
  REQUIRE(gui.store->set(ui::keys::panel_command.name, std::string("toggle"), settings::Scope::User));
  toggle->trigger();
  CHECK(dock->isClosed());
}

TEST_CASE("the old AI panels' commands, a rail that names them and a layout that had them open all lead to the Assistant") {
  TempDir state;
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  Gui gui;
  ui::MainWindow& window = *gui.window;
  window.show();
  REQUIRE(QTest::qWaitForWindowExposed(&window));
  const auto action = [&](const char* id) { return window.commands().action(QLatin1String(id)); };
  // The old ids, wherever they're named (a keymap, a script, the command line).
  REQUIRE(action("assistant.toggle") != nullptr);
  CHECK(action("ai.chat") == action("assistant.toggle"));
  CHECK(action("view.panel.ai") == action("assistant.chat"));
  CHECK(action("view.panel.review") == action("assistant.review"));
  CHECK(action("view.panel.ai_changes") == action("assistant.applied"));
  for (const char* gone : {"ai", "review", "ai_changes"}) {
    CAPTURE(gone);
    CHECK(window.dock_manager()->findDockWidget(QLatin1String(gone)) == nullptr);
    CHECK(window.panel_command(QLatin1String(gone)) == action("assistant.toggle"));
  }
  // The rail: no button for it at first; one set up with the old panels has the Assistant's, once.
  QToolBar* rail = window.rail();
  CHECK_FALSE(rail->actions().contains(action("assistant.toggle")));
  REQUIRE(gui.store->set(ui::keys::rail_tools.name, settings::StringList{"scripts", "ai", "review"}, settings::Scope::User));
  CHECK(wait_for([&] { return rail->actions().contains(action("assistant.toggle")); }, 2000));
  CHECK(std::ranges::count(rail->actions(), action("assistant.toggle")) == 1);
  CHECK(action("assistant.toggle")->property("rail_id").toString() == QStringLiteral("assistant"));
  // A layout saved before the Assistant: had it the AI panel open, the Assistant opens in its
  // place; had it none open, it stays closed.
  ads::CDockWidget* dock = window.ai_commands().assistant_dock();
  REQUIRE(dock->isClosed());
  QByteArray now = window.dock_state();
  if (!now.startsWith("<?xml")) now = qUncompress(now);
  REQUIRE(now.contains(R"(Name="assistant" Closed="1")"));
  QByteArray had_closed = now, had_open = now;
  had_closed.replace(R"(Name="assistant" Closed="1")", R"(Name="ai" Closed="1")");
  had_open.replace(R"(Name="assistant" Closed="1")", R"(Name="ai" Closed="0")");
  CHECK(ui::open_in_layout(had_open).contains(QStringLiteral("ai")));
  CHECK_FALSE(ui::open_in_layout(had_closed).contains(QStringLiteral("ai")));
  REQUIRE(window.restore_state(window.saveGeometry(), had_closed, {}));
  CHECK(dock->isClosed());
  REQUIRE(window.restore_state(window.saveGeometry(), had_open, {}));
  CHECK_FALSE(dock->isClosed());
  CHECK_FALSE(dock->isInFloatingContainer());
}

TEST_CASE("Review in the Assistant: what's rejected is kept to restore, and with the AI off a port's run shows as Review alone" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  ui::ListingView* view = tab->view();
  const program::Address entry = *view->model().find("corpus_main");
  view->go_to(entry);
  ui::AiWork& work = ai.work();
  ui::Assistant* assistant = window.ai_commands().assistant();
  ads::CDockWidget* dock = window.ai_commands().assistant_dock();
  const auto action = [&](const char* id) { return window.commands().action(QLatin1String(id)); };

  // An action asked from the window opens the Assistant at its answer; its proposals wait.
  mock.answer(nlohmann::json::array({{{"content", R"({"function": {"name": "report_size", "confidence": 0.8, "reason": "prints a report"}, "variables": [{"old": "pcVar1", "new": "size_word", "confidence": 0.85, "reason": "big or small"}]})"}}}));
  action("ai.action.name")->trigger();
  REQUIRE(wait_for([&] { return work.pending() == 2; }));
  CHECK_FALSE(dock->isClosed());
  CHECK(assistant->section() == ui::Assistant::Section::Chat);
  CHECK(static_cast<ui::FlatTab*>(assistant->section_button(ui::Assistant::Section::Review))->count() == 2);
  CHECK(static_cast<ui::FlatTab*>(assistant->review_button(ui::Assistant::ReviewPage::Waiting))->count() == 2);

  // Rejected: kept with its run, in the sidecar with the queue, until restored or cleared.
  const QString run = work.review().front().id;
  work.reject(run, {0, 1});
  CHECK(work.pending() == 0);
  REQUIRE(work.rejected().size() == 1);
  CHECK(work.rejected().front().id == run);
  CHECK(work.rejected().front().items.size() == 2);
  const std::filesystem::path queue = d.path() / (stem + ".geryon") / "ai" / "review.json";
  const nlohmann::json kept = nlohmann::json::parse(*read_text_file(queue));
  REQUIRE(kept.contains("rejected"));
  CHECK(kept["rejected"].size() == 1);
  CHECK(kept["runs"].empty());
  work.load();  // as the project's opened again
  REQUIRE(work.rejected().size() == 1);
  CHECK(work.rejected().front().items.size() == 2);
  assistant->show_section(ui::Assistant::Section::Review);
  assistant->show_review(ui::Assistant::ReviewPage::Rejected);
  QTreeWidget* tree = assistant->rejected_tree();
  REQUIRE(tree->topLevelItemCount() == 1);
  REQUIRE(tree->topLevelItem(0)->childCount() == 2);
  CHECK(tree->topLevelItem(0)->child(1)->text(3) == QStringLiteral("size_word"));
  // Restore puts the ticked back in Waiting, in its run.
  tree->topLevelItem(0)->child(1)->setCheckState(0, Qt::Checked);
  assistant->restore_checked();
  REQUIRE(work.pending() == 1);
  CHECK(work.review().front().id == run);
  CHECK(work.review().front().items.front().proposal.proposed == "size_word");
  REQUIRE(work.rejected().size() == 1);
  CHECK(work.rejected().front().items.size() == 1);
  REQUIRE(tree->topLevelItemCount() == 1);
  CHECK(tree->topLevelItem(0)->childCount() == 1);
  // A run's box ticks all of it.
  tree->topLevelItem(0)->setCheckState(0, Qt::Checked);
  CHECK(tree->topLevelItem(0)->child(0)->checkState(0) == Qt::Checked);
  // Clear Rejected empties it; what's accepted is never rejected.
  assistant->clear_rejected();
  CHECK(work.rejected().empty());
  CHECK(tree->topLevelItemCount() == 0);
  REQUIRE(work.accept(run, {0}));
  CHECK(work.rejected().empty());
  CHECK(work.pending() == 0);

  // The AI off, a port's run waiting: Review alone, asked for, so it opens; nothing of the AI's.
  REQUIRE(gui.store->set(ai::keys::enabled.name, false, settings::Scope::User));
  REQUIRE(wait_for([&] { return !ai.surfaces().on(); }, 5000));
  CHECK(dock->isClosed());
  CHECK_FALSE(action("assistant.review")->isVisible());
  changeset::ChangeSet port;
  changeset::Item rename;
  rename.op = "rename";
  rename.fields = {{"address", changeset::Value::text(entry.str())}, {"name", changeset::Value::text("corpus_main")}, {"new_name", changeset::Value::text("ported_main")}};
  port.items.push_back(rename);
  window.activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(&window));
  REQUIRE(work.review_changes(*tab->document(), port, QStringLiteral("Port from elsewhere"), QStringLiteral("Port · Match Programs")));
  REQUIRE(wait_for([&] { return !dock->isClosed(); }, 2000));
  CHECK(assistant->review_only());
  CHECK(dock->windowTitle() == QStringLiteral("Review"));
  CHECK(assistant->section() == ui::Assistant::Section::Review);
  CHECK(assistant->review_page() == ui::Assistant::ReviewPage::Waiting);
  CHECK(action("assistant.toggle")->isVisible());
  CHECK(action("assistant.review")->isVisible());
  CHECK_FALSE(action("assistant.chat")->isVisible());
  CHECK_FALSE(action("assistant.applied")->isVisible());
  for (const char* part : {"AssistantMark", "AssistantSections", "AssistantNewThread", "AssistantReviewPages"}) {
    CAPTURE(part);
    auto* w = window.findChild<QWidget*>(QLatin1String(part));
    REQUIRE(w != nullptr);
    CHECK_FALSE(ui::shows(w));
  }
  for (const std::string& id : ai.surfaces().showing()) FAIL_CHECK("shows with the AI off: " << id);
  // Decided, it goes; a port's rejection isn't kept.
  work.reject(work.review().front().id, {0});
  CHECK(work.rejected().empty());
  REQUIRE(wait_for([&] { return dock->isClosed(); }, 2000));
  CHECK_FALSE(action("assistant.review")->isVisible());
  // On again: the Assistant whole.
  REQUIRE(gui.store->set(ai::keys::enabled.name, true, settings::Scope::User));
  REQUIRE(wait_for([&] { return ai.surfaces().on(); }, 5000));
  CHECK_FALSE(assistant->review_only());
  CHECK(dock->windowTitle() == QStringLiteral("Assistant"));
  CHECK_FALSE(window.findChild<QWidget*>(QStringLiteral("AssistantSections"))->isHidden());
}

TEST_CASE("Chat with nothing asked: the program in front and prompts made from it; a click asks, and a new thread starts there again" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  tab->view()->go_to(*tab->view()->model().find("corpus_main"));
  ui::AiWork& work = ai.work();
  ui::Assistant* assistant = window.ai_commands().assistant();
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  ui::AiPanel* panel = assistant->chat();

  // What it's about, and what to try: from the program, and the function the cursor is in.
  auto* welcome = panel->findChild<QWidget*>(QStringLiteral("AiChatWelcome"));
  REQUIRE(welcome != nullptr);
  REQUIRE(wait_for([&] { return ui::shows(welcome); }));
  CHECK(welcome->findChild<QLabel*>(QStringLiteral("AiChatWelcomeTitle"))->text() == QStringLiteral("Ask about hello"));
  const QString stats = welcome->findChild<QLabel*>(QStringLiteral("AiChatWelcomeStats"))->text();
  CAPTURE(stats.toStdString());
  CHECK(QRegularExpression(QStringLiteral("^\\d+ functions( · \\d+ still unnamed)? · x86-64$")).match(stats).hasMatch());
  REQUIRE(wait_for([&] { return welcome->findChildren<QAbstractButton*>(QStringLiteral("AiChatTryPrompt")).size() >= 3; }));
  const QList<QAbstractButton*> prompts = welcome->findChildren<QAbstractButton*>(QStringLiteral("AiChatTryPrompt"));
  QStringList texts;
  for (const QAbstractButton* b : prompts) texts << b->text();
  CAPTURE(texts.join(QStringLiteral(" | ")).toStdString());
  CHECK(texts.size() <= 4);
  CHECK(texts.front() == QStringLiteral("What does this program do?"));
  CHECK(texts.contains(QStringLiteral("Explain corpus_main, where the cursor is")));
  // One from what it imports: hello reads neither the network nor files.
  CHECK(texts.back() == QStringLiteral("Which functions matter most?"));
  // Its default names: the batch form, at Name, and nothing sent.
  if (const auto naming = std::ranges::find_if(prompts, [](const QAbstractButton* b) { return b->text().startsWith(QStringLiteral("Name the")); }); naming != prompts.end()) {
    const std::size_t asked = mock.requests().size();
    (*naming)->click();
    QCoreApplication::processEvents();
    auto* batch = window.findChild<ui::AiBatchDialog*>();
    REQUIRE(batch != nullptr);
    CHECK(batch->isVisible());
    CHECK(batch->action() == QStringLiteral("name"));
    batch->reject();
    CHECK(mock.requests().size() == asked);
    CHECK(work.chat().entries.empty());
  }
  CHECK_FALSE(ui::shows(panel->findChild<QWidget*>(QStringLiteral("AiChat"))));
  // The composer names the profile, where the setting names its role ("chat").
  const auto* named = panel->findChild<QToolButton*>(QStringLiteral("AiChatProfile"));
  CAPTURE(named->text().toStdString());
  CAPTURE(named->width());
  CAPTURE(named->sizeHint().width());
  CAPTURE(panel->width());
  CHECK(named->text() == QStringLiteral("mock"));

  // A click asks it: the welcome gives way to the conversation. Its first answer comes as words,
  // so it's asked for once more: a card.
  mock.answer(nlohmann::json::array({{{"content", "It greets the world."}}, {{"content", R"({"summary": "It greets the world.", "open_questions": ["Who runs it?"]})"}}}));
  prompts.front()->click();
  REQUIRE(wait_for([&] { return work.chat().entries.size() >= 2 && !work.chat().running; }));
  CHECK(mock.requests().back()["body"].dump().find("Say what the program below does") != std::string::npos);  // its triage
  CHECK_FALSE(ui::shows(welcome));
  CHECK(ui::shows(panel->findChild<QWidget*>(QStringLiteral("AiChat"))));
  CHECK(panel->chat_text().contains(QStringLiteral("It greets the world.")));
  CHECK(panel->findChild<ui::ActionCard*>() != nullptr);
  CHECK(mock.requests().back()["body"].dump().find("Answer again with the JSON alone") != std::string::npos);

  // A turn that used a tool: one folded line, what it was asked under it; the answer's address a link.
  auto* transcript = panel->findChild<ui::ChatTranscript*>(QStringLiteral("AiChat"));
  REQUIRE(transcript != nullptr);
  const std::size_t before = work.chat().entries.size();
  mock.answer(nlohmann::json::array({{{"content", R"({"tool": "decompile", "arguments": {"function": "corpus_main"}})"}},
                                     {{"content", "It prints its greeting with `puts` and returns 0; it starts at 00101190."}}}));
  panel->prompt()->setPlainText(QStringLiteral("Explain corpus_main"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().entries.size() >= before + 3 && !work.chat().running; }));
  auto* fold = transcript->findChild<QAbstractButton*>(QStringLiteral("AiChatFold"));
  REQUIRE(fold != nullptr);
  CHECK(fold->text() == QStringLiteral("Looked at 1 thing"));
  auto* call = transcript->findChild<QWidget*>(QStringLiteral("AiChatToolCard"));
  REQUIRE(call != nullptr);
  CHECK_FALSE(call->isVisibleTo(transcript));
  fold->click();
  CHECK(call->isVisibleTo(transcript));
  CHECK(std::ranges::any_of(call->findChildren<QWidget*>(QStringLiteral("RunStepChip")), [](const QWidget* c) { return c->accessibleName() == QStringLiteral("corpus_main"); }));
  CHECK(transcript->markdown().contains(QStringLiteral("(geryon:00101190)")));
  CHECK(std::ranges::any_of(transcript->findChildren<QWidget*>(QStringLiteral("AiChatFooter")), [&](QWidget* w) { return w->isVisibleTo(transcript); }));  // the answer's foot
  // An agent turn: what it proposed is a card while it waits; its Review opens Review at the run.
  fold->click();
  panel->agent()->setChecked(true);
  const std::size_t asked = work.chat().entries.size();
  mock.answer(nlohmann::json::array({{{"content", R"({"tool": "rename_variable", "arguments": {"function": "corpus_main", "name": "pcVar1", "new_name": "size_word"}})"}},
                                     {{"content", "Named the size word after what it holds."}}}));
  panel->prompt()->setPlainText(QStringLiteral("Name pcVar1"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().entries.size() >= asked + 3 && !work.chat().running && work.pending() == 1; }));
  QCoreApplication::processEvents();
  auto* card_title = transcript->findChild<QLabel*>(QStringLiteral("AiChatProposalsTitle"));
  REQUIRE(card_title != nullptr);
  CHECK(card_title->text() == QStringLiteral("1 name proposed"));
  auto* proposed = transcript->findChild<QLabel*>(QStringLiteral("AiChatChangeProposed"));
  REQUIRE(proposed != nullptr);
  CHECK(proposed->text() == QStringLiteral("size_word"));
  // Its tick is Review's: unticked here, unticked there; ticked there, ticked here.
  const auto tick_shown = [&]() -> ui::ReviewTick* {
    QCoreApplication::processEvents();  // a rebuilt turn shows on the next pass
    ui::ReviewTick* last = nullptr;
    for (auto* t : transcript->findChildren<ui::ReviewTick*>(QStringLiteral("AiChatChangeTick"))) {
      if (t->isVisibleTo(transcript)) last = t;
    }
    return last;
  };
  const auto review_tick = [&] {
    QTreeWidget* tree = assistant->waiting()->tree();
    for (QTreeWidgetItemIterator it(tree); *it != nullptr; ++it) {
      if ((*it)->parent() != nullptr) return (*it)->checkState(0) == Qt::Checked;
    }
    return false;
  };
  ui::ReviewTick* tick = tick_shown();
  REQUIRE(tick != nullptr);
  const bool was = work.review().back().items[0].proposal.checked;
  CHECK(tick->isChecked() == was);
  CHECK(review_tick() == was);
  tick->click();
  REQUIRE(wait_for([&] { return work.review().back().items[0].proposal.checked != was; }));
  tick = tick_shown();
  REQUIRE(tick != nullptr);
  CHECK(tick->isChecked() != was);
  REQUIRE(wait_for([&] { return review_tick() != was; }));
  work.set_checked(work.review().back().id, 0, was);
  tick = tick_shown();
  REQUIRE(tick != nullptr);
  CHECK(tick->isChecked() == was);
  CHECK(transcript->widget()->width() <= transcript->viewport()->width());  // nothing past the panel's edge
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {  // for a person to look at
    wait_for([] { return false; }, 500);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-chat-card.png");
  }
  auto* review = transcript->findChild<QAbstractButton*>(QStringLiteral("AiChatReview"));
  REQUIRE(review != nullptr);
  review->click();
  CHECK(assistant->section() == ui::Assistant::Section::Review);
  CHECK(assistant->review_page() == ui::Assistant::ReviewPage::Waiting);
  assistant->show_section(ui::Assistant::Section::Chat);
  const auto card_says = [&] {
    QCoreApplication::processEvents();  // a rebuilt turn shows on the next pass
    // The newest turn's card: the last one shown (a replaced turn is hidden until it goes).
    QString last;
    for (QLabel* t : transcript->findChildren<QLabel*>(QStringLiteral("AiChatProposalsTitle"))) {
      if (t->isVisibleTo(transcript)) last = t->text();
    }
    return last;
  };
  // Decided in the card, as Review would: rejected, and the card says so, with Review again.
  work.set_checked(work.review().back().id, 0, true);
  QAbstractButton* accept = nullptr;
  REQUIRE(wait_for([&] {
    QCoreApplication::processEvents();
    accept = nullptr;
    for (QAbstractButton* b : transcript->findChildren<QAbstractButton*>(QStringLiteral("AiChatAccept"))) {
      if (b->isVisibleTo(transcript)) accept = b;
    }
    return accept != nullptr;
  }));
  CHECK(accept->text() == QStringLiteral("Accept 1"));
  QAbstractButton* reject = nullptr;
  for (QAbstractButton* b : transcript->findChildren<QAbstractButton*>(QStringLiteral("AiChatReject"))) {
    if (b->isVisibleTo(transcript)) reject = b;
  }
  REQUIRE(reject != nullptr);
  reject->click();
  REQUIRE(work.pending() == 0);
  CHECK(card_says() == QStringLiteral("1 rejected"));
  const auto shown_button = [&](const char* name) -> QAbstractButton* {
    QAbstractButton* last = nullptr;
    for (QAbstractButton* b : transcript->findChildren<QAbstractButton*>(QLatin1String(name))) {
      if (b->isVisibleTo(transcript)) last = b;
    }
    return last;
  };
  QAbstractButton* again = shown_button("AiChatAgain");
  REQUIRE(again != nullptr);
  CHECK(again->text() == QStringLiteral("Review again"));
  // Sent to Review again: the same card shows it waiting, and then counts it with the first.
  const std::size_t notes_before = work.chat().entries.size();
  again->click();
  REQUIRE(work.pending() == 1);
  CHECK(work.chat().entries.size() == notes_before);  // no card of its own
  REQUIRE(wait_for([&] { return shown_button("AiChatReject") != nullptr; }));
  work.set_checked(work.review().back().id, 0, true);
  REQUIRE(wait_for([&] { return shown_button("AiChatReject") != nullptr; }));
  shown_button("AiChatReject")->click();
  REQUIRE(work.pending() == 0);
  CHECK(wait_for([&] { return card_says() == QStringLiteral("2 rejected"); }));
  REQUIRE(shown_button("AiChatAgain") != nullptr);
  // With review off it's applied at once: "1 name applied", and Undo puts back what it replaced.
  REQUIRE(gui.store->set(ai::keys::review_enabled.name, false, settings::Scope::User));
  const std::size_t applying = work.chat().entries.size();
  mock.answer(nlohmann::json::array({{{"content", R"({"tool": "rename_variable", "arguments": {"function": "corpus_main", "name": "pcVar1", "new_name": "size_word"}})"}},
                                     {{"content", "Named it."}}}));
  panel->prompt()->setPlainText(QStringLiteral("Name pcVar1 now"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().entries.size() >= applying + 3 && !work.chat().running; }));
  CHECK(work.pending() == 0);
  CHECK(card_says() == QStringLiteral("1 name applied"));
  // Your message's bubble is as wide as its words, on one line while they fit.
  QLabel* bubble = nullptr;
  for (QLabel* l : transcript->findChildren<QLabel*>(QStringLiteral("AiChatUserText"))) {
    if (l->isVisibleTo(transcript)) bubble = l;
  }
  REQUIRE(bubble != nullptr);
  CHECK(bubble->text() == QStringLiteral("Name pcVar1 now"));
  CHECK(bubble->height() < 2 * QFontMetrics(bubble->font()).lineSpacing());
  CHECK(transcript->widget()->width() <= transcript->viewport()->width());  // nothing past the panel's edge
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {  // for a person to look at
    wait_for([] { return false; }, 500);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-chat-applied.png");
  }
  QAbstractButton* undo = shown_button("AiChatUndoRun");
  REQUIRE(undo != nullptr);
  const std::string applied_run = work.chat().kept.back().run;
  const auto standing = [&] {
    int n = 0;
    for (const auto& [at, records] : tab->document()->listing().provenance_records().all()) {
      for (const auto& [about, record] : records) n += record.ai && record.run == applied_run ? 1 : 0;
    }
    return n;
  };
  CHECK(standing() == 1);
  undo->click();
  CHECK(standing() == 0);
  CHECK(card_says() == QStringLiteral("2 rejected"));  // the first turn's: this one's card went with its changes
  CHECK(shown_button("AiChatUndoRun") == nullptr);
  REQUIRE(gui.store->set(ai::keys::review_enabled.name, true, settings::Scope::User));
  panel->agent()->setChecked(false);

  CHECK(transcript->widget()->width() <= transcript->viewport()->width());  // nothing past the panel's edge
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {  // for a person to look at
    wait_for([] { return false; }, 500);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-chat-turns.png");
  }

  // A new thread starts with nothing asked again.
  panel->new_thread();
  CHECK(work.chat().entries.empty());
  CHECK(ui::shows(welcome));
}

TEST_CASE("the pill: resting, proposals waiting, work running; a click shows the Assistant, a hover its popover; gone with the switch" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  tab->view()->go_to(*tab->view()->model().find("corpus_main"));
  ui::AiWork& work = ai.work();
  ui::Assistant* assistant = window.ai_commands().assistant();
  ads::CDockWidget* dock = window.ai_commands().assistant_dock();
  ui::AssistantPill* pill = window.assistant_pill();
  REQUIRE(pill != nullptr);

  // At rest: "Assistant", the profile local (no host said). A click shows the Assistant, another hides it.
  REQUIRE(wait_for([&] { return ui::shows(pill); }));
  CHECK(pill->look() == ui::AssistantPill::Look::Idle);
  CHECK(pill->label() == QStringLiteral("Assistant"));
  REQUIRE(dock->isClosed());
  pill->click();
  CHECK_FALSE(dock->isClosed());
  pill->click();
  CHECK(dock->isClosed());

  // Proposals waiting: counted on it.
  mock.answer(nlohmann::json::array({{{"content", R"({"function": {"name": "report_size", "confidence": 0.8, "reason": "prints a report"}, "variables": [{"old": "pcVar1", "new": "size_word", "confidence": 0.85, "reason": "big or small"}]})"}}}));
  window.commands().action(QStringLiteral("ai.action.name"))->trigger();
  REQUIRE(wait_for([&] { return work.pending() == 2 && pill->look() == ui::AssistantPill::Look::Waiting; }));
  CHECK(pill->waiting() == 2);

  // Work running: "1 running"; over, it rests again.
  ui::TaskRegistry& tasks = window.workspace().tasks();
  ui::Task batch;
  batch.kind = ui::TaskKind::AiBatch;
  batch.title = "Name on 3 functions";
  batch.state = ui::TaskState::Running;
  batch.total = 3;
  ui::TaskRegistry::Controls controls;
  controls.cancel = [] {};
  const ui::TaskRegistry::Id id = tasks.add(batch, controls);
  REQUIRE(wait_for([&] { return pill->look() == ui::AssistantPill::Look::Working; }));
  CHECK(pill->label().startsWith(QStringLiteral("1 running")));

  // Its card: the run as Runs shows it, what waits, the profile, today's usage; Review opens Review.
  pill->open_card(true);
  REQUIRE(pill->card() != nullptr);
  ui::FloatingCard* popover = pill->card();
  CHECK(popover->findChild<ui::TaskRow*>(QStringLiteral("AssistantRun")) != nullptr);
  auto* waiting = popover->findChild<QLabel*>(QStringLiteral("AssistantWaiting"));
  REQUIRE(waiting != nullptr);
  CHECK(waiting->text().contains(QStringLiteral("2 proposals")));
  CHECK(popover->findChild<QLabel*>(QStringLiteral("AssistantProfile"))->text().contains(QStringLiteral("mock")));
  auto* today = popover->findChild<QLabel*>(QStringLiteral("AssistantToday"));
  REQUIRE(today != nullptr);  // the name action's request, in the project's audit log
  CHECK(today->text().contains(QStringLiteral("request")));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {  // for a person to look at
    wait_for([] { return false; }, 500);
    popover->grab().save(QString::fromLocal8Bit(shots) + "/assistant-pill-popover.png");
    window.grab().save(QString::fromLocal8Bit(shots) + "/assistant-pill-window.png");
  }
  popover->findChild<QAbstractButton*>(QStringLiteral("AssistantReviewNow"))->click();
  CHECK_FALSE(dock->isClosed());
  CHECK(assistant->section() == ui::Assistant::Section::Review);
  CHECK(pill->card() == nullptr);
  tasks.update(id, [](ui::Task& t) { t.state = ui::TaskState::Succeeded; });
  REQUIRE(wait_for([&] { return pill->look() == ui::AssistantPill::Look::Waiting; }));

  // The switch off: gone.
  REQUIRE(gui.store->set(ai::keys::enabled.name, false, settings::Scope::User));
  REQUIRE(wait_for([&] { return !ai.surfaces().on(); }, 5000));
  CHECK_FALSE(ui::shows(pill));
}

TEST_CASE("the keys: Add to the Assistant's Chat attaches the selection or the cursor's function; next and previous stop at proposals waiting" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  ui::ListingView* view = tab->view();
  const listing::ListingModel& model = view->model();
  const program::Address entry = *model.find("corpus_main");
  view->go_to(entry);
  ui::AiPanel* panel = window.ai_commands().assistant()->chat();
  ads::CDockWidget* dock = window.ai_commands().assistant_dock();
  QAction* add = window.commands().action(QStringLiteral("assistant.add_context"));
  REQUIRE(add != nullptr);
  CHECK(add->shortcut() == QKeySequence(QStringLiteral("Ctrl+Shift+A")));
  CHECK(window.commands().action(QStringLiteral("ai.next_unreviewed"))->shortcut() == QKeySequence(QStringLiteral("Ctrl+Alt+N")));
  CHECK(window.commands().action(QStringLiteral("ai.previous_unreviewed"))->shortcut() == QKeySequence(QStringLiteral("Ctrl+Alt+Shift+N")));

  // Nothing selected: the cursor's function, its chip taken off, goes back on; the Assistant opens at Chat.
  panel->toggle_function_chip();
  REQUIRE_FALSE(panel->function_chip()->isVisibleTo(panel));
  REQUIRE(dock->isClosed());
  add->trigger();
  CHECK_FALSE(dock->isClosed());
  CHECK(window.ai_commands().assistant()->section() == ui::Assistant::Section::Chat);
  CHECK(panel->function_chip()->isVisibleTo(panel));
  // A selection: its chip, taken off, goes back on.
  program::AddressSet picked;
  program::Address last = entry;
  last.offset += 0x10;
  picked.add(entry, last);
  view->set_selection(picked);
  REQUIRE(wait_for([&] { return panel->selection_chip()->isVisibleTo(panel); }, 5000));
  panel->toggle_selection_chip();
  REQUIRE_FALSE(panel->selection_chip()->isVisibleTo(panel));
  add->trigger();
  CHECK(panel->selection_chip()->isVisibleTo(panel));
  view->set_selection({});

  // Proposals waiting in corpus_main: next from before it and previous from after it stop there.
  mock.answer(nlohmann::json::array({{{"content", R"({"function": {"name": "report_size", "confidence": 0.8, "reason": "prints a report"}, "variables": [{"old": "pcVar1", "new": "size_word", "confidence": 0.85, "reason": "big or small"}]})"}}}));
  window.commands().action(QStringLiteral("ai.action.name"))->trigger();
  REQUIRE(wait_for([&] { return ai.work().pending() == 2; }));
  std::optional<program::Address> before, after;
  for (const program::Function& f : model.functions().all()) {
    if (f.external || f.entry.space != entry.space) continue;
    if (f.entry < entry && (!before || f.entry < *before)) before = f.entry;
    if (entry < f.entry && model.function_containing(f.entry) != model.function_containing(entry) && (!after || *after < f.entry)) after = f.entry;
  }
  REQUIRE((before || after));
  const auto lands_in_corpus_main = [&] {
    const program::Function* f = model.function_containing(view->cursor_address());
    return f != nullptr && f->entry == entry;
  };
  if (before) {
    view->go_to(*before);
    window.commands().action(QStringLiteral("ai.next_unreviewed"))->trigger();
    CHECK(lands_in_corpus_main());
  }
  if (after) {
    view->go_to(*after);
    window.commands().action(QStringLiteral("ai.previous_unreviewed"))->trigger();
    CHECK(lands_in_corpus_main());
  }
}

TEST_CASE("set-up where you'd ask: with no profile, Chat's empty state lists the endpoint's models, probes it, and Use this profile makes it the chat's" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  REQUIRE(ai.profiles().profiles.empty());
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  ui::AiPanel* panel = window.ai_commands().assistant()->chat();
  auto* setup = panel->findChild<ui::AiSetupCard*>(QStringLiteral("AiSetup"));
  REQUIRE(setup != nullptr);
  REQUIRE(wait_for([&] { return ui::shows(setup); }));
  CHECK(setup->findChild<QLabel*>(QStringLiteral("AiSetupTitle"))->text() == QStringLiteral("Connect a model"));
  // Only the set-up: nothing to ask with yet.
  CHECK_FALSE(ui::shows(panel->findChild<QWidget*>(QStringLiteral("AiChatWelcomeTitle"))));
  CHECK_FALSE(ui::shows(panel->findChild<QWidget*>(QStringLiteral("AiChatTry"))));
  CHECK(panel->findChildren<QAbstractButton*>(QStringLiteral("AiChatTryPrompt")).isEmpty());
  CHECK_FALSE(ui::shows(panel->findChild<QWidget*>(QStringLiteral("AiComposer"))));
  CHECK(panel->findChild<QToolButton*>(QStringLiteral("AiChatProfile"))->text() == QStringLiteral("No profile"));
  // Whatever gives the Assistant the keyboard gives it to a box that shows.
  CHECK(window.focusWidget() == setup->endpoint());
  tab->focus_view();
  CHECK(window.focusWidget() != setup->endpoint());
  window.ai_commands().assistant()->setFocus();
  CHECK(window.focusWidget() == setup->endpoint());
  QCoreApplication::processEvents();  // laid out
  ads::CDockWidget* dock = window.ai_commands().assistant_dock();
  CHECK(setup->mapTo(dock, QPoint(setup->width(), 0)).x() <= dock->width());  // all of it in the Assistant

  // This machine's endpoint: checked as typing stops, its models listed and the first tried.
  setup->key()->setText(QStringLiteral("test-key"));
  QSignalSpy tested(setup, &ui::AiSetupCard::tested);
  QTest::keyClicks(setup->endpoint(), QString::fromStdString(mock.base_url()));
  CHECK_FALSE(ui::shows(setup->findChild<QWidget*>(QStringLiteral("AiSetupPrivate"))));
  REQUIRE(wait_for([&] { return tested.count() > 0; }, 20000));
  CHECK(setup->model()->currentText() == QStringLiteral("mock-model"));
  const QStringList checks = setup->checks();
  REQUIRE_MESSAGE(checks.size() == 5, checks.join(QStringLiteral(" | ")).toStdString());
  CHECK(checks[0].startsWith(QStringLiteral("Reachable: 1 model · ")));
  CHECK(checks[1] == QStringLiteral("Tool calls: server-side"));
  CHECK(checks[2] == QStringLiteral("JSON schema output: guided decoding"));
  CHECK(checks[3] == QStringLiteral("Context window: %1 tokens").arg(QLocale().toString(32768)));
  CHECK(checks[4] == QStringLiteral("Reasoning: not given apart"));
  CHECK(setup->findChild<QPushButton*>(QStringLiteral("AiSetupTest"))->text() == QStringLiteral("Test again"));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {  // for a person to look at
    wait_for([] { return false; }, 500);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-setup.png");
  }
  // Another host on a private network: checked when asked, and trusted from here.
  setup->endpoint()->setText(QStringLiteral("http://10.0.0.5:8000"));
  CHECK(ui::shows(setup->findChild<QWidget*>(QStringLiteral("AiSetupPrivate"))));
  CHECK(setup->checks().isEmpty());
  CHECK(setup->model()->count() == 0);
  CHECK(setup->findChild<QPushButton*>(QStringLiteral("AiSetupTest"))->text() == QStringLiteral("Test"));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-setup-private.png");
  }
  setup->findChild<QPushButton*>(QStringLiteral("AiSetupTrust"))->click();
  const settings::StringList trusted = gui.store->get(ai::keys::trusted_hosts);
  CHECK(std::ranges::find(trusted, std::string("10.0.0.5:8000")) != trusted.end());
  CHECK_FALSE(ui::shows(setup->findChild<QWidget*>(QStringLiteral("AiSetupPrivate"))));
  REQUIRE(gui.store->set(ai::keys::trusted_hosts.name, settings::StringList{}, settings::Scope::User));
  tested.clear();
  setup->endpoint()->setText(QString::fromStdString(mock.base_url()));
  REQUIRE(wait_for([&] { return tested.count() > 0 && setup->model()->count() > 0; }, 20000));

  // Use this profile: saved, named after its host, the chat's and the batches'; the key kept apart.
  REQUIRE(setup->use());
  REQUIRE(ai.profiles().profiles.size() == 1);
  const ai::Profile& made = ai.profiles().profiles.front();
  CHECK(made.name == "127.0.0.1");
  CHECK(made.base_url == mock.base_url());
  CHECK(made.model == "mock-model");
  CHECK(made.api_key == "secret:127.0.0.1");
  CHECK(ai.profiles().roles.at("chat") == "127.0.0.1");
  CHECK(ai.profiles().roles.at("batch") == "127.0.0.1");
  const auto key = ai.keys().lookup("127.0.0.1");
  REQUIRE(key);
  CHECK(*key == "test-key");
  CHECK(setup->key()->text().isEmpty());
  // Then it asks: the program's prompts, and the composer names the profile.
  CHECK_FALSE(ui::shows(setup));
  tab->focus_view();
  window.ai_commands().assistant()->setFocus();
  CHECK(window.focusWidget() == panel->prompt());
  CHECK(panel->findChild<QLabel*>(QStringLiteral("AiChatWelcomeTitle"))->text() == QStringLiteral("Ask about hello"));
  CHECK_FALSE(panel->findChildren<QAbstractButton*>(QStringLiteral("AiChatTryPrompt")).isEmpty());
  CHECK(panel->findChild<QToolButton*>(QStringLiteral("AiChatProfile"))->text() == QStringLiteral("127.0.0.1"));
}

TEST_CASE("the question before sending: a host that isn't trusted is asked about in the thread and in the batch form; Cancel sends nothing, Use instead goes to the local profile" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  // The chat's profile is another host's (nothing listens there, and nothing is sent to it); the
  // mock's is on this machine.
  const auto profile = [](std::string name, std::string base_url, std::string model) {
    ai::Profile p;
    p.name = std::move(name);
    p.base_url = std::move(base_url);
    p.model = std::move(model);
    return p;
  };
  ai::Profiles profiles;
  profiles.profiles.push_back(profile("remote", "http://10.255.255.1:9/v1", "m"));
  profiles.profiles.push_back(profile("mock", mock.base_url(), "mock-model"));
  profiles.roles["chat"] = "remote";
  profiles.roles["batch"] = "remote";
  REQUIRE(ai.save_profiles(profiles));
  // Anything that reaches the old dialog fails the test: the question is the card's.
  ai.set_confirm([](const ai::Profile&, const std::string&) {
    FAIL_CHECK("the dialog asked");
    return false;
  });
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  tab->view()->go_to(*tab->view()->model().find("corpus_main"));
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  ui::AiPanel* panel = window.ai_commands().assistant()->chat();
  ui::AiWork& work = ai.work();
  auto* card = panel->findChild<ui::AiTrustCard*>(QStringLiteral("AiTrustCard"));
  REQUIRE(card != nullptr);
  CHECK_FALSE(ui::shows(card));
  const std::size_t requests = mock.requests().size();

  // Sent: nothing goes; the card asks, the message waits in the composer.
  panel->prompt()->setPlainText(QStringLiteral("What does this program do?"));
  panel->send();
  REQUIRE(wait_for([&] { return ui::shows(card); }));
  CHECK(work.chat().asking == QStringLiteral("10.255.255.1:9"));
  CHECK(work.chat().entries.empty());
  CHECK_FALSE(work.chat().running);
  CHECK(card->findChild<QLabel*>(QStringLiteral("AiTrustTitle"))->text() == QStringLiteral("Send parts of hello to 10.255.255.1:9?"));
  CHECK(card->findChild<QLabel*>(QStringLiteral("AiTrustEndpoint"))->text() == QStringLiteral("http://10.255.255.1:9/v1"));
  CHECK(card->findChild<QPushButton*>(QStringLiteral("AiTrustAllow"))->text() == QStringLiteral("Allow for this project"));
  auto* use = card->findChild<QPushButton*>(QStringLiteral("AiTrustUseInstead"));
  CHECK(ui::shows(use));
  CHECK(use->text() == QStringLiteral("Use mock instead"));
  CHECK(card->findChild<QPushButton*>(QStringLiteral("AiTrustEverywhere"))->text() == QStringLiteral("Trust 10.255.255.1:9 in every project"));
  CHECK(panel->prompt()->toPlainText() == QStringLiteral("What does this program do?"));
  CHECK(panel->prompt()->isReadOnly());
  ui::AssistantPill* pill = window.assistant_pill();
  REQUIRE(wait_for([&] { return pill->look() == ui::AssistantPill::Look::NeedsYou; }));
  CHECK(pill->label() == QStringLiteral("Asks before sending"));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-trust.png");
  }
  // Sending again while it asks changes nothing, nor does a prompt.
  panel->send();
  CHECK(work.chat().entries.empty());
  const QList<QAbstractButton*> tries = panel->findChildren<QAbstractButton*>(QStringLiteral("AiChatTryPrompt"));
  REQUIRE_FALSE(tries.isEmpty());
  tries.back()->click();
  CHECK(panel->prompt()->toPlainText() == QStringLiteral("What does this program do?"));
  CHECK(work.chat().entries.empty());

  // Cancel: nothing sent, the message back to edit.
  card->findChild<QPushButton*>(QStringLiteral("AiTrustCancel"))->click();
  QCoreApplication::processEvents();
  CHECK_FALSE(ui::shows(card));
  CHECK(work.chat().asking.isEmpty());
  CHECK_FALSE(panel->prompt()->isReadOnly());
  CHECK(panel->prompt()->toPlainText() == QStringLiteral("What does this program do?"));
  CHECK(work.chat().entries.empty());
  REQUIRE(wait_for([&] { return pill->look() != ui::AssistantPill::Look::NeedsYou; }));

  // Another profile picked while it asks: the question was about the one before.
  panel->send();
  REQUIRE(wait_for([&] { return ui::shows(card); }));
  work.set_chat_profile(QStringLiteral("mock"));
  QCoreApplication::processEvents();
  CHECK_FALSE(ui::shows(card));
  CHECK(work.chat().asking.isEmpty());
  work.set_chat_profile(QStringLiteral("remote"));

  // Use mock instead: the thread's profile is the mock's, and the message goes there.
  panel->send();
  REQUIRE(wait_for([&] { return ui::shows(card); }));
  mock.answer(nlohmann::json::array({{{"content", "It greets the world."}}}));
  use->click();
  REQUIRE(wait_for([&] { return work.chat().entries.size() >= 2 && !work.chat().running; }));
  CHECK(work.chat_profile() == QStringLiteral("mock"));
  CHECK(mock.requests().size() > requests);
  CHECK(mock.requests().back()["body"].dump().find("What does this program do?") != std::string::npos);
  CHECK(panel->chat_text().contains(QStringLiteral("It greets the world.")));
  CHECK(panel->prompt()->toPlainText().isEmpty());
  CHECK_FALSE(ui::shows(card));

  // A batch asks in its form, before Run; Use mock instead runs it on the mock.
  {
    ui::AiBatchDialog dialog(work, window);
    auto* asked = dialog.findChild<ui::AiTrustCard*>(QStringLiteral("AiTrustCard"));
    REQUIRE(asked != nullptr);
    CHECK_FALSE(asked->isHidden());
    CHECK(asked->findChild<QLabel*>(QStringLiteral("AiTrustBody"))->text().contains(QStringLiteral("Running the batch will send")));
    dialog.set_action(QStringLiteral("explain"));
    dialog.choose_named(QStringLiteral("corpus_main"));
    dialog.go_to_step(3);
    auto* run = dialog.findChild<QPushButton*>(QStringLiteral("AiBatchRun"));
    REQUIRE(run != nullptr);
    CHECK_FALSE(run->isEnabled());
    CHECK(dialog.start().isEmpty());  // nothing runs while it asks
    CHECK(dialog.said() == QStringLiteral("Answer the question about 10.255.255.1:9 first."));
    asked->findChild<QPushButton*>(QStringLiteral("AiTrustUseInstead"))->click();
    CHECK(asked->isHidden());
    CHECK(run->isEnabled());
    REQUIRE(dialog.chosen().size() == 1);
    mock.answer(nlohmann::json::array({{{"content", "It greets."}}}));
    const QString id = dialog.start();
    REQUIRE_FALSE(id.isEmpty());
    CHECK(work.batch(id)->profile == "mock");
    REQUIRE(wait_for([&] { return work.batch(id)->state == ai::BatchState::State::Done; }));
  }
  // Cancel on its card closes the form.
  {
    ui::AiBatchDialog dialog(work, window);
    bool closed = false;
    QObject::connect(&dialog, &QDialog::rejected, [&] { closed = true; });
    dialog.findChild<ui::AiTrustCard*>(QStringLiteral("AiTrustCard"))->findChild<QPushButton*>(QStringLiteral("AiTrustCancel"))->click();
    CHECK(closed);
  }

  // Allow and Trust, on a card of their own: what each keeps, and no question after.
  ui::AiTrustCard ask(ai);
  CHECK_FALSE(ask.ask(QStringLiteral("mock"), QStringLiteral("hello")));  // this machine's: never asks
  REQUIRE(ask.ask(QStringLiteral("remote"), QStringLiteral("hello")));
  ask.findChild<QPushButton*>(QStringLiteral("AiTrustAllow"))->click();
  CHECK(ai.service()->consent().given("10.255.255.1:9"));
  CHECK_FALSE(ask.ask(QStringLiteral("remote"), QStringLiteral("hello")));
  CHECK(ai.workspace_store().get(ai::keys::trusted_hosts).empty());  // this project only
  ai::Profiles more = ai.profiles();
  more.profiles.push_back(profile("lab", "http://10.255.255.2:9/v1", "m"));
  REQUIRE(ai.save_profiles(more));
  REQUIRE(ask.ask(QStringLiteral("lab"), {}));
  CHECK(ask.findChild<QLabel*>(QStringLiteral("AiTrustTitle"))->text() == QStringLiteral("Send parts of this project to 10.255.255.2:9?"));
  ask.findChild<QPushButton*>(QStringLiteral("AiTrustEverywhere"))->click();
  const settings::StringList trusted = ai.workspace_store().get(ai::keys::trusted_hosts);
  CHECK(std::ranges::find(trusted, std::string("10.255.255.2:9")) != trusted.end());
  CHECK_FALSE(ask.ask(QStringLiteral("lab"), {}));
  // The project's answer is kept with it: a service made anew reads it back.
  REQUIRE(ai.save_profiles(more));
  CHECK_FALSE(ask.ask(QStringLiteral("remote"), {}));
}

TEST_CASE("Runs: a batch is a card with a cell a function; paused and resumed; finished under Today; a cell says what it came to; the failed one retried" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  profiles.roles["batch"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  window.commands().action(QStringLiteral("assistant.runs"))->trigger();
  ui::Assistant* assistant = window.ai_commands().assistant();
  ui::RunsView* runs = assistant->runs_view();
  ui::AiWork& work = ai.work();
  CHECK(runs->count() == 0);
  const std::vector<std::string> mains = ai::pick_functions(tab->document()->listing(), ai::FunctionSet::Named, "main");
  REQUIRE(mains.size() == 2);

  // One at a time, slowly: the first fails, the second is answered.
  mock.configure({{"delay", 0.3}});
  mock.fail({400});
  mock.answer(nlohmann::json::array({{{"content", "It greets the world."}}}));
  ui::AiWork::BatchOptions options;
  options.concurrency = 1;
  const auto started = work.start_batch(tab->document(), QStringLiteral("explain"), mains, options);
  REQUIRE(started);
  REQUIRE(wait_for([&] { return runs->count() == 1; }));
  ui::BatchCard* card = runs->card(*started);
  REQUIRE(card != nullptr);
  CHECK(card->property("running").toBool());
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunTitle"))->text() == QStringLiteral("Batch · Explain 2 functions"));
  CHECK(card->grid()->cells().size() == 2);
  CHECK(assistant->runs_count() == 1);
  auto* runs_tab = static_cast<ui::FlatTab*>(assistant->section_button(ui::Assistant::Section::Runs));
  CHECK(runs_tab->count() == 1);  // what's running
  REQUIRE(wait_for([&] { return work.batch_running(*started) == 1; }));
  card->refresh();
  CHECK(card->grid()->cells()[0].state == ui::CellState::InFlight);
  CHECK(card->grid()->cells()[1].state == ui::CellState::Waiting);
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunSpeed"))->text().startsWith(QStringLiteral("1 at once")));
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunResult"))->text() == QStringLiteral("0 answers so far, kept as one report when it ends"));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    QCoreApplication::processEvents();
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-runs.png");
  }

  // Paused: what's under way finishes, nothing more starts; resumed, it goes on.
  auto* pause = card->findChild<QPushButton*>(QStringLiteral("RunPause"));
  REQUIRE(pause != nullptr);
  CHECK(pause->text() == QStringLiteral("Pause"));
  pause->click();
  CHECK(work.batch(*started)->state == ai::BatchState::State::Paused);
  CHECK(card->findChild<ui::Chip*>(QStringLiteral("RunState"))->text() == QStringLiteral("paused"));
  CHECK(pause->text() == QStringLiteral("Resume"));
  REQUIRE(wait_for([&] { return work.batch_running(*started) == 0 && work.batch(*started)->done.size() == 1; }));
  card->refresh();
  CHECK(card->grid()->cells()[0].state == ui::CellState::Failed);
  CHECK(card->grid()->cells()[1].state == ui::CellState::Waiting);
  pause->click();
  CHECK(work.batch(*started)->state == ai::BatchState::State::Running);
  REQUIRE(wait_for([&] { return work.batch(*started)->state == ai::BatchState::State::Done; }));
  QCoreApplication::processEvents();

  // Finished: under Today, what it came to in a line.
  CHECK_FALSE(card->property("running").toBool());
  CHECK(card->findChild<ui::Chip*>(QStringLiteral("RunState"))->text() == QStringLiteral("done"));
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunLine"))->text() == QStringLiteral("1 answer, kept as one report · 1 failed"));
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunMeta"))->text().contains(QStringLiteral("tokens")));
  CHECK_FALSE(card->grid()->isVisibleTo(card));
  CHECK(runs->finished_count() == 1);
  CHECK(runs_tab->count() == 0);
  QStringList days;
  for (QLabel* day : runs->findChildren<QLabel*>(QStringLiteral("AssistantRunsDay"))) {
    if (day->isVisibleTo(runs)) days << day->text();
  }
  CHECK(days == QStringList{QStringLiteral("Today")});
  // Raw Events: a row a function, what it came to.
  card->findChild<QPushButton*>(QStringLiteral("RunRaw"))->click();
  auto* raw = window.findChild<ui::TableDialog*>(QStringLiteral("RunRawEvents"));
  REQUIRE(raw != nullptr);
  CHECK(raw->shown_rows() == 2);
  QStringList states;
  for (int r = 0; r < 2; ++r) states << raw->view()->model()->index(r, 2).data().toString();
  CHECK(states == QStringList{QStringLiteral("failed"), QStringLiteral("done")});
  CHECK(raw->view()->model()->index(1, 4).data().toString().contains(QStringLiteral("It greets the world.")));
  raw->close();
  QCoreApplication::processEvents();
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    QCoreApplication::processEvents();
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-runs-done.png");
  }

  // A cell says what its function came to: the answer, or why it failed.
  card->open_cell(1);
  auto* pop = card->findChild<QWidget*>(QStringLiteral("RunCellPopover"));
  REQUIRE(pop != nullptr);
  CHECK(pop->findChild<QLabel*>(QStringLiteral("RunCellText"))->text().contains(QStringLiteral("It greets the world.")));
  pop->close();
  QCoreApplication::processEvents();
  card->open_cell(0);
  pop = card->findChild<QWidget*>(QStringLiteral("RunCellPopover"));
  REQUIRE(pop != nullptr);
  CHECK(pop->findChild<QLabel*>(QStringLiteral("RunCellText"))->text().contains(QStringLiteral("400")));
  // Go to the function: the listing at it.
  pop->findChild<QPushButton*>(QStringLiteral("RunCellGo"))->click();
  CHECK(tab->view()->cursor_address().str() == mains[0]);

  // The failed one retried: a batch of its own, on top.
  auto* retry = card->findChild<QPushButton*>(QStringLiteral("RunRetry"));
  REQUIRE(retry != nullptr);
  CHECK(retry->text() == QStringLiteral("Retry the failed one"));
  mock.configure({{"delay", 0.0}});
  mock.answer(nlohmann::json::array({{{"content", "It starts."}}}));
  retry->click();
  REQUIRE(wait_for([&] { return runs->count() == 2; }));
  const ai::BatchState& again = work.batches().front();
  CHECK(again.functions == std::vector<std::string>{mains[0]});
  REQUIRE(wait_for([&] { return work.batches().front().state == ai::BatchState::State::Done; }));
  QCoreApplication::processEvents();
  CHECK(runs->finished_count() == 2);

  // Clear Finished Runs: the list is empty, for this session.
  auto* clear = window.findChild<QAbstractButton*>(QStringLiteral("AssistantClearRuns"));
  REQUIRE(clear != nullptr);
  CHECK(clear->isEnabled());
  clear->click();
  CHECK(runs->count() == 0);
  CHECK_FALSE(clear->isEnabled());
}

TEST_CASE("Pause All AI Work: batches pause and requests wait, the chat's saying so; resumed, they go on" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  profiles.roles["batch"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  ui::Assistant* assistant = window.ai_commands().assistant();
  ui::RunsView* runs = assistant->runs_view();
  ui::AiWork& work = ai.work();
  ui::AssistantPill* pill = window.assistant_pill();
  QAction* pause_all = window.commands().action(QStringLiteral("assistant.pause_all"));
  REQUIRE(pause_all != nullptr);
  CHECK(pause_all->isCheckable());
  CHECK_FALSE(pause_all->isChecked());
  const std::vector<std::string> mains = ai::pick_functions(tab->document()->listing(), ai::FunctionSet::Named, "main");
  REQUIRE(mains.size() == 2);
  mock.configure({{"delay", 0.05}});

  // Switched on in the pill's card: the pill, the command and Runs say so.
  pill->open_card(true);
  REQUIRE(pill->card() != nullptr);
  auto* toggle = pill->card()->findChild<ui::Switch*>(QStringLiteral("AssistantPauseAll"));
  REQUIRE(toggle != nullptr);
  CHECK_FALSE(toggle->isChecked());
  toggle->click();
  CHECK(work.all_paused());
  CHECK(ai::requests_held());
  CHECK(pause_all->isChecked());
  if (pill->card() != nullptr) pill->card()->dismiss();
  REQUIRE(wait_for([&] { return pill->look() == ui::AssistantPill::Look::Paused; }));
  CHECK(pill->label() == QStringLiteral("Paused"));
  window.commands().action(QStringLiteral("assistant.runs"))->trigger();
  auto* banner = runs->findChild<QFrame*>(QStringLiteral("RunsPaused"));
  REQUIRE(banner != nullptr);
  CHECK(banner->isVisibleTo(runs));
  CHECK(runs->isVisibleTo(assistant));  // not "Nothing running": it says why

  // A batch started meanwhile waits paused, resumed with the rest (it has no Resume of its own); nothing is asked.
  ui::AiWork::BatchOptions options;
  options.concurrency = 1;
  const auto started = work.start_batch(tab->document(), QStringLiteral("explain"), mains, options);
  REQUIRE(started);
  REQUIRE(work.batch(*started) != nullptr);
  CHECK(work.batch(*started)->state == ai::BatchState::State::Paused);
  REQUIRE(wait_for([&] { return runs->card(*started) != nullptr; }));
  auto* resume_one = runs->card(*started)->findChild<QPushButton*>(QStringLiteral("RunPause"));
  REQUIRE(resume_one != nullptr);
  CHECK_FALSE(resume_one->isVisibleTo(runs->card(*started)));

  // The chat's message waits too, its thread saying so.
  ui::AiPanel* panel = assistant->chat();
  panel->prompt()->setPlainText(QStringLiteral("What does this program do?"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().running; }));
  CHECK(std::ranges::any_of(work.chat().entries, [](const ui::AiChatEntry& e) {
    return e.kind == ui::AiChatEntry::Kind::Note && e.text.contains(QStringLiteral("paused"));
  }));
  QTest::qWait(500);
  CHECK(mock.requests().empty());
  CHECK(work.chat().running);
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    QCoreApplication::processEvents();
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-runs-paused.png");
  }

  // Resumed from Runs: the batch goes on, the message is sent and answered.
  banner->findChild<QPushButton*>(QStringLiteral("RunsResumeAll"))->click();
  CHECK_FALSE(work.all_paused());
  CHECK_FALSE(ai::requests_held());
  CHECK_FALSE(pause_all->isChecked());
  CHECK_FALSE(banner->isVisibleTo(runs));
  REQUIRE(wait_for([&] { return work.batch(*started)->state == ai::BatchState::State::Done && !work.chat().running; }));
  CHECK(work.batch(*started)->done.size() == 2);
  CHECK(std::ranges::none_of(work.batch(*started)->done, [](const auto& one) { return one.second.failed; }));
  CHECK(work.chat().entries.back().kind == ui::AiChatEntry::Kind::Assistant);
  CHECK(mock.requests().size() == 3);
  REQUIRE(wait_for([&] { return pill->look() != ui::AssistantPill::Look::Paused; }));

  // The command switches it too, and back.
  pause_all->trigger();
  CHECK(work.all_paused());
  CHECK(pause_all->isChecked());
  pause_all->trigger();
  CHECK_FALSE(work.all_paused());
  CHECK_FALSE(ai::requests_held());
}

TEST_CASE("Actions open threads: Explain's answer is a thread of its own; a follow-up carries it; History names it; Stop stops it" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  tab->view()->go_to(*tab->view()->model().find("corpus_main"));
  ui::Assistant* assistant = window.ai_commands().assistant();
  ui::AiPanel* panel = assistant->chat();
  ui::AiWork& work = ai.work();
  auto* transcript = panel->findChild<ui::ChatTranscript*>(QStringLiteral("AiChat"));
  REQUIRE(transcript != nullptr);

  // A conversation first: the action's thread doesn't take its place, it goes behind.
  mock.answer(nlohmann::json::array({{{"content", "Hello."}}}));
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  panel->prompt()->setPlainText(QStringLiteral("Hi"));
  panel->send();
  REQUIRE(wait_for([&] { return !work.chat().entries.empty() && !work.chat().running; }));
  const QString talk = work.chat().id;

  // Explain: a thread of its own in front, named for it; what was asked, the answer as it came.
  mock.configure({{"delay", 0.02}, {"chunk", 4}});
  mock.answer(nlohmann::json::array({{{"content", "It greets the world, then returns 0."}}}));
  window.commands().action(QStringLiteral("ai.action.explain"))->trigger();
  REQUIRE(wait_for([&] { return !work.answers().empty() && work.answers().back().state == ui::AiAnswer::State::Done; }));
  QCoreApplication::processEvents();
  CHECK(assistant->section() == ui::Assistant::Section::Chat);
  const QString explained = work.chat().id;
  CHECK(explained != talk);
  CHECK(work.chat().title == QStringLiteral("Explain · corpus_main"));
  CHECK(panel->shown() == work.answers().back().id);
  CHECK(panel->text() == QStringLiteral("It greets the world, then returns 0."));
  CHECK(transcript->markdown().contains(QStringLiteral("It greets the world")));
  CHECK(panel->findChild<QPushButton*>(QStringLiteral("AiKeep"))->isVisibleTo(panel));
  CHECK_FALSE(work.chat().running);
  // What ran, after the assistant's name.
  const auto ran = panel->findChildren<QLabel*>(QStringLiteral("AiChatWho"));
  CHECK(std::ranges::count_if(ran, [&](const QLabel* l) { return l->isVisibleTo(panel) && l->text() == QStringLiteral("· Explain · mock"); }) == 1);

  // A follow-up: the chat's system prompt, the action's exchange, then the question.
  const std::size_t before = mock.requests().size();
  mock.answer(nlohmann::json::array({{{"content", "Because it's main."}}}));
  panel->prompt()->setPlainText(QStringLiteral("Why does it return 0?"));
  panel->send();
  REQUIRE(wait_for([&] { return mock.requests().size() == before + 1 && !work.chat().running; }));
  const nlohmann::json messages = mock.requests().back()["body"]["messages"];
  REQUIRE(messages.size() == 4);
  CHECK(messages[0]["role"] == "system");
  CHECK(messages[1]["role"] == "user");
  CHECK(messages[1]["content"].get<std::string>().find("corpus_main") != std::string::npos);  // the action's prompt
  CHECK(messages[2]["content"] == "It greets the world, then returns 0.");
  CHECK(messages[3]["content"].get<std::string>().ends_with("Why does it return 0?"));
  CHECK(work.chat().entries.back().text == QStringLiteral("Because it's main."));

  // Keep: proposed as the plate comment, its card in the thread while it waits; Keep goes.
  const std::size_t waiting = work.review().size();
  panel->findChild<QPushButton*>(QStringLiteral("AiKeep"))->click();
  REQUIRE(work.review().size() == waiting + 1);
  CHECK(work.review().back().items.size() == 1);
  CHECK(work.chat().entries.back().kind == ui::AiChatEntry::Kind::Note);
  CHECK(work.chat().entries.back().changes == work.review().back().id);
  // (A rebuilt turn's old widgets wait, hidden, to be deleted: what's shown is what counts.)
  const auto shown = [&](const char* name) {
    const QList<QPushButton*> all = panel->findChildren<QPushButton*>(QString::fromLatin1(name));
    return std::ranges::count_if(all, [&](QPushButton* b) { return b->isVisibleTo(panel); });
  };
  CHECK(wait_for([&] { return shown("AiChatReview") == 1; }));  // shown on the next pass, as a new child is
  CHECK(shown("AiKeep") == 0);

  // History names it by its title, beside the conversation it went in front of.
  const std::vector<ai::ChatSummary> listed = work.threads();
  REQUIRE(listed.size() == 2);
  CHECK(listed[0].title == "Explain · corpus_main");
  CHECK(listed[1].chat == talk.toStdString());

  // Another, slowly, stopped from its thread: it says so.
  mock.configure({{"delay", 0.3}, {"chunk", 1}});
  mock.answer(nlohmann::json::array({{{"content", "A long answer that takes its time."}}}));
  window.commands().action(QStringLiteral("ai.action.explain"))->trigger();
  REQUIRE(wait_for([&] { return work.chat().running && work.chat().id != explained; }));
  panel->findChild<QToolButton*>(QStringLiteral("AiChatSend"))->click();  // Stop, while it answers
  REQUIRE(wait_for([&] { return !work.chat().running; }));
  CHECK(work.answers().back().state == ui::AiAnswer::State::Stopped);
  REQUIRE_FALSE(work.chat().entries.empty());
  CHECK(work.chat().entries.back().kind == ui::AiChatEntry::Kind::Note);
  CHECK(work.chat().entries.back().text == QStringLiteral("Stopped."));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    REQUIRE(work.open_chat(explained));
    QCoreApplication::processEvents();
    wait_for([] { return false; }, 300);
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-action-thread.png");
  }
}

TEST_CASE("History: pinned first, then those about the function in front, then by day; Rename, Pin and Delete" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  tab->view()->go_to(*tab->view()->model().find("corpus_main"));
  ui::Assistant* assistant = window.ai_commands().assistant();
  ui::AiPanel* panel = assistant->chat();
  ui::AiWork& work = ai.work();
  const std::filesystem::path sidecar = window.workspace().session().project()->locator().sidecar();

  // Two threads: one with the function's chip, one without.
  mock.answer(nlohmann::json::array({{{"content", "One."}}}));
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  panel->prompt()->setPlainText(QStringLiteral("First"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().entries.size() == 2 && !work.chat().running; }));
  const QString first = work.chat().id;
  CHECK(work.chat().entries[0].function == QStringLiteral("corpus_main"));
  panel->new_thread();
  panel->toggle_function_chip();
  CHECK(panel->function_chip()->isHidden());
  mock.answer(nlohmann::json::array({{{"content", "Two."}}}));
  panel->prompt()->setPlainText(QStringLiteral("Second"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().entries.size() == 2 && !work.chat().running; }));
  const QString second = work.chat().id;
  CHECK(work.chat().entries[0].function.isEmpty());

  // About the function in front first, then by day.
  window.commands().action(QStringLiteral("assistant.history"))->trigger();
  REQUIRE(assistant->section() == ui::Assistant::Section::History);
  CHECK(assistant->history_rows() == QStringList{QStringLiteral("About corpus_main"), QStringLiteral("First"), QStringLiteral("Today"), QStringLiteral("Second")});
  // Searched, a function's name finds its threads.
  assistant->history_filter()->setText(QStringLiteral("corpus_m"));
  CHECK(assistant->history_count() == 1);
  assistant->history_filter()->clear();

  // Pinned from its menu: first, kept so, its time as it was.
  const auto time_of = [&](const QString& id) {
    for (const ai::ChatSummary& c : work.threads()) {
      if (c.chat == id.toStdString()) return c.time;
    }
    return std::string();
  };
  const std::string was = time_of(second);
  ui::ItemMenu menu;
  assistant->fill_history_menu(menu, 1);
  auto* pin = menu.findChild<QAction*>(QStringLiteral("AssistantPinThread"));
  REQUIRE(pin != nullptr);
  CHECK(pin->text() == QStringLiteral("Pin"));
  CHECK(menu.findChild<QAction*>(QStringLiteral("AssistantRenameThread")) != nullptr);
  CHECK(menu.findChild<QAction*>(QStringLiteral("AssistantDeleteThread")) != nullptr);
  pin->trigger();
  CHECK(assistant->history_rows() == QStringList{QStringLiteral("Pinned"), QStringLiteral("Second"), QStringLiteral("About corpus_main"), QStringLiteral("First")});
  REQUIRE(ai::read_chat(sidecar, second.toStdString()));
  CHECK(ai::read_chat(sidecar, second.toStdString())->pinned);
  CHECK(time_of(second) == was);
  ui::ItemMenu again;
  assistant->fill_history_menu(again, 0);
  CHECK(again.findChild<QAction*>(QStringLiteral("AssistantPinThread"))->text() == QStringLiteral("Unpin"));

  // Renamed: History and the kept thread say so.
  const auto renamed = test::answer_modals({test::type_in(QStringLiteral("Greeting"))});
  CHECK(assistant->rename_history(1));
  CHECK(renamed->titles == QStringList{QStringLiteral("Rename the thread?")});
  CHECK(assistant->history_rows() == QStringList{QStringLiteral("Pinned"), QStringLiteral("Second"), QStringLiteral("About corpus_main"), QStringLiteral("Greeting")});
  CHECK(ai::read_chat(sidecar, first.toStdString())->title == "Greeting");

  // Deleted, after asking (Enter keeps it): gone from History and the project; it was in front.
  const auto kept = test::answer_modals({test::press(Qt::Key_Return)});
  CHECK_FALSE(assistant->delete_history(0));
  CHECK(kept->titles.size() == 1);
  CHECK(work.threads().size() == 2);
  const auto gone = test::answer_modals({test::click(QStringLiteral("Delete thread"))});
  CHECK(assistant->delete_history(0));
  CHECK(assistant->history_rows() == QStringList{QStringLiteral("About corpus_main"), QStringLiteral("Greeting")});
  CHECK_FALSE(ai::read_chat(sidecar, second.toStdString()));
  CHECK(work.chat().entries.empty());

  // Not while it answers.
  mock.configure({{"delay", 0.3}, {"chunk", 1}});
  mock.answer(nlohmann::json::array({{{"content", "A slow answer."}}}));
  REQUIRE(work.open_chat(first));
  panel->prompt()->setPlainText(QStringLiteral("Again?"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().running; }));
  CHECK_FALSE(work.delete_thread(first));
  work.stop_thread();
  REQUIRE(wait_for([&] { return !work.chat().running; }));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    REQUIRE(work.pin_thread(first, true));
    window.commands().action(QStringLiteral("assistant.history"))->trigger();
    QCoreApplication::processEvents();
    wait_for([] { return false; }, 300);
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-history.png");
  }
}

namespace {

const char* const kRichAnswer = R"MD(## What it does

`parse_record` reads **one** length-prefixed *record* from `buf` and hangs it on [the list](geryon:00101190).

- Rejects input shorter than the 8-byte header
  - and a magic other than `"GRYN"`
- Copies `body_len` bytes

1. first
2. second

- [x] checked the bounds
- [ ] find who frees the list

> [!WARNING]
> `body_len` is taken from the packet and never compared with `len`.

Between them.

> A plain quote.

```c
body_len = *(ushort *)(buf + 6);
body = malloc((ulong)body_len);
```

| Function | Role |
|---|---|
| `main` | Reads the **config** |
| handle_client | Receives |

---

Last ~~struck~~ paragraph.
)MD";

}  // namespace

TEST_CASE("An answer's Markdown as its blocks: headings, lists and tasks, call-outs, code, tables, rules") {
  using ui::answer::Block;
  using ui::answer::Tone;
  const std::vector<Block> b = ui::answer::parse(QString::fromUtf8(kRichAnswer));
  std::vector<Block::Kind> kinds;
  for (const Block& x : b) kinds.push_back(x.kind);
  using K = Block::Kind;
  REQUIRE(kinds == std::vector<K>{K::Heading, K::Paragraph, K::Item, K::Item, K::Item, K::Item, K::Item, K::Item, K::Item, K::Quote, K::Paragraph, K::Quote, K::Code, K::Table, K::Rule,
                                  K::Paragraph});
  CHECK(b[0].level == 2);
  REQUIRE(b[0].runs.size() == 1);
  CHECK_FALSE(b[0].runs[0].strong);  // a heading's weight is the heading's
  // Inline styles, as runs.
  const std::vector<ui::answer::Run>& r = b[1].runs;
  REQUIRE(r.size() >= 7);
  CHECK(r[0].code);
  CHECK(r[0].text == QStringLiteral("parse_record"));
  CHECK(r[2].strong);
  CHECK(r[4].emphasis);
  const auto linked = std::ranges::find_if(r, [](const ui::answer::Run& x) { return !x.link.isEmpty(); });
  REQUIRE(linked != r.end());
  CHECK(linked->link == QStringLiteral("geryon:00101190"));
  CHECK(linked->text == QStringLiteral("the list"));
  // Lists: depth, numbers, tasks.
  CHECK(b[2].level == 1);
  CHECK(b[3].level == 2);
  CHECK(b[2].marker.isEmpty());
  CHECK(b[5].marker == QStringLiteral("1."));
  CHECK(b[6].marker == QStringLiteral("2."));
  CHECK(b[7].task == 1);
  CHECK(b[8].task == 0);
  CHECK(b[2].task == -1);
  // A call-out: its tone, its tag gone; the next quote is a quote of its own.
  CHECK(b[9].tone == Tone::Warning);
  CHECK(b[9].opens);
  CHECK(ui::answer::plain(b[9]) == QStringLiteral("body_len is taken from the packet and never compared with len."));
  CHECK(b[11].tone == Tone::None);
  CHECK(b[11].opens);
  CHECK(b[10].task == -1);  // Qt's reader leaves the task marker on what follows a task list
  // Code: one block of its lines.
  CHECK(b[12].language == QStringLiteral("c"));
  CHECK(ui::answer::plain(b[12]) == QStringLiteral("body_len = *(ushort *)(buf + 6);\nbody = malloc((ulong)body_len);"));
  // A table's rows of cells.
  REQUIRE(b[13].cells.size() == 3);
  REQUIRE(b[13].cells[1].size() == 2);
  REQUIRE_FALSE(b[13].cells[1][0].empty());
  CHECK(b[13].cells[1][0][0].code);
  CHECK(ui::answer::plain(b[13]) == QStringLiteral("Function\tRole\nmain\tReads the config\nhandle_client\tReceives"));
  REQUIRE(b[15].runs.size() == 3);
  CHECK(b[15].runs[1].struck);
  // Nothing at all: no blocks.
  CHECK(ui::answer::parse(QString()).empty());
}

TEST_CASE("Chips: inline code that names something, links that say their address, quoted strings of the program; never bare words or code blocks") {
  using ui::answer::Entity;
  const ui::answer::Resolve resolve = [](const QString& words, bool quoted) -> ui::answer::Named {
    if (quoted) return words == QLatin1String("GRYN") ? ui::answer::Named{Entity::String, QStringLiteral("geryon:00102008")} : ui::answer::Named{};
    if (words == QLatin1String("parse_record")) return {Entity::Function, QStringLiteral("geryon:00101326")};
    if (words == QLatin1String("session")) return {Entity::Type, QStringLiteral("geryon-type:42")};
    return {};
  };
  std::vector<ui::answer::Block> b = ui::answer::parse(QStringLiteral(
      "`parse_record` checks \"GRYN\" and \"other\" in `buf` into `session` at [00101190](geryon:00101190), [a link](geryon:00101190), "
      "parse_record bare.\n\n| A | B |\n|---|---|\n| `parse_record` | x |\n\n```c\nparse_record();\n```\n"));
  ui::answer::find_chips(b, resolve);
  REQUIRE(b.size() == 3);
  std::vector<std::pair<QString, Entity>> chips;
  for (const ui::answer::Run& r : b[0].runs) {
    if (r.entity != Entity::None) chips.emplace_back(r.text, r.entity);
  }
  CHECK(chips == std::vector<std::pair<QString, Entity>>{{QStringLiteral("parse_record"), Entity::Function},
                                                          {QStringLiteral("\"GRYN\""), Entity::String},
                                                          {QStringLiteral("session"), Entity::Type},
                                                          {QStringLiteral("00101190"), Entity::Address}});
  const auto string_chip = std::ranges::find(b[0].runs, Entity::String, &ui::answer::Run::entity);
  CHECK(string_chip->link == QStringLiteral("geryon:00102008"));
  CHECK(std::ranges::find(b[0].runs, Entity::Type, &ui::answer::Run::entity)->link == QStringLiteral("geryon-type:42"));
  // What names nothing stays as it was: `buf` code, "other" words, a link that doesn't say its address, the bare name.
  CHECK(ui::answer::plain(b[0]).contains(QStringLiteral("\"other\" in buf")));
  CHECK(std::ranges::any_of(b[0].runs, [](const ui::answer::Run& r) { return r.code && r.text == QLatin1String("buf") && r.entity == Entity::None; }));
  CHECK(std::ranges::any_of(b[0].runs, [](const ui::answer::Run& r) { return r.text == QLatin1String("a link") && r.entity == Entity::None; }));
  // A table's cells too; a code block not.
  CHECK(b[1].cells[1][0][0].entity == Entity::Function);
  CHECK(b[2].runs.front().entity == Entity::None);
}

TEST_CASE("A proposals card's rows say why, for the row the mouse is on") {
  Gui gui;
  ui::ChatTranscript transcript;
  transcript.resize(405, 600);
  ui::ChatPiece card;
  card.kind = ui::ChatPiece::Kind::Proposals;
  card.text = QStringLiteral("2 names proposed");
  card.total = 2;
  card.changes = {{QStringLiteral("Rename variable"), QStringLiteral("uVar1"), QStringLiteral("magic"), 97, QStringLiteral("run-1"), 0, true, QStringLiteral("compared with 0x4e595247")},
                  {QStringLiteral("Rename variable"), QStringLiteral("uVar2"), QStringLiteral("body_len"), 88, QStringLiteral("run-1"), 1, true, QStringLiteral("the length it copies")}};
  transcript.show_pieces({card}, QString());
  transcript.show();
  QCoreApplication::processEvents();
  auto* why = transcript.findChild<QLabel*>(QStringLiteral("AiChatChangeReason"));
  REQUIRE(why != nullptr);
  CHECK(why->text().contains(QStringLiteral("compared with 0x4e595247")));
  const QList<QWidget*> rows = transcript.findChildren<QWidget*>(QStringLiteral("AiChatChange"));
  REQUIRE(rows.size() == 2);
  QEvent enter(QEvent::Enter);
  QCoreApplication::sendEvent(rows[1], &enter);
  CHECK(why->text().contains(QStringLiteral("the length it copies")));
  CHECK(why->text().contains(QStringLiteral("body_len")));
}

TEST_CASE("A chat answer's last line \"Next: …\": its questions, out of the words") {
  const auto [words, next] = ui::answer::take_follow_ups(QStringLiteral("It reads a record.\n\nNext: Who calls it? | Name it | Look for risks | One too many\n\n"));
  CHECK(words == QStringLiteral("It reads a record."));
  CHECK(next == QStringList{QStringLiteral("Who calls it?"), QStringLiteral("Name it"), QStringLiteral("Look for risks")});
  CHECK(ui::answer::take_follow_ups(QStringLiteral("Words.\n**Next:** a | b")).second == QStringList{QStringLiteral("a"), QStringLiteral("b")});
  const auto none = ui::answer::take_follow_ups(QStringLiteral("Next steps are up to you.\n\nThat's all."));
  CHECK(none.first == QStringLiteral("Next steps are up to you.\n\nThat's all."));
  CHECK(none.second.isEmpty());
}

TEST_CASE("Citation marks as links to the lines they rest on; drawn as chips") {
  const std::map<int, QStringList> cited{{1, {QStringLiteral("0010119e")}}, {2, {QStringLiteral("001011cb"), QStringLiteral("001011d3")}}};
  CHECK(ui::answer::with_citations(QStringLiteral("Reads it [1], then [2]; [3] and [x](y) stay, [1](z) too."), cited) ==
        QStringLiteral("Reads it [1](geryon-cite:0010119e), then [2](geryon-cite:001011cb,001011d3); [3] and [x](y) stay, [1](z) too."));
  std::vector<ui::answer::Block> b = ui::answer::parse(ui::answer::with_citations(QStringLiteral("Reads it [1]."), cited));
  ui::answer::find_chips(b, [](const QString&, bool) { return ui::answer::Named{}; });
  REQUIRE(b.size() == 1);
  const auto c = std::ranges::find(b[0].runs, ui::answer::Entity::Citation, &ui::answer::Run::entity);
  REQUIRE(c != b[0].runs.end());
  CHECK(c->text == QStringLiteral("1"));
}

TEST_CASE("A code block's lines in a function's C: their numbers there, in order, spaces aside") {
  const QStringList sent{QString(), QStringLiteral("int f(int n)"), QString(), QStringLiteral("{"), QStringLiteral("  return   n;"), QStringLiteral("}")};
  CHECK(ui::answer::lines_in(QStringLiteral("int f(int n)\n{\n    return n;"), sent) == std::vector<int>{2, 4, 5});
  CHECK(ui::answer::lines_in(QStringLiteral("int f(int n)\n\n  return n;"), sent) == std::vector<int>{2, 0, 5});  // a blank line: no number
  CHECK_FALSE(ui::answer::lines_in(QStringLiteral("return n;\nint f(int n)"), sent));  // out of order
  CHECK_FALSE(ui::answer::lines_in(QStringLiteral("return x;"), sent));
  CHECK_FALSE(ui::answer::lines_in(QStringLiteral("\n  \n"), sent));
}

TEST_CASE("An answer drawn as its blocks: a widget each, set in place as it streams; links, call-outs, code with Copy") {
  Gui gui;
  QWidget host;
  host.resize(405, 900);
  auto* box = new QVBoxLayout(&host);
  auto* view = new ui::AnswerView(&host);
  view->set_code_font(QFontDatabase::systemFont(QFontDatabase::FixedFont));
  box->addWidget(view);
  box->addStretch(1);
  QStringList links;
  QObject::connect(view, &ui::AnswerView::link, view, [&](const QUrl& url) { links << url.toString(); });
  view->set_markdown(QString::fromUtf8(kRichAnswer));
  host.show();
  QCoreApplication::processEvents();
  // A widget per block; a quote's paragraphs together.
  CHECK(view->unit_widgets().size() == view->blocks().size());
  auto* title = view->findChild<QLabel*>(QStringLiteral("AnswerCalloutTitle"));
  REQUIRE(title != nullptr);
  CHECK(title->text() == QStringLiteral("Warning"));
  // Code: its lines, and Copy.
  auto* lines = view->findChild<QPlainTextEdit*>(QStringLiteral("AnswerCodeLines"));
  REQUIRE(lines != nullptr);
  CHECK(lines->toPlainText() == QStringLiteral("body_len = *(ushort *)(buf + 6);\nbody = malloc((ulong)body_len);"));
  CHECK(lines->height() >= 2 * lines->fontMetrics().lineSpacing());
  view->findChild<QAbstractButton*>(QStringLiteral("AnswerCodeCopy"))->click();
  CHECK(QApplication::clipboard()->text() == lines->toPlainText());
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 200);
    host.grab().save(QString::fromLocal8Bit(shots) + "/answer-blocks.png");
  }

  // As it streams: the blocks above the last are the same widgets; the last is set in place.
  const QString start = QStringLiteral("## Heading\n\nFirst paragraph.\n\nSecond, being wri");
  view->set_markdown(start);
  const std::vector<QWidget*> before = view->unit_widgets();
  REQUIRE(before.size() == 3);
  view->set_markdown(start + QStringLiteral("tten now."));
  CHECK(view->unit_widgets() == before);
  view->set_markdown(start + QStringLiteral("tten now.\n\n- a list item"));
  const std::vector<QWidget*> after = view->unit_widgets();
  REQUIRE(after.size() == 4);
  CHECK(std::equal(before.begin(), before.end(), after.begin()));

  // A link: a click tells where it goes.
  view->set_markdown(QStringLiteral("[here](geryon:00101190)"));
  QCoreApplication::processEvents();
  REQUIRE(view->unit_widgets().size() == 1);
  QWidget* words = view->unit_widgets().front();
  QTest::mouseClick(words, Qt::LeftButton, Qt::NoModifier, QPoint(3, words->height() / 2));
  CHECK(links == QStringList{QStringLiteral("geryon:00101190")});
}

TEST_CASE("Several at once: two Ask turns answer together; an agent turn on a program another is changing waits for it" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profile.max_concurrency = 4;
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  tab->view()->go_to(*tab->view()->model().find("corpus_main"));
  ui::Assistant* assistant = window.ai_commands().assistant();
  ui::AiPanel* panel = assistant->chat();
  ui::RunsView* runs = assistant->runs_view();
  ui::AiWork& work = ai.work();
  const auto last_said = [&](const QString& id) {
    const ui::AiChat* c = work.find_thread(id);
    return c != nullptr && !c->entries.empty() ? c->entries.back().text : QString();
  };

  // Two Ask turns, in two threads, answering together.
  mock.configure({{"delay", 0.15}, {"chunk", 1}});
  mock.answer(nlohmann::json::array({{{"content", "Answer one."}}, {{"content", "Answer two."}}}));
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  panel->prompt()->setPlainText(QStringLiteral("First"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().running; }));
  const QString one = work.chat().id;
  panel->new_thread();
  panel->prompt()->setPlainText(QStringLiteral("Second"));
  panel->send();
  REQUIRE(work.chat().running);  // not refused for the other's answering
  const QString two = work.chat().id;
  auto* busy = panel->findChild<QWidget*>(QStringLiteral("AiChatStatus"));
  REQUIRE(busy != nullptr);
  CHECK(wait_for([&] { return busy->isVisibleTo(panel); }));  // what it's doing, and Stop
  REQUIRE(wait_for([&] { return work.answering().size() == 2; }));
  REQUIRE(wait_for([&] { return work.answering().empty(); }));
  const QStringList answers{last_said(one), last_said(two)};
  CHECK(wait_for([&] { return !busy->isVisibleTo(panel); }));
  CHECK(answers.contains(QStringLiteral("Answer one.")));
  CHECK(answers.contains(QStringLiteral("Answer two.")));

  // Two agent turns on one program: the second waits, in its thread and in Runs, then goes.
  mock.configure({{"delay", 0.05}, {"chunk", 4}});
  mock.answer(nlohmann::json::array({{{"content", R"({"tool": "decompile", "arguments": {"function": "corpus_main"}})"}}, {{"content", "A done."}}, {{"content", "B done."}}}));
  panel->new_thread();
  panel->agent()->setChecked(true);
  panel->prompt()->setPlainText(QStringLiteral("look at main"));
  panel->send();
  const QString a = work.chat().id;
  panel->new_thread();
  panel->agent()->setChecked(true);
  panel->prompt()->setPlainText(QStringLiteral("look again"));
  panel->send();
  const QString b = work.chat().id;
  const std::vector<ui::AiWork::AgentTurn> going = work.agent_turns();
  REQUIRE(going.size() == 2);
  CHECK(going[0].chat == a);
  CHECK_FALSE(going[0].waiting);
  CHECK(going[1].chat == b);
  CHECK(going[1].waiting);
  CHECK(work.chat().entries.back().text.startsWith(QStringLiteral("Another agent turn is changing hello")));
  window.commands().action(QStringLiteral("assistant.runs"))->trigger();
  REQUIRE(wait_for([&] { return runs->agent_card(going[1].run) != nullptr && runs->agent_card(going[0].run) != nullptr; }));
  CHECK(runs->agent_card(going[1].run)->findChild<QLabel*>(QStringLiteral("RunSteps"))->text() == QStringLiteral("waiting"));
  CHECK(runs->agent_card() == runs->agent_card(going[0].run));  // none named: the oldest
  REQUIRE(wait_for([&] { return work.agent_turns().empty(); }));
  CHECK(last_said(a) == QStringLiteral("A done."));
  CHECK(last_said(b) == QStringLiteral("B done."));
  REQUIRE(work.run_records().size() == 2);
  CHECK(std::ranges::all_of(work.run_records(), [](const ai::RunRecord& r) { return r.ended == "answered"; }));
}

TEST_CASE("Cards for what's proposed: tags as chips, a structure as its C, comments in the C where they'll land" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  ai::Profile spare = profile;
  spare.name = "spare";
  profiles.profiles.push_back(std::move(profile));
  profiles.profiles.push_back(std::move(spare));
  profiles.roles["chat"] = "mock";
  profiles.roles["actions"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.activateWindow();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  tab->view()->go_to(*tab->view()->model().find("corpus_main"));
  ui::Assistant* assistant = window.ai_commands().assistant();
  ui::AiPanel* panel = assistant->chat();
  ui::AiWork& work = ai.work();
  (void)assistant;
  auto* transcript = panel->findChild<ui::ChatTranscript*>(QStringLiteral("AiChat"));
  REQUIRE(transcript != nullptr);
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();  // in sight, for its pictures
  const std::shared_ptr<ui::ProgramDocument> document = tab->document();
  const program::Function* f = document->listing().function_at(*document->listing().find("corpus_main"));
  REQUIRE(f != nullptr);
  const auto shown = [&]<typename W>(const char* name) {
    std::vector<W*> out;
    for (W* w : transcript->findChildren<W*>(QLatin1String(name))) {
      if (w->isVisibleTo(transcript)) out.push_back(w);
    }
    return out;
  };
  const auto settled = [&] { return !work.answers().empty() && work.answers().back().state != ui::AiAnswer::State::Running; };

  // Tags: chips, ticked as Review's; one new to the program marked +; Add N.
  mock.answer(nlohmann::json::array({{{"content", R"({"tags": [{"tag": "greeting", "confidence": 0.9, "reason": "it prints one"}], "follow_ups": []})"}}}));
  REQUIRE(work.run(document, *f, QStringLiteral("tags")));
  REQUIRE(wait_for(settled));
  REQUIRE(wait_for([&] { return !shown.operator()<QToolButton>("AiChatTagChip").empty(); }));
  const auto chips = shown.operator()<QToolButton>("AiChatTagChip");
  REQUIRE(chips.size() == 1);
  CHECK(chips[0]->text() == QStringLiteral("+ greeting"));
  CHECK(chips[0]->isChecked() == work.review().back().items.front().proposal.checked);
  chips[0]->setChecked(true);
  CHECK(wait_for([&] {
    const auto accept = shown.operator()<QAbstractButton>("AiChatAccept");
    return !accept.empty() && accept.back()->text() == QStringLiteral("Add 1");
  }));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/card-tags.png");
  }

  // A structure: its C with each field's offset, what applying it retypes, the bytes no field
  // covers.
  mock.answer(nlohmann::json::array({{{"content", R"({"name": "greeting_t", "size": 24, "fields": [{"offset": 0, "name": "text", "type": "char *"}, {"offset": 16, "name": "count", "type": "int"}], "reason": "a word and a count"})"}}}));
  REQUIRE(work.run(document, *f, QStringLiteral("struct"), QStringLiteral("pcVar1")));
  REQUIRE(wait_for(settled));
  QPlainTextEdit* code = nullptr;
  REQUIRE(wait_for([&] {
    for (QPlainTextEdit* l : shown.operator()<QPlainTextEdit>("AiChatCardCode")) {
      if (l->toPlainText().contains(QStringLiteral("greeting_t"))) code = l;
    }
    return code != nullptr;
  }));
  CHECK(code->toPlainText() == QStringLiteral("struct greeting_t {\n    /* 0x00 8 */ char *text;\n    /* 0x08 */ // 8 undefined bytes\n    /* 0x10 4 */ int count;\n};"));
  QStringList warnings;
  for (QLabel* w : shown.operator()<QLabel>("AiChatCardWarning")) warnings << w->text();
  CAPTURE(warnings.join(QStringLiteral(" | ")).toStdString());
  CHECK(warnings.contains(QStringLiteral("+0x8 to +0xf are never touched")));
  CHECK(warnings.size() == 1);  // its size isn't kept: it ends after its last field
  const auto details = shown.operator()<QLabel>("AiChatCardDetail");
  REQUIRE_FALSE(details.empty());
  CHECK(details.back()->text().startsWith(QStringLiteral("Applying it retypes pcVar1")));
  // Edit: the structure defined as proposed, its editor open; the card says what Accept does now.
  {
    const QString run = work.review().back().id;
    REQUIRE(work.review().back().items.front().proposal.kind == "Define structure");
    const auto made = work.define_first(run, 0);
    CAPTURE(made ? std::string("defined") : made.error().message);
    REQUIRE(made);
    CHECK(document->listing().types().listed_named("greeting_t") != nullptr);
    CHECK(work.review().back().items.front().proposal.before.empty());
    CHECK(wait_for([&] {
      const auto said = shown.operator()<QLabel>("AiChatCardDetail");
      return !said.empty() && said.back()->text().startsWith(QStringLiteral("Defined for editing"));
    }));
  }
  // Proposed: the function decompiled on a copy with what waits applied; nothing changes.
  {
    ui::DecompilerTab* decompiler = nullptr;
    for (ui::EditorTab* t : window.editor().all_tabs()) {
      if (auto* found = qobject_cast<ui::DecompilerTab*>(t)) decompiler = found;
    }
    REQUIRE(decompiler != nullptr);
    tab->view()->go_to(f->entry);
    REQUIRE(wait_for([&] { return decompiler->function() != nullptr && decompiler->function()->entry == f->entry && decompiler->result() != nullptr; }));
    CHECK_FALSE(decompiler->view()->text().contains(QStringLiteral("greeting_t")));
    decompiler->set_proposed(true);
    CHECK(wait_for([&] { return decompiler->view()->text().contains(QStringLiteral("greeting_t")); }, 20000));
    auto* band = decompiler->findChild<QLabel*>(QStringLiteral("DecompilerProposedBand"));
    REQUIRE(band != nullptr);
    CAPTURE(band->text().toStdString());
    CHECK(band->text().startsWith(QStringLiteral("Proposed:")));
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 300);
      decompiler->grab().save(QString::fromLocal8Bit(shots) + "/proposed.png");
    }
    decompiler->set_proposed(false);
    CHECK(wait_for([&] { return !decompiler->view()->text().contains(QStringLiteral("greeting_t")); }, 20000));
  }
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/card-structure.png");
  }
  // A type the AI defined, applied without review: its mark in the C, from its record in the
  // sidecar; Mark Reviewed marks it so, and Mark as Mine (the cursor on it) takes the mark away.
  {
    ui::DecompilerTab* decompiler = nullptr;
    for (ui::EditorTab* t : window.editor().all_tabs()) {
      if (auto* found = qobject_cast<ui::DecompilerTab*>(t)) decompiler = found;
    }
    REQUIRE(decompiler != nullptr);
    REQUIRE(gui.store->set(ai::keys::review_enabled.name, false, settings::Scope::User));
    mock.answer(nlohmann::json::array({{{"content", R"({"name": "label_t", "fields": [{"offset": 0, "name": "text", "type": "char"}], "reason": "a word"})"}}}));
    REQUIRE(work.run(document, *f, QStringLiteral("struct"), QStringLiteral("pcVar1")));
    REQUIRE(wait_for(settled));
    REQUIRE(gui.store->set(ai::keys::review_enabled.name, true, settings::Scope::User));
    const auto record = work.type_record(*document, "label_t");
    REQUIRE(record);
    CHECK(record->ai);
    CHECK_FALSE(record->reviewed);
    tab->view()->go_to(f->entry);
    decompiler->refresh();
    REQUIRE(wait_for([&] { return decompiler->view()->text().contains(QStringLiteral("label_t")); }, 20000));
    CHECK(wait_for([&] { return decompiler->view()->mark_of(QStringLiteral("label_t")) == program::Provenance::AiUnreviewed; }));
    // Its card says who defined it, over what it is; Mark reviewed there is the type's, whatever the cursor is on.
    decomp::CToken token;
    token.kind = decomp::CToken::Kind::Type;
    token.text = "label_t";
    Q_EMIT decompiler->view()->hover_requested(token, std::nullopt, decompiler->view()->mapToGlobal(QPoint(40, 40)));
    auto* popup = decompiler->findChild<ui::HoverPopup*>();
    REQUIRE(popup != nullptr);
    CAPTURE(popup->text().toStdString());
    CHECK(popup->text().startsWith(QStringLiteral("AI · unreviewed · Data type\nlabel_t\na word\n")));
    CHECK(popup->text().contains(QStringLiteral("\nMark reviewed · Mark as mine\n")));  // nothing is kept to put back
    Q_EMIT popup->card()->clicked(QStringLiteral("ai.mark_reviewed"));
    CHECK(wait_for([&] { return decompiler->view()->mark_of(QStringLiteral("label_t")) == program::Provenance::AiReviewed; }));
    CHECK(work.type_record(*document, "label_t")->reviewed);
    decompiler->view()->set_find(QStringLiteral("label_t"), true, false);
    decompiler->view()->find_next(true, false);
    decompiler->view()->setFocus();
    window.commands().action(QStringLiteral("ai.mark_mine"))->trigger();
    CHECK(wait_for([&] { return decompiler->view()->mark_of(QStringLiteral("label_t")) == program::Provenance::Default; }));
    CHECK_FALSE(work.type_record(*document, "label_t")->ai);
    decompiler->view()->set_find(QString(), true, false);
  }

  // Comments: in the C the action sent, as ghost text where they'll land.
  mock.answer(nlohmann::json::array({{{"content", R"({"comments": [{"address": "0010119e", "kind": "eol", "text": "says hello", "confidence": 0.9, "reason": "the greeting"}]})"}}}));
  REQUIRE(work.run(document, *f, QStringLiteral("comment")));
  REQUIRE(wait_for(settled));
  code = nullptr;
  REQUIRE(wait_for([&] {
    for (QPlainTextEdit* l : shown.operator()<QPlainTextEdit>("AiChatCardCode")) {
      if (l->toPlainText().contains(QStringLiteral("says hello"))) code = l;
    }
    return code != nullptr;
  }));
  CHECK(code->toPlainText().contains(QStringLiteral("// says hello")));
  CHECK(code->toPlainText().contains(QStringLiteral("puts")));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/card-comment.png");
  }

  // A summary kept: Summarize's first sentence, in the function's card with its AI facts.
  mock.answer(nlohmann::json::array({{{"content", "Prints a **greeting** and returns 0. It calls `puts` once."}}}));
  REQUIRE(work.run(document, *f, QStringLiteral("summarize")));
  REQUIRE(wait_for(settled));
  const auto kept = work.summary_of(document->path(), f->entry);
  REQUIRE(kept);
  CHECK(kept->text == QStringLiteral("Prints a greeting and returns 0."));
  const auto known = ui::ai_facts(document->listing(), f->entry);
  REQUIRE(known);
  CHECK(known->summary == kept->text);
  CHECK(known->waiting >= 3);  // the tags, the structure, the comment
  CHECK(known->threads >= 1);
  const auto facts = ui::function_facts(document->listing(), f->entry);
  REQUIRE(facts);
  CHECK(facts->summary == kept->text);
  CHECK(facts->ai.contains(QStringLiteral("waiting")));
  // The lens line above the function in the decompiler: the actions as words, how many wait.
  {
    int decompilers = 0;
    for (ui::EditorTab* t : window.editor().all_tabs()) {
      auto* dec = qobject_cast<ui::DecompilerTab*>(t);
      if (dec == nullptr) continue;
      ++decompilers;
      ui::LensLine* lens = nullptr;
      CHECK(wait_for([&] {
        for (ui::LensLine* l : dec->findChildren<ui::LensLine*>()) {
          if (l->isVisibleTo(dec)) lens = l;
        }
        return lens != nullptr;
      }));
      // What waits is counted where it can be acted on: in the bar at the foot, not here too.
      CHECK(wait_for([&] {
        for (ui::ReviewBar* bar : dec->findChildren<ui::ReviewBar*>()) {
          if (bar->isVisibleTo(dec) && bar->total() > 0) return true;
        }
        return false;
      }));
      if (lens != nullptr) CHECK_FALSE(lens->text().contains(QStringLiteral("waiting")));
      if (lens != nullptr) CHECK(lens->text().startsWith(QStringLiteral("Explain · Name · Retype · Comment · Vulnerabilities · Ask…")));
    }
    CHECK(decompilers > 0);
  }
  // And above the function the cursor is in, in the listing.
  {
    tab->view()->go_to(f->entry);
    ui::LensLine* lens = nullptr;
    CHECK(wait_for([&] {
      for (ui::LensLine* l : tab->view()->findChildren<ui::LensLine*>()) {
        if (l->isVisible()) lens = l;
      }
      return lens != nullptr && lens->text().contains(QStringLiteral("waiting"));
    }));
  }
  // The review bar at the listing's foot: the function's proposals, one at a time.
  {
    auto* bar = tab->view()->findChild<ui::ReviewBar*>(QStringLiteral("AiReviewBar"));
    REQUIRE(bar != nullptr);
    tab->view()->go_to(f->entry);
    REQUIRE(wait_for([&] { return bar->isVisible() && bar->total() >= 3; }));
    const int total = bar->total();
    CAPTURE(bar->text().toStdString());
    CHECK(bar->text().endsWith(QStringLiteral("proposals in this function")));
    Q_EMIT bar->step(1);
    CHECK(bar->current() >= 0);
    CHECK(bar->text().contains(QStringLiteral(" of %1 proposals").arg(total)));
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 300);
      tab->grab().save(QString::fromLocal8Bit(shots) + "/review-bar.png");
    }
    Q_EMIT bar->reject_current();
    CHECK(wait_for([&] { return bar->total() == total - 1; }));
  }
  // The ask box under the cursor's line: a question, its answer there, a thread filed under
  // the function.
  {
    tab->view()->go_to(f->entry);
    tab->open_ask();
    ui::AskBox* box = tab->view()->findChild<ui::AskBox*>(QStringLiteral("AiAskBox"));
    REQUIRE(box != nullptr);
    REQUIRE(wait_for([&] { return box->isVisible(); }));
    const std::size_t threads_before = work.threads_about(document->path(), f->entry).size();
    mock.answer(nlohmann::json::array({{{"content", "It prints a greeting.\nThen it returns 0."}}}));
    Q_EMIT box->send(QStringLiteral("What does it print?"), false);
    REQUIRE(wait_for([&] { return box->answer().startsWith(QStringLiteral("It prints a greeting.")) && !work.chat().running; }));
    CHECK(work.threads_about(document->path(), f->entry).size() == threads_before + 1);
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 300);
      tab->grab().save(QString::fromLocal8Bit(shots) + "/ask-box.png");
    }
    Q_EMIT box->closed();
    CHECK(wait_for([&] { return tab->view()->findChild<ui::AskBox*>(QStringLiteral("AiAskBox")) == nullptr; }));
  }
  // Review as a tab: every waiting proposal by function; the threshold ticks; Reject the ticked.
  {
    ui::ReviewTab* review = window.open_review_tab();
    REQUIRE(review != nullptr);
    int waiting = 0;
    for (const ui::ReviewRun& r : work.review()) waiting += static_cast<int>(r.items.size());
    REQUIRE(waiting > 0);
    int rows = 0;
    for (int g = 0; g < review->tree()->topLevelItemCount(); ++g) rows += review->tree()->topLevelItem(g)->childCount();
    CHECK(rows == waiting);
    CHECK(review->title() == QStringLiteral("Review · %1 waiting").arg(waiting));
    review->tick_from(101);  // nothing is that sure
    CHECK(std::ranges::none_of(work.review(), [](const ui::ReviewRun& r) { return std::ranges::any_of(r.items, [](const ui::ReviewRun::Item& i) { return i.proposal.checked; }); }));
    review->tick_from(0);  // all
    // Its bar fits the tab: narrow, the threshold goes and the buttons show their icons alone.
    QCoreApplication::processEvents();
    for (const char* name : {"ReviewTabReject", "ReviewTabAccept"}) {
      auto* b = review->findChild<QPushButton*>(QString::fromLatin1(name));
      REQUIRE(b != nullptr);
      const std::string named = name;
      CAPTURE(named);
      CHECK(b->width() >= b->sizeHint().width());
    }
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 500);
      review->grab().save(QString::fromLocal8Bit(shots) + "/review-tab.png");
    }
    review->reject_ticked();
    CHECK(wait_for([&] { return work.pending() == 0; }));
    CHECK(review->title() == QStringLiteral("Review"));
  }
  // Ghost names: nothing asked while they're off, however long a function is in front; on (the
  // setting and the batch profile's flag), the function in front once, its default names'
  // suggestions after them; one taken, applied as reviewed.
  {
    ui::DecompilerTab* decompiler = nullptr;
    for (ui::EditorTab* t : window.editor().all_tabs()) {
      if (auto* found = qobject_cast<ui::DecompilerTab*>(t)) decompiler = found;
    }
    REQUIRE(decompiler != nullptr);
    tab->view()->go_to(f->entry);
    const std::size_t quiet = mock.requests().size();
    wait_for([] { return false; }, 2500);
    CHECK(mock.requests().size() == quiet);  // off: none
    profiles.profiles.front().ghost_names = true;
    profiles.roles["batch"] = "mock";
    REQUIRE(ai.save_profiles(profiles));
    REQUIRE(gui.store->set(ai::keys::ghost_enabled.name, true, settings::Scope::User));
    mock.answer(nlohmann::json::array({{{"content", R"({"function": {"name": "greet"}, "variables": [{"old": "pcVar1", "new": "size_word"}]})"}}}));
    decompiler->refresh();
    REQUIRE(wait_for([&] { return mock.requests().size() == quiet + 1; }, 8000));
    REQUIRE(wait_for([&] { return work.ghosts_of(document->path(), f->entry).contains(QStringLiteral("pcVar1")); }));
    CHECK_FALSE(work.ghosts_of(document->path(), f->entry).contains(QStringLiteral("corpus_main")));  // a name someone gave
    bool hinted = false;
    CHECK(wait_for([&] {
      for (int line = 0; line < 60 && !hinted; ++line) hinted = decompiler->view()->hints(line).contains(QStringLiteral("size_word"));
      return hinted;
    }));
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 300);
      decompiler->grab().save(QString::fromLocal8Bit(shots) + "/ghost-names.png");
    }
    const auto taken = work.take_ghost(document->path(), f->entry, QStringLiteral("pcVar1"));
    CAPTURE(taken ? std::string("taken") : taken.error().message);
    REQUIRE(taken);
    const program::Function* now = document->listing().function_at(f->entry);
    CHECK(std::ranges::any_of(now->locals, [](const program::Variable& v) { return v.name == "size_word"; }));
    CHECK(work.ghosts_of(document->path(), f->entry).empty());
    // In the listing too, with no decompiler to ask: a default name it shows (the function's,
    // renamed to one) gets its ghost after it once the cursor has been in it two seconds; Tab on
    // it takes it.
    const auto rename = [&](const char* from, const char* to) {
      changeset::ChangeSet edit;
      changeset::Item item;
      item.op = "rename";
      item.fields = {{"address", changeset::Value::text(f->entry.str())}, {"name", changeset::Value::text(from)}, {"new_name", changeset::Value::text(to)}};
      edit.items.push_back(item);
      return document->apply_changeset(edit);
    };
    const auto named = [&] { return QString::fromStdString(document->listing().symbols().name(*document->listing().function_at(f->entry)->symbol)); };
    REQUIRE(rename("corpus_main", "FUN_00101190"));
    window.commands().action(QStringLiteral("view.panel.decompiler"))->trigger();  // closed
    REQUIRE(std::ranges::none_of(window.editor().all_tabs(), [](ui::EditorTab* t) { return qobject_cast<ui::DecompilerTab*>(t) != nullptr; }));
    window.editor().show_tab(tab);
    const std::size_t asked = mock.requests().size();
    mock.answer(nlohmann::json::array({{{"content", R"({"function": {"name": "greet"}, "variables": []})"}}}));
    tab->view()->go_to(*tab->view()->model().find("main"));
    tab->view()->go_to(f->entry);
    REQUIRE(wait_for([&] { return mock.requests().size() == asked + 1; }, 8000));
    REQUIRE(wait_for([&] { return work.ghosts_of(document->path(), f->entry).contains(QStringLiteral("FUN_00101190")); }));
    CHECK(wait_for([&] { return tab->view()->laid_text(f->entry).contains(QStringLiteral("FUN_00101190 → greet")); }));
    CHECK(tab->view()->title_text(f->entry).startsWith(QStringLiteral("FUN_00101190 → greet ")));  // with the name, at the title's start
    // Off means absent: switched off, the kept suggestion isn't shown; on again, it is.
    REQUIRE(gui.store->set(ai::keys::ghost_enabled.name, false, settings::Scope::User));
    CHECK(work.ghosts_of(document->path(), f->entry).empty());
    CHECK(wait_for([&] { return !tab->view()->laid_text(f->entry).contains(QStringLiteral("→ greet")); }));
    REQUIRE(gui.store->set(ai::keys::ghost_enabled.name, true, settings::Scope::User));
    CHECK(wait_for([&] { return tab->view()->laid_text(f->entry).contains(QStringLiteral("FUN_00101190 → greet")); }));
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 300);
      tab->grab().save(QString::fromLocal8Bit(shots) + "/ghost-names-listing.png");
    }
    tab->view()->setFocus();
    for (int up = 0; up < 12 && tab->view()->token_at_cursor() != QStringLiteral("FUN_00101190"); ++up) {
      QTest::keyClick(tab->view(), Qt::Key_Up);
      for (int right = 0; right < 6 && tab->view()->token_at_cursor() != QStringLiteral("FUN_00101190"); ++right) QTest::keyClick(tab->view(), Qt::Key_Right);
    }
    REQUIRE(tab->view()->token_at_cursor() == QStringLiteral("FUN_00101190"));
    QTest::keyClick(tab->view(), Qt::Key_Tab);
    CHECK(wait_for([&] { return named() == QStringLiteral("greet"); }));
    CHECK_FALSE(tab->view()->laid_text(f->entry).contains(QStringLiteral(" → greet")));
    // Runs counts the background requests, a line of their own under Today.
    CHECK(wait_for([&] { return window.ai_commands().assistant()->runs_view()->ghost_line().startsWith(QStringLiteral("Ghost names · 2 functions · ")); }));
    REQUIRE(rename("greet", "corpus_main"));
    window.commands().action(QStringLiteral("view.panel.decompiler"))->trigger();  // open again, for what follows
    REQUIRE(gui.store->set(ai::keys::ghost_enabled.name, false, settings::Scope::User));
  }
  // Without: an AI rename applied unreviewed (review off), then the function as it was before it.
  {
    ui::DecompilerTab* decompiler = nullptr;
    for (ui::EditorTab* t : window.editor().all_tabs()) {
      if (auto* found = qobject_cast<ui::DecompilerTab*>(t)) decompiler = found;
    }
    REQUIRE(decompiler != nullptr);
    REQUIRE(gui.store->set(ai::keys::review_enabled.name, false, settings::Scope::User));
    mock.answer(nlohmann::json::array({{{"content", R"({"function": {"name": "corpus_main"}, "variables": [{"old": "size_word", "new": "greeting_text"}]})"}}}));
    REQUIRE(work.run(document, *f, QStringLiteral("name")));
    REQUIRE(wait_for(settled));
    REQUIRE(gui.store->set(ai::keys::review_enabled.name, true, settings::Scope::User));
    tab->view()->go_to(f->entry);
    decompiler->refresh();
    REQUIRE(wait_for([&] { return decompiler->view()->text().contains(QStringLiteral("greeting_text")); }, 20000));
    decompiler->set_without(true);
    CHECK(wait_for([&] { return decompiler->view()->text().contains(QStringLiteral("size_word")) && !decompiler->view()->text().contains(QStringLiteral("greeting_text")); }, 20000));
    CHECK(decompiler->proposed());  // a copy: edits there are refused
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 300);
      decompiler->grab().save(QString::fromLocal8Bit(shots) + "/without.png");
    }
    // The AI off: the copy goes, and its button.
    REQUIRE(gui.store->set(ai::keys::enabled.name, false, settings::Scope::User));
    CHECK(wait_for([&] { return !decompiler->proposed(); }));
    CHECK_FALSE(decompiler->findChild<QToolButton*>(QStringLiteral("DecompilerWithout"))->isVisibleTo(decompiler));
    CHECK(wait_for([&] { return decompiler->view()->text().contains(QStringLiteral("greeting_text")); }, 20000));
    REQUIRE(gui.store->set(ai::keys::enabled.name, true, settings::Scope::User));
    decompiler->set_without(true);
    CHECK(wait_for([&] { return !decompiler->view()->text().contains(QStringLiteral("greeting_text")); }, 20000));
    decompiler->set_without(false);
    CHECK(wait_for([&] { return decompiler->view()->text().contains(QStringLiteral("greeting_text")); }, 20000));
  }
  // The agent view: the Assistant wide at the left; again, back where it was.
  {
    QWidget* dock = window.ai_commands().assistant_dock();
    const auto left_of = [&] { return dock->mapTo(&window, QPoint(0, 0)).x(); };
    window.commands().action(QStringLiteral("assistant.agent_view"))->trigger();
    CHECK(window.agent_view());
    CHECK(wait_for([&] { return dock->isVisible() && left_of() < window.width() / 4; }));
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 500);
      window.grab().save(QString::fromLocal8Bit(shots) + "/agent-view.png");
    }
    window.commands().action(QStringLiteral("assistant.agent_view"))->trigger();
    CHECK_FALSE(window.agent_view());
    CHECK(wait_for([&] { return !dock->isVisible() || left_of() > window.width() / 2; }));
  }
  // Project notes: an answer added as a section; the tab shows them; pinned, the meter counts them.
  {
    REQUIRE(work.add_to_notes(document->path(), QStringLiteral("About corpus_main"), QStringLiteral("It greets, at 0010119e."), QStringLiteral("mock-model")));
    CHECK(work.notes(document->path()).text.find("## About corpus_main") != std::string::npos);
    ui::NotesTab* notes = window.open_notes(document->path());
    REQUIRE(notes != nullptr);
    CHECK(notes->title() == QStringLiteral("Notes: hello"));
    CHECK(notes->text().contains(QStringLiteral("It greets")));
    // Who wrote each section, at its foot: the AI's, then yours once you've changed it.
    const auto rendered = [&] { return notes->findChild<ui::AnswerView*>(QStringLiteral("NotesView"))->markdown(); };
    REQUIRE(work.notes(document->path()).authors.size() == 1);
    CHECK(work.notes(document->path()).authors.front().author == "ai");
    CHECK(rendered().contains(QStringLiteral("*AI · mock-model · ")));
    notes->set_editing(true);
    REQUIRE(notes->editing());
    notes->findChild<QPlainTextEdit*>(QStringLiteral("NotesEditor"))->setPlainText(notes->text() + QStringLiteral("\n- check the format string\n"));
    notes->set_editing(false);
    CHECK(work.notes(document->path()).text.find("check the format string") != std::string::npos);
    CHECK(work.notes(document->path()).authors.front().author == "you");
    CHECK(rendered().contains(QStringLiteral("*You · ")));
    CHECK_FALSE(rendered().contains(QStringLiteral("*AI · ")));
    CHECK_FALSE(notes->text().contains(QStringLiteral("You · ")));  // the feet aren't in its Markdown
    notes->findChild<QCheckBox*>(QStringLiteral("NotesPin"))->setChecked(true);
    CHECK(work.notes(document->path()).pinned);
    const ui::AiWork::ContextEstimate e = work.estimate(document, f, nullptr, {}, QStringLiteral("hi"), false);
    CHECK(std::ranges::any_of(e.parts, [](const ui::AiWork::ContextPart& p) { return p.what == QStringLiteral("Pinned notes"); }));
    notes->findChild<QCheckBox*>(QStringLiteral("NotesPin"))->setChecked(false);
    // Ask the Assistant to change them: its notes come back as a proposal; accepted, kept.
    mock.answer(nlohmann::json::array({{{"content", "Here they are, tidied:\n\n```markdown\n# Notes on hello\n\n- corpus_main greets\n```"}}}));
    notes->ask_assistant(QStringLiteral("Tidy them"));
    REQUIRE(wait_for([&] { return notes->has_proposal(); }));
    CHECK(work.notes(document->path()).text.find("Notes on hello") == std::string::npos);  // nothing yet
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 300);
      notes->grab().save(QString::fromLocal8Bit(shots) + "/notes-proposal.png");
    }
    notes->accept_proposal();
    CHECK(work.notes(document->path()).text.find("# Notes on hello") == 0);
    REQUIRE(work.notes(document->path()).authors.size() == 1);
    CHECK(work.notes(document->path()).authors.front().author == "ai");  // the proposal's, accepted
    // Its bar fits the tab: narrow, the buttons show their icons alone.
    window.editor().show_tab(notes);
    QCoreApplication::processEvents();
    for (const char* name : {"NotesExport", "NotesAsk", "NotesEdit"}) {
      auto* b = notes->findChild<QPushButton*>(QString::fromLatin1(name));
      REQUIRE(b != nullptr);
      const std::string named = name;
      CAPTURE(named);
      CHECK(b->width() >= b->sizeHint().width());
    }
  }
  // The Functions table's AI filters: Default names keeps only those the program named.
  {
    ui::TablePanel* functions = window.program_panels().table("functions");
    REQUIRE(functions != nullptr);
    if (QAction* show = window.commands().action(QStringLiteral("view.panel.functions")); !show->isChecked()) show->trigger();
    REQUIRE(wait_for([&] { return functions->shown_rows() > 0; }));
    const int all = functions->shown_rows();
    QAbstractButton* named = nullptr;
    for (QAbstractButton* chip : functions->findChildren<QAbstractButton*>(QStringLiteral("FunctionsAiFilter"))) {
      if (chip->text() == QStringLiteral("Default names")) named = chip;
    }
    REQUIRE(named != nullptr);
    named->setChecked(true);
    CHECK(wait_for([&] { return functions->shown_rows() < all; }));
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 300);
      functions->grab().save(QString::fromLocal8Bit(shots) + "/functions-filter.png");
    }
    named->setChecked(false);
    CHECK(wait_for([&] { return functions->shown_rows() == all; }));
  }
  // Off: nothing said, and the AI's tabs gone.
  REQUIRE(gui.store->set(ai::keys::enabled.name, false, settings::Scope::User));
  CHECK_FALSE(ui::ai_facts(document->listing(), f->entry));
  CHECK(wait_for([&] {
    return std::ranges::none_of(window.editor().all_tabs(), [](ui::EditorTab* t) { return qobject_cast<ui::ReviewTab*>(t) != nullptr || qobject_cast<ui::NotesTab*>(t) != nullptr; });
  }));
  REQUIRE(gui.store->set(ai::keys::enabled.name, true, settings::Scope::User));
}

TEST_CASE("An answer's first sentence: its first paragraph's, plain") {
  using ui::answer::first_sentence;
  CHECK(first_sentence(QStringLiteral("# Heading\n\nIt **reads** a `config` file. Then more.")) == QStringLiteral("It reads a config file."));
  CHECK(first_sentence(QStringLiteral("- Parses [the header](geryon:00101190) and stops")) == QStringLiteral("Parses the header and stops"));
  CHECK(first_sentence(QStringLiteral("Version 1.2 of it. Done.")) == QStringLiteral("Version 1.2 of it."));
  CHECK(first_sentence(QStringLiteral("```c\nint x;\n```")).isEmpty());
}

TEST_CASE("The composer: `/` offers the actions as you type; one runs in the thread with what was said; a thread keeps its mode; Esc goes back to the code" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  ai::Profile spare = profile;
  spare.name = "spare";
  profiles.profiles.push_back(std::move(profile));
  profiles.profiles.push_back(std::move(spare));
  profiles.roles["chat"] = "mock";
  profiles.roles["actions"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.activateWindow();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  tab->view()->go_to(*tab->view()->model().find("corpus_main"));
  ui::Assistant* assistant = window.ai_commands().assistant();
  ui::AiPanel* panel = assistant->chat();
  ui::AiWork& work = ai.work();
  QListWidget* slash = panel->slash_list();
  REQUIRE(slash != nullptr);
  const auto offered = [&] {
    QStringList rows;
    if (!slash->parentWidget()->isVisible()) return rows;
    for (int i = 0; i < slash->count(); ++i) rows << slash->item(i)->text();
    return rows;
  };

  // Something said first, in Ask.
  mock.answer(nlohmann::json::array({{{"content", "Hi."}}}));
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  CHECK_FALSE(panel->agent()->isChecked());
  panel->prompt()->setPlainText(QStringLiteral("Hello"));
  panel->send();
  REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.size() == 2; }));
  const QString talk = work.chat().id;

  // The meter: what the next message would send; a click lists it.
  {
    auto* meter = panel->findChild<QToolButton*>(QStringLiteral("AiChatMeter"));
    REQUIRE(meter != nullptr);
    REQUIRE(wait_for([&] { return !meter->text().isEmpty() && meter->text() != QLatin1String("0"); }));
    CHECK(meter->toolTip().contains(QStringLiteral("tokens go with the message")));
    meter->click();
    QWidget* pop = nullptr;
    REQUIRE(wait_for([&] {
      for (QWidget* w : QApplication::allWidgets()) {
        if (w->objectName() == QLatin1String("AiChatMeterPopover") && w->isVisible()) pop = w;
      }
      return pop != nullptr;
    }));
    QStringList parts;
    for (QLabel* l : pop->findChildren<QLabel*>(QStringLiteral("AiChatMeterPart"))) parts << l->text();
    CAPTURE(parts.join(QStringLiteral(" | ")).toStdString());
    CHECK(parts.contains(QStringLiteral("Instructions")));
    CHECK(std::ranges::any_of(parts, [](const QString& t) { return t.startsWith(QStringLiteral("corpus_main · ")); }));
    CHECK(parts.contains(QStringLiteral("What's been said")));
    pop->close();
    // A pinned note goes with every chat message.
    REQUIRE(work.set_pinned_notes({{"Naming", "snake_case"}}));
  }

  // `/`: every action; a word filters them, those it starts first.
  panel->prompt()->setFocus();
  panel->prompt()->setPlainText(QStringLiteral("/"));
  CHECK(offered().size() == static_cast<qsizetype>(ai::actions().size()) + 2);  // and /triage, /batch
  CHECK(offered().contains(QStringLiteral("/triage")));
  CHECK(offered().back() == QStringLiteral("/batch"));
  CHECK(offered().front() == QStringLiteral("/explain"));
  panel->prompt()->setPlainText(QStringLiteral("/s"));
  REQUIRE(offered().size() >= 2);
  CHECK(offered()[0] == QStringLiteral("/summarize"));
  CHECK(offered()[1] == QStringLiteral("/struct"));
  CHECK(offered().contains(QStringLiteral("/vulnerabilities")));  // it has an s
  panel->prompt()->setPlainText(QStringLiteral("/sum"));
  CHECK(offered() == QStringList{QStringLiteral("/summarize")});
  panel->prompt()->setPlainText(QStringLiteral("/nothing"));
  CHECK(offered().isEmpty());
  panel->prompt()->setPlainText(QStringLiteral("/explain more"));  // words after it: a message
  CHECK(offered().isEmpty());
  // Down and Tab: the second, completed; Esc closes the list and keeps the words.
  panel->prompt()->setPlainText(QStringLiteral("/s"));
  QTest::keyClick(panel->prompt(), Qt::Key_Down);
  CHECK(slash->currentRow() == 1);
  QTest::keyClick(panel->prompt(), Qt::Key_Tab);
  CHECK(panel->prompt()->toPlainText() == QStringLiteral("/struct"));
  CHECK(panel->prompt()->hasFocus());
  QTest::keyClick(panel->prompt(), Qt::Key_Escape);
  CHECK(offered().isEmpty());
  CHECK(panel->prompt()->toPlainText() == QStringLiteral("/struct"));
  // Shown afresh: the first row's picked.
  panel->prompt()->setPlainText(QStringLiteral("/"));
  CHECK(slash->currentRow() == 0);
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    panel->prompt()->setPlainText(QStringLiteral("/"));
    QCoreApplication::processEvents();
    wait_for([] { return false; }, 300);
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-slash.png");
    panel->prompt()->clear();
  }

  // Enter on /explain: in this thread, after what was said, with the function's chip.
  mock.answer(nlohmann::json::array({{{"content", "It greets the world.\n\n```c\nputs(\"Hello from the Geryon corpus\");\nreturn 0;\n```"}}}));
  const std::size_t before = mock.requests().size();
  panel->prompt()->setPlainText(QStringLiteral("/ex"));
  REQUIRE(offered() == QStringList{QStringLiteral("/explain")});
  QTest::keyClick(panel->prompt(), Qt::Key_Return);
  CHECK(offered().isEmpty());
  CHECK(panel->prompt()->toPlainText().isEmpty());
  CHECK(work.chat().id == talk);
  REQUIRE(wait_for([&] { return mock.requests().size() == before + 1 && !work.chat().running; }));
  const nlohmann::json sent = mock.requests().back()["body"]["messages"];
  REQUIRE(sent.size() == 4);
  CHECK(sent[0]["role"] == "system");
  CHECK(sent[1]["content"].get<std::string>().ends_with("Hello"));  // with the function chip's context
  CHECK(sent[2]["content"] == "Hi.");
  CHECK(sent[3]["content"].get<std::string>().find("corpus_main") != std::string::npos);
  const ui::AiChat& thread = work.chat();
  REQUIRE(thread.entries.size() == 4);
  CHECK(thread.entries[2].kind == ui::AiChatEntry::Kind::User);
  CHECK(thread.entries[2].text == QStringLiteral("Explain"));
  CHECK(thread.entries[2].function == QStringLiteral("corpus_main"));
  CHECK(thread.entries[3].text.startsWith(QStringLiteral("It greets the world.")));
  // Its code is corpus_main's: the function and its lines in the head, its own numbers, Go to.
  {
    auto* head = panel->findChild<QLabel*>(QStringLiteral("AnswerCodeLanguage"));
    REQUIRE(head != nullptr);
    CHECK(head->text().startsWith(QStringLiteral("corpus_main · lines ")));
    CHECK(panel->findChild<QAbstractButton*>(QStringLiteral("AnswerCodeGoTo"))->isVisibleTo(panel));
  }
  CHECK(thread.history.size() == 4);
  QStringList heads;  // the question's, then the action's
  for (const QLabel* l : panel->findChildren<QLabel*>(QStringLiteral("AiChatWho"))) heads << l->text();
  CAPTURE(heads.join(QStringLiteral(" | ")).toStdString());
  CHECK(heads == QStringList{QStringLiteral("· mock"), QStringLiteral("· Explain · mock")});
  CHECK(wait_for([&] { return std::ranges::count_if(panel->findChildren<QPushButton*>(QStringLiteral("AiKeep")), [&](QPushButton* b) { return b->isVisibleTo(panel); }) == 1; }));
  // Typed in full and sent: the same.
  mock.answer(nlohmann::json::array({{{"content", "Greets, returns."}}}));
  panel->prompt()->setPlainText(QStringLiteral("/summarize"));
  panel->send();
  REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.size() == 6; }));
  CHECK(work.chat().entries[5].text == QStringLiteral("Greets, returns."));
  // With a profile that keeps to a schema: Explain answers as its card, its claim citing a line;
  // Vulnerabilities as findings, each with the lines it rests on.
  {
    ai::Profiles with = ai.profiles();
    for (ai::Profile& pr : with.profiles) pr.capabilities = {{"json_schema", true}};
    REQUIRE(ai.save_profiles(with));
    mock.answer(nlohmann::json::array({{{"content", R"({"summary": "It greets the world [1].", "takes": [{"name": "n", "what": "a number"}],
        "returns": [{"value": "0", "means": "always"}], "calls": ["puts"], "worth_a_look": "Nothing much.", "detail": "It prints, then returns.",
        "confidence": 0.9, "citations": [{"n": 1, "at": ["0010119e"]}], "follow_ups": ["Who calls it?"]})"}}}));
    panel->prompt()->setPlainText(QStringLiteral("/explain"));
    panel->send();
    REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.size() == 8; }));
    const nlohmann::json asked = mock.requests().back()["body"];
    CHECK(asked["response_format"]["type"] == "json_schema");
    CHECK(asked["messages"].back()["content"].get<std::string>().find("each line after the address") != std::string::npos);
    ui::ActionCard* card = nullptr;
    REQUIRE(wait_for([&] {
      const QList<ui::ActionCard*> cards = panel->findChildren<ui::ActionCard*>();
      card = cards.isEmpty() ? nullptr : cards.back();
      return card != nullptr && card->isVisibleTo(panel);
    }));
    CHECK(card->findChild<QLabel*>(QStringLiteral("AnswerCardTitle"))->text() == QStringLiteral("Explain · corpus_main"));
    CHECK(card->findChildren<ui::AnswerView*>(QStringLiteral("AnswerCardRow")).size() == 3);  // takes, returns, calls
    CHECK(card->findChild<ui::AnswerView*>(QStringLiteral("AnswerCardLook")) != nullptr);
    // The claim's mark: the line it rests on.
    auto* summary = card->findChild<ui::AnswerView*>(QStringLiteral("AnswerCardSummary"));
    REQUIRE(summary != nullptr);
    REQUIRE_FALSE(summary->blocks().empty());
    const auto cite = std::ranges::find(summary->blocks().front().runs, ui::answer::Entity::Citation, &ui::answer::Run::entity);
    REQUIRE(cite != summary->blocks().front().runs.end());
    CHECK(cite->text == QStringLiteral("1"));
    CHECK(cite->link == QStringLiteral("geryon-cite:0010119e"));
    Q_EMIT card->link(QUrl(cite->link));  // followed: there, its lines lit
    CHECK(wait_for([&] { return tab->view()->cursor_address().offset == 0x10119e; }));
    // More detail opens the rest.
    auto* detail = card->findChild<ui::AnswerView*>(QStringLiteral("AnswerCardDetail"));
    REQUIRE(detail != nullptr);
    CHECK_FALSE(detail->isVisibleTo(panel));
    card->findChild<QAbstractButton*>(QStringLiteral("AnswerCardMore"))->click();
    CHECK(detail->isVisibleTo(panel));
    CHECK(work.chat().entries[7].text.startsWith(QStringLiteral("It greets the world [1].")));  // as Markdown: Copy, a plate comment

    mock.answer(nlohmann::json::array({{{"content", R"({"summary": "One thing to check.", "findings": [
        {"severity": "low", "title": "Constant format", "at": ["001011cb"]},
        {"severity": "high", "title": "Unchecked length", "detail": "`n` isn't checked.", "at": ["0010119e"], "confidence": 0.8}]})"}}}));
    panel->prompt()->setPlainText(QStringLiteral("/vulnerabilities"));
    panel->send();
    REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.size() == 10; }));
    REQUIRE(wait_for([&] {
      const QList<ui::ActionCard*> cards = panel->findChildren<ui::ActionCard*>();
      card = cards.isEmpty() ? nullptr : cards.back();
      return card != nullptr && card->isVisibleTo(panel) && card->findChild<QLabel*>(QStringLiteral("AnswerCardTitle"))->text().startsWith(QStringLiteral("Vulnerabilities"));
    }));
    CHECK(card->findChild<QLabel*>(QStringLiteral("AnswerCardTitle"))->text() == QStringLiteral("Vulnerabilities · 2 findings"));
    const QList<QLabel*> titles = card->findChildren<QLabel*>(QStringLiteral("AnswerFindingTitle"));
    REQUIRE(titles.size() == 2);
    CHECK(titles[0]->text() == QStringLiteral("Unchecked length"));  // the most severe first
    // The high one's lines: corpus_main's, numbered as it is.
    auto* code_head = card->findChild<QLabel*>(QStringLiteral("AnswerCodeLanguage"));
    REQUIRE(code_head != nullptr);
    CHECK(code_head->text().startsWith(QStringLiteral("corpus_main · line")));
    // Its outcomes, each a proposal at the line it rests on.
    const int waiting = work.pending();
    card->findChild<QPushButton*>(QStringLiteral("AnswerFindingComment"))->click();
    REQUIRE(wait_for([&] { return work.pending() == waiting + 1; }));
    CHECK(work.review().back().items.back().proposal.kind == "EOL comment");
    CHECK(work.review().back().items.back().proposal.at.offset == 0x10119e);
    card = panel->findChildren<ui::ActionCard*>().back();
    card->findChild<QPushButton*>(QStringLiteral("AnswerFindingBookmark"))->click();
    REQUIRE(wait_for([&] { return work.pending() == waiting + 2; }));
    CHECK(work.review().back().items.back().proposal.kind == "Bookmark");
    CHECK(work.chat().entries.back().text == QStringLiteral("Proposed a bookmark at 0010119e."));
    // The program's triage: its card, its brief kept with the program.
    mock.answer(nlohmann::json::array({{{"content", R"({"summary": "A small program that greets.", "traits": [{"label": "prints a greeting", "kind": "other"}],
        "where_to_start": [{"function": "main", "role": "calls corpus_main"}, {"function": "corpus_main", "role": "greets"}],
        "talks_to": {"imports": ["puts"], "strings": ["Hello from the Geryon corpus"]}, "open_questions": ["Is n ever large?"], "follow_ups": ["Who calls main?"]})"}}}));
    const std::size_t before_triage = work.chat().entries.size();
    panel->prompt()->setPlainText(QStringLiteral("/triage"));
    panel->send();
    REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.size() == before_triage + 2; }));
    CHECK(mock.requests().back()["body"]["messages"].back()["content"].get<std::string>().find("Imports, by library:") != std::string::npos);
    REQUIRE(wait_for([&] {
      const QList<ui::ActionCard*> cards = panel->findChildren<ui::ActionCard*>();
      card = cards.isEmpty() ? nullptr : cards.back();
      return card != nullptr && card->isVisibleTo(panel) && card->findChild<QLabel*>(QStringLiteral("AnswerCardTitle"))->text().startsWith(QStringLiteral("Triage"));
    }));
    CHECK(card->findChild<QLabel*>(QStringLiteral("AnswerCardTitle"))->text() == QStringLiteral("Triage · hello"));
    CHECK(card->findChild<QAbstractButton*>(QStringLiteral("AnswerCardOpenBrief")) != nullptr);
    const std::optional<ai::Brief> kept = work.brief(path);
    REQUIRE(kept);
    CHECK(kept->answer["summary"] == "A small program that greets.");
    CHECK(kept->sources["functions"].get<int>() > 0);
    CHECK_FALSE(kept->names.empty());
    // Open as a brief: a tab that stays with the program.
    card->findChild<QAbstractButton*>(QStringLiteral("AnswerCardOpenBrief"))->click();
    ui::BriefTab* brief_tab = nullptr;
    REQUIRE(wait_for([&] {
      for (ui::EditorTab* t : window.editor().all_tabs()) {
        if (auto* b = qobject_cast<ui::BriefTab*>(t)) brief_tab = b;
      }
      return brief_tab != nullptr;
    }));
    CHECK(brief_tab->title() == QStringLiteral("Brief: hello"));
    CHECK(brief_tab->findChild<QLabel*>(QStringLiteral("BriefTitle"))->text() == QStringLiteral("What hello does"));
    const QList<ui::Chip*> states = brief_tab->findChildren<ui::Chip*>(QStringLiteral("BriefStartState"));
    REQUIRE(states.size() == 2);
    CHECK(states[0]->text() == QStringLiteral("named"));
    CHECK(brief_tab->renamed() == 0);
    CHECK(brief_tab->findChild<QLabel*>(QStringLiteral("BriefStale"))->text() == QStringLiteral("No function renamed since"));
    // The functions, strings and imports it read: a line each beside the page, or one under its title.
    QStringList sources;
    for (const QLabel* l : brief_tab->findChildren<QLabel*>(QStringLiteral("BriefSource"))) sources << l->text();
    CHECK(sources.join(QStringLiteral(" · ")).split(QStringLiteral(" · ")).size() == 3);
    TempDir out;
    REQUIRE(brief_tab->export_markdown(out.path() / "brief.md"));
    {
      std::ifstream md(out.path() / "brief.md");
      std::stringstream all;
      all << md.rdbuf();
      CHECK(all.str().starts_with("# What hello does\n\nA small program that greets."));
    }
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      QCoreApplication::processEvents();
      wait_for([] { return false; }, 300);
      brief_tab->grab().save(QString::fromLocal8Bit(shots) + "/brief-tab.png");
    }
    // Edited: kept as Markdown, shown so; back to the AI's.
    {
      brief_tab->set_editing(true);
      REQUIRE(brief_tab->editing());
      auto* editor = brief_tab->findChild<QPlainTextEdit*>(QStringLiteral("BriefEditor"));
      REQUIRE(editor != nullptr);
      CHECK(editor->toPlainText().contains(QStringLiteral("What hello does")));
      editor->setPlainText(QStringLiteral("# What hello does\n\nGreets, then returns 0. Edited by hand."));
      brief_tab->set_editing(false);
      CHECK(work.brief(path)->edited.find("Edited by hand") != std::string::npos);
      CHECK(brief_tab->findChild<QWidget*>(QStringLiteral("BriefEditedView")) != nullptr);
      brief_tab->revert_edits();
      CHECK(work.brief(path)->edited.empty());
    }
    // Ask for changes: asked in a thread behind the one in front; its brief a proposal; accepted,
    // the brief's edit.
    {
      const QString front = work.chat().id;
      const std::size_t said = work.chat().entries.size();
      mock.answer(nlohmann::json::array({{{"content", "```markdown\n# What hello does\n\nGreets once.\n```"}}}));
      brief_tab->ask_for_changes(QStringLiteral("Shorter"));
      CHECK(work.chat().id == front);
      REQUIRE(wait_for([&] { return brief_tab->has_proposal(); }));
      CHECK(work.chat().id == front);
      if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
        window.editor().show_tab(brief_tab);
        wait_for([] { return false; }, 300);
        brief_tab->grab().save(QString::fromLocal8Bit(shots) + "/brief-proposal.png");
      }
      CHECK(work.chat().entries.size() == said);
      CHECK(work.brief(path)->edited.empty());  // nothing yet
      brief_tab->accept_proposal();
      CHECK(work.brief(path)->edited.find("Greets once.") != std::string::npos);
      brief_tab->revert_edits();
      // Its bar fits the tab: narrow, the buttons show their icons alone.
      window.editor().show_tab(brief_tab);
      QCoreApplication::processEvents();
      for (QPushButton* b : brief_tab->findChild<QWidget*>(QStringLiteral("BriefBar"))->findChildren<QPushButton*>()) {
        if (!b->isVisibleTo(brief_tab)) continue;
        CAPTURE(b->objectName().toStdString());
        CHECK(b->width() >= b->sizeHint().width());
      }
    }
    // Ask about this: the next message takes the brief with it, once.
    brief_tab->ask_about();
    CHECK(work.chat().brief == path);
    CHECK(wait_for([&] { return panel->findChild<QWidget*>(QStringLiteral("AiChatBriefChip"))->isVisibleTo(panel); }));
    mock.answer(nlohmann::json::array({{{"content", "It greets."}}}));
    panel->prompt()->setPlainText(QStringLiteral("Anything else?"));
    panel->send();
    REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.back().text == QStringLiteral("It greets."); }));
    CHECK(mock.requests().back()["body"]["messages"].back()["content"].get<std::string>().find("The program's brief, written") != std::string::npos);
    CHECK(work.chat().brief.isEmpty());
    window.editor().show_tab(tab);
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      QCoreApplication::processEvents();
      wait_for([] { return false; }, 300);
      window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-cards.png");
    }
  }
  // And carried on from.
  mock.answer(nlohmann::json::array({{{"content", "Yes: `corpus_main` calls `puts` with \"Hello from the Geryon corpus\" at 0010119e; `nothing_here` isn't one.\n\nNext: Who calls corpus_main? | What does puts print?"}}}));
  panel->prompt()->setPlainText(QStringLiteral("Is that all?"));
  panel->send();
  REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.size() == 18; }));
  CHECK(mock.requests().back()["body"]["messages"].size() >= 8);
  CHECK(mock.requests().back()["body"]["messages"][0]["content"].get<std::string>().find("**Naming:** snake_case") != std::string::npos);
  // Its names are chips of hello's: the function, an import, the string, the address.
  {
    const QList<ui::AnswerView*> answers = panel->findChildren<ui::AnswerView*>(QStringLiteral("AiChatAnswer"));
    REQUIRE_FALSE(answers.isEmpty());
    ui::AnswerView* last = answers.back();
    REQUIRE(wait_for([&] { return !last->blocks().empty(); }));
    std::vector<std::pair<QString, ui::answer::Entity>> chips;
    for (const ui::answer::Run& r : last->blocks().front().runs) {
      if (r.entity != ui::answer::Entity::None) chips.emplace_back(r.text, r.entity);
    }
    using E = ui::answer::Entity;
    CHECK(chips == std::vector<std::pair<QString, E>>{{QStringLiteral("corpus_main"), E::Function},
                                                       {QStringLiteral("puts"), E::Function},
                                                       {QStringLiteral("\"Hello from the Geryon corpus\""), E::String},
                                                       {QStringLiteral("0010119e"), E::Address}});
    // A rest on one: the code views' card.
    auto* transcript = panel->findChild<ui::ChatTranscript*>(QStringLiteral("AiChat"));
    REQUIRE(transcript != nullptr);
    const auto main_chip = std::ranges::find(last->blocks().front().runs, E::Function, &ui::answer::Run::entity);
    Q_EMIT transcript->peek(QUrl(main_chip->link), QPoint(200, 200));
    CHECK(wait_for([&] {
      auto* card = panel->findChild<ui::HoverPopup*>(QStringLiteral("AiChatPeek"));
      return card != nullptr && card->isVisible();
    }));
    Q_EMIT transcript->peek(QUrl(), QPoint());
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      panel->findChild<ui::HoverPopup*>(QStringLiteral("AiChatPeek"))->dismiss();
      QCoreApplication::processEvents();
      wait_for([] { return false; }, 300);
      window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-chips.png");
    }
  }
  // Its foot: what it took, and on hover Copy, Retry and Branch from here; what to ask next.
  {
    CHECK(work.chat().entries.back().follow_ups == QStringList{QStringLiteral("Who calls corpus_main?"), QStringLiteral("What does puts print?")});
    CHECK_FALSE(work.chat().entries.back().text.contains(QStringLiteral("Next:")));
    QList<QPushButton*> next;
    REQUIRE(wait_for([&] {
      next.clear();
      for (QPushButton* b : panel->findChildren<QPushButton*>(QStringLiteral("AiChatFollowUp"))) {
        if (b->isVisibleTo(panel)) next << b;
      }
      return next.size() == 2;
    }));
    QLabel* took = nullptr;
    for (QLabel* l : panel->findChildren<QLabel*>(QStringLiteral("AiChatStats"))) {
      if (l->isVisibleTo(panel) && !l->text().isEmpty()) took = l;
    }
    REQUIRE(took != nullptr);
    CHECK(took->text().contains(QStringLiteral(" in · ")));
    QWidget* actions = nullptr;
    for (QWidget* w : panel->findChildren<QWidget*>(QStringLiteral("AiChatAnswerActions"))) actions = w;
    REQUIRE(actions != nullptr);
    CHECK(actions->isVisibleTo(panel));  // the last answer's are always there
    CHECK(actions->findChild<QToolButton*>(QStringLiteral("AiChatRetryAnswer")) != nullptr);  // the thread's last
    // Branch from here: a new thread, what was said up to it.
    const std::size_t said = work.chat().entries.size();
    actions->findChild<QToolButton*>(QStringLiteral("AiChatBranch"))->click();
    REQUIRE(wait_for([&] { return work.chat().id != talk; }));
    CHECK(work.chat().title.endsWith(QStringLiteral("(branch)")));
    CHECK(work.chat().entries.size() == said);
    REQUIRE(work.open_chat(talk));
    // A suggested question, asked.
    REQUIRE(wait_for([&] {
      next.clear();
      for (QPushButton* b : panel->findChildren<QPushButton*>(QStringLiteral("AiChatFollowUp"))) {
        if (b->isVisibleTo(panel)) next << b;
      }
      return next.size() == 2;
    }));
    mock.answer(nlohmann::json::array({{{"content", "main does."}}}));
    next.front()->click();
    REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.back().text == QStringLiteral("main does."); }));
    CHECK(std::ranges::any_of(work.chat().entries, [](const ui::AiChatEntry& e) { return e.kind == ui::AiChatEntry::Kind::User && e.text == QLatin1String("Who calls corpus_main?"); }));
  }

  // A thread keeps its mode; a new one starts in Ask; the mode's kept with it.
  panel->agent()->setChecked(true);
  CHECK(work.chat().agent);
  panel->new_thread();
  CHECK_FALSE(panel->agent()->isChecked());
  CHECK_FALSE(work.chat().agent);
  REQUIRE(work.open_chat(talk));
  QCoreApplication::processEvents();
  CHECK(panel->agent()->isChecked());

  // A turn that fails: Try again asks once more; Use … instead, on a local profile.
  {
    const auto shown = [&](const char* name) {
      for (QPushButton* b : panel->findChildren<QPushButton*>(QString::fromLatin1(name))) {
        if (b->isVisibleTo(panel)) return b;
      }
      return static_cast<QPushButton*>(nullptr);
    };
    const auto asked = [&] { return std::ranges::count(work.chat().entries, ui::AiChatEntry::Kind::User, &ui::AiChatEntry::kind); };
    const auto failed = [&] { return !work.chat().running && !work.chat().entries.empty() && work.chat().entries.back().failed; };
    mock.fail({400});
    panel->prompt()->setPlainText(QStringLiteral("Will this fail?"));
    panel->send();
    REQUIRE(wait_for(failed));
    QPushButton* retry = nullptr;
    REQUIRE(wait_for([&] { return (retry = shown("AiChatRetry")) != nullptr; }));
    QPushButton* other = shown("AiChatRetryOn");
    REQUIRE(other != nullptr);
    CHECK(other->text() == QStringLiteral("Use spare instead"));
    const auto before_retry = asked();
    mock.answer(nlohmann::json::array({{{"content", "Not this time."}}}));
    retry->click();
    REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.back().text == QStringLiteral("Not this time."); }));
    CHECK(asked() == before_retry);  // asked again, not twice
    CHECK_FALSE(std::ranges::any_of(work.chat().entries, &ui::AiChatEntry::failed));
    // Once more, on the other.
    mock.fail({400});
    panel->prompt()->setPlainText(QStringLiteral("And this?"));
    panel->send();
    REQUIRE(wait_for(failed));
    REQUIRE(wait_for([&] { return shown("AiChatRetryOn") != nullptr; }));
    mock.answer(nlohmann::json::array({{{"content", "On the spare."}}}));
    shown("AiChatRetryOn")->click();
    REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.back().text == QStringLiteral("On the spare."); }));
    CHECK(work.chat().profile == QStringLiteral("spare"));
    work.set_chat_profile(QStringLiteral("mock"));
    // Retry on an answer: asked again with the history as it was then; the new answer under the
    // earlier one, which folds.
    mock.answer(nlohmann::json::array({{{"content", "Once more."}}}));
    const auto before_again = asked();
    REQUIRE(work.retry({}));
    REQUIRE(wait_for([&] { return !work.chat().running && work.chat().entries.back().text == QStringLiteral("Once more."); }));
    CHECK(asked() == before_again);
    CHECK(mock.requests().back()["body"].dump().find("On the spare.") == std::string::npos);
    CHECK(std::ranges::any_of(work.chat().entries, [](const ui::AiChatEntry& e) { return e.earlier && e.text == QStringLiteral("On the spare."); }));
    CHECK_FALSE(work.chat().entries.back().earlier);
    CHECK(wait_for([&] {
      for (QLabel* l : panel->findChildren<QLabel*>()) {
        if (l->isVisibleTo(panel) && l->text().startsWith(QStringLiteral("Earlier answer"))) return true;
      }
      return false;
    }));
  }

  // `@`: what it may mention, as it's typed; picked, it's in the words, marked, and its context
  // goes with the message.
  {
    CHECK(panel->prompt()->placeholderText() == QStringLiteral("Ask about this program… @ to mention, / for actions"));
    panel->prompt()->setFocus();
    panel->prompt()->setPlainText(QStringLiteral("Who calls "));
    panel->prompt()->moveCursor(QTextCursor::End);
    QTest::keyClicks(panel->prompt(), QStringLiteral("@mai"));
    CAPTURE(offered().join(QStringLiteral(" | ")).toStdString());
    REQUIRE_FALSE(offered().isEmpty());
    CHECK(offered().front() == QStringLiteral("main"));
    CHECK(offered().contains(QStringLiteral("corpus_main")));
    QTest::keyClick(panel->prompt(), Qt::Key_Tab);
    CHECK(panel->prompt()->toPlainText() == QStringLiteral("Who calls @main "));
    CHECK(offered().isEmpty());
    const auto marks = panel->prompt()->document()->firstBlock().layout()->formats();
    REQUIRE(marks.size() == 1);
    CHECK(marks[0].start == 10);
    CHECK(marks[0].length == 5);
    // A string, in quotes.
    QTest::keyClicks(panel->prompt(), QStringLiteral("and uses @\"Hello"));
    CAPTURE(offered().join(QStringLiteral(" | ")).toStdString());
    REQUIRE_FALSE(offered().isEmpty());
    CHECK(offered().front().startsWith(QStringLiteral("\"Hello from the Geryon")));
    QTest::keyClick(panel->prompt(), Qt::Key_Return);
    CHECK(panel->prompt()->toPlainText().startsWith(QStringLiteral("Who calls @main and uses @\"Hello from the Geryon corpus")));
    CHECK(work.chat().running == false);  // Enter picked it: nothing sent
    // Sent: each one's context, after the waiting for main's C.
    mock.answer(nlohmann::json::array({{{"content", "main does."}}}));
    const std::size_t asked = mock.requests().size();
    panel->send();
    REQUIRE(wait_for([&] { return mock.requests().size() > asked && !work.chat().running; }));
    const std::string body = mock.requests().back()["body"].dump();
    CHECK(body.find("The message mentions `main`:") != std::string::npos);
    CHECK(body.find("Function main at") != std::string::npos);
    CHECK(body.find("The message mentions the string at") != std::string::npos);
    const auto you = std::ranges::find(work.chat().entries | std::views::reverse, ui::AiChatEntry::Kind::User, &ui::AiChatEntry::kind);
    REQUIRE(you != (work.chat().entries | std::views::reverse).end());
    REQUIRE(you->mentions.size() == 2);
    CHECK(you->mentions[0] == QStringLiteral("main"));
    // In its bubble: marked in the words, and chips.
    QLabel* words = nullptr;
    REQUIRE(wait_for([&] {
      for (QLabel* l : panel->findChildren<QLabel*>(QStringLiteral("AiChatUserText"))) {
        if (l->isVisibleTo(panel) && l->text().contains(QStringLiteral("@main</span>"))) words = l;
      }
      return words != nullptr;
    }));
    CHECK(words->textFormat() == Qt::RichText);
  }

  // The meter's Scope: the thread's; Selection takes the function's chip off, Program sends the
  // program's overview.
  {
    const auto popover = [&] {
      QWidget* pop = nullptr;
      wait_for([&] {
        for (QWidget* w : QApplication::allWidgets()) {
          if (w->objectName() == QLatin1String("AiChatMeterPopover") && w->isVisible()) pop = w;
        }
        return pop != nullptr;
      });
      return pop;
    };
    const auto pick = [&](int id) {
      panel->findChild<QToolButton*>(QStringLiteral("AiChatMeter"))->click();
      QWidget* pop = popover();
      REQUIRE(pop != nullptr);
      QWidget* scope = pop->findChild<QWidget*>(QStringLiteral("AiChatScope"));
      REQUIRE(scope != nullptr);
      const auto buttons = scope->findChildren<QToolButton*>();
      REQUIRE(buttons.size() == 4);
      buttons[id]->click();  // chosen, it closes
      REQUIRE(wait_for([&] { return !pop->isVisible(); }));
    };
    CHECK(work.chat_scope() == ui::ChatScope::Function);
    auto* chip = panel->findChild<QWidget*>(QStringLiteral("AiChatFunctionChip"));
    REQUIRE(chip != nullptr);
    REQUIRE(wait_for([&] { return chip->isVisibleTo(panel); }));
    pick(0);
    CHECK(work.chat_scope() == ui::ChatScope::Selection);
    CHECK(wait_for([&] { return !chip->isVisibleTo(panel); }));
    pick(3);
    CHECK(work.chat_scope() == ui::ChatScope::Program);
    CHECK(wait_for([&] { return chip->isVisibleTo(panel); }));
    panel->findChild<QToolButton*>(QStringLiteral("AiChatMeter"))->click();
    QWidget* pop = popover();
    REQUIRE(pop != nullptr);
    QStringList parts;
    for (QLabel* l : pop->findChildren<QLabel*>(QStringLiteral("AiChatMeterPart"))) parts << l->text();
    CAPTURE(parts.join(QStringLiteral(" | ")).toStdString());
    CHECK(parts.contains(QStringLiteral("Program overview")));
    pop->close();
    mock.answer(nlohmann::json::array({{{"content", "A greeter."}}}));
    const std::size_t asked = mock.requests().size();
    panel->prompt()->setPlainText(QStringLiteral("What is it?"));
    panel->send();
    REQUIRE(wait_for([&] { return mock.requests().size() > asked && !work.chat().running; }));
    const std::string body = mock.requests().back()["body"].dump();
    CHECK(body.find("The program, in outline:") != std::string::npos);
    CHECK(body.find("Entry points:") != std::string::npos);
    work.set_chat_scope(ui::ChatScope::Function);
  }

  // Esc with nothing answering: back to the code (the window active again: a popover was).
  window.activateWindow();
  REQUIRE(wait_for([&] { return window.isActiveWindow(); }));
  panel->prompt()->setFocus();
  REQUIRE(wait_for([&] { return panel->prompt()->hasFocus(); }));
  QTest::keyClick(panel->prompt(), Qt::Key_Escape);
  CHECK(wait_for([&] { return tab->view()->hasFocus(); }));

  // Its program not in front: the thread says so, and brings it there.
  auto* elsewhere = panel->findChild<QFrame*>(QStringLiteral("AiChatElsewhere"));
  REQUIRE(elsewhere != nullptr);
  CHECK_FALSE(elsewhere->isVisibleTo(panel));
  window.editor().show_tab(tab);
  window.commands().action(QStringLiteral("tab.close"))->trigger();  // nothing changed in it: nothing to ask
  REQUIRE(wait_for([&] { return window.editor().tabs().empty(); }));
  CHECK(wait_for([&] { return elsewhere->isVisibleTo(panel); }));
  CHECK(elsewhere->findChild<QLabel*>(QStringLiteral("AiChatElsewhereText"))->text().startsWith(QStringLiteral("This thread is about hello, which isn't")));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    QCoreApplication::processEvents();
    wait_for([] { return false; }, 300);
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-elsewhere.png");
  }
  elsewhere->findChild<QPushButton*>(QStringLiteral("AiChatBringToFront"))->click();
  REQUIRE(wait_for([&] { return window.current_document() != nullptr && window.current_document()->path() == path; }));
  CHECK(wait_for([&] { return !elsewhere->isVisibleTo(panel); }));
}

TEST_CASE("Threads: a new one while one answers leaves it answering behind; History lists both; opened, it's as it is" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  ui::Assistant* assistant = window.ai_commands().assistant();
  ui::AiPanel* panel = assistant->chat();
  ui::AiWork& work = ai.work();

  // A question, slowly; a new thread while it answers.
  mock.configure({{"delay", 0.2}, {"chunk", 1}});
  mock.answer(nlohmann::json::array({{{"content", "Answer one."}}}));
  panel->prompt()->setPlainText(QStringLiteral("First question"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().running; }));
  const QString first = work.chat().id;
  REQUIRE_FALSE(first.isEmpty());
  panel->new_thread();
  CHECK(work.chat().id.isEmpty());
  CHECK_FALSE(work.chat().running);
  CHECK(work.chat().entries.empty());
  // Behind, it's listed and answers on: brought back, it's still answering, then done.
  std::vector<ai::ChatSummary> listed = work.threads();
  REQUIRE(listed.size() == 1);
  CHECK(listed[0].chat == first.toStdString());
  CHECK(listed[0].first == "First question");
  REQUIRE(work.open_chat(first));
  CHECK(work.chat().id == first);
  REQUIRE(wait_for([&] { return !work.chat().running; }));
  REQUIRE_FALSE(work.chat().entries.empty());
  CHECK(work.chat().entries.back().kind == ui::AiChatEntry::Kind::Assistant);
  CHECK(work.chat().entries.back().text == QStringLiteral("Answer one."));

  // Put away again while it answers a second time: it ends behind, its answer there.
  mock.configure({{"delay", 0.05}, {"chunk", 1}});
  mock.answer(nlohmann::json::array({{{"content", "Answer two."}}}));
  panel->prompt()->setPlainText(QStringLiteral("And another"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().running; }));
  panel->new_thread();
  REQUIRE(wait_for([&] { return mock.requests().size() == 2; }));
  wait_for([] { return false; }, 3000);  // it streams on, behind, and ends
  mock.configure({{"delay", 0.0}, {"chunk", 4}});
  // A thread of its own in front meanwhile.
  panel->prompt()->setPlainText(QStringLiteral("Second thread"));
  panel->send();
  REQUIRE(wait_for([&] { return !work.chat().entries.empty() && !work.chat().running; }));
  const QString second = work.chat().id;
  listed = work.threads();
  REQUIRE(listed.size() == 2);
  CHECK(listed[0].chat == second.toStdString());
  CHECK(listed[1].chat == first.toStdString());
  CHECK(listed[1].turns == 2);
  // History lists both and opens the first as it was left: both answers in it.
  assistant->show_section(ui::Assistant::Section::History);
  REQUIRE(assistant->history_count() == 2);
  REQUIRE(assistant->open_history(1));
  CHECK(assistant->section() == ui::Assistant::Section::Chat);
  CHECK(work.chat().id == first);
  CHECK_FALSE(work.chat().running);
  CHECK(work.chat().entries.back().kind == ui::AiChatEntry::Kind::Assistant);
  CHECK(work.chat().entries.back().text == QStringLiteral("Answer two."));
  CHECK(work.chat().history.size() == 4);
  // And kept on disk as it ended (ai.transcripts is on).
  const std::vector<ai::ChatSummary> kept = work.saved_chats();
  CHECK(std::ranges::any_of(kept, [&](const ai::ChatSummary& c) { return c.chat == first.toStdString() && c.turns == 2; }));
}

TEST_CASE("Runs: an agent turn shows its steps as it goes; ended, it stays with how it ended and opens its thread; Stop ends one" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  using nlohmann::json;
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  ui::Assistant* assistant = window.ai_commands().assistant();
  ui::AiPanel* panel = window.ai_commands().panel();
  ui::RunsView* runs = assistant->runs_view();
  ui::AiWork& work = ai.work();
  const auto steps_said = [&](ui::AgentCard* card) {
    QStringList said;
    for (QWidget* row : card->findChildren<QWidget*>(QStringLiteral("RunStep"))) {
      QStringList parts;
      for (QWidget* w : row->findChildren<QWidget*>()) {
        auto* l = qobject_cast<QLabel*>(w);
        const QString part = l != nullptr ? l->text() : w->objectName() == QStringLiteral("RunStepChip") ? w->accessibleName() : QString();
        if (!part.isEmpty()) parts << part;
      }
      said << parts.join(QLatin1Char(' '));
    }
    return said;
  };

  // An agent turn: a read, a rename, an answer; each answer slow enough to watch.
  mock.configure({{"delay", 0.05}});
  mock.answer(json::array({{{"content", R"({"tool": "decompile", "arguments": {"function": "corpus_main"}})"}},
                           {{"content", R"({"tool": "rename", "arguments": {"target": "corpus_main", "new_name": "greet"}})"}},
                           {{"content", "Renamed it greet: it prints a greeting."}}}));
  panel->agent()->setChecked(true);
  panel->prompt()->setPlainText("name the main function");
  panel->send();
  window.commands().action(QStringLiteral("assistant.runs"))->trigger();
  REQUIRE(wait_for([&] { return runs->agent_card() != nullptr; }));
  ui::AgentCard* card = runs->agent_card();
  CHECK(card->property("running").toBool());
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunTitle"))->text() == QStringLiteral("Agent · name the main function"));
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunSteps"))->text().endsWith(QStringLiteral(" of 25")));
  CHECK(static_cast<ui::FlatTab*>(assistant->section_button(ui::Assistant::Section::Runs))->count() == 1);
  // Its steps as they go: the read done, in words, about the function.
  REQUIRE(wait_for([&] { return !work.agent_turns().empty() && work.agent_turns().front().steps >= 1 && steps_said(card).value(0).startsWith(QStringLiteral("Decompiled corpus_main")); }));
  // A task too, as the Tasks panel lists it; and the pill's card shows it.
  const std::string turn_origin = "turn:" + work.agent_turns().front().run.toStdString();
  ui::TaskRegistry& tasks = window.workspace().tasks();
  REQUIRE(tasks.from(turn_origin) != nullptr);
  CHECK(tasks.from(turn_origin)->kind == ui::TaskKind::AiAgent);
  CHECK_FALSE(ui::is_over(tasks.from(turn_origin)->state));
  CHECK(tasks.from(turn_origin)->status.starts_with("step 1 of 25"));
  ui::AssistantPill* pill = window.assistant_pill();
  pill->open_card(true);
  REQUIRE(pill->card() != nullptr);
  CHECK(pill->card()->findChild<ui::TaskRow*>(QStringLiteral("AssistantRun")) != nullptr);
  CHECK(pill->card()->findChild<QPushButton*>(QStringLiteral("AssistantStopChat")) == nullptr);
  pill->card()->dismiss();
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    QCoreApplication::processEvents();
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-runs-agent.png");
  }
  REQUIRE(wait_for([&] { return !work.chat().running; }));
  QCoreApplication::processEvents();

  // Ended: its record's card, how it ended, and kept beside its thread.
  CHECK(runs->agent_card() == nullptr);
  REQUIRE(work.run_records().size() == 1);
  const ai::RunRecord record = work.run_records().front();
  CHECK(record.ended == "answered");
  CHECK(record.steps == 2);
  CHECK(record.changes == 1);
  CHECK(record.chat == work.chat().id.toStdString());
  CHECK(record.tokens > 0);
  card = runs->agent_card(QString::fromStdString(record.run));
  REQUIRE(card != nullptr);
  CHECK_FALSE(card->property("running").toBool());
  CHECK(card->findChild<ui::Chip*>(QStringLiteral("RunState"))->text() == QStringLiteral("done"));
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunLine"))->text() == QStringLiteral("1 change in 2 steps"));
  CHECK(runs->finished_count() == 1);
  CHECK(static_cast<ui::FlatTab*>(assistant->section_button(ui::Assistant::Section::Runs))->count() == 0);
  const std::filesystem::path sidecar = window.workspace().session().project()->locator().sidecar();
  REQUIRE(ai::kept_runs(sidecar, "").size() == 1);
  CHECK(ai::kept_runs(sidecar, "").front().run == record.run);
  REQUIRE(tasks.from(turn_origin) != nullptr);
  CHECK(tasks.from(turn_origin)->state == ui::TaskState::Succeeded);
  CHECK(tasks.from(turn_origin)->result == "1 change in 2 steps");

  // Open the thread: the conversation it's in, in Chat, from another.
  work.new_chat();
  CHECK(work.chat().id.isEmpty());
  // Raw Events, from its kept conversation now: what was said, each call, the answer.
  card->findChild<QPushButton*>(QStringLiteral("RunRaw"))->click();
  auto* raw = window.findChild<ui::TableDialog*>(QStringLiteral("RunRawEvents"));
  REQUIRE(raw != nullptr);
  QStringList kinds, what;
  for (int r = 0; r < raw->view()->model()->rowCount(); ++r) {
    kinds << raw->view()->model()->index(r, 1).data().toString();
    what << raw->view()->model()->index(r, 2).data().toString();
  }
  CHECK(kinds.mid(0, 3) == QStringList{QStringLiteral("user"), QStringLiteral("tool"), QStringLiteral("tool")});
  CHECK(what.mid(0, 3) == QStringList{QStringLiteral("name the main function"), QStringLiteral("decompile"), QStringLiteral("rename")});
  CHECK(raw->view()->model()->index(1, 3).data().toString().contains(QStringLiteral("corpus_main")));
  CHECK(kinds.contains(QStringLiteral("assistant")));
  raw->close();
  QCoreApplication::processEvents();
  card->findChild<QPushButton*>(QStringLiteral("RunOpenThread"))->click();
  CHECK(work.chat().id.toStdString() == record.chat);
  CHECK(assistant->section() == ui::Assistant::Section::Chat);

  // Stop: the turn ends as stopped, and says so.
  window.commands().action(QStringLiteral("assistant.runs"))->trigger();
  mock.configure({{"delay", 0.2}});
  mock.answer(json::array({{{"content", "A long answer that takes its time to come, a few letters at a time, slowly."}}}));
  panel->prompt()->setPlainText("say something slowly");
  panel->send();
  REQUIRE(wait_for([&] { return runs->agent_card() != nullptr; }));
  runs->agent_card()->findChild<QPushButton*>(QStringLiteral("RunStop"))->click();
  REQUIRE(wait_for([&] { return !work.chat().running; }));
  QCoreApplication::processEvents();
  REQUIRE(work.run_records().size() == 2);
  CHECK(work.run_records().front().ended == "stopped");
  card = runs->agent_card(QString::fromStdString(work.run_records().front().run));
  REQUIRE(card != nullptr);
  CHECK(card->findChild<ui::Chip*>(QStringLiteral("RunState"))->text() == QStringLiteral("stopped"));
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunLine"))->text() == QStringLiteral("Stopped before its first step"));
  REQUIRE(tasks.from("turn:" + work.run_records().front().run) != nullptr);
  CHECK(tasks.from("turn:" + work.run_records().front().run)->state == ui::TaskState::Canceled);
  CHECK(runs->finished_count() == 2);
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    QCoreApplication::processEvents();
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-runs-agent-done.png");
  }

  // An MCP client's changes: a card of their own, sent to Review, with Review while they wait.
  const std::optional<program::Address> main_entry = tab->view()->model().find("main");
  REQUIRE(main_entry.has_value());
  const json changes = {{"changeset", 1}, {"items", json::array({{{"op", "rename"}, {"address", main_entry->str()}, {"name", "main"}, {"new_name", "from_mcp"}}})}};
  REQUIRE(work.take_changes({"run-00000000000000bb", path.toStdString(), "cli-agent", "name main", ai::utc_now(), changes, {}}));
  QCoreApplication::processEvents();
  ui::McpCard* mcp = runs->mcp_card(QStringLiteral("run-00000000000000bb"));
  REQUIRE(mcp != nullptr);
  CHECK(mcp->findChild<QLabel*>(QStringLiteral("RunTitle"))->text() == QStringLiteral("MCP · cli-agent: name main"));
  CHECK(mcp->findChild<ui::Chip*>(QStringLiteral("RunState"))->text() == QStringLiteral("in review"));
  CHECK(mcp->findChild<QLabel*>(QStringLiteral("RunLine"))->text() == QStringLiteral("1 change, sent to Review"));
  CHECK(runs->finished_count() == 3);
  REQUIRE(ai::kept_runs(sidecar, "").front().kind == "mcp");
  CHECK(ai::kept_runs(sidecar, "").front().client == "cli-agent");
  REQUIRE(tasks.from("mcp:run-00000000000000bb") != nullptr);
  CHECK(tasks.from("mcp:run-00000000000000bb")->kind == ui::TaskKind::AiMcp);
  CHECK(tasks.from("mcp:run-00000000000000bb")->state == ui::TaskState::Succeeded);
  CHECK(tasks.from("mcp:run-00000000000000bb")->result == "1 change, sent to Review");
  // Its change as the chat's card shows one, its tick Review's.
  auto* mcp_rows = mcp->findChild<QWidget*>(QStringLiteral("RunChanges"));
  REQUIRE(mcp_rows != nullptr);
  CHECK(mcp_rows->findChild<QLabel*>(QStringLiteral("AiChatChangeProposed"))->text() == QStringLiteral("from_mcp"));
  CHECK(mcp_rows->findChild<QLabel*>(QStringLiteral("AiChatChangeProposed"))->accessibleName() == QStringLiteral("main to from_mcp"));  // what it was, struck out
  auto* mcp_tick = mcp_rows->findChild<ui::ReviewTick*>(QStringLiteral("AiChatChangeTick"));
  REQUIRE(mcp_tick != nullptr);
  const auto mcp_run = [&] { return std::ranges::find(work.review(), QStringLiteral("run-00000000000000bb"), &ui::ReviewRun::id); };
  REQUIRE(mcp_run() != work.review().end());
  const bool mcp_was = mcp_run()->items[0].proposal.checked;
  CHECK(mcp_tick->isChecked() == mcp_was);
  mcp_tick->click();
  REQUIRE(wait_for([&] { return mcp_run()->items[0].proposal.checked != mcp_was; }));
  QCoreApplication::processEvents();
  mcp_tick = mcp->findChild<QWidget*>(QStringLiteral("RunChanges"))->findChild<ui::ReviewTick*>(QStringLiteral("AiChatChangeTick"));
  CHECK(mcp_tick->isChecked() != mcp_was);
  work.set_checked(QStringLiteral("run-00000000000000bb"), 0, mcp_was);
  QCoreApplication::processEvents();
  CHECK(mcp->findChild<QWidget*>(QStringLiteral("RunChanges"))->findChild<ui::ReviewTick*>(QStringLiteral("AiChatChangeTick"))->isChecked() == mcp_was);
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    QCoreApplication::processEvents();
    window.ai_commands().assistant_dock()->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + "/assistant-runs-mcp.png");
  }
  auto* review = mcp->findChild<QPushButton*>(QStringLiteral("RunReview"));
  REQUIRE(review != nullptr);
  CHECK(review->isVisibleTo(mcp));
  review->click();
  CHECK(assistant->section() == ui::Assistant::Section::Review);
  // Clear Finished Runs takes every kind.
  window.findChild<QAbstractButton*>(QStringLiteral("AssistantClearRuns"))->click();
  CHECK(runs->count() == 0);
}

TEST_CASE("Quiet: with the AI on and nothing asked, no request goes out (ghost names off); with no profile, none at all" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  profiles.roles["actions"] = "mock";
  profiles.roles["batch"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.activateWindow();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  const auto said = [&] { return mock.requests().empty() ? std::string() : mock.requests().front().dump().substr(0, 400); };
  // All of the AI's in sight: the Assistant, the decompiler with its lens and strip, the cursor
  // moving from function to function.
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  ui::DecompilerTab* decompiler = nullptr;
  for (ui::EditorTab* t : window.editor().all_tabs()) {
    if (auto* found = qobject_cast<ui::DecompilerTab*>(t)) decompiler = found;
  }
  REQUIRE(decompiler != nullptr);
  for (const char* name : {"corpus_main", "main", "corpus_main"}) {
    const std::optional<program::Address> at = tab->view()->model().find(name);
    if (!at) continue;
    tab->view()->go_to(*at);
    decompiler->refresh();
    REQUIRE(wait_for([&] { return !decompiler->view()->text().isEmpty(); }, 20000));
    wait_for([] { return false; }, 1000);
  }
  wait_for([] { return false; }, 2500);
  INFO(said());
  CHECK(mock.requests().empty());

  // No profile: what would ask has nothing to ask with.
  REQUIRE(ai.save_profiles(ai::Profiles{}));
  if (QAction* name = window.commands().action(QStringLiteral("ai.action.name")); name != nullptr) name->trigger();
  window.commands().action(QStringLiteral("ai.ask_here"))->trigger();
  wait_for([] { return false; }, 1500);
  INFO(said());
  CHECK(mock.requests().empty());
}

TEST_CASE("The AI layout: the threads, the conversation, the code following the run and its changes; Code again as it was, and both kept with the session" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  using nlohmann::json;
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.resize(1512, 880);  // as wide as a laptop's screen
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr && tab->document() != nullptr && tab->document()->loaded(); }));
  const listing::ListingModel& model = tab->view()->model();
  const std::optional<program::Address> greeter = model.find("corpus_main");
  const std::optional<program::Address> main_entry = model.find("main");
  REQUIRE(greeter);
  REQUIRE(main_entry);
  const program::Function* corpus_main = model.function_containing(*greeter);
  REQUIRE(corpus_main != nullptr);
  const program::Address entry = corpus_main->entry;
  const auto in_front = [&]() -> std::optional<program::Address> {
    const program::Function* f = model.function_containing(tab->view()->cursor_address());
    return f != nullptr ? std::optional(f->entry) : std::nullopt;
  };
  // Code as it starts: the listing, the decompiler beside it in a group of its own.
  const auto has_decompiler = [&] {
    return std::ranges::any_of(window.editor().all_tabs(), [](ui::EditorTab* t) { return qobject_cast<ui::DecompilerTab*>(t) != nullptr; });
  };
  if (!has_decompiler()) window.commands().action(QStringLiteral("view.panel.decompiler"))->trigger();
  window.editor().show_tab(tab);
  tab->view()->go_to(*main_entry);
  REQUIRE(window.editor().groups().size() == 2);
  ui::AiCommands& commands = window.ai_commands();
  ui::Assistant* assistant = commands.assistant();
  ui::AiPanel* panel = commands.panel();
  ui::AiWork& work = ai.work();
  auto* to_ai = window.findChild<QAbstractButton*>(QStringLiteral("LayoutSwitchAi"));
  auto* to_code = window.findChild<QAbstractButton*>(QStringLiteral("LayoutSwitchCode"));
  REQUIRE(to_ai != nullptr);
  REQUIRE(to_code != nullptr);
  CHECK(to_ai->isVisible());
  CHECK(to_code->isChecked());

  // AI, from the title bar.
  to_ai->click();
  CHECK(window.agent_view());
  CHECK(to_ai->isChecked());
  // The code: one group, the decompiler, the graph and the listing, the decompiler in front.
  REQUIRE(window.editor().groups().size() == 1);
  ui::TabGroup* code = window.editor().groups().front();
  REQUIRE(code->count() >= 3);
  CHECK(qobject_cast<ui::DecompilerTab*>(code->widget(0)) != nullptr);
  CHECK(qobject_cast<ui::FunctionGraphTab*>(code->widget(1)) != nullptr);
  CHECK(code->widget(2) == tab);
  CHECK(code->currentIndex() == 0);
  auto* decompiler = qobject_cast<ui::DecompilerTab*>(code->widget(0));
  REQUIRE(decompiler != nullptr);
  // The threads at the left, the conversation beside them, the run's changes under the code.
  QWidget* threads = commands.threads_dock();
  QWidget* talk = commands.assistant_dock();
  QWidget* changes = commands.run_changes_dock();
  const auto at = [&](const QWidget* w) { return w->mapTo(&window, QPoint(0, 0)); };
  REQUIRE(wait_for([&] { return threads->isVisible() && talk->isVisible() && changes->isVisible() && code->isVisible(); }));
  wait_for([] { return false; }, 200);  // laid out
  CHECK(at(threads).x() < at(talk).x());
  CHECK(at(talk).x() < at(code).x());
  CHECK(at(changes).y() > at(code).y() + code->height() / 2);
  CHECK(std::abs(at(changes).x() - at(code).x()) < 40);
  CHECK(threads->width() < talk->width());
  // The threads' + rides beside their tab; the layout's panels aren't closed but by leaving it.
  auto* plus = window.findChild<QToolButton*>(QStringLiteral("AiThreadsNew"));
  REQUIRE(plus != nullptr);
  CHECK(wait_for([&] { return plus->isVisible() && at(plus).y() < at(threads).y(); }));
  CHECK_FALSE(commands.threads_dock()->features().testFlag(ads::CDockWidget::DockWidgetClosable));
  // Each of the layout's tabs has an icon that draws (one not compiled in draws nothing).
  for (ads::CDockWidget* dock : {commands.threads_dock(), commands.assistant_dock(), commands.run_changes_dock()}) {
    CAPTURE(dock->objectName().toStdString());
    const QImage drawn = dock->icon().pixmap(QSize(16, 16)).toImage();
    bool inked = false;
    for (int y = 0; y < drawn.height() && !inked; ++y) {
      for (int x = 0; x < drawn.width() && !inked; ++x) inked = qAlpha(drawn.pixel(x, y)) > 0;
    }
    CHECK(inked);
  }
  CHECK_FALSE(commands.assistant_dock()->features().testFlag(ads::CDockWidget::DockWidgetClosable));
  // The conversation under its own tab, named by the thread; its sections are the other panels.
  CHECK(assistant->agent_layout());
  CHECK_FALSE(assistant->section_button(ui::Assistant::Section::Chat)->isVisible());
  CHECK(assistant->title() == QStringLiteral("New thread"));
  CHECK(assistant->meter_text().endsWith(QStringLiteral("tokens")));

  // An agent run: a read, a finding, a rename, an answer; slow enough to watch.
  mock.configure({{"delay", 0.2}});
  mock.answer(json::array({{{"content", R"({"tool": "decompile", "arguments": {"function": "corpus_main"}})"}},
                           {{"content", R"({"tool": "report_finding", "arguments": {"title": "a fixed greeting", "finding": "`corpus_main` prints its greeting before it looks at `n`, whatever it is.", "function": "corpus_main", "addresses": ["0010119e", "001011cb"]}})"}},
                           {{"content", R"({"tool": "rename", "arguments": {"target": "corpus_main", "new_name": "greet"}})"}},
                           {{"content", "Renamed it `greet`: it prints a greeting, then the number it was given."}}}));
  panel->agent()->setChecked(true);
  panel->prompt()->setPlainText("name the main function");
  panel->send();
  // The run at the threads' top, with how far it is.
  ui::ThreadList* list = commands.threads()->list();
  REQUIRE(wait_for([&] {
    list->refresh();
    return !list->running_rows().isEmpty();
  }));
  CHECK(list->rows().value(0) == QStringLiteral("Running"));
  CHECK(list->running_rows().value(0).startsWith(QStringLiteral("Agent: name the main function · step ")));
  // The conversation's tab: the run, and its spend of its budget.
  REQUIRE(wait_for([&] { return assistant->title() == QStringLiteral("Agent: name the main function"); }));
  CHECK(assistant->meter_text().endsWith(QStringLiteral(" of 200k tokens")));
  // The composer's meter says the same while the run goes: what it has spent of its budget.
  auto* meter = panel->findChild<QToolButton*>(QStringLiteral("AiChatMeter"));
  REQUIRE(meter != nullptr);
  CHECK(wait_for([&] { return meter->toolTip().startsWith(QStringLiteral("This run has spent ")) && meter->toolTip().contains(QStringLiteral(" of its 200k-token budget")); }, 5000));
  CHECK(panel->prompt()->placeholderText() == QStringLiteral("Steer the run, or wait…"));
  // Its steps as they go, beside the Assistant's name how far.
  REQUIRE(wait_for([&] {
    auto* steps = panel->findChild<QWidget*>(QStringLiteral("AiChatToolCard"));
    return steps != nullptr && steps->isVisibleTo(panel);
  }));
  // The code follows it: corpus_main in the listing, the decompiler and its chip.
  REQUIRE(wait_for([&] { return commands.follower()->function() == entry && in_front() == entry; }));
  CHECK(commands.follower()->state() == ui::RunFollow::Following);
  // The finding: its card, its lines lit in the decompiler.
  REQUIRE(wait_for([&] { return panel->findChild<QFrame*>(QStringLiteral("AiChatFinding")) != nullptr; }));
  CHECK(panel->findChild<QLabel*>(QStringLiteral("AiChatFindingTitle"))->text() == QStringLiteral("Finding so far · a fixed greeting"));
  CHECK_FALSE(panel->chat_text().contains(QStringLiteral("{\"to")));  // the next call, written as words, isn't shown as them
  CHECK(wait_for([&] { return decompiler->view()->cited_lines().size() == 2; }, 20000));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    window.grab().save(QString::fromLocal8Bit(shots) + "/ai-layout.png");
  }
  // Gone elsewhere yourself, it stops; Follow the Run goes back.
  REQUIRE_FALSE(work.agent_turns().empty());
  tab->view()->go_to(*main_entry);
  CHECK(commands.follower()->state() == ui::RunFollow::Paused);
  CHECK(decompiler->view()->cited_lines().empty());
  window.commands().action(QStringLiteral("assistant.follow_run"))->trigger();
  CHECK(commands.follower()->state() == ui::RunFollow::Following);
  CHECK(in_front() == entry);

  // Ended: nothing to follow; its rename under the code, for review.
  REQUIRE(wait_for([&] { return work.agent_turns().empty(); }));
  CHECK(wait_for([&] { return commands.follower()->state() == ui::RunFollow::None; }));
  CHECK(decompiler->view()->cited_lines().empty());
  ui::RunChangesPanel* run_changes = commands.run_changes();
  REQUIRE(wait_for([&] {
    run_changes->refresh();
    return run_changes->waiting() == 1;
  }));
  CHECK(run_changes->review_button()->text() == QStringLiteral("Review 1"));
  CHECK(run_changes->review_button()->isVisible());
  CHECK(run_changes->review()->tree()->topLevelItemCount() == 1);
  CHECK(panel->findChild<QWidget*>(QStringLiteral("AiChatToolCard"))->isVisibleTo(panel));  // its steps, where they were
  CHECK(panel->prompt()->placeholderText() != QStringLiteral("Steer the run, or wait…"));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    window.grab().save(QString::fromLocal8Bit(shots) + "/ai-layout-done.png");
  }

  // Code again: as it was left, the threads and the changes closed, the Assistant as it was.
  to_code->click();
  CHECK_FALSE(window.agent_view());
  CHECK(window.editor().groups().size() == 2);
  CHECK(wait_for([&] { return !threads->isVisible() && !changes->isVisible(); }));
  CHECK_FALSE(assistant->agent_layout());
  CHECK(assistant->title() == QStringLiteral("Assistant"));
  CHECK(commands.threads_dock()->features().testFlag(ads::CDockWidget::DockWidgetClosable));
  // AI again: as it was left there.
  to_ai->click();
  CHECK(window.editor().groups().size() == 1);
  CHECK(wait_for([&] { return threads->isVisible(); }));
  // Kept with the session: read back in AI, Code's arrangement there to go back to.
  window.workspace().save_session();
  REQUIRE(window.workspace().restore_session());
  CHECK(window.agent_view());
  CHECK(window.editor().groups().size() == 1);
  to_code->click();
  CHECK_FALSE(window.agent_view());
  CHECK(window.editor().groups().size() == 2);
  // The AI off: the switch goes, and the window is in Code.
  to_ai->click();
  REQUIRE(window.agent_view());
  REQUIRE(gui.store->set(ai::keys::enabled.name, false, settings::Scope::User));
  CHECK(wait_for([&] { return !window.agent_view(); }));
  CHECK_FALSE(to_ai->isVisible());
  CHECK(window.editor().groups().size() == 2);
  REQUIRE(gui.store->set(ai::keys::enabled.name, true, settings::Scope::User));
  CHECK(wait_for([&] { return to_ai->isVisible(); }));
}

TEST_CASE("Steering: a steer waits for the run's next step, or cuts in at once; stopped, it comes back to the box; a message during an answer goes when it ends" * doctest::timeout(300)) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
  TempDir config, cache, state, d;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const ScopedEnv state_home("XDG_STATE_HOME", state.path().string());
  const ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  using nlohmann::json;
  test::AiMock mock;
  Gui gui;
  ui::MainWindow& window = *gui.window;
  ui::AiHost& ai = window.workspace().ai();
  ai.use_keys(ai::memory_store());
  ai::Profiles profiles;
  ai::Profile profile;
  profile.name = "mock";
  profile.base_url = mock.base_url();
  profile.model = "mock-model";
  profiles.profiles.push_back(std::move(profile));
  profiles.roles["chat"] = "mock";
  REQUIRE(ai.save_profiles(profiles));
  REQUIRE(window.open_project(d.path() / (stem + ".gpr")));
  window.show();
  window.open_program(path);
  REQUIRE(wait_for([&] { return window.has_program(path); }));
  ui::ProgramTab* tab = window.editor().tabs()[0];
  REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
  window.editor().show_tab(tab);
  window.commands().action(QStringLiteral("assistant.chat"))->trigger();
  ui::AiPanel* panel = window.ai_commands().panel();
  ui::AiWork& work = ai.work();
  const auto asked_with = [&](const QString& words) {
    for (const json& r : mock.requests()) {
      const json& messages = r["body"]["messages"];
      if (messages.is_array() && !messages.empty() && messages.back()["content"].is_string() && QString::fromStdString(messages.back()["content"].get<std::string>()) == words) return true;
    }
    return false;
  };

  // A run: a read, then an answer long enough to cut into, then the answer after the steer.
  mock.configure({{"delay", 0.05}});
  mock.answer(json::array({{{"content", R"({"tool": "decompile", "arguments": {"function": "corpus_main"}})"}},
                           {{"content", "First answer, long enough to take a while to come, so a steer can cut in before it ends, and on, and on."}},
                           {{"content", "Done: steered."}}}));
  panel->agent()->setChecked(true);
  panel->prompt()->setPlainText(QStringLiteral("name the main function"));
  panel->send();
  REQUIRE(wait_for([&] { return work.steerable(); }));
  CHECK(panel->prompt()->placeholderText() == QStringLiteral("Steer the run, or wait…"));
  // Once it's read the function (its first step):
  REQUIRE(wait_for([&] { return !work.agent_turns().empty() && work.agent_turns().front().steps >= 1; }));
  // Words in the box: Send steers at the next step, Now cuts in.
  panel->prompt()->setPlainText(QStringLiteral("look at main too"));
  CHECK(panel->steer_now_button()->isVisible());
  CHECK(panel->send_button()->toolTip().startsWith(QStringLiteral("Steer it at its next step")));
  panel->send();
  CHECK(panel->prompt()->toPlainText().isEmpty());
  CHECK(panel->chat_text().contains(QStringLiteral("Steer: look at main too")));
  CHECK_FALSE(panel->steer_now_button()->isVisible());  // the box is empty: Stop
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 200);
    window.ai_commands().assistant_dock()->grab().save(QString::fromLocal8Bit(shots) + "/steer-waiting.png");
  }
  // It reaches the run before its next request, after the read.
  REQUIRE(wait_for([&] { return asked_with(QStringLiteral("While you work: look at main too")); }));
  CHECK(wait_for([&] { return panel->chat_text().contains(QStringLiteral("seen at step 1")); }, 8000));
  CHECK(panel->chat_text().indexOf(QStringLiteral("decompile {")) < panel->chat_text().indexOf(QStringLiteral("Steer: look at main too")));  // below the read
  // Cutting in while it writes its answer: what it was writing goes, and it's asked again.
  REQUIRE(wait_for([&] { return panel->chat_text().contains(QStringLiteral("First answer")); }));
  panel->prompt()->setPlainText(QStringLiteral("stop there and say done"));
  panel->steer_now();
  REQUIRE(wait_for([&] { return !work.steerable() && !work.chat().running; }));
  CHECK(asked_with(QStringLiteral("While you work: stop there and say done")));
  CHECK(panel->chat_text().contains(QStringLiteral("Done: steered.")));
  CHECK_FALSE(panel->chat_text().contains(QStringLiteral("First answer")));
  // The run's record counts them; Runs says so.
  REQUIRE_FALSE(work.run_records().empty());
  CHECK(work.run_records().front().steers == 2);
  CHECK(ui::run_line(work.run_records().front()).contains(QStringLiteral("steered 2 times")));

  // A steer the run never saw, the run stopped: back in the box.
  mock.answer(json::array({{{"content", "A slow answer that goes on for a long time, so it can be stopped while a steer waits for it to end."}}}));
  const std::size_t before = mock.requests().size();
  panel->prompt()->setPlainText(QStringLiteral("say what main does"));
  panel->send();
  REQUIRE(wait_for([&] { return work.steerable() && mock.requests().size() > before; }));  // asked, answering
  panel->prompt()->setPlainText(QStringLiteral("and its callers"));
  panel->send();
  CHECK(panel->chat_text().contains(QStringLiteral("waiting for the next step")));
  panel->send_button()->click();  // the box empty: Stop
  REQUIRE(wait_for([&] { return !work.chat().running; }));
  CHECK(wait_for([&] { return panel->prompt()->toPlainText() == QStringLiteral("and its callers"); }));
  CHECK_FALSE(panel->chat_text().contains(QStringLiteral("Steer: and its callers")));
  panel->prompt()->clear();

  // An Ask answer coming: a message waits, shown, and goes when it ends.
  panel->agent()->group()->button(0)->setChecked(true);  // Ask
  REQUIRE_FALSE(panel->agent()->isChecked());
  mock.answer(json::array({{{"content", "A slow Ask answer, taking its time to come out, chunk by chunk, and on."}}, {{"content", "The next one."}}}));
  panel->prompt()->setPlainText(QStringLiteral("what is this?"));
  panel->send();
  REQUIRE(wait_for([&] { return work.chat().running; }));
  CHECK_FALSE(work.steerable());
  panel->prompt()->setPlainText(QStringLiteral("and that?"));
  CHECK(panel->send_button()->toolTip().startsWith(QStringLiteral("Send when this answer ends")));
  panel->send();
  CHECK(panel->chat_text().contains(QStringLiteral("Next: and that?")));
  CHECK(panel->chat_text().contains(QStringLiteral("Sends when this answer ends")));
  REQUIRE(wait_for([&] { return panel->chat_text().contains(QStringLiteral("The next one.")); }));
  CHECK(panel->chat_text().count(QStringLiteral("A slow Ask answer")) == 1);
  CHECK((asked_with(QStringLiteral("and that?")) || panel->chat_text().contains(QStringLiteral("and that?"))));
  CHECK_FALSE(panel->chat_text().contains(QStringLiteral("Next: and that?")));
}

