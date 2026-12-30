// Running one AI action over many functions: where it starts, its steps, where it's followed.
#include <QAction>
#include <QLineEdit>
#include <QSpinBox>

#include "geryon/ui/ai_batch_dialog.hh"
#include "geryon/ui/runs_view.hh"
#include "geryon/ui/table_panel.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

void use_for_batches(Talk& t) {
  ai::Profiles profiles = t.ai->profiles();
  profiles.roles["batch"] = "mock";
  REQUIRE(t.ai->save_profiles(profiles));
}

ui::AiBatchDialog* form(const Talk& t) {
  QCoreApplication::processEvents();
  for (auto* d : t.window->findChildren<ui::AiBatchDialog*>()) {
    if (d->isVisible()) return d;
  }
  return nullptr;
}

void shot(QWidget* w, const char* name) {
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 400);
    w->grab().save(QString::fromLocal8Bit(shots) + "/" + QLatin1String(name) + ".png");
  }
}

}  // namespace

TEST_CASE("A batch from Runs with nothing in it: four steps, held where one isn't answered, then its card in Runs" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  use_for_batches(t);
  ui::Assistant* assistant = t.window->ai_commands().assistant();
  assistant->show_section(ui::Assistant::Section::Runs);
  QCoreApplication::processEvents();
  QPushButton* start = nullptr;
  for (auto* b : assistant->findChildren<QPushButton*>()) {
    if (b->isVisibleTo(assistant) && b->text() == QStringLiteral("New Batch Run…")) start = b;
  }
  REQUIRE(start != nullptr);
  CHECK(t.window->findChild<QToolButton*>(QStringLiteral("AssistantNewBatch"))->isVisible());
  start->click();
  ui::AiBatchDialog* dialog = form(t);
  REQUIRE(dialog != nullptr);
  // What it runs.
  CHECK(dialog->step() == 0);
  dialog->set_action(QStringLiteral("explain"));
  QPushButton* next = dialog->accept_button();
  CHECK(next->objectName() == QStringLiteral("AiBatchNext"));
  CHECK(next->text() == QStringLiteral("Next: functions"));
  shot(dialog, "batch-1");
  next->click();
  CHECK(dialog->step() == 1);
  // On which: names containing something, which is to be said before it goes on.
  dialog->findChild<QAbstractButton*>(QStringLiteral("AiBatchNamed"))->click();
  CHECK_FALSE(next->isEnabled());
  CHECK(dialog->check() == QStringLiteral("Say what the names contain"));
  dialog->choose_named(QStringLiteral("main"));
  CHECK(next->isEnabled());
  REQUIRE(dialog->chosen().size() == 2);
  shot(dialog, "batch-2");
  next->click();
  CHECK(dialog->step() == 2);
  CHECK(wait_for([&] { return dialog->estimate_text().contains(QStringLiteral("tokens in")); }, 3000));
  // No prices: the cost can't be the limit, and it says why. Tokens can: about twice the estimate.
  CHECK_FALSE(dialog->findChild<QAbstractButton*>(QStringLiteral("AiBatchByCost"))->isEnabled());
  shot(dialog, "batch-3");
  next->click();
  CHECK(dialog->step() == 3);
  CHECK(dialog->accept_button()->objectName() == QStringLiteral("AiBatchRun"));
  shot(dialog, "batch-4");
  t.mock.answer(json::array({{{"content", "The first one."}}, {{"content", "The second one."}}}));
  dialog->accept_button()->click();
  REQUIRE(wait_for([&] { return !t.work->batches().empty() && t.work->batches().front().state == ai::BatchState::State::Done; }));
  CHECK(assistant->section() == ui::Assistant::Section::Runs);
  CHECK(assistant->isVisible());
  CHECK(assistant->runs_view()->count() >= 1);
  // The same action again: those answered are skipped, and that's said.
  t.window->open_ai_batch(QStringLiteral("explain"));
  dialog = form(t);
  REQUIRE(dialog != nullptr);
  dialog->choose_named(QStringLiteral("main"));
  dialog->go_to_step(1);
  CHECK(dialog->chosen().empty());
  CHECK(dialog->check() == QStringLiteral("All of these have an answer already"));
  dialog->findChild<QAbstractButton*>(QStringLiteral("AiBatchSkip"))->click();
  CHECK(dialog->chosen().size() == 2);
  dialog->reject();
}

TEST_CASE("A batch from the rows chosen in Functions, and from /batch in the composer" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  use_for_batches(t);
  t.window->commands().action(QStringLiteral("view.panel.functions"))->trigger();
  QCoreApplication::processEvents();
  ui::TablePanel* functions = nullptr;
  for (auto* p : t.window->findChildren<ui::TablePanel*>()) {
    if (p->id() == "functions") functions = p;
  }
  REQUIRE(functions != nullptr);
  REQUIRE(wait_for([&] { return functions->view()->model()->rowCount() > 3; }));
  auto* run = functions->findChild<QToolButton*>(QStringLiteral("PanelSelectionAction"));
  REQUIRE(run != nullptr);
  functions->view()->selectionModel()->clearSelection();
  CHECK_FALSE(run->isVisibleTo(functions));
  functions->view()->selectAll();
  CHECK(run->isVisibleTo(functions));
  run->click();
  ui::AiBatchDialog* dialog = form(t);
  REQUIRE(dialog != nullptr);
  CHECK(dialog->findChild<QAbstractButton*>(QStringLiteral("AiBatchGiven"))->isChecked());
  CHECK(dialog->chosen().size() > 1);
  dialog->reject();
  QCoreApplication::processEvents();
  // With the AI off there's nothing to offer.
  t.say(QStringLiteral("/batch retype"));
  REQUIRE(wait_for([&] { return form(t) != nullptr; }, 3000));
  CHECK(form(t)->action() == QStringLiteral("retype"));
  CHECK(t.panel->prompt()->toPlainText().isEmpty());
  form(t)->reject();
  t.set(ai::keys::enabled, false);
  QCoreApplication::processEvents();
  CHECK_FALSE(run->isVisibleTo(functions));
}
