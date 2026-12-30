// Review, the runs, the notes and the threads: what stays where it is, what's asked, what can be
// taken back.
#include <QAction>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QSlider>
#include <QTreeWidget>

#include <map>

#include "geryon/ai/batch.hh"
#include "geryon/ui/assistant_pill.hh"
#include "geryon/ui/brief_tab.hh"
#include "geryon/ui/notes_tab.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/proposed_edit.hh"
#include "geryon/ui/review_tab.hh"
#include "geryon/ui/runs_view.hh"
#include "geryon/ui/thread_list.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

struct Waiting : Talk {
  ui::Assistant* assistant = nullptr;
  ui::ReviewPanel* review = nullptr;

  /// `second`: with another program in the project.
  explicit Waiting(const std::filesystem::path& projects, bool second = false) : Talk(projects, second) {
    ai::Profiles profiles = ai->profiles();
    for (const char* role : {"actions", "batch"}) profiles.roles[role] = "mock";
    REQUIRE(ai->save_profiles(profiles));
    assistant = window->ai_commands().assistant();
    review = assistant->waiting();
  }
  /// corpus_main's name, which its debug information gave (so it waits unticked), and its
  /// variable's, which nobody did.
  void propose() {
    mock.answer(json::array({{{"content", R"({"function": {"name": "report_size", "confidence": 0.8, "reason": "prints a report"}, "variables": [{"old": "pcVar1", "new": "size_word", "confidence": 0.9, "reason": "big or small"}]})"}}}));
    window->commands().action(QStringLiteral("ai.action.name"))->trigger();
    REQUIRE(wait_for([&] { return work->pending() == 2; }));
    assistant->show_section(ui::Assistant::Section::Review);
    assistant->show_review(ui::Assistant::ReviewPage::Waiting);
    QCoreApplication::processEvents();
  }
  /// Another run's, on top of what waits.
  void propose_more() {
    const int before = work->pending();
    mock.answer(json::array({{{"content", R"({"function": {"name": "print_size", "confidence": 0.7, "reason": "prints"}, "variables": [{"old": "n", "new": "count", "confidence": 0.6, "reason": "a count"}]})"}}}));
    window->commands().action(QStringLiteral("ai.action.name"))->trigger();
    REQUIRE(wait_for([&] { return work->pending() > before; }));
    assistant->show_section(ui::Assistant::Section::Review);
    QCoreApplication::processEvents();
  }
  [[nodiscard]] std::vector<QTreeWidgetItem*> rows() const {
    std::vector<QTreeWidgetItem*> out;
    for (int g = 0; g < review->tree()->topLevelItemCount(); ++g) {
      for (int c = 0; c < review->tree()->topLevelItem(g)->childCount(); ++c) out.push_back(review->tree()->topLevelItem(g)->child(c));
    }
    return out;
  }
  void tick_both() const {
    const QString run = work->review().front().id;
    work->set_checked({{run, 0, true}, {run, 1, true}});
    QCoreApplication::processEvents();
  }
};

void shot(QWidget* w, const char* name) {
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
    wait_for([] { return false; }, 300);
    w->grab().save(QString::fromLocal8Bit(shots) + "/" + QLatin1String(name) + ".png");
  }
}

}  // namespace

TEST_CASE("Review: Accept takes what's ticked and shown, says what the filter hides, and goes on at the row that took its place" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Waiting t(projects);
  t.set(ai::keys::review_confident, std::int64_t{85});
  t.propose();
  auto* sure = t.window->findChild<QAbstractButton*>(QStringLiteral("ReviewSure"));
  REQUIRE(sure != nullptr);
  CHECK(sure->text() == QStringLiteral("≥ 85%"));  // the setting's
  // A tick changes its box and nothing else: the rows are the ones there were.
  const std::vector<QTreeWidgetItem*> before = t.rows();
  REQUIRE(before.size() == 2);
  t.tick_both();
  CHECK(t.rows() == before);
  CHECK(before[0]->checkState(0) == Qt::Checked);
  auto* accept = t.review->findChild<QPushButton*>(QStringLiteral("ReviewAccept"));
  auto* hidden = t.review->findChild<QLabel*>(QStringLiteral("ReviewHidden"));
  REQUIRE(accept != nullptr);
  REQUIRE(hidden != nullptr);
  CHECK(accept->text() == QStringLiteral("Accept 2 checked"));
  CHECK_FALSE(hidden->isVisibleTo(t.review));
  sure->setChecked(true);
  REQUIRE(t.rows().size() == 1);
  CHECK(accept->text() == QStringLiteral("Accept 1 checked"));
  CHECK(hidden->isVisibleTo(t.review));
  CHECK(hidden->text().startsWith(QStringLiteral("1 more ticked is hidden by the filter")));
  shot(t.window, "review-hidden");
  t.review->accept_checked();
  CHECK(t.work->pending() == 1);  // the hidden one waits still
  CHECK(t.work->review().front().items.front().proposal.proposed == "report_size");
  Q_EMIT hidden->linkActivated(QStringLiteral("all"));
  REQUIRE(t.rows().size() == 1);
  // Decided from the keyboard: the row that takes its place is next.
  t.propose_more();
  REQUIRE(t.rows().size() >= 2);
  t.review->tree()->setCurrentItem(t.rows().front());
  const QString run = t.work->review().front().id;
  t.work->reject(run, {0});
  QCoreApplication::processEvents();
  REQUIRE_FALSE(t.rows().empty());
  CHECK(t.review->tree()->currentItem() == t.rows().front());
}

TEST_CASE("Accept All asks about what replaces a name someone gave, and can leave it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Waiting t(projects);
  t.propose();
  const auto canceled = answer_modals({click(QStringLiteral("Cancel"))});
  t.review->accept_all();
  CHECK(canceled->titles.value(0) == QStringLiteral("One of these replaces something you or an import gave"));
  CHECK(t.work->pending() == 2);
  const auto left = answer_modals({click(QStringLiteral("Accept 1, leave 1"))});
  t.review->accept_all();
  CHECK(left->titles.size() == 1);
  REQUIRE(t.work->pending() == 1);
  CHECK(t.work->review().front().items.front().proposal.proposed == "report_size");
}

TEST_CASE("Review as a tab: its threshold leaves what replaces a given name alone and is kept, its keys are said, and it's empty in words" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Waiting t(projects);
  t.propose();
  ui::ReviewTab* tab = t.window->open_review_tab();
  REQUIRE(tab != nullptr);
  QCoreApplication::processEvents();
  auto* keys = tab->findChild<QWidget*>(QStringLiteral("ReviewTabKeys"));
  REQUIRE(keys != nullptr);
  CHECK(keys->isVisibleTo(tab));
  auto* slider = tab->findChild<QSlider*>(QStringLiteral("ReviewTabThreshold"));
  slider->setValue(50);
  QCoreApplication::processEvents();
  const auto ticked = [&](int i) { return t.work->review().front().items[static_cast<std::size_t>(i)].proposal.checked; };
  CHECK_FALSE(ticked(0));  // 80 % sure, and it replaces an imported name
  CHECK(ticked(1));
  CHECK(t.gui->store->get(ai::keys::review_confident) == 50);
  // Folded, it stays folded as ticks and decisions come.
  REQUIRE(tab->tree()->topLevelItemCount() == 1);
  tab->tree()->topLevelItem(0)->setExpanded(false);
  t.tick_both();
  CHECK_FALSE(tab->tree()->topLevelItem(0)->isExpanded());
  auto* reason = tab->findChild<QLabel*>(QStringLiteral("ReviewTabReason"));
  const int tall = reason->height();
  shot(tab, "review-tab");
  t.work->reject(t.work->review().front().id, {0, 1});
  QCoreApplication::processEvents();
  CHECK(reason->height() == tall);
  QStringList words;
  for (const QLabel* l : tab->findChildren<QLabel*>()) {
    if (l->isVisibleTo(tab)) words << l->text();
  }
  CHECK(words.join(QLatin1Char('|')).contains(QStringLiteral("Nothing waits for review")));
  // What was rejected: restored as many as are ticked; cleared, with a way back.
  t.assistant->show_section(ui::Assistant::Section::Review);
  t.assistant->show_review(ui::Assistant::ReviewPage::Rejected);
  auto* restore = t.window->findChild<QPushButton*>(QStringLiteral("AssistantRestore"));
  REQUIRE(restore != nullptr);
  CHECK_FALSE(restore->isEnabled());
  t.assistant->rejected_tree()->topLevelItem(0)->child(0)->setCheckState(0, Qt::Checked);
  CHECK(restore->isEnabled());
  CHECK(restore->text() == QStringLiteral("Restore 1"));
  t.assistant->clear_rejected();
  CHECK(t.work->rejected().empty());
  CHECK(press_toast(t.window, QStringLiteral("Undo")));
  REQUIRE(t.work->rejected().size() == 1);
  CHECK(t.work->rejected().front().items.size() == 2);
}

TEST_CASE("The Assistant's button goes to what it says; a failure looked at isn't said again" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Waiting t(projects);
  ui::AssistantPill* pill = t.window->assistant_pill();
  t.mock.fail({400});
  t.say(QStringLiteral("What is this?"));
  REQUIRE(t.settled());
  REQUIRE(wait_for([&] { return pill->look() == ui::AssistantPill::Look::Failed; }, 3000));
  t.assistant->show_section(ui::Assistant::Section::History);
  REQUIRE(t.assistant->isVisible());
  pill->click();
  QCoreApplication::processEvents();
  CHECK(t.assistant->isVisible());  // not closed
  CHECK(t.assistant->section() == ui::Assistant::Section::Chat);
  CHECK(wait_for([&] { return pill->look() != ui::AssistantPill::Look::Failed; }, 3000));
  t.propose();
  t.assistant->show_section(ui::Assistant::Section::Chat);
  REQUIRE(wait_for([&] { return pill->look() == ui::AssistantPill::Look::Waiting; }, 3000));
  pill->click();
  QCoreApplication::processEvents();
  CHECK(t.assistant->isVisible());
  CHECK(t.assistant->section() == ui::Assistant::Section::Review);
}

TEST_CASE("Notes: nothing typed, nothing kept; Cancel drops what was; what's typed is unsaved until Done" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Waiting t(projects);
  const QString path = t.tab->document()->path();
  ui::NotesTab* notes = t.window->open_notes(path);
  REQUIRE(notes != nullptr);
  auto* edit = notes->findChild<QPushButton*>(QStringLiteral("NotesEdit"));
  auto* cancel = notes->findChild<QPushButton*>(QStringLiteral("NotesCancel"));
  auto* editor = notes->findChild<QPlainTextEdit*>(QStringLiteral("NotesEditor"));
  REQUIRE(cancel != nullptr);
  CHECK_FALSE(cancel->isVisibleTo(notes));
  edit->click();
  CHECK(cancel->isVisibleTo(notes));
  CHECK_FALSE(notes->unsaved());
  edit->click();
  CHECK(t.work->notes(path).text.empty());
  CHECK(t.work->notes(path).authors.empty());  // nobody wrote anything
  edit->click();
  QTest::keyClicks(editor, QStringLiteral("Sizes are little-endian."));
  CHECK(notes->unsaved());
  cancel->click();
  CHECK_FALSE(notes->editing());
  CHECK_FALSE(notes->unsaved());
  CHECK(t.work->notes(path).text.empty());
  edit->click();
  QTest::keyClicks(editor, QStringLiteral("Sizes are little-endian."));
  edit->click();
  CHECK(t.work->notes(path).text.starts_with("Sizes are little-endian."));

  // Changes asked of the Assistant: a request that fails says so, with the ways on.
  auto* asked = notes->findChild<ui::ProposedEdit*>();
  REQUIRE(asked != nullptr);
  const auto button = [&](const char* name) { return asked->findChild<QPushButton*>(QLatin1String(name)); };
  t.mock.fail({400});
  REQUIRE(asked->ask(path, QStringLiteral("project notes"), QStringLiteral("tidy them"), notes->text()));
  CHECK(asked->busy());
  CHECK(button("ProposedEditCancel")->isVisibleTo(asked));
  REQUIRE(wait_for([&] { return !asked->busy(); }, 20000));
  CHECK(asked->findChild<QLabel*>(QStringLiteral("ProposedEditSaid"))->text().startsWith(QStringLiteral("The request failed:")));
  CHECK(button("ProposedEditRetry")->isVisibleTo(asked));
  CHECK_FALSE(button("ProposedEditOpen")->isVisibleTo(asked));
  t.mock.answer(json::array({{{"content", "They read well as they are."}}}));
  button("ProposedEditRetry")->click();
  REQUIRE(wait_for([&] { return !asked->busy(); }, 20000));
  CHECK(asked->findChild<QLabel*>(QStringLiteral("ProposedEditSaid"))->text() == QStringLiteral("It answered without a new project notes"));
  CHECK(button("ProposedEditOpen")->isVisibleTo(asked));
  shot(notes, "notes-no-proposal");
  button("ProposedEditDismiss")->click();
  CHECK_FALSE(asked->isVisibleTo(notes));
}

TEST_CASE("A program without a brief offers to have it triaged, and what needs one waits" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Waiting t(projects);
  const QString path = t.tab->document()->path();
  ui::BriefTab brief(*t.window, path);
  auto* triage = brief.findChild<QPushButton*>(QStringLiteral("BriefTriage"));
  REQUIRE(triage != nullptr);
  CHECK(triage->text() == QStringLiteral("Triage hello"));
  for (const char* name : {"BriefExport", "BriefAsk", "BriefAskChanges", "BriefEdit"}) {
    CAPTURE(name);
    CHECK_FALSE(brief.findChild<QPushButton*>(QLatin1String(name))->isEnabled());
  }
  t.mock.answer(json::array({{{"content", R"({"summary": "It greets the world.", "open_questions": ["Who runs it?"]})"}}}));
  triage->click();
  REQUIRE(wait_for([&] { return t.work->brief(path).has_value(); }));
  CHECK(wait_for([&] { return brief.findChild<QPushButton*>(QStringLiteral("BriefEdit"))->isEnabled(); }, 3000));
  // Edited by nobody: Done keeps the AI's page.
  brief.set_editing(true);
  CHECK_FALSE(brief.unsaved());
  brief.set_editing(false);
  CHECK(t.work->brief(path)->edited.empty());
}

TEST_CASE("A batch that spent its budget says so and how to go on; raised, it finishes" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Waiting t(projects);
  t.assistant->show_section(ui::Assistant::Section::Runs);
  const std::vector<std::string> mains = ai::pick_functions(t.tab->document()->listing(), ai::FunctionSet::Named, "main");
  REQUIRE(mains.size() == 2);
  t.mock.answer(json::array({{{"content", "One."}}}));
  const auto id = t.work->start_batch(t.tab->document(), QStringLiteral("explain"), mains, {.max_tokens = 1, .max_cost = 0, .concurrency = 1, .profile = {}});
  REQUIRE(id);
  REQUIRE(wait_for([&] { return t.work->batch(*id)->state == ai::BatchState::State::Stopped && t.work->batch_running(*id) == 0; }));
  ui::BatchCard* card = nullptr;
  REQUIRE(wait_for([&] { return (card = t.assistant->runs_view()->card(*id)) != nullptr; }, 3000));
  QCoreApplication::processEvents();
  auto* raise_button = card->findChild<QPushButton*>(QStringLiteral("RunRaise"));
  REQUIRE(raise_button != nullptr);
  CHECK(raise_button->isVisibleTo(card));
  CHECK_FALSE(card->findChild<QPushButton*>(QStringLiteral("RunPause"))->isVisibleTo(card));  // Resume would stop again at once
  CHECK(card->findChild<QLabel*>(QStringLiteral("RunLine"))->text().startsWith(QStringLiteral("Stopped at its token limit")));
  shot(card, "batch-stopped");
  t.mock.answer(json::array({{{"content", "Two."}}}));
  REQUIRE(t.work->raise_batch_budget(*id, 1'000'000, 0));
  REQUIRE(wait_for([&] { return t.work->batch(*id)->state == ai::BatchState::State::Done; }));
  CHECK(t.work->batch(*id)->done.size() == 2);
  // Stopped by hand it just says how far it got; cleared, the runs can be put back.
  t.assistant->runs_view()->refresh();
  REQUIRE(t.assistant->runs_view()->card(*id) != nullptr);
  t.assistant->runs_view()->clear_finished();
  CHECK(t.assistant->runs_view()->card(*id) == nullptr);
  CHECK(press_toast(t.window, QStringLiteral("Undo")));
  CHECK(t.assistant->runs_view()->card(*id) != nullptr);
}

TEST_CASE("The threads' rows stay put while work goes on; a filter finds what was said; F2 renames where the title is" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Waiting t(projects);
  for (const char* said : {"What does the parser do?", "Where are sizes checked?"}) {
    t.panel->new_thread();
    t.mock.answer(json::array({{{"content", "It does."}}}));
    t.say(QString::fromLatin1(said));
    REQUIRE(t.settled());
  }
  t.window->commands().action(QStringLiteral("assistant.agent_view"))->trigger();
  QCoreApplication::processEvents();
  auto* threads = t.window->findChild<ui::ThreadsPanel*>();
  REQUIRE(threads != nullptr);
  ui::ThreadList* list = threads->list();
  list->refresh();
  REQUIRE(list->thread_count() == 2);
  const QListWidgetItem* first = list->thread_item(0);
  const QListWidgetItem* second = list->thread_item(1);
  list->refresh();
  CHECK(list->thread_item(0) == first);  // the same rows, not others like them
  CHECK(list->thread_item(1) == second);
  shot(threads, "threads");
  // Renamed in place.
  list->setCurrentItem(list->thread_item(1));
  list->setFocus();
  QTest::keyClick(list, Qt::Key_F2);
  auto* edit = list->findChild<QLineEdit*>(QStringLiteral("ThreadTitleEdit"));
  REQUIRE(edit != nullptr);
  edit->setText(QStringLiteral("Parsing"));
  QTest::keyClick(edit, Qt::Key_Return);
  const bool renamed = wait_for([&] { return list->rows().contains(QStringLiteral("Parsing")); }, 3000);
  CAPTURE(list->rows().join(QStringLiteral(" | ")).toStdString());
  REQUIRE(renamed);
  // Found by its name, or by what was said first, which the name stands in for.
  auto* filter = t.window->findChild<QLineEdit*>(QStringLiteral("AiThreadsFilter"));
  REQUIRE(filter != nullptr);
  filter->setText(QStringLiteral("what does the parser"));
  QCoreApplication::processEvents();
  REQUIRE(list->thread_count() == 1);
  CHECK(list->thread_item(0)->text() == QStringLiteral("Parsing"));
  filter->setText(QStringLiteral("nothing like it"));
  QCoreApplication::processEvents();
  CHECK(list->thread_count() == 0);
}
