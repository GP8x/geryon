// Review, the runs, the batch dialog, the brief and the AI layout: what's ticked and why, what a
// button acts on, and that every page fits where it's shown.

#include <DockAreaTitleBar.h>
#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>
#include <QButtonGroup>
#include <QPlainTextEdit>
#include <QScrollArea>
#include <QScrollBar>
#include <QSlider>
#include <QSplitter>
#include <QToolButton>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>

#include <optional>
#include <set>

#include "geryon/ai/batch.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/ai_batch_dialog.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/ai_trust_card.hh"
#include "geryon/ui/brief_tab.hh"
#include "geryon/ui/code_ai.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/review_bar.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/review_tab.hh"
#include "geryon/ui/run_changes.hh"
#include "geryon/ui/runs_view.hh"
#include "geryon/ui/settings_window.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/tasks_panel.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/thread_list.hh"
#include "geryon/ui/type_editor_tab.hh"
#include "settings_ai.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

struct Reviewing : Talk {
  ui::Assistant* assistant = nullptr;

  explicit Reviewing(const std::filesystem::path& projects) : Talk(projects) {
    ai::Profiles profiles = ai->profiles();
    for (const char* role : {"actions", "batch"}) profiles.roles[role] = "mock";
    REQUIRE(ai->save_profiles(profiles));
    assistant = window->ai_commands().assistant();
  }
  void go_to(const char* function) const {
    tab->view()->go_to(*tab->view()->model().find(function));
    QCoreApplication::processEvents();
  }
  /// The Name action on the function in front: `answer`'s proposals, waiting.
  void name(const std::string& answer) {
    const int before = work->pending();
    mock.answer(json::array({{{"content", answer}}}));
    window->commands().action(QStringLiteral("ai.action.name"))->trigger();
    REQUIRE(wait_for([&] { return work->pending() > before; }));
    QCoreApplication::processEvents();
  }
  /// An agent's run in the thread that renames two variables of corpus_main, waiting.
  void agent_renames() {
    const int before = work->pending();
    mock.answer(json::array({{{"content", R"({"tool": "rename_variable", "arguments": {"function": "corpus_main", "name": "pcVar1", "new_name": "size_word"}})"}},
                             {{"content", R"({"tool": "rename_variable", "arguments": {"function": "corpus_main", "name": "n", "new_name": "count"}})"}},
                             {{"content", "Renamed two."}}}));
    panel->agent()->setChecked(true);
    say(QStringLiteral("name its variables"));
    REQUIRE(settled());
    REQUIRE(wait_for([&] { return work->pending() == before + 2; }));
  }
  /// A batch that explains both mains, one at a time.
  QString explain_mains(std::int64_t max_tokens) const {
    const std::vector<std::string> mains = ai::pick_functions(tab->document()->listing(), ai::FunctionSet::Named, "main");
    REQUIRE(mains.size() == 2);
    const auto id = work->start_batch(tab->document(), QStringLiteral("explain"), mains, {.max_tokens = max_tokens, .max_cost = 0, .concurrency = 1, .profile = {}});
    REQUIRE(id);
    return *id;
  }
  ui::BatchCard* batch_card(const QString& id) const {
    assistant->show_section(ui::Assistant::Section::Runs);
    ui::BatchCard* card = nullptr;
    REQUIRE(wait_for([&] { return (card = assistant->runs_view()->card(id)) != nullptr; }, 3000));
    QCoreApplication::processEvents();
    return card;
  }
};

/// The interface's text larger, while it's there.
struct LargerText {
  QFont before = QApplication::font();
  explicit LargerText(double by) {
    QFont font = before;
    font.setPointSizeF(before.pointSizeF() * by);
    QApplication::setFont(font);
  }
  ~LargerText() { QApplication::setFont(before); }
  LargerText(const LargerText&) = delete;
  LargerText& operator=(const LargerText&) = delete;
};

/// The rows under a tree's groups.
std::vector<QTreeWidgetItem*> rows_of(QTreeWidget* tree) {
  std::vector<QTreeWidgetItem*> out;
  for (QTreeWidgetItemIterator it(tree); *it != nullptr; ++it) {
    if ((*it)->parent() != nullptr) out.push_back(*it);
  }
  return out;
}

/// A profile on another host as far as the window can tell, whose address is this machine's all the
/// same (127.1): what's sent to it comes to the mock, where it can be counted.
ai::Profile elsewhere(const test::AiMock& mock) {
  ai::Profile p;
  p.name = "remote";
  p.base_url = "http://127.1:" + std::to_string(mock.port()) + "/v1";
  p.model = "far-model";
  return p;
}

/// The words of the toasts that are up in a window.
QStringList toasts_in(const QWidget* window) {
  QStringList said;
  for (const auto* toast : window->findChildren<ui::Toast*>()) {
    if (toast->isVisible()) said << toast->text();
  }
  return said;
}

/// `start` asks about hello on a host that isn't trusted: nothing goes there before it's allowed,
/// nothing once it's refused, which is said once; "Use mock instead" goes to the mock's own
/// profile; allowed, it goes, and isn't asked about again. The model says `answer` each time.
void asks_first(Reviewing& t, const std::function<void()>& start, const std::string& answer) {
  ai::Profiles profiles = t.ai->profiles();
  profiles.profiles.push_back(elsewhere(t.mock));
  for (const char* role : {"chat", "actions"}) profiles.roles[role] = "remote";
  REQUIRE(t.ai->save_profiles(profiles));
  t.ai->set_confirm([](const ai::Profile&, const std::string&) {
    FAIL_CHECK("a dialog asked");
    return false;
  });
  const std::string where = "127.1:" + std::to_string(t.mock.port());
  const std::size_t before = t.mock.requests().size(), answers = t.work->answers().size();
  auto* card = t.panel->findChild<ui::AiTrustCard*>(QStringLiteral("AiTrustCard"));
  REQUIRE(card != nullptr);
  const auto asked = [&] { return wait_for([&] { return ui::shows(card); }, 5000); };
  const auto nothing_went = [&] {
    wait_for([] { return false; }, 300);
    CHECK(t.mock.requests().size() == before);
    CHECK(t.work->answers().size() == answers);
  };
  start();
  REQUIRE(asked());
  CHECK(card->findChild<QLabel*>(QStringLiteral("AiTrustTitle"))->text().toStdString() == "Send parts of hello to " + where + "?");
  CHECK(card->findChild<QLabel*>(QStringLiteral("AiTrustEndpoint"))->text().toStdString() == "http://" + where + "/v1");
  nothing_went();
  card->findChild<QPushButton*>(QStringLiteral("AiTrustCancel"))->click();
  nothing_went();
  CHECK_FALSE(ui::shows(card));
  CHECK(toasts_in(t.window) == QStringList{QStringLiteral("Nothing was sent to ") + QString::fromStdString(where)});
  // The models asked since, once what was started has ended.
  const auto models = [&](std::size_t from) {
    REQUIRE(wait_for([&] { return t.work->answers().size() > answers && t.work->answers().back().state != ui::AiAnswer::State::Running; }));
    std::set<std::string> out;
    const json requests = t.mock.requests();
    for (std::size_t i = from; i < requests.size(); ++i) out.insert(requests[i]["body"]["model"].get<std::string>());
    return out;
  };
  t.mock.answer(json::array({{{"content", answer}}, {{"content", answer}}, {{"content", answer}}}));
  start();
  REQUIRE(asked());
  auto* use = card->findChild<QPushButton*>(QStringLiteral("AiTrustUseInstead"));
  CHECK(use->isVisible());
  CHECK(use->text() == QStringLiteral("Use mock instead"));
  use->click();
  CHECK(models(before) == std::set<std::string>{"mock-model"});
  // That was for once: the host is asked about again, and once it's allowed no more.
  std::size_t went = t.mock.requests().size();
  start();
  REQUIRE(asked());
  wait_for([] { return false; }, 300);
  CHECK(t.mock.requests().size() == went);
  card->findChild<QPushButton*>(QStringLiteral("AiTrustAllow"))->click();
  REQUIRE(wait_for([&] { return t.mock.requests().size() > went; }));
  CHECK(models(went) == std::set<std::string>{"far-model"});
  went = t.mock.requests().size();
  start();
  CHECK_FALSE(ui::shows(card));
  REQUIRE(wait_for([&] { return t.mock.requests().size() > went; }));
  CHECK(models(went) == std::set<std::string>{"far-model"});
}

QString words_in(const QWidget* w) {
  QStringList said;
  for (const QLabel* l : w->findChildren<QLabel*>()) {
    if (l->isVisibleTo(w)) said << l->text();
  }
  return said.join(QLatin1Char('|'));
}

}  // namespace

TEST_CASE("Review N on a run opens that run's changes: none of another's are listed, ticked or accepted" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.go_to("main");
  t.name(R"({"function": {"name": "start_here", "confidence": 0.9, "reason": "the entry"}, "variables": []})");
  const QString other = t.work->review().front().id;
  t.work->set_checked(other, 0, true);
  t.go_to("corpus_main");
  t.agent_renames();
  t.window->commands().action(QStringLiteral("assistant.agent_view"))->trigger();
  ui::RunChangesPanel* changes = t.window->ai_commands().run_changes();
  REQUIRE(wait_for([&] {
    changes->refresh();
    return changes->waiting() == 2;
  }));
  changes->review_button()->click();
  QCoreApplication::processEvents();
  ui::ReviewTab* tab = t.window->open_review_tab();
  REQUIRE(tab != nullptr);
  CHECK(rows_of(tab->tree()).size() == 2);
  CHECK(tab->findChild<QLabel*>(QStringLiteral("ReviewTabCounts"))->text().contains(QStringLiteral("2 waiting")));
  const auto run = std::ranges::find_if(t.work->review(), [&](const ui::ReviewRun& r) { return r.id != other; });
  REQUIRE(run != t.work->review().end());
  const QString agents = run->id;
  t.work->set_checked({{agents, 0, true}, {agents, 1, true}});
  QCoreApplication::processEvents();
  tab->accept_ticked();
  REQUIRE(t.work->review().size() == 1);
  CHECK(t.work->review().front().id == other);
}

TEST_CASE("What the model isn't sure of arrives unticked, and the chat and Review say why" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.name(R"({"function": null, "variables": [{"old": "pcVar1", "new": "size_word", "confidence": 0.9, "reason": "big or small"}, {"old": "n", "new": "maybe", "confidence": 0.3, "reason": "a guess"}]})");
  const std::vector<ui::ReviewRun::Item>& items = t.work->review().front().items;
  REQUIRE(items.size() == 2);
  for (const ui::ReviewRun::Item& i : items) {
    CAPTURE(i.proposal.proposed);
    CHECK(i.proposal.checked == (i.proposal.confidence >= 80 && i.proposal.warning.empty()));
  }
  // A comment's card says it beside the line it isn't sure of.
  t.mock.answer(json::array({{{"content", R"({"comments": [{"address": "0010119e", "kind": "eol", "text": "says hello", "confidence": 90, "reason": "the greeting"}, {"address": "0010119e", "kind": "pre", "text": "the greeting begins", "confidence": 30, "reason": "a guess"}]})"}}}));
  t.window->commands().action(QStringLiteral("ai.action.comment"))->trigger();
  const auto card = [&t] {
    for (const QPlainTextEdit* code : t.shown<QPlainTextEdit>("AiChatCardCode")) {
      if (const QString said = code->toPlainText(); said.contains(QStringLiteral("says hello"))) return said;
    }
    return QString();
  };
  REQUIRE(wait_for([&] { return !card().isEmpty(); }));
  CAPTURE(card().toStdString());
  CHECK(card().contains(QStringLiteral("// the greeting begins  30% sure: not ticked\n")));
  CHECK(card().contains(QStringLiteral("// says hello\n")));
}

TEST_CASE("What takes a type the program hasn't got is ticked by no threshold, and its row says why" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.mock.answer(json::array({{{"content", R"({"variables": [{"name": "pcVar1", "type": "session_t *", "confidence": 95, "reason": "a session"}, {"name": "n", "type": "uint", "confidence": 90, "reason": "a count"}]})"}}}));
  t.window->commands().action(QStringLiteral("ai.action.retype"))->trigger();
  REQUIRE(wait_for([&] { return t.work->pending() == 2; }));
  ui::ReviewTab* tab = t.window->open_review_tab();
  REQUIRE(tab != nullptr);
  tab->tick_from(101);
  tab->tick_from(0);
  int waits = 0;
  for (const ui::ReviewRun::Item& i : t.work->review().front().items) {
    CAPTURE(i.proposal.proposed);
    CHECK(i.proposal.checked == i.proposal.missing_type.empty());
    waits += i.proposal.missing_type.empty() ? 0 : 1;
  }
  CHECK(waits == 1);
  QCoreApplication::processEvents();
  for (const QTreeWidgetItem* row : rows_of(tab->tree())) {
    const bool missing = row->text(3).contains(QStringLiteral("session_t"));
    CAPTURE(row->text(3).toStdString());
    CHECK((row->checkState(0) == Qt::Checked) == !missing);
    CHECK(row->text(3).contains(missing ? QStringLiteral("pcVar1") : QStringLiteral("n")));
    CHECK(row->text(5).contains(QStringLiteral("session_t isn't a type of this program")) == missing);
    CHECK(row->data(0, ui::kRowStateRole).toString().isEmpty() == !missing);
  }
}

TEST_CASE("A batch stopped by hand goes on with Resume" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.mock.configure({{"delay", 0.3}});
  t.mock.answer(json::array({{{"content", "One."}}, {{"content", "Two."}}, {{"content", "Three."}}}));
  const QString id = t.explain_mains(0);
  REQUIRE(wait_for([&] { return t.work->batch_running(id) > 0; }));
  t.work->stop_batch(id);
  REQUIRE(wait_for([&] { return t.work->batch_running(id) == 0; }));
  auto* resume = t.batch_card(id)->findChild<QPushButton*>(QStringLiteral("RunPause"));
  REQUIRE(resume->isEnabled());
  CHECK(resume->text() == QStringLiteral("Resume"));
  resume->click();
  CHECK(wait_for([&] { return t.work->batch(id)->state == ai::BatchState::State::Done; }, 20000));
  CHECK(t.work->batch(id)->done.size() == 2);
}

TEST_CASE("At its budget a batch offers what's enough to go on" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.mock.answer(json::array({{{"content", "One."}}, {{"content", "Two."}}}));
  const QString id = t.explain_mains(1);  // spent with the first answer, many times over
  REQUIRE(wait_for([&] { return t.work->batch(id)->state == ai::BatchState::State::Stopped && t.work->batch_running(id) == 0; }));
  auto* allow = t.batch_card(id)->findChild<QPushButton*>(QStringLiteral("RunRaise"));
  REQUIRE(allow->isVisibleTo(t.assistant));
  allow->click();
  CHECK(wait_for([&] { return t.work->batch(id)->state == ai::BatchState::State::Done; }, 20000));
  CHECK(t.work->batch(id)->done.size() == 2);
}

TEST_CASE("In the AI layout the chat is about the function that's in front" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.window->commands().action(QStringLiteral("assistant.agent_view"))->trigger();
  REQUIRE(t.window->agent_view());
  auto* code = qobject_cast<ui::DecompilerTab*>(t.window->editor().current_page());
  REQUIRE(code != nullptr);
  const listing::ListingModel& model = t.tab->view()->model();
  for (const char* name : {"corpus_main", "main", "corpus_main"}) {
    CAPTURE(name);
    t.go_to(name);
    REQUIRE(wait_for([&] { return code->function_entry() == model.find(name); }, 20000));
    wait_for([] { return false; }, 200);
    auto* chip = t.panel->findChild<QWidget*>(QStringLiteral("AiChatFunctionChip"));
    REQUIRE(chip != nullptr);
    CHECK(chip->isVisibleTo(t.panel));
    CHECK(words_in(chip).split(QLatin1Char('|')).contains(QLatin1String(name)));
    QStringList tries;
    for (const auto* b : t.panel->findChildren<QAbstractButton*>(QStringLiteral("AiChatTryPrompt"))) tries << b->text();
    CHECK(tries.contains(QStringLiteral("Explain %1, where the cursor is").arg(QLatin1String(name))));
  }
}

TEST_CASE("Every page of the batch dialog fits its pane, in a larger text too" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  ai::Profiles profiles = t.ai->profiles();
  ai::Profile named = profiles.profiles.front();
  named.name = "the-gateway-behind-the-proxy-of-the-office";
  profiles.profiles.push_back(named);
  profiles.roles["batch"] = named.name;
  REQUIRE(t.ai->save_profiles(profiles));
  const LargerText larger(1.3);
  t.window->open_ai_batch(QStringLiteral("explain"));
  ui::AiBatchDialog* dialog = nullptr;
  for (auto* d : t.window->findChildren<ui::AiBatchDialog*>()) {
    if (d->isVisible()) dialog = d;
  }
  REQUIRE(dialog != nullptr);
  auto* pane = dialog->findChild<QScrollArea*>(QStringLiteral("FormPane"));
  REQUIRE(pane != nullptr);
  const auto fits = [&] {
    wait_for([] { return false; }, 100);
    CHECK(pane->widget()->minimumSizeHint().width() <= pane->viewport()->width());
    CHECK(pane->widget()->width() <= pane->viewport()->width());
  };
  for (int step = 0; step < 4; ++step) {
    CAPTURE(step);
    dialog->go_to_step(step);
    fits();
  }
  dialog->findChild<QPushButton*>(QStringLiteral("AiBatchOnePage"))->click();
  fits();
  dialog->findChild<QPushButton*>(QStringLiteral("AiBatchOnePage"))->click();
  dialog->reject();
}

TEST_CASE("The brief fits the tab it's in, wide or narrow" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  const QString path = t.tab->document()->path();
  QWidget host;  // as a split holds it: no window of its own, which would grow to fit it
  ui::BriefTab brief(*t.window, path, &host);
  t.mock.answer(json::array({{{"content", R"({"summary": "It greets the world, then prints the sizes of what it was given.", "where_to_start": [{"function": "corpus_main", "role": "builds the report and prints the sizes one after the other"}, {"function": "main", "role": "calls it"}], "talks_to": {"imports": ["printf", "puts"], "strings": ["big", "small"]}, "open_questions": ["Who runs it?"]})"}}}));
  brief.findChild<QPushButton*>(QStringLiteral("BriefTriage"))->click();
  REQUIRE(wait_for([&] { return t.work->brief(path).has_value(); }));
  host.show();
  for (const int width : {1000, 640, 520, 470}) {
    CAPTURE(width);
    host.resize(width, 700);
    brief.setGeometry(host.rect());
    wait_for([] { return false; }, 100);
    for (const QScrollArea* area : brief.findChildren<QScrollArea*>()) {
      if (!area->isVisibleTo(&brief) || area->widget() == nullptr) continue;
      CHECK(area->widget()->width() <= area->viewport()->width());
      CHECK(area->horizontalScrollBar()->maximum() == 0);
    }
    // Refresh is there to press, whatever the width.
    auto* again = brief.findChild<QPushButton*>(QStringLiteral("BriefRefresh"));
    REQUIRE(again != nullptr);
    CHECK(again->isVisibleTo(&brief));
    CHECK(brief.rect().contains(again->mapTo(&brief, again->rect().bottomRight())));
  }
}

TEST_CASE("An action and Ask Here ask before anything leaves the machine, as the chat does" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  // Another host's profile: nothing listens there, and nothing is sent to it.
  ai::Profiles profiles = t.ai->profiles();
  ai::Profile remote = profiles.profiles.front();
  remote.name = "remote";
  remote.base_url = "http://10.255.255.1:9/v1";
  profiles.profiles.push_back(remote);
  for (const char* role : {"chat", "actions"}) profiles.roles[role] = "remote";
  REQUIRE(t.ai->save_profiles(profiles));
  t.ai->set_confirm([](const ai::Profile&, const std::string&) {
    FAIL_CHECK("a dialog asked");
    return false;
  });
  const std::size_t requests = t.mock.requests().size();
  t.window->commands().action(QStringLiteral("ai.action.name"))->trigger();
  auto* card = t.panel->findChild<ui::AiTrustCard*>(QStringLiteral("AiTrustCard"));
  REQUIRE(card != nullptr);
  REQUIRE(wait_for([&] { return ui::shows(card); }, 5000));
  CHECK(t.work->answers().empty());
  // On this machine instead: it goes there.
  t.mock.answer(json::array({{{"content", R"({"function": {"name": "report_size", "confidence": 0.9, "reason": "prints a report"}, "variables": []})"}}}));
  card->findChild<QPushButton*>(QStringLiteral("AiTrustUseInstead"))->click();
  REQUIRE(wait_for([&] { return t.work->pending() == 1; }));
  CHECK(t.mock.requests().size() == requests + 1);
  // Ask Here asks in its own box; Cancel leaves the question in it.
  t.tab->open_ask();
  auto* box = t.tab->view()->findChild<ui::AskBox*>(QStringLiteral("AiAskBox"));
  REQUIRE(box != nullptr);
  REQUIRE(wait_for([&] { return box->isVisible(); }, 3000));
  box->set_prompt_text(QStringLiteral("What is n?"));
  QTest::keyClick(box->findChild<QLineEdit*>(QStringLiteral("AiAskBoxPrompt")), Qt::Key_Return);
  auto* asked = box->findChild<ui::AiTrustCard*>(QStringLiteral("AiTrustCard"));
  REQUIRE(asked != nullptr);
  REQUIRE(wait_for([&] { return ui::shows(asked); }, 3000));
  asked->findChild<QPushButton*>(QStringLiteral("AiTrustCancel"))->click();
  CHECK_FALSE(ui::shows(asked));
  CHECK(box->prompt_text() == QStringLiteral("What is n?"));
  CHECK(box->answer().isEmpty());
  CHECK(box->findChild<QLabel*>(QStringLiteral("AiAskBoxState"))->text() == QStringLiteral("Nothing was sent to 10.255.255.1:9"));
  CHECK(t.mock.requests().size() == requests + 1);
}

TEST_CASE("Ask AI in a type's editor asks before anything leaves the machine, and sends nothing once refused" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  const program::DataTypeManager& types = t.tab->document()->listing().types();
  const auto one = std::ranges::find_if(types.listed(), [](const program::DataTypeRecord* r) { return program::type_kind(r->id) == program::TypeKind::Composite && !r->components.empty(); });
  REQUIRE(one != types.listed().end());
  t.window->open_type_editor(t.tab->document().get(), nullptr, (*one)->id);
  ui::TypeEditorTab* editor = t.window->type_editor_for(t.tab->document().get(), nullptr, (*one)->id);
  REQUIRE(editor != nullptr);
  editor->toggle_evidence();
  auto* ask = editor->findChild<QPushButton*>(QStringLiteral("EvidenceAskAi"));
  REQUIRE(ask != nullptr);
  REQUIRE(wait_for([&] { return ask->isVisible() && !editor->evidence_running(); }));
  const std::string answer = json{{"name", "account"}, {"reason", "a running total"}, {"members", json::array()}}.dump();
  asks_first(t, [&] { ask->click(); }, answer);
}

TEST_CASE("Translate with the AI asks before anything leaves the machine, and sends nothing once refused" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  const listing::ListingModel& model = t.tab->view()->model();
  std::optional<program::Address> text;
  for (const auto& [at, data] : model.defined_data()) {
    if (!text && program::string_data(model.program(), model.types(), model.data_settings(), data).has_string_value) text = at;
  }
  REQUIRE(text.has_value());
  QAction* translate = t.window->commands().action(QStringLiteral("edit.translate_ai"));
  const auto start = [&] {
    t.tab->view()->go_to(*text);
    t.tab->view()->setFocus();
    REQUIRE(wait_for([&] { return translate->isEnabled(); }, 5000));  // the window has noticed the string
    translate->trigger();
  };
  const std::string answer = json{{"translations", json::array({{{"address", text->str()}, {"translation", "Hello"}, {"confidence", 0.9}, {"reason", "French"}}})}}.dump();
  asks_first(t, start, answer);
}

TEST_CASE("A profile's Test asks in its row before anything leaves the machine, and sends nothing once refused" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  ai::Profiles profiles = t.ai->profiles();
  profiles.profiles.push_back(elsewhere(t.mock));
  ai::Profile other = elsewhere(t.mock);
  other.name = "other";
  other.base_url = "http://127.0.1:" + std::to_string(t.mock.port()) + "/v1";
  other.model = "other-model";
  profiles.profiles.push_back(other);
  REQUIRE(t.ai->save_profiles(profiles));
  t.ai->set_confirm([](const ai::Profile&, const std::string&) {
    FAIL_CHECK("a dialog asked");
    return false;
  });
  ui::SettingsWindow settings(*t.gui->store, settings::StandardDirs{t.config.path() / "etc", t.config.path() / "user"}, t.window->session());
  settings.set_ai(*t.ai);
  settings.show();
  settings.show_page(QStringLiteral("ai.profiles"));
  auto* page = settings.findChild<ui::settings_window::AiProfilesPage*>(QStringLiteral("AiProfilesPage"));
  REQUIRE(page != nullptr);
  const auto row = [&](const char* name) -> QWidget* {
    for (auto* r : page->findChildren<QWidget*>(QStringLiteral("AiProfile"))) {
      if (r->property("profile").toString() == QLatin1String(name)) return r;
    }
    return nullptr;
  };
  const auto card = [&]() -> ui::AiTrustCard* {
    for (auto* c : page->findChildren<ui::AiTrustCard*>()) {
      if (ui::shows(c)) return c;
    }
    return nullptr;
  };
  const auto test = [&](const char* name) {
    for (auto* b : row(name)->findChildren<QPushButton*>()) {
      if (b->text() == QStringLiteral("Test")) return b->click();
    }
    FAIL("no Test");
  };
  const std::string where = "127.1:" + std::to_string(t.mock.port());
  const std::size_t before = t.mock.requests().size();
  test("remote");
  REQUIRE(card() != nullptr);
  CHECK(row("remote")->isAncestorOf(card()));
  CHECK(card()->findChild<QLabel*>(QStringLiteral("AiTrustTitle"))->text().toStdString() == "Send parts of hello to " + where + "?");
  CHECK(card()->findChild<QLabel*>(QStringLiteral("AiTrustEndpoint"))->text().toStdString() == "http://" + where + "/v1");
  wait_for([] { return false; }, 300);
  CHECK(t.mock.requests().size() == before);
  card()->findChild<QPushButton*>(QStringLiteral("AiTrustCancel"))->click();
  wait_for([] { return false; }, 300);
  CHECK(card() == nullptr);
  CHECK(t.mock.requests().size() == before);
  CHECK(page->probe_text(1).toStdString() == "Nothing was sent to " + where);
  // The mock's own profile instead: its row says what came of it.
  test("remote");
  REQUIRE(card() != nullptr);
  auto* use = card()->findChild<QPushButton*>(QStringLiteral("AiTrustUseInstead"));
  CHECK(use->isVisible());
  CHECK(use->text() == QStringLiteral("Use mock instead"));
  use->click();
  REQUIRE(wait_for([&] { return t.mock.requests().size() > before && !page->probe_text(0).startsWith(QStringLiteral("Testing")); }));
  for (const json& r : t.mock.requests()) CHECK(r["body"].value("model", std::string()) != "far-model");
  CHECK(page->probe_text(1).isEmpty());
  // Allowed: it's asked, and not asked about again.
  const std::size_t went = t.mock.requests().size();
  test("remote");
  REQUIRE(card() != nullptr);
  card()->findChild<QPushButton*>(QStringLiteral("AiTrustAllow"))->click();
  REQUIRE(wait_for([&] { return t.mock.requests().size() > went && !page->probe_text(1).startsWith(QStringLiteral("Testing")); }));
  CHECK(t.mock.requests().back()["body"]["model"] == "far-model");
  test("remote");
  CHECK(card() == nullptr);
  REQUIRE(wait_for([&] { return !page->probe_text(1).startsWith(QStringLiteral("Testing")); }));
  // Trusted from the question: its badge says so, and the test goes on.
  const auto trusted = [&] {
    return std::ranges::any_of(row("other")->findChildren<QLabel*>(), [](const QLabel* l) { return l->toolTip() == ui::reach_words(ai::Reach::Trusted); });
  };
  CHECK_FALSE(trusted());
  const std::size_t so_far = t.mock.requests().size();
  test("other");
  REQUIRE(card() != nullptr);
  wait_for([] { return false; }, 300);
  CHECK(t.mock.requests().size() == so_far);
  card()->findChild<QPushButton*>(QStringLiteral("AiTrustEverywhere"))->click();
  REQUIRE(wait_for([&] { return t.mock.requests().size() > so_far && !page->probe_text(2).isEmpty() && !page->probe_text(2).startsWith(QStringLiteral("Testing")); }));
  CHECK(card() == nullptr);
  CHECK(trusted());
  CHECK(t.mock.requests().back()["body"]["model"] == "other-model");
}

TEST_CASE("The question before anything leaves the machine can be read in a narrow column" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  ai::Profiles profiles = t.ai->profiles();
  ai::Profile remote = profiles.profiles.front();
  remote.name = "remote";
  remote.base_url = "http://10.255.255.1:9/v1";
  profiles.profiles.push_back(remote);
  REQUIRE(t.ai->save_profiles(profiles));
  QWidget column;
  ui::AiTrustCard card(*t.ai, &column);
  REQUIRE(card.ask(QStringLiteral("remote"), QStringLiteral("hello")));
  column.resize(480, 600);
  column.show();
  for (const int width : {480, 300, 240}) {
    CAPTURE(width);
    card.setGeometry(0, 0, width, 600);
    wait_for([] { return false; }, 50);
    card.setGeometry(0, 0, width, card.heightForWidth(width));
    wait_for([] { return false; }, 50);
    int answers = 0;
    for (const QPushButton* button : card.findChildren<QPushButton*>()) {
      if (!button->isVisible()) continue;
      ++answers;
      CAPTURE(button->text().toStdString());
      CHECK(button->width() >= button->sizeHint().width());
      CHECK(card.rect().contains(QRect(button->mapTo(&card, QPoint()), button->size())));
    }
    CHECK(answers == 4);
    for (const QLabel* label : card.findChildren<QLabel*>()) {
      if (!label->isVisible() || label->text().isEmpty()) continue;
      CAPTURE(label->text().toStdString());
      CHECK(label->width() >= label->minimumSizeHint().width());
      CHECK(card.rect().contains(QRect(label->mapTo(&card, QPoint()), label->size())));
      if (label->hasHeightForWidth()) CHECK(label->height() >= label->heightForWidth(label->width()));
    }
  }
}

TEST_CASE("Ask Here draws the start of its answer, never its Markdown, in a thread of its own" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.mock.answer(json::array({{{"content", "The first answer."}}}));
  t.say(QStringLiteral("What does it do?"));
  REQUIRE(t.settled());
  const QString before = t.work->chat().id;
  t.tab->open_ask();
  auto* box = t.tab->view()->findChild<ui::AskBox*>(QStringLiteral("AiAskBox"));
  REQUIRE(box != nullptr);
  t.mock.answer(json::array({{{"content", "### In short\n\nIt prints **big** or `small`.\n\n```c\nif (n < 4) puts(\"small\");\n```\n\n- one\n- two\n- three\n- four\n- five\n- six\n- seven\n- eight"}}}));
  box->send(QStringLiteral("What does it print?"), false);
  auto* more = box->findChild<QToolButton*>(QStringLiteral("AiAskBoxContinue"));
  REQUIRE(more != nullptr);
  REQUIRE(wait_for([&] { return more->isVisibleTo(box); }));
  const auto* drawn = box->findChild<ui::AnswerView*>();
  REQUIRE(drawn != nullptr);
  CHECK(drawn->isVisibleTo(box));
  const std::vector<ui::answer::Block>& blocks = drawn->blocks();
  REQUIRE(blocks.size() >= 3);
  CHECK(blocks[0].kind == ui::answer::Block::Kind::Heading);
  CHECK(blocks[1].kind == ui::answer::Block::Kind::Paragraph);
  CHECK(blocks[2].kind == ui::answer::Block::Kind::Code);
  CHECK(blocks.size() < 3 + 8);  // its start: the rest is in the thread
  CHECK(more->text() == QStringLiteral("More in the Assistant"));
  // The conversation there was is as it was; the question is one of its own.
  const ui::AiChat* first = t.work->find_thread(before);
  REQUIRE(first != nullptr);
  CHECK(first->entries.size() == 2);
}

TEST_CASE("In the AI layout Review, Runs and History say what they are and lead back to the conversation" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.window->show();
  t.name(R"({"function": {"name": "start_here", "confidence": 0.9, "reason": "the entry"}, "variables": []})");
  t.window->commands().action(QStringLiteral("assistant.agent_view"))->trigger();
  REQUIRE(t.window->agent_view());
  // Its header goes in its tab's place once the layout is there.
  const auto* title = t.window->findChild<QLabel*>(QStringLiteral("AssistantThreadTitle"));
  REQUIRE(wait_for([&] { return (title = t.window->findChild<QLabel*>(QStringLiteral("AssistantThreadTitle"))) != nullptr && title->isVisible(); }, 3000));
  auto* back = t.window->findChild<QToolButton*>(QStringLiteral("AssistantBack"));
  const auto* place = t.window->findChild<QLabel*>(QStringLiteral("AssistantPlace"));
  REQUIRE(back != nullptr);
  REQUIRE(place != nullptr);
  CHECK_FALSE(back->isVisible());
  CHECK(title->isVisible());
  for (const auto& [command, name] : {std::pair{"assistant.runs", "Runs"}, std::pair{"assistant.history", "History"}}) {
    CAPTURE(name);
    t.window->commands().action(QLatin1String(command))->trigger();
    CHECK(wait_for([&] { return back->isVisible(); }, 2000));
    CHECK(place->text() == QLatin1String(name));
    CHECK_FALSE(title->isVisible());
    back->click();
    CHECK(t.assistant->section() == ui::Assistant::Section::Chat);
    CHECK_FALSE(back->isVisible());
    CHECK(title->isVisible());
  }
  // Escape, from what the section has the keyboard in.
  t.window->ai_commands().reveal_review();
  REQUIRE(t.assistant->section() == ui::Assistant::Section::Review);
  QTest::keyClick(t.assistant->waiting()->tree(), Qt::Key_Escape);
  CHECK(t.assistant->section() == ui::Assistant::Section::Chat);
}

TEST_CASE("The Assistant's sidebar isn't made narrower than its header" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.window->show();
  QCoreApplication::processEvents();
  ads::CDockWidget* dock = t.window->dock_manager()->findDockWidget(QStringLiteral("assistant"));
  REQUIRE(dock != nullptr);
  REQUIRE(dock->dockAreaWidget() != nullptr);
  auto* splitter = qobject_cast<QSplitter*>(dock->dockAreaWidget()->parentWidget());
  REQUIRE(splitter != nullptr);
  QList<int> sizes = splitter->sizes();
  const qsizetype at = splitter->indexOf(dock->dockAreaWidget());
  sizes[at == 0 ? 1 : at - 1] += sizes[at] - 60;
  sizes[at] = 60;
  splitter->setSizes(sizes);
  wait_for([] { return false; }, 300);  // its header comes to its place in the title bar a moment later
  auto* sections = t.window->findChild<QWidget*>(QStringLiteral("AssistantSections"));
  REQUIRE(sections != nullptr);
  CHECK(sections->isVisible());
  CHECK(sections->width() >= sections->minimumSizeHint().width());
  const QWidget* area = dock->dockAreaWidget();
  CHECK(area->width() >= t.assistant->minimumWidth());
  for (const char* name : {"AssistantNewThread", "AssistantAgentView", "AssistantFloat"}) {
    CAPTURE(name);
    const auto* button = t.window->findChild<QToolButton*>(QLatin1String(name));
    REQUIRE(button != nullptr);
    CHECK(button->isVisible());
    CHECK(button->width() >= button->iconSize().width() + 4);  // its icon whole, with an edge around it
    CHECK(area->rect().contains(button->mapTo(area, button->rect().bottomRight())));
  }
}

TEST_CASE("After a change of theme no icon of the AI's parts, the tasks or a question keeps the old one's colors" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  ui::ThemeManager& themes = *t.gui->themes;
  const auto theme = [&](const char* name) {
    REQUIRE(t.gui->store->set(ui::keys::theme.name, std::string(name), settings::Scope::User));
    REQUIRE(wait_for([&] { return themes.active().id() == name; }, 3000));
    QCoreApplication::processEvents();
  };
  theme("graphite");
  // Something in every part: a question with things of the program in it, an answer with its kinds
  // of blocks, an action's card, an agent's steps, a batch, a task and the box in the code.
  ai::Profiles profiles = t.ai->profiles();
  for (ai::Profile& p : profiles.profiles) p.capabilities = {{"json_schema", true}};
  REQUIRE(t.ai->save_profiles(profiles));
  t.mock.answer(json::array({{{"content", "It prints.\n\n> [!NOTE]\n> Only once.\n\n> [!WARNING]\n> Not twice.\n\n> [!CAUTION]\n> Never.\n\n```c\nputs(\"big\");\n```"}}}));
  t.say(QStringLiteral("What does @corpus_main do?"));
  REQUIRE(t.settled());
  t.mock.answer(json::array({{{"content", R"({"summary": "It greets the world [1].", "takes": [{"name": "n", "what": "a number"}], "returns": [{"value": "0", "means": "always"}], "calls": ["puts"],
      "worth_a_look": "Nothing much.", "detail": "It prints.", "confidence": 0.9, "citations": [{"n": 1, "at": ["0010119e"]}], "follow_ups": ["Who calls it?"]})"}}}));
  t.say(QStringLiteral("/explain"));
  REQUIRE(t.settled());
  t.agent_renames();
  t.mock.answer(json::array({{{"content", "One."}}, {{"content", "Two."}}}));
  const QString batch = t.explain_mains(0);
  REQUIRE(wait_for([&] { return t.work->batch(batch)->state == ai::BatchState::State::Done; }, 20000));
  (void)t.batch_card(batch);
  ui::Task counting;
  counting.title = "Counting the blocks";
  counting.state = ui::TaskState::Failed;
  (void)t.window->workspace().tasks().add(counting, {});
  t.window->tasks_panel()->rows();
  t.tab->open_ask();
  QCoreApplication::processEvents();
  // An icon's lines are thin, so few of its pixels are drawn in full: a color is the ink's if it's
  // as good as the same under what it fades by.
  const auto same = [](QRgb a, QRgb b) { return std::abs(qRed(a) - qRed(b)) <= 4 && std::abs(qGreen(a) - qGreen(b)) <= 4 && std::abs(qBlue(a) - qBlue(b)) <= 4; };
  const auto inked = [&](const QLabel* label, const std::set<QRgb>& of) {
    const QImage image = label->pixmap().toImage().convertToFormat(QImage::Format_ARGB32);
    for (int y = 0; y < image.height(); ++y) {
      for (int x = 0; x < image.width(); ++x) {
        const QRgb pixel = image.pixel(x, y);
        if (qAlpha(pixel) >= 128 && std::ranges::any_of(of, [&](QRgb c) { return same(c, pixel); })) return true;
      }
    }
    return false;
  };
  const auto colors = [&] {
    std::set<QRgb> out;
    for (const char* token : {"ui.ai", "ui.icon", "ui.accent", "ui.error", "ui.success", "ui.warning", "ui.secondary_text", "ui.placeholder_text"}) out.insert(themes.color(token).rgb());
    return out;
  };
  /// The labels drawn in one of `of`, by name and whose they are.
  const auto drawn_in = [&](const std::set<QRgb>& of) {
    QStringList out;
    for (const QWidget* w : QApplication::allWidgets()) {
      const auto* label = qobject_cast<const QLabel*>(w);
      if (label == nullptr || label->pixmap().isNull()) continue;
      const int px = qRound(label->pixmap().deviceIndependentSize().width());
      if (label->pixmap().toImage() == ui::app_icon().pixmap(QSize(px, px), label->devicePixelRatioF()).toImage()) continue;  // the app's mark has its own
      if (!inked(label, of)) continue;
      out << (label->objectName().isEmpty() ? QStringLiteral("a label") : label->objectName()) + QStringLiteral(" in ") + label->parentWidget()->objectName() + QLatin1Char(' ') +
                 QString::fromLatin1(label->parentWidget()->metaObject()->className());
    }
    return out;
  };
  const auto check = [&](const char* where) {
    const std::set<QRgb> old = colors();
    CAPTURE(where);
    const QStringList before = drawn_in(old);
    CAPTURE(before.join(QStringLiteral("; ")).toStdString());
    theme(themes.active().id() == "graphite" ? "paper" : "graphite");
    const std::set<QRgb> now = colors();
    std::set<QRgb> gone = old;
    std::erase_if(gone, [&](QRgb c) { return std::ranges::any_of(now, [&](QRgb n) { return same(c, n); }); });
    REQUIRE(gone.size() > 5);
    const QStringList kept = drawn_in(gone);
    CHECK_MESSAGE(kept.isEmpty(), kept.join(QStringLiteral("; ")).toStdString());
    return before;
  };
  const QString seen = check("the window").join(QStringLiteral("; "));
  for (const char* part : {"AssistantMark", "AiChatAvatar", "AiChatTryPrompt", "AiChatFunctionChip", "AiChatFold", "AiChatToolHead", "AiChatProposalsHead", "AiChatChange", "AnswerCallout", "AnswerCodeHead",
                           "AnswerCardHead", "AiReviewBar", "RunCard", "RunsPaused", "TaskRow", "AiAskBoxHead", "StartRow"}) {
    CAPTURE(part);
    CHECK(seen.contains(QLatin1String(part)));
  }
  // A question's card, while it's up.
  bool asked = false;
  QTimer::singleShot(0, t.window, [&] {
    asked = !check("a prompt").isEmpty();
    if (QWidget* card = QApplication::activeModalWidget(); card != nullptr) QTest::keyClick(card, Qt::Key_Escape);
  });
  ui::Prompt prompt;
  prompt.title = QStringLiteral("Its name?");
  (void)ui::prompt(t.window, prompt);
  CHECK(asked);
}

TEST_CASE("In a narrow sidebar the four sections are icons, Review's with its count" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.name(R"({"function": {"name": "report_size", "confidence": 0.9, "reason": "prints a report"}, "variables": [{"old": "pcVar1", "new": "size_word", "confidence": 0.9, "reason": "big or small"}]})");
  ads::CDockWidget* dock = t.window->dock_manager()->findDockWidget(QStringLiteral("assistant"));
  REQUIRE(dock != nullptr);
  auto* splitter = qobject_cast<QSplitter*>(dock->dockAreaWidget()->parentWidget());
  REQUIRE(splitter != nullptr);
  const auto width_of = [&](int width) {
    QList<int> sizes = splitter->sizes();
    const qsizetype at = splitter->indexOf(dock->dockAreaWidget());
    sizes[at == 0 ? 1 : at - 1] += sizes[at] - width;
    sizes[at] = width;
    splitter->setSizes(sizes);
    wait_for([] { return false; }, 300);  // its header comes to its place in the title bar a moment later
    return dock->dockAreaWidget()->width();
  };
  auto* row = t.window->findChild<QWidget*>(QStringLiteral("AssistantSections"));
  REQUIRE(row != nullptr);
  // The sections as they're drawn: whole, with their names in the tooltips where they're icons.
  const auto sections = [&](bool icons) {
    int counted = 0;
    for (const auto* section : row->findChildren<ui::FlatTab*>()) {
      CAPTURE(section->text().toStdString());
      CHECK(section->isVisible());
      CHECK(section->width() >= section->minimumSizeHint().width());
      CHECK(row->rect().contains(section->geometry()));
      CHECK(section->toolTip() == (icons ? section->text() : QString()));
      counted += section->count();
    }
    CHECK(counted == 2);
  };
  CHECK(width_of(460) == 460);
  sections(false);
  // As narrow as it goes: narrower than its names need.
  const int least = width_of(60);
  CHECK(least < 372);
  CHECK(least >= dock->dockAreaWidget()->titleBar()->minimumSizeHint().width());
  sections(true);
  // The composer's row fits under it: the two modes are whole, the profile's name and the count
  // of what's sent give way.
  t.assistant->show_section(ui::Assistant::Section::Chat);
  wait_for([] { return false; }, 100);
  CHECK(t.panel->minimumSizeHint().width() <= t.panel->width());
  for (const QAbstractButton* mode : {t.panel->agent()->group()->button(0), t.panel->agent()->group()->button(1)}) {
    CAPTURE(mode->text().toStdString());
    CHECK(mode->width() >= mode->sizeHint().width());
    CHECK(dock->dockAreaWidget()->rect().contains(QRect(mode->mapTo(dock->dockAreaWidget(), QPoint()), mode->size())));
  }
  for (const auto& [section, name] : {std::pair(ui::Assistant::Section::Chat, "narrow-chat"), std::pair(ui::Assistant::Section::Review, "narrow-review"),
                                      std::pair(ui::Assistant::Section::Runs, "narrow-runs"), std::pair(ui::Assistant::Section::History, "narrow-history")}) {
    t.assistant->show_section(section);
    wait_for([] { return false; }, 100);
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) dock->dockAreaWidget()->grab().save(QString::fromLocal8Bit(shots) + QLatin1Char('/') + QLatin1String(name) + QStringLiteral(".png"));
  }
  // The widest count there is, in a larger text too: still whole.
  auto* review = row->findChildren<ui::FlatTab*>()[1];
  REQUIRE(review->text() == QStringLiteral("Review"));
  review->set_count(1234);
  for (const double larger : {1.0, 1.3}) {
    CAPTURE(larger);
    for (auto* section : row->findChildren<ui::FlatTab*>()) {
      QFont font = section->font();
      if (font.pointSizeF() > 0) font.setPointSizeF(font.pointSizeF() * larger);
      else font.setPixelSize(qRound(font.pixelSize() * larger));
      section->setFont(font);
    }
    wait_for([] { return false; }, 300);
    for (const auto* section : row->findChildren<ui::FlatTab*>()) {
      CAPTURE(section->text().toStdString());
      CHECK(section->width() >= section->minimumSizeHint().width());
      CHECK(row->rect().contains(section->geometry()));
    }
  }
}

TEST_CASE("A name too long for its line in a step's card ends with an ellipsis, the whole in its tooltip" * doctest::timeout(60)) {
  Gui gui;
  ui::ChatTranscript transcript;
  transcript.resize(325, 700);
  const QString name = QStringLiteral("_ZNSt8__detail15_BracketMatcherINSt7__cxx1112regex_traitsIcEELb1ELb1EE8_M_readyEv_part_0_constprop_0");
  const QString words = QStringLiteral("Reads a line and gives its length, without the end of the line, which it leaves out.");
  std::vector<ui::ChatPiece> pieces(2);
  pieces[0].kind = ui::ChatPiece::Kind::Tool;
  pieces[0].text = QStringLiteral("set_comment");
  pieces[0].arguments = QString::fromStdString(json{{"function", name.toStdString()}, {"text", words.toStdString() + "\n" + name.toStdString() + " calls it."}}.dump());
  pieces[1].kind = ui::ChatPiece::Kind::Answer;
  pieces[1].text = QStringLiteral("Done.");
  transcript.show_pieces(pieces, QString());
  transcript.show();
  QCoreApplication::processEvents();
  for (auto* fold : transcript.findChildren<QAbstractButton*>(QStringLiteral("AiChatFold"))) fold->setChecked(true);
  QCoreApplication::processEvents();
  auto* head = transcript.findChild<QAbstractButton*>(QStringLiteral("AiChatToolHead"));
  REQUIRE(head != nullptr);
  head->click();
  const auto values = [&] {
    wait_for([] { return false; }, 50);
    return transcript.findChildren<QLabel*>(QStringLiteral("AiChatToolValue"));
  };
  const auto fits = [](const QLabel* value) {
    const QStringList lines = value->text().split(QLatin1Char('\n'));
    const bool wide = std::ranges::any_of(lines, [&](const QString& l) { return !l.contains(QLatin1Char(' ')) && value->fontMetrics().horizontalAdvance(l) > value->contentsRect().width(); });
    return !wide && value->height() >= value->heightForWidth(value->width());
  };
  REQUIRE(values().size() == 2);
  const QLabel* function = values()[0];
  const QLabel* text = values()[1];
  CHECK(function->text().endsWith(QStringLiteral("…")));
  CHECK(function->text().startsWith(QStringLiteral("_ZNSt8")));
  CHECK(function->toolTip() == name);
  CHECK(fits(function));
  // Among words, only the name is cut.
  CHECK(text->text().contains(QStringLiteral("which it")));
  CHECK(text->text().contains(QStringLiteral("…")));
  CHECK(text->text().endsWith(QStringLiteral("calls it.")));
  CHECK(text->toolTip().contains(name));
  CHECK(fits(text));
  // With room for them they're whole again.
  transcript.resize(1400, 700);
  CHECK(values()[0]->text() == name);
  CHECK(values()[0]->toolTip().isEmpty());
  CHECK(values()[1]->text() == words + QLatin1Char('\n') + name + QStringLiteral(" calls it."));
}

TEST_CASE("How much of a budget is spent has the ring's colors: red past it, not amber" * doctest::timeout(60)) {
  Gui gui;
  ui::BudgetBar bar;
  bar.resize(100, 6);
  const auto drawn = [&](double fraction, const char* token) {
    bar.set(fraction);
    const QImage image = bar.grab().toImage().convertToFormat(QImage::Format_ARGB32);
    return image.pixel(image.width() / 4, image.height() / 2) == gui.themes->color(token).rgb();
  };
  CHECK(drawn(0.5, "ui.ai"));
  CHECK(drawn(0.8, "ui.warning"));
  CHECK(drawn(1.0, "ui.warning"));
  CHECK(drawn(1.2, "ui.error"));
}

TEST_CASE("Review's threshold is in the AI's color, and a slider elsewhere in the accent" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  t.name(R"({"function": {"name": "report_size", "confidence": 0.9, "reason": "prints a report"}, "variables": []})");
  ui::ReviewTab* tab = t.window->open_review_tab();
  REQUIRE(tab != nullptr);
  auto* slider = tab->findChild<QSlider*>(QStringLiteral("ReviewTabThreshold"));
  REQUIRE(slider != nullptr);
  QSlider plain(Qt::Horizontal, tab);
  plain.resize(120, 20);
  plain.setValue(60);
  plain.show();
  slider->setValue(60);
  QCoreApplication::processEvents();
  const auto has = [&](QSlider& of, const char* token) {
    const QImage image = of.grab().toImage().convertToFormat(QImage::Format_ARGB32);
    const QRgb wanted = t.gui->themes->color(token).rgb();
    for (int x = 0; x < image.width(); ++x) {
      if (image.pixel(x, image.height() / 2) == wanted) return true;
    }
    return false;
  };
  CHECK(has(*slider, "ui.ai"));
  CHECK_FALSE(has(*slider, "ui.accent"));
  CHECK(has(plain, "ui.accent"));
}

TEST_CASE("A view the agent opens comes to the front where it's open behind another" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Reviewing t(projects);
  ads::CDockWidget* search = t.window->dock_manager()->findDockWidget(QStringLiteral("search"));
  ads::CDockWidget* tasks = t.window->dock_manager()->findDockWidget(QStringLiteral("tasks"));
  REQUIRE(search != nullptr);
  REQUIRE(tasks != nullptr);
  search->toggleView(true);
  tasks->toggleView(true);
  tasks->raise();
  REQUIRE(search->dockAreaWidget() == tasks->dockAreaWidget());
  REQUIRE_FALSE(search->isCurrentTab());
  t.mock.answer(json::array({{{"content", R"({"tool": "open_view", "arguments": {"view": "search"}})"}}, {{"content", "There it is."}}}));
  t.panel->agent()->setChecked(true);
  t.say(QStringLiteral("Show me the search"));
  REQUIRE(t.settled());
  CHECK(search->isCurrentTab());
}

TEST_CASE("In Review a change of several lines keeps to its row" * doctest::timeout(60)) {
  QTreeWidget tree;
  tree.setColumnCount(4);
  tree.setHeaderHidden(true);
  tree.resize(440, 200);
  tree.setItemDelegate(new ui::ReviewRows(&tree));
  auto* group = new QTreeWidgetItem(&tree, {QStringLiteral("corpus_main")});
  group->setData(0, ui::kRowGroupRole, true);
  auto* row = new QTreeWidgetItem(group);
  group->setExpanded(true);
  tree.show();
  const auto drawn = [&](const QString& text) {
    row->setText(3, text);
    return tree.viewport()->grab().toImage();
  };
  const QImage one_line = drawn(QStringLiteral("Prints a report. Then the sizes."));
  CHECK(drawn(QStringLiteral("Prints a report.\nThen the sizes.")) == one_line);
  CHECK(drawn(QStringLiteral("Prints another.")) != one_line);
}

TEST_CASE("The review bar shows its parts whole at any width, or fewer of them" * doctest::timeout(120)) {
  QWidget view;
  ui::ReviewBar bar(&view);
  auto* tool = new QToolButton;
  tool->setText(QStringLiteral("Proposed"));
  tool->setIcon(ui::icon("eye"));
  bar.add_tool(tool);
  view.show();
  std::size_t fewest = 100, most = 0;
  for (int width = 900; width >= 40; width -= 20) {
    CAPTURE(width);
    view.resize(width, 300);
    bar.set(1, 12);
    if (!bar.isVisible()) {
      CHECK(width < 200);
      continue;
    }
    CHECK(view.rect().contains(bar.geometry()));
    std::size_t shown = 0;
    for (const QWidget* part : bar.findChildren<QWidget*>(Qt::FindDirectChildrenOnly)) {
      if (!part->isVisible()) continue;
      ++shown;
      CAPTURE(part->objectName().toStdString());
      CHECK(part->width() >= std::min(part->minimumSizeHint().width(), part->maximumWidth()));
      CHECK(bar.rect().contains(part->geometry()));
    }
    fewest = std::min(fewest, shown);
    most = std::max(most, shown);
  }
  CHECK(most == 9);
  CHECK(fewest == 4);  // its mark, how many, and the arrows
}
