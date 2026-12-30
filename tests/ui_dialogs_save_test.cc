// Closing with unsaved work, and the work a crash left: the question says what's at stake and
// saves nothing until it's answered, and recovered work opens with its program, with a banner
// that shows it, keeps it, or goes back to the saved version.
#include <doctest/doctest.h>

#include <QCheckBox>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTest>
#include <QTimer>
#include <QToolButton>

#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "geryon/changeset/changeset.hh"
#include "geryon/db/database.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/script/shared_program.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/workspace.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::answer_modals;
using test::click;
using test::wait_until;

namespace {

/// A copy of a corpus project in `into`: its .gpr, or empty without the corpus or a Ghidra to read
/// its languages from.
std::filesystem::path copy_project(const std::string& stem, const std::filesystem::path& into) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return {};
  std::filesystem::copy(projects / (stem + ".gpr"), into / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), into / (stem + ".rep"), std::filesystem::copy_options::recursive);
  return into / (stem + ".gpr");
}

/// Opens a program of the window's project and waits until its tab shows it.
std::shared_ptr<ui::ProgramDocument> open_program(Gui& gui, const QString& path) {
  gui.window->open_program(path);
  const auto shown = [&] {
    const ui::ProgramTab* tab = gui.window->workspace().find_tab(path);
    return tab != nullptr && tab->document() != nullptr && tab->document()->loaded() && tab->view() != nullptr;
  };
  REQUIRE(wait_until(shown));
  return gui.window->workspace().find_tab(path)->document();
}

/// A named function of the program's own: not an external or a thunk.
const program::Function* some_function(const ui::ProgramDocument& doc) {
  for (const program::Function& f : doc.listing().functions().all()) {
    if (!f.external && !f.thunked && f.symbol != nullptr && doc.listing().containing(f.entry)) return &f;
  }
  return nullptr;
}

/// A pre comment, as one step of undo.
void comment(ui::ProgramDocument& doc, program::Address at, const std::string& text) {
  REQUIRE(doc.edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(at, edit::CommentKind::Pre, text); }));
}

/// The program was last saved `ago`, as the file of the version it's at says.
void saved_ago(const ui::ProjectSession& session, const QString& path, std::chrono::minutes ago) {
  const auto entry = session.project()->real_file(path.toStdString());
  REQUIRE(entry);
  const auto file = db::current_buffer_file(entry->item.data_dir);
  REQUIRE(file);
  std::filesystem::last_write_time(*file, std::filesystem::file_time_type::clock::now() - ago);
}

}  // namespace

TEST_CASE("The save question names the program, says how many changes since when, and folds open where they are" * doctest::timeout(300)) {
  TempDir d;
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  const std::filesystem::path gpr = copy_project(stem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, path);
  gui.window->show();
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  const QString function = QString::fromStdString(doc->listing().symbols().name(*f->symbol));
  // Two steps at one place.
  comment(*doc, f->entry, "first");
  comment(*doc, f->entry, "second");
  REQUIRE(doc->unsaved_steps() == 2);
  saved_ago(gui.window->session(), path, std::chrono::minutes(25));

  QString body, fold, listed;
  bool open = false;
  const auto met = answer_modals({[&](QWidget* card) {
    for (const QLabel* label : card->findChildren<QLabel*>()) {
      if (label->text().contains(QStringLiteral("since you saved"))) body = label->text();
    }
    if (auto* toggle = card->findChild<QPushButton*>(QStringLiteral("CardDetailsToggle"))) {
      fold = toggle->text();
      toggle->click();
    }
    if (const auto* text = card->findChild<QPlainTextEdit*>(QStringLiteral("CardDetailsText"))) {
      listed = text->toPlainText();
      open = text->isVisible();
    }
    click(QStringLiteral("Cancel"))(card);
  }});
  CHECK_FALSE(gui.window->workspace().confirm_close(gui.window.get(), {doc}));
  CHECK(met->titles == QStringList{QStringLiteral("Save changes to hello?")});
  CHECK(met->defaults == QStringList{QStringLiteral("Save")});
  CHECK(met->extra == 0);
  CHECK(body == QStringLiteral("<b>2 changes</b> since you saved 25 minutes ago."));
  CHECK(fold == QStringLiteral("Changes"));
  CHECK(open);
  CHECK_MESSAGE(listed.split(QLatin1Char('\n')).contains(function + QStringLiteral(" · 1 place")), listed.toStdString());
  // Cancel: nothing was saved or dropped.
  CHECK(doc->unsaved_steps() == 2);
}

TEST_CASE("Closing several unsaved programs asks once, a row each, and the button counts the ticked ones" * doctest::timeout(300)) {
  TempDir d;
  const std::string stem = "programs-xtensa-elf-4fd76447";
  const std::filesystem::path gpr = copy_project(stem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  gui.window->show();
  const std::vector<QString> paths{QString::fromStdString("/" + stem + "/O2g/strings.o"), QString::fromStdString("/" + stem + "/O0g/strings.o")};
  std::vector<std::shared_ptr<ui::ProgramDocument>> docs;
  for (const QString& path : paths) {
    docs.push_back(open_program(gui, path));
    const program::Function* f = some_function(*docs.back());
    REQUIRE(f != nullptr);
    comment(*docs.back(), f->entry, "unsaved");
  }
  saved_ago(gui.window->session(), paths[0], std::chrono::minutes(25));
  saved_ago(gui.window->session(), paths[1], std::chrono::minutes(3));

  QStringList rows, accepts;
  int ticks = 0;
  bool held = false;
  const auto met = answer_modals({[&](QWidget* card) {
    for (const QLabel* label : card->findChildren<QLabel*>(QStringLiteral("SaveRowChanges"))) rows << label->text();
    QPushButton* accept = nullptr;
    for (QPushButton* b : card->findChildren<QPushButton*>()) {
      if (b->text() == QStringLiteral("Save 2 and close")) accept = b;
    }
    if (accept == nullptr) {
      FAIL_CHECK("no Save 2 and close in " << card->windowTitle().toStdString());
      return test::press(Qt::Key_Escape)(card);
    }
    const QList<QCheckBox*> boxes = card->findChildren<QCheckBox*>();
    ticks = static_cast<int>(boxes.size());
    accepts << accept->text();
    // Each tick taken off: the button follows, and waits while none is ticked.
    for (QCheckBox* box : boxes) {
      box->click();
      accepts << accept->text();
    }
    held = !accept->isEnabled();
    click(QStringLiteral("Cancel"))(card);
  }});
  CHECK_FALSE(gui.window->workspace().confirm_close(gui.window.get(), docs));
  CHECK(met->titles == QStringList{QStringLiteral("Save changes to 2 programs?")});
  CHECK(met->extra == 0);
  CHECK(ticks == 2);
  CHECK(rows == QStringList{QStringLiteral("1 change · 25 min"), QStringLiteral("1 change · 3 min")});
  CHECK(accepts == QStringList{QStringLiteral("Save 2 and close"), QStringLiteral("Save 1 and close"), QStringLiteral("Save and close")});
  CHECK(held);
  // Cancel: nothing was saved.
  for (const auto& doc : docs) CHECK(doc->unsaved());
}

TEST_CASE("A program a crash left unsaved work in opens with it, and its banner shows it, keeps it, or goes back to the saved version" * doctest::timeout(600)) {
  TempDir d, kept, discarded;
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  const std::filesystem::path gpr = copy_project(stem, d.path());
  if (gpr.empty()) return;
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  const int pre = static_cast<int>(edit::CommentKind::Pre);
  std::string where;
  {
    // Work left unsaved, its recovery snapshot written: the project copied as a crash leaves it.
    Gui gui;
    REQUIRE(gui.window->open_project(gpr));
    std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, path);
    gui.window->show();
    const program::Function* f = some_function(*doc);
    REQUIRE(f != nullptr);
    where = f->entry.str();
    comment(*doc, f->entry, "kept by recovery");
    doc->take_recovery_snapshot();
    REQUIRE(wait_until([&] { return !doc->snapshot_running(); }));
    for (const TempDir* copy : {&kept, &discarded}) {
      std::filesystem::copy(gpr, copy->path() / gpr.filename());
      std::filesystem::copy(d.path() / (stem + ".rep"), copy->path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
      std::error_code ignored;
      std::filesystem::remove(copy->path() / (stem + ".lock"), ignored);
      std::filesystem::remove(copy->path() / (stem + ".lock~"), ignored);
    }
  }

  {
    // It opens with the work, asking nothing; the banner says so, and how much once it's compared
    // with the saved version.
    Gui gui;
    const auto met = answer_modals({});
    REQUIRE(gui.window->open_project(kept.path() / gpr.filename()));
    gui.window->show();
    std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, path);
    ui::ProgramTab* tab = gui.window->workspace().find_tab(path);
    const auto at = doc->program().addresses().parse(where);
    REQUIRE(at);
    CHECK(doc->listing().comment_at(*at, pre) == "kept by recovery");
    CHECK(doc->unsaved());
    REQUIRE(wait_until([&] { return tab->recovery_banner() != nullptr && tab->recovery_banner()->title().contains(QStringLiteral("</b>")); }, 60000));
    CHECK(met->titles.isEmpty());
    ui::NoticeBar* bar = tab->recovery_banner();
    CHECK(bar->isVisible());
    CHECK(bar->geometry().bottom() < tab->view()->geometry().top());
    // "hello wasn't closed properly. <b>1 unsaved change</b> from 11:02 was recovered."
    CHECK(bar->title().startsWith(QStringLiteral("hello wasn't closed properly. <b>")));
    CHECK(bar->title().contains(QStringLiteral(" unsaved change")));
    CHECK(bar->title().contains(QStringLiteral("</b> from ")));
    CHECK(bar->title().endsWith(QStringLiteral(" recovered.")));
    const QList<ui::ActionButton*> buttons = bar->buttons();
    REQUIRE(buttons.size() == 3);
    CHECK(buttons[0]->text() == QStringLiteral("Show"));
    CHECK(buttons[1]->text() == QStringLiteral("Keep"));
    CHECK(buttons[1]->property("primary").toBool());
    CHECK(buttons[2]->text() == QStringLiteral("Discard…"));
    // Show: the recovered work selected in the listing, where it's marked unsaved as any change.
    buttons[0]->click();
    CHECK(tab->view()->selection().contains(*at));
    CHECK(doc->listing().unsaved().contains(*at));
    // Keep: the banner goes, the work stays, unsaved.
    buttons[1]->click();
    CHECK(tab->recovery_banner() == nullptr);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    CHECK(gui.window->workspace().recovery_notice(*doc).isEmpty());
    CHECK(doc->unsaved());
    CHECK(doc->listing().comment_at(*at, pre) == "kept by recovery");
  }

  {
    // Discard…: asked, red, Enter keeps the work; yes, and the saved version opens in its place.
    Gui gui;
    REQUIRE(gui.window->open_project(discarded.path() / gpr.filename()));
    gui.window->show();
    std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, path);
    ui::ProgramTab* tab = gui.window->workspace().find_tab(path);
    REQUIRE(wait_until([&] { return tab->recovery_banner() != nullptr; }));
    const auto met = answer_modals({click(QStringLiteral("Discard changes"))});
    tab->recovery_banner()->buttons()[2]->click();
    CHECK(met->titles == QStringList{QStringLiteral("Discard the recovered changes to hello?")});
    CHECK(met->defaults == QStringList{QStringLiteral("Cancel")});
    doc.reset();
    const auto reopened = [&] {
      const ui::ProgramTab* again = gui.window->workspace().find_tab(path);
      return again != nullptr && again->document() != nullptr && again->document()->loaded() && again->view() != nullptr && !again->document()->unsaved();
    };
    REQUIRE(wait_until(reopened));
    ui::ProgramTab* again = gui.window->workspace().find_tab(path);
    const auto at = again->document()->program().addresses().parse(where);
    REQUIRE(at);
    CHECK_FALSE(again->document()->listing().comment_at(*at, pre).has_value());
    CHECK(again->recovery_banner() == nullptr);
    std::filesystem::path snapshot_dir;
    CHECK_FALSE(ui::ProgramDocument::recovery_waiting(*gui.window->session().project(), path.toStdString(), snapshot_dir));
  }
}

TEST_CASE("Nothing changes a program while it's written: an edit, undo or a script's apply that comes then is refused, and what's saved is what was asked for" *
          doctest::timeout(300)) {
  TempDir d;
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  const std::filesystem::path gpr = copy_project(stem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, path);
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  comment(*doc, at, "asked to be saved");
  // What else is waiting runs while the program is written (a script's request, an applied
  // proposal, a timer): it finds the program busy.
  bool ran = false, could_undo = true, answered_while_writing = false;
  Result<void> during;
  std::optional<Result<changeset::Value>> script_answer;
  QTimer::singleShot(0, gui.window.get(), [&] {
    ran = true;
    could_undo = doc->can_undo();
    during = doc->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(at, edit::CommentKind::Pre, "came while writing"); });
    // A script's change waits for the program to be written, then is made.
    script::SharedProgram::Request request;
    request.name = "Script";
    request.atomic = true;
    auto changes = changeset::from_json(R"({"changeset": 1, "label": "Script", "items": [{"op": "comment", "address": ")" + at.str() + R"(", "kind": "EOL", "text": "a script's, after"}]})");
    REQUIRE(changes);
    request.changes = std::move(*changes);
    doc->script_request(std::move(request), [&](Result<changeset::Value> answer) { script_answer = std::move(answer); });
    answered_while_writing = script_answer.has_value();
  });
  REQUIRE(doc->save());
  REQUIRE(ran);
  CHECK_FALSE(could_undo);
  REQUIRE_FALSE(during);
  CHECK(QString::fromStdString(during.error().message).contains(QStringLiteral("being saved")));
  CHECK_FALSE(answered_while_writing);
  CHECK_FALSE(doc->unsaved());
  const auto stored = doc->listing().comment_at(at, static_cast<int>(edit::CommentKind::Pre));
  REQUIRE(stored.has_value());
  CHECK(*stored == "asked to be saved");
  REQUIRE(wait_until([&] { return script_answer.has_value(); }));
  CHECK(script_answer->has_value());
  CHECK(doc->listing().comment_at(at, static_cast<int>(edit::CommentKind::Eol)) == std::optional<std::string>("a script's, after"));
  CHECK(doc->unsaved());
}
