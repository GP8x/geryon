// Archive Project and Restore Project, each one form: the archive's name and folder proposed,
// what it holds, a bad name or folder holding the button; the .gar written under a progress card,
// a file already there replaced only once that's said yes to; unsaved programs saved first or left
// out; an archive read for its project and what it carries, a name already in the folder refused,
// an unreadable archive said in the form; the restore run under a card without Stop, the project
// open left open, and a toast that opens the restored one.
#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QDialog>
#include <QEvent>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QTest>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/project/archive.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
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
using test::press;
using test::wait_until;

namespace {

/// A project named Tiny in `d`: a program and a type archive in its index (empty ones: nothing
/// here opens them), program data in its sidecar, and an AI log there that archives leave out
/// by default. Its .gpr.
std::filesystem::path make_tiny(const TempDir& d) {
  auto made = project::Project::create({d.path(), "Tiny"});
  REQUIRE(made);
  REQUIRE((*made)->create_database_file("/", "hello", "Program"));
  REQUIRE((*made)->create_database_file("/", "types", "Archive"));
  made->reset();  // its lock goes, for the window to take
  d.write("Tiny.geryon/provenance/0.json", R"({"names": {}})");
  d.write("Tiny.geryon/ai/audit.jsonl", "{}\n");
  return d.path() / "Tiny.gpr";
}

/// Tiny archived to `gar`, as the command line would.
void archive_tiny(const std::filesystem::path& gpr, const std::filesystem::path& gar) {
  auto loc = project::Locator::from_path(gpr);
  REQUIRE(loc);
  std::filesystem::create_directories(gar.parent_path());
  REQUIRE(project::archive_project(*loc, gar));
}

QString text_of(const std::filesystem::path& path) { return QString::fromStdString(path.string()); }

QLineEdit* field(QWidget* dialog, const char* name) { return dialog->findChild<QLineEdit*>(QString::fromLatin1(name)); }

/// The quiet words inside a field (".gar", "38.2 GB free").
QString suffix_of(const QLineEdit* f) {
  const auto* words = f != nullptr ? f->findChild<QLabel*>(QStringLiteral("FieldSuffix")) : nullptr;
  return words != nullptr ? words->text() : QString();
}

/// The chips of a form's Holds row, in order.
QStringList chips_of(const QWidget* dialog) {
  QStringList out;
  const auto* row = dialog->findChild<QWidget*>(QStringLiteral("FormChips"));
  if (row == nullptr) return out;
  for (const ui::Chip* chip : row->findChildren<ui::Chip*>(Qt::FindDirectChildrenOnly)) out << chip->text();
  return out;
}

/// The quiet words after the chips ("up to 4.1 KB").
QString trail_of(const QWidget* dialog) {
  const auto* trail = dialog->findChild<QLabel*>(QStringLiteral("ChipsTrail"));
  return trail != nullptr ? trail->text() : QString();
}

/// The Holds row's chips are shown (the row isn't hidden).
bool holds_shown(const QWidget* dialog) {
  const auto* row = dialog->findChild<QWidget*>(QStringLiteral("FormChips"));
  return row != nullptr && row->isVisibleTo(dialog);
}

/// How tall a dialog's content comes to at its width: what a form of rows opens at.
int content_height(const QWidget* dialog) {
  const QLayout* outer = dialog->layout();
  if (outer == nullptr) return 0;
  return outer->hasHeightForWidth() ? outer->totalHeightForWidth(dialog->width()) : outer->totalSizeHint().height();
}

/// Counts the progress cards shown, and whether any offered Stop.
class CardWatch final : public QObject {
 public:
  CardWatch() { qApp->installEventFilter(this); }
  ~CardWatch() override { qApp->removeEventFilter(this); }
  CardWatch(const CardWatch&) = delete;
  CardWatch& operator=(const CardWatch&) = delete;

  int shown = 0;
  bool stop_offered = false;

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::Show && watched->isWidgetType() && watched->objectName() == QLatin1String("ProgressCard")) {
      ++shown;
      const auto* stop = watched->findChild<QPushButton*>(QStringLiteral("ProgressStop"));
      if (stop != nullptr && !stop->isHidden()) stop_offered = true;
    }
    return QObject::eventFilter(watched, event);
  }
};

/// What a run of answers met, for a failure's message.
std::string seen(const test::Met& met) {
  return (met.titles.join(QStringLiteral(" | ")) + QStringLiteral(" (defaults: ") + met.defaults.join(QStringLiteral(", ")) +
          QStringLiteral("; stuck %1, extra %2)").arg(met.stuck).arg(met.extra))
      .toStdString();
}

/// What a run of answers met so far; the run stops there, so a card that comes next is left to
/// come and go by itself.
test::Met let_go(std::shared_ptr<test::Met>& met) {
  test::Met kept = *met;
  met.reset();
  return kept;
}

/// Waits for the archive the window is writing to be over.
bool archived(const Gui& gui) {
  return wait_until([&] { return !gui.window->archiving(); }, 60000);
}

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

}  // namespace

TEST_CASE("Archive Project: the form proposes a name and the project's folder, shows what the archive holds, and holds Archive for a bad name or folder") {
  TempDir d;
  const std::filesystem::path gpr = make_tiny(d);
  const QString proposed = QString::fromStdString(project::default_archive_name({d.path(), "Tiny"})).chopped(4);
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  bool answered = false;
  const auto met = answer_modals({[&](QWidget* w) {
    auto* form = qobject_cast<ui::FormDialog*>(w);
    QLineEdit* name = field(w, "ArchiveName");
    QLineEdit* folder = field(w, "ArchiveFolder");
    CHECK(form != nullptr);
    CHECK(name != nullptr);
    CHECK(folder != nullptr);
    if (form == nullptr || name == nullptr || folder == nullptr) return;
    answered = true;
    // As tall as its rows: no room left under them.
    CHECK_MESSAGE(form->height() <= content_height(form), form->height() << " for " << content_height(form));
    CHECK(form->windowTitle() == QStringLiteral("Archive Tiny"));
    CHECK(form->state() == QStringLiteral("One .gar file that Restore Project reads back"));
    // Ghidra's name for today, ".gar" after it; the project's own folder, its free space in it.
    CHECK(name->text() == proposed);
    CHECK(suffix_of(name) == QStringLiteral(".gar"));
    CHECK(folder->text() == text_of(d.path()));
    CHECK_MESSAGE(suffix_of(folder).endsWith(QStringLiteral(" free")), suffix_of(folder).toStdString());
    // The program, the type archive, the sidecar's program data (not its AI log), and the most
    // it can come to.
    CHECK(chips_of(form) == QStringList({QStringLiteral("1 program"), QStringLiteral("1 type archive"), QStringLiteral("provenance")}));
    CHECK_MESSAGE(trail_of(form).startsWith(QStringLiteral("up to ")), trail_of(form).toStdString());
    CHECK(form->findChild<QWidget*>(QStringLiteral("ArchiveUnsaved")) == nullptr);  // nothing is unsaved
    CHECK(form->check().isEmpty());
    CHECK(form->accept_button()->text() == QStringLiteral("Archive"));
    CHECK(form->accept_button()->isEnabled());
    // A name that can't be a file's: said, and Archive waits.
    name->setText(QStringLiteral("a/b"));
    CHECK(ui::field_problem(name) == QStringLiteral("A file name can't contain /"));
    CHECK_FALSE(form->accept_button()->isEnabled());
    // No name: nothing to say, and nothing to write.
    name->clear();
    CHECK(ui::field_problem(name).isEmpty());
    CHECK_FALSE(form->accept_button()->isEnabled());
    // ".gar" typed too is the same name.
    name->setText(QStringLiteral("copy.gar"));
    CHECK(form->check().isEmpty());
    CHECK(form->accept_button()->isEnabled());
    // A folder that isn't there, then one inside the project.
    folder->setText(text_of(d.path() / "nowhere"));
    CHECK(ui::field_problem(folder) == QStringLiteral("There's no such folder"));
    CHECK_FALSE(form->accept_button()->isEnabled());
    CHECK(suffix_of(folder).isEmpty());
    folder->setText(text_of(d.path() / "Tiny.rep"));
    CHECK(ui::field_problem(folder) == QStringLiteral("The archive can't go inside the project it holds"));
    CHECK_FALSE(form->accept_button()->isEnabled());
    CHECK(form->check().isEmpty());
    click(QStringLiteral("Cancel"))(w);
  }});
  gui.window->commands().action(QStringLiteral("project.archive"))->trigger();
  CHECK_MESSAGE(answered, seen(*met));
  CHECK(met->titles == QStringList{QStringLiteral("Archive Tiny")});
  CHECK(met->defaults == QStringList{QStringLiteral("Archive")});
  CHECK(met->stuck == 0);
  for (const auto& entry : std::filesystem::recursive_directory_iterator(d.path())) CHECK(entry.path().extension() != ".gar");
}

TEST_CASE("Archive Project: Archive writes the .gar the form names under a card, says so with Show in Folder, and asks before replacing one" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = make_tiny(d);
  const std::filesystem::path out = d.path() / "out";
  std::filesystem::create_directories(out);
  const std::filesystem::path gar = out / "copy.gar";
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  gui.window->show();
  QAction* archive = gui.window->commands().action(QStringLiteral("project.archive"));
  CardWatch cards;
  const auto fill = [&](QWidget* w) {
    if (QLineEdit* name = field(w, "ArchiveName")) name->setText(QStringLiteral("copy"));
    if (QLineEdit* folder = field(w, "ArchiveFolder")) folder->setText(text_of(out));
  };

  // Archive: the file, its project and its program data; a card while it's written; a toast.
  QString said;
  auto met = answer_modals({[&](QWidget* w) {
    fill(w);
    if (auto* form = qobject_cast<ui::FormDialog*>(w)) said = form->check();
    click(QStringLiteral("Archive"))(w);
  }});
  archive->trigger();
  const test::Met first = let_go(met);
  CHECK_MESSAGE(first.titles.value(0) == QStringLiteral("Archive Tiny"), seen(first));
  CHECK(said.isEmpty());
  CHECK(first.extra == 0);
  CHECK(cards.shown == 1);
  CHECK(cards.stop_offered);  // archiving can be stopped
  REQUIRE(archived(gui));
  REQUIRE(std::filesystem::exists(gar));
  auto info = project::inspect_archive(gar);
  REQUIRE(info);
  CHECK(info->project_name == "Tiny");
  CHECK(info->sidecar_parts == std::vector<std::string>{"provenance"});
  CHECK(wait_until([&] { return test::toast_in(gui.window.get()) != nullptr; }, 5000));
  if (const ui::Toast* toast = test::toast_in(gui.window.get())) {
    CHECK_MESSAGE(toast->text().startsWith(QStringLiteral("Archived Tiny: ")), toast->text().toStdString());
    CHECK((toast->action_button() != nullptr && toast->action_button()->text() == QStringLiteral("Show in Folder")));
  }

  // The same name again: the form says it's there; Archive asks first, Enter doesn't replace,
  // and Cancel there leaves the form up and the file as it was.
  const auto before = std::filesystem::last_write_time(gar);
  bool enabled = false;
  met = answer_modals({[&](QWidget* w) {
                         fill(w);
                         if (auto* form = qobject_cast<ui::FormDialog*>(w)) {
                           said = form->check();
                           enabled = form->accept_button()->isEnabled();
                         }
                         click(QStringLiteral("Archive"))(w);
                       },
                       click(QStringLiteral("Cancel")), click(QStringLiteral("Cancel"))});
  archive->trigger();
  CHECK_MESSAGE(met->titles == QStringList({QStringLiteral("Archive Tiny"), QStringLiteral("Replace copy.gar?"), QStringLiteral("Archive Tiny")}), seen(*met));
  CHECK(said == QStringLiteral("copy.gar is there already: archiving replaces it"));
  CHECK(enabled);
  CHECK(met->defaults.value(1) != QStringLiteral("Replace"));
  CHECK(cards.shown == 1);
  CHECK(std::filesystem::last_write_time(gar) == before);

  // Replace: written again.
  met = answer_modals({[&](QWidget* w) {
                         fill(w);
                         click(QStringLiteral("Archive"))(w);
                       },
                       click(QStringLiteral("Replace"))});
  archive->trigger();
  const test::Met replaced = let_go(met);
  CHECK_MESSAGE(replaced.titles == QStringList({QStringLiteral("Archive Tiny"), QStringLiteral("Replace copy.gar?")}), seen(replaced));
  CHECK(replaced.extra == 0);
  CHECK(cards.shown == 2);
  REQUIRE(archived(gui));
  CHECK(project::inspect_archive(gar));
}

TEST_CASE("Restore Project: the form reads the archive's project and what it carries, refuses a name the folder has, then restores it under a card without Stop, and its toast opens it" * doctest::timeout(300)) {
  TempDir d;
  const std::filesystem::path gpr = make_tiny(d);
  const std::filesystem::path out = d.path() / "out";
  const std::filesystem::path gar = out / "tiny.gar";
  archive_tiny(gpr, gar);
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  gui.window->show();
  CardWatch cards;
  bool answered = false;
  auto met = answer_modals({[&](QWidget* w) {
                                    auto* form = qobject_cast<ui::FormDialog*>(w);
                                    QLineEdit* archive = field(w, "RestoreArchive");
                                    QLineEdit* name = field(w, "RestoreName");
                                    QLineEdit* folder = field(w, "RestoreFolder");
                                    CHECK(form != nullptr);
                                    CHECK(archive != nullptr);
                                    CHECK(name != nullptr);
                                    CHECK(folder != nullptr);
                                    if (form == nullptr || archive == nullptr || name == nullptr || folder == nullptr) return;
                                    answered = true;
                                    // Nothing to read yet: Restore waits, with nothing to say.
                                    CHECK(form->windowTitle() == QStringLiteral("Restore a project"));
                                    CHECK(form->state().isEmpty());
                                    CHECK(archive->text().isEmpty());
                                    CHECK(form->check().isEmpty());
                                    CHECK_FALSE(form->accept_button()->isEnabled());
                                    CHECK_FALSE(holds_shown(form));  // nothing to say what it holds yet
                                    CHECK_MESSAGE(form->height() <= content_height(form), form->height() << " for " << content_height(form));
                                    // The archive read: its project by name, how much it holds, what of
                                    // Geryon's it carries; restored beside it unless said otherwise.
                                    archive->setText(text_of(gar));
                                    CHECK(form->windowTitle() == QStringLiteral("Restore Tiny"));
                                    CHECK(holds_shown(form));
                                    CHECK_MESSAGE(form->state().contains(QStringLiteral(" when restored")), form->state().toStdString());
                                    CHECK(name->text() == QStringLiteral("Tiny"));
                                    CHECK(folder->text() == text_of(out));
                                    CHECK(chips_of(form) == QStringList{QStringLiteral("provenance")});
                                    CHECK(form->check().isEmpty());
                                    CHECK(form->accept_button()->isEnabled());
                                    // Where Tiny is, its name is taken.
                                    folder->setText(text_of(d.path()));
                                    CHECK(ui::field_problem(name) == QStringLiteral("There's a project with that name there"));
                                    CHECK_FALSE(form->accept_button()->isEnabled());
                                    name->setText(QStringLiteral("Back"));
                                    CHECK(ui::field_problem(name).isEmpty());
                                    CHECK(form->accept_button()->isEnabled());
                                    click(QStringLiteral("Restore"))(w);
                                  }});
  gui.window->commands().action(QStringLiteral("project.restore"))->trigger();
  const test::Met restored = let_go(met);
  CHECK_MESSAGE(answered, seen(restored));
  CHECK(restored.defaults.value(0) == QStringLiteral("Restore"));
  CHECK(restored.extra == 0);
  // The card came, without Stop; once it's gone, a toast says the project is restored.
  CHECK(cards.shown == 1);
  CHECK_FALSE(cards.stop_offered);
  REQUIRE(wait_until([&] {
    const ui::Toast* t = test::toast_in(gui.window.get());
    return t != nullptr && t->text() == QStringLiteral("Restored Back");
  }));
  CHECK(std::ranges::none_of(gui.window->findChildren<QDialog*>(QStringLiteral("ProgressCard")), [](const QDialog* c) { return c->isVisible(); }));
  CHECK(std::filesystem::exists(d.path() / "Back.geryon" / "provenance" / "0.json"));
  CHECK_FALSE(std::filesystem::exists(d.path() / "Back.geryon" / "ai"));
  // Tiny stays open until Open is pressed.
  CHECK(gui.window->session().path() == gpr);
  REQUIRE(test::press_toast(gui.window.get(), QStringLiteral("Open")));
  CHECK(gui.window->session().path() == d.path() / "Back.gpr");
}

TEST_CASE("Restore Project: an archive that can't be read, or isn't there, is said in the form, and Restore waits") {
  TempDir d;
  d.write("junk.gar", "not an archive");
  Gui gui;
  gui.window->show();
  bool answered = false;
  QString unreadable;
  QString missing;
  const auto met = answer_modals({[&](QWidget* w) {
    auto* form = qobject_cast<ui::FormDialog*>(w);
    QLineEdit* archive = field(w, "RestoreArchive");
    CHECK(form != nullptr);
    CHECK(archive != nullptr);
    if (form == nullptr || archive == nullptr) return;
    answered = true;
    archive->setText(text_of(d.path() / "junk.gar"));
    unreadable = ui::field_problem(archive);
    CHECK_FALSE(form->accept_button()->isEnabled());
    CHECK(form->windowTitle() == QStringLiteral("Restore a project"));
    CHECK_FALSE(archive->toolTip().isEmpty());  // the reader's own words
    CHECK_FALSE(holds_shown(form));
    archive->setText(text_of(d.path() / "gone.gar"));
    missing = ui::field_problem(archive);
    CHECK_FALSE(form->accept_button()->isEnabled());
    press(Qt::Key_Escape)(w);
  }});
  gui.window->commands().action(QStringLiteral("project.restore"))->trigger();
  CHECK_MESSAGE(answered, seen(*met));
  CHECK(unreadable == QStringLiteral("It isn't a Ghidra project archive, or it's damaged"));
  CHECK(missing == QStringLiteral("There's no such file"));
  CHECK(met->stuck == 0);
  CHECK(test::toast_in(gui.window.get()) == nullptr);  // said in the form, not after it
}

TEST_CASE("Restore Project: the archive open in the window fills the form in") {
  TempDir d;
  const std::filesystem::path gpr = make_tiny(d);
  const std::filesystem::path gar = d.path() / "out" / "tiny.gar";
  archive_tiny(gpr, gar);
  Gui gui;
  REQUIRE(gui.window->open_project(gar));
  REQUIRE(gui.window->session().is_archive());
  QString archive;
  QString title;
  QString folder;
  const auto met = answer_modals({[&](QWidget* w) {
    if (const QLineEdit* f = field(w, "RestoreArchive")) archive = f->text();
    if (const QLineEdit* f = field(w, "RestoreFolder")) folder = f->text();
    title = w->windowTitle();
    press(Qt::Key_Escape)(w);
  }});
  gui.window->commands().action(QStringLiteral("project.restore"))->trigger();
  CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
  CHECK(archive == text_of(gar));
  CHECK(title == QStringLiteral("Restore Tiny"));
  CHECK(folder == text_of(gar.parent_path()));
}

TEST_CASE("Archive Project: unsaved programs are saved first, or left out and still unsaved, as the form's Unsaved row says" * doctest::timeout(600)) {
  TempDir d;
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  const std::filesystem::path gpr = copy_project(stem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  const std::shared_ptr<ui::ProgramDocument> doc = open_program(gui, QString::fromStdString("/" + stem + "/O2g/hello"));
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  REQUIRE(doc->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(at, edit::CommentKind::Pre, "left out"); }));
  REQUIRE(doc->unsaved());
  const std::filesystem::path out = d.path() / "out";
  std::filesystem::create_directories(out);
  QAction* archive = gui.window->commands().action(QStringLiteral("project.archive"));
  const auto fill = [&](QWidget* w, const char* name) {
    if (QLineEdit* named = field(w, "ArchiveName")) named->setText(QString::fromLatin1(name));
    if (QLineEdit* folder = field(w, "ArchiveFolder")) folder->setText(text_of(out));
  };

  // Archive what's saved: the change stays open, unsaved.
  QStringList segments;
  QString checked;
  auto met = answer_modals({[&](QWidget* w) {
                              if (const auto* choice = w->findChild<QWidget*>(QStringLiteral("ArchiveUnsaved"))) {
                                for (const QAbstractButton* b : choice->findChildren<QAbstractButton*>()) {
                                  segments << b->text();
                                  if (b->isChecked()) checked = b->text();
                                }
                              }
                              click(QStringLiteral("Archive what's saved"))(w);
                              fill(w, "kept");
                              click(QStringLiteral("Archive"))(w);
                            }});
  archive->trigger();
  const test::Met kept = let_go(met);
  CHECK_MESSAGE(kept.titles.value(0) == QString::fromStdString("Archive " + stem), seen(kept));
  CHECK(segments == QStringList({QStringLiteral("Save 1 program first"), QStringLiteral("Archive what's saved")}));
  CHECK(checked == QStringLiteral("Save 1 program first"));
  REQUIRE(archived(gui));
  CHECK(std::filesystem::exists(out / "kept.gar"));
  CHECK(doc->unsaved());

  // As it comes: saved first.
  met = answer_modals({[&](QWidget* w) {
    fill(w, "saved");
    click(QStringLiteral("Archive"))(w);
  }});
  archive->trigger();
  const test::Met saved = let_go(met);
  CHECK_MESSAGE(saved.titles.value(0) == QString::fromStdString("Archive " + stem), seen(saved));
  REQUIRE(archived(gui));
  CHECK(std::filesystem::exists(out / "saved.gar"));
  CHECK_FALSE(doc->unsaved());
}
