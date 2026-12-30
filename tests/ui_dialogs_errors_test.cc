// Errors that help: what failed as the toast's words, why in plain words, what can be done as
// its button, and the raw message kept, copyable.
#include <doctest/doctest.h>

#include <QAction>
#include <QFileDialog>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTest>
#include <QTreeWidget>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "charset_picker.hh"
#include "geryon/base/error.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/archive_registry.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/settings_window.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/tasks.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::answer_modals;
using test::wait_until;

namespace {

/// Picks a file in a file dialog: its folder, then its name there.
test::Answer choose_file(const std::filesystem::path& path) {
  return [path](QWidget* w) {
    auto* chooser = qobject_cast<QFileDialog*>(w);
    if (chooser == nullptr) {
      FAIL_CHECK("not a file dialog: " << w->windowTitle().toStdString());
      return;
    }
    chooser->setDirectory(QString::fromStdString(path.parent_path().string()));
    chooser->selectFile(QString::fromStdString(path.filename().string()));
    QMetaObject::invokeMethod(chooser, "accept");
  };
}

/// What the task list keeps of a notification with this title, or null.
const ui::Task* kept(Gui& gui, const QString& title) {
  const ui::Task* found = nullptr;
  for (const ui::Task* t : gui.window->workspace().tasks().tasks()) {
    if (QString::fromStdString(t->title) == title) found = t;
  }
  return found;
}

/// A folder and the folders in it made read-only, writable again when this goes so the temporary
/// folder can be removed. `refused` is false where the user can write to it anyway (root).
struct ReadOnly {
  std::vector<std::filesystem::path> folders;
  bool refused = false;
  explicit ReadOnly(const std::filesystem::path& top) {
    folders.push_back(top);
    std::error_code ec;
    if (std::filesystem::is_directory(top)) {
      for (const auto& e : std::filesystem::recursive_directory_iterator(top, ec)) {
        if (e.is_directory()) folders.push_back(e.path());
      }
    }
    for (const auto& f : folders) std::filesystem::permissions(f, std::filesystem::perms::owner_write | std::filesystem::perms::group_write | std::filesystem::perms::others_write,
                                                               std::filesystem::perm_options::remove, ec);
    refused = ::access(top.c_str(), W_OK) != 0;
  }
  ~ReadOnly() { writable(); }
  ReadOnly(const ReadOnly&) = delete;
  ReadOnly& operator=(const ReadOnly&) = delete;
  void writable() {
    std::error_code ec;
    for (const auto& f : folders) std::filesystem::permissions(f, std::filesystem::perms::owner_write, std::filesystem::perm_options::add, ec);
  }
};

/// A copy of the corpus's project of x86-64 programs in `into`: its .gpr, or empty without the
/// corpus or a Ghidra to read its languages from.
std::filesystem::path copy_project(const std::string& stem, const std::filesystem::path& into) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return {};
  std::filesystem::copy(projects / (stem + ".gpr"), into / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), into / (stem + ".rep"), std::filesystem::copy_options::recursive);
  return into / (stem + ".gpr");
}

}  // namespace

TEST_CASE("plain_cause says in one plain sentence why for the raw messages people meet, and nothing for others") {
  const std::vector<std::pair<const char*, const char*>> table = {
      {"can't write /p/x.rep/00/~00000000.db/db.3.gbf.tmp: No space left on device", "The disk is full."},
      {"the archive couldn't be written (disk full?)", "The disk is full."},
      {"can't make /p/x.rep/00: Permission denied", "You don't have permission to write there."},
      {"cannot open /home/me/types.gdt: Permission denied", "You don't have permission to read it."},
      {"/media/cd/out.svg: Read-only file system", "The disk is read-only."},
      {"the project is open read-only", "The project is open read-only."},
      {"cannot open /p/x.rep/idata/00/~00000001.db/db.2.gbf: No such file or directory", "It isn't there any more: it was moved or deleted."},
      {"no Ghidra project at /p/gone", "It isn't there any more: it was moved or deleted."},
      {"/firmware/boot already exists.", "That name is taken."},
      {"the project is already open for writing in Geryon", "It's open in another Geryon window."},
      {"locked by alice@build-2 since Mon Dec 14 09:14:02 2026 (pid 412) (project.locked_open = refuse)", "Ghidra has it open (alice on build-2)."},
      {"the file is in use by bob ('types.gdt.ulock')", "bob has it open for editing, in Ghidra or another Geryon window."},
      {"the project's lock is held by another process", "Ghidra or another Geryon window has it open."},
      {"can't read /p/x.rep/project.prp: Too many open files", "Too many files are open at once: closing some programs may help."},
      {"std::bad_alloc", "There isn't enough memory."},
      {"/home/me/notes.gdt: not a packed database", "It isn't a Ghidra file, or it's damaged."},
      {"/p/db.1.gbf: not a Ghidra buffer file (bad magic)", "It isn't a Ghidra file, or it's damaged."},
      {"types.gdt: CRC mismatch in the packed content", "The file is damaged."},
      {"it was saved by a newer Ghidra (database version 9, 12.0 has 8)", "A newer Ghidra saved it, so this Geryon only reads it."},
      {"/p/x.rep/idata/~index.dat: unsupported file system index version (a newer Ghidra wrote it)", "A newer version wrote it, in a format this Geryon can't read."},
      {"no supported Ghidra install found; set ghidra.install_dir or GHIDRA_INSTALL_DIR (minimum supported release: 11.0)",
       "No Ghidra install was found, and Geryon reads processor languages from one."},
      {"setting ghidra.install_dir points at /opt/none: no application.properties", "The Ghidra install Geryon is set to use isn't there, or isn't a Ghidra install."},
      {"the decompiler: Low-level Error: Unable to resolve constructor", ""},
      {"Language not found.", ""},
  };
  for (const auto& [raw, why] : table) {
    INFO(raw);
    CHECK(ui::plain_cause(QString::fromUtf8(raw)) == QString::fromUtf8(why));
  }
  // The error's code tells apart what its words don't.
  CHECK(ui::plain_cause(Error{Errc::Parse, "x.gdt: truncated header"}) == QStringLiteral("The file is damaged."));
  CHECK(ui::plain_cause(Error{Errc::PermissionDenied, "it's a snapshot Program Diff compares with"}) == QStringLiteral("It's read-only here."));
  CHECK(ui::plain_cause(Error{Errc::Io, "can't write x: No space left on device"}) == QStringLiteral("The disk is full."));
  CHECK(ui::plain_cause(Error{Errc::NotFound, "Language not found."}).isEmpty());
  // Settings, where the Ghidra install is what's wrong.
  CHECK(ui::about_ghidra_install(QStringLiteral("no Ghidra install; languages are read from it")));
  CHECK(ui::about_ghidra_install(QStringLiteral("no compatibility profile for this Ghidra")));
  CHECK_FALSE(ui::about_ghidra_install(QStringLiteral("can't write x: Permission denied")));
}

TEST_CASE("unwritable_cause looks at the folder a file was to go to") {
  TempDir d;
  const QString in_missing = QString::fromStdString((d.path() / "gone" / "out.csv").string());
  CHECK(ui::unwritable_cause(in_missing) == QStringLiteral("There's no such folder."));
  const QString fine = QString::fromStdString((d.path() / "out.csv").string());
  CHECK(ui::unwritable_cause(fine).isEmpty());
  CHECK(ui::write_cause(QStringLiteral("couldn't write out.csv"), fine).isEmpty());
  std::filesystem::create_directories(d.path() / "locked");
  ReadOnly locked(d.path() / "locked");
  if (!locked.refused) return;  // root writes anywhere
  const QString refused = QString::fromStdString((d.path() / "locked" / "out.csv").string());
  CHECK(ui::unwritable_cause(refused) == QStringLiteral("You don't have permission to write there."));
  CHECK(ui::write_cause(QStringLiteral("couldn't write out.csv"), refused) == QStringLiteral("You don't have permission to write there."));
}

TEST_CASE("An error that helps: what failed on the toast, what to do as its button, why then the raw message kept") {
  Gui gui;
  gui.window->show();
  const QString why = QStringLiteral("The disk is full.");
  const QString raw = QStringLiteral("can't write db.3.gbf.tmp: No space left on device");

  // With an action: the toast's button is it, and the task list keeps the why first.
  int retried = 0;
  ui::notify_failure(gui.window.get(), QStringLiteral("Couldn't save heap_lists"), why, raw, ui::retry_note(gui.window.get(), [&] { ++retried; }));
  ui::Toast* toast = test::toast_in(gui.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Couldn't save heap_lists"));
  REQUIRE(toast->action_button() != nullptr);
  CHECK(toast->action_button()->text() == QStringLiteral("Retry"));
  const ui::Task* saved = kept(gui, QStringLiteral("Couldn't save heap_lists"));
  REQUIRE(saved != nullptr);
  CHECK(saved->state == ui::TaskState::Failed);
  CHECK(QString::fromStdString(saved->result) == why + QStringLiteral("\n\n") + raw);
  CHECK(saved->action == "Retry");
  CHECK(test::press_toast(gui.window.get(), QStringLiteral("Retry")));
  CHECK(retried == 1);

  // Without one: Details, the error card with the why as its body and the raw message open under it.
  ui::notify_failure(gui.window.get(), QStringLiteral("Couldn't write graph.svg"), why, raw);
  toast = test::toast_in(gui.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Couldn't write graph.svg"));
  QString body, details;
  bool open = false;
  const auto met = answer_modals({[&](QWidget* card) {
    for (const QLabel* label : card->findChildren<QLabel*>()) {
      if (label->text() == why) body = label->text();
    }
    if (const auto* text = card->findChild<QPlainTextEdit*>(QStringLiteral("CardDetailsText"))) {
      details = text->toPlainText();
      open = text->isVisible();
    }
    test::press(Qt::Key_Escape)(card);
  }});
  CHECK(test::press_toast(gui.window.get(), QStringLiteral("Details")));
  CHECK(met->titles == QStringList{QStringLiteral("Couldn't write graph.svg")});
  CHECK(body == why);
  CHECK(details == raw);
  CHECK(open);
  CHECK(met->stuck == 0);

  // Not kept where the work's own row in the task list says it.
  ui::notify_failure(gui.window.get(), QStringLiteral("Couldn't finish analyzing heap_lists"), why, raw, {}, false);
  toast = test::toast_in(gui.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Couldn't finish analyzing heap_lists"));
  CHECK(kept(gui, QStringLiteral("Couldn't finish analyzing heap_lists")) == nullptr);
}

TEST_CASE("Exporting the settings into a folder that can't be written says so, with Choose another file") {
  Gui gui;
  TempDir d;
  const settings::StandardDirs dirs{d.path() / "etc", d.path() / "user"};
  std::filesystem::create_directories(d.path() / "out");
  ReadOnly locked(d.path() / "out");
  if (!locked.refused) return;  // root writes anywhere
  ui::SettingsWindow editor(*gui.store, dirs, gui.window->session());
  editor.show();
  auto* exporting = editor.findChild<QAction*>(QStringLiteral("SettingsExport"));
  REQUIRE(exporting != nullptr);
  const std::filesystem::path file = d.path() / "out" / "geryon-settings.toml";
  const auto met = answer_modals({choose_file(file)});
  exporting->trigger();
  CHECK(met->titles.size() == 1);
  CHECK_FALSE(std::filesystem::exists(file));
  const QString title = QStringLiteral("Couldn't export the settings to geryon-settings.toml");
  ui::Toast* toast = test::toast_in(&editor);
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == title);
  REQUIRE(toast->action_button() != nullptr);
  CHECK(toast->action_button()->text() == QStringLiteral("Choose another file"));
  const ui::Task* said = kept(gui, title);
  REQUIRE(said != nullptr);
  const QString result = QString::fromStdString(said->result);
  CHECK_MESSAGE(result.startsWith(QStringLiteral("You don't have permission to write there.\n\n")), result.toStdString());
  CHECK_MESSAGE(result.contains(QString::fromStdString(file.string())), result.toStdString());  // the raw message under it
  CHECK(said->action == "Choose another file");
  // Choose another file asks again, where it can be written.
  locked.writable();
  const auto again = answer_modals({choose_file(file)});
  CHECK(test::press_toast(&editor, QStringLiteral("Choose another file")));
  CHECK(again->titles.size() == 1);
  CHECK(std::filesystem::exists(file));
}

TEST_CASE("Opening a .gdt that isn't one says it isn't a Ghidra file, with Choose another file" * doctest::timeout(120)) {
  Gui gui;
  TempDir d;
  ui::ArchiveRegistry& archives = gui.window->workspace().archives();
  if (archives.profile() == nullptr) return;  // archives are read with an install's profile
  gui.window->show();
  const std::filesystem::path bogus = d.path() / "notes.gdt";
  std::ofstream(bogus) << "These are notes, not data types.\n";
  // With no program open its panel is closed, a hidden window of its own: the toast still
  // shows in the window in front.
  ui::DataTypesPanel* panel = gui.window->program_panels().data_types();
  REQUIRE(panel != nullptr);
  CHECK_FALSE(panel->isVisible());
  panel->open_archive_files({bogus});
  const QString title = QStringLiteral("Couldn't open %1").arg(ui::ArchiveRegistry::Place{false, bogus.string()}.name());
  const auto up = [&] {
    const ui::Toast* t = test::toast_in(gui.window.get());
    return t != nullptr && t->text() == title;
  };
  REQUIRE(QTest::qWaitFor(up, 30000));
  ui::Toast* toast = test::toast_in(gui.window.get());
  REQUIRE(toast->action_button() != nullptr);
  CHECK(toast->action_button()->text() == QStringLiteral("Choose another file"));
  const ui::Task* said = kept(gui, title);
  REQUIRE(said != nullptr);
  const QString result = QString::fromStdString(said->result);
  CHECK_MESSAGE(result.startsWith(QStringLiteral("It isn't a Ghidra file, or it's damaged.\n\n")), result.toStdString());
  CHECK_MESSAGE(result.contains(QStringLiteral("notes.gdt")), result.toStdString());
  CHECK(archives.find({false, bogus.string()}) == nullptr);
}

TEST_CASE("Saving a program whose project folder was made read-only says why, and Retry saves it once it can" * doctest::timeout(300)) {
  TempDir d;
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  const std::filesystem::path gpr = copy_project(stem, d.path());
  if (gpr.empty()) return;
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  const QString path = QString::fromStdString("/" + stem + "/O2g/hello");
  gui.window->open_program(path);
  const auto shown = [&] {
    const ui::ProgramTab* tab = gui.window->workspace().find_tab(path);
    return tab != nullptr && tab->document() != nullptr && tab->document()->loaded() && tab->view() != nullptr;
  };
  REQUIRE(wait_until(shown));
  std::shared_ptr<ui::ProgramDocument> doc = gui.window->workspace().find_tab(path)->document();
  gui.window->show();
  const program::Function* f = nullptr;
  for (const program::Function& g : doc->listing().functions().all()) {
    if (f == nullptr && !g.external && !g.thunked && g.symbol != nullptr && doc->listing().containing(g.entry)) f = &g;
  }
  REQUIRE(f != nullptr);
  REQUIRE(doc->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(f->entry, edit::CommentKind::Pre, "kept"); }));
  REQUIRE(doc->unsaved());

  ReadOnly locked(d.path() / (stem + ".rep"));
  if (!locked.refused) return;  // root writes anywhere
  gui.window->commands().action(QStringLiteral("project.save"))->trigger();
  const QString title = QStringLiteral("Couldn't save hello");
  const auto up = [&] {
    const ui::Toast* t = test::toast_in(gui.window.get());
    return t != nullptr && t->text() == title;
  };
  REQUIRE(QTest::qWaitFor(up, 30000));
  CHECK(doc->unsaved());
  ui::Toast* toast = test::toast_in(gui.window.get());
  REQUIRE(toast->action_button() != nullptr);
  CHECK(toast->action_button()->text() == QStringLiteral("Retry"));
  const ui::Task* said = kept(gui, title);
  REQUIRE(said != nullptr);
  const QString result = QString::fromStdString(said->result);
  CHECK_MESSAGE(result.startsWith(QStringLiteral("You don't have permission to write there.\n\n")), result.toStdString());
  CHECK_MESSAGE(result.contains(QStringLiteral("Permission denied")), result.toStdString());  // the raw message under it

  // Writable again: Retry saves it.
  locked.writable();
  CHECK(test::press_toast(gui.window.get(), QStringLiteral("Retry")));
  CHECK(QTest::qWaitFor([&] { return !doc->unsaved(); }, 30000));
  const ui::Toast* done = test::toast_in(gui.window.get());
  REQUIRE(done != nullptr);
  CHECK(done->text() == QStringLiteral("Saved hello"));
}

namespace {

/// The visible button on `w` with these words, or null.
QPushButton* button_in(QWidget* w, const QString& words) {
  for (QPushButton* b : w->findChildren<QPushButton*>()) {
    if (b->isVisible() && b->text() == words) return b;
  }
  return nullptr;
}

}  // namespace

TEST_CASE("New Project into a folder that can't be written keeps the dialog open with what was typed, says why, and Create tries again"
          * doctest::timeout(120)) {
  Gui gui;
  gui.window->show();
  TempDir d;
  const std::filesystem::path folder = d.path() / "locked";
  std::filesystem::create_directories(folder);
  ReadOnly locked(folder);
  if (!locked.refused) return;  // root writes anywhere
  bool open = false, details = false;
  QString name, location, problem, raw;
  const auto met = answer_modals({[&](QWidget* w) {
    auto* typed_name = w->findChild<QLineEdit*>(QStringLiteral("NewProjectName"));
    auto* typed_location = w->findChild<QLineEdit*>(QStringLiteral("NewProjectLocation"));
    if (typed_name == nullptr || typed_location == nullptr) {
      FAIL_CHECK("not the New Project dialog: " << w->windowTitle().toStdString());
      w->close();
      return;
    }
    typed_name->setText(QStringLiteral("heap_study"));
    typed_location->setText(QString::fromStdString(folder.string()));
    test::click(QStringLiteral("Create"))(w);
    // Refused by the disk: still up, with what was typed, the why under the location.
    open = w->isVisible();
    name = typed_name->text();
    location = typed_location->text();
    problem = ui::field_problem(typed_location);
    QCoreApplication::processEvents();  // the fold shows as the form is laid out again
    test::click(QStringLiteral("Details"))(w);
    if (const auto* raw_text = w->findChild<QPlainTextEdit*>(QStringLiteral("CardDetailsText"))) {
      details = raw_text->isVisible();
      raw = raw_text->toPlainText();
    }
    // Writable again: Create makes it, and the dialog goes.
    locked.writable();
    test::click(QStringLiteral("Create"))(w);
  }});
  gui.window->commands().action(QStringLiteral("project.new"))->trigger();
  CHECK(met->titles == QStringList{QStringLiteral("New project")});
  CHECK(met->stuck == 0);
  CHECK(open);
  CHECK(name == QStringLiteral("heap_study"));
  CHECK(location == QString::fromStdString(folder.string()));
  CHECK(problem == QStringLiteral("Couldn't make the project here: you don't have permission to write there"));
  CHECK(details);
  CHECK_MESSAGE(raw.contains(QStringLiteral("Permission denied")), raw.toStdString());
  CHECK(test::toast_in(gui.window.get()) == nullptr);  // said in the dialog, not on a toast
  CHECK(gui.window->session().is_open());
  CHECK(std::filesystem::exists(folder / "heap_study.gpr"));
}

TEST_CASE("Choosing the string search's charsets is a card of ticks whose button counts them, held at none") {
  Gui gui;
  program::AddressSpace ram;
  ram.name = "ram";
  ram.bits = 32;
  const program::Address at{&ram, 0x402010};
  const std::string text = "hello world";
  const std::vector<std::uint8_t> bytes(text.begin(), text.end());
  std::vector<std::string> charsets;
  for (const std::string& n : program::charset_names()) {
    if (n != "US-ASCII") charsets.push_back(n);
  }
  QString title, body, first, none, filtered, two, enter;
  bool held = false, shift_jis_shown = true, gbk_shown = false;
  const auto met = answer_modals({[&](QWidget* card) {
    auto* list = card->findChild<QTreeWidget*>(QStringLiteral("FormList"));
    auto* filter = card->findChild<QLineEdit*>(QStringLiteral("FormFilter"));
    if (list == nullptr || filter == nullptr) {
      FAIL_CHECK("no list of charsets on " << card->windowTitle().toStdString());
      card->close();
      return;
    }
    title = card->windowTitle();
    for (QLabel* l : card->findChildren<QLabel*>()) {
      if (l->text().contains(QStringLiteral("read in each"))) body = l->text();
    }
    const auto row = [&](const QString& charset) -> QTreeWidgetItem* {
      const QList<QTreeWidgetItem*> found = list->findItems(charset, Qt::MatchExactly, 0);
      return found.isEmpty() ? nullptr : found.front();
    };
    const auto accept = [&]() -> QPushButton* {
      for (QPushButton* b : card->findChildren<QPushButton*>()) {
        if (b->isVisible() && b->text().startsWith(QStringLiteral("Use "))) return b;
      }
      return nullptr;
    };
    QTreeWidgetItem* utf8 = row(QStringLiteral("UTF-8"));
    QTreeWidgetItem* gbk = row(QStringLiteral("GBK"));
    QTreeWidgetItem* sjis = row(QStringLiteral("Shift_JIS"));
    if (utf8 == nullptr || gbk == nullptr || sjis == nullptr || accept() == nullptr) {
      FAIL_CHECK("a charset or the button is missing");
      card->close();
      return;
    }
    first = accept()->text();  // UTF-8, ticked as in use
    // None ticked: the button waits, and Enter does nothing.
    utf8->setCheckState(0, Qt::Unchecked);
    none = accept()->text();
    held = !accept()->isEnabled();
    QTest::keyClick(card, Qt::Key_Return);
    // The filter narrows the list; what's ticked out of sight stays ticked.
    filter->setText(QStringLiteral("GBK"));
    gbk_shown = !gbk->isHidden();
    shift_jis_shown = !sjis->isHidden();
    gbk->setCheckState(0, Qt::Checked);
    filtered = accept()->text();
    filter->clear();
    sjis->setCheckState(0, Qt::Checked);
    two = accept()->text();
    enter = card->property("enter").toString();
    accept()->click();
  }});
  const std::optional<std::vector<std::string>> got = ui::pick_charsets(gui.window.get(), bytes, false, at, charsets, {"UTF-8"});
  CHECK(met->titles.size() == 1);
  CHECK(met->stuck == 0);
  CHECK(title == QStringLiteral("Search for strings in which charsets?"));
  CHECK_MESSAGE(body.contains(QStringLiteral("<b>11</b> bytes at <b>00402010</b>")), body.toStdString());
  CHECK(first == QStringLiteral("Use 1 charset"));
  CHECK(none == QStringLiteral("Use 0 charsets"));
  CHECK(held);
  CHECK(gbk_shown);
  CHECK_FALSE(shift_jis_shown);
  CHECK(filtered == QStringLiteral("Use 1 charset"));
  CHECK(two == QStringLiteral("Use 2 charsets"));
  CHECK(enter == QStringLiteral("Use 2 charsets"));
  REQUIRE(got.has_value());
  std::vector<std::string> picked = *got;
  std::ranges::sort(picked);
  CHECK(picked == std::vector<std::string>{"GBK", "Shift_JIS"});
}

TEST_CASE("A script's yes-or-no question has Cancel, No and Yes, Enter taking the script's default" * doctest::timeout(180)) {
  Gui gui;
  gui.window->show();
  TempDir d;
  const std::filesystem::path script = d.path() / "asks.py";
  std::ofstream(script) << "import geryon as gy\n"
                           "a = gy.ui.ask('Keep the old names?', kind=bool, default=False)\n"
                           "b = gy.ui.ask('Rename the rest?', kind=bool, default=True)\n"
                           "c = gy.ui.ask('Mark them?', kind=bool)\n"
                           "e = gy.ui.ask('Tag them?', kind=bool, default=True)\n"
                           "print('answers', a, b, c, e)\n";
  ui::ScriptHost& host = gui.window->workspace().scripts();
  QString printed;
  QObject::connect(&host, &ui::ScriptHost::run_output, gui.window.get(), [&](int, const QString& text, bool) { printed += text; });
  bool ordered = false;
  const auto met = answer_modals(
      {[&](QWidget* card) {
         // Cancel · No · Yes, left to right.
         QPushButton* cancel = button_in(card, QStringLiteral("Cancel"));
         QPushButton* no = button_in(card, QStringLiteral("No"));
         QPushButton* yes = button_in(card, QStringLiteral("Yes"));
         if (cancel == nullptr || no == nullptr || yes == nullptr) {
           FAIL_CHECK("not Cancel, No and Yes on " << card->windowTitle().toStdString());
           card->close();
           return;
         }
         const auto x = [card](QWidget* b) { return b->mapTo(card, QPoint(0, 0)).x(); };
         ordered = x(cancel) < x(no) && x(no) < x(yes);
         QTest::keyClick(card, Qt::Key_Return);
       },
       test::press(Qt::Key_Return), test::click(QStringLiteral("Yes")), test::click(QStringLiteral("No"))},
      120000);
  const int id = host.run_script(QString::fromStdString(script.string()), QStringLiteral("Asks"));
  const auto ended = [&] {
    const ui::ScriptRun* run = host.script_run(id);
    return run != nullptr && !run->active();
  };
  REQUIRE(QTest::qWaitFor(ended, 120000));
  const ui::ScriptRun* run = host.script_run(id);
  CHECK_MESSAGE(run->state == ui::ScriptRun::State::Succeeded, run->error.toStdString());
  CHECK(met->titles == QStringList{QStringLiteral("Keep the old names?"), QStringLiteral("Rename the rest?"), QStringLiteral("Mark them?"), QStringLiteral("Tag them?")});
  CHECK(met->defaults == QStringList{QStringLiteral("No"), QStringLiteral("Yes"), QStringLiteral("No"), QStringLiteral("Yes")});
  CHECK(ordered);
  CHECK_MESSAGE(printed.contains(QStringLiteral("answers False True True False")), printed.toStdString());
}
