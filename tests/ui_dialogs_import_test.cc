// Dialog tests: import. The title names the file or counts the files and the line under it says
// what was recognized; the chosen file's loader options are described rows of their own dialog;
// Enter is Import, and waits while the form can't import; a file imported through the dialog is
// a program in the project; Import with Ghidra's title, state and Analyze switch.
#include <doctest/doctest.h>

#include <QApplication>
#include <QComboBox>
#include <QDropEvent>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMimeData>
#include <QPushButton>
#include <QSpinBox>
#include <QTest>
#include <QTextBrowser>
#include <QTimer>
#include <QTreeWidget>
#include <QUrl>

#include <algorithm>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/import_dialog.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/native_import_dialog.hh"
#include "geryon/ui/project_session.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::answer_modals;
using test::press;

namespace {

/// The Ghidra install's sleigh, the x86-64 ELF the import tests use; none without an install
/// Geryon's importer can use.
std::optional<std::filesystem::path> sleigh() {
  const auto& ghidra = test::real_ghidra();
  if (!ghidra || ghidra->profile == nullptr) return std::nullopt;
  const std::filesystem::path elf = ghidra->root / "Ghidra/Features/Decompiler/os/linux_x86_64/sleigh";
  if (!std::filesystem::exists(elf)) return std::nullopt;
  return elf;
}

/// The importer over the install's languages, as the window makes it.
struct Native {
  std::shared_ptr<const ui::ImportServices> services;
  std::optional<importer::Importer> importer;

  Native() {
    const auto& ghidra = test::real_ghidra();
    auto made = ui::import_services(ghidra->root, ghidra->profile);
    REQUIRE(made);
    services = *made;
    importer.emplace(services->languages, services->opinions, *services->profile);
  }
};

/// The option row titled `title` in a dialog.
QWidget* option_in(QWidget* dialog, const QString& title) {
  for (QWidget* row : dialog->findChildren<QWidget*>(QStringLiteral("OptionRow"))) {
    const auto* name = row->findChild<QLabel*>(QStringLiteral("OptionTitle"));
    if (name != nullptr && name->text() == title) return row;
  }
  return nullptr;
}

QString size_of(const std::filesystem::path& file) {
  return QLocale().formattedDataSize(static_cast<qint64>(std::filesystem::file_size(file)), 1, QLocale::DataSizeTraditionalFormat);
}

/// What a run of answers met, for a failure's message.
std::string seen(const test::Met& met) {
  return (met.titles.join(QStringLiteral(" | ")) + QStringLiteral(" (defaults: ") + met.defaults.join(QStringLiteral(", ")) +
          QStringLiteral("; stuck %1, extra %2)").arg(met.stuck).arg(met.extra))
      .toStdString();
}

}  // namespace

TEST_CASE("Import: the title names one file and counts several, and the state says what was recognized") {
  const auto elf = sleigh();
  if (!elf) return;
  Native native;
  TempDir d;
  auto project = project::Project::create({d.path(), "Titles"});
  REQUIRE(project);
  d.write("in/notes.txt", "nothing a loader knows\n");
  // An ar archive of one object: a container, what's in it imported.
  d.write("in/one.a", std::string("!<arch>\n") + "x.o/            0           0     0     644     4         `\n" + "abcd");
  {
    ui::NativeImportDialog one(**project, *native.importer, "native_first", {}, "/", {*elf});
    CHECK(one.windowTitle() == QStringLiteral("Import sleigh"));
    CHECK(one.state() == QStringLiteral("ELF · x86 64-bit little endian · ") + size_of(*elf));
    // A single file has no list: the title is its name; the name it gets is asked.
    auto* list = one.findChild<QTreeWidget*>(QStringLiteral("ImportFiles"));
    REQUIRE(list != nullptr);
    CHECK(list->isHidden());
    auto* name = one.findChild<QLineEdit*>(QStringLiteral("ImportName"));
    REQUIRE(name != nullptr);
    CHECK_FALSE(name->isHidden());
    CHECK(name->text() == QStringLiteral("sleigh"));
    CHECK(one.findChild<QLabel*>(QStringLiteral("ImportCurrent"))->isHidden());
    CHECK(one.accept_button()->text() == QStringLiteral("Import"));
    CHECK(one.accept_button()->isEnabled());
  }
  {
    ui::NativeImportDialog several(**project, *native.importer, "native_first", {}, "/", {*elf, d.path() / "in/notes.txt", d.path() / "in/one.a"});
    CHECK(several.windowTitle() == QStringLiteral("Import 3 files"));
    // The ELF and the archive are known; the text file is raw bytes.
    CHECK_MESSAGE(several.state().startsWith(QStringLiteral("3 files · 2 recognized · ")), several.state().toStdString());
    auto* list = several.findChild<QTreeWidget*>(QStringLiteral("ImportFiles"));
    REQUIRE(list != nullptr);
    CHECK_FALSE(list->isHidden());
    REQUIRE(list->topLevelItemCount() == 3);
    CHECK(list->topLevelItem(0)->text(0) == QStringLiteral("sleigh"));
    CHECK(list->topLevelItem(0)->text(1) == QStringLiteral("Executable and Linking Format (ELF)"));
    CHECK(list->topLevelItem(1)->text(2) == QStringLiteral("(choose a language)"));
    // The rows under the list are the chosen file's, its name over them.
    auto* current = several.findChild<QLabel*>(QStringLiteral("ImportCurrent"));
    REQUIRE(current != nullptr);
    CHECK_FALSE(current->isHidden());
    CHECK(current->text() == QStringLiteral("sleigh"));
    list->setCurrentItem(list->topLevelItem(1));
    CHECK(current->text() == QStringLiteral("notes.txt"));
    CHECK(several.findChild<QComboBox*>(QStringLiteral("ImportFormat"))->currentText() == QStringLiteral("Raw Binary"));
    // A name is a single file's; Import waits for notes.txt's language.
    CHECK(several.findChild<QLineEdit*>(QStringLiteral("ImportName"))->isHidden());
    CHECK(several.problem() == QStringLiteral("Choose a language for notes.txt"));
    CHECK_FALSE(several.accept_button()->isEnabled());
    // Two taken off: the one left is the title's again.
    list->clearSelection();
    list->topLevelItem(1)->setSelected(true);
    list->topLevelItem(2)->setSelected(true);
    QPushButton* remove = nullptr;
    for (QPushButton* b : several.findChildren<QPushButton*>()) {
      if (b->text() == QStringLiteral("Remove")) remove = b;
    }
    REQUIRE(remove != nullptr);
    remove->click();
    REQUIRE(several.rows().size() == 1);
    CHECK(several.windowTitle() == QStringLiteral("Import sleigh"));
    CHECK(several.state().startsWith(QStringLiteral("ELF · ")));
    CHECK(list->isHidden());
    CHECK(several.problem().isEmpty());
  }
}

TEST_CASE("Import: the loader's options are described rows, the import's only once they're taken") {
  const auto elf = sleigh();
  if (!elf) return;
  Native native;
  TempDir d;
  auto project = project::Project::create({d.path(), "Options"});
  REQUIRE(project);
  ui::NativeImportDialog dialog(**project, *native.importer, "native_first", {}, "/", {*elf});
  auto* set = dialog.findChild<QPushButton*>(QStringLiteral("ImportOptions"));
  auto* said = dialog.findChild<QLabel*>(QStringLiteral("ImportOptionsState"));
  REQUIRE(set != nullptr);
  REQUIRE(said != nullptr);
  CHECK(set->isEnabled());
  CHECK(said->text() == QStringLiteral("Defaults"));
  const QString labels = QStringLiteral("Processor labels");
  // Looked at, then Cancel: the loader's defaults stay.
  {
    QString title;
    int rows = 0;
    bool described = false, switched = false, paths = false, stepped = false;
    QStringList order, own_folders;
    const auto met = answer_modals({[&](QWidget* w) {
      title = w->windowTitle();
      rows = static_cast<int>(w->findChildren<QWidget*>(QStringLiteral("OptionRow")).size());
      if (QWidget* row = option_in(w, labels)) {
        const auto* about = row->findChild<QLabel*>(QStringLiteral("OptionDescription"));
        described = about != nullptr && !about->text().isEmpty();
        switched = row->findChild<ui::Switch*>() != nullptr;
      }
      paths = w->findChild<QPushButton*>(QStringLiteral("LibraryPathsEdit")) != nullptr;
      for (const auto* name : w->findChildren<QLabel*>(QStringLiteral("OptionTitle"))) order << name->text();
      if (QWidget* row = option_in(w, QStringLiteral("Depth"))) stepped = row->findChild<QSpinBox*>() != nullptr;
      for (const char* folder : {"Save new libraries in", "Look for them in"}) {
        const QWidget* row = option_in(w, QString::fromLatin1(folder));
        if (const auto* path = row != nullptr ? row->findChild<QLineEdit*>(QStringLiteral("path")) : nullptr) own_folders << path->placeholderText();
      }
      if (auto* form = qobject_cast<ui::FormDialog*>(w)) form->cancel_button()->click();
    }});
    set->click();
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(title == QStringLiteral("ELF options for sleigh"));
    CHECK(rows > 3);
    CHECK(described);
    CHECK(switched);
    CHECK(paths);
    // The libraries' options have Load Libraries' words, controls and order.
    CHECK(stepped);
    CHECK(own_folders == QStringList{QStringLiteral("The program's folder"), QStringLiteral("The program's folder")});
    CHECK(order.mid(order.indexOf(QStringLiteral("Load libraries from disk"))) ==
          QStringList{QStringLiteral("Load libraries from disk"), QStringLiteral("Search paths"), QStringLiteral("Depth"), QStringLiteral("Save new libraries in"),
                      QStringLiteral("Mirror the disk's folders"), QStringLiteral("Link libraries the project has"), QStringLiteral("Look for them in")});
  }
  CHECK_FALSE(dialog.rows().front().options.has_value());
  CHECK(said->text() == QStringLiteral("Defaults"));
  // A switch turned and Use options: they're this import's.
  {
    std::optional<bool> was;
    const auto met = answer_modals({[&](QWidget* w) {
      if (QWidget* row = option_in(w, labels)) {
        if (auto* on = row->findChild<ui::Switch*>()) {
          was = on->isChecked();
          on->click();
        }
      }
      if (auto* form = qobject_cast<ui::FormDialog*>(w)) form->accept_button()->click();
    }});
    set->click();
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    REQUIRE(was.has_value());
    REQUIRE(dialog.rows().front().options.has_value());
    const auto& options = *dialog.rows().front().options;
    const auto it = std::ranges::find_if(options, [](const loaders::Option& o) { return o.name == loaders::kApplyLabelsOption; });
    REQUIRE(it != options.end());
    CHECK(it->as_bool() == !*was);
  }
  CHECK(said->text() == QStringLiteral("Set for this import"));
  CHECK(set->text() == QStringLiteral("Change…"));
  // Another format's options are its own: back to the defaults.
  auto* format = dialog.findChild<QComboBox*>(QStringLiteral("ImportFormat"));
  REQUIRE(format != nullptr);
  // A format's or a language's long name has more room than a field.
  const auto* language = dialog.findChild<QComboBox*>(QStringLiteral("ImportLanguage"));
  REQUIRE(language != nullptr);
  CHECK(format->maximumWidth() > format->minimumWidth());
  CHECK(language->maximumWidth() > language->minimumWidth());
  const int raw = format->findText(QStringLiteral("Raw Binary"));
  REQUIRE(raw >= 0);
  format->setCurrentIndex(raw);
  QCoreApplication::processEvents();
  CHECK_FALSE(dialog.rows().front().options.has_value());
}

TEST_CASE("Import: Enter is Import, and waits while the form can't import") {
  const auto elf = sleigh();
  if (!elf) return;
  Native native;
  TempDir d;
  auto project = project::Project::create({d.path(), "Enter"});
  REQUIRE(project);
  {
    ui::NativeImportDialog dialog(**project, *native.importer, "native_first", {}, "/", {*elf});
    const auto met = answer_modals({press(Qt::Key_Return)});
    CHECK(dialog.exec() == QDialog::Accepted);
    REQUIRE_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(met->titles[0] == QStringLiteral("Import sleigh"));
    CHECK(met->defaults[0] == QStringLiteral("Import"));
    CHECK(dialog.name() == "sleigh");
  }
  {
    // Raw bytes with no language yet: Import is off, and Enter leaves the dialog up.
    d.write("in/notes.txt", "nothing a loader knows\n");
    ui::NativeImportDialog dialog(**project, *native.importer, "native", {}, "/", {d.path() / "in/notes.txt"});
    CHECK(dialog.problem() == QStringLiteral("Choose a language for notes.txt"));
    CHECK_FALSE(dialog.accept_button()->isEnabled());
    bool stayed = false;
    const auto met = answer_modals({[&](QWidget* w) {
      QTest::keyClick(w, Qt::Key_Return);
      stayed = w->isVisible();
      if (auto* box = qobject_cast<QDialog*>(w)) box->reject();
    }});
    CHECK(dialog.exec() == QDialog::Rejected);
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(stayed);
    CHECK(met->stuck == 0);
  }
}

TEST_CASE("Import with no file yet: the keyboard is on Add files…, then on the name of the one that's added") {
  const auto elf = sleigh();
  if (!elf) return;
  Native native;
  TempDir d;
  auto project = project::Project::create({d.path(), "Imported"});
  REQUIRE(project);
  ui::NativeImportDialog dialog(**project, *native.importer, "native_first", {}, "/", {});
  dialog.show();
  const auto* empty = dialog.findChild<ui::EmptyState*>(QStringLiteral("ImportEmpty"));
  REQUIRE(empty != nullptr);
  CHECK(dialog.focusWidget() == empty->buttons().front());
  QMimeData files;
  files.setUrls({QUrl::fromLocalFile(QString::fromStdString(elf->string()))});
  QDragEnterEvent enter(QPoint(200, 200), Qt::CopyAction, &files, Qt::LeftButton, Qt::NoModifier);
  QApplication::sendEvent(&dialog, &enter);
  QDropEvent drop(QPointF(200, 200), Qt::CopyAction, &files, Qt::LeftButton, Qt::NoModifier);
  QApplication::sendEvent(&dialog, &drop);
  CHECK_FALSE(empty->isVisible());
  const auto* name = dialog.findChild<QLineEdit*>(QStringLiteral("ImportName"));
  CHECK(name->text() == QStringLiteral("sleigh"));
  CHECK(dialog.focusWidget() == name);
}

TEST_CASE("Import: a file imported through the dialog is a program in the project" * doctest::timeout(300)) {
  const auto elf = sleigh();
  if (!elf) return;
  const auto& ghidra = test::real_ghidra();
  Gui gui;
  REQUIRE(gui.store->set(importer::keys::analyze.name, std::string("never"), settings::Scope::User));
  REQUIRE(gui.store->set(ghidra_env::keys::install_dir.name, ghidra->root.string(), settings::Scope::User));
  TempDir d;
  ui::ProjectSession& session = gui.window->session();
  REQUIRE(session.create(d.path(), "Imported"));
  gui.window->show();
  bool answered = false;
  QString title, state;
  QTimer poll;
  QObject::connect(&poll, &QTimer::timeout, [&] {
    auto* dialog = qobject_cast<ui::NativeImportDialog*>(QApplication::activeModalWidget());
    if (dialog == nullptr || answered) return;
    answered = true;
    title = dialog->windowTitle();
    state = dialog->state();
    QTest::keyClick(dialog, Qt::Key_Return);
  });
  poll.start(20);
  gui.window->import_files(QStringLiteral("/"), {QString::fromStdString(elf->string())});
  // A toast says what was imported.
  const ui::Toast* toast = test::toast_in(gui.window.get());
  poll.stop();
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Imported sleigh"));
  CHECK(answered);
  CHECK(title == QStringLiteral("Import sleigh"));
  CHECK(state.startsWith(QStringLiteral("ELF · x86 64-bit little endian")));
  auto files = session.project()->files("/");
  REQUIRE(files);
  REQUIRE(files->size() == 1);
  CHECK(files->front().name == "sleigh");
  CHECK(files->front().item.content_type == "Program");
}

TEST_CASE("Import: of several files one that can't be read doesn't hold up the rest, and which it was is in the summary" * doctest::timeout(300)) {
  const auto elf = sleigh();
  if (!elf) return;
  const auto& ghidra = test::real_ghidra();
  Gui gui;
  REQUIRE(gui.store->set(importer::keys::analyze.name, std::string("never"), settings::Scope::User));
  REQUIRE(gui.store->set(ghidra_env::keys::install_dir.name, ghidra->root.string(), settings::Scope::User));
  TempDir d;
  TempDir from;
  QStringList files;
  for (const char* name : {"first", "gone", "last"}) {
    std::filesystem::copy_file(*elf, from.path() / name);
    files << QString::fromStdString((from.path() / name).string());
  }
  ui::ProjectSession& session = gui.window->session();
  REQUIRE(session.create(d.path(), "Imported"));
  gui.window->resize(1200, 800);
  gui.window->show();
  bool answered = false;
  QTimer poll;
  QObject::connect(&poll, &QTimer::timeout, [&] {
    auto* dialog = qobject_cast<ui::NativeImportDialog*>(QApplication::activeModalWidget());
    if (dialog == nullptr || answered) return;
    answered = true;
    std::filesystem::remove(from.path() / "gone");  // after it was looked at
    QTest::keyClick(dialog, Qt::Key_Return);
  });
  poll.start(20);
  gui.window->import_files(QStringLiteral("/"), files);
  poll.stop();
  ui::Toast* toast = test::toast_in(gui.window.get());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Imported 2 of 3 files: 1 couldn't be imported"));
  auto made = session.project()->files("/");
  REQUIRE(made);
  CHECK(made->size() == 2);
  const char* shots = std::getenv("GERYON_SCREENSHOTS");
  if (shots != nullptr) gui.window->grab().save(QString::fromLocal8Bit(shots) + QStringLiteral("/import-several.png"));
  QString said;
  const auto met = answer_modals({[&](QWidget* box) {
    if (const auto* text = box->findChild<QTextBrowser*>()) said = text->toPlainText();
    if (shots != nullptr) box->grab().save(QString::fromLocal8Bit(shots) + QStringLiteral("/import-several-summary.png"));
    press(Qt::Key_Escape)(box);
  }});
  QPushButton* summary = nullptr;
  for (QPushButton* b : toast->findChildren<QPushButton*>()) {
    if (b->text() == QStringLiteral("Show summary")) summary = b;
  }
  REQUIRE(summary != nullptr);
  summary->click();
  CHECK(met->stuck == 0);
  // What went wrong first, then each program under its name.
  INFO(said.left(400).toStdString());
  CHECK(said.trimmed().startsWith(QStringLiteral("What went wrong")));
  const auto gone = said.indexOf(QStringLiteral("/gone couldn't be imported. It isn't there any more")), first = said.indexOf(QStringLiteral("/first"));
  CHECK(gone > 0);
  CHECK(first > gone);
}

TEST_CASE("Import with Ghidra: the title names the file or counts them, and Analyze is a switch") {
  const auto& ghidra = test::real_ghidra();
  if (!ghidra) return;
  const std::filesystem::path elf = ghidra->root / "Ghidra/Features/Decompiler/os/linux_x86_64/sleigh";
  if (!std::filesystem::exists(elf)) return;
  TempDir d;
  auto project = project::Project::create({d.path(), "Headless"});
  REQUIRE(project);
  {
    ui::ImportDialog dialog(**project, *ghidra, "/", true, {elf});
    CHECK(dialog.windowTitle() == QStringLiteral("Import sleigh with Ghidra"));
    CHECK_MESSAGE(dialog.state().startsWith(size_of(elf) + QStringLiteral(" · Ghidra")), dialog.state().toStdString());
    CHECK(dialog.state().endsWith(QStringLiteral("headless import reads it")));
    CHECK(dialog.findChild<QWidget*>(QStringLiteral("ImportFiles"))->isHidden());
    auto* analyze = dialog.findChild<ui::Switch*>(QStringLiteral("ImportAnalyze"));
    REQUIRE(analyze != nullptr);
    CHECK(analyze->isChecked());
    CHECK(dialog.accept_button()->isEnabled());
    analyze->click();
    const fallback::ImportRequest request = dialog.request();
    CHECK_FALSE(request.analyze);
    CHECK(request.folder == "/");
    REQUIRE(request.files.size() == 1);
    CHECK(request.files.front() == elf);
    CHECK(request.language.empty());  // Ghidra chooses
    CHECK(request.loader.empty());
  }
  {
    d.write("b.bin", "abcd");
    ui::ImportDialog dialog(**project, *ghidra, "fw", false, {elf, d.path() / "b.bin"});
    CHECK(dialog.windowTitle() == QStringLiteral("Import 2 files with Ghidra"));
    CHECK(dialog.state().startsWith(QStringLiteral("2 files · ")));
    CHECK_FALSE(dialog.findChild<QWidget*>(QStringLiteral("ImportFiles"))->isHidden());
    // A folder that isn't a project's path: Import waits.
    CHECK_FALSE(dialog.accept_button()->isEnabled());
    CHECK_FALSE(dialog.request().analyze);
  }
}
