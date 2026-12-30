// Load Libraries and Load PDB on the form frame: each one's title and state line, the options as
// described rows with real controls, Enter taking the accent button, a program whose libraries
// aren't on the search paths said so in the state line, and a PDB that doesn't match turning
// Load into Load anyway with the warning shown.
#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QFontMetricsF>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QStyle>
#include <QStyleOptionViewItem>
#include <QTest>
#include <QToolButton>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/analysis/pdb_load.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/project/project_state.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/load_libraries_dialog.hh"
#include "geryon/ui/load_pdb_dialog.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/native_import_dialog.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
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

/// A dynamically linked program of the host's, and where its C library is.
const std::filesystem::path kHost = "/usr/bin/true";
const std::filesystem::path kOther = "/usr/bin/false";
const std::filesystem::path kLibc = "/lib/aarch64-linux-gnu/libc.so.6";

std::filesystem::path corpus() {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  return env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
}

/// The corpus's PE programs with their PDBs, and the same PDB of other builds.
std::filesystem::path pdb_dir() { return corpus() / "bin/pe-pdb/x86_64-pc-windows-msvc"; }

/// Programs imported into a new project, each open in the window, and the importer that made
/// them (Load Libraries works its preview out with it).
struct Imported {
  std::shared_ptr<const ui::ImportServices> services;
  std::unique_ptr<importer::Importer> importer;
  std::vector<std::shared_ptr<ui::ProgramDocument>> docs;
};

/// Imports `files` into a new project in `d` and opens each; none without the Ghidra install or
/// one of the files.
std::optional<Imported> import_and_open(Gui& gui, TempDir& d, const std::vector<std::filesystem::path>& files) {
  const auto& ghidra = test::real_ghidra();
  if (!ghidra || ghidra->profile == nullptr) return std::nullopt;
  if (std::ranges::any_of(files, [](const std::filesystem::path& f) { return !std::filesystem::exists(f); })) return std::nullopt;
  REQUIRE(gui.store->set(ghidra_env::keys::install_dir.name, ghidra->root.string(), settings::Scope::User));
  ui::ProjectSession& session = gui.window->session();
  REQUIRE(session.create(d.path(), "Load"));
  auto services = ui::import_services(ghidra->root, ghidra->profile);
  REQUIRE(services);
  Imported out;
  out.services = *services;
  out.importer = std::make_unique<importer::Importer>(out.services->languages, out.services->opinions, *out.services->profile);
  gui.window->show();
  for (const std::filesystem::path& file : files) {
    importer::ImportRequest request;
    request.file = file;
    auto made = out.importer->import(*session.writable_project(), request);
    REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
    REQUIRE_FALSE(made->programs.empty());
    session.touched();
    const QString path = QString::fromStdString(made->programs.front().path);
    gui.window->open_program(path);
    REQUIRE(wait_until([&] {
      const auto doc = gui.window->current_document();
      return doc != nullptr && doc->loaded() && doc->path() == path;
    }));
    out.docs.push_back(gui.window->current_document());
  }
  return out;
}

ui::LoadLibrariesDialog::Target target_of(const std::shared_ptr<ui::ProgramDocument>& doc) {
  return {doc->path().toStdString(), &doc->program(), &doc->listing()};
}

/// The option rows' titles.
QStringList option_titles(const QWidget* dialog) {
  QStringList out;
  for (const QWidget* row : dialog->findChildren<QWidget*>(QStringLiteral("OptionRow"))) {
    if (const auto* title = row->findChild<QLabel*>(QStringLiteral("OptionTitle"))) out << title->text();
  }
  return out;
}

/// The option row titled `title`.
QWidget* option_in(const QWidget* dialog, const QString& title) {
  for (QWidget* row : dialog->findChildren<QWidget*>(QStringLiteral("OptionRow"))) {
    const auto* name = row->findChild<QLabel*>(QStringLiteral("OptionTitle"));
    if (name != nullptr && name->text() == title) return row;
  }
  return nullptr;
}

/// What a row says it does, whole: the tooltip has it where the line is cut to the room it has.
QString description_of(const QWidget* row) {
  const auto* line = row != nullptr ? row->findChild<QLabel*>(QStringLiteral("OptionDescription")) : nullptr;
  if (line == nullptr) return {};
  return line->toolTip().isEmpty() ? line->text().replace(QLatin1Char('\n'), QLatin1Char(' ')) : line->toolTip();
}

/// The button in `w` with these words.
QAbstractButton* button_in(const QWidget* w, const QString& text) {
  if (w == nullptr) return nullptr;
  for (QAbstractButton* b : w->findChildren<QAbstractButton*>()) {
    if (b->text() == text) return b;
  }
  return nullptr;
}

/// A segmented choice's segments, by their words.
QStringList segments_of(const QWidget* row) {
  QStringList out;
  if (row == nullptr) return out;
  for (const QToolButton* b : row->findChildren<QToolButton*>()) out << b->text();
  return out;
}

/// The segment of a row's choice that's chosen.
QString chosen_segment(const QWidget* row) {
  if (row == nullptr) return {};
  for (const QToolButton* b : row->findChildren<QToolButton*>()) {
    if (b->isChecked()) return b->text();
  }
  return {};
}

/// The list's rows (not its headings) that the filter leaves, by the words of a column.
QStringList shown_rows(const QWidget* dialog, int column = 0) {
  QStringList out;
  auto* list = dialog->findChild<QTreeWidget*>(QStringLiteral("FormList"));
  if (list == nullptr) return out;
  for (QTreeWidgetItemIterator it(list); *it != nullptr; ++it) {
    const QTreeWidgetItem* item = *it;
    if (item->childCount() > 0 || item->isHidden() || (item->parent() != nullptr && item->parent()->isHidden())) continue;
    out << item->text(column);
  }
  return out;
}

/// What Load PDB's warnings say, line after line.
QString warnings_of(const QWidget* dialog) {
  QStringList out;
  for (const QLabel* line : dialog->findChildren<QLabel*>(QStringLiteral("LoadPdbWarningText"))) out << line->text();
  return out.join(QLatin1Char('\n'));
}

/// The first part of Load Libraries' state line: how many libraries are named.
QString named(std::size_t n) { return n == 1 ? QStringLiteral("1 library named") : QStringLiteral("%1 libraries named").arg(n); }

/// What a run of answers met, for a failure's message.
std::string seen(const test::Met& met) {
  return (met.titles.join(QStringLiteral(" | ")) + QStringLiteral(" (defaults: ") + met.defaults.join(QStringLiteral(", ")) +
          QStringLiteral("; stuck %1, extra %2)").arg(met.stuck).arg(met.extra))
      .toStdString();
}

/// Whether a top-level row's first cell shows its text whole: the room the style draws it in (its
/// text rect, less the focus frame's margin each side) against the text's width, fractions kept
/// (as the cell's text is laid out to be drawn).
bool name_whole(QTreeWidget* list, QTreeWidgetItem* item) {
  const QRect row = list->visualItemRect(item);
  QStyleOptionViewItem o;
  o.initFrom(list);
  o.rect = QRect(list->header()->sectionViewportPosition(0), row.y(), list->columnWidth(0), row.height());
  o.text = item->text(0);
  o.features = QStyleOptionViewItem::HasDisplay;
  o.font = list->font();
  o.fontMetrics = list->fontMetrics();
  o.viewItemPosition = QStyleOptionViewItem::Beginning;
  o.widget = list;
  const int margin = list->style()->pixelMetric(QStyle::PM_FocusFrameHMargin, nullptr, list) + 1;
  const int room = list->style()->subElementRect(QStyle::SE_ItemViewItemText, &o, list).width() - 2 * margin;
  return QFontMetricsF(list->font()).horizontalAdvance(o.text) <= room;
}

}  // namespace

TEST_CASE("Load Libraries: the title names the program, the state line counts what it names and what was found, the options are described rows" *
          doctest::timeout(600)) {
  if (!std::filesystem::exists(kLibc)) return;
  Gui gui;
  TempDir d;
  auto imported = import_and_open(gui, d, {kHost});
  if (!imported) return;
  const auto& doc = imported->docs.front();
  auto plan = imported->importer->library_plan(doc->program());
  REQUIRE_MESSAGE(plan, (plan ? "" : plan.error().to_string()));
  ui::LoadLibrariesDialog dialog(*gui.window->session().writable_project(), *imported->importer, {}, {target_of(doc)}, *plan, gui.window.get());
  CHECK(dialog.windowTitle() == QStringLiteral("Load libraries for true"));
  // libc is on Ghidra's default search paths: found there, and the count says so.
  REQUIRE_FALSE(dialog.preview().empty());
  CHECK(std::ranges::any_of(dialog.preview(), [](const auto& row) { return row.second.name == "libc.so.6" && row.second.state == importer::LibraryLookup::State::OnDisk; }));
  CHECK_MESSAGE(dialog.state().startsWith(named(dialog.preview().size())), dialog.state().toStdString());
  CHECK_MESSAGE(dialog.state().contains(QStringLiteral("found on the search paths")), dialog.state().toStdString());
  CHECK(shown_rows(&dialog).contains(QStringLiteral("libc.so.6")));
  CHECK(shown_rows(&dialog, 1).contains(QStringLiteral("on disk, to load")));

  // The options: each a title in plain words and a line saying what it does, with its control.
  const QStringList titles = option_titles(&dialog);
  for (const QString& title : {QStringLiteral("Search paths"), QStringLiteral("Depth"), QStringLiteral("Save new libraries in"), QStringLiteral("Mirror the disk's folders"),
                               QStringLiteral("Link libraries the project has"), QStringLiteral("Look for them in")}) {
    CHECK_MESSAGE(titles.contains(title), title.toStdString());
    CHECK_MESSAGE(!description_of(option_in(&dialog, title)).isEmpty(), title.toStdString());
  }
  // The two the dialog forces on aren't offered.
  CHECK_FALSE(titles.contains(QStringLiteral("Load Libraries From Disk")));
  CHECK_FALSE(titles.contains(QStringLiteral("Only Load Libraries")));
  ui::Switch* link = option_in(&dialog, QStringLiteral("Link libraries the project has"))->findChild<ui::Switch*>();
  REQUIRE(link != nullptr);
  CHECK(option_in(&dialog, QStringLiteral("Mirror the disk's folders"))->findChild<ui::Switch*>() != nullptr);
  auto* depth = option_in(&dialog, QStringLiteral("Depth"))->findChild<QSpinBox*>();
  REQUIRE(depth != nullptr);
  CHECK(depth->value() == 1);
  CHECK(button_in(option_in(&dialog, QStringLiteral("Save new libraries in")), QStringLiteral("Choose…")) != nullptr);
  CHECK(button_in(option_in(&dialog, QStringLiteral("Look for them in")), QStringLiteral("Choose…")) != nullptr);
  CHECK(option_in(&dialog, QStringLiteral("Save new libraries in"))->findChild<QLineEdit*>()->placeholderText() == QStringLiteral("The program's folder"));
  CHECK(button_in(option_in(&dialog, QStringLiteral("Search paths")), QStringLiteral("Edit…")) != nullptr);
  // The search paths' row says where it looks: Ghidra's defaults, the program's own folder first.
  CHECK(description_of(option_in(&dialog, QStringLiteral("Search paths"))).startsWith(QStringLiteral("beside the program")));

  // What the controls are set to is what the load takes; the two it forces stay on.
  depth->setValue(2);
  const bool linking = link->isChecked();
  link->click();
  const std::vector<loaders::Option> options = dialog.options();
  CHECK(loaders::option_long(options, loaders::kLibraryDepthOption, 0) == 2);
  CHECK(loaders::option_bool(options, loaders::kLinkExistingOption, linking) == !linking);
  CHECK(loaders::option_bool(options, loaders::kLoadLibrariesOption, false));
  CHECK(loaders::option_bool(options, loaders::kLoadOnlyLibrariesOption, false));
  // And the test hook shows what it sets.
  dialog.set_option(std::string(loaders::kLibraryDepthOption), std::int64_t{3});
  CHECK(depth->value() == 3);
}

TEST_CASE("Load Libraries: a program whose libraries aren't on the search paths says so in the state line; Search again looks again" *
          doctest::timeout(600)) {
  if (!std::filesystem::exists(kLibc)) return;
  Gui gui;
  TempDir d;
  auto imported = import_and_open(gui, d, {kHost});
  if (!imported) return;
  const auto& doc = imported->docs.front();
  auto plan = imported->importer->library_plan(doc->program());
  REQUIRE_MESSAGE(plan, (plan ? "" : plan.error().to_string()));
  project::Project& project = *gui.window->session().writable_project();
  // The settings' search paths, for a project that keeps none of its own: a folder with nothing in it.
  TempDir nowhere;
  ui::LoadLibrariesDialog dialog(project, *imported->importer, {nowhere.path().string()}, {target_of(doc)}, *plan, gui.window.get());
  REQUIRE_FALSE(dialog.preview().empty());
  CHECK(std::ranges::all_of(dialog.preview(), [](const auto& row) { return row.second.state == importer::LibraryLookup::State::Missing; }));
  CHECK_MESSAGE(dialog.state() == named(dialog.preview().size()) + QStringLiteral(" · none found on the search paths"), dialog.state().toStdString());
  CHECK(shown_rows(&dialog, 1) == QStringList(static_cast<qsizetype>(dialog.preview().size()), QStringLiteral("not found")));
  CHECK(description_of(option_in(&dialog, QStringLiteral("Search paths"))) == QString::fromStdString(nowhere.path().string()));

  // The project's own paths now hold libc's folder: Search again finds it there.
  project::SavedValue paths{"string", std::nullopt, std::vector<std::string>{kLibc.parent_path().string()}};
  REQUIRE(project::save_state(project.locator(), project::kLoaderOptionsState, {{std::string(project::kLibrarySearchPaths), paths}}));
  QAbstractButton* again = button_in(&dialog, QStringLiteral("Search again"));
  REQUIRE(again != nullptr);
  again->click();
  CHECK(std::ranges::any_of(dialog.preview(), [](const auto& row) { return row.second.name == "libc.so.6" && row.second.state == importer::LibraryLookup::State::OnDisk; }));
  CHECK_MESSAGE(dialog.state().contains(QStringLiteral("found on the search paths")), dialog.state().toStdString());
  CHECK_FALSE(dialog.state().contains(QStringLiteral("none found")));
}

TEST_CASE("Load Libraries: Load is the one accent button and Enter takes it; Escape cancels" * doctest::timeout(600)) {
  if (!std::filesystem::exists(kLibc)) return;
  Gui gui;
  TempDir d;
  auto imported = import_and_open(gui, d, {kHost});
  if (!imported) return;
  const auto& doc = imported->docs.front();
  auto plan = imported->importer->library_plan(doc->program());
  REQUIRE_MESSAGE(plan, (plan ? "" : plan.error().to_string()));
  project::Project& project = *gui.window->session().writable_project();
  {
    ui::LoadLibrariesDialog dialog(project, *imported->importer, {}, {target_of(doc)}, *plan, gui.window.get());
    REQUIRE(dialog.accept_button() != nullptr);
    CHECK(dialog.accept_button()->text() == QStringLiteral("Load"));
    CHECK(dialog.accept_button()->property("primary").toBool());
    CHECK(dialog.cancel_button()->text() == QStringLiteral("Cancel"));
    // Search again is a quiet act on the footer's left.
    CHECK(button_in(&dialog, QStringLiteral("Search again")) != nullptr);
    // Shown, the first focus is the filter's (not Cancel's), the Library column holds its names
    // whole, and Enter pressed there takes Load.
    struct Shown {
      QPointer<QWidget> focus;
      QStringList cut;
    };
    auto shown = std::make_shared<Shown>();
    const auto met = answer_modals({[shown](QWidget* w) {
      shown->focus = w->focusWidget();
      if (auto* list = w->findChild<QTreeWidget*>(QStringLiteral("FormList"))) {
        for (int i = 0; i < list->topLevelItemCount(); ++i) {
          if (!name_whole(list, list->topLevelItem(i))) shown->cut << list->topLevelItem(i)->text(0);
        }
      }
      QTest::keyClick(shown->focus != nullptr ? shown->focus.data() : w, Qt::Key_Return);
    }});
    CHECK(dialog.exec() == QDialog::Accepted);
    CHECK_MESSAGE(met->titles == QStringList{QStringLiteral("Load libraries for true")}, seen(*met));
    CHECK(met->defaults == QStringList{QStringLiteral("Load")});
    CHECK(met->stuck == 0);
    CHECK(shown->focus == dialog.findChild<QLineEdit*>(QStringLiteral("FormFilter")));
    CHECK_MESSAGE(shown->cut.isEmpty(), shown->cut.join(QStringLiteral(", ")).toStdString());
  }
  {
    ui::LoadLibrariesDialog dialog(project, *imported->importer, {}, {target_of(doc)}, *plan, gui.window.get());
    const auto met = answer_modals({press(Qt::Key_Escape)});
    CHECK(dialog.exec() == QDialog::Rejected);
    CHECK_MESSAGE(met->stuck == 0, seen(*met));
  }
}

TEST_CASE("Load Libraries: for several programs the title counts them, and the list heads each one's libraries with its name" * doctest::timeout(600)) {
  if (!std::filesystem::exists(kLibc)) return;
  Gui gui;
  TempDir d;
  auto imported = import_and_open(gui, d, {kHost, kOther});
  if (!imported) return;
  auto plan = imported->importer->library_plan(imported->docs.front()->program());
  REQUIRE_MESSAGE(plan, (plan ? "" : plan.error().to_string()));
  ui::LoadLibrariesDialog dialog(*gui.window->session().writable_project(), *imported->importer, {},
                                {target_of(imported->docs[0]), target_of(imported->docs[1])}, *plan, gui.window.get());
  CHECK(dialog.windowTitle() == QStringLiteral("Load libraries for 2 programs"));
  auto* list = dialog.findChild<QTreeWidget*>(QStringLiteral("FormList"));
  REQUIRE(list != nullptr);
  REQUIRE(list->topLevelItemCount() == 2);
  CHECK(list->topLevelItem(0)->text(0) == QStringLiteral("true"));
  CHECK(list->topLevelItem(1)->text(0) == QStringLiteral("false"));
  CHECK(list->topLevelItem(0)->childCount() > 0);
  CHECK(list->topLevelItem(1)->childCount() > 0);
  // The new libraries' folder is each program's own.
  CHECK(option_in(&dialog, QStringLiteral("Save new libraries in"))->findChild<QLineEdit*>()->placeholderText() == QStringLiteral("Each program's folder"));
  // The filter: a program's name keeps its libraries alone.
  auto* filter = dialog.findChild<QLineEdit*>(QStringLiteral("FormFilter"));
  REQUIRE(filter != nullptr);
  CHECK(filter->placeholderText() == QStringLiteral("Filter libraries…"));
  filter->setText(QStringLiteral("false"));
  CHECK(list->topLevelItem(0)->isHidden());
  CHECK_FALSE(list->topLevelItem(1)->isHidden());
  CHECK(shown_rows(&dialog).contains(QStringLiteral("libc.so.6")));
  // What's typed holds as the list is made again.
  dialog.refresh_preview();
  REQUIRE(list->topLevelItemCount() == 2);
  CHECK(list->topLevelItem(0)->isHidden());
  filter->clear();
  CHECK_FALSE(list->topLevelItem(0)->isHidden());
}

TEST_CASE("Load PDB: the title says what will happen, the state line names the PDB the program records, the one that matches is chosen, the options are described rows" *
          doctest::timeout(600)) {
  const std::filesystem::path dir = pdb_dir();
  Gui gui;
  TempDir d;
  auto imported = import_and_open(gui, d, {dir / "O2g/pe_pdb.exe"});
  if (!imported) return;
  const auto& doc = imported->docs.front();
  // The store's default: beside the program, where its own PDB is.
  ui::LoadPdbDialog dialog(doc->program(), {std::string(), {}}, gui.window.get());
  CHECK(dialog.windowTitle() == QStringLiteral("Load symbols for pe_pdb.exe from a PDB"));
  CHECK_MESSAGE(dialog.state().startsWith(QStringLiteral("The program records pe_pdb.pdb, GUID ")), dialog.state().toStdString());
  REQUIRE(dialog.chosen());
  CHECK(dialog.chosen()->file == dir / "O2g/pe_pdb.pdb");
  CHECK(shown_rows(&dialog, 4) == QStringList{QStringLiteral("matches")});
  CHECK(dialog.accept_button()->text() == QStringLiteral("Load"));
  CHECK(dialog.accept_button()->isEnabled());
  CHECK(warnings_of(&dialog).isEmpty());

  // How to look and what to load: each a described row with its control.
  for (const QString& title : {QStringLiteral("Search"), QStringLiteral("Match by"), QStringLiteral("Apply"), QStringLiteral("Source lines"), QStringLiteral("Remember the file")}) {
    CHECK_MESSAGE(option_in(&dialog, title) != nullptr, title.toStdString());
    CHECK_MESSAGE(!description_of(option_in(&dialog, title)).isEmpty(), title.toStdString());
  }
  CHECK(segments_of(option_in(&dialog, QStringLiteral("Search"))) == QStringList{QStringLiteral("Local"), QStringLiteral("All")});
  CHECK(chosen_segment(option_in(&dialog, QStringLiteral("Search"))) == QStringLiteral("All"));
  CHECK(segments_of(option_in(&dialog, QStringLiteral("Match by"))) == QStringList{QStringLiteral("GUID and age"), QStringLiteral("GUID"), QStringLiteral("Name")});
  CHECK(chosen_segment(option_in(&dialog, QStringLiteral("Match by"))) == QStringLiteral("GUID and age"));
  CHECK(segments_of(option_in(&dialog, QStringLiteral("Apply"))) == QStringList{QStringLiteral("All"), QStringLiteral("Data types"), QStringLiteral("Public symbols")});
  ui::Switch* lines = option_in(&dialog, QStringLiteral("Source lines"))->findChild<ui::Switch*>();
  ui::Switch* remember = option_in(&dialog, QStringLiteral("Remember the file"))->findChild<ui::Switch*>();
  REQUIRE(lines != nullptr);
  REQUIRE(remember != nullptr);
  CHECK(lines->isChecked());
  CHECK_FALSE(remember->isChecked());
  CHECK(dialog.options().control == analysis::PdbControl::All);
  // What they're set to is what the load takes.
  QAbstractButton* types = button_in(option_in(&dialog, QStringLiteral("Apply")), QStringLiteral("Data types"));
  REQUIRE(types != nullptr);
  types->click();
  lines->click();
  remember->click();
  CHECK(dialog.options().control == analysis::PdbControl::DataTypesOnly);
  CHECK_FALSE(dialog.options().source_lines);
  CHECK(dialog.options().record);
  // The footer: choosing a file and where to look on the left.
  CHECK(button_in(&dialog, QStringLiteral("Choose a file…")) != nullptr);
  CHECK(button_in(&dialog, QStringLiteral("Where to look…")) != nullptr);
}

TEST_CASE("Load PDB: a file that doesn't match turns Load into Load anyway, with the warning shown, and Enter takes it" * doctest::timeout(600)) {
  const std::filesystem::path dir = pdb_dir();
  if (!std::filesystem::exists(dir / "mismatch-guid/pe_pdb.pdb")) return;
  Gui gui;
  TempDir d;
  auto imported = import_and_open(gui, d, {dir / "O2g/pe_pdb.exe"});
  if (!imported) return;
  const auto& doc = imported->docs.front();
  ui::LoadPdbDialog dialog(doc->program(), {std::string(), {(dir / "mismatch-guid").string()}}, gui.window.get());
  const std::filesystem::path other = dir / "mismatch-guid/pe_pdb.pdb";
  // Matched by GUID and age, the other build's file isn't found; by name alone it is.
  CHECK(std::ranges::none_of(dialog.found(), [&](const analysis::PdbFound& f) { return f.file == other; }));
  QAbstractButton* by_name = button_in(option_in(&dialog, QStringLiteral("Match by")), QStringLiteral("Name"));
  REQUIRE(by_name != nullptr);
  by_name->click();
  CHECK(std::ranges::any_of(dialog.found(), [&](const analysis::PdbFound& f) { return f.file == other && f.match == "GUID differs"; }));
  CHECK(shown_rows(&dialog, 4).contains(QStringLiteral("GUID differs")));
  // The matching one stays the one chosen.
  REQUIRE(dialog.chosen());
  CHECK(dialog.chosen()->file == dir / "O2g/pe_pdb.pdb");
  CHECK(dialog.accept_button()->text() == QStringLiteral("Load"));

  // The other one chosen: the warning says how it differs, and the accent says it loads anyway.
  dialog.choose(other);
  CHECK(dialog.accept_button()->text() == QStringLiteral("Load anyway"));
  CHECK(dialog.property("enter").toString() == QStringLiteral("Load anyway"));
  CHECK(dialog.accept_button()->isEnabled());
  CHECK_MESSAGE(warnings_of(&dialog).contains(QStringLiteral("doesn't match the program (GUID differs)")), warnings_of(&dialog).toStdString());
  // Back on the one that matches: Load, and the warning gone.
  dialog.choose(dir / "O2g/pe_pdb.pdb");
  CHECK(dialog.accept_button()->text() == QStringLiteral("Load"));
  CHECK_FALSE(warnings_of(&dialog).contains(QStringLiteral("doesn't match")));
  // Enter takes the accent, in its words, the other file chosen.
  dialog.choose(other);
  const auto met = answer_modals({press(Qt::Key_Return)});
  CHECK(dialog.exec() == QDialog::Accepted);
  CHECK_MESSAGE(met->defaults == QStringList{QStringLiteral("Load anyway")}, seen(*met));
  CHECK(met->stuck == 0);
  REQUIRE(dialog.chosen());
  CHECK(dialog.chosen()->file == other);
}

TEST_CASE("Load PDB: none found yet says so and Load waits; Where to look… searches the places given there" * doctest::timeout(600)) {
  const std::filesystem::path dir = pdb_dir();
  Gui gui;
  TempDir d;
  auto imported = import_and_open(gui, d, {dir / "O2g/pe_pdb.exe"});
  if (!imported) return;
  const auto& doc = imported->docs.front();
  // A store with nothing in it and no other place: nothing found.
  TempDir store;
  ui::LoadPdbDialog dialog(doc->program(), {store.path().string(), {}}, gui.window.get());
  CHECK(dialog.found().empty());
  // Said once, with what isn't chosen yet as the way to find more, and no empty list over it.
  auto* nothing = dialog.findChild<QWidget*>(QStringLiteral("LoadPdbNothing"));
  auto* advice = dialog.findChild<QLabel*>(QStringLiteral("LoadPdbAdvice"));
  REQUIRE(nothing != nullptr);
  REQUIRE(advice != nullptr);
  CHECK_FALSE(nothing->isHidden());
  CHECK(dialog.findChild<QTreeWidget*>(QStringLiteral("FormList"))->isHidden());
  CHECK(advice->text() == QStringLiteral("Matching by GUID or by name alone also finds other builds' files."));
  dialog.search(false, true, true);
  CHECK(advice->isHidden());
  dialog.search(false, false, false);
  CHECK_FALSE(dialog.chosen());
  CHECK(dialog.accept_button()->text() == QStringLiteral("Load"));
  CHECK_FALSE(dialog.accept_button()->isEnabled());
  CHECK(warnings_of(&dialog).isEmpty());

  // Where to look…: the program's own folder added to the places searched, then Search.
  const QString own = QString::fromStdString((dir / "O2g").string());
  QAbstractButton* where = button_in(&dialog, QStringLiteral("Where to look…"));
  REQUIRE(where != nullptr);
  bool answered = false;
  const auto met = answer_modals({[&](QWidget* box) {
    auto* places = box->findChild<QPlainTextEdit*>(QStringLiteral("SymbolSearch"));
    auto* storage = box->findChild<QLineEdit*>(QStringLiteral("SymbolStorage"));
    CHECK(places != nullptr);
    CHECK(storage != nullptr);
    if (places == nullptr || storage == nullptr) return;
    answered = true;
    CHECK(storage->text() == QString::fromStdString(store.path().string()));
    places->setPlainText(own);
    click(QStringLiteral("Search"))(box);
  }});
  where->click();
  CHECK_MESSAGE(answered, seen(*met));
  CHECK(met->titles == QStringList{QStringLiteral("Where to look for PDBs")});
  CHECK(met->defaults == QStringList{QStringLiteral("Search")});
  CHECK(dialog.where_changed());
  CHECK(dialog.where().search == std::vector<std::string>{own.toStdString()});
  CHECK(dialog.where().storage == store.path().string());
  REQUIRE(dialog.chosen());
  CHECK(dialog.chosen()->file == dir / "O2g/pe_pdb.pdb");
  CHECK(nothing->isHidden());
  CHECK(dialog.accept_button()->isEnabled());
}

TEST_CASE("Load PDB: a program that records no PDB says so, and Load waits for a file" * doctest::timeout(300)) {
  const std::filesystem::path projects = corpus() / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr"))) return;
  Gui gui;
  TempDir d;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  REQUIRE(gui.window->open_project(d.path() / (stem + ".gpr")));
  const QString program = QString::fromStdString("/" + stem + "/O2g/hello");
  gui.window->open_program(program);
  REQUIRE(wait_until([&] { return gui.window->current_document() != nullptr && gui.window->current_document()->loaded(); }));
  const auto doc = gui.window->current_document();
  ui::LoadPdbDialog dialog(doc->program(), {}, gui.window.get());
  CHECK(dialog.windowTitle() == QStringLiteral("Load symbols for hello from a PDB"));
  CHECK(dialog.state() == QStringLiteral("The program records no PDB"));
  CHECK(dialog.found().empty());
  CHECK_FALSE(dialog.accept_button()->isEnabled());
  // Escape cancels.
  const auto met = answer_modals({press(Qt::Key_Escape)});
  CHECK(dialog.exec() == QDialog::Rejected);
  CHECK_MESSAGE(met->stuck == 0, seen(*met));
}
