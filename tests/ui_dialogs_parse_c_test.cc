// Parse C Source on the larger dialogs' frame: the title says how many files go where and the
// state line names the profile, its counts and its architecture; the profiles and a long path
// list each have a filter, and filtering edits nothing; Enter parses and the dialog stays open
// with what the parse said; a header parsed through it makes its types; and Delete profile asks
// first, Enter keeping the profile.
#include <doctest/doctest.h>

#include <QDialog>
#include <QLineEdit>
#include <QPushButton>
#include <QTest>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>

#include <filesystem>
#include <string>

#include "geryon/base/file.hh"
#include "geryon/compat/compat.hh"
#include "geryon/cparse/parser_profiles.hh"
#include "geryon/db/database.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/parse_c_dialog.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::ScopedEnv;
using geryon::test::TempDir;
using test::answer_modals;
using test::click;
using test::press;
using test::wait_until;

namespace {

/// What the dialog is given: Ghidra's profiles in shipped/ (none unless written there), the
/// user's in mine/, the preprocessed output in out/.
ui::ParseCDialog::Context context_in(Gui& gui, const TempDir& d, project::Project* project = nullptr) {
  std::filesystem::create_directories(d.path() / "shipped");
  std::filesystem::create_directories(d.path() / "out");
  ui::ParseCDialog::Context context;
  context.store = gui.store.get();
  context.shipped_dir = d.path() / "shipped";
  context.user_dir = d.path() / "mine";
  context.profile = &compat::newest_profile();
  context.project = project;
  context.output_dir = d.path() / "out";
  return context;
}

/// The rows a list shows, filtered, by their words (the headings, which can't be chosen, left out).
QStringList shown_rows(QTreeWidget* list) {
  QStringList out;
  for (QTreeWidgetItemIterator it(list); *it != nullptr; ++it) {
    const QTreeWidgetItem* item = *it;
    if ((item->flags() & Qt::ItemIsSelectable) == 0 || item->isHidden() || (item->parent() != nullptr && item->parent()->isHidden())) continue;
    out << item->text(0);
  }
  return out;
}

/// The footer's button with these words.
QPushButton* button_of(QWidget* dialog, const QString& words) {
  for (QPushButton* b : dialog->findChildren<QPushButton*>()) {
    if (b->text() == words) return b;
  }
  return nullptr;
}

/// A profile of one header of a structure and an enum, among the user's.
void small_profile(const TempDir& d) {
  d.write("headers/small.h", "typedef struct pair { int a; int b; } pair_t;\nenum mood { CALM, CROSS = 3 };\n");
  REQUIRE(cparse::save_profile(d.path() / "mine/small.prf", cparse::read_profile((d.path() / "headers/small.h").string() + "\n\n\n\n")));
}

/// What a run of answers met, for a failure's message.
std::string seen(const test::Met& met) {
  return (met.titles.join(QStringLiteral(" | ")) + QStringLiteral(" (defaults: ") + met.defaults.join(QStringLiteral(", ")) +
          QStringLiteral("; stuck %1, extra %2)").arg(met.stuck).arg(met.extra))
      .toStdString();
}

}  // namespace

TEST_CASE("Parse C Source: the title says how many files go where, the state line names the profile, its counts and its architecture") {
  TempDir config;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  Gui gui;
  TempDir d;
  cparse::ParserProfile p;
  p.files = {"a.h", "b.h"};
  p.include_paths = {(d.path() / "headers").string()};
  p.options = "-DX=1\n";
  p.language = "x86:LE:64:default";
  p.compiler = "gcc";
  REQUIRE(cparse::save_profile(d.path() / "mine/mine.prf", p));
  ui::ProjectSession& session = gui.window->session();
  REQUIRE(session.create(d.path(), "Parsing"));
  ui::ParseCDialog dialog(context_in(gui, d, session.writable_project()));
  REQUIRE(dialog.current());
  CHECK(dialog.state() == QStringLiteral("mine · 2 source files, 1 include path · x86:LE:64:default (gcc)"));
  // No program is open: the parse would go into one that isn't there, so it can't start.
  CHECK(dialog.windowTitle() == QStringLiteral("Parse 2 C files into the open program"));
  REQUIRE(dialog.accept_button() != nullptr);
  CHECK_FALSE(dialog.accept_button()->isEnabled());
  // Its paths aren't there: Parse says it would go on anyway. Edits are kept as they're made, so
  // the way out is Close.
  CHECK(dialog.accept_button()->text() == QStringLiteral("Parse anyway"));
  CHECK(dialog.cancel_button()->text() == QStringLiteral("Close"));
  // The title follows where the parse goes.
  dialog.set_target(ui::ParseCDialog::Target::File);
  CHECK(dialog.windowTitle() == QStringLiteral("Parse 2 C files into a new archive file"));
  CHECK_FALSE(dialog.accept_button()->isEnabled());
  dialog.set_target(ui::ParseCDialog::Target::File, QString::fromStdString((d.path() / "types.gdt").string()));
  CHECK(dialog.windowTitle() == QStringLiteral("Parse 2 C files into types.gdt"));
  CHECK(dialog.accept_button()->isEnabled());
  dialog.set_target(ui::ParseCDialog::Target::Project, QStringLiteral("/archives/types"));
  CHECK(dialog.windowTitle() == QStringLiteral("Parse 2 C files into /archives/types"));
  CHECK(dialog.accept_button()->isEnabled());
  // And the profile's edits, at once.
  dialog.add_file(QStringLiteral("c.h"));
  CHECK(dialog.windowTitle() == QStringLiteral("Parse 3 C files into /archives/types"));
  auto* architecture = dialog.findChild<ui::Switch*>(QStringLiteral("ParseArchitecture"));
  REQUIRE(architecture != nullptr);
  CHECK(architecture->isChecked());
  architecture->click();
  CHECK(dialog.state() == QStringLiteral("mine · 3 source files, 1 include path · no architecture"));
  // Kept as they're made, in Ghidra's own profile format.
  const auto stored = [&] { return cparse::load_profile(d.path() / "mine/mine.prf"); };
  CHECK(wait_until([&] { return stored() && stored()->files.size() == 3 && !stored()->language; }, 10000));
  CHECK(stored()->options == "-DX=1\n");
}

TEST_CASE("Parse C Source: the profiles and a long path list each have a filter, and filtering edits nothing") {
  TempDir config;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  Gui gui;
  TempDir d;
  // Ten of Ghidra's profiles, and one of the user's with twenty files and two include paths.
  for (int i = 0; i < 10; ++i) d.write("shipped/" + std::string(i % 2 == 0 ? "clib_" : "windows_") + std::to_string(i) + ".prf", "x.h\n\n\n\n");
  std::string text;
  for (int i = 0; i < 20; ++i) text += "file_" + std::to_string(i) + (i == 7 ? "_net.h\n" : ".h\n");
  text += "\n\n/one\n/two\n\n";
  d.write("mine/long.prf", text);
  ui::ParseCDialog dialog(context_in(gui, d));
  REQUIRE(dialog.select("long", cparse::ProfileOrigin::User));
  auto* profiles = dialog.findChild<QTreeWidget*>(QStringLiteral("FormList"));
  auto* profile_filter = dialog.findChild<QLineEdit*>(QStringLiteral("FormFilter"));
  auto* files = dialog.findChild<QTreeWidget*>(QStringLiteral("ParseFiles"));
  auto* file_filter = dialog.findChild<QLineEdit*>(QStringLiteral("ParseFilesFilter"));
  auto* include_filter = dialog.findChild<QLineEdit*>(QStringLiteral("ParseIncludesFilter"));
  REQUIRE(profiles != nullptr);
  REQUIRE(profile_filter != nullptr);
  REQUIRE(files != nullptr);
  REQUIRE(file_filter != nullptr);
  REQUIRE(include_filter != nullptr);
  CHECK(shown_rows(profiles).size() == 11);
  // The profile chosen is the list's current row, selected, its name drawn as any other's.
  const auto current_row = [&] {
    const QTreeWidgetItem* row = profiles->currentItem();
    return row != nullptr && row->isSelected() && (row->flags() & Qt::ItemIsEnabled) != 0 ? row->text(0) : QString();
  };
  CHECK(current_row() == QStringLiteral("long"));
  for (QTreeWidgetItemIterator it(profiles); *it != nullptr; ++it) {
    if (((*it)->flags() & Qt::ItemIsSelectable) != 0) CHECK_MESSAGE(((*it)->flags() & Qt::ItemIsEnabled) != 0, (*it)->text(0).toStdString());
  }
  CHECK(shown_rows(files).size() == 20);
  // Long lists get a filter; two include paths need none.
  CHECK_FALSE(profile_filter->isHidden());
  CHECK_FALSE(file_filter->isHidden());
  CHECK(include_filter->isHidden());
  QPushButton* remove = button_of(&dialog, QStringLiteral("Delete profile"));
  REQUIRE(remove != nullptr);
  CHECK(remove->isEnabled());

  // Filtered, the rows hidden are still the profile's, in their order.
  file_filter->setText(QStringLiteral("net"));
  CHECK(shown_rows(files) == QStringList{QStringLiteral("file_7_net.h")});
  CHECK(dialog.edited_profile().files.size() == 20);
  CHECK(dialog.windowTitle().startsWith(QStringLiteral("Parse 20 C files into ")));
  file_filter->clear();
  CHECK(shown_rows(files).size() == 20);

  // The profiles' filter: the one chosen gives way to the first shown, and the profile left is
  // as it was, byte for byte.
  profile_filter->setText(QStringLiteral("windows"));
  CHECK(shown_rows(profiles).size() == 5);
  REQUIRE(dialog.current());
  CHECK(dialog.current()->name == "windows_1");
  CHECK(current_row() == QStringLiteral("windows_1"));
  CHECK(dialog.current()->origin == cparse::ProfileOrigin::Shipped);
  CHECK(dialog.state().startsWith(QStringLiteral("windows_1 (Ghidra's) · 1 source file, 0 include paths")));
  CHECK(read_text_file(d.path() / "mine/long.prf").value_or(std::string()) == text);
  // Opening one of Ghidra's is no edit, and it can't be renamed or deleted.
  CHECK_FALSE(std::filesystem::exists(d.path() / "mine/windows_1.prf"));
  CHECK_FALSE(remove->isEnabled());
  CHECK(file_filter->isHidden());
}

TEST_CASE("Enter on Parse C Source parses, and the dialog stays open with what the parse said" * doctest::timeout(300)) {
  TempDir config;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  Gui gui;
  TempDir d;
  small_profile(d);
  ui::ParseCDialog dialog(context_in(gui, d));
  const auto gdt = d.path() / "small.gdt";
  dialog.set_target(ui::ParseCDialog::Target::File, QString::fromStdString(gdt.string()));
  CHECK(dialog.property("enter").toString() == QStringLiteral("Parse"));
  dialog.show();
  auto* profiles = dialog.findChild<QTreeWidget*>(QStringLiteral("FormList"));
  REQUIRE(profiles != nullptr);
  // From the list, as from anywhere but a field of several lines.
  QTest::keyClick(profiles, Qt::Key_Return);
  CHECK((dialog.running() || dialog.outcome()));
  REQUIRE(wait_until([&] { return !dialog.running() && dialog.outcome(); }, 120000));
  REQUIRE(*dialog.outcome());
  CHECK((**dialog.outcome()).ok);
  CHECK(std::filesystem::exists(gdt));
  CHECK(dialog.isVisible());
  CHECK(dialog.result() != QDialog::Accepted);
  CHECK_MESSAGE(dialog.results_text().contains(QStringLiteral("Parsed into small")), dialog.results_text().toStdString());
  // What's chosen is what it opens with next time.
  CHECK(gui.store->get(ui::keys::parser_last_profile) == "user:small");
  CHECK(gui.store->get(ui::keys::parser_target) == "file");
}

TEST_CASE("A header parsed through Parse C Source makes its types in a new archive" * doctest::timeout(300)) {
  TempDir config;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  Gui gui;
  TempDir d;
  small_profile(d);
  ui::ParseCDialog dialog(context_in(gui, d));
  const auto gdt = d.path() / "small.gdt";
  dialog.set_target(ui::ParseCDialog::Target::File, QString::fromStdString(gdt.string()));
  CHECK(dialog.windowTitle() == QStringLiteral("Parse 1 C file into small.gdt"));
  CHECK(dialog.state() == QStringLiteral("small · 1 source file, 0 include paths · no architecture"));
  REQUIRE(dialog.accept_button() != nullptr);
  REQUIRE(dialog.accept_button()->isEnabled());
  dialog.accept_button()->click();
  REQUIRE(wait_until([&] { return !dialog.running() && dialog.outcome(); }, 120000));
  REQUIRE(*dialog.outcome());
  const cparse::ParseOutcome& o = **dialog.outcome();
  CHECK(o.ok);
  CHECK(o.made.at("structure") == 1);
  CHECK(o.made.contains("enum"));
  CHECK(dialog.results_text().contains(QStringLiteral("Made ")));
  // The archive holds them, under the header's category.
  REQUIRE(std::filesystem::exists(gdt));
  auto database = db::Database::open(gdt, {});
  REQUIRE(database);
  auto types = program::DataTypeManager::open_archive(**database, compat::newest_profile(), "small");
  REQUIRE(types);
  CHECK(types->listed_named("/small.h/pair") != nullptr);
  CHECK(types->listed_named("/small.h/mood") != nullptr);
  // The preprocessed output is linked, and the parse buttons are back.
  const auto links = dialog.result_links();
  REQUIRE_FALSE(links.empty());
  CHECK(links.back().first == gdt.string() + "_CParser.out");
  // The archive's there now: another parse wants another name, and says so beside the button.
  CHECK_FALSE(dialog.accept_button()->isEnabled());
  CHECK(dialog.check().startsWith(QStringLiteral("small.gdt is there already")));
  dialog.set_target(ui::ParseCDialog::Target::File, QString::fromStdString((d.path() / "again.gdt").string()));
  CHECK(dialog.accept_button()->isEnabled());
  CHECK(dialog.check().isEmpty());
}

TEST_CASE("Delete profile asks first: Enter keeps the profile, the red button deletes it") {
  Gui gui;
  TempDir d;
  d.write("mine/kept.prf", "kept.h\n\n-DKEPT=1\n\n\n\n");
  ui::ParseCDialog dialog(context_in(gui, d));
  REQUIRE(dialog.current());
  REQUIRE(dialog.current()->origin == cparse::ProfileOrigin::User);
  QPushButton* remove = button_of(&dialog, QStringLiteral("Delete profile"));
  REQUIRE(remove != nullptr);
  REQUIRE(remove->isEnabled());
  {
    const auto met = answer_modals({press(Qt::Key_Return)});
    remove->click();
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(met->titles.value(0) == QStringLiteral("Delete the profile kept?"));
    CHECK(met->defaults.value(0) == QStringLiteral("Cancel"));
    CHECK(std::filesystem::exists(d.path() / "mine/kept.prf"));
    CHECK(dialog.profiles().size() == 1);
  }
  {
    const auto met = answer_modals({click(QStringLiteral("Delete profile"))});
    remove->click();
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK_FALSE(std::filesystem::exists(d.path() / "mine/kept.prf"));
    CHECK(dialog.profiles().empty());
    CHECK_FALSE(dialog.current());
    CHECK(dialog.state() == QStringLiteral("No profile: New profile makes one"));
    CHECK_FALSE(remove->isEnabled());
  }
}
