// The Export dialog: the title names the program and the state line follows the format and the
// selection; a format's options are described rows with real controls, each kept in its
// setting; Enter is Export; and the file it writes in the background is the one the exporter
// writes when called directly.
#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QClipboard>
#include <QGuiApplication>
#include <QLabel>
#include <QLocale>
#include <QPushButton>
#include <QSpinBox>
#include <QTest>
#include <QTreeWidget>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

#include "export_dialog.hh"
#include "geryon/export/export.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/tasks.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::answer_modals;
using test::press;
using test::wait_until;

namespace {

/// The corpus's hello in a copy of its project, open in the window; null without the corpus.
std::shared_ptr<ui::ProgramDocument> open_hello(Gui& gui, TempDir& d) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr"))) return nullptr;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  REQUIRE(gui.window->open_project(d.path() / (stem + ".gpr")));
  const QString program = QString::fromStdString("/" + stem + "/O2g/hello");
  gui.window->open_program(program);
  REQUIRE(wait_until([&] { return gui.window->has_program(program) && gui.window->current_document() != nullptr && gui.window->current_document()->loaded(); }));
  gui.window->show();
  return gui.window->current_document();
}

std::string read(const std::filesystem::path& file) {
  std::ifstream in(file, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

QString text_of(const std::filesystem::path& path) { return QString::fromStdString(path.string()); }

/// From one function's entry to the next one's in the same space: a selection holding the
/// entries of two functions.
program::AddressSet two_functions(const ui::ProgramDocument& doc) {
  program::AddressSet out;
  const auto& entries = doc.listing().functions().entries();
  for (auto it = entries.begin(); it != entries.end() && std::next(it) != entries.end(); ++it) {
    const auto next = std::next(it);
    if (it->first.space != next->first.space) continue;
    out.add(it->first, next->first);
    break;
  }
  return out;
}

/// The option row titled `title` in what the dialog shows.
QWidget* option_in(QWidget* dialog, const QString& title) {
  for (QWidget* row : dialog->findChildren<QWidget*>(QStringLiteral("OptionRow"))) {
    const auto* name = row->findChild<QLabel*>(QStringLiteral("OptionTitle"));
    if (name != nullptr && name->text() == title) return row;
  }
  return nullptr;
}

/// What an option row says it does: its whole line, which the tooltip has where the row cuts it.
QString description_of(const QWidget* row) {
  const auto* line = row != nullptr ? row->findChild<QLabel*>(QStringLiteral("OptionDescription")) : nullptr;
  if (line == nullptr) return {};
  return line->toolTip().isEmpty() ? line->text().replace(QLatin1Char('\n'), QLatin1Char(' ')) : line->toolTip();
}

/// The button with these words in `in`.
QAbstractButton* button_in(QWidget* in, const QString& words) {
  for (QAbstractButton* b : in->findChildren<QAbstractButton*>()) {
    if (b->text() == words) return b;
  }
  return nullptr;
}

/// How the export `id` started came to, once its row in the task list is over (two minutes at
/// most); Queued when there's no such row or it isn't over by then.
ui::TaskState exported(const Gui& gui, ui::CopyTaskId id) {
  const ui::TaskRegistry& tasks = gui.window->workspace().tasks();
  const std::string origin = "copy:" + std::to_string(id);
  const auto over = [&] {
    const ui::Task* row = tasks.from(origin);
    return row != nullptr && ui::is_over(row->state);
  };
  if (id == 0 || !wait_until(over, 120000)) return ui::TaskState::Queued;
  return tasks.from(origin)->state;
}

/// What a run of answers met, for a failure's message.
std::string seen(const test::Met& met) {
  return (met.titles.join(QStringLiteral(" | ")) + QStringLiteral(" (defaults: ") + met.defaults.join(QStringLiteral(", ")) +
          QStringLiteral("; stuck %1, extra %2)").arg(met.stuck).arg(met.extra))
      .toStdString();
}

}  // namespace

TEST_CASE("Export: the title names the program, the state line the format and what it covers" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const program::AddressSet two = two_functions(*doc);
  REQUIRE_FALSE(two.empty());
  ui::ExportDialog dialog(*gui.store, doc, two, gui.window.get());
  CHECK(dialog.windowTitle() == QStringLiteral("Export hello"));
  CHECK(dialog.accept_button()->text() == QStringLiteral("Export"));
  CHECK(dialog.accept_button()->property("primary").toBool());
  dialog.set_format(QStringLiteral("raw"));
  dialog.set_selection_only(false);
  CHECK(dialog.state() == QStringLiteral("Raw Bytes · the whole program"));
  dialog.set_selection_only(true);
  CHECK(dialog.state() == QStringLiteral("Raw Bytes · %1 bytes selected").arg(QLocale().toString(static_cast<qulonglong>(two.count()))));
  // C exports the functions whose entry is in the selection: it counts them.
  dialog.set_format(QStringLiteral("c"));
  CHECK(dialog.state() == QStringLiteral("C (decompiled) · 2 functions selected"));
  // A format that takes no selection covers the whole program, its selection segment off.
  dialog.set_format(QStringLiteral("gzf"));
  CHECK(dialog.state() == QStringLiteral("Ghidra Zip File (GZF) · the whole program"));
  QAbstractButton* part = button_in(&dialog, QStringLiteral("The selection"));
  REQUIRE(part != nullptr);
  CHECK_FALSE(part->isEnabled());
  dialog.set_format(QStringLiteral("text"));
  CHECK(part->isEnabled());
  CHECK(dialog.state() == QStringLiteral("Listing as Text · the whole program"));
  // The formats Ghidra reads back, and only they, carry a chip saying so.
  QTreeWidget* list = dialog.findChild<QTreeWidget*>(QStringLiteral("FormList"));
  REQUIRE(list != nullptr);
  QStringList marked;
  for (int i = 0; i < list->topLevelItemCount(); ++i) {
    const QWidget* row = list->itemWidget(list->topLevelItem(i), 0);
    if (row != nullptr && row->findChild<ui::Chip*>(QStringLiteral("ExportGhidraReads")) != nullptr) marked << list->topLevelItem(i)->data(0, Qt::UserRole).toString();
  }
  CHECK(marked == QStringList{QStringLiteral("gzf"), QStringLiteral("xml")});

  // With nothing selected, the selection can't be chosen.
  ui::ExportDialog plain(*gui.store, doc, {}, gui.window.get());
  plain.set_format(QStringLiteral("raw"));
  QAbstractButton* nothing = button_in(&plain, QStringLiteral("The selection"));
  REQUIRE(nothing != nullptr);
  CHECK_FALSE(nothing->isEnabled());
  CHECK(plain.state() == QStringLiteral("Raw Bytes · the whole program"));
}

TEST_CASE("Export: a format's options are described rows with real controls, each kept in its setting" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
  // Intel HEX: a number and a switch.
  dialog.set_format(QStringLiteral("ihex"));
  QWidget* size = option_in(&dialog, QStringLiteral("Record size"));
  REQUIRE(size != nullptr);
  CHECK_FALSE(description_of(size).isEmpty());
  auto* spin = size->findChild<QSpinBox*>();
  REQUIRE(spin != nullptr);
  spin->setValue(32);
  CHECK(gui.store->get(ui::keys::export_ihex_record_size) == 32);
  CHECK(dialog.command_line().contains(QStringLiteral("--set record_size=32")));
  QWidget* align = option_in(&dialog, QStringLiteral("Leave out short records"));
  REQUIRE(align != nullptr);
  auto* turned = align->findChild<ui::Switch*>();
  REQUIRE(turned != nullptr);
  const bool was = gui.store->get(ui::keys::export_ihex_align);
  CHECK(turned->isChecked() == was);
  turned->click();
  CHECK(gui.store->get(ui::keys::export_ihex_align) == !was);
  CHECK(dialog.command_line().contains(was ? QStringLiteral("--set align=false") : QStringLiteral("--set align=true")));

  // C: switches for what's written, segments for the comments, a field for the tags; every row
  // says what it does.
  dialog.set_format(QStringLiteral("c"));
  const QList<QWidget*> rows = dialog.findChildren<QWidget*>(QStringLiteral("OptionRow"));
  CHECK(rows.size() == 10);
  for (const QWidget* row : rows) {
    const auto* title = row->findChild<QLabel*>(QStringLiteral("OptionTitle"));
    CHECK_MESSAGE(!description_of(row).isEmpty(), (title != nullptr ? title->text() : QString()).toStdString());
  }
  QWidget* comments = option_in(&dialog, QStringLiteral("Comments"));
  REQUIRE(comments != nullptr);
  QAbstractButton* cplusplus = button_in(comments, QStringLiteral("// C++"));
  REQUIRE(cplusplus != nullptr);
  cplusplus->click();
  CHECK(gui.store->get(ui::keys::export_c_comment_style) == "cplusplus");
  CHECK(dialog.command_line().contains(QStringLiteral("--set comment_style=cplusplus")));

  // XML: Ghidra's sections and the user's name, a switch each.
  dialog.set_format(QStringLiteral("xml"));
  CHECK(dialog.findChildren<ui::Switch*>().size() == 17);
  CHECK(option_in(&dialog, QStringLiteral("Memory blocks")) != nullptr);
  // GZF has none; PDF has no command line to copy.
  dialog.set_format(QStringLiteral("gzf"));
  CHECK(dialog.findChildren<QWidget*>(QStringLiteral("OptionRow")).isEmpty());
  auto* copy = dialog.findChild<QPushButton*>(QStringLiteral("ExportCopyCommand"));
  REQUIRE(copy != nullptr);
  dialog.set_format(QStringLiteral("pdf"));
  CHECK(dialog.command_line().isEmpty());
  CHECK_FALSE(copy->isEnabled());
  // Copy command line copies the line that exports the same.
  dialog.set_format(QStringLiteral("raw"));
  CHECK(copy->isEnabled());
  copy->click();
  CHECK(QGuiApplication::clipboard()->text() == dialog.command_line());
  CHECK(dialog.command_line().startsWith(QStringLiteral("geryon-cli export ")));
}

TEST_CASE("Export: Enter is Export, and the file is byte for byte the one the exporter writes" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  // Options away from their defaults, so that the file shows they're passed on.
  REQUIRE(gui.store->set(ui::keys::export_ihex_record_size.name, std::int64_t{32}, settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::export_ihex_align.name, true, settings::Scope::User));
  const std::filesystem::path through = d.path() / "through.hex";
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    dialog.set_format(QStringLiteral("ihex"));
    dialog.set_output(text_of(through));
    const auto met = answer_modals({press(Qt::Key_Return)});
    CHECK(dialog.exec() == QDialog::Accepted);
    CHECK_MESSAGE(met->titles == QStringList{QStringLiteral("Export hello")}, seen(*met));
    CHECK(met->defaults == QStringList{QStringLiteral("Export")});
    CHECK(met->stuck == 0);
    CHECK(exported(gui, dialog.task()) == ui::TaskState::Succeeded);
  }
  exporting::Source source;
  source.program = &doc->program();
  source.model = &doc->listing();
  exporting::Request request;
  request.format = "ihex";
  request.out = d.path() / "direct.hex";
  request.options = {{"record_size", "32"}, {"align", "true"}};
  REQUIRE(exporting::run(source, request));
  const std::string direct = read(request.out);
  CHECK_FALSE(direct.empty());
  CHECK(read(through) == direct);

  // The selection: the listing of two functions as text, through the dialog and directly.
  const program::AddressSet two = two_functions(*doc);
  REQUIRE_FALSE(two.empty());
  const std::filesystem::path listed = d.path() / "two.txt";
  {
    ui::ExportDialog dialog(*gui.store, doc, two, gui.window.get());
    dialog.set_format(QStringLiteral("text"));
    dialog.set_selection_only(true);
    dialog.set_output(text_of(listed));
    const auto met = answer_modals({press(Qt::Key_Return)});
    CHECK(dialog.exec() == QDialog::Accepted);
    CHECK_MESSAGE(met->stuck == 0, seen(*met));
    CHECK(exported(gui, dialog.task()) == ui::TaskState::Succeeded);
  }
  request.format = "text";
  request.out = d.path() / "two-direct.txt";
  request.options = {};
  request.within = two;
  REQUIRE(exporting::run(source, request));
  CHECK_FALSE(read(listed).empty());
  CHECK(read(listed) == read(request.out));
}

TEST_CASE("Export: the format chosen comes back the next time; Export waits for a destination, and a failure keeps the dialog open saying why" *
          doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    QTreeWidget* list = dialog.findChild<QTreeWidget*>(QStringLiteral("FormList"));
    REQUIRE(list != nullptr);
    QTreeWidgetItem* srec = nullptr;
    for (int i = 0; i < list->topLevelItemCount(); ++i) {
      if (list->topLevelItem(i)->data(0, Qt::UserRole).toString() == QStringLiteral("srec")) srec = list->topLevelItem(i);
    }
    REQUIRE(srec != nullptr);
    list->setCurrentItem(srec);  // as a click on its row does
    CHECK(dialog.format() == QStringLiteral("srec"));
    CHECK(dialog.output().endsWith(QStringLiteral("/hello.srec")));  // the file's name follows the format
    CHECK(option_in(&dialog, QStringLiteral("Record size")) != nullptr);
  }
  CHECK(gui.store->get(ui::keys::export_last_format) == "srec");
  ui::ExportDialog again(*gui.store, doc, {}, gui.window.get());
  CHECK(again.format() == QStringLiteral("srec"));

  // Nowhere to write: Export waits, and the footer says why.
  again.set_output(QString());
  CHECK_FALSE(again.accept_button()->isEnabled());
  CHECK_FALSE(again.check().isEmpty());
  again.set_output(text_of(d.path() / "a.srec"));
  CHECK(again.accept_button()->isEnabled());
  CHECK(again.check().isEmpty());

  // Somewhere it can't write, said under the field as it's typed: Enter leaves the dialog open.
  const std::filesystem::path missing = d.path() / "missing" / "a.srec";
  again.set_output(text_of(missing));
  QString said;
  bool stayed = false;
  const auto met = answer_modals({[&](QWidget* w) {
    QTest::keyClick(w, Qt::Key_Return);
    stayed = w->isVisible();
    if (const auto* output = w->findChild<QLineEdit*>(QStringLiteral("ExportOutput"))) said = ui::field_problem(output);
    press(Qt::Key_Escape)(w);
  }});
  CHECK(again.exec() == QDialog::Rejected);
  CHECK_MESSAGE(stayed, seen(*met));
  CHECK(said == QStringLiteral("There's no such folder"));
  CHECK_FALSE(std::filesystem::exists(missing));
  CHECK(met->stuck == 0);
}
