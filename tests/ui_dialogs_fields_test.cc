// Fields and cards: what's chosen is kept, the wheel is the page's, a filter's Enter and Escape are
// the filter's, and a dialog that said what was wrong goes on once it's put right.
#include <doctest/doctest.h>

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalSpy>
#include <QSpinBox>
#include <QTableWidget>
#include <QTest>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#include "export_dialog.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/archive_registry.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/function_dialog.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::answer_modals;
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

/// Turns the wheel over `on`; whether `on` took it (an event sent like this isn't passed on to
/// what it's in, as a real one that's not taken is).
bool wheel(QWidget* on) {
  const QPointF at = on->rect().center();
  QWheelEvent turned(at, on->mapToGlobal(at), {}, QPoint(0, -120), Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
  QApplication::sendEvent(on, &turned);
  return turned.isAccepted();
}

}  // namespace

TEST_CASE("A path chosen is kept as one typed is: the field says it was edited") {
  TempDir d;
  std::ofstream(d.path() / "chosen.txt") << "something";
  QWidget page;
  auto* field = new QLineEdit(&page);
  QWidget* control = ui::path_control(field, ui::PathKind::Open);
  page.show();
  QSignalSpy edited(field, &QLineEdit::editingFinished);
  const QString chosen = QString::fromStdString((d.path() / "chosen.txt").string());
  const auto met = answer_modals({[&](QWidget* w) {
    auto* files = qobject_cast<QFileDialog*>(w);
    CHECK(files != nullptr);
    if (files == nullptr) return;
    auto* name = files->findChild<QLineEdit*>(QStringLiteral("fileNameEdit"));
    CHECK(name != nullptr);
    if (name == nullptr) return;
    name->setText(chosen);  // typed: with the keyboard there, a file picked by code isn't taken up
    static_cast<QDialog*>(files)->accept();
  }});
  control->findChild<QPushButton*>(QStringLiteral("PathChoose"))->click();
  CHECK(met->stuck == 0);
  CAPTURE(field->text().toStdString());
  CHECK(field->text() == chosen);
  CHECK(edited.size() == 1);
}

TEST_CASE("The wheel scrolls the page past a number or a choice, and turns it only while it has the keyboard") {
  QScrollArea area;
  auto* page = new QWidget;
  auto* column = new QVBoxLayout(page);
  auto* number = new QSpinBox(page);
  number->setRange(0, 100);
  number->setValue(50);
  auto* choice = new QComboBox(page);
  choice->addItems({QStringLiteral("one"), QStringLiteral("two"), QStringLiteral("three")});
  auto* other = new QLineEdit(page);
  for (QWidget* w : std::initializer_list<QWidget*>{number, choice, other}) column->addWidget(w);
  page->setMinimumHeight(2000);
  area.setWidget(page);
  area.resize(300, 200);
  ui::guard_wheels(page);
  area.show();
  area.activateWindow();
  REQUIRE(QTest::qWaitForWindowExposed(&area));
  other->setFocus();
  CHECK_FALSE(wheel(number));  // the page's
  CHECK(number->value() == 50);
  CHECK_FALSE(wheel(choice));
  CHECK(choice->currentIndex() == 0);
  number->setFocus();
  REQUIRE(wait_until([&] { return number->hasFocus(); }, 2000));
  CHECK(wheel(number));
  CHECK(number->value() != 50);
}

TEST_CASE("A form's filter: Enter goes to the rows, not on with the form; Escape clears it; nothing left says so") {
  QWidget form;
  auto* column = new QVBoxLayout(&form);
  auto* list = new QTreeWidget(&form);
  for (const char* row : {"Strings", "References", "Switches"}) new QTreeWidgetItem(list, {QString::fromLatin1(row)});
  QLineEdit* filter = ui::form_filter(&form, QStringLiteral("Filter"), list);
  column->addWidget(filter);
  column->addWidget(list);
  form.show();
  form.activateWindow();
  REQUIRE(QTest::qWaitForWindowExposed(&form));
  filter->setFocus();
  QTest::keyClicks(filter, QStringLiteral("swi"));
  QTest::keyClick(filter, Qt::Key_Return);
  CHECK(list->hasFocus());
  REQUIRE(list->currentItem() != nullptr);
  CHECK(list->currentItem()->text(0) == QStringLiteral("Switches"));
  filter->setFocus();
  filter->setText(QStringLiteral("nothing like it"));
  auto* none = list->findChild<ui::EmptyState*>(QStringLiteral("FormFilterNone"));
  REQUIRE(none != nullptr);
  CHECK(none->isVisible());
  QTest::keyClick(filter, Qt::Key_Escape);
  CHECK(filter->text().isEmpty());
  CHECK(form.isVisible());
  CHECK_FALSE(none->isVisible());
  // With nothing typed, Enter is the form's.
  filter->setFocus();
  QTest::keyClick(filter, Qt::Key_Return);
  CHECK(filter->hasFocus());
}

TEST_CASE("A click in the shadow round a card isn't an answer to it") {
  Gui gui;
  gui.window->show();
  bool stayed = false;
  ui::Prompt asked;
  asked.title = QStringLiteral("Name it?");
  asked.value = QStringLiteral("kept");
  asked.accept = QStringLiteral("Save");
  const auto met = answer_modals({[&](QWidget* w) {
    QTest::mouseClick(w, Qt::LeftButton, Qt::NoModifier, QPoint(2, 2));
    stayed = w->isVisible();
    QTest::keyClick(w, Qt::Key_Return);
  }});
  const std::optional<QString> typed = ui::prompt(gui.window.get(), asked);
  CHECK(stayed);
  REQUIRE(typed);
  CHECK(*typed == QStringLiteral("kept"));
  CHECK(met->stuck == 0);
}

TEST_CASE("A question keeps its size as what's typed is judged; one of several lines is taken with Ctrl+Enter") {
  Gui gui;
  gui.window->show();
  ui::Prompt asked;
  asked.title = QStringLiteral("Name it?");
  asked.value = QStringLiteral("good");
  asked.accept = QStringLiteral("Save");
  asked.check = [](const QString& v) { return v == QStringLiteral("bad") ? QStringLiteral("Not that one") : QString(); };
  int before = 0, after = 0;
  auto met = answer_modals({[&](QWidget* w) {
    auto* field = w->findChild<QLineEdit*>(QStringLiteral("PromptField"));
    if (field == nullptr) return;
    before = w->sizeHint().height();
    field->setText(QStringLiteral("bad"));
    after = w->sizeHint().height();
    QTest::keyClick(w, Qt::Key_Escape);
  }});
  CHECK_FALSE(ui::prompt(gui.window.get(), asked));
  CHECK(before > 0);
  CHECK(after == before);
  ui::Prompt lines;
  lines.title = QStringLiteral("What about it?");
  lines.multiline = true;
  lines.accept = QStringLiteral("Keep");
  met = answer_modals({[&](QWidget* w) {
    auto* field = w->findChild<QPlainTextEdit*>(QStringLiteral("PromptField"));
    if (field == nullptr) return;
    QTest::keyClicks(field, QStringLiteral("one"));
    QTest::keyClick(field, Qt::Key_Return);
    QTest::keyClicks(field, QStringLiteral("two"));
    QTest::keyClick(field, Qt::Key_Return, Qt::ControlModifier);
  }});
  const std::optional<QString> typed = ui::prompt(gui.window.get(), lines);
  REQUIRE(typed);
  CHECK(*typed == QStringLiteral("one\ntwo"));
  CHECK(met->stuck == 0);
}

TEST_CASE("Export says what it would replace, and offers a file that isn't there, in the folder last exported to" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const std::filesystem::path folder = d.path() / "out";
  std::filesystem::create_directory(folder);
  std::ofstream(folder / "hello.srec") << "something";
  REQUIRE(gui.store->set(ui::keys::export_last_folder.name, folder.string(), settings::Scope::User));
  REQUIRE(gui.store->set(ui::keys::export_last_format.name, std::string("srec"), settings::Scope::User));
  ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
  CHECK(dialog.output() == QString::fromStdString((folder / "hello 2.srec").string()));
  CHECK(dialog.accept_button()->text() == QStringLiteral("Export"));
  CHECK(dialog.check().isEmpty());
  dialog.set_output(QString::fromStdString((folder / "hello.srec").string()));
  CHECK(dialog.accept_button()->isEnabled());
  CHECK(dialog.accept_button()->text() == QStringLiteral("Replace"));
  CHECK(dialog.check().contains(QStringLiteral("hello.srec is there already")));
}

TEST_CASE("Edit Function goes on once what was wrong is put right, wherever that was" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const listing::ListingModel& model = gui.window->current_view()->model();
  const program::Address entry = *model.find("corpus_main");
  gui.window->current_view()->go_to(entry);
  gui.window->commands().action(QStringLiteral("edit.function"))->trigger();
  auto* dialog = gui.window->findChild<ui::FunctionDialog*>();
  REQUIRE(dialog != nullptr);
  dialog->show_page(ui::FunctionDialog::Page::Variables);
  auto* params = dialog->findChild<QTableWidget*>(QStringLiteral("FunctionParameters"));
  REQUIRE(params != nullptr);
  REQUIRE(params->rowCount() >= 2);
  const QString type = params->item(1, 1)->text();
  params->item(1, 1)->setText(QStringLiteral("nosuchtype"));
  CHECK_FALSE(dialog->apply());
  // Another edit doesn't put it right: what was refused still says so.
  params->item(1, 0)->setText(QStringLiteral("count_here"));
  CHECK_FALSE(dialog->apply());
  params->item(1, 1)->setText(type);
  CHECK(dialog->apply());
  CHECK(model.function_at(entry)->params.at(0).name == "count_here");
  dialog->close();
}

TEST_CASE("Edit Function is one of the app's dialogs: beside the window, its buttons for what's chosen, what's wrong said on it until it's edited" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const listing::ListingModel& model = gui.window->current_view()->model();
  const program::Function* two = nullptr;  // one of two parameters
  for (const program::Function& f : model.functions().all()) {
    if (two == nullptr && !f.external && model.containing(f.entry) && f.params.size() == 2) two = &f;
  }
  REQUIRE(two != nullptr);
  const QString name = QString::fromStdString(two->symbol->stored_name);
  gui.window->current_view()->go_to(two->entry);
  gui.window->commands().action(QStringLiteral("edit.function"))->trigger();
  QPointer<ui::FunctionDialog> dialog = gui.window->findChild<ui::FunctionDialog*>();
  REQUIRE(dialog != nullptr);
  REQUIRE(qobject_cast<ui::FormDialog*>(dialog.data()) != nullptr);
  CHECK_FALSE(dialog->isModal());
  CHECK(dialog->windowTitle() == QStringLiteral("Edit function ") + name);
  CHECK(dialog->accept_button()->text() == QStringLiteral("Apply changes"));
  dialog->show_page(ui::FunctionDialog::Page::Variables);
  QCoreApplication::processEvents();
  auto* params = dialog->findChild<QTableWidget*>(QStringLiteral("FunctionParameters"));
  REQUIRE(params != nullptr);
  REQUIRE(params->rowCount() >= 3);  // the return, and two
  const auto button = [&](const char* text) {
    // The parameters' come before the locals'.
    for (auto* b : dialog->findChildren<QPushButton*>()) {
      if (b->text() == QLatin1String(text)) return b;
    }
    return static_cast<QPushButton*>(nullptr);
  };
  CHECK_FALSE(button("Remove")->isEnabled());  // nothing chosen
  params->setCurrentCell(0, 0);
  CHECK_FALSE(button("Remove")->isEnabled());  // the return's always there
  CHECK_FALSE(button("Down")->isEnabled());
  params->setCurrentCell(1, 0);
  CHECK(button("Remove")->isEnabled());
  CHECK_FALSE(button("Up")->isEnabled());
  CHECK(button("Down")->isEnabled());
  // Refused, it says so and waits until what's wrong is put right.
  const QString type = params->item(1, 1)->text();
  params->item(1, 1)->setText(QStringLiteral("nosuchtype"));
  dialog->accept_button()->click();
  REQUIRE(dialog != nullptr);
  CHECK(dialog->isVisible());
  CHECK_FALSE(dialog->check().isEmpty());
  CHECK_FALSE(dialog->accept_button()->isEnabled());
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) dialog->grab().save(QString::fromLocal8Bit(shots) + QStringLiteral("/edit-function.png"));
  params->item(1, 1)->setText(type);
  CHECK(dialog->check().isEmpty());
  CHECK(dialog->accept_button()->isEnabled());
  dialog->show_page(ui::FunctionDialog::Page::Signature);
  QCoreApplication::processEvents();
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) dialog->grab().save(QString::fromLocal8Bit(shots) + QStringLiteral("/edit-function-signature.png"));
  dialog->accept_button()->click();
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  CHECK(dialog == nullptr);  // gone once it's closed
}

TEST_CASE("A packed program's import is told as any other's: a toast with its summary, or that the project has it" * doctest::timeout(300)) {
  const auto& ghidra = test::real_ghidra();
  if (!ghidra || ghidra->profile == nullptr) return;
  Gui gui;
  REQUIRE(gui.store->set(ghidra_env::keys::install_dir.name, ghidra->root.string(), settings::Scope::User));
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const std::filesystem::path packed = d.path() / "carried.gzf";
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    dialog.set_format(QStringLiteral("gzf"));
    dialog.set_output(QString::fromStdString(packed.string()));
    dialog.accept_button()->click();
  }
  REQUIRE(wait_until([&] { return std::filesystem::exists(packed); }, 60000));
  gui.window->import_files("/", {QString::fromStdString(packed.string())});
  CHECK(test::said(*gui.window).startsWith(QStringLiteral("Imported ")));
  const ui::Toast* toast = test::toast_in(gui.window.get());
  REQUIRE(toast != nullptr);
  REQUIRE(toast->action_button() != nullptr);
  CHECK(toast->action_button()->text() == QStringLiteral("Show summary"));
  REQUIRE(gui.store->set(importer::keys::on_conflict.name, std::string("skip"), settings::Scope::User));
  gui.window->import_files("/", {QString::fromStdString(packed.string())});
  CHECK(test::said(*gui.window) == QStringLiteral("Nothing imported: the project has the file already"));
}

TEST_CASE("Closing several archives with changes saves those ticked and lets the rest go") {
  Gui gui;
  TempDir d;
  ui::ArchiveRegistry& archives = gui.window->workspace().archives();
  const auto changed = [&](const char* name) {
    auto made = archives.create({false, (d.path() / name).string()}, std::nullopt);
    REQUIRE(made);
    auto changes = changeset::from_json(R"({"changeset": 1, "label": "A type", "items": [{"op": "type_define", "kind": "struct", "path": "/made", "members": [{"type": "int"}]}]})");
    REQUIRE(changes);
    REQUIRE((*made)->apply(*changes));
    REQUIRE((*made)->unsaved());
    return *made;
  };
  const ui::ArchiveDocument* kept = changed("kept.gdt");
  const ui::ArchiveDocument* let_go = changed("let_go.gdt");
  QStringList words;
  const auto met = answer_modals({[&](QWidget* card) {
    const auto accept = [card] {
      for (auto* b : card->findChildren<QPushButton*>()) {
        if (b->text().startsWith(QStringLiteral("Save"))) return b;
      }
      return static_cast<QPushButton*>(nullptr);
    };
    REQUIRE(accept() != nullptr);
    words << accept()->text();
    for (auto* tick : card->findChildren<QCheckBox*>()) {
      if (tick->text() != let_go->name()) continue;
      tick->setChecked(false);
    }
    words << accept()->text();
    accept()->click();
  }});
  CHECK(archives.confirm_close(gui.window.get()));
  CHECK(met->titles == QStringList{QStringLiteral("Save changes to 2 archives?")});
  CHECK(words == QStringList{QStringLiteral("Save 2 and close"), QStringLiteral("Save 1 and close")});
  CHECK_FALSE(kept->unsaved());
  CHECK(let_go->unsaved());
}
