// The dialogs over a program: what they say, show and refuse.

#include <doctest/doctest.h>

#include <QAbstractSpinBox>
#include <QAction>
#include <QComboBox>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QLabel>
#include <QHeaderView>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QTreeView>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>

#include <cstdlib>
#include <filesystem>
#include <functional>
#include <memory>
#include <set>
#include <string>

#include "geryon/changeset/changeset.hh"
#include "geryon/compat/compat.hh"
#include "geryon/cparse/parser_profiles.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/class_recovery.hh"
#include "geryon/ui/classes_panel.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/function_dialog.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/parse_c_dialog.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/symbol_tree_panel.hh"
#include "ghidra_fixture.hh"
#include "ui_support.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

bool wait_for(const std::function<bool()>& done, int ms = 60000) {
  QElapsedTimer t;
  t.start();
  while (!done() && t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
  return done();
}

/// The window with a copy of a program of the corpus open in it, a small C program unless told
/// otherwise; `ready` is false where there's no corpus or no Ghidra, and the test has nothing to do.
struct Hello {
  TempDir dir;
  Gui gui;
  bool ready = false;
  std::shared_ptr<ui::ProgramDocument> document;

  explicit Hello(const std::string& stem = "programs-x86_64-linux-gnu-96217183", const std::string& path = "/programs-x86_64-linux-gnu-96217183/O2g/hello") {
    const char* env = std::getenv("GERYON_CORPUS_DIR");
    const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
    const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
    if (!std::filesystem::exists(projects / (stem + ".gpr")) || !real_ghidra()) return;
    std::filesystem::copy(projects / (stem + ".gpr"), dir.path() / (stem + ".gpr"));
    std::filesystem::copy(projects / (stem + ".rep"), dir.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
    window().resize(1500, 900);
    window().show();
    REQUIRE(window().open_project(dir.path() / (stem + ".gpr")));
    const QString program = QString::fromStdString(path);
    window().open_program(program);
    REQUIRE(wait_for([&] { return window().has_program(program); }));
    REQUIRE(wait_for([&] { return window().editor().tabs()[0]->view() != nullptr; }));
    document = window().editor().tabs()[0]->document();
    ready = true;
  }

  [[nodiscard]] ui::MainWindow& window() { return *gui.window; }
  [[nodiscard]] const program::SymbolTable& symbols() const { return document->listing().symbols(); }
  [[nodiscard]] const program::Symbol* named(const std::string& path) const {
    for (const program::Symbol& s : symbols().all()) {
      if (symbols().path(s) == path) return &s;
    }
    return nullptr;
  }
  void apply(const std::string& lines) {
    auto changes = changeset::from_json(lines);
    REQUIRE(changes);
    auto done = document->apply_changeset(*changes);
    REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
  }
  void run(const char* id) {
    QAction* a = window().commands().action(QString::fromLatin1(id));
    REQUIRE(a != nullptr);
    a->trigger();
    QCoreApplication::processEvents();
  }
};

}  // namespace

TEST_CASE("a namespace deleted in the Symbol Tree takes its functions, says so, and Undo brings them back" * doctest::timeout(300)) {
  Hello hello;
  if (!hello.ready) return;
  const program::Symbol* main = hello.named("main");
  REQUIRE(main != nullptr);
  const program::Address entry = main->address;
  hello.apply(R"({"op": "create_namespace", "name": "zoo", "parent": ""}
{"op": "create_label", "address": ")" + entry.str() + R"(", "name": "main_too", "namespace": "zoo"}
{"op": "move", "address": ")" + entry.str() + R"(", "name": "main", "namespace": "zoo"})");
  hello.window().editor().tabs()[0]->view()->go_to(entry);
  // The panels that read the function after every edit are up.
  hello.run("view.panel.call_trees");
  hello.run("view.panel.symbol_tree");
  ui::SymbolTreePanel* tree = hello.window().program_panels().symbol_tree();
  REQUIRE(wait_for([&] { return tree->select_symbol(hello.named("zoo")->id); }));
  tree->view()->setFocus();
  QCoreApplication::processEvents();
  hello.run("symbol_tree.delete");
  CHECK(hello.named("zoo") == nullptr);
  CHECK(hello.named("zoo::main") == nullptr);
  CHECK(hello.document->listing().function_at(entry) == nullptr);
  CHECK(said(hello.window()) == "Deleted zoo with 1 function and 1 other symbol in it");
  REQUIRE(press_toast(&hello.window(), QStringLiteral("Undo")));
  REQUIRE(hello.named("zoo::main") != nullptr);
  const program::Function* back = hello.document->listing().function_at(entry);
  REQUIRE(back != nullptr);
  CHECK(back->symbol == hello.named("zoo::main"));
  // What's drawn from it since.
  for (int i = 0; i < 20; ++i) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
}

TEST_CASE("Analysis options: each says what it does over the whole width, and their fields begin at one edge" * doctest::timeout(300)) {
  Hello hello;
  if (!hello.ready) return;
  REQUIRE(wait_for([&] { return hello.window().commands().action(QStringLiteral("analysis.auto"))->isEnabled(); }));
  int options = 0;
  int narrow = 0;
  int low = 0;  // explanations whose place is lower than their lines
  int cut = 0;
  int uneven = 0;  // analyzers whose fields begin at more places than one
  std::set<int> widths;
  bool emptied = false;
  const auto look = [&](QWidget* dialog) {
    auto* list = dialog->findChild<QTreeWidget*>(QStringLiteral("FormList"));
    if (list == nullptr) return;
    for (QTreeWidgetItemIterator it(list); *it != nullptr; ++it) {
      if ((*it)->childCount() > 0) continue;
      list->setCurrentItem(*it);
      QCoreApplication::sendPostedEvents();
      QCoreApplication::processEvents();
      std::set<int> edges;
      for (QWidget* row : dialog->findChildren<QWidget*>(QStringLiteral("OptionRow"))) {
        if (!row->isVisible()) continue;
        ++options;
        if (const auto* about = row->findChild<QLabel*>(QStringLiteral("OptionDescription")); about != nullptr) {
          if (about->width() < row->width()) ++narrow;
          if (about->height() < about->fontMetrics().size(0, about->text()).height()) ++low;
          if (!about->toolTip().isEmpty()) ++cut;
        }
        for (const QWidget* field : row->findChildren<QWidget*>(Qt::FindDirectChildrenOnly)) {
          if (qobject_cast<const QLineEdit*>(field) == nullptr && qobject_cast<const QComboBox*>(field) == nullptr && qobject_cast<const QAbstractSpinBox*>(field) == nullptr) continue;
          widths.insert(field->width());
          edges.insert(field->mapTo(dialog, QPoint()).x());
        }
      }
      if (edges.size() > 1) ++uneven;
    }
    // Nothing the filter finds: nothing beside the list either.
    if (auto* filter = dialog->findChild<QLineEdit*>()) {
      filter->setText(QStringLiteral("no analyzer has this"));
      QCoreApplication::processEvents();
      emptied = dialog->findChild<QLabel*>(QStringLiteral("AnalyzerTitle")) == nullptr;
    }
  };
  // Every analyzer in turn takes a while: answer_modals() would close the dialog in the middle.
  bool canceled = false;
  QTimer opened;
  opened.setInterval(20);
  QObject::connect(&opened, &QTimer::timeout, &opened, [&] {
    auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
    if (dialog == nullptr || !dialog->isVisible()) return;
    opened.stop();
    look(dialog);
    click(QStringLiteral("Cancel"))(dialog);
    canceled = !dialog->isVisible();
    if (!canceled) dialog->reject();
  });
  opened.start();
  hello.run("analysis.auto");
  CHECK(canceled);
  CHECK(options > 30);
  CHECK(narrow == 0);
  CHECK_MESSAGE(low == 0, low, " of ", options, " lower than their lines");
  CHECK_MESSAGE(cut * 6 < options, cut, " of ", options, " cut");
  CHECK_MESSAGE(widths.size() == 1, widths.size(), " widths");
  CHECK(uneven == 0);
  CHECK(emptied);
}

TEST_CASE("Values analysis replaced: what was and what became are both in sight, and one is put back with the list still there" * doctest::timeout(300)) {
  Hello hello;
  if (!hello.ready) return;
  const program::Symbol* main = hello.named("main");
  REQUIRE(main != nullptr);
  const program::Address entry = main->address;
  const program::Address other{entry.space, entry.offset + 1};
  hello.document->keep_overwritten({edit::Overwritten{"name", entry, entry.str(), "as_it_was", "main", 1, "DWARF", "imported"},
                                    edit::Overwritten{"name", other, other.str(), "stays_so", "not_taken", 1, "DWARF", "kept"},
                                    edit::Overwritten{"name", other, other.str(), "long_gone", "nothing_has_this", 1, "DWARF", "human"}});
  bool seen = false;
  bool off = false;
  bool off_for_kept = false;
  bool on = false;
  bool open = false;
  QString put_back;
  QString missed;
  const auto met = answer_modals({[&](QWidget* dialog) {
    auto* form = qobject_cast<ui::FormDialog*>(dialog);
    auto* table = dialog->findChild<QTreeWidget*>(QStringLiteral("FormTable"));
    if (form == nullptr || table == nullptr) return;
    QCoreApplication::processEvents();
    const auto row = [table](const QString& was) {
      const QList<QTreeWidgetItem*> found = table->findItems(was, Qt::MatchExactly, 2);
      return found.isEmpty() ? nullptr : found.front();
    };
    if (row(QStringLiteral("as_it_was")) == nullptr || row(QStringLiteral("stays_so")) == nullptr || row(QStringLiteral("long_gone")) == nullptr) return;
    seen = table->columnViewportPosition(2) > 0 && table->columnViewportPosition(3) + table->columnWidth(3) <= table->viewport()->width() &&
           table->columnWidth(2) >= table->fontMetrics().averageCharWidth() * 12 && table->columnWidth(3) >= table->fontMetrics().averageCharWidth() * 12;
    off = !form->accept_button()->isEnabled();
    table->setCurrentItem(row(QStringLiteral("stays_so")));
    off_for_kept = !form->accept_button()->isEnabled();
    // Its name isn't there anymore: nothing is put back, and the row doesn't say so.
    table->setCurrentItem(row(QStringLiteral("long_gone")));
    form->accept_button()->click();
    missed = row(QStringLiteral("long_gone"))->text(5);
    table->setCurrentItem(row(QStringLiteral("as_it_was")));
    on = form->accept_button()->isEnabled();
    form->accept_button()->click();
    open = form->isVisible();
    put_back = row(QStringLiteral("as_it_was"))->text(5);
    form->cancel_button()->click();
  }});
  hello.run("analysis.overwritten");
  CHECK(met->stuck == 0);
  CHECK(seen);
  CHECK(off);
  CHECK(off_for_kept);
  CHECK(missed == QStringLiteral("Replaced yours"));
  CHECK(on);
  CHECK(open);
  CHECK(put_back == QStringLiteral("Put back"));
  CHECK(hello.named("as_it_was") != nullptr);
  CHECK(hello.named("main") == nullptr);
}

TEST_CASE("Export Program: the formats' rows are one height, as tall as their names" * doctest::timeout(300)) {
  Hello hello;
  if (!hello.ready) return;
  int rows = 0;
  int low = 0;
  std::set<int> heights;
  const auto met = answer_modals({[&](QWidget* dialog) {
    QCoreApplication::processEvents();
    for (const QWidget* row : dialog->findChildren<QWidget*>(QStringLiteral("ExportFormatRow"))) {
      if (!row->isVisible()) continue;
      ++rows;
      heights.insert(row->height());
      const auto* name = row->findChild<QLabel*>(QStringLiteral("ExportFormatRowName"));
      if (name == nullptr || name->height() < name->fontMetrics().height()) ++low;
    }
    click(QStringLiteral("Cancel"))(dialog);
  }});
  hello.run("project.export");
  CHECK(met->stuck == 0);
  CHECK(rows > 5);
  CHECK(low == 0);
  CHECK(heights.size() == 1);
}

TEST_CASE("Edit Function keeps what it refused where it was typed, and waits until it's right" * doctest::timeout(300)) {
  Hello hello;
  if (!hello.ready) return;
  const program::Function* two = nullptr;  // one of two parameters
  for (const program::Function& f : hello.document->listing().functions().all()) {
    if (two == nullptr && !f.external && hello.document->listing().containing(f.entry) && f.params.size() == 2) two = &f;
  }
  REQUIRE(two != nullptr);
  hello.window().editor().tabs()[0]->view()->go_to(two->entry);
  hello.run("edit.function");
  const QPointer<ui::FunctionDialog> dialog = hello.window().findChild<ui::FunctionDialog*>();
  REQUIRE(dialog != nullptr);
  dialog->show_page(ui::FunctionDialog::Page::Variables);
  QCoreApplication::processEvents();
  auto* params = dialog->findChild<QTableWidget*>(QStringLiteral("FunctionParameters"));
  REQUIRE(params != nullptr);
  REQUIRE(params->rowCount() >= 3);
  const QString why = QStringLiteral("“bogus” isn't a type this program knows");
  const QString was = params->item(1, 1)->text();
  CHECK(dialog->accept_button()->isEnabled());
  params->item(1, 1)->setText(QStringLiteral("bogus"));
  CHECK(dialog->check() == why);
  CHECK(params->item(1, 1)->toolTip() == why);
  CHECK_FALSE(dialog->accept_button()->isEnabled());
  // Another edit doesn't take it away, nor does taking out another row.
  params->item(1, 0)->setText(QStringLiteral("count_here"));
  CHECK(dialog->check() == why);
  CHECK(params->item(1, 1)->text() == QStringLiteral("bogus"));
  params->setCurrentCell(2, 0);
  for (QPushButton* b : dialog->findChildren<QPushButton*>()) {
    if (b->text() == QStringLiteral("Remove") && b->isVisible() && b->isEnabled()) {
      b->click();
      break;
    }
  }
  REQUIRE(params->rowCount() == 2);
  CHECK(params->item(1, 1)->text() == QStringLiteral("bogus"));
  CHECK(dialog->check() == why);
  CHECK_FALSE(dialog->accept_button()->isEnabled());
  params->item(1, 1)->setText(was);
  CHECK(dialog->check().isEmpty());
  CHECK(params->item(1, 1)->toolTip().isEmpty());
  CHECK(dialog->accept_button()->isEnabled());
  // The signature and the name say theirs under their fields, in the same words.
  dialog->show_page(ui::FunctionDialog::Page::Signature);
  const auto* signature = dialog->findChild<QLineEdit*>(QStringLiteral("FunctionSignature"));
  REQUIRE(signature != nullptr);
  const QString right = dialog->signature();
  dialog->set_signature(QStringLiteral("int changed(bogus x)"));
  CHECK(ui::field_problem(signature) == why);
  CHECK(signature->text() == QStringLiteral("int changed(bogus x)"));
  CHECK_FALSE(dialog->accept_button()->isEnabled());
  dialog->show_page(ui::FunctionDialog::Page::Variables);
  CHECK(dialog->check() == why);  // from another page the footer says it
  dialog->show_page(ui::FunctionDialog::Page::Signature);
  dialog->set_signature(right);
  CHECK(ui::field_problem(signature).isEmpty());
  CHECK(dialog->accept_button()->isEnabled());
  dialog->close();
}

TEST_CASE("Parse C Source says beside its button which paths aren't there, and waits for a source file" * doctest::timeout(120)) {
  const TempDir config;
  const ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  Gui gui;
  const TempDir d;
  for (const char* folder : {"shipped", "mine", "out"}) std::filesystem::create_directories(d.path() / folder);
  cparse::ParserProfile gone;
  gone.files = {"a.h", "b.h"};
  gone.include_paths = {(d.path() / "headers").string()};
  REQUIRE(cparse::save_profile(d.path() / "mine/gone.prf", gone));
  REQUIRE(cparse::save_profile(d.path() / "mine/none.prf", cparse::ParserProfile{}));
  ui::ParseCDialog::Context context;
  context.store = gui.store.get();
  context.shipped_dir = d.path() / "shipped";
  context.user_dir = d.path() / "mine";
  context.profile = &compat::newest_profile();
  context.output_dir = d.path() / "out";
  ui::ParseCDialog dialog(context);
  dialog.show();
  dialog.set_target(ui::ParseCDialog::Target::File, QString::fromStdString((d.path() / "types.gdt").string()));
  REQUIRE(dialog.select("gone", cparse::ProfileOrigin::User));
  CHECK(dialog.accept_button()->isEnabled());
  CHECK(dialog.accept_button()->text() == QStringLiteral("Parse anyway"));
  CHECK(dialog.check() == QStringLiteral("3 of its paths aren't on this machine"));
  const auto* act = dialog.findChild<QPushButton*>(QStringLiteral("FormCheckAct"));
  REQUIRE(act != nullptr);
  CHECK(act->isVisible());
  CHECK(act->text() == QStringLiteral("Set path maps…"));
  // Four buttons leave the words little room beside them: they never stand in a column of short lines.
  for (int i = 0; i < 5; ++i) QCoreApplication::processEvents();
  const auto* words = dialog.findChild<QLabel*>(QStringLiteral("FormCheckText"));
  REQUIRE(words != nullptr);
  CHECK_MESSAGE(words->height() < 3 * words->fontMetrics().height(), words->height());
  CHECK(words->width() > words->fontMetrics().horizontalAdvance(words->text()) / 2);
  REQUIRE(dialog.select("none", cparse::ProfileOrigin::User));
  CHECK_FALSE(dialog.accept_button()->isEnabled());
  CHECK(dialog.check() == QStringLiteral("Add a source file to parse"));
  CHECK_FALSE(act->isVisible());
  // Its lists are as high as what's in them.
  for (const char* name : {"ParseFiles", "ParseIncludes"}) {
    const auto* list = dialog.findChild<QTreeWidget*>(QString::fromLatin1(name));
    REQUIRE(list != nullptr);
    CHECK_MESSAGE(list->height() < 4 * list->fontMetrics().height() + 20, name, " ", list->height());
  }
}

TEST_CASE("Recover Classes opens its review: the strip fits the panel, and the changes have its height" * doctest::timeout(900)) {
  Hello pe("pe-pdb-i686-pc-windows-msvc-2b71532f", "/O2g/pe_pdb_cpp.exe");
  if (!pe.ready) return;
  ui::ClassesPanel* classes = pe.window().program_panels().classes();
  ui::ClassRecovery* recovery = pe.window().program_panels().class_recovery();
  REQUIRE_FALSE(classes->isVisible());
  const ui::CommandRegistry& commands = pe.window().commands();
  CHECK_FALSE(commands.missing(commands.action(QStringLiteral("classes.recover_hierarchy")), nullptr).isEmpty());  // no class is chosen
  REQUIRE(recovery->recover(0, false) == QString());
  REQUIRE(wait_for([&] { return classes->reviewing() || recovery->reviewing(pe.document.get()); }, 600000));
  CHECK(wait_for([&] { return classes->isVisible(); }, 5000));
  CHECK(said(pe.window()).endsWith(QStringLiteral(" classes recovered, waiting for review")));
  CHECK(press_toast(&pe.window(), QStringLiteral("Review")));
  QCoreApplication::processEvents();
  auto* strip = classes->findChild<QWidget*>(QStringLiteral("classesReviewBanner"));
  REQUIRE(strip != nullptr);
  CHECK(classes->banner_text().contains(QStringLiteral(" classes recovered · ")));
  int buttons = 0;
  for (const QPushButton* b : strip->findChildren<QPushButton*>()) {
    ++buttons;
    CHECK_MESSAGE(classes->rect().contains(QRect(b->mapTo(classes, QPoint()), b->size())), b->text().toStdString());
    CHECK_MESSAGE(b->width() >= b->sizeHint().width(), b->text().toStdString());
  }
  CHECK(buttons == 3);
  CHECK(strip->height() < classes->height() / 4);
  const QTreeWidget* changes = nullptr;
  for (const QTreeWidget* t : classes->findChildren<QTreeWidget*>()) {
    if (t->isVisible()) changes = t;
  }
  REQUIRE(changes != nullptr);
  CHECK(changes->height() > classes->height() / 2);
  CHECK(changes->columnWidth(0) > 2 * changes->columnWidth(1));
  // To the classes and back.
  click(QStringLiteral("Show classes"))(strip);
  CHECK(classes->view()->isVisible());
  CHECK_FALSE(changes->isVisible());
  click(QStringLiteral("Show changes"))(strip);
  CHECK_FALSE(classes->view()->isVisible());
  CHECK(recovery->discard() == QString());
  CHECK_FALSE(strip->isVisible());
  CHECK(classes->view()->isVisible());
}

TEST_CASE("An option's list has the room its title leaves, and a field is one width whatever is in it") {
  Gui gui;
  QWidget page;
  auto* list = new QComboBox;
  list->setSizeAdjustPolicy(QComboBox::AdjustToContents);
  list->addItem(QStringLiteral("x86:LE:64:default · Visual Studio · recommended"));
  QWidget* choice = ui::option_row(QStringLiteral("Language"), QStringLiteral("The processor and compiler it's read as"), list, &page);
  auto* field = new QLineEdit(QStringLiteral("a value that's much longer than the field it's shown in, by far"));
  QWidget* typed = ui::option_row(QStringLiteral("Model file"), QStringLiteral("Where it is"), field, &page);
  const int wanted = list->sizeHint().width();
  const auto size_to = [&](int wide) {
    for (QWidget* row : {choice, typed}) row->resize(wide, row->sizeHint().height());
    page.resize(wide, 200);
    page.show();
    for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
  };
  const auto* title = choice->findChild<QLabel*>(QStringLiteral("OptionTitle"));
  REQUIRE(title != nullptr);
  const int name = title->fontMetrics().horizontalAdvance(title->text());
  size_to(wanted + name + 40);
  CHECK(list->width() >= wanted);
  const int one = field->width();
  // Too narrow for both: the title stays whole.
  size_to(wanted);
  CHECK(list->width() < wanted);
  CHECK(title->width() >= name);
  CHECK(field->width() == one);
}
