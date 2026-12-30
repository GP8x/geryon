// The larger dialogs' frame, and the analysis options on it: the title and state line, the
// filter, a switch and an enum option kept by Save options, Reset all undone by Cancel, Enter
// taking the accent button, and a dialog's size kept for the next time.
#include <doctest/doctest.h>

#include <QAction>
#include <QComboBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTest>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QVBoxLayout>

#include <filesystem>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "geryon/analysis/manager.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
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

/// The corpus's hello in a copy of its project, open in the window with its analysis options
/// to be had; null without the corpus.
std::shared_ptr<ui::ProgramDocument> open_hello(Gui& gui, TempDir& d) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr"))) return nullptr;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  // Analyze runs the native analyzers alone: no Ghidra job.
  REQUIRE(gui.store->set(ui::keys::analysis_ghidra_gaps.name, false, settings::Scope::User));
  REQUIRE(gui.window->open_project(d.path() / (stem + ".gpr")));
  const QString program = QString::fromStdString("/" + stem + "/O2g/hello");
  gui.window->open_program(program);
  REQUIRE(wait_until([&] { return gui.window->has_program(program) && gui.window->current_document() != nullptr && gui.window->current_document()->loaded(); }));
  gui.window->show();
  QAction* options = gui.window->commands().action(QStringLiteral("analysis.auto"));
  REQUIRE(wait_until([&] { return options->isEnabled(); }, 60000));
  return gui.window->current_document();
}

/// Opens the analysis options of the program in front and answers them with `answer`, and what it
/// asks in turn with `question`.
std::shared_ptr<test::Met> open_options(Gui& gui, const test::Answer& answer, const test::Answer& question = {}) {
  std::vector<test::Answer> answers{answer};
  if (question) {
    answers.push_back(question);
    // As the question goes, the options may be met once more before `answer` is back: left alone.
    answers.push_back([](QWidget*) {});
  }
  auto met = answer_modals(std::move(answers));
  gui.window->commands().action(QStringLiteral("analysis.auto"))->trigger();
  return met;
}

QTreeWidget* list_of(QWidget* dialog) { return dialog->findChild<QTreeWidget*>(QStringLiteral("FormList")); }

/// The analyzers' rows the list shows, by their words.
QStringList shown_rows(QWidget* dialog) {
  QStringList out;
  QTreeWidget* list = list_of(dialog);
  if (list == nullptr) return out;
  for (QTreeWidgetItemIterator it(list); *it != nullptr; ++it) {
    const QTreeWidgetItem* item = *it;
    if (item->childCount() > 0 || item->isHidden() || (item->parent() != nullptr && item->parent()->isHidden())) continue;
    out << item->text(0);
  }
  return out;
}

/// An analyzer's row in the list.
QTreeWidgetItem* row_of(QWidget* dialog, const QString& analyzer) {
  QTreeWidget* list = list_of(dialog);
  if (list == nullptr) return nullptr;
  for (QTreeWidgetItemIterator it(list); *it != nullptr; ++it) {
    if ((*it)->childCount() == 0 && (*it)->text(0) == analyzer) return *it;
  }
  return nullptr;
}

/// The switch on an analyzer's row.
ui::Switch* switch_of(QWidget* dialog, const QString& analyzer) {
  QTreeWidgetItem* item = row_of(dialog, analyzer);
  QWidget* row = item != nullptr ? list_of(dialog)->itemWidget(item, 0) : nullptr;
  return row != nullptr ? row->findChild<ui::Switch*>() : nullptr;
}

/// The option row titled `title` in the details shown.
QWidget* option_in(QWidget* dialog, const QString& title) {
  for (QWidget* row : dialog->findChildren<QWidget*>(QStringLiteral("OptionRow"))) {
    const auto* name = row->findChild<QLabel*>(QStringLiteral("OptionTitle"));
    if (name != nullptr && name->text() == title && row->isVisible()) return row;
  }
  return nullptr;
}

/// What a run of answers met, for a failure's message.
std::string seen(const test::Met& met) {
  return (met.titles.join(QStringLiteral(" | ")) + QStringLiteral(" (defaults: ") + met.defaults.join(QStringLiteral(", ")) +
          QStringLiteral("; stuck %1, extra %2)").arg(met.stuck).arg(met.extra))
      .toStdString();
}

}  // namespace

TEST_CASE("Analysis options: the title says what's next, the state counts what's on, and only Ghidra's analyzers carry a chip" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  std::set<QString> natives;
  for (const auto& analyzer : analysis::native_analyzers()) natives.insert(QString::fromStdString(analyzer->name()));
  bool answered = false;
  const auto met = open_options(gui, [&](QWidget* w) {
    auto* dialog = qobject_cast<ui::FormDialog*>(w);
    CHECK(dialog != nullptr);
    if (dialog == nullptr) return;
    answered = true;
    CHECK(dialog->windowTitle() == QStringLiteral("Analyze hello"));
    int rows = 0, on = 0;
    ui::Switch* first = nullptr;
    std::set<QString> listed;
    for (QWidget* row : dialog->findChildren<QWidget*>(QStringLiteral("AnalyzerRow"))) {
      ++rows;
      auto* turned = row->findChild<ui::Switch*>();
      if (first == nullptr) first = turned;
      if (turned->isChecked()) ++on;
      const QString name = row->findChild<QLabel*>(QStringLiteral("AnalyzerName"))->text();
      // Each name once: analyzers that share one (Call-Fixup Installer) are one switch, as in Ghidra.
      CHECK_MESSAGE(listed.insert(name).second, name.toStdString());
      const bool chip = row->findChild<ui::Chip*>(QStringLiteral("AnalyzerGhidra")) != nullptr;
      if (natives.contains(name)) CHECK_MESSAGE(!chip, name.toStdString());  // the native ones get nothing
    }
    CHECK(rows > 0);
    // It opens with the first analyzer chosen and its details beside the list.
    QTreeWidget* list = list_of(dialog);
    REQUIRE(list != nullptr);
    REQUIRE(list->currentItem() != nullptr);
    CHECK(list->currentItem() == list->topLevelItem(0)->child(0));
    CHECK(list->currentItem()->isSelected());
    const auto* title = dialog->findChild<QLabel*>(QStringLiteral("AnalyzerTitle"));
    CHECK((title != nullptr && title->isVisible() && list->currentItem()->text(0).startsWith(title->text())));
    CHECK_MESSAGE(dialog->state().startsWith(QStringLiteral("%1 of %2 analyzers on").arg(on).arg(rows)), dialog->state().toStdString());
    // The count follows the switches.
    REQUIRE(first != nullptr);
    const bool was = first->isChecked();
    first->click();
    CHECK(dialog->state().startsWith(QStringLiteral("%1 of %2 analyzers on").arg(was ? on - 1 : on + 1).arg(rows)));
    // Analyze is the accent button; Save options and Cancel are beside it, Defaults on the left.
    CHECK(dialog->accept_button()->text() == QStringLiteral("Analyze"));
    CHECK(dialog->accept_button()->property("primary").toBool());
    click(QStringLiteral("Cancel"))(dialog);
  });
  CHECK_MESSAGE(answered, seen(*met));
  CHECK(met->stuck == 0);
  CHECK(met->defaults == QStringList{QStringLiteral("Analyze")});
  CHECK_FALSE(doc->analyzing());
  CHECK_FALSE(doc->can_undo());  // Cancel kept nothing
}

TEST_CASE("Analysis options: the filter narrows the list to the analyzers named, a group's name to its group" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  bool answered = false;
  const auto met = open_options(gui, [&](QWidget* dialog) {
    auto* filter = dialog->findChild<QLineEdit*>(QStringLiteral("FormFilter"));
    CHECK(filter != nullptr);
    if (filter == nullptr) return;
    answered = true;
    CHECK(filter->placeholderText() == QStringLiteral("Filter analyzers…"));
    const QStringList all = shown_rows(dialog);
    CHECK(all.contains(QStringLiteral("ASCII Strings")));
    // Every word typed, in any order and case.
    filter->setText(QStringLiteral("strings ascii"));
    CHECK(shown_rows(dialog) == QStringList{QStringLiteral("ASCII Strings")});
    // The row chosen follows what's left.
    CHECK(list_of(dialog)->currentItem() == row_of(dialog, QStringLiteral("ASCII Strings")));
    // A group's heading brings its rows.
    filter->setText(QStringLiteral("strings and data"));
    const QStringList group = shown_rows(dialog);
    CHECK(group.contains(QStringLiteral("ASCII Strings")));
    CHECK(group.size() < all.size());
    // Nothing matches: no rows and no headings.
    filter->setText(QStringLiteral("no analyzer is called this"));
    CHECK(shown_rows(dialog).isEmpty());
    for (int i = 0; i < list_of(dialog)->topLevelItemCount(); ++i) CHECK(list_of(dialog)->topLevelItem(i)->isHidden());
    filter->clear();
    CHECK(shown_rows(dialog) == all);
    // The keys and the mouse choose analyzers, never a group's heading.
    QTreeWidget* list = list_of(dialog);
    REQUIRE(list->topLevelItemCount() > 1);
    QTreeWidgetItem* first = list->topLevelItem(0);
    list->setFocus();
    list->setCurrentItem(first->child(0));
    QTest::keyClick(list, Qt::Key_Up);
    CHECK(list->currentItem() == first->child(0));
    list->setCurrentItem(first->child(first->childCount() - 1));
    QTest::keyClick(list, Qt::Key_Down);
    CHECK(list->currentItem() == list->topLevelItem(1)->child(0));
    QTest::keyClick(list, Qt::Key_Up);
    CHECK(list->currentItem() == first->child(first->childCount() - 1));
    QTest::keyClick(list, Qt::Key_Home);
    CHECK(list->currentItem() == first->child(0));
    QTest::mouseClick(list->viewport(), Qt::LeftButton, {}, list->visualItemRect(list->topLevelItem(1)).center());
    CHECK(list->currentItem() == first->child(0));
    press(Qt::Key_Escape)(dialog);
  });
  CHECK_MESSAGE(answered, seen(*met));
  CHECK(met->stuck == 0);
  CHECK_FALSE(doc->can_undo());
}

TEST_CASE("Analysis options: a switch turned and Save options keep it; Reset all then Cancel keeps nothing; Reset all then Save goes back" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const QString analyzer = QStringLiteral("ASCII Strings");
  const auto stored = [&] { return doc->program().option("Analyzers", analyzer.toStdString()).value_or(""); };
  bool was = false, answered = false;
  auto met = open_options(gui, [&](QWidget* dialog) {
    ui::Switch* turned = switch_of(dialog, analyzer);
    CHECK(turned != nullptr);
    if (turned == nullptr) return;
    answered = true;
    was = turned->isChecked();
    turned->click();
    click(QStringLiteral("Save options"))(dialog);
  });
  REQUIRE_MESSAGE(answered, seen(*met));
  CHECK(stored() == (was ? "false" : "true"));
  CHECK(doc->can_undo());
  CHECK_FALSE(doc->analyzing());  // Save options doesn't analyze
  const std::string kept = stored();

  // Reset all asks, turns it back here, and Cancel keeps none of it.
  bool defaulted = false;
  answered = false;
  met = open_options(gui, [&](QWidget* dialog) {
    ui::Switch* turned = switch_of(dialog, analyzer);
    CHECK(turned != nullptr);
    if (turned == nullptr) return;
    answered = true;
    CHECK(turned->isChecked() != was);
    click(QStringLiteral("Reset all…"))(dialog);
    defaulted = turned->isChecked();
    click(QStringLiteral("Cancel"))(dialog);
  }, click(QStringLiteral("Reset all")));
  REQUIRE_MESSAGE(answered, seen(*met));
  CHECK_MESSAGE(met->titles.value(1) == QStringLiteral("Reset all analyzers?"), seen(*met));
  CHECK(stored() == kept);

  // Reset all, then Save options: the default is stored.
  answered = false;
  met = open_options(gui, [&](QWidget* dialog) {
    answered = true;
    click(QStringLiteral("Reset all…"))(dialog);
    click(QStringLiteral("Save options"))(dialog);
  }, click(QStringLiteral("Reset all")));
  REQUIRE_MESSAGE(answered, seen(*met));
  CHECK(stored() == (defaulted ? "true" : "false"));
  CHECK_FALSE(doc->analyzing());
}

TEST_CASE("Analysis options: an enum option reads by its values' words and stores the value's own name" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  bool answered = false;
  const auto met = open_options(gui, [&](QWidget* dialog) {
    QTreeWidgetItem* strings = row_of(dialog, QStringLiteral("ASCII Strings"));
    CHECK(strings != nullptr);
    if (strings == nullptr) return;
    answered = true;
    list_of(dialog)->setCurrentItem(strings);
    // The details: its name, what it does, its options with what each does under it.
    const auto* title = dialog->findChild<QLabel*>(QStringLiteral("AnalyzerTitle"));
    CHECK((title != nullptr && title->text() == QStringLiteral("ASCII Strings")));
    // LEN_4 … LEN_25, more than five: a combo box of the counts.
    QWidget* length = option_in(dialog, QStringLiteral("Minimum String Length"));
    CHECK(length != nullptr);
    if (auto* counts = length != nullptr ? length->findChild<QComboBox*>() : nullptr; counts != nullptr) {
      CHECK(counts->itemText(0) == QStringLiteral("4"));
      CHECK(counts->findText(QStringLiteral("LEN_5")) == -1);
      bool number = false;
      (void)counts->currentText().toInt(&number);
      CHECK(number);
    } else {
      FAIL_CHECK("no combo box for Minimum String Length");
    }
    QWidget* alignment = option_in(dialog, QStringLiteral("String Start Alignment"));
    CHECK(alignment != nullptr);
    if (alignment != nullptr) {
      const auto* about = alignment->findChild<QLabel*>(QStringLiteral("OptionDescription"));
      CHECK((about != nullptr && about->text().startsWith(QStringLiteral("Specifies an alignment requirement"))));
    }
    // ALIGN_1, ALIGN_2, ALIGN_4: three, so segments, in bytes.
    click(QStringLiteral("2 bytes"))(dialog);
    click(QStringLiteral("Save options"))(dialog);
  });
  REQUIRE_MESSAGE(answered, seen(*met));
  const std::string stored = doc->program().option("Analyzers", "ASCII Strings.String Start Alignment").value_or("");
  CHECK_MESSAGE(stored.find("VALUE=\"ALIGN_2\"") != std::string::npos, stored);
  CHECK_MESSAGE(stored.find("ENUM_CLASS=\"ghidra.app.plugin.core.string.StringsAnalyzer$Alignment\"") != std::string::npos, stored);
}

TEST_CASE("Analysis options: Enter takes Analyze, which saves and runs" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  QObject watch;
  bool started = false;
  QObject::connect(doc.get(), &ui::ProgramDocument::analysis_started, &watch, [&] { started = true; });
  const auto met = open_options(gui, press(Qt::Key_Return));
  CHECK_MESSAGE(met->titles == QStringList{QStringLiteral("Analyze hello")}, seen(*met));
  CHECK(met->defaults == QStringList{QStringLiteral("Analyze")});
  CHECK(met->stuck == 0);
  CHECK(wait_until([&] { return started; }, 60000));
  doc->cancel_analysis();
  CHECK(wait_until([&] { return !doc->analyzing(); }, 120000));
  // The next time, the state line has the run.
  QString state;
  const auto again = open_options(gui, [&state](QWidget* w) {
    if (auto* dialog = qobject_cast<ui::FormDialog*>(w)) state = dialog->state();
    press(Qt::Key_Escape)(w);
  });
  CHECK_MESSAGE(state.contains(QStringLiteral(" · last run just now, ")), state.toStdString());
  CHECK(again->stuck == 0);
}

TEST_CASE("A form dialog: Enter takes the accent button unless it's red, the check can hold it, and its size is kept for the next time") {
  // Sizes are kept in the state directory: one of the test's own.
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  const QString name = QStringLiteral("test_form_dialog");
  const auto make = [&](ui::FormDialog& dialog) {
    dialog.set_title(QStringLiteral("Archive firmware"));
    dialog.set_state(QStringLiteral("12 programs"));
    QFormLayout* rows = ui::form_rows(dialog.body());
    rows->addRow(QStringLiteral("Name"), new QLineEdit(QStringLiteral("firmware"), &dialog));
    auto* where = new QLineEdit(&dialog);
    rows->addRow(QStringLiteral("In"), ui::path_control(where, ui::PathKind::Folder));
    dialog.add_secondary(QStringLiteral("Defaults"));
    dialog.set_note(QStringLiteral("Takes about a minute"));
  };
  const QSize left(640, 420);
  {
    ui::FormDialog dialog(gui.window.get(), name, QSize(500, 300));
    make(dialog);
    // Until there's an accent button, Cancel reads Close and Enter closes.
    CHECK(dialog.cancel_button()->text() == QStringLiteral("Close"));
    CHECK(dialog.property("enter").toString() == QStringLiteral("Close"));
    dialog.set_accept(QStringLiteral("Archive"));
    CHECK(dialog.cancel_button()->text() == QStringLiteral("Cancel"));
    int asked = 0;
    dialog.set_accept_check([&] { return ++asked > 1; });  // holds the first time
    // Resized, then Enter twice: the check holds it once, then lets it go.
    const auto met = answer_modals({[left](QWidget* w) {
      w->resize(left);
      CHECK(QTest::qWaitFor([&] { return w->size() == left; }, 5000));
      QTest::keyClick(w, Qt::Key_Return);
      CHECK(w->isVisible());
      QTest::keyClick(w, Qt::Key_Return);
    }});
    CHECK(dialog.exec() == QDialog::Accepted);
    CHECK(asked == 2);
    CHECK(met->titles == QStringList{QStringLiteral("Archive firmware")});
    CHECK(met->defaults == QStringList{QStringLiteral("Archive")});
    CHECK(dialog.state() == QStringLiteral("12 programs"));
  }
  {
    // The same dialog comes back at the size it was left at; a red accent makes Enter cancel.
    ui::FormDialog dialog(gui.window.get(), name, QSize(500, 300));
    make(dialog);
    dialog.set_accept(QStringLiteral("Replace"), true);
    QSize shown;
    const auto met = answer_modals({[&shown](QWidget* w) {
      shown = w->size();
      QTest::keyClick(w, Qt::Key_Return);
    }});
    CHECK(dialog.exec() == QDialog::Rejected);
    CHECK(met->defaults == QStringList{QStringLiteral("Cancel")});
    CHECK(shown == left);
  }
  {
    // Another dialog keeps a size of its own.
    ui::FormDialog other(gui.window.get(), QStringLiteral("test_form_dialog_other"), QSize(500, 300));
    make(other);
    other.set_accept(QStringLiteral("Archive"));
    QSize shown;
    const auto met = answer_modals({[&shown](QWidget* w) {
      shown = w->size();
      press(Qt::Key_Escape)(w);
    }});
    CHECK(other.exec() == QDialog::Rejected);
    CHECK(shown != left);
  }
}
