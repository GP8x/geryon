// What Enter does in a dialog's footer: the accent button's act (Cancel's on a red one), or the
// button the keyboard went to.
#include <doctest/doctest.h>

#include <QFormLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QTest>

#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/messages.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::ScopedEnv;
using geryon::test::TempDir;
using test::answer_modals;
using test::press;

namespace {

QPushButton* button(const QWidget* dialog, const char* words) {
  for (QPushButton* b : dialog->findChildren<QPushButton*>()) {
    if (b->text() == QLatin1String(words)) return b;
  }
  FAIL_CHECK("no button " << words);
  return nullptr;
}

/// Tab after Tab, until the focus is on the button with these words.
void tab_to(QWidget* dialog, const char* words) {
  const QPushButton* to = button(dialog, words);
  for (int i = 0; i < 12 && dialog->focusWidget() != to; ++i) QTest::keyClick(dialog->focusWidget(), Qt::Key_Tab);
  CHECK(dialog->focusWidget() == to);
}

void enter(QWidget* dialog) { QTest::keyClick(dialog->focusWidget(), Qt::Key_Return); }

/// Tabs to the button with these words and presses Enter.
test::Answer tab_and_enter(const char* words) {
  return [words](QWidget* dialog) {
    tab_to(dialog, words);
    enter(dialog);
  };
}

}  // namespace

TEST_CASE("Enter on a card presses the button Tab went to, which has the Enter cap then") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Ask a;
  a.kind = ui::AskKind::Warning;
  a.title = QStringLiteral("Save heap_lists before closing?");
  a.accept = QStringLiteral("Save");
  a.lose = QStringLiteral("Don't Save");
  a.other = QStringLiteral("Show Changes");
  auto met = answer_modals({tab_and_enter("Don't Save")});
  CHECK(ui::ask(w, a).answer == ui::Answer::Lose);
  met = answer_modals({tab_and_enter("Show Changes")});
  CHECK(ui::ask(w, a).answer == ui::Answer::Other);
  met = answer_modals({tab_and_enter("Cancel")});
  CHECK(ui::ask(w, a).answer == ui::Answer::Cancel);
  met = answer_modals({tab_and_enter("Save")});
  CHECK(ui::ask(w, a).answer == ui::Answer::Accept);
  // The cap, by the room it takes: Save's as it opens, then Don't Save's, then Save's again.
  met = answer_modals({[](QWidget* card) {
    const QPushButton* save = button(card, "Save");
    const QPushButton* lose = button(card, "Don't Save");
    const int capped = save->sizeHint().width(), plain = lose->sizeHint().width();
    tab_to(card, "Don't Save");
    const int cap = lose->sizeHint().width() - plain;
    CHECK(cap > 0);
    CHECK(save->sizeHint().width() == capped - cap);
    tab_to(card, "Save");
    CHECK(save->sizeHint().width() == capped);
    CHECK(lose->sizeHint().width() == plain);
    press(Qt::Key_Escape)(card);
  }});
  CHECK(ui::ask(w, a).answer == ui::Answer::Cancel);
  CHECK(met->stuck == 0);

  // A red card: Enter cancels, until the keyboard goes to the red button itself.
  ui::Ask d;
  d.kind = ui::AskKind::Destructive;
  d.title = QStringLiteral("Delete 3 bookmarks?");
  d.accept = QStringLiteral("Delete");
  met = answer_modals({press(Qt::Key_Return)});
  CHECK(ui::ask(w, d).answer == ui::Answer::Cancel);
  met = answer_modals({tab_and_enter("Delete")});
  CHECK(ui::ask(w, d).answer == ui::Answer::Accept);
  CHECK(met->stuck == 0);
}

TEST_CASE("Enter in a form presses the footer button Tab went to; after a click, or the focus handed on by itself, it's the accent's") {
  // Sizes are kept in the state directory: one of the test's own.
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  int defaults = 0;
  const auto run = [&](const test::Answer& answer) {
    ui::FormDialog form(gui.window.get(), QStringLiteral("test_enter"), QSize(420, 0));
    form.set_title(QStringLiteral("Archive firmware"));
    auto* name = new QLineEdit(QStringLiteral("firmware"), &form);
    ui::form_rows(form.body())->addRow(QStringLiteral("Name"), name);
    QObject::connect(form.add_secondary(QStringLiteral("Defaults")), &QPushButton::clicked, &form, [&] { ++defaults; });
    form.set_accept(QStringLiteral("Archive"));
    const auto met = answer_modals({[&](QWidget* w) {
      CHECK(w->focusWidget() == name);  // the form gave no focus: its first field has it, not Cancel
      answer(w);
    }});
    const int result = form.exec();
    CHECK(met->stuck == 0);
    return result;
  };
  CHECK(run(tab_and_enter("Cancel")) == QDialog::Rejected);
  CHECK(run(tab_and_enter("Archive")) == QDialog::Accepted);
  CHECK(run([&](QWidget* w) {
          tab_and_enter("Defaults")(w);
          CHECK(defaults == 1);
          CHECK(w->isVisible());
          QTest::keyClick(w->focusWidget(), Qt::Key_Backtab);  // off the footer's buttons
          enter(w);
        }) == QDialog::Accepted);
  CHECK(run([&](QWidget* w) {
          QTest::mouseClick(button(w, "Defaults"), Qt::LeftButton);
          CHECK(defaults == 2);
          CHECK(w->focusWidget() == button(w, "Defaults"));
          enter(w);
        }) == QDialog::Accepted);
  CHECK(defaults == 2);
  // The accent button turned off while the focus is on it hands the focus on, to Cancel here: no
  // key went there, so Enter is still the accent's once it's back.
  CHECK(run([&](QWidget* w) {
          auto* form = qobject_cast<ui::FormDialog*>(w);
          tab_to(w, "Archive");
          form->set_check(QStringLiteral("There's one of that name."));
          CHECK(w->focusWidget() == form->cancel_button());
          form->set_check(QString());
          enter(w);
        }) == QDialog::Accepted);
}
