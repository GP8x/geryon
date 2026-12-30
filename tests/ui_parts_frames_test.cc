// The frame every dialog has: its margins, how it grows with what it says, where it opens, and
// that no dialog is built any other way.
#include <doctest/doctest.h>

#include <QApplication>
#include <QCheckBox>
#include <QFormLayout>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStyle>
#include <QStyleOptionButton>
#include <QTest>
#include <QToolButton>
#include <QTreeWidget>

#include "card_frame.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/messages.hh"
#include "test_support.hh"
#include "theme/focus.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::ScopedEnv;
using geryon::test::TempDir;
using test::answer_modals;
using test::press;

namespace {

constexpr int kSide = 24;  // from the card's side to what stands in it

/// `child`'s box in its window.
QRect in_window(const QWidget* child) { return {child->mapTo(child->window(), QPoint(0, 0)), child->size()}; }

/// Where a footer button's icon or words begin: at its edge, or past its padding while it has no
/// edge to see.
int seen_left(const QPushButton* button) {
  const int left = in_window(button).left();
  if (!button->property("quiet").toBool()) return left;
  QStyleOptionButton opt;
  opt.initFrom(button);
  return left + button->style()->subElementRect(QStyle::SE_PushButtonContents, &opt, button).left();
}

/// The buttons at the foot of `dialog`, left to right.
std::vector<QPushButton*> footer_buttons(const QWidget* dialog) {
  std::vector<QPushButton*> out;
  int lowest = 0;
  const auto all = dialog->findChildren<QPushButton*>();
  for (const QPushButton* b : all) {
    if (b->isVisible() && b->window() == dialog) lowest = std::max(lowest, in_window(b).center().y());
  }
  for (QPushButton* b : all) {
    if (b->isVisible() && b->window() == dialog && std::abs(in_window(b).center().y() - lowest) < 6) out.push_back(b);
  }
  std::ranges::sort(out, {}, [](const QPushButton* b) { return in_window(b).left(); });
  return out;
}

/// Checks a dialog's two lines: its tile and what's first in its footer at the left, the × and
/// the last button at the right, and that every button shows its words whole.
void check_frame(const QWidget* dialog) {
  CAPTURE(dialog->windowTitle().toStdString());
  const QRect card = ui::card_face(dialog);
  REQUIRE(card != dialog->rect());
  const auto* close = dialog->findChild<QToolButton*>(QStringLiteral("CardClose"));
  if (close != nullptr) CHECK(card.right() - in_window(close).right() == kSide);
  const std::vector<QPushButton*> foot = footer_buttons(dialog);
  REQUIRE_FALSE(foot.empty());
  CHECK(card.right() - in_window(foot.back()).right() == kSide);
  // A lone button is at the right.
  if (foot.size() > 1 && in_window(foot.front()).center().x() < card.center().x()) CHECK(seen_left(foot.front()) - card.left() == kSide);
  const auto all = dialog->findChildren<QPushButton*>();
  for (const QPushButton* b : all) {
    if (!b->isVisible() || b->window() != dialog) continue;
    CAPTURE(b->text().toStdString());
    CHECK(b->width() >= b->sizeHint().width());
  }
}

/// A form follows its text one layout after another.
void settle() {
  for (int i = 0; i < 5; ++i) {
    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();
  }
}

}  // namespace

TEST_CASE("Every card and form has 24 px at both sides, a quiet act by its words") {
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Ask a;
  a.title = QStringLiteral("Save changes to heap_lists?");
  a.body = QStringLiteral("<b>3 changes</b> since you saved 29 minutes ago.");
  a.accept = QStringLiteral("Save");
  a.lose = QStringLiteral("Don't save");
  const auto look = [](QWidget* dialog) {
    settle();
    check_frame(dialog);
    press(Qt::Key_Escape)(dialog);
  };
  auto met = answer_modals({[&](QWidget* dialog) {
    settle();
    // The body has the card's whole width beside the tile: this one is a line.
    for (const QLabel* label : dialog->findChildren<QLabel*>()) {
      if (label->text() == a.body) CHECK(label->height() < 2 * label->fontMetrics().lineSpacing());
    }
    look(dialog);
  }});
  (void)ui::ask(w, a);
  CHECK(met->stuck == 0);
  a.lose.clear();
  a.other = QStringLiteral("Show changes");
  met = answer_modals({look});
  (void)ui::ask(w, a);
  ui::Prompt p;
  p.title = QStringLiteral("Rename the project");
  p.accept = QStringLiteral("Rename");
  met = answer_modals({look});
  (void)ui::prompt(w, p);
  met.reset();  // what follows isn't modal boxes to answer
  // A form at its smallest, its first act quiet with an icon, then outlined.
  for (const bool quiet : {true, false}) {
    ui::FormDialog form(w, QStringLiteral("test_frame"), QSize(520, 0));
    form.set_title(QStringLiteral("Archive firmware"));
    form.set_icon("archive");
    ui::form_rows(form.body())->addRow(QStringLiteral("Name"), new QLineEdit(&form));
    if (quiet) (void)form.add_secondary(QStringLiteral("Defaults"), false, "rotate-ccw");
    else (void)form.add_secondary(QStringLiteral("Delete"), true);
    form.set_accept(QStringLiteral("Archive"));
    form.show();
    settle();
    form.resize(form.minimumSizeHint().width(), form.minimumHeight());
    settle();
    check_frame(&form);
  }
}

TEST_CASE("A form grows by what it says, in its foot or under a field, and its rows keep their height") {
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  ui::FormDialog form(gui.window.get(), QStringLiteral("test_grow"), QSize(460, 0));
  form.set_title(QStringLiteral("Archive firmware"));
  auto* name = new QLineEdit(QStringLiteral("firmware"), &form);
  auto* folder = new QLineEdit(QStringLiteral("/tmp"), &form);
  auto* rows = ui::form_rows(form.body());
  rows->addRow(QStringLiteral("Name"), name);
  QWidget* path = ui::path_control(folder, ui::PathKind::Folder);
  rows->addRow(QStringLiteral("In"), path);
  form.set_accept(QStringLiteral("Archive"));
  form.show();
  settle();
  const int tall = form.height(), row = path->height(), body = form.body()->parentWidget()->height();
  const QString refusal = QStringLiteral("The folder can't be written to, as it's on a disk that is read-only here, so choose another one for the archive of this project");
  form.set_check(refusal);
  settle();
  CHECK(form.height() > tall);
  CHECK(path->height() == row);
  CHECK(form.body()->parentWidget()->height() == body);
  // The mark is on the first line of what it says.
  const auto* line = form.findChild<QWidget*>(QStringLiteral("FormCheck"));
  REQUIRE(line != nullptr);
  form.set_check(QStringLiteral("There's one of that name"));
  settle();
  CHECK(form.height() == tall);
  const auto labels = line->findChildren<QLabel*>();
  REQUIRE(labels.size() == 2);
  CHECK(std::abs(in_window(labels[0]).center().y() - in_window(labels[1]).center().y()) <= 1);
  form.set_check(QString());
  settle();
  CHECK(form.height() == tall);

  // Under a field: a line of its own, in the field's column, gone with the next change.
  ui::set_field_problem(folder, QStringLiteral("There's no such folder"));
  settle();
  CHECK(form.height() > tall);
  CHECK(path->height() == row);
  CHECK(folder->property("error").toBool());
  CHECK(ui::field_problem(folder) == QStringLiteral("There's no such folder"));
  const auto* said = form.findChild<QWidget*>(QStringLiteral("FieldProblem"));
  REQUIRE(said != nullptr);
  CHECK(in_window(said).left() == in_window(path).left());
  CHECK(in_window(said).top() >= in_window(path).bottom());
  folder->setText(QStringLiteral("/tmp/x"));
  settle();
  CHECK(ui::field_problem(folder).isEmpty());
  CHECK_FALSE(folder->property("error").toBool());
  CHECK(form.height() == tall);
  // Judged as it's typed, it stays for what's typed now.
  QObject::connect(name, &QLineEdit::textChanged, &form, [name](const QString& now) {
    ui::set_field_problem(name, now.contains(QLatin1Char('/')) ? QStringLiteral("A name has no / in it") : QString());
  });
  name->setText(QStringLiteral("a/b"));
  CHECK_FALSE(ui::field_problem(name).isEmpty());
  name->setText(QStringLiteral("a/bc"));
  CHECK_FALSE(ui::field_problem(name).isEmpty());
  name->setText(QStringLiteral("abc"));
  CHECK(ui::field_problem(name).isEmpty());
  // What it grew by isn't kept as the size it was left at.
  form.set_check(refusal);
  settle();
  form.reject();
  ui::FormDialog again(gui.window.get(), QStringLiteral("test_grow"), QSize(460, 200));
  again.show();
  settle();
  CHECK(ui::card_face(&again).size() == QSize(460, 200));
}

TEST_CASE("A prompt keeps its size as what it says of the value changes") {
  Gui gui;
  ui::Prompt p;
  p.title = QStringLiteral("Save heap_lists as");
  p.accept = QStringLiteral("Save");
  p.hint = QStringLiteral("It's saved in the project, beside the program it's a copy of, and stays open here under its new name.");
  p.check = [](const QString& v) { return v == QLatin1String("taken") ? QStringLiteral("There's one of that name") : QString(); };
  const auto met = answer_modals({[](QWidget* card) {
    auto* field = card->findChild<QLineEdit*>(QStringLiteral("PromptField"));
    REQUIRE(field != nullptr);
    settle();
    const QSize size = card->size();
    field->setText(QStringLiteral("free"));
    settle();
    CHECK(card->size() == size);
    field->setText(QStringLiteral("taken"));
    settle();
    CHECK(card->size() == size);
    press(Qt::Key_Escape)(card);
  }});
  (void)ui::prompt(gui.window.get(), p);
  CHECK(met->stuck == 0);
}

TEST_CASE("Details breaks a long line where the card ends, and opening it moves nothing over it") {
  Gui gui;
  ui::Ask a;
  a.kind = ui::AskKind::Error;
  a.title = QStringLiteral("Couldn't open firmware");
  a.body = QStringLiteral("It isn't a Ghidra project, or it's damaged.");
  a.details = QStringLiteral("/home/user/") + QString(180, QLatin1Char('x')) + QStringLiteral("/firmware.rep/idata/~index.dat: bad index");
  const auto met = answer_modals({[&](QWidget* card) {
    settle();
    const QSize closed = card->size();
    const QLabel* body = nullptr;
    for (const QLabel* label : card->findChildren<QLabel*>()) {
      if (label->text() == a.body) body = label;
    }
    REQUIRE(body != nullptr);
    const QRect was = in_window(body);
    auto* fold = card->findChild<QPushButton*>(QStringLiteral("CardDetailsToggle"));
    REQUIRE(fold != nullptr);
    CHECK(in_window(fold).left() == was.left());
    fold->click();
    settle();
    CHECK(card->width() == closed.width());
    CHECK(in_window(body) == was);
    const auto* text = card->findChild<QPlainTextEdit*>(QStringLiteral("CardDetailsText"));
    REQUIRE(text != nullptr);
    CHECK(text->height() >= 3 * text->fontMetrics().lineSpacing());
    press(Qt::Key_Escape)(card);
  }});
  (void)ui::ask(gui.window.get(), a);
  CHECK(met->stuck == 0);
}

TEST_CASE("What a closed panel asks opens over the main window, which is dimmed; a question over a form dims the form's card, not the shadow round it") {
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  gui.window->resize(1200, 800);
  gui.window->show();
  settle();
  QWidget closed;  // as a closed panel's dock: a window that isn't shown
  auto* panel = new QWidget(&closed);
  ui::Ask a;
  a.title = QStringLiteral("Find data types by name");
  a.accept = QStringLiteral("Find");
  auto met = answer_modals({[&](QWidget* card) {
    CHECK(card->parentWidget() == gui.window.get());
    if (const ui::DialogScrim* scrim = ui::DialogScrim::instance()) CHECK(scrim->over(gui.window.get()) != nullptr);
    press(Qt::Key_Escape)(card);
  }});
  (void)ui::ask(panel, a);
  CHECK(met->stuck == 0);
  met.reset();  // or it closes the form too, if its next look comes before the form's question

  ui::FormDialog form(panel, QStringLiteral("test_seen"), QSize(420, 260));
  CHECK(form.parentWidget() == gui.window.get());
  form.set_title(QStringLiteral("Import"));
  form.show();
  form.activateWindow();
  CHECK(QTest::qWaitFor([&] { return QApplication::activeWindow() == &form; }));
  met = answer_modals({[&](QWidget* card) {
    // Asked for the main window, but the form is in front of it.
    CHECK(card->parentWidget() == &form);
    if (const ui::DialogScrim* scrim = ui::DialogScrim::instance()) {
      QWidget* dim = scrim->over(&form);
      CHECK(dim != nullptr);
      if (dim == nullptr) return press(Qt::Key_Escape)(card);
      const QImage drawn = dim->grab().toImage().convertToFormat(QImage::Format_ARGB32);
      const qreal scale = drawn.devicePixelRatio();
      const QRect face = ui::card_face(&form);
      CHECK(drawn.pixelColor((QPointF(face.center()) * scale).toPoint()).alpha() > 0);
      CHECK(drawn.pixelColor((QPointF(face.left() - 6, face.center().y()) * scale).toPoint()).alpha() == 0);
    }
    press(Qt::Key_Escape)(card);
  }});
  (void)ui::ask(gui.window.get(), a);
  CHECK(met->stuck == 0);
}
