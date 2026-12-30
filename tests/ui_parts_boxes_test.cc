// The box an edit is typed in: its rows, its place beside the line it's about, one at a time, and
// what it opens with.
#include <QComboBox>
#include <QCompleter>
#include <QCheckBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>

#include <algorithm>
#include <functional>
#include <map>
#include <set>

#include "geryon/edit/editor.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/data.hh"
#include "geryon/ui/edit_box.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/in_place_edit.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

struct Editing : Talk {
  ui::ListingView* view = nullptr;
  program::Address entry;

  explicit Editing(const std::filesystem::path& projects) : Talk(projects) {
    window->commands().action(QStringLiteral("assistant.toggle"))->trigger();
    view = tab->view();
    entry = *view->model().find("main");
    view->go_to(entry);
    view->setFocus();
    QCoreApplication::processEvents();
  }
  [[nodiscard]] listing::ListingModel& model() const { return view->model(); }
  [[nodiscard]] std::shared_ptr<ui::ProgramDocument> document() const { return window->current_document(); }
  [[nodiscard]] std::vector<ui::EditBox*> boxes() const {
    std::vector<ui::EditBox*> out;
    for (auto* b : window->findChildren<ui::EditBox*>()) {
      if (b->isVisible()) out.push_back(b);
    }
    return out;
  }
  [[nodiscard]] ui::EditBox* box() const {
    const std::vector<ui::EditBox*> all = boxes();
    return all.empty() ? nullptr : all.front();
  }
  ui::EditBox* open(const char* command) const {
    window->commands().action(QLatin1String(command))->trigger();
    QCoreApplication::processEvents();
    return box();
  }
  [[nodiscard]] QString title() const { return box() != nullptr ? box()->findChild<QLabel*>(QStringLiteral("EditBoxTitle"))->accessibleName() : QString(); }
  /// What the box refuses, as it's seen; empty when it refuses nothing.
  [[nodiscard]] QString refused() const {
    const auto* why = box() != nullptr ? box()->findChild<QLabel*>(QStringLiteral("EditBoxError")) : nullptr;
    return why != nullptr && why->isVisible() ? why->text() : QString();
  }
  /// The line the cursor is on, in the viewport.
  [[nodiscard]] QRect row() const {
    const int tall = static_cast<int>(view->row_height());
    return {0, view->cursor_place().y() - tall - 2, view->viewport()->width(), tall};
  }
  /// The cursor on main's title, a few rows over its first instruction.
  void to_title() const {
    view->go_to(entry);
    for (int i = 0; i < 40 && !view->cursor_on_title(); ++i) QTest::keyClick(view, Qt::Key_Up);
    REQUIRE(view->cursor_on_title());
  }
  /// Clicks along the line the cursor is on until it's `there`.
  [[nodiscard]] bool click(const std::function<bool()>& there) const {
    const int y = row().center().y();
    for (int x = 2; x < view->viewport()->width(); x += 3) {
      QTest::mouseClick(view->viewport(), Qt::LeftButton, {}, QPoint(x, y));
      if (there()) return true;
    }
    return false;
  }
  [[nodiscard]] bool click(const QString& word) const {
    return click([&] { return view->token_at_cursor() == word; });
  }
  [[nodiscard]] std::size_t steps() const {
    auto editor = document()->editor();
    REQUIRE(editor);
    return (*editor)->undo_names().size();
  }
  /// What an edit runs after it is over.
  void settle() const {
    REQUIRE(wait_for([&] { return !document()->analyzing(); }));
    QCoreApplication::processEvents();
  }
  /// The first instruction of main that starts with `mnemonic`.
  [[nodiscard]] program::Address instruction(const std::string& mnemonic) const {
    program::Address at = entry;
    for (int i = 0; i < 200 && !model().code_unit_text(at).starts_with(mnemonic); ++i) {
      at = model().unit_end(at);
      ++at.offset;
    }
    REQUIRE(model().code_unit_text(at).starts_with(mnemonic));
    return at;
  }
  [[nodiscard]] int flow_override(program::Address at) const {
    program::InstructionReader& reader = model().instruction_reader();
    const auto* stored = reader.find(at);
    REQUIRE(stored != nullptr);
    const auto read = reader.view(*stored);
    REQUIRE(read);
    return (*read)->flow_override();
  }
};

/// The part of the box `w` is in, in the box's coordinates.
QRect within(const QWidget* w, const ui::EditBox* box) { return {w->mapTo(box, QPoint(0, 0)), w->size()}; }

}  // namespace

TEST_CASE("An edit's box has its fields in one column on a ground of its own, beside its line and inside the view, refusing or not" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editing t(projects);
  ui::EditBox* box = t.open("memory.add_block");
  REQUIRE(box != nullptr);
  const auto in_place = [&] {
    CHECK(t.view->viewport()->rect().contains(box->geometry()));
    CHECK_FALSE(box->geometry().intersects(t.row()));
    std::set<int> lefts, rights;
    for (const QLineEdit* field : box->findChildren<QLineEdit*>()) {
      lefts.insert(within(field, box).left());
      rights.insert(within(field, box).right());
    }
    CHECK(lefts.size() == 1);
    CHECK(rights.size() == 1);
    CHECK(*rights.begin() < box->width());
    for (const QCheckBox* tick : box->findChildren<QCheckBox*>()) CHECK(within(tick, box).left() == *lefts.begin());
  };
  in_place();
  const QColor ground = box->grab().toImage().pixelColor(box->width() / 2, 4);
  CHECK(ground.name() == ui::ThemeManager::instance()->color("ui.floating").name());
  // No name: said under its field, which has the keys, and the button waits.
  const QList<QLineEdit*> fields = box->findChildren<QLineEdit*>();
  fields[1]->setFocus();
  box->accept();
  REQUIRE(t.refused() == QStringLiteral("Name the block"));
  in_place();
  CHECK(fields[0]->hasFocus());
  auto* act = box->findChild<QPushButton*>(QStringLiteral("EditBoxAct"));
  REQUIRE(act != nullptr);
  CHECK(act->text() == QStringLiteral("Add"));
  CHECK_FALSE(act->isEnabled());
  const QRect said = within(box->findChild<QLabel*>(QStringLiteral("EditBoxError")), box);
  CHECK(said.top() > within(fields[0], box).bottom());
  CHECK(said.bottom() < within(fields[1], box).top());
  QTest::keyClicks(fields[0], QStringLiteral("extra"));
  CHECK(t.refused().isEmpty());
  CHECK(act->isEnabled());
  box->cancel();

  // At the foot of the view it goes over its line, or the view scrolls to make room for it.
  for (int i = 0; i < 200 && t.row().bottom() < t.view->viewport()->height() - static_cast<int>(1.5 * t.view->row_height()); ++i) QTest::keyClick(t.view, Qt::Key_Down);
  box = t.open("edit.bookmark");
  REQUIRE(box != nullptr);
  t.view->viewport()->repaint();
  QCoreApplication::processEvents();
  CHECK(t.view->viewport()->rect().contains(box->geometry()));
  CHECK_FALSE(box->geometry().intersects(t.row()));
  box->cancel();
}

TEST_CASE("The widest edit boxes stay inside a narrow listing, after a refusal too" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editing t(projects);
  t.window->resize(1000, 620);
  QCoreApplication::processEvents();
  REQUIRE(t.view->viewport()->width() < 560);
  std::optional<program::Address> string;
  for (const auto& [a, data] : t.model().defined_data()) {
    const program::StringData s = program::string_data(t.model().program(), t.model().types(), t.model().data_settings(), data);
    if (s.is_string && s.value && s.value->size() > 12) string = a;
  }
  REQUIRE(string);
  struct Wide {
    const char* command;
    program::Address at;
    const char* refused;
  };
  for (const Wide& wide : {Wide{"edit.signature", t.entry, "int ("}, Wide{"edit.edit_value", *string, "\"never closed, and long enough to run on past the end of its field"},
                           Wide{"edit.clear_options", t.entry, ""}, Wide{"edit.patch_instruction", t.instruction("CALL"), "CALL nowhere::at_all"}}) {
    CAPTURE(wide.command);
    t.view->go_to(wide.at);
    ui::EditBox* box = t.open(wide.command);
    REQUIRE(box != nullptr);
    const auto inside = [&] {
      CHECK(t.view->viewport()->rect().contains(box->geometry()));
      for (const QWidget* w : box->findChildren<QWidget*>()) {
        if (w->isVisible() && w->parentWidget() == box) CHECK(box->rect().contains(w->geometry()));
      }
    };
    inside();
    auto* field = box->findChild<QLineEdit*>();
    if (field != nullptr) field->setText(QLatin1String(wide.refused));
    for (QCheckBox* tick : box->findChildren<QCheckBox*>()) tick->setChecked(false);
    if (std::string_view(wide.command) == "edit.patch_instruction") REQUIRE(wait_for([&] { return !t.refused().isEmpty(); }));
    box->accept();
    QCoreApplication::processEvents();
    REQUIRE(t.box() == box);
    CHECK_FALSE(t.refused().isEmpty());
    inside();
    box->cancel();
  }
}

TEST_CASE("One edit at a time: a box with something typed in it comes back to the front, one without gives way" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editing t(projects);
  REQUIRE(t.open("edit.comment") != nullptr);
  CHECK(t.title().startsWith(QStringLiteral("Comment at ")));
  // Nothing typed in it: the next one takes its place.
  REQUIRE(t.open("edit.bookmark") != nullptr);
  CHECK(t.boxes().size() == 1);
  CHECK(t.title().startsWith(QStringLiteral("Bookmark at ")));
  t.box()->cancel();
  t.view->setFocus();
  ui::EditBox* comment = t.open("edit.comment");
  REQUIRE(comment != nullptr);
  auto* words = comment->findChild<QPlainTextEdit*>();
  REQUIRE(words != nullptr);
  words->setPlainText(QStringLiteral("half written"));
  t.view->setFocus(Qt::MouseFocusReason);
  QCoreApplication::processEvents();
  REQUIRE(t.box() == comment);
  CHECK(comment->findChild<QWidget*>(QStringLiteral("EditBoxWaiting"))->isVisible());  // it says it waits
  for (const char* command : {"edit.bookmark", "edit.signature", "edit.label"}) {
    CAPTURE(command);
    t.view->setFocus(Qt::MouseFocusReason);
    CHECK(t.open(command) == comment);
    CHECK(t.boxes().size() == 1);
    CHECK(ui::InPlaceEdit::over(t.view->viewport()) == nullptr);
    CHECK(words->hasFocus());
    CHECK(words->toPlainText() == QStringLiteral("half written"));
    CHECK(comment->findChild<QLabel*>(QStringLiteral("EditBoxNotice"))->isVisible());
  }
  // Escape in the view goes back to it too, and in the box drops it.
  t.view->setFocus(Qt::MouseFocusReason);
  QTest::keyClick(t.view, Qt::Key_Escape);
  CHECK(words->hasFocus());
  QTest::keyClick(words, Qt::Key_Escape);
  CHECK(t.box() == nullptr);
  CHECK(t.view->hasFocus());
}

TEST_CASE("Edits set to open in a dialog have its frame and buttons, not a box inside it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editing t(projects);
  REQUIRE(t.gui->store->set("editing.style", std::string("dialog"), settings::Scope::User));
  ui::EditBox* box = t.open("edit.bookmark");
  REQUIRE(box != nullptr);
  auto* dialog = qobject_cast<ui::FormDialog*>(box->window());
  REQUIRE(dialog != nullptr);
  CHECK(dialog->windowTitle().startsWith(QStringLiteral("Bookmark at ")));
  REQUIRE(dialog->accept_button() != nullptr);
  CHECK(dialog->accept_button()->text() == QStringLiteral("Add"));
  CHECK_FALSE(box->findChild<QPushButton*>(QStringLiteral("EditBoxAct"))->isVisible());
  CHECK_FALSE(box->findChild<QLabel*>(QStringLiteral("EditBoxTitle"))->isVisible());
  // The dialog's own ground behind the rows, to their very edge.
  const QImage shot = dialog->grab().toImage();
  const QPoint corner = box->mapTo(dialog, QPoint(0, 0)) * shot.devicePixelRatio();
  CHECK(shot.pixelColor(corner) == shot.pixelColor(corner - QPoint(3, 3)));
  box->findChild<QLineEdit*>()->setText(QStringLiteral("look here"));
  dialog->accept_button()->click();
  QCoreApplication::processEvents();
  CHECK(t.box() == nullptr);
  REQUIRE(t.model().marks(t.entry, t.entry).size() == 1);
  CHECK(t.model().marks(t.entry, t.entry)[0].comment == "look here");
  REQUIRE(t.gui->store->set("editing.style", std::string("cursor"), settings::Scope::User));
}

TEST_CASE("The boxes for overrides open with the one in force, and Enter leaves it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editing t(projects);
  REQUIRE(t.gui->store->set(ui::keys::analysis_after_edits.name, false, settings::Scope::User));
  const program::Address call = t.instruction("CALL");
  t.view->go_to(call);
  // A call taken for a branch.
  ui::EditBox* box = t.open("edit.flow_override");
  REQUIRE(box != nullptr);
  auto* flows = box->findChild<QComboBox*>();
  REQUIRE(flows != nullptr);
  CHECK(flows->currentText() == QStringLiteral("As decoded"));
  flows->setCurrentText(QStringLiteral("Branch"));
  box->accept();
  REQUIRE(t.flow_override(call) == 1);
  std::size_t before = t.steps();
  box = t.open("edit.flow_override");
  REQUIRE(box != nullptr);
  CHECK(box->findChild<QComboBox*>()->currentText() == QStringLiteral("Branch"));
  box->accept();
  CHECK(t.flow_override(call) == 1);
  CHECK(t.steps() == before);

  // Nothing follows an instruction.
  const program::Address sub = t.instruction("SUB");
  t.view->go_to(sub);
  box = t.open("edit.fall_through");
  REQUIRE(box != nullptr);
  CHECK(box->findChild<QLineEdit*>()->text().isEmpty());
  box->findChild<QLineEdit*>()->setText(QStringLiteral("none"));
  box->accept();
  REQUIRE_FALSE(t.model().fall_through(sub).has_value());
  before = t.steps();
  box = t.open("edit.fall_through");
  REQUIRE(box != nullptr);
  CHECK(box->findChild<QLineEdit*>()->text() == QStringLiteral("none"));
  box->accept();
  CHECK_FALSE(t.model().fall_through(sub).has_value());
  CHECK(t.steps() == before);

  // A register's value here, once the register is named.
  for (int turn = 0; turn < 2; ++turn) {
    t.view->go_to(t.entry);
    box = t.open("edit.register_value");
    REQUIRE(box != nullptr);
    const QList<QLineEdit*> fields = box->findChildren<QLineEdit*>();
    REQUIRE(fields.size() == 2);
    fields[0]->setText(QStringLiteral("RBX"));
    CHECK(fields[1]->text() == (turn == 0 ? QString() : QStringLiteral("0x1234")));
    if (turn == 0) fields[1]->setText(QStringLiteral("0x1234"));
    box->accept();
    REQUIRE(t.box() == nullptr);
  }

  // The function a thunk goes on to.
  const program::Function* thunk = nullptr;
  for (const program::Function& f : t.model().functions().all()) {
    if (!f.external && f.thunked) thunk = &f;
  }
  REQUIRE(thunk != nullptr);
  const program::Symbol* target = t.model().symbols().find(*thunk->thunked);
  REQUIRE(target != nullptr);
  t.view->go_to(thunk->entry);
  box = t.open("edit.set_thunk");
  REQUIRE(box != nullptr);
  CHECK(box->findChild<QLineEdit*>()->text().toStdString() == t.model().symbols().path(*target));
  box->accept();
  CHECK(t.box() == nullptr);
}

TEST_CASE("A parameter in the title row is retyped and renamed there, not the function" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editing t(projects);
  REQUIRE(t.gui->store->set(ui::keys::analysis_after_edits.name, false, settings::Scope::User));
  const program::Function* f = t.model().function_at(t.entry);
  REQUIRE(f != nullptr);
  auto params = [&] { return t.model().functions().parameters(*t.model().function_at(t.entry)); };
  if (params().empty()) {
    ui::EditBox* made = t.open("edit.signature");
    REQUIRE(made != nullptr);
    made->findChild<QLineEdit*>()->setText(QStringLiteral("int main (int argc, char * * argv)"));
    made->accept();
    REQUIRE(params().size() == 2);
  }
  t.to_title();
  const QString name = QString::fromStdString(params()[0].name);
  REQUIRE(t.click(name));
  REQUIRE(t.view->cursor_on_title());
  ui::EditBox* box = t.open("edit.retype");
  REQUIRE_MESSAGE(box != nullptr, said(*t.window).toStdString());
  CHECK(t.title() == QStringLiteral("Type of %1").arg(name));
  CHECK(box->findChild<QLineEdit*>()->text().toStdString() == program::var_type_name(t.model().types(), params()[0].type));
  box->findChild<QLineEdit*>()->setText(QStringLiteral("uint"));
  box->accept();
  REQUIRE(t.box() == nullptr);
  CHECK(program::var_type_name(t.model().types(), params()[0].type) == "uint");

  // L renames the parameter, where it's drawn.
  t.to_title();
  REQUIRE(t.click(name));
  t.window->commands().action(QStringLiteral("edit.label"))->trigger();
  ui::InPlaceEdit* field = ui::InPlaceEdit::over(t.view->viewport());
  REQUIRE(field != nullptr);
  CHECK(field->text() == name);
  field->setText(QStringLiteral("how_many"));
  QTest::keyClick(field, Qt::Key_Return);
  CHECK(params()[0].name == "how_many");
  CHECK(t.model().symbols().name(*t.model().function_at(t.entry)->symbol) == "main");

  // On the return's type, what it returns; on the function's name, its signature.
  t.to_title();
  REQUIRE(t.click([&] { return t.view->cursor_on_return(); }));
  REQUIRE(t.open("edit.retype") != nullptr);
  CHECK(t.title() == QStringLiteral("What main returns"));
  t.box()->cancel();
  REQUIRE(t.click(QStringLiteral("main")));
  REQUIRE(t.open("edit.retype") != nullptr);
  CHECK(t.title() == QStringLiteral("Signature of main"));
  t.box()->cancel();
}

TEST_CASE("Patch Instruction takes the line it opens with, says in a line what it can't read, and one undo takes a patch back" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editing t(projects);
  const program::Address call = t.instruction("CALL");
  t.view->go_to(call);
  const std::vector<std::uint8_t> was = t.model().bytes(call, 5);
  ui::EditBox* box = t.open("edit.patch_instruction");
  REQUIRE(box != nullptr);
  auto* field = box->findChild<QLineEdit*>();
  auto* encodings = box->findChild<QListWidget*>();
  REQUIRE(field != nullptr);
  REQUIRE(encodings != nullptr);
  // The line it opens with is one the assembler reads, whatever the listing calls the target.
  REQUIRE(wait_for([&] { return encodings->count() > 0; }));
  // Of its encodings the one that's there is lit, not the shortest, whose prefix cuts the target short.
  REQUIRE(encodings->currentItem() != nullptr);
  CHECK(encodings->currentItem()->text().startsWith(QStringLiteral("E8 ")));
  CHECK(t.refused().isEmpty());
  field->setText(QStringLiteral("CALL nowhere::at_all"));
  REQUIRE(wait_for([&] { return !t.refused().isEmpty(); }));
  CHECK(t.refused() == QStringLiteral("“nowhere::at_all” isn't an operand CALL takes"));
  CHECK_FALSE(encodings->isVisible());
  // Enter says the same, in the same place, and nothing else.
  box->accept();
  CHECK(t.refused() == QStringLiteral("“nowhere::at_all” isn't an operand CALL takes"));
  field->setText(QStringLiteral("NOP"));
  REQUIRE(wait_for([&] { return encodings->count() > 0 && t.refused().isEmpty(); }));
  box->accept();
  REQUIRE(t.box() == nullptr);
  t.settle();
  REQUIRE(t.model().code_unit_text(call) == "NOP");
  CHECK(t.steps() == 1);
  CHECK(t.tab->unsaved());
  t.window->commands().action(QStringLiteral("edit.undo"))->trigger();
  QCoreApplication::processEvents();
  CHECK(t.model().bytes(call, 5) == was);
  CHECK_FALSE(t.tab->unsaved());
}

TEST_CASE("A constant's equate is renamed where it shows; elsewhere Set Equate says what it needs" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editing t(projects);
  const program::Address sub = t.instruction("SUB RSP,0x8");
  t.view->go_to(sub);
  REQUIRE(t.click(QStringLiteral("0x8")));
  ui::EditBox* box = t.open("edit.equate");
  REQUIRE(box != nullptr);
  CHECK(t.title() == QStringLiteral("Set equate for 0x8"));
  box->findChild<QLineEdit*>()->setText(QStringLiteral("K_ROOM"));
  box->accept();
  REQUIRE(t.model().code_unit_text(sub) == "SUB RSP,K_ROOM");
  REQUIRE(t.click(QStringLiteral("K_ROOM")));
  box = t.open("edit.equate");
  REQUIRE_MESSAGE(box != nullptr, said(*t.window).toStdString());
  CHECK(t.title() == QStringLiteral("Rename the equate K_ROOM (0x8)"));
  CHECK(box->findChild<QLineEdit*>()->text() == QStringLiteral("K_ROOM"));
  box->findChild<QLineEdit*>()->setText(QStringLiteral("K_SPACE"));
  box->accept();
  CHECK(t.model().code_unit_text(sub) == "SUB RSP,K_SPACE");
  REQUIRE(t.click(QStringLiteral("RSP")));
  CHECK(t.open("edit.equate") == nullptr);
  CHECK(said(*t.window) == QStringLiteral("Set Equate names a constant: there's none under the cursor"));
}
