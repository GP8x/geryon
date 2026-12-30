// What can be done where it's done: a type editor's acts as buttons and in its table's menu, an
// empty enum's first value, and Search's options folded away, with what to do about no matches.
#include <QAbstractItemView>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QLineEdit>
#include <QMenu>
#include <QPersistentModelIndex>
#include <QTableView>
#include <QTimer>
#include <QToolButton>

#include "geryon/changeset/schema.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/enum_editor_tab.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/search_panel.hh"
#include "geryon/ui/type_editor_tab.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

struct Editors : Talk {
  explicit Editors(const std::filesystem::path& projects) : Talk(projects) {
    window->commands().action(QStringLiteral("assistant.toggle"))->trigger();
    window->resize(1512, 911);
    QCoreApplication::processEvents();
  }
  /// A structure of three members, in its editor.
  ui::TypeEditorTab* structure() const {
    auto changes = changeset::from_json(
        R"({"changeset": 1, "label": "A type", "items": [{"op": "type_define", "kind": "struct", "path": "/mine/made_here", "members": [{"type": "int"}, {"type": "char"}, {"type": "int"}]}]})");
    REQUIRE(changes);
    REQUIRE(tab->document()->apply_changeset(*changes));
    const program::DataTypeRecord* made = tab->document()->listing().types().listed_named("/mine/made_here");
    REQUIRE(made != nullptr);
    window->open_type_editor(tab->document().get(), nullptr, made->id);
    QCoreApplication::processEvents();
    for (ui::EditorTab* there : window->editor().all_tabs()) {
      if (auto* t = qobject_cast<ui::TypeEditorTab*>(there)) return t;
    }
    return nullptr;
  }
};

QToolButton* tool(const QWidget* in, const QString& command) {
  for (auto* b : in->findChildren<QToolButton*>(QStringLiteral("EditorTool"))) {
    if (b->accessibleName() == command) return b;
  }
  return nullptr;
}

}  // namespace

TEST_CASE("A structure's editor shows what can be done: buttons for the members, the rest in its menus, the header whole beside the code" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editors t(projects);
  ui::TypeEditorTab* editor = t.structure();
  REQUIRE(editor != nullptr);
  auto* table = editor->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  REQUIRE(table != nullptr);
  const int rows = table->model()->rowCount();
  QToolButton* remove = tool(editor, QStringLiteral("Delete Components"));
  REQUIRE(remove != nullptr);
  table->setCurrentIndex(table->model()->index(0, 1));
  editor->findChild<QLineEdit*>(QStringLiteral("TypeEditorDescription"))->setFocus();  // the keys elsewhere: it acts on the table still
  remove->click();
  QCoreApplication::processEvents();
  CHECK(table->model()->rowCount() != rows);
  // The table's own menu has them too.
  QStringList offered;
  QTimer look;
  QObject::connect(&look, &QTimer::timeout, &look, [&] {
    auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
    if (menu == nullptr) return;
    for (const QAction* a : menu->actions()) offered << a->text();
    look.stop();
    menu->close();
  });
  look.start(20);
  const QPoint at = table->visualRect(table->model()->index(0, 1)).center();
  QContextMenuEvent asked(QContextMenuEvent::Mouse, at, table->viewport()->mapToGlobal(at));
  QApplication::sendEvent(table->viewport(), &asked);
  CAPTURE(offered.join(QStringLiteral(" | ")).toStdString());
  for (const char* row : {"Delete Components", "Create Array…", "Create Pointer", "Unpackage Component", "Jump to Offset…"}) {
    CAPTURE(row);
    CHECK(offered.contains(QString::fromUtf8(row)));
  }
  // Beside another view, Apply and the evidence are in sight.
  editor->resize(700, 600);
  QCoreApplication::processEvents();
  for (const char* name : {"TypeEditorApply", "TypeEditorEvidenceToggle"}) {
    const auto* w = editor->findChild<QWidget*>(QLatin1String(name));
    REQUIRE(w != nullptr);
    CAPTURE(name);
    CHECK(editor->rect().contains(QRect(w->mapTo(editor, QPoint()), w->size())));
  }
  // A name that can't be says why by the field; Escape takes it back.
  auto* name = editor->findChild<QLineEdit*>(QStringLiteral("TypeEditorName"));
  auto* where = editor->findChild<QLabel*>(QStringLiteral("TypeEditorCategory"));
  const QString was = name->text(), place = where->text();
  name->setFocus();
  name->setText(QString());
  Q_EMIT name->editingFinished();
  CHECK(where->text() == QStringLiteral("Name is required."));
  QTest::keyClick(name, Qt::Key_Escape);
  CHECK(name->text() == was);
  CHECK(where->text() == place);
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) editor->grab().save(QString::fromLocal8Bit(shots) + QStringLiteral("/type-editor.png"));
}

TEST_CASE("Closing a type's editor asks once: its review, with Don't apply on it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editors t(projects);
  ui::TypeEditorTab* editor = t.structure();
  REQUIRE(editor != nullptr);
  REQUIRE(t.gui->store->set("data_types.editor.review_apply", true, settings::Scope::User));
  auto* table = editor->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  table->setCurrentIndex(table->model()->index(0, 1));
  tool(editor, QStringLiteral("Delete Components"))->click();
  QCoreApplication::processEvents();
  bool compared = false;
  const auto met = answer_modals({[&](QWidget* w) {
    compared = w->findChild<QWidget*>(QStringLiteral("TypeEditorReview")) != nullptr;
    click(QStringLiteral("Don't apply"))(w);
  }});
  CHECK(editor->settle());
  CHECK(compared);
  CHECK(met->titles.size() == 1);
  CHECK(met->stuck == 0);
  CHECK(met->extra == 0);
}

TEST_CASE("An enum with no values says so, and adds the first" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editors t(projects);
  ui::DataTypesPanel* panel = t.window->program_panels().data_types();
  REQUIRE(wait_for([&] { return panel->select(QStringLiteral("hello"), "/ELF"); }, 10000));
  panel->new_enum();
  QCoreApplication::processEvents();
  ui::EnumEditorTab* editor = nullptr;
  for (ui::EditorTab* there : t.window->editor().all_tabs()) {
    if (auto* e = qobject_cast<ui::EnumEditorTab*>(there)) editor = e;
  }
  REQUIRE(editor != nullptr);
  t.window->editor().show_tab(editor);
  QCoreApplication::processEvents();
  auto* none = editor->findChild<ui::EmptyState*>(QStringLiteral("EnumEditorEmpty"));
  REQUIRE(none != nullptr);
  CHECK(none->isVisible());
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) editor->grab().save(QString::fromLocal8Bit(shots) + QStringLiteral("/enum-editor-empty.png"));
  REQUIRE_FALSE(none->buttons().empty());
  none->buttons().front()->click();
  QCoreApplication::processEvents();
  CHECK_FALSE(none->isVisible());
}

TEST_CASE("Search is a row until its options are asked for, says how many are set, and offers what to do about no matches" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editors t(projects);
  t.window->commands().action(QStringLiteral("search.memory"))->trigger();
  QCoreApplication::processEvents();
  ui::SearchPanel* search = t.window->program_panels().search();
  REQUIRE(wait_for([&] { return search->isVisible(); }, 5000));
  auto* options = search->window()->findChild<QAbstractButton*>(QStringLiteral("SearchOptions"));
  REQUIRE(options != nullptr);
  CHECK(options->text() == QStringLiteral("Options"));
  QComboBox* regions = nullptr;
  for (auto* box : search->findChildren<QComboBox*>()) {
    if (box->findText(QStringLiteral("All blocks")) >= 0) regions = box;
  }
  REQUIRE(regions != nullptr);
  CHECK_FALSE(regions->isVisible());
  options->click();
  CHECK(regions->isVisible());
  regions->setCurrentIndex(regions->findText(QStringLiteral("Other blocks")));
  CHECK(options->text() == QStringLiteral("Options (1)"));
  // Nothing matches: the options cleared, and looked for again.
  search->set_mode(ui::SearchPanel::Mode::Bytes);
  search->set_text(QStringLiteral("de ad be ef de ad be ef 01 02 03"));
  search->search();
  REQUIRE(wait_for([&] { return !search->running(); }, 20000));
  QCoreApplication::processEvents();
  QStringList offered;
  for (const QAbstractButton* b : search->results().empty_rows()->buttons()) offered << b->text();
  CAPTURE(offered.join(QStringLiteral(" | ")).toStdString());
  CHECK(offered == QStringList{QStringLiteral("Search All Memory"), QStringLiteral("Clear the Options")});
  // In sight, in a dock as short as it starts: not only there.
  const ui::EmptyState* none = search->results().empty_rows();
  for (const QAbstractButton* b : none->buttons()) CHECK(none->rect().contains(QRect(b->mapTo(none, QPoint()), b->size())));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) search->grab().save(QString::fromLocal8Bit(shots) + QStringLiteral("/search-none.png"));
  if (offered.size() == 2) search->results().empty_rows()->buttons()[1]->click();
  REQUIRE(wait_for([&] { return !search->running(); }, 20000));
  CHECK(options->text() == QStringLiteral("Options"));
}

TEST_CASE("What a type editor's cell refuses stays in it to be put right; left for another place, the cell has what it had" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Editors t(projects);
  ui::TypeEditorTab* editor = t.structure();
  REQUIRE(editor != nullptr);
  t.window->editor().show_tab(editor);
  t.window->activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(t.window));
  // Types in the cell and presses `key`: the editor open on it after, if there is one.
  const auto type_in_cell = [](QTableView* table, const QPersistentModelIndex& at, const QString& text, Qt::Key key) {
    table->setFocus();
    table->setCurrentIndex(at);
    if (table->indexWidget(at) == nullptr) table->edit(at);
    auto* line = qobject_cast<QLineEdit*>(table->indexWidget(at));
    REQUIRE(line != nullptr);
    line->setFocus();
    line->selectAll();
    QTest::keyClicks(line, text);
    QTest::keyClick(line, key);
    QCoreApplication::processEvents();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    QCoreApplication::processEvents();
    return at.isValid() ? qobject_cast<QLineEdit*>(table->indexWidget(at)) : nullptr;
  };
  auto* members = editor->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  REQUIRE(members != nullptr);
  int type = -1;
  for (int c = 0; c < members->model()->columnCount(); ++c) {
    const QString title = members->model()->headerData(c, Qt::Horizontal).toString();
    if (title.contains(QStringLiteral("Type"))) type = c;
  }
  REQUIRE(type >= 0);
  const QPersistentModelIndex cell(members->model()->index(0, type));
  REQUIRE(cell.data().toString() == QStringLiteral("int"));
  // Every letter is the cell's, those that are the editor's own keys too (C clears, P makes a pointer).
  REQUIRE(t.window->commands().action(QStringLiteral("type_editor.clear"))->shortcuts().contains(QKeySequence(Qt::Key_C)));
  for (const Qt::Key key : {Qt::Key_Return, Qt::Key_Tab}) {
    CAPTURE(static_cast<int>(key));
    const QLineEdit* open = type_in_cell(members, cell, QStringLiteral("nosuchtype"), key);
    REQUIRE(open != nullptr);
    CHECK(open->text() == QStringLiteral("nosuchtype"));
    CHECK(open->hasFocus());
    CHECK(open->selectedText() == QStringLiteral("nosuchtype"));
    CHECK(cell.data().toString() == QStringLiteral("int"));
  }
  auto* status = editor->findChild<QLabel*>(QStringLiteral("TypeEditorStatus"));
  REQUIRE(status != nullptr);
  CHECK(status->text().isEmpty());  // said under the cell
  auto* why = members->viewport()->findChild<QLabel*>(QStringLiteral("CellProblem"));
  REQUIRE(why != nullptr);
  CHECK(why->isVisible());
  CHECK(why->text().contains(QStringLiteral("nosuchtype")));
  if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) editor->grab().save(QString::fromLocal8Bit(shots) + QStringLiteral("/type-editor-refused.png"));
  // Left for another place: closed, with what it had.
  editor->findChild<QLineEdit*>(QStringLiteral("TypeEditorDescription"))->setFocus();
  CHECK(wait_for([&] { return members->indexWidget(cell) == nullptr; }, 2000));
  CHECK(cell.data().toString() == QStringLiteral("int"));
  // Put right, it's taken.
  CHECK(type_in_cell(members, cell, QStringLiteral("uint"), Qt::Key_Return) == nullptr);
  CHECK(members->model()->index(0, type).data().toString() == QStringLiteral("uint"));

  ui::DataTypesPanel* panel = t.window->program_panels().data_types();
  REQUIRE(wait_for([&] { return panel->select(QStringLiteral("hello"), "/ELF"); }, 10000));
  panel->new_enum();
  QCoreApplication::processEvents();
  ui::EnumEditorTab* numbers = nullptr;
  for (ui::EditorTab* there : t.window->editor().all_tabs()) {
    if (auto* e = qobject_cast<ui::EnumEditorTab*>(there)) numbers = e;
  }
  REQUIRE(numbers != nullptr);
  t.window->editor().show_tab(numbers);
  numbers->add_value();
  auto* values = numbers->findChild<QTableView*>(QStringLiteral("EnumEditorTable"));
  REQUIRE(values != nullptr);
  REQUIRE(values->model()->rowCount() == 1);
  if (auto* line = qobject_cast<QLineEdit*>(values->indexWidget(values->currentIndex()))) QTest::keyClick(line, Qt::Key_Escape);
  QCoreApplication::processEvents();
  const QPersistentModelIndex value(values->model()->index(0, 1));
  const QString had = value.data().toString();
  const QLineEdit* open = type_in_cell(values, value, QStringLiteral("0xfffffffffff"), Qt::Key_Return);
  REQUIRE(open != nullptr);
  CHECK(open->text() == QStringLiteral("0xfffffffffff"));
  CHECK(value.data().toString() == had);
  CHECK(type_in_cell(values, value, QStringLiteral("5"), Qt::Key_Return) == nullptr);
  CHECK(values->model()->index(0, 1).data().toString() == QStringLiteral("0x5"));
}
