// The editors: a structure's and an enum's, a script's find, a container's preview and a Function ID
// database, as they're used with the keyboard and at the widths a tab gets.
#include <QCheckBox>
#include <QComboBox>
#include <QFrame>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QSpinBox>
#include <QTableView>
#include <QToolButton>
#include <QTreeView>

#include <array>
#include <cstdio>
#include <cstring>

#include "geryon/changeset/schema.hh"
#include "geryon/formats/fid/fid.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/code_editor_tab.hh"
#include "geryon/ui/container_tab.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/enum_editor_tab.hh"
#include "geryon/ui/fid_tab.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/type_editor_tab.hh"
#include "type_editor/bitfield_dialog.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

constexpr int kNarrow = 320;  ///< what any tab can be made as narrow as

struct TypeEditors : Talk {
  explicit TypeEditors(const std::filesystem::path& projects, bool c = false) : Talk(projects) {
    REQUIRE(gui->store->set("data_types.editor.review_apply", false, settings::Scope::User));
    REQUIRE(gui->store->set("data_types.editor.c_view", c, settings::Scope::User));
    window->commands().action(QStringLiteral("assistant.toggle"))->trigger();
    window->resize(1512, 911);
    window->activateWindow();
    REQUIRE(QTest::qWaitForWindowActive(window));
  }
  template <class Tab>
  [[nodiscard]] Tab* front() const {
    Tab* found = nullptr;
    for (ui::EditorTab* there : window->editor().all_tabs()) {
      if (auto* t = qobject_cast<Tab*>(there)) found = t;
    }
    return found;
  }
  /// A type made in the program and opened in its editor.
  std::int64_t make(const std::string& item, const std::string& path) const {
    auto changes = changeset::from_json(R"({"changeset": 1, "label": "A type", "items": [)" + item + "]}");
    REQUIRE(changes);
    REQUIRE(tab->document()->apply_changeset(*changes));
    const program::DataTypeRecord* made = tab->document()->listing().types().listed_named(path);
    REQUIRE(made != nullptr);
    return made->id;
  }
  ui::TypeEditorTab* structure(const std::string& members = R"({"type": "int", "name": "first"}, {"type": "char", "name": "second"}, {"type": "int", "name": "third"})") const {
    window->open_type_editor(tab->document().get(), nullptr, make(R"({"op": "type_define", "kind": "struct", "path": "/mine/made_here", "members": [)" + members + "]}", "/mine/made_here"));
    settle_events();
    return front<ui::TypeEditorTab>();
  }
  ui::EnumEditorTab* numbers() const {
    window->open_type_editor(tab->document().get(), nullptr,
                             make(R"({"op": "type_define", "kind": "enum", "path": "/mine/numbers", "length": 4, "values": [{"name": "ONE", "value": 1}, {"name": "TWO", "value": 2}]})", "/mine/numbers"));
    settle_events();
    return front<ui::EnumEditorTab>();
  }
  static void settle_events() {
    for (int i = 0; i < 6; ++i) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    QCoreApplication::processEvents();
  }
};

/// Types in a cell and presses `key`: the editor open on it after, if there is one.
QLineEdit* type_in(QTableView* table, const QPersistentModelIndex& at, const QString& text, Qt::Key key) {
  table->setFocus();
  table->setCurrentIndex(at);
  if (table->indexWidget(at) == nullptr) table->edit(at);
  auto* line = qobject_cast<QLineEdit*>(table->indexWidget(at));
  REQUIRE(line != nullptr);
  line->setFocus();
  line->selectAll();
  QTest::keyClicks(line, text);
  QTest::keyClick(line, key);
  TypeEditors::settle_events();
  return at.isValid() ? qobject_cast<QLineEdit*>(table->indexWidget(at)) : nullptr;
}

int column_of(const QAbstractItemModel* model, const char* title) {
  for (int c = 0; c < model->columnCount(); ++c) {
    if (model->headerData(c, Qt::Horizontal).toString() == QLatin1String(title)) return c;
  }
  return -1;
}

/// The words in sight right under a cell: a label within a few pixels of its lower edge.
QString under(const QTableView* table, const QModelIndex& at) {
  const QRect cell(table->viewport()->mapToGlobal(table->visualRect(at).topLeft()), table->visualRect(at).size());
  for (const QLabel* l : table->window()->findChildren<QLabel*>()) {
    if (!l->isVisible() || l->text().isEmpty()) continue;
    const QRect r(l->mapToGlobal(QPoint()), l->size());
    if (r.top() >= cell.bottom() - 2 && r.top() <= cell.bottom() + 16 && r.left() < cell.right() && r.right() > cell.left()) return l->text();
  }
  return {};
}

/// A tar of `files`, as plain as they come.
std::string tar(const std::vector<std::pair<std::string, std::string>>& files) {
  std::string out;
  for (const auto& [name, text] : files) {
    std::array<char, 512> head{};
    std::memcpy(head.data(), name.data(), name.size());
    std::snprintf(head.data() + 100, 8, "%07o", 0644);
    std::snprintf(head.data() + 108, 8, "%07o", 0);
    std::snprintf(head.data() + 116, 8, "%07o", 0);
    std::snprintf(head.data() + 124, 12, "%011o", static_cast<unsigned>(text.size()));
    std::snprintf(head.data() + 136, 12, "%011o", 0U);
    std::memset(head.data() + 148, ' ', 8);
    head[156] = '0';
    std::memcpy(head.data() + 257, "ustar\0" "00", 8);
    unsigned sum = 0;
    for (const char c : head) sum += static_cast<unsigned char>(c);
    std::snprintf(head.data() + 148, 8, "%06o", sum);
    out.append(head.data(), head.size());
    out += text;
    out.append((512 - text.size() % 512) % 512, '\0');
  }
  out.append(1024, '\0');
  return out;
}

ui::ContainerTab* archive(const Gui& gui, TempDir& d) {
  d.write("pack.tar", tar({{"one.txt", "the first\n"}, {"two.txt", "the second\n"}, {"three.txt", "the third\n"}}));
  ui::ContainerTab* tab = gui.window->open_container(QString::fromStdString((d.path() / "pack.tar").string()));
  REQUIRE(tab != nullptr);
  REQUIRE(wait_for([&] { return tab->rows().size() == 3 && tab->kinds_known(); }));
  return tab;
}

std::filesystem::path fid_database(TempDir& d) {
  namespace fid = formats::fid;
  const std::filesystem::path file = d.path() / "made.fidb";
  auto w = fid::Writer::create();
  REQUIRE(w);
  auto lib = w->add_library("libc", "1", "x64", "12.2", "x86:LE:64:default", 1, 4, "", "");
  REQUIRE(lib);
  const std::string longest = "?" + std::string(900, 'x') + "@@YAXXZ";
  for (int i = 0; i < 1200; ++i) {
    REQUIRE(w->add_function(*lib, fid::HashQuad{12, 77 + i, 3, -5}, i == 0 ? longest : "f" + std::to_string(i), 0x1000 + 16 * i, "/libc/some/folder/memcpy.o", true));
  }
  REQUIRE(w->save_packed(file));
  return file;
}

}  // namespace

TEST_CASE("The keyboard is the table's again after a type's cell is changed, and after Apply and Undo" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  TypeEditors t(projects);
  ui::TypeEditorTab* editor = t.structure();
  REQUIRE(editor != nullptr);
  auto* table = editor->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  REQUIRE(table != nullptr);
  const int name = column_of(table->model(), "Name");
  CHECK(type_in(table, table->model()->index(0, name), QStringLiteral("length"), Qt::Key_Return) == nullptr);
  CHECK(table->model()->index(0, name).data().toString() == QStringLiteral("length"));
  CHECK(t.window->focusWidget() == table);
  CHECK(table->currentIndex() == table->model()->index(0, name));
  QTest::keyClick(t.window->focusWidget() != nullptr ? t.window->focusWidget() : t.window, Qt::Key_Down);
  CHECK(table->currentIndex().row() == 1);
  // Apply goes off as it's done, with the keys on it.
  auto* apply = editor->findChild<QPushButton*>(QStringLiteral("TypeEditorApply"));
  REQUIRE(apply->isEnabled());
  apply->setFocus();
  apply->click();
  TypeEditors::settle_events();
  CHECK_FALSE(apply->isEnabled());
  CHECK(t.window->focusWidget() == table);
  CHECK(type_in(table, table->model()->index(1, name), QStringLiteral("flag"), Qt::Key_Return) == nullptr);
  editor->undo();
  TypeEditors::settle_events();
  CHECK(t.window->focusWidget() == table);

  ui::EnumEditorTab* numbers = t.numbers();
  REQUIRE(numbers != nullptr);
  auto* values = numbers->findChild<QTableView*>(QStringLiteral("EnumEditorTable"));
  REQUIRE(values != nullptr);
  CHECK(type_in(values, values->model()->index(0, 0), QStringLiteral("UNO"), Qt::Key_Return) == nullptr);
  CHECK(values->model()->index(0, 0).data().toString() == QStringLiteral("UNO"));
  CHECK(t.window->focusWidget() == values);
  QTest::keyClick(t.window->focusWidget() != nullptr ? t.window->focusWidget() : t.window, Qt::Key_Down);
  CHECK(values->currentIndex().row() == 1);
  // Tab goes on to the next cell of the row, whichever it was typed in.
  (void)type_in(values, values->model()->index(1, 1), QStringLiteral("7"), Qt::Key_Tab);
  CHECK(values->currentIndex() == values->model()->index(1, 2));
}

TEST_CASE("A structure's cell is applied as it's changed where the setting says so, as its commands are" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  TypeEditors t(projects);
  REQUIRE(t.gui->store->set("data_types.editor.apply_as_you_type", true, settings::Scope::User));
  ui::TypeEditorTab* editor = t.structure();
  REQUIRE(editor != nullptr);
  auto* table = editor->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  REQUIRE(table != nullptr);
  const int name = column_of(table->model(), "Name");
  CHECK(type_in(table, table->model()->index(0, name), QStringLiteral("length"), Qt::Key_Return) == nullptr);
  CHECK_FALSE(editor->has_changes());
  const program::DataTypeRecord* made = t.tab->document()->listing().types().listed_named("/mine/made_here");
  REQUIRE(made != nullptr);
  CHECK(std::ranges::any_of(made->components, [](const program::TypeComponent& c) { return c.name == "length"; }));
  CHECK(t.window->focusWidget() == table);
}

TEST_CASE("What a type's cell refuses is said under the cell, and gone with Escape or a good edit" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  TypeEditors t(projects);
  ui::TypeEditorTab* editor = t.structure();
  REQUIRE(editor != nullptr);
  auto* table = editor->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  auto* status = editor->findChild<QLabel*>(QStringLiteral("TypeEditorStatus"));
  const int type = column_of(table->model(), "Type"), name = column_of(table->model(), "Name");
  QLineEdit* open = type_in(table, table->model()->index(0, type), QStringLiteral("Poixyz"), Qt::Key_Return);
  REQUIRE(open != nullptr);
  CHECK(open->property("error").toBool());
  CHECK(under(table, table->model()->index(0, type)).contains(QStringLiteral("Poixyz")));
  CHECK(status->text().isEmpty());  // said once
  QTest::keyClick(open, Qt::Key_Escape);
  TypeEditors::settle_events();
  CHECK(under(table, table->model()->index(0, type)).isEmpty());
  CHECK(type_in(table, table->model()->index(1, name), QStringLiteral("good"), Qt::Key_Return) == nullptr);
  CHECK(status->text().isEmpty());

  // A number out of an enum's range is told in the numbers the table has.
  ui::EnumEditorTab* numbers = t.numbers();
  REQUIRE(numbers != nullptr);
  auto* values = numbers->findChild<QTableView*>(QStringLiteral("EnumEditorTable"));
  REQUIRE(type_in(values, values->model()->index(0, 1), QStringLiteral("0x1ffffffff"), Qt::Key_Return) != nullptr);
  const QString why = under(values, values->model()->index(0, 1));
  CAPTURE(why.toStdString());
  CHECK(why.contains(QStringLiteral("0xffffffff")));
  CHECK_FALSE(why.contains(QStringLiteral("4294967295")));
  CHECK(type_in(values, values->model()->index(0, 0), QStringLiteral("TWO"), Qt::Key_Return) != nullptr);
  CHECK(under(values, values->model()->index(0, 0)).contains(QStringLiteral("TWO")));
}

TEST_CASE("What a type's C refuses is marked and quoted at its own line, and Add Bitfield says why it's off" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  TypeEditors t(projects, true);
  ui::TypeEditorTab* editor = t.structure();
  REQUIRE(editor != nullptr);
  auto* c = editor->findChild<QPlainTextEdit*>(QStringLiteral("TypeEditorC"));
  auto* problem = editor->findChild<QLabel*>(QStringLiteral("TypeEditorCProblem"));
  REQUIRE(c != nullptr);
  // The name begins on the first line, where it's in sight; nothing but the types' own names after it.
  const QString text = c->toPlainText();
  CAPTURE(text.toStdString());
  CHECK(text.startsWith(QStringLiteral("struct made_here {")));
  c->setFocus();
  c->setPlainText(text + QStringLiteral("\nint x\n"));
  REQUIRE(wait_for([&] { return problem->isVisible(); }, 5000));
  const int line = static_cast<int>((text + QStringLiteral("\nint x")).count(QLatin1Char('\n'))) + 1;
  CAPTURE(problem->text().toStdString());
  CHECK(problem->text().startsWith(QStringLiteral("Line %1: ").arg(line)));
  CHECK(problem->text().contains(QStringLiteral("int x")));
  CHECK_FALSE(problem->text().contains(QLatin1Char('\n')));
  CHECK(problem->property("error").toBool());
  c->setPlainText(text);
  editor->focus_view();
  TypeEditors::settle_events();
  // Off while the structure is packed, saying what to do instead.
  QToolButton* bits = nullptr;
  for (auto* b : editor->findChildren<QToolButton*>(QStringLiteral("EditorTool"))) {
    if (b->accessibleName().startsWith(QStringLiteral("Add Bitfield"))) bits = b;
  }
  REQUIRE(bits != nullptr);
  const bool packed = editor->findChild<QComboBox*>(QStringLiteral("TypeEditorPack"))->currentIndex() != 0;
  CHECK(bits->isEnabled() == !packed);
  auto* pack = editor->findChild<QComboBox*>(QStringLiteral("TypeEditorPack"));
  pack->setCurrentIndex(packed ? 0 : 1);
  Q_EMIT pack->activated(packed ? 0 : 1);
  TypeEditors::settle_events();
  CHECK(bits->isEnabled() == packed);
  if (!bits->isEnabled()) CHECK(bits->toolTip().contains(QStringLiteral("packed")));
}

TEST_CASE("Add Bitfield's strip has each byte's number over that byte") {
  Gui gui;
  ui::BitFieldDialog dialog({}, std::nullopt, 0, [](const QString&) { return 4; }, {}, gui.window.get());
  dialog.show();
  QCoreApplication::processEvents();
  auto* strip = dialog.findChild<QWidget*>(QStringLiteral("TypeEditorBitStrip"));
  REQUIRE(strip != nullptr);
  const QImage shot = strip->grab().toImage();
  const double scale = shot.devicePixelRatio();
  const QRgb ground = shot.pixel(0, 0);
  // Its 32 bits: byte 3 at the left, byte 0 at the right, a number centered over each.
  const double byte = (strip->width() - 2) / 4.0;
  for (int b = 0; b < 4; ++b) {
    int first = -1, last = -1;
    for (int x = static_cast<int>((1 + b * byte) * scale) + 1; x < static_cast<int>((1 + (b + 1) * byte) * scale) - 1; ++x) {
      for (int y = 0; y < static_cast<int>(13 * scale); ++y) {
        if (shot.pixel(x, y) == ground) continue;
        first = first < 0 ? x : first;
        last = x;
      }
    }
    CAPTURE(3 - b);
    CHECK(first >= 0);
    CHECK(std::abs((first + last) / 2.0 / scale - (1 + (b + 0.5) * byte)) < 3);
  }
}

TEST_CASE("A container's preview is of the file that was clicked") {
  Gui gui;
  TempDir d;
  gui.window->resize(1400, 900);
  gui.window->show();
  ui::ContainerTab* tab = archive(gui, d);
  QCoreApplication::processEvents();
  QTreeView* view = tab->table().view();
  const auto button = [&](const char* words) {
    for (auto* b : tab->findChildren<QAbstractButton*>()) {
      if (b->text().startsWith(QLatin1String(words)) || b->accessibleName().startsWith(QLatin1String(words))) return b;
    }
    return static_cast<QAbstractButton*>(nullptr);
  };
  // Nothing chosen: what needs a file is off, and what was copied before stays.
  REQUIRE(button("Import") != nullptr);
  REQUIRE(button("Copy FSRL") != nullptr);
  view->selectionModel()->clear();
  QCoreApplication::processEvents();
  CHECK_FALSE(button("Import")->isEnabled());
  CHECK_FALSE(button("Copy FSRL")->isEnabled());
  for (const int row : {1, 0, 2, 1}) {
    const QModelIndex at = view->model()->index(row, 0);
    QTest::mouseClick(view->viewport(), Qt::LeftButton, {}, view->visualRect(at).center());
    QCoreApplication::processEvents();
    const QString path = QStringLiteral("/") + at.data().toString();
    CAPTURE(path.toStdString());
    CHECK(tab->preview_text().startsWith(path + QLatin1Char('\n')));
  }
  CHECK(button("Import")->isEnabled());
}

TEST_CASE("A file that's no container opens no tab: it's said, with importing it as the way on") {
  Gui gui;
  TempDir d;
  gui.window->show();
  d.write("fake.gar", "just some text\n");
  const std::size_t before = gui.window->editor().all_tabs().size();
  ui::ContainerTab* tab = gui.window->open_container(QString::fromStdString((d.path() / "fake.gar").string()));
  CHECK(tab == nullptr);
  CHECK(gui.window->editor().all_tabs().size() == before);
  bool said = false;
  for (const QLabel* l : gui.window->findChildren<QLabel*>(QStringLiteral("ToastText"))) said = said || l->text().contains(QStringLiteral("fake.gar isn't a container"));
  CHECK(said);
}

TEST_CASE("A search in a script that finds nothing leaves the caret, and says so beside its field") {
  Gui gui;
  TempDir d;
  std::string lines;
  for (int i = 1; i <= 40; ++i) lines += "line_" + std::to_string(i) + " = " + (i % 10 == 0 ? "ten" : "one") + "\n";
  d.write("s.txt", lines);
  gui.window->resize(1200, 800);
  gui.window->show();
  ui::CodeEditorTab* code = gui.window->open_code_editor(d.path() / "s.txt", 10);
  REQUIRE(code != nullptr);
  CHECK(code->current_line() == 10);
  CHECK_FALSE(code->find_next(QStringLiteral("nosuchword")));
  CHECK(code->current_line() == 10);
  code->show_find(false);
  ui::FindBar* bar = code->find_bar();
  REQUIRE(bar != nullptr);
  CHECK(bar->isVisible());
  QTest::keyClicks(bar->field(), QStringLiteral("nosuchword"));
  QTest::keyClick(bar->field(), Qt::Key_Return);
  CHECK(bar->status() == QStringLiteral("No matches"));
  CHECK(code->current_line() == 10);
  bar->field()->selectAll();
  QTest::keyClicks(bar->field(), QStringLiteral("ten"));
  QTest::keyClick(bar->field(), Qt::Key_Return);
  CAPTURE(bar->status().toStdString());
  CHECK(bar->status().contains(QStringLiteral("of 4")));
  CHECK(code->current_line() % 10 == 0);
  // It's over the text's upper right corner, as the code views' is.
  auto* text = code->findChild<QPlainTextEdit*>();
  CHECK(bar->mapTo(code, QPoint()).y() < text->mapTo(code, QPoint(0, text->height() / 3)).y());
  QTest::keyClick(bar->field(), Qt::Key_Escape);
  CHECK_FALSE(bar->isVisible());
  // Replacing says how many there.
  code->show_find(true);
  CHECK(code->replace_all(QStringLiteral("ten"), QStringLiteral("10")) == 4);
}

TEST_CASE("Any editor can be as narrow as half a small window, a type's size whole in it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  TypeEditors t(projects);
  TempDir d;
  ui::TypeEditorTab* editor = t.structure();
  ui::EnumEditorTab* numbers = t.numbers();
  d.write("s.py", "print(1)\n");
  std::vector<std::pair<std::string, QWidget*>> all = {{"structure", editor}, {"enum", numbers}};
  all.emplace_back("script", t.window->open_code_editor(d.path() / "s.py", 1));
  all.emplace_back("container", archive(*t.gui, d));
  all.emplace_back("function id", t.window->open_fid(fid_database(d)));
  for (const auto& [what, tab] : all) {
    CAPTURE(what);
    REQUIRE(tab != nullptr);
    CHECK(tab->minimumSizeHint().width() <= kNarrow);
  }
  // Also with the note on a field whose type a template of a long name has too.
  (void)t.make(R"({"op": "type_define", "kind": "struct", "path": "/mine/part", "members": [{"type": "int", "name": "n"}]})", "/mine/part");
  const std::string named = "/mine/__normal_iterator<zoo::Animal*_const*,_std::vector<zoo::Animal*,_std::allocator<zoo::Animal*>_>_>";
  (void)t.make(R"({"op": "type_define", "kind": "struct", "path": ")" + named + R"(", "members": [{"type": "/mine/part", "name": "held"}]})", named);
  t.window->open_type_editor(t.tab->document().get(), nullptr,
                             t.make(R"({"op": "type_define", "kind": "struct", "path": "/mine/holder", "members": [{"type": "/mine/part", "name": "held"}]})", "/mine/holder"));
  TypeEditors::settle_events();
  auto* holder = qobject_cast<ui::TypeEditorTab*>(t.window->editor().current_page());
  REQUIRE(holder != nullptr);
  auto* rows = holder->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  rows->setCurrentIndex(rows->model()->index(0, 0));
  const auto* note = holder->findChild<QFrame*>(QStringLiteral("TypeEditorSharedBar"));
  REQUIRE(wait_for([&] { return !note->isHidden(); }, 5000));
  CHECK(holder->minimumSizeHint().width() <= kNarrow);
  t.window->editor().show_tab(editor);
  auto* size = editor->findChild<QLineEdit*>(QStringLiteral("TypeEditorSize"));
  const auto* fixed = editor->findChild<QSpinBox*>(QStringLiteral("TypeEditorAlignValue"));
  for (const int width : {561, 760, 1000}) {
    editor->setParent(nullptr);
    editor->resize(width, 600);
    editor->show();
    QCoreApplication::processEvents();
    CAPTURE(width);
    CHECK(size->width() >= size->fontMetrics().horizontalAdvance(QStringLiteral("0x00000018")));
    CHECK_FALSE(fixed->isVisible());  // the alignment isn't an explicit one
    // Nothing of the header is past the tab's edge.
    for (const auto* w : editor->findChildren<QWidget*>()) {
      if (!w->isVisible() || w->window() != editor || (qobject_cast<const QAbstractButton*>(w) == nullptr && qobject_cast<const QComboBox*>(w) == nullptr)) continue;
      CAPTURE(w->objectName().toStdString());
      CHECK(editor->rect().contains(QRect(w->mapTo(editor, QPoint()), w->size())));
    }
  }
  editor->setParent(t.window);  // goes with it: a window left on screen has the next test's pointer
}

TEST_CASE("A type opened with its C beside it has its table at the first column" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  TypeEditors t(projects, true);
  ui::TypeEditorTab* editor = t.structure();
  REQUIRE(editor != nullptr);
  TypeEditors::settle_events();
  const auto* table = editor->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  CHECK(table->horizontalScrollBar()->value() == 0);
  // In half a window too the table has its columns in view beside the C: a field's name, a value's number.
  const std::vector<std::tuple<QWidget*, const char*, const char*>> both = {{editor, "TypeEditorTable", "Name"}, {t.numbers(), "EnumEditorTable", "Value"}};
  for (const auto& [tab, name, column] : both) {
    CAPTURE(name);
    tab->setParent(nullptr);
    tab->resize(561, 600);
    tab->show();
    QCoreApplication::processEvents();
    const auto* grid = tab->findChild<QTableView*>(QLatin1String(name));
    CHECK(tab->findChild<QPlainTextEdit*>(QStringLiteral("TypeEditorC"))->isVisible());
    const int at = column_of(grid->model(), column);
    REQUIRE(at >= 0);
    CHECK(grid->columnViewportPosition(at) + 40 <= grid->viewport()->width());
    tab->setParent(t.window);
  }
}

TEST_CASE("A new structure opens with its name chosen, and says what to do first" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  TypeEditors t(projects);
  ui::DataTypesPanel* panel = t.window->program_panels().data_types();
  REQUIRE(wait_for([&] { return panel->select(QStringLiteral("hello"), "/ELF"); }, 10000));
  for (const bool is_enum : {true, false}) {
    CAPTURE(is_enum);
    is_enum ? panel->new_enum() : panel->new_structure();
    TypeEditors::settle_events();
    auto* name = t.window->findChild<QLineEdit*>(is_enum ? QStringLiteral("EnumEditorName") : QStringLiteral("TypeEditorName"));
    REQUIRE(name != nullptr);
    CHECK(t.window->focusWidget() == name);
    CHECK(name->selectedText() == name->text());
  }
  auto* editor = t.front<ui::TypeEditorTab>();
  REQUIRE(editor != nullptr);
  auto* none = editor->findChild<ui::EmptyState*>(QStringLiteral("TypeEditorEmpty"));
  REQUIRE(none != nullptr);
  CHECK(none->isVisible());
  CHECK(none->title() == QStringLiteral("No fields yet"));
  REQUIRE_FALSE(none->buttons().empty());
  none->buttons().front()->click();
  TypeEditors::settle_events();
  CHECK_FALSE(none->isVisible());
  auto* table = editor->findChild<QTableView*>(QStringLiteral("TypeEditorTable"));
  const int type = column_of(table->model(), "Type");
  REQUIRE(table->indexWidget(table->model()->index(0, type)) != nullptr);
  CHECK(type_in(table, table->model()->index(0, type), QStringLiteral("int"), Qt::Key_Return) == nullptr);
  CHECK_FALSE(none->isVisible());
  CHECK(table->model()->index(0, type).data().toString() == QStringLiteral("int"));
}

TEST_CASE("A Function ID database's columns are in view, whatever the longest name in it") {
  Gui gui;
  TempDir d;
  gui.window->resize(1400, 900);
  gui.window->show();
  ui::FidTab* tab = gui.window->open_fid(fid_database(d));
  REQUIRE(tab != nullptr);
  TypeEditors::settle_events();
  QStringList seen;
  for (auto* header : tab->findChildren<QHeaderView*>()) {
    if (header->orientation() != Qt::Horizontal || !header->isVisible()) continue;
    CHECK(header->length() <= header->viewport()->width());  // nothing to scroll sideways for
    for (int c = 0; c < header->count(); ++c) {
      if (header->isSectionHidden(c)) continue;
      const QString title = header->model()->headerData(c, Qt::Horizontal).toString();
      if (header->sectionViewportPosition(c) + 20 < header->viewport()->width()) seen << title;
    }
  }
  CAPTURE(seen.join(QStringLiteral(" | ")).toStdString());
  CHECK(seen.contains(QStringLiteral("Domain Path")));
  CHECK(seen.contains(QStringLiteral("Full Hash")));
  // Counts as every table writes them.
  bool counted = false;
  for (const QLabel* l : tab->findChildren<QLabel*>()) counted = counted || (l->isVisible() && l->text().contains(QStringLiteral("1,200")));
  CHECK(counted);
}
