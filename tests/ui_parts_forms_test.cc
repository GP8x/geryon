// The forms: where each says what's wrong, that nothing in them is cut or squeezed, and what each
// shows of what it's asked about.
#include <doctest/doctest.h>

#include <QAbstractItemView>
#include <QAbstractSpinBox>
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QDirIterator>
#include <QFile>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>
#include <QStyle>
#include <QStyleOptionButton>
#include <QTableView>
#include <QTextBrowser>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>

#include <algorithm>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "card_frame.hh"
#include "export_dialog.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/archive.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/finder_rows.hh"
#include "geryon/ui/first_run.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/native_import_dialog.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ghidra_fixture.hh"
#include "test_paths.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::ScopedEnv;
using geryon::test::TempDir;
using test::answer_modals;
using test::press;

namespace {

QString text_of(const std::filesystem::path& path) { return QString::fromStdString(path.string()); }

/// A form follows its text one layout after another.
void settle() {
  for (int i = 0; i < 5; ++i) {
    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();
  }
}

/// `child`'s box in its window.
QRect in_window(const QWidget* child) { return {child->mapTo(child->window(), QPoint(0, 0)), child->size()}; }

/// Where a button's icon or words begin: at its edge, or past its padding while it has no edge.
int seen_left(const QPushButton* button) {
  const int left = in_window(button).left();
  if (!button->property("quiet").toBool()) return left;
  QStyleOptionButton opt;
  opt.initFrom(button);
  return left + button->style()->subElementRect(QStyle::SE_PushButtonContents, &opt, button).left();
}

bool inside(const QWidget* w, std::initializer_list<const char*> names) {
  for (; w != nullptr; w = w->parentWidget()) {
    if (std::ranges::any_of(names, [&](const char* name) { return w->objectName() == QLatin1String(name); })) return true;
  }
  return false;
}

/// Whether a label's words are cut. One that shortens them itself has the whole in its tip.
bool is_cut(const QLabel* label) {
  if (label->wordWrap()) return label->height() < label->heightForWidth(label->width());
  if (!label->toolTip().isEmpty()) return false;
  if (label->textFormat() != Qt::PlainText && Qt::mightBeRichText(label->text())) return label->width() < label->sizeHint().width();
  const QSize words = label->fontMetrics().size(0, label->text());
  return label->contentsRect().width() < words.width() || label->contentsRect().height() < label->fontMetrics().height();
}

/// What doesn't stand in a form or a card as it's asked to, a line each: 24 px at both sides, words
/// and fields whole, nothing over anything else, a button for Enter, and what's wrong said in
/// one of its places.
QStringList faults_of(const QWidget* dialog) {
  constexpr int kSide = 24;
  constexpr int kReach = 12;  // as near to the side as a row's block reaches
  QStringList out;
  const QRect card = ui::card_face(dialog);
  const auto named = [](const QWidget* w) {
    QString words = w->objectName();
    if (const auto* b = qobject_cast<const QAbstractButton*>(w)) words += QStringLiteral(" \"%1\"").arg(b->text());
    if (const auto* l = qobject_cast<const QLabel*>(w)) words += QStringLiteral(" \"%1\"").arg(l->text().left(60));
    return QStringLiteral("%1 %2 %3x%4").arg(QString::fromLatin1(w->metaObject()->className()), words).arg(w->width()).arg(w->height());
  };
  // In sight: not scrolled away.
  const auto seen = [dialog](const QWidget* w) { return w->isVisible() && w->window() == dialog && !w->visibleRegion().isEmpty(); };
  const auto* close = dialog->findChild<QToolButton*>(QStringLiteral("CardClose"));
  if (close != nullptr && seen(close) && card.right() - in_window(close).right() != kSide) {
    out << QStringLiteral("the × is %1 px from the side").arg(card.right() - in_window(close).right());
  }
  // The foot: the lowest row of buttons.
  std::vector<QPushButton*> foot;
  int lowest = 0;
  const auto buttons = dialog->findChildren<QPushButton*>();
  for (const QPushButton* b : buttons) {
    if (seen(b)) lowest = std::max(lowest, in_window(b).center().y());
  }
  for (QPushButton* b : buttons) {
    if (seen(b) && std::abs(in_window(b).center().y() - lowest) < 6) foot.push_back(b);
  }
  std::ranges::sort(foot, {}, [](const QPushButton* b) { return in_window(b).left(); });
  if (!foot.empty()) {
    if (const int right = card.right() - in_window(foot.back()).right(); right != kSide) out << QStringLiteral("the last button is %1 px from the side").arg(right);
    // The first is an act of its own where there's room after it; else it's one of those at the right.
    if (foot.size() > 1 && in_window(foot[1]).left() - in_window(foot[0]).right() > kSide && seen_left(foot[0]) - card.left() != kSide) {
      out << QStringLiteral("the first act is %1 px from the side").arg(seen_left(foot[0]) - card.left());
    }
  }
  // Enter's button is one of those shown.
  if (const auto* form = qobject_cast<const ui::FormDialog*>(dialog)) {
    if (form->accept_button() != nullptr && !form->accept_button()->isVisible()) out << QStringLiteral("Enter's button isn't there");
  } else if (const QString enter = dialog->property("enter").toString();
             !enter.isEmpty() && std::ranges::none_of(buttons, [&](const QPushButton* b) { return b->isVisible() && b->text() == enter; })) {
    out << QStringLiteral("Enter's button \"%1\" isn't there").arg(enter);
  }
  for (const QWidget* w : dialog->findChildren<QWidget*>()) {
    if (!seen(w)) continue;
    const auto* label = qobject_cast<const QLabel*>(w);
    const bool words = label != nullptr && !label->text().isEmpty();
    const bool control = qobject_cast<const QAbstractButton*>(w) != nullptr || qobject_cast<const QLineEdit*>(w) != nullptr || qobject_cast<const QComboBox*>(w) != nullptr;
    if (!words && !control) continue;
    // A list's or a table's own parts, and a field's, are theirs to lay out.
    bool within = false;
    for (const QWidget* p = w->parentWidget(); p != nullptr && p != dialog; p = p->parentWidget()) {
      within = within || qobject_cast<const QAbstractItemView*>(p) != nullptr || qobject_cast<const QLineEdit*>(p) != nullptr || qobject_cast<const QAbstractSpinBox*>(p) != nullptr ||
               qobject_cast<const QAbstractButton*>(p) != nullptr;
    }
    if (within) continue;
    const auto* button = qobject_cast<const QPushButton*>(w);
    const int left = (button != nullptr ? seen_left(button) : in_window(w).left()) - card.left(), right = card.right() - in_window(w).right();
    if (left < kReach || right < kReach) out << QStringLiteral("%1 is outside the margins: %2 and %3").arg(named(w)).arg(left).arg(right);
    // Words whole: as wide as they are, or as high as their lines; a field as high as what's typed.
    if (words) {
      if (is_cut(label)) out << QStringLiteral("%1 is cut").arg(named(w));
      if (label->property("error").toBool() && !inside(label, {"FormCheck", "FieldProblem", "PromptHint", "EditBoxError"})) out << QStringLiteral("%1 says what's wrong in a place of its own").arg(named(w));
    } else {
      if (button != nullptr && w->width() < w->sizeHint().width()) out << QStringLiteral("%1 is cut: it needs %2").arg(named(w)).arg(w->sizeHint().width());
      if (w->height() < w->fontMetrics().height()) out << QStringLiteral("%1 is squeezed: its line is %2").arg(named(w)).arg(w->fontMetrics().height());
    }
    // Nothing over its neighbors.
    for (const QWidget* other : w->parentWidget()->findChildren<QWidget*>(Qt::FindDirectChildrenOnly)) {
      if (other <= w || !seen(other) || !other->geometry().intersects(w->geometry())) continue;
      const auto* text = qobject_cast<const QLabel*>(other);
      if ((text != nullptr && !text->text().isEmpty()) || qobject_cast<const QAbstractButton*>(other) != nullptr || qobject_cast<const QLineEdit*>(other) != nullptr ||
          qobject_cast<const QComboBox*>(other) != nullptr) {
        out << QStringLiteral("%1 and %2 overlap").arg(named(w), named(other));
      }
    }
  }
  out.removeDuplicates();
  return out;
}

/// The forms of the app, by the names their constructors are given in the sources.
std::set<QString> forms_in_sources() {
  static const QRegularExpression kForm(QStringLiteral(R"re(FormDialog\s*\w*\([^;{]{0,80}?QStringLiteral\("([a-z_]+)"\))re"));
  std::set<QString> out;
  QDirIterator files(text_of(std::filesystem::path(test::tests_dir()) / "../libs/ui/src"), {QStringLiteral("*.cc")}, QDir::Files, QDirIterator::Subdirectories);
  while (files.hasNext()) {
    QFile file(files.next());
    if (!file.open(QIODevice::ReadOnly)) continue;
    const QString text = QString::fromUtf8(file.readAll());
    for (auto it = kForm.globalMatch(text); it.hasNext();) out.insert(it.next().captured(1));
  }
  return out;
}

/// Looks at every form and card that comes up while it lives, as it opens and at its smallest, and
/// closes it by Escape: what's wrong with each, by its name (a card's title).
class Looker : public QObject {
 public:
  Looker() {
    timer_.setInterval(5);
    connect(&timer_, &QTimer::timeout, this, [this] { look(); });
    timer_.start();
  }

  std::set<QString> met;                 ///< the forms' names
  int cards = 0;                         ///< the cards beside them
  std::map<QString, QStringList> faults;

 private:
  void look() {
    if (busy_) return;
    QWidget* top = QApplication::activePopupWidget();
    if (top == nullptr) top = QApplication::activeModalWidget();
    if (top == nullptr) {
      // One beside the window (a log) isn't modal.
      for (QWidget* w : QApplication::topLevelWidgets()) {
        if (w->isVisible() && qobject_cast<ui::FormDialog*>(w) != nullptr) top = w;
      }
    }
    if (top == nullptr || !top->isVisible()) return;
    busy_ = true;
    const QPointer<QWidget> w = top;
    const QString form = w->property("form").toString();
    const bool card = form.isEmpty() && ui::card_face(w) != w->rect() && qobject_cast<QDialog*>(w) != nullptr;
    if (!form.isEmpty() || card) {
      const QString name = !form.isEmpty() ? form : QStringLiteral("card: ") + w->windowTitle();
      if (!form.isEmpty()) met.insert(form);
      else ++cards;
      settle();
      const auto note = [&](const QString& when, const QStringList& wrong) {
        QStringList& said = faults[name];
        for (const QString& line : wrong) said << when + line;
      };
      if (w != nullptr) note({}, faults_of(w));
      if (w != nullptr && !form.isEmpty()) {
        w->resize(1, 1);
        settle();
        if (w != nullptr) note(QStringLiteral("at its smallest, "), faults_of(w));
      }
      if (w != nullptr) press(Qt::Key_Escape)(w);
      settle();
      if (w != nullptr && w->isVisible()) note({}, {QStringLiteral("Escape doesn't close it")});
      if (faults[name].isEmpty()) faults.erase(name);
    }
    if (w != nullptr && w->isVisible()) {
      if (auto* dialog = qobject_cast<QDialog*>(w.data())) dialog->done(QDialog::Rejected);
      else w->close();
    }
    busy_ = false;
  }

  QTimer timer_;
  bool busy_ = false;
};

/// The window with a copy of a small C program of the corpus open; `ready` is false where there's
/// no corpus or no Ghidra, and the test has nothing to do.
struct Hello {
  TempDir dir;
  Gui gui;
  bool ready = false;

  Hello() {
    const char* env = std::getenv("GERYON_CORPUS_DIR");
    const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
    const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
    const std::string stem = "programs-x86_64-linux-gnu-96217183";
    if (!std::filesystem::exists(projects / (stem + ".gpr")) || !test::real_ghidra()) return;
    std::filesystem::copy(projects / (stem + ".gpr"), dir.path() / (stem + ".gpr"));
    std::filesystem::copy(projects / (stem + ".rep"), dir.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
    gui.window->resize(1500, 900);
    gui.window->show();
    REQUIRE(gui.window->open_project(dir.path() / (stem + ".gpr")));
    const QString program = QString::fromStdString("/" + stem + "/O2g/hello");
    gui.window->open_program(program);
    REQUIRE(test::wait_until([&] { return gui.window->current_document() != nullptr && gui.window->current_document()->loaded() && gui.window->current_view() != nullptr; }, 60000));
    ready = true;
  }
};

/// The interface's text at another size while it lives: the size is the whole application's.
class TextSize {
 public:
  TextSize(settings::Store& store, double points) : store_(store) {
    REQUIRE(store_.set(ui::keys::ui_font_size.name, points, settings::Scope::User));
    settle();
  }
  ~TextSize() {
    (void)store_.reset(ui::keys::ui_font_size.name, settings::Scope::User);
    settle();  // the window takes it up in its own time, and goes next
  }
  TextSize(const TextSize&) = delete;
  TextSize& operator=(const TextSize&) = delete;

 private:
  settings::Store& store_;
};

/// A project named Tiny in `d`, with a program and a type archive nothing here opens: its .gpr.
std::filesystem::path make_tiny(const TempDir& d) {
  auto made = project::Project::create({d.path(), "Tiny"});
  REQUIRE(made);
  REQUIRE((*made)->create_database_file("/", "hello", "Program"));
  REQUIRE((*made)->create_database_file("/", "types", "Archive"));
  made->reset();  // its lock goes, for the window to take
  return d.path() / "Tiny.gpr";
}

QLineEdit* field(const QWidget* dialog, const char* name) { return dialog->findChild<QLineEdit*>(QString::fromLatin1(name)); }

/// Sets `wrong` in a form's field and checks that `why` is said right under it, in words that
/// don't give the path again, with no row lower than it was and the accent button off.
void refused_under(ui::FormDialog* form, const char* name, const QString& wrong, const QString& why) {
  CAPTURE(name);
  QLineEdit* line = field(form, name);
  CHECK(line != nullptr);
  if (line == nullptr) return;
  settle();
  const int tall = line->height();
  line->setText(wrong);
  settle();
  CHECK_MESSAGE(ui::field_problem(line) == why, ui::field_problem(line).toStdString() << " | " << form->check().toStdString());
  CHECK(form->check().isEmpty());
  CHECK(line->height() >= tall);
  CHECK_FALSE(form->accept_button()->isEnabled());
}

}  // namespace

TEST_CASE("Archive Project and Restore Project say what's wrong with a field under it, and no row gets lower") {
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  TempDir d;
  const std::filesystem::path gpr = make_tiny(d);
  const std::filesystem::path gar = d.path() / "out" / "tiny.gar";
  std::filesystem::create_directories(gar.parent_path());
  REQUIRE(project::archive_project(*project::Locator::from_path(gpr), gar));
  const QString far = text_of(d.path()) + QStringLiteral("/a folder that was never there/and one more in it/and the last of them");
  Gui gui;
  REQUIRE(gui.window->open_project(gpr));
  auto met = answer_modals({[&](QWidget* w) {
    auto* form = qobject_cast<ui::FormDialog*>(w);
    CHECK(form != nullptr);
    if (form == nullptr) return;
    refused_under(form, "ArchiveFolder", far, QStringLiteral("There's no such folder"));
    field(form, "ArchiveFolder")->setText(text_of(d.path()));
    refused_under(form, "ArchiveName", QStringLiteral("a/b"), QStringLiteral("A file name can't contain /"));
    press(Qt::Key_Escape)(w);
  }});
  gui.window->commands().action(QStringLiteral("project.archive"))->trigger();
  CHECK(met->titles.size() == 1);
  met = answer_modals({[&](QWidget* w) {
    auto* form = qobject_cast<ui::FormDialog*>(w);
    CHECK(form != nullptr);
    if (form == nullptr) return;
    refused_under(form, "RestoreArchive", far + QStringLiteral("/gone.gar"), QStringLiteral("There's no such file"));
    field(form, "RestoreArchive")->setText(text_of(gar));
    settle();
    CHECK(form->accept_button()->isEnabled());
    refused_under(form, "RestoreFolder", far, QStringLiteral("There's no such folder"));
    // Where Tiny is, its name is taken: the name is what's wrong.
    field(form, "RestoreFolder")->setText(text_of(d.path()));
    CHECK(ui::field_problem(field(form, "RestoreFolder")).isEmpty());
    CHECK(ui::field_problem(field(form, "RestoreName")) == QStringLiteral("There's a project with that name there"));
    press(Qt::Key_Escape)(w);
  }});
  gui.window->commands().action(QStringLiteral("project.restore"))->trigger();
  CHECK(met->titles.size() == 1);
}

TEST_CASE("The import summary gives facts: plain names, a day as everywhere, no heading for one program, nothing past its side") {
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Gui gui;
  for (const double size : {9.0, 15.0}) {
    CAPTURE(size);
    const TextSize text_size(*gui.store, size);
    QString said;
    int sideways = -1;
    const auto met = answer_modals({[&](QWidget* box) {
      box->resize(1, 1);
      settle();
      if (const auto* text = box->findChild<QTextBrowser*>()) {
        said = text->toPlainText();
        sideways = text->horizontalScrollBar()->maximum();
      }
      press(Qt::Key_Escape)(box);
    }});
    ui::show_import_summary(gui.window.get(),
                            {{"/bin/hello", {{"Project File Name", "hello"}, {"Date Created", "Thu Dec 24 21:04:05 GMT 2026"}, {"# of Functions", "1234567"}, {"Executable SHA256", std::string(64, 'a')}}}},
                            {"Skipped 2 relocations"});
    CHECK(met->stuck == 0);
    INFO(said.toStdString());
    CHECK(said.trimmed().startsWith(QStringLiteral("Project file name")));
    CHECK_FALSE(said.contains(QStringLiteral("/bin/hello")));
    CHECK_FALSE(said.contains(QStringLiteral("GMT")));
    CHECK(said.contains(QStringLiteral("Executable SHA256")));
    CHECK(said.endsWith(QStringLiteral("Skipped 2 relocations")));
    CHECK(sideways == 0);
  }
}

TEST_CASE("Match Programs offers the project's other programs, open or not, and the program itself last" * doctest::timeout(300)) {
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Hello hello;
  if (!hello.ready) return;
  ui::MainWindow& window = *hello.gui.window;
  QAction* match = window.commands().action(QStringLiteral("compare.match_programs"));
  REQUIRE(match != nullptr);
  bool in_tools = false;
  const auto menus = window.menu_bar()->actions();
  for (const QAction* menu : menus) {
    if (menu->menu() != nullptr && menu->text().remove(QLatin1Char('&')) == QStringLiteral("Tools")) in_tools = menu->menu()->actions().contains(match);
  }
  CHECK(in_tools);
  REQUIRE(window.workspace().session().writable_project() != nullptr);
  REQUIRE(window.workspace().session().writable_project()->create_database_file("/", "another", "Program"));
  QStringList titles, trails;
  const auto met = answer_modals({[&](QWidget* card) {
    if (const auto* list = card->findChild<QListWidget*>(QStringLiteral("PickList"))) {
      for (int i = 0; i < list->count(); ++i) {
        titles << ui::finder_row(*list->item(i)).title;
        trails << ui::finder_row(*list->item(i)).trail;
      }
    }
    press(Qt::Key_Escape)(card);
  }});
  match->trigger();
  CHECK(met->stuck == 0);
  CHECK(titles == QStringList{QStringLiteral("another"), QStringLiteral("hello")});  // only hello is open
  REQUIRE_FALSE(trails.isEmpty());
  CHECK(trails.back() == QStringLiteral("itself"));
  CHECK(trails.count(QStringLiteral("itself")) == 1);
}

TEST_CASE("A function's stack editor always shows four of its variables, and a line for refusals only when there's one" * doctest::timeout(300)) {
  TempDir state_dir;
  const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
  Hello hello;
  if (!hello.ready) return;
  ui::MainWindow& window = *hello.gui.window;
  ui::ListingView* view = window.current_view();
  REQUIRE(view != nullptr);
  for (const program::Function& f : view->model().functions().all()) {
    if (!f.external && f.symbol != nullptr && view->model().symbols().name(*f.symbol) == "main") view->go_to(f.entry);
  }
  window.resize(1000, 520);
  window.commands().action(QStringLiteral("edit.stack_frame"))->trigger();
  settle();
  const auto* tab = window.findChild<QWidget*>(QStringLiteral("FunctionStackTab"));
  REQUIRE(tab != nullptr);
  const auto* table = tab->findChild<QTableView*>(QStringLiteral("StackTable"));
  REQUIRE(table != nullptr);
  CHECK(table->viewport()->height() >= 4 * table->verticalHeader()->defaultSectionSize());
  CHECK(tab->findChild<QLabel*>(QStringLiteral("StackStatus"))->isHidden());
}

TEST_CASE("Every form and card stands as the others do: margins, whole words, nothing over anything, Enter's button, Escape" * doctest::timeout(900)) {
  // Forms that need more than a program to open, and what: a new form is met below, or it's here.
  const std::map<QString, const char*> elsewhere = {
      {QStringLiteral("add_to_program"), "a file chosen to add"},
      {QStringLiteral("bit_field"), "a structure's editor"},
      {QStringLiteral("export_c_header"), "types chosen in their panel"},
      {QStringLiteral("fid_explain"), "a match of Function ID's"},
      {QStringLiteral("fid_populate"), "a database of the user's"},
      {QStringLiteral("file_properties"), "a file chosen in the project panel"},
      {QStringLiteral("function_definition"), "the data types' menu"},
      {QStringLiteral("ghidra_script"), "a Ghidra script to run"},
      {QStringLiteral("import_with_ghidra"), "a file only Ghidra imports"},
      {QStringLiteral("library_paths"), "an import's options"},
      {QStringLiteral("licenses"), "About's button"},
      {QStringLiteral("load_pdb"), "a Windows program"},
      {QStringLiteral("loader_options"), "an import's options"},
      {QStringLiteral("new_script"), "the scripts panel"},
      {QStringLiteral("offset_table"), "a table of offsets selected"},
      {QStringLiteral("overwritten"), "values an analysis wrote over"},
      {QStringLiteral("pdb_symbol_locations"), "Load PDB's button"},
      {QStringLiteral("port_matches"), "matches to port"},
      {QStringLiteral("relative_pointer"), "a pointer in the C"},
      {QStringLiteral("script_parameters"), "a script that asks"},
      {QStringLiteral("sync_types"), "an archive that differs"},
      {QStringLiteral("typedef"), "the data types' menu"},
      {QStringLiteral("which_rule"), "a function's C in front"},
  };
  for (const double size : {9.0, 15.0}) {
    CAPTURE(size);
    TempDir state_dir;
    const ScopedEnv state_home("XDG_STATE_HOME", state_dir.path().string());
    Hello hello;
    if (!hello.ready) return;
    const TextSize text_size(*hello.gui.store, size);
    ui::MainWindow& window = *hello.gui.window;
    ui::ListingView* view = window.current_view();
    REQUIRE(view != nullptr);
    for (const program::Function& f : view->model().functions().all()) {
      if (!f.external && f.symbol != nullptr && view->model().symbols().name(*f.symbol) == "main") view->go_to(f.entry);
    }
    Looker looker;
    // Every command that asks, by its title, and the few forms under plain words.
    const QStringList plain{QStringLiteral("app.setup"), QStringLiteral("help.about"), QStringLiteral("help.log"), QStringLiteral("help.processors"), QStringLiteral("help.scripting"),
                            QStringLiteral("help.shortcuts")};
    std::vector<QPointer<QAction>> asking;
    for (QAction* a : window.commands().actions()) {
      if (a->text().endsWith(QStringLiteral("…")) || plain.contains(ui::CommandRegistry::id_of(a))) asking.emplace_back(a);
    }
    REQUIRE(asking.size() > 50);
    for (const QPointer<QAction>& a : asking) {
      if (a == nullptr || !a->isEnabled()) continue;
      a->trigger();
      (void)test::wait_until([] { return QApplication::activeModalWidget() == nullptr && QApplication::activePopupWidget() == nullptr; }, 20000);
      settle();
    }
    // What those need first: data under the cursor, two files, a first start.
    for (const char* id : {"nav.next_data", "edit.data_settings", "edit.data_default_settings"}) {
      window.commands().action(QString::fromLatin1(id))->trigger();
      settle();
    }
    QStringList files;
    for (const char* name : {"one.bin", "two.bin"}) {
      files << text_of(state_dir.path() / name);
      QFile file(files.back());
      REQUIRE(file.open(QIODevice::WriteOnly));
      file.write(QByteArray(64, 'x'));
    }
    window.import_files({}, files);
    (void)test::wait_until([&] { return looker.met.contains(QStringLiteral("import_files")); }, 20000);
    ui::show_first_run(window, *hello.gui.store, {state_dir.path() / "etc", state_dir.path() / "user"});
    ui::show_import_summary(&window, {{"/bin/hello", {{"Project File Name", "hello"}, {"Date Created", "Thu Dec 24 21:04:05 GMT 2026"}, {"# of Functions", "1234"}, {"Executable SHA256", std::string(64, 'a')}}}},
                            {"Skipped 2 relocations"});
    QStringList wrong;
    for (const auto& [name, lines] : looker.faults) {
      for (const QString& line : lines) wrong << name + QStringLiteral(": ") + line;
    }
    CHECK_MESSAGE(wrong.isEmpty(), wrong.join(QLatin1Char('\n')).toStdString());
    CHECK(looker.cards > 10);
    QStringList missed;
    for (const QString& form : forms_in_sources()) {
      if (!looker.met.contains(form) && !elsewhere.contains(form)) missed << form;
    }
    CHECK_MESSAGE(missed.isEmpty(), "not opened: " << missed.join(QStringLiteral(", ")).toStdString());
  }
}
