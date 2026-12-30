// What every command does, wherever one is: it changes something that can be seen, or says
// something, or is off and says why.
#include <doctest/doctest.h>

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QDesktopServices>
#include <QElapsedTimer>
#include <QImage>
#include <QPointer>
#include <QTest>
#include <QMenu>
#include <QTextBrowser>
#include <QWidget>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/listing/model.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/edit_box.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/editor_tab.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

const std::string kStem = "programs-x86_64-linux-gnu-96217183";

/// The corpus's projects; empty without them (or without Ghidra): nothing to test on.
std::filesystem::path sample_projects() {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  return std::filesystem::exists(projects / (kStem + ".gpr")) && real_ghidra() ? projects : std::filesystem::path();
}

/// A window with hello open at corpus_main, its C beside it.
struct Opened {
  TempDir config, state, d;
  ScopedEnv config_home{"XDG_CONFIG_HOME", config.path().string()};
  ScopedEnv state_home{"XDG_STATE_HOME", state.path().string()};
  std::unique_ptr<Gui> gui;
  ui::MainWindow* window = nullptr;
  ui::ProgramTab* tab = nullptr;
  program::Address at;

  explicit Opened(const std::filesystem::path& projects) {
    std::filesystem::copy(projects / (kStem + ".gpr"), d.path() / (kStem + ".gpr"));
    std::filesystem::copy(projects / (kStem + ".rep"), d.path() / (kStem + ".rep"), std::filesystem::copy_options::recursive);
    gui = std::make_unique<Gui>();
    REQUIRE(gui->store->set(ui::keys::graph_animation.name, false, settings::Scope::User));
    window = gui->window.get();
    window->resize(1300, 800);
    window->show();
    REQUIRE(window->open_project(d.path() / (kStem + ".gpr")));
    const QString path = QString::fromStdString("/" + kStem + "/O2g/hello");
    window->open_program(path);
    REQUIRE(QTest::qWaitFor([&] { return window->has_program(path); }, 120000));
    tab = window->editor().tabs().front();
    REQUIRE(QTest::qWaitFor([&] { return tab->view() != nullptr; }, 60000));
    // An instruction inside the function: neither its first, which its header stands for, nor its last.
    const auto entry = tab->view()->model().find("corpus_main");
    REQUIRE(entry);
    at = *entry;
    for (int i = 0; i < 3; ++i) at = tab->view()->model().after(at).value_or(at);
    tab->view()->go_to(at);
    QCoreApplication::processEvents();
  }
  /// The listing in front at its address, every function open and nothing selected.
  void at_its_address() const {
    window->editor().open_tab(tab);
    tab->view()->clear_selection();
    tab->view()->set_all_functions_open(true);
    tab->view()->go_to(at);
  }
  template <class T>
  [[nodiscard]] T* page() const {
    for (ui::EditorTab* t : window->editor().all_tabs()) {
      if (auto* found = qobject_cast<T*>(t)) return found;
    }
    return nullptr;
  }
};

/// Those a walk leaves out: they'd end it, take its place away, or start something outside.
bool left_out(const QString& id) {
  static const std::vector<std::string_view> kOut{
      "app.quit",     "app.restart",     "app.new_window",     "project.close",   "project.open",  "project.new", "project.recent",
      "program.close", "tab.",           "window.",            "analysis.run",    "analysis.all",  "scripting.",  "script.edit",
      "script.new",   "help.scripting", "app.command_palette"};
  return std::ranges::any_of(kOut, [&](std::string_view out) { return id.startsWith(QLatin1String(out.data(), static_cast<qsizetype>(out.size()))); });
}

/// What there is to see: every widget that shows, by its kind, place, words and state.
std::size_t widgets_shown() {
  std::size_t all = 0;
  for (const QWidget* w : QApplication::allWidgets()) {
    if (!w->isVisible()) continue;
    const QRect r(w->mapTo(w->window(), QPoint(0, 0)), w->size());
    all += qHashMulti(1, QLatin1String(w->metaObject()->className()), r.x(), r.y(), r.width(), r.height(), w->isEnabled(), w->hasFocus(), w->windowTitle(),
                      w->property("text").toString(), w->property("checked").toBool());
  }
  return all;
}

/// Whether two pictures of the window differ by more than a hair.
bool differ(const QImage& a, const QImage& b) {
  if (a.size() != b.size()) return true;
  int n = 0;
  for (int y = 0; y < a.height(); ++y) {
    const auto* p = reinterpret_cast<const QRgb*>(a.constScanLine(y));
    const auto* q = reinterpret_cast<const QRgb*>(b.constScanLine(y));
    for (int x = 0; x < a.width(); ++x) {
      if (p[x] == q[x]) continue;
      if (std::abs(qGray(p[x]) - qGray(q[x])) > 8 && ++n > 20) return true;
    }
  }
  return false;
}

/// Runs every command from one place, each time from the same: `front` in front with the keyboard,
/// the listing at its address, nothing chosen, nothing edited, no question open.
class Walk {
 public:
  Walk(ui::MainWindow& window, ui::EditorTab* front, std::function<void()> place, QString only = {})
      : window_(window), front_(front), place_(std::move(place)), only_(std::move(only)) {
    QApplication::setCursorFlashTime(0);
    kept_ = window.editor().all_tabs();
    // Settings is a window of the app's, not of this one: asked for is enough.
    window.set_settings_handler([this]() -> ui::SettingsWindow* {
      ++settings_;
      return nullptr;
    });
    for (const char* scheme : {"http", "https", "file"}) QDesktopServices::setUrlHandler(QString::fromLatin1(scheme), &outside_, "setSource");
  }
  ~Walk() {
    window_.set_settings_handler({});
    for (const char* scheme : {"http", "https", "file"}) QDesktopServices::unsetUrlHandler(QString::fromLatin1(scheme));
    back();
  }

  /// The commands that did nothing one can see and said nothing.
  QStringList silent() {
    QStringList out;
    const std::shared_ptr<Met> met = answer_modals({}, 1'000'000);
    std::vector<QPointer<QAction>> commands;
    for (QAction* a : window_.commands().actions()) commands.emplace_back(a);
    for (const QPointer<QAction>& a : commands) {
      // What only opens a menu isn't offered by itself.
      if (a == nullptr || !a->isVisible() || a->menu() != nullptr || left_out(ui::CommandRegistry::id_of(a)) || !ui::CommandRegistry::id_of(a).startsWith(only_)) continue;
      back();
      const QString id = ui::CommandRegistry::id_of(a);
      // A graph is laid out in the background: what the one before set going isn't this one's.
      if (id.startsWith(QLatin1String("graph."))) at_rest();
      // Off: it can't be run here, and says why in a list of commands.
      if (const QString why = window_.commands().why_off(a, QApplication::focusWidget()); !why.isEmpty()) {
        off << id;
        reasons.insert(why);
        // Run all the same, by its key, it says so and changes nothing.
        if (a->isEnabled()) {
          a->trigger();
          if (!said(window_).contains(why)) out << id + QStringLiteral("(unsaid)");
        }
        continue;
      }
      ++ran;
      if (std::getenv("GERYON_WALK") != nullptr) std::fprintf(stderr, "walk %s\n", qPrintable(id));
      if (!does_something(*a, *met)) {
        out << id;
        if (const char* shots = std::getenv("GERYON_WALK_SHOTS")) window_.grab().save(QString::fromLocal8Bit(shots) + QLatin1Char('/') + id + QStringLiteral(".png"));
      }
    }
    return out;
  }
  int ran = 0;
  QStringList off;           ///< those that can't be run from there
  std::set<QString> reasons;  ///< why

 private:
  bool does_something(QAction& a, const Met& met) {
    const std::size_t widgets = widgets_shown();
    const int settings = settings_;
    const QImage picture = window_.grab().toImage().convertToFormat(QImage::Format_RGB32);
    const qsizetype asked = met.titles.size();
    const QString clipboard = QStringLiteral("nothing copied");
    QApplication::clipboard()->setText(clipboard);
    outside_.setSource({});
    const bool switched = a.isCheckable(), was = a.isChecked();
    const QPointer<QAction> still(&a);
    a.trigger();
    const auto seen = [&] {
      return !said(window_).isEmpty() || settings_ != settings || met.titles.size() > asked || QApplication::clipboard()->text() != clipboard || !outside_.source().isEmpty() ||
             widgets_shown() != widgets;
    };
    bool did = seen();
    QElapsedTimer t;
    t.start();
    while (!did && t.elapsed() < patience) {
      QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
      did = seen() || (t.elapsed() > 40 && differ(picture, window_.grab().toImage().convertToFormat(QImage::Format_RGB32)));
    }
    // A switch is put back.
    if (still != nullptr && switched && still->isChecked() != was) still->trigger();
    return did;
  }

  void at_rest() {
    QImage before;
    CHECK(QTest::qWaitFor([&] {
      QImage now = window_.grab().toImage().convertToFormat(QImage::Format_RGB32);
      const bool same = !before.isNull() && !differ(before, now);
      before = std::move(now);
      if (!same) QTest::qWait(40);
      return same;
    }));
  }

  void back() {
    for (int i = 0; i < 5; ++i) {
      if (QWidget* menu = QApplication::activePopupWidget()) menu->close();
    }
    for (QWidget* w : QApplication::topLevelWidgets()) {
      if (w != &window_ && w->isVisible() && !w->inherits("ads::CFloatingDockContainer")) w->close();
    }
    for (ui::EditBox* box : window_.findChildren<ui::EditBox*>()) box->cancel();
    window_.set_window_layout(ui::MainWindow::WindowLayout::Code);
    window_.activateWindow();
    for (ui::Toast* toast : window_.findChildren<ui::Toast*>()) delete toast;
    ui::EditorArea& editor = window_.editor();
    for (ui::EditorTab* t : editor.all_tabs()) {
      if (std::ranges::find(kept_, t) != kept_.end()) continue;
      editor.take_tab(t);
      t->deleteLater();
    }
    if (front_ != nullptr) {
      if (const std::shared_ptr<ui::ProgramDocument> doc = document()) {
        while (doc->can_undo() && doc->undo()) continue;
      }
      editor.open_tab(front_);
    }
    if (place_) place_();
    QCoreApplication::processEvents();
    for (ui::Toast* toast : window_.findChildren<ui::Toast*>()) delete toast;
  }
  [[nodiscard]] std::shared_ptr<ui::ProgramDocument> document() const {
    const ui::ProgramTab* tab = window_.editor().current_tab();
    return tab != nullptr ? tab->document() : nullptr;
  }

  static constexpr int patience = 1200;
  ui::MainWindow& window_;
  QPointer<ui::EditorTab> front_;
  std::function<void()> place_;
  QString only_;  ///< the commands walked: those whose ids start so
  std::vector<ui::EditorTab*> kept_;
  int settings_ = 0;  ///< how often Settings was asked for
  QTextBrowser outside_;  ///< takes what would open in a browser or a folder's window
};

}  // namespace

TEST_CASE("every command changes something, says something or is off: from the listing" * doctest::timeout(600)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Opened o(projects);
  Walk walk(*o.window, o.tab, [&] {
    o.at_its_address();
    o.tab->view()->setFocus();
  });
  CHECK(walk.silent().join(QLatin1Char(' ')).toStdString() == "");
}

TEST_CASE("every command changes something, says something or is off: from the C" * doctest::timeout(600)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Opened o(projects);
  auto* c = o.page<ui::DecompilerTab>();
  REQUIRE(c != nullptr);
  REQUIRE(QTest::qWaitFor([&] { return c->view()->text().contains(QStringLiteral("corpus_main")); }, 120000));
  Walk walk(*o.window, c, [&o, c = QPointer(c)] {
    o.at_its_address();
    if (c == nullptr) return;
    o.window->editor().open_tab(c);
    c->view()->setFocus();
  });
  CHECK(walk.silent().join(QLatin1Char(' ')).toStdString() == "");
}

TEST_CASE("every command changes something, says something or is off: from a graph" * doctest::timeout(600)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Opened o(projects);
  o.window->commands().action(QStringLiteral("graph.function.open"))->trigger();
  auto* graph = o.page<ui::FunctionGraphTab>();
  REQUIRE(graph != nullptr);
  REQUIRE(QTest::qWaitFor([&] { return !graph->busy() && graph->view()->scene() != nullptr; }, 180000));
  Walk walk(*o.window, graph, [&o, graph = QPointer(graph)] {
    o.at_its_address();
    if (graph == nullptr) return;
    o.window->editor().open_tab(graph);
    graph->view()->setFocus();
  });
  CHECK(walk.silent().join(QLatin1Char(' ')).toStdString() == "");
}

TEST_CASE("every graph command changes something, says something or is off in each kind of graph" * doctest::timeout(600)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Opened o(projects);
  for (const char* id : {"graph.call_graph.open", "graph.program_calls", "graph.block_flow", "graph.data_graph.open", "graph.pcode.data_flow"}) {
    CAPTURE(id);
    o.at_its_address();
    if (id == std::string_view("graph.data_graph.open")) {
      const auto data = o.tab->view()->model().find("_IO_stdin_used");
      REQUIRE(data);
      o.tab->view()->go_to(*data);
    }
    o.tab->view()->setFocus();
    o.window->commands().action(QString::fromLatin1(id))->trigger();
    const auto graph = [&] {
      ui::EditorTab* front = o.window->editor().current_page();
      return front != nullptr && front->graph_canvas() != nullptr ? front : nullptr;
    };
    REQUIRE(QTest::qWaitFor([&] { return graph() != nullptr && graph()->graph_canvas()->scene() != nullptr; }, 60000));
    Walk walk(*o.window, graph(), [front = QPointer(graph())] {
      if (front != nullptr) front->graph_canvas()->setFocus();
    }, QStringLiteral("graph."));
    CHECK(walk.silent().join(QLatin1Char(' ')).toStdString() == "");
  }
}

TEST_CASE("a graph that isn't drawn yet says so, not that all of it is in view") {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Opened o(projects);
  o.at_its_address();
  for (const auto& [open, command] : {std::pair("graph.function.open", "graph.unfold_all"), std::pair("graph.program_calls", "graph.fit")}) {
    CAPTURE(command);
    o.window->commands().action(QString::fromLatin1(open))->trigger();
    const ui::EditorTab* front = o.window->editor().current_page();
    REQUIRE(front != nullptr);
    REQUIRE(front->graph_canvas() != nullptr);
    REQUIRE(front->graph_canvas()->scene() == nullptr);
    o.window->commands().action(QString::fromLatin1(command))->trigger();
    CHECK(test::said(*o.window).toStdString() == "No graph is drawn yet");
  }
}

TEST_CASE("a graph on its way back to its block isn't said to stay where it is") {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Opened o(projects);
  REQUIRE(o.window->store().set(ui::keys::graph_animation.name, true, settings::Scope::User));
  o.at_its_address();
  const auto run = [&](const char* id) { o.window->commands().action(QString::fromLatin1(id))->trigger(); };
  run("graph.program_calls");
  const auto canvas = [&]() -> ui::GraphView* {
    const ui::EditorTab* front = o.window->editor().current_page();
    return front != nullptr ? front->graph_canvas() : nullptr;
  };
  REQUIRE(QTest::qWaitFor([&] { return canvas() != nullptr && canvas()->scene() != nullptr; }, 60000));
  ui::GraphView* view = canvas();
  REQUIRE(view->scene()->graph.size() > 1);
  const auto arrives = [view] { return QTest::qWaitFor([view] { return view->origin() == view->destination(); }); };
  view->set_focused(0, false);
  view->actual_size();
  CHECK(arrives());
  view->center_on(1);
  CHECK(view->origin() != view->destination());
  CHECK(arrives());
  run("graph.actual_size");
  CHECK_FALSE(test::said(*o.window).contains("actual size"));
  CHECK(arrives());
  // There now, which is said.
  run("graph.actual_size");
  CHECK(test::said(*o.window).contains("actual size"));
}

TEST_CASE("a command that can't run is dim in a menu and says why when its key is pressed") {
  QWidget window;
  window.resize(400, 300);
  ui::CommandRegistry commands(&window);
  bool open = false;
  int ran = 0;
  QAction* fold = commands.add(QStringLiteral("graph.fold"), QStringLiteral("Fold the Region…"), QStringLiteral("Graph"), [&] { ++ran; });
  fold->setShortcut(QKeySequence(QStringLiteral("Ctrl+F7")));
  commands.set_need(QStringLiteral("graph."), QStringLiteral("open a graph first"), [&](QWidget*) { return open; });
  QWidget page(&window);
  page.setFocusPolicy(Qt::StrongFocus);
  window.show();
  page.setFocus();
  REQUIRE(QTest::qWaitFor([&] { return page.hasFocus(); }));
  const auto press = [&] {
    for (ui::Toast* toast : window.findChildren<ui::Toast*>()) delete toast;
    QTest::keyClick(&page, Qt::Key_F7, Qt::ControlModifier);
    return said(window).toStdString();
  };
  const ui::ItemMenu menu;
  CHECK(press() == "Fold the Region: open a graph first");
  CHECK_FALSE(ui::menu_row(menu, *fold).enabled);
  // Turned off for a reason of its own.
  open = true;
  fold->setEnabled(false);
  fold->setProperty(ui::CommandRegistry::kWhyOff, QStringLiteral("nothing to fold"));
  CHECK(press() == "Fold the Region: nothing to fold");
  CHECK_FALSE(ui::menu_row(menu, *fold).enabled);
  CHECK(ran == 0);
  fold->setEnabled(true);
  CHECK(press() == "");
  CHECK(ui::menu_row(menu, *fold).enabled);
  CHECK(ran == 1);
}

TEST_CASE("Modify Instruction Length is off in the menus on an instruction that can't be shorter") {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  const Opened o(projects);
  const QAction* modify = o.window->commands().action(QStringLiteral("edit.length_override"));
  const ui::ItemMenu menu;
  ui::ListingView* view = o.tab->view();
  bool one = false, more = false;
  for (program::Address a = o.at; !(one && more);) {
    const auto unit = view->model().defined_unit(a);
    REQUIRE(unit);
    if (view->model().is_instruction(a)) {
      view->go_to(a);
      const bool single = unit->first == unit->last;
      CHECK(ui::menu_row(menu, *modify).enabled == !single);
      (single ? one : more) = true;
    }
    const auto next = view->model().after(a);
    REQUIRE(next);
    a = *next;
  }
}

TEST_CASE("every command changes something, says something or is off: with no program open" * doctest::timeout(600)) {
  TempDir config, state;
  ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string()), state_home("XDG_STATE_HOME", state.path().string());
  Gui gui;
  gui.window->resize(1300, 800);
  gui.window->show();
  Walk walk(*gui.window, nullptr, [&] { gui.window->editor().setFocus(); });
  CHECK(walk.silent().join(QLatin1Char(' ')).toStdString() == "");
}
