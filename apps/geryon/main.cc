// geryon: the GUI. `geryon [project.gpr | archive.gar] [--program /folder/name]` opens that
// project (and that program in it); otherwise the last one (session.reopen_project). `--help` has
// the options for everyone. Settings (with live reload), fonts and themes come up before the main
// window. Developer options: `--smoke-test` checks the shell builds and the theme applies, then
// quits; `--screenshot <file.png>` saves the window once it is up, and
// `--screenshot-palette <file.png>` the open command palette (with QT_QPA_PLATFORM=offscreen,
// without showing anything); `--settle <ms>` waits that long before the shot (200), for what
// comes later (an extension's annotations); `--select-type ROOT:/path` selects a type in the
// Data Types panel first, `--goto` goes to an address or symbol. `--bench-graph FUNCTION` with
// `--program` times a function's flow graph's layout and its frames fitted, panned and zoomed
// (the graph view's performance check).
// `--dialog ID` runs a command that opens a dialog and saves each dialog beside the --screenshot;
// `--dump-widgets FILE` lists the visible widgets' geometry there, to compare their metrics;
// `--gallery` opens the component gallery (every control in its states), saved as a dialog, and
// `--gallery-open WORDS` presses its button with those words (a card, a picker, progress);
// `--float PANEL` detaches that panel (the second and later into the first's window, as tabs),
// saving each detached window beside the --screenshot too; `--window-size WxH` sizes the window;
// `--type TEXT` types into Go to anything, its dropdown open; `--later ID` runs a command
// halfway through the settle, once what the others opened has come up (a graph laid out);
// `--click-graph X,Y` clicks the graph in front there (its own coordinates), three quarters in.

#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>
#include <FloatingDockContainer.h>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QContextMenuEvent>
#include <QMenu>
#include <QKeySequence>
#include <QDialog>
#include <QPushButton>
#include <QElapsedTimer>
#include <QIcon>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPainter>
#include <QTimer>
#include <QTreeWidget>

#include <format>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>

#include "bench_graph.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/app/ghidra_preferences.hh"
#include "geryon/app/recent_projects.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/app/settings_registry.hh"
#include "geryon/base/log.hh"
#include "geryon/base/paths.hh"
#include "geryon/base/version.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/history.hh"
#include "geryon/settings/watch.hh"
#include "geryon/ui/floating_card.hh"
#include "geryon/ui/plurals.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/compare_tab.hh"
#include "geryon/ui/matches_tab.hh"
#include "geryon/ui/program_diff_view.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/first_run.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/go_to.hh"
#include "geryon/ui/program_panels.hh"
#ifdef GERYON_SCRIPTING
#include "geryon/ui/script_host.hh"
#endif
#include "geryon/ui/search_panel.hh"
#include "geryon/ui/settings_window.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/app/doctor.hh"
#include "setup_dialog.hh"

using namespace geryon;

namespace {

constexpr const char* kHelp = R"(Usage: geryon [options] [project.gpr | archive.gar]

Opens a Ghidra project, or an archive of one. With neither, the project that was open last.

Options:
  --program PATH   open this program of the project too, by its path in it (/folder/name)
  --setting KEY    open Settings at this setting
  -h, --help       show this
  --version        show the version

Qt's own options (-platform, -style and the rest) work too. geryon-cli works on projects without
a window: see geryon-cli --help.
)";

/// What --smoke-test checks once the window is up: the active theme reached the palette, the
/// compiled-in resources are there, and the default keymap keys the command palette.
int smoke_check(const ui::ThemeManager& themes, ui::MainWindow& window, settings::Store& store,
                const settings::StandardDirs& dirs) {
  int failures = 0;
  const auto check = [&](bool ok, const char* what) {
    if (!ok) {
      std::fprintf(stderr, "smoke test: %s\n", what);
      ++failures;
    }
  };
  check(themes.themes().size() >= 4, "the four built-in themes didn't load");
  check(QApplication::palette().color(QPalette::Window) == themes.color("ui.window"), "the theme's palette isn't applied");
  check(ui::has_icon("search"), "icons aren't compiled in");
  check(window.keymaps().presets().size() >= 3, "the keymap presets didn't load");
  const QAction* palette = window.commands().action(QStringLiteral("app.command_palette"));
  check(palette != nullptr && !palette->shortcuts().isEmpty(), "the command palette has no keys");
  window.go_to_anything().open(QStringLiteral(">"));
  check(!window.go_to_anything().rows().isEmpty(), "the command palette lists nothing");
  window.omnibox()->clear();
  window.go_to_anything().hide();
  {
    gui::SetupDialog setup(store, dirs, &window);
    const auto* tree = setup.findChild<QTreeWidget*>();
    check(tree != nullptr && tree->topLevelItemCount() > 0, "the setup dialog shows no checks");
  }
  for (const std::string& d : themes.diagnostics()) std::fprintf(stderr, "smoke test: theme diagnostic: %s\n", d.c_str());
  for (const std::string& d : window.keymaps().diagnostics()) std::fprintf(stderr, "smoke test: keymap diagnostic: %s\n", d.c_str());
  return failures == 0 ? 0 : 1;
}

/// Developer (--dump-widgets): each visible widget of each window, a line apiece, to check
/// sizes and spacing against each other: window, class, object name, its named ancestors,
/// geometry in the window, size hint, its text, and what fills its background.
bool dump_visible_widgets(const QString& file) {
  std::FILE* out = std::fopen(file.toLocal8Bit().constData(), "w");
  if (out == nullptr) return false;
  for (QWidget* top : QApplication::topLevelWidgets()) {
    if (!top->isVisible()) continue;
    QList<QWidget*> all = top->findChildren<QWidget*>();
    all.prepend(top);
    for (QWidget* w : all) {
      if (!w->isVisible()) continue;
      QStringList path;
      for (QWidget* p = w->parentWidget(); p != nullptr && p != top; p = p->parentWidget()) {
        if (!p->objectName().isEmpty() && !p->objectName().startsWith(QLatin1String("qt_"))) path.prepend(p->objectName());
      }
      QString text;
      if (auto* b = qobject_cast<QAbstractButton*>(w)) text = b->text();
      if (auto* l = qobject_cast<QLabel*>(w)) text = l->text().left(40);
      if (auto* e = qobject_cast<QLineEdit*>(w)) text = e->placeholderText();
      const QRect r(w->mapTo(top, QPoint(0, 0)), w->size());
      // What fills its background: autoFillBackground (a), a styled background (s), its role.
      const QString fills = QStringLiteral("%1%2:%3")
                                .arg(w->autoFillBackground() ? QStringLiteral("a") : QString(),
                                     w->testAttribute(Qt::WA_StyledBackground) ? QStringLiteral("s") : QString())
                                .arg(static_cast<int>(w->backgroundRole()));
      std::fprintf(out, "%s\t%s\t%s\t%s\t%d,%d,%d,%d\t%d,%d\t%s\t%s\n", qPrintable(top->objectName()), w->metaObject()->className(),
                   qPrintable(w->objectName()), qPrintable(path.join(QLatin1Char('/'))), r.x(), r.y(), r.width(), r.height(),
                   w->sizeHint().width(), w->sizeHint().height(), qPrintable(text.simplified()), qPrintable(fills));
    }
  }
  std::fclose(out);
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  // Answered without a display.
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
      std::fputs(kHelp, stdout);
      return 0;
    }
    if (std::strcmp(argv[i], "--version") == 0) {
      std::puts(std::string(geryon_version()).c_str());
      return 0;
    }
  }

  // Dialogs move on their own. Qt's Wayland xdg-shell binds xdg_wm_dialog_v1 and marks
  // modal dialogs modal with it; GNOME (org.gnome.mutter attach-modal-dialogs) then fastens each
  // one to its parent, so dragging a dialog dragged Geryon, out of full screen too. Without that
  // interface a dialog is an ordinary transient window. What the user disabled stays disabled;
  // it has to be set before the platform connects.
  {
    QByteArray disabled = qgetenv("QT_WAYLAND_DISABLED_INTERFACES");
    if (!disabled.split(',').contains("xdg_wm_dialog_v1")) {
      if (!disabled.isEmpty()) disabled += ',';
      disabled += "xdg_wm_dialog_v1";
      qputenv("QT_WAYLAND_DISABLED_INTERFACES", disabled);
    }
  }
  QApplication app(argc, argv);  // takes Qt's own options (-platform, -style) out of the arguments

  bool smoke_test = false, bench = false;
  QString screenshot, palette_shot, bench_graph_function, gallery_open;
  std::filesystem::path open_path;
  QString open_program, go_to, keys, omnibox_text, compare_spec, compare_view, matches_spec, diff_spec;
  bool list_commands = false, gallery = false;
  QStringList panels, run_commands, later_commands, dialog_commands, float_panels;
  QString show_setting;
  QPoint hover(-1, -1);
  QPoint context_at(-1, -1), click_graph(-1, -1);
  bool context_c = false;
  int quick = -1;
  QString find_text, search_text, select_type, dump_widgets, go_to_text;
  int settle_ms = 200;
  QSize window_size;
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--list-commands") == 0) {
      list_commands = true;
    } else if (std::strcmp(argv[i], "--smoke-test") == 0) {
      smoke_test = true;
    } else if (std::strcmp(argv[i], "--bench") == 0) {
      bench = true;
    } else if (std::strcmp(argv[i], "--bench-graph") == 0 && i + 1 < argc) {
      bench = true;
      bench_graph_function = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--screenshot") == 0 && i + 1 < argc) {
      screenshot = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--screenshot-palette") == 0 && i + 1 < argc) {
      palette_shot = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--program") == 0 && i + 1 < argc) {
      open_program = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--goto") == 0 && i + 1 < argc) {
      go_to = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--compare") == 0 && i + 1 < argc) {
      // Developer: a Compare tab, "A's path|function|B's path|function", for screenshots.
      compare_spec = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--matches") == 0 && i + 1 < argc) {
      // Developer: a Matches tab, "A's path|B's path", for screenshots.
      matches_spec = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--diff") == 0 && i + 1 < argc) {
      // Developer: a Program Diff, "A's path|B's path", for screenshots.
      diff_spec = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--compare-view") == 0 && i + 1 < argc) {
      compare_view = QString::fromLocal8Bit(argv[++i]);  // listing, c, graph or graph-side
    } else if (std::strcmp(argv[i], "--keys") == 0 && i + 1 < argc) {
      keys = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--omnibox") == 0 && i + 1 < argc) {
      omnibox_text = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--command") == 0 && i + 1 < argc) {
      run_commands << QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--later") == 0 && i + 1 < argc) {
      later_commands << QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--dump-widgets") == 0 && i + 1 < argc) {
      dump_widgets = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--gallery") == 0) {
      gallery = true;
    } else if (std::strcmp(argv[i], "--gallery-open") == 0 && i + 1 < argc) {
      gallery = true;
      gallery_open = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--dialog") == 0 && i + 1 < argc) {
      dialog_commands << QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--window-size") == 0 && i + 1 < argc) {
      const QStringList wh = QString::fromLocal8Bit(argv[++i]).split(QLatin1Char('x'));
      if (wh.size() == 2) window_size = QSize(wh[0].toInt(), wh[1].toInt());
    } else if (std::strcmp(argv[i], "--float") == 0 && i + 1 < argc) {
      float_panels << QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--panel") == 0 && i + 1 < argc) {
      panels << QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--select-type") == 0 && i + 1 < argc) {
      select_type = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--search") == 0 && i + 1 < argc) {
      search_text = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--type") == 0 && i + 1 < argc) {
      go_to_text = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--find") == 0 && i + 1 < argc) {
      find_text = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strcmp(argv[i], "--settle") == 0 && i + 1 < argc) {
      settle_ms = std::max(0, std::atoi(argv[++i]));
    } else if ((std::strcmp(argv[i], "--context") == 0 || std::strcmp(argv[i], "--context-c") == 0) && i + 1 < argc) {
      context_c = std::strcmp(argv[i], "--context-c") == 0;
      const QStringList xy = QString::fromLocal8Bit(argv[++i]).split(QLatin1Char(','));
      if (xy.size() == 2) context_at = QPoint(xy[0].toInt(), xy[1].toInt());
    } else if (std::strcmp(argv[i], "--quick") == 0 && i + 1 < argc) {
      quick = std::atoi(argv[++i]);
    } else if (std::strcmp(argv[i], "--click-graph") == 0 && i + 1 < argc) {
      const QStringList xy = QString::fromLocal8Bit(argv[++i]).split(QLatin1Char(','));
      if (xy.size() == 2) click_graph = QPoint(xy[0].toInt(), xy[1].toInt());
    } else if (std::strcmp(argv[i], "--hover") == 0 && i + 1 < argc) {
      const QStringList xy = QString::fromLocal8Bit(argv[++i]).split(QLatin1Char(','));
      if (xy.size() == 2) hover = QPoint(xy[0].toInt(), xy[1].toInt());
    } else if (std::strcmp(argv[i], "--setting") == 0 && i + 1 < argc) {
      // The Settings window at a setting: a key, or a link to one (geryon://settings/key).
      show_setting = QString::fromLocal8Bit(argv[++i]);
    } else if (std::strncmp(argv[i], "geryon://", 9) == 0) {
      show_setting = QString::fromLocal8Bit(argv[i]);
    } else if (argv[i][0] != '-') {
      open_path = argv[i];
    } else {
      std::fprintf(stderr, "geryon: %s isn't an option, or needs a value after it. geryon --help lists the options.\n", argv[i]);
      return 2;
    }
  }

  ui::install_plurals(app);  // "1 item", "2 items"
  QApplication::setApplicationName("Geryon");
#ifdef GERYON_SCRIPTING
  // Python stops with the application, once its windows have gone.
  qAddPostRoutine([] { ui::ScriptHost::shutdown(); });
#endif
  QApplication::setApplicationVersion(QString::fromUtf8(std::string(geryon_version()).c_str()));
  QApplication::setDesktopFileName("geryon");
  // The installed theme's icon if there's one, else the one built in.
  QApplication::setWindowIcon(QIcon::fromTheme(QStringLiteral("geryon"), ui::app_icon()));

  settings::Registry registry;
  if (auto r = app::register_all_settings(registry); !r) {
    std::fprintf(stderr, "internal error registering settings: %s\n", r.error().to_string().c_str());
    return 70;
  }
  settings::Store store(registry);
  const settings::StandardDirs dirs = settings::standard_dirs();
  for (const settings::Diagnostic& d : settings::load_standard(store, dirs)) log_warn("settings", "{}", d.message);
  app::use_ghidra_preferences(store);
  importer::setup_containers(store);
  if (auto level = parse_log_level(store.get(settings::keys::log_level))) set_log_level(*level);
  set_log_kept(static_cast<std::size_t>(store.get(settings::keys::log_kept_lines)));
  // What the settings read only at start are now, so Settings can say which changes wait for a restart.
  ui::SettingsWindow::remember_start(store);
  // The last changes made, whichever way: Settings' Home shows them. Before the watcher, which
  // writes to it, and so gone after it.
  settings::History history(store, paths::user_state_dir() / "settings_history.toml");
  // Hand edits to the configuration files apply live.
  auto watcher = settings::ConfigWatcher::start({dirs.system, dirs.user}, store.get(settings::keys::reload_debounce),
                                                [&store, dirs] {
                                                  for (const settings::Diagnostic& d : settings::load_standard(store, dirs)) {
                                                    log_warn("settings", "{}", d.message);
                                                  }
                                                });
  if (!watcher) log_warn("settings", "configuration files won't reload live: {}", watcher.error().message);

  ui::register_bundled_fonts();
  QApplication::setFont(ui::ui_font(store));
  ui::ThemeManager themes(store, paths::user_config_dir() / "themes");

  ui::RecentProjectsService recent{
      [&store] { return app::recent_projects(store); },
      [&store](const project::Locator& l) {
        if (auto r = app::remember_project(store, l); !r) log_warn("project", "can't save the recent projects: {}", r.error().message);
      },
      [&store](const project::Locator& l) {
        if (auto r = app::forget_project(store, l); !r) log_warn("project", "can't save the recent projects: {}", r.error().message);
      }};
  ui::MainWindow window(store, paths::user_config_dir(), recent);
  // The welcome page's Ghidra card, when none is found: choose its folder, or see the checks.
  const auto first_run_ghidra = [&store, &dirs](ui::MainWindow& w) {
    ui::FirstRunGhidra g;
    g.missing = !ghidra_env::discover(store).selected;
    g.choose = [&store, &dirs, &w] {
      gui::SetupDialog setup(store, dirs, &w);
      setup.choose_install();
      if (!ghidra_env::discover(store).selected) setup.exec();  // it says why not
      return ghidra_env::discover(store).selected.has_value();
    };
    g.details = [&store, &dirs, &w] { gui::SetupDialog(store, dirs, &w).exec(); };
    return g;
  };
  // What the shell doesn't know of itself, for each window.
  const auto setup_window = [&store, &dirs, &history, &first_run_ghidra](ui::MainWindow& w) {
    w.commands().add(QStringLiteral("app.setup"), QObject::tr("Check Setup"), QObject::tr("Application"),
                     [&] { gui::SetupDialog(store, dirs, &w).exec(); }, "list-checks");
    w.commands().add(QStringLiteral("app.welcome"), QObject::tr("First Steps…"), QObject::tr("Application"),
                     [&] { ui::show_first_run(w, store, dirs, first_run_ghidra(w)); }, "wand");
    // One settings window for each window: asked for again, it comes to the front.
    ui::SettingsWindow::install(w, store, dirs, &history);
    // Copy for a Bug Report: the doctor's checks after About's own lines.
    w.set_about_extra([&store, &dirs] {
      std::string out = "Doctor:\n";
      std::string section;
      for (const app::DoctorCheck& c : app::run_doctor_checks(store, dirs, {})) {
        if (c.section != section) {
          section = c.section;
          out += section + "\n";
        }
        out += std::format("  {} {:<16} {}\n", app::status_mark(c.status), c.name, c.detail);
      }
      return QString::fromStdString(out);
    });
    ui::SettingsWindow::add_commands(w.commands(), store, dirs);
    w.rebuild_shell();     // menus and buttons for the commands registered here too
    w.keymaps().reload();  // and their keys
  };
  setup_window(window);
  window.workspace().set_window_setup(setup_window);
  // The commands reference (docs/reference/commands.md): every command a window has, with
  // the default keymap's keys, as Markdown.
  if (list_commands) {
    std::vector<const QAction*> all(window.commands().actions().begin(), window.commands().actions().end());
    std::ranges::sort(all, [](const QAction* a, const QAction* b) { return ui::CommandRegistry::id_of(a) < ui::CommandRegistry::id_of(b); });
    std::string out = "# Commands\n\n";
    const std::string_view version = geryon_version();
    out += std::format("{} commands of a Geryon {} window, by id: what the keymaps (`resources/keymaps`), the menus' settings "
                       "(`ui.menu.*`), the action map (`docs/action-map.md`) and the command palette name. Keys are the default "
                       "keymap's. A script's or an extension's commands come with it and aren't listed.\n\n",
                       all.size(), version);
    out += "| Command | Title | Category | Keys |\n|---|---|---|---|\n";
    for (const QAction* a : all) {
      QStringList shortcuts;
      for (const QKeySequence& k : a->shortcuts()) shortcuts << k.toString(QKeySequence::PortableText);
      QString title = a->text();
      title.remove(QLatin1Char('&'));
      title.replace(QLatin1String("|"), QLatin1String("\\|"));
      out += std::format("| `{}` | {} | {} | {} |\n", ui::CommandRegistry::id_of(a).toStdString(), title.toStdString(), ui::CommandRegistry::category_of(a).toStdString(),
                         shortcuts.join(QStringLiteral(", ")).replace(QLatin1String("|"), QLatin1String("\\|")).toStdString());
    }
    std::fwrite(out.data(), 1, out.size(), stdout);
    std::fflush(stdout);
    return 0;
  }
  // Developer: the window at a size of its own (--window-size 1512x879), for screenshots.
  if (!window_size.isEmpty()) window.resize(window_size);
  window.show();
  // First start: the welcome page (the theme, keys, text size, AI), saying first when there's
  // no Ghidra. Later starts without a usable Ghidra: the setup checks, to point at one.
  const bool interactive = !smoke_test && !bench && screenshot.isEmpty() && palette_shot.isEmpty();
  if (interactive && ui::first_run_due(dirs)) {
    ui::show_first_run(window, store, dirs, first_run_ghidra(window));
  } else if (interactive && !ghidra_env::discover(store).selected) {
    gui::SetupDialog(store, dirs, &window).exec();
  }
  if (!show_setting.isEmpty()) {
    const QString link_head = QStringLiteral("geryon://settings/");
    window.show_setting(show_setting.startsWith(link_head) ? show_setting.mid(link_head.size()) : show_setting);
  }
  QElapsedTimer clock;
  clock.start();
  if (!open_path.empty()) {
    if (window.open_project(open_path)) {
      if (!open_program.isEmpty()) window.open_program(open_program);
      const QStringList parts = compare_spec.split(QLatin1Char('|'));
      if (parts.size() == 4) {
        if (!window.has_program(parts[0])) window.open_program(parts[0]);
        if (parts[2] != parts[0] && !window.has_program(parts[2])) window.open_program(parts[2]);
      }
      for (const QString& p : matches_spec.split(QLatin1Char('|'), Qt::SkipEmptyParts) + diff_spec.split(QLatin1Char('|'), Qt::SkipEmptyParts)) {
        if (!window.has_program(p)) window.open_program(p);
      }
    }
  } else if (!smoke_test && screenshot.isEmpty() && palette_shot.isEmpty() && store.get(ui::keys::reopen_project)) {
    // The last project Geryon itself opened (Ghidra's list is only offered, never reopened).
    for (const project::RecentProject& r : app::recent_projects(store)) {
      if (!r.from_ghidra && r.exists) window.open_project(r.locator.marker());
      break;
    }
  }

  if (bench) {
    // Developer: the listing's performance check: first paint of the program given with
    // --program, then frames of paging through its listing.
    int result = 1;
    const auto measure = [&](auto&& self) -> void {
      if (!window.has_program(open_program)) {
        if (clock.elapsed() > 600000) {
          std::fprintf(stderr, "bench: the program didn't open\n");
          QCoreApplication::quit();
          return;
        }
        QTimer::singleShot(2, &app, [&, self] { self(self); });
        return;
      }
      if (!bench_graph_function.isEmpty()) {
        result = app::bench_graph(window, store, open_program, bench_graph_function, screenshot);
        QCoreApplication::quit();
        return;
      }
      auto* view = window.findChild<ui::ListingView*>();
      const double opened = static_cast<double>(clock.nsecsElapsed()) / 1e6;
      view->repaint();
      const double first = static_cast<double>(clock.nsecsElapsed()) / 1e6;
      std::vector<double> frames;
      for (int i = 0; i < 400; ++i) {
        QElapsedTimer f;
        f.start();
        QKeyEvent page(QEvent::KeyPress, i < 300 ? Qt::Key_PageDown : Qt::Key_Down, Qt::NoModifier);
        QApplication::sendEvent(view, &page);
        view->viewport()->repaint();
        frames.push_back(static_cast<double>(f.nsecsElapsed()) / 1e6);
      }
      std::vector<double> sorted = frames;
      std::ranges::sort(sorted);
      double sum = 0;
      for (double x : frames) sum += x;
      const double p99 = sorted[sorted.size() * 99 / 100];
      std::printf("bench: opened in %.0f ms, first paint at %.0f ms; %zu frames paging and scrolling: "
                  "avg %.2f ms, p50 %.2f ms, p99 %.2f ms, max %.2f ms (%.0f fps at p99)\n",
                  opened, first, frames.size(), sum / static_cast<double>(frames.size()), sorted[sorted.size() / 2], p99,
                  sorted.back(), 1000.0 / p99);
      result = 0;
      QCoreApplication::quit();
    };
    QTimer::singleShot(0, &app, [&] { measure(measure); });
    QApplication::exec();
    return result;
  }

  if (smoke_test || !screenshot.isEmpty() || !palette_shot.isEmpty()) {
    int result = 0;
    // A program being opened is waited for (up to a minute) before the shot.
    const auto shoot_when_ready = [&](auto&& self, int waited) -> void {
      const QStringList compare_parts = compare_spec.split(QLatin1Char('|'));
      const QStringList matches_parts = matches_spec.split(QLatin1Char('|'), Qt::SkipEmptyParts);
      const QStringList diff_parts = diff_spec.split(QLatin1Char('|'), Qt::SkipEmptyParts);
      const bool compare_waits = (compare_parts.size() == 4 && (!window.has_program(compare_parts[0]) || !window.has_program(compare_parts[2]))) ||
                                 (matches_parts.size() == 2 && (!window.has_program(matches_parts[0]) || !window.has_program(matches_parts[1]))) ||
                                 (diff_parts.size() == 2 && (!window.has_program(diff_parts[0]) || !window.has_program(diff_parts[1])));
      if (((!open_program.isEmpty() && !window.has_program(open_program)) || compare_waits) && waited < 60000) {
        QTimer::singleShot(100, &app, [&, self, waited] { self(self, waited + 100); });
        return;
      }
      if (diff_parts.size() == 2) {
        auto a = window.workspace().document(diff_parts[0]);
        auto b = window.workspace().document(diff_parts[1]);
        if (a != nullptr && b != nullptr) (void)window.open_diff(a, b, diff::DiffAlign::Same, {});
      }
      if (matches_parts.size() == 2) {
        auto a = window.workspace().document(matches_parts[0]);
        auto b = window.workspace().document(matches_parts[1]);
        if (a != nullptr && b != nullptr) (void)window.open_matches(a, b);
      }
      if (compare_parts.size() == 4) {
        // Each side's function by its name, and the tab in the view asked for.
        std::shared_ptr<ui::ProgramDocument> docs[2] = {window.workspace().document(compare_parts[0]), window.workspace().document(compare_parts[2])};
        program::Address entries[2];
        for (int side = 0; side < 2; ++side) {
          if (docs[side] == nullptr) continue;
          listing::ListingModel& m = docs[side]->listing();
          const std::string wanted = compare_parts[side * 2 + 1].toStdString();
          for (const program::Function& f : m.functions().all()) {
            if (!f.external && f.symbol != nullptr && m.symbols().name(*f.symbol) == wanted) {
              entries[side] = f.entry;
              break;
            }
          }
        }
        if (entries[0].valid() && entries[1].valid()) {
          if (ui::CompareTab* tab = window.open_compare(docs[0], entries[0], docs[1], entries[1])) {
            if (compare_view == QStringLiteral("c")) {
              tab->show_view(ui::CompareTab::View::C);
            } else if (compare_view.startsWith(QStringLiteral("graph"))) {
              tab->show_view(ui::CompareTab::View::Graph);
              tab->set_side_by_side(compare_view == QStringLiteral("graph-side"));
            } else if (compare_view == QStringLiteral("listing")) {
              tab->show_view(ui::CompareTab::View::Listing);
            }
          }
        } else {
          std::fprintf(stderr, "--compare: no function %s or %s\n", qPrintable(compare_parts[1]), qPrintable(compare_parts[3]));
        }
      }
      if (!go_to.isEmpty()) {
        window.omnibox()->setText(go_to);
        Q_EMIT window.omnibox()->returnPressed();
      }
      // Developer: keys to press in the focused view before the shot (space, j down, k up;
      // J and K with Shift; p is Alt+P).
      for (QChar k : keys) {
        if (k == QLatin1Char('p')) {  // Alt+P: the cursor's p-code
          window.commands().action(QStringLiteral("listing.toggle_pcode_line"))->trigger();
          continue;
        }
        const QChar lower = k.toLower();
        const int key = k == QLatin1Char(' ') ? Qt::Key_Space : lower == QLatin1Char('j') ? Qt::Key_Down : Qt::Key_Up;
        const Qt::KeyboardModifiers mods = k.isUpper() ? Qt::ShiftModifier : Qt::NoModifier;
        if (QWidget* w = QApplication::focusWidget()) {
          QKeyEvent press(QEvent::KeyPress, key, mods);
          QApplication::sendEvent(w, &press);
        }
      }
      // Developer: commands to run before the shot, by id.
      for (const QString& id : run_commands) {
        if (QAction* a = window.commands().action(id)) a->trigger();
      }
      // Developer: panels to open before the shot ("functions", "strings" …).
      for (const QString& id : panels) {
        if (QAction* a = window.commands().action(QStringLiteral("view.panel.") + id); a != nullptr && !a->isChecked()) a->trigger();
      }
      // Developer: panels detached, the first into a window of its own, the rest as its tabs.
      if (auto* docks = window.findChild<ads::CDockManager*>(); docks != nullptr && !float_panels.isEmpty()) {
        ads::CDockAreaWidget* group = nullptr;
        for (const QString& id : float_panels) {
          if (QAction* a = window.commands().action(QStringLiteral("view.panel.") + id); a != nullptr && !a->isChecked()) a->trigger();
          ads::CDockWidget* dock = docks->findDockWidget(id);
          if (dock == nullptr) {
            std::fprintf(stderr, "--float: no panel %s\n", qPrintable(id));
            continue;
          }
          dock->toggleView(true);
          if (group == nullptr) {
            dock->setFloating();
            group = dock->dockAreaWidget();
          } else {
            docks->addDockWidgetTabToArea(dock, group);
          }
        }
        if (group != nullptr && group->window() != nullptr) group->window()->resize(720, 480);
      }
      if (!omnibox_text.isEmpty()) {
        // Developer: text typed into Go to anything before the shot.
        window.omnibox()->setFocus();
        window.omnibox()->setText(omnibox_text);
        Q_EMIT window.omnibox()->textEdited(omnibox_text);
      }
      // Developer: text looked for with the listing's find bar, going to its first match.
      if (!find_text.isEmpty()) {
        if (auto* view = window.findChild<ui::ListingView*>(); view != nullptr && view->isVisible()) {
          view->find_bar().open(find_text);
          view->find_bar().next(true);
        }
      }
      // Developer: text typed into Go to anything, its dropdown open.
      if (!go_to_text.isEmpty()) {
        QLineEdit* box = window.omnibox();
        box->setFocus();
        box->setText(go_to_text);
        Q_EMIT box->textEdited(go_to_text);
      }
      // Developer: a type selected in the Data Types panel ("ROOT:/category/name").
      if (!select_type.isEmpty()) {
        const auto colon = select_type.indexOf(QLatin1Char(':'));
        if (colon > 0) window.program_panels().data_types()->select(select_type.left(colon), select_type.mid(colon + 1).toStdString());
      }
      // Developer: an instruction search ("^RET") in the Search panel.
      if (!search_text.isEmpty()) {
        window.commands().action(QStringLiteral("search.memory"))->trigger();
        window.program_panels().search()->set_query(ui::SearchPanel::Kind::Instruction, search_text);
        window.program_panels().search()->search();
      }
      // Developer: the mouse resting at a point of the listing (viewport coordinates).
      int settle = settle_ms;
      if (hover.x() >= 0) {
        if (auto* view = window.findChild<ui::ListingView*>(); view != nullptr && view->isVisible()) {
          QMouseEvent move(QEvent::MouseMove, QPointF(hover), view->viewport()->mapToGlobal(QPointF(hover)), Qt::NoButton,
                           Qt::NoButton, Qt::NoModifier);
          QApplication::sendEvent(view->viewport(), &move);
          settle += static_cast<int>(store.get(ui::keys::hover_delay).count());
        }
      }
      // Developer: a right-click at a point of the listing (--context-c: of the C, viewport
      // coordinates), its menu left open; --quick N points at its row's Nth icon.
      if (context_at.x() >= 0) {
        QTimer::singleShot(0, &app, [&window, context_at, context_c, quick] {
          QAbstractScrollArea* view = nullptr;
          if (context_c) {
            view = window.findChild<ui::DecompilerView*>();
          } else {
            view = window.findChild<ui::ListingView*>();
          }
          if (view == nullptr || !view->isVisible()) return;
          QWidget* port = view->viewport();
          const QPointF global = port->mapToGlobal(QPointF(context_at));
          QMouseEvent press(QEvent::MouseButtonPress, QPointF(context_at), global, Qt::RightButton, Qt::RightButton, Qt::NoModifier);
          QApplication::sendEvent(port, &press);
          QMouseEvent release(QEvent::MouseButtonRelease, QPointF(context_at), global, Qt::RightButton, Qt::NoButton, Qt::NoModifier);
          QApplication::sendEvent(port, &release);
          if (quick >= 0) {
            QTimer::singleShot(300, &window, [quick] {
              for (QWidget* top : QApplication::topLevelWidgets()) {
                auto* menu = qobject_cast<QMenu*>(top);
                auto* row = menu != nullptr && menu->isVisible() ? menu->findChild<ui::QuickRow*>() : nullptr;
                if (row == nullptr) continue;
                const QPointF at = row->cell(quick).center();
                QMouseEvent move(QEvent::MouseMove, at, row->mapToGlobal(at), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
                QApplication::sendEvent(row, &move);
              }
            });
          }
          QContextMenuEvent menu(QContextMenuEvent::Mouse, context_at, global.toPoint());
          QApplication::sendEvent(port, &menu);  // its menu runs until the shot is taken
        });
      }
      // Developer: commands that open a dialog (perhaps a modal one), run once the shot is
      // waiting, so a dialog's own event loop doesn't hold it up.
      for (const QString& id : dialog_commands) {
        QTimer::singleShot(0, &app, [&window, id] {
          if (QAction* a = window.commands().action(id)) a->trigger();
        });
      }
      // Developer: commands run halfway through the settle, in order.
      if (!later_commands.isEmpty()) {
        QTimer::singleShot(settle / 2, &app, [&window, later_commands] {
          for (const QString& id : later_commands) {
            if (QAction* a = window.commands().action(id)) a->trigger();
          }
        });
      }
      if (click_graph.x() >= 0) {
        QTimer::singleShot(settle * 3 / 4, &app, [&window, click_graph] {
          for (ui::GraphView* view : window.findChildren<ui::GraphView*>()) {
            if (!view->isVisible()) continue;
            const QPointF at(click_graph), global = view->mapToGlobal(at);
            QMouseEvent press(QEvent::MouseButtonPress, at, global, Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
            QApplication::sendEvent(view, &press);
            QMouseEvent release(QEvent::MouseButtonRelease, at, global, Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
            QApplication::sendEvent(view, &release);
            break;
          }
        });
      }
      // Developer: the component gallery, saved beside the shot as its dialog.
      if (gallery) {
        QWidget* shown = ui::make_component_gallery(&window);
        shown->show();
        if (!gallery_open.isEmpty()) {
          QTimer::singleShot(300, shown, [shown, words = gallery_open] {
            for (QPushButton* b : shown->findChildren<QPushButton*>()) {
              if (b->text() == words) return b->click();
            }
            std::fprintf(stderr, "no gallery button %s\n", qPrintable(words));
          });
        }
      }
      QTimer::singleShot(settle, &app, [&] {
      if (smoke_test) result = smoke_check(themes, window, store, dirs);
      const auto save = [&](QWidget& w, const QString& file) {
        QPixmap shot = w.grab();
        // Popups and message cards are windows of their own: drawn in where they are, menus
        // under their tips.
        for (const bool tips : {false, true}) {
          for (QWidget* top : QApplication::topLevelWidgets()) {
            if (top == &w || !top->isVisible()) continue;
            const bool tip = top->objectName() == QStringLiteral("QuickTip") || top->objectName() == QStringLiteral("Tip");
            const QString kind = top->objectName();
            const bool card = kind == QStringLiteral("MessageCard") || kind == QStringLiteral("PickerCard") || kind == QStringLiteral("ProgressCard") ||
                              kind == QStringLiteral("FormDialog");
            const bool popup = top->windowType() == Qt::Popup || qobject_cast<const ui::FloatingCard*>(top) != nullptr;  // a menu, a popover, a hover card
            if (tip != tips || (!tip && !card && !popup)) continue;
            QPainter p(&shot);
            p.drawPixmap(top->geometry().topLeft() - w.geometry().topLeft(), top->grab());
          }
        }
        if (!shot.save(file)) {
          std::fprintf(stderr, "cannot write %s\n", qPrintable(file));
          result = 1;
        }
      };
      if (!screenshot.isEmpty()) {
        save(window, screenshot);
        // The windows the --dialog commands opened and the --float panels' windows, each beside
        // the shot (shot.dialog1.png, shot.float1.png …).
        int n = 0, floats = 0;
        for (QWidget* top : QApplication::topLevelWidgets()) {
          if (top == &window || !top->isVisible()) continue;
          const bool floating = qobject_cast<ads::CFloatingDockContainer*>(top) != nullptr;
          if (!floating && qobject_cast<QDialog*>(top) == nullptr) continue;
          QString file = screenshot;
          file.insert(file.lastIndexOf(QLatin1Char('.')) < 0 ? file.size() : file.lastIndexOf(QLatin1Char('.')),
                      floating ? QStringLiteral(".float%1").arg(++floats) : QStringLiteral(".dialog%1").arg(++n));
          save(*top, file);
        }
      }
      if (!dump_widgets.isEmpty() && !dump_visible_widgets(dump_widgets)) result = 1;
      if (!palette_shot.isEmpty()) {
        window.go_to_anything().open(QStringLiteral(">"));
        save(window.go_to_anything(), palette_shot);
      }
      QCoreApplication::quit();
      });
    };
    QTimer::singleShot(0, &app, [&] { shoot_when_ready(shoot_when_ready, 0); });
    QApplication::exec();
    return result;
  }
  return QApplication::exec();
}
