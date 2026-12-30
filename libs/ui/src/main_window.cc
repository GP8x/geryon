#include "command_needs.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/notes_tab.hh"
#include "geryon/ui/review_tab.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/search_panel.hh"
#include "geryon/search/bytes.hh"


#include "geryon/ai/ai_settings.hh"
#include "geryon/analysis/block_models.hh"
#include "geryon/analysis/program_graphs.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/ui/call_graph_tab.hh"
#include "geryon/ui/data_graph_tab.hh"
#include "geryon/ui/pcode_graph_tab.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/hex_tab.hh"
#include "docks/left_pane.hh"
#include "docks/panel_docks.hh"
#include "hex/hex_view.hh"
#include "geryon/importer/packed.hh"
#include "geryon/ui/graph_tab.hh"
#include "geryon/ui/graph_view.hh"

#include "geryon/ui/function_dialog.hh"
#include "geryon/ui/function_stack_tab.hh"

#include "geryon/ui/archive_registry.hh"
#include "geryon/ui/decompiler_compare.hh"
#include "geryon/ui/pcode_panel.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/settings_window.hh"

#include <DockAreaTabBar.h>
#include <DockAreaTitleBar.h>
#include <DockAreaWidget.h>
#include <DockContainerWidget.h>
#include <DockManager.h>
#include <DockWidget.h>
#include <DockWidgetTab.h>
#include <FloatingDockContainer.h>
#include <IconProvider.h>

#include <QAction>
#include <QPainter>
#include <QCryptographicHash>
#include <QApplication>
#include <QKeyEvent>
#include <QScopeGuard>
#include <QMimeData>
#include <QDropEvent>
#include <QDragEnterEvent>
#include <QCloseEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QFile>
#include <QRegularExpression>
#include <QProcess>
#include <unistd.h>
#include <QLineEdit>
#include <QAbstractButton>
#include <QSpacerItem>
#include <QAbstractItemView>
#include <QClipboard>
#include <QGuiApplication>
#include <QMenu>
#include <QMenuBar>
#include <QDesktopServices>
#include <QButtonGroup>
#include <QFormLayout>
#include <QStorageInfo>
#include <QLocale>
#include <QUrl>
#include <QMouseEvent>
#include <QPointer>
#include <QVariantAnimation>
#include <QResizeEvent>
#include <QRegion>
#include <QSet>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStackedWidget>
#include <QTabBar>
#include <QToolButton>
#include <QStatusBar>
#include <QTimer>
#include <QXmlStreamReader>
#include <QWidgetAction>
#include <QToolBar>
#include <QVBoxLayout>
#include <QWindow>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <numeric>
#include <tuple>
#include <set>
#include <thread>
#include <utility>

#include "geryon/base/log.hh"
#include "geryon/base/paths.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/writer.hh"
#include "geryon/fallback/fallback.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/files.hh"
#include "geryon/cparse/parser_profiles.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/analysis_commands.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/fid_commands.hh"
#include "geryon/ui/fid_tab.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/field_header.hh"
#include "geryon/ui/go_to.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"

#include "geryon/ui/commands.hh"
#include "geryon/ui/help_dialogs.hh"
#include "geryon/ui/fallback_jobs.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/parse_c_dialog.hh"
#include "geryon/ui/code_editor_tab.hh"
#include "geryon/ui/container_tab.hh"
#include "geryon/ui/text_file_tab.hh"
#include "geryon/ui/type_compare.hh"
#include "geryon/ui/compare_tab.hh"
#include "geryon/ui/matches_tab.hh"
#include "geryon/ui/program_diff_view.hh"
#include "geryon/ui/duplicates_tab.hh"
#include "geryon/ui/copies_bar.hh"
#include "geryon/ui/type_editor_tab.hh"
#include "geryon/ui/enum_editor_tab.hh"
#include "live_fonts.hh"
#include "type_editor/function_definition_dialog.hh"
#include "type_editor/typedef_dialog.hh"
#include "geryon/changeset/enum_session.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/changeset/type_session.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/import_dialog.hh"
#include "geryon/ui/native_import_dialog.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/layout_manager.hh"
#include "geryon/ui/new_project_dialog.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_panels.hh"
#include "compare/compare_commands.hh"
#include "panels/selection_tables.hh"
#include "geryon/ui/program_trees_panel.hh"
#include "panels/source_files_panel.hh"
#include "geryon/ui/program_settings.hh"
#include "geryon/ui/program_summary_tab.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/project_panel.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/load_libraries_dialog.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/project/archive.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/project_settings.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/design.hh"
#include "theme/focus.hh"
#include "theme/shadow.hh"
#include "theme/tips.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/tasks_panel.hh"
#ifdef GERYON_SCRIPTING
#include "geryon/ui/extensions.hh"
#include "geryon/ui/python_panel.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/script_editor.hh"
#include "geryon/ui/script_environment.hh"
#include "geryon/ui/script_manager_panel.hh"
#include "geryon/ui/script_output_panel.hh"
#endif
#include "geryon/ui/assistant_pill.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/ai_batch_dialog.hh"
#include "geryon/ui/brief_tab.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/window_chrome.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/listing_options.hh"
#include "geryon/ui_core/overlay_settings.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "rail_fold.hh"
#include "setting_links.hh"
#include "view_options.hh"

namespace geryon::ui {

namespace {

/// Whether a page's graph can be written as data: the call graphs are pictures only.
bool exports_data(const EditorTab* page) {
  return qobject_cast<const CallGraphTab*>(page) == nullptr && qobject_cast<const ProgramCallGraphTab*>(page) == nullptr;
}

// What a rail button says besides its icon: an accent bar at the rail's edge while its panel is
// in front, a dot while it's open elsewhere, a count while it has news. Drawn over the button,
// the mouse going through to it; the button's action carries the state (MainWindow::update_rail).
class RailMarks final : public QWidget {
 public:
  explicit RailMarks(QToolButton* button) : QWidget(button), button_(button) {
    setObjectName(QStringLiteral("RailMarks"));
    setAttribute(Qt::WA_TransparentForMouseEvents);
    setGeometry(button->rect());
    button->installEventFilter(this);
    show();
  }

  /// The front mark as it's drawn now: 0 to 1 while it grows in (appearance.motion all).
  [[nodiscard]] double front_grown() const { return grown_; }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (watched == button_ && event->type() == QEvent::Resize) setGeometry(button_->rect());
    return false;
  }

  void paintEvent(QPaintEvent*) override {
    const QAction* a = button_->defaultAction();
    const ThemeManager* tm = ThemeManager::instance();
    if (a == nullptr || tm == nullptr) return;
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    const bool front = a->property("rail_front").toBool();
    if (front != front_) {
      front_ = front;
      grow(front);
    }
    if (front) {
      const double h = height() * 0.6 * grown_;
      p.setBrush(tm->color("ui.accent"));
      p.drawRoundedRect(QRectF(0, (height() - h) / 2, 3, h), 1.5, 1.5);
    }
    if (a->property("rail_elsewhere").toBool()) {
      p.setBrush(tm->color("ui.rail_icon_active"));
      p.drawEllipse(QPointF(width() - 6.5, height() - 6.5), 2.5, 2.5);
    }
    if (const int n = a->property("rail_badge").toInt(); n > 0) {
      // One figure stands clear of the icon; more would lie on it, so there's a dot, and the
      // tooltip and the panel say how many.
      const QFont f = role_font(TextRole::Label, font());  // small and semibold
      const int h = QFontMetrics(f).height();
      const QString text = n > 9 ? QString() : QString::number(n);
      const double d = text.isEmpty() ? h * 0.6 : h;
      const QRectF box(width() - d - (h - d) / 2 - 0.5, (h - d) / 2 + 0.5, d, d);
      const QString tone = a->property("rail_badge_tone").toString();
      p.setPen(QPen(tm->color("ui.rail"), 1.5));  // a ring, apart from the icon under it
      p.setBrush(tm->color(tone.isEmpty() ? std::string("ui.accent") : tone.toStdString()));
      p.drawEllipse(box);
      p.setPen(tm->color("ui.accent_text"));
      p.setFont(f);
      p.drawText(box, Qt::AlignCenter, text);
    }
  }

 private:
  /// Its panel came to the front: the mark grows from its middle, at motion all.
  void grow(bool front) {
    if (grow_ != nullptr) grow_->stop();
    grown_ = 1.0;
    if (!front || current_motion() != MotionLevel::All) return;
    grow_ = new QVariantAnimation(this);
    grow_->setObjectName(QStringLiteral("MotionIn"));
    grow_->setDuration(motion_ms(Motion::Standard));
    grow_->setStartValue(0.0);
    grow_->setEndValue(1.0);
    grow_->setEasingCurve(QEasingCurve::OutCubic);
    connect(grow_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) {
      grown_ = v.toDouble();
      update();
    });
    grown_ = 0.0;
    grow_->start(QAbstractAnimation::DeleteWhenStopped);
  }

  QToolButton* button_;
  bool front_ = false;
  double grown_ = 1.0;
  QPointer<QVariantAnimation> grow_;
};

}  // namespace

namespace {

void size_new_area(QWidget* area, int width = 320);

/// The window works from this size up, and a panel's own window from this one.
constexpr QSize kSmallestWindow(720, 480);
constexpr QSize kSmallestFloating(280, 180);
/// Go to anything keeps this much in a narrow window, until there's nothing else left to give.
constexpr int kLeastGoTo = 160;

/// A sidebar's width when first opened, and the property that says it has been.
constexpr int kSidebarWidth = 400;
constexpr const char* kSidebarSized = "sidebar_sized";
/// The left panels' width, and how narrow their column is when it has none of its own yet.
constexpr int kLeftWidth = 320;
constexpr int kNoWidth = 200;
/// How low a panel that says how narrow it may be can be made: what the rest have.
constexpr int kLeastHeight = 40;

/// A sidebar's width, or what its content needs where the font's wider: nothing in it scrolled
/// out of sight, and a header of its own (in its tab's place) whole.
int sidebar_width(const ads::CDockWidget* dock) {
  if (dock->widget() == nullptr) return kSidebarWidth;
  const ads::CDockAreaWidget* a = dock->dockAreaWidget();
  const int frame = a != nullptr ? std::clamp(a->width() - dock->widget()->width(), 0, 16) : 4;
  int needs = dock->widget()->minimumSizeHint().width();
  if (a != nullptr && a->titleBar() != nullptr && dock->widget()->property("own_header").toBool()) needs = std::max(needs, a->titleBar()->sizeHint().width());
  // A panel may open wider than the rest ("sidebar_width"), as the Assistant does.
  return std::max({kSidebarWidth, dock->widget()->property("sidebar_width").toInt(), needs + frame});
}

ads::DockWidgetArea side_of(MainWindow::PanelArea area) {
  switch (area) {
    case MainWindow::PanelArea::Left: return ads::LeftDockWidgetArea;
    case MainWindow::PanelArea::Right: return ads::RightDockWidgetArea;
    case MainWindow::PanelArea::Bottom: break;
  }
  return ads::BottomDockWidgetArea;
}

/// A menu of the menu bar's: an icon only where the command is a button somewhere too.
ItemMenu* add_bar_menu(QMenuBar* bar, const QString& title) {
  auto* menu = new ItemMenu(title, bar);
  menu->set_icons(ItemMenu::Icons::OnButtons);
  bar->addMenu(menu);
  return menu;
}

/// Gives each of the menu bar's menus the letter it's made with (its &), or another of its name's
/// where a command's key is Alt and that letter: with both on one key, neither would run.
void set_menu_letters(QMenuBar* bar, const CommandRegistry& commands) {
  QSet<QChar> taken;
  for (const QAction* a : commands.actions()) {
    for (const QKeySequence& key : a->shortcuts()) {
      if (key.count() != 1 || key[0].keyboardModifiers() != Qt::AltModifier) continue;
      if (key[0].key() >= Qt::Key_A && key[0].key() <= Qt::Key_Z) taken.insert(QChar(static_cast<char16_t>(key[0].key())));
    }
  }
  constexpr char kTitle[] = "menu_title";  // as it's made, with its own letter
  QList<QAction*> others;
  for (QAction* top : bar->actions()) {
    if (!top->property(kTitle).isValid()) top->setProperty(kTitle, top->text());
    const QString title = top->property(kTitle).toString();
    const qsizetype mark = title.indexOf(QLatin1Char('&'));
    if (mark < 0 || mark + 1 >= title.size()) continue;
    if (const QChar own = title[mark + 1].toUpper(); !taken.contains(own)) {
      taken.insert(own);
      top->setText(title);
    } else {
      others.push_back(top);
    }
  }
  for (QAction* top : others) {
    QString title = top->property(kTitle).toString().remove(QLatin1Char('&'));
    for (qsizetype i = 0; i < title.size(); ++i) {
      if (!title[i].isLetter() || taken.contains(title[i].toUpper())) continue;
      taken.insert(title[i].toUpper());
      title.insert(i, QLatin1Char('&'));
      break;
    }
    top->setText(title);
  }
}

/// Ticking a checkable entry leaves its menu open, so several can be ticked in a row.
class KeepMenuOpen final : public QObject {
 public:
  explicit KeepMenuOpen(QMenu* menu) : QObject(menu) { menu->installEventFilter(this); }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::MouseButtonRelease) {
      auto* menu = static_cast<QMenu*>(watched);
      QAction* action = menu->actionAt(static_cast<QMouseEvent*>(event)->position().toPoint());
      if (action != nullptr && action->isCheckable() && action->isEnabled()) {
        action->trigger();
        return true;
      }
    }
    return QObject::eventFilter(watched, event);
  }
};

QString key_text(std::string_view key) { return QString::fromUtf8(key.data(), static_cast<qsizetype>(key.size())); }

/// A toast's Open Settings: Settings opened at `key`.
Note open_settings_note(MainWindow* window, std::string_view key) {
  Note note;
  note.action = QObject::tr("Open Settings");
  note.act = [w = QPointer<MainWindow>(window), k = key_text(key)] {
    if (w != nullptr) w->show_setting(k);
  };
  return note;
}

/// A setting a "Don't ask" tick turns, written at the User scope and saved.
void keep_setting(settings::Store& store, std::string_view key, const settings::Value& value) {
  if (store.set(key, value, settings::Scope::User)) (void)settings::save_scope(store, settings::Scope::User, settings::standard_dirs().user);
}

/// Why a program can't load libraries, in plain words for the loader's set refusals.
QString library_refusal(const std::string& message) {
  if (message.starts_with("Cannot Load Libraries. Program does not have file bytes")) return QObject::tr("its file's bytes aren't kept with it");
  if (message.starts_with("Cannot Load Libraries. Program does not support")) return QObject::tr("its format has no libraries to load");
  if (message == "Language not found.") return QObject::tr("its language isn't in the Ghidra install");
  return QString::fromStdString(message);
}

PickRow pick_row(QString title, QString quiet = {}, QString trail = {}) {
  PickRow row;
  row.title = std::move(title);
  row.quiet = std::move(quiet);
  row.trail = std::move(trail);
  row.path = row.quiet.contains(QLatin1Char('/')) && !row.quiet.contains(QLatin1Char(' '));
  return row;
}

/// Names for a sentence: all of a few, else the first ones and how many more.
QString name_list(const QStringList& names) {
  constexpr qsizetype kShown = 3;
  if (names.size() <= kShown + 1) return names.join(QStringLiteral(", "));
  const qsizetype more = names.size() - kShown;
  return QObject::tr("%1 and %2 more").arg(names.first(kShown).join(QStringLiteral(", "))).arg(more);
}

/// "1 file", "12 files": how many source files Find in Sources has read.
QString files_count(int n) { return QObject::tr("%n file(s)", nullptr, static_cast<int>(n)); }

}  // namespace

/// A definition Find in Sources found: the file, the line, and the line's text.
struct MainWindow::SourceHit {
  std::filesystem::path file;
  int line = 0;
  QString text;
};

/// Find in Sources' walk of the folders, on a worker of its own; it goes with this, the walk
/// asked to stop and waited for.
struct MainWindow::SourceSearch {
  std::uint64_t turn = 0;
  std::thread worker;
  std::shared_ptr<std::atomic<bool>> stop = std::make_shared<std::atomic<bool>>(false);
  TaskRegistry::Id task = 0;
  SourceSearch() = default;
  SourceSearch(const SourceSearch&) = delete;
  SourceSearch& operator=(const SourceSearch&) = delete;
  ~SourceSearch() {
    stop->store(true);
    if (worker.joinable()) worker.join();
  }
};

MainWindow::MainWindow(settings::Store& store, const std::filesystem::path& config_dir, RecentProjectsService recent,
                       QWidget* parent)
    : MainWindow(new Workspace(store, config_dir, std::move(recent)), true, parent) {}

MainWindow::MainWindow(Workspace& workspace) : MainWindow(&workspace, false, nullptr) {}

MainWindow::MainWindow(Workspace* workspace, bool first, QWidget* parent)
    : QMainWindow(parent), workspace_(workspace), store_(workspace->store()), first_(first), recent_(workspace->recent()) {
  setObjectName(QStringLiteral("MainWindow"));
  SettingLinks::install();  // geryon://settings/… links, wherever they're opened
  workspace_->add_window(this);
  session_ = &workspace_->session();
  jobs_ = &workspace_->jobs();
  commands_ = new CommandRegistry(this);
  // Each of the AI's commands goes with its switch, whenever it's registered.
  connect(commands_, &CommandRegistry::added, this, [this](QAction* a) {
    if (is_ai_command(CommandRegistry::id_of(a), CommandRegistry::category_of(a), tr("AI"))) hold_ai_command(workspace_->ai().surfaces(), a);
  });
  register_commands();
  add_type_editor_commands();
  add_compare_commands(*commands_, this);
  add_graph_commands();
  add_stack_editor_commands();
  add_enum_editor_commands();
  add_code_editor_commands();
  // The built-in editor, for scripting.editor.command's builtin (and auto without VS Code):
  // in the window in front.
  set_builtin_editor([ws = workspace_](const std::filesystem::path& file, int line) {
    MainWindow* w = ws->active_window();
    if (w == nullptr && !ws->windows().empty()) w = ws->windows().front();
    if (w == nullptr) return false;
    w->open_code_editor(file, line);
    w->raise();
    return true;
  });
  build_top_bar();
  build_window_controls();

  rail_ = new QToolBar(tr("Panels"), this);
  rail_->setObjectName(QStringLiteral("IconRail"));
  rail_->setMovable(false);
  rail_->setFloatable(false);
  rail_->setOrientation(Qt::Vertical);
  rail_->setIconSize(QSize(icon_px(IconSize::Rail), icon_px(IconSize::Rail)));
  rail_->setToolButtonStyle(Qt::ToolButtonIconOnly);
  addToolBar(Qt::LeftToolBarArea, rail_);
  // The rail is always there: nothing hides or moves it (createPopupMenu() offers no
  // toolbars), and its right-click menu chooses its panels.
  rail_->setAllowedAreas(Qt::LeftToolBarArea);
  rail_->toggleViewAction()->setEnabled(false);
  rail_->toggleViewAction()->setVisible(false);
  rail_->setContextMenuPolicy(Qt::CustomContextMenu);
  rail_timer_ = new QTimer(this);
  rail_timer_->setSingleShot(true);
  rail_timer_->setInterval(50);
  connect(rail_timer_, &QTimer::timeout, this, &MainWindow::update_rail);
  auto* foot = new QWidget(rail_);
  foot->setObjectName(QStringLiteral("RailSpacer"));
  foot->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Expanding);
  rail_spacer_ = new QWidgetAction(this);
  rail_spacer_->setDefaultWidget(foot);
  connect(rail_, &QWidget::customContextMenuRequested, this, [this](QPoint at) { show_rail_menu(rail_->mapToGlobal(at)); });
  // Geryon's chrome on every dialog too, while it draws its own title bar.
  if (first_ && window_controls_ != nullptr) new DialogChrome(this);

  // Docking. The manager makes itself the central widget. Its icons are Lucide's,
  // tinted by the theme, and its areas sit inset on the window color.
  ads::CDockManager::setConfigFlags(ads::CDockManager::DefaultOpaqueConfig);
  // Geryon's sheet (dock_stylesheet) is the only one: Qt-ADS's own, which it loads again as the
  // palette changes, left its icons on the area buttons made under it. It is still loaded
  // once, as the manager is made: that's what sets what Qt-ADS compares a palette change with
  // (DockManagerPrivate::CurrentStylesheetDark), which DisableStylesheet from the start leaves
  // unset for the eventFilter to read. Taken off below before any of its widgets is made.
  ads::CDockManager::setConfigFlag(ads::CDockManager::DisableStylesheet, false);
  ads::CDockManager::setConfigFlag(ads::CDockManager::FocusHighlighting, true);
  // A dragged panel's outline follows the pointer, not a picture of it over the places to aim at.
  ads::CDockManager::setConfigFlag(ads::CDockManager::DragPreviewShowsContentPixmap, false);
  // Which control and which panel has the keys, the window dimmed behind a dialog, menus that
  // float with a shadow, and tooltips that show a command's keys.
  FocusRing::install();
  DialogScrim::install();
  install_drop_cards();
  Tips::install();
  // A floating panel's window shows the panel's icon.
  ads::CDockManager::setConfigFlag(ads::CDockManager::FloatingContainerHasWidgetIcon, true);
  // An area's Float and Close are under its ··· menu (PanelAreaTitleBar); its tabs' list shows
  // as they don't all fit.
  ads::CDockManager::setConfigFlag(ads::CDockManager::DockAreaHasUndockButton, false);
  ads::CDockManager::setConfigFlag(ads::CDockManager::DockAreaHasCloseButton, false);
  ads::CDockManager::setConfigFlag(ads::CDockManager::DockAreaDynamicTabsMenuButtonVisibility, true);
  ads::CIconProvider& ads_icons = ads::CDockManager::iconProvider();
  ads_icons.registerCustomIcon(ads::TabCloseIcon, icon("x"));
  ads_icons.registerCustomIcon(ads::DockAreaCloseIcon, icon("x"));
  ads_icons.registerCustomIcon(ads::DockAreaMenuIcon, icon("chevron-down"));
  ads_icons.registerCustomIcon(ads::DockAreaUndockIcon, icon("external-link"));
  ads_icons.registerCustomIcon(ads::DockAreaMinimizeIcon, icon("minus"));
  ads_icons.registerCustomIcon(ads::AutoHideIcon, icon("pin"));
  docks_ = new ads::CDockManager(this);
  docks_->setStyleSheet(QString());  // Qt-ADS's, off again; Geryon's comes with apply_theme
  ads::CDockManager::setConfigFlag(ads::CDockManager::DisableStylesheet, true);
  docks_->setComponentsFactory(new PanelComponents);  // Dock in a floating panel's tab and area menus
  // Each area's panel in front has its bar in the area's title bar, as there's room.
  headers_timer_ = new QTimer(this);
  headers_timer_->setSingleShot(true);
  headers_timer_->setInterval(0);
  connect(headers_timer_, &QTimer::timeout, this, &MainWindow::sync_panel_headers);
  connect(docks_, &ads::CDockManager::dockAreaCreated, this, [this](ads::CDockAreaWidget* area) {
    const auto later = [timer = headers_timer_] {
      if (!timer->isActive()) timer->start();
    };
    connect(area, &ads::CDockAreaWidget::currentChanged, headers_timer_, later);
    // Another tab may come first.
    ads::CDockAreaTabBar* tabs = area->titleBar()->tabBar();
    connect(tabs, &ads::CDockAreaTabBar::tabMoved, headers_timer_, later);
    for (const auto signal : {&ads::CDockAreaTabBar::tabOpened, &ads::CDockAreaTabBar::tabClosed, &ads::CDockAreaTabBar::tabInserted}) {
      connect(tabs, signal, headers_timer_, later);
    }
    schedule_panel_headers();
  });
  docks_->setContentsMargins(metrics::gutter, 0, metrics::gutter, 0);  // apart from the rail as from each other
  keep_dock_tab_widths(*docks_);  // a tab's close button doesn't change its width
  round_dock_area_corners(*docks_);  // the panels' content square, their frames round
  mark_landing(*docks_);
  // A panel about to float has its place noted, for Dock; its window gets Geryon's title bar,
  // which moves it as Wayland allows and has Dock on it.
  connect(docks_, &ads::CDockManager::floatingWidgetCreated, this, [this](ads::CFloatingDockContainer* floating) {
    remember_docked_places();
    floating->setMinimumSize(kSmallestFloating);
    if (!docks_->isRestoringState()) {  // a layout's windows are where they were
      open_on_screen(floating);
      QTimer::singleShot(0, this, &MainWindow::keep_keys_in_docks);  // once the panel is in it
    }
    if (window_controls_ != nullptr) {
      frame_floating_panel(floating, [this, guarded = QPointer<ads::CFloatingDockContainer>(floating)] {
        if (guarded != nullptr) dock_floating(guarded);
      });
    }
  });
  connect(docks_, &ads::CDockManager::stateRestored, this, &MainWindow::remember_docked_places);
  connect(docks_, &ads::CDockManager::stateRestored, this, &MainWindow::schedule_panel_headers);
  connect(docks_, &ads::CDockManager::floatingWidgetCreated, this, &MainWindow::schedule_panel_headers);
  // The center holds the programs' tab groups. Qt-ADS wants the central widget before
  // any other.
  welcome_ = new WelcomePage(*commands_, recent_, this);
  auto* center = new ads::CDockWidget(docks_, tr("Welcome"));
  center->setObjectName(QStringLiteral("Centre"));
  editor_ = new EditorArea(center);
  editor().setProperty("command_place", tr("Code views"));  // the Keymap page's Where, here and at the other scopes
  edit_commands_ = new EditCommands(*this, *commands_, store_);
  analysis_commands_ = new AnalysisCommands(*this, *commands_, store_);
  fid_commands_ = new FidCommands(*this, *commands_, store_);
  if (first_) editor_->set_welcome(welcome_, tr("Welcome"));
  editor_->set_whole_titles(store_.get(keys::tab_kind_prefix));
  connect(editor_, &EditorArea::current_changed, this, [this] {
    // The start page has done its part once there's something to work on.
    if (editor_->welcome() != nullptr && !welcome_asked_ && !editor_->all_tabs().empty()) {
      editor_->set_welcome(nullptr, {});
      welcome_->setParent(this);  // kept, out of the way
      welcome_->hide();
    }
    if (editor_->welcome() == nullptr) welcome_asked_ = false;
    // What follows the front listing first: the program in front is told through them too.
    for (EditorTab* tab : editor_->all_tabs()) {
      if (auto* decompiler = qobject_cast<DecompilerTab*>(tab)) decompiler->follow(editor_->current_tab());
      if (auto* graph = qobject_cast<FunctionGraphTab*>(tab); graph != nullptr && editor_->current_tab() != nullptr) graph->follow(editor_->current_tab());
      if (auto* calls = qobject_cast<CallGraphTab*>(tab); calls != nullptr && editor_->current_tab() != nullptr) calls->follow(editor_->current_tab());
      if (auto* program_calls = qobject_cast<ProgramCallGraphTab*>(tab); program_calls != nullptr && editor_->current_tab() != nullptr) program_calls->follow(editor_->current_tab());
      if (auto* hex = qobject_cast<HexTab*>(tab); hex != nullptr && editor_->current_tab() != nullptr) hex->follow(editor_->current_tab());
    }
    if (location_ != nullptr) follow_location();
    if (update_navigation_) update_navigation_();
    if (panels_ != nullptr) panels_->set_view(current_view());
    if (edit_commands_ != nullptr) edit_commands_->update();
    if (analysis_commands_ != nullptr) analysis_commands_->update();
    if (fid_commands_ != nullptr) fid_commands_->update();
    if (marked_status_ != nullptr) update_marked_status();
    if (unsaved_status_ != nullptr) update_program_status();
    if (analysis_pill_ != nullptr) analysis_pill_->set_program(current_document());
    if (rail_timer_ != nullptr) schedule_rail_update();
    if (QAction* pin = commands_->action(QStringLiteral("tab.pin"))) {
      const EditorTab* tab = editor_->current_page();
      pin->setChecked(tab != nullptr && tab->pinned());
    }
    if (QAction* data = commands_->action(QStringLiteral("graph.export"))) data->setEnabled(exports_data(editor_->current_page()));
    offer_analysis();
    // Add to Program goes into the program in front.
    if (QAction* add_to = commands_->action(QStringLiteral("project.add_to_program"))) add_to->setEnabled(session_->writable() && editor_->current_tab() != nullptr);
    if (QAction* libs = commands_->action(QStringLiteral("import.load_libraries"))) libs->setEnabled(session_->writable() && editor_->current_tab() != nullptr);
    update_decompiler_toggle();
    // The Differences panel shows the diff of the Diff tab in front, and offers one while there's
    // a listing's program to diff.
    if (differences_ != nullptr) differences_->set_program_open(editor_->current_tab() != nullptr);
    if (auto* d = qobject_cast<ProgramDiffTab*>(editor_->current_page()); d != nullptr && differences_ != nullptr) differences_->set_session(d->session().get());
  });
  connect(editor_, &EditorArea::close_requested, this, &MainWindow::close_tab);
  connect(editor_, &EditorArea::split_requested, this, &MainWindow::split_tab);
  connect(editor_, &EditorArea::menu_requested, this, &MainWindow::show_tab_menu);
  connect(editor_, &EditorArea::options_requested, this, [this](EditorTab* tab, QWidget* anchor) {
    if (const ViewOptions* view = view_options(tab->options_view())) open_view_options(*this, *view, anchor);
  });
  connect(editor_, &EditorArea::tear_off_requested, this, &MainWindow::tear_off);
  connect(editor_, &EditorArea::tab_arrived, this, &MainWindow::attach);
  connect(editor_, &EditorArea::tab_leaving, this, [this](EditorTab* tab) {
    detach(tab);
    QMetaObject::invokeMethod(this, [this] { after_tabs_changed(); }, Qt::QueuedConnection);
  });
  // The bar offering a field's rename in its type's copies, above the editors.
  auto* middle = new QWidget(center);
  auto* stack = new QVBoxLayout(middle);
  stack->setContentsMargins(0, 0, 0, 0);
  stack->setSpacing(0);
  copies_bar_ = new CopiesBar(middle);
  connect(copies_bar_, &CopiesBar::message, this, [this](const QString& text) { say(text); });
  stack->addWidget(copies_bar_);
  stack->addWidget(editor_, 1);
  editor_bars_ = stack;
  // The editors scroll themselves: no scroll area around them, whose filled background showed
  // under the tabs in the window's color, not the panels'.
  center->setWidget(middle, ads::CDockWidget::ForceNoScrollArea);
  center->setFeature(ads::CDockWidget::NoTab, true);
  setAcceptDrops(true);  // files, wherever they're dropped
  docks_->setCentralWidget(center);
  connect(welcome_, &WelcomePage::open_requested, this, [this](const QString& path) { open_project(path.toStdString()); });
  connect(welcome_, &WelcomePage::continue_requested, this, &MainWindow::continue_at);
  connect(welcome_, &WelcomePage::files_dropped, this, &MainWindow::open_dropped);
  connect(workspace_, &Workspace::document_ready, this, &MainWindow::note_program);

  project_panel_ = new ProjectPanel(*session_, store_, this);
  project_panel_->set_empty_actions({commands_->action(QStringLiteral("project.open")), commands_->action(QStringLiteral("project.new"))},
                                    {commands_->action(QStringLiteral("project.import"))});
  project_dock_ = add_panel(QStringLiteral("project"), tr("Project"), "folder-tree", project_panel_);
  {
    // The Project panel's own commands: their keys work while it has focus.
    const QString proj = tr("Project");
    QAction* folder = commands_->add(QStringLiteral("project.new_folder"), tr("New Folder"), proj,
                                     [this] { project_panel_->new_folder(); }, "folder", project_panel_);
    QAction* rename = commands_->add(QStringLiteral("project.rename"), tr("Rename"), proj,
                                     [this] { project_panel_->rename_current(); }, {}, project_panel_);
    QAction* remove = commands_->add(QStringLiteral("project.delete"), tr("Delete…"), proj,
                                     [this] { project_panel_->delete_current(); }, {}, project_panel_);
    commands_->set_needs({"project.rename", "project.delete"}, tr("choose it in the Project panel"),
                         [this] { return project_panel_->current_path().value_or("/") != "/"; });
    const auto enable = [this, folder, rename, remove] {
      for (QAction* a : {folder, rename, remove}) a->setEnabled(session_->writable());
    };
    connect(session_, &ProjectSession::opened, this, enable);
    connect(session_, &ProjectSession::closed, this, enable);
    enable();
  }
  connect(project_panel_, &ProjectPanel::file_activated, this, [this](const QString& path) { open_program(path); });
  connect(project_panel_, &ProjectPanel::file_activated_other, this, [this](const QString& path) { open_program(path, OpenIn::Other); });
  connect(project_panel_, &ProjectPanel::open_requested, this, [this](const QString& path, bool new_window) {
    open_program(path, new_window ? OpenIn::NewWindow : OpenIn::Tab);
  });
  connect(session_, &ProjectSession::closed, this, [this] {
    // A closed project's programs close with it.
    close_all_tabs();
    after_tabs_changed();
  });
  // An archive isn't left reading a project that closes by a way that didn't ask about it: it
  // stops, and the project's files are let go of, before the project goes.
  connect(session_, &ProjectSession::about_to_close, this, [this] {
    if (archive_job_ != nullptr) archive_job_->stop_and_wait();
  });
  connect(project_panel_, &ProjectPanel::import_requested, this, &MainWindow::import_files);
  connect(project_panel_, &ProjectPanel::diff_requested, this, [this](const QString& path) { diff_against(path); });
  connect(project_panel_, &ProjectPanel::libraries_requested, this, [this](const QStringList& paths) { load_libraries_for(paths); });
  connect(project_panel_, &ProjectPanel::language_requested, this, [this](const QString& path) {
    // Set Language from the project: the program opened, then the command on it once loaded.
    const auto run = [this, path] {
      const std::shared_ptr<ProgramDocument> d = current_document();
      if (d != nullptr && d->loaded() && d->path() == path) commands_->action(QStringLiteral("program.set_language"))->trigger();
    };
    open_program(path);
    if (const std::shared_ptr<ProgramDocument> d = current_document(); d != nullptr && d->loaded() && d->path() == path) return run();
    auto* once = new QObject(this);
    connect(workspace_, &Workspace::document_ready, once, [once, path, run](const QString& ready) {
      if (ready != path) return;
      once->deleteLater();
      QTimer::singleShot(0, run);
    });
  });
#ifdef GERYON_SCRIPTING
  tasks_ = new TasksPanel(workspace_->tasks(), *jobs_, &workspace_->scripts(), this);
#else
  tasks_ = new TasksPanel(workspace_->tasks(), *jobs_, nullptr, this);
#endif
  tasks_dock_ = add_panel(QStringLiteral("tasks"), tr("Tasks"), "list", tasks_, PanelArea::Bottom);
  tasks_dock_->toggleView(false);
  // Program Diff's Differences panel: the diff of the Diff tab in front.
  differences_ = new DifferencesPanel(store_, this);
  differences_->set_diff_action(commands_->action(QStringLiteral("compare.diff_against")));
  differences_dock_ = add_panel(QStringLiteral("differences"), tr("Differences"), "diff", differences_, PanelArea::Bottom);
  differences_dock_->toggleView(false);
  connect(differences_, &DifferencesPanel::message, this, [this](const QString& text) { say(text); });
  connect(differences_, &DifferencesPanel::go_to, this, [this](program::Address a) {
    for (EditorTab* t : editor_->all_tabs()) {
      if (auto* d = qobject_cast<ProgramDiffTab*>(t); d != nullptr && d->session().get() == differences_->session()) d->go_to(a);
    }
  });
  connect(jobs_, &FallbackJobs::job_changed, this, [this] {
    if (jobs_->running() > 0 && tasks_dock_->isClosed()) tasks_dock_->toggleView(true);
  });
  // The AI: its profiles; everything of it hidden while the master switch is off.
  commands_->add(QStringLiteral("ai.profiles"), tr("AI Profiles"), tr("AI"), [this] { show_settings_page(QStringLiteral("ai.profiles")); }, "sparkles");
  // MCP: Geryon's own server, and the external servers the chat may use.
  commands_->add(QStringLiteral("ai.mcp"), tr("MCP"), tr("AI"), [this] { show_settings_page(QStringLiteral("ai.mcp")); }, "plug");
  // A batch: an action over many functions, run as a task.
  commands_->add(QStringLiteral("ai.batch"), tr("Run AI Action on Functions…"), tr("AI"), [this] { open_ai_batch(); }, "layers");
  // Its actions on functions, the AI panel and the Review panel.
  ai_commands_ = new AiCommands(*this, *commands_, workspace_->ai().work());
  tasks_->set_ai(&workspace_->ai().work());  // the AI's batches are tasks too
  connect(&workspace_->ai(), &AiHost::enabled_changed, this, &MainWindow::update_ai_visibility);
#ifdef GERYON_SCRIPTING
  // The Python console, closed until asked for: Python starts with its first input.
  python_panel_ = new PythonPanel(store_, workspace_->scripts(), this);
  python_dock_ = add_panel(QStringLiteral("python"), tr("Python"), "terminal", python_panel_, PanelArea::Bottom);
  python_dock_->toggleView(false);
  connect(python_dock_, &ads::CDockWidget::viewToggled, this, [this](bool open) {
    if (open) python_panel_->focus_input();
  });
  // A link the console shows moves the listing, in the program in front.
  connect(python_panel_, &PythonPanel::link_followed, this, [this](const QString& link) {
    if (const auto target = edit_target(link)) {
      if (auto opened = open_in_editor(store_, target->first, target->second); !opened) notify_error(this, tr("Couldn't open it in the editor"), QString::fromStdString(opened.error().message));
      return;
    }
    const std::shared_ptr<ProgramDocument> document = current_document();
    ListingView* view = current_view();
    if (document == nullptr || view == nullptr) return;
    if (const auto address = address_of_link(document->program().addresses(), link)) {
      view->go_to(*address);
    } else {
      refuse(tr("%1 isn't an address of %2").arg(link.section(QLatin1Char(':'), -1), document->path()));
    }
  });
  // Install Python Package: into the script environment, only when asked.
  commands_->add(QStringLiteral("scripting.install_package"), tr("Install Python Package…"), tr("Scripting"), [this] {
    auto* dialog = new InstallPackageDialog(store_, workspace_->scripts(), this, [this](const QString& key) { show_setting(key); });
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->open();
  }, "package");
  // Extensions: imported again, as they are now.
  commands_->add(QStringLiteral("scripting.reload_extensions"), tr("Reload Extensions"), tr("Scripting"), [this] {
    reload_asked_ = true;
    say(tr("Extensions are being imported…"));
    workspace_->extensions().reload();
  }, "refresh-cw");
  // The script manager: its folders are read when it is first shown.
  script_manager_ = new ScriptManagerPanel(store_, workspace_->scripts(), *this, this);
  script_manager_dock_ = add_panel(QStringLiteral("scripts"), tr("Scripts"), "file-code", script_manager_, PanelArea::Left);
  script_manager_dock_->toggleView(false);
  connect(script_manager_, &ScriptManagerPanel::output_wanted, this, [this] { reveal_panel(docks_, QStringLiteral("script_output")); });
  // The quick launcher (Ghidra's Script Quick Launch): every script in Go to anything after
  // "$", those run most recently first, run as the Scripts panel runs them.
  go_to_->set_scripts([this] {
    std::vector<GoToScript> scripts;
    for (const ScriptManagerPanel::Entry& e : script_manager_->entries()) {
      GoToScript script;
      script.title = e.title;
      script.folder = e.ghidra ? (e.read_only ? tr("Ghidra") : tr("My Ghidra")) : e.folder;
      script.detail = e.trusted ? e.category : tr("not trusted");
      if (e.trusted && !e.key.isEmpty()) script.keys = KeyCaps::caps(QKeySequence(e.key, QKeySequence::PortableText));
      script.tip = e.path + (e.description.isEmpty() ? QString() : QStringLiteral("\n") + e.description);
      script.run = [this, path = e.path] { (void)script_manager_->launch(path); };
      scripts.push_back(std::move(script));
    }
    return scripts;
  });
  connect(script_manager_, &ScriptManagerPanel::refreshed, go_to_, &GoToPopup::refresh);
  commands_->add(QStringLiteral("script.quick_launch"), tr("Run Script…"), tr("Scripting"), [this] { go_to_->open(QStringLiteral("$")); }, "terminal");
#ifdef GERYON_SCRIPTING
  // Find and Scroll Lock in Script Output and the Python console: on the one with the
  // keyboard, else Script Output.
  commands_->add(QStringLiteral("script.find_output"), tr("Find in Script Output or Console"), tr("Scripting"), [this] {
    if (python_panel_ != nullptr && within(python_panel_, QApplication::focusWidget())) return python_panel_->focus_find();
    if (script_output_ == nullptr) return;
    reveal_panel(docks_, QStringLiteral("script_output"));
    script_output_->focus_find();
  }, "search");
  commands_->add(QStringLiteral("script.scroll_lock"), tr("Scroll Lock"), tr("Scripting"), [this] {
    if (python_panel_ != nullptr && within(python_panel_, QApplication::focusWidget())) return python_panel_->set_scroll_lock(!python_panel_->scroll_lock());
    if (script_output_ == nullptr) return;
    script_output_->set_scroll_lock(!script_output_->scroll_lock());
    // Its own button shows it, where the panel does.
    if (!script_output_->isVisible()) say(script_output_->scroll_lock() ? tr("Script output stays where it's scrolled") : tr("Script output follows its last line"));
  }, "pin");
  commands_->add(QStringLiteral("script.rerun"), tr("Rerun Last Script"), tr("Scripting"), [this] {
    if (script_manager_ != nullptr && !script_manager_->rerun_last()) refuse(tr("No script has run yet"));
  }, "rotate-ccw");
#endif
  // What script runs print and show: closed until one has something for it, or is still going
  // after a moment.
  script_output_ = new ScriptOutputPanel(store_, workspace_->scripts(), *this, this);
  script_output_dock_ = add_panel(QStringLiteral("script_output"), tr("Script Output"), "scroll-text", script_output_, PanelArea::Bottom);
  script_output_dock_->toggleView(false);
  const auto show_output = [this] {
    if (script_output_dock_->isClosed() && isActiveWindow()) script_output_dock_->toggleView(true);
  };
  connect(&workspace_->scripts(), &ScriptHost::run_output, this, show_output);
  connect(&workspace_->scripts(), &ScriptHost::run_shown, this, show_output);
  connect(&workspace_->scripts(), &ScriptHost::run_changed, this, [this, show_output](int id) {
    const ScriptRun* run = workspace_->scripts().script_run(id);
    if (run == nullptr) return;
    if (run->state == ScriptRun::State::Failed && !run->error.isEmpty()) show_output();
    if (run->state != ScriptRun::State::Running) return;
    QTimer::singleShot(kTaskShowAfterMs, this, [this, show_output, id] {
      if (const ScriptRun* now = workspace_->scripts().script_run(id); now != nullptr && now->active()) show_output();
    });
  });
  // A run that failed: a toast that opens the script where its traceback ends. Its row in the
  // task list and Script Output keep the traceback; a Ghidra script's job says its own.
  connect(&workspace_->scripts(), &ScriptHost::run_changed, this, [this, told = std::make_shared<std::set<int>>()](int id) {
    const ScriptRun* run = workspace_->scripts().script_run(id);
    if (run == nullptr || run->state != ScriptRun::State::Failed || run->cancel || !isActiveWindow() || !told->insert(id).second) return;
    // The traceback's last place in the script itself, else its last place at all.
    static const QRegularExpression place(QStringLiteral(R"re(File "([^"]+)", line (\d+))re"));
    QString file = run->path;
    int line = 0;
    bool in_script = false;
    for (auto it = place.globalMatch(run->error); it.hasNext();) {
      const QRegularExpressionMatch m = it.next();
      const bool own = !run->path.isEmpty() && QFileInfo(m.captured(1)) == QFileInfo(run->path);
      if (in_script && !own) continue;
      file = m.captured(1);
      line = m.captured(2).toInt();
      in_script = own;
    }
    const bool on_disk = !file.isEmpty() && QFileInfo(file).isFile();  // not "<string>" or the console
    const QString last = run->error.trimmed().section(QLatin1Char('\n'), -1);
    QString why = plain_cause(last);
    if (why.isEmpty() && on_disk && line > 0) why = tr("It stopped with an error at line %1 of %2.").arg(line).arg(QFileInfo(file).fileName());
    Note open;
    if (on_disk) {
      open.action = tr("Open the script");
      open.act = [w = QPointer<MainWindow>(this), file, line] {
        if (w == nullptr) return;
        if (auto opened = open_in_editor(w->store_, file.toStdString(), std::max(line, 1)); !opened) {
          notify_error(w, QObject::tr("Couldn't open it in the editor"), QString::fromStdString(opened.error().message));
        }
      };
    }
    notify_failure(this, tr("Couldn't finish running %1").arg(run->title), why, run->error.isEmpty() ? run->status : run->error, std::move(open), false);
  });
#endif
  // The program panels follow the program in front.
  panels_ = new ProgramPanels(store_, *this);
  panels_->set_code_target([this] { return decompiler_target(); });
  if (SearchPanel* search = panels_->search()) {
    connect(search, &SearchPanel::hits_changed, rail_timer_, [timer = rail_timer_] {
      if (!timer->isActive()) timer->start();
    });
  }
  add_data_graph_commands();
  add_pcode_graph_commands();
  connect(jobs_, &FallbackJobs::job_finished, this, [this](int id) {
    const FallbackJobs::Job* j = jobs_->job(id);
    if (j == nullptr) return;
    const QString said = j->title + QStringLiteral(": ") + j->status;
    // Its end, as any import's: a failure with Ghidra's own words behind Details.
    if (j->state == FallbackJobs::Job::State::Failed) {
      notify_failure(this, tr("%1 didn't finish").arg(j->title), plain_cause(j->status), j->log.isEmpty() ? j->status : j->status + QStringLiteral("\n\n") + j->log.mid(std::max<qsizetype>(0, j->log.size() - 40)).join(QLatin1Char('\n')));
    } else {
      notify(this, said, j->state == FallbackJobs::Job::State::Succeeded ? Tone::Success : Tone::Neutral);
    }
  });
  connect(session_, &ProjectSession::opened, this, &MainWindow::update_title);
  connect(session_, &ProjectSession::closed, this, &MainWindow::update_title);
  update_title();

  build_status_bar();
  if (ThemeManager* tm = ThemeManager::instance()) {
    connect(tm, &ThemeManager::changed, this, &MainWindow::apply_theme);
  }
  apply_theme();
  // The shell follows the ui.* settings and the corner radius; store
  // callbacks come from any thread.
  shell_subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& k : changed) {
      if (k.starts_with("ui.")) QMetaObject::invokeMethod(this, [this] { rebuild_shell(); }, Qt::QueuedConnection);
      if (k == keys::motion.name) {
        QMetaObject::invokeMethod(this, [this] { set_current_motion(motion_level(store_.get(keys::motion))); }, Qt::QueuedConnection);
      }
      if (k == keys::density.name) {
        QMetaObject::invokeMethod(this, [this] {
          set_current_density(density_of(store_.get(keys::density)));
          RowDelegate::density_changed();
        }, Qt::QueuedConnection);
      }
      if (k == keys::tab_kind_prefix.name) {
        QMetaObject::invokeMethod(this, [this] { editor_->set_whole_titles(store_.get(keys::tab_kind_prefix)); }, Qt::QueuedConnection);
      }
      if (k == keys::keymap.name) QMetaObject::invokeMethod(this, [this] { update_status(); }, Qt::QueuedConnection);
      if (k == keys::corner_radius.name || k == keys::mnemonic_underlines.name) {
        QMetaObject::invokeMethod(this, [this] { apply_theme(); }, Qt::QueuedConnection);
      }
      if (k == keys::ui_font_size.name) {
        QMetaObject::invokeMethod(this, [this] {
          apply_ui_font(store_);
          apply_theme();  // fields and buttons as tall as the font needs
        }, Qt::QueuedConnection);
      }
      if (k == keys::field_header_show.name) {
        QMetaObject::invokeMethod(this, [this] {
          commands_->action(QStringLiteral("listing.toggle_field_header"))->setChecked(store_.get(keys::field_header_show));
        }, Qt::QueuedConnection);
      }
      if (k == keys::data_types_favorites.name) {
        QMetaObject::invokeMethod(this, [this] {
          place_favorites();
          if (keymaps_ != nullptr) keymaps_->reload();
        }, Qt::QueuedConnection);
      }
      if (k == keys::decompiler_follow_out.name) {
        QMetaObject::invokeMethod(this, [this] {
          commands_->action(QStringLiteral("decompiler.toggle_follow_out"))->setChecked(store_.get(keys::decompiler_follow_out));
        }, Qt::QueuedConnection);
      }
      if (k == keys::listing_variables_shown.name) {
        QMetaObject::invokeMethod(this, [this] {
          commands_->action(QStringLiteral("listing.toggle_variables_shown"))->setChecked(store_.get(keys::listing_variables_shown));
        }, Qt::QueuedConnection);
      }
    }
  });
  connect(session_, &ProjectSession::opened, this, &MainWindow::update_status);
  connect(session_, &ProjectSession::closed, this, &MainWindow::update_status);
  connect(jobs_, &FallbackJobs::job_changed, this, &MainWindow::update_status);
  // A theme the settings name that has gone: said, with the way to choose another.
  QTimer::singleShot(0, this, [this] {
    ThemeManager* themes = ThemeManager::instance();
    const std::string gone = themes != nullptr && isVisible() ? themes->take_missing() : std::string();
    if (gone.empty()) return;
    Note choose;
    choose.action = tr("Choose…");
    choose.act = [this] { show_setting(QString::fromLatin1(keys::theme.name)); };
    notify(this, tr("The theme “%1” isn't there any more: another is used").arg(QString::fromStdString(gone)), Tone::Neutral, std::move(choose));
  });
  rebuild_shell();
  update_ai_visibility();
  // Icons for the commands the context menus show as icons or with one, where they have none
  // (and Label…'s pencil, as it reads Rename there).
  for (const auto& [id, name] : std::initializer_list<std::pair<const char*, std::string_view>>{
           {"code.follow", "arrow-right"}, {"edit.edit_reference", "link"}, {"edit.add_reference", "link-2"},
           {"edit.remove_label", "eraser"}, {"edit.retype", "type"}, {"code.copy", "copy"},
           {"code.copy_address", "map-pin"}, {"edit.equate", "equal"}, {"edit.convert_signed_decimal", "hash"},
           {"edit.convert_char", "quote"}, {"search.scalar_at_cursor", "search"}, {"edit.patch_instruction", "bandage"}, {"listing.toggle_pcode_line", "code"},
           {"edit.edit_value", "square-pen"}, {"edit.disassemble", "cpu"}, {"edit.create_function", "square-plus"}, {"edit.string", "quote"},
           {"code.show_type", "database"}, {"edit.variable_structure", "braces"}, {"edit.force_union_field", "combine"}, {"edit.clear", "eraser"},
           {"code.pin_highlight", "pin"}, {"edit.paste", "clipboard-paste"}, {"edit.set_color", "palette"},
           {"edit.label_history", "clock"}, {"graph.call_graph.open", "git-fork"}, {"edit.apply_enum", "list"}, {"edit.array", "list-ordered"},
           {"edit.clear_options", "list-x"}, {"edit.clear_translation", "remove-formatting"}, {"edit.commit_locals", "arrow-up-from-line"}, {"edit.commit_params", "arrow-up-to-line"},
           {"edit.create_functions", "copy-plus"}, {"edit.cycle_float", "pi"}, {"edit.cycle_integer", "hash"}, {"edit.data_default_settings", "sliders-horizontal"},
           {"edit.disassemble_static", "rows-3"}, {"edit.fall_through", "corner-down-right"}, {"edit.flow_override", "git-branch"}, {"edit.function", "pencil-line"},
           {"edit.isolate", "split"}, {"edit.operand_label", "tag"}, {"edit.patch_bytes", "binary"}, {"edit.register_value", "variable"},
           {"edit.remove_equate", "circle-slash"}, {"edit.remove_reference", "unlink"}, {"edit.retype_last", "rotate-ccw"}, {"edit.set_primary", "star"},
           {"edit.toggle_guess", "badge-check"}, {"edit.toggle_translation", "arrow-left-right"}, {"edit.translate", "languages"}, {"edit.unicode", "text-quote"},
           {"listing.follow_through", "corner-up-right"}, {"search.scalars", "scan-search"},
           {"edit.delete_function", "square-minus"}, {"edit.recreate_function", "rotate-cw"}, {"edit.set_thunk", "forward"}, {"edit.revert_thunk", "undo-2"},
           {"edit.override_signature", "signature"}, {"edit.remove_override", "circle-minus"}, {"edit.stack_frame", "layers-2"}, {"edit.toggle_thumb", "replace"},
           {"search.similar_code", "locate"}, {"search.references_to", "crosshair"}, {"edit.relative_pointer", "move-horizontal"}, {"edit.length_override", "ruler"},
           {"edit.stack_depth", "arrow-down-to-line"}, {"edit.remove_stack_depth", "circle-minus"}, {"edit.auto_fallthroughs", "arrow-down-wide-narrow"},
           {"data.save_image", "image-down"}, {"listing.expand_all_data", "unfold-vertical"}, {"listing.collapse_all_data", "fold-vertical"},
           {"edit.offset_table", "table-2"}, {"code.clear_highlights", "circle-slash"}, {"decompiler.function_options", "settings-2"},
           {"decompiler.which_rule", "circle-question-mark"}, {"decompiler.debug_dump", "bug"}, {"decompiler.export", "file-output"},
           {"graph.pcode.slice_forward", "arrow-down-right"}, {"graph.pcode.slice_backward", "arrow-up-left"}}) {
    if (QAction* a = commands_->action(QString::fromLatin1(id)); a != nullptr && a->icon().isNull()) a->setIcon(icon(name));
  }
  if (QAction* a = commands_->action(QStringLiteral("edit.label"))) a->setIcon(icon("pencil"));
  // Buttons that run a command without being its action's own: the menu bar shows their icons too.
  std::vector<std::string> on_buttons = {"project.new",     "project.open",   "project.import", "app.go_to",      "app.settings",
                                         "tab.split_right", "tab.split_down", "graph.zoom_in",  "graph.zoom_out", "graph.fit"};
  for (const ItemKind kind : {ItemKind::Function, ItemKind::Reference, ItemKind::Label, ItemKind::Variable, ItemKind::Constant, ItemKind::Instruction, ItemKind::Data}) {
    for (const std::string& entry : store_.get(item_menu_key(kind))) {
      if (entry.starts_with("Quick/")) on_buttons.push_back(entry.substr(6, entry.find('|') == std::string::npos ? std::string::npos : entry.find('|') - 6));
    }
  }
  for (const std::string& id : on_buttons) {
    if (QAction* a = commands_->action(QString::fromStdString(id))) a->setProperty(ItemMenu::kOnButton, true);
  }
  // Last: the keymap gives every registered command its keys.
  place_favorites();
  keymaps_ = new KeymapManager(store_, *commands_, workspace_->config_dir(), this);
  connect(keymaps_, &KeymapManager::reloaded, this, [this] { set_menu_letters(menu_bar_, *commands_); });
  set_menu_letters(menu_bar_, *commands_);
  update_status();  // the keymap's name, now there are keymaps
#ifdef GERYON_SCRIPTING
  // Scripts that ask for a menu or a key get them once their folders are read: at the start for
  // those alone, so Python isn't started for nothing.
  connect(script_manager_, &ScriptManagerPanel::refreshed, this, &MainWindow::place_scripts);
  connect(commands_, &CommandRegistry::keys_changed, this, &MainWindow::fill_script_keys);
  // Extensions' actions, each time they are imported; what failed is said, and the console says why.
  connect(&workspace_->extensions(), &Extensions::changed, this, [this] {
    place_scripts();
    const Extensions& extensions = workspace_->extensions();
    const auto failed = std::ranges::count_if(extensions.loaded(), [](const ExtensionLoaded& e) { return !e.error.isEmpty(); });
    if (!extensions.failure().isEmpty()) {
      notify_error(this, tr("Extensions weren't imported"), extensions.failure());
    } else if (failed > 0) {
      refuse(tr("Couldn't import %n extension(s): the Python console says why", nullptr, static_cast<int>(failed)));
    } else if (reload_asked_) {
      say(tr("Imported %n extension(s)", nullptr, static_cast<int>(extensions.loaded().size())));
    }
    reload_asked_ = false;
  });
  if (!workspace_->extensions().actions().empty()) place_scripts();  // a window opened after they were imported
  QTimer::singleShot(0, this, [this] {
    if (script_manager_->may_place()) script_manager_->refresh();
  });
#endif
  resize(1280, 800);
  setMinimumSize(kSmallestWindow);
  // The left panels start wide enough for their trees; the center takes the rest.
  const int left = LeftPane::width_in(width());
  if (ads::CDockAreaWidget* area = project_dock_->dockAreaWidget()) docks_->setSplitterSizes(area, {left, width() - left});
  new LeftPane(*docks_);
  default_docks_ = docks_->saveState();  // what Reset Layout goes back to
  set_command_needs(*this, *commands_);
  if (first_) {
    restore_layout();
    workspace_->setParent(this);  // the last of its children to go: the others use it
  }
}

LayoutManager& MainWindow::layouts() const { return workspace_->layouts(); }

namespace {

/// The listing in front: a Graph tab's own when it's the one in front, so what's done in its
/// blocks (a label, a comment, a clear) is done in its listing, at the cursor its focus moves.
const ProgramTab* front_listing(const EditorArea* editor) {
  if (editor == nullptr) return nullptr;
  if (const auto* graph = qobject_cast<const FunctionGraphTab*>(editor->current_page()); graph != nullptr && graph->source() != nullptr) return graph->source();
  if (const auto* calls = qobject_cast<const CallGraphTab*>(editor->current_page()); calls != nullptr && calls->source() != nullptr) return calls->source();
  if (const auto* program = qobject_cast<const ProgramCallGraphTab*>(editor->current_page()); program != nullptr && program->source() != nullptr) return program->source();
  return editor->current_tab();
}

}  // namespace

ListingView* MainWindow::current_view() const {
  const ProgramTab* tab = front_listing(editor_);
  return tab != nullptr ? tab->view() : nullptr;
}

QString MainWindow::opening_program() const {
  const ProgramTab* tab = front_listing(editor_);
  return tab != nullptr && tab->view() == nullptr && tab->working() ? tab->name() : QString();
}

std::shared_ptr<ProgramDocument> MainWindow::current_document() const {
  const ProgramTab* tab = front_listing(editor_);
  return tab != nullptr ? tab->document() : nullptr;
}

std::filesystem::path MainWindow::layout_file() const { return workspace_->layout_file(); }

void MainWindow::save_layout() { workspace_->save_session(); }

bool MainWindow::restore_layout() { return workspace_->restore_session(); }

QByteArray MainWindow::dock_state() const { return docks_->saveState(); }

QStringList open_in_layout(const QByteArray& docks) {
  if (docks.isEmpty()) return {};
  const QByteArray xml = docks.startsWith("<?xml") ? docks : qUncompress(docks);
  QStringList out;
  QXmlStreamReader r(xml);
  while (!r.atEnd()) {
    if (r.readNext() != QXmlStreamReader::StartElement || r.name() != QLatin1String("Widget")) continue;
    const QXmlStreamAttributes a = r.attributes();
    if (a.value(QLatin1String("Closed")) == QLatin1String("0")) out << a.value(QLatin1String("Name")).toString();
  }
  return out;
}

void MainWindow::settle_docks(const QByteArray& docks) {
  // Panels newer than the saved layout aren't in it (Qt-ADS would float them when shown):
  // they go back beside their side's other panels, closed.
  for (const auto& [id, area] : panel_areas_) {
    ads::CDockWidget* dock = docks_->findDockWidget(id);
    if (dock == nullptr || dock->dockAreaWidget() != nullptr) continue;
    place_by_default(dock);
    dock->toggleView(false);
  }
  // A side with a panel open in that layout is at the width it was left. One with none has no
  // width in it: it's sized when a panel is next opened there. The left's panels share theirs.
  const QStringList open = open_in_layout(docks);
  for (const auto& [id, area] : panel_areas_) {
    ads::CDockWidget* dock = docks_->findDockWidget(id);
    if (dock == nullptr || area == PanelArea::Bottom) continue;
    bool sized = open.contains(id);
    if (const ads::CDockAreaWidget* a = dock->dockAreaWidget(); a != nullptr && area == PanelArea::Left) {
      const QList<ads::CDockWidget*> sharing = a->dockWidgets();
      sized = std::ranges::any_of(sharing, [&](const ads::CDockWidget* d) { return open.contains(d->objectName()); });
    }
    dock->setProperty(kSidebarSized, sized);
  }
}

void MainWindow::copy_docks(const MainWindow& other) { restore_state(saveGeometry(), other.dock_state(), {}); }

bool MainWindow::restore_state(const QByteArray& geometry, const QByteArray& docks, const QJsonObject& tabs) {
  // A window that's up stays where it is: opening a project isn't a reason to move it.
  if (!isVisible()) restoreGeometry(geometry);
  const bool restored = docks_->restoreState(docks);
  settle_docks(docks);
  const QStringList open = open_in_layout(docks);
  // A layout from before the Assistant that had the AI's panels open opens it in their place.
  if (ads::CDockWidget* assistant = docks_->findDockWidget(QStringLiteral("assistant")); assistant != nullptr && assistant->isClosed() &&
                                                                                       assistant->toggleViewAction()->isVisible()) {
    if (open.contains(QStringLiteral("ai")) || open.contains(QStringLiteral("review")) || open.contains(QStringLiteral("ai_changes"))) assistant->toggleView(true);
  }
  // Tabs come back at once; each program loads when it's first shown, unless all are wanted.
  const std::string mode = store_.get(keys::restore_programs);
  if (session_->is_open() && mode != "none" && !tabs.isEmpty()) {
    editor_->restore(tabs, [&](const QJsonObject& state) {
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("decompiler")) {
        auto* decompiler = new DecompilerTab(*workspace_);
        attach(decompiler);
        decompiler_opened_ = true;
        return static_cast<EditorTab*>(decompiler);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("function_graph")) {
        auto* graph = new FunctionGraphTab(*workspace_);
        graph->set_pinned(state[QStringLiteral("pinned")].toBool());
        attach(graph);
        return static_cast<EditorTab*>(graph);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("call_graph")) {
        auto* calls = new CallGraphTab(*workspace_);
        calls->restore(state);
        attach(calls);
        return static_cast<EditorTab*>(calls);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("program_call_graph")) {
        auto* program_calls = new ProgramCallGraphTab(*workspace_);
        program_calls->restore(state);
        attach(program_calls);
        return static_cast<EditorTab*>(program_calls);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("hex")) {
        auto* hex = new HexTab(*workspace_);
        hex->restore(state);
        attach(hex);
        return static_cast<EditorTab*>(hex);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("code")) {
        auto* code = new CodeEditorTab(store_, state[QStringLiteral("file")].toString().toStdString(), state[QStringLiteral("line")].toInt(1));
        setup_code_editor(code);
        attach(code);
        return static_cast<EditorTab*>(code);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("container")) {
        auto* container = new ContainerTab(store_, state[QStringLiteral("where")].toString(), state[QStringLiteral("path")].toString());
        setup_container_tab(container);
        attach(container);
        return static_cast<EditorTab*>(container);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("fid")) {
        auto* fid = make_fid_tab(state[QStringLiteral("file")].toString().toStdString());
        attach(fid);
        return static_cast<EditorTab*>(fid);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("notes")) {
        auto* notes = new NotesTab(*this, state[QStringLiteral("program")].toString());
        attach(notes);
        hold_ai_tab(notes, "tab:notes");
        return static_cast<EditorTab*>(notes);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("review")) {
        auto* review = new ReviewTab(*this);
        attach(review);
        hold_ai_tab(review, "tab:review");
        return static_cast<EditorTab*>(review);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("brief")) {
        auto* brief = new BriefTab(*this, state[QStringLiteral("program")].toString());
        attach(brief);
        hold_ai_tab(brief, "tab:brief");
        return static_cast<EditorTab*>(brief);
      }
      if (state[QStringLiteral("kind")].toString() == QStringLiteral("text")) {
        auto* text = new TextFileTab(store_, state[QStringLiteral("file")].toString().toStdString(), state[QStringLiteral("line")].toInt(1));
        attach(text);
        return static_cast<EditorTab*>(text);
      }
      auto* tab = new ProgramTab(*workspace_, state[QStringLiteral("program")].toString());
      tab->setProperty("restored", true);
      tab->set_place(state);
      tab->set_pinned(state[QStringLiteral("pinned")].toBool());
      attach(tab);
      if (mode == "all") tab->load();
      return static_cast<EditorTab*>(tab);
    });
  }
  return restored;
}

bool MainWindow::has_program(const QString& path) const {
  return std::ranges::any_of(editor_->tabs(), [&](const ProgramTab* tab) { return tab->path() == path && tab->view() != nullptr; });
}

void MainWindow::open_program(const QString& path, OpenIn where) {
  if (session_->project() == nullptr) return;
  // Already open: show it. A new window is a new view of it.
  if (where != OpenIn::NewWindow) {
    if (ProgramTab* tab = workspace_->find_tab(path)) {
      auto* window = qobject_cast<MainWindow*>(tab->window());
      if (window == nullptr) window = this;
      window->editor_->open_tab(tab);
      window->raise();
      window->activateWindow();
      return;
    }
  }
  const bool in_tabs = store_.get(keys::open_programs_in) == "tab";
  const bool new_window = where == OpenIn::NewWindow || (where == OpenIn::Default && !in_tabs) || (where == OpenIn::Other && in_tabs);
  // A window with nothing in it is as good as a new one, unless a new one is what's asked for.
  if (new_window && (where == OpenIn::NewWindow || !editor_->tabs().empty())) {
    workspace_->new_window(this)->add_program_tab(path);
  } else {
    add_program_tab(path);
  }
}

ProgramTab* MainWindow::add_program_tab(const QString& path) {
  auto* tab = new ProgramTab(*workspace_, path);
  attach(tab);
  editor_->add_tab(tab);
  tab->load();
  if (!decompiler_opened_ && store_.get(keys::decompiler_beside)) {
    open_decompiler();
    editor_->open_tab(tab);
  }
  return tab;
}

void MainWindow::open_decompiler() {
  decompiler_opened_ = true;
  if (DecompilerTab* existing = current_decompiler()) {
    editor_->open_tab(existing);
    return;
  }
  auto* tab = new DecompilerTab(*workspace_);
  attach(tab);
  // Where it was closed, if that's still there; in the AI layout with the code, first; else
  // beside the listing.
  if (window_layout_ == WindowLayout::Ai) {
    ProgramTab* listing = editor_->current_tab();
    editor_->add_tab(tab, listing != nullptr ? editor_->group_of(listing) : nullptr, 0);
    return;
  }
  if (!editor_->put_at(tab, decompiler_place_)) editor_->split(editor_->current_group(), DropZone::Right, tab);
}

void MainWindow::toggle_decompiler() {
  // Behind another tab, it comes forward; in front, it closes.
  if (DecompilerTab* there = current_decompiler(); there != nullptr && !there->isVisible()) {
    editor_->open_tab(there);
    update_decompiler_toggle();
    return;
  }
  bool closed = false;
  for (EditorTab* tab : editor_->all_tabs()) {
    if (qobject_cast<DecompilerTab*>(tab) == nullptr) continue;
    close_tab(tab);
    closed = true;
  }
  if (!closed) open_decompiler();
  update_decompiler_toggle();
}

void MainWindow::update_decompiler_toggle() {
  if (QAction* toggle = commands_->action(QStringLiteral("view.panel.decompiler"))) toggle->setChecked(current_decompiler() != nullptr);
}

void MainWindow::open_function_options() {
  DecompilerTab* tab = current_decompiler();
  if (tab == nullptr || !settings_handler_ || !tab->function_entry()) return;
  SettingsWindow* editor = settings_handler_();
  if (editor == nullptr) return;
  workspace_->add_function_places(*editor, tab->tip(), *tab->function_entry(), tab->function_name());
  editor->show_page(QStringLiteral("code_views.decompiler"));
}

void MainWindow::open_function_graph() {
  if (FunctionGraphTab* existing = current_function_graph()) {
    editor_->open_tab(existing);
    return;
  }
  // Beside the listing it follows, in its group, as Ghidra docks its graph with the listing.
  ProgramTab* listing = editor_->current_tab();
  auto* tab = new FunctionGraphTab(*workspace_);
  attach(tab);
  editor_->add_tab(tab, listing != nullptr ? editor_->group_of(listing) : nullptr);
  tab->follow(listing);
}

void MainWindow::toggle_function_graph() {
  if (auto* graph = qobject_cast<FunctionGraphTab*>(editor_->current_page())) {
    if (ProgramTab* listing = graph->source()) editor_->open_tab(listing);
    return;
  }
  open_function_graph();
}

void MainWindow::open_call_graph() {
  if (CallGraphTab* existing = current_call_graph()) {
    editor_->open_tab(existing);
    return;
  }
  // Beside the listing it follows, as the function graph is.
  ProgramTab* listing = editor_->current_tab();
  auto* tab = new CallGraphTab(*workspace_);
  attach(tab);
  editor_->add_tab(tab, listing != nullptr ? editor_->group_of(listing) : nullptr);
  tab->follow(listing);
}

void MainWindow::open_program_call_graph() {
  ProgramTab* listing = editor_->current_tab();
  if (ProgramCallGraphTab* existing = current_program_call_graph(); existing != nullptr && (listing == nullptr || existing->source() == nullptr || existing->source()->document() == listing->document())) {
    if (editor_->current_page() == existing) return refuse(tr("The program call graph is in front"));
    editor_->open_tab(existing);
    return;
  }
  if (listing == nullptr) return;
  auto* tab = new ProgramCallGraphTab(*workspace_);
  attach(tab);
  editor_->add_tab(tab, editor_->group_of(listing));
  tab->follow(listing);
}

CallGraphTab* MainWindow::current_call_graph() const {
  return open_tab_of<CallGraphTab>(*editor_);
}

ProgramCallGraphTab* MainWindow::current_program_call_graph() const {
  return open_tab_of<ProgramCallGraphTab>(*editor_);
}

namespace {

/// Asks where to save, suggesting `name`. One typed without the ending of any of the file types
/// (`types`, as the dialog takes them) gets the chosen one's, and a file already there under it is
/// asked about as the dialog does for a whole name. Empty when it's given up; `chosen` is the
/// type's place in `types`.
QString save_path(QWidget* parent, const QString& title, QString name, const QStringList& types, qsizetype* chosen = nullptr) {
  const auto ending = [](const QString& type) { return type.section(QLatin1Char('*'), -1).chopped(1); };  // "SVG (*.svg)": ".svg"
  static const QRegularExpression kNotInAName(QStringLiteral("[\\x00-\\x1f/\\\\:*?\"<>|]+"));
  name.replace(kNotInAName, QStringLiteral("_"));
  QString type;
  QString path = QFileDialog::getSaveFileName(parent, title, name + ending(types.front()), types.join(QStringLiteral(";;")), &type);
  if (path.isEmpty()) return {};
  const qsizetype at = std::max<qsizetype>(types.indexOf(type), 0);
  if (chosen != nullptr) *chosen = at;
  if (std::ranges::any_of(types, [&](const QString& t) { return path.endsWith(ending(t), Qt::CaseInsensitive); })) return path;
  path += ending(types[at]);
  const QFileInfo file(path);
  if (!file.exists()) return path;
  Ask replace;
  replace.kind = AskKind::Destructive;
  replace.title = QObject::tr("Replace %1?").arg(file.fileName());
  replace.body = QObject::tr("%1 is on disk already. Replacing it can't be undone.").arg(file.absoluteFilePath().toHtmlEscaped());
  replace.accept = QObject::tr("Replace");
  return ask(parent, replace).accepted() ? path : QString();
}

/// A page's graph written to a file: as data in a format by its id, or as a picture for none.
Result<void> export_graph(EditorTab* page, const QString& path, const QString& format = {}) {
  if (auto* tab = qobject_cast<GraphTab*>(page)) return tab->export_to(path, format);
  if (auto* tab = qobject_cast<DataGraphTab*>(page)) return tab->export_to(path, format);
  if (auto* tab = qobject_cast<FunctionGraphTab*>(page)) return tab->export_to(path, format);
  if (auto* tab = qobject_cast<CallGraphTab*>(page)) return tab->export_to(path);
  if (auto* tab = qobject_cast<ProgramCallGraphTab*>(page)) return tab->export_to(path);
  return fail(Errc::InvalidArgument, "not a graph");
}

/// What a file of a page's graph is called: what it's of, then which graph it is, as on its tab.
QString graph_file_name(const EditorTab& page) {
  const QString shown = page.short_title(), kind = page.kind_word();
  return kind.isEmpty() || shown.endsWith(QLatin1Char(')')) ? shown : QStringLiteral("%1 (%2)").arg(shown, kind);
}

}  // namespace

void MainWindow::show_program_graph(ProgramGraphKind kind, std::string_view model) {
  ListingView* view = current_view();
  const std::shared_ptr<ProgramDocument> document = current_document();
  if (view == nullptr || document == nullptr || !document->loaded()) return;
  listing::ListingModel& listing = document->listing();
  analysis::ProgramGraphContext context;
  context.selection = view->selection();
  if (view->cursor_address().valid()) context.location = view->cursor_address();
  analysis::ProgramGraphOptions options;
  options.max_code_lines = static_cast<int>(store_.get(keys::program_graph_code_lines));
  options.entry_point_nexus = store_.get(keys::program_graph_entry_nexus);
  options.max_reference_depth = static_cast<int>(store_.get(keys::program_graph_reference_depth));
  options.force_location_visible = store_.get(keys::program_graph_force_visible);
  // A whole program's graph can take seconds (Ghidra's is a task too).
  QApplication::setOverrideCursor(Qt::WaitCursor);
  Result<analysis::ProgramGraph> made = fail(Errc::Internal, "no graph");
  switch (kind) {
    case ProgramGraphKind::BlockFlow: made = analysis::block_flow_graph(listing, context, options); break;
    case ProgramGraphKind::CodeFlow: made = analysis::code_flow_graph(listing, context, options); break;
    case ProgramGraphKind::Calls:
      made = model.empty() ? analysis::call_graph(listing, context, options) : analysis::call_graph(listing, context, options, model);
      break;
    case ProgramGraphKind::DataBoth: made = analysis::data_reference_graph(listing, context, analysis::DataReferenceDirection::Both, options); break;
    case ProgramGraphKind::DataTo: made = analysis::data_reference_graph(listing, context, analysis::DataReferenceDirection::To, options); break;
    case ProgramGraphKind::DataFrom: made = analysis::data_reference_graph(listing, context, analysis::DataReferenceDirection::From, options); break;
  }
  QApplication::restoreOverrideCursor();
  if (!made) {
    // Data References without code or data at the cursor; anything else is a failure.
    const bool data_graph = kind == ProgramGraphKind::DataBoth || kind == ProgramGraphKind::DataTo || kind == ProgramGraphKind::DataFrom;
    if (data_graph && made.error().code == Errc::InvalidArgument) {
      refuse(tr("Put the cursor on code or data to graph its references"));
      return;
    }
    QString failed;
    switch (kind) {
      case ProgramGraphKind::BlockFlow: failed = tr("Couldn't make the Block Flow graph"); break;
      case ProgramGraphKind::CodeFlow: failed = tr("Couldn't make the Code Flow graph"); break;
      case ProgramGraphKind::Calls: failed = tr("Couldn't make the Calls graph"); break;
      case ProgramGraphKind::DataBoth:
      case ProgramGraphKind::DataTo:
      case ProgramGraphKind::DataFrom: failed = tr("Couldn't make the Data References graph"); break;
    }
    notify_error(this, failed, QString::fromStdString(made.error().message));
    return;
  }
  // Where Ghidra's task throws, the graph it would have made, and the status bar says so.
  if (made->ghidra_fails) say(tr("Ghidra can't make this graph (%1); here it is all the same.").arg(QString::fromStdString(*made->ghidra_fails)));
  // A vertex double-clicked goes there in the listing: its id is its address, or a symbol's name.
  QPointer<ListingView> target(view);
  const std::weak_ptr<ProgramDocument> weak = document;
  auto g = std::make_shared<graph::AttributedGraph>(std::move(made->graph));
  GraphTab* tab = show_graph(g, {}, [target, weak](const QString& id) {
    const auto doc = weak.lock();
    if (target == nullptr || doc == nullptr) return;
    const std::string text = id.toStdString();
    if (const std::optional<program::Address> a = doc->listing().find(text)) target->go_to(*a);
  });
  if (tab == nullptr) return;
  if (!made->label_attribute.empty()) tab->set_label_attribute(made->label_attribute);
  if (!made->color_attribute.empty()) tab->set_color_attribute(made->color_attribute);
  // A data references graph grows from its vertices (DataReferenceGraph's Add To/From References):
  // the selected vertices' (else the one clicked) references, as deep as it was made. A tab reused
  // for another graph keeps none. Every program graph's vertex renames its symbol (Rename Symbol).
  tab->set_vertex_menu({});
  {
    const bool data_graph = kind == ProgramGraphKind::DataBoth || kind == ProgramGraphKind::DataTo || kind == ProgramGraphKind::DataFrom;
    const int depth = static_cast<int>(store_.get(keys::program_graph_reference_depth));
    QPointer<GraphTab> held(tab);
    tab->set_vertex_menu([this, held, weak, depth, data_graph](ItemMenu& menu, graph::Vertex clicked) {
      menu.addAction(tr("Rename Symbol…"), this, [this, held, weak, clicked] {
        if (held != nullptr) (void)rename_graph_symbol(held, weak.lock(), clicked);
      });
      if (!data_graph) return;
      menu.addSeparator();
      for (const auto& [direction, title] : {std::pair{analysis::DataReferenceDirection::Both, tr("Add To and From References")},
                                             std::pair{analysis::DataReferenceDirection::To, tr("Add To References")},
                                             std::pair{analysis::DataReferenceDirection::From, tr("Add From References")}}) {
        menu.addAction(title, this, [held, weak, depth, clicked, direction] {
          const auto doc = weak.lock();
          if (held == nullptr || doc == nullptr) return;
          std::vector<graph::Vertex> drawn = held->view()->selected();
          if (std::ranges::find(drawn, clicked) == drawn.end()) drawn = {clicked};
          program::AddressSet from;
          for (const graph::Vertex d : drawn) {
            const graph::Vertex v = held->vertex_of(d);
            if (v == graph::kNoVertex || v >= held->graph().vertices.size()) continue;
            const auto address = held->graph().vertices[v].get("Address");
            if (!address) continue;
            if (const auto a = doc->listing().find(std::string(*address))) from.add(*a, *a);
          }
          if (from.empty()) return;
          held->append(analysis::data_references_from(doc->listing(), from, direction, depth).graph);
        });
      }
    });
  }
  // Ghidra's focus (the location's vertex) and selection, once it's laid out.
  const std::optional<graph::Vertex> focus = made->focus;
  const std::vector<graph::Vertex> selected = made->selected;
  connect(tab, &GraphTab::shown, tab, [tab, focus, selected] {
    std::vector<graph::Vertex> drawn;
    for (graph::Vertex v : selected) {
      if (const graph::Vertex d = tab->drawn_of(v); d != graph::kNoVertex) drawn.push_back(d);
    }
    if (!drawn.empty()) tab->view()->set_selected(drawn);
    if (focus) {
      if (const graph::Vertex d = tab->drawn_of(*focus); d != graph::kNoVertex) tab->view()->set_focused(d, true);
    }
  }, Qt::SingleShotConnection);
}

GraphTab* MainWindow::show_graph(std::shared_ptr<const graph::AttributedGraph> g, const QString& where, std::function<void(const QString&)> activated) {
  // graph.display.reuse: in place of the generic graph in front (Ghidra's Reuse Graph), added to
  // it (Append Graph), or a tab of its own.
  const QString how = where.isEmpty() ? QString::fromStdString(store_.get(keys::graph_display_reuse)) : where;
  auto* front = qobject_cast<GraphTab*>(editor_->current_page());
  if (front == nullptr) {
    for (EditorTab* t : editor_->all_tabs()) {
      if (auto* generic = qobject_cast<GraphTab*>(t); generic != nullptr && !generic->pinned()) front = generic;
    }
  }
  if (g == nullptr) return nullptr;
  if (front != nullptr && !front->pinned() && how == QStringLiteral("reuse")) {
    GraphStyle style = g->type == analysis::kTypeGraphType ? type_graph_style() : GraphStyle::for_type(g->type);
    front->replace(std::move(g), std::move(style));
    editor_->open_tab(front);
    return front;
  }
  if (front != nullptr && !front->pinned() && how == QStringLiteral("append")) {
    front->append(*g);
    editor_->open_tab(front);
    return front;
  }
  GraphStyle style = g->type == analysis::kTypeGraphType ? type_graph_style() : GraphStyle::for_type(g->type);
  auto* tab = new GraphTab(*workspace_, std::move(g), std::move(style));
  if (activated) connect(tab, &GraphTab::vertex_activated, tab, activated);
  connect(tab->view(), &GraphView::context_menu_requested, this, [this, tab](graph::Vertex clicked, QPoint global) {
    ItemMenu menu(this);
    menu.set_icons(ItemMenu::Icons::OnButtons);
    if (clicked != graph::kNoVertex && tab->vertex_menu()) {
      tab->vertex_menu()(menu, clicked);
      menu.addSeparator();
    }
    bool separator = false;
    for (const char* id : {"graph.select_targets", "graph.select_sources", "graph.select_component", "graph.invert_selection", "-", "graph.hide_selected",
                           "graph.hide_unselected", "graph.show_hidden", "graph.filter", "-", "graph.selection_as_graph", "-", "graph.fit", "graph.export_image",
                           "graph.export"}) {
      if (std::string_view(id) == "-") {
        separator = !menu.isEmpty();
        continue;
      }
      QAction* a = commands_->action(QString::fromLatin1(id));
      if (a == nullptr || !tab->applies(id)) continue;
      if (separator) menu.addSeparator();
      separator = false;
      menu.addAction(a);
    }
    menu.exec(global);
  });
  attach(tab);
  editor_->add_tab(tab);
  return tab;
}

void MainWindow::open_hex() {
  if (HexTab* existing = current_hex(); existing != nullptr && (editor_->current_tab() == nullptr || existing->source() == editor_->current_tab())) {
    editor_->open_tab(existing);
    return;
  }
  // Beside the listing it follows, in its group, as the function graph is.
  ProgramTab* listing = editor_->current_tab();
  auto* tab = new HexTab(*workspace_);
  attach(tab);
  editor_->add_tab(tab, listing != nullptr ? editor_->group_of(listing) : nullptr);
  tab->follow(listing);
}

HexTab* MainWindow::current_hex() const {
  if (auto* front = qobject_cast<HexTab*>(editor_->current_page())) return front;
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* hex = qobject_cast<HexTab*>(tab)) return hex;
  }
  return nullptr;
}

FunctionGraphTab* MainWindow::current_function_graph() const {
  return open_tab_of<FunctionGraphTab>(*editor_);
}

void MainWindow::add_graph_commands() {
  const QString category = tr("Graph");
  graph_scope_ = new QWidget(this);
  graph_scope_->hide();
  graph_scope_->setProperty("command_place", tr("Graphs"));
  QMenu* view = nullptr;
  commands_->add(QStringLiteral("graph.function.open"), tr("Function Graph"), category, [this] {
    if (qobject_cast<FunctionGraphTab*>(editor_->current_page()) != nullptr) return refuse(tr("The function graph is in front"));
    open_function_graph();
  }, "view-function-graph");
  commands_->add(QStringLiteral("compare.with"), tr("Compare Functions…"), tr("Compare"), [this] { compare_with(); }, "diff");
  commands_->add(QStringLiteral("compare.match_programs"), tr("Match Programs…"), tr("Compare"), [this] { match_programs(); }, "git-compare");
  // Go to Program Start: navigation.start.at's choice on demand.
  commands_->add(QStringLiteral("nav.program_start"), tr("Go to Program Start"), tr("Navigation"), [this] {
    if (ProgramTab* tab = editor_->current_tab(); tab != nullptr && tab->view() != nullptr) tab->go_to_start();
  });
  // The Program Summary.
  commands_->add(QStringLiteral("program.summary"), tr("Program Summary"), tr("Program"), [this] { open_summary(current_document()); }, "info");
  // Ghidra's Processor Options: the summary's Program Options tab.
  commands_->add(QStringLiteral("program.processor_options"), tr("Processor Options…"), tr("Program"), [this] {
    if (ProgramSummaryTab* tab = open_summary(current_document())) {
      tab->show_program_options();
      tab->show_option_list(tr("Processor"));
    }
  }, "cpu");
  // Ghidra's Program Options: the program's stored option lists, on the same tab.
  commands_->add(QStringLiteral("program.options"), tr("Program Options…"), tr("Program"), [this] {
    if (ProgramSummaryTab* tab = open_summary(current_document())) {
      tab->show_program_options();
      tab->show_option_list(QStringLiteral("Program Information"));
    }
  }, "settings");
  // Sources.
  commands_->add(QStringLiteral("source.open"), tr("Open Source"), tr("Navigation"), [this] { open_source_at_cursor(); }, "file-code");
  commands_->add(QStringLiteral("source.find_symbol"), tr("Find in Sources"), tr("Search"), [this] { find_in_sources(); }, "text-search");
  commands_->add(QStringLiteral("compare.diff_against"), tr("Diff Against…"), tr("Compare"), [this] { diff_against(); }, "diff");
  commands_->add(QStringLiteral("graph.function.toggle"), tr("Toggle Listing and Function Graph"), category, [this] { toggle_function_graph(); }, "view-function-graph");
  (void)view;
  // The call graph explorer and the program's call graph; the explorer's own commands act
  // on its focused function (else the one in the middle).
  commands_->add(QStringLiteral("graph.call_graph.open"), tr("Call Graph"), category, [this] {
    if (qobject_cast<CallGraphTab*>(editor_->current_page()) != nullptr) return refuse(tr("The call graph is in front"));
    open_call_graph();
  }, "network");
  commands_->add(QStringLiteral("graph.program_calls"), tr("Program Call Graph"), category, [this] { open_program_call_graph(); }, "boxes");
  commands_->add(QStringLiteral("graph.call_graph.paths"), tr("Call Path Finder"), category, [this] {
    CallGraphTab* tab = current_call_graph();
    if (tab == nullptr) {
      open_call_graph();
      tab = current_call_graph();
    }
    if (tab == nullptr) return;
    editor_->show_tab(tab);
    tab->show_path_finder(!tab->path_finder()->isVisible());
  }, "route", graph_scope_);
  // By its key as in its menu: where it doesn't apply it says `nothing`.
  const auto on_calls = [this](std::string_view id, auto act, const QString& nothing) {
    return [this, id, act, nothing] {
      CallGraphTab* tab = current_call_graph();
      if (tab == nullptr) return;
      graph::Vertex v = tab->view()->focused();
      if (v == graph::kNoVertex && tab->center() != nullptr) v = tab->drawn_of(*tab->center());
      if (v == graph::kNoVertex) return refuse(tr("Put the focus on a function first"));
      if (!nothing.isEmpty() && !tab->applies(id, v)) return refuse(nothing);
      act(*tab, v);
    };
  };
  using analysis::calls::Direction;
  commands_->add(QStringLiteral("graph.call_graph.callers"), tr("Show or Hide the Callers"), category, on_calls("graph.call_graph.callers", [](CallGraphTab& t, graph::Vertex v) { t.toggle(v, Direction::Callers); }, tr("It has no callers to show")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.callees"), tr("Show or Hide the Callees"), category, on_calls("graph.call_graph.callees", [](CallGraphTab& t, graph::Vertex v) { t.toggle(v, Direction::Callees); }, tr("It has no callees to show")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.more"), tr("Show More Callers and Callees"), category, on_calls("graph.call_graph.more", [](CallGraphTab& t, graph::Vertex v) {
    t.show_more(v, Direction::Callers);
    t.show_more(v, Direction::Callees);
  }, tr("None of its callers and callees are left out")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.center"), tr("Center the Call Graph Here"), category, on_calls("graph.call_graph.center", [this](CallGraphTab& t, graph::Vertex v) {
    const program::Function* f = t.function_of(v);
    if (t.center() != nullptr && t.center()->entry == f->entry) return refuse(tr("The call graph is centered here"));
    t.set_center(f->entry);
  }, tr("Put the focus on a function first")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.go_to"), tr("Go to the Function"), category, on_calls("graph.call_graph.go_to", [](CallGraphTab& t, graph::Vertex v) { t.go_to(v); }, {}), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.call_trees"), tr("Show Call Trees"), category, on_calls("graph.call_graph.call_trees", [](CallGraphTab& t, graph::Vertex v) {
    if (const program::Function* f = t.function_of(v)) Q_EMIT t.call_trees_requested(f->entry);
  }, tr("Put the focus on a function first")), "git-fork", graph_scope_);  // the Function Call Trees panel's icon
  commands_->add(QStringLiteral("graph.call_graph.function_graph"), tr("Open Function Graph"), category, on_calls("graph.call_graph.function_graph", [](CallGraphTab& t, graph::Vertex v) {
    if (const program::Function* f = t.function_of(v)) Q_EMIT t.function_graph_requested(f->entry);
  }, tr("Put the focus on a function first")), "view-function-graph", graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.fold"), tr("Fold the Recursion"), category, on_calls("graph.call_graph.fold", [](CallGraphTab& t, graph::Vertex v) { t.fold_recursion(v); }, tr("There's no recursion here to fold")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.unfold"), tr("Unfold the Recursion"), category, on_calls("graph.call_graph.unfold", [this](CallGraphTab& t, graph::Vertex v) {
    (void)t.unfold_recursion(v);
  }, tr("Nothing is folded here")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.paths_from"), tr("Find Paths from This Function"), category, on_calls("graph.call_graph.paths_from", [](CallGraphTab& t, graph::Vertex v) { t.paths_from(v); }, tr("Put the focus on a function first")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.paths_to"), tr("Find Paths to This Function"), category, on_calls("graph.call_graph.paths_to", [](CallGraphTab& t, graph::Vertex v) { t.paths_to(v); }, tr("Put the focus on a function first")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.from_exports"), tr("What Reaches This from an Export"), category, on_calls("graph.call_graph.from_exports", [](CallGraphTab& t, graph::Vertex v) { t.paths_from_exports(v); }, tr("Put the focus on a function first")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.call_graph.reset"), tr("Forget What's Opened in the Call Graph"), category, [this] {
    CallGraphTab* tab = current_call_graph();
    if (tab == nullptr) return;
    if (!tab->applies("graph.call_graph.reset", graph::kNoVertex)) return refuse(tr("There's nothing opened here to forget"));
    tab->reset();
  }, "rotate-ccw", graph_scope_);
  const auto on_clusters = [this](auto act) {
    return [this, act] {
      ProgramCallGraphTab* tab = current_program_call_graph();
      if (tab == nullptr) return;
      const int c = tab->cluster_of(tab->view()->focused());
      if (c < 0) return refuse(tr("Put the focus on a cluster first"));
      act(*tab, c);
    };
  };
  commands_->add(QStringLiteral("graph.program_calls.open"), tr("Open the Cluster"), category, on_clusters([this](ProgramCallGraphTab& t, int c) {
    if (!t.can_open(c)) return refuse(tr("There's no closed cluster here to open"));
    (void)t.open_cluster(c);
  }), "chevrons-up-down", graph_scope_);
  commands_->add(QStringLiteral("graph.program_calls.close"), tr("Close the Cluster"), category, on_clusters([this](ProgramCallGraphTab& t, int c) {
    if (!t.close_cluster(c)) refuse(tr("There's no cluster here to close"));
  }), "chevrons-down-up", graph_scope_);
  commands_->add(QStringLiteral("graph.program_calls.explore"), tr("Explore the Function's Calls"), category, on_clusters([this](ProgramCallGraphTab& t, int c) {
    const program::Function* f = t.clusters()[static_cast<std::size_t>(c)].function;
    if (f == nullptr) return refuse(tr("Put the focus on a function first"));
    Q_EMIT t.call_graph_requested(f->entry);
  }), "network", graph_scope_);
  // The Graph menu (ProgramGraphPlugin): the program's graphs, from the listing in front.
  const auto program_graph = [this](ProgramGraphKind kind, std::string_view model = {}) {
    return [this, kind, model] { show_program_graph(kind, model); };
  };
  commands_->add(QStringLiteral("graph.block_flow"), tr("Block Flow"), category, program_graph(ProgramGraphKind::BlockFlow));
  commands_->add(QStringLiteral("graph.code_flow"), tr("Code Flow"), category, program_graph(ProgramGraphKind::CodeFlow));
  commands_->add(QStringLiteral("graph.calls"), tr("Calls"), category, program_graph(ProgramGraphKind::Calls));
  for (const auto& [id, model] : {std::pair{"graph.calls_multiple_entry", analysis::kMultipleEntryModel}, std::pair{"graph.calls_overlapped_code", analysis::kOverlappedCodeModel},
                                  std::pair{"graph.calls_isolated_entry", analysis::kIsolatedEntryModel}, std::pair{"graph.calls_partitioned_code", analysis::kPartitionedCodeModel}}) {
    commands_->add(QString::fromLatin1(id), tr("Calls Using %1").arg(QString::fromUtf8(model.data(), static_cast<qsizetype>(model.size()))), category,
                   program_graph(ProgramGraphKind::Calls, model));
  }
  commands_->add(QStringLiteral("graph.data_references"), tr("Data References to and From"), category, program_graph(ProgramGraphKind::DataBoth));
  commands_->add(QStringLiteral("graph.data_references_to"), tr("Data References To"), category, program_graph(ProgramGraphKind::DataTo));
  commands_->add(QStringLiteral("graph.data_references_from"), tr("Data References From"), category, program_graph(ProgramGraphKind::DataFrom));
  // The view of the graph in front: a generic graph's, else the function graph's.
  // One that leaves it as it was says `nothing`.
  const auto on = [this](auto act, const QString& nothing) {
    return [this, act, nothing] {
      const EditorTab* front = editor_->current_page();
      GraphView* view = front != nullptr ? front->graph_canvas() : nullptr;
      if (FunctionGraphTab* tab = current_function_graph(); view == nullptr && tab != nullptr) view = tab->view();
      if (view == nullptr) return;
      const auto stands = [view] { return std::tuple(view->focused(), view->zoom(), view->destination()); };
      const auto stood = stands();
      act(*view);
      if (stands() == stood) refuse(view->scene() != nullptr ? nothing : tr("No graph is drawn yet"));
    };
  };
  // Ghidra's default display's selection actions, on the generic graph in front.
  const auto on_generic = [this](auto act) {
    return [this, act] {
      if (auto* generic = qobject_cast<GraphTab*>(editor_->current_page())) act(*generic);
    };
  };
  const auto on_selected = [this, on_generic](auto act) {
    return on_generic([this, act](GraphTab& t) {
      if (t.view()->selected().empty()) return refuse(tr("Select a vertex first"));
      act(t);
    });
  };
  const auto grow = [this, on_generic](auto act) {
    return on_generic([this, act](GraphTab& t) {
      const std::vector<graph::Vertex> had = t.view()->selected();
      act(t);
      if (t.view()->selected() == had) refuse(had.empty() ? tr("Select a vertex first") : tr("There's nothing more that way"));
    });
  };
  commands_->add(QStringLiteral("graph.select_targets"), tr("Grow Selection to Targets"), category, grow([](GraphTab& t) { t.select_targets(); }), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.select_sources"), tr("Grow Selection to Sources"), category, grow([](GraphTab& t) { t.select_sources(); }), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.select_component"), tr("Grow Selection to the Component"), category, grow([](GraphTab& t) { t.select_component(); }), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.invert_selection"), tr("Invert Selection"), category, on_generic([](GraphTab& t) { t.invert_selection(); }), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.hide_selected"), tr("Hide Selected"), category, on_selected([](GraphTab& t) { t.hide_selected(); }), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.hide_unselected"), tr("Hide Unselected"), category, on_selected([this](GraphTab& t) {
    if (t.view()->scene() != nullptr && t.view()->selected().size() == t.view()->scene()->graph.size()) return refuse(tr("Every vertex is selected"));
    t.hide_unselected();
  }), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.show_hidden"), tr("Show Hidden and Filtered Vertices"), category, on_generic([this](GraphTab& t) {
    if (!t.applies("graph.show_hidden") && t.filters().vertices.empty() && t.filters().edges.empty()) return refuse(tr("Nothing is hidden"));
    t.show_all();
  }), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.filter"), tr("Filter by Attributes…"), category, on_generic([](GraphTab& t) { t.edit_filters(); }), "funnel", graph_scope_);
  commands_->add(QStringLiteral("graph.selection_as_graph"), tr("Display Selection as a New Graph"), category, [this] {
    auto* generic = qobject_cast<GraphTab*>(editor_->current_page());
    if (generic == nullptr) return;
    if (generic->view()->selected().empty()) return refuse(tr("Select a vertex first"));
    show_graph(generic->selected_graph(), QStringLiteral("new"));
  }, {}, graph_scope_);
  commands_->add(QStringLiteral("graph.zoom_in"), tr("Zoom In"), category, on([](GraphView& v) { v.zoom_in(); }, tr("It doesn't get any larger")), "zoom-in", graph_scope_);
  commands_->add(QStringLiteral("graph.zoom_out"), tr("Zoom Out"), category, on([](GraphView& v) { v.zoom_out(); }, tr("It doesn't get any smaller")), "zoom-out", graph_scope_);
  commands_->add(QStringLiteral("graph.fit"), tr("Zoom to Window"), category, on([](GraphView& v) { v.fit(); }, tr("All of it is in view")), "scan-eye", graph_scope_);
  commands_->add(QStringLiteral("graph.actual_size"), tr("Zoom to Actual Size"), category, on([](GraphView& v) { v.actual_size(); }, tr("It's shown at its actual size")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.successor"), tr("Go to the Next Block Along an Edge"), category, on([](GraphView& v) { v.follow_out(); }, tr("No edge leads on from here")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.predecessor"), tr("Go to the Previous Block Along an Edge"), category, on([](GraphView& v) { v.follow_in(); }, tr("No edge leads here")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.next_block"), tr("Go to the Next Block by Address"), category, on([](GraphView& v) { v.step(1); }, tr("There's no other block")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.previous_block"), tr("Go to the Previous Block by Address"), category, on([](GraphView& v) { v.step(-1); }, tr("There's no other block")), {}, graph_scope_);
  // A block's color is its listing color, as Ghidra's vertex color button sets it.
  commands_->add(QStringLiteral("graph.block_color"), tr("Set Block Color…"), category, [this] {
    FunctionGraphTab* tab = current_function_graph();
    if (tab == nullptr) return;
    // The swatches at the block, the one it has ticked; None clears it.
    Tint tint;
    tint.title = tr("Block color");
    tint.subject = tab->title();
    tint.current = tab->block_color();
    const TintChoice choice = pick_tint(tab, tab->block_anchor(), tint);
    if (choice.chosen) tab->color_block(choice.color);
  }, "palette", graph_scope_);
  commands_->add(QStringLiteral("graph.clear_block_color"), tr("Clear Block Color"), category, [this] {
    if (FunctionGraphTab* tab = current_function_graph(); tab != nullptr && !tab->color_block(std::nullopt)) refuse(tr("The block has no color of its own"));
  }, {}, graph_scope_);
  // Folding and groups.
  const auto on_tab = [this](auto act, const QString& nothing) {
    return [this, act, nothing] {
      if (FunctionGraphTab* tab = current_function_graph(); tab != nullptr && !act(*tab)) refuse(tab->view()->scene() != nullptr ? nothing : tr("No graph is drawn yet"));
    };
  };
  commands_->add(QStringLiteral("graph.fold"), tr("Fold the Region"), category, on_tab([](FunctionGraphTab& t) { return t.fold(); }, tr("No region here to fold")), "chevrons-down-up", graph_scope_);
  commands_->add(QStringLiteral("graph.unfold"), tr("Unfold"), category, on_tab([](FunctionGraphTab& t) { return t.unfold(); }, tr("Nothing is folded here")), "chevrons-up-down", graph_scope_);
  commands_->add(QStringLiteral("graph.regroup"), tr("Fold Again"), category, on_tab([](FunctionGraphTab& t) { return t.regroup(); }, tr("The block was in no fold or group")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.fold_others"), tr("Fold Everything Else"), category, on_tab([](FunctionGraphTab& t) { return t.fold_others(); }, tr("There's nothing else to fold")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.unfold_all"), tr("Unfold Everything"), category, on_tab([](FunctionGraphTab& t) { return t.unfold_all(); }, tr("Nothing is folded")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.fold_to_depth"), tr("Fold to Depth…"), category, [this] {
    FunctionGraphTab* tab = current_function_graph();
    if (tab == nullptr || tab->function() == nullptr || tab->document() == nullptr) return;
    const program::Function* f = tab->function();
    const QString function = f->symbol != nullptr ? QString::fromStdString(tab->document()->listing().symbols().shown_name(*f->symbol))
                                                  : QString::fromStdString(program::ghidra_address_string(f->entry));
    // The depths the function's regions have; regions can overlap, so one between two may have none.
    std::set<int> depths;
    for (const FunctionGraphTab::Region& r : tab->regions()) depths.insert(r.depth);
    if (depths.empty()) {
      refuse(tr("%1 has no regions to fold").arg(function));
      return;
    }
    const int deepest = *depths.rbegin();
    Prompt p;
    p.title = tr("Fold the regions of %1 at which depth?").arg(function);
    p.hint = tr("0 folds the outermost regions, 1 the regions inside them, and so on.");
    p.accept = tr("Fold");
    p.check = [&depths, deepest](const QString& text) {
      const int depth = text.toInt();
      return depths.contains(depth) ? QString() : tr("No regions are %1 deep: the deepest is %2").arg(depth).arg(deepest);
    };
    if (const std::optional<std::int64_t> depth = prompt_number(this, p, depths.contains(1) ? 1 : 0, 0, deepest)) tab->fold_to_depth(static_cast<int>(*depth));
  }, {}, graph_scope_);
  commands_->add(QStringLiteral("graph.group"), tr("Group Selected Blocks…"), category, [this] {
    FunctionGraphTab* tab = current_function_graph();
    if (tab == nullptr) return;
    // The blocks Group takes: the selected vertices', else the focused one's. It needs two.
    std::vector<graph::Vertex> picked = tab->view()->selected();
    if (picked.empty() && tab->view()->focused() != graph::kNoVertex) picked.push_back(tab->view()->focused());
    std::set<graph::Vertex> blocks;
    for (const graph::Vertex v : picked) {
      for (const graph::Vertex b : tab->blocks_of(v)) blocks.insert(b);
    }
    if (blocks.size() < 2) {
      refuse(tr("Select two or more blocks to group"));
      return;
    }
    Prompt p;
    p.title = tr("Name the group of %n block(s)?", nullptr, static_cast<int>(blocks.size()));
    p.value = tr("Group");
    p.placeholder = tr("Name");
    p.accept = tr("Group");
    if (const std::optional<QString> label = prompt(this, p)) tab->group_selected(*label);
  }, "group", graph_scope_);
  commands_->add(QStringLiteral("graph.add_to_group"), tr("Add Selected Blocks to the Group"), category, on_tab([](FunctionGraphTab& t) { return t.add_to_group(); }, tr("Put the focus on a group, and select blocks to add")), {}, graph_scope_);
  // Ghidra's Remove From Group, Reset Graph, Go To Function Entry Point and selections from the
  // highlighted edges.
  commands_->add(QStringLiteral("graph.remove_from_group"), tr("Remove Selected Blocks from Their Group"), category, on_tab([](FunctionGraphTab& t) { return t.remove_from_group(); }, tr("The block is in no group")),
                 {}, graph_scope_);
  commands_->add(QStringLiteral("graph.reset"), tr("Reset Graph"), category, on_tab([](FunctionGraphTab& t) { return t.reset_arrangement(); }, tr("The graph is as it was drawn")), "rotate-ccw", graph_scope_);
  commands_->add(QStringLiteral("graph.function.go_to_entry"), tr("Go to Function Entry Point"), category, [this] {
    if (FunctionGraphTab* tab = current_function_graph()) tab->go_to_entry();
  }, "house",
                 graph_scope_);
  // Edit Code Block Fields is a setting (graph.function.fields): Settings opened on it, or reset.
  commands_->add(QStringLiteral("graph.function.edit_fields"), tr("Function Graph Block Fields…"), category, [this] { show_setting(QString::fromUtf8(keys::graph_function_fields.name.data(), static_cast<qsizetype>(keys::graph_function_fields.name.size()))); },
                 "columns-3");
  commands_->add(QStringLiteral("graph.function.reset_fields"), tr("Reset Function Graph Block Fields"), category, [this] {
    if (store_.reset(keys::graph_function_fields.name, settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  });
  commands_->set_need(QStringLiteral("graph.function.reset_fields"), tr("the blocks show the default fields"), [this](QWidget*) {
    const auto fields = store_.resolve(keys::graph_function_fields.name);
    return fields && fields->origin.scope == settings::Scope::User;
  });
  commands_->add(QStringLiteral("graph.select_focused_edges"), tr("Select the Focused Block's Edges' Blocks"), category, [this] {
    FunctionGraphTab* tab = current_function_graph();
    if (tab != nullptr && !tab->select_from_edges(false)) refuse(tr("No edges are highlighted for the focused block"));
  }, {}, graph_scope_);
  commands_->add(QStringLiteral("graph.select_hovered_edges"), tr("Select the Hovered Block's Edges' Blocks"), category, [this] {
    FunctionGraphTab* tab = current_function_graph();
    if (tab != nullptr && !tab->select_from_edges(true)) refuse(tr("No edges are highlighted for the block under the mouse"));
  }, {}, graph_scope_);
  // Show Only.
  commands_->add(QStringLiteral("graph.show_reaching"), tr("Show Only What Reaches This Block"), category, on_tab([](FunctionGraphTab& t) { return t.show_only(QStringLiteral("reaching")); }, tr("Put the focus on a block first")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.show_reachable"), tr("Show Only What This Block Reaches"), category, on_tab([](FunctionGraphTab& t) { return t.show_only(QStringLiteral("reachable")); }, tr("Put the focus on a block first")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.show_paths"), tr("Show Only the Paths to This Block"), category, on_tab([](FunctionGraphTab& t) { return t.show_only(QStringLiteral("paths")); }, tr("Put the focus on a block first")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.show_region"), tr("Show Only This Region"), category, on_tab([](FunctionGraphTab& t) { return t.show_only(QStringLiteral("region")); }, tr("Put the focus on a block first")), {}, graph_scope_);
  commands_->add(QStringLiteral("graph.show_all"), tr("Show Every Block"), category, on_tab([](FunctionGraphTab& t) { return t.show_only({}); }, tr("Every block is shown")), {}, graph_scope_);
  // What blocks show.
  static const std::pair<const char*, const char*> kViews[] = {{"disassembly", QT_TR_NOOP("Show Blocks as Assembly")}, {"c", QT_TR_NOOP("Show Blocks as C")},
                                                               {"raw-pcode", QT_TR_NOOP("Show Blocks as P-code")}, {"high-pcode", QT_TR_NOOP("Show Blocks as High P-code")},
                                                               {"summary", QT_TR_NOOP("Show Blocks as Summary")}};
  for (const auto& [id, title] : kViews) {
    QString command = QStringLiteral("graph.view.") + QString::fromLatin1(id);
    command.replace(QLatin1Char('-'), QLatin1Char('_'));
    const QString view = QString::fromLatin1(id);
    commands_->add(command, tr(title), category, on_tab([view](FunctionGraphTab& t) { return t.set_block_view(view); }, tr("The blocks show that already")), {}, graph_scope_);
  }
  // Export: the drawing, or the graph as data in any of the formats.
  // The graph in front's; the function graph's when something else is.
  const auto page_to_export = [this]() -> EditorTab* {
    EditorTab* page = editor_->current_page();
    if (page == nullptr || page->graph_canvas() == nullptr) page = current_function_graph();
    return page != nullptr && page->graph_canvas() != nullptr && page->graph_canvas()->scene() != nullptr ? page : nullptr;
  };
  commands_->add(QStringLiteral("graph.export_image"), tr("Export Graph Image…"), category, [this, page_to_export] {
    EditorTab* page = page_to_export();
    if (page == nullptr) return;
    const QString path = save_path(this, tr("Export Graph Image"), graph_file_name(*page), {QStringLiteral("SVG (*.svg)"), QStringLiteral("PDF (*.pdf)"), QStringLiteral("PNG (*.png)")});
    if (path.isEmpty()) return;
    const Result<void> r = export_graph(page, path);
    if (r) {
      notify(this, tr("Wrote %1").arg(QFileInfo(path).fileName()), Tone::Success, folder_note(path));
      return;
    }
    const QString raw = QString::fromStdString(r.error().message);
    if (r.error().code == Errc::InvalidArgument && path.endsWith(QStringLiteral(".png"), Qt::CaseInsensitive)) {
      // Too big for one picture at actual size; the vector formats have no such limit.
      Note again;
      again.action = tr("Choose another file");
      again.act = [w = QPointer<MainWindow>(this)] {
        if (w == nullptr) return;
        if (QAction* a = w->commands().action(QStringLiteral("graph.export_image"))) a->trigger();
      };
      notify_error(this, tr("The graph is too big for a PNG: export it as SVG or PDF"), raw, std::move(again));
      return;
    }
    Note elsewhere;
    elsewhere.action = tr("Choose another file");
    elsewhere.act = [w = QPointer<MainWindow>(this)] {
      if (w == nullptr) return;
      if (QAction* a = w->commands().action(QStringLiteral("graph.export_image"))) a->trigger();
    };
    notify_failure(this, tr("Couldn't export the graph image to %1").arg(QFileInfo(path).fileName()), write_cause(raw, path), raw, std::move(elsewhere));
  }, {}, graph_scope_);
  commands_->add(QStringLiteral("graph.export"), tr("Export Graph…"), category, [this, page_to_export] {
    EditorTab* page = page_to_export();
    if (page == nullptr || !exports_data(page)) return;
    QStringList types;
    for (const graph::FormatInfo& f : graph::formats()) types << QStringLiteral("%1 (*.%2)").arg(QString::fromUtf8(f.name.data(), static_cast<qsizetype>(f.name.size())), QString::fromUtf8(f.extension.data(), static_cast<qsizetype>(f.extension.size())));
    qsizetype at = 0;
    const QString path = save_path(this, tr("Export Graph"), graph_file_name(*page), types, &at);
    if (path.isEmpty()) return;
    const std::string_view format = graph::formats()[static_cast<std::size_t>(at)].id;
    if (auto r = export_graph(page, path, QString::fromUtf8(format.data(), static_cast<qsizetype>(format.size()))); r) {
      notify(this, tr("Wrote %1").arg(QFileInfo(path).fileName()), Tone::Success, folder_note(path));
    } else {
      const QString raw = QString::fromStdString(r.error().message);
      Note elsewhere;
      elsewhere.action = tr("Choose another file");
      elsewhere.act = [w = QPointer<MainWindow>(this)] {
        if (w == nullptr) return;
        if (QAction* a = w->commands().action(QStringLiteral("graph.export"))) a->trigger();
      };
      notify_failure(this, tr("Couldn't export the graph to %1").arg(QFileInfo(path).fileName()), write_cause(raw, path), raw, std::move(elsewhere));
    }
  }, {}, graph_scope_);
}

DecompilerTab* MainWindow::front_decompiler() const {
  for (QWidget* w = QApplication::focusWidget(); w != nullptr && w != this; w = w->parentWidget()) {
    if (auto* tab = qobject_cast<DecompilerTab*>(w)) return tab;
  }
  return qobject_cast<DecompilerTab*>(editor_->current_page());
}

std::optional<program::Address> MainWindow::decompiler_target() const {
  const DecompilerTab* tab = front_decompiler();
  if (tab == nullptr) return std::nullopt;
  if (const auto to = tab->view()->cursor_target()) return to;
  const decomp::CToken* token = tab->view()->cursor_token();
  if (token != nullptr && token->kind == decomp::CToken::Kind::FunctionName) return tab->function_entry();
  if (const auto line = tab->view()->cursor_address()) return line;
  return tab->function_entry();
}

DecompilerTab* MainWindow::current_decompiler() const {
  return open_tab_of<DecompilerTab>(*editor_);
}

void MainWindow::add_ghost_actions(ItemMenu& menu, const QString& name) {
  // On a default name the AI suggests one for: that first.
  for (const char* id : {"ai.ghost.take", "ai.ghost.dismiss", "ai.ghost.take_all"}) {
    QAction* command = commands_->action(QLatin1String(id));
    if (command == nullptr || !command->isVisible()) continue;
    const bool take = id == std::string_view("ai.ghost.take");
    QAction* item = menu.addAction(command->icon(), take && !name.isEmpty() ? tr("%1 “%2”").arg(command->text(), name) : command->text());
    item->setProperty("shown_keys", command->property("shown_keys"));
    item->setObjectName(QLatin1String(id));
    connect(item, &QAction::triggered, command, &QAction::trigger);
  }
  if (!menu.actions().isEmpty()) menu.addSeparator();
}

void MainWindow::show_decompiler_menu(QPoint global, const DecompilerContext& where) {
  // The commands that apply only to some of what can be clicked.
  static const std::map<QString, std::function<bool(const DecompilerContext&)>> kWhen = {
      {QStringLiteral("code.follow"), [](const DecompilerContext& w) { return w.link; }},
      {QStringLiteral("code.pin_highlight"), [](const DecompilerContext& w) { return w.token; }},
      {QStringLiteral("code.clear_highlights"), [](const DecompilerContext& w) { return w.highlights; }},
      {QStringLiteral("decompiler.slice_forward"), [](const DecompilerContext& w) { return w.variable; }},
      {QStringLiteral("decompiler.slice_backward"), [](const DecompilerContext& w) { return w.variable; }},
      {QStringLiteral("decompiler.def_use"), [](const DecompilerContext& w) { return w.variable; }},
      {QStringLiteral("graph.pcode.slice_forward"), [](const DecompilerContext& w) { return w.variable; }},
      {QStringLiteral("graph.pcode.slice_backward"), [](const DecompilerContext& w) { return w.variable; }},
      {QStringLiteral("edit.auto_structure"), [](const DecompilerContext& w) { return w.variable; }},
      {QStringLiteral("edit.make_field"), [](const DecompilerContext& w) { return w.token; }},
      // References: to a function or a global's storage (not a local), or to the line's address.
      {QStringLiteral("nav.show_references"), [](const DecompilerContext& w) { return w.target || ((w.kind == ItemKind::None || w.kind == ItemKind::Comment) && w.address); }},
      {QStringLiteral("code.copy_address"), [](const DecompilerContext& w) { return w.address; }},
      {QStringLiteral("copy.target_address"), [](const DecompilerContext& w) { return w.link; }},
      {QStringLiteral("edit.delete_comment"), [](const DecompilerContext& w) { return w.kind == ItemKind::Comment; }},
      {QStringLiteral("edit.edit_type"), [](const DecompilerContext& w) { return w.type; }},
      {QStringLiteral("code.show_type"), [](const DecompilerContext& w) { return w.type; }},
      {QStringLiteral("graph.type_graph.open"), [](const DecompilerContext& w) { return w.type; }},
      {QStringLiteral("search.scalar_at_cursor"), [](const DecompilerContext& w) { return w.number; }},
      {QStringLiteral("code.copy_text"), [](const DecompilerContext& w) { return w.string; }},
  };
  // The listing's own commands: they act on its cursor, operands or bytes, which the C hasn't.
  static const std::set<QString> kListing = {
      QStringLiteral("edit.paste"), QStringLiteral("edit.add_reference"), QStringLiteral("edit.edit_reference"),
      QStringLiteral("edit.remove_reference"), QStringLiteral("edit.operand_label"), QStringLiteral("edit.default_reference"), QStringLiteral("search.references_to"),
      QStringLiteral("edit.disassemble"), QStringLiteral("edit.disassemble_static"), QStringLiteral("edit.clear"), QStringLiteral("edit.clear_options"),
      QStringLiteral("edit.translate"), QStringLiteral("edit.translate_ai"), QStringLiteral("edit.toggle_translation"), QStringLiteral("edit.clear_translation"),
      QStringLiteral("edit.patch_bytes"), QStringLiteral("edit.create_functions"), QStringLiteral("edit.cycle_integer"), QStringLiteral("edit.cycle_float"),
      QStringLiteral("edit.array"), QStringLiteral("edit.create_structure"), QStringLiteral("edit.data_settings"), QStringLiteral("edit.data_default_settings"),
      QStringLiteral("edit.edit_value"), QStringLiteral("edit.choose_charset"), QStringLiteral("data.save_image"), QStringLiteral("graph.data_graph.open")};
  // Selections are the listing's, from its cursor: offered while it goes along with the C's.
  static const std::set<QString> kSelects = {QStringLiteral("select.function"), QStringLiteral("select.limited_flows_from"), QStringLiteral("select.all_flows_from"),
                                             QStringLiteral("select.all_flows_to"), QStringLiteral("select.forward_refs"), QStringLiteral("select.back_refs")};
  const bool along = where.address && current_view() != nullptr && store_.get(keys::decompiler_follow_out);
  if (edit_commands_ != nullptr) edit_commands_->refresh_auto_structure_title();
  ItemMenu menu(this);
  if (where.ghost) {
    const DecompilerTab* tab = current_decompiler();
    const auto ghost = tab != nullptr ? tab->view()->ghost_at_cursor() : std::nullopt;
    add_ghost_actions(menu, ghost ? ghost->second : QString());
  }
  ItemMenuSource source;
  source.commands = commands_;
  source.ours = [along](const QString& id) {
    return !id.startsWith(QLatin1String("listing.")) && (!id.startsWith(QLatin1String("select.")) || (along && kSelects.contains(id))) && !kListing.contains(id);
  };
  source.applies = [&where, can = edit_commands_ != nullptr ? edit_commands_->offered() : nullptr](const QString& id) {
    if (id.startsWith(QLatin1String("copy.as.")) || id == QLatin1String("copy.again")) return where.address;
    const auto when = kWhen.find(id);
    return (when == kWhen.end() || when->second(where)) && (!can || can(id));
  };
  const settings::StringList none;
  fill_item_menu(menu, where.kind == ItemKind::None && !where.address ? none : store_.get(item_menu_key(where.kind)), store_.get(keys::menu_item_all), source,
                 context_actions(QStringLiteral("decompiler")));
  if (!menu.actions().isEmpty()) menu.exec(global);
}

QList<QAction*> MainWindow::context_actions(const QString& context) const {
  QList<QAction*> out;
  for (const PlacedScript& placed : placed_scripts_) {
    if (placed.context != context) continue;
    if (QAction* action = commands_->action(placed.id)) out.push_back(action);
  }
  return out;
}

void MainWindow::add_context_actions(ItemMenu& menu, const QString& context) const {
  const QList<QAction*> actions = context_actions(context);
  if (actions.isEmpty()) return;
  if (!menu.actions().isEmpty()) menu.addSeparator();
  menu.addActions(actions);
}

void MainWindow::attach(EditorTab* page) {
  // A Hex tab's own keys (Shift Bytes Left and Right) work in it.
  if (auto* hex = qobject_cast<HexTab*>(page); hex != nullptr && hex_scope_ != nullptr) {
    for (const char* id : {"hex.shift_left", "hex.shift_right"}) commands_->extend_scope(QString::fromLatin1(id), hex);
  }
  // A decompiler tab's own keys.
  if (auto* d = qobject_cast<DecompilerTab*>(page); d != nullptr && decompiler_scope_ != nullptr) {
    for (const char* id : {"decompiler.def_use", "decompiler.next_highlight", "decompiler.previous_highlight", "decompiler.next_brace", "decompiler.previous_brace",
                           "decompiler.refresh"}) {
      commands_->extend_scope(QString::fromLatin1(id), d);
    }
  }
  // The type editors show their commands.
  const auto command = [this](const char* id) { return commands_->action(QLatin1String(id)); };
  if (auto* type = qobject_cast<TypeEditorTab*>(page)) type->set_commands(command);
  if (auto* values = qobject_cast<EnumEditorTab*>(page)) values->set_commands(command);
  if (auto* graph = qobject_cast<FunctionGraphTab*>(page)) {
    for (QAction* a : commands_->actions()) {
      const QString id = CommandRegistry::id_of(a);
      if (id.startsWith(QStringLiteral("graph.")) && !id.startsWith(QStringLiteral("graph.function."))) commands_->extend_scope(id, graph);
    }
    // Moving the focus along the graph moves the listing's cursor to that block.
    connect(graph->view(), &GraphView::focus_changed, graph, [graph](graph::Vertex v) {
      const analysis::FlowGraph* flow = graph->flow();
      ProgramTab* listing = graph->source();
      const std::vector<graph::Vertex> blocks = graph->blocks_of(v);
      if (flow == nullptr || listing == nullptr || listing->view() == nullptr || blocks.empty()) return;
      if (graph->vertex_of(graph->block_at(listing->view()->cursor_address())) != v) listing->view()->go_to(flow->blocks[blocks.front()].first);
    });
    // Its context menu (ui.menu.graph).
    connect(graph->view(), &GraphView::context_menu_requested, this, [this, graph](graph::Vertex v, QPoint global) {
      ItemMenu menu(this);
      // What's on the row first, as the listing has it; then the graph's own.
      if (graph->point_at(global)) {
        const ListingContext where = graph->source()->view()->context_here();
        if (edit_commands_ != nullptr) edit_commands_->refresh_auto_structure_title();
        if (where.kind != ItemKind::None) fill_item_menu(menu, store_.get(item_menu_key(where.kind)), {}, listing_items(where));
        if (graph->clicked_target()) {
          const QList<QAction*> there = menu.actions();
          const auto row = std::ranges::find_if(there, [](QAction* a) { return qobject_cast<QWidgetAction*>(a) == nullptr; });
          auto* follow = new QAction(icon("arrow-right"), tr("Follow"), &menu);
          connect(follow, &QAction::triggered, graph, [graph, v] { Q_EMIT graph->view()->vertex_activated(v); });
          menu.insertAction(row != there.end() ? *row : nullptr, follow);
        }
        if (!menu.actions().isEmpty()) menu.addSeparator();
      }
      // On a block its commands and the whole graph's are a submenu each, so that all of the menu
      // fits a screen; off the blocks there's only the graph's.
      static const std::set<std::string_view> kOfBlock = {
          "graph.fold", "graph.unfold", "graph.regroup", "graph.fold_others", "graph.group", "graph.add_to_group", "graph.show_reaching", "graph.show_reachable",
          "graph.show_paths", "graph.show_region", "graph.block_color", "graph.clear_block_color", "graph.ai.summarize", "graph.ai.comment", "graph.ai.explain_path"};
      const bool on_block = v != graph::kNoVertex;
      if (!on_block) menu.set_icons(ItemMenu::Icons::OnButtons);
      ItemMenu* block = on_block ? menu.addMenu(icon("square"), tr("Block")) : nullptr;
      ItemMenu* whole = on_block ? menu.addMenu(icon("workflow"), tr("Graph")) : &menu;
      std::set<ItemMenu*> ruled;  // a line comes before the next row there
      ItemMenu* bodies = nullptr;
      for (const std::string& id : store_.get(keys::menu_graph)) {
        if (id == "-") {
          ruled = {block, whole};
          continue;
        }
        ItemMenu* to = kOfBlock.contains(id) ? block : whole;
        QAction* a = to != nullptr ? commands_->action(QString::fromStdString(id)) : nullptr;
        if (a == nullptr || !graph->applies(id)) continue;
        const QString body = FunctionGraphTab::body_name(id);
        if (!body.isEmpty() && bodies != nullptr) to = bodies;
        if (ruled.erase(to) > 0 && !to->isEmpty()) to->addSeparator();
        if (body.isEmpty()) {
          to->addAction(a);
          continue;
        }
        // What blocks show is a choice of one: a submenu, what they show now ticked.
        if (bodies == nullptr) bodies = to->addMenu(tr("Blocks as"));
        QAction* choice = bodies->addAction(body, a, &QAction::trigger);
        choice->setCheckable(true);
        choice->setChecked(graph->showing_body(id));
      }
      add_context_actions(menu, QStringLiteral("graph"));
      if (!menu.actions().isEmpty()) menu.exec(global);
    });
  }
  if (auto* data_graph = qobject_cast<DataGraphTab*>(page)) {
    attach_data_graph(data_graph);
    return;
  }
  if (auto* pcode_graph = qobject_cast<PcodeGraphTab*>(page)) {
    attach_pcode_graph(pcode_graph);
    return;
  }
  // The call graphs: the view's keys, and their own commands', work in them.
  auto* calls = qobject_cast<CallGraphTab*>(page);
  auto* program_calls = qobject_cast<ProgramCallGraphTab*>(page);
  if (calls != nullptr || program_calls != nullptr) {
    for (QAction* a : commands_->actions()) {
      const QString id = CommandRegistry::id_of(a);
      const bool view_command = id == QStringLiteral("graph.zoom_in") || id == QStringLiteral("graph.zoom_out") || id == QStringLiteral("graph.fit") || id == QStringLiteral("graph.actual_size") ||
                                id == QStringLiteral("graph.successor") || id == QStringLiteral("graph.predecessor") || id == QStringLiteral("graph.next_block") ||
                                id == QStringLiteral("graph.previous_block") || id == QStringLiteral("graph.export_image");
      if (view_command || id.startsWith(QStringLiteral("graph.call_graph.")) || id.startsWith(QStringLiteral("graph.program_calls."))) commands_->extend_scope(id, page);
    }
  }
  if (calls != nullptr) {
    // Its context menu (graph.calls.menu).
    connect(calls->view(), &GraphView::context_menu_requested, this, [this, calls](graph::Vertex v, QPoint global) {
      ItemMenu menu(this);
      menu.set_icons(ItemMenu::Icons::OnButtons);
      bool separator = false;
      for (const std::string& id : store_.get(keys::graph_calls_menu)) {
        if (id == "-") {
          separator = !menu.actions().isEmpty();
          continue;
        }
        QAction* a = commands_->action(QString::fromStdString(id));
        if (a == nullptr || !calls->applies(id, v)) continue;
        if (separator) menu.addSeparator();
        separator = false;
        menu.addAction(a);
      }
      add_context_actions(menu, QStringLiteral("graph"));
      if (!menu.actions().isEmpty()) menu.exec(global);
    });
    // Show Call Trees and Open Function Graph: the listing is at the function already.
    connect(calls, &CallGraphTab::call_trees_requested, this, [this, calls](program::Address entry) {
      if (ProgramTab* listing = calls->source(); listing != nullptr && listing->view() != nullptr && entry.space != nullptr && entry.space->is_memory()) {
        calls->go_to_site(entry);
      }
      if (panels_ == nullptr) return;
      if (ads::CDockWidget* dock = panels_->call_trees_dock()) {
        dock->toggleView(true);
        dock->setAsCurrentTab();
      }
    });
    connect(calls, &CallGraphTab::function_graph_requested, this, [this, calls](program::Address entry) {
      if (entry.space == nullptr || !entry.space->is_memory()) return;
      calls->go_to_site(entry);
      if (calls->source() != nullptr) editor_->show_tab(calls->source());
      open_function_graph();
    });
    return;
  }
  if (program_calls != nullptr) {
    connect(program_calls->view(), &GraphView::context_menu_requested, this, [this, program_calls](graph::Vertex v, QPoint global) {
      ItemMenu menu(this);
      menu.set_icons(ItemMenu::Icons::OnButtons);
      const int c = v != graph::kNoVertex ? program_calls->cluster_of(v) : -1;
      const auto add = [&](const char* id) {
        if (QAction* a = commands_->action(QString::fromLatin1(id))) menu.addAction(a);
      };
      if (c >= 0 && program_calls->can_open(c)) add("graph.program_calls.open");
      if (c >= 0 && program_calls->can_close(c)) add("graph.program_calls.close");
      if (c >= 0 && program_calls->clusters()[static_cast<std::size_t>(c)].function != nullptr) add("graph.program_calls.explore");
      if (!menu.isEmpty()) menu.addSeparator();
      add("graph.fit");
      add("graph.export_image");
      menu.exec(global);
    });
    connect(program_calls, &ProgramCallGraphTab::call_graph_requested, this, [this, program_calls](program::Address entry) {
      ProgramTab* listing = program_calls->source();
      if (listing != nullptr) editor_->show_tab(listing);
      open_call_graph();
      if (CallGraphTab* tab = current_call_graph()) {
        tab->set_center(entry);
        editor_->show_tab(tab);
      }
    });
    return;
  }
  if (auto* decompiler = qobject_cast<DecompilerTab*>(page)) {
    connect(decompiler, &DecompilerTab::context_requested, this, &MainWindow::show_decompiler_menu);
    connect(decompiler, &DecompilerTab::options_requested, this, &MainWindow::open_function_options);
    update_decompiler_toggle();
    connect(decompiler->view(), &DecompilerView::token_selected, this, [this](int op, int varnode) {
      if (panels_ != nullptr) panels_->pcode()->select_token(op, varnode);
    });
    // A type from the Data Types panel dropped on a token.
    connect(decompiler->view(), &DecompilerView::type_dropped, this, [this, decompiler](const QString& key) {
      editor_->show_tab(decompiler);
      edit_commands_->drop_type(key);
    });
    decompiler->follow(editor_->current_tab());
    return;
  }
  auto* tab = qobject_cast<ProgramTab*>(page);
  if (tab == nullptr) return;
  connect(tab, &ProgramTab::loaded, this, [this, tab] { wire(tab); });
  connect(tab, &ProgramTab::message, this, [this](const QString& text) { say(text); });
  // "Go to main?" after the first analysis, not a dialog: a toast that takes you there.
  connect(tab, &ProgramTab::start_offered, this, [this, guard = QPointer<ProgramTab>(tab)](program::Address a) {
    if (guard == nullptr || guard->view() == nullptr) return;
    QString name = QString::fromStdString(a.str());
    if (const program::Symbol* s = guard->view()->model().primary_symbol(a)) name = QString::fromStdString(guard->view()->model().symbols().name(*s));
    Note go;
    go.action = tr("Go to %1").arg(name);
    go.act = [this, guard, a] {
      if (guard == nullptr || guard->view() == nullptr) return;
      editor_->show_tab(guard);
      guard->view()->go_to(a);
    };
    notify(this, tr("%1 is analyzed").arg(guard->name()), Tone::Success, std::move(go));
  });
  connect(tab, &ProgramTab::cancel_wanted, this, [this, tab = QPointer<ProgramTab>(tab)] {
    if (tab != nullptr) close_tab(tab);
  }, Qt::QueuedConnection);
  connect(tab, &ProgramTab::load_failed, this, [this, tab](const QString& why) {
    // The tab goes; a window that loses its last tab closes, so the toast goes to a window that
    // stays.
    const QString name = tab->name();
    const QString path = tab->path();
    const QPointer<ProgramTab> guard(tab);
    if (guard != nullptr) close_tab(tab);
    MainWindow* where = this;
    if (editor_->tabs().empty() && editor_->welcome() == nullptr && !first_ && workspace_->windows().size() > 1) {
      for (MainWindow* other : workspace_->windows()) {
        if (other != this) {
          where = other;
          break;
        }
      }
    }
    // Without a usable Ghidra install, Settings at its folder; else opening it again.
    Note again;
    if (about_ghidra_install(why)) {
      again = open_settings_note(where, ghidra_env::keys::install_dir.name);
    } else {
      again.action = tr("Retry");
      again.act = [w = QPointer<MainWindow>(where), path] {
        if (w != nullptr) w->open_program(path);
      };
    }
    notify_failure(where, tr("Couldn't open %1").arg(name), plain_cause(why), why, std::move(again));
  });
  if (tab->view() != nullptr) wire(tab);
}

void MainWindow::wire(ProgramTab* tab) {
  ListingView* view = tab->view();
  // An external followed: its linkage or its library.
  connect(view, &ListingView::external_wanted, this, [this, view](program::Address a) { (void)follow_external(view, a); });
  connect(view, &ListingView::nowhere, this, [this](program::Address a) { refuse(tr("There's nothing at %1 in this program").arg(QString::fromStdString(program::ghidra_address_string(a)))); });
  connect(view, &ListingView::target_wanted, this, [this](const QString& target) { (void)follow_annotation(target); });
  connect(view, &ListingView::references_wanted, this, [this](program::Address a) { panels_->show_references_to(a); });
  connect(view, &ListingView::change_answered, this,
          [this, tab](const QString& command, program::Address a, const QString& about) { ai_commands_->act_on(command, tab->document(), a, about); });
  // A library opened to follow an external: there, once its listing is.
  if (pending_external_ && tab->path() == pending_external_->path) {
    const PendingExternal pending = *pending_external_;
    pending_external_.reset();
    QTimer::singleShot(0, this, [this, pending] { (void)open_external_target(pending.path, pending.address, pending.name); });
  }
  connect(view, &ListingView::history_changed, this, [this] { update_navigation_(); });
  connect(view, &ListingView::location_changed, this, [this, view](const QString& address, const QString& field) {
    show_location(view, address, field);
  });
  wire_gestures(view);
  connect(view, &ListingView::context_requested, this, &MainWindow::show_listing_menu);
  // A type from the Data Types panel dropped on the listing.
  connect(view, &ListingView::type_dropped, this, [this, tab](const QString& key) {
    editor_->show_tab(tab);
    edit_commands_->drop_type(key);
  });
  connect(view, &ListingView::selection_changed, this, [this, view] {
    if (view != current_view()) return;
    selection_status_->set_content(selection_text(*view));
  });
  connect(tab, &EditorTab::title_changed, edit_commands_, &EditCommands::update);
  connect(tab, &EditorTab::title_changed, analysis_commands_, &AnalysisCommands::update);
  connect(tab, &EditorTab::title_changed, fid_commands_, &FidCommands::update);
  offer_analysis();
  connect(tab->document().get(), &ProgramDocument::edited, panels_, &ProgramPanels::program_edited, Qt::UniqueConnection);
  connect(tab->document().get(), &ProgramDocument::edited, this, &MainWindow::update_marked_status, Qt::UniqueConnection);
  connect(tab->document().get(), &ProgramDocument::edited, this, &MainWindow::follow_location, Qt::UniqueConnection);  // a name in it may be another now
  connect(tab->document().get(), &ProgramDocument::save_state_changed, this, &MainWindow::update_program_status, Qt::UniqueConnection);
  connect(tab->document().get(), &ProgramDocument::edited, this, [this](ProgramDocument::Touched touched) {
    if (!touched.bookmarks) return;
    noted_stale_ = true;
    schedule_rail_update();
  });
  update_program_status();  // the view comes once the program is read
  schedule_rail_update();
  connect(tab->document().get(), &ProgramDocument::analysis_started, this, &MainWindow::update_program_status, Qt::UniqueConnection);
  connect(tab->document().get(), &ProgramDocument::analysis_finished, this, &MainWindow::update_program_status, Qt::UniqueConnection);
  if (tab == editor_->current_tab()) {
    update_navigation_();
    panels_->set_view(view);
    edit_commands_->update();
    analysis_commands_->update();
    update_marked_status();
    follow_location();
    view->setFocus();
  }
}

void MainWindow::show_location(ListingView* view, const QString& address, const QString& field) {
  if (view != current_view()) return;
  // What ui.statusbar.location asks for, in its order: a segment each.
  const program::Address at = view->cursor_address();
  listing::ListingModel& model = view->model();
  const settings::StringList parts = store_.get(keys::statusbar_location);
  auto* row = static_cast<QBoxLayout*>(location_->layout());
  std::vector<StatusSegment*> order;
  for (const std::string& part : parts) {
    StatusSegment* segment = part == "address" ? address_status_ : part == "symbol_offset" ? symbol_status_ : part == "file_offset" ? offset_status_ : part == "field" ? field_status_ : nullptr;
    if (segment != nullptr && std::ranges::find(order, segment) == order.end()) order.push_back(segment);
  }
  bool reorder = false;
  for (std::size_t i = 0; i < order.size(); ++i) reorder = reorder || row->indexOf(order[i]) != static_cast<int>(i);
  if (reorder) {
    for (std::size_t i = 0; i < order.size(); ++i) row->insertWidget(static_cast<int>(i), order[i]);
  }
  const auto wanted = [&](StatusSegment* segment) { return std::ranges::find(order, segment) != order.end(); };
  address_status_->set_content(wanted(address_status_) ? address : QString());
  field_status_->set_content(wanted(field_status_) ? field : QString());
  symbol_status_at_ = {};
  QString symbol, offset;
  if (wanted(symbol_status_) && at.valid()) {
    if (const program::Function* f = model.function_containing(at)) {
      symbol = QString::fromStdString(model.symbols().shown_name(*f->symbol));
      symbol_status_at_ = f->entry;
      if (at != f->entry) offset = QStringLiteral("+0x%1").arg(at.offset - f->entry.offset, 0, 16);
    } else if (const program::Symbol* sym = model.primary_symbol(model.containing(at).value_or(at))) {
      const program::Address unit = model.containing(at).value_or(at);
      symbol = QString::fromStdString(model.symbols().shown_name(*sym));
      symbol_status_at_ = unit;
      if (at != unit) offset = QStringLiteral("+0x%1").arg(at.offset - unit.offset, 0, 16);
    }
  }
  symbol_status_->set_content(symbol, offset);
  QString block, file;
  if (wanted(offset_status_) && at.valid()) {
    if (const program::MemoryBlock* b = model.program().block_at(at)) block = QString::fromStdString(b->name);
    if (const auto source = model.program().byte_source(at)) file = tr("file 0x%1").arg(source->offset, 0, 16);
  }
  offset_status_->set_content(block.isEmpty() ? file : block, block.isEmpty() ? QString() : file, "ui.placeholder_text");
  // The cursor's function and instruction, for the items that show them.
  function_status_entry_ = {};
  QString function, instruction;
  if (at.valid()) {
    if (const program::Function* f = model.function_containing(at)) {
      function_status_entry_ = f->entry;
      function = QString::fromStdString(model.symbols().shown_name(*f->symbol));
    }
    const program::Address unit = model.containing(at).value_or(at);
    if (const program::InstructionReader::Stored* s = model.instruction_reader().find(unit)) {
      if (auto insn = model.instruction_reader().view(*s)) instruction = QString::fromStdString((*insn)->text());
    }
  }
  function_status_->set_content(function);
  instruction_status_->set_content(instruction);
  // A linked source tab of this program marks the line the cursor's code came from.
  if (store_.get(keys::sources_follow)) {
    const std::shared_ptr<ProgramDocument> doc = current_document();
    std::vector<TextFileTab*> linked;
    for (EditorTab* t : editor_->all_tabs()) {
      if (auto* text = qobject_cast<TextFileTab*>(t); text != nullptr && doc != nullptr && text->linked_program() == doc->path()) linked.push_back(text);
    }
    if (!linked.empty()) {
      const SourceIndex& index = source_index(doc);
      for (const program::SourceMapEntry* e : index.at(view->cursor_address())) {
        const auto f = index.files.find(e->file_id);
        if (f == index.files.end()) continue;
        for (TextFileTab* text : linked) {
          if (text->linked_source() == f->second.path) text->follow_line(std::max(1, e->line));
        }
      }
    }
  }
  // The fragment, only while the status bar shows it or the panel follows the cursor.
  ProgramTreesPanel* trees = panels_->program_trees();
  const bool status = fragment_status_->in_use();
  if (status || store_.get(keys::program_trees_follow)) {
    const QString path = trees->fragment_path_at(view->cursor_address());
    if (status) fragment_status_->set_content(path.isEmpty() ? QString() : trees->tree() + QStringLiteral(": ") + path);
    if (store_.get(keys::program_trees_follow)) trees->select_path(path);
  }
}

void MainWindow::follow_location() {
  // The status bar's left is the program's in front: told again as another comes there.
  if (ListingView* view = current_view()) {
    view->tell_location();
    selection_status_->set_content(selection_text(*view));
    return;
  }
  for (StatusSegment* segment : {address_status_, field_status_, symbol_status_, offset_status_, function_status_, instruction_status_, fragment_status_, selection_status_}) {
    if (segment != nullptr) segment->clear_content();
  }
}

void MainWindow::wire_gestures(ListingView* view) {
  view->set_gesture_handler([this](const QString& gesture) {
    const MouseBindings& table = keymaps_->mouse("listing");
    const auto it = table.find(gesture.toStdString());
    if (it == table.end()) return false;
    if (QAction* a = commands_->action(QString::fromStdString(it->second))) a->trigger();
    return true;
  });
}

void MainWindow::say(const QString& text) { notify(this, text); }

void MainWindow::refuse(const QString& why) { notify_refusal(this, why); }

void MainWindow::refuse(const QString& act, const Error& error) { refuse(refusal_text(act, error)); }

void MainWindow::failed(const QString& what, const Error& error) { notify_failure(this, what, plain_cause(error), QString::fromStdString(error.message)); }

void MainWindow::offer_analysis() {
  if (closing_tabs_ || !session_->is_open()) return;
  ProgramTab* tab = editor_ != nullptr ? editor_->current_tab() : nullptr;
  if (tab == nullptr) return;
  // A tab has its document once it starts loading.
  const std::shared_ptr<ProgramDocument> document = tab->document();
  if (document == nullptr || !document->loaded() || !document->take_analysis_offer()) return;
  const std::string mode = document->import_analysis();
  // Once a window's up to show it, and not on the way there.
  QMetaObject::invokeMethod(this, [this, mode, path = document->path(), weak = std::weak_ptr<ProgramDocument>(document)] {
    // Still shown here, of the project still open.
    const std::shared_ptr<ProgramDocument> still = weak.lock();
    ProgramTab* shown = workspace_->find_tab(path);
    if (still == nullptr || !session_->is_open() || shown == nullptr || shown->document() != still) return;
    if (mode == "always") {
      analysis_commands_->analyze(still);
    } else if (mode != "never") {
      analysis_commands_->offer(still, mode == "ask");
    }
  }, Qt::QueuedConnection);
}

void MainWindow::detach(EditorTab* page) {
  disconnect(page, nullptr, this, nullptr);
  if (auto* tab = qobject_cast<ProgramTab*>(page)) {
    if (ListingView* view = tab->view()) disconnect(view, nullptr, this, nullptr);
  }
}

void MainWindow::close_tab(EditorTab* tab) {
  // A type editor's staged edits are applied or dropped first.
  if (auto* type = qobject_cast<TypeEditorTab*>(tab); type != nullptr && !type->settle()) return;
  if (auto* values = qobject_cast<EnumEditorTab*>(tab); values != nullptr && !values->settle()) return;
  if (auto* code = qobject_cast<CodeEditorTab*>(tab); code != nullptr && !code->settle()) return;  // its edits saved or dropped
  if (auto* fid = qobject_cast<FidTab*>(tab); fid != nullptr && !fid->settle()) return;  // its changes saved or dropped, a populate stopped
  if (!workspace_->confirm_close_tabs(this, {tab})) return;
  close_tab_unasked(tab);
}

void MainWindow::close_tab_unasked(EditorTab* tab) {
  if (tab == editor_->current_tab()) note_place();
  if (auto* program = qobject_cast<ProgramTab*>(tab)) program->keep_place();  // where it was, for next time
  if (qobject_cast<DecompilerTab*>(tab) != nullptr && window_layout_ == WindowLayout::Code) decompiler_place_ = editor_->place_of(tab);
  // The keys go with it: to what comes to the front.
  const bool had_keys = tab->isAncestorOf(QApplication::focusWidget()) || tab == QApplication::focusWidget() || editor_->current_page() == tab;
  detach(tab);
  editor_->take_tab(tab);
  tab->deleteLater();
  after_tabs_changed();
  if (EditorTab* front = editor_->current_page(); had_keys && front != nullptr) {
    auto* program = qobject_cast<ProgramTab*>(front);
    (program != nullptr && program->view() != nullptr ? static_cast<QWidget*>(program->view()) : front)->setFocus(Qt::OtherFocusReason);
  }
}

void MainWindow::close_all_tabs() {
  // The tabs coming to the front as the others go aren't being looked at.
  closing_tabs_ = true;
  for (EditorTab* tab : editor_->all_tabs()) {
    detach(tab);
    editor_->take_tab(tab);
    tab->deleteLater();
  }
  closing_tabs_ = false;
}

bool MainWindow::close_all_programs() {
  std::vector<EditorTab*> all = editor_->all_tabs();
  // A type editor's staged edits are applied or dropped first, as closing one tab does.
  for (EditorTab* tab : all) {
    if (auto* type = qobject_cast<TypeEditorTab*>(tab); type != nullptr && !type->settle()) return false;
    if (auto* values = qobject_cast<EnumEditorTab*>(tab); values != nullptr && !values->settle()) return false;
    if (auto* code = qobject_cast<CodeEditorTab*>(tab); code != nullptr && !code->settle()) return false;
    if (auto* fid = qobject_cast<FidTab*>(tab); fid != nullptr && !fid->settle()) return false;
  }
  if (!workspace_->confirm_close_tabs(this, all)) return false;
  closing_tabs_ = true;
  for (EditorTab* tab : all) {
    if (auto* program = qobject_cast<ProgramTab*>(tab)) program->keep_place();
    detach(tab);
    editor_->take_tab(tab);
    tab->deleteLater();
  }
  closing_tabs_ = false;
  after_tabs_changed();
  return true;
}

QString MainWindow::save_all_programs() {
  QStringList failed;
  for (const std::shared_ptr<ProgramDocument>& doc : workspace_->open_documents()) {
    if (!doc->unsaved()) continue;
    if (auto done = doc->save(); !done) failed << tr("%1: %2").arg(doc->name(), QString::fromStdString(done.error().message));
  }
  return failed.isEmpty() ? QString() : tr("Couldn't save %1").arg(failed.join(QStringLiteral("; ")));
}

QString MainWindow::save_program_as(QString path) {
  // Asked for here, what goes wrong is said here too: a refusal before asking in the status bar,
  // a failure after it as a toast.
  const bool asked = path.isEmpty();
  const auto refused = [&](const QString& why) {
    if (asked) refuse(why);
    return why;
  };
  const std::shared_ptr<ProgramDocument> doc = current_document();
  if (doc == nullptr) return refused(tr("No program is in front"));
  project::Project* project = session_->writable_project();
  if (project == nullptr) return refused(tr("The project is read-only"));
  if (const QString& held = session_->files_held(); !held.isEmpty()) return refused(tr("%1: save it as another program when it's done").arg(held));
  const auto [folder, name] = project::split_path(doc->path().toStdString());
  // A path typed: in the program's folder unless it starts at the root.
  const auto place = [folder = folder](QString typed) {
    if (!typed.startsWith(QLatin1Char('/'))) typed = QString::fromStdString(folder) + QLatin1Char('/') + typed;
    return project::split_path(typed.toStdString());
  };
  if (asked) {
    Prompt p;
    p.title = tr("Save %1 as a new program?").arg(doc->name());
    p.value = QString::fromStdString(project::join_path(folder, name + "_copy"));
    p.placeholder = tr("Path in the project");
    p.hint = tr("The new program takes your unsaved changes and opens in its place; %1 stays as last saved.").arg(doc->name());
    p.accept = tr("Save");
    p.check = [&place, project](const QString& text) -> QString {
      const auto [into, as] = place(text.trimmed());
      if (!project->real_folder(into)) return tr("No folder %1 in the project").arg(QString::fromStdString(into));
      if (auto valid = project::check_item_name(as); !valid) return QString::fromStdString(valid.error().message);
      const project::LocalFileSystem* idata = project->file_system("idata");
      if (idata != nullptr && idata->item(into, as)) return tr("%1 is in the project already").arg(QString::fromStdString(project::join_path(into, as)));
      return {};
    };
    const std::optional<QString> typed = prompt(this, p);
    if (!typed) return {};
    path = typed->trimmed();
  }
  const auto [into, as] = place(path);
  // What fails after asking is a toast.
  const auto failed = [&, as = as](const QString& why) {
    if (asked) notify_error(this, tr("Couldn't save %1 as %2").arg(doc->name(), QString::fromStdString(as)), why);
    return why;
  };
  if (!project->real_folder(into)) return failed(tr("No folder %1 in the project").arg(QString::fromStdString(into)));
  const auto discovery = ghidra_env::discover(store_);
  if (!discovery.selected) return failed(tr("Saving reads the installed Ghidra's languages, and none was found"));
  auto services = import_services(discovery.selected->root, discovery.selected->profile);
  if (!services) return failed(QString::fromStdString(services.error().message));
  // The program as it is now, unsaved work and all, written beside the project, then saved in.
  const std::filesystem::path scratch = std::filesystem::temp_directory_path() / ("geryon-save-as-" + std::to_string(QCoreApplication::applicationPid()) + ".gbf");
  auto buffer = doc->export_buffer(scratch);
  if (!buffer) return failed(QString::fromStdString(buffer.error().message));
  auto saved = importer::save_program_copy(*project, *buffer, into, as, (*services)->languages, *(*services)->profile, db::store_options(store_));
  std::error_code ec;
  if (*buffer == scratch) std::filesystem::remove(scratch, ec);
  if (!saved) return failed(QString::fromStdString(saved.error().message));
  session_->touched();
  // Ghidra's Save As leaves the file as it was saved and goes on with the new one: the program
  // in front closes without its unsaved work, and the copy opens in its place.
  doc->discard_recovery();
  std::vector<EditorTab*> closing;
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* program = qobject_cast<ProgramTab*>(tab); program != nullptr && program->document() == doc) closing.push_back(tab);
  }
  for (EditorTab* tab : closing) {
    detach(tab);
    editor_->take_tab(tab);
    tab->deleteLater();
  }
  // Opened again, the original is read afresh, not this document with its unsaved work.
  workspace_->forget_document(doc->path());
  open_program(QString::fromStdString(saved->path));
  after_tabs_changed();
  return {};
}

bool MainWindow::go_to_program(QString path) {
  std::vector<std::shared_ptr<ProgramDocument>> open = workspace_->open_documents();
  if (open.empty()) return false;
  if (path.isEmpty()) {
    // By name, the folder telling same-named ones apart; the window each is in when there are
    // several, and the one in front marked.
    std::ranges::sort(open, [](const auto& a, const auto& b) { return std::pair(a->name(), a->path()) < std::pair(b->name(), b->path()); });
    const std::shared_ptr<ProgramDocument> front = current_document();
    const std::vector<MainWindow*>& windows = workspace_->windows();
    Pick k;
    k.title = tr("Go to which program?");
    k.what = tr("open program(s)");
    for (std::size_t i = 0; i < open.size(); ++i) {
      const std::shared_ptr<ProgramDocument>& doc = open[i];
      PickRow row;
      row.title = doc->name();
      row.quiet = QString::fromStdString(project::split_path(doc->path().toStdString()).first);
      row.path = true;
      if (doc == front) {
        row.trail = tr("in front");
        k.current = static_cast<int>(i);
      } else if (windows.size() > 1) {
        for (std::size_t w = 0; w < windows.size(); ++w) {
          const auto& tabs = windows[w]->editor().tabs();
          if (std::ranges::any_of(tabs, [&](ProgramTab* t) { return t->document() == doc; })) {
            row.trail = windows[w] == this ? tr("this window") : tr("window %1").arg(w + 1);
            break;
          }
        }
      }
      k.rows.push_back(std::move(row));
    }
    const std::optional<int> chosen = pick(this, k);
    if (!chosen) return false;
    path = open[static_cast<std::size_t>(*chosen)]->path();
  }
  for (MainWindow* window : workspace_->windows()) {
    for (ProgramTab* tab : window->editor().tabs()) {
      if (tab->document() == nullptr || tab->document()->path() != path) continue;
      window->editor().show_tab(tab);
      window->raise();
      window->activateWindow();
      if (tab->view() != nullptr) tab->view()->setFocus();
      return true;
    }
  }
  return false;
}

void MainWindow::after_tabs_changed() {
  update_decompiler_toggle();
  if (!editor_->tabs().empty()) return;
  // With no program left, a decompiler has nothing to follow.
  for (EditorTab* tab : editor_->all_tabs()) {
    detach(tab);
    editor_->take_tab(tab);
    tab->deleteLater();
  }
  decompiler_opened_ = false;
  update_decompiler_toggle();
  welcome_asked_ = false;
  if (editor_->welcome() != nullptr) return;
  if (workspace_->windows().size() > 1 && !first_) {
    QMetaObject::invokeMethod(this, [this] { close(); }, Qt::QueuedConnection);
  } else {
    editor_->set_welcome(welcome_, tr("Welcome"));
  }
}

void MainWindow::split_tab(DropZone side) {
  if (qobject_cast<DecompilerTab*>(editor_->current_page()) != nullptr) {
    auto* tab = new DecompilerTab(*workspace_);
    attach(tab);
    editor_->split(editor_->current_group(), side, tab);
    return;
  }
  const ProgramTab* from = editor_->current_tab();
  if (from == nullptr) return;
  auto* tab = new ProgramTab(*workspace_, from->path());
  tab->start_from(*from);
  attach(tab);
  editor_->split(editor_->group_of(from), side, tab);
  tab->load();
}

void MainWindow::add_editor_bar(QWidget* bar) { editor_bars_->insertWidget(editor_bars_->indexOf(editor_) + 1, bar); }

void MainWindow::tear_off(EditorTab* tab, QPoint global) {
  if (editor_->all_tabs().size() <= 1) return;  // it has a window to itself already
  MainWindow* window = workspace_->new_window(this, global - QPoint(120, 16));
  window->editor_->place(tab, window->editor_->current_group(), DropZone::Tabs, -1);
}

EditorTab* MainWindow::menu_tab() const { return menu_tab_ != nullptr ? menu_tab_.data() : editor_->current_page(); }

void MainWindow::close_tabs(const std::function<bool(EditorTab*)>& which) {
  std::vector<EditorTab*> going;
  for (EditorTab* tab : editor_->all_tabs()) {
    if (which(tab)) going.push_back(tab);
  }
  // Their saves asked about together; a tab with edits of its own settles them itself.
  std::vector<EditorTab*> plain;
  for (EditorTab* tab : going) {
    if (!tab->unsaved()) plain.push_back(tab);
  }
  if (!plain.empty() && !workspace_->confirm_close_tabs(this, plain)) return;
  for (EditorTab* tab : plain) close_tab_unasked(tab);
  for (EditorTab* tab : going) {
    if (std::ranges::find(plain, tab) == plain.end()) close_tab(tab);
  }
}

void MainWindow::show_tab_menu(EditorTab* tab, QPoint global) {
  // ui.menu.tab's commands, about the tab clicked. Those that split or move a tab act on the one
  // in front, so for them it comes there.
  menu_tab_ = tab;
  const auto done = qScopeGuard([this] { menu_tab_ = nullptr; });
  ItemMenu menu(this);
  connect(&menu, &QMenu::aboutToHide, this, [this, &menu] {
    const QAction* chosen = menu.activeAction();
    const QString id = chosen != nullptr ? CommandRegistry::id_of(chosen) : QString();
    if (menu_tab_ != nullptr && !id.isEmpty() && !id.startsWith(QLatin1String("tab.close")) && id != QLatin1String("tab.copy_path")) editor_->show_tab(menu_tab_);
  });
  bool separator = false;
  for (const std::string& id : store_.get(keys::menu_tab)) {
    if (id == "-") {
      separator = !menu.actions().isEmpty();
      continue;
    }
    QAction* a = commands_->action(QString::fromStdString(id));
    if (a == nullptr) continue;
    if (separator) menu.addSeparator();
    separator = false;
    menu.addAction(a);
  }
  if (!menu.actions().isEmpty()) menu.exec(global);
}

ItemMenuSource MainWindow::listing_items(const ListingContext& where) const {
  // The commands that apply only to some of what can be clicked; those not named apply everywhere.
  static const std::map<QString, std::function<bool(const ListingContext&)>> kWhen = {
      {QStringLiteral("code.follow"), [](const ListingContext& w) { return w.link; }},
      {QStringLiteral("code.pin_highlight"), [](const ListingContext& w) { return w.token; }},
      {QStringLiteral("code.clear_highlights"), [](const ListingContext& w) { return w.highlights; }},
      {QStringLiteral("code.copy_text"), [](const ListingContext&) { return false; }},
      {QStringLiteral("edit.set_primary"), [](const ListingContext& w) { return w.label; }},
      {QStringLiteral("edit.toggle_guess"), [](const ListingContext& w) { return w.named; }},
      {QStringLiteral("listing.toggle_pcode_line"), [](const ListingContext& w) { return w.instruction; }},
      {QStringLiteral("instruction.info"), [](const ListingContext& w) { return w.instruction; }},
      {QStringLiteral("instruction.manual"), [](const ListingContext& w) { return w.instruction; }},
      {QStringLiteral("edit.patch_instruction"), [](const ListingContext& w) { return w.instruction || w.undefined; }},
      {QStringLiteral("edit.edit_value"), [](const ListingContext& w) { return w.value; }},
      // Translate Strings: on a string, or over a selection of them.
      {QStringLiteral("edit.translate"), [](const ListingContext& w) { return w.string && !w.selection; }},
      {QStringLiteral("edit.translate_ai"), [](const ListingContext& w) { return w.string || w.selection; }},
      {QStringLiteral("edit.clear_translation"), [](const ListingContext& w) { return w.string || w.selection; }},
      {QStringLiteral("edit.toggle_translation"), [](const ListingContext& w) { return w.string || w.selection; }},
      {QStringLiteral("edit.data_settings"), [](const ListingContext& w) { return w.data || w.selection; }},
      {QStringLiteral("edit.data_default_settings"), [](const ListingContext& w) { return w.data; }},
      {QStringLiteral("code.show_type"), [](const ListingContext& w) { return w.data; }},
      {QStringLiteral("graph.data_graph.open"), [](const ListingContext& w) { return w.data; }},
      {QStringLiteral("graph.type_graph.open"), [](const ListingContext& w) { return w.data; }},
      {QStringLiteral("select.function"), [](const ListingContext& w) { return w.function; }},
      {QStringLiteral("select.subroutine"), [](const ListingContext& w) { return w.instruction || w.selection; }},
      {QStringLiteral("select.scoped_flow_forward"), [](const ListingContext& w) { return w.function; }},
      {QStringLiteral("select.scoped_flow_reverse"), [](const ListingContext& w) { return w.function; }},
      {QStringLiteral("select.clear"), [](const ListingContext& w) { return w.selection; }},
      // Program Highlight: from the selection, and back to it.
      {QStringLiteral("select.highlight_set"), [](const ListingContext& w) { return w.selection; }},
      {QStringLiteral("select.highlight_add"), [](const ListingContext& w) { return w.selection; }},
      {QStringLiteral("select.highlight_subtract"), [](const ListingContext& w) { return w.selection && w.highlight; }},
      {QStringLiteral("select.highlight_clear"), [](const ListingContext& w) { return w.highlight; }},
      {QStringLiteral("select.from_highlight"), [](const ListingContext& w) { return w.highlight; }},
      {QStringLiteral("select.limited_flows_from"), [](const ListingContext& w) { return w.instruction || w.selection; }},
      {QStringLiteral("select.all_flows_from"), [](const ListingContext& w) { return w.instruction || w.data || w.selection; }},
      {QStringLiteral("select.all_flows_to"), [](const ListingContext& w) { return w.instruction || w.data || w.selection; }},
      {QStringLiteral("edit.auto_structure"), [](const ListingContext& w) { return w.function; }},
      {QStringLiteral("listing.expand_all_data"), [](const ListingContext& w) { return w.data || w.selection; }},
      {QStringLiteral("listing.follow_through"), [](const ListingContext& w) { return w.link; }},
      {QStringLiteral("edit.edit_reference"), [](const ListingContext& w) { return w.link; }},
      {QStringLiteral("edit.remove_reference"), [](const ListingContext& w) { return w.link; }},
      {QStringLiteral("copy.target_address"), [](const ListingContext& w) { return w.link; }},
      {QStringLiteral("edit.delete_comment"), [](const ListingContext& w) { return w.kind == ItemKind::Comment; }},
      {QStringLiteral("edit.edit_type"), [](const ListingContext& w) { return w.type; }},
      {QStringLiteral("listing.collapse_all_data"), [](const ListingContext& w) { return w.data || w.selection; }},
  };
  ItemMenuSource source;
  source.commands = commands_;
  // The decompiler's commands, and the p-code graphs it offers, are its own.
  source.ours = [](const QString& id) { return !id.startsWith(QLatin1String("decompiler.")) && !id.startsWith(QLatin1String("graph.pcode.")); };
  source.applies = [where, can = edit_commands_ != nullptr ? edit_commands_->offered() : nullptr](const QString& id) {
    const auto when = kWhen.find(id);
    return (when == kWhen.end() || when->second(where)) && (!can || can(id));
  };
  return source;
}

void MainWindow::show_listing_menu(QPoint global, const ListingContext& where) {
  if (edit_commands_ != nullptr) edit_commands_->refresh_auto_structure_title();
  ItemMenu menu(this);
  if (where.ghost) {
    ListingView* view = current_view();
    const auto ghost = view != nullptr ? view->ghost_at_cursor() : std::nullopt;
    const std::map<QString, QString> names = ghost ? workspace_->ai().work().ghosts_of(editor_->current_tab()->path(), ghost->first) : std::map<QString, QString>{};
    add_ghost_actions(menu, ghost && names.contains(ghost->second) ? names.at(ghost->second) : QString());
  }
  const settings::StringList none;
  fill_item_menu(menu, where.kind == ItemKind::None ? none : store_.get(item_menu_key(where.kind)), store_.get(keys::menu_item_all), listing_items(where),
                 context_actions(QStringLiteral("listing")));
  if (QAction* references = where.pill ? commands_->action(QStringLiteral("nav.show_references")) : nullptr) {
    // On the pill that counts them, the references come first.
    const QList<QAction*> rows = menu.actions();
    const auto first = std::ranges::find_if(rows, [](QAction* a) { return qobject_cast<QWidgetAction*>(a) == nullptr && !a->isSeparator(); });
    menu.insertAction(first != rows.end() ? *first : nullptr, references);
  }
  if (!menu.actions().isEmpty()) menu.exec(global);
}

bool MainWindow::step_range(const std::string& layer, bool forward) {
  ListingView* v = current_view();
  if (v == nullptr) return false;
  ProgramOverlays* overlays = v->overlays();
  const program::AddressSet set = layer == "selection" ? v->selection() : overlays != nullptr ? overlays->step_set(layer) : program::AddressSet();
  const QString what = layer == "selection" ? tr("selection") : layer == "highlight" ? tr("highlight") : tr("layer");
  if (set.empty()) {
    refuse(tr("The %1 has no ranges to step through").arg(what));
    return false;
  }
  listing::ListingModel& model = v->model();
  const program::Address at = v->cursor_address();
  const program::Address unit_last = model.unit_end(model.containing(at).value_or(at));
  const bool ends = store_.get(keys::range_ends) == "start_and_end";
  std::optional<program::Address> to = set.step(at, unit_last, forward, ends);
  if (!to && store_.get(keys::range_wrap)) {
    // Round to the first range (or the last), as stepping from outside the set would reach it.
    const program::AddressSet::Range last_range = *set.range_from(set.last());
    to = forward ? set.first() : ends ? set.last() : last_range.first;
    say(forward ? tr("Wrapped round to the first range of the %1").arg(what) : tr("Wrapped round to the last range of the %1").arg(what));
  } else if (!to) {
    refuse(tr("No further range of the %1 that way").arg(what));
    return false;
  }
  v->go_to(*to);
  if (v->cursor_address() == at) {
    // An address outside what the listing shows (a gap between blocks, another space).
    refuse(tr("The %1's range at %2 isn't in the listing").arg(what, QString::fromStdString(program::ghidra_address_string(*to))));
    return false;
  }
  return true;
}

bool MainWindow::follow_external(ListingView* view, program::Address external, std::optional<std::string> asked) {
  if (view == nullptr) return false;
  listing::ListingModel& model = view->model();
  const std::vector<listing::ListingModel::Linkage> linkage = model.external_linkage(external);
  const std::optional<listing::ListingModel::ExternalTarget> target = model.external_target(external);
  const QString name = target ? QString::fromStdString(target->name) : QString::fromStdString(program::ghidra_address_string(external));
  const std::string mode = asked.value_or(store_.get(keys::navigation_external));
  const auto to_library = [&]() -> bool {
    if (!target || !target->program) {
      refuse(target ? tr("%1 isn't linked to a program of the project: Load Libraries links it").arg(QString::fromStdString(target->library))
                                      : tr("%1 has no library").arg(name));
      return false;
    }
    return open_external_target(QString::fromStdString(*target->program), target->address, target->name);
  };
  const auto to_linkage = [&](const listing::ListingModel::Linkage& l) {
    view->go_to(l.address);
    return true;
  };
  if (mode == "library") {
    if (to_library()) return true;
    if (!linkage.empty()) return to_linkage(linkage.front());
    return false;
  }
  if (mode == "linkage") {
    // NavigationUtils' way: the linkage, and from it (its only one) into the library.
    if (linkage.empty()) return to_library();
    if (linkage.size() == 1) {
      const program::Address here = model.containing(view->cursor_address()).value_or(view->cursor_address());
      if (here == linkage.front().address && target && target->program) return to_library();
      return to_linkage(linkage.front());
    }
  }
  // Ask (the default), or several linkages to choose from: a pick of them, and of the library.
  QStringList choices;
  std::vector<PickRow> rows;
  for (const listing::ListingModel::Linkage& l : linkage) {
    QString what = l.kind == "thunk" ? tr("Thunk") : tr("Pointer");
    if (l.kind == "thunk") {
      if (const program::Function* f = model.function_at(l.address)) what += QStringLiteral(" ") + QString::fromStdString(model.symbols().shown_name(*f->symbol));
    }
    const QString address = QString::fromStdString(program::ghidra_address_string(l.address));
    choices << tr("%1 at %2").arg(what, address);
    rows.push_back(pick_row(what, address));
  }
  const bool library = mode != "linkage" && target && target->program;
  if (library) {
    const QString library_path = QString::fromStdString(*target->program);
    choices << tr("%1 in %2").arg(name, library_path);
    rows.push_back(pick_row(tr("%1 in %2").arg(name, library_path.section(QLatin1Char('/'), -1)), tr("opens in a tab")));
  }
  if (choices.isEmpty()) return to_library();
  int chosen = -1;
  if (external_chooser_) {
    chosen = external_chooser_(choices);
  } else {
    // A library not linked to a program yet: choosing it loads the libraries.
    const bool unlinked = mode != "linkage" && target && !target->program;
    if (unlinked) rows.push_back(pick_row(tr("%1 isn't linked to a program").arg(QString::fromStdString(target->library)), tr("Load Libraries…")));
    Pick k;
    k.title = tr("Follow %1 to which place?").arg(name);
    k.what = tr("place(s)");
    k.rows = std::move(rows);
    const std::optional<int> taken = pick(this, k);
    if (taken && unlinked && *taken == static_cast<int>(choices.size())) {
      load_libraries();
      return false;
    }
    if (taken) chosen = *taken;
  }
  if (chosen < 0 || chosen >= choices.size()) return false;
  if (static_cast<std::size_t>(chosen) < linkage.size()) return to_linkage(linkage[static_cast<std::size_t>(chosen)]);
  return to_library();
}

bool MainWindow::open_external_target(const QString& program, const std::optional<std::string>& address, const std::string& name) {
  // In a tab of its own, then where the external is: its address there, else its name.
  if (!has_program(program)) {
    pending_external_ = PendingExternal{program, address, name};
    open_program(program);
    return true;
  }
  open_program(program);  // brings its tab to the front
  ListingView* view = current_view();
  const std::shared_ptr<ProgramDocument> doc = current_document();
  if (view == nullptr || doc == nullptr || doc->path() != program) return false;
  listing::ListingModel& model = view->model();
  std::optional<program::Address> at;
  if (address) at = model.find(*address);
  if (!at || !model.containing(*at)) at = model.find(name);
  if (!at) {
    refuse(tr("%1 isn't in %2").arg(QString::fromStdString(name), program));
    return false;
  }
  view->go_to(*at);
  return true;
}

bool MainWindow::follow_annotation(const QString& target) {
  if (target.startsWith(QLatin1String("url:"))) {
    const QString url = target.mid(4);
    if (url.startsWith(QLatin1String("ghidra:"))) {
      refuse(tr("Ghidra URLs aren't followed yet: %1").arg(url));
      return false;
    }
    if (store_.get(keys::annotations_confirm_urls)) {
      bool open = false;
      if (url_asker_) {
        open = url_asker_(url);
      } else {
        const QUrl parsed(url);
        Ask a;
        a.title = tr("Open %1 in the browser?").arg(parsed.host().isEmpty() ? url : parsed.host());
        a.body = url.toHtmlEscaped();
        a.accept = tr("Open link");
        a.tick = tr("Don't ask about links");
        a.tick_setting = key_text(keys::annotations_confirm_urls.name);
        const Answered answered = ask(this, a);
        open = answered.accepted();
        // The tick stops the question for links opened, as the setting does.
        if (open && answered.ticked) keep_setting(store_, keys::annotations_confirm_urls.name, false);
      }
      if (!open) return false;
    }
    if (url_opener_) return url_opener_(url);
    return QDesktopServices::openUrl(QUrl(url));
  }
  if (!target.startsWith(QLatin1String("program:"))) return false;
  // ProgramAnnotatedStringHandler: the project's path (either slash, the first one added), then
  // the symbol after '@'.
  QString path = target.mid(8);
  QString symbol;
  if (const qsizetype at = path.indexOf(QLatin1Char('@')); at >= 0) {
    symbol = path.mid(at + 1);
    path = path.left(at);
  }
  path.replace(QLatin1Char('\\'), QLatin1Char('/'));
  if (!path.startsWith(QLatin1Char('/'))) path.prepend(QLatin1Char('/'));
  bool found = false;
  if (session_->project() != nullptr) {
    const auto [folder, name] = project::split_path(path.toStdString());
    if (auto files = session_->project()->files(folder)) {
      found = std::ranges::any_of(*files, [&, n = name](const project::FileEntry& f) { return f.name == n; });
    }
  }
  if (!found) {
    refuse(tr("There's no program %1 in the project (names are case-sensitive)").arg(path));
    return false;
  }
  if (symbol.isEmpty()) {
    open_program(path);
    return true;
  }
  return open_external_target(path, std::nullopt, symbol.toStdString());
}

bool MainWindow::run_ghidra_script(const fallback::GhidraScript& script) { return edit_commands_ != nullptr && edit_commands_->run_ghidra_script(script); }

namespace {

/// Says over `window` that `document` is being opened, if that takes more than a moment: a toast
/// that goes once it's open, or couldn't be.
void say_opening(QWidget* window, ProgramDocument* document) {
  auto* moment = new QTimer(document);
  moment->setSingleShot(true);
  QObject::connect(document, &ProgramDocument::ready, moment, &QTimer::stop);
  QObject::connect(document, &ProgramDocument::failed, moment, &QTimer::stop);
  QObject::connect(moment, &QTimer::timeout, window, [window, document] {
    Toast* toast = Toast::pop(window, QObject::tr("Opening %1…").arg(document->name()), Tone::Neutral);
    toast->set_duration(0);
    QObject::connect(document, &ProgramDocument::ready, toast->close_button(), &QToolButton::click);
    QObject::connect(document, &ProgramDocument::failed, toast->close_button(), &QToolButton::click);
  });
  moment->start(500);
}

}  // namespace

void MainWindow::diff_against_backup(const std::shared_ptr<ProgramDocument>& document, int version) {
  if (document == nullptr) return;
  ProgramDocument::Snapshot snapshot;
  snapshot.kind = ProgramDocument::Snapshot::Kind::Backup;
  snapshot.number = version;
  std::shared_ptr<ProgramDocument> before(ProgramDocument::open_snapshot(store_, session_->project(), document->path().toStdString(), snapshot));
  const auto show = [this, document, before] { (void)open_diff(document, before, diff::DiffAlign{}, {}); };
  if (before->loaded()) return show();
  say_opening(this, before.get());
  connect(before.get(), &ProgramDocument::ready, this, show, Qt::SingleShotConnection);
  connect(before.get(), &ProgramDocument::failed, this, [this, before](const QString& why) { notify_failure(this, tr("Couldn't open %1").arg(before->name()), plain_cause(why), why); },
          Qt::SingleShotConnection);
}

void MainWindow::reveal_ai_answer(int id) {
  if (ai_commands_ != nullptr) ai_commands_->reveal_answer(id);
}

void MainWindow::open_field_settings() {
  ListingView* view = current_view();
  std::shared_ptr<ProgramDocument> doc = current_document();
  if (view == nullptr || doc == nullptr || !settings_handler_) return;
  const QString prefix = QString::fromUtf8(listing_field_settings(view->cursor_field_name().toStdString()));
  SettingsWindow* editor = settings_handler_();
  if (editor == nullptr) return;
  workspace_->add_program_place(*editor, doc->path());
  editor->show_advanced(true);
  editor->show_key(prefix);
}

void MainWindow::show_setting(const QString& key) {
  if (!settings_handler_) return;
  if (SettingsWindow* editor = settings_handler_()) editor->show_key(key);
}

BriefTab* MainWindow::open_brief(const QString& program) {
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* brief = qobject_cast<BriefTab*>(tab); brief != nullptr && brief->program() == program) {
      editor_->open_tab(brief);
      brief->refresh();
      return brief;
    }
  }
  auto* brief = new BriefTab(*this, program);
  attach(brief);
  hold_ai_tab(brief, "tab:brief");
  editor_->add_tab(brief);
  return brief;
}

void MainWindow::hold_ai_tab(EditorTab* tab, std::string id) {
  const QPointer<EditorTab> held(tab);
  hold_ai_surface(workspace_->ai().surfaces(), tab,
                  {std::move(id), AiSurfaceKind::Panel,
                   [this, held](bool on) {
                     // Off: it goes (on the next pass: the switch may be inside its own signal).
                     if (on || held == nullptr) return;
                     QMetaObject::invokeMethod(this, [this, held] {
                       if (held != nullptr) close_tab_unasked(held);
                     }, Qt::QueuedConnection);
                   },
                   [held] { return held != nullptr && shows(held); }});
}

NotesTab* MainWindow::open_notes(const QString& program) {
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* notes = qobject_cast<NotesTab*>(tab); notes != nullptr && notes->program() == program) {
      editor_->open_tab(notes);
      return notes;
    }
  }
  auto* notes = new NotesTab(*this, program);
  attach(notes);
  hold_ai_tab(notes, "tab:notes");
  editor_->add_tab(notes);
  return notes;
}

ReviewTab* MainWindow::open_review_tab() {
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* review = qobject_cast<ReviewTab*>(tab)) {
      editor_->open_tab(review);
      return review;
    }
  }
  auto* review = new ReviewTab(*this);
  attach(review);
  hold_ai_tab(review, "tab:review");
  editor_->add_tab(review);
  return review;
}

void MainWindow::open_ai_batch(const QString& action, std::vector<std::string> functions) {
  auto* dialog = new AiBatchDialog(workspace_->ai().work(), *this, this);
  dialog->setAttribute(Qt::WA_DeleteOnClose);
  if (!action.isEmpty()) dialog->set_action(action);
  if (!functions.empty()) dialog->set_functions(std::move(functions));
  // Where it's followed: its card in Runs.
  connect(dialog, &QDialog::accepted, this, [this] { ai_commands_->reveal(Assistant::Section::Runs); });
  dialog->open();
}

void MainWindow::show_settings_page(const QString& page) {
  if (!settings_handler_) return;
  if (SettingsWindow* editor = settings_handler_()) editor->show_page(page);
}

void MainWindow::show_settings_changes(const QString& view) {
  if (!settings_handler_) return;
  if (SettingsWindow* editor = settings_handler_()) editor->show_changes(view);
}

void MainWindow::closeEvent(QCloseEvent* event) {
  // This window's archive goes with it: asked about first, so a save asked next isn't held.
  if (!workspace_->quitting() && !let_archive_go(tr("Closing the window"), tr("Stop and close"), this)) {
    event->ignore();
    return;
  }
  if (!workspace_->quitting() && !workspace_->confirm_close_tabs(this, editor_->all_tabs())) {
    event->ignore();
    return;
  }
  // The last window takes the archives with it.
  if (!workspace_->quitting() && workspace_->windows().size() == 1 && !workspace_->archives().confirm_close(this)) {
    event->ignore();
    return;
  }
  note_place();
  workspace_->window_closing(*this);  // the last one releases the project's lock
  QMainWindow::closeEvent(event);
}

MainWindow::~MainWindow() {
  // The focus moves as the window's widgets go, by when this is no longer a MainWindow: what
  // follows the focus (Go to Last Active) stops first.
  disconnect(qApp, &QApplication::focusChanged, this, nullptr);
  stop_source_search(tr("Stopped: its window closed"));
  // An archive this window started stops with it, and lets go of the project's files.
  if (archive_job_ != nullptr) archive_job_->stop_and_wait();
  if (first_) {
    const std::vector<MainWindow*> windows = workspace_->windows();
    for (MainWindow* w : windows) {
      if (w != this) delete w;
    }
  }
  workspace_->remove_window(this);
  // The program panels go first: the docks they fill go with the dock manager, before the
  // listing views whose destruction they follow.
  delete panels_;
  panels_ = nullptr;
}

void MainWindow::register_commands() {
  const QString app = tr("Application"), view = tr("View");
  commands_->add(QStringLiteral("app.command_palette"), tr("Show Command Palette"), app, [this] { go_to_->open(QStringLiteral(">")); }, "command");
  commands_->add(QStringLiteral("app.go_to"), tr("Go to Anything"), app, [this] {
    // On a type's name, Go To shows it in the Data Types panel: where the keyboard is, or
    // with nothing focused, the front listing.
    if (QApplication::focusWidget() == nullptr) {
      if (ListingView* listing = current_view(); listing != nullptr && listing->type_at_cursor()) return void(listing->show_type_at_cursor());
    }
    for (QWidget* w = QApplication::focusWidget(); w != nullptr; w = w->parentWidget()) {
      if (auto* listing = qobject_cast<ListingView*>(w); listing != nullptr && listing->type_at_cursor()) return void(listing->show_type_at_cursor());
      if (auto* decompiler = qobject_cast<DecompilerView*>(w); decompiler != nullptr && decompiler->cursor_token() != nullptr) {
        const decomp::CToken& t = *decompiler->cursor_token();
        if ((t.kind == decomp::CToken::Kind::Type || t.kind == decomp::CToken::Kind::Field) && !decompiler->cursor_target()) return void(decompiler->follow_cursor());
      }
    }
    go_to_->open();
  }, "search");
  commands_->add(QStringLiteral("app.settings"), tr("Settings"), app, [this] {
    if (settings_handler_) settings_handler_();
  }, "settings");
  commands_->add(QStringLiteral("app.keymap"), tr("Keymap"), app, [this] { show_settings_page(QStringLiteral("keys.keymap")); }, "command");
  commands_->add(QStringLiteral("app.customize"), tr("Toolbars and Menus"), app, [this] { show_settings_page(QStringLiteral("keys.toolbars")); });
  commands_->add(QStringLiteral("app.quit"), tr("Quit"), app, [this] {
    if (let_archive_go(tr("Quitting"), tr("Stop and quit"))) workspace_->quit();
  });
  // The Help menu.
  const QString help = tr("Help");
  commands_->add(QStringLiteral("help.about"), tr("About Geryon"), help, [this] {
    auto* about = new AboutDialog(store_, workspace_->scripts().python_version(), about_extra_, this, commands_);
    about->setAttribute(Qt::WA_DeleteOnClose);
    about->show();
  }, "info");
  commands_->add(QStringLiteral("help.welcome"), tr("Welcome"), help, [this] {
    if (editor_->welcome() == nullptr) {
      welcome_asked_ = true;  // beside what's open, until it's closed
      editor_->set_welcome(welcome_, tr("Welcome"), true);
    }
    TabGroup* group = editor_->group_of(welcome_);
    if (group == nullptr) return;
    if (group->currentWidget() == welcome_) say(tr("Welcome is in front"));
    group->setCurrentWidget(welcome_);
  }, "house");
  commands_->add(QStringLiteral("help.log"), tr("Log"), help, [this] {
    auto* log = new LogDialog(store_, this, [this](const QString& key) { show_setting(key); });
    log->setAttribute(Qt::WA_DeleteOnClose);
    log->show();
  }, "scroll-text");
  commands_->add(QStringLiteral("help.processors"), tr("Installed Processors"), help, [this] {
    TableDialog* processors = processors_dialog(store_, this);
    processors->setAttribute(Qt::WA_DeleteOnClose);
    processors->show();
  }, "cpu");
  // The overview bar's Show Legend: what it shows, as it draws it.
  commands_->add(QStringLiteral("listing.overview_legend"), tr("Overview Bar Legend"), tr("View"), [this] {
    // A popover beside the bar, at its top: a swatch and a name each.
    ListingView* listing = current_view();
    const ThemeManager* themes = ThemeManager::instance();
    if (listing == nullptr || themes == nullptr) return;
    QWidget* anchor = listing->viewport();
    auto* legend = new Popover(anchor);
    legend->setObjectName(QStringLiteral("OverviewLegend"));
    auto* inside = new QWidget(legend);
    auto* rows = new QVBoxLayout(inside);
    rows->setContentsMargins(space(Space::M), space(Space::M), space(Space::L), space(Space::M));
    rows->setSpacing(space(Space::XS));
    const auto head = [&](const QString& text) {
      auto* heading = new QLabel(text, inside);
      set_text_role(heading, TextRole::Strong);
      rows->addWidget(heading);
    };
    // A stretch of the bar with the thing on it, outlined: some of its colors are near the card's.
    using Key = ListingView::OverviewKey;
    const QSize size(icon_px(IconSize::Row) * 2, icon_px(IconSize::Row));
    const auto swatch = [&](const Key& key) {
      const qreal dpr = devicePixelRatioF();
      QPixmap out(size * dpr);
      out.setDevicePixelRatio(dpr);
      out.fill(Qt::transparent);
      QPainter p(&out);
      p.setRenderHint(QPainter::Antialiasing);
      const QRectF box = QRectF(QPointF(0, 0), size).adjusted(0.5, 0.5, -0.5, -0.5);
      p.setPen(themes->color("ui.border"));
      p.setBrush(key.shape == Key::Shape::Run ? key.color : themes->color("code.background"));
      p.drawRoundedRect(box, 2.5, 2.5);
      if (key.shape == Key::Shape::Mark) p.fillRect(QRectF(1, size.height() / 2 - 1, size.width() - 2, 2), key.color);
      if (key.shape == Key::Shape::Frame) {
        p.setPen(key.color);
        p.drawRoundedRect(box.adjusted(3, 3, -3, -3), 2.5, 2.5);
      }
      return out;
    };
    head(tr("Overview bar"));
    bool marks = false;
    for (const Key& key : listing->overview_legend()) {
      if (key.shape != Key::Shape::Run && !std::exchange(marks, true)) {
        rows->addSpacing(space(Space::S));
        head(tr("Marks"));
      }
      auto* line = new QHBoxLayout;
      line->setSpacing(space(Space::S));
      auto* mark = new QLabel(inside);
      mark->setPixmap(swatch(key));
      line->addWidget(mark);
      line->addWidget(new QLabel(key.name, inside), 1);
      rows->addLayout(line);
    }
    legend->body()->addWidget(inside);
    legend->adjustSize();
    // Its right edge just left of the bar, its top at the bar's.
    const QRect card = legend->card();
    const QPoint top_right = anchor->mapToGlobal(QPoint(anchor->width() - listing->overview_bar_width() - space(Space::XS), space(Space::XS)));
    legend->move(top_right.x() - card.right() - 1, top_right.y() - card.top());
    legend->show();
    motion_in(legend, Motion::Quick);
  }, "info");
  // Ghidra API Help's counterpart: gy's reference, as built with the app.
  commands_->add(QStringLiteral("help.scripting"), tr("Scripting Reference"), help, [this] { (new ScriptingReference(this))->show(); }, "book-open");
  commands_->add(QStringLiteral("help.shortcuts"), tr("Shortcut Cheatsheet"), help, [this] {
    TableDialog* keys = shortcuts_dialog(store_, *commands_, this);
    keys->setAttribute(Qt::WA_DeleteOnClose);
    keys->show();
  }, "keyboard");
  const QString navigation = tr("Navigation");
  const auto current_view = [this] { return this->current_view(); };
  QAction* back = commands_->add(QStringLiteral("nav.back"), tr("Back"), navigation, [current_view] {
    if (ListingView* v = current_view()) v->go_back();
  }, "arrow-left");
  QAction* forward = commands_->add(QStringLiteral("nav.forward"), tr("Forward"), navigation, [current_view] {
    if (ListingView* v = current_view()) v->go_forward();
  }, "arrow-right");
  // NavigationHistoryPlugin's Next and Previous Function in History, and Clear History.
  commands_->add(QStringLiteral("nav.next_function_in_history"), tr("Next Function in History"), navigation, [this, current_view] {
    if (ListingView* v = current_view(); v != nullptr && !v->go_to_function_in_history(true)) refuse(tr("No other function later in the history"));
  });
  commands_->add(QStringLiteral("nav.previous_function_in_history"), tr("Previous Function in History"), navigation, [this, current_view] {
    if (ListingView* v = current_view(); v != nullptr && !v->go_to_function_in_history(false)) refuse(tr("No other function earlier in the history"));
  });
  commands_->add(QStringLiteral("nav.clear_history"), tr("Clear History"), navigation, [this, current_view] {
    ListingView* v = current_view();
    if (v == nullptr) return;
    v->clear_history();
    say(tr("Cleared the places to go back to"));
  });
  // Next/previous navigation (Ghidra's Go To Next/Previous …).
  using Seek = listing::ListingModel::Seek;
  struct SeekCommand {
    const char* id;
    QString title;
    Seek what;
    bool forward;
  };
  const SeekCommand seeks[] = {
      {"nav.next_function", tr("Next Function"), Seek::Function, true},
      {"nav.previous_function", tr("Previous Function"), Seek::Function, false},
      {"nav.next_instruction", tr("Next Instruction"), Seek::Instruction, true},
      {"nav.previous_instruction", tr("Previous Instruction"), Seek::Instruction, false},
      {"nav.next_data", tr("Next Data"), Seek::Data, true},
      {"nav.previous_data", tr("Previous Data"), Seek::Data, false},
      {"nav.next_undefined", tr("Next Undefined"), Seek::Undefined, true},
      {"nav.previous_undefined", tr("Previous Undefined"), Seek::Undefined, false},
      {"nav.next_label", tr("Next Label"), Seek::Label, true},
      {"nav.previous_label", tr("Previous Label"), Seek::Label, false},
      {"nav.next_bookmark", tr("Next Bookmark"), Seek::Bookmark, true},
      {"nav.previous_bookmark", tr("Previous Bookmark"), Seek::Bookmark, false},
      // The other way, each a command of its own.
      {"nav.next_non_instruction", tr("Next Non-Instruction"), Seek::NotInstruction, true},
      {"nav.previous_non_instruction", tr("Previous Non-Instruction"), Seek::NotInstruction, false},
      {"nav.next_non_data", tr("Next Non-Data"), Seek::NotData, true},
      {"nav.previous_non_data", tr("Previous Non-Data"), Seek::NotData, false},
      {"nav.next_defined", tr("Next Defined"), Seek::NotUndefined, true},
      {"nav.previous_defined", tr("Previous Defined"), Seek::NotUndefined, false},
      {"nav.next_unlabeled", tr("Next Unlabeled"), Seek::Unlabeled, true},
      {"nav.previous_unlabeled", tr("Previous Unlabeled"), Seek::Unlabeled, false},
      {"nav.next_outside_function", tr("Next Instruction Outside a Function"), Seek::OutsideFunction, true},
      {"nav.previous_outside_function", tr("Previous Instruction Outside a Function"), Seek::OutsideFunction, false},
  };
  for (const SeekCommand& sc : seeks) {
    commands_->add(QString::fromLatin1(sc.id), sc.title, navigation, [this, current_view, what = sc.what, forward = sc.forward] {
      ListingView* v = current_view();
      if (v == nullptr) return;
      if (auto a = v->model().seek(what, v->cursor_address(), forward)) {
        v->go_to(*a);
      } else {
        refuse(tr("Nothing further that way"));
      }
    });
  }
  // Select All Differences and Select Program Changes: the Diff layers', or the unsaved
  // changes', ranges made the selection.
  const auto select_layers = [this](std::vector<std::string> layers, QString none) {
    ListingView* v = this->current_view();
    ProgramOverlays* overlays = v != nullptr ? v->overlays() : nullptr;
    if (overlays == nullptr) return;
    program::AddressSet all;
    for (const std::string& id : layers) all.add(overlays->step_set(id));
    if (all.empty()) return refuse(none);
    v->set_selection(all);
  };
  commands_->add(QStringLiteral("select.differences"), tr("Select All Differences"), tr("Select"), [select_layers] {
    select_layers({"diff_code", "diff_symbols", "diff_comments", "diff_other"}, tr("No differences: run Program Diff first"));
  });
  commands_->add(QStringLiteral("select.unsaved"), tr("Select Program Changes"), tr("Select"), [select_layers] {
    select_layers({"unsaved"}, tr("Nothing has changed since the program was saved"));
  });
  // Range stepping: the selection, the highlight and every built-in layer, each way.
  commands_->add(QStringLiteral("nav.next_selected_range"), tr("Next Selected Range"), navigation, [this] { (void)step_range("selection", true); });
  commands_->add(QStringLiteral("nav.previous_selected_range"), tr("Previous Selected Range"), navigation, [this] { (void)step_range("selection", false); });
  commands_->add(QStringLiteral("nav.next_highlighted_range"), tr("Next Highlighted Range"), navigation, [this] { (void)step_range("highlight", true); });
  commands_->add(QStringLiteral("nav.previous_highlighted_range"), tr("Previous Highlighted Range"), navigation, [this] { (void)step_range("highlight", false); });
  for (const BuiltinLayer& b : builtin_layers()) {
    if (b.id == "selection" || b.id == "highlight") continue;
    const std::string id(b.id);
    const QString name = QCoreApplication::translate("QObject", b.name.data());
    commands_->add(QStringLiteral("nav.next_range.") + QString::fromStdString(id), tr("Next Range: %1").arg(name), navigation, [this, id] { (void)step_range(id, true); });
    commands_->add(QStringLiteral("nav.previous_range.") + QString::fromStdString(id), tr("Previous Range: %1").arg(name), navigation, [this, id] { (void)step_range(id, false); });
  }
  // Next Matching Byte Values (NextPreviousSameBytesAction): the code unit's bytes again, past it
  // either way, in any initialized memory; and the first byte that differs from the cursor's
  // (Ghidra's inverted form, a command of its own), to skip runs of fill.
  for (const bool ahead : {true, false}) {
    commands_->add(ahead ? QStringLiteral("nav.next_same_bytes") : QStringLiteral("nav.previous_same_bytes"),
                   ahead ? tr("Next Matching Byte Values") : tr("Previous Matching Byte Values"), navigation, [this, current_view, ahead] {
      ListingView* v = current_view();
      if (v == nullptr) return;
      listing::ListingModel& model = v->model();
      const program::Address at = model.containing(v->cursor_address()).value_or(v->cursor_address());
      const program::Address end = model.unit_end(at);
      const std::vector<std::uint8_t> bytes = model.bytes(at, static_cast<int>(end.offset - at.offset + 1));
      if (bytes.empty()) return refuse(tr("There are no bytes at the cursor"));
      search::ByteQuery q;
      for (std::uint8_t b : bytes) q.text += QStringLiteral("%1 ").arg(b, 2, 16, QLatin1Char('0')).toStdString();
      search::Scope scope;
      scope.regions = search::Regions::All;
      std::optional<program::Address> from;
      if (ahead && end.offset != end.space->max_offset()) from = program::Address{end.space, end.offset + 1};
      if (!ahead && at.offset != 0) from = program::Address{at.space, at.offset - 1};
      if (!from) return refuse(tr("Nothing further that way"));
      auto found = search::find_next(model.program(), &model, q, scope, *from, ahead);
      if (!found || !*found) return refuse(found ? tr("Nothing further that way") : refusal_text(tr("look there"), found.error()));
      v->go_to((*found)->address);
    });
    commands_->add(ahead ? QStringLiteral("nav.next_different_byte") : QStringLiteral("nav.previous_different_byte"),
                   ahead ? tr("Next Different Byte") : tr("Previous Different Byte"), navigation, [this, current_view, ahead] {
      ListingView* v = current_view();
      if (v == nullptr) return;
      listing::ListingModel& model = v->model();
      const std::vector<std::uint8_t> here = model.bytes(v->cursor_address(), 1);
      if (here.empty()) return refuse(tr("There are no bytes at the cursor"));
      // The first byte after the cursor's code unit (before it, going back) that isn't the same.
      const program::Address at = model.containing(v->cursor_address()).value_or(v->cursor_address());
      const program::Address start = ahead ? model.unit_end(at) : at;
      const program::AddressSet memory = model.program().all_initialized();
      const std::vector<program::AddressSet::Range> ranges = memory.ranges();
      constexpr std::uint64_t kChunk = 1 << 16;
      const auto scan = [&](program::Address first, program::Address last) -> std::optional<program::Address> {
        // [first, last] of one range, in the direction going.
        std::uint64_t lo = first.offset, hi = last.offset;
        while (lo <= hi) {
          const std::uint64_t n = std::min<std::uint64_t>(kChunk, hi - lo + 1);
          const std::uint64_t base = ahead ? lo : hi - n + 1;
          const std::vector<std::uint8_t> chunk = model.bytes(program::Address{first.space, base}, static_cast<int>(n));
          for (std::uint64_t k = 0; k < chunk.size(); ++k) {
            const std::uint64_t i = ahead ? k : chunk.size() - 1 - k;
            if (chunk[i] != here.front()) return program::Address{first.space, base + i};
          }
          if (chunk.size() < n) return std::nullopt;
          if (ahead) {
            lo += n;
          } else {
            if (base == 0) break;
            hi = base - 1;
          }
        }
        return std::nullopt;
      };
      std::optional<program::Address> found;
      if (ahead) {
        for (const auto& r : ranges) {
          if (r.last <= start) continue;
          const program::Address first = r.first > start ? r.first : program::Address{start.space, start.offset + 1};
          if ((found = scan(first, r.last))) break;
        }
      } else {
        for (auto it = ranges.rbegin(); it != ranges.rend(); ++it) {
          if (it->first >= start) continue;
          const program::Address last = it->last < start ? it->last : program::Address{start.space, start.offset - 1};
          if ((found = scan(it->first, last))) break;
        }
      }
      if (!found) return refuse(tr("Nothing further that way"));
      v->go_to(*found);
    });
  }
  // Find in the view in front, with its own find bar.
  const QString search = tr("Search");
  const auto find_bar = [this]() -> FindBar* {
    EditorTab* page = editor_->current_page();
    FindBar* bar = page != nullptr ? page->find_bar() : nullptr;
    return bar != nullptr && bar->parentWidget()->isVisibleTo(page) ? bar : nullptr;
  };
  // What's looked for seeds from the listing's cursor the first time; later, it's what was
  // looked for last.
  QAction* find = commands_->add(QStringLiteral("edit.find"), tr("Find"), search, [this, find_bar] {
    FindBar* bar = find_bar();
    if (bar == nullptr) return;
    program_panels().search()->set_used_last(false);
    QString seed;
    if (const auto* hex = qobject_cast<HexTab*>(editor_->current_page())) {
      seed = hex->view()->selected_bytes();
    } else if (const auto* listing = qobject_cast<ProgramTab*>(editor_->current_page())) {
      seed = listing->view()->cursor_text();
    }
    bar->open(bar->field()->text().isEmpty() ? seed : QString());
  }, "search");
  // F3 and Shift+F3 step through the Search panel's front tab when it was used last, the find
  // bar's matches otherwise.
  const auto find_on = [this, find_bar](bool forward) {
    if (SearchPanel* panel = program_panels().search(); panel->used_last() && panel->step(forward)) return;
    FindBar* bar = find_bar();
    if (bar == nullptr) return refuse(tr("Nothing in front to find in"));
    // Nothing looked for yet: what to look for is asked, as Find does.
    if (bar->field()->text().isEmpty()) return commands_->action(QStringLiteral("edit.find"))->trigger();
    bar->next(forward);
  };
  commands_->add(QStringLiteral("edit.find_next"), tr("Find Next"), search, [find_on] { find_on(true); });
  commands_->add(QStringLiteral("edit.find_previous"), tr("Find Previous"), search, [find_on] { find_on(false); });
  // Selections. What they start from is the selection, else the cursor (as Select by
  // Flow), or for the kinds of code unit, the selection, else all memory.
  using Filter = listing::ListingModel::FlowFilter;
  using Kind = listing::ListingModel::UnitKind;
  const auto start = [](ListingView& v) {
    program::AddressSet s = v.selection();
    if (s.empty() && v.cursor_address().valid()) s.add(v.cursor_address());
    return s;
  };
  const auto within = [](ListingView& v) {
    program::AddressSet s = v.selection();
    return s.empty() ? v.model().memory() : s;
  };
  const auto limited = [this] {
    Filter f;
    f.computed_call = store_.get(keys::flow_computed_call);
    f.conditional_call = store_.get(keys::flow_conditional_call);
    f.unconditional_call = store_.get(keys::flow_unconditional_call);
    f.computed_jump = store_.get(keys::flow_computed_jump);
    f.conditional_jump = store_.get(keys::flow_conditional_jump);
    f.unconditional_jump = store_.get(keys::flow_unconditional_jump);
    f.pointers = store_.get(keys::flow_pointers);
    return f;
  };
  const auto select = [this, current_view](const char* id, const QString& title, std::function<program::AddressSet(ListingView&)> make) {
    const bool clears = id == std::string_view("select.clear");
    commands_->add(QString::fromLatin1(id), title, tr("Select"), [this, current_view, clears, make = std::move(make)] {
      ListingView* v = current_view();
      if (v == nullptr) return;
      QApplication::setOverrideCursor(Qt::WaitCursor);
      program::AddressSet set = make(*v);
      QApplication::restoreOverrideCursor();
      if (set.empty() && !clears) refuse(tr("Nothing here to select"));
      v->set_selection(std::move(set));
    });
  };
  select("select.all_flows_from", tr("Select All Flows From"), [start](ListingView& v) { return v.model().flows_from(start(v), Filter{}); });
  select("select.all_flows_to", tr("Select All Flows To"), [start](ListingView& v) { return v.model().flows_to(start(v), Filter{}); });
  select("select.limited_flows_from", tr("Select Limited Flows From"), [start, limited](ListingView& v) { return v.model().flows_from(start(v), limited()); });
  select("select.limited_flows_to", tr("Select Limited Flows To"), [start, limited](ListingView& v) { return v.model().flows_to(start(v), limited()); });
  select("select.function", tr("Select Function"), [start](ListingView& v) { return v.model().function_bodies(start(v)); });
  // Block models: the subroutine model blocks.subroutine_model names, made for the ask.
  const auto subroutine_model = [this](ListingView& v) {
    const std::string chosen = store_.get(keys::subroutine_model);
    const std::string_view name = chosen == "isolated-entry"     ? analysis::kIsolatedEntryModel
                                  : chosen == "overlapped-code"  ? analysis::kOverlappedCodeModel
                                  : chosen == "partitioned-code" ? analysis::kPartitionedCodeModel
                                                                 : analysis::kMultipleEntryModel;
    return analysis::make_block_model(v.model(), name);
  };
  select("select.subroutine", tr("Select Subroutine"), [start, subroutine_model](ListingView& v) {
    const std::unique_ptr<analysis::BlockModel> model = subroutine_model(v);
    return analysis::select_subroutines(*model, start(v));
  });
  // Ghidra's: with no selection, the dead subroutines of all of memory.
  select("select.dead_subroutines", tr("Select Dead Subroutines"), [within, subroutine_model](ListingView& v) {
    const std::unique_ptr<analysis::BlockModel> model = subroutine_model(v);
    return analysis::select_dead_subroutines(*model, within(v));
  });
  // Scoped flow from the cursor: what the block there dominates, or post-dominates. Where
  // Ghidra's plugin throws instead, the sensible selection, and the status bar says so.
  const auto scoped = [this](ListingView& v, bool forward) {
    const std::optional<analysis::ScopedFlow> flow = analysis::select_scoped_flow(v.model(), v.cursor_address(), forward);
    if (!flow) {
      refuse(tr("Selecting scoped flow needs the cursor in a function"));
      return v.selection();
    }
    if (flow->ghidra_fails) say(tr("Scoped flow: Ghidra can't select this (%1); selected what the block decides.").arg(QString::fromStdString(*flow->ghidra_fails)));
    return flow->set;
  };
  select("select.scoped_flow_forward", tr("Select Forward Scoped Flow"), [scoped](ListingView& v) { return scoped(v, true); });
  select("select.scoped_flow_reverse", tr("Select Reverse Scoped Flow"), [scoped](ListingView& v) { return scoped(v, false); });
  select("select.forward_refs", tr("Select Forward Refs"), [start](ListingView& v) { return v.model().forward_references(start(v)); });
  select("select.back_refs", tr("Select Back Refs"), [start](ListingView& v) { return v.model().back_references(start(v)); });
  select("select.instructions", tr("Select Instructions"), [within](ListingView& v) { return v.model().units_of(within(v), Kind::Instructions); });
  select("select.data", tr("Select Data"), [within](ListingView& v) { return v.model().units_of(within(v), Kind::Data); });
  select("select.undefined", tr("Select Undefined"), [within](ListingView& v) { return v.model().units_of(within(v), Kind::Undefined); });
  commands_->add(QStringLiteral("select.all"), tr("Select All"), tr("Select"), [this, current_view] {
    if (EditorTab* page = editor_->current_page(); page != nullptr && page->graph_canvas() != nullptr) return page->graph_canvas()->select_all();
    if (ListingView* v = current_view()) v->set_selection(v->model().memory());
  });
  select("select.complement", tr("Select Complement"), [](ListingView& v) {
    program::AddressSet s = v.model().memory();
    s.remove(v.selection());
    return s;
  });
  select("select.clear", tr("Clear Selection"), [](ListingView&) { return program::AddressSet{}; });
  // Restore Selection: back through the selections replaced, and forward again.
  const auto restore = [this, current_view](bool older) {
    ListingView* v = current_view();
    if (v == nullptr) return;
    if (!v->restore_selection(older)) {
      refuse(older ? tr("No earlier selection to restore") : tr("No later selection to go forward to"));
      return;
    }
    const program::AddressSet now = v->selection();
    say(tr("Restored a selection: %n range(s), ", nullptr, static_cast<int>(now.ranges().size())) +
                                 tr("%1 bytes").arg(QLocale().toString(static_cast<qulonglong>(now.count()))));
  };
  commands_->add(QStringLiteral("select.restore"), tr("Restore Selection"), tr("Select"), [restore] { restore(true); });
  commands_->add(QStringLiteral("select.restore_next"), tr("Restore Later Selection"), tr("Select"), [restore] { restore(false); });
  // Address tables of the selection, as tabs of the Search panel: its code units, or its ranges.
  const auto table = [this, current_view](bool ranges) {
    ListingView* v = current_view();
    SearchPanel* search = program_panels().search();
    if (v == nullptr || search == nullptr || v->selection().empty()) return;
    const program::AddressSet set = v->selection();
    const auto most = static_cast<std::size_t>(store_.get(keys::selection_table_rows));
    std::size_t left_out = 0;
    TableRows rows = ranges ? selection_range_rows(v->model(), set, static_cast<std::uint64_t>(store_.get(keys::selection_range_min)), most, left_out)
                            : selection_unit_rows(v->model(), set, most, left_out);
    const QString at = QString::fromStdString(program::ghidra_address_string(set.first()));
    QString status = ranges ? tr("%n range(s) of the selection", nullptr, rows.count) : tr("%n code unit(s) of the selection", nullptr, rows.count);
    if (left_out > 0) status += QStringLiteral("; ") + tr("%1 more left out (selection.table_max_rows)").arg(left_out);
    search->show_rows(std::move(rows), status, ranges ? tr("Ranges from %1").arg(at) : tr("Selection from %1").arg(at), set);
    reveal_panel(docks_, QStringLiteral("search"));
    say(status);
  };
  commands_->add(QStringLiteral("select.table"), tr("Table from Selection"), tr("Select"), [table] { table(false); }, "table");
  commands_->add(QStringLiteral("select.ranges_table"), tr("Ranges from Selection"), tr("Select"), [table] { table(true); });
  // Mark and Select: mark the cursor, then select from the mark to it.
  commands_->add(QStringLiteral("select.mark"), tr("Mark and Select"), tr("Select"), [this, current_view] {
    ListingView* v = current_view();
    if (v == nullptr) return;
    if (!v->mark_and_select()) {
      say(tr("Marked %1: Mark and Select again selects from here to the cursor; Esc drops the mark")
                                   .arg(QString::fromStdString(program::ghidra_address_string(v->mark()))));
    }
  });
  // What the listing's context menu and gestures run.
  // One command an act, in whichever code view is in front.
  const auto in_code = [this](auto c, auto listing) {
    return [this, c, listing] {
      if (DecompilerTab* tab = front_decompiler()) {
        c(*tab->view());
      } else if (ListingView* v = this->current_view()) {
        listing(*v);
      }
    };
  };
  // Where there was nothing to do it to, that's said.
  const auto or_refuse = [this](bool done, const QString& why) {
    if (!done) refuse(why);
  };
  commands_->add(QStringLiteral("code.follow"), tr("Follow"), navigation, in_code([or_refuse](DecompilerView& c) { or_refuse(c.follow_cursor(), tr("Put the cursor on a reference")); },
                                                                                                    [or_refuse](ListingView& v) { or_refuse(v.follow_cursor(), tr("Put the cursor on a reference")); }));
  commands_->add(QStringLiteral("listing.follow_through"), tr("Follow Pointer Target"), navigation, [current_view, or_refuse] {
    if (ListingView* v = current_view()) or_refuse(v->follow_cursor_through(), tr("Put the cursor on a reference"));
  });
  commands_->add(QStringLiteral("code.show_type"), tr("Show Data Type in the Data Types Panel"), navigation,
                 in_code([or_refuse](DecompilerView& c) { or_refuse(c.request_type_at_cursor(false), tr("Put the cursor on a type's name")); },
                         [or_refuse](ListingView& v) { or_refuse(v.show_type_at_cursor(), tr("Put the cursor on a type's name")); }));
  // The type whose name the cursor is on, in its editor (a double-click on the name does it too).
  commands_->add(QStringLiteral("edit.edit_type"), tr("Edit Data Type…"), tr("Edit"), [this, current_view] {
    if (auto* decompiler = qobject_cast<DecompilerTab*>(editor_->current_page())) {
      if (!decompiler->view()->request_type_at_cursor(true)) refuse(tr("Put the cursor on a type's name"));
      return;
    }
    ListingView* v = current_view();
    const std::optional<std::int64_t> type = v != nullptr ? v->type_at_cursor() : std::nullopt;
    const std::shared_ptr<ProgramDocument> doc = current_document();
    if (!type || doc == nullptr) return refuse(tr("Put the cursor on a type's name"));
    open_type_editor(doc.get(), nullptr, *type);
  }, "square-pen");
  commands_->add(QStringLiteral("code.copy"), tr("Copy"), view,
                 [this, code = in_code([](DecompilerView& c) { c.copy_selection(); }, [](ListingView& v) { v.copy_selection(); })] {
                   if (const auto* hex = qobject_cast<HexTab*>(editor_->current_page())) hex->view()->copy();
                   else code();
                 });
  const auto copy_address = [this](const program::Address& a) {
    const QString text = QString::fromStdString(program::ghidra_address_string(a));
    if (QClipboard* clip = QGuiApplication::clipboard()) clip->setText(text);
    notify(this, tr("Copied %1").arg(text), Tone::Success);
  };
  commands_->add(QStringLiteral("code.copy_text"), tr("Copy Text"), view, in_code([this](DecompilerView& c) {
    const std::optional<QString> text = c.cursor_string();
    if (!text) return refuse(tr("Put the cursor on a string"));
    if (QClipboard* clip = QGuiApplication::clipboard()) clip->setText(*text);
    notify(this, tr("Copied the string"), Tone::Success);
  }, [this](ListingView&) { refuse(tr("Put the cursor on a string in the decompiler")); }), "quote");
  commands_->add(QStringLiteral("code.copy_address"), tr("Copy Address"), view, in_code([this, copy_address](DecompilerView& c) {
    if (const auto a = c.cursor_address()) return copy_address(*a);
    refuse(tr("Nothing on this line has an address"));
  }, [copy_address](ListingView& v) { if (v.cursor_address().valid()) copy_address(v.cursor_address()); }));
  // Where the reference at the cursor leads, in either code view.
  commands_->add(QStringLiteral("copy.target_address"), tr("Copy Target Address"), view, [this, current_view, copy_address] {
    std::optional<program::Address> to;
    if (auto* decompiler = qobject_cast<DecompilerTab*>(editor_->current_page())) {
      to = decompiler->view()->cursor_target();
    } else if (ListingView* v = current_view()) {
      to = v->cursor_link_target();
    }
    if (!to) return refuse(tr("Put the cursor on a reference"));
    copy_address(*to);
  }, "map-pin");
  // Highlights.
  commands_->add(QStringLiteral("code.pin_highlight"), tr("Pin Highlight"), view, in_code([or_refuse](DecompilerView& c) { or_refuse(c.toggle_pin(), tr("Put the cursor on a word")); },
                                                                                                         [or_refuse](ListingView& v) { or_refuse(v.toggle_pin(), tr("Put the cursor on a word")); }));
  commands_->add(QStringLiteral("code.clear_highlights"), tr("Clear Highlights"), view, in_code([or_refuse](DecompilerView& c) { or_refuse(c.clear_highlights(), tr("Nothing is highlighted")); },
                         [or_refuse](ListingView& v) { or_refuse(v.clear_pins(), tr("Nothing is highlighted")); }));
  // The field's options (Ghidra's Edit Field Options): its settings, for this program.
  commands_->add(QStringLiteral("listing.field_settings"), tr("Field Settings…"), view, [this] { open_field_settings(); });
  // Opening and closing: every function, data recursively, variables by default.
  commands_->add(QStringLiteral("listing.open_all_functions"), tr("Open All Functions"), view, [this, current_view] {
    ListingView* v = current_view();
    if (v == nullptr) return;
    v->set_all_functions_open(true);
    say(tr("Every function is open"));
  });
  commands_->add(QStringLiteral("listing.close_all_functions"), tr("Close All Functions"), view, [this, current_view] {
    ListingView* v = current_view();
    if (v == nullptr) return;
    v->set_all_functions_open(false);
    say(tr("Every function is closed"));
  });
  commands_->add(QStringLiteral("listing.expand_all_data"), tr("Expand All Data"), view, [this, current_view] {
    ListingView* v = current_view();
    if (v != nullptr && !v->set_all_data_open(true)) refuse(tr("No structure or array here to expand"));
  });
  commands_->add(QStringLiteral("listing.collapse_all_data"), tr("Collapse All Data"), view, [this, current_view] {
    ListingView* v = current_view();
    if (v != nullptr && !v->set_all_data_open(false)) refuse(tr("No structure or array here to collapse"));
  });
  QAction* variables_shown = commands_->add(QStringLiteral("listing.toggle_variables_shown"), tr("Show Function Variables by Default"), view, [this] {
    if (store_.set(keys::listing_variables_shown.name, !store_.get(keys::listing_variables_shown), settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  });
  variables_shown->setCheckable(true);
  variables_shown->setProperty(CommandRegistry::kSaysState, true);
  variables_shown->setChecked(store_.get(keys::listing_variables_shown));
  // Raw p-code in the listing.
  commands_->add(QStringLiteral("listing.toggle_pcode_line"), tr("Show P-code Here"), view, [current_view, or_refuse] {
    if (ListingView* v = current_view()) or_refuse(v->toggle_pcode_line(), tr("Put the cursor on an instruction"));
  });
  commands_->add(QStringLiteral("listing.toggle_pcode"), tr("Show P-code Everywhere"), view, [this] {
    if (store_.set(keys::pcode_show.name, !store_.get(keys::pcode_show), settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  });
  // The field header, which also lives in a setting.
  QAction* field_header = commands_->add(QStringLiteral("listing.toggle_field_header"), tr("Edit Listing Fields"), view, [this] {
    if (store_.set(keys::field_header_show.name, !store_.get(keys::field_header_show), settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  }, "columns-3");
  field_header->setCheckable(true);
  field_header->setChecked(store_.get(keys::field_header_show));
  // The layouts as a quick pick, as the field header's layout button opens them.
  commands_->add(QStringLiteral("listing.choose_layout"), tr("Choose Listing Layout…"), view, [this] {
    FieldHeader::choose_layout(this, layouts());
  }, "layout-grid");
  update_navigation_ = [this, back, forward, find, current_view] {
    ListingView* v = current_view();
    back->setEnabled(v != nullptr && v->can_go_back());
    forward->setEnabled(v != nullptr && v->can_go_forward());
    EditorTab* page = editor_ != nullptr ? editor_->current_page() : nullptr;  // none yet as the commands are made
    find->setEnabled(page != nullptr && page->find_bar() != nullptr);
    find->setProperty(CommandRegistry::kWhyOff, page != nullptr ? tr("not in this tab") : QString());
    if (v == nullptr) return;
    back->setProperty(CommandRegistry::kWhyOff, tr("nothing to go back to"));
    forward->setProperty(CommandRegistry::kWhyOff, tr("nothing to go forward to"));
  };
  update_navigation_();
  const QString proj = tr("Project");
  commands_->add(QStringLiteral("project.open"), tr("Open Project…"), proj, [this] { choose_project(); }, "folder-open");
  commands_->add(QStringLiteral("project.new"), tr("New Project…"), proj, [this] { new_project(); }, "folder");
  QAction* import = commands_->add(QStringLiteral("project.import"), tr("Import Files…"), proj, [this] { import_files(); },
                                   "import");
  // FileSystemBrowserPlugin's Open File System: a container's files in a tab of their own.
  commands_->add(QStringLiteral("project.open_container"), tr("Open as Container…"), proj, [this] {
    const QString file = QFileDialog::getOpenFileName(this, tr("Open as Container"), QString(),
                                                      tr("Containers (*.zip *.jar *.apk *.tar *.tgz *.tar.gz *.tar.bz2 *.tar.xz *.tar.zst *.cpio *.7z *.gz *.bz2 *.xz *.zst *.a *.lib);;All files (*)"));
    if (!file.isEmpty()) open_container(file);
  }, "package-search");
  // FileSystemBrowserPlugin's Clear Cached Passwords: the session's passwords for encrypted files forgotten.
  commands_->add(QStringLiteral("project.clear_container_passwords"), tr("Clear Cached Passwords"), proj, [this] {
    loaders::clear_container_passwords();
    say(tr("The passwords given for encrypted files this session are forgotten"));
  });
  // ImporterPlugin's Add to Program: into the program in front.
  QAction* add_to = commands_->add(QStringLiteral("project.add_to_program"), tr("Add to Program…"), proj, [this] { add_to_program(); });
  // ImporterPlugin's Load Libraries: the program in front's libraries.
  QAction* load_libs = commands_->add(QStringLiteral("import.load_libraries"), tr("Load Libraries…"), proj, [this] { load_libraries(); });
  // CParserPlugin's Parse C Source: into the program in front, a new archive file or a project archive.
  commands_->add(QStringLiteral("project.parse_c"), tr("Parse C Source…"), proj, [this] { parse_c_source(); });
  QAction* close = commands_->add(QStringLiteral("project.close"), tr("Close Project"), proj, [this] {
    if (!let_archive_go(tr("Closing the project"), tr("Stop and close"))) return;
    if (workspace_->confirm_close(this, workspace_->open_documents()) && workspace_->archives().confirm_close(this)) {
      note_place();
      session_->close();
    }
  });
  QAction* rename = commands_->add(QStringLiteral("project.rename_project"), tr("Rename Project…"), proj,
                                   [this] { relocate_project(false); });
  QAction* move = commands_->add(QStringLiteral("project.move_project"), tr("Move Project…"), proj,
                                 [this] { relocate_project(true); });
  // ArchivePlugin's Archive Current Project and Restore Project.
  QAction* archive = commands_->add(QStringLiteral("project.archive"), tr("Archive Project…"), proj, [this] { archive_project(); }, "archive");
  commands_->add(QStringLiteral("project.restore"), tr("Restore Project…"), proj, [this] { restore_project(); }, "archive-restore");
  const auto enable = [this, close, rename, move, import, add_to, archive, load_libs] {
    load_libs->setEnabled(session_->writable() && editor_ != nullptr && editor_->current_tab() != nullptr);
    close->setEnabled(session_->is_open());
    archive->setEnabled(session_->is_open() && !session_->is_archive());
    import->setEnabled(session_->writable());
    add_to->setEnabled(session_->writable() && editor_ != nullptr && editor_->current_tab() != nullptr);
    rename->setEnabled(session_->writable());
    move->setEnabled(session_->writable());
  };
  connect(session_, &ProjectSession::opened, this, enable);
  connect(session_, &ProjectSession::closed, this, enable);
  enable();
  // Tabs and windows: each acts on the tab in front.
  const QString tabs = tr("Tabs");
  commands_->add(QStringLiteral("tab.close"), tr("Close Tab"), tabs, [this] {
    if (EditorTab* tab = menu_tab()) close_tab(tab);
  });
  commands_->add(QStringLiteral("tab.close_others"), tr("Close Other Tabs"), tabs, [this] {
    const EditorTab* keep = menu_tab();
    close_tabs([this, keep, group = editor_->group_of(keep)](EditorTab* tab) { return tab != keep && editor_->group_of(tab) == group; });
  });
  commands_->add(QStringLiteral("tab.close_right"), tr("Close Tabs to the Right"), tabs, [this] {
    const EditorTab* from = menu_tab();
    TabGroup* group = editor_->group_of(from);
    if (group == nullptr) return;
    close_tabs([group, at = group->indexOf(const_cast<EditorTab*>(from))](EditorTab* tab) { return group->indexOf(tab) > at; });
  });
  commands_->add(QStringLiteral("tab.copy_path"), tr("Copy Path"), tabs, [this] {
    const EditorTab* tab = menu_tab();
    const auto* program = qobject_cast<const ProgramTab*>(tab);
    if (tab == nullptr) return;
    QApplication::clipboard()->setText(program != nullptr ? program->path() : tab->tip().section(QLatin1Char('\n'), 0, 0));
    notify(this, tr("Copied the path"), Tone::Success);
  }, "copy");
  // Programs: Close All, Save All, Save As and Go to Program.
  commands_->add(QStringLiteral("program.close_all"), tr("Close All Programs"), tr("Program"), [this] { (void)close_all_programs(); }, "x");
  commands_->add(QStringLiteral("project.save_all"), tr("Save All Programs"), tr("Project"), [this] {
    // While the project is being archived, each program's save waits for it.
    int waiting = 0;
    for (const std::shared_ptr<ProgramDocument>& doc : workspace_->open_documents()) waiting += save_after_archive(doc, false) ? 1 : 0;
    if (waiting > 0) {
      notify(this, waiting == 1 ? tr("1 program is saved once %1 is archived").arg(session_->name())
                                : tr("%1 programs are saved once %2 is archived").arg(waiting).arg(session_->name()));
      return;
    }
    if (const QString failed = save_all_programs(); failed.isEmpty()) {
      notify(this, tr("Saved"), Tone::Success);
    } else {
      const auto again = [w = QPointer<MainWindow>(this)] {
        if (w != nullptr) w->commands().action(QStringLiteral("project.save_all"))->trigger();
      };
      // Those that failed are the ones with work unsaved still.
      QStringList names;
      std::shared_ptr<ProgramDocument> only;
      for (const std::shared_ptr<ProgramDocument>& doc : workspace_->open_documents()) {
        if (!doc->unsaved()) continue;
        names << doc->name();
        only = doc;
      }
      Note note = retry_note(this, again);
      if (names.size() == 1 && only == current_document()) {
        note.also = tr("Save As…");
        note.also_act = [w = QPointer<MainWindow>(this)] {
          if (w != nullptr) (void)w->save_program_as();
        };
      }
      notify_failure(this, tr("Couldn't save %1").arg(names.join(QStringLiteral(", "))), plain_cause(failed), failed, std::move(note));
    }
  }, "save-all");
  // Save As says itself what went wrong when it asks.
  commands_->add(QStringLiteral("project.save_as"), tr("Save Program As…"), tr("Project"), [this] { (void)save_program_as(); });
  commands_->add(QStringLiteral("program.go_to"), tr("Go to Program…"), tr("Program"), [this] { (void)go_to_program(); }, "files");
  commands_->add(QStringLiteral("tab.split_right"), tr("Split Right"), tabs, [this] { split_tab(DropZone::Right); }, "columns-2");
  commands_->add(QStringLiteral("tab.split_down"), tr("Split Down"), tabs, [this] { split_tab(DropZone::Bottom); }, "rows-2");
  commands_->add(QStringLiteral("tab.new_window"), tr("Move to New Window"), tabs, [this] {
    if (EditorTab* tab = editor_->current_page()) tear_off(tab, pos() + QPoint(40, 40));
  }, "picture-in-picture-2");
  const auto step_tab = [this](int by) {
    TabGroup* group = editor_->current_group();
    if (group->count() > 1) group->setCurrentIndex((group->currentIndex() + by + group->count()) % group->count());
  };
  commands_->add(QStringLiteral("tab.next"), tr("Next Tab"), tabs, [step_tab] { step_tab(1); });
  commands_->add(QStringLiteral("tab.previous"), tr("Previous Tab"), tabs, [step_tab] { step_tab(-1); });
  QAction* pin = commands_->add(QStringLiteral("tab.pin"), tr("Pin (Stop Following Other Views)"), tabs, [this] {
    if (EditorTab* tab = editor_->current_page()) {
      tab->set_pinned(!tab->pinned());
      editor_->update_tab(tab);
      commands_->action(QStringLiteral("tab.pin"))->setChecked(tab->pinned());
    }
  }, "pin");
  pin->setCheckable(true);
  // The decompiler.
  const QString decompiler = tr("Decompiler");
  commands_->add(QStringLiteral("decompiler.open"), tr("Show Decompiler"), view, [this] {
    open_decompiler();
    if (DecompilerTab* tab = current_decompiler()) tab->view()->setFocus(Qt::ShortcutFocusReason);
  });
  QAction* decompiler_toggle = commands_->add(QStringLiteral("view.panel.decompiler"), tr("Toggle Decompiler"), view, [this] { toggle_decompiler(); }, "view-decompiler");
  decompiler_toggle->setCheckable(true);
  decompiler_toggle->setToolTip(tr("Decompiler"));
  decompiler_toggle->setIcon(icon("view-decompiler", "ui.rail_icon", "ui.rail_icon_active"));
  const auto on_view = [this](auto act) {
    return [this, act] {
      if (DecompilerTab* tab = current_decompiler()) act(*tab->view());
    };
  };
  // Ghidra's Export to C, and the view as HTML or PDF.
  commands_->add(QStringLiteral("decompiler.export"), tr("Export View…"), decompiler, [this] {
    DecompilerTab* tab = current_decompiler();
    if (tab == nullptr || tab->view()->function() == nullptr) return;
    const QString name = tab->function_name().isEmpty() ? QStringLiteral("function") : tab->function_name();
    QString filter;
    QString path = QFileDialog::getSaveFileName(this, tr("Export View"), name + QStringLiteral(".c"), tr("C (*.c);;HTML (*.html);;PDF (*.pdf)"), &filter);
    if (path.isEmpty()) return;
    if (QFileInfo(path).suffix().isEmpty()) path += filter.startsWith(QLatin1String("HTML")) ? QStringLiteral(".html") : filter.startsWith(QLatin1String("PDF")) ? QStringLiteral(".pdf") : QStringLiteral(".c");
    if (const QString problem = tab->view()->export_view(path, name); !problem.isEmpty()) {
      Note elsewhere;
      elsewhere.action = tr("Choose another file");
      elsewhere.act = [w = QPointer<MainWindow>(this)] {
        if (w == nullptr) return;
        if (QAction* a = w->commands().action(QStringLiteral("decompiler.export"))) a->trigger();
      };
      notify_failure(this, tr("Couldn't export %1 to %2").arg(name, QFileInfo(path).fileName()), write_cause(problem, path), problem, std::move(elsewhere));
    } else {
      notify(this, tr("Wrote %1").arg(QFileInfo(path).fileName()), Tone::Success, folder_note(path));
    }
  });
  commands_->add(QStringLiteral("decompiler.function_options"), tr("Options for This Function…"), decompiler, [this] { open_function_options(); });
  commands_->add(QStringLiteral("decompiler.compare"), tr("Compare Decompiler Options…"), decompiler, [this] {
    DecompilerTab* tab = current_decompiler();
    if (tab == nullptr || tab->function() == nullptr || tab->document() == nullptr) return;
    auto* dialog = new DecompilerCompare(*workspace_, tab->document(), *tab->function(), this);
    dialog->show();
  });
  commands_->add(QStringLiteral("decompiler.debug_dump"), tr("Debug Function Decompilation…"), decompiler, [this] {
    DecompilerTab* tab = current_decompiler();
    if (tab == nullptr || tab->function() == nullptr || tab->document() == nullptr) return;
    const QString name = tab->function_name().isEmpty() ? QStringLiteral("function") : tab->function_name();
    const QString path = QFileDialog::getSaveFileName(this, tr("Debug Function Decompilation"), name + QStringLiteral(".xml"), tr("XML (*.xml)"));
    if (path.isEmpty()) return;
    const QPointer<MainWindow> self(this);
    tab->document()->debug_dump(*tab->function(), [self, path, name](Result<std::string> dump) {
      if (self == nullptr) return;
      QFile file(path);
      if (!dump) {
        notify_error(self.data(), tr("Couldn't make the decompiler's debug dump of %1").arg(name), QString::fromStdString(dump.error().message));
      } else if (!file.open(QIODevice::WriteOnly) || file.write(dump->data(), static_cast<qint64>(dump->size())) != static_cast<qint64>(dump->size())) {
        const QString raw = tr("Couldn't write %1: %2").arg(path, file.errorString());
        Note elsewhere;
        elsewhere.action = tr("Choose another file");
        elsewhere.act = [self] {
          if (self == nullptr) return;
          if (QAction* a = self->commands().action(QStringLiteral("decompiler.debug_dump"))) a->trigger();
        };
        notify_failure(self.data(), tr("Couldn't write %1").arg(QFileInfo(path).fileName()), write_cause(raw, path), raw, std::move(elsewhere));
      } else {
        notify(self.data(), tr("Wrote %1").arg(QFileInfo(path).fileName()), Tone::Success, folder_note(path));
      }
    });
  });
  commands_->add(QStringLiteral("decompiler.which_rule"), tr("Which Rule Did This?…"), decompiler, [this] {
    DecompilerTab* tab = current_decompiler();
    if (tab == nullptr || tab->function() == nullptr || tab->document() == nullptr) return refuse(tr("Open a function in the decompiler first"));
    QString piece = tab->view()->selection_or_line();
    if (piece.trimmed().isEmpty()) return refuse(tr("Select the part of the C it's about, or put the cursor on its line, first"));
    auto* dialog = new RuleBisectDialog(*workspace_, tab->document(), *tab->function(), std::move(piece), this);
    dialog->show();
    dialog->start();
  });
  const auto on_token = [this, on_view](bool (*act)(DecompilerView&)) {
    return on_view([this, act](DecompilerView& v) {
      if (!act(v)) refuse(tr("Put the cursor on a variable of the C"));
    });
  };
  commands_->add(QStringLiteral("decompiler.slice_forward"), tr("Highlight Forward Slice"), decompiler, on_token([](DecompilerView& v) { return v.slice(true); }));
  commands_->add(QStringLiteral("decompiler.slice_backward"), tr("Highlight Backward Slice"), decompiler, on_token([](DecompilerView& v) { return v.slice(false); }));
  // The decompiler's Ghidra actions, with keys of their own in it (its scope, which attach() gives
  // each decompiler tab): Ctrl+. and Ctrl+, step through a highlight there.
  decompiler_scope_ = new QWidget(this);
  decompiler_scope_->hide();
  decompiler_scope_->setProperty("command_place", tr("Decompiler"));
  commands_->add(QStringLiteral("decompiler.def_use"), tr("Highlight Defined Use"), decompiler, on_token([](DecompilerView& v) { return v.def_use(); }), {}, decompiler_scope_);
  commands_->add(QStringLiteral("decompiler.next_highlight"), tr("Next Highlighted Token"), decompiler, on_view([this](DecompilerView& v) { if (!v.step_highlight(true)) refuse(tr("Nothing is highlighted")); }), {},
                 decompiler_scope_);
  commands_->add(QStringLiteral("decompiler.previous_highlight"), tr("Previous Highlighted Token"), decompiler, on_view([this](DecompilerView& v) { if (!v.step_highlight(false)) refuse(tr("Nothing is highlighted")); }),
                 {}, decompiler_scope_);
  commands_->add(QStringLiteral("decompiler.next_brace"), tr("Go to Next Brace"), decompiler, on_view([this](DecompilerView& v) { if (!v.go_to_brace(true)) refuse(tr("No brace closes after the cursor")); }), {},
                 decompiler_scope_);
  commands_->add(QStringLiteral("decompiler.previous_brace"), tr("Go to Previous Brace"), decompiler, on_view([this](DecompilerView& v) { if (!v.go_to_brace(false)) refuse(tr("No brace opens before the cursor")); }), {},
                 decompiler_scope_);
  commands_->add(QStringLiteral("decompiler.refresh"), tr("Refresh"), decompiler, [this] {
    if (DecompilerTab* tab = current_decompiler()) tab->refresh();
  }, "refresh-cw", decompiler_scope_);
  QAction* follow_out = commands_->add(QStringLiteral("decompiler.toggle_follow_out"), tr("Decompiler Moves the Listing"), decompiler, [this] {
    if (store_.set(keys::decompiler_follow_out.name, !store_.get(keys::decompiler_follow_out), settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  });
  follow_out->setCheckable(true);
  follow_out->setProperty(CommandRegistry::kSaysState, true);
  follow_out->setChecked(store_.get(keys::decompiler_follow_out));
  QAction* provenance = commands_->add(QStringLiteral("view.show_provenance"), tr("Show Guesses and AI Work"), view, [this] {
    (void)store_.set(keys::indicators_show.name, !store_.get(keys::indicators_show), settings::Scope::User);
  });
  provenance->setCheckable(true);
  provenance->setProperty(CommandRegistry::kSaysState, true);
  provenance->setChecked(store_.get(keys::indicators_show));
  connect(&workspace_->indicators(), &Indicators::changed, provenance, [this, provenance] {
    provenance->setChecked(workspace_->indicators().shown());
    update_marked_status();
  });
  // The Hex tab beside the listing, and its Edit toggle.
  commands_->add(QStringLiteral("view.hex"), tr("Hex View"), view, [this] { open_hex(); }, "view-bytes");
  // Ghidra's Shift Bytes Left and Right (its Alignment Offset), each Hex tab's own.
  hex_scope_ = new QWidget(this);
  hex_scope_->hide();
  hex_scope_->setProperty("command_place", tr("Hex view"));
  commands_->add(QStringLiteral("hex.shift_left"), tr("Shift Bytes Left"), view, [this] {
    if (HexTab* hex = current_hex()) hex->view()->shift_by(1);
  }, {}, hex_scope_);
  commands_->add(QStringLiteral("hex.shift_right"), tr("Shift Bytes Right"), view, [this] {
    if (HexTab* hex = current_hex()) hex->view()->shift_by(-1);
  }, {}, hex_scope_);
  commands_->add(QStringLiteral("hex.file_mode"), tr("Hex View of the File"), view, [this] {
    HexTab* hex = qobject_cast<HexTab*>(editor_->current_page());
    if (hex == nullptr) hex = current_hex();
    if (hex == nullptr) return refuse(tr("Open a Hex View first"));
    hex->set_file_mode(!hex->file_mode());
  }, "file");
  commands_->add(QStringLiteral("hex.edit"), tr("Toggle Hex Editing"), view, [this] {
    HexTab* hex = qobject_cast<HexTab*>(editor_->current_page());
    if (hex == nullptr) hex = current_hex();
    if (hex == nullptr) return refuse(tr("Open a Hex View to edit bytes in"));
    hex->set_editing(!hex->editing());
    say(hex->editing() ? tr("Hex editing on: typed bytes are patched as one step") : tr("Hex editing off"));
  }, "pencil");
  commands_->add(QStringLiteral("view.zoom_in"), tr("Zoom In (Code Views)"), view, [] { CodeZoom::instance().zoom_in(); }, "zoom-in");
  commands_->add(QStringLiteral("view.zoom_out"), tr("Zoom Out (Code Views)"), view, [] { CodeZoom::instance().zoom_out(); }, "zoom-out");
  commands_->add(QStringLiteral("view.zoom_reset"), tr("Reset Zoom (Code Views)"), view, [this] {
    if (CodeZoom::instance().points() == 0) return refuse(tr("The code isn't zoomed"));
    CodeZoom::instance().reset();
  }, "scan");
  // Go To Last Active Component: the panel or tab the focus was in before this one.
  commands_->add(QStringLiteral("view.focus_last"), tr("Go to Last Active Panel or Tab"), view, [this] {
    const QWidget* const now = QApplication::focusWidget();
    if (now != nullptr && focus_places_[1].focused == now) return refuse(tr("There's no other panel or tab to go back to"));
    (void)focus_last();
  });
  connect(qApp, &QApplication::focusChanged, this, [this](QWidget* was, QWidget* now) {
    // The panel the keys were in closed, and they went to whatever comes next in the window: back
    // to where they were before it, unless something has taken them by then.
    if (auto* shut = qobject_cast<ads::CDockWidget*>(focus_places_[0].place.data()); shut != nullptr && shut->isClosed() && ui::within(shut, was)) {
      QTimer::singleShot(0, this, [this, given = QPointer<QWidget>(now)] {
        if (QApplication::focusWidget() != given) return;
        // Not to a panel closed since, nor to a tab another one was opened in front of: the tab
        // in front has them then, and stays there.
        QWidget* before = focus_places_[1].place;
        const auto* dock = qobject_cast<ads::CDockWidget*>(before);
        if (before != nullptr && (dock != nullptr ? !dock->isClosed() : before->isVisible())) {
          (void)focus_last();
        } else if (EditorTab* page = editor_ != nullptr ? editor_->current_page() : nullptr) {
          page->focus_view();
        }
      });
      return;
    }
    note_focus(now);
    // In a panel's bar riding in its area's title bar, the panel has the keys: the docks look
    // for it up from the focus, which doesn't pass it.
    for (QWidget* w = now; w != nullptr && docks_ != nullptr; w = w->parentWidget()) {
      auto* header = dynamic_cast<PanelHeader*>(w);
      if (header == nullptr) continue;
      if (!header->home()) {
        if (auto* dock = ads::internal::findParent<ads::CDockWidget*>(header->panel())) docks_->setDockWidgetFocused(dock);
      }
      break;
    }
  });
  // Floating panels back in the window, and the window's panels as a new window has them.
  commands_->add(QStringLiteral("view.dock_all"), tr("Dock All Floating Panels"), view, [this] { dock_all_panels(); }, kDockIcon);
  commands_->add(QStringLiteral("view.reset_layout"), tr("Reset Layout"), view, [this] { reset_layout(); }, "layout-dashboard");
}

void MainWindow::new_project() {
  if (!let_archive_go(tr("Making a new project"), tr("Stop archiving"))) return;
  const std::filesystem::path start = session_->is_open() ? session_->path().parent_path() : paths::home();
  NewProjectDialog dialog(start, this);
  // Made from the dialog, which stays open with what was typed and says why when it can't be.
  dialog.set_create([this](const std::filesystem::path& location, const std::string& name) { return session_->create(location, name); });
  if (dialog.exec() != QDialog::Accepted || !session_->is_open()) return;
  if (recent_.remember) {
    if (auto loc = project::Locator::from_path(session_->path())) recent_.remember(*loc);
  }
  note_project_opened();
  welcome_->refresh();
}

namespace {

/// What an import came to, whichever way its files went in.
struct ImportOutcome {
  std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> summaries;
  std::vector<std::string> log;
  std::vector<std::string> primaries;  ///< the programs imported, a file's first
  std::vector<std::string> problems;   ///< what couldn't be imported or saved, and why
  std::size_t passed_over = 0, failed = 0, unsaved = 0;
};

/// Says it, once: in a toast, the summary of what was imported and the log behind it. Nothing if
/// there's nothing to say.
void say_imported(MainWindow* window, const ImportOutcome& o) {
  if (o.summaries.empty() && o.log.empty() && o.problems.empty()) return;
  const std::size_t done = o.primaries.size(), total = done + o.failed + o.passed_over;
  Note note;
  note.action = QObject::tr("Show summary");
  note.act = [w = QPointer<MainWindow>(window), summaries = o.summaries, log = o.log, problems = o.problems] {
    if (w != nullptr) show_import_summary(w.data(), summaries, log, problems);
  };
  if (done == 0 && o.failed > 0) {
    notify_error(window, o.failed == 1 ? QObject::tr("Couldn't import the file") : QObject::tr("Couldn't import the %1 files").arg(o.failed), {}, std::move(note));
  } else if (done == 0 && o.passed_over > 0 && o.failed == 0) {
    // As the user chose: the project has every file already.
    notify(window, o.passed_over == 1 ? QObject::tr("Nothing imported: the project has the file already") : QObject::tr("Nothing imported: the project has all %1 files already").arg(o.passed_over));
  } else if (o.failed > 0) {
    notify(window, QObject::tr("Imported %1 of %2 files: %3 couldn't be imported").arg(done).arg(total).arg(o.failed), Tone::Warning, std::move(note));
  } else if (o.passed_over > 0) {
    notify(window, QObject::tr("Imported %1 of %2 files: the project has %3 already").arg(done).arg(total).arg(o.passed_over), Tone::Warning, std::move(note));
  } else if (o.unsaved > 0) {
    notify(window, o.unsaved == 1 ? QObject::tr("Imported, but a program couldn't be saved") : QObject::tr("Imported, but %1 programs couldn't be saved").arg(o.unsaved), Tone::Warning, std::move(note));
  } else if (done == 1) {
    notify(window, QObject::tr("Imported %1").arg(QString::fromStdString(o.primaries.front()).section(QLatin1Char('/'), -1)), Tone::Success, std::move(note));
  } else {
    notify(window, done == 0 ? QObject::tr("Import finished") : QObject::tr("Imported %1 files").arg(done), Tone::Success, std::move(note));
  }
}

}  // namespace

void MainWindow::import_files(const QString& folder, const QStringList& given) {
  // Function ID databases open in their own tabs: nothing of them goes into the project.
  QStringList files;
  for (const QString& f : given) {
    if (f.endsWith(QStringLiteral(".fidb"), Qt::CaseInsensitive) || f.endsWith(QStringLiteral(".fidbf"), Qt::CaseInsensitive)) {
      open_fid(f.toStdString());
    } else {
      files << f;
    }
  }
  if (files.isEmpty() && !given.isEmpty()) return;
  project::Project* project = session_->writable_project();
  if (project == nullptr || refused_while_archived(tr("import"))) return;
  // Until it's done, headless Ghidra's jobs neither take the project nor give it back:
  // the dialogs below hold it.
  session_->set_busy(true);
  struct Idle {
    ProjectSession& session;
    ~Idle() { session.set_busy(false); }
  } idle{*session_};
  const auto discovery = ghidra_env::discover(store_);
  if (!discovery.selected) {
    const QString raw = discovery.error ? QString::fromStdString(discovery.error->message) : QString();
    notify_failure(this, tr("Importing needs a Ghidra install, and none was found"), plain_cause(raw), raw, open_settings_note(this, ghidra_env::keys::install_dir.name));
    return;
  }
  std::string into = folder.toStdString();
  if (into.empty()) {
    into = "/";
    if (auto p = project_panel_->current_path()) into = project->file_system("idata")->folder_exists(*p) ? *p : project::split_path(*p).first;
  }
  std::vector<std::filesystem::path> paths;
  for (const QString& f : files) paths.emplace_back(f.toStdString());
  const settings::Context context = session_->context();
  const std::string engine = store_.get(importer::keys::engine, context);
  auto services = import_services(discovery.selected->root, discovery.selected->profile);
  if (!services && engine != "ghidra") {
    const QString raw = QString::fromStdString(services.error().message);
    if (engine == "native") {
      // Only Geryon's importer was to import: Ghidra's can take the files if import.engine says so.
      notify_error(this, tr("Couldn't import: Geryon's importer can't use the Ghidra at %1").arg(QString::fromStdString(discovery.selected->root.string())), raw,
                   open_settings_note(this, importer::keys::engine.name));
      return;
    }
    // The files go on to Ghidra's headless import.
    Note why;
    why.details = raw;
    notify(this, tr("Geryon's importer can't use this Ghidra: these files go to Ghidra's headless import"), Tone::Warning, std::move(why));
  }
  if (!services || engine == "ghidra") {
    // Everything to Ghidra's headless import, as its own dialog says.
    ImportDialog dialog(*project, *discovery.selected, into, store_.get(fallback::keys::analyze, context), paths, this);
    if (dialog.exec() == QDialog::Accepted) jobs_->import_files(dialog.request());
    return;
  }
  const importer::Importer importer((*services)->languages, (*services)->opinions, *(*services)->profile, db::store_options(store_), (*services)->root);
  // What came of it, said at the end however it ends: packed programs and the rest together.
  struct Telling {
    MainWindow* window;
    ImportOutcome outcome;
    void now() {
      say_imported(window, outcome);
      outcome = {};
    }
    ~Telling() { now(); }
  } telling{this, {}};
  ImportOutcome& outcome = telling.outcome;
  const auto there_already = [&outcome](const std::string& name) {
    ++outcome.passed_over;
    outcome.log.push_back(tr("Skipped %1: the project has it already").arg(QString::fromStdString(name)).toStdString());
  };
  // Ghidra Zip Files (GzfLoader): saved into the project as they are. One Geryon can't keep as it
  // is goes on to the dialog, and so to Ghidra's headless import.
  std::vector<std::string> unpacked;
  // A packed program whose name the project has is asked about once, as the dialog's files are
  // (import.on_conflict).
  importer::ImportRequest::OnConflict packed_conflict = importer::ImportRequest::OnConflict::Refuse;
  {
    QStringList taken;
    std::vector<std::filesystem::path> taken_files;
    const std::string real = project->real_folder(into).value_or(into);
    for (const std::filesystem::path& file : paths) {
      if (!importer::is_packed_program(file)) continue;
      const std::string name = importer::packed_program_name(file);
      if (project->file_system("idata")->item(real, name)) {
        taken << QString::fromStdString(project::join_path(into, name));
        taken_files.push_back(file);
      }
    }
    std::string choice = taken.isEmpty() ? std::string("keep_both") : store_.get(importer::keys::on_conflict, context);
    if (choice == "ask") {
      choice = ask_import_conflict(this, taken);
      if (choice.empty()) return;
    }
    if (choice == "skip") {
      for (const std::filesystem::path& file : taken_files) {
        std::erase(paths, file);
        there_already(file.filename().string());
      }
      if (paths.empty()) return;
    }
    packed_conflict = choice == "replace" ? importer::ImportRequest::OnConflict::Replace : importer::ImportRequest::OnConflict::KeepBoth;
  }
  for (auto it = paths.begin(); it != paths.end();) {
    if (!importer::is_packed_program(*it)) {
      ++it;
      continue;
    }
    auto packed = importer::import_packed(*project, *it, into, (*services)->languages, *(*services)->profile, db::store_options(store_), {}, packed_conflict);
    if (!packed) {
      notify(this, tr("Geryon can't keep %1 as it is: Ghidra's import takes it").arg(QString::fromStdString(it->filename().string())), Tone::Warning,
             {.details = QString::fromStdString(packed.error().message)});
      ++it;
      continue;
    }
    unpacked.push_back(packed->path);
    auto summary = importer.summary(*project, packed->path);
    outcome.summaries.emplace_back(packed->path, summary ? std::move(*summary) : std::vector<std::pair<std::string, std::string>>{});
    outcome.primaries.push_back(packed->path);
    it = paths.erase(it);
  }
  if (!unpacked.empty()) {
    session_->touched();
    project_panel_->select_path(unpacked.front());
    if (unpacked.size() == 1 && paths.empty()) open_program(QString::fromStdString(unpacked.front()));
  }
  if (!unpacked.empty() && paths.empty()) return;
  NativeImportDialog dialog(*project, importer, engine, store_.get(importer::keys::library_search_paths, context), into, paths, this);
  dialog.set_container_depth(static_cast<int>(store_.get(importer::keys::container_depth, context)));
  const int answer = dialog.exec();
  if (answer == NativeImportDialog::kBrowse) {
    open_container(QString::fromStdString(dialog.browse().string()));
    return;
  }
  if (answer != QDialog::Accepted) return;

  const auto release = discovery.selected->properties.find("application.release.name");
  std::vector<NativeJob> native;
  std::vector<std::filesystem::path> ghidra;
  std::vector<std::filesystem::path> archives;  // opened in Data Types as they are
  for (const NativeImportDialog::Row& row : dialog.rows()) {
    if (row.archive && !row.add_archive) {
      archives.push_back(row.plan.file);
      continue;
    }
    if (row.ghidra) {
      ghidra.push_back(row.plan.file);
      continue;
    }
    NativeJob job;
    job.archive = row.archive;
    job.container = row.plan.container;
    job.depth = dialog.container_depth();
    job.request.file = row.plan.file;
    job.request.name = dialog.name();
    job.request.folder = dialog.folder();
    job.request.spec = row.spec;
    job.request.options = row.options;
    importer::apply_settings(job.request, store_, context, discovery.selected->root, discovery.selected->version,
                             release != discovery.selected->properties.end() ? release->second : std::string());
    // GdtLoader's name for a project archive: the file's without its extension.
    if (job.archive && job.request.name.empty()) job.request.name = row.plan.file.stem().string();
    native.push_back(std::move(job));
  }
  if (!archives.empty()) {
    if (DataTypesPanel* panel = panels_ != nullptr ? panels_->data_types() : nullptr) panel->open_archive_files(archives);
  }
  // The files whose names the project has, asked about once before anything's imported
  // (import.on_conflict); what only the loads find (a container's files, libraries) follows the
  // choice, libraries kept beside a taken name unless replacing, as Ghidra's dialog keeps them.
  const std::size_t passed_before = outcome.passed_over;
  {
    std::vector<std::size_t> taken;
    QStringList paths;
    for (std::size_t i = 0; i < native.size(); ++i) {
      if (native[i].container) continue;
      if (auto path = importer.taken(*project, native[i].request)) {
        taken.push_back(i);
        paths << QString::fromStdString(*path);
      }
    }
    std::string choice = store_.get(importer::keys::on_conflict, context);
    if (choice == "ask" && !taken.empty()) {
      choice = ask_import_conflict(this, paths);
      if (choice.empty()) return;
    }
    if (choice == "skip") {
      for (const QString& path : paths) there_already(path.toStdString());
      for (std::size_t i = taken.size(); i-- > 0;) native.erase(native.begin() + static_cast<std::ptrdiff_t>(taken[i]));
    }
    for (NativeJob& job : native) {
      if (choice == "replace") {
        job.request.overwrite = true;
      } else {
        job.request.on_conflict = choice == "skip" ? importer::ImportRequest::OnConflict::Refuse : importer::ImportRequest::OnConflict::KeepBoth;
        job.request.library_on_conflict = importer::ImportRequest::OnConflict::KeepBoth;
      }
    }
  }
  const std::string analyze = store_.get(importer::keys::analyze, context);
  bool canceled = false;
  // The rest are Ghidra's to import, and it says how they went: not that nothing was.
  if (native.empty() && !ghidra.empty() && outcome.primaries.empty() && outcome.passed_over > passed_before) outcome = {};
  if (!native.empty()) {
    const bool single = native.size() == 1 && !native.front().container && !native.front().archive;
    NativeRun run = run_native_imports(this, *project, importer, std::move(native), &workspace_->tasks());
    canceled = run.canceled;
    session_->touched();
    // ImporterUtilities: the summary's the first program's, the one imported; libraries loaded
    // with it aren't in it. Errors are said as they come.
    auto& [summaries, log, primaries, problems, passed_over, failed, unsaved] = outcome;
    const std::size_t packed_ones = primaries.size();
    for (const NativeImported& item : run.items) {
      if (item.skipped) {
        ++passed_over;
        log.push_back(tr("Skipped %1: %2").arg(QString::fromStdString(item.source), QString::fromStdString(item.result.error().message)).toStdString());
        continue;
      }
      if (!item.result) {
        if (item.canceled) continue;
        ++failed;
        const QString raw = QString::fromStdString(item.result.error().message), why = plain_cause(item.result.error());
        problems.push_back((why.isEmpty() ? tr("%1 couldn't be imported: %2") : tr("%1 couldn't be imported. %2")).arg(QString::fromStdString(item.source), why.isEmpty() ? raw : why).toStdString());
        continue;
      }
      unsaved += item.result->unsaved.size();
      for (const auto& [path, why] : item.result->unsaved) {
        problems.push_back(tr("%1 couldn't be saved: %2").arg(QString::fromStdString(path), QString::fromStdString(why)).toStdString());
      }
      for (const std::string& path : item.result->replaced) log.push_back(tr("Replaced %1").arg(QString::fromStdString(path)).toStdString());
      for (const auto& [from, to] : item.result->renamed) {
        log.push_back(tr("Saved %1 as %2: the name was taken").arg(QString::fromStdString(from), QString::fromStdString(to)).toStdString());
      }
      if (item.result->programs.empty()) continue;
      const std::string& primary = item.result->programs.front().path;
      auto summary = importer.summary(*project, primary);
      summaries.emplace_back(primary, summary ? std::move(*summary) : std::vector<std::pair<std::string, std::string>>{});
      for (const std::string& line : item.result->log) log.push_back(line);
      primaries.push_back(primary);
    }
    const std::string shown = primaries.size() > packed_ones ? primaries[packed_ones] : std::string();
    telling.now();  // before what it opens
    if (!shown.empty()) project_panel_->select_path(shown);
    // doPostImportProcessing: a file imported on its own opens, in front, with the libraries
    // loaded with it beside it; a batch doesn't open.
    if (single && run.items.size() == 1 && run.items.front().result && !run.items.front().result->programs.empty()) {
      const std::vector<importer::ImportedProgram>& programs = run.items.front().result->programs;
      const QString primary = QString::fromStdString(programs.front().path);
      open_program(primary);
      ProgramTab* tab = workspace_->find_tab(primary);
      MainWindow* holder = tab != nullptr ? qobject_cast<MainWindow*>(tab->window()) : nullptr;
      if (holder == nullptr) holder = this;
      if (tab != nullptr && tab->document() != nullptr) tab->document()->set_import_analysis(analyze);
      for (std::size_t i = 1; i < programs.size(); ++i) holder->open_program(QString::fromStdString(programs[i].path), OpenIn::Tab);
      if (tab != nullptr) holder->editor_->show_tab(tab);
    }
  }
  // A canceled import stops there: what was for Ghidra isn't started.
  if (!ghidra.empty() && !canceled) {
    fallback::ImportRequest request;
    request.project = project->locator();
    request.folder = dialog.folder();
    request.files = std::move(ghidra);
    // Headless Ghidra analyzes as it imports, or doesn't: "ask" asks first. There's no way out
    // of the question: Escape imports without analyzing.
    request.analyze = analyze == "always";
    if (analyze == "ask") {
      const std::size_t count = request.files.size();
      Ask a;
      a.title = count == 1 ? tr("Have Ghidra analyze the file it imports?") : tr("Have Ghidra analyze the %1 files it imports?").arg(count);
      a.body = tr("Ghidra analyzes as it imports, which takes longer. Without it, each program can be analyzed when it opens.");
      a.cancel = tr("Import only");
      a.accept = tr("Import and analyze");
      a.tick = tr("Don't ask about analyzing imports");
      a.tick_setting = key_text(importer::keys::analyze.name);
      const Answered answered = ask(this, a);
      request.analyze = answered.accepted();
      if (answered.ticked) keep_setting(store_, importer::keys::analyze.name, std::string(request.analyze ? "always" : "never"));
    }
    jobs_->import_files(std::move(request));
  }
}

ParseCDialog* MainWindow::parse_c_dialog() const { return parse_c_dialog_.data(); }

void MainWindow::parse_c_source() {
  if (parse_c_dialog_ != nullptr) {
    // One a window: while it's parsing it's shown again; otherwise it's made again for the
    // program in front now.
    if (parse_c_dialog_->running()) {
      parse_c_dialog_->show();
      parse_c_dialog_->raise();
      parse_c_dialog_->activateWindow();
      return;
    }
    parse_c_dialog_->deleteLater();
  }
  ParseCDialog::Context context;
  context.store = &store_;
  context.user_dir = cparse::user_profiles_dir();
  context.output_dir = paths::user_cache_dir() / "cparser";
  std::error_code ec;
  std::filesystem::create_directories(context.output_dir, ec);
  const auto discovery = ghidra_env::discover(store_);
  if (discovery.selected) {
    context.shipped_dir = cparse::shipped_profiles_dir(discovery.selected->root);
    if (auto services = import_services(discovery.selected->root, discovery.selected->profile)) {
      // Kept alive with the dialog: it reads the languages for the architecture.
      auto keep = *services;
      context.languages = &keep->languages;
      context.profile = keep->profile;
      parse_c_services_ = keep;
    }
  }
  if (ProgramTab* tab = editor_->current_tab(); tab != nullptr) context.program = tab->document();
  context.project = session_->writable_project();
  context.tasks = &workspace_->tasks();
  // A message's header opens editable, with Save and Parse Again.
  context.open_file = [this](const std::filesystem::path& file, int line) {
    open_code_editor(file, line, [this] {
      if (parse_c_dialog_ != nullptr) {
        parse_c_dialog_->show();
        parse_c_dialog_->raise();
        (void)parse_c_dialog_->start();
      }
    });
  };
  parse_c_dialog_ = new ParseCDialog(std::move(context), this);
  parse_c_dialog_->setAttribute(Qt::WA_DeleteOnClose, false);
  parse_c_dialog_->show();
}

const SourceIndex& MainWindow::source_index(const std::shared_ptr<ProgramDocument>& document) {
  // A program closed and another opened at its address: its own index, not the old one's.
  std::erase_if(source_indexes_, [](const auto& kept) { return kept.second.first.expired(); });
  auto& kept = source_indexes_[document.get()];
  if (kept.second == nullptr) {
    kept = {document, std::make_shared<SourceIndex>(SourceIndex::read(document->program()))};
    // Read again after an edit to the source files or the Source Map (connected once a program).
    if (!document->property("geryon_sources_watched").toBool()) {
      document->setProperty("geryon_sources_watched", true);
      connect(document.get(), &ProgramDocument::edited, this, [this, doc = document.get()](ProgramDocument::Touched t) {
        if (t.sources) source_indexes_.erase(doc);
      });
    }
  }
  return *kept.second;
}

void MainWindow::open_source(const std::shared_ptr<ProgramDocument>& document, const program::SourceFile& file, int line) {
  const std::optional<std::filesystem::path> path = document->resolve_source(file);
  std::error_code ec;
  if (!path || !std::filesystem::is_regular_file(*path, ec)) {
    refuse(tr("%1 isn't here%2: Transform in the Source Files panel, or sources.path_map, reads it from elsewhere")
                                 .arg(QString::fromStdString(file.path), path && path->string() != file.path ? tr(" (read from %1)").arg(QString::fromStdString(path->string())) : QString()));
    return;
  }
  if (store_.get(keys::sources_viewer) == "external") {
    // sources.editor.command, else the scripts' editor command.
    QStringList command;
    if (const QString own = QString::fromStdString(store_.get(keys::sources_editor)).trimmed(); !own.isEmpty()) {
      command = QProcess::splitCommand(own);
      for (QString& part : command) {
        part.replace(QLatin1String("{file}"), QString::fromStdString(path->string()));
        part.replace(QLatin1String("{line}"), QString::number(std::max(1, line)));
      }
    } else {
      command = editor_command(store_, *path, line);
    }
    if (command.isEmpty() || !QProcess::startDetached(command.front(), command.mid(1))) notify_error(this, tr("The editor couldn't be started"));
    return;
  }
  open_text_file(*path, line);
  for (EditorTab* tab : editor_->all_tabs()) {
    auto* text = qobject_cast<TextFileTab*>(tab);
    if (text == nullptr || text->file() != *path || !text->linked_program().isEmpty()) continue;
    // Linked both ways: a line chosen goes to its code in the program's listing.
    text->link_source(document->path(), file.path);
    connect(text, &TextFileTab::line_chosen, this, [this, weak = std::weak_ptr<ProgramDocument>(document), source = file.path](int chosen) {
      const std::shared_ptr<ProgramDocument> doc = weak.lock();
      if (doc == nullptr) return;
      const SourceIndex& index = source_index(doc);
      std::optional<std::int64_t> id;
      for (const auto& [key, f] : index.files) {
        if (f.path == source) id = key;
      }
      if (!id) return;
      const program::AddressSet code = index.addresses_of(*id, chosen);
      if (code.empty()) {
        refuse(tr("No code came from line %1").arg(chosen));
        return;
      }
      for (ProgramTab* tab2 : editor_->tabs()) {
        if (tab2->document() != doc || tab2->view() == nullptr) continue;
        tab2->view()->go_to(code.first());
        const std::size_t more = code.ranges().size() - 1;
        if (more > 0) say(tr("Line %1: +%n more range(s)", nullptr, static_cast<int>(more)).arg(chosen));
        break;
      }
    });
  }
}

QString MainWindow::rename_graph_symbol(GraphTab* tab, const std::shared_ptr<ProgramDocument>& doc, graph::Vertex drawn, QString name) {
  // The symbol at the vertex's address renamed, or a label made there where there's none; the
  // vertex shows the new name.
  if (tab == nullptr || doc == nullptr || !doc->loaded()) return tr("The program isn't open");
  const graph::Vertex v = tab->vertex_of(drawn);
  if (v == graph::kNoVertex || v >= tab->graph().vertices.size()) return tr("No such vertex");
  const graph::AttributedGraph::Item& vertex = tab->graph().vertices[v];
  const auto address_text = vertex.get("Address");
  listing::ListingModel& model = doc->listing();
  const auto at = address_text ? model.find(std::string(*address_text)) : std::nullopt;
  if (!at) return tr("The vertex has no address of the program");
  const program::Symbol* symbol = model.primary_symbol(*at);
  const QString old_name = symbol != nullptr ? QString::fromStdString(model.symbols().name(*symbol)) : QString();
  const auto apply = [&](const QString& wanted) {
    changeset::Item item;
    if (symbol != nullptr) {
      item.op = "rename";
      item.fields = {{"address", changeset::Value::text(at->str())}, {"name", changeset::Value::text(old_name.toStdString())}, {"new_name", changeset::Value::text(wanted.toStdString())}};
    } else {
      item.op = "create_label";
      item.fields = {{"address", changeset::Value::text(at->str())}, {"name", changeset::Value::text(wanted.toStdString())}};
    }
    changeset::ChangeSet cs;
    cs.label = "Rename Symbol";
    cs.items.push_back(std::move(item));
    auto done = doc->apply_changeset(cs);
    return done ? QString() : QString::fromStdString(done.error().message);
  };
  if (!name.isEmpty()) {
    if (const QString why = apply(name); !why.isEmpty()) {
      refuse(why);
      return why;
    }
  } else {
    // Asked for: a name the program refuses is asked for again, with why under it.
    QString refused, why_refused;
    while (true) {
      Prompt p;
      p.title = symbol != nullptr ? tr("Rename the symbol %1?").arg(old_name) : tr("Add a label at %1?").arg(QString::fromStdString(program::ghidra_address_string(*at)));
      p.value = refused.isEmpty() ? old_name : refused;
      p.accept = symbol != nullptr ? tr("Rename") : tr("Add label");
      p.hint = tr("A name has no spaces in it.");
      p.check = [&refused, &why_refused](const QString& text) { return (!refused.isEmpty() && text.trimmed() == refused) ? why_refused : QString(); };
      const std::optional<QString> typed = prompt(this, p);
      if (!typed) return {};
      name = typed->trimmed();
      if (name.isEmpty() || name == old_name) return {};
      why_refused = apply(name);
      if (why_refused.isEmpty()) break;
      refused = name;
    }
  }
  graph::AttributedGraph renamed;
  const graph::Vertex one = renamed.add_vertex(vertex.id);
  renamed.vertices[one].set("Name", name.toStdString());
  tab->append(renamed);
  return {};
}

ProgramSummaryTab* MainWindow::open_summary(const std::shared_ptr<ProgramDocument>& document) {
  if (document == nullptr) {
    refuse(tr("Open a program first"));
    return nullptr;
  }
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* s = qobject_cast<ProgramSummaryTab*>(tab); s != nullptr && s->document() == document) {
      s->refresh();
      editor_->open_tab(s);
      return s;
    }
  }
  auto* tab = new ProgramSummaryTab(store_, document);
  // Program Options are kept with the program's settings.
  tab->set_program_settings_saver([workspace = workspace_, path = document->path()]() -> Result<void> {
    ProgramSettings* settings = workspace->program_settings(path);
    if (settings == nullptr) return fail(Errc::InvalidArgument, "no project to keep the program's settings in");
    return settings->save();
  });
  connect(tab, &ProgramSummaryTab::panel_wanted, this, [this](const QString& id) {
    reveal_panel(docks_, id);
  });
  connect(tab, &ProgramSummaryTab::address_wanted, this, [this, path = document->path()](program::Address at) {
    open_program(path);  // its listing, in front
    if (const ProgramTab* shown = workspace_->find_tab(path); shown != nullptr && shown->view() != nullptr) shown->view()->go_to(at);
  });
  attach(tab);
  editor_->add_tab(tab);
  editor_->show_tab(tab);
  return tab;
}

void MainWindow::open_source_at_cursor() {
  ListingView* view = current_view();
  const std::shared_ptr<ProgramDocument> document = current_document();
  if (view == nullptr || document == nullptr) return;
  const SourceIndex& index = source_index(document);
  const std::vector<const program::SourceMapEntry*> here = index.at(view->cursor_address());
  if (here.empty()) {
    refuse(tr("No Source Map entry says where this code came from"));
    return;
  }
  const program::SourceMapEntry* chosen = here.front();
  if (here.size() > 1) {
    // By file name and line; the folder tells same-named files apart.
    Pick k;
    k.title = tr("Open which source line?");
    k.what = tr("source line(s)");
    k.code = true;
    for (const program::SourceMapEntry* e : here) {
      const auto f = index.files.find(e->file_id);
      const QString path = f != index.files.end() ? QString::fromStdString(f->second.path) : QString::number(e->file_id);
      const qsizetype slash = path.lastIndexOf(QLatin1Char('/'));
      k.rows.push_back(pick_row(QStringLiteral("%1:%2").arg(path.mid(slash + 1)).arg(e->line), slash > 0 ? path.left(slash) : QString()));
    }
    const std::optional<int> taken = pick(this, k);
    if (!taken) return;
    chosen = here[static_cast<std::size_t>(*taken)];
  }
  const auto f = index.files.find(chosen->file_id);
  if (f == index.files.end()) return;
  open_source(document, f->second, std::max(1, chosen->line));
}

void MainWindow::find_in_sources() {
  ListingView* view = current_view();
  if (view == nullptr) return;
  // The name at the cursor: its symbol's, else its function's, as shown (demangled).
  const listing::ListingModel& m = view->model();
  QString name;
  if (const program::Symbol* s = m.primary_symbol(view->cursor_address())) name = QString::fromStdString(m.symbols().shown_name(*s));
  if (name.isEmpty()) {
    if (const program::Function* f = m.function_containing(view->cursor_address()); f != nullptr && f->symbol != nullptr) name = QString::fromStdString(m.symbols().shown_name(*f->symbol));
  }
  name = name.section(QStringLiteral("::"), -1).section(QLatin1Char('('), 0, 0).trimmed();
  if (name.isEmpty()) {
    refuse(tr("No name at the cursor to look for"));
    return;
  }
  const settings::StringList roots = store_.get(keys::sources_roots);
  if (roots.empty()) {
    refuse(tr("Find in Sources looks in sources.roots: set the folders your sources are in"));
    show_setting(QString::fromStdString(std::string(keys::sources_roots.name)));
    return;
  }
  // One search at a time: a new one stops the one under way, whose row says so.
  stop_source_search(tr("Stopped for the search for %1").arg(name));
  auto search = std::make_unique<SourceSearch>();
  const std::uint64_t turn = search->turn = ++source_search_turn_;
  auto hits = std::make_shared<std::vector<SourceHit>>();  // the worker's until it has ended
  // A row in the task list with Stop; once over, Show puts what it found in the Search panel again.
  Task t;
  t.kind = TaskKind::Search;
  t.title = tr("Looking for %1 in your sources").arg(name).toStdString();
  t.origin = "sources:" + name.toStdString();
  t.state = TaskState::Running;
  t.status = (roots.size() == 1 ? tr("In the folder of sources.roots") : tr("In the %1 folders of sources.roots").arg(roots.size())).toStdString();
  TaskRegistry::Controls controls;
  controls.cancel = [w = QPointer<MainWindow>(this), turn] {
    if (w == nullptr || w->source_search_ == nullptr || w->source_search_->turn != turn) return;
    w->source_search_->stop->store(true);
    w->workspace_->tasks().update(w->source_search_->task, [](Task& task) {
      task.status = tr("Stopping…").toStdString();
      task.can_cancel = false;
    });
  };
  controls.act = [w = QPointer<MainWindow>(this), name, hits] {
    if (w != nullptr) w->show_source_hits(name, hits);
  };
  search->task = workspace_->tasks().add(std::move(t), std::move(controls));
  // The walk reads only the file system, and says how far it is every so often.
  search->worker = std::thread([w = this, turn, stop = search->stop, hits, name, roots] {
    // A definition: the name, then an opening parenthesis or an assignment or a brace, at the
    // start of a declaration (not after "." or "->").
    const QRegularExpression definition(QStringLiteral(R"((^|[\s*&])%1\s*(\(|=|\{|\[|;|:))").arg(QRegularExpression::escape(name)));
    static const std::set<std::string> kinds = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inc", ".m", ".mm", ".rs", ".go"};
    constexpr std::size_t kMostHits = 2000;
    int files = 0;
    auto told = std::chrono::steady_clock::now();
    for (const std::string& root : roots) {
      std::error_code ec;
      for (auto it = std::filesystem::recursive_directory_iterator(root, std::filesystem::directory_options::skip_permission_denied, ec);
           !ec && it != std::filesystem::recursive_directory_iterator() && !stop->load() && hits->size() < kMostHits; it.increment(ec)) {
        if (!it->is_regular_file(ec) || !kinds.contains(it->path().extension().string()) || it->file_size(ec) > 8 * 1024 * 1024) continue;
        QFile f(QString::fromStdString(it->path().string()));
        if (!f.open(QIODevice::ReadOnly)) continue;
        ++files;
        int line = 0;
        while (!f.atEnd() && hits->size() < kMostHits && ((line & 1023) != 1023 || !stop->load())) {
          const QString text = QString::fromUtf8(f.readLine());
          ++line;
          if (!text.contains(name) || !definition.match(text).hasMatch()) continue;
          hits->push_back({it->path(), line, text.trimmed()});
        }
        if (const auto now = std::chrono::steady_clock::now(); now - told > std::chrono::milliseconds(150)) {
          told = now;
          const int found = static_cast<int>(hits->size());
          QMetaObject::invokeMethod(w, [w, turn, files, found] {
            if (w->source_search_ == nullptr || w->source_search_->turn != turn || w->source_search_->stop->load()) return;
            w->workspace_->tasks().progress(w->source_search_->task, 0, 0,
                                            tr("%1 read · %2 found").arg(files_count(files)).arg(found).toStdString());
          }, Qt::QueuedConnection);
        }
      }
    }
    // Its end, said on the window's thread; nothing if another search has stopped it.
    QMetaObject::invokeMethod(w, [w, turn, files, hits, name] {
      if (w->source_search_ == nullptr || w->source_search_->turn != turn) return;
      const bool stopped = w->source_search_->stop->load();
      const TaskRegistry::Id task = w->source_search_->task;
      w->source_search_.reset();  // joins the worker, whose last act this was
      const int found = static_cast<int>(hits->size());
      TaskRegistry& tasks = w->workspace_->tasks();
      if (found > 0) tasks.update(task, [](Task& done) { done.action = tr("Show").toStdString(); });
      QString result;
      const QString places = tr("%n place(s) found", nullptr, static_cast<int>(found));
      if (stopped) result = tr("Stopped: %1 so far").arg(places);
      else if (files == 0) result = tr("No source files in sources.roots");
      else if (found == 0) result = tr("No definition in %1").arg(files_count(files));
      else result = places;
      tasks.finish(task, stopped ? TaskState::Canceled : TaskState::Succeeded, result.toStdString());
      // What was found, a stop keeping what it found so far.
      w->show_source_hits(name, hits);
    }, Qt::QueuedConnection);
  });
  source_search_ = std::move(search);
}

void MainWindow::stop_source_search(const QString& why) {
  if (source_search_ == nullptr) return;
  const TaskRegistry::Id task = source_search_->task;
  source_search_.reset();  // the walk stops, and is waited for
  workspace_->tasks().finish(task, TaskState::Canceled, why.toStdString());
}

void MainWindow::show_source_hits(const QString& name, const std::shared_ptr<const std::vector<SourceHit>>& hits) {
  TableRows t;
  t.count = static_cast<int>(hits->size());
  const auto hit = [hits](int r) -> const SourceHit& { return (*hits)[static_cast<std::size_t>(r)]; };
  t.columns = {
      {"location", tr("File"), [hit](int r) { return QString::fromStdString(hit(r).file.string()); }},
      {"label", tr("Line"), [hit](int r) { return QString::number(hit(r).line); }, [hit](int a, int b) { return hit(a).line < hit(b).line; }, true},
      {"match", tr("Text"), [hit](int r) { return hit(r).text; }, {}, false, true},
  };
  t.activate = [this, hit](int r) { open_text_file(hit(r).file, hit(r).line); };
  t.all_columns = true;
  panels_->search()->show_rows(std::move(t), tr("%1 in sources: %n place(s)", nullptr, static_cast<int>(hits->size())).arg(name));
  reveal_panel(docks_, QStringLiteral("search"));
}

ContainerTab* MainWindow::open_container(const QString& where, const QString& path) {
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* c = qobject_cast<ContainerTab*>(tab); c != nullptr && c->where() == where) {
      if (!path.isEmpty()) c->open_path(path);
      editor_->open_tab(c);
      return c;
    }
  }
  auto* tab = new ContainerTab(store_, where, path);
  if (!tab->opened()) {
    // Nothing to show: said here, with the other way to take a file in.
    const QString why = tab->status();
    Note note;
    if (tab->plain_file()) {
      note.action = tr("Import it instead");
      note.act = [this, where] { import_files({}, {where}); };
    }
    delete tab;
    notify(this, why, Tone::Warning, std::move(note));
    return nullptr;
  }
  setup_container_tab(tab);
  attach(tab);
  editor_->add_tab(tab);
  editor_->show_tab(tab);
  return tab;
}

void MainWindow::setup_container_tab(ContainerTab* tab) {
  // Its files go through the import dialog, as files on disk do.
  connect(tab, &ContainerTab::import_requested, this, [this](const QStringList& fsrls) { import_files({}, fsrls); });
  // Which of its files the project has programs from: read again as the project changes.
  const auto programs = [this, tab] {
    std::vector<ContainerTab::ProjectProgram> out;
    if (const project::Project* p = session_->project()) {
      (void)p->walk([&](std::string_view, const std::vector<project::FileEntry>& files) {
        for (const project::FileEntry& f : files) {
          if (!f.link && f.item.content_type == "Program") out.push_back({QString::fromStdString(f.path), f.item.data_dir});
        }
      });
    }
    tab->set_project_programs(std::move(out));
  };
  for (const auto signal : {&ProjectSession::opened, &ProjectSession::closed, &ProjectSession::changed, &ProjectSession::idle}) {
    connect(session_, signal, tab, programs);
  }
  programs();
}

FidTab* MainWindow::make_fid_tab(const std::filesystem::path& file) {
  auto* tab = new FidTab(store_, file, [this]() -> const project::Project* { return session_->project(); });
  tab->set_tasks(&workspace_->tasks());
  connect(tab, &FidTab::message, this, [this](const QString& text) { say(text); });
  return tab;
}

FidTab* MainWindow::open_fid(const std::filesystem::path& file) {
  const std::filesystem::path wanted = std::filesystem::absolute(file).lexically_normal();
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* fid = qobject_cast<FidTab*>(tab); fid != nullptr && std::filesystem::absolute(fid->file()).lexically_normal() == wanted) {
      editor_->open_tab(fid);
      return fid;
    }
  }
  auto* tab = make_fid_tab(wanted);
  attach(tab);
  editor_->add_tab(tab);
  editor_->show_tab(tab);
  return tab;
}

void MainWindow::open_text_file(const std::filesystem::path& file, int line) {
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* text = qobject_cast<TextFileTab*>(tab); text != nullptr && text->file() == file) {
      editor_->open_tab(text);
      text->go_to_line(line);
      return;
    }
  }
  auto* text = new TextFileTab(store_, file, line);
  attach(text);
  editor_->add_tab(text);
  editor_->show_tab(text);
}

CodeEditorTab* MainWindow::open_code_editor(const std::filesystem::path& file, int line, std::function<void()> parse_again) {
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* code = qobject_cast<CodeEditorTab*>(tab); code != nullptr && code->file() == file) {
      editor_->open_tab(code);
      code->go_to_line(line);
      if (parse_again) code->set_parse_again(std::move(parse_again));
      return code;
    }
  }
  auto* code = new CodeEditorTab(store_, file, line);
  setup_code_editor(code);
  if (parse_again) code->set_parse_again(std::move(parse_again));
  attach(code);
  editor_->add_tab(code);
  editor_->show_tab(code);
  return code;
}

void MainWindow::setup_code_editor(CodeEditorTab* code) {
  for (QAction* a : commands_->actions()) {
    const QString id = CommandRegistry::id_of(a);
    if (id.startsWith(QStringLiteral("code_editor."))) commands_->extend_scope(id, code);
  }
  code->set_external([this](const std::filesystem::path& file, int line) {
    const QStringList command = editor_command(store_, file, line);
    if (command.isEmpty() || !QProcess::startDetached(command.front(), command.mid(1))) notify_error(this, tr("The editor couldn't be started"));
  });
  const std::filesystem::path file = code->file();
  const auto under = [&](const std::filesystem::path& dir) {
    if (dir.empty()) return false;
    std::error_code ec;
    const std::filesystem::path a = std::filesystem::weakly_canonical(file, ec), b = std::filesystem::weakly_canonical(dir, ec);
    const std::string as = a.string(), bs = b.string() + "/";
    return as.starts_with(bs);
  };
  // A script that isn't the user's: Geryon's examples, Ghidra's own, a file it can't write.
  QString why;
  // A copy of one of Ghidra's goes to the user's Ghidra scripts (scripting.ghidra_directories'
  // first), where it's listed to run with Ghidra; any other to Geryon's own folder.
  std::filesystem::path copy_to = user_scripts_dir();
  if (under(example_scripts_dir())) {
    why = tr("one of Geryon's example scripts");
  } else if (const auto discovery = ghidra_env::discover(store_); discovery.selected && under(discovery.selected->root)) {
    why = tr("a script of the Ghidra install's");
    if (const settings::StringList dirs = store_.get(keys::ghidra_script_directories); !dirs.empty()) copy_to = paths::expand_user(dirs.front());
  } else if (std::error_code ec; std::filesystem::exists(file, ec) && access(file.c_str(), W_OK) != 0) {
    why = tr("the file can't be written");
  }
  if (!why.isEmpty()) {
    code->set_read_only(why, [file, copy_to]() -> Result<std::filesystem::path> {
      const std::filesystem::path dir = copy_to;
      std::error_code ec;
      std::filesystem::create_directories(dir, ec);
      std::filesystem::path to = dir / file.filename();
      for (int n = 2; std::filesystem::exists(to, ec); ++n) to = dir / (file.stem().string() + "_" + std::to_string(n) + file.extension().string());
      std::filesystem::copy_file(file, to, ec);
      if (ec) return fail(Errc::Io, "can't copy to " + to.string() + ": " + ec.message());
      // A Java script's class is named for its file (Ghidra compiles it so): renamed with it.
      if (file.extension() == ".java" && to.stem() != file.stem()) {
        std::string text;
        {
          std::ifstream in(to, std::ios::binary);
          text.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        }
        const std::string from_name = file.stem().string(), to_name = to.stem().string();
        const auto identifier = [](char ch) { return std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_' || ch == '$'; };
        for (std::size_t at = text.find("class " + from_name); at != std::string::npos; at = text.find("class " + from_name, at + 1)) {
          const std::size_t end = at + 6 + from_name.size();
          if ((at > 0 && identifier(text[at - 1])) || (end < text.size() && identifier(text[end]))) continue;
          text.replace(at + 6, from_name.size(), to_name);
          break;
        }
        std::ofstream out(to, std::ios::binary | std::ios::trunc);
        out << text;
        if (!out) return fail(Errc::Io, "can't write " + to.string());
      }
      return to;
    });
  }
  if (code->language() != CodeEditorTab::Language::Python) return;
  code->set_runner([this](const std::filesystem::path& script) {
    if (script_manager_ != nullptr) (void)script_manager_->run(QString::fromStdString(script.string()));
  });
  code->set_debugger([this](const std::filesystem::path& script) {
    if (script_manager_ != nullptr) (void)script_manager_->run(QString::fromStdString(script.string()), std::nullopt, true);
  });
  ScriptHost* host = &workspace_->scripts();
  code->set_checker([host, code](const QString& text, const std::filesystem::path& path, std::function<void(std::vector<CodeEditorTab::Problem>)> done) {
    auto connection = std::make_shared<QMetaObject::Connection>();
    const int ticket = host->check_syntax(text, QString::fromStdString(path.string()));
    *connection = QObject::connect(host, &ScriptHost::checked, code, [connection, ticket, done = std::move(done)](int answered, bool ok, int line, int column, const QString& message) {
      if (answered != ticket) return;
      QObject::disconnect(*connection);
      std::vector<CodeEditorTab::Problem> problems;
      if (!ok) problems.push_back({line, column, message});
      done(std::move(problems));
    });
  });
  code->set_completer([host, code](const QString& text, int line, int column, const std::filesystem::path& path, std::function<void(int, QStringList)> done) {
    auto connection = std::make_shared<QMetaObject::Connection>();
    const int ticket = host->complete_in(text, line, column, QString::fromStdString(path.string()));
    *connection = QObject::connect(host, &ScriptHost::completed, code, [connection, ticket, done = std::move(done)](int answered, int replaces, const QStringList& candidates) {
      if (answered != ticket) return;
      QObject::disconnect(*connection);
      done(replaces, candidates);
    });
  });
}

namespace {

/// The tab of a kind that `keys` is in, else the one in front if it's of that kind.
template <typename Tab>
Tab* tab_for(QWidget* keys, const EditorArea& editor) {
  for (QWidget* w = keys; w != nullptr; w = w->parentWidget()) {
    if (auto* tab = qobject_cast<Tab*>(w)) return tab;
  }
  return qobject_cast<Tab*>(editor.current_page());
}

/// The Function dialog's stack editor, while it's open.
FunctionStackTab* open_stack_editor() {
  for (QWidget* w : QApplication::topLevelWidgets()) {
    auto* dialog = qobject_cast<FunctionDialog*>(w);
    if (dialog != nullptr && dialog->isVisible() && dialog->stack_tab() != nullptr) return dialog->stack_tab();
  }
  return nullptr;
}

}  // namespace

CodeEditorTab* MainWindow::current_code_editor() const { return tab_for<CodeEditorTab>(QApplication::focusWidget(), *editor_); }

void MainWindow::add_code_editor_commands() {
  // The built-in editor's, in whichever of its tabs has the focus; keys in the keymaps.
  code_editor_scope_ = new QWidget(this);
  code_editor_scope_->hide();
  code_editor_scope_->setProperty("command_place", tr("Script editor"));
  commands_->set_need(QStringLiteral("code_editor."), tr("open a text editor first"), [this](QWidget* keys) { return tab_for<CodeEditorTab>(keys, *editor_) != nullptr; });
  const QString category = tr("Editor");
  const auto on = [this](std::function<void(CodeEditorTab&)> run) {
    return [this, run = std::move(run)] {
      if (CodeEditorTab* tab = current_code_editor()) run(*tab);
    };
  };
  commands_->add(QStringLiteral("code_editor.save"), tr("Save File"), category, on([](CodeEditorTab& t) { t.save_now(); }), "save", code_editor_scope_);
  commands_->add(QStringLiteral("code_editor.save_as"), tr("Save File As…"), category, on([](CodeEditorTab& t) { t.save_as_asked(); }), {}, code_editor_scope_);
  commands_->add(QStringLiteral("code_editor.revert"), tr("Revert File"), category, on([](CodeEditorTab& t) { t.revert(); }), "rotate-ccw", code_editor_scope_);
  commands_->add(QStringLiteral("code_editor.find"), tr("Find in File"), category, on([](CodeEditorTab& t) { t.show_find(false); }), "search", code_editor_scope_);
  commands_->add(QStringLiteral("code_editor.replace"), tr("Replace in File"), category, on([](CodeEditorTab& t) { t.show_find(true); }), "replace", code_editor_scope_);
  commands_->add(QStringLiteral("code_editor.go_to_line"), tr("Go to Line…"), category, on([](CodeEditorTab& t) { t.go_to_line_asked(); }), {}, code_editor_scope_);
  commands_->add(QStringLiteral("code_editor.toggle_comment"), tr("Toggle Comment"), category, on([](CodeEditorTab& t) { t.toggle_comment(); }), {}, code_editor_scope_);
  commands_->add(QStringLiteral("code_editor.complete"), tr("Complete Name"), category, on([](CodeEditorTab& t) { t.complete_now(); }), {}, code_editor_scope_);
  commands_->add(QStringLiteral("code_editor.run"), tr("Run Script"), category, on([](CodeEditorTab& t) { t.run(); }), {}, code_editor_scope_);
  commands_->add(QStringLiteral("code_editor.debug"), tr("Debug Script"), category, on([](CodeEditorTab& t) { t.debug(); }), {}, code_editor_scope_);
}

void MainWindow::add_type_editor_commands() {
  // The structure and union editors' actions: Ghidra's, with its keys in its keymap,
  // each working in whichever editor tab has the focus.
  type_editor_scope_ = new QWidget(this);
  type_editor_scope_->hide();
  type_editor_scope_->setProperty("command_place", tr("Type editor"));
  commands_->set_need(QStringLiteral("type_editor."), tr("open a type editor first"), [this](QWidget* keys) { return tab_for<TypeEditorTab>(keys, *editor_) != nullptr; });
  const QString category = tr("Type Editor");
  const auto on = [this](void (TypeEditorTab::*run)()) {
    return [this, run] {
      if (TypeEditorTab* tab = current_type_editor()) (tab->*run)();
    };
  };
  struct Spec {
    const char* id;
    const char* title;
    void (TypeEditorTab::*run)();
    const char* icon;
  };
  static const Spec kSpecs[] = {
      {"type_editor.apply", QT_TR_NOOP("Apply Editor Changes"), &TypeEditorTab::apply, "check"},
      {"type_editor.undo", QT_TR_NOOP("Undo Editor Change"), &TypeEditorTab::undo, "undo-2"},
      {"type_editor.redo", QT_TR_NOOP("Redo Editor Change"), &TypeEditorTab::redo, "redo-2"},
      {"type_editor.insert_undefined", QT_TR_NOOP("Insert Undefined Byte"), &TypeEditorTab::insert_undefined, "between-horizontal-start"},
      {"type_editor.move_up", QT_TR_NOOP("Move Components Up"), &TypeEditorTab::move_up, "arrow-up"},
      {"type_editor.move_down", QT_TR_NOOP("Move Components Down"), &TypeEditorTab::move_down, "arrow-down"},
      {"type_editor.clear", QT_TR_NOOP("Clear Components"), &TypeEditorTab::clear, "eraser"},
      {"type_editor.duplicate", QT_TR_NOOP("Duplicate Component"), &TypeEditorTab::duplicate, "copy"},
      {"type_editor.duplicate_multiple", QT_TR_NOOP("Duplicate Multiple of Component…"), &TypeEditorTab::duplicate_multiple, "copy-plus"},
      {"type_editor.delete", QT_TR_NOOP("Delete Components"), &TypeEditorTab::remove, "x"},
      {"type_editor.pointer", QT_TR_NOOP("Create Pointer"), &TypeEditorTab::create_pointer, "asterisk"},
      {"type_editor.array", QT_TR_NOOP("Create Array…"), &TypeEditorTab::create_array, "brackets"},
      {"type_editor.unpackage", QT_TR_NOOP("Unpackage Component"), &TypeEditorTab::unpackage, "ungroup"},
      {"type_editor.create_structure", QT_TR_NOOP("Create Structure from Selection…"), &TypeEditorTab::create_structure, "group"},
      {"type_editor.edit_field", QT_TR_NOOP("Edit Component Field"), &TypeEditorTab::edit_field, "pencil"},
      {"type_editor.edit_component", QT_TR_NOOP("Edit Component"), &TypeEditorTab::edit_component, "square-pen"},
      {"type_editor.hex", QT_TR_NOOP("Show Numbers in Hexadecimal"), &TypeEditorTab::toggle_hex, "hash"},
      {"type_editor.next_defined", QT_TR_NOOP("Go to Next Defined Type"), &TypeEditorTab::next_defined, "chevron-down"},
      {"type_editor.previous_defined", QT_TR_NOOP("Go to Previous Defined Type"), &TypeEditorTab::previous_defined, "chevron-up"},
      {"type_editor.jump_to_offset", QT_TR_NOOP("Jump to Offset…"), &TypeEditorTab::jump_to_offset, "corner-down-right"},
      {"type_editor.reload", QT_TR_NOOP("Reload Type"), &TypeEditorTab::reload, "refresh-cw"},
      {"type_editor.add_bitfield", QT_TR_NOOP("Add Bitfield…"), &TypeEditorTab::add_bitfield, "binary"},
      {"type_editor.edit_bitfield", QT_TR_NOOP("Edit Bitfield…"), &TypeEditorTab::edit_bitfield, "binary"},
      {"type_editor.field_settings", QT_TR_NOOP("Default Settings of the Field…"), &TypeEditorTab::field_settings, "sliders-horizontal"},
      {"type_editor.expand", QT_TR_NOOP("Show Members in Place"), &TypeEditorTab::expand, "chevron-right"},
      {"type_editor.collapse", QT_TR_NOOP("Hide Members in Place"), &TypeEditorTab::collapse, "chevron-left"},
      {"type_editor.private_copy", QT_TR_NOOP("Make a Private Copy Here"), &TypeEditorTab::private_copy, "files"},
      {"type_editor.split_union", QT_TR_NOOP("Split into a Union of Variants"), &TypeEditorTab::split_union, "split"},
      {"type_editor.evidence", QT_TR_NOOP("Show the Evidence"), &TypeEditorTab::toggle_evidence, "microscope"},
      {"type_editor.take_suggestion", QT_TR_NOOP("Take the Suggested Field"), &TypeEditorTab::take_suggestion, "lightbulb"},
      {"type_editor.take_all_suggestions", QT_TR_NOOP("Take Every Suggested Field"), &TypeEditorTab::take_all_suggestions, "list-plus"},
      {"type_editor.ask_ai", QT_TR_NOOP("Ask AI About the Type"), &TypeEditorTab::ask_ai, "sparkles"},
  };
  for (const Spec& spec : kSpecs) commands_->add(QString::fromLatin1(spec.id), tr(spec.title), category, on(spec.run), spec.icon, type_editor_scope_);
  const auto cycle = [this](int group) {
    return [this, group] {
      if (TypeEditorTab* tab = current_type_editor()) tab->cycle(group);
    };
  };
  commands_->add(QStringLiteral("type_editor.cycle_integer"), tr("Cycle: byte,word,dword,qword"), category, cycle(0), {}, type_editor_scope_);
  commands_->add(QStringLiteral("type_editor.cycle_float"), tr("Cycle: float,double,longdouble"), category, cycle(1), {}, type_editor_scope_);
  commands_->add(QStringLiteral("type_editor.cycle_char"), tr("Cycle: char,string,unicode"), category, cycle(2), {}, type_editor_scope_);
}

void MainWindow::add_stack_editor_commands() {
  // The Function dialog's stack editor: its actions as commands, so the keymaps bind them;
  // the dialog, a window of its own, takes their keys onto its table. Scoped to a hidden widget,
  // they never take a key in the main window; run from the palette, they act on the open dialog.
  stack_editor_scope_ = new QWidget(this);
  stack_editor_scope_->hide();
  stack_editor_scope_->setProperty("command_place", tr("Stack editor"));
  commands_->set_need(QStringLiteral("stack_editor."), tr("open a stack editor first"), [](QWidget*) { return open_stack_editor() != nullptr; });
  const QString category = tr("Stack Editor");
  const auto on = [](void (FunctionStackTab::*run)()) {
    return [run] {
      if (FunctionStackTab* stack = open_stack_editor()) (stack->*run)();
    };
  };
  struct Spec {
    const char* id;
    const char* title;
    void (FunctionStackTab::*run)();
  };
  static const Spec kSpecs[] = {
      {"stack_editor.undo", QT_TR_NOOP("Undo Stack Edit"), &FunctionStackTab::undo},
      {"stack_editor.redo", QT_TR_NOOP("Redo Stack Edit"), &FunctionStackTab::redo},
      {"stack_editor.clear", QT_TR_NOOP("Clear Stack Variables"), &FunctionStackTab::clear},
      {"stack_editor.delete", QT_TR_NOOP("Delete from the Stack Frame"), &FunctionStackTab::remove},
      {"stack_editor.pointer", QT_TR_NOOP("Create Pointer on the Stack"), &FunctionStackTab::create_pointer},
      {"stack_editor.array", QT_TR_NOOP("Create Array on the Stack…"), &FunctionStackTab::create_array},
      {"stack_editor.edit_component", QT_TR_NOOP("Edit Stack Variable's Type"), &FunctionStackTab::edit_component},
      {"stack_editor.hex", QT_TR_NOOP("Show Stack Numbers in Hexadecimal"), &FunctionStackTab::toggle_hex},
      {"stack_editor.expand", QT_TR_NOOP("Show or Hide What a Stack Variable Holds"), &FunctionStackTab::toggle_expanded},
      {"stack_editor.cycle_integer", QT_TR_NOOP("Stack Cycle: byte,word,dword,qword"), &FunctionStackTab::cycle_integer},
      {"stack_editor.cycle_float", QT_TR_NOOP("Stack Cycle: float,double,longdouble"), &FunctionStackTab::cycle_float},
      {"stack_editor.cycle_char", QT_TR_NOOP("Stack Cycle: char,string"), &FunctionStackTab::cycle_char},
  };
  for (const Spec& spec : kSpecs) commands_->add(QString::fromLatin1(spec.id), tr(spec.title), category, on(spec.run), {}, stack_editor_scope_);
}

void MainWindow::add_enum_editor_commands() {
  // The enum editor's actions (EnumEditorProvider's), working in whichever enum tab has the focus.
  enum_editor_scope_ = new QWidget(this);
  enum_editor_scope_->hide();
  enum_editor_scope_->setProperty("command_place", tr("Enum editor"));
  commands_->set_need(QStringLiteral("enum_editor."), tr("open an enum editor first"), [this](QWidget* keys) { return tab_for<EnumEditorTab>(keys, *editor_) != nullptr; });
  const QString category = tr("Enum Editor");
  const auto on = [this](void (EnumEditorTab::*run)()) {
    return [this, run] {
      if (EnumEditorTab* tab = current_enum_editor()) (tab->*run)();
    };
  };
  struct Spec {
    const char* id;
    const char* title;
    void (EnumEditorTab::*run)();
    const char* icon;
  };
  static const Spec kSpecs[] = {
      {"enum_editor.apply", QT_TR_NOOP("Apply Enum Changes"), &EnumEditorTab::apply, "check"},
      {"enum_editor.undo", QT_TR_NOOP("Undo Enum Change"), &EnumEditorTab::undo, "undo-2"},
      {"enum_editor.redo", QT_TR_NOOP("Redo Enum Change"), &EnumEditorTab::redo, "redo-2"},
      {"enum_editor.add", QT_TR_NOOP("Add Enum Value"), &EnumEditorTab::add_value, "plus"},
      {"enum_editor.delete", QT_TR_NOOP("Delete Enum Value"), &EnumEditorTab::delete_values, "x"},
      {"enum_editor.edit", QT_TR_NOOP("Edit Enum Value"), &EnumEditorTab::edit_value, "pencil"},
      {"enum_editor.hex", QT_TR_NOOP("Show Enum Values in Hex"), &EnumEditorTab::toggle_hex, "hash"},
      {"enum_editor.reload", QT_TR_NOOP("Reload Enum"), &EnumEditorTab::reload, "refresh-cw"},
      {"enum_editor.show_in_manager", QT_TR_NOOP("Show in Data Types"), &EnumEditorTab::show_in_manager, "braces"},
      {"enum_editor.ask_ai", QT_TR_NOOP("Ask AI About the Enum"), &EnumEditorTab::ask_ai, "sparkles"},
  };
  for (const Spec& spec : kSpecs) commands_->add(QString::fromLatin1(spec.id), tr(spec.title), category, on(spec.run), spec.icon, enum_editor_scope_);
}

EnumEditorTab* MainWindow::current_enum_editor() const { return tab_for<EnumEditorTab>(QApplication::focusWidget(), *editor_); }

void MainWindow::show_evidence_location(ProgramDocument* program, program::Address function, program::Address at) {
  // An evidence view's access: the program's listing at it, its decompiler beside.
  if (program == nullptr) return;
  ProgramTab* shown = workspace_->find_tab(program->path());
  if (shown == nullptr) {
    open_program(program->path(), OpenIn::Default);
    shown = workspace_->find_tab(program->path());
  }
  if (shown == nullptr) return;
  auto* window = qobject_cast<MainWindow*>(shown->window());
  if (window == nullptr) window = this;
  window->editor_->show_tab(shown);
  if (shown->view() != nullptr) shown->view()->go_to(at.valid() ? at : function);
  window->open_decompiler();
  window->raise();
}

TypeEditorTab* MainWindow::type_editor_for(ProgramDocument* program, ArchiveDocument* archive, std::int64_t id) const {
  for (EditorTab* tab : editor_->all_tabs()) {
    auto* t = qobject_cast<TypeEditorTab*>(tab);
    if (t == nullptr || t->original() != std::optional<std::int64_t>(id)) continue;
    if ((program != nullptr && t->target().program.get() == program) || (archive != nullptr && t->target().archive == archive)) return t;
  }
  return nullptr;
}

EnumEditorTab* MainWindow::enum_editor_for(ProgramDocument* program, ArchiveDocument* archive, std::int64_t id) const {
  for (EditorTab* tab : editor_->all_tabs()) {
    auto* t = qobject_cast<EnumEditorTab*>(tab);
    if (t == nullptr || t->original() != std::optional<std::int64_t>(id)) continue;
    if ((program != nullptr && t->target().program.get() == program) || (archive != nullptr && t->target().archive == archive)) return t;
  }
  return nullptr;
}

Result<int> MainWindow::stage_type_proposals(const ReviewRun::TypeTarget& target, const std::vector<ai::Proposal>& proposals) {
  TypeEditorTab::Target where;
  if (!target.program.isEmpty()) {
    where.program = workspace_->document(target.program);
    if (where.program == nullptr || !where.program->loaded()) return fail(Errc::InvalidArgument, "open " + target.program.toStdString() + " to stage its type's proposals");
  } else {
    for (ArchiveDocument* a : workspace_->archives().archives()) {
      if (a->location() == target.archive) where.archive = a;
    }
    if (where.archive == nullptr) return fail(Errc::InvalidArgument, "open the archive " + target.archive.toStdString() + " to stage its type's proposals");
  }
  edit::Editor* e = where.editor();
  if (e == nullptr) return fail(Errc::InvalidArgument, "it's closed");
  // The type by its path, else by its universal id (renamed since).
  std::optional<std::int64_t> id;
  if (const program::DataTypeRecord* t = e->types().listed_named(target.path)) id = t->id;
  if (!id) id = edit::same_type_in(e->types(), target.universal_id, target.is_enum ? program::TypeKind::Enum : program::TypeKind::Composite);
  if (!id) return fail(Errc::NotFound, "the type " + target.path + " is gone");
  ProgramDocument* program = where.program.get();
  ArchiveDocument* archive = where.archive;
  if (target.is_enum) {
    if (enum_editor_for(program, archive, *id) == nullptr) open_type_editor(program, archive, *id);
    EnumEditorTab* tab = enum_editor_for(program, archive, *id);
    if (tab == nullptr) return fail(Errc::InvalidArgument, "the enum's editor didn't open");
    editor_->show_tab(tab);
    return tab->stage_proposals(proposals);
  }
  if (type_editor_for(program, archive, *id) == nullptr) open_type_editor(program, archive, *id);
  TypeEditorTab* tab = type_editor_for(program, archive, *id);
  if (tab == nullptr) return fail(Errc::InvalidArgument, "the type's editor didn't open");
  editor_->show_tab(tab);
  return tab->stage_proposals(proposals);
}

void MainWindow::ask_ai_on_type(EditorTab* tab) {
  const auto subject_of = [this](EditorTab* on) {
    Result<AiTypeSubject> of = [on]() -> Result<AiTypeSubject> {
      if (auto* t = qobject_cast<TypeEditorTab*>(on)) return t->ai_subject();
      if (auto* t = qobject_cast<EnumEditorTab*>(on)) return t->ai_subject();
      return fail(Errc::InvalidArgument, "its editor is closed");
    }();
    if (!of) refuse(tr("ask about that"), of.error());
    return of;
  };
  const Result<AiTypeSubject> asked = subject_of(tab);
  if (!asked) return;
  // The type as it is once it's asked about: a question may have to be answered first.
  const auto go = [this, subject_of, tab = QPointer(tab)](const QString& profile) {
    const Result<AiTypeSubject> on = subject_of(tab);
    if (!on) return;
    auto started = workspace_->ai().work().run_type(on->target, on->subject, on->title, profile);
    if (!started) {
      if (ai_commands_ != nullptr) ai_commands_->cannot_ask(started.error());
      return;
    }
    // Its answer in the AI panel, as other runs'.
    if (ai_commands_ != nullptr) ai_commands_->reveal_answer(*started);
    say(tr("Asking the AI about %1…").arg(QString::fromStdString(on->target.path)));
  };
  const QString from = (asked->target.program.isEmpty() ? asked->target.archive : asked->target.program).section(QLatin1Char('/'), -1);
  const std::string role = workspace_->store().get(ai::keys::actions_profile, workspace_->session().context());
  if (ai_commands_ == nullptr || !ai_commands_->ask_first(role, from, go)) go({});
}

void MainWindow::watch_enum_editor(EnumEditorTab* tab) {
  for (QAction* a : commands_->actions()) {
    const QString id = CommandRegistry::id_of(a);
    if (id.startsWith(QStringLiteral("enum_editor."))) commands_->extend_scope(id, tab);
  }
  // Ask AI on it.
  hold_ai_surface(workspace_->ai().surfaces(), tab,
                  {"control:enum_editor.ask_ai", AiSurfaceKind::Control, [t = QPointer(tab)](bool on) {
                     if (t != nullptr) t->set_ai_available(on);
                   },
                   [t = QPointer(tab)] { return t != nullptr && shows(t->findChild<QWidget*>(QStringLiteral("EvidenceAskAi"))); }});
  connect(tab, &EnumEditorTab::ai_requested, this, [this, tab] { ask_ai_on_type(tab); });
  tab->set_evidence_programs([this] { return workspace_->open_documents(); });
  connect(tab, &EnumEditorTab::open_location, this, &MainWindow::show_evidence_location);
  const TypeEditorTab::Target& target = tab->target();
  if (target.program != nullptr) {
    connect(target.program.get(), &ProgramDocument::edited, tab, [tab](ProgramDocument::Touched touched) {
      if (touched.types) tab->target_changed();
    });
  }
  if (target.archive != nullptr) {
    connect(target.archive, &ArchiveDocument::changed, tab, &EnumEditorTab::target_changed);
    connect(target.archive, &QObject::destroyed, this, [this, tab = QPointer<EnumEditorTab>(tab)] {
      if (tab == nullptr) return;
      detach(tab);
      editor_->take_tab(tab);
      tab->deleteLater();
      after_tabs_changed();
    });
  }
  connect(tab, &EnumEditorTab::message, this, [this](const QString& text) { say(text); });
  connect(tab, &EnumEditorTab::show_type_requested, this, [this, tab](const QString& path) {
    DataTypesPanel* panel = panels_ != nullptr ? panels_->data_types() : nullptr;
    if (panel == nullptr) return;
    const TypeEditorTab::Target& t = tab->target();
    if (!panel->reveal(t.program.get(), t.archive, path.toStdString())) refuse(tr("%1 isn't in the Data Types panel yet").arg(path));
  });
}

void MainWindow::open_enum_editor(ProgramDocument* program, ArchiveDocument* archive, std::unique_ptr<changeset::EnumSession> session) {
  TypeEditorTab::Target target;
  if (program != nullptr) target.program = workspace_->document(program->path());
  target.archive = archive;
  const bool is_new = session->is_new();
  auto* tab = new EnumEditorTab(std::move(target), std::move(session), store_);
  watch_enum_editor(tab);
  attach(tab);
  editor_->add_tab(tab);
  editor_->open_tab(tab);
  if (is_new) tab->focus_view();  // its name, wherever the keyboard was
}

TypeEditorTab* MainWindow::current_type_editor() const { return tab_for<TypeEditorTab>(QApplication::focusWidget(), *editor_); }

void MainWindow::watch_type_editor(TypeEditorTab* tab) {
  for (QAction* a : commands_->actions()) {
    const QString id = CommandRegistry::id_of(a);
    if (id.startsWith(QStringLiteral("type_editor."))) commands_->extend_scope(id, tab);
  }
  tab->set_type_sources([this](const std::string& name) -> const program::DataTypeManager* {
    for (ArchiveDocument* a : workspace_->archives().archives()) {
      if (name == "archive:" + a->location().toStdString()) return &a->types();
    }
    return nullptr;
  });
  const TypeEditorTab::Target& target = tab->target();
  if (target.program != nullptr) {
    connect(target.program.get(), &ProgramDocument::edited, tab, [tab](ProgramDocument::Touched touched) {
      if (touched.types) tab->target_changed();
    });
  }
  if (target.archive != nullptr) {
    connect(target.archive, &ArchiveDocument::changed, tab, &TypeEditorTab::target_changed);
    // The archive gone, its editors go (closing it asks about their staged edits first).
    connect(target.archive, &QObject::destroyed, this, [this, tab = QPointer<TypeEditorTab>(tab)] {
      if (tab == nullptr) return;
      detach(tab);
      editor_->take_tab(tab);
      tab->deleteLater();
      after_tabs_changed();
    });
  }
  connect(tab, &TypeEditorTab::message, this, [this](const QString& text) { say(text); });
  // Ask AI on it.
  hold_ai_surface(workspace_->ai().surfaces(), tab,
                  {"control:type_editor.ask_ai", AiSurfaceKind::Control, [t = QPointer(tab)](bool on) {
                     if (t != nullptr) t->set_ai_available(on);
                   },
                   [t = QPointer(tab)] { return t != nullptr && shows(t->findChild<QWidget*>(QStringLiteral("EvidenceAskAi"))); }});
  connect(tab, &TypeEditorTab::ai_requested, this, [this, tab] { ask_ai_on_type(tab); });
  // A field renamed: its copies'.
  connect(tab, &TypeEditorTab::fields_renamed, this, [this, tab](qint64 type, const std::vector<TypeEditorTab::FieldRename>& renames) {
    offer_rename_in_copies(tab->target(), type, renames);
  });
  // The evidence view: an archive's type's evidence from the open programs; an
  // access double-clicked shows its function's decompiler at it.
  tab->set_evidence_programs([this] { return workspace_->open_documents(); });
  connect(tab, &TypeEditorTab::open_location, this, &MainWindow::show_evidence_location);
  connect(tab, &TypeEditorTab::edit_type_requested, this, [this, tab](const QString& path) {
    const TypeEditorTab::Target& t = tab->target();
    edit::Editor* e = t.editor();
    if (e == nullptr) return;
    const program::DataTypeRecord* r = e->types().listed_named(path.toStdString());
    if (r == nullptr) {
      refuse(tr("Couldn't edit %1: the type isn't there").arg(path));
      return;
    }
    open_type_editor(t.program.get(), t.archive, r->id);
  });
}

void MainWindow::open_type_editor(ProgramDocument* program, ArchiveDocument* archive, std::int64_t id) {
  TypeEditorTab::Target target;
  if (program != nullptr) target.program = workspace_->document(program->path());
  target.archive = archive;
  if (target.program == nullptr && target.archive == nullptr) return;
  // One tab a type.
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* t = qobject_cast<TypeEditorTab*>(tab); t != nullptr && t->target().same(target) && t->original() == std::optional<std::int64_t>(id)) {
      editor_->open_tab(t);
      return;
    }
    if (auto* t = qobject_cast<EnumEditorTab*>(tab); t != nullptr && t->target().same(target) && t->original() == std::optional<std::int64_t>(id)) {
      editor_->open_tab(t);
      return;
    }
  }
  edit::Editor* e = target.editor();
  if (e == nullptr) return;
  if (const program::DataTypeRecord* r = e->types().find(id); r != nullptr && r->kind == program::TypeKind::Typedef) {
    // A typedef in a small dialog of its own.
    TypedefDialog dialog(target, id, {}, this);
    dialog.exec();
    return;
  }
  if (const program::DataTypeRecord* r = e->types().find(id); r != nullptr && r->kind == program::TypeKind::FunctionDef) {
    // editFunctionSignature: Edit Function Signature, a dialog rather than a tab.
    FunctionDefinitionDialog dialog(target, id, e->types().type_category(id), this);
    dialog.exec();
    return;
  }
  if (const program::DataTypeRecord* r = e->types().find(id); r != nullptr && r->kind == program::TypeKind::Enum) {
    // The type was just found as an enum, all its session checks.
    auto values = changeset::EnumSession::open(*e, id);
    if (!values) return;
    open_enum_editor(program, archive, std::move(*values));
    return;
  }
  const QString type_name = QString::fromStdString(e->types().display_name(id));
  // Pointers, arrays and built-ins have no editor.
  if (const program::DataTypeRecord* r = e->types().find(id); (r != nullptr ? r->kind : program::type_kind(id)) != program::TypeKind::Composite) {
    refuse(tr("%1 has no editor").arg(type_name));
    return;
  }
  auto session = changeset::TypeSession::open(*e, id);
  if (!session) {
    notify_error(this, tr("Couldn't open %1 in the type editor").arg(type_name), QString::fromStdString(session.error().message));
    return;
  }
  auto* tab = new TypeEditorTab(std::move(target), std::move(*session), store_);
  watch_type_editor(tab);
  attach(tab);
  editor_->add_tab(tab);
  editor_->open_tab(tab);
}

void MainWindow::open_type_compare(ProgramDocument* left_program, ArchiveDocument* left_archive, std::int64_t left_id, ProgramDocument* right_program,
                                   ArchiveDocument* right_archive, std::int64_t right_id) {
  const TypeCompareTab::Ref left{left_program, left_archive, left_id}, right{right_program, right_archive, right_id};
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* t = qobject_cast<TypeCompareTab*>(tab); t != nullptr && t->shows(left, right)) {
      editor_->open_tab(t);
      return;
    }
  }
  auto* tab = new TypeCompareTab(left, right, code_font(store_));
  editor_->add_tab(tab);
  editor_->show_tab(tab);
}

void MainWindow::offer_rename_in_copies(const TypeEditorTab::Target& where, std::int64_t type, const std::vector<TypeEditorTab::FieldRename>& renames) {
  const std::string mode = store_.get(keys::rename_in_copies);
  if (mode == "never" || renames.empty()) return;
  std::vector<TypeEditorTab::Target> open;
  for (const std::shared_ptr<ProgramDocument>& doc : workspace_->open_documents()) open.push_back(TypeEditorTab::Target{doc, nullptr});
  for (ArchiveDocument* a : workspace_->archives().archives()) open.push_back(TypeEditorTab::Target{nullptr, a});
  std::vector<CopiesBar::Copy> copies = CopiesBar::find(where, type, renames, open);
  if (copies.empty()) return;
  if (mode == "always") {
    if (std::ranges::any_of(copies, [](const CopiesBar::Copy& c) { return c.ticked; })) say(CopiesBar::rename(copies));
    return;
  }
  copies_bar_->offer(std::move(copies));
}

void MainWindow::open_duplicates(ProgramDocument* program, ArchiveDocument* archive, const QString& category) {
  TypeEditorTab::Target target;
  if (program != nullptr) target.program = workspace_->document(program->path());
  target.archive = archive;
  if (target.editor() == nullptr) return;
  const std::string under = category.isEmpty() ? std::string("/") : category.toStdString();
  for (EditorTab* tab : editor_->all_tabs()) {
    if (auto* t = qobject_cast<DuplicatesTab*>(tab); t != nullptr && t->target().same(target) && t->category() == under) {
      t->refresh();
      editor_->open_tab(t);
      return;
    }
  }
  auto* tab = new DuplicatesTab(std::move(target), under, store_, code_font(store_));
  connect(tab, &DuplicatesTab::message, this, [this](const QString& text) { say(text); });
  editor_->add_tab(tab);
  editor_->show_tab(tab);
}

void MainWindow::compare_with() {
  // The C's function where the C is in front, else the one at the listing's cursor.
  std::shared_ptr<ProgramDocument> here;
  const program::Function* f = nullptr;
  if (const auto* c = qobject_cast<DecompilerTab*>(editor_->current_page()); c != nullptr && c->function() != nullptr) {
    here = c->document();
    f = c->function();
  } else {
    const ProgramTab* listing = editor_->current_tab();
    if (listing == nullptr || listing->view() == nullptr || listing->document() == nullptr || !listing->document()->loaded()) {
      refuse(tr("Compare Functions starts from the function at the listing's cursor: there's no listing"));
      return;
    }
    here = listing->document();
    f = here->listing().function_containing(listing->view()->cursor_address());
  }
  if (here == nullptr || !here->loaded() || f == nullptr) {
    refuse(tr("Compare Functions starts from the function at the cursor: the cursor isn't in one"));
    return;
  }
  // Every open program's functions, the other programs' first, then this one's; typing filters
  // by name, address or program.
  std::vector<std::shared_ptr<ProgramDocument>> documents;
  for (const auto& d : workspace_->open_documents()) {
    if (d->loaded() && d != here) documents.push_back(d);
  }
  documents.push_back(here);
  const listing::ListingModel& model = here->listing();
  const QString function = f->symbol != nullptr ? QString::fromStdString(model.symbols().shown_name(*f->symbol)) : QString::fromStdString(program::ghidra_address_string(f->entry));
  Pick k;
  k.title = tr("Compare %1 with which function?").arg(function);
  k.what = tr("function(s)");
  k.code = true;
  std::vector<std::pair<std::shared_ptr<ProgramDocument>, program::Address>> targets;
  for (const auto& d : documents) {
    listing::ListingModel& m = d->listing();
    for (const auto& [entry, other] : m.functions().entries()) {
      if (other->symbol == nullptr) continue;
      k.rows.push_back(pick_row(QString::fromStdString(m.symbols().name(*other->symbol)), QString::fromStdString(program::ghidra_address_string(entry)), d->name()));
      targets.emplace_back(d, entry);
    }
  }
  // Lit at first: the function of the same name in another program, where there's one.
  if (f->symbol != nullptr) {
    const QString same = QString::fromStdString(model.symbols().name(*f->symbol));
    for (std::size_t i = 0; i < targets.size(); ++i) {
      if (targets[i].first != here && k.rows[i].title == same) {
        k.current = static_cast<int>(i);
        break;
      }
    }
  }
  const std::optional<int> chosen = pick(this, k);
  if (!chosen) return;
  const auto& [other, entry] = targets[static_cast<std::size_t>(*chosen)];
  (void)open_compare(here, f->entry, other, entry);
}

CompareTab* MainWindow::open_compare(std::shared_ptr<ProgramDocument> a, program::Address fa, std::shared_ptr<ProgramDocument> b, program::Address fb) {
  auto* tab = new CompareTab(store_, code_font(store_));
  tab->set_side(0, std::move(a), fa);
  tab->set_side(1, std::move(b), fb);
  watch_compare(*commands_, tab);
  editor_->add_tab(tab);
  editor_->show_tab(tab);
  return tab;
}

void MainWindow::diff_against(const QString& chosen) {
  ProgramTab* listing = editor_->current_tab();
  if (listing == nullptr || listing->document() == nullptr || !listing->document()->loaded()) {
    refuse(tr("Diff Against… diffs the listing's program: there's no listing"));
    return;
  }
  const std::shared_ptr<ProgramDocument> a = listing->document();
  // A quick pick of what to diff with; diffing changes nothing. A program named already (the
  // project panel's Diff) goes straight to its diff. Align by and Kinds are on the diff's tab.
  std::vector<DiffSource> sources = diff_sources(*workspace_, a);
  std::optional<DiffSource> source;
  if (!chosen.isEmpty()) {
    const auto named = std::ranges::find_if(sources, [&](const DiffSource& s) { return s.kind == DiffSource::Kind::Program && s.path == chosen; });
    if (named != sources.end()) source = *named;
  }
  if (!source) {
    Pick k;
    k.title = tr("Diff %1 against what?").arg(a->name());
    k.icon = "diff";
    k.what = tr("source(s)");
    for (const DiffSource& s : sources) k.rows.push_back({s.title, s.quiet, s.trail});
    const std::optional<int> got = pick(this, k);
    if (!got) return;
    source = sources[static_cast<std::size_t>(*got)];
  }
  using Source = DiffSource::Kind;
  if (source->kind == Source::Gzf) {
    source->file = QFileDialog::getOpenFileName(this, tr("Diff %1 against a .gzf").arg(a->name()), {}, tr("Ghidra zip files (*.gzf)"));
    if (source->file.isEmpty()) return;
  }
  const DiffSession::Options options = diff_options(store_);
  // The other program: one open, else read as it's saved, read-only, without a tab of its own.
  std::shared_ptr<ProgramDocument> b;
  if (source->kind == Source::Program) b = workspace_->document(source->path);
  if (b == nullptr || !b->loaded()) {
    ProgramDocument::Snapshot snapshot;
    snapshot.kind = source->kind == Source::Backup    ? ProgramDocument::Snapshot::Kind::Backup
                    : source->kind == Source::Version ? ProgramDocument::Snapshot::Kind::Version
                    : source->kind == Source::Gzf     ? ProgramDocument::Snapshot::Kind::Gzf
                                                    : ProgramDocument::Snapshot::Kind::LastSave;
    snapshot.number = source->number;
    snapshot.file = source->file.toStdString();
    b = std::shared_ptr<ProgramDocument>(ProgramDocument::open_snapshot(store_, session_->project(), source->path.toStdString(), snapshot));
  }
  if (b->loaded()) {
    (void)open_diff(a, b, options.align, options.kinds);
    return;
  }
  say_opening(this, b.get());
  connect(b.get(), &ProgramDocument::ready, this, [this, a, b, options] { (void)open_diff(a, b, options.align, options.kinds); }, Qt::SingleShotConnection);
  connect(b.get(), &ProgramDocument::failed, this, [this, b](const QString& why) { notify_failure(this, tr("Couldn't open %1").arg(b->name()), plain_cause(why), why); },
          Qt::SingleShotConnection);
}

ProgramDiffTab* MainWindow::open_diff(std::shared_ptr<ProgramDocument> a, std::shared_ptr<ProgramDocument> b, diff::DiffAlign align, std::vector<diff::DiffKind> kinds) {
  // A program still opening, or one that couldn't be, has no listing to show or diff.
  if (a == nullptr || b == nullptr || !a->loaded() || !b->loaded()) return nullptr;
  DiffSession::Options options;
  options.align = align;
  options.kinds = std::move(kinds);
  auto session = std::make_shared<DiffSession>(store_, *workspace_, &workspace_->ai().work(), std::move(a), std::move(b), std::move(options));
  // Diffed in the background: the tab opens at once and says so; a failure is its toast.
  session->compute();
  auto* tab = new ProgramDiffTab(*workspace_, session);
  editor_->add_tab(tab);
  editor_->show_tab(tab);
  differences_->set_session(session.get());
  if (differences_dock_->isClosed()) differences_dock_->toggleView(true);
  return tab;
}

void MainWindow::match_programs() {
  ProgramTab* listing = editor_->current_tab();
  if (listing == nullptr || listing->document() == nullptr || !listing->document()->loaded()) {
    refuse(tr("Match Programs matches the listing's program with another: there's no listing"));
    return;
  }
  const std::shared_ptr<ProgramDocument> here = listing->document();
  // The open programs, then the project's others, their folder beside; the program itself last.
  std::vector<DiffSource> others = diff_sources(*workspace_, here);
  std::erase_if(others, [](const DiffSource& s) { return s.kind != DiffSource::Kind::Program; });
  Pick k;
  k.title = tr("Match %1's functions with which program?").arg(here->name());
  k.what = tr("program(s)");
  for (const DiffSource& s : others) k.rows.push_back(pick_row(s.title, s.quiet, s.trail));
  k.rows.push_back(pick_row(here->name(), QString::fromStdString(project::split_path(here->path().toStdString()).first), tr("itself")));
  const std::optional<int> chosen = pick(this, k);
  if (!chosen) return;
  if (static_cast<std::size_t>(*chosen) == others.size()) {
    (void)open_matches(here, here);
    return;
  }
  const QString path = others[static_cast<std::size_t>(*chosen)].path;
  std::shared_ptr<ProgramDocument> other = workspace_->opened(path);
  // One that isn't open opens in a tab, the matches over it once it's read.
  if (other == nullptr) other = add_program_tab(path)->document();
  if (other == nullptr) return;
  if (other->loaded()) {
    (void)open_matches(here, other);
    return;
  }
  connect(other.get(), &ProgramDocument::ready, this, [this, here, w = std::weak_ptr<ProgramDocument>(other)] {
    if (const std::shared_ptr<ProgramDocument> d = w.lock()) (void)open_matches(here, d);
  }, Qt::SingleShotConnection);
}

MatchesTab* MainWindow::open_matches(std::shared_ptr<ProgramDocument> a, std::shared_ptr<ProgramDocument> b) {
  for (EditorTab* t : editor_->all_tabs()) {
    if (auto* m = qobject_cast<MatchesTab*>(t); m != nullptr && m->document(0) == a && m->document(1) == b) {
      editor_->open_tab(m);
      return m;
    }
  }
  MatchesTab::Host host;
  host.project = [this] { return session_->project(); };
  host.work = &workspace_->ai().work();
  host.cannot_ask = [this](const Error& why) {
    if (ai_commands_ != nullptr) ai_commands_->cannot_ask(why);
  };
  auto* tab = new MatchesTab(store_, std::move(host), code_font(store_), std::move(a), std::move(b));
  connect(tab, &MatchesTab::message, this, [this](const QString& text) { say(text); });
  watch_matches(*commands_, tab);
  editor_->add_tab(tab);
  editor_->show_tab(tab);
  return tab;
}

void MainWindow::new_type_editor(ProgramDocument* program, ArchiveDocument* archive, const QString& kind, const QString& category) {
  const bool is_union = kind == QStringLiteral("union");
  if (kind == QStringLiteral("function") || kind == QStringLiteral("typedef")) {
    // createNewFunctionDefinition: the dialog of a new one, made by Create and selected then.
    TypeEditorTab::Target target;
    if (program != nullptr) target.program = workspace_->document(program->path());
    target.archive = archive;
    if (target.editor() == nullptr) return;
    const std::string in = category.isEmpty() ? std::string("/") : category.toStdString();
    std::string made;
    if (kind == QStringLiteral("typedef")) {
      TypedefDialog dialog(std::move(target), std::nullopt, in, this);
      if (dialog.exec() == QDialog::Accepted) made = dialog.path();
    } else {
      FunctionDefinitionDialog dialog(std::move(target), std::nullopt, in, this);
      if (dialog.exec() == QDialog::Accepted) made = dialog.applied_path();
    }
    if (!made.empty()) (void)program_panels().data_types()->reveal(program, archive, made);
    return;
  }
  TypeEditorTab::Target target;
  if (program != nullptr) target.program = workspace_->document(program->path());
  target.archive = archive;
  edit::Editor* e = target.editor();
  if (e == nullptr) return;
  // Named as Ghidra names a new one: struct, struct_1, ... free in the category.
  std::vector<std::string> path;
  const std::string text = category.toStdString();
  for (std::size_t at = 1; at < text.size();) {
    const std::size_t slash = text.find('/', at);
    path.push_back(text.substr(at, slash == std::string::npos ? std::string::npos : slash - at));
    if (slash == std::string::npos) break;
    at = slash + 1;
  }
  const std::string base = kind.toStdString();
  std::string name = base;
  const auto taken = [&](const std::string& n) { return e->types().listed_named((text == "/" ? std::string() : text) + "/" + n) != nullptr; };
  for (int i = 1; taken(name); ++i) name = base + "_" + std::to_string(i);
  if (kind == QStringLiteral("enum")) {
    // Size 1, made only when it applies (createNewEnum).
    // A new enum's session is always made.
    auto values = changeset::EnumSession::open_new(*e, text.empty() ? "/" : text, name);
    if (!values) return;
    open_enum_editor(program, archive, std::move(*values));
    return;
  }
  auto session = changeset::TypeSession::open_new(*e, is_union, path, name);
  if (!session) {
    const QString in = text.empty() ? QStringLiteral("/") : category;
    notify_error(this, is_union ? tr("Couldn't start a new union in %1").arg(in) : tr("Couldn't start a new structure in %1").arg(in), QString::fromStdString(session.error().message));
    return;
  }
  auto* tab = new TypeEditorTab(std::move(target), std::move(*session), store_);
  watch_type_editor(tab);
  attach(tab);
  editor_->add_tab(tab);
  editor_->show_tab(tab);
  tab->focus_view();  // its name, wherever the keyboard was
}

void MainWindow::load_libraries() {
  project::Project* project = session_->writable_project();
  ProgramTab* tab = editor_->current_tab();
  if (project == nullptr || tab == nullptr || refused_while_archived(tr("load the libraries"))) return;
  const std::shared_ptr<ProgramDocument> document = tab->document();
  if (document == nullptr || !document->loaded()) return;
  // ImporterUtilities.showLoadLibrariesDialog's refusals, then the sheet.
  if (document->analyzing()) {
    Note tasks;
    tasks.action = tr("Show tasks");
    tasks.act = [w = QPointer<MainWindow>(this)] {
      if (w == nullptr) return;
      if (w->tasks_dock_->isClosed()) w->tasks_dock_->toggleView(true);
      (void)w->focus_panel(w->tasks_dock_);
    };
    notify(this, tr("%1 is being analyzed: load its libraries when that's done").arg(document->name()), Tone::Warning, std::move(tasks));
    return;
  }
  if (!document->read_only_reason().isEmpty()) {
    refuse(refusal_text(tr("change %1").arg(document->name()), document->read_only_reason()));
    return;
  }
  const auto discovery = ghidra_env::discover(store_);
  if (!discovery.selected) {
    notify(this, tr("Loading libraries needs a Ghidra install, and none was found"), Tone::Warning, open_settings_note(this, ghidra_env::keys::install_dir.name));
    return;
  }
  auto services = import_services(discovery.selected->root, discovery.selected->profile);
  if (!services) {
    notify_error(this, tr("Couldn't read the Ghidra install's languages"),
                 tr("Loading libraries needs them. Check that ghidra.install_dir names a whole Ghidra install of a version Geryon knows.") + QStringLiteral("\n\n") +
                     QString::fromStdString(services.error().message),
                 open_settings_note(this, ghidra_env::keys::install_dir.name));
    return;
  }
  const importer::Importer importer((*services)->languages, (*services)->opinions, *(*services)->profile, db::store_options(store_), (*services)->root);
  auto plan = importer.library_plan(document->program());
  if (!plan) {
    notify(this, tr("%1 can't load libraries: %2").arg(document->name(), library_refusal(plan.error().message)), Tone::Warning);
    return;
  }
  const settings::Context context = session_->context();
  LoadLibrariesDialog dialog(*project, importer, store_.get(importer::keys::library_search_paths, context),
                             {{document->path().toStdString(), &document->program(), &document->listing()}}, std::move(*plan), this);
  if (dialog.exec() != QDialog::Accepted) return;
  // What's left to fail is the load itself, which takes nothing with it.
  if (const QString why = load_libraries_with(document, dialog.options()); !why.isEmpty()) {
    notify_error(this, tr("Couldn't load libraries for %1").arg(document->name()), tr("%1 is as it was.").arg(document->name()) + QStringLiteral("\n\n") + why);
  }
}

void MainWindow::load_libraries_for(const QStringList& paths) {
  if (refused_while_archived(tr("load the libraries"))) return;
  // Each program's document, read if it isn't yet; the sheet once they all are.
  struct Pending {
    std::vector<std::shared_ptr<ProgramDocument>> documents;
    QPointer<QObject> watch;
    bool shown = false;
  };
  auto pending = std::make_shared<Pending>();
  for (const QString& path : paths) {
    if (auto d = workspace_->document(path)) pending->documents.push_back(std::move(d));
  }
  if (pending->documents.empty()) return;
  const auto ready = [this, pending]() {
    if (pending->shown || std::ranges::any_of(pending->documents, [](const auto& d) { return !d->loaded(); })) return;
    pending->shown = true;
    if (pending->watch) pending->watch->deleteLater();
    project::Project* project = session_->writable_project();
    if (project == nullptr) return;
    const auto discovery = ghidra_env::discover(store_);
    if (!discovery.selected) {
      notify(this, tr("Loading libraries needs a Ghidra install, and none was found"), Tone::Warning, open_settings_note(this, ghidra_env::keys::install_dir.name));
      return;
    }
    auto services = import_services(discovery.selected->root, discovery.selected->profile);
    if (!services) {
      notify_error(this, tr("Couldn't read the Ghidra install's languages"),
                   tr("Loading libraries needs them. Check that ghidra.install_dir names a whole Ghidra install of a version Geryon knows.") + QStringLiteral("\n\n") +
                       QString::fromStdString(services.error().message),
                   open_settings_note(this, ghidra_env::keys::install_dir.name));
      return;
    }
    const importer::Importer importer((*services)->languages, (*services)->opinions, *(*services)->profile, db::store_options(store_), (*services)->root);
    // The first program's plan: the options are the loader's, which programs of a format share.
    std::vector<LoadLibrariesDialog::Target> targets;
    std::optional<importer::LibraryPlan> plan;
    std::vector<std::pair<QString, QString>> refused;  // each program refused, and why
    for (const auto& d : pending->documents) {
      auto p = importer.library_plan(d->program());
      if (!p) {
        refused.emplace_back(d->name(), library_refusal(p.error().message));
        continue;
      }
      if (!plan) plan = std::move(*p);
      targets.push_back({d->path().toStdString(), &d->program(), &d->listing()});
    }
    // A line each, by name: what kept a program's libraries out.
    QStringList problems;
    for (const auto& [name, why] : refused) problems << tr("%1: %2").arg(name, why);
    if (!plan) {
      if (refused.size() == 1) {
        notify(this, tr("%1 can't load libraries: %2").arg(refused.front().first, refused.front().second), Tone::Warning);
      } else {
        Note lines;
        lines.details = problems.join(QLatin1Char('\n'));
        notify(this, tr("None of the %1 programs can load libraries").arg(refused.size()), Tone::Warning, std::move(lines));
      }
      return;
    }
    LoadLibrariesDialog dialog(*project, importer, store_.get(importer::keys::library_search_paths, session_->context()), targets, std::move(*plan), this);
    if (dialog.exec() != QDialog::Accepted) return;
    std::vector<std::shared_ptr<ProgramDocument>> not_saved;  // their libraries loaded, the save failed
    for (const auto& d : pending->documents) {
      if (std::ranges::none_of(targets, [&](const auto& t) { return t.program == &d->program(); })) continue;
      if (const QString why = load_libraries_with(d, dialog.options()); !why.isEmpty()) {
        problems << tr("%1: %2").arg(d->name(), why);
        continue;
      }
      // One no tab shows has nobody to save it: it's saved now.
      if (workspace_->find_tab(d->path()) == nullptr) {
        if (auto saved = d->save(); !saved) {
          problems << tr("%1: its libraries loaded, but it couldn't be saved: %2").arg(d->name(), QString::fromStdString(saved.error().message));
          not_saved.push_back(d);
        }
      }
    }
    if (problems.isEmpty()) return;
    // Those that couldn't be saved can be saved again from the toast, so their libraries aren't lost.
    Note retry;
    if (!not_saved.empty()) {
      retry.action = tr("Retry saving");
      retry.act = [w = QPointer<MainWindow>(this), not_saved] {
        if (w == nullptr) return;
        QStringList failed;
        for (const auto& d : not_saved) {
          if (auto saved = d->save(); !saved) failed << tr("%1: %2").arg(d->name(), QString::fromStdString(saved.error().message));
        }
        if (failed.isEmpty()) {
          notify(w.data(), not_saved.size() == 1 ? tr("Saved %1").arg(not_saved.front()->name()) : tr("Saved %1 programs").arg(not_saved.size()), Tone::Success);
        } else {
          notify_error(w.data(), tr("Couldn't save %n program(s)", nullptr, static_cast<int>(failed.size())), failed.join(QLatin1Char('\n')));
        }
      };
    }
    const std::size_t total = pending->documents.size();
    const std::size_t not_loaded = static_cast<std::size_t>(problems.size()) - not_saved.size();
    QString title;
    if (not_loaded == 0) {
      title = not_saved.size() == 1 ? tr("Couldn't save %1").arg(not_saved.front()->name()) : tr("Couldn't save %1 programs").arg(not_saved.size());
    } else if (total == 1) {
      title = tr("Couldn't load libraries for %1").arg(pending->documents.front()->name());
    } else {
      title = tr("Libraries for %1 of %2 programs weren't loaded").arg(not_loaded).arg(total);
    }
    notify_error(this, title, problems.join(QLatin1Char('\n')), std::move(retry));
  };
  if (std::ranges::all_of(pending->documents, [](const auto& d) { return d->loaded(); })) return ready();
  pending->watch = new QObject(this);
  connect(workspace_, &Workspace::document_ready, pending->watch, [ready](const QString&) { QTimer::singleShot(0, ready); });
}

QString MainWindow::load_libraries_with(const std::shared_ptr<ProgramDocument>& document, std::optional<std::vector<loaders::Option>> options) {
  project::Project* project = session_->writable_project();
  if (project == nullptr) return tr("The project is read-only");
  const auto discovery = ghidra_env::discover(store_);
  if (!discovery.selected) return tr("No Ghidra install: set ghidra.install_dir");
  auto services = import_services(discovery.selected->root, discovery.selected->profile);
  if (!services) return QString::fromStdString(services.error().message);
  const importer::Importer importer((*services)->languages, (*services)->opinions, *(*services)->profile, db::store_options(store_), (*services)->root);
  importer::ImportRequest request;
  request.options = std::move(options);
  const settings::Context context = session_->context();
  const auto release = discovery.selected->properties.find("application.release.name");
  importer::apply_settings(request, store_, context, discovery.selected->root, discovery.selected->version,
                           release != discovery.selected->properties.end() ? release->second : std::string());
  if (request.options && request.options->empty()) request.options.reset();
  session_->set_busy(true);
  struct Idle {
    ProjectSession& session;
    ~Idle() { session.set_busy(false); }
  } idle{*session_};
  QApplication::setOverrideCursor(Qt::WaitCursor);
  Result<importer::ImportResult> result = fail(Errc::Internal, "not loaded");
  auto done = document->edit_in_steps([&](edit::Editor& e, const program::Program& p, listing::ListingModel& m) -> Result<db::Changes> {
    db::Changes changed;
    result = importer.load_libraries(*project, e, p, m, document->path().toStdString(), request, &changed);
    if (!result) return std::unexpected(result.error());
    return changed;
  });
  QApplication::restoreOverrideCursor();
  if (!done) return QString::fromStdString(done.error().message);
  session_->touched();
  // The dialog's Results: the libraries made, then the log.
  std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> rows;
  for (const importer::ImportedProgram& made : result->programs) {
    auto summary = importer.summary(*project, made.path);
    rows.emplace_back(made.path, summary ? std::move(*summary) : std::vector<std::pair<std::string, std::string>>{});
  }
  if (result->log.empty() && rows.empty()) {
    refuse(tr("%1 has no libraries").arg(document->name()));
  } else if (!quiet_load_libraries_) {
    // A toast says how many; the results, each library's facts and the log, behind it.
    const std::size_t count = result->programs.size();
    const auto missing = static_cast<std::size_t>(std::ranges::count(result->log, std::string("Library not found.")));
    Note note;
    note.action = tr("Show log");
    note.act = [w = QPointer<MainWindow>(this), rows, log = result->log] {
      if (w != nullptr) show_import_summary(w.data(), rows, log);
    };
    const QString loaded = tr("Loaded %n librar(ies) for %1", nullptr, static_cast<int>(count)).arg(document->name());
    if (missing == 0) {
      notify(this, loaded, Tone::Success, std::move(note));
    } else {
      notify(this, missing == 1 ? tr("%1; 1 wasn't found").arg(loaded) : tr("%1; %2 weren't found").arg(loaded).arg(missing), Tone::Warning, std::move(note));
    }
  }
  say(tr("Loaded %n librar(ies) for %1", nullptr, static_cast<int>(result->programs.size())).arg(document->name()));
  return {};
}

void MainWindow::add_to_program(const QString& file_in) {
  project::Project* project = session_->writable_project();
  ProgramTab* tab = editor_->current_tab();
  if (project == nullptr || tab == nullptr || refused_while_archived(tr("add to the program"))) return;
  const std::shared_ptr<ProgramDocument> document = tab->document();
  if (document == nullptr || !document->loaded()) {
    notify(this, tr("%1 is still opening: add to it once it's open").arg(tab->path().section(QLatin1Char('/'), -1)));
    return;
  }
  // The project and the program are held across the dialogs below.
  session_->set_busy(true);
  struct Idle {
    ProjectSession& session;
    ~Idle() { session.set_busy(false); }
  } idle{*session_};
  if (!document->read_only_reason().isEmpty()) {
    refuse(refusal_text(tr("change %1").arg(document->name()), document->read_only_reason()));
    return;
  }
  if (document->analyzing()) {
    Note tasks;
    tasks.action = tr("Show tasks");
    tasks.act = [w = QPointer<MainWindow>(this)] {
      if (w == nullptr) return;
      if (w->tasks_dock_->isClosed()) w->tasks_dock_->toggleView(true);
      (void)w->focus_panel(w->tasks_dock_);
    };
    notify(this, tr("%1 is being analyzed: add to it when that's done").arg(document->name()), Tone::Warning, std::move(tasks));
    return;
  }
  const auto discovery = ghidra_env::discover(store_);
  if (!discovery.selected) {
    notify(this, tr("Adding to a program needs a Ghidra install, and none was found"), Tone::Warning, open_settings_note(this, ghidra_env::keys::install_dir.name));
    return;
  }
  auto services = import_services(discovery.selected->root, discovery.selected->profile);
  if (!services) {
    notify_error(this, tr("Couldn't read the Ghidra install's languages"),
                 tr("Adding to a program needs them. Check that ghidra.install_dir names a whole Ghidra install of a version Geryon knows.") + QStringLiteral("\n\n") +
                     QString::fromStdString(services.error().message),
                 open_settings_note(this, ghidra_env::keys::install_dir.name));
    return;
  }
  const QString file = file_in.isEmpty() ? QFileDialog::getOpenFileName(this, tr("Add to Program")) : file_in;
  if (file.isEmpty()) return;
  const settings::Context context = session_->context();
  const importer::Importer importer((*services)->languages, (*services)->opinions, *(*services)->profile, db::store_options(store_), (*services)->root);
  AddToProgramDialog dialog(*project, importer, store_.get(importer::keys::library_search_paths, context), document->program(), document->path(),
                            file.toStdString(), store_.get(importer::keys::add_to_program_analyze, context), this);
  if (dialog.exec() != QDialog::Accepted) return;
  // The box's last choice is kept, as Ghidra's preferences keep it.
  if (dialog.analyze() != store_.get(importer::keys::add_to_program_analyze, context) &&
      store_.set(importer::keys::add_to_program_analyze.name, dialog.analyze(), settings::Scope::User)) {
    (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
  }
  importer::ImportRequest request;
  request.file = file.toStdString();
  request.spec = dialog.spec();
  request.options = dialog.options();
  const auto release = discovery.selected->properties.find("application.release.name");
  importer::apply_settings(request, store_, context, discovery.selected->root, discovery.selected->version,
                           release != discovery.selected->properties.end() ? release->second : std::string());
  Result<importer::ImportResult> result = fail(Errc::Internal, "not loaded");
  auto done = document->edit_in_steps([&](edit::Editor& e, const program::Program& p, listing::ListingModel& m) -> Result<db::Changes> {
    db::Changes changed;
    result = importer.import_into(e, p, m, request, &changed);
    if (!result) return std::unexpected(result.error());
    return changed;
  });
  const QString file_name = QFileInfo(file).fileName();
  if (!done) {
    // ImporterUtilities.addContentToProgram's error: the step is taken back, so nothing changed.
    Note again;
    again.action = tr("Choose another file");
    again.act = [w = QPointer<MainWindow>(this)] {
      if (w != nullptr) w->add_to_program();
    };
    notify_error(this, tr("Couldn't add %1 to %2").arg(file_name, document->name()),
                 tr("%1 is as it was.").arg(document->name()) + QStringLiteral("\n\n") + QString::fromStdString(done.error().message), std::move(again));
    return;
  }
  // Undo takes the step back while it's the last one.
  Note note;
  note.undo = undo_last(this, document.get());
  // displayResults: the program as it is now, then the loader's messages, behind the toast
  // where the loader said anything.
  if (!result->log.empty()) {
    std::vector<std::pair<std::string, std::string>> rows;
    if (auto editor = document->editor()) {
      if (auto summary = importer.summary(*project, document->path().toStdString(), **editor)) rows = std::move(*summary);
    }
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> programs;
    programs.emplace_back(document->path().toStdString(), std::move(rows));
    note = Note{};
    note.action = tr("Show log");
    note.act = [w = QPointer<MainWindow>(this), programs = std::move(programs), log = result->log] {
      if (w != nullptr) show_import_summary(w.data(), programs, log);
    };
  }
  notify(this, tr("Added %1 to %2").arg(file_name, document->name()), result->log.empty() ? Tone::Success : Tone::Warning, std::move(note));
  // ProgramAddedToPluginEvent's analyze: analyzeCallback, its options first.
  if (dialog.analyze()) analysis_commands_->options_then_analyze(document);
}

void MainWindow::relocate_project(bool move) {
  if (!session_->writable() || refused_while_archived(move ? tr("move it") : tr("rename it"))) return;
  const std::filesystem::path old = session_->path();
  std::filesystem::path dir = old.parent_path();
  std::string name = old.stem().string();
  const QString current = QString::fromStdString(name);
  const QString old_folder = QString::fromStdString(dir.string());
  // Whether a project of that name is in that folder already.
  const auto taken = [](const std::filesystem::path& in, const std::string& as) {
    const project::Locator there{in, as};
    std::error_code ec;
    return there.exists() || std::filesystem::exists(there.rep(), ec);
  };
  if (move) {
    const QString d = QFileDialog::getExistingDirectory(this, tr("Move Project To"), QString::fromStdString(dir.string()));
    if (d.isEmpty()) return;
    dir = d.toStdString();
  } else {
    Prompt p;
    p.title = tr("Rename the project %1?").arg(current);
    p.value = current;
    p.placeholder = tr("Name");
    p.accept = tr("Rename");
    p.hint = tr("Its .gpr file and .rep folder are renamed with it.");
    p.check = [&](const QString& text) -> QString {
      const std::string wanted = text.trimmed().toStdString();
      if (wanted == name) return {};
      if (auto valid = project::check_name(wanted, "Project name"); !valid) return QString::fromStdString(valid.error().message);
      if (taken(dir, wanted)) return tr("There's a project with that name there");
      return {};
    };
    // Its own name again renames nothing: the button waits.
    p.live = [&](const QString& text) {
      PromptLive live;
      live.hold = text.trimmed() == current;
      return live;
    };
    const std::optional<QString> typed = prompt(this, p);
    if (!typed || typed->trimmed() == current) return;
    name = typed->trimmed().toStdString();
  }
  // The folder for a move comes from the desktop's chooser: a project there of the same name is
  // found only now.
  const bool clash = move && taken(dir, name);
  if (auto r = session_->relocate(dir, name); !r) {
    const QString raw = QString::fromStdString(r.error().message);
    // Why in plain words first, then that nothing moved.
    const QString cause = plain_cause(r.error());
    const auto plainly = [&cause](const QString& still) { return cause.isEmpty() ? still : cause + QLatin1Char(' ') + still; };
    if (move) {
      QString why = tr("It's still in %1.").arg(old_folder);
      if (clash) why += QLatin1Char(' ') + tr("There's already a project named %1 in %2.").arg(current, QString::fromStdString(dir.string()));
      Note again;
      again.action = tr("Choose another folder");
      again.act = [w = QPointer<MainWindow>(this)] {
        if (w != nullptr) w->relocate_project(true);
      };
      notify_failure(this, tr("Couldn't move the project %1").arg(current), clash ? why : plainly(why), raw, std::move(again));
    } else {
      Note again;
      again.action = tr("Retry");
      again.act = [w = QPointer<MainWindow>(this)] {
        if (w != nullptr) w->relocate_project(false);
      };
      notify_failure(this, tr("Couldn't rename the project %1").arg(current), plainly(tr("It's still named %1.").arg(current)), raw, std::move(again));
    }
  }
  if (session_->path() != old) {
    if (auto l = project::Locator::from_path(old); l && recent_.forget) recent_.forget(*l);
    if (auto l = project::Locator::from_path(session_->path()); l && recent_.remember) recent_.remember(*l);
  }
  welcome_->refresh();
}

namespace {

/// What's under a path on disk: its regular files and their bytes, links not followed; what
/// can't be read counts nothing.
struct DiskUse {
  std::uint64_t files = 0;
  std::uint64_t bytes = 0;
};
DiskUse disk_use(const std::filesystem::path& path) {
  namespace fs = std::filesystem;
  DiskUse use;
  std::error_code ec;
  const fs::file_status status = fs::symlink_status(path, ec);
  if (fs::is_regular_file(status)) {
    const std::uintmax_t n = fs::file_size(path, ec);
    if (!ec) use = {1, n};
    return use;
  }
  if (!fs::is_directory(status)) return use;
  for (fs::recursive_directory_iterator it(path, fs::directory_options::skip_permission_denied, ec), end; !ec && it != end; it.increment(ec)) {
    std::error_code entry;
    if (it->is_symlink(entry) || !it->is_regular_file(entry)) continue;
    const std::uintmax_t n = it->file_size(entry);
    if (entry) continue;
    ++use.files;
    use.bytes += n;
  }
  return use;
}

/// A size as the app writes sizes ("38.2 GB").
/// A sidecar part's name as its chip says it ("function_graphs": "function graphs").
QString part_words(std::string_view name) {
  if (name == "overwritten") return MainWindow::tr("overwritten values");
  if (name == "windows") return MainWindow::tr("window layouts");
  return QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size())).replace(QLatin1Char('_'), QLatin1Char(' '));
}

/// What a sidecar part holds, for its chip's tooltip; empty for a name no part has.
QString part_what(std::string_view name) {
  for (const project::SidecarPart& part : project::sidecar_parts()) {
    if (part.name == name) return QString::fromUtf8(part.what.data(), static_cast<qsizetype>(part.what.size()));
  }
  return {};
}

/// Why `folder` can't take a new file or project, for the line under its field, or nothing.
QString folder_problem(const QString& folder) {
  const QFileInfo info(folder);
  if (!info.exists()) return MainWindow::tr("There's no such folder");
  if (!info.isDir()) return MainWindow::tr("That's a file, not a folder");
  if (!info.isWritable()) return MainWindow::tr("You don't have permission to write there");
  return {};
}

/// Whether `folder` is `dir` or inside it, both as they are on disk (links followed).
bool folder_within(const QString& folder, const std::filesystem::path& dir) {
  const QString inner = QFileInfo(folder).canonicalFilePath();
  const QString outer = QFileInfo(QString::fromStdString(dir.string())).canonicalFilePath();
  return !inner.isEmpty() && !outer.isEmpty() && (inner == outer || inner.startsWith(outer + QLatin1Char('/')));
}

/// A form's folder: a folder icon before the path, the room left on its disk quiet at its right
/// ("38.2 GB free", following the path), and Choose… after it.
QWidget* folder_field(QLineEdit* field) {
  field->addAction(icon("folder", "ui.secondary_text"), QLineEdit::LeadingPosition);
  QLabel* room = field_suffix(field, QString(), true);
  const auto follow = [field, room] {
    const QString folder = field->text().trimmed();
    QString free;
    if (!folder.isEmpty() && QFileInfo(folder).isDir()) {
      const QStorageInfo storage(folder);
      if (storage.isValid() && storage.isReady()) {
        free = MainWindow::tr("%1 free").arg(size_text(std::max<qint64>(0, storage.bytesAvailable())));
      }
    }
    room->setText(free);
  };
  QObject::connect(field, &QLineEdit::textChanged, room, follow);
  follow();
  return path_control(field, PathKind::Folder);
}

/// What an archive of `open` holds, as chips: its programs and type archives, then the parts of
/// its sidecar that `parts` names and that have files; and their bytes before they're
/// compressed, the most the archive can take.
struct ArchiveHolds {
  QStringList chips;
  QStringList tips;
  std::uint64_t bytes = 0;
};
ArchiveHolds archive_holds(const project::Project& open, const std::vector<std::string>& parts) {
  ArchiveHolds holds;
  int programs = 0;
  int type_archives = 0;
  (void)open.walk([&](std::string_view, const std::vector<project::FileEntry>& files) {
    for (const project::FileEntry& f : files) {
      if (f.link) continue;
      if (f.item.content_type == "Program") ++programs;
      else if (f.item.content_type == "Archive") ++type_archives;
    }
  });
  holds.chips << (MainWindow::tr("%n program(s)", nullptr, static_cast<int>(programs)));
  holds.tips << QString();
  if (type_archives > 0) {
    holds.chips << (MainWindow::tr("%n type archive(s)", nullptr, static_cast<int>(type_archives)));
    holds.tips << QString();
  }
  const project::Locator& loc = open.locator();
  holds.bytes = disk_use(loc.rep()).bytes;
  for (const project::SidecarPart& part : project::sidecar_parts()) {
    if (std::ranges::none_of(parts, [&part](const std::string& p) { return p == part.name; })) continue;
    DiskUse use;
    if (part.path == "*.toml") {
      // The settings files at the sidecar's top.
      std::error_code ec;
      for (const auto& entry : std::filesystem::directory_iterator(loc.sidecar(), ec)) {
        if (entry.path().extension() != ".toml") continue;
        const DiskUse file = disk_use(entry.path());
        use.files += file.files;
        use.bytes += file.bytes;
      }
    } else {
      use = disk_use(loc.sidecar() / part.path);
    }
    if (use.files == 0) continue;
    holds.chips << part_words(part.name);
    holds.tips << part_what(part.name);
    holds.bytes += use.bytes;
  }
  return holds;
}

}  // namespace

void MainWindow::archive_project() {
  if (!session_->is_open() || session_->is_archive() || refused_while_archived(tr("archive it again"))) return;
  const QString project_name = session_->name();
  // A project open read-only isn't archived: said before anything's asked or chosen.
  if (!session_->writable()) {
    const project::Project* open = session_->project();
    const project::LocalFileSystem* idata = open != nullptr ? open->file_system("idata") : nullptr;
    QString refusal;
    if (idata != nullptr && idata->kind() != project::FsKind::IndexedV1) {
      refusal = tr("%1 is in an older Ghidra layout Geryon only reads: open it once in Ghidra, then archive it").arg(project_name);
    } else if (open != nullptr && project::inspect_lock(open->locator()).state == project::LockInfo::State::Held) {
      refusal = tr("Ghidra has %1 open: close it there, then archive it").arg(project_name);
    } else {
      refusal = tr("%1 is open read-only: archive it once nothing else has it open").arg(project_name);
    }
    Note why;
    why.details = session_->read_only_reason();
    notify(this, refusal, Tone::Warning, std::move(why));
    return;
  }
  auto loc = project::Locator::from_path(session_->path());
  if (!loc) return;
  // What's archived is what's saved: Ghidra asks for its tools closed; Geryon offers to save.
  std::vector<std::shared_ptr<ProgramDocument>> unsaved;
  for (const auto& d : workspace_->open_documents()) {
    if (d->unsaved()) unsaved.push_back(d);
  }
  const ArchiveHolds holds = session_->project() != nullptr ? archive_holds(*session_->project(), project::archive_parts(store_, session_->context()))
                                                            : ArchiveHolds{};
  bool replaces = false;   // a file of the name is in the folder: Archive asks before replacing it
  bool save_first = true;  // the unsaved programs saved before the archive is written

  // One form: the archive's name and folder, what it holds, and what becomes of unsaved work.
  FormDialog form(this, QStringLiteral("archive_project"), {600, 0});
  form.set_icon("archive");
  form.set_title(tr("Archive %1").arg(project_name));
  form.set_state(tr("One .gar file that Restore Project reads back"));
  QFormLayout* rows = form_rows(form.body());
  auto* name = new QLineEdit(&form);
  name->setObjectName(QStringLiteral("ArchiveName"));
  QString proposed = QString::fromStdString(project::default_archive_name(*loc));
  if (proposed.endsWith(QStringLiteral(".gar"))) proposed.chop(4);  // the field shows it after the name
  name->setText(proposed);
  (void)field_suffix(name, QStringLiteral(".gar"));
  rows->addRow(tr("Name"), name);
  auto* folder = new QLineEdit(QString::fromStdString(loc->dir.string()), &form);
  folder->setObjectName(QStringLiteral("ArchiveFolder"));
  rows->addRow(tr("In"), folder_field(folder));
  // The archive is compressed: what the project takes on disk is the most it can be.
  rows->addRow(tr("Holds"), form_chips(holds.chips, tr("up to %1").arg(size_text(static_cast<std::int64_t>(holds.bytes))), &form, holds.tips));
  if (!unsaved.empty()) {
    QStringList names;
    for (const auto& d : unsaved) names << d->name();
    QButtonGroup* group = nullptr;
    // Archiving what's saved loses nothing: the changes stay open, unsaved.
    QWidget* choice = segmented_switch({unsaved.size() == 1 ? tr("Save 1 program first") : tr("Save %1 programs first").arg(QString::number(unsaved.size())),
                                        tr("Archive what's saved")},
                                       &form, group);
    choice->setObjectName(QStringLiteral("ArchiveUnsaved"));
    choice->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    choice->setToolTip(tr("Not saved: %1").arg(name_list(names)));
    connect(group, &QButtonGroup::idClicked, &form, [&save_first](int id) { save_first = id == 0; });
    rows->addRow(tr("Unsaved"), choice);
  }
  form.body()->addStretch();
  form.set_accept(tr("Archive"));

  // The file the form names, ".gar" after it; empty without a name.
  const auto file_name = [name] {
    QString n = name->text().trimmed();
    if (n.endsWith(QStringLiteral(".gar"), Qt::CaseInsensitive)) n.chop(4);
    return n.isEmpty() ? QString() : n + QStringLiteral(".gar");
  };
  // Checked as they change: the name, the folder, and a file of the name already there.
  const auto recheck = [&] {
    replaces = false;
    const QString file = file_name();
    const QString dir = folder->text().trimmed();
    QString named, placed;
    if (file.contains(QLatin1Char('/'))) {
      named = tr("A file name can't contain /");
    } else if (file.toUtf8().size() > 255) {
      named = tr("The name is too long for a file");
    }
    if (!dir.isEmpty()) {
      placed = folder_problem(dir);
      if (placed.isEmpty() && (folder_within(dir, loc->rep()) || folder_within(dir, loc->sidecar()))) placed = tr("The archive can't go inside the project it holds");
    }
    if (!file.isEmpty() && !dir.isEmpty() && named.isEmpty() && placed.isEmpty()) {
      const QFileInfo there(dir + QLatin1Char('/') + file);
      if (there.isDir()) named = tr("%1 is a folder").arg(file);
      else replaces = there.exists();
    }
    set_field_problem(name, named);
    set_field_problem(folder, placed);
    form.set_check(replaces ? tr("%1 is there already: archiving replaces it").arg(file) : QString(), false);
    form.accept_button()->setEnabled(!file.isEmpty() && !dir.isEmpty() && named.isEmpty() && placed.isEmpty());
  };
  form.set_accept_check([&] {
    if (replaces) {
      // As the file chooser did: a file there is replaced only once that's been said yes to.
      Ask replace;
      replace.kind = AskKind::Destructive;
      replace.title = tr("Replace %1?").arg(file_name());
      replace.body = tr("It's in <b>%1</b>; the new archive takes its place.").arg(folder->text().trimmed().toHtmlEscaped());
      replace.accept = tr("Replace");
      if (!ask(&form, replace).accepted()) return false;
    }
    if (unsaved.empty() || !save_first) return true;
    for (const auto& d : unsaved) {
      auto saved = d->save();
      if (saved) continue;
      // Those saved before it stay saved; what's saved can still be archived, or the form stays.
      Ask failed;
      failed.kind = AskKind::Error;
      failed.title = tr("Couldn't save %1").arg(d->name());
      failed.body = tr("The project wasn't archived; <b>%1</b>'s changes are still open.").arg(d->name().toHtmlEscaped());
      failed.details = QString::fromStdString(saved.error().message);
      failed.accept = tr("Archive what's saved");
      failed.width = AskWidth::Medium;
      return ask(&form, failed).accepted();
    }
    return true;
  });
  connect(name, &QLineEdit::textChanged, &form, recheck);
  connect(folder, &QLineEdit::textChanged, &form, recheck);
  recheck();
  name->setFocus();
  if (form.exec() != QDialog::Accepted) return;

  const std::filesystem::path gar = std::filesystem::path(folder->text().trimmed().toStdString()) / file_name().toStdString();
  // Written on a worker; what goes wrong there is said once it's over.
  if (const QString why = archive_to(gar); !why.isEmpty()) {
    const ProgressEnd failed = archive_failure(gar, *loc, project_name, why);
    notify_failure(this, failed.text, failed.why, failed.raw, failed.note);
  }
}

ProgressEnd MainWindow::archive_failure(const std::filesystem::path& gar, const project::Locator& project, const QString& project_name, const QString& why) {
  // Why, plainly, where it's one of the places the archive can't go.
  const QFileInfo chosen(QString::fromStdString(gar.string()));
  ProgressEnd failed;
  failed.state = TaskState::Failed;
  failed.text = tr("Couldn't archive %1").arg(project_name);
  failed.raw = why;
  if (chosen.isDir()) {
    failed.why = tr("%1 is a folder.").arg(chosen.fileName());
  } else if (folder_within(chosen.absolutePath(), project.rep()) || folder_within(chosen.absolutePath(), project.sidecar())) {
    failed.why = tr("The archive can't go inside the project it holds.");
  } else {
    // The disk, and what the system allows, in plain words.
    failed.why = write_cause(why, chosen.absoluteFilePath());
  }
  failed.note.action = tr("Choose another file");
  failed.note.act = [w = QPointer<MainWindow>(this)] {
    if (w != nullptr) w->archive_project();
  };
  return failed;
}

QString MainWindow::archive_to(const std::filesystem::path& gar, bool quiet) {
  if (!session_->is_open() || session_->is_archive()) return tr("No project is open to archive");
  // Refused while Ghidra has the project; Geryon's own lock lets the files be read.
  if (!session_->writable()) {
    return session_->read_only_reason().isEmpty() ? tr("The project is open read-only; archive it once nothing else has it open")
                                                  : tr("%1\n\nClose it there, then archive it.").arg(session_->read_only_reason());
  }
  // One archive at a time: the one under way holds the project's files.
  if (const QString& held = session_->files_held(); !held.isEmpty()) return held;
  auto loc = project::Locator::from_path(session_->path());
  if (!loc) return QString::fromStdString(loc.error().message);
  project::ArchiveOptions options;
  options.sidecar_parts = project::archive_parts(store_, session_->context());
  options.overwrite = true;  // the form asked before replacing a file
  options.lock_held = true;
  if (quiet) {
    session_->set_busy(true);
    const Result<project::ArchiveSummary> done = project::archive_project(*loc, gar, options);
    session_->set_busy(false);
    if (!done) return done.error().code == Errc::Canceled ? QString() : QString::fromStdString(done.error().message);
    return {};
  }
  // On a worker, under a card that can be hidden, Stop asking it to stop between files. While
  // it reads the project's files, nothing writes them: Ghidra's jobs wait (busy), a Save waits
  // for it, and the rest that would write them is refused (hold_files). Edits go on.
  const QString project_name = session_->name();
  session_->set_busy(true);
  session_->hold_files(tr("%1 is being archived").arg(project_name));
  archive_file_ = QString::fromStdString(gar.filename().string());
  Progress shown;
  shown.title = tr("Archiving %1").arg(project_name);
  shown.subject = tr("Into %1").arg(QString::fromStdString(gar.string()));
  shown.icon = "archive";
  shown.what = tr("MB");
  auto result = std::make_shared<Result<project::ArchiveSummary>>(fail(Errc::Canceled, "not run"));
  ProgressJob::Work work = [where = *loc, gar, options, result, packing = tr("Packing the project")](ProgressJob& job) mutable {
    // The count in MB, at least 1, so a small project's bar still moves.
    options.progress = [&job, &packing](std::uint64_t at, std::uint64_t total) {
      constexpr std::uint64_t kMb = std::uint64_t{1} << 20;
      const auto whole = static_cast<std::int64_t>(std::max<std::uint64_t>(1, (total + kMb - 1) / kMb));
      job.step(packing, at >= total ? whole : std::min(whole, static_cast<std::int64_t>(at / kMb)), whole);
      return !job.stopped();
    };
    *result = project::archive_project(where, gar, options);
  };
  ProgressJob::Done done = [this, result, gar, where = *loc, project_name]() -> ProgressEnd {
    archive_over();
    if (!*result) {
      if (result->error().code != Errc::Canceled) return archive_failure(gar, where, project_name, QString::fromStdString(result->error().message));
      ProgressEnd stopped;
      stopped.state = TaskState::Canceled;
      stopped.text = tr("Stopped; nothing was written");
      stopped.toast = false;  // the stop was asked for
      return stopped;
    }
    const QString shown_size = size_text(static_cast<std::int64_t>((*result)->archive_size));
    ProgressEnd archived;
    archived.text = tr("Archived %1: %n program(s), %2", nullptr, static_cast<int>((*result)->programs)).arg(project_name, shown_size);
    archived.note.action = tr("Show in Folder");
    archived.note.act = [dir = QString::fromStdString(gar.parent_path().string())] { QDesktopServices::openUrl(QUrl::fromLocalFile(dir)); };
    archived.note.details = QString::fromStdString(gar.string());
    return archived;
  };
  archive_job_ = ProgressJob::start(this, &workspace_->tasks(), TaskKind::Archive, shown, std::move(work), std::move(done));
  return {};
}

bool MainWindow::archiving() const { return archive_job_ != nullptr && !archive_job_->over(); }

void MainWindow::archive_over() {
  session_->hold_files({});
  // The saves asked meanwhile, now that they can be done; before Ghidra's jobs may take the
  // project again.
  for (const std::weak_ptr<ProgramDocument>& weak : std::exchange(saves_after_archive_, {})) {
    const std::shared_ptr<ProgramDocument> document = weak.lock();
    if (document == nullptr || !document->unsaved()) continue;
    if (auto saved = document->save(); !saved) {
      notify_failure(this, tr("Couldn't save %1").arg(document->name()), plain_cause(saved.error()), QString::fromStdString(saved.error().message));
    } else {
      say(tr("Saved %1").arg(document->path()));
    }
  }
  session_->set_busy(false);
}

bool MainWindow::save_after_archive(const std::shared_ptr<ProgramDocument>& document, bool say) {
  if (document == nullptr || !document->unsaved()) return false;
  for (MainWindow* w : workspace_->windows()) {
    if (!w->archiving()) continue;
    if (std::ranges::none_of(w->saves_after_archive_, [&](const std::weak_ptr<ProgramDocument>& kept) { return kept.lock() == document; })) {
      w->saves_after_archive_.push_back(document);
    }
    if (say) notify(this, tr("%1 is saved once %2 is archived").arg(document->name(), session_->name()));
    return true;
  }
  return false;
}

bool MainWindow::refused_while_archived(const QString& act) {
  const QString& held = session_->files_held();
  if (held.isEmpty()) return false;
  notify(this, tr("%1: %2 when it's done").arg(held, act), Tone::Warning);
  return true;
}

bool MainWindow::let_archive_go(const QString& doing, const QString& accept, const MainWindow* only) {
  std::vector<QPointer<MainWindow>> windows;  // the question waits: a window may go meanwhile
  for (MainWindow* w : workspace_->windows()) windows.emplace_back(w);
  for (const QPointer<MainWindow>& w : windows) {
    if (w == nullptr || (only != nullptr && w.data() != only) || !w->archiving()) continue;
    Ask a;
    a.kind = AskKind::Warning;
    a.title = tr("Stop archiving %1?").arg(session_->name());
    a.body = tr("%1 stops the archive into <b>%2</b>; nothing of it is kept.").arg(doing, w->archive_file_.toHtmlEscaped());
    a.accept = accept;
    if (!ask(this, a).accepted()) return false;
    if (w->archive_job_ != nullptr) w->archive_job_->stop_and_wait();
  }
  return true;
}

void MainWindow::restore_project(const QString& archive) {
  QString start = archive;
  if (start.isEmpty() && session_->is_archive()) start = QString::fromStdString(session_->path().string());
  const std::uint64_t limit = static_cast<std::uint64_t>(store_.get(project::keys::max_archive_size)) << 20;
  std::optional<project::ArchiveInfo> info;  // the archive in the field, once read
  QString read_path;                         // the path it was read from
  QString unreadable;                        // why the archive in the field can't be read
  bool folder_chosen = false;                // a folder of the user's, kept when another archive is read
  bool filling = false;                      // the form filling its fields in, not the user typing

  // One form: the archive, the project's name and folder, and what the archive holds.
  FormDialog form(this, QStringLiteral("restore_project"), {600, 0});
  form.set_icon("archive-restore");
  form.set_title(tr("Restore a project"));
  QFormLayout* rows = form_rows(form.body());
  auto* gar = new QLineEdit(start, &form);
  gar->setObjectName(QStringLiteral("RestoreArchive"));
  rows->addRow(tr("Archive"), path_control(gar, PathKind::Open, tr("Project archives (*.gar);;All files (*)")));
  auto* name = new QLineEdit(&form);
  name->setObjectName(QStringLiteral("RestoreName"));
  rows->addRow(tr("Name"), name);
  auto* folder = new QLineEdit(&form);
  folder->setObjectName(QStringLiteral("RestoreFolder"));
  rows->addRow(tr("In"), folder_field(folder));
  QWidget* holds = form_chips({}, {}, &form);
  rows->addRow(tr("Holds"), holds);
  rows->setRowVisible(holds, false);  // until an archive has been read
  form.body()->addStretch();
  form.set_accept(tr("Restore"));

  // The archive in the field, read when it's another one: the title, the state line, what it
  // holds, the name of its project, and its folder unless the user chose one.
  const auto read = [&] {
    const QString path = gar->text().trimmed();
    if (path == read_path) return;
    read_path = path;
    info.reset();
    unreadable.clear();
    gar->setToolTip(QString());
    if (!path.isEmpty()) {
      if (!QFileInfo(path).isFile()) {
        unreadable = tr("There's no such file");
      } else if (auto got = project::inspect_archive(path.toStdString())) {
        info = std::move(*got);
      } else {
        unreadable = tr("It isn't a Ghidra project archive, or it's damaged");
        gar->setToolTip(QString::fromStdString(got.error().message));
      }
    }
    filling = true;
    if (info) {
      const QString project_name = QString::fromStdString(info->project_name);
      form.set_title(tr("Restore %1").arg(project_name));
      form.set_state(tr("%n program(s) · %1 when restored", nullptr, static_cast<int>(info->programs)).arg(size_text(static_cast<std::int64_t>(info->size))));
      QStringList chips;
      QStringList tips;
      for (const std::string& part : info->sidecar_parts) {
        chips << part_words(part);
        tips << part_what(part);
      }
      set_form_chips(holds, chips, chips.isEmpty() ? tr("the project's files only") : QString(), tips);
      name->setText(project_name);
      if (!folder_chosen) folder->setText(QFileInfo(path).absolutePath());
    } else {
      form.set_title(tr("Restore a project"));
      form.set_state({});
      set_form_chips(holds, {}, {});
    }
    rows->setRowVisible(holds, info.has_value());
    filling = false;
  };
  // Checked as they change: the archive, the name as the prompt checked it, and the folder.
  const auto recheck = [&] {
    if (filling) return;
    read();
    const QString wanted = name->text().trimmed();
    const QString dir = folder->text().trimmed();
    QString archived = unreadable, named, placed;
    if (info && info->size > limit) archived = tr("It's larger than project.max_archive_size allows (%1 MB)").arg(info->size >> 20);
    if (info && !wanted.isEmpty()) {
      if (auto valid = project::check_name(wanted.toStdString(), "Project name"); !valid) named = QString::fromStdString(valid.error().message);
    }
    if (info && !dir.isEmpty()) {
      placed = folder_problem(dir);
      if (auto place = project::check_project_location(dir.toStdString()); placed.isEmpty() && !place) placed = QString::fromStdString(place.error().message);
    }
    if (info && !wanted.isEmpty() && !dir.isEmpty() && named.isEmpty() && placed.isEmpty()) {
      const project::Locator there{dir.toStdString(), wanted.toStdString()};
      std::error_code ec;
      if (there.exists() || std::filesystem::exists(there.rep(), ec)) named = tr("There's a project with that name there");
    }
    set_field_problem(gar, archived);
    set_field_problem(name, named);
    set_field_problem(folder, placed);
    form.accept_button()->setEnabled(info && !wanted.isEmpty() && !dir.isEmpty() && archived.isEmpty() && named.isEmpty() && placed.isEmpty());
  };
  connect(gar, &QLineEdit::textChanged, &form, recheck);
  connect(name, &QLineEdit::textChanged, &form, recheck);
  connect(folder, &QLineEdit::textChanged, &form, [&] {
    if (!filling) folder_chosen = true;
    recheck();
  });
  recheck();
  (info ? name : gar)->setFocus();
  if (form.exec() != QDialog::Accepted || !info) return;

  const QString name_chosen = name->text().trimmed();
  const std::filesystem::path into = folder->text().trimmed().toStdString();
  // A new project elsewhere, so nothing waits for it and the project open stays open: written on
  // a worker under a card that can be hidden. It can't be stopped part way (restore_archive
  // takes no Stop), so the card has none; once done, a toast offers to open it.
  project::RestoreOptions options;
  options.dir = into;
  options.name = name_chosen.toStdString();
  options.max_size = limit;
  options.sidecar_parts = project::archive_parts(store_);
  Progress shown;
  shown.title = tr("Restoring %1").arg(name_chosen);
  shown.subject = tr("Into %1").arg(QString::fromStdString(into.string()));
  shown.icon = "archive-restore";
  auto result = std::make_shared<Result<project::Locator>>(fail(Errc::Canceled, "not run"));
  ProgressJob::Work work = [gar = std::filesystem::path(read_path.toStdString()), options, result, writing = tr("Writing the project's files")](ProgressJob& job) {
    job.step(writing, 0, 0);
    *result = project::restore_archive(gar, options);
  };
  const bool too_big = info->size > limit;
  const std::uint64_t size = info->size;
  ProgressJob::Done done = [this, result, name_chosen, into, too_big, size, read_path]() -> ProgressEnd {
    if (*result) {
      // Opened when asked: the programs and archives open close first, asking to save as
      // closing does, and an archive under way is asked about.
      ProgressEnd restored;
      restored.text = tr("Restored %1").arg(name_chosen);
      restored.note.action = tr("Open");
      restored.note.act = [w = QPointer<MainWindow>(this), marker = (*result)->marker()] {
        if (w == nullptr || !w->let_archive_go(tr("Opening another project"), tr("Stop and open"))) return;
        if (w->session_->is_open() &&
            (!w->workspace_->confirm_close(w, w->workspace_->open_documents()) || !w->workspace_->archives().confirm_close(w))) {
          return;
        }
        (void)w->open_project(marker);
      };
      restored.note.details = QString::fromStdString((*result)->marker().string());
      return restored;
    }
    const QString why = QString::fromStdString(result->error().message);
    ProgressEnd failed;
    failed.state = TaskState::Failed;
    failed.text = tr("Couldn't restore %1").arg(name_chosen);
    failed.raw = why;
    QString& plain = failed.why;
    bool archive_at_fault = false;  // the archive itself, not where it was to go
    if (too_big) {
      plain = tr("The archive is larger than project.max_archive_size allows (%1 MB).").arg(size >> 20);
    } else if (why.startsWith(QLatin1String("bad filename in archive: ")) || why.startsWith(QLatin1String("archive entry is a link: "))) {
      // The entry's name is quoted at the end of the message.
      const QString entry = why.section(QLatin1Char('"'), 1, -2);
      plain = tr("It holds an entry that isn't safe to write: %1.").arg(entry);
      archive_at_fault = true;
    } else {
      // The form has read the archive already: what's left is mostly the place it goes.
      plain = write_cause(why, QString::fromStdString((into / name_chosen.toStdString()).string()));
    }
    // The limit is a setting; an unsafe archive, another file; anything else, another folder.
    if (too_big) {
      failed.note = open_settings_note(this, project::keys::max_archive_size.name);
    } else {
      failed.note.action = archive_at_fault ? tr("Choose another file") : tr("Choose another folder");
      failed.note.act = [w = QPointer<MainWindow>(this), read_path] {
        if (w != nullptr) w->restore_project(read_path);
      };
    }
    return failed;
  };
  // The job goes with the window, waiting for the restore to be over (it can't be stopped).
  ProgressJob::start(this, &workspace_->tasks(), TaskKind::Archive, shown, std::move(work), std::move(done), false);
}

QString MainWindow::restore_from(const std::filesystem::path& gar, const std::filesystem::path& dir, const std::string& name, bool open) {
  project::RestoreOptions options;
  options.dir = dir;
  options.name = name;
  options.max_size = static_cast<std::uint64_t>(store_.get(project::keys::max_archive_size)) << 20;
  options.sidecar_parts = project::archive_parts(store_);
  QString shown_name = QString::fromStdString(name);
  if (shown_name.isEmpty()) {
    const auto info = project::inspect_archive(gar);
    shown_name = QString::fromStdString(info ? info->project_name : gar.stem().string());
  }
  // The project is written on a worker, under a card over the window from 0.3 s on. A restore
  // can't be asked to stop part way, so the card has no Stop; it says what it's doing.
  Progress shown;
  shown.title = tr("Restoring %1").arg(shown_name);
  shown.subject = tr("Into %1").arg(QString::fromStdString(dir.string()));
  shown.icon = "archive-restore";
  Result<project::Locator> loc = fail(Errc::Canceled, "not run");
  {
    ProgressCard card(this, shown);
    card.set_stoppable(false);
    card.step(tr("Writing the project's files"), 0, 0);
    std::thread worker([&] {
      loc = project::restore_archive(gar, options);
      card.finish();
    });
    card.wait();
    worker.join();
  }
  // Opened here, on the window's thread, once the card has gone.
  if (!loc) return QString::fromStdString(loc.error().message);
  if (open && !open_project(loc->marker())) return tr("%1 was restored but didn't open").arg(QString::fromStdString(loc->marker().string()));
  say(tr("Restored %1").arg(QString::fromStdString(loc->marker().string())));
  return {};
}

void MainWindow::choose_project() {
  const QString start = session_->is_open() ? QString::fromStdString(session_->path().parent_path().string()) : QString();
  const QString path = QFileDialog::getOpenFileName(this, tr("Open Project"), start,
                                                    tr("Ghidra projects (*.gpr);;Project archives (*.gar);;All files (*)"));
  if (!path.isEmpty()) open_project(path.toStdString());
}

bool MainWindow::open_project(const std::filesystem::path& path) {
  // Another project takes this one's place: an archive of it under way is asked about first.
  if (!let_archive_go(tr("Opening another project"), tr("Stop and open"))) return false;
  const auto where = project::Locator::from_path(path);
  const QString project_name = QString::fromStdString(where ? where->name : path.stem().string());
  // Where it was, for one that's gone: it can still leave the recent list.
  const auto place = [&]() -> project::Locator {
    if (where) return *where;
    std::error_code ec;
    const std::filesystem::path full = std::filesystem::absolute(path, ec).lexically_normal();
    const bool named = full.extension() == ".gpr" || full.extension() == ".rep";
    return {full.parent_path(), (named ? full.stem() : full.filename()).string()};
  };
  const auto confirm = [this, &where, &project_name](const std::string& lock) {
    // Who has it open: another window of this Geryon, or Ghidra (its lock file says who).
    QString held_by;
    if (QString::fromStdString(lock).contains(QStringLiteral("in Geryon"))) {
      held_by = tr("It's open for writing in another Geryon window.");
    } else {
      const project::LockInfo info = where ? project::inspect_lock(*where) : project::LockInfo{};
      const auto property = [&info](const char* key) {
        const auto it = info.properties.find(key);
        return it != info.properties.end() ? QString::fromStdString(it->second).toHtmlEscaped() : QString();
      };
      const QString user = property("Username");
      const QString host = property("Hostname");
      const QString since = property("Timestamp");
      if (!user.isEmpty() && !host.isEmpty() && !since.isEmpty()) {
        held_by = tr("Ghidra has it open (<b>%1</b> on %2 since %3).").arg(user, host, since);
      } else if (!user.isEmpty() && !host.isEmpty()) {
        held_by = tr("Ghidra has it open (<b>%1</b> on %2).").arg(user, host);
      } else {
        held_by = tr("Ghidra has it open.");
      }
    }
    Ask a;
    a.title = tr("Open %1 read-only?").arg(project_name);
    a.body = held_by + QLatin1Char(' ') + tr("A read-only snapshot shows it as last saved; nothing in it can be changed.");
    a.accept = tr("Open read-only");
    a.tick = tr("Don't ask about projects Ghidra has open");
    a.tick_setting = key_text(project::keys::locked_open.name);
    const Answered answered = ask(this, a);
    // The tick keeps the answer: such projects open read-only from now on.
    if (answered.accepted() && answered.ticked) keep_setting(store_, project::keys::locked_open.name, std::string("read_only"));
    return answered.accepted();
  };
  const auto rebuild = [this, &project_name](const std::string& problem) {
    Ask a;
    a.kind = AskKind::Warning;
    a.title = tr("Rebuild the index of %1?").arg(project_name);
    a.body = tr("Its index is damaged, so it can't open as it is. A rebuild reads the index again from the project's files; <b>empty folders</b> aren't kept.");
    a.details = QString::fromStdString(problem);
    a.accept = tr("Rebuild index");
    return ask(this, a).accepted();
  };
  auto r = session_->open(path, confirm, rebuild);
  if (!r) {
    // Declining a question above is no failure.
    if (r.error().code != Errc::PermissionDenied) {
      const Errc code = r.error().code;
      QString plain;
      if (code == Errc::NotFound) {
        plain = tr("There's no project at %1 any more.").arg(QString::fromStdString(path.parent_path().string()));
      } else if (code == Errc::Locked) {
        // Who has it, as its lock says, and the setting that refuses it.
        QString who = plain_cause(r.error());
        if (who.isEmpty()) who = tr("Ghidra has it open.");
        plain = who + QLatin1Char(' ') + tr("project.locked_open is set to refuse.");
      } else {
        plain = plain_cause(r.error());
      }
      // A project that's gone or damaged can leave the recent list; one Ghidra has open, Settings
      // at the setting that refused it; any other, opening it again.
      Note next;
      if (code == Errc::Locked) {
        next = open_settings_note(this, project::keys::locked_open.name);
      } else if (recent_.forget && (code == Errc::NotFound || code == Errc::Parse)) {
        next.action = tr("Remove from recent");
        next.act = [w = QPointer<MainWindow>(this), loc = place()] {
          if (w == nullptr) return;
          w->recent_.forget(loc);
          w->welcome_->refresh();
        };
      } else {
        next.action = tr("Retry");
        next.act = [w = QPointer<MainWindow>(this), path] {
          if (w != nullptr) (void)w->open_project(path);
        };
      }
      notify_failure(this, tr("Couldn't open the project %1").arg(project_name), plain, QString::fromStdString(r.error().message), std::move(next));
    }
    return false;
  }
  if (!session_->is_archive() && recent_.remember) {
    if (auto loc = project::Locator::from_path(session_->path())) recent_.remember(*loc);
  }
  note_project_opened();
  tell_project_settings();
  welcome_->refresh();
  return true;
}

void MainWindow::tell_project_settings() {
  const project::Project* project = session_->is_open() && !session_->is_archive() ? session_->project() : nullptr;
  if (project == nullptr || !isVisible()) return;
  const auto layer = store_.writable_layer(settings::Scope::Project, session_->context().project);
  const int n = layer ? static_cast<int>(layer->values.size()) : 0;
  if (n == 0) return;
  // Once for each project: after that, the switch's count and each row's badge say it.
  ProjectFacts facts = read_project_facts(project->locator());
  if (facts.settings_told) return;
  facts.settings_told = true;
  write_project_facts(project->locator(), facts);
  const QString name = session_->name();
  (void)Toast::pop(this, n == 1 ? tr("%1 sets 1 setting for everyone who opens it").arg(name) : tr("%1 sets %2 settings for everyone who opens it").arg(name).arg(n),
                   Tone::Neutral, tr("See Them"), [w = QPointer<MainWindow>(this)] {
                     if (w != nullptr) w->show_settings_changes(QStringLiteral("project"));
                   });
}

void MainWindow::note_project_opened() {
  const project::Project* project = session_->is_open() && !session_->is_archive() ? session_->project() : nullptr;
  if (project == nullptr) return;
  ProjectFacts facts = read_project_facts(project->locator());
  facts.opened = QDateTime::currentDateTime();
  int programs = 0;
  if (project->walk([&](std::string_view, const std::vector<project::FileEntry>& files) {
        programs += static_cast<int>(std::ranges::count_if(files, [](const project::FileEntry& f) { return f.item.content_type == "Program"; }));
      })) {
    facts.programs = programs;
  }
  write_project_facts(project->locator(), facts);
}

void MainWindow::note_program(const QString& path) {
  const project::Project* project = session_->is_open() && !session_->is_archive() ? session_->project() : nullptr;
  if (project == nullptr) return;
  for (const std::shared_ptr<ProgramDocument>& d : workspace_->open_documents()) {
    if (d->path() != path || !d->loaded()) continue;
    ProjectFacts facts = read_project_facts(project->locator());
    const program::Program& p = d->program();
    if (const QString arch = architecture_of(QString::fromStdString(p.language_id())); !arch.isEmpty() && !facts.architectures.contains(arch)) facts.architectures << arch;
    if (const std::optional<std::string> f = p.option("Program Information", "Executable Format")) {
      const QString format = format_of(QString::fromStdString(*f));
      if (!format.isEmpty() && format != QLatin1String("unknown") && !facts.formats.contains(format)) facts.formats << format;
    }
    facts.recent.removeAll(d->name());
    facts.recent.prepend(d->name());
    while (facts.recent.size() > 5) facts.recent.removeLast();
    write_project_facts(project->locator(), facts);
    return;
  }
}

void MainWindow::note_place() {
  const project::Project* project = session_->is_open() && !session_->is_archive() ? session_->project() : nullptr;
  ListingView* view = current_view();
  const std::shared_ptr<ProgramDocument> d = current_document();
  if (project == nullptr || view == nullptr || d == nullptr || !d->loaded()) return;
  const program::Address at = view->cursor_address();
  if (!at.valid()) return;
  const listing::ListingModel& m = view->model();
  QString where;
  if (const program::Function* f = m.function_containing(at); f != nullptr && f->symbol != nullptr) {
    where = QString::fromStdString(m.symbols().shown_name(*f->symbol));
    if (at != f->entry) where += QStringLiteral("+0x%1").arg(at.offset - f->entry.offset, 0, 16);
  } else {
    where = QString::fromStdString(program::ghidra_address_string(at));
  }
  ProjectFacts facts = read_project_facts(project->locator());
  facts.last = {d->path(), d->name(), where, QString::fromStdString(program::ghidra_address_string(at)), QDateTime::currentDateTime()};
  write_project_facts(project->locator(), facts);
}

void MainWindow::continue_at(const QString& project, const QString& program, const QString& address) {
  if (project.isEmpty() || program.isEmpty()) return;
  const auto marker = [](const std::filesystem::path& p) {
    auto loc = project::Locator::from_path(p);
    return loc ? loc->marker() : std::filesystem::path();
  };
  if (!session_->is_open() || marker(session_->path()) != marker(project.toStdString())) {
    if (!open_project(project.toStdString())) return;
  }
  const auto go = [this, program, address] {
    ListingView* view = current_view();
    const std::shared_ptr<ProgramDocument> d = current_document();
    if (view == nullptr || d == nullptr || !d->loaded() || d->path() != program) return;
    if (const std::optional<program::Address> at = view->model().find(address.toStdString())) view->go_to(*at);
    view->setFocus();
  };
  open_program(program);
  if (const std::shared_ptr<ProgramDocument> d = current_document(); d != nullptr && d->loaded() && d->path() == program) return go();
  auto* once = new QObject(this);
  connect(workspace_, &Workspace::document_ready, once, [once, program, go](const QString& ready) {
    if (ready != program) return;
    once->deleteLater();
    QTimer::singleShot(0, go);
  });
}

void MainWindow::open_dropped(const QStringList& paths) {
  QStringList binaries;
  for (const QString& path : paths) {
    if (path.endsWith(QStringLiteral(".gpr"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".rep"), Qt::CaseInsensitive)) {
      open_project(path.toStdString());
    } else if (path.endsWith(QStringLiteral(".gar"), Qt::CaseInsensitive)) {
      restore_project(path);
    } else {
      binaries << path;
    }
  }
  if (binaries.isEmpty()) return;
  if (session_->writable_project() == nullptr) {
    // Nowhere to put them yet: a project first, then they go in it.
    const QString what = binaries.size() == 1 ? QFileInfo(binaries.front()).fileName() : tr("%1 files").arg(binaries.size());
    Ask a;
    a.title = tr("Import %1 into a new project?").arg(what);
    a.body = session_->is_open() ? tr("The project that's open can't be changed.") : tr("What's imported is kept in a project, and none is open.");
    a.accept = tr("New project…");
    a.other = tr("Open a project…");
    const Answer answer = ask(this, a).answer;
    if (answer != Answer::Accept && answer != Answer::Other) return;
    if (QAction* make = commands_->action(answer == Answer::Accept ? QStringLiteral("project.new") : QStringLiteral("project.open"))) make->trigger();
    if (session_->writable_project() == nullptr) return;
  }
  import_files({}, binaries);
}

void MainWindow::keyPressEvent(QKeyEvent* event) {
  // Nothing under the keys wanted it: the toast that's up goes.
  if (event->key() == Qt::Key_Escape && event->modifiers() == Qt::NoModifier && Toast::dismiss_newest(this)) return;
  QMainWindow::keyPressEvent(event);
}

void MainWindow::mousePressEvent(QMouseEvent* event) {
  // The mouse's own Back and Forward, over whichever view let them by.
  const char* id = event->button() == Qt::BackButton ? "nav.back" : event->button() == Qt::ForwardButton ? "nav.forward" : nullptr;
  if (QAction* a = id != nullptr ? commands_->action(QLatin1String(id)) : nullptr) {
    if (a->isEnabled()) a->trigger();
    return event->accept();
  }
  QMainWindow::mousePressEvent(event);
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event) {
  const QList<QUrl> urls = event->mimeData()->urls();
  if (std::ranges::any_of(urls, [](const QUrl& u) { return u.isLocalFile(); })) event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent* event) {
  QStringList paths;
  for (const QUrl& url : event->mimeData()->urls()) {
    if (url.isLocalFile()) paths << url.toLocalFile();
  }
  if (paths.isEmpty()) return;
  event->acceptProposedAction();
  // Once the drop is over: it may ask.
  QMetaObject::invokeMethod(this, [this, paths] { open_dropped(paths); }, Qt::QueuedConnection);
}

void MainWindow::update_title() {
  // Told apart in the window list: the program in front (a dot while it has changes to save),
  // the project.
  QStringList parts;
  if (const ProgramTab* tab = editor_ != nullptr ? editor_->current_tab() : nullptr) {
    const std::shared_ptr<ProgramDocument> doc = tab->document();
    parts << tab->name() + (doc != nullptr && doc->loaded() && doc->unsaved() ? QStringLiteral(" •") : QString());
  }
  if (session_->is_open()) parts << session_->name();
  parts << QStringLiteral("Geryon");
  setWindowTitle(parts.join(QStringLiteral(" — ")));
}

void MainWindow::build_top_bar() {
  // One bar with the menus on the left, Go to anything in the middle and the configurable command
  // buttons (ui.header.commands) on the right.
  top_bar_ = new QWidget(this);
  top_bar_->setObjectName(QStringLiteral("TopBar"));
  top_bar_->setAttribute(Qt::WA_StyledBackground);
  top_grid_ = new QGridLayout(top_bar_);
  top_grid_->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::XS));
  top_grid_->setHorizontalSpacing(space(Space::S));
  auto* left = new QWidget(top_bar_);
  auto* left_row = new QHBoxLayout(left);
  left_row->setContentsMargins(0, 0, 0, 0);
  left_row->setSpacing(space(Space::S));
  auto* mark = new QLabel(left);  // Geryon's icon
  mark->setObjectName(QStringLiteral("AppMark"));
  mark->setAlignment(Qt::AlignCenter);
  mark->setFixedSize(24, 24);
  mark->setPixmap(app_icon().pixmap(QSize(24, 24), mark->devicePixelRatioF()));
  mark->setToolTip(QStringLiteral("Geryon"));
  menu_bar_ = new QMenuBar(left);
  menu_bar_->setNativeMenuBar(false);
  menu_bar_->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);  // short of room, its menus fold behind » (center_top_bar())
  // On the row's middle line, as Go to anything and the buttons are (fit_menu_bar()).
  left_row->addWidget(mark, 0, Qt::AlignVCenter);
  left_row->addWidget(menu_bar_, 0, Qt::AlignVCenter);
  left_row->addStretch();
  auto* middle = new QWidget(top_bar_);
  auto* middle_row = new QHBoxLayout(middle);
  middle_row->setContentsMargins(0, 0, 0, 0);
  middle_row->setSpacing(metrics::tight);
  auto* nav = nav_ = new QToolBar(middle);
  nav->setIconSize(QSize(icon_px(IconSize::Row), icon_px(IconSize::Row)));
  nav->addAction(commands_->action(QStringLiteral("nav.back")));
  nav->addAction(commands_->action(QStringLiteral("nav.forward")));
  omnibox_ = new QLineEdit(middle);
  omnibox_->setObjectName(QStringLiteral("Omnibox"));
  omnibox_->setProperty("focusRing", false);  // its border says so already, and its list opens right under it
  omnibox_->setPlaceholderText(tr("Go to anything…"));
  omnibox_->setToolTip(tr("Go to an address, a symbol, a function, a string, a type or a command"));
  set_tip_command(omnibox_, QStringLiteral("app.go_to"));
  omnibox_->setClearButtonEnabled(true);
  omnibox_->addAction(icon("search", "ui.placeholder_text"), QLineEdit::LeadingPosition);
  // Go to anything: the dropdown handles typing and Enter.
  auto* go_to = go_to_ = new GoToPopup(*omnibox_, *commands_, [this] { return current_view(); }, this);
  commands_->set_why([this](const QAction*) -> QString {
    if (!session_->is_open()) return tr("open a project first");
    if (current_document() == nullptr) return tr("open a program first");
    if (!session_->writable()) return tr("the project is read-only");
    return tr("not for what's in front");
  });
  // The commands for the view in front come before the rest.
  go_to->set_front([this](QWidget* keys) -> QStringList {
    const EditorTab* page = tab_for<EditorTab>(keys, *editor_);
    if (qobject_cast<const TypeEditorTab*>(page) != nullptr) return {tr("Type Editor")};
    if (qobject_cast<const EnumEditorTab*>(page) != nullptr) return {tr("Enum Editor")};
    if (qobject_cast<const CodeEditorTab*>(page) != nullptr) return {tr("Editor")};
    if (qobject_cast<const GraphTab*>(page) != nullptr) return {tr("Graph")};
    if (qobject_cast<const DecompilerTab*>(page) != nullptr) return {tr("Decompiler"), tr("Edit"), tr("Navigation")};
    if (page != nullptr) return {tr("Edit"), tr("Navigation"), tr("Search")};
    return {tr("Project")};
  });
  // "#": a data type, shown in the Data Types panel.
  go_to->set_type_opener([this](const std::string& path) {
    const std::shared_ptr<ProgramDocument> doc = current_document();
    if (doc == nullptr) return;
    reveal_panel(docks_, QStringLiteral("data_types"));
    if (DataTypesPanel* panel = program_panels().data_types()) (void)panel->reveal(doc.get(), nullptr, path);
  });
  // The other programs open in this window, each once however many listings it has: offered
  // below, gone to only when chosen.
  go_to->set_other_programs(
      [this] {
        std::vector<GoToPopup::Other> out;
        if (store_.get(keys::go_to_other_programs) == "never") return out;
        const std::shared_ptr<ProgramDocument> front = current_document();
        for (EditorTab* t : editor_->all_tabs()) {
          auto* tab = qobject_cast<ProgramTab*>(t);
          if (tab == nullptr || tab->view() == nullptr || tab->document() == nullptr || !tab->document()->loaded()) continue;
          if (front != nullptr && tab->path() == front->path()) continue;
          if (std::ranges::any_of(out, [&](const GoToPopup::Other& o) { return o.path == tab->path(); })) continue;
          out.push_back({tab->name(), tab->path(), tab->view()});
        }
        return out;
      },
      [this](const QString& path, program::Address a) {
        open_program(path);  // its tab to the front
        if (ListingView* v = current_view(); v != nullptr && current_document() != nullptr && current_document()->path() == path) {
          v->go_to(a);
          v->setFocus();
        }
      });
  connect(omnibox_, &QLineEdit::returnPressed, this, [this] {
    // Programmatic Enter (scripts, --goto): an address or a symbol's name in the program.
    ListingView* view = current_view();
    if (view == nullptr) return;
    if (auto a = view->model().find(omnibox_->text().toStdString())) {
      view->go_to(*a);
      view->setFocus();
    } else {
      refuse(tr("Nothing is named %1").arg(omnibox_->text()));
    }
  });
  // Back, Forward and the box, in the middle of the room the column has (center_top_bar()
  // makes the column such that the box is in the middle of the window).
  middle_row->addStretch(1);
  middle_row->addWidget(nav);
  middle_row->addWidget(omnibox_, 1000);  // it takes the room first, up to ui.go_to_width
  middle_row->addStretch(1);
  // Its keys, at its right end while it's empty.
  if (QAction* go = commands_->action(QStringLiteral("app.go_to"))) {
    go_to_keys_ = new KeyCaps(go->shortcut(), omnibox_);
    go_to_keys_->setObjectName(QStringLiteral("GoToKeys"));
    go_to_keys_->setAttribute(Qt::WA_TransparentForMouseEvents);
    connect(go, &QAction::changed, go_to_keys_, [this, go] {
      go_to_keys_->set_keys(go->shortcut());
      place_go_to_keys();
    });
    connect(omnibox_, &QLineEdit::textChanged, go_to_keys_, [this] { place_go_to_keys(); });
    omnibox_->installEventFilter(this);
  }
  // At the right, the analysis pill and the header's buttons.
  auto* right = new QWidget(top_bar_);
  right->setObjectName(QStringLiteral("TopBarRight"));
  auto* right_row = new QHBoxLayout(right);
  right_row->setContentsMargins(0, 0, 0, 0);
  right_row->setSpacing(space(Space::S));
  analysis_pill_ = new AnalysisPill(workspace_->tasks(), right);
  const auto of_front = [this](void (AnalysisCommands::*act)(const std::shared_ptr<ProgramDocument>&)) {
    return [this, act] {
      if (ProgramTab* tab = editor_->current_tab(); tab != nullptr && analysis_commands_ != nullptr) (analysis_commands_->*act)(tab->document());
    };
  };
  analysis_pill_->set_actions({.analyze = of_front(&AnalysisCommands::analyze),
                               .options = of_front(&AnalysisCommands::options_then_analyze),
                               .open_tasks = [this] { (void)focus_panel(tasks_dock_); }});
  right_row->addWidget(analysis_pill_, 0, Qt::AlignVCenter);
  assistant_pill_ = new AssistantPill(*this, right);
  right_row->addWidget(assistant_pill_, 0, Qt::AlignVCenter);
  // The window's layouts: Code, and AI (there while the AI's on: the AI's commands hold it).
  QButtonGroup* layouts = nullptr;
  layout_switch_ = pill_switch({tr("Code"), tr("AI")}, right, layouts);
  layouts->button(0)->setObjectName(QStringLiteral("LayoutSwitchCode"));
  layouts->button(0)->setToolTip(tr("The Code layout: the panels and editors as you arrange them"));
  layouts->button(1)->setObjectName(QStringLiteral("LayoutSwitchAi"));
  layouts->button(1)->setToolTip(tr("The AI layout: the threads, the conversation, the code following the run and its changes"));
  set_tip_command(layouts->button(1), QStringLiteral("assistant.agent_view"));
  connect(layouts, &QButtonGroup::idClicked, this, [this](int id) { set_window_layout(id == 1 ? WindowLayout::Ai : WindowLayout::Code); });
  right_row->addWidget(layout_switch_, 0, Qt::AlignVCenter);
  header_ = new QToolBar(tr("Header"), right);
  header_->setObjectName(QStringLiteral("HeaderBar"));
  header_->setIconSize(QSize(icon_px(IconSize::Rail), icon_px(IconSize::Rail)));
  right_row->addWidget(header_, 0, Qt::AlignVCenter);
  right->installEventFilter(this);  // its width changes with the pill's: the middle stays in the middle
  top_grid_->addWidget(left, 0, 0);
  left->installEventFilter(this);  // its width changes as menus come (scripts') and go: the middle stays in the middle
  top_grid_->addWidget(middle, 0, 1);
  top_grid_->addWidget(right, 0, 2, Qt::AlignRight);
  top_grid_->setColumnStretch(1, 1);  // the sides take the room they need, the middle the rest
  setMenuWidget(top_bar_);
  top_bar_->installEventFilter(this);  // its height for the other title bars, its width for its columns
}

void MainWindow::build_window_controls() {
  if (!store_.get(keys::custom_title_bar)) return;
  setWindowFlag(Qt::FramelessWindowHint, true);
  setProperty("frameless", true);
  window_edge_ = new WindowEdge(this, kWindowEdge);
  window_controls_ = new QWidget(top_bar_);
  auto* row = new QHBoxLayout(window_controls_);
  row->setContentsMargins(space(Space::XS), 0, 0, 0);
  row->setSpacing(metrics::tight);
  const auto button = [&](std::string_view name, const QString& tip, const char* object) {
    auto* b = new QToolButton(window_controls_);
    b->setObjectName(QString::fromLatin1(object));
    b->setIcon(icon(name, "ui.rail_icon"));
    b->setToolTip(tip);
    b->setAutoRaise(true);
    b->setFocusPolicy(Qt::NoFocus);
    row->addWidget(b);
    return b;
  };
  connect(button("minus", tr("Minimize"), "WindowButton"), &QToolButton::clicked, this, &QWidget::showMinimized);
  maximize_ = button("square", tr("Maximize"), "WindowButton");
  connect(maximize_, &QToolButton::clicked, this, &MainWindow::toggle_maximized);
  auto* close = button("x", tr("Close"), "WindowClose");
  close->setIcon(icon_with_hover("x", "ui.rail_icon", "ui.error:ink"));  // on red under the pointer
  connect(close, &QToolButton::clicked, this, &QWidget::close);
  top_grid_->addWidget(window_controls_, 0, 3);
  top_bar_->installEventFilter(this);  // what's left of the top bar moves the window
  update_window_controls();
}

void MainWindow::toggle_maximized() {
  if (isMaximized()) {
    showNormal();
  } else {
    showMaximized();
  }
}

void MainWindow::update_window_controls() {
  if (window_controls_ == nullptr) return;
  const bool full = isMaximized() || isFullScreen();
  maximize_->setIcon(icon(full ? "copy" : "square", "ui.rail_icon"));
  maximize_->setToolTip(full ? tr("Restore") : tr("Maximize"));
  // A border to take hold of, unless there's nothing to resize.
  const int edge = full ? 0 : kWindowEdge;
  setContentsMargins(edge, edge, edge, edge);
  window_edge_->setVisible(!full);
}

void MainWindow::changeEvent(QEvent* event) {
  QMainWindow::changeEvent(event);
  if (event->type() == QEvent::WindowStateChange) update_window_controls();
}

void MainWindow::apply_go_to_width() {
  // It takes what room there is, up to ui.go_to_width (center_top_bar holds it to the middle).
  if (top_grid_ != nullptr && top_grid_->itemAtPosition(0, 0) != nullptr && top_grid_->itemAtPosition(0, 2) != nullptr) center_top_bar();
}

void MainWindow::place_go_to_keys() {
  if (go_to_keys_ == nullptr) return;
  // Not over the words: in a narrow window they come first.
  const QSize hint = go_to_keys_->sizeHint();
  const int words = 2 * space(Space::S) + icon_px(IconSize::Row) + space(Space::XS) + omnibox_->fontMetrics().horizontalAdvance(omnibox_->placeholderText());
  const bool show = omnibox_->text().isEmpty() && !hint.isEmpty() && omnibox_->width() >= words + space(Space::XS) + hint.width() + space(Space::S);
  go_to_keys_->setVisible(show);
  const int right = space(Space::S);
  go_to_keys_->setGeometry(omnibox_->width() - right - hint.width(), (omnibox_->height() - hint.height()) / 2, hint.width(), hint.height());
  omnibox_->setTextMargins(0, 0, show ? hint.width() + space(Space::XS) : 0, 0);
}

void MainWindow::fit_menu_bar() {
  // QMenuBar puts its items at its top and leaves its spare room below them, so centered in the
  // row their text sat above Go to anything's: it is made as tall as its items with the
  // same room above them as below.
  if (menu_bar_ == nullptr || menu_bar_->actions().isEmpty()) return;
  const QRect item = menu_bar_->actionGeometry(menu_bar_->actions().front());
  if (item.height() > 0) menu_bar_->setFixedHeight(item.height() + 2 * std::max(0, item.top()));
}

void MainWindow::center_top_bar() {
  fit_menu_bar();
  // Back and Forward stay whole in a narrow window.
  nav_->setMinimumWidth(nav_->sizeHint().width());
  const int gap = top_grid_->horizontalSpacing();
  const int controls = window_controls_ != nullptr && !window_controls_->isHidden() ? window_controls_->sizeHint().width() + gap : 0;
  const QWidget* left_side = top_grid_->itemAtPosition(0, 0)->widget();
  const QWidget* right_side = top_grid_->itemAtPosition(0, 2)->widget();
  const int mark = left_side->layout()->itemAt(0)->sizeHint().width() + left_side->layout()->spacing();  // Geryon's icon
  const int nav = nav_->minimumWidth() + metrics::tight;  // Back and Forward, left of the box
  const QMargins m = top_grid_->contentsMargins();
  const int room = top_bar_->width() - m.left() - m.right() - 2 * gap;
  const int want = static_cast<int>(store_.get(keys::go_to_width));
  const int least = std::min(want, kLeastGoTo);
  int menus = menu_bar_->sizeHint().width();
  int right = right_side->sizeHint().width() + controls;
  for (const auto [is_short, words] : {std::pair(analysis_pill_->is_short(), analysis_pill_->spare()), std::pair(assistant_pill_->is_short(), assistant_pill_->spare())}) {
    if (is_short) right += words;  // as they'd be with them
  }
  // Go to anything gives up its room first, down to its least. Then, one after another and each
  // only if that isn't enough: the pills' words, the menus from the last (behind their »), and
  // what's left of the box.
  const auto left_over = [&] { return room - mark - menus - nav - right; };
  const auto shorten = [&](auto& pill) {
    const bool shorter = left_over() < least && pill.spare() > 0;
    if (shorter) right -= pill.spare();
    pill.set_short(shorter);
  };
  shorten(*analysis_pill_);
  shorten(*assistant_pill_);
  QList<QAction*> shown = menu_bar_->actions();
  shown.removeIf([](const QAction* a) { return !a->isVisible(); });
  if (const auto* more = menu_bar_->findChild<QWidget*>(QStringLiteral("qt_menubar_ext_button")); more != nullptr) {
    const int edge = menu_bar_->style()->pixelMetric(QStyle::PM_MenuBarPanelWidth, nullptr, menu_bar_);
    for (qsizetype n = shown.size() - 1; n > 0 && left_over() < least; --n) menus = menu_bar_->actionGeometry(shown[n - 1]).right() + 1 + edge + more->sizeHint().width();
  }
  menu_bar_->setFixedWidth(menus);
  // The box in the middle of the window, Back and Forward just left of it: up to ui.go_to_width
  // wide, giving up a third of that to stay in the middle. Where that isn't enough it takes the
  // room there is between the menus at the left and the buttons at the right, as near the middle
  // as they let it be.
  const int lhs = mark + menus + nav;
  int box = std::min(want, room - 2 * std::max(lhs, right));
  int start = (room - box) / 2;  // where the box starts, from the columns' start
  if (box < want * 2 / 3) {
    box = std::clamp(left_over(), std::min(want, 2 * icon_px(IconSize::Row)), want);
    start = std::clamp((room - box) / 2, lhs, std::max(lhs, room - right - box));
  }
  omnibox_->setFixedWidth(box);
  top_grid_->setColumnMinimumWidth(0, std::max(0, start - nav));
  top_grid_->setColumnMinimumWidth(2, std::max(0, room - start - box - controls));
}

namespace {
constexpr int kLongestStatusName = 320;  ///< px: past it a name in the status bar is cut in its middle
}  // namespace

void MainWindow::build_status_bar() {
  // Segments: where the cursor is at the left, the state of things at the right; each a button
  // that opens what it names.
  const auto segment = [this](QWidget* parent, const char* name, std::string glyph, const QString& tip) {
    auto* s = new StatusSegment(parent);
    s->setObjectName(QString::fromLatin1(name));
    if (!glyph.empty()) s->set_glyph(std::move(glyph));
    s->setToolTip(tip);
    connect(s, &StatusSegment::shown_changed, this, &MainWindow::divide_status);
    return s;
  };
  location_ = new QWidget(statusBar());
  location_->setObjectName(QStringLiteral("StatusLocation"));
  auto* location_row = new QHBoxLayout(location_);
  location_row->setContentsMargins(0, 0, 0, 0);
  location_row->setSpacing(0);
  address_status_ = segment(location_, "StatusAddress", "map-pin", tr("The cursor's address: click to go to another"));
  set_tip_command(address_status_, QStringLiteral("app.go_to"));
  QFont code = code_font(store_);
  code.setPointSizeF(statusBar()->font().pointSizeF());  // lint:allow(raw-size): the code face at the status bar's own size
  address_status_->set_text_font(code);
  connect(address_status_, &QAbstractButton::clicked, this, [this] {
    if (QAction* go = commands_->action(QStringLiteral("app.go_to"))) go->trigger();
  });
  symbol_status_ = segment(location_, "StatusSymbol", "square-function", tr("The function or label the cursor is in, and how far into it: click to go to its start"));
  connect(symbol_status_, &QAbstractButton::clicked, this, [this] {
    if (ListingView* v = current_view(); v != nullptr && symbol_status_at_.valid()) v->go_to(symbol_status_at_);
  });
  field_status_ = segment(location_, "StatusField", {}, tr("The listing field the cursor is in"));
  field_status_->setCursor(Qt::ArrowCursor);
  offset_status_ = segment(location_, "StatusFileOffset", {}, tr("The memory block the cursor is in, and its byte's offset in the imported file: click for Memory Map"));
  set_tip_command(offset_status_, QStringLiteral("view.panel.memory_map"));
  connect(offset_status_, &QAbstractButton::clicked, this, [this] {
    reveal_panel(docks_, QStringLiteral("memory_map"));
  });
  for (StatusSegment* s : {address_status_, symbol_status_, field_status_, offset_status_}) location_row->addWidget(s);
  function_status_ = segment(statusBar(), "StatusFunction", "square-function", tr("The function the cursor is in: click to go to its entry"));
  connect(function_status_, &QAbstractButton::clicked, this, [this] {
    if (ListingView* v = current_view(); v != nullptr && function_status_entry_.valid()) v->go_to(function_status_entry_);
  });
  instruction_status_ = segment(statusBar(), "StatusInstruction", {}, tr("The cursor's instruction, as SLEIGH prints it: click for the Instruction panel"));
  set_tip_command(instruction_status_, QStringLiteral("instruction.info"));
  connect(instruction_status_, &QAbstractButton::clicked, this, [this] {
    if (QAction* a = commands_->action(QStringLiteral("instruction.info"))) a->trigger();
  });
  fragment_status_ = segment(statusBar(), "StatusFragment", "folder-tree", tr("The program tree fragment the cursor is in"));
  fragment_status_->setCursor(Qt::ArrowCursor);
  selection_status_ = segment(statusBar(), "StatusSelection", {}, tr("What is selected: click for the Select menu"));
  connect(selection_status_, &QAbstractButton::clicked, this, [this] {
    for (QAction* top : menu_bar_->actions()) {
      if (top->menu() == nullptr || top->text().remove(QLatin1Char('&')) != tr("Select")) continue;
      open_over(*top->menu(), *selection_status_);
      return;
    }
  });
  marked_status_ = segment(statusBar(), "StatusMarked", {}, tr("What the program holds that wants a look: click to list it"));
  connect(marked_status_, &QAbstractButton::clicked, this, [this] {
    if (!marked_state_.isEmpty()) panels_->show_marked(marked_state_);
  });
  project_status_ = segment(statusBar(), "StatusProject", "folder", {});
  project_status_->setCursor(Qt::ArrowCursor);
  tasks_status_ = new TasksChip(workspace_->tasks(), statusBar());
  tasks_status_->set_open_panel([this] { (void)focus_panel(tasks_dock_); });
  connect(tasks_status_, &StatusSegment::shown_changed, this, &MainWindow::divide_status);
  analysis_status_ = new QLabel(statusBar());
  analysis_status_->setObjectName(QStringLiteral("StatusAnalysis"));
  analysis_commands_->set_status_label(analysis_status_);
  language_status_ = segment(statusBar(), "StatusLanguage", "cpu", {});
  connect(language_status_, &QAbstractButton::clicked, this, [this] {
    if (QAction* a = commands_->action(QStringLiteral("program.summary"))) a->trigger();
  });
  keymap_status_ = segment(statusBar(), "StatusKeymap", "keyboard", {});
  connect(keymap_status_, &QAbstractButton::clicked, this, [this] {
    if (!settings_handler_) return;
    if (SettingsWindow* editor = settings_handler_()) editor->show_key(QString::fromLatin1(keys::keymap.name));
  });
  unsaved_status_ = segment(statusBar(), "StatusUnsaved", {}, tr("Whether the program has changes to save: click to save, undo or redo"));
  connect(unsaved_status_, &QAbstractButton::clicked, this, [this] {
    auto* menu = new ItemMenu(this);
    menu->setAttribute(Qt::WA_DeleteOnClose);
    for (const char* id : {"project.save", "edit.undo", "edit.redo"}) {
      if (QAction* a = commands_->action(QString::fromLatin1(id))) menu->addAction(a);
    }
    open_over(*menu, *unsaved_status_);
  });
  for (StatusSegment* s : {symbol_status_, function_status_, fragment_status_, project_status_}) s->set_most(kLongestStatusName);
  statusBar()->setSizeGripEnabled(false);
  statusBar()->installEventFilter(this);
}

void MainWindow::update_status() {
  if (!session_->is_open()) {
    project_status_->set_content(tr("No project"));
  } else {
    project_status_->set_content(session_->writable() ? session_->name() : tr("%1 (read-only)").arg(session_->name()));
  }
  const std::string keymap = store_.get(keys::keymap);
  QString keymap_name = QString::fromStdString(keymap);
  if (keymaps_ != nullptr) {  // made after the shell's first build; update_status runs again then
    for (const Keymap* k : keymaps_->presets()) {
      if (k->id() == keymap) keymap_name = QString::fromStdString(k->name());
    }
  }
  keymap_status_->set_content(keymap_name);
  if (welcome_ != nullptr) welcome_->refresh_keys(keymap_name);
  keymap_status_->setToolTip(tr("The keymap, %1: click to change it").arg(keymap_name));
  project_status_->setToolTip(session_->is_open() ? (session_->read_only_reason().isEmpty() ? QString::fromStdString(session_->path().string())
                                                                                              : session_->read_only_reason())
                                                  : QString());
}

void MainWindow::update_marked_status() {
  // "? 3 guesses": what the front program holds, for each state that wants counting.
  marked_state_.clear();
  QStringList parts;
  const ProgramTab* tab = editor_ != nullptr ? editor_->current_tab() : nullptr;
  const std::shared_ptr<ProgramDocument> document = tab != nullptr ? tab->document() : nullptr;
  if (document != nullptr && document->loaded()) {
    const program::SymbolTable& symbols = document->listing().symbols();
    std::map<program::Provenance, int> counts;
    for (const program::Symbol* s : symbols.marked_symbols()) ++counts[symbols.provenance(*s)];
    for (const auto& [state, count] : counts) {
      const Indicator* mark = workspace_->indicators().of(state);
      if (mark == nullptr || !mark->status_count) continue;
      parts.push_back(mark->symbol + QLatin1Char(' ') + Indicators::count(state, count));
      if (marked_state_.isEmpty()) marked_state_ = Indicators::label(state);
    }
  }
  marked_status_->set_content(parts.join(QStringLiteral("  ")));
}

void MainWindow::update_program_status() {
  update_title();
  const std::shared_ptr<ProgramDocument> doc = current_document();
  if (doc == nullptr || !doc->loaded()) {
    language_status_->clear_content();
    unsaved_status_->clear_content();
    return;
  }
  // x86:LE:64 · gcc: Ghidra's language id without its "default" variant, and the compiler.
  const program::Program& p = doc->program();
  QString language = QString::fromStdString(p.language_id());
  if (language.endsWith(QStringLiteral(":default"))) language.chop(8);
  language_status_->set_content(language, QString::fromStdString(p.compiler_spec_id()));
  language_status_->setToolTip(tr("%1, compiler %2: click for the program's summary").arg(QString::fromStdString(p.language_id()), QString::fromStdString(p.compiler_spec_id())));
  if (!doc->unsaved()) {
    unsaved_status_->set_glyph("check", "ui.success");
    unsaved_status_->set_content(tr("Saved"));
  } else {
    const std::optional<int> steps = doc->unsaved_steps();
    unsaved_status_->set_glyph("circle-dot", "ui.warning");
    const QString text = !steps ? tr("Unsaved changes") : *steps == 1 ? tr("1 unsaved change") : tr("%1 unsaved changes").arg(*steps);
    unsaved_status_->set_content(text, {}, "ui.warning");
  }
}

void MainWindow::fit_status() {
  using Give = StatusSegment::Give;
  if (symbol_status_ == nullptr || statusBar()->layout() == nullptr) return;
  struct Step {
    StatusSegment* segment;
    Give give = Give::Nothing;  ///< what it leaves out from here on
    int most = 0;               ///< or how long its name is from here on
  };
  constexpr int kShortName = 160, kLeastName = 80;
  // Short of room, the detail goes first: the file's offset and its section, the offset in the
  // function, then what's past the start of long names; then what the program and the window are.
  const std::array steps{
      Step{offset_status_, Give::Quiet},          Step{offset_status_, Give::Whole},           Step{symbol_status_, Give::Quiet},
      Step{function_status_, {}, kShortName},     Step{fragment_status_, {}, kShortName},      Step{project_status_, {}, kShortName},
      Step{symbol_status_, {}, kShortName},       Step{language_status_, Give::Quiet},         Step{keymap_status_, Give::Whole},
      Step{language_status_, Give::Whole},        Step{fragment_status_, Give::Whole},         Step{instruction_status_, Give::Whole},
      Step{field_status_, Give::Whole},           Step{project_status_, Give::Whole},          Step{function_status_, {}, kLeastName},
      Step{symbol_status_, {}, kLeastName}};
  struct Given {
    Give give = Give::Nothing;
    int most = 0;
  };
  std::map<StatusSegment*, Given> given;
  for (const Step& step : steps) {
    Given& g = given[step.segment];
    if (step.most > 0) g.most = kLongestStatusName;
  }
  int over = statusBar()->layout()->minimumSize().width() - statusBar()->width();
  for (const auto& [s, g] : given) over += s->width_giving(Give::Nothing, g.most) - s->width_giving(s->give());
  for (const Step& step : steps) {
    if (over <= 0) break;
    Given& g = given[step.segment];
    const int was = step.segment->width_giving(g.give, g.most);
    if (step.most > 0) {
      g.most = step.most;
    } else {
      g.give = step.give;
    }
    over -= was - step.segment->width_giving(g.give, g.most);
  }
  for (const auto& [s, g] : given) {
    s->set_most(g.most);
    s->set_give(g.give);
  }
}

QString MainWindow::selection_text(ListingView& view) {
  const program::AddressSet& selection = view.selection();
  if (selection.empty()) return {};
  // The instructions too, up to as many as are counted in no time.
  constexpr std::int64_t kMost = 100000;
  std::int64_t instructions = 0;
  const std::map<program::Address, program::InstructionReader::Stored>& all = view.model().instruction_reader().all();
  const std::vector<program::AddressSet::Range> ranges = selection.ranges();
  for (const program::AddressSet::Range& r : ranges) {
    for (auto it = all.lower_bound(r.first); it != all.end() && it->first <= r.last && instructions < kMost; ++it) ++instructions;
  }
  const QString size = count_text(static_cast<std::int64_t>(selection.count()), "byte(s)");
  return instructions == 0 || instructions == kMost ? tr("%1 selected").arg(size) : tr("%1, %2 selected").arg(size, count_text(instructions, "instruction(s)"));
}

void MainWindow::divide_status() {
  for (const std::vector<QWidget*>* side : {&status_left_, &status_right_}) {
    bool first = true;
    for (QWidget* item : *side) {
      std::vector<QWidget*> parts{item};
      if (item == location_) {
        parts.clear();
        auto* row = location_->layout();
        for (int i = 0; i < row->count(); ++i) parts.push_back(row->itemAt(i)->widget());
      }
      for (QWidget* w : parts) {
        if (w == nullptr || w->isHidden()) continue;
        if (auto* segment = qobject_cast<StatusSegment*>(w)) segment->set_divided(!first);
        first = false;
      }
    }
  }
}

void MainWindow::update_ai_visibility() {
  // The switch reaches every surface through the registry; the panels also follow the review
  // settings, which change it with them.
  if (ai_commands_ != nullptr) ai_commands_->update_visibility(workspace_->ai().enabled());
}

void MainWindow::place_favorites() {
  for (const QString& id : placed_favorites_) commands_->remove(id);
  placed_favorites_.clear();
  for (const std::string& favorite : store_.get(keys::data_types_favorites)) {
    // "<root>:<path>", the Data Types panel's key for it being "<root>\n<path>".
    const std::size_t colon = favorite.find(':');
    if (colon == std::string::npos || colon + 1 >= favorite.size()) continue;
    const QString root = QString::fromStdString(favorite.substr(0, colon));
    const QString path = QString::fromStdString(favorite.substr(colon + 1));
    // Ghidra's "Define <favorite data type>": its id from the path.
    QString slug;
    for (const QChar c : path.mid(path.startsWith(QLatin1Char('/')) ? 1 : 0)) slug += c.isLetterOrNumber() || c == QLatin1Char('_') ? c : QLatin1Char('_');
    const QString id = QStringLiteral("data.define.") + slug;
    if (slug.isEmpty() || commands_->action(id) != nullptr) continue;
    commands_->add(id, tr("Define %1").arg(path.section(QLatin1Char('/'), -1)), tr("Data"), [this, key = root + QLatin1Char('\n') + path] {
      if (edit_commands_ != nullptr) edit_commands_->drop_type(key);
    });
    placed_favorites_.push_back(id);
  }
}

void MainWindow::place_scripts() {
#ifdef GERYON_SCRIPTING
  for (const PlacedScript& placed : placed_scripts_) {
    if (QAction* gone = commands_->action(placed.id)) std::erase(header_actions_, gone);
    commands_->remove(placed.id);
  }
  placed_scripts_.clear();
  for (const ScriptManagerPanel::Placement& place : script_manager_->placements()) {
    // A command of its own, named for its file so the keymap can bind it.
    const QString id = QStringLiteral("script.") + QString::fromLatin1(QCryptographicHash::hash(place.path.toUtf8(), QCryptographicHash::Sha1).toHex().left(12));
    const QString shown = place.menu.isEmpty() ? place.title : place.menu.section(QLatin1Char('/'), -1);
    QAction* action = commands_->add(id, shown, tr("Scripts"), [this, path = place.path] { script_manager_->run(path); }, "file-code");
    action->setToolTip(place.title + QStringLiteral("\n") + place.path);
    placed_scripts_.push_back({id, place.key, place.menu, place.toolbar, {}});
  }
  for (const ExtensionAction& extension : workspace_->extensions().actions()) {
    const QString id = QStringLiteral("extension.") + extension.id;
    if (commands_->action(id) != nullptr) continue;
    const QString shown = extension.menu.isEmpty() ? extension.title : extension.menu.section(QLatin1Char('/'), -1);
    QAction* action = commands_->add(id, shown, tr("Extensions"), [this, which = extension.id] {
      if (auto why = workspace_->extensions().run(which, this)) refuse(*why);
    }, "puzzle");
    action->setToolTip(extension.title + QStringLiteral("\n") + extension.path);
    placed_scripts_.push_back({id, extension.key, extension.menu, false, extension.context});
  }
  // The keymap's keys first (a user's binding of a script's command), then each one's own.
  keymaps_->reload();
  fill_script_keys();
  set_menu_letters(menu_bar_, *commands_);
  place_script_menus();
#endif
}

void MainWindow::fill_script_keys() {
  for (const PlacedScript& placed : placed_scripts_) {
    QAction* action = commands_->action(placed.id);
    if (action == nullptr || placed.key.isEmpty() || !action->shortcut().isEmpty()) continue;
    // A script's own key, from its decorator: the keymap's comes first.
    const QKeySequence key = QKeySequence::fromString(placed.key, QKeySequence::PortableText);  // lint:allow(raw-keys): the script's, not ours
    if (key.isEmpty()) continue;
    // A key a command has already stays that command's.
    const auto taken = std::ranges::find_if(commands_->actions(), [&](const QAction* other) { return other != action && other->shortcuts().contains(key); });
    if (taken != commands_->actions().end()) {
      refuse(tr("%1 asks for %2, which %3 has").arg(action->text(), placed.key, (*taken)->text().remove(QLatin1Char('&'))));
      continue;
    }
    action->setShortcut(key);
  }
}

void MainWindow::place_script_menus() {
  for (const PlacedScript& placed : placed_scripts_) {
    QAction* action = commands_->action(placed.id);
    if (action == nullptr) continue;
    if (placed.toolbar && std::ranges::find(header_actions_, action) == header_actions_.end()) {
      header_->addAction(action);
      header_actions_.push_back(action);
    }
    const QStringList parts = placed.menu.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (parts.size() < 2) continue;  // a menu, then what it is called in it
    // The menu of that name, or a new one; then its submenus, made as they are needed.
    ItemMenu* menu = nullptr;
    for (QAction* top : menu_bar_->actions()) {
      if (top->text().remove(QLatin1Char('&')).compare(parts.front(), Qt::CaseInsensitive) == 0) menu = qobject_cast<ItemMenu*>(top->menu());
    }
    if (menu == nullptr) menu = add_bar_menu(menu_bar_, parts.front());
    for (qsizetype i = 1; i + 1 < parts.size(); ++i) {
      ItemMenu* sub = nullptr;
      for (QAction* entry : menu->actions()) {
        if (entry->text().remove(QLatin1Char('&')) == parts[i]) sub = qobject_cast<ItemMenu*>(entry->menu());
      }
      if (sub == nullptr) sub = menu->addMenu(parts[i]);
      menu = sub;
    }
    if (!menu->actions().contains(action)) menu->addAction(action);
  }
}

MainWindow::PanelLists MainWindow::panel_lists() const {
  PanelLists lists;
  std::vector<const QAction*> had;
  const auto known = [&](const QString& id) {
    const QAction* command = panel_command(id);
    if (command == nullptr || !command->isVisible() || std::ranges::find(had, command) != had.end()) return false;
    had.push_back(command);
    return true;
  };
  for (const settings::StringList& ids : {store_.get(keys::rail_panels), store_.get(keys::rail_tools)}) {
    if (!lists.rail.empty() && !lists.rail.back().isEmpty()) lists.rail.emplace_back();
    for (const std::string& id : ids) {
      if (id != "-") {
        if (known(QString::fromStdString(id))) lists.rail.push_back(QString::fromStdString(id));
      } else if (!lists.rail.empty() && !lists.rail.back().isEmpty()) {
        lists.rail.emplace_back();
      }
    }
  }
  if (!lists.rail.empty() && lists.rail.back().isEmpty()) lists.rail.pop_back();
  if (known(QStringLiteral("decompiler"))) lists.others.push_back(QStringLiteral("decompiler"));
  for (const auto& [id, area] : panel_areas_) {
    if (known(id)) lists.others.push_back(id);
  }
  std::ranges::sort(lists.others, [this](const QString& a, const QString& b) { return QString::localeAwareCompare(panel_title(a), panel_title(b)) < 0; });
  return lists;
}

QString MainWindow::panel_title(const QString& id) const {
  if (const ads::CDockWidget* dock = docks_->findDockWidget(id)) return dock->windowTitle();
  const QAction* command = panel_command(id);
  return command != nullptr ? command->toolTip() : id;
}

void MainWindow::fill_panels_menu(ItemMenu* menu) {
  // Every panel there is, by its name, ticked while it's open: the rail's, in its order and
  // groups, then the AI's; the rest in a submenu, so that the list fits a small screen. Made as
  // it opens: scripts bring panels of their own.
  menu->setObjectName(QStringLiteral("PanelsMenu"));
  connect(menu, &QMenu::aboutToShow, this, [this, menu] {
    menu->clear();
    qDeleteAll(menu->findChildren<ItemMenu*>(QString(), Qt::FindDirectChildrenOnly));
    const auto add = [this](ItemMenu* into, const QString& id) {
      QAction* command = panel_command(id);
      const ads::CDockWidget* dock = docks_->findDockWidget(id);
      QAction* item = into->addAction(panel_title(id));
      item->setCheckable(true);
      item->setChecked(dock != nullptr ? !dock->isClosed() : command->isChecked());
      item->setProperty("panel", id);
      item->setShortcut(command->shortcut());
      item->setShortcutContext(Qt::WidgetShortcut);  // shown; the command has the key
      connect(item, &QAction::triggered, command, &QAction::trigger);
    };
    PanelLists lists = panel_lists();
    for (const QString& id : lists.rail) {
      if (id.isEmpty()) {
        menu->addSeparator();
      } else {
        add(menu, id);
      }
    }
    menu->addSeparator();
    for (const char* ai : {"assistant", "threads", "run_changes"}) {
      if (std::erase(lists.others, QLatin1String(ai)) != 0) add(menu, QString::fromLatin1(ai));
    }
    menu->addSeparator();
    if (!lists.others.empty()) {
      ItemMenu* more = menu->addMenu(tr("More Panels"));
      for (const QString& id : lists.others) add(more, id);
    }
    QAction* rail = menu->addAction(tr("Customize the Rail…"));
    connect(rail, &QAction::triggered, this, [this] { show_settings_page(QStringLiteral("keys.toolbars")); });
  });
}

void MainWindow::rebuild_shell() {
  // Menus: command ids from the settings, "-" between groups.
  menu_bar_->clear();
  for (ItemMenu* old : menu_bar_->findChildren<ItemMenu*>(QString(), Qt::FindDirectChildrenOnly)) old->deleteLater();
  const auto fill = [this](const QString& title, const settings::StringList& ids) {
    ItemMenu* menu = add_bar_menu(menu_bar_, title);
    // "Submenu/command.id" puts a command in a submenu of that name, made where its first entry
    // is; "Submenu/-" separates within it. Command ids have dots, never slashes.
    struct Sub {
      ItemMenu* menu = nullptr;
      bool pending_separator = false;
    };
    std::vector<std::pair<QString, Sub>> subs;
    bool pending_separator = false;
    for (const std::string& raw : ids) {
      const QString entry = QString::fromStdString(raw);
      if (entry == QLatin1String("@panels")) {
        if (pending_separator && !menu->actions().isEmpty()) menu->addSeparator();
        pending_separator = false;
        fill_panels_menu(menu->addMenu(tr("Panels")));
        continue;
      }
      const qsizetype slash = entry.lastIndexOf(QLatin1Char('/'));
      ItemMenu* into = menu;
      bool* separator = &pending_separator;
      QString id = entry;
      if (slash > 0) {
        const QString name = entry.left(slash);
        id = entry.mid(slash + 1);
        auto it = std::ranges::find_if(subs, [&](const auto& s) { return s.first == name; });
        if (it == subs.end()) {
          if (pending_separator) menu->addSeparator();
          pending_separator = false;
          subs.emplace_back(name, Sub{menu->addMenu(name), false});
          it = std::prev(subs.end());
        }
        into = it->second.menu;
        separator = &it->second.pending_separator;
      }
      if (id == QLatin1String("-")) {
        *separator = !into->actions().isEmpty();
        continue;
      }
      if (QAction* a = commands_->action(id)) {
        if (*separator) into->addSeparator();
        *separator = false;
        into->addAction(a);
      }
    }
    // A submenu none of whose commands exist goes.
    for (const auto& [name, sub] : subs) {
      if (sub.menu->actions().isEmpty()) menu->removeAction(sub.menu->menuAction());
    }
  };
  fill(tr("&Project"), store_.get(keys::menu_project));
  fill(tr("&Edit"), store_.get(keys::menu_edit));
  fill(tr("&View"), store_.get(keys::menu_view));
  fill(tr("&Select"), store_.get(keys::menu_select));
  fill(tr("Sea&rch"), store_.get(keys::menu_search));
  fill(tr("&Analysis"), store_.get(keys::menu_analysis));
  fill(tr("&Graph"), store_.get(keys::menu_graph_bar));
  fill(tr("&Tools"), store_.get(keys::menu_tools));
  fill(tr("&Help"), store_.get(keys::menu_help));
  // The header's command buttons, after the spacer.
  for (QAction* a : header_actions_) header_->removeAction(a);
  header_actions_.clear();
  for (const std::string& id : store_.get(keys::header_commands)) {
    if (QAction* a = commands_->action(QString::fromStdString(id))) {
      header_->addAction(a);
      header_actions_.push_back(a);
    }
  }
  set_menu_letters(menu_bar_, *commands_);
  place_script_menus();  // the menus were made again: scripts go back in them
  apply_go_to_width();
  center_top_bar();
  // The rail: its groups, a line between each two, and at its foot the tools.
  rail_->clear();
  const auto fill_rail = [this](const settings::StringList& ids) {
    bool line = false;
    bool any = false;
    for (const std::string& id : ids) {
      if (id == "-") {
        line = any;
        continue;
      }
      QAction* a = panel_command(QString::fromStdString(id));
      if (a == nullptr || rail_->actions().contains(a)) continue;
      if (line) rail_->addSeparator();
      line = false;
      any = true;
      const QString panel = a->property("panel_id").toString();
      a->setProperty("rail_id", panel.isEmpty() ? QString::fromStdString(id) : panel);
      rail_->addAction(a);
      if (auto* button = qobject_cast<QToolButton*>(rail_->widgetForAction(a)); button != nullptr && button->findChild<QWidget*>(QStringLiteral("RailMarks"), Qt::FindDirectChildrenOnly) == nullptr) new RailMarks(button);
    }
  };
  fill_rail(store_.get(keys::rail_panels));
  const settings::StringList foot = store_.get(keys::rail_tools);
  if (std::ranges::any_of(foot, [this](const std::string& id) { return panel_command(QString::fromStdString(id)) != nullptr; })) {
    rail_->addAction(rail_spacer_);
    fill_rail(foot);
  }
  auto* fold = rail_->findChild<RailFold*>();
  if (fold == nullptr) fold = new RailFold(*rail_, [](QToolButton& button) { new RailMarks(&button); }, [this] { schedule_rail_update(); });
  fold->refilled();
  schedule_rail_update();
  // The status bar's items, in order: where the cursor is at the left, the state of things at
  // the right.
  const std::vector<std::pair<const char*, QWidget*>> items{
      {"location", location_}, {"function", function_status_}, {"instruction", instruction_status_}, {"fragment", fragment_status_},
      {"selection", selection_status_}, {"marked", marked_status_}, {"project", project_status_}, {"tasks", tasks_status_},
      {"analysis", analysis_status_}, {"language", language_status_}, {"keymap", keymap_status_}, {"unsaved", unsaved_status_}};
  const auto use = [](QWidget* w, bool on) {
    if (auto* segment = qobject_cast<StatusSegment*>(w)) {
      segment->set_in_use(on);
    } else {
      w->setVisible(on);
    }
  };
  for (const auto& [name, w] : items) {
    statusBar()->removeWidget(w);
    use(w, false);
  }
  status_left_.clear();
  status_right_.clear();
  for (const std::string& item : store_.get(keys::statusbar_items)) {
    const auto it = std::ranges::find_if(items, [&](const auto& entry) { return item == entry.first; });
    if (it == items.end() || std::ranges::find(status_left_, it->second) != status_left_.end() ||
        std::ranges::find(status_right_, it->second) != status_right_.end()) continue;
    const bool right = item == "project" || item == "tasks" || item == "analysis" || item == "language" || item == "keymap" || item == "unsaved";
    if (right) {
      statusBar()->addPermanentWidget(it->second);
      status_right_.push_back(it->second);
    } else {
      statusBar()->addWidget(it->second);
      status_left_.push_back(it->second);
    }
    use(it->second, true);
  }
  update_program_status();
  divide_status();
  update_status();
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event) {
  if (watched == statusBar() && (event->type() == QEvent::Resize || event->type() == QEvent::LayoutRequest)) {
    QMetaObject::invokeMethod(this, &MainWindow::fit_status, Qt::QueuedConnection);  // once its layout knows
  }
  // Dialogs' and floating panels' title bars are as tall as the top bar.
  if (watched == top_bar_ && event->type() == QEvent::Resize) {
    set_title_bar_height(top_bar_->height());
    if (static_cast<QResizeEvent*>(event)->oldSize().width() != top_bar_->width()) center_top_bar();  // room for equal sides or not
  }
  if (watched == top_bar_ && window_controls_ != nullptr) {
    auto* mouse = event->type() == QEvent::MouseButtonPress || event->type() == QEvent::MouseButtonDblClick ? static_cast<QMouseEvent*>(event) : nullptr;
    if (mouse != nullptr && mouse->button() == Qt::LeftButton) {
      if (event->type() == QEvent::MouseButtonDblClick) {
        toggle_maximized();
        return true;
      }
      if (windowHandle() != nullptr && windowHandle()->startSystemMove()) return true;
    }
  }
  if (watched == omnibox_ && event->type() == QEvent::Resize) place_go_to_keys();
  if (event->type() == QEvent::LayoutRequest && top_grid_ != nullptr) {
    QLayoutItem* left = top_grid_->itemAtPosition(0, 0);
    QLayoutItem* right = top_grid_->itemAtPosition(0, 2);
    if (left != nullptr && right != nullptr && (watched == left->widget() || watched == right->widget())) center_top_bar();
  }
  return QMainWindow::eventFilter(watched, event);
}

ads::CDockWidget* MainWindow::add_panel(const QString& id, const QString& title, std::string_view icon_name,
                                        QWidget* content, PanelArea area, const QString& command) {
  auto* dock = new ads::CDockWidget(docks_, title);
  dock->setObjectName(id);
  panel_areas_.emplace_back(id, area);
  // As tall and wide as the area gives it, never scrolled: its table scrolls by itself, and nothing
  // of the window's color is laid behind it.
  dock->setWidget(content, ads::CDockWidget::ForceNoScrollArea);
  content->setProperty("command_place", title);
  const bool table = qobject_cast<TablePanel*>(content) != nullptr || qobject_cast<SearchPanel*>(content) != nullptr;
  dock->setIcon(icon(icon_name, table ? "view.table" : "ui.icon"));
  if (dock->tabWidget() != nullptr) dock->tabWidget()->setProperty("view", table ? QStringLiteral("table") : QStringLiteral("other"));
  // A panel with a header of its own says how narrow it may be made ("least_width"), and no splitter
  // takes it under that.
  if (const int least = content->property("least_width").toInt(); least > 0) {
    content->setMinimumSize(least, kLeastHeight);
    dock->setMinimumSizeHintMode(ads::CDockWidget::MinimumSizeHintFromContentMinimumSize);
  }
  // Panels on a side share its area as tabs (the IDE layout).
  docks_->addDockWidgetTab(side_of(area), dock);
  if (area == PanelArea::Right) {
    (void)panel_action(dock, id, title, icon_name, command);
    // A sidebar opens at its width the first time in a window, unless the layout it came back
    // with had it open (at the width the user left it); after that, as it was left.
    connect(dock, &ads::CDockWidget::viewToggled, this, [this, dock](bool open) {
      if (!open || dock->property(kSidebarSized).toBool()) return;
      QTimer::singleShot(0, this, [this, dock] {
        ads::CDockAreaWidget* a = dock->dockAreaWidget();
        if (a == nullptr || dock->widget() == nullptr || dock->isClosed() || dock->isInFloatingContainer()) return;
        dock->setProperty(kSidebarSized, true);
        sync_panel_headers();  // its header in its tab's place first: the tab doesn't hold it wider
        size_new_area(a, sidebar_width(dock));
      });
    });
    return dock;
  }
  if (area != PanelArea::Left) {
    (void)panel_action(dock, id, title, icon_name, command);
    // The bottom area opens tall enough to work in.
    connect(dock, &ads::CDockWidget::viewToggled, this, [this, dock](bool open) {
      if (!open) return;
      QTimer::singleShot(0, this, [this, dock] {
        ads::CDockAreaWidget* a = dock->dockAreaWidget();
        auto* splitter = a != nullptr ? qobject_cast<QSplitter*>(a->parentWidget()) : nullptr;
        if (splitter == nullptr || splitter->orientation() != Qt::Vertical || a->height() >= 200) return;
        QList<int> sizes = splitter->sizes();
        const int at = splitter->indexOf(a);
        const int total = std::accumulate(sizes.begin(), sizes.end(), 0);
        const int want = std::max(200, total * 3 / 10);
        for (int i = 0; i < sizes.size(); ++i) sizes[i] = i == at ? want : (total - want) / std::max<int>(1, static_cast<int>(sizes.size()) - 1);
        splitter->setSizes(sizes);
      });
    });
    return dock;
  }
  // A left panel opened where the layout it came back with had none open gives the column its
  // width; after that the column is as it was left.
  dock->setProperty(kSidebarSized, true);
  connect(dock, &ads::CDockWidget::viewToggled, this, [this, dock](bool open) {
    if (!open || dock->property(kSidebarSized).toBool()) return;
    QTimer::singleShot(0, this, [this, dock] {
      ads::CDockAreaWidget* a = dock->dockAreaWidget();
      if (a == nullptr || dock->isClosed() || dock->isInFloatingContainer()) return;
      for (ads::CDockWidget* d : a->dockWidgets()) d->setProperty(kSidebarSized, true);
      // The whole column, where the user has split it into areas one above another.
      QWidget* column = a;
      for (auto* up = qobject_cast<QSplitter*>(column->parentWidget()); up != nullptr && up->orientation() == Qt::Vertical && qobject_cast<QSplitter*>(up->parentWidget()) != nullptr; up = qobject_cast<QSplitter*>(column->parentWidget())) column = up;
      if (column->width() < kNoWidth) size_new_area(column, kLeftWidth);
    });
  });
  // Left panels take turns in their area, as an IDE's tool windows do; panels the user
  // split into areas of their own stay open together.
  connect(dock, &ads::CDockWidget::viewToggled, this, [this, dock](bool open) {
    ads::CDockAreaWidget* a = dock->dockAreaWidget();
    // In the AI layout they share the threads' area as tabs: Threads stays.
    if (!open || a == nullptr || window_layout_ == WindowLayout::Ai) return;
    for (ads::CDockWidget* other : a->dockWidgets()) {
      if (other != dock && !other->isClosed()) other->toggleView(false);
    }
  });
  // The rail button shows and focuses the panel; pressed again while it has the focus, it
  // collapses it. It is a command too, so it can have keys and shows in the palette;
  // ui.rail.panels says which panels get a rail button (rebuild_shell).
  (void)panel_action(dock, id, title, icon_name, command);
  if (keymaps_ != nullptr) keymaps_->reload();
  return dock;
}

QAction* MainWindow::panel_action(ads::CDockWidget* dock, const QString& id, const QString& title, std::string_view icon_name, const QString& command) {
  auto* a = new QAction(icon(icon_name, "ui.rail_icon", "ui.rail_icon_active"), tr("Toggle %1 Panel").arg(title), dock);
  a->setProperty("panel_id", id);
  a->setCheckable(true);
  a->setChecked(!dock->isClosed());
  a->setToolTip(title);
  connect(dock, &ads::CDockWidget::viewToggled, a, [a](bool open) {
    const QSignalBlocker quiet(a);
    a->setChecked(open);
  });
  // Through the timer: docks are hidden as the window goes, after its own part is gone.
  const auto rail_later = [timer = rail_timer_] {
    if (!timer->isActive()) timer->start();
  };
  connect(dock, &ads::CDockWidget::viewToggled, rail_timer_, rail_later);
  connect(dock, &ads::CDockWidget::visibilityChanged, rail_timer_, rail_later);
  const auto headers_later = [timer = headers_timer_] {
    if (!timer->isActive()) timer->start();
  };
  connect(dock, &ads::CDockWidget::viewToggled, headers_timer_, headers_later);
  connect(dock, &ads::CDockWidget::visibilityChanged, headers_timer_, headers_later);
  connect(a, &QAction::triggered, this, [this, dock, a] {
    panel_pressed(dock);
    const QSignalBlocker quiet(a);
    a->setChecked(!dock->isClosed());
  });
  commands_->add_action(command.isEmpty() ? QStringLiteral("view.panel.") + id : command, tr("View"), a);
  return a;
}

QAction* MainWindow::panel_command(const QString& id) const {
  // The AI's three panels are the Assistant's sections now.
  const bool assistant = id == QLatin1String("ai") || id == QLatin1String("review") || id == QLatin1String("ai_changes");
  const QString panel = assistant ? QStringLiteral("assistant") : id;
  for (QAction* a : commands_->actions()) {
    if (a->property("panel_id").toString() == panel) return a;
  }
  return commands_->action(QStringLiteral("view.panel.") + panel);
}

void MainWindow::panel_pressed(ads::CDockWidget* dock) {
  if (dock->isClosed()) {
    dock->toggleView(true);
    motion_in(dock->widget());
    (void)focus_panel(dock);
    return;
  }
  const QWidget* f = QApplication::focusWidget();
  const bool has_focus = within(dock, f);
  if (store_.get(keys::panel_command) == "toggle" || has_focus) {
    dock->toggleView(false);
    return;
  }
  // A panel with nothing to take the keyboard (empty for now) is hidden, as the press can't focus it.
  if (!focus_panel(dock)) dock->toggleView(false);
}

bool MainWindow::focus_panel(ads::CDockWidget* dock) {
  dock->setAsCurrentTab();
  dock->raise();
  QWidget* content = dock->widget();
  if (content == nullptr) return false;
  // The control the panel names (its focus proxy: Search's query, wherever its bar rides), else
  // its first that takes the keyboard: its table, tree or filter.
  QWidget* target = content->focusProxy() != nullptr || content->focusPolicy() != Qt::NoFocus ? content : nullptr;
  const auto takes_it = [content](const QWidget* c) { return c->isVisibleTo(content) && c->isEnabledTo(content) && (c->focusPolicy() & Qt::TabFocus) != 0; };
  if (target == nullptr) {
    for (QWidget* c : content->findChildren<QWidget*>()) {
      if (takes_it(c) && qobject_cast<QAbstractItemView*>(c) != nullptr) {
        target = c;
        break;
      }
    }
  }
  if (target == nullptr) {
    for (QWidget* c : content->findChildren<QWidget*>()) {
      if (takes_it(c)) {
        target = c;
        break;
      }
    }
  }
  if (target == nullptr) return false;
  target->setFocus(Qt::ShortcutFocusReason);
  return true;
}

void MainWindow::note_focus(QWidget* now) {
  if (now == nullptr || now->window() != this) return;
  QWidget* place = nullptr;
  for (QWidget* w = now; w != nullptr && place == nullptr; w = up_from(w)) {
    if (qobject_cast<ads::CDockWidget*>(w) != nullptr) {
      place = w;
    } else if (QWidget* stack = w->parentWidget(); stack != nullptr && qobject_cast<QStackedWidget*>(stack) != nullptr && qobject_cast<TabGroup*>(stack->parentWidget()) != nullptr) {
      place = w;  // an editor tab's page
    }
  }
  if (place == nullptr) return;
  if (focus_places_[0].place == place) {
    focus_places_[0].focused = now;
    return;
  }
  focus_places_[1] = focus_places_[0];
  focus_places_[0] = {place, now};
}

bool MainWindow::focus_last() {
  const FocusPlace back = focus_places_[1];
  if (back.place == nullptr) {
    refuse(tr("There's no other panel or tab to go back to"));
    return false;
  }
  if (auto* dock = qobject_cast<ads::CDockWidget*>(back.place.data())) {
    if (dock->isClosed()) dock->toggleView(true);
    dock->setAsCurrentTab();
    dock->raise();
  } else if (QWidget* stack = back.place->parentWidget(); stack != nullptr) {
    if (auto* group = qobject_cast<TabGroup*>(stack->parentWidget())) group->setCurrentWidget(back.place);
  }
  if (back.focused != nullptr && back.focused->isVisible()) {
    back.focused->setFocus(Qt::ShortcutFocusReason);
  } else if (auto* dock = qobject_cast<ads::CDockWidget*>(back.place.data())) {
    (void)focus_panel(dock);
  } else {
    back.place->setFocus(Qt::ShortcutFocusReason);
  }
  return true;
}

void MainWindow::show_rail_menu(QPoint global) {
  // The rail's buttons by name, as it has them, each a tick to take it off; the panels it doesn't
  // have, in a submenu. The AI's are left out while it's off.
  auto* menu = new ItemMenu(this);
  menu->setObjectName(QStringLiteral("RailMenu"));
  menu->setAttribute(Qt::WA_DeleteOnClose);
  new KeepMenuOpen(menu);
  const auto add = [this](ItemMenu* into, const QString& id, bool on) {
    QAction* a = into->addAction(panel_title(id));
    a->setObjectName(QStringLiteral("rail.") + id);
    a->setCheckable(true);
    a->setChecked(on);
    connect(a, &QAction::toggled, this, [this, id](bool now) { set_on_rail(id, now); });
  };
  const PanelLists lists = panel_lists();
  for (const QString& id : lists.rail) {
    if (id.isEmpty()) {
      menu->addSeparator();
    } else {
      add(menu, id, true);
    }
  }
  menu->addSeparator();
  if (!lists.others.empty()) {
    ItemMenu* more = menu->addMenu(tr("Add to the Rail"));
    new KeepMenuOpen(more);
    for (const QString& id : lists.others) add(more, id, false);
  }
  QAction* reset = menu->addAction(tr("Reset the Rail"), this, [this] {
    (void)store_.reset(keys::rail_panels.name, settings::Scope::User);
    (void)store_.reset(keys::rail_tools.name, settings::Scope::User);
    (void)settings::save_scope(store_, settings::Scope::User, workspace_->config_dir());
  });
  reset->setObjectName(QStringLiteral("rail.reset"));
  menu->popup(global);
}

void MainWindow::set_on_rail(const QString& id, bool on) {
  const std::string key = id.toStdString();
  settings::StringList panels = store_.get(keys::rail_panels);
  settings::StringList tools = store_.get(keys::rail_tools);
  // By its command: an id the panel had before counts as its own.
  const QAction* command = panel_command(id);
  const auto same = [&](const std::string& other) { return other == key || (command != nullptr && panel_command(QString::fromStdString(other)) == command); };
  const auto has = [&](const settings::StringList& list) { return std::ranges::any_of(list, same); };
  const bool was_panel = has(panels), was_tool = has(tools);
  if (on == (was_panel || was_tool)) return;
  // One put on the rail goes at the end of its groups, above the foot's tools.
  if (on) {
    panels.push_back(key);
  } else {
    std::erase_if(panels, same);
    std::erase_if(tools, same);
  }
  if (on || was_panel) (void)store_.set(keys::rail_panels.name, panels, settings::Scope::User);
  if (!on && was_tool) (void)store_.set(keys::rail_tools.name, tools, settings::Scope::User);
  (void)settings::save_scope(store_, settings::Scope::User, workspace_->config_dir());
}

void MainWindow::schedule_panel_headers() {
  if (headers_timer_ != nullptr && !headers_timer_->isActive()) headers_timer_->start();
}

QWidget* MainWindow::panel_header(ads::CDockWidget* dock) {
  if (dock == nullptr || dock->widget() == nullptr || dock->property("bare_panel").toBool()) return nullptr;
  if (auto it = panel_headers_.find(dock); it != panel_headers_.end()) {
    // Its panel's still (a dock gone leaves its entry; another may come at its address).
    if (auto* made = dynamic_cast<PanelHeader*>(it->second.data()); made != nullptr && made->panel() == dock->widget()) return made;
  }
  // A panel's first row, if bar_layout() made it.
  QWidget* panel = dock->widget();
  auto* outer = qobject_cast<QBoxLayout*>(panel->layout());
  auto* bar = outer != nullptr && outer->count() > 0 ? qobject_cast<QBoxLayout*>(outer->itemAt(0)->layout()) : nullptr;
  if (bar == nullptr || bar->objectName() != QLatin1String("PanelBar")) {
    dock->setProperty("bare_panel", true);
    return nullptr;
  }
  auto* header = new PanelHeader(panel, outer, bar);
  panel_headers_[dock] = header;
  return header;
}

void MainWindow::sync_panel_headers() {
  QList<ads::CDockAreaWidget*> areas = docks_->openedDockAreas();
  for (ads::CFloatingDockContainer* floating : docks_->floatingWidgets()) {
    if (floating->dockContainer() != nullptr) areas += floating->dockContainer()->openedDockAreas();
  }
  for (ads::CDockAreaWidget* area : areas) {
    auto* title = dynamic_cast<PanelAreaTitleBar*>(area->titleBar());
    if (title == nullptr) continue;
    // The first tab shown meets the panel's edge and takes its corner (the style sheet rounds it).
    bool before = true;
    for (int i = 0; i < title->tabBar()->count(); ++i) {
      ads::CDockWidgetTab* tab = title->tabBar()->tab(i);
      const bool first = before && !tab->isHidden();
      before = before && !first;
      if (tab->property("first").toBool() == first) continue;
      tab->setProperty("first", first);
      tab->style()->unpolish(tab);
      tab->style()->polish(tab);
      tab->update();
    }
    auto* header = dynamic_cast<PanelHeader*>(panel_header(area->currentDockWidget()));
    // A panel with a header of its own shows it in its tab's place while it's alone in its area.
    const bool own = header != nullptr && header->own() && area->openDockWidgetsCount() == 1;
    title->tabBar()->setVisible(!own);
    // As tall as with its tab: the panels' title bars are one height.
    const int frame = std::max(0, title->sizeHint().height() - title->layout()->sizeHint().height());
    title->setMinimumHeight(own ? title->tabBar()->sizeHint().height() + frame : 0);
    // Beside the tabs while there's room for all of it: one row of chrome; else over its panel.
    const bool rides = header != nullptr && title->isVisible() && (own || title->room() >= header->least_riding());
    title->host(rides ? header : nullptr);
    if (header != nullptr && !rides) header->go_home();
    title->fit_tabs();
    // Alone in a window of its own the panel has no title bar, and so no ··· menu but its bar's.
    if (header != nullptr) header->set_more(title->isHidden() && area->dockContainer() != nullptr && area->dockContainer()->isFloating());
  }
}

void MainWindow::schedule_rail_update() {
  if (rail_timer_ != nullptr && !rail_timer_->isActive()) rail_timer_->start();
}

void MainWindow::update_rail() {
  // The front program's own bookmarks, read again only once they've changed.
  int noted = 0;
  if (const std::shared_ptr<ProgramDocument> doc = current_document(); doc != nullptr && doc->loaded()) {
    if (noted_stale_ || noted_for_ != doc.get()) {
      noted_for_ = doc.get();
      noted_stale_ = false;
      noted_ = 0;
      if (auto marks = doc->program().bookmarks()) noted_ = static_cast<int>(std::ranges::count(*marks, std::string("Note"), &program::Bookmark::type));
    }
    noted = noted_;
  }
  for (QAction* a : rail_->actions()) {
    const QString id = a->property("rail_id").toString();
    if (id.isEmpty()) continue;
    bool open = a->isChecked();
    bool front = false;
    if (id == QLatin1String("decompiler")) {
      const DecompilerTab* tab = current_decompiler();
      front = tab != nullptr && tab->isVisible();
    } else if (const ads::CDockWidget* dock = docks_->findDockWidget(id)) {
      open = !dock->isClosed();
      front = open && dock->isVisible();
    }
    int badge = 0;
    QString tone, count;
    if (id == QLatin1String("search") && panels_ != nullptr && panels_->search() != nullptr && panels_->search()->tab_count() > 0) {
      badge = panels_->search()->results().shown_rows();
      count = tr("%n result(s)", nullptr, badge);
    } else if (id == QLatin1String("bookmarks")) {
      badge = noted;
      count = tr("%n note(s)", nullptr, badge);
      tone = QStringLiteral("ui.warning");
    }
    a->setProperty("rail_front", front);
    a->setProperty("rail_elsewhere", open && !front);
    if (!count.isEmpty() || a->property("rail_name").isValid()) {
      if (!a->property("rail_name").isValid()) a->setProperty("rail_name", a->toolTip());
      const QString name = a->property("rail_name").toString();
      a->setToolTip(badge > 0 ? name + QStringLiteral(": ") + count : name);
    }
    a->setProperty("rail_badge", badge);
    a->setProperty("rail_badge_tone", tone);
    auto* button = qobject_cast<QToolButton*>(rail_->widgetForAction(a));
    if (button == nullptr) continue;
    if (button->property("front").toBool() != front) {
      button->setProperty("front", front);
      button->style()->unpolish(button);
      button->style()->polish(button);
    }
    if (QWidget* marks = button->findChild<QWidget*>(QStringLiteral("RailMarks"), Qt::FindDirectChildrenOnly)) marks->update();
  }
}

void MainWindow::remember_docked_places() {
  if (docks_ == nullptr || docks_->isRestoringState()) return;
  // Each docked panel's area, and which side of the editors that is.
  const ads::CDockWidget* center = docks_->centralWidget();
  const ads::CDockAreaWidget* center_area = center != nullptr ? center->dockAreaWidget() : nullptr;
  const QRect middle = center_area != nullptr && center_area->isVisible() ? QRect(center_area->mapTo(docks_, QPoint(0, 0)), center_area->size()) : QRect();
  for (int i = 0; i < docks_->dockAreaCount(); ++i) {
    ads::CDockAreaWidget* area = docks_->dockArea(i);
    if (area == nullptr || area == center_area) continue;
    int side = ads::NoDockWidgetArea;
    if (middle.isValid() && area->isVisible()) {
      const QRect r(area->mapTo(docks_, QPoint(0, 0)), area->size());
      if (r.right() < middle.left()) {
        side = ads::LeftDockWidgetArea;
      } else if (r.left() > middle.right()) {
        side = ads::RightDockWidgetArea;
      } else if (r.top() > middle.bottom()) {
        side = ads::BottomDockWidgetArea;
      } else if (r.bottom() < middle.top()) {
        side = ads::TopDockWidgetArea;
      }
    }
    const QList<ads::CDockWidget*> widgets = area->dockWidgets();
    for (const ads::CDockWidget* w : widgets) {
      DockedPlace place;
      place.side = side;
      for (const ads::CDockWidget* other : widgets) {
        if (other != w) place.siblings << other->objectName();
      }
      docked_places_[w->objectName()] = place;
    }
  }
}

namespace {

/// An area just made on a side gets a side panel's room: a third of the width at most (`width`
/// pixels), or three tenths of the height at least (200), the rest kept in proportion.
void size_new_area(QWidget* area, int width) {
  auto* splitter = area != nullptr ? qobject_cast<QSplitter*>(area->parentWidget()) : nullptr;
  if (splitter == nullptr || splitter->count() < 2) return;
  QList<int> sizes = splitter->sizes();
  const int at = splitter->indexOf(area);
  const int total = std::accumulate(sizes.begin(), sizes.end(), 0);
  if (at < 0 || total <= 0) return;
  const int want = splitter->orientation() == Qt::Horizontal ? std::min(width, total / 3) : std::max(200, total * 3 / 10);
  const int others = total - sizes[at];
  for (int i = 0; i < sizes.size(); ++i) {
    if (i == at) continue;
    sizes[i] = others > 0 ? static_cast<int>(static_cast<qint64>(sizes[i]) * (total - want) / others) : (total - want) / (static_cast<int>(sizes.size()) - 1);
  }
  sizes[at] = want;
  splitter->setSizes(sizes);
}

}  // namespace

void MainWindow::place_by_default(ads::CDockWidget* dock) {
  const auto home = std::ranges::find_if(panel_areas_, [&](const auto& p) { return p.first == dock->objectName(); });
  const PanelArea side = home != panel_areas_.end() ? home->second : PanelArea::Bottom;
  // Beside its side's other panels where they're docked.
  for (const auto& [other, other_side] : panel_areas_) {
    const ads::CDockWidget* d = docks_->findDockWidget(other);
    if (other_side == side && d != nullptr && d != dock && d->dockAreaWidget() != nullptr && !d->isInFloatingContainer()) {
      docks_->addDockWidgetTabToArea(dock, d->dockAreaWidget());
      return;
    }
  }
  // Else an area of its own along that side of the window.
  size_new_area(docks_->addDockWidget(side_of(side), dock), side == PanelArea::Right ? sidebar_width(dock) : 320);
}

void MainWindow::open_docked(ads::CDockWidget* dock) {
  // Closed and opened again, so its area's rules apply: a left panel takes its turn, a bottom
  // one opens tall enough (add_panel).
  dock->toggleView(false);
  dock->toggleView(true);
  dock->setAsCurrentTab();
}

void MainWindow::keep_keys_in_docks() {
  // This window's own focus widget: where its keys go when it's in front, now or later.
  for (const QWidget* w = focusWidget(); w != nullptr; w = up_from(w)) {
    if (qobject_cast<const ads::CDockWidget*>(w) != nullptr) return;
  }
  if (EditorTab* page = editor_->current_page()) page->focus_view();
}

void MainWindow::dock_panel(ads::CDockWidget* dock) {
  if (dock == nullptr || dock->dockManager() != docks_ || !dock->isInFloatingContainer()) return;
  const bool open = !dock->isClosed();
  const bool in_front = dock->dockContainer()->floatingWidget() != nullptr && dock->dockContainer()->floatingWidget()->isActiveWindow();
  const auto docked = [this](const ads::CDockWidget* d) {
    return d != nullptr && d != docks_->centralWidget() && d->dockAreaWidget() != nullptr && !d->isInFloatingContainer();
  };
  bool placed = false;
  if (const auto it = docked_places_.find(dock->objectName()); it != docked_places_.end()) {
    // Beside a panel it shared its area with, if one's still docked.
    for (const QString& id : it->second.siblings) {
      ads::CDockWidget* other = docks_->findDockWidget(id);
      if (other == dock || !docked(other)) continue;
      docks_->addDockWidgetTabToArea(dock, other->dockAreaWidget());
      placed = true;
      break;
    }
    // Else an area of its own on the side it was on.
    const int side = it->second.side;
    if (!placed && side != ads::NoDockWidgetArea && side != ads::CenterDockWidgetArea) {
      const bool sidebar = std::ranges::any_of(panel_areas_, [&](const auto& p) { return p.first == dock->objectName() && p.second == PanelArea::Right; });
      size_new_area(docks_->addDockWidget(static_cast<ads::DockWidgetArea>(side), dock), sidebar ? sidebar_width(dock) : 320);
      placed = true;
    }
  }
  if (!placed) place_by_default(dock);
  if (open) {
    open_docked(dock);
    // Docked from its own window, it keeps the keyboard.
    if (in_front) {
      (void)focus_panel(dock);
      keep_keys_in_docks();
    }
  } else {
    dock->toggleView(false);  // docking opens it
  }
}

void MainWindow::dock_floating(ads::CFloatingDockContainer* floating) {
  for (ads::CDockWidget* dock : floating->dockWidgets()) dock_panel(dock);
}

void MainWindow::dock_all_panels() {
  std::vector<ads::CDockWidget*> floating;
  for (ads::CDockWidget* dock : docks_->dockWidgetsMap()) {
    if (dock->isInFloatingContainer()) floating.push_back(dock);
  }
  if (floating.empty()) return refuse(tr("No panel is floating"));
  for (ads::CDockWidget* dock : floating) dock_panel(dock);
  say(tr("%n panel(s) docked", nullptr, static_cast<int>(floating.size())));
}

void MainWindow::toggle_agent_view() { set_window_layout(window_layout_ == WindowLayout::Ai ? WindowLayout::Code : WindowLayout::Ai); }

void MainWindow::set_window_layout(WindowLayout to) {
  if (to == window_layout_) return sync_layout_switch();
  if (to == WindowLayout::Ai && !workspace_->ai().enabled()) return sync_layout_switch();  // off means absent
  // The one left, kept to come back to as it was.
  saved_layouts_[window_layout_] = {docks_->saveState(), QJsonDocument(editor_->save_arrangement()).toJson(QJsonDocument::Compact)};
  window_layout_ = to;
  const auto saved = saved_layouts_.find(to);
  if (saved != saved_layouts_.end() && !saved->second.docks.isEmpty() && docks_->restoreState(saved->second.docks)) {
    settle_docks(saved->second.docks);
    if (to == WindowLayout::Ai) home_ai_panels();
    if (const QJsonObject tabs = QJsonDocument::fromJson(saved->second.tabs).object(); !tabs.isEmpty()) editor_->arrange(tabs);
  } else if (to == WindowLayout::Ai) {
    build_ai_layout();
  } else {
    docks_->restoreState(default_docks_);  // Code, never left this session: as a new window has it
    settle_docks(default_docks_);
  }
  sync_layout_switch();
  schedule_panel_headers();
  Q_EMIT window_layout_changed();
}

void MainWindow::build_ai_layout() {
  ads::CDockWidget* assistant = docks_->findDockWidget(QStringLiteral("assistant"));
  ads::CDockWidget* threads = docks_->findDockWidget(QStringLiteral("threads"));
  ads::CDockWidget* changes = docks_->findDockWidget(QStringLiteral("run_changes"));
  const auto ours = [](const QString& id) { return id == QLatin1String("assistant") || id == QLatin1String("threads") || id == QLatin1String("run_changes"); };
  // The side panels closed.
  for (const auto& [id, area] : panel_areas_) {
    if (ours(id)) continue;
    if (ads::CDockWidget* d = docks_->findDockWidget(id); d != nullptr && !d->isClosed()) d->toggleView(false);
  }
  // The code: the decompiler, the graph and the listing in one group, the decompiler in front.
  if (ProgramTab* listing = editor_->current_tab(); listing != nullptr) {
    DecompilerTab* decompiler = current_decompiler();
    if (decompiler == nullptr) {
      decompiler = new DecompilerTab(*workspace_);
      attach(decompiler);
      editor_->add_tab(decompiler, editor_->group_of(listing));
      decompiler_opened_ = true;
    }
    FunctionGraphTab* graph = current_function_graph();
    if (graph == nullptr) {
      graph = new FunctionGraphTab(*workspace_);
      attach(graph);
      editor_->add_tab(graph, editor_->group_of(listing));
      graph->follow(listing);
    }
    editor_->gather({decompiler, graph, listing}, decompiler);
    editor_->open_tab(decompiler);
    update_decompiler_toggle();
  }
  // The threads at the left, the conversation beside them, the run's changes under the code.
  const auto open = [](ads::CDockWidget* d) {
    if (d == nullptr) return;
    d->setProperty(kSidebarSized, true);  // laid out here, not at a sidebar's width
    if (d->isClosed()) d->toggleView(true);
  };
  open(threads);
  open(assistant);
  open(changes);
  ads::CDockAreaWidget* left = threads != nullptr ? docks_->addDockWidget(ads::LeftDockWidgetArea, threads) : nullptr;
  if (assistant != nullptr) left != nullptr ? (void)docks_->addDockWidget(ads::RightDockWidgetArea, assistant, left) : (void)docks_->addDockWidget(ads::LeftDockWidgetArea, assistant);
  ads::CDockAreaWidget* center = docks_->centralWidget() != nullptr ? docks_->centralWidget()->dockAreaWidget() : nullptr;
  if (changes != nullptr && center != nullptr) docks_->addDockWidget(ads::BottomDockWidgetArea, changes, center);
  home_ai_panels();
  // The threads narrow, the conversation a little wider than the code;
  // the changes a quarter of the code's height. Again once Qt-ADS has laid them out.
  const auto size = [this, left, center, assistant] {
    if (left != nullptr && docks_->width() > 640) {
      const int w = docks_->width();
      const int threads_w = std::clamp(w / 6, 220, 300);
      const int rest = w - threads_w;
      const int talk = rest * 105 / 205;
      docks_->setSplitterSizes(left, assistant != nullptr ? QList<int>{threads_w, talk, rest - talk} : QList<int>{threads_w, rest});
    }
    if (center != nullptr) {
      auto* column = qobject_cast<QSplitter*>(center->parentWidget());
      if (column != nullptr && column->orientation() == Qt::Vertical && column->count() == 2) {
        const int h = column->height();
        const int below = std::clamp(h * 28 / 100, 180, 320);
        column->setSizes({h - below, below});
      }
    }
  };
  size();
  QTimer::singleShot(0, this, size);
}

void MainWindow::home_ai_panels() {
  // Every other panel where its kind goes in this layout, closed or not: the left's beside the
  // threads, the bottom's beside the run's changes. Opened by whatever way, it's there; none
  // brings back an area of the Code layout.
  ads::CDockWidget* threads = docks_->findDockWidget(QStringLiteral("threads"));
  ads::CDockWidget* changes = docks_->findDockWidget(QStringLiteral("run_changes"));
  const auto placed = [](const ads::CDockWidget* d) { return d != nullptr && d->dockAreaWidget() != nullptr && !d->isInFloatingContainer(); };
  for (const auto& [id, side] : panel_areas_) {
    ads::CDockWidget* d = docks_->findDockWidget(id);
    if (d == nullptr || d == threads || d == changes || side == PanelArea::Right || d->isInFloatingContainer()) continue;
    ads::CDockWidget* beside = side == PanelArea::Left ? threads : changes;
    if (!placed(beside) || d->dockAreaWidget() == beside->dockAreaWidget()) continue;
    const bool open = !d->isClosed();
    docks_->addDockWidgetTabToArea(d, beside->dockAreaWidget());
    if (!open) d->toggleView(false);  // docking opens it
  }
  for (ads::CDockWidget* d : {threads, changes}) {
    if (placed(d) && !d->isClosed()) d->setAsCurrentTab();
  }
}

void MainWindow::sync_layout_switch() {
  // The AI layout's own panels are its parts there, not closed but by leaving it.
  for (const char* id : {"threads", "assistant", "run_changes"}) {
    if (ads::CDockWidget* d = docks_->findDockWidget(QLatin1String(id))) d->setFeature(ads::CDockWidget::DockWidgetClosable, window_layout_ == WindowLayout::Code);
  }
  if (layout_switch_ == nullptr) return;
  const auto buttons = layout_switch_->findChildren<QAbstractButton*>();
  for (QAbstractButton* b : buttons) {
    const QSignalBlocker quiet(b);
    b->setChecked(b->objectName() == (window_layout_ == WindowLayout::Ai ? QLatin1String("LayoutSwitchAi") : QLatin1String("LayoutSwitchCode")));
  }
}

QString MainWindow::window_layout_name() const { return window_layout_ == WindowLayout::Ai ? QStringLiteral("ai") : QStringLiteral("code"); }

QByteArray MainWindow::other_layout_docks() const {
  const auto it = saved_layouts_.find(window_layout_ == WindowLayout::Ai ? WindowLayout::Code : WindowLayout::Ai);
  return it != saved_layouts_.end() ? it->second.docks : QByteArray();
}

QJsonObject MainWindow::other_layout_tabs() const {
  const auto it = saved_layouts_.find(window_layout_ == WindowLayout::Ai ? WindowLayout::Code : WindowLayout::Ai);
  return it != saved_layouts_.end() ? arrangement_without_refs(QJsonDocument::fromJson(it->second.tabs).object()) : QJsonObject();
}

void MainWindow::restore_window_layouts(const QString& current, const QByteArray& other_docks, const QJsonObject& other_tabs) {
  saved_layouts_.clear();
  // The AI layout only while the AI's on: off, the window comes back in Code (the other kept).
  const bool ai = current == QLatin1String("ai");
  window_layout_ = ai ? WindowLayout::Ai : WindowLayout::Code;
  if (!other_docks.isEmpty()) {
    saved_layouts_[ai ? WindowLayout::Code : WindowLayout::Ai] = {other_docks, QJsonDocument(other_tabs).toJson(QJsonDocument::Compact)};
  }
  if (ai && !workspace_->ai().enabled()) set_window_layout(WindowLayout::Code);
  if (window_layout_ == WindowLayout::Ai) home_ai_panels();  // one kept before they had places of their own here
  sync_layout_switch();
  Q_EMIT window_layout_changed();
}

void MainWindow::reset_layout() {
  if (default_docks_.isEmpty()) return;
  // What it was, to come back to.
  const auto was = std::make_shared<std::tuple<WindowLayout, QByteArray, std::map<WindowLayout, SavedLayout>>>(window_layout_, docks_->saveState(), saved_layouts_);
  const auto undo = [w = QPointer<MainWindow>(this), was] {
    if (w == nullptr) return;
    w->window_layout_ = std::get<0>(*was);
    w->saved_layouts_ = std::get<2>(*was);
    w->docks_->restoreState(std::get<1>(*was));
    w->settle_docks(std::get<1>(*was));
    w->sync_layout_switch();
    w->schedule_panel_headers();
    Q_EMIT w->window_layout_changed();
  };
  // Back in Code, and the AI layout made anew when next asked for.
  const bool was_ai = window_layout_ == WindowLayout::Ai;
  window_layout_ = WindowLayout::Code;
  saved_layouts_.clear();
  sync_layout_switch();
  if (was_ai) Q_EMIT window_layout_changed();
  // The docks as the window was made (Qt-ADS closes the floating windows); the editors' tab
  // groups are the center's, which stays.
  docks_->restoreState(default_docks_);
  // Sidebars at their width again when next opened.
  for (const auto& [id, area] : panel_areas_) {
    if (ads::CDockWidget* dock = docks_->findDockWidget(id); dock != nullptr) dock->setProperty(kSidebarSized, area != PanelArea::Right);
  }
  // The left panels wide enough for their trees, as a new window has them.
  if (ads::CDockAreaWidget* area = project_dock_->dockAreaWidget(); area != nullptr && docks_->width() > 640) {
    const int left = LeftPane::width_in(docks_->width());
    docks_->setSplitterSizes(area, {left, docks_->width() - left});
  }
  notify(this, tr("The panels are back as a new window has them"), Tone::Success, {.undo = undo});
}

void MainWindow::apply_theme() {
  const ThemeManager* tm = ThemeManager::instance();
  if (tm == nullptr) return;
  // The whole application's chrome from the theme's tokens and the corner radius; Qt-ADS's docking
  // gets its own sheet on its manager, replacing its default.
  const int radius = static_cast<int>(store_.get(keys::corner_radius));
  set_current_radii(radius);
  set_current_motion(motion_level(store_.get(keys::motion)));
  set_current_density(density_of(store_.get(keys::density)));
  set_mnemonic_underlines(store_.get(keys::mnemonic_underlines));
  qApp->setStyleSheet(shell_stylesheet(*tm, radius));
  docks_->setStyleSheet(dock_stylesheet(*tm, radius));
  fit_menu_bar();  // the sheet sizes its items
}

}  // namespace geryon::ui
