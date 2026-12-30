#include "geryon/ui/settings_window.hh"
#include "geryon/ui/item_menu.hh"

#include <QAction>
#include <QApplication>
#include <QButtonGroup>
#include <QCheckBox>
#include <QClipboard>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QMouseEvent>
#include <QProcess>
#include <QPushButton>
#include <QResizeEvent>
#include <QPainter>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QShortcut>
#include <QStyle>
#include <QTextDocument>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <climits>
#include <cmath>
#include <map>
#include <set>
#include <utility>

#include "geryon/analysis/settings.hh"
#include "geryon/base/paths.hh"
#include "geryon/listing/format.hh"
#include "geryon/program/settings.hh"
#include "geryon/settings/changes.hh"
#include "geryon/settings/profile.hh"
#include "geryon/settings/sections.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/analysis_commands.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/layout_manager.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/change_setting.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "keymap/ghidra_keys.hh"
#include "settings_editors.hh"
#include "card_frame.hh"
#include "giving_label.hh"
#include "setting_links.hh"
#include "view_options.hh"
#include "settings_families.hh"
#include "settings_home.hh"
#include "settings_ai.hh"
#include "settings_keymap.hh"
#include "settings_lists.hh"
#include "icon_label.hh"
#include "settings_rows.hh"

namespace geryon::ui {

using settings_window::choice_words;
using settings_window::Choices;
using settings_window::in_words;
using settings_window::RowText;
using settings_window::SettingRow;
using settings_window::SettingsCard;

namespace {

using settings::Scope;
using settings::Spec;
using settings::Type;
using settings::Value;

/// Where the window keeps its size, its page and whether Expert has been opened.
std::filesystem::path state_file() { return paths::user_state_dir() / "settings_window.json"; }

/// What the settings that take effect at start-up were when Geryon started.
std::map<std::string, Value, std::less<>>& start_values() {
  static std::map<std::string, Value, std::less<>> values;
  return values;
}
bool& started() {
  static bool taken = false;
  return taken;
}

/// Closes every window as their own Close does (each asks about unsaved work); once they're all
/// closed, Geryon starts again. A window kept open (its work unsaved) keeps Geryon running.
void restart_geryon() {
  static bool* wanted = [] {
    static bool flag = false;
    QObject::connect(qApp, &QCoreApplication::aboutToQuit, qApp, [] {
      if (flag) (void)QProcess::startDetached(QCoreApplication::applicationFilePath(), {});
    });
    return &flag;
  }();
  *wanted = true;
  QApplication::closeAllWindows();
  for (QWidget* w : QApplication::topLevelWidgets()) {
    if (w->isVisible() && w->inherits("geryon::ui::MainWindow")) {
      *wanted = false;
      return;
    }
  }
}

/// The first page, before any other has been shown.
constexpr const char* kFirstPage = "home";
/// Your changes, above the sections: not a page of the map.
constexpr const char* kChangesPage = "changes";
constexpr const char* kHomePage = "home";
/// The page with the commands' keys.
constexpr std::string_view kKeymapPage = "keys.keymap";
constexpr std::string_view kProfilesPage = "ai.profiles";

bool ai_owned(const settings::Spec& spec) { return is_ai_setting(spec.key); }

bool ai_page(const settings::Page* page) { return page != nullptr && std::string_view(page->section) == "ai"; }
constexpr std::string_view kMcpPage = "ai.mcp";
constexpr std::string_view kRulesPage = "expert.rules";
constexpr std::string_view kGroupsPage = "expert.action_groups";
constexpr std::string_view kSandboxPage = "expert.sandbox";
constexpr std::string_view kOverlaysPage = "appearance.overlays";
constexpr std::string_view kFieldsPage = "code_views.listing_fields";
constexpr std::string_view kIndicatorsPage = "appearance.indicators";
constexpr std::string_view kAnalysisPage = "analysis.analysis";
constexpr std::string_view kReviewPage = "ai.review";
/// Where reset-everything keeps the settings file as it was, beside it.
constexpr const char* kBeforeReset = "settings.before-reset.toml";
constexpr const char* kKeysBeforeReset = "keybindings.before-reset.toml";
/// The least the page has at the usual text size; larger text takes more.
constexpr QSize kLeastPane(568, 420);
constexpr double kUsualPoints = 11;
/// The sidebar's width: what its widest entry takes, between these.
constexpr int kSidebarLeast = 232;
constexpr int kSidebarMost = 320;
/// Search shows at most this many rows; more says how many it left out.
constexpr int kResultsShown = 150;

std::string_view section_icon(std::string_view id) {
  static constexpr std::array<std::pair<std::string_view, std::string_view>, 11> kIcons{{
      {"general", "sliders-horizontal"}, {"appearance", "palette"}, {"code_views", "code"}, {"panels", "panel-left"},
      {"analysis", "activity"}, {"data_types", "braces"}, {"ai", "sparkles"}, {"keys", "keyboard"}, {"projects", "folder"},
      {"scripting", "terminal"}, {"expert", "flask-conical"},
  }};
  for (const auto& [section, glyph] : kIcons) {
    if (section == id) return glyph;
  }
  return "settings";
}

QString qs(std::string_view text) { return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size())); }

/// What a search looks in: the title, the key, the description, the choices and where it lives.
/// How many letters to change, add or take away to make one word the other.
int edit_distance(const QString& a, const QString& b) {
  std::vector<int> row(static_cast<std::size_t>(b.size()) + 1);
  for (std::size_t j = 0; j < row.size(); ++j) row[j] = static_cast<int>(j);
  for (qsizetype i = 1; i <= a.size(); ++i) {
    int diagonal = row[0];
    row[0] = static_cast<int>(i);
    for (qsizetype j = 1; j <= b.size(); ++j) {
      const int up = row[static_cast<std::size_t>(j)];
      row[static_cast<std::size_t>(j)] = std::min({up + 1, row[static_cast<std::size_t>(j - 1)] + 1, diagonal + (a[i - 1] == b[j - 1] ? 0 : 1)});
      diagonal = up;
    }
  }
  return row.back();
}

QString haystack(const Spec& spec, const settings::Place& place) {
  QString hay = QString::fromStdString(settings::title(spec) + ' ' + spec.key + ' ' + spec.doc + ' ' + place.group);
  for (const std::string& v : spec.enum_values) hay += QLatin1Char(' ') + QString::fromStdString(v) + QLatin1Char(' ') + settings_window::choice_words(v);
  if (place.section != nullptr) hay += QLatin1Char(' ') + qs(place.section->title);
  if (place.page != nullptr) hay += QLatin1Char(' ') + qs(place.page->title);
  return hay;
}

/// A profile's text without its [bindings] table, which the keymap reads.
QString without_bindings(const QString& text) {
  static const QRegularExpression head(QStringLiteral("^\\s*\\[\\s*bindings\\s*\\]\\s*(#.*)?$"));
  static const QRegularExpression table(QStringLiteral("^\\s*\\["));
  QStringList kept;
  bool inside = false;
  for (const QString& line : text.split(QLatin1Char('\n'))) {
    if (head.match(line).hasMatch()) {
      inside = true;
      continue;
    }
    if (inside && table.match(line).hasMatch()) inside = false;
    if (!inside) kept << line;
  }
  return kept.join(QLatin1Char('\n'));
}

/// A sidebar entry: a section with its icon, or one of the current section's pages under it.
QPushButton* nav_button(const QString& text, std::string_view glyph, bool page, bool current, QWidget* parent) {
  auto* b = new QPushButton(text, parent);
  b->setObjectName(QStringLiteral("SettingsNav"));
  b->setProperty("page", page);
  b->setCheckable(true);
  b->setChecked(current);
  b->setAutoDefault(false);
  b->setFlat(true);
  b->setCursor(Qt::PointingHandCursor);
  if (!glyph.empty()) {
    b->setIcon(icon(glyph, "ui.icon", "ui.bright_text"));
    b->setIconSize(QSize(icon_px(IconSize::Rail), icon_px(IconSize::Rail)));
  }
  return b;
}

/// A change's old and new value: on one line, or on more where there's no room for that.
class ChangeText final : public QLabel {
 public:
  explicit ChangeText(QWidget* parent) : QLabel(parent) { setWordWrap(true); }
  [[nodiscard]] QSize sizeHint() const override {
    QTextDocument line;
    line.setDefaultFont(font());
    line.setDocumentMargin(0);
    line.setHtml(text());
    return {static_cast<int>(std::ceil(line.idealWidth())) + 1, heightForWidth(static_cast<int>(line.idealWidth()) + 1)};
  }
  [[nodiscard]] QSize minimumSizeHint() const override { return {std::min(sizeHint().width(), fontMetrics().averageCharWidth() * 18), fontMetrics().height()}; }
};

QLabel* text_label(const QString& text, TextRole role, QWidget* parent, bool quiet = false) {
  auto* l = new QLabel(text, parent);
  l->setTextFormat(Qt::PlainText);
  l->setWordWrap(true);
  set_text_role(l, role);
  if (quiet) l->setProperty("quiet", true);
  return l;
}

/// A value as a command line takes it: a list as a,b,c; quoted where a shell would split it.
QString command_value(const Spec& spec, const Value& value) {
  QString text;
  if (const auto* list = std::get_if<settings::StringList>(&value)) {
    QStringList items;
    for (const std::string& item : *list) items << QString::fromStdString(item);
    text = items.join(QLatin1Char(','));
  } else if (const auto* s = std::get_if<std::string>(&value); s != nullptr && spec.type != Type::Duration) {
    text = QString::fromStdString(*s);
  } else {
    text = QString::fromStdString(settings::format_display(spec, value));
  }
  static const QRegularExpression plain(QStringLiteral("^[A-Za-z0-9_.,:/+=@%-]+$"));
  if (plain.match(text).hasMatch()) return text;
  return QLatin1Char('\'') + QString(text).replace(QLatin1Char('\''), QLatin1String("'\\''")) + QLatin1Char('\'');
}

}  // namespace

// --- What the rows ask of the window ----------------------------------------------------------

namespace {

/// The view whose options a list setting holds ("ui.view_options.listing").
const ViewOptions* view_of_list(std::string_view key) {
  constexpr std::string_view prefix = "ui.view_options.";
  return key.starts_with(prefix) ? view_options(key.substr(prefix.size())) : nullptr;
}

}  // namespace

class SettingsWindow::Host final : public settings_window::RowHost {
 public:
  explicit Host(SettingsWindow& window) : w_(window) {}

  [[nodiscard]] const settings::Store& store() const override { return w_.store_; }
  [[nodiscard]] settings::Context context() const override { return w_.context(); }
  [[nodiscard]] Scope scope() const override { return w_.edit_scope(); }
  [[nodiscard]] const Choices* choices(std::string_view key) const override {
    const auto it = choices_.find(key);
    return it == choices_.end() ? nullptr : &it->second;
  }
  Result<void> set(const Spec& spec, const Value& value) override {
    Result<void> r = change_setting(w_.store_, spec.key, value, w_.edit_scope(), w_.context());
    if (r) r = w_.save(w_.edit_scope());
    return r;
  }
  Result<void> reset(const Spec& spec) override {
    Result<void> r = w_.store_.reset(spec.key, w_.edit_scope(), w_.context_id());
    if (r) r = w_.save(w_.edit_scope());
    return r;
  }
  void row_menu(const Spec& spec, QWidget* anchor) override { w_.row_menu(spec, anchor); }
  [[nodiscard]] bool shows_origin() const override { return true; }
  void show_origin(const Spec& spec, QWidget* anchor) override { w_.where_from(spec, anchor); }
  [[nodiscard]] bool resets_with_undo() const override { return true; }
  void reset_all(const std::vector<std::string>& keys, const QString& where) override {
    std::vector<Taking> taking;
    for (const std::string& key : keys) taking.push_back({key, w_.edit_scope(), w_.context_id()});
    w_.reset_keys(taking, where);
  }
  [[nodiscard]] bool can_edit_at(Scope scope) const override { return w_.scope_at(scope).has_value(); }
  void edit_at(const Spec& spec, Scope scope) override {
    // Queued: the row this came from goes with its page.
    QMetaObject::invokeMethod(&w_, [w = &w_, scope, key = QString::fromStdString(spec.key)] {
      w->edit_at(scope);
      w->show_key(key);
    }, Qt::QueuedConnection);
  }
  [[nodiscard]] Editor editor(const Spec& spec, std::function<void(const Value&)> commit, QWidget* parent) override {
    if (spec.key == keys::mouse_listing.name && w_.keymaps_ != nullptr && w_.commands_ != nullptr) {
      auto* gestures = new settings_window::GestureEditor(*w_.keymaps_, *w_.commands_, std::move(commit), parent);
      return {gestures, [gestures](const Value& v) { gestures->show_value(v); }, nullptr, {}};
    }
    // A view's options: its settings by title.
    if (const ViewOptions* view = view_of_list(spec.key)) {
      std::vector<settings_window::ListChoice> choices;
      for (const Spec* s : view_settings(*view, w_.store_.registry())) {
        choices.push_back({QString::fromStdString(s->key), QString::fromStdString(settings::title(*s)), QString::fromStdString(settings::place(*s).group), {}});
      }
      auto* list = new settings_window::ListEditor(std::move(choices), {false, false, SettingsWindow::tr("Add Setting…"), SettingsWindow::tr("settings")},
                                                   std::move(commit), parent);
      return {list, [list](const Value& v) { list->show_value(v); }, list->opener(parent), [list] { return list->summary(); }};
    }
    // The bars' and menus' lists: entries by title.
    const settings::Place at = settings::place(spec);
    if (spec.type == settings::Type::List && at.page != nullptr && std::string_view(at.page->id) == "keys.toolbars" && w_.commands_ != nullptr) {
      using settings_window::ListChoice;
      using settings_window::ListEditor;
      std::vector<ListChoice> choices;
      ListEditor::Shape shape;
      const std::string_view key = spec.key;
      if (key == keys::rail_panels.name || key == keys::rail_tools.name) {
        for (QAction* a : w_.commands_->actions()) {
          const QString id = CommandRegistry::id_of(a);
          // By the panel's name, as the rail's own menu has it.
          const QString name = a->toolTip().isEmpty() ? a->text().remove(QLatin1Char('&')) : a->toolTip();
          const QString panel = a->property("panel_id").toString();
          if (!panel.isEmpty()) {
            choices.push_back({panel, name, {}, a->icon()});
          } else if (id.startsWith(QStringLiteral("view.panel."))) {
            choices.push_back({id.mid(11), name, {}, a->icon()});
          }
        }
        shape = {true, false, SettingsWindow::tr("Add Panel…"), SettingsWindow::tr("panels")};
      } else if (key == keys::statusbar_items.name) {
        choices = settings_window::status_items();
        shape = {false, false, SettingsWindow::tr("Add Item…"), SettingsWindow::tr("items")};
      } else if (key == keys::statusbar_location.name) {
        choices = settings_window::location_segments();
        shape = {false, false, SettingsWindow::tr("Add Detail…"), SettingsWindow::tr("details")};
      } else {
        for (QAction* a : w_.commands_->actions()) {
          choices.push_back({CommandRegistry::id_of(a), a->text().remove(QLatin1Char('&')), CommandRegistry::category_of(a), a->icon()});
        }
        const bool menu = key.starts_with("ui.menu.") || key.ends_with(".menu");
        shape = {menu, key.starts_with("ui.menu."), SettingsWindow::tr("Add Command…"), SettingsWindow::tr("commands")};
      }
      auto* list = new ListEditor(std::move(choices), std::move(shape), std::move(commit), parent);
      return {list, [list](const Value& v) { list->show_value(v); }, list->opener(parent), [list] { return list->summary(); }};
    }
    return {};
  }

  settings_window::ChoicesByKey choices_;

 private:
  SettingsWindow& w_;
};

// --- The window -------------------------------------------------------------------------------

namespace {

/// The starting points: each a profile compiled in (resources/starting-points), its title and
/// what it's for.
struct StartingPoint {
  const char* id;
  const char* title;
  const char* line;
};
constexpr StartingPoint kStartingPoints[] = {
    {"ghidra", QT_TRANSLATE_NOOP("SettingsWindow", "Like Ghidra"), QT_TRANSLATE_NOOP("SettingsWindow", "Ghidra's keys and listing layout, edits in a dialog.")},
    {"ida", QT_TRANSLATE_NOOP("SettingsWindow", "Like IDA"), QT_TRANSLATE_NOOP("SettingsWindow", "IDA's keys and an IDA-like listing, braces on their own lines.")},
    {"binary-ninja", QT_TRANSLATE_NOOP("SettingsWindow", "Like Binary Ninja"), QT_TRANSLATE_NOOP("SettingsWindow", "Binary Ninja's keys, the compact listing, four-space indents.")},
    {"presentation", QT_TRANSLATE_NOOP("SettingsWindow", "Presentation"), QT_TRANSLATE_NOOP("SettingsWindow", "Large type, a light theme, fewer pop-ups: for a projector or a screen share.")},
    {"small-screen", QT_TRANSLATE_NOOP("SettingsWindow", "Small screen"), QT_TRANSLATE_NOOP("SettingsWindow", "One view at a time, smaller type, nothing drawn over the code: for a laptop.")},
};

const StartingPoint* starting_point(const QString& id) {
  for (const StartingPoint& s : kStartingPoints) {
    if (id == QLatin1String(s.id)) return &s;
  }
  return nullptr;
}

}  // namespace

SettingsWindow::SettingsWindow(settings::Store& store, settings::StandardDirs dirs, ProjectSession& session, QWidget* parent)
    : QDialog(parent, Qt::Window | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint),
      store_(store),
      dirs_(std::move(dirs)),
      session_(session),
      host_(std::make_unique<Host>(*this)) {
  setObjectName(QStringLiteral("SettingsWindow"));
  setWindowTitle(tr("Settings"));
  setModal(false);
  // A card, as the dialogs are: see-through round it, where its shadow falls.
  setAttribute(Qt::WA_TranslucentBackground);
  setContentsMargins(kCardShadowRoom);
  set_card_room(this, kCardShadowRoom);
  read_choices();
  read_state();

  auto* outer = new QVBoxLayout(this);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);

  // The header: the title, search, where edits go, the rest behind ⋯, and Close. Dragging it
  // moves the window; a double click maximizes it.
  auto* header = new CardHeader(this);
  header->setObjectName(QStringLiteral("SettingsHeader"));
  header->setAttribute(Qt::WA_StyledBackground);
  header->set_maximizes(true);
  auto* top = new QHBoxLayout(header);
  top->setContentsMargins(space(Space::L), space(Space::M), space(Space::M), space(Space::M));
  top->setSpacing(space(Space::M));
  {
    auto* glyph = new QLabel(header);
    set_label_icon(glyph, "settings", icon_px(IconSize::Row));
    top->addWidget(glyph);
    QLabel* title = text_label(windowTitle(), TextRole::Strong, header);
    title->setObjectName(QStringLiteral("SettingsTitle"));
    title->setWordWrap(false);
    top->addWidget(title);
    top->addSpacing(space(Space::S));
  }
  // Back and forward through the pages shown.
  const auto travel = [header](std::string_view glyph, const QString& name, const QString& tip) {
    auto* b = new QToolButton(header);
    b->setObjectName(name);
    b->setIcon(icon(glyph));
    b->setAutoRaise(true);
    b->setToolTip(tip);
    b->setEnabled(false);
    return b;
  };
  back_ = travel("arrow-left", QStringLiteral("SettingsBack"), tr("Back"));
  forward_ = travel("arrow-right", QStringLiteral("SettingsForward"), tr("Forward"));
  connect(back_, &QToolButton::clicked, this, &SettingsWindow::back);
  connect(forward_, &QToolButton::clicked, this, &SettingsWindow::forward);
  {
    auto* pair = new QHBoxLayout;
    pair->setSpacing(0);
    pair->addWidget(back_);
    pair->addWidget(forward_);
    top->addLayout(pair);
  }
  search_ = form_filter(header, tr("Search %1 settings").arg(QLocale().toString(static_cast<qlonglong>(store_.registry().size()))));
  search_->setObjectName(QStringLiteral("SettingsSearch"));
  search_->setMinimumWidth(260);
  search_->setMaximumWidth(620);
  top->addWidget(search_, 1);
  top->addStretch(0);
  scopes_ = new QWidget(header);
  auto* scope_row = new QHBoxLayout(scopes_);
  scope_row->setContentsMargins(0, 0, 0, 0);
  top->addWidget(scopes_);
  more_ = new QToolButton(header);
  more_->setObjectName(QStringLiteral("SettingsMore"));
  more_->setIcon(icon("ellipsis"));
  more_->setAutoRaise(true);
  more_->setToolTip(tr("Export, import, the settings file"));
  more_->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(more_);
  QAction* exporting = menu->addAction(tr("Export Settings…"), this, &SettingsWindow::export_profile);
  exporting->setObjectName(QStringLiteral("SettingsExport"));
  QAction* importing = menu->addAction(tr("Import Settings…"), this, &SettingsWindow::import_profile);
  importing->setObjectName(QStringLiteral("SettingsImport"));
  ItemMenu* starts = menu->addMenu(tr("Start From"));
  starts->setObjectName(QStringLiteral("SettingsStartFrom"));
  starts->setToolTipsVisible(true);
  for (const StartingPoint& s : kStartingPoints) {
    QAction* a = starts->addAction(tr(s.title), this, [this, id = QString::fromLatin1(s.id)] { start_from(id); });
    a->setToolTip(tr(s.line));
  }
  menu->addSeparator();
  QAction* advanced = menu->addAction(tr("Show Every Advanced Setting"));
  advanced->setObjectName(QStringLiteral("SettingsShowAdvanced"));
  advanced->setCheckable(true);
  connect(advanced, &QAction::toggled, this, &SettingsWindow::show_advanced);
  QAction* file = menu->addAction(tr("Open settings.toml"), this, [this] {
    const std::filesystem::path path = dirs_.user / settings::kManagedFileName;
    if (std::error_code gone; !std::filesystem::exists(path, gone)) {
      // Nothing changed yet: made with what there is, so there's a file to open.
      if (auto made = settings::save_scope(store_, settings::Scope::User, dirs_.user); !made || !std::filesystem::exists(path, gone)) {
        return notify_refusal(this, tr("There's no settings.toml yet: it's made with the first setting you change"));
      }
    }
    QDesktopServices::openUrl(QUrl::fromLocalFile(QString::fromStdString(path.string())));
  });
  file->setObjectName(QStringLiteral("SettingsOpenFile"));
  more_->setMenu(menu);
  top->addWidget(more_);
  QToolButton* close_button = card_close(header, tr("Close"));
  close_button->setObjectName(QStringLiteral("SettingsClose"));
  connect(close_button, &QToolButton::clicked, this, &QWidget::close);
  top->addWidget(close_button);
  outer->addWidget(header);
  edge_ = new CardEdge(this);

  banner_ = new QWidget(this);
  auto* banner_row = new QVBoxLayout(banner_);
  banner_row->setContentsMargins(0, 0, 0, 0);
  banner_->hide();
  outer->addWidget(banner_);
  restart_ = new QWidget(this);
  restart_->setObjectName(QStringLiteral("SettingsRestart"));
  auto* restart_row = new QVBoxLayout(restart_);
  restart_row->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::M));  // clear of the window's round corners
  restart_->hide();

  auto* body = new QHBoxLayout;
  body->setContentsMargins(0, 0, 0, 0);
  body->setSpacing(0);
  sidebar_ = new QWidget(this);
  sidebar_->setObjectName(QStringLiteral("SettingsSidebar"));
  sidebar_->setAttribute(Qt::WA_StyledBackground);
  auto* side = new QVBoxLayout(sidebar_);
  side->setContentsMargins(0, 0, 0, 0);
  // It scrolls: a short window still has every section.
  auto* side_scroll = new QScrollArea(sidebar_);
  side_scroll->setObjectName(QStringLiteral("SettingsSidebarScroll"));
  side_scroll->setWidgetResizable(true);
  side_scroll->setFrameShape(QFrame::NoFrame);
  side_scroll->setFocusPolicy(Qt::NoFocus);  // what's in it takes the keyboard
  side_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  auto* items = new QWidget(side_scroll);
  items->setObjectName(QStringLiteral("SettingsSidebarItems"));
  auto* column = new QVBoxLayout(items);
  column->setContentsMargins(space(Space::M), space(Space::M), space(Space::M), space(Space::M));
  column->setSpacing(0);
  sidebar_items_ = new QVBoxLayout;
  sidebar_items_->setSpacing(space(Space::XS));
  column->addLayout(sidebar_items_);
  column->addStretch(1);
  side_scroll->setWidget(items);
  side->addWidget(side_scroll);
  body->addWidget(sidebar_);
  scroll_ = new QScrollArea(this);
  scroll_->setObjectName(QStringLiteral("SettingsPane"));
  scroll_->setWidgetResizable(true);
  scroll_->setFrameShape(QFrame::NoFrame);
  scroll_->setFocusPolicy(Qt::NoFocus);
  scroll_->setMinimumSize(kLeastPane);  // nearly every page fits in it; one with a wide table scrolls sideways
  body->addWidget(scroll_, 1);
  outer->addLayout(body, 1);
  outer->addWidget(restart_);  // at the foot: the page stays put as it comes
  outer->setContentsMargins(0, 0, 0, metrics::hairline);  // the window's border, which it paints itself, shows under a page that goes on

  // Results follow the typing, a moment after it stops.
  typing_ = new QTimer(this);
  typing_->setSingleShot(true);
  typing_->setInterval(150);
  connect(typing_, &QTimer::timeout, this, [this] {
    visit(true);
    build_sidebar();
    show_content();
  });
  connect(search_, &QLineEdit::textChanged, typing_, qOverload<>(&QTimer::start));
  connect(new QShortcut(QKeySequence::Back, this), &QShortcut::activated, this, &SettingsWindow::back);
  connect(new QShortcut(QKeySequence::Forward, this), &QShortcut::activated, this, &SettingsWindow::forward);
  auto* find = new QShortcut(QKeySequence::Find, this);
  connect(find, &QShortcut::activated, this, [this] {
    search_->setFocus(Qt::ShortcutFocusReason);
    search_->selectAll();
  });
  // A value changed anywhere shows in its row.
  subscription_ = store_.subscribe([this](const std::vector<std::string>& keys) {
    QMetaObject::invokeMethod(this, [this, keys] { refresh_rows(keys); }, Qt::QueuedConnection);
  });
  connect(&CodeZoom::instance(), &CodeZoom::changed, this, [this] { refresh_rows({std::string(keys::code_font_size.name)}); });
  if (ThemeManager* tm = ThemeManager::instance()) connect(tm, &ThemeManager::changed, this, [this] { refresh_rows({}); });

  if (page_ != QLatin1String(kChangesPage) && page_ != QLatin1String(kHomePage) && settings::find_page(page_.toStdString()) == nullptr) {
    page_ = QString::fromLatin1(kFirstPage);
  }
  rebuild_scopes();
  build_sidebar();
  show_content();
  history_ = {{page_, {}}};
  at_ = 0;
  update_travel();
  if (!started()) remember_start(store_);
  update_restart();
}

SettingsWindow::~SettingsWindow() = default;

// --- Where edits go ---------------------------------------------------------------------------

namespace {

/// Where the places start among the scope switch's choices: after Me, and the project's.
int first_place(const ProjectSession& session) { return session.is_open() && !session.is_archive() ? 2 : 1; }

}  // namespace

Scope SettingsWindow::edit_scope() const {
  if (const Place* p = place()) return p->scope;
  return scope_index_ == 1 && first_place(session_) == 2 ? Scope::Project : Scope::User;
}

const SettingsWindow::Place* SettingsWindow::place() const {
  const int at = scope_index_ - first_place(session_);
  return at >= 0 && at < static_cast<int>(places_.size()) ? &places_[static_cast<std::size_t>(at)] : nullptr;
}

settings::Context SettingsWindow::context() const {
  const Place* p = place();
  return p != nullptr ? p->context : session_.context();
}

std::string SettingsWindow::context_id() const { return settings::context_id(edit_scope(), context()); }

Result<void> SettingsWindow::save(Scope scope) const {
  if (const Place* p = place(); p != nullptr && p->scope == scope && p->save) return p->save();
  if (scope == Scope::Project) return session_.save_project_settings();
  return settings::save_scope(store_, Scope::User, dirs_.user);
}

void SettingsWindow::add_place(Place place, bool select) {
  // One program and one function at a time: the last one asked for.
  auto at = std::ranges::find(places_, place.scope, &Place::scope);
  if (at == places_.end()) {
    at = places_.insert(places_.end(), std::move(place));
  } else {
    *at = std::move(place);
  }
  if (select) scope_index_ = first_place(session_) + static_cast<int>(at - places_.begin());
  rebuild_scopes();
  build_sidebar();
  show_content();
}

std::optional<int> SettingsWindow::scope_at(Scope scope) const {
  if (scope == Scope::User) return 0;
  if (scope == Scope::Project) return first_place(session_) == 2 ? std::optional(1) : std::nullopt;
  const auto at = std::ranges::find(places_, scope, &Place::scope);
  return at == places_.end() ? std::nullopt : std::optional(first_place(session_) + static_cast<int>(at - places_.begin()));
}

void SettingsWindow::edit_at(Scope scope) { choose_scope(scope_at(scope).value_or(0)); }

void SettingsWindow::choose_scope(int index) {
  if (index == scope_index_) return;
  scope_index_ = index;
  rebuild_scopes();
  build_sidebar();
  show_content();
}

void SettingsWindow::rebuild_scopes() {
  QLayout* row = scopes_->layout();
  while (QLayoutItem* item = row->takeAt(0)) {
    delete item->widget();
    delete item;
  }
  QStringList labels{tr("Me")};
  // The project with how many settings it sets, so what it changes is never a surprise.
  project_sets_ = project_count();
  if (first_place(session_) == 2) {
    labels << (project_sets_ > 0 ? tr("Project: %1  %2").arg(session_.name()).arg(project_sets_) : tr("Project: %1").arg(session_.name()));
  }
  for (const Place& p : places_) labels << p.label;
  scope_index_ = std::clamp(scope_index_, 0, static_cast<int>(labels.size()) - 1);
  scopes_->setVisible(labels.size() > 1);
  if (labels.size() > 1) {
    QWidget* segments = segmented_switch(labels, scopes_, scope_group_);
    segments->setObjectName(QStringLiteral("Segmented"));
    segments->setProperty("settingsScopes", true);
    if (QAbstractButton* b = scope_group_->button(scope_index_)) b->setChecked(true);
    // Queued: the switch this came from is remade.
    connect(scope_group_, &QButtonGroup::idClicked, this, [this](int id) {
      QMetaObject::invokeMethod(this, [this, id] { choose_scope(id); }, Qt::QueuedConnection);
    });
    row->addWidget(segments);
  }

  // While edits go anywhere but to you, a banner says where, and who else that reaches.
  QLayout* holder = banner_->layout();
  while (QLayoutItem* item = holder->takeAt(0)) {
    delete item->widget();
    delete item;
  }
  const Scope scope = edit_scope();
  banner_->setVisible(scope != Scope::User);
  if (scope == Scope::Project) {
    holder->addWidget(new NoticeBar("folder", tr("Changes go to the project %1").arg(session_.name()),
                                    tr("They're kept in the project, for everyone who opens it, and win over what each person sets."), {}, true, banner_));
  } else if (const Place* p = place()) {
    holder->addWidget(new NoticeBar(p->scope == Scope::Function ? "square-function" : "file-code", tr("Changes go to %1").arg(p->name),
                                    tr("They're kept with it and apply to it alone. Settings that can't be set there aren't shown."), {}, true, banner_));
  }
}

bool SettingsWindow::shows_here(const Spec& spec) const {
  if (!ai_on_ && ai_owned(spec)) return false;
  const Scope scope = edit_scope();
  return scope == Scope::User || spec.scopes.contains(scope);
}

// --- Pages ------------------------------------------------------------------------------------

void SettingsWindow::show_key(const QString& key) {
  const settings::Spec* spec = store_.registry().find(key.toStdString());
  if (spec == nullptr && key.endsWith(QLatin1Char('.'))) {
    // A listing field's settings ("listing.bytes."): Listing fields, at that field.
    const std::vector<const Spec*> all = store_.registry().all();
    const auto field = std::ranges::find_if(all, [&key](const Spec* s) {
      const settings::Place where = settings::place(*s);
      return s->key.starts_with(key.toStdString()) && where.page != nullptr && std::string_view(where.page->id) == kFieldsPage;
    });
    if (field != all.end()) {
      field_ = QString::fromStdString(settings::place(**field).group);
      show_page(QString::fromUtf8(kFieldsPage.data(), static_cast<qsizetype>(kFieldsPage.size())));
      return;
    }
  }
  // A dialog's last choice has no row on its page: its key's search shows it.
  if (spec == nullptr || spec->key != key.toStdString() || spec->remembered) {
    search(key);
    return;
  }
  if (!ai_on_ && ai_owned(*spec)) {
    show_page(QString::fromLatin1(kHomePage));
    return;
  }
  // Asked for by name: Expert's door opens for it.
  const settings::Place where = settings::place(*spec);
  if (where.section != nullptr && std::string_view(where.section->id) == "expert") expert_open_ = true;
  if (!shows_here(*spec)) edit_at(Scope::User);
  put_search({});
  page_ = qs(where.page->id);
  last_page_[qs(where.section->id)] = page_;
  visit();
  build_sidebar();
  show_content();
  SettingRow* r = row(key);
  if (r == nullptr) {
    // A family's: it shows its own place, scrolled to once laid out.
    for (const auto& family : families_) {
      if (family == nullptr || !family->owns(key.toStdString())) continue;
      if (QWidget* at = family->show_key(key.toStdString())) {
        QTimer::singleShot(0, this, [this, at = QPointer<QWidget>(at)] {
          if (at == nullptr) return;
          scroll_->widget()->adjustSize();
          scroll_->ensureWidgetVisible(at, 0, scroll_->viewport()->height() / 3);
        });
      }
    }
    return;
  }
  for (SettingsCard* card : cards_) {
    if (std::ranges::find(card->rows(), r) == card->rows().end()) continue;
    if (fields_ != nullptr) {
      field_ = card->title();
      fields_->select(field_);
    }
    if (r->isHidden()) card->set_open(true);
  }
  // Once laid out, scrolled to the row's middle, and lit.
  QTimer::singleShot(0, this, [this, key] {
    if (SettingRow* lit = row(key)) {
      scroll_->widget()->adjustSize();
      scroll_->ensureWidgetVisible(lit, 0, scroll_->viewport()->height() / 3);
      lit->flash();
    }
  });
}

void SettingsWindow::show_page(const QString& id) {
  const settings::Page* p = settings::find_page(id.toStdString());
  if (p == nullptr && id != QLatin1String(kChangesPage) && id != QLatin1String(kHomePage)) return;
  if (!ai_on_ && ai_page(p)) return show_page(QString::fromLatin1(kHomePage));
  page_ = id;
  if (p != nullptr) last_page_[qs(p->section)] = id;
  put_search({});
  visit();
  build_sidebar();
  show_content();
}

QString SettingsWindow::page() const { return search_->text().trimmed().isEmpty() ? page_ : QString(); }

void SettingsWindow::search(const QString& text) {
  put_search(text);
  visit(true);
  build_sidebar();
  show_content();
}

void SettingsWindow::put_search(const QString& text) {
  search_->setText(text);
  // Typed by nobody: what called shows it at once.
  typing_->stop();
}

QString SettingsWindow::search_text() const { return search_->text().trimmed(); }

void SettingsWindow::show_advanced(bool on) {
  all_open_ = on;
  if (auto* said = findChild<QAction*>(QStringLiteral("SettingsShowAdvanced")); said != nullptr && said->isChecked() != on) {
    const QSignalBlocker quiet(said);  // asked for by a command
    said->setChecked(on);
  }
  // Off, as they were: opened by hand, or for a setting that was asked for.
  const auto id_of = [](const SettingsCard* card) { return card->property("card_id").toString(); };
  const std::set<QString> by_hand = open_cards_;
  if (on) {
    open_before_ = by_hand;
    for (const SettingsCard* card : cards_) {
      if (card->is_open()) open_before_.insert(id_of(card));
    }
  }
  for (SettingsCard* card : cards_) card->set_open(on || open_before_.contains(id_of(card)));
  open_cards_ = by_hand;
}

SettingRow* SettingsWindow::row(const QString& key) const {
  const auto it = rows_.find(key.toStdString());
  return it == rows_.end() ? nullptr : it->second;
}

std::set<const settings::Page*> SettingsWindow::pages_here() const {
  std::set<const settings::Page*> here;
  for (const settings::Page& p : settings::pages()) {
    // Your keys and AI endpoints aren't settings, and only yours.
    if (edit_scope() == Scope::User) here.insert(&p);
  }
  if (here.empty()) {
    for (const Spec* spec : store_.registry().all()) {
      if (!spec->remembered && shows_here(*spec)) here.insert(settings::place(*spec).page);
    }
  }
  return here;
}

void SettingsWindow::build_sidebar() {
  // The keyboard goes on to the entry chosen from here.
  const QWidget* had = QApplication::focusWidget();
  const bool chosen = had != nullptr && sidebar_->isAncestorOf(had);
  while (QLayoutItem* item = sidebar_items_->takeAt(0)) {
    delete item->widget();
    delete item;
  }
  const bool searching = !search_text().isEmpty();
  const settings::Page* current = settings::find_page(page_.toStdString());
  {
    // Home, then Your changes with how many, above the sections.
    QPushButton* home = nav_button(tr("Home"), "house", false, page_ == QLatin1String(kHomePage) && !searching, sidebar_);
    connect(home, &QPushButton::clicked, this, [this] { show_page(QString::fromLatin1(kHomePage)); });
    sidebar_items_->addWidget(home);
    QPushButton* mine = nav_button(tr("Your changes"), "pencil", false, page_ == QLatin1String(kChangesPage) && !searching, sidebar_);
    mine->setProperty("changes", true);
    auto* in = new QHBoxLayout(mine);
    in->setContentsMargins(0, 0, space(Space::M), 0);
    in->addStretch(1);
    changes_count_ = new QLabel(mine);
    changes_count_->setObjectName(QStringLiteral("SettingsChangesCount"));
    changes_count_->setProperty("quiet", true);
    in->addWidget(changes_count_);
    update_changes_count();
    connect(mine, &QPushButton::clicked, this, [this] { show_changes(); });
    sidebar_items_->addWidget(mine);
    auto* rule = new QFrame(sidebar_);
    rule->setObjectName(QStringLiteral("SettingsSidebarRule"));
    rule->setFixedHeight(1);
    sidebar_items_->addWidget(rule);
  }
  // Only the pages with something to set where edits go, and the one that shows.
  std::set<const settings::Page*> shown = pages_here();
  if (current != nullptr) shown.insert(current);
  ai_section_shown_ = false;
  for (const settings::Section& s : settings::sections()) {
    const bool ai = std::string_view(s.id) == "ai";
    if (ai && !ai_on_) continue;
    std::vector<const settings::Page*> pages;
    for (const settings::Page& p : settings::pages()) {
      if (p.section == s.id && shown.contains(&p)) pages.push_back(&p);
    }
    if (pages.empty()) continue;
    ai_section_shown_ = ai_section_shown_ || ai;
    const bool here = current != nullptr && current->section == s.id;
    QPushButton* b = nav_button(qs(s.title), section_icon(s.id), false, here && !searching, sidebar_);
    // The page last shown there, else the first.
    connect(b, &QPushButton::clicked, this, [this, section = qs(s.id), pages] {
      const auto last = std::ranges::find(pages, last_page_[section], [](const settings::Page* p) { return qs(p->id); });
      show_page(qs((last != pages.end() ? *last : pages.front())->id));
    });
    sidebar_items_->addWidget(b);
    if (!here || searching) continue;
    for (const settings::Page* p : pages) {
      const QString id = qs(p->id);
      QPushButton* pb = nav_button(qs(p->title), {}, true, id == page_, sidebar_);
      connect(pb, &QPushButton::clicked, this, [this, id] { show_page(id); });
      sidebar_items_->addWidget(pb);
    }
  }
  fit_sidebar();
  if (!chosen) return;
  const QList<QPushButton*> entries = sidebar_->findChildren<QPushButton*>(QStringLiteral("SettingsNav"));
  // A section's page, below the section, is the one that was asked for.
  const auto on = std::ranges::find_if(entries.rbegin(), entries.rend(), [](const QPushButton* b) { return b->isChecked(); });
  if (on != entries.rend()) (*on)->setFocus(Qt::OtherFocusReason);
}

void SettingsWindow::fit_sidebar() {
  // As wide as the widest entry of any section, so that it's one width whichever is open, with the
  // scroll bar beside it.
  const auto widest = [this](bool page) {
    // What an entry has round its words, chosen, as it's bold then.
    const std::unique_ptr<QPushButton> probe(nav_button(QStringLiteral("x"), page ? std::string_view() : std::string_view("house"), page, true, sidebar_));
    probe->ensurePolished();
    const int round = probe->sizeHint().width() - probe->fontMetrics().horizontalAdvance(QStringLiteral("x"));
    int words = page ? 0 : probe->fontMetrics().horizontalAdvance(tr("Your changes") + QStringLiteral("  999"));
    const auto measure = [&](std::string_view title) { words = std::max(words, probe->fontMetrics().horizontalAdvance(qs(title))); };
    if (page) {
      for (const settings::Page& p : settings::pages()) measure(p.title);
    } else {
      for (const settings::Section& s : settings::sections()) measure(s.title);
    }
    return round + words;
  };
  const int margins = 2 * space(Space::M);
  const int bar = style()->pixelMetric(QStyle::PM_ScrollBarExtent, nullptr, sidebar_);
  const int width = std::clamp(std::max(widest(false), widest(true)) + margins + bar, kSidebarLeast, kSidebarMost);
  sidebar_->setFixedWidth(width);
  const double grown = std::max(1.0, QFontInfo(font()).pointSizeF() / kUsualPoints);
  scroll_->setMinimumWidth(static_cast<int>(kLeastPane.width() * grown));
  // One that still doesn't fit says the whole of its name on hover.
  const int room = width - margins - bar;
  for (QPushButton* entry : sidebar_->findChildren<QPushButton*>(QStringLiteral("SettingsNav"))) {
    const int over = entry->sizeHint().width() - room;
    if (over <= 0) continue;
    const QString whole = entry->text();
    const QFontMetrics metrics = entry->fontMetrics();
    entry->setText(metrics.elidedText(whole, Qt::ElideRight, metrics.horizontalAdvance(whole) - over));
    entry->setToolTip(whole);
  }
}

SettingsCard* SettingsWindow::add_card(QVBoxLayout* into, const QString& title) {
  auto* card = new SettingsCard(title, into->parentWidget());
  into->addWidget(card);
  cards_.push_back(card);
  return card;
}

void SettingsWindow::set_ai(AiHost& ai) {
  ai_ = &ai;
  const bool was = ai_on_;
  ai_on_ = ai.surfaces().on();
  if (ai_on_ != was) {
    if (!ai_on_ && ai_page(settings::find_page(page_.toStdString()))) page_ = QString::fromLatin1(kHomePage);
    build_sidebar();
    show_content();
  } else if (page_.toStdString() == kProfilesPage || page_.toStdString() == kMcpPage) {
    show_content();
  }
  // From now on, its section and settings come and go with the switch.
  hold_ai_surface(ai.surfaces(), this,
                  {"settings:ai", AiSurfaceKind::Settings,
                   [this](bool on) {
                     if (on == ai_on_) return;
                     ai_on_ = on;
                     if (!on && ai_page(settings::find_page(page_.toStdString()))) page_ = QString::fromLatin1(kHomePage);
                     build_sidebar();
                     show_content();
                   },
                   [this] {
                     return ai_section_shown_ || ai_page(settings::find_page(page_.toStdString())) ||
                            std::ranges::any_of(rows_, [](const auto& kv) { return is_ai_setting(kv.first) && kv.second != nullptr; });
                   }});
}

void SettingsWindow::set_history(const settings::History& history) {
  changes_history_ = &history;
  if (page_ == QLatin1String(kHomePage) && search_text().isEmpty()) show_content();
}

void SettingsWindow::set_commands(CommandRegistry& commands, KeymapManager& keymaps) {
  commands_ = &commands;
  keymaps_ = &keymaps;
  // Keys are changes of yours too: counted, and on Your changes.
  connect(&keymaps, &KeymapManager::reloaded, this, [this] {
    update_changes_count();
    queue_changes_rebuild();
    for (const auto& family : families_) {
      if (family != nullptr) family->refresh({});
    }
  });
  update_changes_count();
  if (page_.toStdString() == kKeymapPage || page_ == QLatin1String(kHomePage)) show_content();
}

void SettingsWindow::show_command(const QString& id) {
  // The page as it is, when it shows: its search and what's open stay.
  if (keymap_page_ == nullptr || page() != QString::fromUtf8(kKeymapPage.data(), static_cast<qsizetype>(kKeymapPage.size()))) {
    show_page(QString::fromUtf8(kKeymapPage.data(), static_cast<qsizetype>(kKeymapPage.size())));
  }
  if (keymap_page_ != nullptr) keymap_page_->show_command(id);
}

void SettingsWindow::show_content() {
  // The same page made again (a switch on it changed what's there) stays where it was, its row
  // with the keyboard too.
  const QString about = page_ + QLatin1Char('\n') + search_text();
  const bool same = about == shown_about_ && scroll_->widget() != nullptr;
  shown_about_ = about;
  const int place = same ? scroll_->verticalScrollBar()->value() : 0;
  QString keys;
  for (const QWidget* w = same ? QApplication::focusWidget() : nullptr; w != nullptr; w = w->parentWidget()) {
    if (const auto* r = qobject_cast<const SettingRow*>(w)) keys = QString::fromStdString(r->spec().key);
  }
  cards_.clear();
  rows_.clear();
  families_.clear();
  fields_ = nullptr;
  page_reset_ = nullptr;
  sample_ = nullptr;
  auto* content = new QWidget;
  content->setObjectName(QStringLiteral("SettingsPaneContent"));
  auto* v = new QVBoxLayout(content);
  v->setContentsMargins(space(Space::XXL), space(Space::XL), space(Space::XXL), space(Space::XXL));
  v->setSpacing(space(Space::XL));
  if (const QString text = search_text(); !text.isEmpty()) {
    build_results(text, v);
  } else {
    // A search let go lets its chips go: the next one starts from All.
    filter_ = QStringLiteral("all");
    filter_section_.clear();
    if (page_ == QLatin1String(kChangesPage)) {
      build_changes(v);
    } else if (page_ == QLatin1String(kHomePage)) {
      build_home(v);
    } else if (const settings::Page* p = settings::find_page(page_.toStdString())) {
      build_page(*p, v);
    }
  }
  v->addStretch(1);
  scroll_->setWidget(content);
  settings_window::order_tabs(this);
  scroll_->verticalScrollBar()->setValue(0);
  if (!same) return;
  QTimer::singleShot(0, content, [this, place, keys] {
    if (SettingRow* r = keys.isEmpty() ? nullptr : row(keys)) r->setFocus(Qt::OtherFocusReason);
    scroll_->verticalScrollBar()->setValue(place);
  });
}

void SettingsWindow::build_page(const settings::Page& page, QVBoxLayout* v) {
  const settings::Section& section = settings::section_of(page);
  const bool expert = std::string_view(section.id) == "expert";
  if (expert && !expert_open_) return build_door(v);
  auto* head = new QVBoxLayout;
  head->setSpacing(space(Space::XS));
  auto* title_row = new QHBoxLayout;
  QLabel* title = text_label(qs(page.title), TextRole::Title, v->parentWidget());
  title->setObjectName(QStringLiteral("SettingsPageTitle"));
  title_row->addWidget(title, 1);
  // Everything on the page set where edits go, taken out at once (with Undo).
  page_reset_ = new QPushButton(tr("Reset page"), v->parentWidget());
  page_reset_->setObjectName(QStringLiteral("SettingsPageReset"));
  page_reset_->setProperty("link", true);
  page_reset_->setAutoDefault(false);
  page_reset_->setCursor(Qt::PointingHandCursor);
  {
    // Its place is kept: the page doesn't move when it comes.
    QSizePolicy policy = page_reset_->sizePolicy();
    policy.setRetainSizeWhenHidden(true);
    page_reset_->setSizePolicy(policy);
  }
  page_reset_->hide();
  connect(page_reset_, &QPushButton::clicked, this, [this, words = qs(page.title)] {
    std::vector<Taking> taking;
    for (const auto& [key, row] : rows_) {
      if (row->set_here()) taking.push_back({row->spec().key, edit_scope(), context_id()});
    }
    for (const auto& family : families_) {
      if (family == nullptr) continue;
      for (std::string& key : family->keys_set_here()) taking.push_back({std::move(key), edit_scope(), context_id()});
    }
    reset_keys(taking, words);
  });
  title_row->addWidget(page_reset_, 0, Qt::AlignRight | Qt::AlignBottom);
  // The Keymap page: the commands and their keys, with the preset in the head.
  settings_window::KeymapPage* keymap = nullptr;
  if (page.id == kKeymapPage && commands_ != nullptr && keymaps_ != nullptr) {
    keymap = new settings_window::KeymapPage(*commands_, *keymaps_, edit_scope() == Scope::User, code_font(store_), v->parentWidget());
    keymap_page_ = keymap;
    connect(keymap, &settings_window::KeymapPage::bindings_changed, this, [this] { update_changes_count(); });
    connect(keymap, &settings_window::KeymapPage::import_ghidra, this, &SettingsWindow::import_ghidra);
    const Spec* which = store_.registry().find(std::string(keys::keymap.name));
    QWidget* preset = keymap->make_preset(
        [this, which](const std::string& id) {
          if (const Result<void> r = host_->set(*which, id); !r) {
            ui::notify_error(this, tr("Couldn't change the keys' preset"), settings_window::plain_reason(r.error().message));
            show_content();
          }
        },
        v->parentWidget());
    if (const auto by = settings_window::held(*host_, *which)) {
      preset->setEnabled(false);
      preset->setToolTip(by->why);
    }
    title_row->addWidget(preset, 0, Qt::AlignRight | Qt::AlignBottom);
  }
  head->addLayout(title_row);
  QLabel* line = text_label(qs(page.line), TextRole::Body, v->parentWidget(), true);
  line->setObjectName(QStringLiteral("SettingsPageLine"));
  head->addWidget(line);
  v->addLayout(head);
  if (expert && page.id != kSandboxPage) {
    QLabel* warning = text_label(tr("These go straight to the decompiler, unchecked: they can make its output wrong or misleading. "
                                    "A rule can also be set for one function, from the decompiler's menu."),
                                 TextRole::Small, v->parentWidget(), true);
    warning->setObjectName(QStringLiteral("ExpertBanner"));
    // The function at the cursor's own options, when there is one: usually what's wanted.
    QAction* function_options = commands_ != nullptr && (page.id == kRulesPage || page.id == kGroupsPage)
                                    ? commands_->action(QStringLiteral("decompiler.function_options"))
                                    : nullptr;
    if (function_options != nullptr && function_options->isEnabled()) {
      auto* banner = new QHBoxLayout;
      banner->addWidget(warning, 1);
      auto* here = new QPushButton(tr("Options for this function…"), v->parentWidget());
      here->setObjectName(QStringLiteral("ExpertFunctionOptions"));
      here->setAutoDefault(false);
      connect(here, &QPushButton::clicked, function_options, &QAction::trigger);
      banner->addWidget(here, 0, Qt::AlignVCenter);
      v->addLayout(banner);
    } else {
      v->addWidget(warning);
    }
  }
  // A family of settings that is really a table: drawn as one, its keys not as rows.
  settings_window::FamilyView* family = nullptr;
  if (page.id == kRulesPage || page.id == kGroupsPage) {
    family = new settings_window::RulesTable(*host_, page.id == kRulesPage ? "decompiler.expert.rule." : "decompiler.expert.group.", code_font(store_),
                                             v->parentWidget());
  } else if (page.id == kOverlaysPage) {
    family = new settings_window::OverlayList(*host_, v->parentWidget());
  } else if (page.id == kIndicatorsPage) {
    family = new settings_window::IndicatorMatrix(*host_, code_font(store_), v->parentWidget());
  } else if (page.id == kAnalysisPage) {
    family = new settings_window::OverwriteGrid(*host_, v->parentWidget());
  }
  // Only where its settings can be set.
  if (family != nullptr && std::ranges::none_of(family->keys(), [this](const std::string& key) {
        const Spec* spec = store_.registry().find(key);
        return spec != nullptr && shows_here(*spec);
      })) {
    delete family;
    family = nullptr;
  }
  if (family != nullptr) {
    families_.emplace_back(family);
    if (!family->below_rows() && family->in_card().isEmpty()) v->addWidget(family);
  }
  if (keymap != nullptr) {
    if (edit_scope() != Scope::User) {
      only_yours(v, tr("Your keys are yours alone."));
    }
    v->addWidget(keymap);
  }
  // AI ▸ Profiles: ai.toml's endpoints and models, before the page's settings.
  if (page.id == kProfilesPage && ai_ != nullptr) {
    if (edit_scope() != Scope::User) {
      only_yours(v, tr("Your AI profiles are yours alone."));
    }
    v->addWidget(new settings_window::AiProfilesPage(*ai_, edit_scope() == Scope::User, v->parentWidget()));
  }
  // AI ▸ MCP: Geryon's server as it is now, above its settings.
  const bool mcp = page.id == kMcpPage && ai_ != nullptr;
  if (mcp) v->addWidget(new settings_window::McpServerCard(*ai_, v->parentWidget()));

  // The page's settings by card, in the map's order. Advanced rows fold at their card's foot,
  // unless they're changed, or the section is Expert, which is all advanced.
  std::vector<const Spec*> specs;
  for (const Spec* spec : store_.registry().all()) {
    if (!shows_here(*spec) || spec->remembered) continue;  // a dialog's last choice: no preference
    if (keymap != nullptr && spec->key == keys::keymap.name) continue;  // the head's Preset
    if (family != nullptr && family->owns(spec->key)) continue;
    const settings::Place where = settings::place(*spec);
    if (where.page == &page) specs.push_back(spec);
  }
  // Listing fields: the fields down the left, the chosen one's card on the right.
  QVBoxLayout* into = v;
  if (page.id == kFieldsPage && !specs.empty()) {
    const Spec* header = store_.registry().find("listing.field_header.show");
    auto* about = new QHBoxLayout;
    about->setSpacing(space(Space::M));
    about->addWidget(text_label(tr("Which fields show, and their order and width, are the listing's layout: drag them in its field header."),
                                TextRole::Body, v->parentWidget(), true),
                     1);
    const auto header_on = [this, header] {
      if (header == nullptr) return false;
      const auto now = store_.resolve(header->key, context());
      return now && std::holds_alternative<bool>(now->value) && std::get<bool>(now->value);
    };
    if (header != nullptr && shows_here(*header) && !header_on()) {
      auto* show_header = new QPushButton(tr("Show the field header"), v->parentWidget());
      show_header->setObjectName(QStringLiteral("FieldsShowHeader"));
      show_header->setProperty("link", true);
      show_header->setAutoDefault(false);
      show_header->setCursor(Qt::PointingHandCursor);
      connect(show_header, &QPushButton::clicked, this, [this, header, show_header] {
        if (const Result<void> r = host_->set(*header, true); !r) {
          ui::notify_error(this, tr("Couldn't show the field header"), QString::fromStdString(r.error().message));
          return;
        }
        show_header->hide();
      });
      about->addWidget(show_header, 0, Qt::AlignVCenter);
    }
    v->addLayout(about);
    auto* split = new QHBoxLayout;
    split->setSpacing(space(Space::L));
    fields_ = new settings_window::FieldList(v->parentWidget());
    connect(fields_, &settings_window::FieldList::chosen, this, [this](const QString& name) { field_ = name; });
    split->addWidget(fields_, 0, Qt::AlignTop);
    auto* right = new QVBoxLayout;
    right->setSpacing(space(Space::M));
    split->addLayout(right, 1);
    v->addLayout(split);
    into = right;
  }
  const settings::Context ctx = context();
  SettingsCard* card = nullptr;
  std::string group;
  for (const auto& [spec, where] : settings::arranged(specs)) {
    if (card == nullptr || where.group != group) {
      if (card != nullptr) card->finish();
      group = where.group;
      card = add_card(into, QString::fromStdString(group));
      const QString id = page_ + QLatin1Char('/') + QString::fromStdString(group);
      card->setProperty("card_id", id);
      card->set_open(all_open_ || open_cards_.contains(id));
      connect(card, &SettingsCard::opened, this, [this, id](bool open) {
        if (open) {
          open_cards_.insert(id);
        } else {
          open_cards_.erase(id);
        }
      });
      QPushButton* reset = card->add_link(fields_ != nullptr ? tr("Reset Field") : tr("Reset"));
      reset->setObjectName(QStringLiteral("SettingsCardReset"));
      reset->setToolTip(tr("Reset what's set on this card"));
      reset->hide();
      connect(reset, &QPushButton::clicked, this, [this, card] {
        std::vector<Taking> taking;
        for (const SettingRow* row : card->rows()) {
          if (row->set_here()) taking.push_back({row->spec().key, edit_scope(), context_id()});
        }
        for (const auto& f : families_) {
          if (f == nullptr || f->in_card() != card->title()) continue;
          for (std::string& key : f->keys_set_here()) taking.push_back({std::move(key), edit_scope(), context_id()});
        }
        reset_keys(taking, card->title());
      });
    }
    const auto resolved = store_.resolve(spec->key, ctx);
    const bool changed = resolved && resolved->value != spec->default_value;
    auto* row = new SettingRow(*spec, *host_, nullptr);
    card->add(row, spec->level == settings::Level::Advanced && !expert && !changed);
    rows_.emplace(spec->key, row);
    if (spec->key == keys::code_font_family.name) card->insert_top(make_sample());
  }
  if (card != nullptr) card->finish();
  // Without review, what the AI may replace is the overwrite policy's AI row, on Analysis with
  // the other writers'.
  if (page.id == kReviewPage) {
    const auto policy = std::ranges::find(cards_, QStringLiteral("Review policy"), &SettingsCard::title);
    if (policy != cards_.end()) {
      QPushButton* open = (*policy)->add_link(tr("Open Overwrite Policy"));
      open->setObjectName(QStringLiteral("SettingsOverwriteLink"));
      open->setToolTip(tr("What the AI may replace without review, beside what analysis and debug information may"));
      connect(open, &QPushButton::clicked, this, [this] { show_key(QStringLiteral("analysis.overwrite.ai")); });
    }
  }
  if (fields_ != nullptr) {
    for (SettingsCard* c : cards_) {
      if (const QString ghidra = settings_window::ghidra_groups(*c); !ghidra.isEmpty()) c->set_note(tr("Ghidra: %1").arg(ghidra));
      fields_->add(c);
    }
    fields_->select(field_);
    into->addStretch(1);  // the card at its own height, not the list's
  }
  if (family != nullptr && family->below_rows()) v->addWidget(family);
  if (family != nullptr && !family->in_card().isEmpty()) {
    // At the top of its card, or on its own where none of the card's rows show.
    const auto at = std::ranges::find(cards_, family->in_card(), &SettingsCard::title);
    if (at != cards_.end()) {
      (*at)->insert_top(family);
    } else {
      v->addWidget(family);
    }
  }
  // And the external servers, mcp.toml's, below them.
  if (mcp) {
    if (edit_scope() != Scope::User) {
      only_yours(v, tr("Your external servers are yours alone."));
    }
    v->addWidget(new settings_window::McpServersCard(*ai_, edit_scope() == Scope::User, v->parentWidget()));
  }
  update_resets();
  if (card == nullptr && keymap == nullptr && !mcp && page.id != kProfilesPage && family == nullptr) {
    if (edit_scope() == Scope::User) {
      v->addWidget(text_label(tr("Nothing here yet."), TextRole::Body, v->parentWidget(), true));
    } else {
      only_yours(v, tr("Only you can set these."));
    }
  }
}

void SettingsWindow::only_yours(QVBoxLayout* v, const QString& words) {
  auto* row = new QHBoxLayout;
  row->setSpacing(space(Space::M));
  QLabel* says = text_label(words, TextRole::Body, v->parentWidget(), true);
  says->setObjectName(QStringLiteral("SettingsOnlyYours"));
  says->setWordWrap(false);
  row->addWidget(says);
  auto* me = new QPushButton(tr("Switch to Me"), v->parentWidget());
  me->setObjectName(QStringLiteral("SettingsSwitchToMe"));
  me->setAutoDefault(false);
  connect(me, &QPushButton::clicked, this, [this] { QMetaObject::invokeMethod(this, [this] { edit_at(Scope::User); }, Qt::QueuedConnection); });
  row->addWidget(me);
  row->addStretch(1);
  v->addLayout(row);
}

void SettingsWindow::build_door(QVBoxLayout* v) {
  auto* door = new QWidget(v->parentWidget());
  door->setObjectName(QStringLiteral("ExpertDoor"));
  auto* d = new QVBoxLayout(door);
  d->setContentsMargins(0, space(Space::XXL), 0, 0);
  d->setSpacing(space(Space::M));
  d->addWidget(text_label(tr("Expert"), TextRole::Title, door));
  QLabel* words = text_label(tr("Ghidra's expert settings for the decompiler (its rules, action groups and options), then its sandbox, the "
                                "log and when settings files reload. The decompiler's go straight to it, unchecked, and can make its "
                                "output wrong or misleading. They're rarely what a problem needs: most can also be set for one "
                                "function, from the decompiler's menu."),
                             TextRole::Body, door, true);
  words->setObjectName(QStringLiteral("ExpertBanner"));
  d->addWidget(words);
  auto* open = new QPushButton(tr("Show them"), door);
  open->setObjectName(QStringLiteral("ExpertOpen"));
  open->setAutoDefault(false);
  connect(open, &QPushButton::clicked, this, [this] {
    expert_open_ = true;
    write_state();
    show_content();
  });
  d->addWidget(open, 0, Qt::AlignLeft);
  v->addWidget(door);
}

void SettingsWindow::set_filter(const QString& id) {
  if (id == QLatin1String("all")) {
    filter_ = id;
    filter_section_.clear();
  } else if (id.startsWith(QLatin1String("section:"))) {
    const QString section = id.mid(8);
    filter_section_ = filter_section_ == section ? QString() : section;
  } else {
    filter_ = filter_ == id ? QStringLiteral("all") : id;
  }
  show_content();
  // The chip pressed is a new one now: the focus goes to it again.
  for (auto* chip : findChildren<QPushButton*>(QStringLiteral("SettingsFilter"))) {
    if (chip->property("filter").toString() == id) chip->setFocus(Qt::OtherFocusReason);
  }
}

void SettingsWindow::build_results(const QString& text, QVBoxLayout* v) {
  QWidget* parent = v->parentWidget();
  // Each word typed, with its singular and the words its synonyms are; every word must be found.
  std::vector<QStringList> wanted;
  QStringList marks;
  QStringList also;  // the synonyms' words, to say so
  for (const QString& word : text.split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
    const QString lower = word.toLower();
    QStringList alts{lower};
    if (lower.size() > 3 && lower.endsWith(QLatin1Char('s'))) alts << lower.chopped(1);
    for (const QString& base : QStringList(alts)) {
      for (std::string_view w : settings::also_finds(base.toStdString())) {
        const QString found = QString::fromUtf8(w.data(), static_cast<qsizetype>(w.size()));
        alts << found;
        also << found;
      }
    }
    alts.removeDuplicates();
    marks << alts;
    wanted.push_back(std::move(alts));
  }
  // A dialog's last choice only by its key, or a part of one with its dots or underscores.
  const std::string typed = text.trimmed().toLower().toStdString();
  const bool keyish = typed.find_first_of("._") != std::string::npos && typed.find(' ') == std::string::npos;
  std::vector<const Spec*> specs;
  for (const Spec* spec : store_.registry().all()) {
    if (shows_here(*spec) && (!spec->remembered || (keyish && spec->key.find(typed) != std::string::npos))) specs.push_back(spec);
  }
  struct Hit {
    const Spec* spec = nullptr;
    settings::Place where;
    bool changed = false;
    bool project = false;
    bool ghidra = false;
  };
  std::vector<Hit> hits;
  const settings::Context ctx = context();
  for (auto& [spec, where] : settings::arranged(specs)) {
    // Its value too, and the choices the window knows for it (the themes there are).
    QString hay = haystack(*spec, where);
    const auto now = store_.resolve(spec->key, ctx);
    if (now) hay += QLatin1Char(' ') + QString::fromStdString(settings::format_display(*spec, now->value)) + QLatin1Char(' ') + in_words(*spec, now->value);
    if (const Choices* known = host_->choices(spec->key)) {
      for (const std::string& value : known->values) hay += QLatin1Char(' ') + QString::fromStdString(value) + QLatin1Char(' ') + choice_words(value);
    }
    const auto found = [&hay](const QStringList& alts) {
      return std::ranges::any_of(alts, [&hay](const QString& a) { return hay.contains(a, Qt::CaseInsensitive); });
    };
    if (!std::ranges::all_of(wanted, found)) continue;
    Hit hit{spec, where};
    hit.changed = now && now->value != spec->default_value;
    hit.project = now && now->origin.scope == Scope::Project;
    hit.ghidra = now && now->origin.scope == Scope::Default && !now->origin.source.empty();
    hits.push_back(std::move(hit));
  }
  if (hits.empty()) {
    build_nothing_found(text, specs, v);
    (void)build_commands_found(text, v);
    return;
  }

  // The chips: each kind's count among the section chosen, each section's among the kind chosen.
  const auto is = [](const Hit& h, const QString& kind) {
    if (kind == QLatin1String("changed")) return h.changed;
    if (kind == QLatin1String("advanced")) return h.spec->level == settings::Level::Advanced;
    if (kind == QLatin1String("restart")) return h.spec->apply == settings::Apply::Restart;
    if (kind == QLatin1String("project")) return h.project;
    if (kind == QLatin1String("ghidra")) return h.ghidra;
    return true;
  };
  const auto in = [this](const Hit& h) { return filter_section_.isEmpty() || qs(h.where.section->id) == filter_section_; };
  auto* chips = new QWidget(parent);
  chips->setObjectName(QStringLiteral("SettingsFilters"));
  QLayout* flow = flow_layout(chips);
  flow->setContentsMargins(0, 0, 0, 0);
  const auto chip = [this, chips, flow](const QString& id, const QString& words, qsizetype n, bool on, std::string_view glyph) {
    auto* b = new QPushButton(QStringLiteral("%1  %2").arg(words, QLocale().toString(static_cast<qlonglong>(n))), chips);
    b->setObjectName(QStringLiteral("SettingsFilter"));
    b->setProperty("filter", id);
    b->setCheckable(true);
    b->setChecked(on);
    b->setAutoDefault(false);
    b->setCursor(Qt::PointingHandCursor);
    if (!glyph.empty()) b->setIcon(icon(glyph));
    connect(b, &QPushButton::clicked, this, [this, id] { set_filter(id); });
    flow->addWidget(b);
  };
  const std::array<std::pair<QString, QString>, 6> kinds{{{QStringLiteral("all"), tr("All")},
                                                          {QStringLiteral("changed"), tr("Changed")},
                                                          {QStringLiteral("advanced"), tr("Advanced")},
                                                          {QStringLiteral("restart"), tr("Needs restart")},
                                                          {QStringLiteral("project"), tr("Set by project")},
                                                          {QStringLiteral("ghidra"), tr("From Ghidra")}}};
  for (const auto& [id, words] : kinds) {
    const auto n = std::ranges::count_if(hits, [&](const Hit& h) { return in(h) && is(h, id); });
    // The project's and Ghidra's only when there are some: most people have neither.
    if (n == 0 && (id == QLatin1String("project") || id == QLatin1String("ghidra")) && filter_ != id) continue;
    chip(id, words, n, filter_ == id && (id != QLatin1String("all") || filter_section_.isEmpty()), {});
  }
  std::vector<const settings::Section*> sections;
  for (const Hit& h : hits) {
    if (std::ranges::find(sections, h.where.section) == sections.end()) sections.push_back(h.where.section);
  }
  if (sections.size() > 1 || !filter_section_.isEmpty()) {
    auto* rule = new QFrame(chips);
    rule->setObjectName(QStringLiteral("SettingsFilterRule"));
    rule->setFrameShape(QFrame::VLine);
    flow->addWidget(rule);
    for (const settings::Section* section : sections) {
      const auto n = std::ranges::count_if(hits, [&](const Hit& h) { return h.where.section == section && is(h, filter_); });
      chip(QStringLiteral("section:") + qs(section->id), qs(section->title), n, filter_section_ == qs(section->id), section_icon(section->id));
    }
  }
  // The chips with the line that says what was looked in, close under them.
  auto* top = new QVBoxLayout;
  top->setSpacing(space(Space::S));
  top->addWidget(chips);
  v->addLayout(top);
  QString hint = tr("Matches in titles, descriptions, keys and choices");
  also.removeDuplicates();
  if (!also.isEmpty()) hint += tr(", and “%1” for the words you typed").arg(also.join(QStringLiteral("”, “")));
  QLabel* says = text_label(hint, TextRole::Small, parent, true);
  says->setObjectName(QStringLiteral("SettingsResultsHint"));
  says->setProperty("quiet", true);
  top->addWidget(says);

  std::vector<const Hit*> shown;
  for (const Hit& h : hits) {
    if (in(h) && is(h, filter_)) shown.push_back(&h);
  }
  if (shown.empty()) {
    v->addWidget(text_label(tr("None of the %n match(es) is that kind of setting.", nullptr, static_cast<int>(hits.size())), TextRole::Body, parent, true));
    return;
  }
  // By page, each a card: its first few rows, the rest folded under "4 more in Listing".
  constexpr std::size_t kFirst = 4;
  int made = 0;
  for (std::size_t i = 0; i < shown.size() && made < kResultsShown;) {
    const settings::Page* on = shown[i]->where.page;
    std::size_t end = i;
    while (end < shown.size() && shown[end]->where.page == on) ++end;
    const std::size_t n = end - i;
    SettingsCard* card = add_card(v, QStringLiteral("%1 ▸ %2").arg(qs(shown[i]->where.section->title), qs(on->title)));
    card->set_count(static_cast<int>(n));
    const QString id = qs(on->id);
    connect(card->add_link(tr("Open page")), &QPushButton::clicked, this, [this, id] { show_page(id); });
    card->fold_as_more(qs(on->title));
    for (std::size_t k = 0; i + k < end && made < kResultsShown; ++k, ++made) {
      const Spec* spec = shown[i + k]->spec;
      auto* row = new SettingRow(*spec, *host_, nullptr);
      row->highlight(marks);
      card->add(row, n > kFirst + 1 && k >= kFirst);
      rows_.emplace(spec->key, row);
    }
    card->finish();
    i = end;
  }
  if (std::cmp_greater(shown.size(), made)) {
    const auto rest = static_cast<qlonglong>(shown.size()) - made;
    v->addWidget(text_label(tr("%1 more not shown: add a word to narrow the search.").arg(QLocale().toString(rest)), TextRole::Body, parent, true));
  }
  if (filter_ == QLatin1String("all") && filter_section_.isEmpty()) (void)build_commands_found(text, v);
}

int SettingsWindow::build_commands_found(const QString& text, QVBoxLayout* v) {
  if (commands_ == nullptr) return 0;
  QWidget* parent = v->parentWidget();
  // A key typed ("Ctrl+L", "F5", "G") finds what has it; words find titles, ids and categories.
  static const QRegularExpression function_key(QStringLiteral("^F\\d{1,2}$"), QRegularExpression::CaseInsensitiveOption);
  const QString typed = text.trimmed();
  const QKeySequence as_key(typed, QKeySequence::NativeText);
  const bool by_key = !typed.contains(QLatin1Char(' ')) && (typed.contains(QLatin1Char('+')) || typed.size() == 1 || function_key.match(typed).hasMatch()) &&
                      as_key.count() == 1 && as_key[0].key() != Qt::Key_unknown;
  const QStringList words = typed.split(QLatin1Char(' '), Qt::SkipEmptyParts);
  struct Found {
    QAction* action;
    QString id, title;
    int rank;
  };
  std::vector<Found> found;
  for (QAction* a : commands_->actions()) {
    const QString title = a->text().remove(QLatin1Char('&'));
    const QString id = CommandRegistry::id_of(a);
    bool hit = false;
    if (by_key) {
      hit = std::ranges::any_of(a->shortcuts(), [&as_key](const QKeySequence& k) { return k == as_key; });
    }
    if (!hit) {
      QString hay = title + QLatin1Char(' ') + id + QLatin1Char(' ') + CommandRegistry::category_of(a);
      for (const QKeySequence& k : a->shortcuts()) hay += QLatin1Char(' ') + k.toString(QKeySequence::NativeText);
      hit = !words.isEmpty() && std::ranges::all_of(words, [&hay](const QString& w) { return hay.contains(w, Qt::CaseInsensitive); });
    }
    if (hit) found.push_back({a, id, title, title.startsWith(words.value(0), Qt::CaseInsensitive) ? 0 : 1});
  }
  if (found.empty()) return 0;
  std::ranges::sort(found, [](const Found& a, const Found& b) {
    return a.rank != b.rank ? a.rank < b.rank : QString::localeAwareCompare(a.title, b.title) < 0;
  });
  SettingsCard* card = add_card(v, tr("Commands"));
  card->setObjectName(QStringLiteral("SettingsCommandsFound"));
  card->set_count(static_cast<int>(found.size()));
  connect(card->add_link(tr("Open Keymap")), &QPushButton::clicked, this, [this, typed, by_key] {
    show_page(QString::fromUtf8(kKeymapPage.data(), static_cast<qsizetype>(kKeymapPage.size())));
    if (keymap_page_ != nullptr) keymap_page_->set_search(typed, by_key);
  });
  constexpr std::size_t kShown = 6;
  for (std::size_t i = 0; i < found.size() && i < kShown; ++i) {
    const Found& f = found[i];
    auto* row = new QWidget(parent);
    row->setObjectName(QStringLiteral("SettingsCommand"));
    row->setProperty("commandId", f.id);
    auto* h = new QHBoxLayout(row);
    h->setContentsMargins(space(Space::L), space(Space::S), space(Space::L), space(Space::S));
    h->setSpacing(space(Space::M));
    auto* go = new QPushButton(f.title, row);
    go->setObjectName(QStringLiteral("SettingsChangeTitle"));
    go->setFlat(true);
    go->setAutoDefault(false);
    go->setCursor(Qt::PointingHandCursor);
    go->setToolTip(tr("Its keys on the Keymap page"));
    connect(go, &QPushButton::clicked, this, [this, id = f.id] { show_command(id); });
    h->addWidget(go);
    // Shortened before the row is wider than its page, at the front: the end tells two apart.
    auto* id = new GivingLabel(f.id, Qt::ElideLeft, row);
    set_text_role(id, TextRole::Small);
    id->setProperty("quiet", true);
    id->setFont(code_face(id->font()));
    h->addWidget(id);
    h->addStretch(1);
    if (const QList<QKeySequence> keys = f.action->shortcuts(); !keys.isEmpty()) {
      h->addWidget(new KeyCaps(keys.front(), row));
    } else {
      QLabel* none = text_label(tr("No key"), TextRole::Small, row, true);
      none->setWordWrap(false);
      h->addWidget(none);
    }
    card->add_widget(row);
  }
  if (found.size() > kShown) {
    QLabel* more = text_label(tr("%1 more on the Keymap page").arg(found.size() - kShown), TextRole::Small, parent, true);
    more->setContentsMargins(space(Space::L), space(Space::S), space(Space::L), space(Space::S));
    card->add_widget(more);
  }
  card->finish();
  return static_cast<int>(found.size());
}

void SettingsWindow::build_nothing_found(const QString& text, const std::vector<const Spec*>& specs, QVBoxLayout* v) {
  QWidget* parent = v->parentWidget();
  QLabel* title = text_label(tr("No settings match “%1”").arg(text), TextRole::Title, parent);
  title->setObjectName(QStringLiteral("SettingsResultsTitle"));
  v->addWidget(title);
  // The settings whose titles come nearest what was typed: a letter or two out.
  std::vector<std::pair<int, const Spec*>> near;
  const QStringList typed = text.toLower().split(QLatin1Char(' '), Qt::SkipEmptyParts);
  for (const Spec* spec : specs) {
    int best = INT_MAX;
    for (const QString& word : QString::fromStdString(settings::title(*spec)).toLower().split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
      for (const QString& t : typed) {
        if (t.size() < 4 || word.size() < 3) continue;
        const int d = edit_distance(t, word);
        if (d <= (t.size() >= 7 ? 2 : 1)) best = std::min(best, d);
      }
    }
    if (best != INT_MAX) near.emplace_back(best, spec);
  }
  std::ranges::stable_sort(near, {}, &std::pair<int, const Spec*>::first);
  if (!near.empty()) {
    auto* list = new QVBoxLayout;
    list->setSpacing(space(Space::XS));
    v->addLayout(list);
    list->addWidget(text_label(tr("Did you mean"), TextRole::Strong, parent));
    for (std::size_t i = 0; i < near.size() && i < 5; ++i) {
      const Spec* spec = near[i].second;
      const settings::Place at = settings::place(*spec);
      auto* go = new QPushButton(
          QStringLiteral("%1 — %2 ▸ %3").arg(QString::fromStdString(settings::title(*spec)), qs(at.section->title), qs(at.page->title)), parent);
      go->setObjectName(QStringLiteral("SettingsNear"));
      go->setProperty("link", true);
      go->setAutoDefault(false);
      go->setCursor(Qt::PointingHandCursor);
      const QString key = QString::fromStdString(spec->key);
      connect(go, &QPushButton::clicked, this, [this, key] { show_key(key); });
      list->addWidget(go, 0, Qt::AlignLeft);
    }
  }
  v->addWidget(text_label(tr("Search looks in titles, keys, descriptions and choices. Try fewer words, or part of a key."), TextRole::Body, parent, true));
}

QWidget* SettingsWindow::make_sample() {
  auto* sample = new QLabel;
  sample->setObjectName(QStringLiteral("SettingsSample"));
  sample->setTextFormat(Qt::RichText);
  sample->setMargin(space(Space::L));
  sample->setAutoFillBackground(true);
  sample->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);  // a large code font doesn't widen the page
  sample_ = sample;
  update_sample();
  return sample;
}

void SettingsWindow::update_sample() {
  if (sample_ == nullptr) return;
  sample_->setFont(code_font(store_));
  const ThemeManager* tm = ThemeManager::instance();
  const auto c = [tm](const char* token, const QString& text) {
    return tm == nullptr ? text.toHtmlEscaped() : QStringLiteral("<span style=\"color:%1\">%2</span>").arg(tm->color(token).name(), text.toHtmlEscaped());
  };
  QStringList lines;
  lines << c("code.address", "004010a4") + "  " + c("code.bytes", "48 8b 07") + "  " + c("code.mnemonic", "MOV ") + "  " +
               c("code.register", "RAX") + "," + c("code.register", "qword ptr [RDI]") + "  " + c("code.comment", "; next");
  lines << c("code.keyword", "if") + " (" + c("code.variable", "p") + "->" + c("code.variable", "len") + " != " + c("code.constant", "0x10") +
               " &amp;&amp; " + c("code.function", "check") + "(" + c("code.string", "\"0Ol1Il5S\"") + ")) {";
  sample_->setText(QStringLiteral("<pre style=\"margin:0\">%1</pre>").arg(lines.join(QLatin1Char('\n'))));
  if (tm != nullptr) {
    QPalette p = sample_->palette();
    p.setColor(QPalette::Window, tm->color("code.background"));
    p.setColor(QPalette::WindowText, tm->color("code.text"));
    sample_->setPalette(p);
  }
}

void SettingsWindow::refresh_rows(const std::vector<std::string>& keys) {
  if (keys.empty()) {
    for (const auto& [key, row] : rows_) row->refresh();
  } else {
    for (const std::string& key : keys) {
      if (const auto it = rows_.find(key); it != rows_.end()) it->second->refresh();
    }
  }
  for (const auto& family : families_) {
    if (family != nullptr) family->refresh(keys);
  }
  if (fields_ != nullptr) fields_->refresh();
  update_sample();
  update_resets();
  update_restart();
  update_changes_count();
  if (project_count() != project_sets_) rebuild_scopes();
  queue_changes_rebuild();
}

void SettingsWindow::queue_changes_rebuild() {
  // Your changes is a view of the layers: built again, once, where it was scrolled to.
  if (page_ != QLatin1String(kChangesPage) || !search_text().isEmpty() || rebuild_queued_) return;
  rebuild_queued_ = true;
  QTimer::singleShot(0, this, [this] {
    rebuild_queued_ = false;
    if (page_ != QLatin1String(kChangesPage) || !search_text().isEmpty()) return;
    const int at = scroll_->verticalScrollBar()->value();
    show_content();
    QTimer::singleShot(0, this, [this, at] { scroll_->verticalScrollBar()->setValue(at); });
  });
}

int SettingsWindow::project_count() const {
  return first_place(session_) == 2 ? static_cast<int>(settings::changes(store_, Scope::Project, session_.context()).size()) : 0;
}

// --- A row's menu -------------------------------------------------------------------------------

void SettingsWindow::row_menu(const Spec& spec, QWidget* anchor) {
  const auto resolved = store_.resolve(spec.key, context());
  if (!resolved) return;
  const QString key = QString::fromStdString(spec.key);
  const Value value = resolved->value;
  ItemMenu menu(this);
  menu.addAction(tr("Copy Key"), this, [key] { QGuiApplication::clipboard()->setText(key); });
  menu.addAction(tr("Copy as TOML"), this, [key, &spec, value] {
    QGuiApplication::clipboard()->setText(key + QStringLiteral(" = ") + QString::fromStdString(settings::toml_text(spec, value)));
  });
  menu.addAction(tr("Copy as Command"), this, [key, &spec, value] {
    QGuiApplication::clipboard()->setText(QStringLiteral("geryon-cli config set %1 %2").arg(key, command_value(spec, value)));
  });
  menu.addAction(tr("Copy Link"), this, [&spec] { QGuiApplication::clipboard()->setText(setting_link(spec.key)); });
  menu.addSeparator();
  menu.addAction(tr("Where It Comes From…"), this, [this, &spec, anchor] { where_from(spec, anchor); });
  // In its view's options, at hand on the view's tab row.
  if (const ViewOptions* view = view_options_of(spec)) {
    const std::string list_key(view->list_key);
    settings::StringList shown;
    if (const auto r = store_.resolve(list_key)) {
      if (const auto* list = std::get_if<settings::StringList>(&r->value)) shown = *list;
    }
    const bool in = std::ranges::find(shown, spec.key) != shown.end();
    QAction* there = menu.addAction(tr("Show in %1 Options").arg(QCoreApplication::translate("ViewOptions", view->name)), this, [this, list_key, shown, in, key = spec.key]() mutable {
      if (in) {
        std::erase(shown, key);
      } else {
        shown.push_back(key);
      }
      if (store_.set(list_key, shown, Scope::User)) (void)save(Scope::User);
    });
    there->setObjectName(QStringLiteral("SettingShowInView"));
    there->setCheckable(true);
    there->setChecked(in);
  }
  if (edit_scope() == Scope::User && first_place(session_) == 2 && spec.scopes.contains(Scope::Project)) {
    menu.addAction(tr("Set for This Project"), this, [this, key] {
      edit_at(Scope::Project);
      show_key(key);
    });
  }
  const Scope here = edit_scope();
  if (resolved->origin.scope == here || std::ranges::find(resolved->overridden, here, &settings::Origin::scope) != resolved->overridden.end()) {
    menu.addAction(tr("Reset"), this, [this, &spec] { host_->reset_all({spec.key}, {}); });
  }
  menu.exec(anchor->mapToGlobal(QPoint(0, anchor->height())));
}

void SettingsWindow::show_origin(const QString& key) {
  SettingRow* r = row(key);
  if (r == nullptr) return;
  auto* more = r->findChild<QToolButton*>(QStringLiteral("SettingMore"));
  where_from(r->spec(), more != nullptr ? static_cast<QWidget*>(more) : r);
}

void SettingsWindow::where_from(const Spec& spec, QWidget* anchor) {
  const auto resolved = store_.resolve(spec.key, context());
  if (!resolved || anchor == nullptr) return;
  const auto id_of = [ctx = context()](Scope s) { return settings::context_id(s, ctx); };
  // What a layer sets, where the store keeps it in a file of its own; else only that it does.
  const auto value_at = [this, &spec, &id_of](Scope s) -> QString {
    const auto layer = store_.writable_layer(s, id_of(s));
    if (!layer) return {};
    const auto it = layer->values.find(spec.key);
    return it == layer->values.end() ? QString() : in_words(spec, it->second);
  };
  const auto scope_text = [](Scope s) {
    switch (s) {
      case Scope::System: return tr("The system");
      case Scope::User: return tr("You");
      case Scope::Project: return tr("The project");
      case Scope::Program: return tr("The program");
      case Scope::Function: return tr("The function");
      default: return tr("The default");
    }
  };
  // The window's, not the anchor's: a badge is made again whenever its row refreshes.
  auto* pop = new Popover(this);
  pop->setObjectName(QStringLiteral("SettingOrigin"));
  pop->setAttribute(Qt::WA_DeleteOnClose);
  auto* inside = new QWidget(pop);
  inside->setMinimumWidth(300);
  auto* b = new QVBoxLayout(inside);
  b->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
  b->setSpacing(space(Space::S));
  pop->body()->addWidget(inside);
  b->addWidget(text_label(QString::fromStdString(settings::title(spec)), TextRole::Strong, pop));
  // A layer this window can write and save: you, the project, and the place being edited.
  const auto savable = [this, locked = resolved->locked](Scope s) {
    return !locked && (s == Scope::User || s == edit_scope() || (s == Scope::Project && first_place(session_) == 2));
  };
  const auto save_at = [this](Scope s) { return s == edit_scope() ? save(s) : s == Scope::Project ? session_.save_project_settings() : settings::save_scope(store_, Scope::User, dirs_.user); };
  const std::string key = spec.key;
  // A layer's line, and what can be done to it: Remove what it sets, or Set Here what's in effect.
  const auto add = [&](const QString& who, const QString& what, const QString& where, bool wins, std::optional<Scope> remove, std::optional<Scope> set_here) {
    auto* line_row = new QHBoxLayout;
    line_row->setSpacing(space(Space::M));
    QString line = what.isEmpty() ? who : QStringLiteral("%1: %2").arg(who, what);
    if (!where.isEmpty()) line += QStringLiteral("  (%1)").arg(where);
    QLabel* l = text_label(line, TextRole::Body, pop, !wins);
    l->setTextInteractionFlags(Qt::TextSelectableByMouse);
    line_row->addWidget(l, 1);
    const auto link = [&](const QString& words, const QString& name, std::function<void()> run) {
      auto* go = new QPushButton(words, pop);
      go->setObjectName(name);
      go->setProperty("link", true);
      go->setAutoDefault(false);
      go->setCursor(Qt::PointingHandCursor);
      connect(go, &QPushButton::clicked, pop, [pop, run = std::move(run)] {
        run();
        pop->close();
      });
      line_row->addWidget(go, 0, Qt::AlignRight);
    };
    if (remove && savable(*remove)) {
      // The row's told even when the value stays: only where it comes from changed.
      link(tr("Remove"), QStringLiteral("LayerRemove"), [this, key, s = *remove, id = id_of(*remove), save_at] {
        if (store_.reset(key, s, id)) (void)save_at(s);
        refresh_rows({key});
      });
    }
    if (set_here && savable(*set_here)) {
      link(tr("Set Here"), QStringLiteral("LayerSetHere"), [this, key, s = *set_here, id = id_of(*set_here), value = resolved->value, save_at] {
        if (store_.set(key, value, s, id)) (void)save_at(s);
        refresh_rows({key});
      });
    }
    b->addLayout(line_row);
  };
  const QString effective = in_words(spec, resolved->value);
  const auto writes = [](Scope s) { return s == Scope::User || s == Scope::Project || s == Scope::Program || s == Scope::Function; };
  std::set<Scope> setting{resolved->origin.scope};
  for (const settings::Origin& o : resolved->overridden) setting.insert(o.scope);
  if (resolved->origin.scope == Scope::Default) {
    add(resolved->origin.source.empty() ? tr("The default") : tr("Ghidra's preferences"), effective, QString::fromStdString(resolved->origin.source), true, {}, {});
  } else {
    const Scope top = resolved->origin.scope;
    add(scope_text(top), effective, QString::fromStdString(resolved->origin.source), true, writes(top) ? std::optional(top) : std::nullopt, {});
    for (const settings::Origin& o : resolved->overridden) {
      const QString what = value_at(o.scope);
      add(scope_text(o.scope), what.isEmpty() ? tr("sets it too") : what, QString::fromStdString(o.source), false,
          writes(o.scope) ? std::optional(o.scope) : std::nullopt, {});
    }
  }
  // You and the project, where they don't set it: Set Here takes what's in effect.
  for (const Scope s : {Scope::Project, Scope::User}) {
    if (setting.contains(s) || !spec.scopes.contains(s) || (s == Scope::Project && first_place(session_) != 2)) continue;
    add(scope_text(s), tr("not set"), {}, false, {}, s);
  }
  if (resolved->origin.scope != Scope::Default) {
    add(tr("The default"), in_words(spec, spec.default_value), {}, false, {}, {});
  }
  if (resolved->locked) b->addWidget(text_label(tr("Locked by the system's configuration."), TextRole::Small, pop, true));
  QLabel* key_line = text_label(QString::fromStdString(spec.key), TextRole::Small, pop, true);
  key_line->setTextInteractionFlags(Qt::TextSelectableByMouse);
  b->addWidget(key_line);
  pop->open_at(anchor, Qt::AlignRight);
}

// --- Keys, state --------------------------------------------------------------------------------

void SettingsWindow::keyPressEvent(QKeyEvent* event) {
  if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) return;
  if (event->key() == Qt::Key_Escape && !search_->text().isEmpty()) {
    search_->clear();
    return;
  }
  QDialog::keyPressEvent(event);
}

void SettingsWindow::done(int result) {
  write_state();
  QDialog::done(result);
}

void SettingsWindow::read_state() {
  QFile f(QString::fromStdString(state_file().string()));
  QSize size(1080, 720);
  if (f.open(QIODevice::ReadOnly)) {
    const QJsonObject state = QJsonDocument::fromJson(f.readAll()).object();
    page_ = state[QStringLiteral("page")].toString();
    expert_open_ = state[QStringLiteral("expert")].toBool();
    const QJsonArray kept = state[QStringLiteral("size")].toArray();
    if (kept.size() == 2 && kept[0].toInt() > 0 && kept[1].toInt() > 0) size = QSize(kept[0].toInt(), kept[1].toInt());
  }
  // The size kept is the card's; the window has the room round it too.
  const QWidget* over = parentWidget() != nullptr ? parentWidget()->window() : nullptr;
  if (const QScreen* screen = over != nullptr && over->screen() != nullptr ? over->screen() : QGuiApplication::primaryScreen()) {
    size = size.boundedTo(screen->availableGeometry().size().shrunkBy(contentsMargins()));
  }
  resize(size.grownBy(contentsMargins()));
}

QRect SettingsWindow::card_rect() const { return rect().marginsRemoved(contentsMargins()); }

void SettingsWindow::paintEvent(QPaintEvent* event) {
  QPainter p(this);
  if (isMaximized() || isFullScreen()) {
    const ThemeManager* tm = ThemeManager::instance();
    p.fillRect(rect(), tm != nullptr ? tm->color("ui.window") : palette().color(QPalette::Window));
    return;
  }
  paint_card(p, *this, card_rect(), "ui.window", shadow_, shadow_color_);
  QDialog::paintEvent(event);
}

void SettingsWindow::resizeEvent(QResizeEvent* event) {
  QDialog::resizeEvent(event);
  if (edge_ != nullptr) edge_->fit(card_rect());
}

void SettingsWindow::changeEvent(QEvent* event) {
  QDialog::changeEvent(event);
  if (event->type() == QEvent::FontChange && scroll_ != nullptr && !refit_queued_) {
    // Another text size: the sidebar and the page are measured again, once.
    refit_queued_ = true;
    QTimer::singleShot(0, this, [this] {
      refit_queued_ = false;
      build_sidebar();
      show_content();
    });
  }
  if (event->type() != QEvent::WindowStateChange) return;
  // Maximized, the card is the screen: no room round it, no rounding, no edge to resize by.
  const bool full = isMaximized() || isFullScreen();
  setContentsMargins(full ? QMargins() : kCardShadowRoom);
  set_card_room(this, contentsMargins());
  if (edge_ != nullptr) {
    edge_->setVisible(!full);
    edge_->fit(card_rect());
  }
  update();
}

void SettingsWindow::write_state() const {
  QJsonObject state;
  state[QStringLiteral("page")] = page_;
  state[QStringLiteral("expert")] = expert_open_;
  // The card's size, without the room round it for its shadow.
  const QSize inside = size().shrunkBy(contentsMargins());
  state[QStringLiteral("size")] = QJsonArray{inside.width(), inside.height()};
  std::error_code ec;
  std::filesystem::create_directories(state_file().parent_path(), ec);
  QSaveFile f(QString::fromStdString(state_file().string()));
  if (f.open(QIODevice::WriteOnly)) {
    f.write(QJsonDocument(state).toJson());
    (void)f.commit();
  }
}

void SettingsWindow::read_choices() { host_->choices_ = settings_window::read_choices(qobject_cast<const MainWindow*>(parent())); }

settings_window::ChoicesByKey settings_window::read_choices(const MainWindow* window) {
  ChoicesByKey choices;
  if (const ThemeManager* themes = ThemeManager::instance()) {
    std::vector<std::string> names;
    for (const Theme* theme : themes->themes()) names.push_back(theme->id());
    choices[std::string(keys::theme_dark.name)] = {names};
    choices[std::string(keys::theme_light.name)] = {names};
    names.insert(names.begin(), "system");
    choices[std::string(keys::theme.name)] = {std::move(names)};
  }
  if (window != nullptr) {
    std::vector<std::string> keymaps;
    for (const Keymap* keymap : window->keymaps().presets()) keymaps.push_back(keymap->id());
    choices[std::string(keys::keymap.name)] = {std::move(keymaps)};
    std::vector<std::string> layouts;
    for (const LayoutManager::Entry& layout : window->layouts().layouts()) layouts.push_back(layout.id.toStdString());
    choices[std::string(keys::layout_preset.name)] = {std::move(layouts)};
  }
  // What some lists' items can be.
  std::vector<std::string> charsets = program::charset_names();
  std::erase(charsets, "US-ASCII");  // the strings' search has a switch for it
  choices[std::string(keys::strings_charsets.name)] = {std::move(charsets)};
  std::set<std::string> fields;
  for (int m = 0; m < listing::Formats::Count; ++m) {
    const std::vector<std::string> has = listing::available_fields(static_cast<listing::Formats::Model>(m));
    fields.insert(has.begin(), has.end());
  }
  choices[std::string(keys::graph_function_fields.name)] = {{fields.begin(), fields.end()}};
  std::vector<std::string> analyzers;
  const QStringList named = known_analyzers();
  for (const QString& name : named) analyzers.push_back(name.toStdString());
  for (const std::string_view key : {analysis::keys::default_off.name, analysis::keys::fid_populate_off.name, analysis::keys::fid_populate_on.name}) {
    choices[std::string(key)] = {analyzers};
  }
  return choices;
}

// --- Profiles -----------------------------------------------------------------------------------

void SettingsWindow::export_profile() {
  const QString file = QFileDialog::getSaveFileName(this, tr("Export Settings"), QStringLiteral("geryon-settings.toml"), tr("TOML (*.toml)"));
  if (file.isEmpty()) return;
  QFile f(file);
  const QString name = QFileInfo(file).fileName();
  // Your settings, then your keys as keybindings.toml has them: a [bindings] table.
  std::string text = settings::export_profile(store_, Scope::User);
  if (keymaps_ != nullptr && !keymaps_->user_bindings().empty()) text += "\n" + render_bindings(keymaps_->user_bindings());
  if (!f.open(QIODevice::WriteOnly) || f.write(QByteArray::fromStdString(text)) < 0) {
    const QString raw = QStringLiteral("%1: %2").arg(file, f.errorString());
    Note note;
    note.action = tr("Choose another file");
    note.act = [window = QPointer<SettingsWindow>(this)] {
      if (window != nullptr) window->export_profile();
    };
    ui::notify_failure(this, tr("Couldn't export the settings to %1").arg(name), write_cause(raw, file), raw, std::move(note));
    return;
  }
  ui::notify(this, tr("Exported the settings to %1").arg(name), Tone::Success);
}

void SettingsWindow::import_profile() {
  const QString file = QFileDialog::getOpenFileName(this, tr("Import Settings"), QString(), tr("Settings (*.toml);;Ghidra key bindings (*.kbxml)"));
  if (file.isEmpty()) return;
  if (file.endsWith(QLatin1String(".kbxml"), Qt::CaseInsensitive)) {
    QFile ghidra(file);
    if (ghidra.open(QIODevice::ReadOnly)) {
      import_ghidra_text(ghidra.readAll(), file);
      return;
    }
  }
  QFile f(file);
  if (!f.open(QIODevice::ReadOnly)) {
    const QString raw = QStringLiteral("%1: %2").arg(file, f.errorString());
    Note note;
    note.action = tr("Choose another file");
    note.act = [window = QPointer<SettingsWindow>(this)] {
      if (window != nullptr) window->import_profile();
    };
    ui::notify_failure(this, tr("Couldn't import the settings from %1").arg(QFileInfo(file).fileName()),
                       f.error() == QFileDevice::PermissionsError ? tr("You don't have permission to read it.") : plain_cause(raw), raw, std::move(note));
    return;
  }
  import_text(QString::fromUtf8(f.readAll()), file);
}

void SettingsWindow::import_text(const QString& text, const QString& file) {
  const QString name = QFileInfo(file).fileName();
  // Keys come as keybindings.toml has them, a [bindings] table, read apart from the settings.
  Bindings incoming;
  if (keymaps_ != nullptr) {
    if (auto read = parse_bindings(text.toStdString(), file.toStdString())) incoming = std::move(*read);
  }
  settings::ParsedLayer parsed = settings::parse_layer(without_bindings(text).toStdString(), file.toStdString(), Scope::User, store_.registry(), false);
  if (parsed.layer.values.empty() && incoming.empty()) {
    // Nothing in it to bring in: not a settings file, or none Geryon knows.
    const bool unread = parsed.diagnostics.size() == 1 && parsed.diagnostics.front().key.empty();
    QStringList lines;
    for (const auto& d : parsed.diagnostics) lines << QString::fromStdString(d.key.empty() ? d.message : d.key + ": " + d.message);
    Note note;
    note.action = tr("Choose another file");
    note.act = [window = QPointer<SettingsWindow>(this)] {
      if (window != nullptr) window->import_profile();
    };
    ui::notify_failure(this, tr("Couldn't import the settings from %1").arg(name),
                       unread ? tr("It isn't a settings file, or it has a mistake in it.") : tr("It has no settings Geryon knows."), lines.join(QLatin1Char('\n')),
                       std::move(note));
    return;
  }

  preview_import(file, std::move(parsed), std::move(incoming), {}, false);
}

QStringList SettingsWindow::starting_points() {
  QStringList ids;
  for (const StartingPoint& s : kStartingPoints) ids << QString::fromLatin1(s.id);
  return ids;
}

void SettingsWindow::start_from(const QString& id) {
  const StartingPoint* point = starting_point(id);
  if (point == nullptr) return;
  QFile f(QStringLiteral(":/geryon/starting-points/%1.toml").arg(id));
  if (!f.open(QIODevice::ReadOnly)) return;
  const QString file = QStringLiteral("%1.toml").arg(id);
  settings::ParsedLayer parsed = settings::parse_layer(f.readAll().toStdString(), file.toStdString(), Scope::User, store_.registry(), false);
  preview_import(file, std::move(parsed), {}, {}, false, tr(point->title));
}

void SettingsWindow::import_ghidra() {
  const QString file = QFileDialog::getOpenFileName(this, tr("Import Ghidra's Key Bindings"), QString(), tr("Ghidra key bindings (*.kbxml)"));
  if (file.isEmpty()) return;
  QFile f(file);
  if (!f.open(QIODevice::ReadOnly)) {
    const QString raw = QStringLiteral("%1: %2").arg(file, f.errorString());
    ui::notify_failure(this, tr("Couldn't import the key bindings from %1").arg(QFileInfo(file).fileName()),
                       f.error() == QFileDevice::PermissionsError ? tr("You don't have permission to read it.") : plain_cause(raw), raw);
    return;
  }
  import_ghidra_text(f.readAll(), file);
}

void SettingsWindow::import_ghidra_text(const QByteArray& xml, const QString& file) {
  const QString name = QFileInfo(file).fileName();
  if (commands_ == nullptr || keymaps_ == nullptr) return;
  auto read = read_ghidra_keys(xml);
  if (!read) {
    Note note;
    note.action = tr("Choose another file");
    note.act = [window = QPointer<SettingsWindow>(this)] {
      if (window != nullptr) window->import_ghidra();
    };
    ui::notify_failure(this, tr("Couldn't import the key bindings from %1").arg(name), tr("It isn't a Ghidra key bindings file, or it has a mistake in it."),
                       QString::fromStdString(read.error().message), std::move(note));
    return;
  }
  // Each change on the command's keys as they are: Ghidra's key for the action out, the file's in.
  QStringList outside;
  std::map<QString, QStringList> keys_of;
  std::vector<QString> order;
  for (const GhidraKeyChange& change : read->changes) {
    QAction* action = change.command.isEmpty() ? nullptr : commands_->action(change.command);
    if (action == nullptr) {
      outside << tr("%1: Geryon has no command for it").arg(change.action);
      continue;
    }
    auto it = keys_of.find(change.command);
    if (it == keys_of.end()) {
      QStringList now;
      for (const QKeySequence& k : action->shortcuts()) now << k.toString(QKeySequence::PortableText);
      it = keys_of.emplace(change.command, now).first;
      order.push_back(change.command);
    }
    for (const QString& k : change.was) it->second.removeAll(k);
    for (const QString& k : change.keys) {
      if (!it->second.contains(k)) it->second << k;
    }
  }
  for (const QString& action : read->unknown) outside << tr("%1: not a key or an action Geryon knows").arg(action);
  Bindings incoming;
  for (const QString& id : order) {
    auto& keys = incoming[id.toStdString()];
    for (const QString& k : keys_of[id]) keys.push_back(k.toStdString());
  }
  if (incoming.empty()) {
    if (outside.isEmpty()) notify(this, tr("%1 has Ghidra's own keys: nothing to bring in").arg(name));
    else notify_refusal(this, tr("Nothing in %1 can come in: %2").arg(name, outside.join(QStringLiteral("; "))));
    return;
  }
  preview_import(file, settings::ParsedLayer{}, std::move(incoming), outside, true);
}

void SettingsWindow::preview_import(const QString& file, settings::ParsedLayer parsed, Bindings incoming, const QStringList& outside, bool keys_only,
                                    const QString& start_title) {
  const QString name = start_title.isEmpty() ? QFileInfo(file).fileName() : start_title;
  const bool starting = !start_title.isEmpty();
  // What each would do: change, conflict with yours, change nothing, or be skipped.
  enum class Comes : std::uint8_t { Change, Conflict, Same, Locked };
  struct Coming {
    const Spec* spec = nullptr;  ///< a setting, or
    QString command;             ///< a command's keys
    Value value;
    Value now;
    QStringList keys;      ///< the command's, coming (portable text)
    QStringList keys_now;  ///< and as they are
    Comes kind = Comes::Change;
    QCheckBox* tick = nullptr;
  };
  std::vector<Coming> coming;
  const auto mine = store_.writable_layer(Scope::User);
  for (const auto& [key, value] : parsed.layer.values) {
    const Spec* spec = store_.registry().find(key);
    const auto now = store_.resolve(key);
    // A dialog's last choice (another machine's folder) isn't a preference to bring; export leaves it out too.
    if (spec == nullptr || !now || spec->remembered) continue;
    Comes kind = Comes::Change;
    if (now->locked || !spec->scopes.contains(Scope::User)) {
      kind = Comes::Locked;
    } else if (now->value == value) {
      kind = Comes::Same;
    } else if (mine && mine->values.contains(key)) {
      kind = Comes::Conflict;
    }
    Coming c;
    c.spec = spec;
    c.value = value;
    c.now = now->value;
    c.kind = kind;
    coming.push_back(std::move(c));
  }
  std::ranges::sort(coming, [](const Coming& a, const Coming& b) {
    const settings::Place pa = settings::place(*a.spec);
    const settings::Place pb = settings::place(*b.spec);
    return std::tie(pa.page_index, pa.group_index, pa.row, a.spec->key) < std::tie(pb.page_index, pb.group_index, pb.row, b.spec->key);
  });
  // The commands' keys after the settings, by title: yours kept unless ticked.
  const settings::Page* keymap_page = settings::find_page(kKeymapPage);
  const settings::Section* keys_section = keymap_page != nullptr ? &settings::section_of(*keymap_page) : nullptr;
  const auto section_of = [keys_section](const Coming& c) { return c.spec != nullptr ? settings::place(*c.spec).section : keys_section; };
  const auto title_of = [this](const Coming& c) {
    if (c.spec != nullptr) return QString::fromStdString(settings::title(*c.spec));
    QAction* a = commands_ != nullptr ? commands_->action(c.command) : nullptr;
    return a != nullptr ? a->text().remove(QLatin1Char('&')) : c.command;
  };
  QStringList unknown_commands;
  {
    std::vector<Coming> keyed;
    for (const auto& [raw, keys] : incoming) {
      const std::string_view current = current_command_id(raw);
      const QString id = QString::fromUtf8(current.data(), static_cast<qsizetype>(current.size()));
      QAction* action = commands_ != nullptr ? commands_->action(id) : nullptr;
      if (action == nullptr) {
        unknown_commands << QString::fromStdString(raw);
        continue;
      }
      Coming c;
      c.command = id;
      for (const std::string& k : keys) c.keys << QString::fromStdString(k);
      for (const QKeySequence& k : action->shortcuts()) c.keys_now << k.toString(QKeySequence::PortableText);
      const auto sequences = [](const QStringList& list) {
        std::set<QString> out;
        for (const QString& k : list) out.insert(QKeySequence(k, QKeySequence::PortableText).toString(QKeySequence::PortableText));
        return out;
      };
      const bool yours = std::ranges::any_of(keymaps_->user_bindings(), [&id](const auto& e) { return current_command_id(e.first) == id.toStdString(); });
      c.kind = sequences(c.keys) == sequences(c.keys_now) ? Comes::Same : yours ? Comes::Conflict : Comes::Change;
      keyed.push_back(std::move(c));
    }
    std::ranges::sort(keyed, [&title_of](const Coming& a, const Coming& b) { return QString::localeAwareCompare(title_of(a), title_of(b)) < 0; });
    for (Coming& c : keyed) coming.push_back(std::move(c));
  }
  const auto keys_text = [](const QStringList& keys) {
    QStringList shown;
    for (const QString& k : keys) shown << QKeySequence(k, QKeySequence::PortableText).toString(QKeySequence::NativeText);
    return shown.isEmpty() ? tr("none") : shown.join(tr(" or "));
  };

  auto* content = new QWidget;
  content->setObjectName(QStringLiteral("ImportPreview"));
  auto* v = new QVBoxLayout(content);
  v->setContentsMargins(0, 0, 0, 0);
  v->setSpacing(space(Space::M));
  // A tick per section, for what in it can come in. AI's start unticked: they can send your
  // work elsewhere.
  auto* chips = new QWidget(content);
  chips->setObjectName(QStringLiteral("ImportSections"));
  flow_layout(chips);
  v->addWidget(chips);
  auto* area = new QScrollArea(content);
  area->setObjectName(QStringLiteral("ImportRows"));
  area->setWidgetResizable(true);
  area->setFrameShape(QFrame::NoFrame);
  auto* list = new QWidget;
  list->setObjectName(QStringLiteral("ImportRowsList"));
  auto* rows = new QVBoxLayout(list);
  rows->setContentsMargins(0, 0, 0, 0);
  rows->setSpacing(space(Space::XS));
  area->setWidget(list);
  v->addWidget(area, 1);

  const ThemeManager* themes = ThemeManager::instance();
  const QString faint = themes != nullptr ? themes->color("ui.secondary_text").name() : QStringLiteral("gray");
  const QString bright = themes != nullptr ? themes->color("ui.accent").name() : QString();
  QStringList families;
  for (const QString& f : code_font(store_).families()) families << QStringLiteral("'%1'").arg(f);
  const auto brief = [](const Spec& spec, const Value& value) {
    QString w = in_words(spec, value);
    if (w.isEmpty()) w = tr("none");
    return w.size() > 28 ? w.left(27) + QStringLiteral("…") : w;
  };
  const auto row_of = [&](Coming& c, QWidget* into) {
    auto* row = new QWidget(into);
    row->setObjectName(QStringLiteral("ImportRow"));
    if (c.spec != nullptr) row->setProperty("settingKey", QString::fromStdString(c.spec->key));
    if (c.spec == nullptr) row->setProperty("commandId", c.command);
    auto* h = new QHBoxLayout(row);
    h->setContentsMargins(0, space(Space::XS), 0, space(Space::XS));
    h->setSpacing(space(Space::M));
    if (c.kind == Comes::Change || c.kind == Comes::Conflict) {
      c.tick = new QCheckBox(row);
      c.tick->setObjectName(QStringLiteral("ImportTick"));
      c.tick->setChecked(c.kind == Comes::Change || (starting && c.kind == Comes::Conflict));
      h->addWidget(c.tick, 0, Qt::AlignTop);
    } else {
      auto* mark = new QLabel(row);
      const int px = icon_px(IconSize::Row);
      set_label_icon(mark, c.kind == Comes::Locked ? "lock" : "equal", px);
      mark->setFixedWidth(px + space(Space::S));
      h->addWidget(mark, 0, Qt::AlignTop);
    }
    auto* words = new QVBoxLayout;
    words->setSpacing(0);
    words->addWidget(text_label(title_of(c), TextRole::Body, row));
    QString note;
    if (c.spec != nullptr) {
      const settings::Place at = settings::place(*c.spec);
      note = at.page != nullptr ? qs(at.page->title) : QString();
      if (!at.group.empty()) note += QStringLiteral(" ▸ ") + QString::fromStdString(at.group);
    } else {
      QAction* a = commands_ != nullptr ? commands_->action(c.command) : nullptr;
      const QString category = a != nullptr ? CommandRegistry::category_of(a) : QString();
      note = category.isEmpty() ? tr("Keymap") : tr("Keymap ▸ %1").arg(category);
    }
    if (c.kind == Comes::Conflict && starting) {
      note = tr("You set it otherwise: a starting point replaces it unless unticked");
    } else if (c.kind == Comes::Conflict) {
      note = c.spec != nullptr ? tr("You set it otherwise: yours is kept unless ticked") : tr("You gave it keys of your own: yours are kept unless ticked");
    }
    if (c.kind == Comes::Locked) note = tr("Locked by the system's configuration: skipped");
    QLabel* under = text_label(note, TextRole::Small, row, true);
    if (c.kind == Comes::Conflict) under->setObjectName(QStringLiteral("ImportConflict"));
    words->addWidget(under);
    h->addLayout(words, 1);
    const QString was = c.spec != nullptr ? brief(*c.spec, c.now) : keys_text(c.keys_now);
    const QString will = c.spec != nullptr ? brief(*c.spec, c.value) : keys_text(c.keys);
    if (c.kind != Comes::Same) {
      auto* value = new ChangeText(row);
      value->setTextFormat(Qt::RichText);
      value->setText(QStringLiteral("<span style=\"font-family:%1\"><span style=\"color:%2;text-decoration:line-through\">%3</span>"
                                    "&nbsp;→ <span style=\"color:%4\">%5</span></span>")
                         .arg(families.join(QLatin1Char(',')), faint, was.toHtmlEscaped(), bright, will.toHtmlEscaped()));
      value->setToolTip(c.spec != nullptr ? QStringLiteral("%1 → %2").arg(in_words(*c.spec, c.now), in_words(*c.spec, c.value))
                                          : QStringLiteral("%1 → %2").arg(was, will));
      h->addWidget(value, 0, Qt::AlignTop);
    } else {
      h->addWidget(text_label(c.spec != nullptr ? in_words(*c.spec, c.value) : will, TextRole::Small, row, true), 0, Qt::AlignTop);
    }
    return row;
  };
  int same = 0;
  int locked = 0;
  for (Coming& c : coming) {
    if (c.kind == Comes::Same) {
      ++same;
      continue;
    }
    locked += c.kind == Comes::Locked ? 1 : 0;
    rows->addWidget(row_of(c, list));
  }
  // What changes nothing, folded at the foot.
  if (same > 0) {
    auto* fold = new QToolButton(list);
    fold->setObjectName(QStringLiteral("ImportSame"));
    fold->setCheckable(true);
    fold->setAutoRaise(true);
    fold->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    fold->setIcon(icon("chevron-right"));
    fold->setText(same == 1 ? tr("1 more that changes nothing") : tr("%1 more that change nothing").arg(same));
    rows->addWidget(fold, 0, Qt::AlignLeft);
    auto* folded = new QWidget(list);
    auto* inside = new QVBoxLayout(folded);
    inside->setContentsMargins(0, 0, 0, 0);
    inside->setSpacing(space(Space::XS));
    for (Coming& c : coming) {
      if (c.kind == Comes::Same) inside->addWidget(row_of(c, folded));
    }
    folded->hide();
    rows->addWidget(folded);
    connect(fold, &QToolButton::toggled, folded, [fold, folded](bool open) {
      folded->setVisible(open);
      fold->setIcon(icon(open ? "chevron-down" : "chevron-right"));
    });
  }
  // What stays out, each key once: a key Geryon doesn't know is a diagnostic and kept as unknown.
  QStringList lines;
  std::set<std::string> told;
  for (const auto& d : parsed.diagnostics) {
    if (!d.key.empty()) told.insert(d.key);
    lines << QString::fromStdString(d.key.empty() ? d.message : d.key + ": " + d.message);
  }
  for (const auto& [key, raw] : parsed.layer.unknown) {
    if (told.insert(key).second) lines << tr("%1: not a setting Geryon knows").arg(QString::fromStdString(key));
  }
  for (const QString& id : unknown_commands) lines << tr("%1: not a command Geryon has").arg(id);
  lines << outside;
  if (const int unknown = static_cast<int>(lines.size()); unknown > 0) {
    QLabel* odd = text_label(unknown == 1 ? tr("1 more isn't understood and stays out") : tr("%1 more aren't understood and stay out").arg(unknown), TextRole::Small, list, true);
    odd->setObjectName(QStringLiteral("ImportUnknown"));
    odd->setToolTip(lines.join(QLatin1Char('\n')));
    rows->addWidget(odd);
  }
  rows->addStretch(1);
  area->setMinimumHeight(std::min(list->sizeHint().height(), 360));

  QLabel* summary = text_label({}, TextRole::Small, content, true);
  summary->setObjectName(QStringLiteral("ImportSummary"));
  v->addWidget(summary);
  QPointer<QPushButton> apply;
  // The ticks as they stand, kept as they change: the boxes go with the card.
  std::vector<char> chosen(coming.size(), 0);
  const auto update = [&coming, &chosen, summary, &apply, locked] {
    int ticked = 0;
    int conflicts = 0;
    for (std::size_t i = 0; i < coming.size(); ++i) {
      chosen[i] = coming[i].tick != nullptr && coming[i].tick->isChecked() ? 1 : 0;
      ticked += chosen[i];
      conflicts += coming[i].kind == Comes::Conflict ? 1 : 0;
    }
    QStringList parts{ticked == 1 ? tr("1 will change") : tr("%1 will change").arg(ticked)};
    if (conflicts > 0) parts << (tr("%n conflict(s)", nullptr, static_cast<int>(conflicts)));
    if (locked > 0) parts << tr("%1 skipped").arg(locked);
    summary->setText(parts.join(QStringLiteral(" · ")));
    if (apply != nullptr) {
      apply->setText(tr("Apply %1").arg(ticked));
      apply->setEnabled(ticked > 0);
    }
  };
  // The sections' chips: a chip ticks what can come in on its section.
  std::vector<const settings::Section*> sections;
  for (const Coming& c : coming) {
    const settings::Section* s = section_of(c);
    if (c.tick != nullptr && std::ranges::find(sections, s) == sections.end()) sections.push_back(s);
  }
  for (const settings::Section* s : sections) {
    int n = 0;
    for (const Coming& c : coming) n += c.tick != nullptr && section_of(c) == s ? 1 : 0;
    const QString title = s != nullptr ? qs(s->title) : tr("Other");
    auto* chip = new QPushButton(QStringLiteral("%1  %2").arg(title).arg(n), chips);
    chip->setObjectName(QStringLiteral("SettingsFilter"));
    chip->setProperty("section", s != nullptr ? qs(s->id) : QString());
    chip->setCheckable(true);
    chip->setAutoDefault(false);
    const bool ai = s != nullptr && std::string_view(s->id) == "ai";
    if (ai) {
      chip->setToolTip(tr("AI settings can send your work elsewhere: tick to bring them in"));
      for (Coming& c : coming) {
        if (c.tick != nullptr && section_of(c) == s) c.tick->setChecked(false);
      }
    }
    chip->setChecked(std::ranges::any_of(coming, [s, &section_of](const Coming& c) { return c.tick != nullptr && c.tick->isChecked() && section_of(c) == s; }));
    chips->layout()->addWidget(chip);
    connect(chip, &QPushButton::clicked, content, [&coming, s, update, &section_of](bool on) {
      for (Coming& c : coming) {
        if (c.tick != nullptr && section_of(c) == s) c.tick->setChecked(on);
      }
      update();
    });
  }
  for (Coming& c : coming) {
    if (c.tick != nullptr) connect(c.tick, &QCheckBox::toggled, content, [update] { update(); });
  }

  Ask a;
  a.kind = AskKind::Question;
  a.icon = "download";
  a.title = starting ? tr("Start from %1?").arg(name) : keys_only ? tr("Import key bindings from %1?").arg(name) : tr("Import settings from %1?").arg(name);
  a.body = starting  ? tr("What it would change, by section, the settings you set yourself among them. Nothing changes until you apply it, and Undo "
                          "puts it back.")
           : keys_only ? tr("The keys you changed in Ghidra, on the commands that do those actions' jobs. Nothing changes until you apply it, and Undo "
                          "puts it back.")
                       : tr("What it would change, by section. Nothing changes until you apply it, and Undo puts it back.");
  a.content = content;
  a.width = AskWidth::Large;
  a.accept = tr("Apply");
  a.wire = [&apply, update](QPushButton* accept) {
    apply = accept;
    update();
  };
  if (ui::ask(this, a).answer != Answer::Accept) return;
  // What comes in is yours: that's what the window shows from here on.
  edit_at(Scope::User);

  // In, with what you had kept for Undo.
  std::vector<std::pair<std::string, std::optional<Value>>> before;
  QStringList failed;
  for (std::size_t i = 0; i < coming.size(); ++i) {
    if (chosen[i] == 0 || coming[i].spec == nullptr) continue;
    const Coming& c = coming[i];
    std::optional<Value> had;
    if (mine) {
      if (const auto it = mine->values.find(c.spec->key); it != mine->values.end()) had = it->second;
    }
    if (const Result<void> r = store_.set(c.spec->key, c.value, Scope::User); r) {
      before.emplace_back(c.spec->key, had);
    } else {
      failed << QString::fromStdString(c.spec->key + ": " + r.error().message);
    }
  }
  // The keys ticked, on top of yours.
  Bindings keys_before;
  int keyed = 0;
  if (keymaps_ != nullptr) {
    keys_before = keymaps_->user_bindings();
    Bindings next = keys_before;
    for (std::size_t i = 0; i < coming.size(); ++i) {
      if (chosen[i] == 0 || coming[i].spec != nullptr) continue;
      std::erase_if(next, [&id = coming[i].command](const auto& e) { return current_command_id(e.first) == id.toStdString(); });
      std::vector<std::string> keys;
      for (const QString& k : coming[i].keys) keys.push_back(k.toStdString());
      next[coming[i].command.toStdString()] = std::move(keys);
      ++keyed;
    }
    if (keyed > 0) {
      if (const Result<void> written = keymaps_->set_user_bindings(next); !written) {
        failed << QString::fromStdString(written.error().message);
        keyed = 0;
      }
    }
  }
  if (before.empty() && keyed == 0) {
    if (!failed.isEmpty()) ui::notify_error(this, tr("Couldn't import from %1").arg(name), failed.join(QLatin1Char('\n')));
    return;
  }
  if (!before.empty()) {
    if (const Result<void> saved = save(Scope::User); !saved) {
      ui::notify_error(this, tr("Couldn't save the imported settings"), QString::fromStdString(saved.error().message));
      return;
    }
  }
  Note note;
  note.undo = [guard = QPointer<SettingsWindow>(this), before, keys = keyed > 0, keys_before] {
    if (guard == nullptr) return;
    for (const auto& [key, had] : before) (void)(had ? guard->store_.set(key, *had, Scope::User) : guard->store_.reset(key, Scope::User));
    if (!before.empty()) (void)guard->save(Scope::User);
    if (keys && guard->keymaps_ != nullptr) (void)guard->keymaps_->set_user_bindings(keys_before);
  };
  if (!failed.isEmpty()) note.details = failed.join(QLatin1Char('\n'));
  const int n = static_cast<int>(before.size());
  QStringList parts;
  if (n > 0) parts << (tr("%n setting(s)", nullptr, static_cast<int>(n)));
  if (keyed > 0) parts << (tr("the keys of %n command(s)", nullptr, static_cast<int>(keyed)));
  ui::notify(this, tr("Imported %1 from %2").arg(parts.join(tr(" and ")), name), failed.isEmpty() ? Tone::Success : Tone::Warning, std::move(note));
}

// --- Your changes -------------------------------------------------------------------------------

int SettingsWindow::changes_count() const { return bindings_count() + static_cast<int>(settings::changes(store_, Scope::User).size()); }

int SettingsWindow::bindings_count() const { return keymaps_ != nullptr ? static_cast<int>(keymaps_->user_bindings().size()) : 0; }

void SettingsWindow::update_changes_count() {
  if (changes_count_ == nullptr) return;
  const int n = changes_count();
  changes_count_->setText(n > 0 ? QLocale().toString(n) : QString());
  if (home_changes_ != nullptr) home_changes_->setText(tr("Your changes (%1)").arg(QLocale().toString(n)));
}

void SettingsWindow::show_changes(const QString& view) {
  if (!view.isEmpty()) changes_view_ = view;
  if (page_ == QLatin1String(kChangesPage) && search_text().isEmpty()) {
    show_content();
    return;
  }
  show_page(QString::fromLatin1(kChangesPage));
}

void SettingsWindow::build_home(QVBoxLayout* v) {
  QWidget* parent = v->parentWidget();
  auto* head = new QVBoxLayout;
  head->setSpacing(space(Space::XS));
  QLabel* title = text_label(tr("Home"), TextRole::Title, parent);
  title->setObjectName(QStringLiteral("SettingsPageTitle"));
  auto* top = new QHBoxLayout;
  top->addWidget(title);
  top->addStretch(1);
  // The starting points, the first start's page again and what changed last are yours: they show
  // while edits go to you.
  const bool mine = edit_scope() == Scope::User;
  // The first start's page again: the theme, keys, text size and AI.
  if (QAction* again = mine && commands_ != nullptr ? commands_->action(QStringLiteral("app.welcome")) : nullptr) {
    auto* link = new QPushButton(tr("First steps…"), parent);
    link->setObjectName(QStringLiteral("HomeSetUpAgain"));
    link->setProperty("link", true);
    link->setAutoDefault(false);
    link->setCursor(Qt::PointingHandCursor);
    connect(link, &QPushButton::clicked, again, &QAction::trigger);
    top->addWidget(link, 0, Qt::AlignBottom);
  }
  head->addLayout(top);
  QLabel* line = text_label(tr("The settings most people change. Everything else is in a section on the left, or a search away."), TextRole::Body,
                            parent, true);
  line->setObjectName(QStringLiteral("SettingsPageLine"));
  head->addWidget(line);
  v->addLayout(head);
  auto* columns = new settings_window::HomeColumns(parent);
  QVBoxLayout* left = columns->left();
  QVBoxLayout* right = columns->right();
  v->addWidget(columns);

  // The page a section opens on: the one last shown there, else its first.
  const auto section_page = [this](std::string_view section) {
    if (const auto last = last_page_.find(qs(section)); last != last_page_.end() && !last->second.isEmpty()) return last->second;
    for (const settings::Page& p : settings::pages()) {
      if (p.section == section) return qs(p.id);
    }
    return QString();
  };
  const auto card_for = [&](const QString& heading, std::string_view glyph) {
    auto* card = new SettingsCard(heading, parent);
    card->setObjectName(QStringLiteral("HomeCard"));
    card->set_icon(glyph);
    return card;
  };
  const auto go = [this](SettingsCard* card, const QString& words, const QString& page) {
    QPushButton* link = card->add_link(words);
    link->setObjectName(QStringLiteral("HomeMore"));
    connect(link, &QPushButton::clicked, this, [this, page] { show_page(page); });
    return link;
  };
  // A card's rows, the ones that can be set where edits go; how many.
  const auto add_rows = [this](SettingsCard* card, std::initializer_list<std::string_view> keys) {
    int n = 0;
    for (std::string_view key : keys) {
      const Spec* spec = store_.registry().find(key);
      if (spec == nullptr || !shows_here(*spec)) continue;
      auto* row = new SettingRow(*spec, *host_, nullptr);
      card->add(row, false);
      rows_.emplace(spec->key, row);
      ++n;
    }
    card->finish();
    return n;
  };
  // A family at the top of its card, when its settings can be set where edits go.
  const auto add_family = [this](SettingsCard* card, settings_window::FamilyView* family) {
    if (std::ranges::none_of(family->keys(), [this](const std::string& key) {
          const Spec* spec = store_.registry().find(key);
          return spec != nullptr && shows_here(*spec);
        })) {
      delete family;
      return 0;
    }
    families_.emplace_back(family);
    card->insert_top(family);
    return 1;
  };
  const auto place = [](SettingsCard* card, int shown, QVBoxLayout* column) {
    if (shown > 0) {
      column->addWidget(card);
    } else {
      delete card;
    }
  };

  SettingsCard* look = card_for(tr("Look"), "palette");
  go(look, tr("All of Appearance"), section_page("appearance"));
  int n = add_family(look, new settings_window::ThemeStrip(*host_, nullptr));
  n += add_rows(look, {keys::code_font_size.name, keys::ui_font_size.name, keys::density.name});
  place(look, n, left);
  // Away from their own cards, two rows say in full what they are.
  if (SettingRow* size = row(QString::fromLatin1(keys::code_font_size.name.data(), static_cast<qsizetype>(keys::code_font_size.name.size())))) {
    size->set_title(tr("Code font size"));
  }

  SettingsCard* windows = card_for(tr("Windows and navigation"), "sliders-horizontal");
  go(windows, tr("All of General"), section_page("general"));
  place(windows, add_rows(windows, {"windows.open_programs_in", "navigation.start.at", "panels.single_click", "editing.style"}), left);

  if (keymaps_ != nullptr) {
    SettingsCard* keys_card = card_for(tr("Keys"), "keyboard");
    const QString keymap = qs(kKeymapPage);
    go(keys_card, tr("Keys and commands"), keymap);
    auto* presets = new settings_window::PresetCards(*host_, *keymaps_, nullptr);
    connect(presets, &settings_window::PresetCards::edit_keymap, this, [this, keymap] { show_page(keymap); });
    place(keys_card, add_family(keys_card, presets), right);
  }

  SettingsCard* ai = card_for(tr("AI"), "sparkles");
  if (ai_on_) {
    go(ai, tr("Profiles"), qs(kProfilesPage));
    go(ai, tr("All of AI"), section_page("ai"));
  }
  place(ai, add_rows(ai, {"ai.enabled", "ai.chat.profile", "ai.actions.profile", "ai.review.enabled"}), right);
  if (SettingRow* on = row(QStringLiteral("ai.enabled"))) on->set_title(tr("AI features"));

  if (!mine) {
    if (left->isEmpty() && right->isEmpty()) only_yours(v, tr("Only you can set these."));
    columns->settle();
    update_resets();
    return;
  }

  SettingsCard* recent = card_for(tr("Recently changed"), "clock");
  home_changes_ = recent->add_link({});
  home_changes_->setObjectName(QStringLiteral("HomeChanges"));
  connect(home_changes_, &QPushButton::clicked, this, [this] { show_changes(); });
  auto* list = new settings_window::RecentList(
      *host_, changes_history_,
      [](const Spec& spec, const std::optional<Value>& value) { return in_words(spec, value ? *value : spec.default_value); }, 3, code_font(store_),
      nullptr);
  connect(list, &settings_window::RecentList::open, this, [this](const QString& key) { show_key(key); });
  families_.emplace_back(list);
  recent->insert_top(list);
  recent->finish();
  right->addWidget(recent);
  update_changes_count();

  // Starting points: a few settings at once, each opened as an import. At the foot, across both
  // columns: last however they're arranged.
  SettingsCard* starts = card_for(tr("Start from"), "route");
  auto* inside = new QWidget(starts);
  inside->setObjectName(QStringLiteral("HomeStartFrom"));
  auto* sv = new QVBoxLayout(inside);
  sv->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::L));
  sv->setSpacing(space(Space::M));
  sv->addWidget(text_label(tr("A few settings at once, as another tool or a use has them. You see each change before it applies, and Undo puts them "
                              "back."),
                           TextRole::Small, inside, true));
  auto* buttons = new QWidget(inside);
  flow_layout(buttons);
  for (const StartingPoint& s : kStartingPoints) {
    auto* b = new QPushButton(tr(s.title), buttons);
    b->setObjectName(QStringLiteral("HomeStartPoint"));
    b->setProperty("start", QString::fromLatin1(s.id));
    b->setToolTip(tr(s.line));
    b->setAutoDefault(false);
    connect(b, &QPushButton::clicked, this, [this, id = QString::fromLatin1(s.id)] { start_from(id); });
    buttons->layout()->addWidget(b);
  }
  sv->addWidget(buttons);
  starts->insert_top(inside);
  starts->finish();
  v->addWidget(starts);

  columns->settle();
  update_resets();
}

void SettingsWindow::build_changes(QVBoxLayout* v) {
  QWidget* parent = v->parentWidget();
  const bool project = first_place(session_) == 2;
  if (!project) changes_view_ = QStringLiteral("mine");
  const bool both = changes_view_ == QLatin1String("both");

  // What each layer changes, and what would apply without it.
  struct Change {
    const Spec* spec;
    Scope scope;
    std::string context;
    Value value;
    Value beneath;
  };
  std::vector<Change> changes;
  const settings::Context here = session_.context();
  const auto collect = [&](Scope scope) {
    for (settings::Change& c : settings::changes(store_, scope, here)) {
      if (!ai_on_ && ai_owned(*c.spec)) continue;
      changes.push_back({c.spec, scope, settings::context_id(scope, here), std::move(c.value), std::move(c.beneath)});
    }
  };
  if (changes_view_ != QLatin1String("project")) collect(Scope::User);
  if (project && changes_view_ != QLatin1String("mine")) collect(Scope::Project);

  // The head: what's set, the view, export and import.
  const int mine = changes_count();
  const int theirs = project_count();
  auto* words = new QVBoxLayout;
  words->setSpacing(space(Space::XS));
  QLabel* title = text_label(tr("Your changes"), TextRole::Title, parent);
  title->setObjectName(QStringLiteral("SettingsPageTitle"));
  words->addWidget(title);
  const int keyed = bindings_count();
  const int set = mine - keyed;
  QStringList parts;
  if (set > 0) parts << (tr("%n setting(s)", nullptr, static_cast<int>(set)));
  if (keyed > 0) parts << (tr("the keys of %n command(s)", nullptr, static_cast<int>(keyed)));
  QString line = parts.isEmpty() ? tr("You haven't changed any settings or keys.") : tr("You set %1.").arg(parts.join(tr(" and ")));
  if (project) {
    line += QLatin1Char(' ') + (theirs == 0   ? tr("The project %1 sets none.").arg(session_.name())
                                : theirs == 1 ? tr("The project %1 sets 1.").arg(session_.name())
                                              : tr("The project %1 sets %2.").arg(session_.name()).arg(theirs));
  }
  QLabel* says = text_label(line, TextRole::Body, parent);
  says->setObjectName(QStringLiteral("SettingsPageLine"));
  words->addWidget(says);
  v->addLayout(words);
  // What can be done with them, on a line of its own, or two where it's narrow.
  auto* tools = new QWidget(parent);
  tools->setObjectName(QStringLiteral("SettingsChangesTools"));
  QLayout* head = flow_layout(tools);
  if (project) {
    const QStringList views{QStringLiteral("mine"), QStringLiteral("project"), QStringLiteral("both")};
    QWidget* which = choice_control({tr("Mine %1").arg(mine), tr("Project %1").arg(theirs), tr("Both")},
                                    static_cast<int>(std::max<qsizetype>(views.indexOf(changes_view_), 0)), parent, [this, views](int i) {
                                      changes_view_ = views.value(i, QStringLiteral("mine"));
                                      QTimer::singleShot(0, this, [this] { show_content(); });
                                    });
    which->setObjectName(QStringLiteral("SettingsChangesView"));
    head->addWidget(which);
  }
  auto* exporting = new QPushButton(icon("upload"), tr("Export as a Profile…"), parent);
  exporting->setObjectName(QStringLiteral("SettingsChangesExport"));
  exporting->setAutoDefault(false);
  exporting->setEnabled(mine > 0);
  connect(exporting, &QPushButton::clicked, this, &SettingsWindow::export_profile);
  head->addWidget(exporting);
  auto* importing = new QPushButton(icon("download"), tr("Import…"), parent);
  importing->setObjectName(QStringLiteral("SettingsChangesImport"));
  importing->setAutoDefault(false);
  connect(importing, &QPushButton::clicked, this, &SettingsWindow::import_profile);
  head->addWidget(importing);
  // Your changes as text: the profile's TOML, or one command per setting.
  auto* copying = new QToolButton(parent);
  copying->setObjectName(QStringLiteral("SettingsChangesMore"));
  copying->setIcon(icon("ellipsis"));
  copying->setAutoRaise(true);
  copying->setToolTip(tr("Copy your changes as text"));
  copying->setPopupMode(QToolButton::InstantPopup);
  copying->setEnabled(mine > 0);
  auto* copies = new ItemMenu(copying);
  QAction* as_toml = copies->addAction(tr("Copy All as TOML"), this, [this] {
    std::string text = settings::export_profile(store_, Scope::User);
    if (keymaps_ != nullptr && !keymaps_->user_bindings().empty()) text += "\n" + render_bindings(keymaps_->user_bindings());
    QGuiApplication::clipboard()->setText(QString::fromStdString(text));
    ui::notify(this, tr("Copied your changes as TOML"), Tone::Success);
  });
  as_toml->setObjectName(QStringLiteral("SettingsCopyToml"));
  QAction* as_commands = copies->addAction(tr("Copy All as Commands"), this, [this] {
    QStringList lines;
    if (const auto layer = store_.writable_layer(Scope::User)) {
      for (const auto& [key, value] : layer->values) {
        if (const Spec* spec = store_.registry().find(key); spec != nullptr && !spec->remembered) {
          lines << QStringLiteral("geryon-cli config set %1 %2").arg(QString::fromStdString(key), command_value(*spec, value));
        }
      }
    }
    QGuiApplication::clipboard()->setText(lines.join(QLatin1Char('\n')) + QLatin1Char('\n'));
    ui::notify(this, tr("Copied %n command(s)", nullptr, static_cast<int>(lines.size())), Tone::Success);
  });
  as_commands->setObjectName(QStringLiteral("SettingsCopyCommands"));
  as_commands->setEnabled(mine - keyed > 0);  // keys have no command of their own
  copying->setMenu(copies);
  head->addWidget(copying);
  v->addWidget(tools);

  const bool with_keys = changes_view_ != QLatin1String("project") && keyed > 0;
  if (changes.empty() && !with_keys) {
    v->addWidget(text_label(changes_view_ == QLatin1String("project") ? tr("The project sets nothing: what it sets shows here, old → new.")
                                                                       : tr("Nothing changed yet: what you change shows here, old → new."),
                            TextRole::Body, parent, true));
    return;
  }

  // By section, in the sidebar's order; on each card by page and place.
  std::ranges::sort(changes, [](const Change& a, const Change& b) {
    const settings::Place pa = settings::place(*a.spec);
    const settings::Place pb = settings::place(*b.spec);
    return std::tie(pa.page_index, pa.group_index, pa.row, a.spec->key, a.scope) < std::tie(pb.page_index, pb.group_index, pb.row, b.spec->key, b.scope);
  });
  const ThemeManager* themes = ThemeManager::instance();
  const QString faint = themes != nullptr ? themes->color("ui.secondary_text").name() : QStringLiteral("gray");
  const QString bright = themes != nullptr ? themes->color("ui.accent").name() : QString();
  QStringList families;
  for (const QString& f : code_font(store_).families()) families << QStringLiteral("'%1'").arg(f);
  // A value in words, short enough for its place.
  const auto brief = [](const Spec& spec, const Value& value) {
    QString w = in_words(spec, value);
    if (w.isEmpty()) w = tr("none");
    return w.size() > 32 ? w.left(31) + QStringLiteral("…") : w;
  };
  const auto row_of = [&](const Change& c) {
    auto* row = new QWidget(parent);
    row->setObjectName(QStringLiteral("SettingsChange"));
    row->setProperty("settingKey", QString::fromStdString(c.spec->key));
    auto* h = new QHBoxLayout(row);
    h->setContentsMargins(space(Space::L), space(Space::S), space(Space::S), space(Space::S));
    h->setSpacing(space(Space::L));
    auto* text = new QVBoxLayout;
    text->setSpacing(0);
    const QString name = QString::fromStdString(settings::title(*c.spec));
    auto* go = new QPushButton(name, row);
    go->setObjectName(QStringLiteral("SettingsChangeTitle"));
    go->setFlat(true);
    go->setAutoDefault(false);
    go->setCursor(Qt::PointingHandCursor);
    go->setToolTip(tr("Go to it"));
    connect(go, &QPushButton::clicked, this, [this, key = QString::fromStdString(c.spec->key)] { show_key(key); });
    text->addWidget(go, 0, Qt::AlignLeft);
    const settings::Place at = settings::place(*c.spec);
    QString where = at.page != nullptr ? qs(at.page->title) : QString();
    if (!at.group.empty()) where += QStringLiteral(" ▸ ") + QString::fromStdString(at.group);
    if (both) where = (c.scope == Scope::Project ? tr("The project") : tr("You")) + QStringLiteral(" · ") + where;
    text->addWidget(text_label(where, TextRole::Small, row, true));
    h->addLayout(text, 1);
    const QString was = brief(*c.spec, c.beneath);
    const QString now = brief(*c.spec, c.value);
    auto* value = new ChangeText(row);
    value->setObjectName(QStringLiteral("SettingsChangeValue"));
    value->setTextFormat(Qt::RichText);
    value->setText(QStringLiteral("<span style=\"font-family:%1\"><span style=\"color:%2;text-decoration:line-through\">%3</span>"
                                  "&nbsp;&nbsp;→&nbsp; <span style=\"color:%4\">%5</span></span>")
                       .arg(families.join(QLatin1Char(',')), faint, was.toHtmlEscaped(), bright, now.toHtmlEscaped()));
    value->setToolTip(QStringLiteral("%1 → %2").arg(in_words(*c.spec, c.beneath), in_words(*c.spec, c.value)));
    h->addWidget(value);
    auto* reset = new QToolButton(row);
    reset->setObjectName(QStringLiteral("SettingsChangeReset"));
    reset->setIcon(icon("rotate-ccw"));
    reset->setAutoRaise(true);
    reset->setToolTip(tr("Reset: %1 again").arg(in_words(*c.spec, c.beneath)));
    connect(reset, &QToolButton::clicked, this, [this, taking = Taking{c.spec->key, c.scope, c.context}] { reset_keys({taking}, {}); });
    h->addWidget(reset);
    return row;
  };
  // Your keys: a card after Keys and commands' settings, each command its keys old → new.
  bool keys_shown = !with_keys;
  const auto add_keys = [&] {
    keys_shown = true;
    const Keymap* preset = keymaps_->preset();
    SettingsCard* card = add_card(v, tr("Key bindings"));
    std::vector<QString> ids;
    for (const auto& [id_text, keys] : keymaps_->user_bindings()) {
      const QString id = QString::fromUtf8(current_command_id(id_text).data(), static_cast<qsizetype>(current_command_id(id_text).size()));
      ids.push_back(id);
      QStringList was;
      QStringList now;
      if (preset != nullptr) {
        if (const auto it = preset->bindings().find(id.toStdString()); it != preset->bindings().end()) {
          for (const std::string& k : it->second) was << QKeySequence(QString::fromStdString(k), QKeySequence::PortableText).toString(QKeySequence::NativeText);
        }
      }
      for (const std::string& k : keys) now << QKeySequence(QString::fromStdString(k), QKeySequence::PortableText).toString(QKeySequence::NativeText);
      QAction* action = commands_ != nullptr ? commands_->action(id) : nullptr;
      auto* row = new QWidget(parent);
      row->setObjectName(QStringLiteral("SettingsChange"));
      row->setProperty("commandId", id);
      auto* h = new QHBoxLayout(row);
      h->setContentsMargins(space(Space::L), space(Space::S), space(Space::S), space(Space::S));
      h->setSpacing(space(Space::L));
      auto* text = new QVBoxLayout;
      text->setSpacing(0);
      auto* go = new QPushButton(action != nullptr ? action->text().remove(QLatin1Char('&')) : id, row);
      go->setObjectName(QStringLiteral("SettingsChangeTitle"));
      go->setFlat(true);
      go->setAutoDefault(false);
      go->setCursor(Qt::PointingHandCursor);
      go->setToolTip(tr("Go to it"));
      connect(go, &QPushButton::clicked, this, [this, id] { show_command(id); });
      text->addWidget(go, 0, Qt::AlignLeft);
      const QString category = action != nullptr ? CommandRegistry::category_of(action) : QString();
      text->addWidget(text_label(category.isEmpty() ? tr("Keymap") : tr("Keymap ▸ %1").arg(category), TextRole::Small, row, true));
      h->addLayout(text, 1);
      const QString before = was.isEmpty() ? tr("none") : was.join(tr(" or "));
      const QString after = now.isEmpty() ? tr("none") : now.join(tr(" or "));
      auto* value = new ChangeText(row);
      value->setObjectName(QStringLiteral("SettingsChangeValue"));
      value->setTextFormat(Qt::RichText);
      value->setText(QStringLiteral("<span style=\"font-family:%1\"><span style=\"color:%2;text-decoration:line-through\">%3</span>"
                                    "&nbsp;&nbsp;→&nbsp; <span style=\"color:%4\">%5</span></span>")
                         .arg(families.join(QLatin1Char(',')), faint, before.toHtmlEscaped(), bright, after.toHtmlEscaped()));
      value->setToolTip(QStringLiteral("%1 → %2").arg(before, after));
      h->addWidget(value);
      auto* reset = new QToolButton(row);
      reset->setObjectName(QStringLiteral("SettingsChangeReset"));
      reset->setIcon(icon("rotate-ccw"));
      reset->setAutoRaise(true);
      reset->setToolTip(tr("Reset: %1 again").arg(before));
      connect(reset, &QToolButton::clicked, this, [this, id] { reset_keys({}, {}, {}, {id}); });
      h->addWidget(reset);
      card->add_widget(row);
    }
    card->finish();
    QPushButton* reset = card->add_link(ids.size() == 1 ? tr("Reset") : tr("Reset %1").arg(ids.size()));
    reset->setObjectName(QStringLiteral("SettingsCardReset"));
    connect(reset, &QPushButton::clicked, this, [this, ids, where = card->title()] { reset_keys({}, where, {}, ids); });
  };
  const settings::Page* keymap_page = settings::find_page(kKeymapPage);
  const auto rank = [](const settings::Section* s) { return s != nullptr ? s - settings::sections().data() : std::ptrdiff_t{1} << 20; };
  const std::ptrdiff_t keys_rank = keymap_page != nullptr ? rank(&settings::section_of(*keymap_page)) : 0;
  std::size_t i = 0;
  while (i < changes.size()) {
    const settings::Section* section = settings::place(*changes[i].spec).section;
    if (!keys_shown && rank(section) > keys_rank) add_keys();
    SettingsCard* card = add_card(v, section != nullptr ? qs(section->title) : tr("Other"));
    std::vector<Taking> all;
    for (; i < changes.size() && settings::place(*changes[i].spec).section == section; ++i) {
      card->add_widget(row_of(changes[i]));
      all.push_back({changes[i].spec->key, changes[i].scope, changes[i].context});
    }
    card->finish();
    QPushButton* reset = card->add_link(all.size() == 1 ? tr("Reset") : tr("Reset %1").arg(all.size()));
    reset->setObjectName(QStringLiteral("SettingsCardReset"));
    connect(reset, &QPushButton::clicked, this, [this, all, where = card->title()] { reset_keys(all, where); });
  }
  if (!keys_shown) add_keys();

  // Everything of yours at once, with the file kept.
  if (changes_view_ != QLatin1String("project") && mine > 0) {
    auto* foot = new QHBoxLayout;
    foot->addStretch(1);
    auto* everything = new QPushButton(tr("Reset everything…"), parent);
    everything->setObjectName(QStringLiteral("SettingsResetEverything"));
    everything->setProperty("link", true);
    everything->setAutoDefault(false);
    everything->setCursor(Qt::PointingHandCursor);
    connect(everything, &QPushButton::clicked, this, &SettingsWindow::reset_everything);
    foot->addWidget(everything);
    QLabel* kept = text_label(keyed > 0 ? tr("(copies of settings.toml and keybindings.toml are kept)") : tr("(a copy of settings.toml is kept)"),
                              TextRole::Small, parent, true);
    kept->setWordWrap(false);
    foot->addWidget(kept);
    v->addLayout(foot);
  }
}

void SettingsWindow::reset_everything() {
  const auto layer = store_.writable_layer(Scope::User);
  const int n = changes_count() - bindings_count();  // a dialog's last choices stay
  const int k = bindings_count();
  if (n == 0 && k == 0) return;
  Ask a;
  a.kind = AskKind::Destructive;
  QStringList parts;
  if (n > 0) parts << (n == 1 ? tr("the 1 setting") : tr("all %1 settings").arg(n));
  if (k > 0) parts << (tr("the keys of %n command(s)", nullptr, static_cast<int>(k)));
  a.title = tr("Reset %1 you set?").arg(parts.join(tr(" and ")));
  a.body = k == 0 ? tr("Each goes back to its default. settings.toml is kept beside itself as %1 first, and Undo puts them back.")
                        .arg(QString::fromLatin1(kBeforeReset))
                  : tr("Each goes back to its default, and the keys to the preset's. settings.toml and keybindings.toml are kept beside "
                       "themselves as %1 and %2 first, and Undo puts them back.")
                        .arg(QString::fromLatin1(kBeforeReset), QString::fromLatin1(kKeysBeforeReset));
  a.accept = tr("Reset everything");
  if (ui::ask(this, a).answer != Answer::Accept) return;
  // A copy of each file first; without it nothing is reset.
  std::vector<std::pair<std::filesystem::path, std::filesystem::path>> keep = {{dirs_.user / settings::kManagedFileName, dirs_.user / kBeforeReset}};
  if (k > 0) keep.emplace_back(keymaps_->user_bindings_file(), keymaps_->user_bindings_file().parent_path() / kKeysBeforeReset);
  for (const auto& [file, copy] : keep) {
    std::error_code ec;
    if (!std::filesystem::exists(file, ec)) continue;
    std::filesystem::copy_file(file, copy, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
      ui::notify_error(this, tr("Couldn't keep a copy of %1, so nothing was reset").arg(QString::fromStdString(file.filename().string())),
                       QString::fromStdString(ec.message()));
      return;
    }
  }
  std::vector<Taking> all;
  if (layer) {
    for (const auto& [key, value] : layer->values) {
      const Spec* spec = store_.registry().find(key);
      if (spec != nullptr && !spec->remembered) all.push_back({key, Scope::User, {}});
    }
  }
  std::vector<QString> commands;
  if (k > 0) {
    for (const auto& [id, keys] : keymaps_->user_bindings()) commands.push_back(QString::fromStdString(id));
  }
  const QString said = k == 0 ? (n == 1 ? tr("Reset the 1 setting you set; the file as it was is %1").arg(QString::fromLatin1(kBeforeReset))
                                        : tr("Reset all %1 settings you set; the file as it was is %2").arg(n).arg(QString::fromLatin1(kBeforeReset)))
                              : tr("Reset %1 you set; the files as they were are %2 and %3")
                                    .arg(parts.join(tr(" and ")), QString::fromLatin1(kBeforeReset), QString::fromLatin1(kKeysBeforeReset));
  reset_keys(all, {}, said, commands);
}

// --- Back and forward ---------------------------------------------------------------------------

void SettingsWindow::visit(bool typed) {
  if (travelling_) return;
  const Visit now{page_, search_text()};
  if (!history_.empty()) {
    Visit& last = history_[at_];
    if (last == now) return;
    if (typed && !last.search.isEmpty() && last.page == now.page) {
      // The same search, typed on or let go: one place, not one for each letter.
      last = now;
      if (at_ > 0 && history_[at_ - 1] == now) --at_;
      history_.resize(at_ + 1);
      return update_travel();
    }
    // Somewhere new after going back: what was ahead is gone, as in a browser.
    history_.resize(at_ + 1);
  }
  history_.push_back(now);
  at_ = history_.size() - 1;
  update_travel();
}

void SettingsWindow::travel_to(std::size_t at) {
  if (at >= history_.size()) return;
  at_ = at;
  const Visit to = history_[at];
  travelling_ = true;
  if (to.search.isEmpty()) {
    show_page(to.page);
  } else {
    page_ = to.page;
    search(to.search);
  }
  travelling_ = false;
  update_travel();
}

void SettingsWindow::back() {
  if (can_go_back()) travel_to(at_ - 1);
}

void SettingsWindow::forward() {
  if (can_go_forward()) travel_to(at_ + 1);
}

void SettingsWindow::update_travel() {
  if (back_ != nullptr) back_->setEnabled(can_go_back());
  if (forward_ != nullptr) forward_->setEnabled(can_go_forward());
}

void SettingsWindow::mousePressEvent(QMouseEvent* event) {
  if (event->button() == Qt::BackButton) {
    back();
  } else if (event->button() == Qt::ForwardButton) {
    forward();
  } else {
    QDialog::mousePressEvent(event);
  }
}

// --- Restart ------------------------------------------------------------------------------------

void SettingsWindow::remember_start(const settings::Store& store) {
  start_values().clear();
  for (const Spec* spec : store.registry().all()) {
    if (spec->apply != settings::Apply::Restart) continue;
    if (const auto now = store.resolve(spec->key)) start_values().emplace(spec->key, now->value);
  }
  started() = true;
}

void SettingsWindow::update_restart() {
  QStringList changed;
  for (const auto& [key, then] : start_values()) {
    const auto now = store_.resolve(key);
    if (!now || now->value == then) continue;
    if (const Spec* spec = store_.registry().find(key)) changed << QString::fromStdString(settings::title(*spec));
  }
  QLayout* holder = restart_->layout();
  while (QLayoutItem* item = holder->takeAt(0)) {
    delete item->widget();
    delete item;
  }
  restart_->setVisible(!changed.isEmpty());
  if (changed.isEmpty()) return;
  auto* now = new QAction(tr("Restart Now"), restart_);
  now->setObjectName(QStringLiteral("SettingsRestartNow"));
  connect(now, &QAction::triggered, this, [] { restart_geryon(); });
  const int n = static_cast<int>(changed.size());
  auto* notice = new NoticeBar("power", n == 1 ? tr("A change takes effect when Geryon starts again") : tr("%1 changes take effect when Geryon starts again").arg(n),
                               changed.join(QStringLiteral(", ")), {now}, false, restart_);
  set_label_icon(notice->findChild<QLabel*>(QStringLiteral("NoticeMark")), "power", icon_px(IconSize::Row), "ui.warning");
  holder->addWidget(notice);
}

// --- Reset a card or a page ---------------------------------------------------------------------

void SettingsWindow::update_resets() {
  bool any = false;
  for (SettingsCard* card : cards_) {
    bool here = std::ranges::any_of(card->rows(), &SettingRow::set_here);
    for (const auto& family : families_) here = here || (family != nullptr && family->in_card() == card->title() && !family->keys_set_here().empty());
    any = any || here;
    if (auto* reset = card->findChild<QPushButton*>(QStringLiteral("SettingsCardReset"), Qt::FindDirectChildrenOnly)) reset->setVisible(here);
  }
  for (const auto& family : families_) any = any || (family != nullptr && !family->keys_set_here().empty());
  if (page_reset_ != nullptr) page_reset_->setVisible(any);
}

void SettingsWindow::reset_rows(const std::vector<SettingRow*>& rows, const QString& where) {
  std::vector<Taking> taking;
  for (const SettingRow* row : rows) {
    if (row->set_here()) taking.push_back({row->spec().key, edit_scope(), context_id()});
  }
  reset_keys(taking, where);
}

void SettingsWindow::reset_keys(const std::vector<Taking>& taking, const QString& where, const QString& said, const std::vector<QString>& commands) {
  struct Was {
    Taking at;
    Value value;
  };
  std::vector<Was> before;
  for (const Taking& t : taking) {
    const auto layer = store_.writable_layer(t.scope, t.context);
    if (!layer) continue;
    if (const auto it = layer->values.find(t.key); it != layer->values.end()) before.push_back({t, it->second});
  }
  // The commands' keys of yours, taken out first: the preset's apply again.
  Bindings keys_before;
  std::vector<QString> keyed;
  if (keymaps_ != nullptr && !commands.empty()) {
    keys_before = keymaps_->user_bindings();
    Bindings next = keys_before;
    for (const QString& id : commands) {
      if (std::erase_if(next, [&id](const auto& entry) { return current_command_id(entry.first) == id.toStdString(); }) > 0) keyed.push_back(id);
    }
    if (!keyed.empty()) {
      if (const Result<void> written = keymaps_->set_user_bindings(next); !written) {
        ui::notify_error(this, tr("Couldn't save the reset"), QString::fromStdString(written.error().message));
        return;
      }
    }
  }
  if (before.empty() && keyed.empty()) return;
  std::set<Scope> scopes;
  for (const Was& w : before) {
    (void)store_.reset(w.at.key, w.at.scope, w.at.context);
    scopes.insert(w.at.scope);
  }
  for (const Scope scope : scopes) {
    if (const Result<void> saved = save(scope); !saved) {
      ui::notify_error(this, tr("Couldn't save the reset"), QString::fromStdString(saved.error().message));
      return;
    }
  }
  Note note;
  note.undo = [guard = QPointer<SettingsWindow>(this), before, scopes, keys = !keyed.empty(), keys_before] {
    if (guard == nullptr) return;
    for (const Was& w : before) (void)guard->store_.set(w.at.key, w.value, w.at.scope, w.at.context);
    for (const Scope scope : scopes) (void)guard->save(scope);
    if (keys && guard->keymaps_ != nullptr) (void)guard->keymaps_->set_user_bindings(keys_before);
  };
  QString text = said;
  if (text.isEmpty() && before.empty()) {
    // Keys alone.
    const int k = static_cast<int>(keyed.size());
    QAction* action = k == 1 && commands_ != nullptr ? commands_->action(keyed.front()) : nullptr;
    text = action != nullptr && where.isEmpty() ? tr("Reset the keys of %1").arg(action->text().remove(QLatin1Char('&')))
                                                : tr("Reset the keys of %n command(s)", nullptr, static_cast<int>(k));
  }
  if (text.isEmpty()) {
    const int n = static_cast<int>(before.size());
    if (n == 1 && where.isEmpty()) {
      const Spec* spec = store_.registry().find(before.front().at.key);
      text = tr("Reset “%1”").arg(spec != nullptr ? QString::fromStdString(settings::title(*spec)) : QString::fromStdString(before.front().at.key));
    } else {
      text = tr("Reset %n setting(s) on %1", nullptr, static_cast<int>(n)).arg(where);
    }
  }
  ui::notify(this, text, Tone::Neutral, std::move(note));
}

namespace {

/// A setting changed outside the window (a palette command): a toast says what it is now, with
/// Undo and Open Settings.
void announce(settings::Store& store, const Spec& spec, const std::optional<Value>& before, const std::function<void()>& save) {
  QWidget* where = QApplication::activeWindow();
  const auto now = store.resolve(spec.key);
  if (where == nullptr || !now) return;
  const QString title = QString::fromStdString(settings::title(spec));
  QString text;
  if (const bool* on = std::get_if<bool>(&now->value)) {
    text = *on ? SettingsWindow::tr("%1 turned on").arg(title) : SettingsWindow::tr("%1 turned off").arg(title);
  } else {
    text = SettingsWindow::tr("%1: %2").arg(title, in_words(spec, now->value));
  }
  const std::string key = spec.key;
  Toast* toast = Toast::pop(where, text, Tone::Neutral, SettingsWindow::tr("Undo"), [&store, key, before, save] {
    const Result<void> r = before ? store.set(key, *before, Scope::User) : store.reset(key, Scope::User);
    if (r) save();
  });
  toast->add_action(SettingsWindow::tr("Open Settings"), [w = QPointer<QWidget>(where), k = QString::fromStdString(key)] {
    if (w == nullptr) return;
    auto* main = qobject_cast<MainWindow*>(w->window());
    if (main == nullptr && w->window()->parentWidget() != nullptr) main = qobject_cast<MainWindow*>(w->window()->parentWidget()->window());
    if (main != nullptr) main->show_setting(k);
  });
}

/// What the user layer sets `key` to, if it does.
std::optional<Value> user_value(const settings::Store& store, const std::string& key) {
  const auto layer = store.writable_layer(Scope::User);
  if (!layer) return std::nullopt;
  const auto it = layer->values.find(key);
  return it != layer->values.end() ? std::optional<Value>(it->second) : std::nullopt;
}

}  // namespace

void SettingsWindow::install(MainWindow& window, settings::Store& store, settings::StandardDirs dirs, const settings::History* history) {
  window.set_settings_handler([&store, dirs = std::move(dirs), history, &window, open = QPointer<SettingsWindow>()]() mutable {
    if (open == nullptr) {
      open = new SettingsWindow(store, dirs, window.session(), &window);
      open->setAttribute(Qt::WA_DeleteOnClose);
      if (history != nullptr) open->set_history(*history);
      open->set_commands(window.commands(), window.keymaps());
      open->set_ai(window.workspace().ai());
    }
    open->show();
    open->raise();
    open->activateWindow();
    return open.data();
  });
}

void SettingsWindow::add_commands(CommandRegistry& commands, settings::Store& store, settings::StandardDirs dirs) {
  const QString category = tr("Settings");
  std::vector<const Spec*> specs;
  std::map<std::string, std::vector<const Spec*>, std::less<>> titled;
  for (const Spec* spec : store.registry().all()) {
    if (!spec->scopes.contains(Scope::User) || spec->remembered || (spec->type != Type::Bool && spec->type != Type::Enum)) continue;
    specs.push_back(spec);
    titled[settings::title(*spec)].push_back(spec);
  }
  // A title that several settings have is told apart by where each is: its page, or its card where
  // they share the page ("Classes ▸ Review before applying").
  const auto told_apart = [&](const Spec& spec) {
    const std::string title = settings::title(spec);
    const std::vector<const Spec*>& twins = titled.at(title);
    if (twins.size() == 1) return title;
    const settings::Place at = settings::place(spec);
    const bool shared = std::ranges::any_of(twins, [&](const Spec* other) { return other != &spec && settings::place(*other).page == at.page; });
    return (shared ? at.group : std::string(at.page->title)) + " \u25b8 " + title;
  };
  for (const Spec* spec : specs) {
    const QString key = QString::fromStdString(spec->key);
    // Titled by the setting, as the window shows it; its key stands beside it in a list of
    // commands, and still finds it.
    const QString title = QString::fromStdString(told_apart(*spec));
    const std::function<void()> save = [&store, dirs] { (void)settings::save_scope(store, Scope::User, dirs.user); };
    if (spec->type == Type::Bool) {
      const settings::Key<bool> k{spec->key};
      QAction* toggle = commands.add(QStringLiteral("settings.toggle.") + key, tr("Toggle: %1").arg(title), category, [&store, spec, k, save] {
        const std::optional<Value> before = user_value(store, spec->key);
        if (!change_setting(store, spec->key, !store.get(k), Scope::User)) return;
        save();
        announce(store, *spec, before, save);
      });
      if (toggle != nullptr) toggle->setProperty(CommandRegistry::kAside, key);
    } else if (spec->type == Type::Enum) {
      for (const std::string& value : spec->enum_values) {
        const QString v = QString::fromStdString(value);
        QAction* set = commands.add(QStringLiteral("settings.set.%1.%2").arg(key, v), tr("Set: %1 → %2").arg(title, choice_words(value)), category,
                                    [&store, spec, value, save] {
                                      const std::optional<Value> before = user_value(store, spec->key);
                                      if (!change_setting(store, spec->key, value, Scope::User)) return;
                                      save();
                                      announce(store, *spec, before, save);
                                    });
        if (set != nullptr) set->setProperty(CommandRegistry::kAside, QStringLiteral("%1 = %2").arg(key, v));
      }
    }
  }
}

}  // namespace geryon::ui
