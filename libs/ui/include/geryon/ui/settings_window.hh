#pragma once

#include <QColor>
#include <QDialog>
#include <QImage>
#include <QPointer>

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/store.hh"

class QButtonGroup;
class QLabel;
class QLineEdit;
class QMouseEvent;
class QPushButton;
class QScrollArea;
class QTimer;
class QToolButton;
class QVBoxLayout;

namespace geryon::settings {
class History;
struct Page;
struct Spec;
}  // namespace geryon::settings

namespace geryon::ui {

class CardEdge;
class CommandRegistry;
class AiHost;
class KeymapManager;
class MainWindow;
class ProjectSession;

namespace settings_window {
class FamilyView;
class FieldList;
class KeymapPage;
class SettingRow;
class SettingsCard;
}  // namespace settings_window

/// The settings window: the sections down its left, the current one's pages under it, and the
/// page on the right as cards of rows, one row a setting, with the control its type takes. A
/// card's advanced rows fold at its foot; the Expert section opens once its warning has been
/// read. Search finds titles, keys, descriptions and choices, grouped by where they live. Edits
/// go to you, or to the open project (or a place a command adds: a program, a function), apply
/// at once and are saved. It stays open beside the work, and opens again at its size and page.
class SettingsWindow : public QDialog {  // lint:allow(dialog-frame): a window of its own, with its own header
  Q_OBJECT

 public:
  SettingsWindow(settings::Store& store, settings::StandardDirs dirs, ProjectSession& session, QWidget* parent = nullptr);
  ~SettingsWindow() override;

  /// A setting's page with its row lit (its card's advanced rows open, if it's one of them); for
  /// anything that isn't a key ("decompiler.") a search for it.
  void show_key(const QString& key);
  /// A page by id ("code_views.listing"), the search cleared.
  void show_page(const QString& id);
  /// The page shown ("appearance.look"); empty while search results show.
  [[nodiscard]] QString page() const;
  /// Searches; empty text shows the page again.
  void search(const QString& text);
  [[nodiscard]] QString search_text() const;
  /// Narrows a search as its chips do: "all", "changed", "advanced", "restart", "project",
  /// "ghidra", or "section:<id>" (the same again lets the section go).
  void set_filter(const QString& id);

  /// One more place for edits than you and the project (a program, a function), chosen if
  /// `select`. `save` keeps what's set there. It takes the place of the last one of its scope.
  struct Place {
    settings::Scope scope = settings::Scope::Program;
    QString label;  ///< on the switch: "This program", "Function main"
    QString name;   ///< in a sentence: "the program zoo", "the function main"
    settings::Context context;
    std::function<Result<void>()> save;
  };
  void add_place(Place place, bool select);
  /// Where edits go now.
  [[nodiscard]] settings::Scope edit_scope() const;
  /// Edits go to `scope`: you, the project, or a place added (by its scope); you, when there's none.
  void edit_at(settings::Scope scope);

  /// Every card's advanced rows open, here and on the pages shown after.
  void show_advanced(bool on);
  /// Where a showing row's value comes from, every layer with Remove or Set Here (its menu's
  /// Where It Comes From…).
  void show_origin(const QString& key);
  /// Your changes: what you set, old → new (`view` "mine"), what the project sets ("project"),
  /// or both ("both"); empty keeps the view last shown.
  void show_changes(const QString& view = {});
  /// How many settings you set.
  [[nodiscard]] int changes_count() const;
  /// A profile's text (`file` names it), previewed: what it would change, by section, with
  /// ticks; a setting you set otherwise unticked, one the system locks skipped. Nothing is
  /// applied until Apply, which has Undo.
  void import_text(const QString& text, const QString& file);
  /// Ghidra's key bindings export (.kbxml), previewed the same way: the keys its user changed
  /// from Ghidra's own, on the commands that do those actions' jobs.
  void import_ghidra_text(const QByteArray& xml, const QString& file);
  /// The window's commands and their keys: the Keymap page lists them, records keys for them, and
  /// search finds them.
  void set_commands(CommandRegistry& commands, KeymapManager& keymaps);
  /// The AI's profiles, for AI ▸ Profiles.
  void set_ai(AiHost& ai);
  /// The last changes made, for Home's Recently changed.
  void set_history(const settings::History& history);
  /// The Keymap page at a command's row.
  void show_command(const QString& id);
  /// A setting's row, while it shows.
  [[nodiscard]] settings_window::SettingRow* row(const QString& key) const;
  /// The cards shown.
  [[nodiscard]] const std::vector<settings_window::SettingsCard*>& cards() const { return cards_; }

  /// Registers the palette's generated commands, by the settings' titles: "Toggle: <title>" for
  /// every bool setting and "Set: <title> → <choice>" for every enum value, at the user layer, a
  /// dialog's remembered choices excepted. Each says what it did in a toast, with Undo and Open
  /// Settings.
  static void add_commands(CommandRegistry& commands, settings::Store& store, settings::StandardDirs dirs);
  /// One settings window for `window`: Settings and the commands that open at a page (Keyboard
  /// Shortcuts, Customize, AI Profiles, MCP) all show the same one, made the first time and
  /// brought to the front after.
  static void install(MainWindow& window, settings::Store& store, settings::StandardDirs dirs, const settings::History* history = nullptr);
  /// The values the settings that take effect at start-up had then, for the restart banner
  /// (the first window takes them if nothing did before).
  static void remember_start(const settings::Store& store);

  /// The pages and searches shown before and after (Alt+Left and Alt+Right, the mouse's side
  /// buttons).
  void back();
  void forward();
  [[nodiscard]] bool can_go_back() const { return at_ > 0; }
  [[nodiscard]] bool can_go_forward() const { return at_ + 1 < history_.size(); }

  /// Exports or imports your settings as a file, asking where.
  void export_profile();
  void import_profile();
  /// Ghidra's key bindings, asking for the file.
  void import_ghidra();
  /// A starting point ("ida", "presentation" …): what it would change, previewed as an import.
  void start_from(const QString& id);
  /// The starting points' ids, in the order they're offered.
  [[nodiscard]] static QStringList starting_points();

 protected:
  /// Enter finishes what's being typed: it doesn't press a button. Escape clears the search
  /// before it closes the window.
  void keyPressEvent(QKeyEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void done(int result) override;
  /// A rounded card with a shadow, as the dialogs are; square and edge to edge while maximized.
  void paintEvent(QPaintEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  void changeEvent(QEvent* event) override;

 private:
  /// The card, without the room round it for its shadow.
  [[nodiscard]] QRect card_rect() const;
  class Host;
  friend class Host;

  void read_choices();
  void build_sidebar();
  /// The sidebar as wide as its entries need in the font of now.
  void fit_sidebar();
  /// The pages with something to set where edits go.
  [[nodiscard]] std::set<const settings::Page*> pages_here() const;
  void rebuild_scopes();
  /// The index on the scope switch of the place edits to `scope` go to, when there is one.
  [[nodiscard]] std::optional<int> scope_at(settings::Scope scope) const;
  void choose_scope(int index);
  void show_content();
  void build_page(const settings::Page& page, QVBoxLayout* into);
  void build_results(const QString& text, QVBoxLayout* into);
  void build_nothing_found(const QString& text, const std::vector<const settings::Spec*>& specs, QVBoxLayout* into);
  /// Expert's door: what it holds and why it's apart, and Show Them.
  void build_door(QVBoxLayout* into);
  /// The code font's sample, in the theme's code colors, above the font's card.
  [[nodiscard]] QWidget* make_sample();
  void update_sample();
  [[nodiscard]] settings_window::SettingsCard* add_card(QVBoxLayout* into, const QString& title);
  [[nodiscard]] bool shows_here(const settings::Spec& spec) const;
  void refresh_rows(const std::vector<std::string>& keys);
  /// Says that what a page has is yours alone, with a button that goes to it.
  void only_yours(QVBoxLayout* v, const QString& words);
  /// Puts `text` in the search field, for what shows it itself.
  void put_search(const QString& text);
  /// A page or a search somebody went to.
  struct Visit {
    QString page;
    QString search;
    bool operator==(const Visit&) const = default;
  };
  /// What shows now, into the history, unless going back or forward through it. A search `typed`
  /// on is the same place as before.
  void visit(bool typed = false);
  void travel_to(std::size_t at);
  void update_travel();
  /// How many settings the open project sets (none without one).
  [[nodiscard]] int project_count() const;
  /// Shows the restart banner while a start-up setting differs from what Geryon started with.
  void update_restart();
  /// Each card's Reset and the page's, shown while something on them is set here.
  void update_resets();
  /// Takes out what the scope being edited sets of `rows`, with Undo.
  void reset_rows(const std::vector<settings_window::SettingRow*>& rows, const QString& where);
  /// A setting taken out of one layer: its key, the layer's scope and context id.
  struct Taking {
    std::string key;
    settings::Scope scope = settings::Scope::User;
    std::string context;
  };
  /// Takes settings out of their layers, and `commands`' keys out of yours, saves, and says so
  /// with one Undo: "Reset N settings on <where>", or `said`.
  void reset_keys(const std::vector<Taking>& taking, const QString& where, const QString& said = {}, const std::vector<QString>& commands = {});
  /// How many commands you gave keys of your own.
  [[nodiscard]] int bindings_count() const;
  /// Your changes built again, once, where it was scrolled to, while it shows.
  void queue_changes_rebuild();
  /// Your changes' page.
  void build_changes(QVBoxLayout* v);
  /// Home: the settings most people change, and what changed last.
  void build_home(QVBoxLayout* v);
  /// A card of the commands a search finds (by their title, id, category or keys, or the key
  /// typed), after the settings; how many.
  int build_commands_found(const QString& text, QVBoxLayout* v);
  /// What a file would bring in, previewed with ticks and applied with Undo; `outside` is what
  /// in it can't come in, `keys_only` a key bindings file's. A starting point (`start_title`
  /// named) ticks what you set yourself too: it replaces them.
  void preview_import(const QString& file, settings::ParsedLayer parsed, std::map<std::string, std::vector<std::string>, std::less<>> incoming,
                      const QStringList& outside, bool keys_only, const QString& start_title = {});
  /// Every setting you set, after asking; the settings file kept beside it first.
  void reset_everything();
  void update_changes_count();
  void row_menu(const settings::Spec& spec, QWidget* anchor);
  void where_from(const settings::Spec& spec, QWidget* anchor);
  [[nodiscard]] settings::Context context() const;
  [[nodiscard]] std::string context_id() const;
  [[nodiscard]] const Place* place() const;
  [[nodiscard]] Result<void> save(settings::Scope scope) const;
  void read_state();
  void write_state() const;

  settings::Store& store_;
  settings::StandardDirs dirs_;
  ProjectSession& session_;
  std::unique_ptr<Host> host_;
  std::vector<Place> places_;
  /// Where edits go: 0 you, 1 the project (when one is open), then the places by their index.
  int scope_index_ = 0;
  QString page_;
  /// The page last shown in each section, to come back to.
  std::map<QString, QString> last_page_;
  bool expert_open_ = false;
  bool all_open_ = false;
  /// A search's chips: what kind of setting ("all", "changed", "advanced", "restart",
  /// "project", "ghidra"), and which section ("" for every one).
  QString filter_ = QStringLiteral("all");
  QString filter_section_;
  /// The cards opened ("<page>/<card>"), to stay open when their page is shown again.
  std::set<QString> open_cards_;
  std::set<QString> open_before_;  ///< those open before every one was
  QPointer<QLabel> sample_;
  QPointer<CommandRegistry> commands_;
  QPointer<KeymapManager> keymaps_;
  QPointer<AiHost> ai_;
  /// The AI's switch: while it's off, the AI's section and settings are absent (its own row stays).
  bool ai_on_ = true;
  bool ai_section_shown_ = false;  ///< the sidebar shows the AI's section
  QPointer<settings_window::KeymapPage> keymap_page_;
  QLineEdit* search_ = nullptr;
  QTimer* typing_ = nullptr;  ///< from the last letter typed there to its results
  QWidget* scopes_ = nullptr;
  QButtonGroup* scope_group_ = nullptr;
  QToolButton* more_ = nullptr;
  QWidget* sidebar_ = nullptr;
  QVBoxLayout* sidebar_items_ = nullptr;
  QWidget* banner_ = nullptr;
  CardEdge* edge_ = nullptr;
  QImage shadow_;  ///< drawn once for a size and color
  QColor shadow_color_;
  QWidget* restart_ = nullptr;
  QToolButton* back_ = nullptr;
  QToolButton* forward_ = nullptr;
  QPushButton* page_reset_ = nullptr;
  std::vector<Visit> history_;
  std::size_t at_ = 0;
  bool travelling_ = false;
  int project_sets_ = 0;
  QString changes_view_ = QStringLiteral("mine");
  QLabel* changes_count_ = nullptr;
  const settings::History* changes_history_ = nullptr;
  QPointer<QPushButton> home_changes_;
  bool rebuild_queued_ = false;
  bool refit_queued_ = false;
  QString shown_about_;  ///< the page and search on show
  QScrollArea* scroll_ = nullptr;
  std::vector<settings_window::SettingsCard*> cards_;
  std::map<std::string, settings_window::SettingRow*, std::less<>> rows_;
  /// The page's own drawings of families of settings (a table, a matrix, a list).
  std::vector<QPointer<settings_window::FamilyView>> families_;
  /// Code views ▸ Listing fields' list, and the field chosen on it.
  QPointer<settings_window::FieldList> fields_;
  QString field_;
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
