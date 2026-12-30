#pragma once

// The settings window's parts: a row for each setting, with the control its type takes, and the
// cards rows are grouped in.

#include <QColor>
#include <QLabel>
#include <QStringList>
#include <QWidget>

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/spec.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/components.hh"

class QHBoxLayout;
class QLineEdit;
class QPainter;
class QPushButton;
class QToolButton;
class QVBoxLayout;
class QVariantAnimation;

namespace geryon::ui {
class MainWindow;
}

namespace geryon::ui::settings_window {

/// What a text setting, or a list's items, can be where the declaration doesn't say: the themes,
/// keymaps and layouts there are, the listing's fields, the analyzers.
struct Choices {
  std::vector<std::string> values;
};
using ChoicesByKey = std::map<std::string, Choices, std::less<>>;
/// The choices there are of each; the keymaps, layouts and profiles are `window`'s (when there is one).
[[nodiscard]] ChoicesByKey read_choices(const MainWindow* window);

/// What a row asks of the window it's in.
class RowHost {
 public:
  RowHost() = default;
  RowHost(const RowHost&) = delete;
  RowHost& operator=(const RowHost&) = delete;
  virtual ~RowHost() = default;

  [[nodiscard]] virtual const settings::Store& store() const = 0;
  /// Where values are read from.
  [[nodiscard]] virtual settings::Context context() const = 0;
  /// Where edits go: the user, the project, or a place of the window's (a program, a function).
  [[nodiscard]] virtual settings::Scope scope() const = 0;
  [[nodiscard]] virtual const Choices* choices(std::string_view key) const = 0;
  /// Sets a value where edits go, and saves it.
  virtual Result<void> set(const settings::Spec& spec, const settings::Value& value) = 0;
  /// Takes it out of where edits go, and saves that.
  virtual Result<void> reset(const settings::Spec& spec) = 0;
  /// The row's menu (⋯), under `anchor`.
  virtual void row_menu(const settings::Spec& spec, QWidget* anchor) = 0;
  /// Where the value comes from, every layer that sets it, under `anchor`: what a click on the
  /// row's origin badge opens. A host that can't show it leaves the badge a label.
  [[nodiscard]] virtual bool shows_origin() const { return false; }
  virtual void show_origin(const settings::Spec& spec, QWidget* anchor) {
    (void)spec;
    (void)anchor;
  }
  /// A control of the window's own for a setting (the listing's gestures, a menu's commands),
  /// under the row's words across the card. `commit` sets a value, the row there or gone since;
  /// `show` shows one without setting it. None: the control the setting's type takes.
  struct Editor {
    QWidget* widget = nullptr;
    std::function<void(const settings::Value&)> show;
    QWidget* opener = nullptr;      ///< the button that opens it, where the other rows have their control
    std::function<QString()> says;  ///< what it holds now, in the description's place
  };
  [[nodiscard]] virtual Editor editor(const settings::Spec& spec, std::function<void(const settings::Value&)> commit, QWidget* parent) {
    (void)spec;
    (void)commit;
    (void)parent;
    return {};
  }
  /// Whether reset_all() can be taken back where it says what it did.
  [[nodiscard]] virtual bool resets_with_undo() const { return false; }
  /// Takes `keys` out of where edits go at once, saying so with one Undo: "Reset N settings on
  /// `where`", or a single one's title.
  virtual void reset_all(const std::vector<std::string>& keys, const QString& where) {
    (void)keys;
    (void)where;
  }
  /// Whether edit_at() can go to `scope`'s own value of a setting.
  [[nodiscard]] virtual bool can_edit_at(settings::Scope scope) const {
    (void)scope;
    return false;
  }
  /// Edits go to `scope` from now on, `spec`'s row in view: what a setting it holds is changed by.
  virtual void edit_at(const settings::Spec& spec, settings::Scope scope) {
    (void)spec;
    (void)scope;
  }
};

/// Why a setting can't be changed where edits go: the system's configuration locks it, or a layer
/// that wins over that one sets it, so that a change would do nothing.
struct Held {
  settings::Scope by = settings::Scope::System;
  QString badge;  ///< "Set by the project"
  QString why;    ///< a sentence, for a tooltip
};
[[nodiscard]] std::optional<Held> held(const RowHost& host, const settings::Spec& spec);
/// What a link to change it there says: "Change it for the project".
[[nodiscard]] QString change_words(settings::Scope scope);

/// A choice's value as a row says it ("scoped_forward" → "Scoped forward").
[[nodiscard]] QString choice_words(std::string_view value);
/// Any value as the setting's row shows it: "On", "C++", "64 MiB", "The system's".
[[nodiscard]] QString in_words(const settings::Spec& spec, const settings::Value& value);
/// The first sentence of a description: the row's one line.
[[nodiscard]] QString first_sentence(std::string_view doc);
// A description as the window shows it: another setting named by its key is named by its title.
[[nodiscard]] std::string readable(std::string_view doc, const settings::Registry& registry);
/// `text` as rich text, each of `words` found in it (any case) on `mark`.
[[nodiscard]] QString marked(const QString& text, const QStringList& words, const QColor& mark);

/// Why a value wasn't taken, as a row says it: without the setting's key, which is for the command
/// line, and with a capital.
[[nodiscard]] QString plain_reason(const std::string& message);

/// The bar at the left of a row that's changed.
void paint_changed_bar(QPainter& p, const QRect& row);

/// Text on up to `most` lines, the last one ending in "…" where there's more. It wants the whole of
/// it on one line and can do with less: what it's in decides.
class RowText final : public QLabel {
 public:
  RowText(const QString& text, int most, QWidget* parent);
  void set_full(const QString& text);
  [[nodiscard]] const QString& full() const { return full_; }
  /// Marks `words` in what shows (a search's finds).
  void set_marks(QStringList words, const QColor& mark);
  /// Whether all of it shows at `width`.
  [[nodiscard]] bool fits(int width) const;

  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;
  [[nodiscard]] bool hasHeightForWidth() const override { return true; }
  [[nodiscard]] int heightForWidth(int width) const override;

 protected:
  void resizeEvent(QResizeEvent* event) override;
  void changeEvent(QEvent* event) override;

 private:
  void fit();
  QString full_;
  QString shown_;
  int most_;
  bool laid_out_ = false;
  QStringList marks_;
  QColor mark_;
};

/// A badge beside a row's title.
struct RowBadge {
  QString text;
  Tone tone = Tone::Neutral;
  QString tip;
  /// What a click on it opens, under it; none: it's a label.
  std::function<void(QWidget*)> open;
};

/// How a row of the window looks and behaves, whatever it holds (a setting, a rule, a layer): a bar
/// at its left while that's changed; its title with badges beside it and up to two lines about it;
/// and at the right the reset, the control and ⋯. The controls of a page end at one edge, and the
/// reset's place is kept while there's nothing to reset, so that nothing moves when it comes. Where
/// the words would get too little room, the control goes on a line of its own under them. A list
/// too big for a control goes under all that, across the row.
class RowFrame : public QWidget {
  Q_OBJECT

 public:
  explicit RowFrame(QWidget* parent);

  /// The title, `tip` on hover.
  void set_title(const QString& title);
  [[nodiscard]] QString title() const;
  void set_title_tip(const QString& tip);
  /// What it's about, on up to two lines under the title; all there is to say in `tip`.
  void set_text(const QString& text, const QString& tip = {});
  void set_badges(std::vector<RowBadge> badges);
  /// Its key beside the title, in `font`; empty for none.
  void show_key(const QString& key, const QFont& font);
  /// A link beside the badges; empty for none. link_clicked() says it was.
  void set_link(const QString& text);
  /// The control, once: at the right.
  void set_control(QWidget* control);
  [[nodiscard]] QWidget* control() const { return control_; }
  /// What's under the words and the control, across the row, once.
  void set_below(QWidget* below);
  [[nodiscard]] QWidget* below() const { return below_; }
  /// The control level with the title, not with the row's middle: one that grows downwards.
  void set_control_on_top();
  /// ⋯ at the row's end, once, after the control. It asks for the row's menu, as a right click does.
  void add_menu_button(const QString& tip);
  /// The bar at its left.
  void set_changed(bool changed);
  [[nodiscard]] bool changed() const { return changed_; }
  /// The reset, saying in `tip` what it goes back to; empty while there's nothing to reset.
  void set_reset(const QString& tip);
  /// Says under the row why a value wasn't taken; empty takes it away.
  void show_error(const QString& text);
  [[nodiscard]] QString error() const;
  /// Lights the row for a moment: it's the one asked for.
  void flash();
  /// The title and the control only, for a popover.
  void set_compact();

 Q_SIGNALS:
  void reset_clicked();
  void link_clicked();
  /// The row's menu, under `anchor`.
  void menu_asked(QWidget* anchor);

 protected:
  void paintEvent(QPaintEvent* event) override;
  /// On the row: Up and Down to the rows around it, Space turns a switch, Enter goes into the
  /// control. In the control: Escape comes back out to the row.
  void keyPressEvent(QKeyEvent* event) override;
  void focusInEvent(QFocusEvent* event) override;
  void focusOutEvent(QFocusEvent* event) override;
  void contextMenuEvent(QContextMenuEvent* event) override;
  /// Escape in the control: what was being typed goes.
  virtual void give_up() {}

  RowText* title_ = nullptr;
  RowText* line_ = nullptr;
  RowText* key_ = nullptr;  ///< beside the title, when a search found the row by its key alone

 private:
  class Places;
  /// The row `step` rows on (−1 the one before), among those showing; none past the ends.
  [[nodiscard]] RowFrame* neighbor(int step) const;

  Places* places_ = nullptr;
  QWidget* badges_ = nullptr;
  std::vector<RowBadge> shown_badges_;
  QPushButton* link_ = nullptr;
  QLabel* error_ = nullptr;
  QToolButton* reset_ = nullptr;
  QToolButton* more_ = nullptr;
  QWidget* control_ = nullptr;
  QWidget* below_ = nullptr;
  QVariantAnimation* flash_ = nullptr;
  double lit_ = 0;
  bool changed_ = false;
};

/// One setting: its title and what's unusual about it (needs a restart, set by the project, which
/// a link then goes to), its description, and the control its type takes, off while a change here
/// would do nothing. The bar shows while its value isn't the default, the reset while the scope
/// being edited sets it. Why a value wasn't taken shows under it.
class SettingRow final : public RowFrame {
  Q_OBJECT

 public:
  SettingRow(const settings::Spec& spec, RowHost& host, QWidget* parent);

  [[nodiscard]] const settings::Spec& spec() const { return spec_; }
  /// Reads its value again: it changed elsewhere, or the scope being edited did.
  void refresh();
  /// Whether the scope being edited sets it (and Reset would take it out).
  [[nodiscard]] bool set_here() const { return set_here_; }
  /// A row in a popover: the title and the control, the description in the title's tooltip, no
  /// menu.
  void set_compact();
  /// Marks what a search found in its title and description (`words`, lowercase); its key shows
  /// beside the title when a word is only there.
  void highlight(const QStringList& words);

 protected:
  void give_up() override;

 private:
  void build_control();
  void build_number();
  void build_text();
  void build_color();
  void build_choice(const std::vector<std::string>& values);
  /// Sets the value a control holds. What was typed stays when it isn't taken.
  void commit(const settings::Value& value);
  /// Says why what's typed isn't taken, its field framed in red; empty takes both away.
  void refuse(const QString& why);
  void update_badges(const settings::Resolved& resolved);

  const settings::Spec& spec_;
  RowHost& host_;
  QLineEdit* typed_ = nullptr;  ///< the field a value is typed into, where there's one
  QWidget* framed_ = nullptr;   ///< what has the frame round it, where that isn't the field
  bool refused_ = false;        ///< what's typed there wasn't taken
  /// Shows a value in the control without it reporting a change.
  std::function<void(const settings::Value&)> show_;
  std::function<QString()> says_;  ///< what the window's own editor holds, in the description's place
  bool set_here_ = false;
  bool refreshing_ = false;
};

/// A card under its heading: its rows one under another with a hairline between, the advanced
/// ones folded behind "Show N advanced" at its foot until it's opened.
class SettingsCard final : public QWidget {
  Q_OBJECT

 public:
  SettingsCard(const QString& title, QWidget* parent);

  [[nodiscard]] QString title() const;
  /// A row; a folded one shows only while the card is open.
  void add(SettingRow* row, bool folded);
  [[nodiscard]] const std::vector<SettingRow*>& rows() const { return rows_; }
  [[nodiscard]] int folded_count() const { return static_cast<int>(folded_.size()); }
  /// Opens (or closes) the fold.
  void set_open(bool open);
  [[nodiscard]] bool is_open() const { return open_; }
  /// Lays the hairlines and the fold out again once every row is added.
  void finish();
  /// Something above the rows, inside the card (the code font's sample).
  void insert_top(QWidget* widget);
  /// A row of another kind (Your changes' old → new), after the rest.
  void add_widget(QWidget* widget);
  /// A link at the heading's right ("Go to page"): connect its clicked().
  QPushButton* add_link(const QString& text);
  /// A number beside the heading (a search's matches on the page).
  void set_count(int n);
  /// A quiet line beside the heading (Ghidra's name for it), cut short where there's no room.
  void set_note(const QString& text);
  /// An icon before the heading (Home's cards, their sections').
  void set_icon(std::string_view name);
  /// Its fold holds the rest of a search's matches, "4 more in Listing", not advanced rows.
  void fold_as_more(const QString& where);

 Q_SIGNALS:
  void opened(bool open);

 private:
  RowText* heading_ = nullptr;
  QLabel* count_ = nullptr;
  QString more_in_;
  QHBoxLayout* head_ = nullptr;
  QWidget* frame_ = nullptr;
  QVBoxLayout* rows_layout_ = nullptr;
  QToolButton* fold_ = nullptr;
  std::vector<SettingRow*> rows_;
  std::vector<SettingRow*> folded_;
  bool open_ = false;
};

}  // namespace geryon::ui::settings_window
