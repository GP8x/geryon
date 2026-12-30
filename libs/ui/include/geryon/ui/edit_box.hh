#pragma once

#include <QFrame>
#include <QPointer>
#include <QRect>
#include <QString>
#include <QStringList>

#include <functional>
#include <optional>
#include <utility>
#include <vector>

class QCheckBox;
class QGridLayout;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTabBar;

namespace geryon::ui {

class FormDialog;
class KeyHints;

/// The small box that edits open at the cursor: Enter applies, Esc cancels, and why something
/// won't do is said under the field it's about, so it can be put right. It sits over its view
/// rather than in a window of its own, under the row it's about (over it, where there's no room
/// below) as the view scrolls. It goes when the focus leaves it, unless something was typed: then
/// it waits, a dot in its title, until it's finished or canceled, and the next edit brings it back
/// to the front (bring_back()). set_window() has it open as a dialog instead.
class EditBox : public QFrame {
  Q_OBJECT

 public:
  /// Why what was typed won't do, and the field that's wrong: none for the box's only field, or
  /// for all of them together. Empty: it's done.
  struct Refusal {
    Refusal() = default;
    Refusal(QString words, QWidget* at = nullptr, QString more = {}) : why(std::move(words)), field(at), details(std::move(more)) {}  // NOLINT(google-explicit-constructor)
    QString why;
    QWidget* field = nullptr;
    QString details;  ///< more than a line's worth, for the pointer over it
  };
  using Apply = std::function<Refusal()>;

  /// What it's called: words, with %1, %2 … for names, addresses and code, drawn in the code font.
  struct Title {
    QString words;
    QStringList code;
    [[nodiscard]] QString plain() const;
  };

  /// `act` is what its button does, and says: "Rename", "Set".
  EditBox(QWidget* parent, const Title& title, const QString& act);

  // --- Its rows: the labels in one column, the fields in the next -------------------------------

  /// A field for code (a name, an address, a value), in the code font.
  QLineEdit* add_line(const QString& label, const QString& text);
  /// A field for words, in the interface's font.
  QLineEdit* add_words(const QString& label, const QString& text);
  /// A tick. Those added one after another stand in columns.
  QCheckBox* add_check(const QString& label, bool on);
  /// How many columns the ticks added after this stand in: two unless told.
  void set_check_columns(int columns) { check_columns_ = columns; }
  /// A field of several lines of words, which grows with its text.
  QPlainTextEdit* add_text(const QString& text);
  QTabBar* add_tabs(const std::vector<QString>& names);
  /// Any other widget: beside `label` (which may be empty), or across the box without one.
  void add_widget(QWidget* widget, const QString& label = {});
  /// A quiet line under `field`: what it takes, or what's typed comes to. Empty: none.
  void set_note(const QWidget* field, const QString& note);
  /// How wide it is where the view has the room.
  void set_width(int width);
  /// For a line of code that needs it: a signature.
  static constexpr int kWide = 600;
  static constexpr int kText = 460;

  // --- What it does ----------------------------------------------------------------------------

  void set_apply(Apply apply) { apply_ = std::move(apply); }
  /// Says as it's typed, once the typing rests for `rest` ms, why `field`'s text won't do.
  void check_as_typed(QLineEdit* field, std::function<Refusal(const QString& text)> check, int rest = 350);
  /// The same at once, for when something other than the text changed.
  void check_now(QLineEdit* field);
  /// Says why `field`'s text won't do, under it: the button waits until something else is typed.
  void refuse(const Refusal& refusal);
  /// What Shift+Enter does in a line, for edits that can be guesses.
  void set_apply_guess(Apply apply);
  /// What Ctrl+Enter does: goes on to a fuller form of the edit, saying so as `what`.
  void set_more(const QString& what, std::function<void()> more);

  /// Whether something has been typed or changed since it opened. A box whose fields stand for
  /// more than they show says so itself.
  [[nodiscard]] bool changed() const;
  void set_changed(std::function<bool()> changed) { changed_ = std::move(changed); }

  // --- Where it is -----------------------------------------------------------------------------

  /// The row it's about, in its parent's coordinates, its left edge at the cursor: the box keeps
  /// beside it as the view scrolls, at the view's edge once it's out of sight. It's asked as the
  /// view is painted, so it must not paint the view to answer.
  void set_anchor(std::function<std::optional<QRect>()> anchor) { anchor_ = std::move(anchor); }
  /// Scrolls the view by some rows, for when there's room neither under the row nor over it.
  void set_scroll(std::function<void(int rows)> scroll) { scroll_ = std::move(scroll); }
  /// Opens as a dialog over `window`, with the same rows.
  void set_window(QWidget* window) { window_ = window; }

  /// Shows it, the first field taking the keys.
  void open();
  /// The same with no row to keep to: at `at`, in its parent's coordinates.
  void open_at(QPoint at);
  /// Lays it out for what it holds now, and puts it where it goes: no wider than its view, and
  /// never over the row it's about while there's room beside it.
  void fit();

  void accept();
  void accept_guess();
  void cancel();

  /// The box open over `host` (a view's viewport), if any.
  [[nodiscard]] static EditBox* over(const QWidget* host);
  /// Makes way in `window` for another edit. A box with nothing typed in it closes; one that waits
  /// with something typed comes to the front instead: true, and the other edit isn't to open.
  static bool bring_back(QWidget* window);

 protected:
  bool event(QEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  struct Row {
    QWidget* field = nullptr;
    QLabel* note = nullptr;
    int below = 0;        ///< the grid's row under the field, for what's said about it
    bool across = false;  ///< it takes the labels' column too
  };
  struct Check {
    QLineEdit* field = nullptr;
    std::function<Refusal(const QString& text)> check;
  };

  QLineEdit* add_field(const QString& label, const QString& text, bool code);
  /// `widget` on the grid's next row: beside `label` (which may be empty), or across the box where
  /// that's null. With `takes_focus`, its keys are the box's too.
  void add_row(QWidget* widget, const QString& label, bool takes_focus);
  [[nodiscard]] Row* row_of(const QWidget* field);
  /// What the fields hold, in order.
  [[nodiscard]] QStringList held() const;
  void open_window();
  void take_focus();
  void follow();
  void scroll_clear();
  void grow_text();
  [[nodiscard]] QRect room() const;  ///< the part of its parent it may be in
  [[nodiscard]] QPoint beside(const QRect& row);
  void typed(const QWidget* field);
  void allow();  ///< nothing's refused any more
  void mark(QWidget* field, bool refused);
  void hold(bool on);
  void show_waiting(bool on);
  void come_back();
  void update_hint();
  void run(const Apply& apply);
  void finish();

  Title title_;
  QString act_words_;
  std::function<bool()> changed_;
  std::function<std::optional<QRect>()> anchor_;
  std::function<void(int)> scroll_;
  QPointer<QWidget> window_;     ///< it opens as a dialog over this
  QPointer<FormDialog> dialog_;  ///< the dialog it's in
  QPointer<QWidget> keys_;       ///< the view's widget with the keys while it waits
  QStringList opened_;           ///< what the fields held as it opened
  QRect row_;                    ///< the row it's about, as last said
  int width_ = 360;
  int check_columns_ = 2;
  bool under_ = true;            ///< it's under its row rather than over it
  bool following_ = false;
  bool finishing_ = false;
  QString more_words_;
  Apply apply_;
  Apply apply_guess_;
  std::function<void()> more_;

  QGridLayout* grid_ = nullptr;
  std::vector<Row> rows_;
  std::vector<Check> checks_as_typed_;
  int next_ = 0;                 ///< the grid's next free row
  QWidget* heading_ = nullptr;
  QLabel* title_text_ = nullptr;
  QWidget* waiting_ = nullptr;   ///< the title's dot
  QWidget* checks_ = nullptr;    ///< what holds the ticks being added
  QPlainTextEdit* text_ = nullptr;
  QWidget* first_ = nullptr;
  QWidget* error_ = nullptr;     ///< what's refused, under its field
  QLabel* error_mark_ = nullptr;
  QLabel* error_text_ = nullptr;
  QWidget* refused_ = nullptr;   ///< the field marked for it
  QLabel* notice_ = nullptr;     ///< why another edit brought it back
  QWidget* foot_ = nullptr;
  QGridLayout* foot_grid_ = nullptr;
  KeyHints* hint_ = nullptr;
  QWidget* buttons_ = nullptr;
  QPushButton* act_ = nullptr;
};

}  // namespace geryon::ui
