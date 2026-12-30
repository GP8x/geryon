// The frame of the app's dialogs (export, import, archive, analysis options …): the card the
// questions are asked on (messages.hh), grown into a window that can be moved by its header and
// resized by its edges or the grip in its corner. A header (the tile, a title that says what
// will happen, one quiet line of state, Close), a body of any widgets, and a footer: quiet
// secondary acts and a note on the left; Cancel, more buttons and one accent button on the
// right. Enter takes the accent button, or the footer's button that Tab went to; Escape cancels.
// The window behind is dimmed while it's open, and each dialog comes back at its last size.
// Everything in it stands on two lines, 24 px in from the card's sides. It grows by as much as
// its text does (a refusal in the footer, a line under a field), so its rows keep their height.
#pragma once

#include <QColor>
#include <QDialog>
#include <QImage>
#include <QMargins>
#include <QSize>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <functional>

#include "geryon/ui/messages.hh"

class QBoxLayout;
class QFormLayout;
class QHBoxLayout;
class QLabel;
class QLayout;
class QLineEdit;
class QPushButton;
class QTreeWidget;
class QVBoxLayout;

namespace geryon::ui {

class FormDialog : public QDialog {
  Q_OBJECT

 public:
  /// `name` keys the size the dialog is remembered at ("analysis_options", "archive_project");
  /// `size` is its size until it has been resized. Show it with exec(). A height of 0 is a form
  /// of rows': it opens as tall as its content at its width (the width it was left at, if any).
  FormDialog(QWidget* parent, QString name, QSize size);
  ~FormDialog() override;
  /// Beside the window rather than over it: the window isn't dimmed and goes on being used. Show
  /// it with show(), deleted once it's closed.
  void set_beside();
  /// At least as large as `card`, for a form that got more to show than it opened with (several
  /// files where it had one). It isn't the size it's remembered at.
  void grow_to(QSize card);

  // --- The header ---------------------------------------------------------------------------

  /// What will happen, naming the thing ("Archive firmware", "Analyze heap_lists"): the
  /// header's title and the window's.
  void set_title(const QString& title);
  /// One quiet line of state under the title ("38 of 44 analyzers on · last run 2 hours ago,
  /// 4.2 s"); none while empty.
  void set_state(const QString& state);
  [[nodiscard]] QString state() const;
  /// The tile's glyph (an icon() name) and color; the kind's own glyph until set.
  void set_icon(const char* glyph, AskKind kind = AskKind::Question);

  // --- The body -----------------------------------------------------------------------------

  /// Where the content goes, under the header: a column inset from the card's edges.
  [[nodiscard]] QVBoxLayout* body() const { return body_; }
  /// The body runs to the card's edges, for a list beside its details; each part then sets its
  /// own margins (body_margins() are the body's).
  void set_body_flush(bool flush);
  /// The margins of a body that isn't flush.
  [[nodiscard]] static QMargins body_margins();

  // --- The footer ---------------------------------------------------------------------------

  /// The accent button, named for its act ("Archive"): Enter takes it, and it accepts the dialog
  /// once the accept check (if any) allows. Red for an act that loses something: Enter cancels
  /// then. Until it's set, Cancel reads Close and Enter closes.
  QPushButton* set_accept(const QString& text, bool red = false);
  /// Asked when the accent button (or Enter) would accept: false keeps the dialog open (say why
  /// in the dialog first).
  void set_accept_check(std::function<bool()> check) { check_ = std::move(check); }
  /// A plain button on the right, between Cancel and the accent one ("Save options"). It does
  /// nothing by itself: connect its clicked().
  QPushButton* add_button(const QString& text);
  /// A quiet act on the left ("Defaults"), `glyph` (an icon() name) before its words if given;
  /// outlined red with `lose`, for an act that loses something. It does nothing by itself.
  QPushButton* add_secondary(const QString& text, bool lose = false, const char* glyph = nullptr);
  /// A quiet note on the footer's left, after the secondary acts ("Takes about a minute").
  void set_note(const QString& note);
  /// The check line, on the footer's left in place of the note: why the accent button waits
  /// (red, a warning mark before it), the button held while it says so. With `hold` false, a
  /// heads-up that holds nothing (quiet, an info mark before it). Empty: the note again, and the
  /// accent button free.
  void set_check(const QString& text, bool hold = true);
  /// What the form still needs before its act can be done ("Choose a language for zoo.cc"): quiet,
  /// as nothing's wrong, the accent button held meanwhile. Empty: the button free.
  void set_waiting(const QString& text);
  /// What stopped the accent button when it was last pressed: red as a check is, but the button
  /// stays free, as everything's looked at again when it's next pressed. Empty: gone. What's
  /// wrong with one field is said under that field instead (set_field_problem).
  void set_problem(const QString& text);
  /// More about what the check line says, in its tooltip (a path it gives by its last part).
  void set_check_tip(const QString& tip);
  /// A link after what the check line says, to what puts it right ("Set path maps…"). It goes with
  /// the words: the next ones have none.
  void set_check_act(const QString& words, std::function<void()> act);
  /// What the check line says now; empty while it says nothing.
  [[nodiscard]] QString check() const;
  [[nodiscard]] QPushButton* accept_button() const { return accept_; }
  [[nodiscard]] QPushButton* cancel_button() const { return cancel_; }
  /// What the dialog is remembered by.
  [[nodiscard]] const QString& name() const { return name_; }

  void setVisible(bool visible) override;
  void done(int result) override;

 protected:
  bool event(QEvent* event) override;
  void paintEvent(QPaintEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  bool focusNextPrevChild(bool next) override;
  void showEvent(QShowEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;

 private:
  class Header;
  class Edge;
  class Grip;
  /// Shows on the button Enter takes that it does, and keeps the "enter" property (the words of
  /// the button Enter takes) up to date.
  void mark_enter();
  void take_accept();
  /// The first focus, where the form gave none: the body's first field, else its first list or
  /// choice, else the button Enter takes.
  void focus_first();
  void show_check(const QString& text, bool red, bool hold);
  /// The height of what grows with its text at this width: the header and the footer, and the
  /// body of a form of rows.
  [[nodiscard]] int text_height() const;
  /// The least height the window can have at this width without squeezing its rows.
  [[nodiscard]] int least_height() const;
  /// Makes the window taller or lower by as much as its text has become.
  void follow_text();
  /// The check line beside the footer's buttons, or over them where they leave it less than two lines need.
  void seat_check();
  /// The card inside the window, without the room round it for its shadow.
  [[nodiscard]] QRect card_rect() const;
  void place();
  void restore_size();
  void save_size() const;

  QString name_;
  QSize first_size_;
  QSize shown_size_;  ///< the card's size as it was shown: a size left unchanged isn't written back
  int text_height_ = 0;     ///< text_height(), as the window's height last followed it
  int grown_ = 0;           ///< how much taller its text has made it since: not part of the size kept
  bool following_ = false;  ///< it's being resized by its text
  QImage shadow_;     ///< drawn once for a size and color, not at every paint
  QColor shadow_color_;
  QWidget* card_ = nullptr;
  Header* header_ = nullptr;
  QHBoxLayout* head_row_ = nullptr;
  QWidget* tile_ = nullptr;
  QLabel* title_ = nullptr;
  QLabel* state_ = nullptr;
  QVBoxLayout* body_ = nullptr;
  QWidget* footer_ = nullptr;
  QVBoxLayout* foot_rows_ = nullptr;  ///< the check line when it's over the buttons, then foot_
  QHBoxLayout* foot_ = nullptr;
  QHBoxLayout* left_ = nullptr;
  QHBoxLayout* right_ = nullptr;
  QLabel* note_ = nullptr;
  QPushButton* cancel_ = nullptr;
  QPushButton* accept_ = nullptr;
  Edge* edge_ = nullptr;
  Grip* grip_ = nullptr;
  std::function<bool()> check_;
  bool red_ = false;
  bool placed_ = false;
  QWidget* check_line_ = nullptr;  ///< the check line, made when first set
  QLabel* check_mark_ = nullptr;
  QLabel* check_text_ = nullptr;
  QPushButton* check_act_ = nullptr;
  std::function<void()> check_does_;
};

// --- What recurs in a body -----------------------------------------------------------------

/// A filter field ("Filter…" unless `placeholder` says more, as "Filter analyzers"): a search
/// icon before the text, a clear button after it. `list`, when given, follows it: a row hides
/// unless every typed word is in one of its columns' text; a heading (a top-level row with rows
/// under it) that matches shows all of its rows, else it hides with all of them; and Down moves
/// into the list.
[[nodiscard]] QLineEdit* form_filter(QWidget* parent, const QString& placeholder = {}, QTreeWidget* list = nullptr);

/// Makes a list in a form as high as its rows, `least` of them at the least and `most` at the most:
/// it scrolls from there. While it has none it says `empty` in its middle.
void fit_to_rows(QTreeWidget* list, int least, int most, const QString& empty = {});

/// What's wrong with one field, said right under it: small and red after a warning mark, no
/// period, and the field's border red. An empty `why` takes it away, as does the next change to
/// the field's text unless it's said again for that. `field` is the control itself (a line edit
/// in a path_control() too), in a form's rows, a grid or a column.
void set_field_problem(QWidget* field, const QString& why);
/// What set_field_problem() says of `field` now; empty while nothing's wrong.
[[nodiscard]] QString field_problem(const QWidget* field);

/// A group's heading, in small capitals and quiet ("STRINGS AND DATA").
[[nodiscard]] QLabel* form_heading(const QString& text, QWidget* parent);

/// An option: its title with its control at the right, and under both, over the whole width, what
/// it does (quiet, two lines at most, whole in the tooltip; none when empty). The control is a
/// Switch (components.hh) for on and off, choice_control() for one of several values, a spin box
/// for a number, a line edit for text; fields, lists and numbers are all one width. path_control(),
/// for a file or folder, has a line of its own under them.
[[nodiscard]] QWidget* option_row(const QString& title, const QString& description, QWidget* control, QWidget* parent);

/// Rows of a label column and a field beside it (Archive's Name, In and Holds): add them with
/// addRow(label, field), the label's words without a colon. Added to `into`.
[[nodiscard]] QFormLayout* form_rows(QBoxLayout* into);

/// One of several values, shown by `labels`: a segmented choice for two to five short ones, a
/// combo box beyond. `current` is the index chosen at first; `changed` is told each new index.
[[nodiscard]] QWidget* choice_control(const QStringList& labels, int current, QWidget* parent, std::function<void(int)> changed);

/// What "Choose…" asks for: a file to open, a file to write, or a folder.
enum class PathKind : std::uint8_t {
  Open,
  Save,     ///< one that's there is asked about: it's written over
  SaveNew,  ///< one to make: the form says itself where that's there already
  Folder,
};
/// `field` (holding a path) with "Choose…" after it, which asks for a path of `kind` starting at
/// the field's (`filter` as a file dialog's: "Project archives (*.gar)") and puts the one chosen
/// in the field. The field keeps its parent's place: the returned widget holds both.
[[nodiscard]] QWidget* path_control(QLineEdit* field, PathKind kind, const QString& filter = {});

/// Quiet words inside `field`: right after what's typed in it (".gar" after an archive's name)
/// or, with `at_end`, at its right edge ("38 GB free"). The text never runs under them. Change
/// them through the label returned (named "FieldSuffix"); they follow.
[[nodiscard]] QLabel* field_suffix(QLineEdit* field, const QString& text, bool at_end = false);

/// Chips in a row that wraps to the room it has ("37 programs", "4 type archives"), then `trail`
/// quiet after them ("up to 560 MB"); `tips`, by the chips' order, are their tooltips. The chips
/// are Chip widgets, the trail a label named "ChipsTrail".
[[nodiscard]] QWidget* form_chips(const QStringList& chips, const QString& trail, QWidget* parent, const QStringList& tips = {});
/// A layout that lays its items out left to right, a new row where the next one doesn't fit,
/// as tall as that takes for its width: form_chips() row's. Set on `parent`.
QLayout* flow_layout(QWidget* parent);
/// A form_chips() row's chips and trail changed for these.
void set_form_chips(QWidget* row, const QStringList& chips, const QString& trail, const QStringList& tips = {});

}  // namespace geryon::ui
