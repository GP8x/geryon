#pragma once

#include <QAbstractButton>
#include <QColor>
#include <QFrame>
#include <QPointer>
#include <QPushButton>
#include <QStackedWidget>
#include <QFont>
#include <QKeySequence>
#include <QString>
#include <QWidget>

#include <array>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/ui_core/design.hh"

class QAction;
class QButtonGroup;
class QMenu;
class QLabel;
class QPainter;
class QRectF;
class QResizeEvent;
class QPushButton;
class QTimer;
class QToolButton;
class QVariantAnimation;
class QVBoxLayout;

namespace geryon::ui {

/// What a chip, a badge or a message is about, each with its theme color.
enum class Tone : std::uint8_t { Neutral, Accent, Ai, Success, Warning, Error };

/// The theme token a tone is drawn in ("ui.accent" …; Neutral: "ui.text").
[[nodiscard]] std::string_view tone_token(Tone tone);
/// `over` laid on `under` at `alpha` (0 to 1), opaque: a tint of a color on a surface.
[[nodiscard]] QColor blend(const QColor& over, const QColor& under, double alpha);
/// A count, short, as tokens are told: 310, 2.1k, 120k, 1.48M.
[[nodiscard]] QString short_count(qint64 n);
/// What something used, as every place says it: "12.3k tokens · $0.042 · 3:10", its budget with it
/// ("12.3k of 200k tokens"); a cost below zero or a time below zero isn't known, and isn't said.
[[nodiscard]] QString usage_line(qint64 tokens, qint64 budget = 0, double cost = -1, qint64 ms = -1);
/// A highlight behind a token in code (the name under the cursor, a pin): `box` filled with
/// softly rounded corners.
void fill_token(QPainter& p, const QRectF& box, const QColor& color);
/// The cursor's line in code: the band, and the accent's bar down its left edge.
void fill_current_line(QPainter& p, const QRectF& row, const QColor& band, const QColor& accent);

/// `base` in a text role's size and weight (the type scale in geryon/ui_core/design.hh).
[[nodiscard]] QFont role_font(TextRole role, const QFont& base);
/// Gives a widget a text role over the font it has.
void set_text_role(QWidget* w, TextRole role);

/// An on/off switch, for a setting that takes effect at once. (A check box stays the control
/// for an item in a list.) Checkable; toggled() reports the change.
class Switch : public QAbstractButton {
  Q_OBJECT
 public:
  explicit Switch(QWidget* parent = nullptr);
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;
  void enterEvent(QEnterEvent* event) override;
  void leaveEvent(QEvent* event) override;

 private:
  bool hover_ = false;
};

/// A chip's font for a base font (small text), its size for a text, and the chip drawn in `box`
/// over `surface`: for widgets and delegates alike.
[[nodiscard]] QFont chip_font(const QFont& base);
[[nodiscard]] QSize chip_size(const QString& text, const QFont& base);
void paint_chip(QPainter& p, const QRectF& box, const QString& text, Tone tone, const QFont& base, const QColor& surface);
/// The same tinted by a color of the user's (a group's, say): the text stays the text's color.
void paint_chip(QPainter& p, const QRectF& box, const QString& text, const QColor& tint, const QFont& base, const QColor& surface);

/// A short label in a rounded, tinted capsule: a tag, a kind, a state.
class Chip : public QWidget {
  Q_OBJECT
 public:
  explicit Chip(QString text, Tone tone = Tone::Neutral, QWidget* parent = nullptr);
  void set_text(const QString& text);
  void set_tone(Tone tone);
  [[nodiscard]] const QString& text() const { return text_; }
  [[nodiscard]] Tone tone() const { return tone_; }
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  QString text_;
  Tone tone_;
};

/// What a program item is, shown as one letter in a square of its color (kind.* tokens): the
/// same mark in every table, list, card and tab.
enum class Kind : std::uint8_t { Function, Thunk, Import, Label, Data, String, Struct, Enum, Type, Parameter, Variable, Namespace, Command };
[[nodiscard]] QString kind_letter(Kind kind);
[[nodiscard]] std::string_view kind_token(Kind kind);
/// Draws a kind's mark in `box` (a square), over `surface`, for delegates and widgets alike.
void paint_kind_mark(QPainter& p, const QRectF& box, Kind kind, const QFont& font, const QColor& surface);

/// A kind's mark as a widget, at the size of an icon in a row.
class KindMark : public QWidget {
  Q_OBJECT
 public:
  explicit KindMark(Kind kind, QWidget* parent = nullptr);
  [[nodiscard]] Kind kind() const { return kind_; }
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  Kind kind_;
};

/// The logo's motif: code drawn as rounded blocks, a line of code a row of them. Sizes are in
/// block heights: a block `width` long, rows kMotifPitch apart, blocks kMotifGap apart. The
/// token is a color (ui.motif_1 to ui.motif_3; ui.motif_plain for blocks in no color).
struct MotifBlock {
  double width = 1;
  std::string_view token = "ui.motif_plain";
};
struct MotifRow {
  double indent = 0;
  std::vector<MotifBlock> blocks;
};
inline constexpr double kMotifGap = 0.45;
inline constexpr double kMotifPitch = 2.0;
/// How much room `rows` take with blocks `height` px tall.
[[nodiscard]] QSizeF motif_size(std::span<const MotifRow> rows, double height);
/// Paints `rows` with their top left at `origin`, each block's color at `level` (0 to 1) over
/// `surface`.
void paint_motif(QPainter& p, QPointF origin, double height, std::span<const MotifRow> rows, const QColor& surface, double level = 1);

/// A few lines of the motif as a picture: what an empty state or a skeleton shows.
class Blocks : public QWidget {
  Q_OBJECT
 public:
  explicit Blocks(std::vector<MotifRow> rows, double height = 6, QWidget* parent = nullptr);
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  std::vector<MotifRow> rows_;
  double height_;
};

/// Work under way, in place of a spinner: the logo's three blocks, lighting in turn. With
/// appearance.motion none they stand still, all three lit. It moves only while shown.
class ProgressMark : public QWidget {
  Q_OBJECT
 public:
  explicit ProgressMark(QWidget* parent = nullptr);
  [[nodiscard]] QSize sizeHint() const override;
  /// How lit each block is now, 0 to 1.
  [[nodiscard]] std::array<double, 3> levels() const;
  [[nodiscard]] bool moving() const;

 protected:
  void paintEvent(QPaintEvent* event) override;
  void showEvent(QShowEvent* event) override;
  void hideEvent(QHideEvent* event) override;

 private:
  QVariantAnimation* turn_ = nullptr;
  double phase_ = 0;  ///< 0 to 3, round: the lit point moving along the blocks
};

/// A count in a filled pill, on a rail button or a tab ("3", "99+").
class Badge : public QWidget {
  Q_OBJECT
 public:
  explicit Badge(int count = 0, Tone tone = Tone::Accent, QWidget* parent = nullptr);
  void set_count(int count);
  [[nodiscard]] int count() const { return count_; }
  /// What the badge shows: the count, or "99+" above 99.
  [[nodiscard]] static QString label(int count);
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  int count_;
  Tone tone_;
};

/// A key sequence drawn as key caps: Ctrl, Shift and the key, each in its own cap.
class KeyCaps : public QWidget {
  Q_OBJECT
 public:
  explicit KeyCaps(const QKeySequence& keys, QWidget* parent = nullptr);
  void set_keys(const QKeySequence& keys);
  /// The caps a sequence is drawn as, in the platform's names ("Ctrl", "Shift", "K"; chords
  /// separated by an empty string).
  [[nodiscard]] static QStringList caps(const QKeySequence& keys);
  [[nodiscard]] QSize sizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  QStringList caps_;
};

/// Key caps painted at `origin` (their top left) in `font`: a face, its deeper bottom edge and the
/// key's name. How much room they take.
void paint_key_caps(QPainter& p, QPointF origin, double height, const QStringList& caps, const QFont& font, const QColor& face, const QColor& edge,
                    const QColor& ink);
[[nodiscard]] QSizeF key_caps_size(const QStringList& caps, const QFont& font);

/// A button for an action: its words and, after them, its keys as caps. Pressing it triggers the
/// action, and it is enabled while the action is. A primary one is filled with the accent.
class ActionButton : public QPushButton {
  Q_OBJECT
 public:
  explicit ActionButton(QAction* action, bool primary = false, QWidget* parent = nullptr);
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override { return sizeHint(); }
  [[nodiscard]] QAction* action() const { return action_; }
  [[nodiscard]] const QStringList& caps() const { return caps_; }

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  QPointer<QAction> action_;
  QStringList caps_;
};

/// One block of a line not here yet: as wide as so many characters, in a theme token.
struct SkeletonBlock {
  double chars = 4;
  std::string_view token = "ui.motif_plain";
};
/// A line not here yet: its indent in characters and its blocks, a character apart.
struct SkeletonLine {
  double indent = 0;
  std::vector<SkeletonBlock> blocks;
};
/// Lines not here yet, from `origin`: rounded blocks half as tall as the letters' room (`letters`,
/// a line's height or less), in their tokens, dimmed into `surface`, lighter where the shimmer's
/// band is (0 to 1 across `width`; below 0 for none).
void paint_skeleton(QPainter& p, QPointF origin, double char_width, double line_height, double letters, std::span<const SkeletonLine> lines,
                    const QColor& surface, double band, double width);

/// A skeleton's shimmer: a band crossing it again and again while its widget is shown, the way
/// the work-under-way mark turns; none while motion is off.
class Shimmer : public QObject {
  Q_OBJECT
 public:
  /// Repaints `target` as the band moves.
  explicit Shimmer(QWidget* target);
  void start();
  void stop();
  /// Where the band is, 0 to 1 across; -1 when it isn't moving.
  [[nodiscard]] double band() const;

 private:
  QWidget* target_;
  QVariantAnimation* run_ = nullptr;
};

/// A button that starts work and shows how far it has got: a line along its foot filling with the
/// accent once the work has run 0.3 s, moving to and fro while how far isn't known.
class ProgressButton : public QPushButton {
  Q_OBJECT
 public:
  explicit ProgressButton(const QString& text, QWidget* parent = nullptr);
  /// 0 to 1 done, below 0 for not known; nullopt when the work's over.
  void set_progress(std::optional<double> done);
  [[nodiscard]] std::optional<double> progress() const { return done_; }
  /// Whether the line is drawn: work under way for 0.3 s.
  [[nodiscard]] bool showing_progress() const { return done_.has_value() && shown_; }

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  std::optional<double> done_;
  bool shown_ = false;
  QTimer* after_ = nullptr;
  QVariantAnimation* sweep_ = nullptr;
};

/// What an empty state draws above its words: the logo's blocks as code, a table, a tree, a
/// search over lines, or a listing.
enum class EmptyPicture : std::uint8_t { Code, Table, Tree, Search, Listing };

/// What a pane shows when it has nothing to show: a picture from the logo's blocks, what would
/// be here, a sentence on how to get it, and the next action or two with their keys. Or, while
/// something is on its way, the working mark and what is being done.
class EmptyState : public QWidget {
  Q_OBJECT
 public:
  explicit EmptyState(QWidget* parent = nullptr);
  /// Nothing here. The actions become buttons in order, the first filled when `primary`.
  void set_empty(EmptyPicture picture, const QString& title, const QString& text = {}, const QList<QAction*>& actions = {}, bool primary = true);
  /// Work under way.
  void set_working(const QString& title, const QString& text = {});
  [[nodiscard]] QString title() const;
  [[nodiscard]] QString text() const;
  [[nodiscard]] bool working() const { return working_; }
  [[nodiscard]] EmptyPicture picture() const { return picture_kind_; }
  /// Whether the picture (or, at work, the mark) and the sentence are shown: room for them.
  [[nodiscard]] bool showing_picture() const;
  [[nodiscard]] bool showing_text() const;
  [[nodiscard]] QList<ActionButton*> buttons() const;
  /// As small as a pane gets: what doesn't fit isn't shown.
  /// It takes the room it is given and fits itself to it: what it shows inside never asks for more,
  /// so a scroll area around it (a dock's) settles.
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, 0}; }
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] bool hasHeightForWidth() const override { return false; }

 protected:
  void resizeEvent(QResizeEvent* event) override;

 private:
  /// The words wrapped to the room there is; in a short pane the picture goes, then the sentence.
  void fit();
  void fit_once();
  class Picture;
  Picture* picture_ = nullptr;
  ProgressMark* mark_ = nullptr;
  QLabel* title_ = nullptr;
  QLabel* text_ = nullptr;
  QWidget* actions_ = nullptr;
  EmptyPicture picture_kind_ = EmptyPicture::Code;
  bool working_ = false;
  bool shown_ = false;              ///< set_empty has laid it out once
  QList<QAction*> shown_actions_;   ///< the actions it was given, for telling the same again
  bool shown_primary_ = true;
  bool fitting_ = false;  ///< in fit(): what it shows and hides lays it out again
  bool refit_ = false;    ///< resized while fitting: fit again at the new size
};

/// A bar across the top of a view: an icon, what it has to say, and what can be done about it as
/// buttons, the first filled; a quiet last one (Not now) when `quiet_last`.
class NoticeBar : public QFrame {
  Q_OBJECT
 public:
  NoticeBar(std::string_view glyph, const QString& title, const QString& text, const QList<QAction*>& actions, bool quiet_last = true, QWidget* parent = nullptr);
  [[nodiscard]] QString title() const;
  [[nodiscard]] QString text() const;
  [[nodiscard]] QList<ActionButton*> buttons() const;

 private:
  QLabel* title_ = nullptr;
  QLabel* text_ = nullptr;
};

/// A tab drawn flat, as the Assistant's sections are: an icon and a name, a soft fill on the one
/// in front, and after the name a count in a tone's pill while there's one. Squeezed below its
/// width it drops its icon. Checkable; the keyboard reaches it with Tab.
class FlatTab : public QAbstractButton {
  Q_OBJECT
 public:
  explicit FlatTab(const QString& text, std::string_view icon_name = {}, QWidget* parent = nullptr);
  /// The count after the name (none at 0), in `tone`'s pill.
  void set_count(int count, Tone tone = Tone::Ai);
  [[nodiscard]] int count() const { return count_; }
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  [[nodiscard]] QSize badge_size() const;
  std::string icon_name_;
  int count_ = 0;
  Tone tone_ = Tone::Ai;
};

/// A thin bar of how much of a budget is spent, in the colors of the ring beside Send.
class BudgetBar : public QWidget {
 public:
  explicit BudgetBar(QWidget* parent = nullptr);
  void set(double fraction);
  [[nodiscard]] double fraction() const { return fraction_; }

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  double fraction_ = 0;
};

/// A chip that's a button: a filter on or off ("Names 4", "≥ 80 %"), in the AI's tint while on.
/// Checkable; the keyboard reaches it with Tab.
class ChipButton : public QAbstractButton {
  Q_OBJECT
 public:
  explicit ChipButton(const QString& text, std::string_view icon_name = {}, QWidget* parent = nullptr);
  /// Clicked, it opens `menu` under it, and isn't checkable.
  void set_menu(QMenu* menu);
  [[nodiscard]] QSize sizeHint() const override;

 private:
  std::string icon_;
  QMenu* menu_ = nullptr;

 protected:
  void paintEvent(QPaintEvent* event) override;
};

/// Flat tabs side by side (icon name, label), exclusive in `group`, the first checked. Ids are
/// the indices.
[[nodiscard]] QWidget* flat_tabs(const std::vector<std::pair<std::string_view, QString>>& tabs, QWidget* parent, QButtonGroup*& group);

/// A pane's content, or its empty state in its place.
class EmptyStack : public QStackedWidget {
  Q_OBJECT
 public:
  explicit EmptyStack(QWidget* content, QWidget* parent = nullptr);
  void show_content();
  void show_empty(EmptyPicture picture, const QString& title, const QString& text = {}, const QList<QAction*>& actions = {}, bool primary = true);
  void show_working(const QString& title, const QString& text = {});
  [[nodiscard]] EmptyState* state() const { return state_; }
  [[nodiscard]] QWidget* content() const { return content_; }
  [[nodiscard]] bool showing_content() const { return currentWidget() == content_; }

 private:
  QWidget* content_ = nullptr;
  EmptyState* state_ = nullptr;
};

/// A segment of the status bar: an icon, what it says and a quieter part after it. A button that
/// opens what it names. It shows while the status bar has it in use and it has something to say,
/// with a hairline at its left when another is shown before it.
class StatusSegment : public QAbstractButton {
  Q_OBJECT
 public:
  explicit StatusSegment(QWidget* parent = nullptr);
  /// The icon, by name, and the token it is drawn in; an empty name for none.
  void set_glyph(std::string glyph, std::string tone = "ui.status_text");
  /// What it says, a quieter part after it ("+0x30") and the text's token. Empty says nothing.
  void set_content(const QString& text, const QString& quiet = {}, std::string tone = "ui.status_text");
  void clear_content() { set_content({}); }
  [[nodiscard]] const QString& quiet() const { return quiet_; }
  /// What it says in this font, not the status bar's (an address in the code font).
  void set_text_font(const QFont& font);
  /// Its text takes at most this many px, its middle cut where it's longer (0: as long as it is):
  /// for one that says a name, which may be very long.
  void set_most(int px) {
    if (most_ == px) return;
    most_ = px;
    updateGeometry();
    update();
  }
  /// Whether the status bar shows it (it still hides while it has nothing to say).
  void set_in_use(bool on);
  [[nodiscard]] bool in_use() const { return in_use_; }
  /// A hairline at its left, between it and the segment before it.
  void set_divided(bool on);
  [[nodiscard]] bool divided() const { return divided_; }
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override { return sizeHint(); }
  /// What it leaves out where the bar has no room for everything: the quiet part, or all of it.
  /// Nothing is ever cut in the middle.
  enum class Give : std::uint8_t { Nothing, Quiet, Whole };
  void set_give(Give give);
  [[nodiscard]] Give give() const { return give_; }
  /// How wide it is when it leaves that out, its text at most `most` px (without it, as it's set
  /// to be); 0 where it isn't shown at all.
  [[nodiscard]] int width_giving(Give give, std::optional<int> most = {}) const;

 Q_SIGNALS:
  /// It was shown or hidden: the segments' hairlines are placed again.
  void shown_changed();

 protected:
  /// Whether it has something to say; by default, a text.
  [[nodiscard]] virtual bool has_content() const { return !text().isEmpty(); }
  /// Shows or hides it as in_use() and has_content() say.
  void refresh_shown();
  /// The hover fill and the hairline; what's inside starts at inner().left().
  void paint_frame(QPainter& p);
  [[nodiscard]] QRect inner() const;
  void paintEvent(QPaintEvent* event) override;
  void enterEvent(QEnterEvent* event) override;
  void leaveEvent(QEvent* event) override;

 private:
  std::string glyph_, glyph_tone_ = "ui.status_text", tone_ = "ui.status_text";
  QString quiet_;
  std::optional<QFont> text_font_;
  int most_ = 0;
  Give give_ = Give::Nothing;
  bool in_use_ = true, divided_ = false, hover_ = false;
};

/// At appearance.motion all, `w` comes in as it shows: faded up from nothing (a window by its
/// opacity, a widget in a window by an opacity effect), and given `from`, moved in from that far
/// off its place. At any other level nothing moves. Nothing of it outlasts it: at the end the
/// widget is as if it had simply shown, and one moved meanwhile (placed again) stops sliding.
void motion_in(QWidget* w, Motion m = Motion::Standard, QPoint from = {});

/// A card that floats beside what opened it, with a shadow: a popover. A click outside or Escape
/// closes it, and it goes once closed. Its contents go in body().
class Popover : public QWidget {
  Q_OBJECT
 public:
  explicit Popover(QWidget* anchor);
  [[nodiscard]] QVBoxLayout* body() const { return body_; }
  /// Its contents set in from its frame, as a card's are (the first call makes it): what most
  /// popovers want, rather than body(), which goes to the frame's edge.
  [[nodiscard]] QVBoxLayout* padded();
  /// Shows it under `anchor`, or over it where there's no room below: its left edge on the
  /// anchor's left, or with Qt::AlignRight its right edge on the anchor's right. Kept on screen,
  /// and there while it's open, whatever becomes of the anchor.
  void open_at(QWidget* anchor, Qt::Alignment align = Qt::AlignLeft);
  /// The same, beside `part` of the anchor (in its coordinates): a cell of a grid.
  void open_at(QWidget* anchor, const QRect& part, Qt::Alignment align = Qt::AlignLeft);
  /// The card, without the room round it for the shadow.
  [[nodiscard]] QRect card() const;

 protected:
  void paintEvent(QPaintEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;

 private:
  [[nodiscard]] QPoint place_at(const QWidget* anchor, const QRect& part, Qt::Alignment align) const;
  struct At {
    QPointer<QWidget> anchor = {};
    QRect part = {};
    Qt::Alignment align = {};
  };
  At at_;  ///< where it was opened
  QVBoxLayout* body_ = nullptr;
};

/// Keeps the wheel for the page that's scrolled: a combo box, a spin box or a slider in `inside`
/// (itself too) turns only once it has the keyboard, not as the pointer passes over it.
void guard_wheels(QWidget* inside);

/// Every control in every state in each theme: what the style sheet and the components above
/// draw, in one scrolling window (`geryon --gallery`, and the tests' and screenshots' subject).
[[nodiscard]] QWidget* make_component_gallery(QWidget* parent = nullptr);

/// A tooltip's card: what a control does and its keys ("Go to anything  Ctrl P"). Buttons whose
/// command has keys show their tooltip as one; the gallery shows one as it is.
class TipCard : public QWidget {
  Q_OBJECT
 public:
  TipCard(const QString& text, const QKeySequence& keys, QWidget* parent = nullptr);
  [[nodiscard]] QString text() const;
  [[nodiscard]] QKeySequence keys() const { return keys_; }

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  QLabel* label_ = nullptr;
  QKeySequence keys_;
};

/// A short note after something was done, with one way back ("Saved heap_lists  Undo"). pop()
/// floats one at the bottom of a window, where it goes by itself after a few seconds, never
/// while the pointer is on it.
class Toast : public QWidget {
  Q_OBJECT
 public:
  static constexpr int kDefaultMs = 6000;
  static constexpr int kWidestToast = 90;  ///< in letters, about: past it the words wrap
  /// Closes the toast up in `window`; false without one.
  static bool dismiss_newest(QWidget* window);

  /// `text`: what happened, and if there's more to say, on a line of its own why.
  explicit Toast(const QString& text, Tone tone = Tone::Success, QWidget* parent = nullptr);
  /// The way back: pressing it does `act` and closes the toast.
  void set_action(const QString& label, std::function<void()> act);
  /// A second button after the first (Undo, then Open Settings); it too closes the toast.
  void add_action(const QString& label, std::function<void()> act);
  /// How long it stays once shown; 0 keeps it until it is closed.
  void set_duration(int ms);
  [[nodiscard]] QString text() const;
  [[nodiscard]] QPushButton* action_button() const { return action_; }
  [[nodiscard]] QToolButton* close_button() const { return close_; }
  [[nodiscard]] bool counting() const;
  /// The card's frame inside the widget (round it is room for its shadow).
  [[nodiscard]] QRect card() const;

  /// Floats a toast at the bottom of `window`, over its content, in place of one shown there
  /// before. It deletes itself when it goes.
  static Toast* pop(QWidget* window, const QString& text, Tone tone = Tone::Success, const QString& action = {},
                    std::function<void()> act = {});

 protected:
  void paintEvent(QPaintEvent* event) override;
  void showEvent(QShowEvent* event) override;
  void enterEvent(QEnterEvent* event) override;
  void leaveEvent(QEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void place();
  void finish();

  QLabel* label_ = nullptr;
  QPushButton* action_ = nullptr;
  QToolButton* close_ = nullptr;
  QTimer* timer_ = nullptr;
  std::function<void()> act_;
  Tone tone_;
  int duration_ = 0;
  bool floating_ = false;
};

}  // namespace geryon::ui
