#pragma once

#include <QAbstractScrollArea>
#include <QFont>
#include <QFontMetricsF>
#include <QJsonObject>
#include <QPainter>
#include <QPointer>
#include <QRegularExpression>
#include <array>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <set>
#include <optional>
#include <vector>

#include "geryon/ui/ai_facts.hh"
#include "geryon/listing/layout.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/hover_cards.hh"
#include "geryon/ui/in_place_edit.hh"
#include "geryon/ui/row_painter.hh"

namespace geryon::listing {
struct Formats;
class ListingModel;
}  // namespace geryon::listing

class QTimer;
class QVariantAnimation;

namespace geryon::ui {

struct Tip;
class FunctionStrip;

class FieldHeader;
class FindBar;
class HoverPopup;
class Indicators;
class LayoutManager;
class ProgramOverlays;

/// What the mouse is on, for the context menu to offer what applies.
enum class ItemKind : std::uint8_t;

/// What a right-click was on, for the context menu.
struct ListingContext {
  ItemKind kind{};  ///< what was clicked, which picks the menu
  bool instruction = false, data = false, undefined = false;
  bool value = false;     ///< data whose value Edit Value can write
  bool string = false;    ///< a string, which Translate works on
  bool token = false;     ///< a name or value that can be highlighted
  bool highlights = false;  ///< one is, by Pin Highlight
  bool link = false;      ///< something to follow
  bool function = false;  ///< inside a function
  bool label = false;     ///< on a label that isn't the primary one
  bool named = false;     ///< at an address with a name of its own
  bool selection = false;
  bool highlight = false;  ///< the program has a Program Highlight
  bool type = false;       ///< a data type's name
  bool ghost = false;      ///< a default name the AI suggests one for
  bool pill = false;       ///< the pill counting the references to the label there
};

/// A mouse gesture as keymaps name it: "Alt+LeftClick", "LeftDoubleClick", "BackClick" …
[[nodiscard]] QString mouse_gesture(Qt::MouseButton button, Qt::KeyboardModifiers modifiers, bool double_click);

/// The theme token a listing style is painted with ("listing.mnemonic" …).
[[nodiscard]] std::string_view style_token(listing::Style s);

/// The listing: each code unit's layout as the formats place its fields, painted at
/// Ghidra's field positions scaled to the code font. Text too long for its field runs on over
/// what's empty beside it, up to the next text, the row's reference pill or the view's edge;
/// what's cut there ends in an ellipsis and shows whole on hover. A comment that isn't whole in
/// its column starts nearer, after its row's own text. Packed fields flow onto more lines in
/// their column. Scrolling follows memory's address index, so huge programs need no pass
/// over every layout.
class ListingView : public QAbstractScrollArea {
  Q_OBJECT

 public:
  ListingView(settings::Store& store, listing::ListingModel& model, QWidget* parent = nullptr);
  ~ListingView() override;

  /// Moves the cursor to the code unit holding `a` and scrolls it into view, remembering
  /// where it was in the navigation history.
  void go_to(program::Address a);
  /// Navigation history (Back / Forward).
  /// The cursor to `a` as another view's moves: no place in the history, no flash, and scrolled
  /// only as far as shows it.
  void sync_to(program::Address a);
  /// The first code unit in view and how many of its rows are scrolled off.
  [[nodiscard]] std::pair<program::Address, int> first_in_view() const { return {top_, top_line_}; }
  /// Scrolls by so many rows, the cursor where it is.
  void scroll_by(int rows) { scroll_lines(rows); }
  [[nodiscard]] bool can_go_back() const { return history_index_ > 0; }
  [[nodiscard]] bool can_go_forward() const { return history_index_ + 1 < static_cast<int>(history_.size()); }
  void go_back();
  void go_forward();
  /// Next and Previous Function in History (NavigationHistoryPlugin): the nearest place
  /// that way in a function other than the cursor's. False where there's none.
  bool go_to_function_in_history(bool forward);
  [[nodiscard]] bool has_function_in_history(bool forward) const;
  /// Clear History: the places gone to forgotten.
  void clear_history();
  [[nodiscard]] program::Address cursor_address() const { return cursor_.address; }
  /// Says where the cursor is again (location_changed): for a status bar that follows this view now.
  void tell_location();
  /// The flash on the line a jump lands on (appearance.motion): its strength, 1 as it lands to
  /// 0 once it has gone, and where it is.
  [[nodiscard]] double flash_level() const { return flash_level_; }
  [[nodiscard]] program::Address flash_address() const { return flash_at_; }
  /// The byte the cursor is on (BytesFieldLocation.getAddressForByte): in the Bytes field the
  /// byte under it, elsewhere the cursor's address.
  [[nodiscard]] program::Address cursor_byte_address();
  /// The Data Type Preview's values at a byte, for the card over the Bytes field and undefined
  /// data.
  using ValueHover = std::function<std::optional<CardPart>(const listing::ListingModel*, program::Address)>;
  void set_value_hover(ValueHover provider) { value_hover_ = std::move(provider); }
  /// Shows provenance on names with these.
  void set_indicators(Indicators* indicators);
  /// Draws the program's overlays: each layer over its rows' background, the topmost in
  /// the marker margin and down the overview bar, and coverage's frontier blocks.
  void set_overlays(ProgramOverlays* overlays);
  [[nodiscard]] ProgramOverlays* overlays() const;
  /// What the overview bar's overlay strip showed at a pixel row, as last painted (for tests).
  [[nodiscard]] std::optional<QColor> overview_mark(int row) const;
  /// The overview bar's pixel row as last painted: what that stretch holds, and whether it's
  /// marked as not saved (for tests).
  [[nodiscard]] std::optional<std::pair<listing::ListingModel::AddressType, bool>> overview_row(int row) const;
  /// How wide the overview bar along the viewport's right edge is, in pixels (0 in a preview).
  [[nodiscard]] int overview_bar_width() const { return static_cast<int>(overview_width()); }
  /// Where an edit box for the cursor goes, in the viewport.
  [[nodiscard]] QPoint cursor_point();
  /// The same, worked out from the rows as they're scrolled, with nothing painted for it: over the
  /// view (a negative height) or under it where the cursor's row is out of sight.
  [[nodiscard]] QPoint cursor_place();
  /// Where what's selected in view is, in the viewport; empty if none of it is.
  [[nodiscard]] QRect selection_place();
  /// Takes a hover card that isn't pinned away.
  void hover_dismiss();
  /// What the cursor is on, as the context menu asks.
  [[nodiscard]] ListingContext context_here();
  /// Where `name` is drawn at the cursor, for editing it there: a label ("ns::name"'s name) or
  /// the function's name on its title row, on the cursor's own row, else on another row of the
  /// cursor's code unit (the title above the entry's instruction); wholly in view. None anywhere
  /// else.
  [[nodiscard]] std::optional<InPlace> cursor_name_place(const QString& name);
  /// The program changed: lays everything out again.
  void reload();
  /// What extensions annotate a code unit with: its text, and whether it says one of them
  /// failed. None where there is none, or none yet: relayout() once it comes. It is shown on a
  /// line of its own in the EOL comment's column.
  struct Annotation {
    QString text;
    bool error = false;
  };
  using Annotations = std::function<std::optional<Annotation>(program::Address unit)>;
  void set_annotations(Annotations annotations);
  /// The AI's proposals waiting for review, as a diff: at a code unit, an old line ("−")
  /// and a new one ("+") for each, in the EOL comment's column, the new one with ✓ and ✗.
  struct ReviewLine {
    QString old_text, new_text;  ///< an empty old line isn't shown
    QString tooltip;
    bool warning = false;
    int proposal = 0;  ///< what review_requested says
  };
  using Review = std::function<std::vector<ReviewLine>(program::Address unit)>;
  void set_review(Review review);
  /// The AI's suggested names for a function's default ones (ghost names), by its entry: shown
  /// after each where it's named (the function's label and signature, its variables, a label in
  /// it), in the AI's colour, faint, in italics. Tab on one takes it, Shift+Tab drops it.
  using Ghosts = std::function<std::map<QString, QString>(program::Address entry)>;
  void set_ghosts(Ghosts ghosts, std::function<QString(program::Address, const QString&)> why = {});
  /// Asked again: a function's suggestions changed.
  void refresh_ghosts();
  /// The default name at the cursor with a ghost, and its function's entry.
  [[nodiscard]] std::optional<std::pair<program::Address, QString>> ghost_at_cursor();
  /// A code unit's text as laid out here, an element a line (for tests).
  [[nodiscard]] QString laid_text(program::Address a);
  /// A function's title row as drawn, its name first, marks and all; empty where there's none (for tests).
  [[nodiscard]] QString title_text(program::Address a);
  /// Follows a linked view's cursor: it moves here, without history or telling others.
  void follow(program::Address a);
  /// Where the view is, for a session, and going back there.
  [[nodiscard]] QJsonObject save_place() const;
  void restore_place(const QJsonObject& place);
  [[nodiscard]] listing::ListingModel& model() const { return model_; }
  /// A preview (a hover's): no margins, overview, hovers or history, and a place shows
  /// from its first line.
  void set_preview(bool on);
  [[nodiscard]] bool preview() const { return preview_; }

  // Find (the find bar): the listing's text as shown.
  /// Highlights matches of `text` (none when empty). What's wrong with an expression that can't
  /// be read, which matches nothing; empty otherwise.
  QString set_find(const QString& text, bool case_sensitive, bool regex);
  /// Goes to the next (or previous) match from the cursor, wrapping once, in slices so a
  /// huge program stays responsive; `from_cursor_line` lets the cursor's own line match.
  void find_next(bool forward, bool from_cursor_line = false);
  void cancel_find();
  /// The find bar over this view (made on first use).
  [[nodiscard]] FindBar& find_bar();
  /// Runs a gesture's command, telling whether it has one; the cursor is at the click.
  void set_gesture_handler(std::function<bool(const QString& gesture)> handler) { gesture_handler_ = std::move(handler); }
  /// Follows the label, address or reference at the cursor.
  bool follow_cursor();
  /// Follow, the other way about indirection from navigation.follow_indirection (Shift+double-click).
  bool follow_cursor_through();
  /// The data type whose name the cursor is on (data's mnemonic), if any.
  [[nodiscard]] std::optional<std::int64_t> type_at_cursor();
  /// That type shown in the Data Types panel.
  bool show_type_at_cursor();
  /// Copies the selection's text, or else the text of the field the cursor is in (as Ghidra's
  /// Copy does with nothing selected).
  void copy_selection();
  /// What the cursor is on, as the context menu sorts things.
  [[nodiscard]] ItemKind cursor_kind();
  /// The comment the cursor is on, if there is one there: its kind (0 EOL, 1 pre, 2 post, 3 plate,
  /// 4 repeatable), as Ghidra's Delete Comments takes it.
  [[nodiscard]] std::optional<int> cursor_comment_kind();
  /// Where the reference under the cursor leads, in any field.
  [[nodiscard]] std::optional<program::Address> cursor_link_target();
  /// The text of the field the cursor is in, its lines joined.
  [[nodiscard]] QString cursor_field_text();

  // Highlights: the cursor's token, and pinned ones.
  /// Pins the token at the cursor, or unpins it if it is pinned.
  bool toggle_pin();
  bool clear_pins();
  [[nodiscard]] const std::vector<QString>& pins() const { return pins_; }
  [[nodiscard]] const QString& highlighted() const { return highlight_; }
  /// Lays every layout out again (after the model's fields or options change).
  void relayout();
  /// Hides rows first to last of the code unit at `a` (its rows as laid out), leaving one row that
  /// says `summary`, or none if it's empty (a code unit keeps a row): an id to show them by.
  int hide_rows(program::Address a, int first, int last, const QString& summary = {});
  void show_rows(int id);
  /// Whole rows after row `after` of the code unit at `a` (-1: above its first) holding `zone`'s
  /// widget, which the view takes and moves as it scrolls, or its painting: an id to take it out by.
  int add_zone(program::Address a, int after, Zone zone);
  /// The row a zone goes after to sit right above a function's title, under its plate comment.
  [[nodiscard]] int above_title(program::Address entry);
  void remove_zone(int id);
  /// Its widget's height changed: so many rows now.
  void set_zone_rows(int id, int rows);
  /// Makes a change that may add or take rows, and leaves the cursor's row where it is in the
  /// view: what comes or goes over it moves the page by as much.
  void keep_row(const std::function<void()>& change);
  /// Where a zone is in the viewport, as last painted, if it was in view.
  [[nodiscard]] std::optional<QRect> zone_rect(int id) const;
  /// How tall a row is: what a zone's rows are counted in.
  [[nodiscard]] double row_height() const { return line_height_; }
  /// Where the variables fold of the function at `entry` was last painted (for tests).
  [[nodiscard]] std::optional<QRectF> fold_rect(program::Address entry) const;
  /// What a row of the code unit at `a` shows, as shown: its fields' text left to right, a plate's
  /// border as asterisks.
  [[nodiscard]] QString row_text(program::Address a, int row);
  /// The rows of the code unit at `a` as shown.
  [[nodiscard]] std::vector<ViewRow> unit_rows(program::Address a);
  // Field layouts.
  /// Follows the layouts' choice from now on, with the field header if it's shown.
  void set_layouts(LayoutManager* layouts);
  /// Reads the layout in use again.
  void apply_layout();
  /// Shows formats without keeping them, while the header resizes a field.
  void preview_formats(listing::Formats formats);
  /// Shows or hides the field header, as listing.field_header.show says, with room for it.
  void update_header();
  [[nodiscard]] FieldHeader* field_header() const { return header_; }
  /// Where a format's x is in the viewport, and our pixels per Ghidra pixel.
  [[nodiscard]] double field_x(int x) const;
  [[nodiscard]] double field_scale() const { return scale_; }
  /// Alt+P: shows or hides the cursor's instruction's p-code.
  bool toggle_pcode_line();
  /// Open All Functions and Close All Functions: every function's body shown or folded,
  /// the cursor moved to its function's entry when its line folds away.
  void set_all_functions_open(bool open);
  /// Expand All Data and Collapse All Data: in the selection, else at the cursor (the data
  /// there and every component at every depth). False if there was none that opens.
  bool set_all_data_open(bool open);
  // The selection: address ranges, with gaps.
  /// What is selected: the ranges kept and the one being made.
  [[nodiscard]] program::AddressSet selection() const;
  /// Shows only these addresses, the gaps between them each a divider; none shows all.
  /// The cursor moves into them if it was outside.
  void set_scope(const std::optional<program::AddressSet>& scope);
  void set_selection(program::AddressSet set);
  void clear_selection();
  /// Restore Selection: the selections replaced or cleared, newest first, up to
  /// selection.history of them; a restore walks back through them (`older`) or forward again,
  /// false at either end. Any other change to the selection ends the walk.
  bool restore_selection(bool older);
  [[nodiscard]] const std::deque<program::AddressSet>& selection_history() const { return selection_history_; }
  /// Mark and Select: the first press marks the cursor, the second selects from the mark
  /// to the cursor (their code units) and drops it; true when it selected. Esc drops the mark.
  bool mark_and_select();
  [[nodiscard]] program::Address mark() const { return mark_; }
  void clear_mark();
  [[nodiscard]] QString cursor_text();
  /// The name of the field the cursor is in ("Label", "EOL Comment" …).
  [[nodiscard]] QString cursor_field_name();
  /// The name or value under the cursor.
  [[nodiscard]] QString token_at_cursor();
  /// Where the Operands field's name under the cursor leads (Set Operand Label's target), if it
  /// leads anywhere.
  [[nodiscard]] std::optional<program::Address> operand_link_at_cursor();
  /// The data at the cursor: the top-level data's address and, on a component's row, the
  /// component's path there; none where the cursor isn't on data.
  [[nodiscard]] std::optional<std::pair<program::Address, std::vector<int>>> data_at_cursor();
  /// The function variable's row the cursor is on: its symbol, if it has one.
  [[nodiscard]] std::int64_t cursor_variable();
  /// Whether the cursor is on the row of a function's return.
  /// Whether the cursor is on a function's title row.
  [[nodiscard]] bool cursor_on_title();
  /// The hints after the operands of the code unit at `a`, as shown (for tests).
  [[nodiscard]] QStringList hints(program::Address a);
  /// How many columns the flow arrows last painted wanted, and how many of the arrows had none and
  /// show only their ends (for tests).
  [[nodiscard]] std::pair<int, int> arrow_columns() const { return arrow_columns_; }
  /// The reference pills on screen: what they list and where they are (for tests).
  [[nodiscard]] std::vector<std::pair<QString, QRect>> pills() const;
  /// Where a field's first line is drawn, in the viewport, if its code unit is in view: as far as
  /// its text goes, or less where that ends in an ellipsis (for tests).
  [[nodiscard]] std::optional<QRectF> field_rect(program::Address unit, std::string_view field);
  /// What the overview bar shows, for its legend, in the colors it has there: what each stretch
  /// holds (a run), the marks over them and the frame round what's in view.
  struct OverviewKey {
    enum class Shape : std::uint8_t { Run, Mark, Frame };
    QString name;
    QColor color;
    Shape shape = Shape::Run;
  };
  [[nodiscard]] std::vector<OverviewKey> overview_legend() const;
  /// The strip over the rows (for tests); none in a preview.
  [[nodiscard]] FunctionStrip* strip() const { return strip_; }
  /// The hover, once there has been one (for tests).
  [[nodiscard]] HoverPopup* hover_popup() const { return hover_; }
  /// The References panel for what's at `a`, as the strip's callers chip opens it.
  void show_references(program::Address a) { Q_EMIT references_wanted(a); }
  [[nodiscard]] bool cursor_on_return();

  /// The sticky strip made again: what the AI knows of the function may have changed.
  void refresh_strip();
  /// The run's chip at its strip's end: following the run, stopped, or none.
  void set_run_follow(RunFollow follow);

 Q_SIGNALS:
  /// Tab (take) or Shift+Tab (drop) on a ghost name, in the function at `entry`.
  void ghost_answered(geryon::program::Address entry, const QString& name, bool take);
  /// Hidden rows shown by the view itself: the row they left clicked, or find taking the cursor there.
  void rows_shown(int id);
  /// One of the Data Types panel's types was dropped here, by its key: the cursor is where
  /// it was dropped.
  void type_dropped(const QString& key);
  /// The view is sent to an address outside its scope (before it goes there).
  void left_scope(geryon::program::Address a);
  /// Sent somewhere in the EXTERNAL space: the window follows it as navigation.external says.
  void external_wanted(geryon::program::Address a);
  /// A comment annotation that isn't an address here was followed: "url:<url>" or
  /// "program:<path>[@<symbol>]", for the window to open.
  void target_wanted(const QString& target);
  /// The context menu is wanted at a screen point, for what's there.
  void context_requested(QPoint global, const geryon::ui::ListingContext& context);
  /// The selection changed: how many addresses it holds now.
  void selection_changed(qulonglong addresses);
  /// The cursor moved: its address and the field it's in.
  void location_changed(const QString& address, const QString& field);
  /// The cursor moved to another code unit, other than by following a linked view.
  void cursor_moved(geryon::program::Address a);
  /// Sent to an address (go_to), which may be inside the code unit the cursor is on now, or was on
  /// already.
  void went_to(geryon::program::Address a);
  /// The strip's callers and the function card's References: the References panel, for what's
  /// at `a`.
  void references_wanted(geryon::program::Address a);
  /// A hover card's button for the AI's change at `at` about `about`: its command.
  void change_answered(const QString& command, geryon::program::Address at, const QString& about);
  /// ✓ or ✗ was clicked on a proposal of the review's.
  void review_requested(int proposal, bool accept);
  /// Back or Forward became possible or impossible.
  /// Asked to go to an address the program has nothing at.
  void nowhere(geryon::program::Address a);
  void history_changed();
  /// A find is under way, this far through memory.
  void find_progress(int percent);
  /// A find ended: whether it found a match, and whether it wrapped past the end to do so.
  void find_finished(bool found, bool wrapped);
  /// Which match of how many the cursor is at ("3 of 14"), once they've been counted.
  void find_counted(const QString& which, bool wrapped);

 protected:
  /// Tab stays here while the cursor is on a ghost name.
  bool focusNextPrevChild(bool next) override;
  void paintEvent(QPaintEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  void wheelEvent(QWheelEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void dragEnterEvent(QDragEnterEvent* event) override;
  void dragMoveEvent(QDragMoveEvent* event) override;
  void dropEvent(QDropEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mouseReleaseEvent(QMouseEvent* event) override;
  void mouseDoubleClickEvent(QMouseEvent* event) override;
  void contextMenuEvent(QContextMenuEvent* event) override;
  bool event(QEvent* event) override;
  bool viewportEvent(QEvent* event) override;
  /// What the tooltip at `at` says, and which part of the view it's about.
  [[nodiscard]] std::pair<Tip, QRect> tip_at(QPoint at);
  void scrollContentsBy(int dx, int dy) override;

 private:
  Annotations annotations_;
  Review review_;
  Ghosts ghosts_;
  std::map<program::Address, std::map<QString, QString>> ghost_cache_;  ///< by entry, as last asked
  std::function<QString(program::Address, const QString&)> ghost_why_;
  /// The use of a name with a ghost that the cursor is on: its code unit, the name, and which of
  /// its uses in the unit. The key that takes it shows there.
  struct GhostHere {
    program::Address unit;
    QString name;
    int nth = 0;
    friend bool operator==(const GhostHere&, const GhostHere&) = default;
  };
  std::optional<GhostHere> ghost_here_;
  std::optional<std::pair<program::Address, QString>> hover_ghost_;  ///< the suggested name a card shows
  bool ghost_here_due_ = false;
  void update_ghost_here();
  [[nodiscard]] const std::map<QString, QString>& ghosts_in(program::Address entry);
  /// The default name whose ghost (or its key) is at a point, and its function's entry.
  [[nodiscard]] std::optional<std::pair<program::Address, QString>> ghost_at(QPoint at);
  /// Adds a code unit's annotation to its layout, where the format has the EOL comment.
  void annotate(listing::Layout& layout, const Annotation& annotation) const;
  /// Adds a line of its own to a code unit's layout, after its EOL comment, or where the format has it.
  void add_line(listing::Layout& layout, listing::Element element) const;
  /// A field as painted: its lines (each a list of runs), its box and whether it clips.
  using Line = RowLine;
  using Placed = RowField;
  /// A reference pill as painted: where, what it lists, the code unit a click opens References for.
  struct Pill {
    QRectF rect;
    QString label;  ///< how many, or where the only one is from
    QString kind;   ///< and what that one does ("jump")
    QString tip;
    program::Address unit;                                  ///< a code unit's: References for it
    std::vector<std::pair<QString, program::Address>> refs;  ///< a variable's: a menu of them
  };
  /// A layout and where its fields go, in a view as wide as this one.
  struct Laid : LaidRow {
    std::optional<double> fitted;  ///< the view's width it was fitted to
    double reach = 0;              ///< how far to the right its text goes
    std::vector<double> ends;  ///< where each row's text ends, from the rows' left, unscrolled: the view's edge, or its pill
    std::vector<Pill> pills;   ///< the reference pills, for a code unit at the view's top
  };
  /// Where the cursor is: a layout, a line in it, and a column in Ghidra pixels.
  struct Cursor {
    program::Address address;
    int line = 0;
    double x = 0;
  };

  const Laid& laid(program::Address a);
  void place(Laid& laid) const;
  /// How much of the rows' width shows, and what of a layout's places depends on it: where its
  /// rows end, its pills, how far its text may run and its comments.
  [[nodiscard]] double shown_width() const;
  void fit(Laid& l);
  bool across_due_ = false;  ///< the horizontal bar's range waits for the rows to be painted
  /// What an operand line's constants read as, after them.
  [[nodiscard]] QString hint_after(const listing::Field& field, const Line& line) const;
  /// The field at `x` on a shown row: the one whose text is there, else the one whose column it is.
  [[nodiscard]] const Placed* field_at(const Laid& l, int row, double x) const;
  /// The field the cursor is on, `l` being its code unit's: the one that starts where it is (a
  /// comment moved in lies in another's column), else the one whose column it's in.
  [[nodiscard]] const Placed* cursor_placed(const Laid& l) const;
  void apply_font();
  void apply_pcode_settings();
  void update_scrollbars();
  /// Scrolls by whole lines (negative: up), keeping within the listing.
  void scroll_lines(int lines);
  /// Scrolls so that the cursor's row shows, clear of the find bar, and what the cursor is on.
  void ensure_cursor_visible();
  /// Scrolls sideways so that `from` to `to` (from the rows' left) shows, no further than needed.
  void show_across(double from, double to);
  void show_cursor_across();
  /// The rows at the top of the view the find bar covers while it's out.
  [[nodiscard]] int covered_rows() const;
  /// The cursor's row in the view, if it's in view.
  [[nodiscard]] std::optional<int> cursor_row();
  bool keeping_row_ = false;  ///< inside keep_row
  void move_cursor_lines(int lines);
  void set_cursor(const Cursor& c, bool notify = true);
  /// The layout and line at a viewport y, if any.
  struct Hit {
    program::Address address;
    int line = 0;
    const Placed* placed = nullptr;
  };
  std::optional<Hit> hit(QPoint at);
  /// The byte a Bytes field shows at `x` (from the field's left) on `line` of the layout: the
  /// layout's address plus the hex digit pairs before it; none off the field's bytes.
  [[nodiscard]] std::optional<program::Address> byte_in_field(program::Address unit, const Placed& f, int line, double x) const;
  [[nodiscard]] QColor color(listing::Style style) const;
  [[nodiscard]] double scale() const { return scale_; }
  /// A field, each of its rows ending where `ends` says.
  void paint_field(QPainter& p, const Laid& laid, const Placed& f, double y0, const std::vector<double>& ends);
  /// The overview bar along the right edge: what each stretch of memory holds, and where
  /// the view is.
  void paint_overview(QPainter& p, std::optional<program::Address> last);
  [[nodiscard]] double overview_width() const { return preview_ ? 0.0 : std::round(margin_ * 1.3); }
  std::vector<std::uint8_t> overview_;  ///< ListingModel::AddressType per pixel row
  int overview_height_ = -1;            ///< what overview_ is for; -1 once the listing changed
  /// The bookmarks on the overview: a pixel row and the bookmark there, worked out with overview_.
  std::vector<std::pair<int, listing::ListingModel::Mark>> overview_bookmarks_;
  /// The overview's kind of thing at a pixel row, by name.
  [[nodiscard]] QString overview_kind(int y) const;
  /// The pixel rows of the overview with unsaved changes, and what they were worked out for (the
  /// bar's height, the listing's size, the unsaved changes' generation), for a program with
  /// changes everywhere after analysis has hundreds of thousands of them.
  std::vector<std::uint8_t> unsaved_rows_;
  std::array<std::uint64_t, 3> unsaved_key_{};
  /// Opens or closes the data of an open/close field.
  void toggle_open(const Laid& laid, const Placed& f);
  /// A line's text. Indicators' symbols aren't part of it, but take up room where columns matter.
  [[nodiscard]] QString line_text(const Line& line, bool with_symbols = false) const;
  /// The run under a viewport point, if any.
  [[nodiscard]] const listing::Run* run_at(QPoint at);

  settings::Store& store_;
  listing::ListingModel& model_;
  QFont font_;
  std::optional<QFontMetricsF> metrics_;
  RowPainter painter_;  ///< lays out and draws rows, shared with graphs
  double scale_ = 1.0;  ///< our pixels per Ghidra pixel
  double line_height_ = 16;
  double mark_height_ = 16;  ///< as tall as what's beside a line's letters gets
  double margin_ = 8;
  double markers_ = 12;  ///< the marker margin (bookmarks), at the left edge
  double arrows_ = 48;   ///< the flow arrows' margin, between the markers and the fields
  [[nodiscard]] double left() const { return markers_ + arrows_ + margin_; }
  /// Bookmarks in the marker margin, by the y of their code unit's row.
  void paint_marks(QPainter& p, const std::map<program::Address, double>& rows);
  std::map<program::Address, double> rows_;  ///< the last paint's code unit rows
  /// Flow arrows for the code units in view, at their rows' y.
  void paint_arrows(QPainter& p, const std::map<program::Address, double>& rows);
  std::pair<int, int> arrow_columns_{0, 0};  ///< the last paint's: how many it wanted, and the arrows shown by their ends only

  program::Address top_;  ///< the first layout in view
  int top_line_ = 0;      ///< how many of its lines are scrolled off (less than none: room over the first, for the find bar)
  Cursor cursor_;
  /// The selection: the ranges kept, and the one being made, code units from the anchor's to
  /// the cursor's inclusive (none when the anchor is invalid).
  program::AddressSet selection_;
  /// The selections replaced, newest first; where a restore has walked to (none: not walking).
  std::deque<program::AddressSet> selection_history_;
  std::optional<std::size_t> history_at_;
  program::Address mark_;  ///< Mark and Select's, where set
  bool restoring_ = false;
  /// Keeps the selection in the history before it's replaced, if there's one to keep.
  void remember_selection();
  program::Address anchor_;
  bool extending_ = false;      ///< the cursor is moving to make the range (a drag, Shift): any other move keeps it as it is
  program::Address drag_from_;  ///< where the mouse was pressed
  QPoint pressed_at_;
  bool dragging_ = false;  ///< and has moved far enough from there to select
  /// Whether any of [first, last] is selected.
  [[nodiscard]] bool selected(program::Address first, program::Address last) const;
  /// Keeps the range being made, which ends it.
  void keep_range();
  /// After the selection changes: the overview's marks, and telling who's listening.
  void note_selection();
  std::vector<std::pair<double, double>> selection_marks_;  ///< as fractions of memory
  std::uint64_t selection_count_ = 0;
  /// The selection's text, row by row, as it shows (Ghidra's copy of listing text).
  [[nodiscard]] QString selection_text();

  // An LRU cache of laid-out layouts.
  std::list<program::Address> lru_;
  // What's shown over each code unit's rows: rows hidden and zones, by an id each.
  std::map<program::Address, ViewRows> unit_rows_;
  std::map<int, program::Address> row_owner_;
  int next_row_id_ = 1;
  std::map<int, QRect> zone_rects_;  ///< as last painted, those in view
  /// A unit's rows as shown, after the rows as laid out (placed).
  void apply_rows(Laid& l);
  /// A unit's rows changed: laid out again, the cursor and the top kept on the rows they were on.
  void rows_changed(program::Address a);
  /// Shows whatever hides row `line` (as laid out) of the unit at `a`.
  void reveal(program::Address a, int line);
  /// Zones' widgets where they were painted; those not in view out of it.
  void place_zones(const std::map<int, QRect>& seen);
  /// The rows the view itself hides in a function's entry (the default banner, the variables
  /// when folded), into `rows`; the signature's row as laid out (-1: not a function's entry).
  int function_rows(Laid& l, ViewRows& rows) const;
  /// The title row's signature: the name, the return type, the parameters.
  void make_title(Laid& l) const;
  /// The reference pills' rows: an XREF list's lines after its first, where nothing else is.
  void xref_rows(const Laid& l, ViewRows& rows) const;
  [[nodiscard]] const Pill* pill_at(QPoint at) const;
  std::vector<Pill> pills_;
  /// An operand's meaning after the operands, dimmed: the text a constant is.
  void paint_hints(QPainter& p, const Laid& l, const Placed& f, double y);
  /// A code unit's reference pills, an XREF header and list each as a count at its row's right
  /// end (a function's on its title, left of `fold`), for a unit at the view's top.
  [[nodiscard]] std::vector<Pill> make_pills(program::Address a, const Laid& l, const QRectF& fold) const;
  void paint_pill(QPainter& p, const Pill& pill) const;
  /// A titled function's variable rows in the C's colors: types, then parameters' names.
  void color_variables(Laid& l) const;
  /// Whether a function's variables are folded; folding or unfolding them.
  [[nodiscard]] bool variables_folded(program::Address entry) const { return variables_shown_ == variables_flipped_.contains(entry); }
  void toggle_variables(program::Address entry);
  /// A title row's icon, rule and fold.
  /// The title row; its rule runs to `end` (the fold or a pill).
  void paint_title(QPainter& p, program::Address a, const Laid& l, double y, double end);
  /// Whether a hidden line can be shown: one a fold or a caller hid (not the banner a title
  /// stands for).
  [[nodiscard]] bool revealable(program::Address a, const Laid& l, int line) const;
  /// Where a title row's variables fold goes, on the row at `top` (empty: none).
  [[nodiscard]] QRectF fold_box(const Laid& l, double top) const;
  bool variables_shown_ = false;                  ///< listing.variables.shown
  std::set<program::Address> variables_flipped_;  ///< functions whose variables aren't as it says
  std::map<program::Address, QRectF> fold_rects_; ///< the last paint's variables folds
  /// A unit's rows that aren't its fields': what hidden runs leave, zones' paintings; where its
  /// zones are, into `zones`.
  void paint_view_rows(QPainter& p, program::Address a, const Laid& l, double y, std::map<int, QRect>& zones);
  /// A shown row's row as laid out, and back.
  [[nodiscard]] static int laid_line(const Laid& l, int shown);
  [[nodiscard]] static int shown_line(const Laid& l, int laid);
  [[nodiscard]] static bool on_line(const Laid& l, int shown);
  std::map<program::Address, std::pair<Laid, std::list<program::Address>::iterator>> cache_;
  std::uint64_t theme_generation_ = 0;
  settings::Store::Subscription font_subscription_;
  bool updating_scrollbar_ = false;
  // Hover cards: the run under the mouse, waited on for listing.hover.delay.
  void hover_moved(QPoint at);
  void hover_fire();
  /// Shows the card of what's at `at` (in the viewport); false where that has none.
  bool show_hover(QPoint at);
  HoverPopup& hover_card();
  bool preview_ = false;
  // Highlights: the token at the cursor, and the pinned ones (in pin-color order).
  QString highlight_;
  std::optional<listing::ListingModel::RegisterScope> scope_;  ///< the highlighted register's
  std::vector<QString> pins_;
  double token_x_ = -1;  ///< where the cursor's token was clicked (content x), or -1
  /// Where a click placed the cursor (content x), for the byte it's on in the Bytes field; -1
  /// once the cursor moves otherwise.
  double clicked_x_ = -1;
  bool clicking_ = false;
  void toggle_pin(const QString& token);
  /// The run at the cursor that `want` accepts: the one clicked, else the field's first.
  const listing::Run* run_at_cursor(const std::function<bool(const listing::Run&)>& want);
  /// The run clicked, whatever it is, none between runs; after a key, the field's first.
  const listing::Run* run_under_cursor();
  /// Moves the cursor to a viewport point, on the run there.
  void place_cursor(QPoint at);
  std::function<bool(const QString&)> gesture_handler_;
  // Find: what matches, and a search under way.
  struct Finder {
    QString text;
    Qt::CaseSensitivity cs = Qt::CaseInsensitive;
    std::optional<QRegularExpression> re;
    /// Where it matches in `s`: (start, length) pairs.
    [[nodiscard]] std::vector<std::pair<qsizetype, qsizetype>> spans(const QString& s) const;
  };
  std::optional<Finder> finder_;
  struct Search {
    bool forward = true;
    bool inclusive = false;
    program::Address start;
    int start_line = 0;
    program::Address at;
    int wraps = 0;
  };
  std::optional<Search> search_;
  QTimer* find_timer_ = nullptr;
  /// The program's matches, counted after the first is found, for "3 of 14".
  struct Count {
    std::map<program::Address, int> units;  ///< how many in each code unit that has any
    std::optional<program::Address> next;   ///< where counting goes on; none once it's done
    qint64 spent = 0;                       ///< ms of work
    bool given_up = false;                  ///< it would take too long
    bool wrapped = false;                   ///< how the last one was come to
  };
  std::optional<Count> count_;
  QTimer* count_timer_ = nullptr;
  /// Counts on from where it was, or says which match the cursor is at if it's done.
  void count_matches(bool wrapped);
  void count_step();
  void tell_count();
  FindBar* find_bar_ = nullptr;
  int row_of_cursor_ = 0;  ///< where the cursor's row was last painted
  /// Flashes the cursor's line in the accent's tint, fading, after a jump.
  void flash_cursor();
  QVariantAnimation* flash_ = nullptr;
  program::Address flash_at_{};
  int flash_line_ = 0;
  double flash_level_ = 0;
  Indicators* indicators_ = nullptr;
  QPointer<ProgramOverlays> overlays_;
  QMetaObject::Connection overlays_connection_;
  std::vector<std::optional<QColor>> overview_marks_;  ///< the overlay strip's, as last painted
  /// The overlays' marks in the marker margin, for the code units in view.
  void paint_overlay_marks(QPainter& p, const std::map<program::Address, double>& rows);
  /// Follows the cursor's link, `through` a pointer to its target.
  bool follow_link(bool through);
  void find_step();
  struct Match {
    int line = 0;
    double x = 0;             ///< its field's
    double from = 0, to = 0;  ///< the match itself
    int laid = 0;             ///< its line as laid out, hidden ones counted
  };
  /// The matches in the layout at `a` in order, one a line of a field, on the lines `accept` allows.
  std::vector<Match> matches_in(program::Address a, const std::function<bool(int)>& accept = {});
  /// The match in the layout at `a` nearest the start of a search (first or last), on a
  /// line `accept` allows.
  std::optional<Match> find_in(program::Address a, bool forward, const std::function<bool(int)>& accept);
  void place_find_bar();
  void place_header();
  /// The field the cursor is in, else the first on its line.
  const listing::Field* cursor_field();
  void follow_in_header();
  LayoutManager* layouts_ = nullptr;
  FieldHeader* header_ = nullptr;
  FunctionStrip* strip_ = nullptr;  ///< where the view is, over the rows
  program::Address strip_at_;       ///< what the strip shows: a function's entry or a block's start
  bool strip_function_ = false;     ///< a function's, not a block's
  bool strip_stale_ = true;         ///< the program or the theme changed since
  RunFollow run_follow_ = RunFollow::None;
  /// The strip for where the cursor is: its function, else its memory block.
  void update_strip();
  HoverPopup* hover_ = nullptr;
  QTimer* hover_timer_ = nullptr;
  const listing::Run* hover_run_ = nullptr;  ///< for noticing a change only; never read
  QPoint hover_point_;                       ///< in the viewport
  /// A hover card's command: the cursor goes to what was hovered, and the window's command runs.
  void hover_command(const QString& id);
  /// A type in the Data Types panel; false when there's no such panel.
  bool show_type(std::int64_t type);
  ValueHover value_hover_;
  /// A place gone to: where, and what the view showed around it.
  struct Visit {
    program::Address at;
    program::Address top = {};
    int top_line = 0;
  };
  std::vector<Visit> history_;  ///< places gone to, oldest first
  /// The view as it is now, at the cursor.
  [[nodiscard]] Visit visit() const { return {cursor_.address, top_, top_line_}; }
  /// Back where it was: the cursor there, and the same rows around it.
  void return_to(const Visit& place);
  /// Whether a code unit's own row is in view, clear of its edges.
  [[nodiscard]] bool row_in_view(program::Address unit);
  /// The cursor on a code unit's own row (its address field), without scrolling.
  [[nodiscard]] Cursor on_unit(program::Address unit);
  double wheel_rest_ = 0;  ///< what the wheel turned short of a line
  int history_index_ = -1;
  void move_to(program::Address a);  ///< go_to without history
  bool following_ = false;           ///< inside follow()
  program::Address overview_at_;  ///< where the overview bar was last clicked to
};

}  // namespace geryon::ui
