#pragma once

#include <QList>
#include <QAbstractScrollArea>
#include <QFont>
#include <QFontMetricsF>
#include <QPointer>
#include <QString>

class QTimer;

#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/decomp/markup.hh"
#include "geryon/program/address.hh"
#include "geryon/program/provenance.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/function_strip.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/in_place_edit.hh"
#include "geryon/ui/view_rows.hh"

class QAction;

namespace geryon::ui {

class FunctionStrip;

/// What the mouse is on, for the context menu to offer what applies.
enum class ItemKind : std::uint8_t;

/// What a right-click was on, for the context menu.
struct DecompilerContext {
  ItemKind kind{};        ///< what was clicked, which picks the menu
  bool token = false;     ///< something that can be highlighted
  bool highlights = false;  ///< something is: a pinned word or a slice
  bool link = false;      ///< something to follow
  bool variable = false;  ///< a variable, to slice from
  bool target = false;    ///< a function's name or a global: what Show References takes
  bool type = false;      ///< a type's (or a field's) name
  bool ghost = false;     ///< a default name the AI suggests one for
  bool selection = false;
  bool address = false;   ///< its line stands for an address
  bool string = false;    ///< a string, in quotes: data, at the address it's for
  bool number = false;    ///< a constant written as a number
};

/// A function's C, as the decompiler's tokens: its colors, token highlights and pins as
/// in the listing, matching brackets, forward and backward slices, and marks on the lines
/// at the listing's cursor. It only shows: what's asked of the program goes out by its signals.
class FindBar;
class Indicators;
class ProgramOverlays;
struct Indicator;

class DecompilerView : public QAbstractScrollArea {
  Q_OBJECT

 public:
  explicit DecompilerView(settings::Store& store, QWidget* parent = nullptr);

  /// A function to show, from its first line; the same one again keeps the place.
  void show_function(std::shared_ptr<const decomp::DecodedFunction> function, bool same_function);
  /// Says this instead of any C: what isn't here and, when there's more to say, why.
  void show_message(const QString& title, const QString& text = {}, const QList<QAction*>& actions = {});
  /// The shape of C still on its way, in the syntax colors, its shimmer moving.
  void show_skeleton();
  /// Work under way before there's anything to decompile: the program being read.
  void show_working(const QString& title, const QString& text = {});
  [[nodiscard]] bool showing_skeleton() const { return skeleton_; }
  [[nodiscard]] EmptyState* empty_state() const { return empty_; }
  /// What extensions annotate the function's C with: texts by the address each is of
  /// ("space:hex"), each shown at the end of the first line of C from that address, or where none
  /// is from it, from the next address that has one; the function's `entry`'s on its declaration.
  /// A function shown anew starts with none.
  void set_annotations(std::vector<std::pair<QString, QString>> texts, const QString& entry = {});
  /// A comment's annotations as links: what a line of a comment shows, as the listing
  /// draws it, a run each, with where each link goes.
  struct CommentRun {
    std::string text;
    std::optional<program::Address> link;
    std::string target;  ///< "url:…" or "program:…"
  };
  void set_comment_links(std::function<std::vector<CommentRun>(const std::string& line)> links);
  /// A line's annotations, as shown (for tests).
  [[nodiscard]] QString annotation_of(int line) const;
  /// A proposal waiting for review, shown in the C as a git diff: a line that changes on a red row,
  /// and after it one new line on a green row with everything proposed for it, each word picked out,
  /// and one ✓ and ✗ that take them all. A word pointed at shows its own change, with a ✓ and ✗ of
  /// its own. A rename's other uses show the new name, picked out too.
  struct InlineProposal {
    QString run;
    int index = 0;      ///< its place in its run
    std::string kind;   ///< as ai::Proposal's: "Rename variable", "Pre-comment" …
    std::string now, proposed;
    std::string name;   ///< a retype's or a structure's variable
    std::string type;   ///< its new type, or a function's return type, as C
    std::optional<program::Address> at;  ///< a comment's
    QString was, becomes;  ///< the change in a few words: "flags", "options"
    int confidence = -1;   ///< percent; -1 for none
    QString reason;
    QString warning;  ///< why it's risky: it replaces what the overwrite policy's AI row protects
  };
  /// Proposals, each by its run and its place in it.
  using Proposals = std::vector<std::pair<QString, int>>;
  /// The proposals of the function shown; none takes the diff away. A function shown anew starts
  /// with none.
  void set_review(std::vector<InlineProposal> proposals);
  [[nodiscard]] bool has_review() const { return !review_.empty(); }
  /// What accepting at the cursor takes: the proposal of the word it's on, else all of its row's.
  [[nodiscard]] Proposals proposals_at_cursor() const;
  /// The line the cursor is on, in the C as shown.
  [[nodiscard]] int cursor_line() const { return cursor_.line; }
  /// The AI's suggested names for default ones (ghost names): shown after each one's first use,
  /// and after the use the cursor is on, with the key that takes it. A click on one takes it.
  void set_ghosts(std::map<QString, QString> ghosts);
  /// The suggestion for the name at the cursor, if it has one.
  [[nodiscard]] std::optional<std::pair<QString, QString>> ghost_at_cursor() const;
  /// The suggestion for a default name, if there's one.
  [[nodiscard]] QString ghost_for(const QString& name) const {
    const auto it = ghosts_.find(name);
    return it != ghosts_.end() ? it->second : QString();
  }
  /// Which of the proposals (in set_review's order) the cursor's word is of, else the first of its
  /// row's; -1 for none.
  [[nodiscard]] int proposal_index_at_cursor() const;
  /// The cursor to what proposal `i` changes, in sight; false where the C doesn't show it.
  bool show_proposal(int i);
  /// Hides lines first to last of the C as shown, leaving one row that says `summary`, or none if
  /// it's empty: an id to show them by. Another function shown forgets it.
  int hide_lines(int first, int last, const QString& summary = {});
  void show_lines(int id);
  /// Whole rows after `line` (-1: above the first) holding `zone`'s widget, which the view takes
  /// and moves as it scrolls, or its painting: an id to take it out by. Another function shown
  /// takes it out.
  int add_zone(int after, Zone zone);
  void remove_zone(int id);
  void set_zone_rows(int id, int rows);
  /// How tall a row is: what a zone's rows are counted in.
  [[nodiscard]] double row_height() const { return line_height_; }
  /// Where a zone is in the viewport, as last placed (it may be out of view).
  [[nodiscard]] std::optional<QRect> zone_rect(int id) const;
  /// The rows as shown, and the row a line is on (a hidden one's: what its run leaves, or the next).
  [[nodiscard]] const std::vector<ViewRow>& view_rows() const { return index_.rows; }
  [[nodiscard]] int row_of_line(int line) const { return index_.row_of(line); }
  /// The indent guides: each line's levels (a blank line the lesser of those around it), the
  /// columns a level is wide, and the level of the block the cursor is in over its lines (or,
  /// while another view has the focus, the block of the first line linked to where it is).
  struct Guides {
    std::vector<int> levels;
    int step = 0;
    int active = -1, first = 0, last = -1;
  };
  [[nodiscard]] Guides guides() const;
  /// Folds the block `line` opens to that one line, or unfolds it: the gutter's chevron.
  void toggle_fold(int line);
  /// Whether the block `line` opens is folded.
  [[nodiscard]] bool folded(int line) const;
  /// The strip over the C (for tests).
  [[nodiscard]] FunctionStrip* strip() const { return strip_; }
  /// Where the gutter's chevron for `line` is, in the viewport (for tests).
  [[nodiscard]] QPoint fold_point(int line) const;
  [[nodiscard]] bool line_hidden(int line) const { return index_.is_hidden(line); }
  /// The rows of the diff, by line, as painted: '-' or '+' (for tests).
  [[nodiscard]] QString diff_of(int line) const;
  /// The lines as shown, diff rows and all (for tests).
  [[nodiscard]] int row_count() const { return static_cast<int>(lines_.size()); }
  [[nodiscard]] QString row_text(int line) const { return line >= 0 && line < row_count() ? line_text(line) : QString(); }
  /// A line's number in the C itself; 0 for a row a proposal adds.
  [[nodiscard]] int line_number(int line) const;
  /// Where a row's accept or reject button is, in the viewport, once painted (for tests).
  [[nodiscard]] std::optional<QRectF> glyph_rect(int line, bool accept) const;
  /// The card of the changed word pointed at, or that the cursor's on, and its buttons, once
  /// painted (for tests); none while it isn't up.
  [[nodiscard]] std::optional<QRectF> word_card() const;
  [[nodiscard]] std::optional<QRectF> word_glyph_rect(bool accept) const;
  /// Where a line's columns `from` to `to` are, in the viewport (for tests).
  [[nodiscard]] QRectF cells(int line, int from, int to) const;
  /// Shows provenance on names: `marks` says a token's state.
  void set_indicators(Indicators* indicators, std::function<program::Provenance(const decomp::CToken&)> marks);
  /// Draws the program's overlays by the addresses the C came from: a layer over all of
  /// a line's tokens fills the line, one over some of them fills those tokens.
  void set_overlays(ProgramOverlays* overlays);
  /// The program's byte order, for what a constant reads as.
  void set_big_endian(bool big) { big_endian_ = big; }
  /// Where the minimap is, if it shows: a function taller than the view, with it on (for tests).
  [[nodiscard]] QRect minimap() const { return minimap_rect().toAlignedRect(); }
  /// The hints on a line, as shown (for tests).
  [[nodiscard]] QStringList hints(int line) const;
  /// The overlays' fills on a line as last painted: the line's, then each token's (for tests).
  [[nodiscard]] std::vector<QColor> overlay_fills(int line) const;
  /// Reads the names again.
  void refresh_names();
  /// What's on show, if anything.
  [[nodiscard]] const std::shared_ptr<const decomp::DecodedFunction>& function() const { return function_; }
  /// The C, for tests and Copy All.
  [[nodiscard]] QString text() const;
  /// The function as it shows, written to `path`: HTML for .html or .htm, PDF for .pdf
  /// (in the colors and pages the export.html.* and export.pdf.* settings say), else its C.
  /// What went wrong, or nothing.
  [[nodiscard]] QString export_view(const QString& path, const QString& title) const;
  /// Marks the lines of `a`, and brings them into view unless the cursor's there already.
  void mark_address(program::Address a, bool reveal = true);
  /// The lines a finding rests on, lit in the AI's tint by their addresses' tokens, and kept so as
  /// the C is laid out again; none clears them.
  void set_cited(std::vector<program::Address> addresses);
  [[nodiscard]] const std::set<int>& cited_lines() const { return cited_lines_; }
  /// Puts the cursor on the first token of a high p-code op (its time), else of a varnode (the
  /// decompiler's reference to it), saying nothing of it: a p-code graph's vertex shown in the C.
  /// Whether there's such a token.
  bool show_token(int op_uniq, int varnode_ref);
  /// The address the cursor's token stands for.
  [[nodiscard]] std::optional<program::Address> cursor_address() const;
  /// The token at the cursor, and where it leads: a call's target, a label, a global.
  [[nodiscard]] const decomp::CToken* cursor_token() const;
  /// What the cursor is on, as the context menu sorts things: a selection, when there is one.
  [[nodiscard]] ItemKind cursor_kind() const;
  /// The type whose name the cursor is on, in the Data Types panel or its editor, as a click
  /// with Ctrl or a double-click does; whether there was one.
  bool request_type_at_cursor(bool edit);
  /// Whether the cursor is on the function's return type (ClangReturnType): a type before the
  /// function's own name, on its signature's line.
  [[nodiscard]] bool cursor_on_return_type() const;
  [[nodiscard]] std::optional<program::Address> cursor_target() const;
  /// The string at the cursor as the C writes it, without its quotes; none on anything else.
  [[nodiscard]] std::optional<QString> cursor_string() const;
  /// Where an edit box for the cursor goes, in the viewport.
  [[nodiscard]] QPoint cursor_point() const;
  /// Where the name under the cursor is drawn, for editing it there: a variable's, a function's
  /// or a label's, wholly in view. None on anything else, or when it's scrolled out of view.
  [[nodiscard]] std::optional<InPlace> cursor_name_place() const;
  /// How many tokens name the function's high symbol `id`: its declaration and its uses.
  [[nodiscard]] int uses_of(std::uint64_t id) const;
  /// Puts the cursor where `global` (a screen point) is, as a click there would.
  void place_cursor(QPoint global);

  /// Follows the token at the cursor: a name, a label.
  bool follow_cursor();
  /// Copies the selection, or else the cursor's line.
  void copy_selection();
  /// What's selected, else the cursor's line: what the rule bisect looks for.
  [[nodiscard]] QString selection_or_line() const;
  void select_all();
  /// Pins the token at the cursor, or unpins it if it is pinned.
  bool toggle_pin();
  bool clear_highlights();
  /// Highlights what the cursor's variable reaches, or what reaches it (DecompilerUtils'
  /// slices): over varnodes and the ops between them.
  bool slice(bool forward);
  /// Highlight Defined Use: the cursor's varnode where it shows, and the op defining it.
  bool def_use();
  /// The provenance a name's mark says, at its first use shown; none where it isn't shown (for tests).
  [[nodiscard]] std::optional<program::Provenance> mark_of(const QString& name) const;
  /// How many tokens a slice or Highlight Defined Use marks, for tests.
  [[nodiscard]] const std::vector<QString>& pins() const { return pins_; }
  [[nodiscard]] std::size_t marked_tokens() const { return slice_.size(); }
  /// Next and Previous Highlighted Token: the cursor to the next token, after it or
  /// before it, round the end, with a pinned highlight's text (or, none pinned, the cursor's
  /// token's). Whether there was one.
  bool step_highlight(bool forward);
  /// Go To Next and Previous Brace (DecompilerUtils.getNextBrace): the cursor to the brace
  /// closing the block it's in, or opening it. Whether there was one.
  bool go_to_brace(bool forward);
  /// Finds in the C as it's shown, marking the matches (the find bar). What's wrong with an
  /// expression that can't be read; empty otherwise.
  QString set_find(const QString& text, bool case_sensitive, bool regex);
  void find_next(bool forward, bool from_cursor_line);
  [[nodiscard]] FindBar& find_bar();

  /// Whether the hover is on an indicator's mark, not on the text it marks.
  [[nodiscard]] bool hover_on_mark() const { return hover_piece_ != nullptr && hover_piece_->symbol && hover_piece_->mark != nullptr; }

  /// The strip's chips at its right (the AI's of the function); a click on one is strip_chip.
  void set_strip_chips(std::vector<FunctionStrip::Chip> chips);

 Q_SIGNALS:
  /// Hidden lines shown by the view itself: the row they left clicked, or the cursor taken there.
  void lines_shown(int id);
  /// A zone taken out by the view: another function shown.
  void zone_removed(int id);
  /// One of the Data Types panel's types was dropped here, by its key: the cursor is where
  /// it was dropped.
  void type_dropped(const QString& key);
  /// The cursor moved to a token of `a`, by the user.
  void cursor_moved(geryon::program::Address a);
  /// The cursor moved to a token of these, by the user: the high p-code's references, or -1.
  void token_selected(int op_uniq, int varnode_ref);
  /// A token asks to go somewhere: a call's target, a label, a global.
  void follow_requested(geryon::program::Address a);
  /// A comment annotation's URL or program was followed.
  void annotation_requested(const QString& target);
  /// A type's name followed: shown in the Data Types panel, or with `edit` (a double-click)
  /// opened in its editor.
  void type_requested(const geryon::decomp::CToken& token, bool edit);
  void context_requested(QPoint global, const geryon::ui::DecompilerContext& context);
  /// The mouse has rested on a token, which goes to `target` if anywhere.
  void hover_requested(const geryon::decomp::CToken& token, std::optional<geryon::program::Address> target, QPoint global);
  /// ✓ or ✗ was clicked: a new line's, for all it changes, or a word's own.
  void review_requested(const geryon::ui::DecompilerView::Proposals& proposals, bool accept);
  void hover_left();
  /// What a card was about isn't there any more: the code scrolled, or it's another function's.
  void hover_gone();
  /// A click on an indicator's mark (an AI change's): its card stays.
  void mark_clicked();
  /// Tab (take) or Shift+Tab (drop) on a ghost name.
  void ghost_answered(const QString& name, bool take);
  /// The mouse let go with a selection of more than a word: where its lines are, in the viewport.
  void selection_released(QRect lines);
  void strip_chip(int id);

 protected:
  /// Tab stays here while the cursor is on a ghost name.
  bool focusNextPrevChild(bool next) override;
  void paintEvent(QPaintEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  void scrollContentsBy(int dx, int dy) override;
  void keyPressEvent(QKeyEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void dragEnterEvent(QDragEnterEvent* event) override;
  void dragMoveEvent(QDragMoveEvent* event) override;
  void dropEvent(QDropEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mouseReleaseEvent(QMouseEvent* event) override;
  void leaveEvent(QEvent* event) override;
  void mouseDoubleClickEvent(QMouseEvent* event) override;
  void contextMenuEvent(QContextMenuEvent* event) override;
  bool event(QEvent* event) override;
  bool viewportEvent(QEvent* event) override;

 private:
  ViewRows view_rows_;
  RowIndex index_;
  int next_row_id_ = 1;
  std::map<int, QRect> zone_rects_;  ///< as last placed
  /// The rows anew, after the lines or what's over them changed.
  void rebuild_rows();
  /// Zones' widgets where their rows are.
  void place_zones();
  /// Shows whatever hides `line`.
  void reveal(int line);
  /// Takes every zone out and forgets hidden lines (another function).
  void clear_rows();
  /// The line on row `row`, or the nearest shown one: in `direction`, then the other way.
  [[nodiscard]] int visible_line(int row, int direction) const;
  /// The line a step of `by` rows from `line` lands on, over hidden lines, summaries and zones.
  [[nodiscard]] int step_line(int line, int by) const;
  /// The row under a point in the viewport (clamped).
  [[nodiscard]] int row_at(QPoint at) const;
  [[nodiscard]] int zone_rows(const Zone& zone) const;
  /// A row that isn't a line of C: what a hidden run leaves, or a zone's (`top`: the first in view).
  void paint_extra_row(QPainter& p, const ViewRow& row, double y, bool top);
  /// A token as painted.
  struct Piece {
    QString text;
    int column = 0;
    int line = 0;
    const decomp::CToken* token = nullptr;
    const Indicator* mark = nullptr;
    bool symbol = false;  ///< an indicator's symbol: a cell of its own, not part of the text
    bool hint = false;    ///< a constant's meaning, after it (a symbol too): its text, or NULL
    bool ghost = false;   ///< a hint that's the AI's suggested name for a default one
    bool key = false;     ///< after the ghost at the cursor: the key that takes it
    int diff = 0;         ///< in the inline diff: 1 what changes on a new row, 2 on an old row, 3 a renamed use
    int proposal = -1;    ///< in review_: the change it's a word of
  };
  struct Spot {
    int line = 0;
    int column = 0;
    friend bool operator==(const Spot&, const Spot&) = default;
    friend auto operator<=>(const Spot&, const Spot&) = default;
  };

  void lay_out();
  /// Where someone is in a function: the cursor, what it's on, and how far it's scrolled.
  struct Place {
    Spot cursor;
    int top = 0, left = 0;
    QString text = {};
    std::optional<program::Address> at = std::nullopt;
    int offset = 0;
  };
  [[nodiscard]] Place place() const;
  void put_back(const Place& was);
  // The review's diff (decompiler_review.cc).
  /// Puts the review's diff rows in, once the lines are laid out.
  void apply_review();
  /// What's kept by line (the cursor, folds, zones) stays with the C's own lines as diff rows come
  /// and go; `was`: numbers_ as it was.
  void follow_rows(const std::vector<int>& was);
  std::vector<InlineProposal> review_;
  struct DiffRow {
    std::vector<int> proposals;  ///< in review_: what its ✓ and ✗ take
    bool added = false;
    bool buttons = false;  ///< ✓ and ✗ go at its end
  };
  std::map<int, DiffRow> diff_rows_;            ///< by line
  std::deque<decomp::CToken> diff_tokens_;      ///< what the diff's own pieces stand for
  std::vector<int> numbers_;  ///< each line's number in the C, or for a diff's new row, minus its line's
  struct Glyph {
    QRectF rect;
    int line = -1;  ///< the row it's at the end of; -1 on the word's card
    std::vector<int> proposals;
    bool accept = false;
  };
  std::vector<Glyph> glyphs_;  ///< as last painted
  [[nodiscard]] const Glyph* glyph_at(QPointF at) const;
  /// The sign of what the function's own name comes from (an import, the AI), or null.
  [[nodiscard]] const Indicator* own_name_mark() const;
  [[nodiscard]] Proposals proposals_of(const std::vector<int>& indices) const;
  /// ✓ and ✗ from (x, y), in a row `height` tall, what they take after them; where they end.
  double paint_glyphs(QPainter& p, double x, double y, double height, int line, const std::vector<int>& proposals);
  /// The gutter's sign, then a new row's ✓ and ✗ from `x`, in sight on a long line too.
  void paint_diff_row(QPainter& p, const DiffRow& row, int line, double x, double y);
  /// The card of the word pointed at or at the cursor: what changes, how sure, why, its ✓ and ✗.
  struct WordCard {
    Spot word;
    bool pointed = false;  ///< the mouse's: it goes when that leaves the two of them
    QRectF at, frame;      ///< the word and the card, as last painted
  };
  std::optional<WordCard> card_;
  void paint_word_card(QPainter& p);
  /// The card is the cursor's word's, if a proposal changes that one.
  void update_word_card();
  void hide_word_card();
  std::function<std::vector<CommentRun>(const std::string&)> comment_links_;
  /// A comment's annotations, a token each, and where each goes.
  std::deque<decomp::CToken> link_tokens_;
  std::map<const decomp::CToken*, CommentRun> links_;
  /// Puts the annotations on the lines they are of, once the lines are laid out.
  void place_annotations();
  std::vector<std::pair<QString, QString>> annotation_texts_;
  QString annotation_entry_;
  std::map<int, QString> annotations_;  ///< by line
  [[nodiscard]] int left_margin() const;
  /// The gutter, left to right: the marks' column, the line numbers' right edge, the chevrons'.
  struct Gutter {
    double marks = 0, numbers = 0, chevron = 0, chevron_width = 0;
  };
  [[nodiscard]] Gutter gutter() const;
  /// The line the view is at: the cursor's, or while another view has the focus, the first
  /// line linked to where that is.
  [[nodiscard]] int here_line() const;
  /// The C's blocks, by its braces: how it's indented doesn't say (a comment stands at its own
  /// column, a statement's second line further in).
  struct Blocks {
    std::vector<int> levels;  ///< how many blocks each line is in; a blank one the fewer of those around it
    std::vector<int> closes;  ///< the line that closes the block a line opens; -1: it opens none
    std::vector<int> opener;  ///< the line that opened the block a line closes, else the one it's in; -1: none
    int step = 0;             ///< the C's smallest indent: how wide a level is
  };
  Blocks blocks_;
  void find_blocks();
  /// The lines a fold of the block `line` ends in opening hides: the block's and the one that closes it.
  [[nodiscard]] std::optional<std::pair<int, int>> fold_range(int line) const;
  /// After a folded line: "…", then its closing line from the brace on; where that ends.
  double paint_fold(QPainter& p, int line, double x, double y, const QColor& behind);
  /// The code's right edge: the minimap's left, where it shows.
  [[nodiscard]] double code_right() const;
  /// Comments come word by word: what each word's whole comment is, and its last word, which the
  /// comment's mark goes after.
  struct CommentWord {
    const decomp::CToken* whole = nullptr;
    const Indicator* mark = nullptr;
    bool last = false;
  };
  [[nodiscard]] std::map<const decomp::CToken*, CommentWord> comment_words();
  std::deque<decomp::CToken> comment_tokens_;  ///< the whole comments
  /// Columns `start` to `end` of a line as text, without indicators' symbols.
  [[nodiscard]] QString line_part(int line, int start, int end) const;
  Indicators* indicators_ = nullptr;
  std::function<program::Provenance(const decomp::CToken&)> marks_;
  std::map<int, const Indicator*> line_marks_;  ///< lines with a marked name
  QPointer<QObject> overlays_;  ///< a ProgramOverlays, watched by overlays_watch_
  QMetaObject::Connection overlays_watch_;
  /// Each painted line's overlay fills: the line's, then its tokens' (by piece).
  struct OverlayLine {
    std::vector<QColor> line;
    std::vector<std::pair<const Piece*, QColor>> tokens;
  };
  std::map<int, OverlayLine> overlay_lines_;
  [[nodiscard]] OverlayLine overlay_line(int line);
  void update_font();
  void update_scrollbars();
  /// `clicked`: what's under the pointer, which is in view and stays there.
  void move_cursor(Spot to, bool selecting, bool clicked = false);
  /// Scrolls so that a line shows, clear of the find bar.
  void ensure_visible(int line);
  /// Scrolls sideways so that columns `from` to `to` show, no further than needed.
  void show_columns(int from, int to);
  void update_highlight();
  void update_matches();
  void place_find_bar();
  /// The rows at the top of the view the find bar covers while it's out.
  [[nodiscard]] int covered_rows() const;
  /// A line's text, its hints left out; `columns`, if given, gets each character's column.
  [[nodiscard]] QString line_text(int line, std::vector<int>* columns = nullptr) const;
  /// Where a step left or right from `column` lands: not inside a hint.
  [[nodiscard]] int past_hint(int line, int column, bool forward) const;
  bool big_endian_ = false;
  /// The minimap down the right edge, if it shows.
  [[nodiscard]] QRectF minimap_rect() const;
  void paint_minimap(QPainter& p);
  /// Scrolls so the minimap's row at `y` is in the middle of the view.
  void minimap_scroll(double y);
  bool minimap_drag_ = false;
  /// The lines as they show: a guess's ? left to its indicator.
  [[nodiscard]] std::vector<decomp::CLine> shown_lines() const;
  void find_partner();
  [[nodiscard]] Spot spot_at(QPoint at) const;
  [[nodiscard]] const Piece* piece_at(Spot s) const;
  [[nodiscard]] QString selected_text() const;
  [[nodiscard]] std::optional<program::Address> address_of(const Piece& piece) const;
  [[nodiscard]] std::optional<program::Address> line_address(int line) const;
  [[nodiscard]] std::optional<program::Address> target_of(const Piece& piece) const;
  [[nodiscard]] std::string_view color_token(const decomp::CToken& t) const;
  [[nodiscard]] QString highlight_text(const Piece& piece) const;

  settings::Store& store_;
  std::shared_ptr<const decomp::DecodedFunction> function_;
  QString message_;
  bool skeleton_ = false;
  EmptyState* empty_ = nullptr;  ///< over the page while there's no C: the message
  Shimmer* shimmer_ = nullptr;
  std::vector<std::vector<Piece>> lines_;
  std::vector<int> line_columns_;  ///< each line's length
  QFont font_;
  std::optional<QFontMetricsF> metrics_;
  double char_width_ = 8, line_height_ = 16;
  double mark_height_ = 16;  ///< as tall as what's beside a line's letters gets
  Spot cursor_;
  std::optional<Spot> anchor_;  ///< the selection's other end
  bool dragging_ = false;
  QString highlight_;
  std::vector<QString> pins_;
  const Piece* partner_ = nullptr;  ///< the bracket matching the cursor's
  const Piece* cursor_bracket_ = nullptr;
  std::set<int> marked_lines_;
  std::vector<program::Address> cited_;  ///< a finding's addresses, its lines lit
  std::set<int> cited_lines_;
  void find_cited();
  FunctionStrip* strip_ = nullptr;    ///< the function's name and signature, over the C
  std::vector<FunctionStrip::Chip> strip_chips_;  ///< the AI's, from the tab
  std::map<QString, QString> ghosts_;  ///< default name → the AI's suggestion
  const decomp::CToken* ghost_here_ = nullptr;  ///< the use of one that the cursor is on
  /// Whether `t` is a name with a ghost.
  [[nodiscard]] bool has_ghost(const decomp::CToken& t) const;
  /// The ghost at the cursor with its key, as the cursor comes onto a name and leaves it.
  void update_ghost_here();
  /// Lays the code out again with the cursor staying on what it's on.
  void lay_out_in_place();
  /// The strip for the function shown: its name, (its parameters) → its return, from the C.
  void update_strip();
  std::map<int, int> folds_;          ///< a fold's run, by the line that opens its block
  std::map<int, QRectF> fold_chips_;  ///< a folded line's "… }", as painted
  struct Match {
    int line = 0, start = 0, length = 0;
  };
  QString find_text_;
  bool find_case_ = false, find_regex_ = false;
  std::vector<Match> matches_;
  FindBar* find_bar_ = nullptr;
  /// What the pointer was on isn't there any more.
  void drop_hover();
  QTimer* hover_timer_ = nullptr;
  const Piece* hover_piece_ = nullptr;
  QPoint hover_at_;
  std::set<const decomp::CToken*> slice_;
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
