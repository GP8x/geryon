#pragma once

#include <QAbstractScrollArea>
#include <QPointer>
#include <QTimer>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/program.hh"
#include "geryon/search/bytes.hh"
#include "geryon/settings/store.hh"
#include "hex_format.hh"

namespace geryon::ui {

class FindBar;
class ProgramDocument;
class ProgramOverlays;

/// The Hex tab's view: the program's memory a row of `hex.bytes_per_line` bytes at a
/// time, each block after a rule with its name, in the columns `hex.columns` names. It edits only
/// with editing on: typed bytes gather as a pending run, drawn in the pending color, which is
/// patched as one step (Editor::patch) on Enter, on leaving the run, when it has been still for
/// `hex.commit_idle`, or when editing stops; Esc drops it.
class HexView : public QAbstractScrollArea {
  Q_OBJECT

 public:
  enum class AddressMode { Address, FileOffset, BlockOffset };

  HexView(settings::Store& store, QWidget* parent = nullptr);
  ~HexView() override;

  void set_document(std::shared_ptr<ProgramDocument> document, ProgramOverlays* overlays);
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }

  [[nodiscard]] program::Address cursor() const { return cursor_; }
  /// Moves the cursor to a byte and shows it; not a move of the user's (nothing is followed).
  void go_to(program::Address a);
  [[nodiscard]] const program::AddressSet& selection() const { return selection_; }
  void set_selection(const program::AddressSet& set);

  /// Its find bar, for bytes or for text, made the first time.
  FindBar& find_bar();
  /// Highlights the bytes `text` reads as (none when empty): hex digits, or characters in the text
  /// column's charset. What's wrong with it, if it can't be read; empty otherwise.
  QString set_find(const QString& text, bool case_sensitive, bool hex);
  /// Moves to the next match past the cursor (or from it on), then round the other end.
  void find_next(bool forward, bool from_cursor);
  /// The selection's bytes as hex digits, if they're few enough to look for.
  [[nodiscard]] QString selected_bytes() const;

  [[nodiscard]] const std::vector<hex::Column>& columns() const { return columns_; }
  [[nodiscard]] int current_column() const { return column_; }
  void set_current_column(int column);
  [[nodiscard]] AddressMode address_mode() const { return address_mode_; }

  [[nodiscard]] bool editing() const { return editing_; }
  void set_editing(bool on);
  [[nodiscard]] bool has_pending() const { return !pending_.empty() || entry_.has_value(); }
  [[nodiscard]] const std::map<program::Address, std::byte>& pending() const { return pending_; }
  /// Typed as the keyboard would type it, for tests and pasting a value: each character in turn.
  void type_text(const QString& text);
  /// Pasted bytes at the cursor, pending as typed ones are (Enter patches them, Esc drops them);
  /// what went wrong, or nothing.
  QString paste(const std::vector<std::byte>& bytes);
  /// The pending run patched, one step: what went wrong, or nothing.
  QString commit();
  void drop_pending();
  /// The selected bytes (the cell at the cursor with none) as the cursor's column shows them.
  [[nodiscard]] QString copy_text() const;
  void copy();

  /// The program changed: its bytes and code are read again.
  void refresh();
  /// Rows start that many bytes past a multiple of hex.bytes_per_line (Ghidra's Alignment
  /// Offset): moved by Shift Bytes Left and Right, the tab's own.
  [[nodiscard]] int shift() const { return shift_; }
  void shift_by(int bytes);
  /// File mode: the program's imported file by offset, every byte of it, what no block maps
  /// grayed, patched bytes marked; read only. The cursor still follows the listing through the
  /// bytes the blocks map. The tab's own.
  [[nodiscard]] bool file_mode() const { return file_mode_; }
  void set_file_mode(bool on);
  /// The memory address a cell is (in File mode, the one its file byte is mapped to), if any.
  [[nodiscard]] std::optional<program::Address> memory_address(program::Address a) const;
  /// The selection in memory (in File mode, what its file bytes are mapped to); none if some of it isn't there.
  [[nodiscard]] std::optional<program::AddressSet> memory_selection() const;
  /// A file byte's offset in its file (File mode), for the status line.
  [[nodiscard]] std::optional<std::uint64_t> file_offset(program::Address a) const;
  /// Where a pointer-sized cell's value points, if it's an address in memory (hex.pointers).
  [[nodiscard]] std::optional<program::Address> pointer_at(int column, program::Address a) const;
  /// The settings were read again (columns, bytes per line, address mode).
  void read_settings();
  /// The first row of a block and the rows: for tests.
  [[nodiscard]] std::uint64_t row_count() const { return rows_; }
  [[nodiscard]] std::optional<std::uint64_t> row_of(program::Address a) const;
  /// A cell's text as drawn, pending bytes included: for tests.
  [[nodiscard]] QString cell_text(int column, program::Address a) const;

 Q_SIGNALS:
  /// The user moved the cursor here.
  void cursor_moved(geryon::program::Address a);
  /// A pointer was Ctrl+clicked, or Enter pressed on it: its target, for the listing to go to.
  void follow_requested(geryon::program::Address a);
  void selection_changed();
  /// The context menu is wanted at a screen point, for the byte at the cursor.
  void menu_requested(QPoint global);
  void editing_changed(bool on);
  /// Something to say in the status bar.
  void message(const QString& text);
  /// What find_next came to, and which match of how many ("3 of 14") where that's quickly told.
  void find_finished(bool found, bool wrapped, const QString& which);

 protected:
  bool event(QEvent* event) override;
  bool viewportEvent(QEvent* event) override;
  void paintEvent(QPaintEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void focusOutEvent(QFocusEvent* event) override;
  void contextMenuEvent(QContextMenuEvent* event) override;
  bool focusNextPrevChild(bool next) override;

 private:
  /// What the rows run over: the memory blocks, or in File mode the imported files' bytes.
  struct Segment {
    std::string name;
    program::Address start;
    std::uint64_t length = 0;
    const program::MemoryBlock* block = nullptr;
    const program::FileBytes* file = nullptr;
    [[nodiscard]] program::Address end() const { return {start.space, start.offset + length - 1}; }
  };
  /// File mode: a run of a file's bytes a block maps, and the address its first goes to.
  struct FileRange {
    std::uint64_t from = 0, to = 0;  ///< in file_space_, `to` past the last
    program::Address start;
  };
  [[nodiscard]] const Segment* segment_at(program::Address a) const;
  [[nodiscard]] std::optional<program::Address> file_address(program::Address memory) const;
  struct Row {
    std::size_t block = 0;
    bool rule = false;          ///< the block's rule, with its name
    program::Address first;     ///< a data row's first byte (which may be before its block's start)
  };
  struct Hit {
    int column = -1;  ///< -1: the address column
    program::Address address;
    int position = 0;  ///< the character in the cell
  };
  [[nodiscard]] Row row_at(std::uint64_t row) const;
  [[nodiscard]] std::optional<Hit> hit(QPoint p) const;
  void layout_rows();
  void update_scrollbars();
  void ensure_visible(program::Address a);
  void place_find_bar();
  /// The rows at the top of the view the find bar covers while it's out.
  [[nodiscard]] int covered_rows() const;
  /// True if what's looked for is at `at` of these bytes.
  [[nodiscard]] bool matches(std::span<const std::optional<std::byte>> bytes, std::size_t at) const;
  /// The match nearest `from` that way in the imported files' own bytes (File mode).
  [[nodiscard]] std::optional<program::Address> find_in_files(program::Address from, bool forward) const;
  [[nodiscard]] std::optional<program::Address> find_from(program::Address from, bool forward) const;
  /// "3 of 14" for the match at the cursor; empty if there are more than can be listed at once.
  [[nodiscard]] QString which_match();
  /// The target of the pointer cell `a` is in, in a column that shows pointers.
  [[nodiscard]] std::optional<program::Address> pointed_to(int column, program::Address a) const;
  /// Moves the cursor as the user does: the selection kept or extended, the run committed when
  /// the cursor leaves it.
  void move_to(program::Address a, int position, bool extend);
  [[nodiscard]] std::optional<program::Address> step(program::Address a, std::int64_t bytes) const;
  [[nodiscard]] bool readable(program::Address a) const;
  /// The bytes from `a` as they'd be with the pending run, none where there are none.
  [[nodiscard]] std::vector<std::optional<std::byte>> bytes_at(program::Address a, int count) const;
  void put_pending(program::Address a, const std::vector<std::byte>& bytes);
  void type_char(char32_t c);
  [[nodiscard]] QString address_text(program::Address a, std::size_t block) const;
  [[nodiscard]] int column_x(int column) const;
  [[nodiscard]] int cell_x(int column, int cell) const;
  [[nodiscard]] int cells_per_row(int column) const;
  [[nodiscard]] int cell_chars(int column) const;

  settings::Store& store_;
  settings::Store::Subscription subscription_;
  std::shared_ptr<ProgramDocument> document_;
  QPointer<ProgramOverlays> overlays_;
  std::vector<hex::Column> columns_;
  int bytes_per_line_ = 16;
  AddressMode address_mode_ = AddressMode::Address;
  bool tint_units_ = true, highlight_line_ = true, highlight_equal_ = true, pointers_ = true, outline_data_ = true;
  int shift_ = 0;
  std::vector<Segment> segments_;
  std::vector<FileRange> file_map_;
  bool file_mode_ = false;
  program::AddressSpace file_space_;
  // Rows: each block's first row and its first data row's first byte.
  std::vector<std::uint64_t> block_row0_;
  std::vector<program::Address> block_first_;
  std::uint64_t rows_ = 0;
  int char_w_ = 8, line_h_ = 16, address_chars_ = 8;

  program::Address cursor_, anchor_;
  int column_ = 0, position_ = 0;
  program::AddressSet selection_;
  bool editing_ = false;
  std::map<program::Address, std::byte> pending_;
  /// A Decimal, Octal or Float cell's value as it's typed, at its cell.
  std::optional<QString> entry_;
  program::Address entry_at_;
  QTimer* idle_ = nullptr;
  bool dragging_ = false;
  bool clicking_ = false;  ///< what's clicked is in view, and stays under the pointer
  FindBar* find_bar_ = nullptr;
  search::ByteQuery find_;
  search::BytePattern found_;  ///< and as bytes; none while there's nothing to look for
  std::optional<std::vector<program::Address>> listed_;  ///< its matches in order, none of them if there are too many
};

}  // namespace geryon::ui
