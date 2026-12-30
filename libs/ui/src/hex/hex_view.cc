#include "hex_view.hh"

#include <QClipboard>
#include <QElapsedTimer>
#include <QFocusEvent>
#include <QFontMetrics>
#include <QGuiApplication>
#include <QHelpEvent>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QScopedValueRollback>
#include <QScrollBar>

#include <algorithm>
#include <cmath>
#include <limits>
#include <ranges>
#include <utility>

#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "live_fonts.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

/// What comes before the addresses.
int margin() { return space(Space::M); }

using program::Address;

QColor token(std::string_view name) {
  const ThemeManager* tm = ThemeManager::instance();
  return tm != nullptr ? tm->color(name) : QColor();
}

QString qs(const std::string& s) { return QString::fromStdString(s); }

}  // namespace

HexView::HexView(settings::Store& store, QWidget* parent) : QAbstractScrollArea(parent), store_(store) {
  // File mode's own space: offsets in the imported files.
  file_space_.name = "file";
  file_space_.type = program::SpaceType::Other;
  file_space_.bits = 64;
  setFocusPolicy(Qt::StrongFocus);
  setAttribute(Qt::WA_InputMethodEnabled, true);
  viewport()->setCursor(Qt::IBeamCursor);
  idle_ = new QTimer(this);
  idle_->setSingleShot(true);
  connect(idle_, &QTimer::timeout, this, [this] {
    if (has_pending()) {
      if (const QString problem = commit(); !problem.isEmpty()) Q_EMIT message(problem);
    }
  });
  connect(&CodeZoom::instance(), &CodeZoom::changed, this, &HexView::read_settings);
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::any_of(changed, [](const std::string& k) { return k.starts_with("hex.") || k.starts_with("appearance.code_font"); })) read_settings();
  });
  read_settings();
}

HexView::~HexView() = default;

void HexView::read_settings() {
  columns_.clear();
  for (const std::string& spec : store_.get(keys::hex_columns)) {
    if (auto c = hex::parse_spec(spec)) {
      columns_.push_back(std::move(*c));
    } else {
      Q_EMIT message(qs(c.error().message));
    }
  }
  if (columns_.empty()) columns_ = {hex::Column{}, hex::Column{.kind = hex::Kind::Text}};
  column_ = std::clamp(column_, 0, static_cast<int>(columns_.size()) - 1);
  bytes_per_line_ = static_cast<int>(std::clamp<std::int64_t>(store_.get(keys::hex_bytes_per_line), 1, 256));
  const std::string mode = store_.get(keys::hex_address_mode);
  address_mode_ = mode == "file_offset" ? AddressMode::FileOffset : mode == "block_offset" ? AddressMode::BlockOffset : AddressMode::Address;
  tint_units_ = store_.get(keys::hex_tint_units);
  highlight_line_ = store_.get(keys::hex_highlight_line);
  highlight_equal_ = store_.get(keys::hex_highlight_equal);
  pointers_ = store_.get(keys::hex_pointers);
  outline_data_ = store_.get(keys::hex_outline_data);
  idle_->setInterval(static_cast<int>(std::clamp<std::int64_t>(store_.get(keys::hex_commit_idle), 0, 600000)));
  QFont font = code_font(store_);
  setFont(font);
  viewport()->setFont(font);
  const QFontMetrics fm(font);
  char_w_ = std::max(1, fm.horizontalAdvance(QLatin1Char('0')));
  line_h_ = static_cast<int>(code_line_height(store_, QFontMetricsF(font)));  // the listing's
  layout_rows();
}

void HexView::set_document(std::shared_ptr<ProgramDocument> document, ProgramOverlays* overlays) {
  if (document != document_) {
    if (!pending_.empty()) (void)commit();
    drop_pending();
    selection_.clear();
  }
  document_ = std::move(document);
  overlays_ = overlays;
  layout_rows();
  if (!segments_.empty() && !cursor_.valid()) cursor_ = anchor_ = segments_.front().start;
  viewport()->update();
}

void HexView::layout_rows() {
  listed_.reset();
  block_row0_.clear();
  block_first_.clear();
  segments_.clear();
  file_map_.clear();
  rows_ = 0;
  address_chars_ = 8;
  if (document_ != nullptr) {
    const auto bpl = static_cast<std::uint64_t>(bytes_per_line_);
    const program::Program& p = document_->program();
    if (file_mode_) {
      // Each imported file, a line's gap between them, and where the blocks map its bytes.
      std::uint64_t base = 0;
      for (const program::FileBytes& fb : p.file_bytes()) {
        if (fb.size <= 0) continue;
        segments_.push_back(Segment{fb.name, Address{&file_space_, base}, static_cast<std::uint64_t>(fb.size), nullptr, &fb});
        for (const program::MemoryBlock& b : p.blocks()) {
          for (const program::SubBlock& sub : b.subs) {
            if (sub.type != program::SubBlock::FileBytes || sub.int_data != fb.id) continue;
            const std::uint64_t from = base + static_cast<std::uint64_t>(sub.long_data);
            file_map_.push_back(FileRange{from, from + sub.length, Address{b.start.space, b.start.offset + sub.offset}});
          }
        }
        base += (static_cast<std::uint64_t>(fb.size) + bpl - 1) / bpl * bpl + bpl;
      }
      std::ranges::sort(file_map_, {}, &FileRange::from);
    } else {
      for (const program::MemoryBlock& b : p.blocks()) {
        if (b.length > 0) segments_.push_back(Segment{b.name, b.start, b.length, &b, nullptr});
      }
    }
    for (const Segment& seg : segments_) {
      // Rows start at the shift past a multiple of the bytes per line.
      const std::uint64_t shift = static_cast<std::uint64_t>(shift_) % bpl;
      const Address first{seg.start.space, seg.start.offset - (seg.start.offset + bpl - shift) % bpl};
      block_row0_.push_back(rows_);
      block_first_.push_back(first);
      rows_ += 1 + (seg.end().offset - first.offset) / bpl + 1;
      // As wide as loaded memory's addresses: other spaces' longer names are cut short.
      if (!file_mode_ && seg.start.space != nullptr && seg.start.space->is_loaded()) {
        const int chars = static_cast<int>(program::ghidra_address_string(seg.end()).size());
        address_chars_ = std::max(address_chars_, std::min(chars, 24));
      }
    }
    if (address_mode_ != AddressMode::Address || file_mode_) address_chars_ = std::max(address_chars_, 9);
  }
  update_scrollbars();
  viewport()->update();
}

const HexView::Segment* HexView::segment_at(Address a) const {
  for (const Segment& seg : segments_) {
    if (seg.start.space == a.space && seg.start <= a && a <= seg.end()) return &seg;
  }
  return nullptr;
}

std::optional<Address> HexView::memory_address(Address a) const {
  if (!file_mode_) return a;
  auto it = std::ranges::upper_bound(file_map_, a.offset, {}, &FileRange::from);
  if (it == file_map_.begin()) return std::nullopt;
  --it;
  if (a.space != &file_space_ || a.offset >= it->to) return std::nullopt;
  return Address{it->start.space, it->start.offset + (a.offset - it->from)};
}

std::optional<program::AddressSet> HexView::memory_selection() const {
  if (!file_mode_) return selection_;
  program::AddressSet out;
  for (const auto& range : selection_.ranges()) {
    for (std::uint64_t at = range.first.offset; at <= range.last.offset;) {
      const auto mapped = std::ranges::find_if(file_map_, [at](const FileRange& r) { return r.from <= at && at < r.to; });
      if (mapped == file_map_.end()) return std::nullopt;
      const std::uint64_t last = std::min(range.last.offset, mapped->to - 1);
      const auto there = [&](std::uint64_t offset) { return Address{mapped->start.space, mapped->start.offset + (offset - mapped->from)}; };
      out.add(there(at), there(last));
      at = last + 1;
    }
  }
  return out;
}

std::optional<Address> HexView::file_address(Address memory) const {
  for (const FileRange& r : file_map_) {
    if (r.start.space == memory.space && r.start <= memory && memory.offset < r.start.offset + (r.to - r.from)) return Address{&file_space_, r.from + (memory.offset - r.start.offset)};
  }
  return std::nullopt;
}

std::optional<std::uint64_t> HexView::file_offset(Address a) const {
  const Segment* seg = file_mode_ ? segment_at(a) : nullptr;
  if (seg == nullptr || seg->file == nullptr) return std::nullopt;
  return static_cast<std::uint64_t>(seg->file->file_offset) + (a.offset - seg->start.offset);
}

void HexView::set_file_mode(bool on) {
  if (on == file_mode_) return;
  if (on && editing_) set_editing(false);
  // The cursor kept on the same byte where the other way has it.
  const std::optional<Address> memory = memory_address(cursor_);
  file_mode_ = on;
  selection_.clear();
  layout_rows();
  std::optional<Address> to = memory && on ? file_address(*memory) : memory;
  if (!to && !segments_.empty()) to = segments_.front().start;
  if (to) {
    cursor_ = anchor_ = *to;
    ensure_visible(*to);
  }
  viewport()->update();
  Q_EMIT message(on ? tr("File: the imported file's bytes by offset, read only") : tr("Memory: the program's blocks"));
}

void HexView::update_scrollbars() {
  const int visible = std::max(1, viewport()->height() / std::max(1, line_h_));
  const auto max_rows = static_cast<std::uint64_t>(std::numeric_limits<int>::max());
  const int total = static_cast<int>(std::min<std::uint64_t>(rows_, max_rows));
  verticalScrollBar()->setRange(-covered_rows(), std::max(0, total - visible + 1));  // the first rows can come out from under the find bar
  verticalScrollBar()->setPageStep(visible);
  verticalScrollBar()->setSingleStep(1);
  int width_chars = address_chars_ + 2;
  for (int c = 0; c < static_cast<int>(columns_.size()); ++c) {
    const int cells = cells_per_row(c);
    width_chars += columns_[c].kind == hex::Kind::Text ? bytes_per_line_ : cells * (cell_chars(c) + 1) - 1;
    width_chars += 2;
  }
  const int width = margin() + width_chars * char_w_;
  horizontalScrollBar()->setRange(0, std::max(0, width - viewport()->width()));
  horizontalScrollBar()->setPageStep(viewport()->width());
}

void HexView::shift_by(int bytes) {
  const int n = std::max(1, bytes_per_line_);
  shift_ = ((shift_ + bytes) % n + n) % n;
  layout_rows();
  if (cursor_.valid()) ensure_visible(cursor_);
  Q_EMIT message(tr("Rows start %n byte(s) past a multiple of %1", nullptr, shift_).arg(bytes_per_line_));
}

std::optional<Address> HexView::pointer_at(int column, Address a) const {
  if (document_ == nullptr || file_mode_ || column < 0 || column >= static_cast<int>(columns_.size())) return std::nullopt;
  const hex::Column& col = columns_[static_cast<std::size_t>(column)];
  const program::Program& p = document_->program();
  if ((col.kind != hex::Kind::Hex && col.kind != hex::Kind::Decimal) || p.pointer_size() <= 0 || col.group != p.pointer_size()) return std::nullopt;
  const std::vector<std::optional<std::byte>> bytes = bytes_at(a, col.group);
  std::uint64_t value = 0;
  for (int i = 0; i < col.group; ++i) {
    const std::optional<std::byte>& b = bytes[static_cast<std::size_t>(p.big_endian() ? i : col.group - 1 - i)];
    if (!b) return std::nullopt;
    value = (value << 8) | static_cast<std::uint64_t>(*b);
  }
  const program::AddressSpace* space = p.addresses().default_space();
  if (space == nullptr || value > space->max_offset()) return std::nullopt;
  const Address to{space, value * std::max(1u, space->word_size)};
  if (p.block_at(to) == nullptr) return std::nullopt;
  return to;
}

std::optional<Address> HexView::pointed_to(int column, Address a) const {
  if (!pointers_ || column < 0 || column >= static_cast<int>(columns_.size())) return std::nullopt;
  const std::optional<std::uint64_t> row = row_of(a);
  if (!row) return std::nullopt;
  const std::uint64_t first = row_at(*row).first.offset, per = static_cast<std::uint64_t>(std::max(1, columns_[static_cast<std::size_t>(column)].group));
  return pointer_at(column, {a.space, first + (a.offset - first) / per * per});
}

void HexView::resizeEvent(QResizeEvent* event) {
  QAbstractScrollArea::resizeEvent(event);
  place_find_bar();
  update_scrollbars();
}

HexView::Row HexView::row_at(std::uint64_t row) const {
  Row out;
  if (block_row0_.empty()) return out;
  const auto it = std::ranges::upper_bound(block_row0_, row);
  out.block = static_cast<std::size_t>(std::distance(block_row0_.begin(), it)) - 1;
  const std::uint64_t inside = row - block_row0_[out.block];
  out.rule = inside == 0;
  const Address first = block_first_[out.block];
  out.first = Address{first.space, first.offset + (inside == 0 ? 0 : (inside - 1) * static_cast<std::uint64_t>(bytes_per_line_))};
  return out;
}

std::optional<std::uint64_t> HexView::row_of(Address a) const {
  if (document_ == nullptr) return std::nullopt;
  const Segment* seg = segment_at(a);
  if (seg == nullptr) return std::nullopt;
  const auto index = static_cast<std::size_t>(seg - segments_.data());
  if (index >= block_row0_.size()) return std::nullopt;
  return block_row0_[index] + 1 + (a.offset - block_first_[index].offset) / static_cast<std::uint64_t>(bytes_per_line_);
}

int HexView::cells_per_row(int column) const {
  const hex::Column& c = columns_[static_cast<std::size_t>(column)];
  return c.kind == hex::Kind::Text ? bytes_per_line_ : std::max(1, bytes_per_line_ / c.group);
}

int HexView::cell_chars(int column) const { return hex::width(columns_[static_cast<std::size_t>(column)]); }

int HexView::column_x(int column) const {
  int chars = address_chars_ + 2;
  for (int c = 0; c < column; ++c) {
    chars += columns_[static_cast<std::size_t>(c)].kind == hex::Kind::Text ? bytes_per_line_ : cells_per_row(c) * (cell_chars(c) + 1) - 1;
    chars += 2;
  }
  return margin() + chars * char_w_ - horizontalScrollBar()->value();
}

int HexView::cell_x(int column, int cell) const {
  const bool text = columns_[static_cast<std::size_t>(column)].kind == hex::Kind::Text;
  return column_x(column) + (text ? cell : cell * (cell_chars(column) + 1)) * char_w_;
}

bool HexView::readable(Address a) const {
  if (document_ == nullptr) return false;
  const Segment* seg = segment_at(a);
  if (seg == nullptr) return false;
  return seg->file != nullptr || (seg->block != nullptr && (seg->block->initialized() || seg->block->mapped()));
}

std::vector<std::optional<std::byte>> HexView::bytes_at(Address a, int count) const {
  std::vector<std::optional<std::byte>> out(static_cast<std::size_t>(std::max(count, 0)));
  if (document_ == nullptr || count <= 0) return out;
  const program::Program& p = document_->program();
  for (int i = 0; i < count;) {
    const Address here{a.space, a.offset + static_cast<std::uint64_t>(i)};
    const Segment* seg = segment_at(here);
    if (seg == nullptr || !readable(here)) {
      ++i;
      continue;
    }
    const auto n = static_cast<int>(std::min<std::uint64_t>(static_cast<std::uint64_t>(count - i), seg->end().offset - here.offset + 1));
    std::vector<std::byte> read(static_cast<std::size_t>(n));
    const bool got = seg->file != nullptr ? static_cast<bool>(p.read_file_bytes(*seg->file, here.offset - seg->start.offset, read, true))
                                          : static_cast<bool>(p.read_block(*seg->block, here.offset - seg->start.offset, read));
    if (got) {
      for (int k = 0; k < n; ++k) out[static_cast<std::size_t>(i + k)] = read[static_cast<std::size_t>(k)];
    }
    i += n;
  }
  for (int i = 0; i < count; ++i) {
    const auto it = pending_.find(Address{a.space, a.offset + static_cast<std::uint64_t>(i)});
    if (it != pending_.end()) out[static_cast<std::size_t>(i)] = it->second;
  }
  return out;
}

QString HexView::address_text(Address a, std::size_t block) const {
  if (document_ == nullptr) return {};
  const program::Program& p = document_->program();
  // File mode: the file offset.
  if (file_mode_ && block < segments_.size() && segments_[block].file != nullptr) {
    const Segment& seg = segments_[block];
    if (a < seg.start) return QStringLiteral("-%1").arg(seg.start.offset - a.offset, 0, 16);
    return QStringLiteral("%1").arg(static_cast<std::uint64_t>(seg.file->file_offset) + (a.offset - seg.start.offset), 8, 16, QLatin1Char('0'));
  }
  if (block >= segments_.size() || segments_[block].block == nullptr) return qs(program::ghidra_address_string(a));
  const std::size_t index = static_cast<std::size_t>(segments_[block].block - p.blocks().data());
  block = index;
  if (address_mode_ == AddressMode::BlockOffset && block < p.blocks().size()) {
    const program::MemoryBlock& b = p.blocks()[block];
    if (a < b.start) return QStringLiteral("-%1").arg(b.start.offset - a.offset, 0, 16);
    return QStringLiteral("+%1").arg(a.offset - b.start.offset, 0, 16);
  }
  if (address_mode_ == AddressMode::FileOffset && block < p.blocks().size()) {
    // The row's first byte the file holds.
    const program::MemoryBlock& b = p.blocks()[block];
    const Address shown = a < b.start ? b.start : a;
    const std::uint64_t in_block = shown.offset - b.start.offset;
    for (const program::SubBlock& s : b.subs) {
      if (s.type != program::SubBlock::FileBytes || in_block < s.offset || in_block >= s.offset + s.length) continue;
      const auto fb = std::ranges::find(p.file_bytes(), static_cast<std::int64_t>(s.int_data), &program::FileBytes::id);
      if (fb == p.file_bytes().end()) break;
      const std::uint64_t offset = static_cast<std::uint64_t>(fb->file_offset) + static_cast<std::uint64_t>(s.long_data) + (in_block - s.offset);
      return QStringLiteral("%1").arg(offset - (shown.offset - a.offset), 8, 16, QLatin1Char('0'));
    }
    return QStringLiteral("--------");
  }
  return qs(program::ghidra_address_string(a));
}

std::optional<HexView::Hit> HexView::hit(QPoint p) const {
  if (document_ == nullptr || rows_ == 0) return std::nullopt;
  const int at = verticalScrollBar()->value() + std::max(0, p.y()) / line_h_;
  const auto row = static_cast<std::uint64_t>(std::max(0, at));
  if (at < 0 || row >= rows_) return std::nullopt;
  const Row r = row_at(row);
  if (r.rule) return std::nullopt;
  for (int c = static_cast<int>(columns_.size()) - 1; c >= 0; --c) {
    const int x0 = column_x(c);
    if (p.x() < x0 - char_w_) continue;
    const hex::Column& col = columns_[static_cast<std::size_t>(c)];
    const int step = col.kind == hex::Kind::Text ? char_w_ : (cell_chars(c) + 1) * char_w_;
    const int cell = std::clamp((p.x() - x0) / std::max(1, step), 0, cells_per_row(c) - 1);
    const int position = col.kind == hex::Kind::Text ? 0 : std::clamp((p.x() - cell_x(c, cell)) / char_w_, 0, cell_chars(c) - 1);
    const int bytes = col.kind == hex::Kind::Text ? 1 : col.group;
    return Hit{c, Address{r.first.space, r.first.offset + static_cast<std::uint64_t>(cell * bytes)}, position};
  }
  return Hit{-1, r.first, 0};
}

void HexView::ensure_visible(Address a) {
  const std::optional<std::uint64_t> at = row_of(a);
  if (!at || clicking_) return;
  const int visible = std::max(1, viewport()->height() / line_h_), covered = std::min(covered_rows(), visible - 1);
  const auto row = static_cast<std::int64_t>(*at);
  const std::int64_t top = verticalScrollBar()->value();
  if (row < top + covered) {
    verticalScrollBar()->setValue(static_cast<int>(row - 1 - covered));
  } else if (row >= top + visible) {
    verticalScrollBar()->setValue(static_cast<int>(row - visible + 2));
  }
  // And sideways: its cell, in the column the cursor is in.
  if (column_ >= static_cast<int>(columns_.size())) return;
  const hex::Column& col = columns_[static_cast<std::size_t>(column_)];
  const bool text = col.kind == hex::Kind::Text;
  const auto cell = static_cast<int>((a.offset - row_at(*at).first.offset) / static_cast<std::uint64_t>(text ? 1 : std::max(1, col.group)));
  const int left = cell_x(column_, cell), right = left + (text ? 1 : cell_chars(column_)) * char_w_;
  QScrollBar* across = horizontalScrollBar();
  if (left < 0) across->setValue(across->value() + left - char_w_);
  if (right > viewport()->width()) across->setValue(across->value() + right + char_w_ - viewport()->width());
}

FindBar& HexView::find_bar() {
  if (find_bar_ == nullptr) {
    FindBar::Target target;
    target.set = [this](const QString& text, bool case_sensitive, bool hex) { return set_find(text, case_sensitive, hex); };
    target.next = [this](bool forward, bool from_cursor) { find_next(forward, from_cursor); };
    target.cancel = [] {};
    target.placeholder = tr("Find bytes or text");
    target.reading_icon = "hash";
    target.reading_tip = tr("Hex Bytes");
    target.reading = true;
    find_bar_ = new FindBar(std::move(target), this);
    connect(this, &HexView::find_finished, find_bar_, &FindBar::finished);
    connect(find_bar_, &FindBar::opened, this, &HexView::update_scrollbars);
    place_find_bar();
  }
  return *find_bar_;
}

void HexView::place_find_bar() {
  if (find_bar_ == nullptr) return;
  const QRect page = viewport()->geometry();
  const int gap = space(Space::S), w = std::min(find_bar_->sizeHint().width(), page.width() - 2 * gap);
  find_bar_->setGeometry(page.right() - w - gap, page.top() + gap, w, find_bar_->sizeHint().height());
}

int HexView::covered_rows() const { return find_bar_ != nullptr ? find_bar_->rows_covered(viewport()->geometry(), line_h_) : 0; }

QString HexView::set_find(const QString& text, bool case_sensitive, bool hex) {
  const search::ByteQuery before = std::exchange(find_, {});
  found_ = {};
  viewport()->update();
  if (text.trimmed().isEmpty() || document_ == nullptr) return {};
  find_.format = hex ? search::ByteFormat::Hex : search::ByteFormat::String;
  find_.text = text.toStdString();
  find_.case_sensitive = case_sensitive;
  if (const auto column = std::ranges::find(columns_, hex::Kind::Text, &hex::Column::kind); column != columns_.end()) find_.charset = column->charset;
  // The bar hands the same words over again before each step.
  if (find_.format != before.format || find_.text != before.text || find_.case_sensitive != before.case_sensitive || find_.charset != before.charset) listed_.reset();
  auto read = search::parse(find_, document_->program().big_endian());
  if (!read) return read.error().code == Errc::InvalidArgument ? QString() : qs(read.error().message);  // or half typed
  found_ = std::move(*read);
  return {};
}

bool HexView::matches(std::span<const std::optional<std::byte>> bytes, std::size_t at) const {
  if (found_.value.empty() || at + found_.value.size() > bytes.size()) return false;
  for (std::size_t i = 0; i < found_.value.size(); ++i) {
    const std::optional<std::byte>& b = bytes[at + i];
    if (!b || (std::to_integer<std::uint8_t>(*b) & found_.mask[i]) != found_.value[i]) return false;
  }
  return true;
}

std::optional<Address> HexView::find_in_files(Address from, bool forward) const {
  constexpr std::uint64_t kPiece = 1u << 20;
  const std::uint64_t length = found_.value.size();
  const auto look = [&](const Segment& file) -> std::optional<Address> {
    if (file.length < length) return std::nullopt;
    // Where a match can start, a piece at a time.
    std::uint64_t lo = file.start.offset, hi = file.start.offset + file.length - length;
    if (forward) lo = std::max(lo, from.offset);
    else hi = std::min(hi, from.offset);
    while (lo <= hi) {
      const std::uint64_t count = std::min(kPiece, hi - lo + 1), at = forward ? lo : hi - count + 1;
      const std::vector<std::optional<std::byte>> bytes = bytes_at(Address{file.start.space, at}, static_cast<int>(count + length - 1));
      for (std::uint64_t k = 0; k < count; ++k) {
        const std::uint64_t i = forward ? k : count - 1 - k;
        if (matches(bytes, static_cast<std::size_t>(i))) return Address{file.start.space, at + i};
      }
      if (forward) lo = at + count;
      else if (at == lo) break;
      else hi = at - 1;
    }
    return std::nullopt;
  };
  std::optional<Address> hit;
  for (std::size_t i = 0; i < segments_.size() && !hit; ++i) hit = look(segments_[forward ? i : segments_.size() - 1 - i]);
  return hit;
}

std::optional<Address> HexView::find_from(Address from, bool forward) const {
  if (file_mode_) return find_in_files(from, forward);
  search::Scope all;
  all.regions = search::Regions::All;
  const auto hit = search::find_next(document_->program(), &document_->listing(), find_, all, from, forward);
  return hit && hit->has_value() ? std::optional((*hit)->address) : std::nullopt;
}

QString HexView::which_match() {
  constexpr qint64 kMostMs = 50;
  if (!listed_) {
    listed_.emplace();
    QElapsedTimer t;
    t.start();
    std::optional<Address> at = find_from(std::ranges::min(segments_, {}, &Segment::start).start, true);
    while (at && t.elapsed() < kMostMs) {
      listed_->push_back(*at);
      at = at->offset == std::numeric_limits<std::uint64_t>::max() ? std::nullopt : find_from({at->space, at->offset + 1}, true);
    }
    if (at) listed_->clear();
  }
  const auto here = std::ranges::find(*listed_, cursor_);
  if (here == listed_->end()) return {};
  return FindBar::which_of(here - listed_->begin() + 1, static_cast<qint64>(listed_->size()));
}

void HexView::find_next(bool forward, bool from_cursor) {
  if (found_.value.empty() || document_ == nullptr || segments_.empty()) return;
  std::optional<Address> from = cursor_;
  if (!from_cursor) {
    if (cursor_.offset == (forward ? std::numeric_limits<std::uint64_t>::max() : 0)) from.reset();
    else from->offset += forward ? 1 : -1;
  }
  std::optional<Address> hit = from ? find_from(*from, forward) : std::nullopt;
  const bool wrapped = !hit;
  if (wrapped) hit = find_from(forward ? std::ranges::min(segments_, {}, &Segment::start).start : std::ranges::max(segments_, {}, &Segment::start).end(), forward);
  if (hit) {
    ensure_visible(Address{hit->space, hit->offset + found_.value.size() - 1});  // its end too, as far as that goes with its start
    move_to(*hit, 0, false);
  }
  Q_EMIT find_finished(hit.has_value(), wrapped, hit ? which_match() : QString());
}

QString HexView::selected_bytes() const {
  constexpr std::uint64_t kMost = 32;
  if (selection_.ranges().size() != 1 || selection_.count() > kMost) return {};
  QStringList out;
  for (const std::optional<std::byte>& b : bytes_at(selection_.ranges().front().first, static_cast<int>(selection_.count()))) {
    if (!b) return {};
    out << QStringLiteral("%1").arg(std::to_integer<int>(*b), 2, 16, QLatin1Char('0'));
  }
  return out.join(QLatin1Char(' '));
}

void HexView::go_to(Address a) {
  // In File mode, an address of memory goes to the file byte it maps.
  if (file_mode_ && a.space != &file_space_) {
    const std::optional<Address> in_file = file_address(a);
    if (!in_file) return;
    a = *in_file;
  }
  if (document_ == nullptr || segment_at(a) == nullptr) return;
  if (!pending_.empty() && (a < pending_.begin()->first || pending_.rbegin()->first.offset + 1 < a.offset)) (void)commit();
  cursor_ = anchor_ = a;
  position_ = 0;
  ensure_visible(a);
  viewport()->update();
}

void HexView::set_selection(const program::AddressSet& set) {
  selection_ = set;
  viewport()->update();
}

void HexView::set_current_column(int column) {
  if (column < 0 || column >= static_cast<int>(columns_.size())) return;
  if (entry_) (void)commit();
  column_ = column;
  position_ = 0;
  viewport()->update();
}

void HexView::set_editing(bool on) {
  if (on == editing_) return;
  if (on && file_mode_) {
    Q_EMIT message(tr("The file's bytes are read only: patch them in Memory"));
    Q_EMIT editing_changed(false);
    return;
  }
  if (!on && has_pending()) {
    if (const QString problem = commit(); !problem.isEmpty()) Q_EMIT message(problem);
  }
  editing_ = on;
  viewport()->update();
  Q_EMIT editing_changed(on);
}

std::optional<Address> HexView::step(Address a, std::int64_t bytes) const {
  if (document_ == nullptr) return std::nullopt;
  // File mode: along the file, kept in it.
  if (file_mode_) {
    const Segment* seg = segment_at(a);
    if (seg == nullptr) return std::nullopt;
    const auto lo = static_cast<std::int64_t>(seg->start.offset), hi = static_cast<std::int64_t>(seg->end().offset);
    return Address{a.space, static_cast<std::uint64_t>(std::clamp(static_cast<std::int64_t>(a.offset) + bytes, lo, hi))};
  }
  const listing::ListingModel& m = document_->listing();
  const std::optional<std::uint64_t> index = m.index_of(a);
  if (!index) return std::nullopt;
  if (bytes < 0 && static_cast<std::uint64_t>(-bytes) > *index) return m.address_at(0);
  const std::uint64_t to = bytes < 0 ? *index - static_cast<std::uint64_t>(-bytes) : *index + static_cast<std::uint64_t>(bytes);
  if (to >= m.index_size()) return m.address_at(m.index_size() - 1);
  return m.address_at(to);
}

void HexView::move_to(Address a, int position, bool extend) {
  if (document_ == nullptr || segment_at(a) == nullptr) return;
  if (entry_ && a != entry_at_) {
    if (const QString problem = commit(); !problem.isEmpty()) Q_EMIT message(problem);
  }
  // Leaving the run patches it.
  if (!pending_.empty()) {
    const Address first = pending_.begin()->first, last = pending_.rbegin()->first;
    if (a.space != first.space || a < first || a.offset > last.offset + 1) {
      if (const QString problem = commit(); !problem.isEmpty()) Q_EMIT message(problem);
    }
  }
  cursor_ = a;
  position_ = position;
  if (!extend) anchor_ = a;
  const program::AddressSet before = selection_;
  selection_.clear();
  if (extend && anchor_ != cursor_) {
    const Address lo = std::min(anchor_, cursor_), hi = std::max(anchor_, cursor_);
    for (const Segment& b : segments_) {
      if (b.start.space != lo.space || b.end() < lo || hi < b.start) continue;
      selection_.add(std::max(lo, b.start), std::min(hi, b.end()));
    }
  }
  ensure_visible(a);
  viewport()->update();
  Q_EMIT cursor_moved(a);
  if (!(before.ranges() == selection_.ranges())) Q_EMIT selection_changed();
}

void HexView::put_pending(Address a, const std::vector<std::byte>& bytes) {
  if (bytes.empty()) return;
  if (!pending_.empty()) {
    const Address first = pending_.begin()->first, last = pending_.rbegin()->first;
    const bool touches = a.space == first.space && a.offset <= last.offset + 1 && a.offset + bytes.size() >= first.offset;
    if (!touches) {
      if (const QString problem = commit(); !problem.isEmpty()) Q_EMIT message(problem);
    }
  }
  for (std::size_t i = 0; i < bytes.size(); ++i) pending_[Address{a.space, a.offset + i}] = bytes[i];
  if (idle_->interval() > 0) idle_->start();
  viewport()->update();
}

void HexView::drop_pending() {
  pending_.clear();
  entry_.reset();
  idle_->stop();
  viewport()->update();
}

QString HexView::commit() {
  idle_->stop();
  if (document_ == nullptr) {
    drop_pending();
    return {};
  }
  const bool big = document_->program().big_endian();
  if (entry_) {
    const hex::Column& col = columns_[static_cast<std::size_t>(column_)];
    auto bytes = hex::parse(col, entry_->toStdString(), big);
    if (!bytes) {
      const QString why = qs(bytes.error().message);
      entry_.reset();
      viewport()->update();
      return why;
    }
    const Address at = entry_at_;
    entry_.reset();
    put_pending(at, *bytes);
    idle_->stop();
  }
  if (pending_.empty()) return {};
  const Address first = pending_.begin()->first, last = pending_.rbegin()->first;
  // The run, with what's between its bytes as it is.
  const int count = static_cast<int>(last.offset - first.offset + 1);
  std::vector<std::optional<std::byte>> now = bytes_at(first, count);
  std::vector<std::byte> bytes;
  bytes.reserve(now.size());
  for (const std::optional<std::byte>& b : now) {
    if (!b) {
      pending_.clear();
      viewport()->update();
      return tr("Bytes can only be typed over initialized memory");
    }
    bytes.push_back(*b);
  }
  pending_.clear();
  listing::ListingModel& model = document_->listing();
  edit::PatchOptions options;
  options.code = store_.get(keys::hex_edit_code) == "refuse" ? edit::PatchOptions::Code::Refuse : edit::PatchOptions::Code::Redisassemble;
  options.source = "user";
  const std::string name = edit::patch_step_name(model, first, bytes);
  bool changed = false;
  auto done = document_->edit(qs(name), [&](edit::Editor& e) -> Result<void> {
    auto patched = e.patch(first, bytes, model, options);
    if (!patched) return std::unexpected(patched.error());
    changed = patched->changed;
    return {};
  });
  viewport()->update();
  if (!done) return qs(done.error().message);
  if (changed) {
    if (auto analyzed = document_->analyze_changes(document_->last_changes()); !analyzed) return qs(analyzed.error().message);
  }
  return {};
}

void HexView::type_char(char32_t c) {
  if (document_ == nullptr || columns_.empty()) return;
  if (!readable(cursor_)) {
    Q_EMIT message(tr("Bytes can only be typed over initialized memory"));
    return;
  }
  const hex::Column& col = columns_[static_cast<std::size_t>(column_)];
  const bool big = document_->program().big_endian();
  const std::optional<std::uint64_t> row = row_of(cursor_);
  if (!row) return;
  const Row r = row_at(*row);
  if (col.kind == hex::Kind::Text) {
    auto bytes = hex::encode_char(col, c, big);
    if (!bytes) {
      Q_EMIT message(tr("%1 has no bytes for that character").arg(qs(col.charset)));
      return;
    }
    put_pending(cursor_, *bytes);
    if (const auto next = step(cursor_, static_cast<std::int64_t>(bytes->size()))) {
      cursor_ = anchor_ = *next;
      ensure_visible(cursor_);
    }
    viewport()->update();
    return;
  }
  const std::uint64_t cell = (cursor_.offset - r.first.offset) / static_cast<std::uint64_t>(col.group);
  const Address start{r.first.space, r.first.offset + cell * static_cast<std::uint64_t>(col.group)};
  if (hex::digit_wise(col)) {
    std::vector<std::optional<std::byte>> have = bytes_at(start, col.group);
    std::vector<std::byte> bytes;
    for (const std::optional<std::byte>& b : have) {
      if (!b) {
        Q_EMIT message(tr("The cell runs past initialized memory"));
        return;
      }
      bytes.push_back(*b);
    }
    auto typed = hex::type_digit(col, bytes, position_, c, big);
    if (!typed) {
      Q_EMIT message(col.kind == hex::Kind::Hex ? tr("Type a hex digit") : tr("Type 0 or 1"));
      return;
    }
    put_pending(start, *typed);
    if (++position_ >= cell_chars(column_)) {
      position_ = 0;
      if (const auto next = step(start, col.group)) cursor_ = anchor_ = *next;
    } else {
      cursor_ = anchor_ = start;
    }
    ensure_visible(cursor_);
    viewport()->update();
    return;
  }
  // A value, typed whole.
  if (entry_ && entry_at_ != start) {
    if (const QString problem = commit(); !problem.isEmpty()) Q_EMIT message(problem);
  }
  if (!entry_) {
    entry_ = QString();
    entry_at_ = start;
  }
  entry_->append(QString::fromUcs4(&c, 1));
  cursor_ = anchor_ = start;
  if (idle_->interval() > 0) idle_->start();
  viewport()->update();
}

QString HexView::paste(const std::vector<std::byte>& bytes) {
  if (document_ == nullptr || bytes.empty()) return {};
  if (!editing_) return tr("Turn editing on to paste bytes here (Insert, or Edit in the tab's bar)");
  const std::vector<std::optional<std::byte>> have = bytes_at(cursor_, static_cast<int>(bytes.size()));
  if (std::ranges::any_of(have, [](const std::optional<std::byte>& b) { return !b.has_value(); })) return tr("The bytes run past initialized memory");
  if (entry_) {
    if (const QString problem = commit(); !problem.isEmpty()) return problem;
  }
  put_pending(cursor_, bytes);
  if (const auto next = step(cursor_, static_cast<std::int64_t>(bytes.size()))) {
    cursor_ = anchor_ = *next;
    position_ = 0;
    ensure_visible(cursor_);
  }
  viewport()->update();
  return tr("%n byte(s) pasted: Enter patches them, Esc drops them", nullptr, static_cast<int>(bytes.size()));
}

void HexView::type_text(const QString& text) {
  for (const char32_t c : text.toUcs4()) type_char(c);
}

void HexView::refresh() {
  layout_rows();
  viewport()->update();
}

QString HexView::cell_text(int column, Address a) const {
  if (document_ == nullptr || column < 0 || column >= static_cast<int>(columns_.size())) return {};
  const hex::Column& col = columns_[static_cast<std::size_t>(column)];
  const bool big = document_->program().big_endian();
  const int count = col.kind == hex::Kind::Text ? 1 : col.group;
  std::vector<std::optional<std::byte>> have = bytes_at(a, col.kind == hex::Kind::Text ? 4 : count);
  std::vector<std::byte> bytes;
  for (const std::optional<std::byte>& b : have) {
    if (!b) break;
    bytes.push_back(*b);
  }
  if (col.kind == hex::Kind::Text) {
    const std::vector<std::string> cells = hex::text_cells(col, bytes, big);
    return cells.empty() ? QString() : qs(cells.front());
  }
  if (static_cast<int>(bytes.size()) < count) return {};
  return qs(hex::text(col, bytes, big)).trimmed();
}

QString HexView::copy_text() const {
  if (document_ == nullptr || columns_.empty() || !cursor_.valid()) return {};
  const hex::Column& col = columns_[static_cast<std::size_t>(column_)];
  const bool text = col.kind == hex::Kind::Text;
  const auto per = static_cast<std::uint64_t>(text ? 1 : std::max(1, col.group));
  program::AddressSet set = selection_;
  if (set.empty()) set.add(cursor_, {cursor_.space, cursor_.offset + per - 1});
  constexpr std::uint64_t kMost = 1 << 20;  // what a clipboard is for: past it, Export
  QString out;
  std::uint64_t taken = 0;
  for (const auto& [first, last] : set.ranges()) {
    if (!out.isEmpty()) out += QLatin1Char('\n');
    bool start = true;
    for (Address a = first; a <= last && taken < kMost; a.offset += per, taken += per) {
      if (!text && !start) out += QLatin1Char(' ');
      out += cell_text(column_, a);
      start = false;
      if (last.offset - a.offset < per) break;
    }
  }
  return out;
}

void HexView::copy() {
  const QString text = copy_text();
  if (text.isEmpty()) return;
  if (QClipboard* clip = QGuiApplication::clipboard()) clip->setText(text);
  Q_EMIT message(tr("Copied as %1").arg(QString::fromStdString(hex::title_of(columns_[static_cast<std::size_t>(column_)]))));
}

void HexView::contextMenuEvent(QContextMenuEvent* event) {
  setFocus();
  if (event->reason() == QContextMenuEvent::Keyboard) {
    const auto row = row_of(cursor_);
    const int y = row ? static_cast<int>(static_cast<std::int64_t>(*row) - verticalScrollBar()->value() + 1) * line_h_ : 0;
    Q_EMIT menu_requested(viewport()->mapToGlobal(QPoint(column_x(column_), std::clamp(y, 0, viewport()->height()))));
    return;
  }
  const std::optional<Hit> h = hit(event->pos());
  if (!h) return;
  // On what's selected the menu is about all of it; elsewhere the cursor goes there first.
  if (!selection_.contains(h->address)) {
    if (h->column >= 0) {
      if (entry_ && h->column != column_) (void)commit();
      column_ = h->column;
    }
    move_to(h->address, h->position, false);
  }
  Q_EMIT menu_requested(event->globalPos());
}

void HexView::paintEvent(QPaintEvent*) {
  QPainter painter(viewport());
  painter.fillRect(viewport()->rect(), token("code.background"));
  if (document_ == nullptr || rows_ == 0) return;
  painter.setFont(font());
  const listing::ListingModel& model = document_->listing();
  const program::Program& p = document_->program();
  const bool big = p.big_endian();
  const QFontMetrics fm(font());
  const int ascent = static_cast<int>(std::lround(code_baseline(QFontMetricsF(font()), line_h_)));
  const QColor text_color = token("hex.text"), address_color = token("hex.address"), pending_color = token("hex.pending");
  const QColor instruction_color = token("listing.overview_instruction"), data_color = token("listing.overview_data");
  const QColor uninitialized_color = token("listing.overview_uninitialized"), selection_color = token("code.selection");
  const QColor cursor_color = editing_ ? token("hex.cursor_edit") : token("hex.cursor"), other_color = token("hex.cursor_other");
  const int top = verticalScrollBar()->value();
  const int visible = viewport()->height() / line_h_ + 1;
  std::vector<QColor> fills;
  constexpr char kMatch = 1, kCurrent = 2;
  std::vector<char> matched;  // the row's bytes the find bar found, and the match it's at
  const QColor match_color = token("listing.find_match"), current_color = token("listing.find_current");
  const QColor equal_color = token("hex.equal"), field_color = token("hex.field"), outline_color = token("hex.outline"), patched_color = token("overlay.patched");
  // Each column's value at the cursor, for the cells equal to it (hex.highlight_equal); not beside
  // the find bar's matches, which it would seem to be more of.
  std::vector<QString> equal(columns_.size());
  if (highlight_equal_ && cursor_.valid() && found_.value.empty()) {
    if (const auto at = row_of(cursor_)) {
      const Row cr = row_at(*at);
      for (std::size_t c = 0; c < columns_.size(); ++c) {
        if (columns_[c].kind == hex::Kind::Text) continue;
        const auto per = static_cast<std::uint64_t>(std::max(1, columns_[c].group));
        equal[c] = cell_text(static_cast<int>(c), Address{cursor_.space, cr.first.offset + (cursor_.offset - cr.first.offset) / per * per});
      }
    }
  }
  for (int i = std::max(0, -top); i < visible && static_cast<std::uint64_t>(top + i) < rows_; ++i) {
    const int y = i * line_h_;
    const Row r = row_at(static_cast<std::uint64_t>(top + i));
    const Segment& block = segments_[r.block];
    if (r.rule) {
      painter.setPen(token("hex.rule"));
      painter.drawLine(0, y + line_h_ / 2, viewport()->width(), y + line_h_ / 2);
      const QString name = block.file != nullptr
                               ? QStringLiteral(" %1  %2 bytes ").arg(qs(block.name)).arg(block.length)
                               : QStringLiteral(" %1  %2 – %3 ").arg(qs(block.name), qs(program::ghidra_address_string(block.start)), qs(program::ghidra_address_string(block.end())));
      const int x = column_x(0);
      painter.fillRect(QRect(x, y, fm.horizontalAdvance(name), line_h_), token("code.background"));
      painter.setPen(token("hex.block_name"));
      painter.drawText(x, y + ascent, name);
      continue;
    }
    const Address row_last{r.first.space, r.first.offset + static_cast<std::uint64_t>(bytes_per_line_) - 1};
    if (highlight_line_ && cursor_.space == r.first.space && r.first <= cursor_ && cursor_ <= row_last) {
      fill_current_line(painter, QRectF(0, y, viewport()->width(), line_h_), token("hex.line"), token("ui.accent"));
    }
    painter.setPen(address_color);
    painter.drawText(margin() - horizontalScrollBar()->value(), y + ascent, fm.elidedText(address_text(r.first, r.block), Qt::ElideLeft, (address_chars_ + 1) * char_w_));
    const std::vector<std::optional<std::byte>> bytes = bytes_at(r.first, bytes_per_line_);
    const auto in_block = [&](int k) {
      const std::uint64_t o = r.first.offset + static_cast<std::uint64_t>(k);
      return o >= block.start.offset && o <= block.end().offset;
    };
    // What each byte is, for its color. In File mode: what no block maps grayed, patched bytes
    // (the file's modified bytes that differ from its original) marked.
    std::vector<QColor> tint(static_cast<std::size_t>(bytes_per_line_), text_color);
    std::vector<std::byte> original;
    if (block.file != nullptr) {
      const std::uint64_t from = std::max(r.first.offset, block.start.offset);
      const std::uint64_t to = std::min(r.first.offset + static_cast<std::uint64_t>(bytes_per_line_) - 1, block.end().offset);
      original.resize(static_cast<std::size_t>(to - from + 1));
      if (!p.read_file_bytes(*block.file, from - block.start.offset, original, false)) original.clear();
    }
    for (int k = 0; k < bytes_per_line_; ++k) {
      if (!in_block(k)) continue;
      const Address a{r.first.space, r.first.offset + static_cast<std::uint64_t>(k)};
      if (block.file != nullptr) {
        const std::uint64_t index = a.offset - std::max(r.first.offset, block.start.offset);
        const std::optional<Address> mapped = memory_address(a);
        if (!mapped) {
          tint[static_cast<std::size_t>(k)] = uninitialized_color;
        } else if (index < original.size() && bytes[static_cast<std::size_t>(k)] && original[static_cast<std::size_t>(index)] != *bytes[static_cast<std::size_t>(k)]) {
          tint[static_cast<std::size_t>(k)] = patched_color;
        } else if (tint_units_) {
          if (const auto unit = model.defined_unit(*mapped)) tint[static_cast<std::size_t>(k)] = unit->instruction ? instruction_color : data_color;
        }
        continue;
      }
      if (pending_.contains(a)) {
        tint[static_cast<std::size_t>(k)] = pending_color;
      } else if (!bytes[static_cast<std::size_t>(k)]) {
        tint[static_cast<std::size_t>(k)] = uninitialized_color;
      } else if (tint_units_) {
        if (const auto unit = model.defined_unit(a)) tint[static_cast<std::size_t>(k)] = unit->instruction ? instruction_color : data_color;
      }
    }
    matched.assign(static_cast<std::size_t>(bytes_per_line_), 0);
    if (const auto n = static_cast<int>(found_.value.size()); n > 0) {
      const auto before = static_cast<int>(std::min<std::uint64_t>(r.first.offset, static_cast<std::uint64_t>(n - 1)));
      const std::vector<std::optional<std::byte>> around = bytes_at(Address{r.first.space, r.first.offset - static_cast<std::uint64_t>(before)}, before + bytes_per_line_ + n - 1);
      for (int at = 0; at < before + bytes_per_line_; ++at) {
        if (!matches(around, static_cast<std::size_t>(at))) continue;
        const bool current = cursor_.space == r.first.space && r.first.offset - static_cast<std::uint64_t>(before) + static_cast<std::uint64_t>(at) == cursor_.offset;
        for (int k = std::max(0, at - before); k < std::min(bytes_per_line_, at - before + n); ++k) {
          char& mark = matched[static_cast<std::size_t>(k)];
          if (mark != kCurrent) mark = current ? kCurrent : kMatch;  // matches overlap: the one gone to is whole
        }
      }
    }
    for (int c = 0; c < static_cast<int>(columns_.size()); ++c) {
      const hex::Column& col = columns_[static_cast<std::size_t>(c)];
      const bool text = col.kind == hex::Kind::Text;
      const int per = text ? 1 : col.group;
      const int w = text ? 1 : cell_chars(c);
      std::vector<std::string> chars;
      if (text) {
        // The characters of the row's bytes, from its first in the block.
        int from = 0;
        while (from < bytes_per_line_ && (!in_block(from) || !bytes[static_cast<std::size_t>(from)])) ++from;
        std::vector<std::byte> run;
        for (int k = from; k < bytes_per_line_ && in_block(k) && bytes[static_cast<std::size_t>(k)]; ++k) run.push_back(*bytes[static_cast<std::size_t>(k)]);
        const std::vector<std::string> got = hex::text_cells(col, run, big);
        chars.assign(static_cast<std::size_t>(bytes_per_line_), std::string());
        for (std::size_t k = 0; k < got.size(); ++k) chars[static_cast<std::size_t>(from) + k] = got[k];
      }
      for (int cell = 0; cell < cells_per_row(c); ++cell) {
        const int k0 = cell * per;
        if (k0 + per > bytes_per_line_) break;
        const int x = cell_x(c, cell);
        const QRect box(x, y, w * char_w_, line_h_);
        bool any = false, all = true;
        for (int k = k0; k < k0 + per; ++k) {
          const bool here = in_block(k);
          any = any || here;
          all = all && here && bytes[static_cast<std::size_t>(k)].has_value();
        }
        if (!any) continue;
        const Address a{r.first.space, r.first.offset + static_cast<std::uint64_t>(k0)};
        const Address a_last{a.space, a.offset + static_cast<std::uint64_t>(per) - 1};
        const bool at_cursor = cursor_.space == a.space && a <= cursor_ && cursor_ <= a_last;
        // The cell's text.
        QString shown;
        QColor color = tint[static_cast<std::size_t>(k0)];
        if (entry_ && c == column_ && entry_at_ == a) {
          shown = entry_->rightJustified(w, QLatin1Char(' '));
          color = pending_color;
        } else if (!all) {
          shown = QString(w, QLatin1Char('?'));
          color = uninitialized_color;
        } else if (text) {
          shown = QString::fromStdString(chars[static_cast<std::size_t>(k0)]);
        } else {
          std::vector<std::byte> cell_bytes;
          for (int k = k0; k < k0 + per; ++k) cell_bytes.push_back(*bytes[static_cast<std::size_t>(k)]);
          shown = qs(hex::text(col, cell_bytes, big));
          for (int k = k0; k < k0 + per; ++k) {
            if (pending_.contains(Address{r.first.space, r.first.offset + static_cast<std::uint64_t>(k)})) color = pending_color;
          }
        }
        // Behind it: every other field of defined data shaded (hex.outline_data), what's equal to
        // the cursor's value, the overlays, what the find bar found and the selection, which is
        // over them all; those two take in the gap to the next cell, so that they read as one.
        const bool last_cell = cell + 1 >= cells_per_row(c) || k0 + 2 * per > bytes_per_line_;
        const QRect joined(box.topLeft(), QPoint(last_cell ? box.right() : cell_x(c, cell + 1) - 1, box.bottom()));
        const auto unit = outline_data_ && !file_mode_ ? model.defined_unit(a) : std::nullopt;
        const bool data = unit && !unit->instruction;
        if (data) {
          if (const auto path = model.primitive_path_at(a); path && !path->second.empty() && path->second.front() % 2 == 1) painter.fillRect(box, field_color);
        }
        if (!at_cursor && !equal[static_cast<std::size_t>(c)].isEmpty() && shown == equal[static_cast<std::size_t>(c)] && all) painter.fillRect(box, equal_color);
        if (overlays_ != nullptr && !file_mode_) {
          fills.clear();
          overlays_->fills(a, a_last, ProgramOverlays::View::Listing, fills);
          for (const QColor& f : fills) painter.fillRect(box, f);
        }
        if (const char mark = *std::ranges::max_element(matched.begin() + k0, matched.begin() + k0 + per); mark != 0) {
          const bool on = !last_cell && mark == matched[static_cast<std::size_t>(k0 + per - 1)] && mark == matched[static_cast<std::size_t>(k0 + per)];
          painter.fillRect(on ? joined : box, mark == kCurrent ? current_color : match_color);
        }
        if (selection_.intersects(a, a_last)) {
          const bool on = !last_cell && selection_.intersects(Address{a.space, a_last.offset + 1}, Address{a.space, a_last.offset + static_cast<std::uint64_t>(per)});
          painter.fillRect(on ? joined : box, selection_color);
        }
        // Defined data's outline.
        if (data) {
          painter.setPen(outline_color);
          const int right = last_cell || a_last >= unit->last ? box.right() : joined.right();
          if (a.offset < unit->first.offset + static_cast<std::uint64_t>(bytes_per_line_)) painter.drawLine(box.left(), box.top(), right, box.top());
          if (a_last.offset + static_cast<std::uint64_t>(bytes_per_line_) > unit->last.offset) painter.drawLine(box.left(), box.bottom(), right, box.bottom());
          if (a == unit->first || cell == 0) painter.drawLine(box.left(), box.top(), box.left(), box.bottom());
          if (a_last >= unit->last || last_cell) painter.drawLine(box.right(), box.top(), box.right(), box.bottom());
        }
        painter.setPen(color);
        painter.drawText(x, y + ascent, shown);
        // A pointer into memory: underlined, Ctrl+click follows it.
        if (pointers_ && all && pointer_at(c, a)) painter.drawLine(x, y + ascent + 2, x + w * char_w_, y + ascent + 2);
        // The cursor: a character in the column it's in, the cell in the others.
        if (at_cursor) {
          QRect mark = box.adjusted(0, 0, -1, -1);
          if (c == column_ && !text && hex::digit_wise(col) && !entry_) mark = QRect(x + position_ * char_w_, y, char_w_, line_h_ - 1);
          painter.setPen(QPen(c == column_ && hasFocus() ? cursor_color : other_color, c == column_ && editing_ ? 2 : 1));
          painter.setBrush(Qt::NoBrush);
          painter.drawRect(mark);
        }
      }
    }
  }
}

void HexView::keyPressEvent(QKeyEvent* event) {
  if (document_ == nullptr || columns_.empty()) {
    QAbstractScrollArea::keyPressEvent(event);
    return;
  }
  if (event->matches(QKeySequence::Copy)) return copy();
  const bool shift = (event->modifiers() & Qt::ShiftModifier) != 0;
  const bool ctrl = (event->modifiers() & Qt::ControlModifier) != 0;
  const hex::Column& col = columns_[static_cast<std::size_t>(column_)];
  const int per = col.kind == hex::Kind::Text ? 1 : col.group;
  const auto go = [&](std::int64_t bytes, int position) {
    if (const auto to = step(cursor_, bytes)) move_to(*to, position, shift);
  };
  switch (event->key()) {
    case Qt::Key_Left:
      if (hex::digit_wise(col) && position_ > 0 && !shift) {
        --position_;
        viewport()->update();
      } else {
        go(-per, hex::digit_wise(col) && !shift ? cell_chars(column_) - 1 : 0);
      }
      return;
    case Qt::Key_Right:
      if (hex::digit_wise(col) && position_ + 1 < cell_chars(column_) && !shift) {
        ++position_;
        viewport()->update();
      } else {
        go(per, 0);
      }
      return;
    case Qt::Key_Up: go(-bytes_per_line_, position_); return;
    case Qt::Key_Down: go(bytes_per_line_, position_); return;
    case Qt::Key_PageUp: go(-static_cast<std::int64_t>(bytes_per_line_) * std::max(1, verticalScrollBar()->pageStep() - 1), position_); return;
    case Qt::Key_PageDown: go(static_cast<std::int64_t>(bytes_per_line_) * std::max(1, verticalScrollBar()->pageStep() - 1), position_); return;
    case Qt::Key_Home:
      if (ctrl) {
        if (const auto first = document_->listing().address_at(0)) move_to(*first, 0, shift);
      } else if (const auto row = row_of(cursor_)) {
        move_to(std::max(row_at(*row).first, segment_at(cursor_)->start), 0, shift);
      }
      return;
    case Qt::Key_End:
      if (ctrl) {
        const listing::ListingModel& m = document_->listing();
        if (m.index_size() > 0) {
          if (const auto last = m.address_at(m.index_size() - 1)) move_to(*last, 0, shift);
        }
      } else if (const auto row = row_of(cursor_)) {
        const Address last{cursor_.space, row_at(*row).first.offset + static_cast<std::uint64_t>(bytes_per_line_) - 1};
        move_to(std::min(last, segment_at(cursor_)->end()), 0, shift);
      }
      return;
    case Qt::Key_Tab:
    case Qt::Key_Backtab: {
      const int n = static_cast<int>(columns_.size());
      set_current_column((column_ + (event->key() == Qt::Key_Tab ? 1 : n - 1)) % n);
      return;
    }
    case Qt::Key_Insert: set_editing(!editing_); return;
    case Qt::Key_Return:
    case Qt::Key_Enter:
      if (has_pending()) {
        if (const QString problem = commit(); !problem.isEmpty()) Q_EMIT message(problem);
      } else if (const auto to = pointed_to(column_, cursor_)) {
        Q_EMIT follow_requested(*to);
      }
      return;
    case Qt::Key_Escape:
      if (has_pending()) {
        drop_pending();
        Q_EMIT message(tr("Typed bytes dropped"));
      } else if (!selection_.empty()) {
        selection_.clear();
        viewport()->update();
        Q_EMIT selection_changed();
      }
      return;
    case Qt::Key_Backspace:
      if (entry_ && !entry_->isEmpty()) {
        entry_->chop(1);
        viewport()->update();
      }
      return;
    default: break;
  }
  const QString typed = event->text();
  if (!typed.isEmpty() && !ctrl && typed.at(0).isPrint()) {
    if (!editing_) {
      Q_EMIT message(tr("Turn editing on to type over bytes (Insert, or Edit in the tab's bar)"));
      return;
    }
    type_text(typed);
    return;
  }
  QAbstractScrollArea::keyPressEvent(event);
}

bool HexView::event(QEvent* event) {
  // While editing, what's typed is the view's, not the window's single-key commands (C, D, L …);
  // so are Enter, Esc and Backspace while bytes are pending.
  if (event->type() == QEvent::ShortcutOverride && editing_) {
    auto* key = static_cast<QKeyEvent*>(event);
    const bool plain = (key->modifiers() & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier)) == 0;
    const bool typed = plain && !key->text().isEmpty() && key->text().at(0).isPrint();
    const bool pending_key = has_pending() && (key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter || key->key() == Qt::Key_Escape || key->key() == Qt::Key_Backspace);
    if (typed || pending_key) {
      event->accept();
      return true;
    }
  }
  return QAbstractScrollArea::event(event);
}

bool HexView::viewportEvent(QEvent* event) {
  if (event->type() != QEvent::ToolTip) return QAbstractScrollArea::viewportEvent(event);
  // On a pointer, how it's followed.
  const QPoint at = static_cast<QHelpEvent*>(event)->pos();
  const std::optional<Hit> h = hit(at);
  const std::optional<Address> to = h ? pointed_to(h->column, h->address) : std::nullopt;
  const std::optional<std::uint64_t> row = to ? row_of(h->address) : std::nullopt;
  QRect cell;
  if (row) {
    const auto group = static_cast<std::uint64_t>(std::max(1, columns_[static_cast<std::size_t>(h->column)].group));
    const int n = static_cast<int>((h->address.offset - row_at(*row).first.offset) / group);
    cell = QRect(cell_x(h->column, n), (static_cast<int>(*row) - verticalScrollBar()->value()) * line_h_, cell_chars(h->column) * char_w_, line_h_);
  }
  if (cell.contains(at)) Tips::show(viewport(), tr("Ctrl+click or Enter follows it to %1").arg(qs(program::ghidra_address_string(*to))), cell);
  else Tips::hide();
  return true;
}

void HexView::mousePressEvent(QMouseEvent* event) {
  setFocus(Qt::MouseFocusReason);
  const std::optional<Hit> h = hit(event->position().toPoint());
  if (!h || event->button() != Qt::LeftButton) return;
  // Ctrl+click on a pointer: where it points, in the listing (hex.pointers).
  if ((event->modifiers() & Qt::ControlModifier) != 0) {
    if (const auto to = pointed_to(h->column, h->address)) {
      Q_EMIT follow_requested(*to);
      return;
    }
  }
  if (h->column >= 0) {
    if (entry_ && h->column != column_) (void)commit();
    column_ = h->column;
  }
  dragging_ = true;
  const QScopedValueRollback<bool> clicking(clicking_, true);
  move_to(h->address, h->position, (event->modifiers() & Qt::ShiftModifier) != 0);
}

void HexView::mouseMoveEvent(QMouseEvent* event) {
  if (!dragging_ || (event->buttons() & Qt::LeftButton) == 0) {
    dragging_ = false;
    return;
  }
  const std::optional<Hit> h = hit(event->position().toPoint());
  if (h && h->address != cursor_) move_to(h->address, h->position, true);
}

void HexView::focusOutEvent(QFocusEvent* event) {
  QAbstractScrollArea::focusOutEvent(event);
  viewport()->update();
}

bool HexView::focusNextPrevChild(bool) { return false; }

}  // namespace geryon::ui
