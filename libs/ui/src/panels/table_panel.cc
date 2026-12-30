#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/table_panel.hh"

#include <QJsonObject>
#include <set>
#include <QItemSelection>
#include <QScrollBar>
#include <QKeyEvent>
#include <QGuiApplication>
#include <QClipboard>
#include <QAbstractTableModel>
#include <QItemSelectionModel>
#include <QApplication>
#include <QPainter>
#include <QLocale>
#include <QAction>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QDeadlineTimer>
#include <QRegularExpression>
#include <QThreadPool>
#include <QStackedWidget>
#include <QTimer>
#include <QToolButton>
#include <QStyleOptionHeader>
#include <QTreeView>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>
#include <array>
#include <atomic>
#include <map>
#include <memory>
#include <numeric>
#include <thread>
#include <unordered_map>
#include <utility>

#include "geryon/base/process.hh"

#include "geryon/settings/files.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui_core/fuzzy.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/overlay_settings.hh"
#include "geryon/ui_core/ui_settings.hh"

#include "flow_layout.hh"

namespace geryon::ui {

// --- TextFilter ------------------------------------------------------------------------------

struct TextFilter::Regex {
  QRegularExpression re;
};

TextFilter::TextFilter(const QString& pattern, const std::string& mode, bool case_sensitive)
    : empty_(pattern.isEmpty()), cs_(case_sensitive ? Qt::CaseSensitive : Qt::CaseInsensitive), pattern_(pattern) {
  if (mode == "starts_with") mode_ = Mode::StartsWith;
  if (mode == "exact") mode_ = Mode::Exact;
  if (mode == "fuzzy") mode_ = Mode::Fuzzy;
  if (mode == "regex") {
    mode_ = Mode::Regex;
    regex_ = std::make_shared<Regex>();
    regex_->re = QRegularExpression(pattern, case_sensitive ? QRegularExpression::NoPatternOption
                                                            : QRegularExpression::CaseInsensitiveOption);
    // A pattern still being typed matches nothing rather than everything.
    if (!regex_->re.isValid()) regex_->re = QRegularExpression(QStringLiteral("(?!)"));
  }
  utf8_ = pattern.toStdString();
  folded_ = fold(pattern);
}

std::string TextFilter::fold(const QString& text) {
  // Most of what tables show is ASCII: lowered byte by byte, as folding it would.
  bool ascii = true;
  for (const QChar c : text) {
    if (c.unicode() >= 0x80) {
      ascii = false;
      break;
    }
  }
  if (!ascii) return text.toCaseFolded().toStdString();
  std::string out(static_cast<std::size_t>(text.size()), '\0');
  for (qsizetype i = 0; i < text.size(); ++i) {
    const auto c = static_cast<char>(text[i].unicode());
    out[static_cast<std::size_t>(i)] = c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
  }
  return out;
}

std::string TextFilter::fold_utf8(std::string text) {
  for (char& c : text) {
    if (static_cast<unsigned char>(c) >= 0x80) return fold(QString::fromStdString(text));
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return text;
}

bool TextFilter::matches_folded(std::string_view folded) const {
  switch (mode_) {
    case Mode::Contains: return folded.find(folded_) != std::string_view::npos;
    case Mode::StartsWith: return folded.starts_with(folded_);
    case Mode::Exact: return folded == folded_;
    default: return false;
  }
}

bool TextFilter::matches(const QString& text) const {
  if (empty_) return true;
  switch (mode_) {
    case Mode::Contains: return text.contains(pattern_, cs_);
    case Mode::StartsWith: return text.startsWith(pattern_, cs_);
    case Mode::Exact: return text.compare(pattern_, cs_) == 0;
    case Mode::Regex: return regex_->re.match(text).hasMatch();
    case Mode::Fuzzy: return fuzzy_match(utf8_, text.toStdString()).has_value();
  }
  return false;
}

QList<QPoint> TextFilter::spans(const QString& text) const {
  QList<QPoint> out;
  if (empty_) return out;
  switch (mode_) {
    case Mode::Contains:
      for (qsizetype at = text.indexOf(pattern_, 0, cs_); at >= 0 && !pattern_.isEmpty(); at = text.indexOf(pattern_, at + pattern_.size(), cs_)) {
        out.append(QPoint(static_cast<int>(at), static_cast<int>(pattern_.size())));
      }
      break;
    case Mode::StartsWith:
      if (text.startsWith(pattern_, cs_)) out.append(QPoint(0, static_cast<int>(pattern_.size())));
      break;
    case Mode::Exact:
      if (text.compare(pattern_, cs_) == 0) out.append(QPoint(0, static_cast<int>(text.size())));
      break;
    case Mode::Regex:
      for (auto it = regex_->re.globalMatch(text); it.hasNext();) {
        const QRegularExpressionMatch m = it.next();
        if (m.capturedLength() > 0) out.append(QPoint(static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength())));
      }
      break;
    case Mode::Fuzzy: {
      // Its positions are bytes: the same as characters in ASCII, which names mostly are.
      const std::string utf8 = text.toStdString();
      if (utf8.size() != static_cast<std::size_t>(text.size())) break;
      if (const auto m = fuzzy_match(utf8_, utf8)) {
        for (const int p : m->positions) {
          if (!out.isEmpty() && out.back().x() + out.back().y() == p) {
            out.back().ry() += 1;
          } else {
            out.append(QPoint(p, 1));
          }
        }
      }
      break;
    }
  }
  return out;
}

// --- RowsModel -------------------------------------------------------------------------------

namespace {

/// A column's texts, folded, every row's in one string.
struct Folded {
  std::string text;
  std::vector<std::uint32_t> ends;  ///< where each row's ends: as many as are made
  [[nodiscard]] std::string_view at(int r) const {
    const std::uint32_t from = r == 0 ? 0 : ends[static_cast<std::size_t>(r - 1)];
    return std::string_view(text).substr(from, ends[static_cast<std::size_t>(r)] - from);
  }
};

/// A column's numbers, the first `made` of them.
struct Numbers {
  std::vector<std::int64_t> at;
  int made = 0;
};

/// A column's addresses as numbers that compare as they do, so that comparing them reads nothing
/// of the program: its space's place among the spaces, and the offset.
struct Places {
  struct Place {
    std::uint32_t space = 0;
    std::uint64_t offset = 0;
    friend auto operator<=>(const Place&, const Place&) = default;
  };
  std::vector<program::Address> read;  ///< until all are
  std::vector<Place> at;
  int made = 0;
};

/// Each row's text's place among the column's texts (equal texts alike).
using Ranks = std::vector<std::uint32_t>;

/// How many parts so many rows are worth.
std::size_t parts_of(std::size_t rows, bool parallel) {
  constexpr std::size_t kSmallest = 16384;  // fewer rows than this a thread: not worth starting one
  return parallel ? std::clamp<std::size_t>(rows / kSmallest, 1, static_cast<std::size_t>(std::max(usable_cpus(), 1))) : 1;
}

/// Sorts in parts (on several threads, where it's allowed) and merges them. `before` is one
/// order, ties and all: the parts make no difference to it.
template <typename T, typename Before>
void sort_in_parts(std::vector<T>& all, bool parallel, const Before& before) {
  const std::size_t parts = parts_of(all.size(), parallel);
  if (parts == 1) {
    std::ranges::sort(all, before);
    return;
  }
  const auto at = [&](std::size_t k) { return all.begin() + static_cast<std::ptrdiff_t>(all.size() * k / parts); };
  std::vector<std::thread> threads;
  for (std::size_t k = 0; k < parts; ++k) threads.emplace_back([&, k] { std::sort(at(k), at(k + 1), before); });
  for (std::thread& t : threads) t.join();
  for (std::size_t width = 1; width < parts; width *= 2) {
    for (std::size_t k = 0; k + width < parts; k += 2 * width) std::inplace_merge(at(k), at(k + width), at(std::min(k + 2 * width, parts)), before);
  }
}

/// What sorting by the texts compares. A column of few texts (a type, a source) sorts those; one
/// of many sorts its rows by their texts.
std::shared_ptr<const Ranks> ranks_of(const Folded& texts, bool parallel) {
  const std::size_t n = texts.ends.size();
  auto kept = std::make_shared<Ranks>(n);
  Ranks& rank = *kept;
  std::unordered_map<std::string_view, std::uint32_t> distinct;
  bool few = true;
  for (std::size_t r = 0; r < n && few; ++r) {
    distinct.try_emplace(texts.at(static_cast<int>(r)), 0);
    few = distinct.size() <= std::max<std::size_t>(64, n / 16);
  }
  if (few) {
    std::vector<std::string_view> values;
    values.reserve(distinct.size());
    for (const auto& [text, unused] : distinct) values.push_back(text);
    std::ranges::sort(values);
    for (std::size_t i = 0; i < values.size(); ++i) distinct[values[i]] = static_cast<std::uint32_t>(i);
    for (std::size_t r = 0; r < n; ++r) rank[r] = distinct[texts.at(static_cast<int>(r))];
    return kept;
  }
  // Every row by its text, then a rank to each run of equal texts.
  std::vector<int> order(n);
  std::iota(order.begin(), order.end(), 0);
  sort_in_parts(order, parallel, [&texts](int a, int b) {
    const int by = texts.at(a).compare(texts.at(b));
    return by != 0 ? by < 0 : a < b;
  });
  std::uint32_t current = 0;
  for (std::size_t i = 0; i < n; ++i) {
    if (i > 0 && texts.at(order[i]) != texts.at(order[i - 1])) ++current;
    rank[static_cast<std::size_t>(order[i])] = current;
  }
  return kept;
}

/// The rows by a key read once each, ties by where the row was, as a stable sort leaves them.
template <typename Key, typename KeyOf>
void sort_by(std::vector<int>& rows, bool parallel, KeyOf key_of) {
  struct Entry {
    Key key;
    int place;
  };
  std::vector<Entry> entries(rows.size());
  for (std::size_t i = 0; i < rows.size(); ++i) entries[i] = {key_of(rows[i]), static_cast<int>(i)};
  sort_in_parts(entries, parallel, [](const Entry& a, const Entry& b) {
    if (a.key < b.key) return true;
    if (b.key < a.key) return false;
    return a.place < b.place;
  });
  std::vector<int> sorted(rows.size());
  for (std::size_t i = 0; i < entries.size(); ++i) sorted[i] = rows[static_cast<std::size_t>(entries[i].place)];
  rows = std::move(sorted);
}

/// A sort by keys already read. Everything it reads is its own, so it may run on any thread,
/// whatever becomes of the rows meanwhile.
struct KeyedSort {
  std::vector<int> rows;
  std::shared_ptr<const Numbers> numbers;
  std::shared_ptr<const Places> places;
  std::shared_ptr<const Folded> texts;
  std::shared_ptr<const Ranks> ranks;  ///< made of the texts where they aren't yet
  bool descending = false;
  bool parallel = false;

  void run() {
    // What's compared is read once a row, in one place: a sort compares a row's values twenty
    // times over, and reaching them through the rows is what took the time.
    if (numbers != nullptr) {
      sort_by<std::int64_t>(rows, parallel, [this](int r) { return numbers->at[static_cast<std::size_t>(r)]; });
    } else if (places != nullptr) {
      sort_by<Places::Place>(rows, parallel, [this](int r) { return places->at[static_cast<std::size_t>(r)]; });
    } else if (texts != nullptr) {
      if (ranks == nullptr) ranks = ranks_of(*texts, parallel);
      sort_by<std::uint32_t>(rows, parallel, [this](int r) { return (*ranks)[static_cast<std::size_t>(r)]; });
    }
    if (descending) std::ranges::reverse(rows);
  }
};

/// A stable sort by a comparison that reads the rows, in steps: it stays on the thread it's on.
struct SteppedSort {
  std::vector<int> from, to;
  std::size_t width = 1, low = 0, left = 0, right = 0, put = 0;
  bool merging = false;

  /// True once `from` is sorted; false when the time is up first.
  bool run(const std::function<bool(int, int)>& less, const QDeadlineTimer& until) {
    const std::size_t n = from.size();
    to.resize(n);
    unsigned compared = 0;
    while (width < n) {
      const std::size_t middle = std::min(low + width, n), high = std::min(low + 2 * width, n);
      if (!merging) {
        left = low;
        right = middle;
        put = low;
        merging = true;
      }
      while (put < high) {
        const bool second = left >= middle || (right < high && less(from[right], from[left]));
        to[put++] = second ? from[right++] : from[left++];
        if ((++compared & 255U) == 0 && until.hasExpired()) return false;
      }
      merging = false;
      low = high;
      if (low < n) continue;
      std::swap(from, to);
      low = 0;
      width *= 2;
    }
    return true;
  }
};

}  // namespace

/// A filter and a sort of a table's rows on their way: what they read of the rows is read in steps
/// on the window's thread, which goes on with everything else between them.
struct TablePass {
  std::optional<TextFilter> filter;  ///< none: the rows shown are sorted again
  std::optional<program::AddressSet> scope;
  int sort_column = -1;  ///< of the rows' columns
  std::vector<int> visible;
  int looked_at = 0;  ///< rows the filter has been through
  /// What's been read of each column it needs, by the rows' columns: its own hold of it, so cells
  /// that come meanwhile, which the model then forgets its own for, don't start it again.
  std::map<int, std::shared_ptr<Folded>> texts;
  std::map<int, std::shared_ptr<Numbers>> numbers;
  std::map<int, std::shared_ptr<Places>> places;
  KeyedSort keyed;
  SteppedSort stepped;
  bool by_keys = false;  ///< `keyed` is ready to run
  bool by_steps = false;
  /// Set by the thread that ran `keyed`.
  std::atomic<bool> sorted = false;
};

/// The rows a TablePanel shows: the filtered, sorted row numbers of its TableRows, with the
/// shown columns in order. Cells are made as the view asks for them.
class RowsModel : public QAbstractTableModel {
 public:
  using QAbstractTableModel::QAbstractTableModel;

  void reset(TableRows rows) {
    beginResetModel();
    rows_ = std::move(rows);
    cursor_row_ = -1;
    drop_kept();
    visible_.resize(static_cast<std::size_t>(rows_.count));
    std::iota(visible_.begin(), visible_.end(), 0);
    shown_.clear();
    for (std::size_t i = 0; i < rows_.columns.size(); ++i) shown_.push_back(static_cast<int>(i));
    endResetModel();
  }
  [[nodiscard]] const TableRows& rows() const { return rows_; }
  [[nodiscard]] int row_of(int view_row) const { return visible_.at(static_cast<std::size_t>(view_row)); }

  /// Shows these columns (by id, in order); unknown ids are skipped.
  void show_columns(const std::vector<std::string>& ids) {
    beginResetModel();
    shown_.clear();
    for (const std::string& id : ids) {
      for (std::size_t i = 0; i < rows_.columns.size(); ++i) {
        if (rows_.columns[i].id == id) shown_.push_back(static_cast<int>(i));
      }
    }
    if (shown_.empty() && !rows_.columns.empty()) shown_.push_back(0);
    endResetModel();
  }
  [[nodiscard]] const std::vector<int>& shown() const { return shown_; }

  void set_marked(bool on) { marked_ = on; }
  /// The row with the cursor's bar, by its index in the rows; -1 for none.
  void set_cursor_row(int row) {
    if (row == cursor_row_) return;
    const int was = cursor_row_;
    cursor_row_ = row;
    for (const int r : {was, row}) {
      if (r < 0) continue;
      if (const auto it = std::ranges::find(visible_, r); it != visible_.end()) {
        const int v = static_cast<int>(it - visible_.begin());
        Q_EMIT dataChanged(index(v, 0), index(v, columnCount({}) - 1), {CursorRole});
      }
    }
  }
  [[nodiscard]] int cursor_row() const { return cursor_row_; }

  /// A pass over every row for `f` and `scope`, sorted as the table is.
  [[nodiscard]] std::shared_ptr<TablePass> begin_filter(TextFilter f, std::optional<program::AddressSet> scope) const {
    std::shared_ptr<TablePass> pass = begin_sort();
    pass->filter = std::move(f);
    pass->scope = std::move(scope);
    pass->visible.clear();
    return pass;
  }
  /// A pass that only sorts the rows shown.
  [[nodiscard]] std::shared_ptr<TablePass> begin_sort() const {
    auto pass = std::make_shared<TablePass>();
    if (sort_column_ >= 0 && sort_column_ < static_cast<int>(shown_.size())) pass->sort_column = shown_[static_cast<std::size_t>(sort_column_)];
    pass->visible = visible_;
    return pass;
  }
  /// Reads what the pass needs until `until`: true once nothing's left to read. Then either the
  /// rows are in order, or `by_keys` says its keyed sort is still to run, on any thread.
  bool read(TablePass& pass, const QDeadlineTimer& until) {
    if (pass.filter) {
      const TextFilter& f = *pass.filter;
      // Ignoring case, the shown columns' folded texts, made once and kept, are searched instead
      // of every cell's text made again.
      std::vector<const Folded*> texts;
      if (f.by_folded()) {
        for (const int c : shown_) {
          const Folded* made = make_folded(pass, c, until);
          if (made == nullptr) return false;
          texts.push_back(made);
        }
      }
      for (int& r = pass.looked_at; r < rows_.count; ++r) {
        if ((r & 255) == 255 && until.hasExpired()) return false;
        if (shows(pass, r, texts)) pass.visible.push_back(r);
      }
    }
    if (pass.sort_column < 0) return true;
    const int c = pass.sort_column;
    const auto at = static_cast<std::size_t>(c);
    const TableColumn& col = rows_.columns[at];
    if (!col.sort_number && !col.sort_address && col.less) {
      // Rows compared by themselves.
      if (!pass.by_steps) {
        pass.stepped.from = std::move(pass.visible);
        pass.by_steps = true;
      }
      if (!pass.stepped.run(col.less, until)) return false;
      pass.visible = std::move(pass.stepped.from);
      if (sort_order_ == Qt::DescendingOrder) std::ranges::reverse(pass.visible);
      return true;
    }
    KeyedSort& sort = pass.keyed;
    if (col.sort_number) {
      if (!make_numbers(pass, c, until)) return false;
      sort.numbers = pass.numbers[c];
    } else if (col.sort_address) {
      if (!make_places(pass, c, until)) return false;
      sort.places = pass.places[c];
    } else {
      if (make_folded(pass, c, until) == nullptr) return false;
      sort.texts = pass.texts[c];
      if (folded_[at] == pass.texts[c]) sort.ranks = ranks_[at];  // of these texts, not of others since
    }
    sort.rows = std::move(pass.visible);
    sort.descending = sort_order_ == Qt::DescendingOrder;
    sort.parallel = rows_.parallel;
    pass.by_keys = true;
    return true;
  }
  /// The pass's rows are the ones shown.
  void finish(TablePass& pass) {
    beginResetModel();
    if (pass.filter) filter_ = *pass.filter;
    visible_ = std::move(pass.by_keys ? pass.keyed.rows : pass.visible);
    if (pass.by_keys && pass.keyed.ranks != nullptr) {
      const auto at = static_cast<std::size_t>(pass.sort_column);
      if (folded_[at] == pass.texts[pass.sort_column]) ranks_[at] = pass.keyed.ranks;  // kept with the texts they're of
    }
    endResetModel();
  }
  /// The whole of it here and now.
  void run(TablePass& pass) {
    (void)read(pass, QDeadlineTimer(QDeadlineTimer::Forever));
    if (pass.by_keys) pass.keyed.run();
    finish(pass);
  }
  /// Asked when the view wants the rows sorted: true when the table sees to it itself.
  void set_sorter(std::function<bool()> sorter) { sorter_ = std::move(sorter); }

  int rowCount(const QModelIndex& parent) const override {
    return parent.isValid() ? 0 : static_cast<int>(visible_.size());
  }
  int columnCount(const QModelIndex& parent) const override { return parent.isValid() ? 0 : static_cast<int>(shown_.size()); }

  QVariant data(const QModelIndex& index, int role) const override {
    if (!index.isValid() || index.column() >= static_cast<int>(shown_.size())) return {};
    const TableColumn& col = rows_.columns[static_cast<std::size_t>(shown_[static_cast<std::size_t>(index.column())])];
    const int row = visible_[static_cast<std::size_t>(index.row())];
    switch (role) {
      case Qt::DisplayRole: return col.text(row);
      case Qt::ToolTipRole: return col.hint ? col.hint(row) : col.text(row);
      case Qt::DecorationRole: return col.mark ? QVariant(col.mark(row)) : QVariant();
      case Qt::TextAlignmentRole:
        return QVariant::fromValue(Qt::Alignment(col.numeric ? Qt::AlignRight | Qt::AlignVCenter : Qt::AlignLeft | Qt::AlignVCenter));
      case Qt::FontRole:
        if (col.code) return code_font_;
        return {};
      case Qt::ForegroundRole: {
        if (!rows_.tint || col.id != rows_.tinted) return {};
        const std::string_view token = rows_.tint(row);
        const ThemeManager* themes = ThemeManager::instance();
        return token.empty() || themes == nullptr ? QVariant() : QVariant(themes->color(token));
      }
      case KindRole:
      case GenericRole: {
        if (!marked_ || !rows_.kind || col.id != rows_.named) return {};
        const std::optional<RowKind> k = rows_.kind(row);
        if (!k) return {};
        return role == KindRole ? QVariant(static_cast<int>(k->kind)) : QVariant(k->generic);
      }
      case LookRole: return col.look == CellLook::Text ? QVariant() : QVariant(static_cast<int>(col.look));
      case BarRole: return col.look == CellLook::Bar ? QVariant(bar_share(index.column(), row)) : QVariant();
      case TagsRole: return col.items ? QVariant(col.items(row)) : QVariant();
      case ToneRole: return col.tone ? QVariant(static_cast<int>(col.tone(row))) : QVariant();
      case CursorRole: return row == cursor_row_ ? QVariant(true) : QVariant();
      case LinkRole: {
        // An address that isn't the row's own: a click on it goes there.
        if (col.look != CellLook::Address || !col.sort_address || !rows_.address) return {};
        const std::optional<program::Address> own = rows_.address(row);
        const program::Address there = col.sort_address(row);
        return there.valid() && (!own || *own != there);
      }
      case MatchRole: {
        if (filter_.empty() || col.look == CellLook::Bar || col.look == CellLook::Count || col.look == CellLook::Tags || col.look == CellLook::Chip) return {};
        const QList<QPoint> spans = filter_.spans(col.text(row));
        return spans.isEmpty() ? QVariant() : QVariant::fromValue(spans);
      }
      default: return {};
    }
  }

  QVariant headerData(int section, Qt::Orientation orientation, int role) const override {
    if (orientation != Qt::Horizontal || section >= static_cast<int>(shown_.size())) return {};
    const TableColumn& c = rows_.columns[static_cast<std::size_t>(shown_[static_cast<std::size_t>(section)])];
    if (role == Qt::DisplayRole) return c.title;
    if (role == Qt::TextAlignmentRole) return QVariant::fromValue(Qt::Alignment(Qt::AlignVCenter | (c.numeric ? Qt::AlignRight : Qt::AlignLeft)));  // over its cells
    if (role == Qt::ToolTipRole && !c.tip.isEmpty()) return c.tip;
    return {};
  }

  void sort(int column, Qt::SortOrder order) override {
    sort_column_ = column;
    sort_order_ = order;
    if (sorter_ && sorter_()) return;
    run(*begin_sort());
  }

  void set_code_font(const QFont& f) { code_font_ = f; }
  [[nodiscard]] const QFont& code_font() const { return code_font_; }
  /// What the next filter sorts by: the column as shown (-1 for none).
  void set_sort(int column, Qt::SortOrder order) {
    sort_column_ = column;
    sort_order_ = order;
  }
  /// A Bar cell's share: its number over the 95th percentile of the column's, worked out once.
  [[nodiscard]] double bar_share(int view_column, int row) const {
    const int c = shown_[static_cast<std::size_t>(view_column)];
    const TableColumn& col = rows_.columns[static_cast<std::size_t>(c)];
    const auto number = [&col](int r) -> double {
      if (col.sort_number) return static_cast<double>(col.sort_number(r));
      return col.text(r).toDouble();
    };
    auto& scale = scales_[c];
    if (!scale) {
      std::vector<double> all(static_cast<std::size_t>(rows_.count));
      for (int r = 0; r < rows_.count; ++r) all[static_cast<std::size_t>(r)] = number(r);
      double p95 = 0;
      if (!all.empty()) {
        const auto at = all.begin() + static_cast<std::ptrdiff_t>((all.size() - 1) * 95 / 100);
        std::nth_element(all.begin(), at, all.end());
        p95 = *at;
      }
      scale = p95;
    }
    return *scale > 0 ? std::clamp(number(row) / *scale, 0.0, 1.0) : 0.0;
  }
  /// The id of the column the rows are sorted by, if they are.
  [[nodiscard]] std::string sorted_by() const {
    if (sort_column_ < 0 || sort_column_ >= static_cast<int>(shown_.size())) return {};
    return rows_.columns[static_cast<std::size_t>(shown_[static_cast<std::size_t>(sort_column_)])].id;
  }
  /// A column's cells changed (all of them, for none): the view draws them again.
  void column_changed(const std::string& id) {
    for (std::size_t c = 0; c < rows_.columns.size(); ++c) {
      if (id.empty() || rows_.columns[c].id == id) drop_kept(c);
    }
    if (visible_.empty()) return;
    for (std::size_t c = 0; c < shown_.size(); ++c) {
      if (!id.empty() && rows_.columns[static_cast<std::size_t>(shown_[c])].id != id) continue;
      Q_EMIT dataChanged(index(0, static_cast<int>(c)), index(static_cast<int>(visible_.size()) - 1, static_cast<int>(c)));
    }
  }

 private:
  /// Whether the pass's filter and scope let a row by.
  [[nodiscard]] bool shows(const TablePass& pass, int r, const std::vector<const Folded*>& texts) const {
    // A scope keeps the rows at its addresses, and those with none.
    if (pass.scope && rows_.address) {
      if (const std::optional<program::Address> a = rows_.address(r); a && !pass.scope->contains(*a)) return false;
    }
    const TextFilter& f = *pass.filter;
    if (f.empty()) return true;
    if (!texts.empty()) return std::ranges::any_of(texts, [&](const Folded* t) { return f.matches_folded(t->at(r)); });
    return std::ranges::any_of(shown_, [&](int c) { return f.matches(rows_.columns[static_cast<std::size_t>(c)].text(r)); });
  }

  /// Runs `part(first, end, index)` over some rows: in parts on the CPUs there are, for rows that
  /// say they may be, else in one.
  template <typename Part>
  void over_rows(int from, int to, int smallest, Part&& part) const {
    const int parts = rows_.parallel ? std::clamp((to - from) / smallest, 1, std::max(usable_cpus(), 1)) : 1;
    if (parts == 1) {
      part(from, to, 0);
      return;
    }
    std::vector<std::thread> threads;
    for (int k = 0; k < parts; ++k) {
      const int first = from + static_cast<int>(static_cast<std::int64_t>(to - from) * k / parts);
      const int end = from + static_cast<int>(static_cast<std::int64_t>(to - from) * (k + 1) / parts);
      threads.emplace_back([&part, first, end, k] { part(first, end, k); });
    }
    for (std::thread& t : threads) t.join();
  }
  /// `make(from, to, smallest)` over the rows from `made` on, so many at a time while there's time:
  /// true once all are made. What's made is kept, for the next call or the next pass to go on from.
  template <typename Make>
  bool in_steps(const std::function<int()>& made, const QDeadlineTimer& until, Make&& make) const {
    const bool whole = until.isForever();
    const int smallest = whole ? 16384 : 2048;  // in steps, a step is short
    const int step = whole ? rows_.count : smallest * (rows_.parallel ? std::max(usable_cpus(), 1) : 1);
    while (made() < rows_.count) {
      make(made(), std::min(rows_.count, made() + step), smallest);
      if (made() < rows_.count && until.hasExpired()) return false;
    }
    return true;
  }
  /// A column's keys for a pass: those kept, or new ones, kept from now on.
  template <typename Keys>
  static std::shared_ptr<Keys>& held(std::map<int, std::shared_ptr<Keys>>& of_pass, std::vector<std::shared_ptr<Keys>>& kept, int c) {
    std::shared_ptr<Keys>& mine = of_pass[c];
    if (mine == nullptr) {
      std::shared_ptr<Keys>& there = kept[static_cast<std::size_t>(c)];
      if (there == nullptr) there = std::make_shared<Keys>();
      mine = there;
    }
    return mine;
  }
  /// Made on a column's first filter or sort, kept until its cells or the rows change; null until
  /// they're whole.
  const Folded* make_folded(TablePass& pass, int c, const QDeadlineTimer& until) {
    const std::shared_ptr<Folded>& kept = held(pass.texts, folded_, c);
    if (kept->ends.empty()) kept->ends.reserve(static_cast<std::size_t>(rows_.count));
    const TableColumn& col = rows_.columns[static_cast<std::size_t>(c)];
    const bool whole = in_steps([&kept] { return static_cast<int>(kept->ends.size()); }, until, [&](int from, int to, int smallest) {
      // Each part's texts on their own, then one after the other.
      std::vector<std::string> texts(static_cast<std::size_t>(std::max(usable_cpus(), 1)));
      std::vector<std::vector<std::uint32_t>> ends(texts.size());
      over_rows(from, to, smallest, [&](int first, int end, int k) {
        std::string& text = texts[static_cast<std::size_t>(k)];
        std::vector<std::uint32_t>& at = ends[static_cast<std::size_t>(k)];
        at.reserve(static_cast<std::size_t>(end - first));
        for (int r = first; r < end; ++r) {
          text += col.utf8 ? TextFilter::fold_utf8(col.utf8(r)) : TextFilter::fold(col.text(r));
          at.push_back(static_cast<std::uint32_t>(text.size()));
        }
      });
      for (std::size_t k = 0; k < texts.size(); ++k) {
        const auto base = static_cast<std::uint32_t>(kept->text.size());
        kept->text += texts[k];
        for (const std::uint32_t e : ends[k]) kept->ends.push_back(base + e);
      }
    });
    return whole ? kept.get() : nullptr;
  }
  bool make_numbers(TablePass& pass, int c, const QDeadlineTimer& until) {
    const std::shared_ptr<Numbers>& kept = held(pass.numbers, numbers_, c);
    if (kept->made == 0) kept->at.resize(static_cast<std::size_t>(rows_.count));
    const TableColumn& col = rows_.columns[static_cast<std::size_t>(c)];
    return in_steps([&kept] { return kept->made; }, until, [&](int from, int to, int smallest) {
      over_rows(from, to, smallest, [&](int first, int end, int) {
        for (int r = first; r < end; ++r) kept->at[static_cast<std::size_t>(r)] = col.sort_number(r);
      });
      kept->made = to;
    });
  }
  bool make_places(TablePass& pass, int c, const QDeadlineTimer& until) {
    const std::shared_ptr<Places>& kept = held(pass.places, places_, c);
    const auto n = static_cast<std::size_t>(rows_.count);
    if (kept->made == 0) kept->read.resize(n);
    const TableColumn& col = rows_.columns[static_cast<std::size_t>(c)];
    const bool all = in_steps([&kept] { return kept->made; }, until, [&](int from, int to, int smallest) {
      over_rows(from, to, smallest, [&](int first, int end, int) {
        for (int r = first; r < end; ++r) kept->read[static_cast<std::size_t>(r)] = col.sort_address(r);
      });
      kept->made = to;
    });
    if (!all || kept->at.size() == n) return all;
    // The spaces there are, in their order; those that compare alike have one place.
    std::vector<const program::AddressSpace*> spaces;
    for (const program::Address& a : kept->read) {
      if ((spaces.empty() || spaces.back() != a.space) && std::ranges::find(spaces, a.space) == spaces.end()) spaces.push_back(a.space);
    }
    std::ranges::sort(spaces, [](const program::AddressSpace* a, const program::AddressSpace* b) { return program::Address{a, 0} < program::Address{b, 0}; });
    std::unordered_map<const program::AddressSpace*, std::uint32_t> order;
    std::uint32_t place = 0;
    for (std::size_t i = 0; i < spaces.size(); ++i) {
      if (i > 0 && program::Address{spaces[i - 1], 0} < program::Address{spaces[i], 0}) ++place;
      order[spaces[i]] = place;
    }
    kept->at.resize(n);
    const program::AddressSpace* space = nullptr;
    std::uint32_t its = order.contains(nullptr) ? order[nullptr] : 0;
    for (std::size_t r = 0; r < n; ++r) {
      const program::Address& a = kept->read[r];
      if (a.space != space) {
        space = a.space;
        its = order[space];
      }
      // A stack offset is signed: its sign turned over, it compares as a number that isn't.
      const bool is_signed = space != nullptr && space->is_stack();
      kept->at[r] = {its, is_signed ? a.offset ^ (std::uint64_t{1} << 63) : a.offset};
    }
    kept->read = {};
    return true;
  }

  /// What's kept of one column, or of every column.
  void drop_kept(std::optional<std::size_t> column = std::nullopt) {
    const std::size_t n = rows_.columns.size();
    if (!column) {
      scales_.clear();
      folded_.clear();
      numbers_.clear();
      places_.clear();
      ranks_.clear();
      folded_.resize(n);
      numbers_.resize(n);
      places_.resize(n);
      ranks_.resize(n);
      return;
    }
    scales_.erase(static_cast<int>(*column));
    if (*column < folded_.size()) {
      folded_[*column].reset();
      numbers_[*column].reset();
      places_[*column].reset();
      ranks_[*column].reset();
    }
  }

  TableRows rows_;
  std::function<bool()> sorter_;
  // By column of rows_, as each is first wanted; a sort under way on another thread has its own hold
  // of those it reads, which are whole and no longer change.
  std::vector<std::shared_ptr<Folded>> folded_;
  std::vector<std::shared_ptr<Numbers>> numbers_;
  std::vector<std::shared_ptr<Places>> places_;
  std::vector<std::shared_ptr<const Ranks>> ranks_;
  std::vector<int> visible_;
  std::vector<int> shown_;
  int sort_column_ = -1;
  Qt::SortOrder sort_order_ = Qt::AscendingOrder;
  QFont code_font_;
  bool marked_ = true;
  TextFilter filter_{QString(), "contains", false};  ///< the one the rows shown are through
  int cursor_row_ = -1;
  mutable std::unordered_map<int, std::optional<double>> scales_;  ///< by column of rows_: a Bar's 95th percentile
};

// --- TablePanel ------------------------------------------------------------------------------

namespace {

/// More rows than this are filtered and sorted in steps, the window going on between them.
constexpr int kManyRows = 50000;

/// Rows on their way: an address, some words and a number a row, as blocks, the shimmer crossing.
class SkeletonRows : public QWidget {
 public:
  SkeletonRows(const QFont& code, QWidget* parent) : QWidget(parent), code_(code), shimmer_(new Shimmer(this)) {}

 protected:
  void showEvent(QShowEvent* event) override {
    QWidget::showEvent(event);
    shimmer_->start();
  }
  void hideEvent(QHideEvent* event) override {
    QWidget::hideEvent(event);
    shimmer_->stop();
  }
  void paintEvent(QPaintEvent*) override {
    static constexpr std::array<double, 7> kWords = {18, 26, 12, 22, 30, 15, 20};
    const QFontMetricsF fm(code_);
    const double line = std::ceil(fm.height()) + 2 * space(Space::XS);
    std::vector<SkeletonLine> rows;
    for (int r = 0; r * line < height(); ++r) {
      rows.push_back({0, {{8, "listing.address"}, {kWords[static_cast<std::size_t>(r) % kWords.size()]}, {4}}});
    }
    QPainter p(this);
    paint_skeleton(p, QPointF(space(Space::S), space(Space::XS)), fm.averageCharWidth(), line, line, rows, ThemeManager::instance() != nullptr ? ThemeManager::instance()->color("ui.panel") : palette().color(QPalette::Window),
                   shimmer_->band(), fm.averageCharWidth() * 48);
  }

 private:
  QFont code_;
  Shimmer* shimmer_;
};

}  // namespace

void TablePanel::set_bare_when_empty(bool on) {
  bare_when_empty_ = on;
  update_bare();
}

void TablePanel::set_filter_in_footer() {
  bar_->removeWidget(filter_);
  footer_->add(filter_);
}

PanelAbout* TablePanel::about() {
  if (about_ == nullptr) {
    about_ = new PanelAbout(store_, this);
    bar_->insertWidget(0, about_);
  }
  return about_;
}

QWidget* TablePanel::chip_row() {
  if (chip_row_ == nullptr) {
    chip_row_ = new QWidget(this);
    chip_row_->setObjectName(QStringLiteral("PanelChips"));
    chip_row_->setProperty("bar_row", true);
    chip_row_->setContentsMargins(metrics::bar_margin, 0, metrics::bar_margin, metrics::bar_margin);
    new FlowLayout(chip_row_);  // on to another row where the panel's narrow
    auto* outer = static_cast<QVBoxLayout*>(layout());
    outer->insertWidget(outer->indexOf(stack_), chip_row_);  // under the bar, wherever it is
  }
  return chip_row_;
}

TablePanel::TablePanel(settings::Store& store, std::string id, QString placeholder, QWidget* parent)
    : QWidget(parent), store_(store), id_(std::move(id)), placeholder_(std::move(placeholder)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  bar_ = bar_layout();  // the shell's rule for every panel's top
  filter_ = panel_filter(this);
  bar_->addWidget(filter_, 1);
  // The scope's chip: what the rows are kept to, a click taking it away.
  scope_chip_ = new ChipButton(QString(), "x", this);
  scope_chip_->setObjectName(QStringLiteral("ScopeChip"));
  scope_chip_->setCheckable(false);
  scope_chip_->hide();
  connect(scope_chip_, &QAbstractButton::clicked, this, &TablePanel::scope_cleared);
  bar_->addWidget(scope_chip_);
  layout->addLayout(bar_);

  stack_ = new QStackedWidget(this);
  empty_ = new EmptyState(stack_);
  none_.title = placeholder_;
  model_ = new RowsModel(this);
  model_->set_code_font(code_font(store_));
  model_->set_marked(store_.get(keys::panel_symbol_colors));
  view_ = new QTreeView(stack_);
  view_->setModel(model_);
  view_->setRootIsDecorated(false);
  view_->setUniformRowHeights(true);
  view_->setSortingEnabled(true);
  view_->sortByColumn(-1, Qt::AscendingOrder);
  view_->setAllColumnsShowFocus(true);
  view_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  view_->setFrameShape(QFrame::NoFrame);
  view_->setContextMenuPolicy(Qt::CustomContextMenu);
  view_->header()->setSectionsMovable(true);
  view_->header()->setStretchLastSection(false);  // one column is chosen to take the room left over
  view_->header()->setContextMenuPolicy(Qt::CustomContextMenu);
  loading_ = new SkeletonRows(code_font(store_), stack_);
  stack_->addWidget(empty_);
  stack_->addWidget(loading_);
  stack_->addWidget(view_);
  layout->addWidget(stack_, 1);
  // Over the rows when there are none, under the header and the filter.
  no_rows_ = new EmptyState(view_->viewport());
  no_rows_->hide();
  clear_filter_ = new QAction(tr("Clear the Filter"), this);
  connect(clear_filter_, &QAction::triggered, this, [this] { set_filter(QString()); });
  // The footer: what the rows are at the left, the selection at the right.
  footer_ = new TableFooter(this);
  selection_button_ = footer_->add_button();
  selection_button_->setObjectName(QStringLiteral("PanelSelectionAction"));
  connect(selection_button_, &QToolButton::clicked, this, [this] {
    if (selection_action_ != nullptr) selection_action_->trigger();
  });
  layout->addWidget(footer_);

  // The row design: a row's buttons go there and open its menu; an address in a cell is a link.
  delegate_ = use_row_design(view_);
  delegate_->set_row_buttons(true);
  const auto go_row = [this](int row) {
    const TableRows& rows = model_->rows();
    if (rows.address) {
      if (auto a = rows.address(row)) return Q_EMIT activated(*a);
    }
    if (rows.activate) rows.activate(row);
  };
  // The view says a row was clicked after its button or link has had the click: that's taken.
  const auto take = [this] {
    taken_ = true;
    QTimer::singleShot(0, this, [this] { taken_ = false; });
  };
  connect(delegate_, &RowDelegate::go_clicked, this, [this, go_row, take](const QModelIndex& index) {
    if (index.isValid()) go_row(model_->row_of(index.row()));
    take();
  });
  connect(delegate_, &RowDelegate::more_clicked, this, [this, take](const QModelIndex& index, QPoint global) {
    if (!index.isValid()) return;
    if (!view_->selectionModel()->isRowSelected(index.row(), {})) {
      view_->setCurrentIndex(index);
      view_->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    }
    menu_column_ = index.column();
    Q_EMIT context_requested(global);
    take();
  });
  connect(delegate_, &RowDelegate::link_clicked, this, [this, take](const QModelIndex& index) {
    if (!index.isValid()) return;
    const TableColumn& col = model_->rows().columns[static_cast<std::size_t>(model_->shown()[static_cast<std::size_t>(index.column())])];
    if (col.sort_address) Q_EMIT activated(col.sort_address(model_->row_of(index.row())));
    take();
  });
  connect(view_->selectionModel(), &QItemSelectionModel::selectionChanged, this, &TablePanel::update_selection);

  debounce_ = new QTimer(this);
  debounce_->setSingleShot(true);
  debounce_->setInterval(150);
  connect(debounce_, &QTimer::timeout, this, &TablePanel::refilter);
  resort_ = new QTimer(this);
  resort_->setSingleShot(true);
  resort_->setInterval(300);  // cells come a batch at a time: the rows move once in a while, not with each
  connect(resort_, &QTimer::timeout, this, [this] {
    // One under way gets to its end first: cells that keep coming would start it over for ever.
    if (pass_ != nullptr) {
      resort_after_ = true;
    } else {
      refilter();
    }
  });
  pass_timer_ = new QTimer(this);
  connect(pass_timer_, &QTimer::timeout, this, &TablePanel::step_pass);
  model_->set_sorter([this] {
    // A filter under way goes on, in the order wanted now.
    if (pass_ != nullptr && pass_->filter) {
      refilter();
      return true;
    }
    if (model_->rows().count <= kManyRows) return false;
    start_pass(model_->begin_sort());
    return true;
  });
  connect(filter_, &QLineEdit::textChanged, debounce_, qOverload<>(&QTimer::start));
  connect(view_, &QTreeView::activated, this, [this](const QModelIndex& index) {
    const TableRows& rows = model_->rows();
    if (!index.isValid()) return;
    const int row = model_->row_of(index.row());
    if (rows.address) {
      if (auto a = rows.address(row)) return Q_EMIT activated(*a);
    }
    if (rows.activate) rows.activate(row);
  });
  connect(view_, &QTreeView::clicked, this, [this](const QModelIndex& index) {
    // A click with a modifier is about the selection.
    if (taken_ || !click_goes(store_)) return;
    const TableRows& rows = model_->rows();
    if (!index.isValid()) return;
    const int row = model_->row_of(index.row());
    if (rows.address) {
      if (auto a = rows.address(row)) return Q_EMIT picked(*a);
    }
    if (rows.activate) rows.activate(row);
  });
  connect(view_, &QTreeView::customContextMenuRequested, this, [this](const QPoint& at) {
    if (!view_->indexAt(at).isValid()) return;
    menu_column_ = view_->columnAt(at.x());
    Q_EMIT context_requested(view_->viewport()->mapToGlobal(at));
  });
  connect(view_->header(), &QHeaderView::customContextMenuRequested, this, &TablePanel::show_header_menu);
  // A column the user sizes keeps its width; the others go on fitting the room.
  connect(view_->header(), &QHeaderView::sectionResized, this, [this](int logical, int, int size) {
    QHeaderView* h = view_->header();
    // One that's hidden for want of room loses its width a moment later: not the user's doing.
    if (fitting_ || logical < 0 || logical >= h->count() || h->isSectionHidden(logical) || h->sectionResizeMode(logical) != QHeaderView::Interactive) return;
    if (logical >= static_cast<int>(model_->shown().size())) return;
    const std::string& id = model_->rows().columns[static_cast<std::size_t>(model_->shown()[static_cast<std::size_t>(logical)])].id;
    auto d = std::ranges::find(dragged_, id, &std::pair<std::string, int>::first);
    if (d != dragged_.end()) {
      d->second = size;
    } else {
      dragged_.emplace_back(id, size);
    }
  });
  view_->viewport()->installEventFilter(this);
  view_->installEventFilter(this);
  use_panel_keys(filter_, view_);
  // A filter, a sort or new columns make the model again: the rows chosen are the same after.
  connect(model_, &QAbstractItemModel::modelAboutToBeReset, this, [this] {
    if (!holding_) held_ = place(true);
  });
  connect(model_, &QAbstractItemModel::modelReset, this, [this] {
    if (!holding_) put_back(held_, false);
  });
  connect(view_->header(), &QHeaderView::sortIndicatorChanged, this, [this](int column, Qt::SortOrder order) {
    if (fitting_) return;
    sorted_ = column >= 0 && column < static_cast<int>(model_->shown().size())
                  ? std::optional(std::pair{model_->rows().columns[static_cast<std::size_t>(model_->shown()[static_cast<std::size_t>(column)])].id, order})
                  : std::nullopt;
  });
  connect(view_->header(), &QHeaderView::sectionMoved, this, [this] {
    if (fitting_) return;
    // The order the header shows becomes the setting.
    settings::StringList ids;
    QHeaderView* h = view_->header();
    for (int visual = 0; visual < h->count(); ++visual) {
      const int logical = h->logicalIndex(visual);
      ids.push_back(model_->rows().columns[static_cast<std::size_t>(model_->shown()[static_cast<std::size_t>(logical)])].id);
    }
    if (store_.set(panel_columns_key(id_), ids, settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  });
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    const std::string key = panel_columns_key(id_);
    for (const std::string& k : changed) {
      if (k == key || k == keys::columns_hidden.name || k == keys::overlays_columns_hidden.name) {
        QMetaObject::invokeMethod(this, [this] { apply_columns(); }, Qt::QueuedConnection);
      }
      if (k.starts_with("panels.filter.")) QMetaObject::invokeMethod(this, [this] { refilter(); }, Qt::QueuedConnection);
      if (k == keys::panel_symbol_colors.name) {
        QMetaObject::invokeMethod(this, [this] {
          model_->set_marked(store_.get(keys::panel_symbol_colors));
          view_->viewport()->update();
        }, Qt::QueuedConnection);
      }
      if (k.starts_with("appearance.code_font")) {
        QMetaObject::invokeMethod(this, [this] {
          model_->set_code_font(code_font(store_));
          view_->viewport()->update();
        }, Qt::QueuedConnection);
      }
    }
  });
  clear();
}

TablePanel::~TablePanel() = default;  // a sort on another thread has its own copies

TablePanel::RowKey TablePanel::key_of(int row) const {
  const TableRows& rows = model_->rows();
  RowKey key;
  if (rows.address) key.at = rows.address(row);
  if (rows.identity) key.identity = rows.identity(row);
  if (!key.at && key.identity.isEmpty() && !rows.columns.empty()) key.identity = rows.columns.front().text(row);
  return key;
}

TablePanel::Place TablePanel::place(bool by_index) const {
  constexpr int kMostKept = 10000;  // rows chosen: past that it's everything, not a choice
  Place out;
  out.by_index = by_index;
  const QItemSelection chosen = view_->selectionModel()->selection();
  int count = 0;
  for (const QItemSelectionRange& r : chosen) count += r.height();
  if (count <= kMostKept) {
    for (const QItemSelectionRange& r : chosen) {
      for (int v = r.top(); v <= r.bottom() && v < model_->rowCount({}); ++v) {
        by_index ? out.rows.push_back(model_->row_of(v)) : out.chosen.push_back(key_of(model_->row_of(v)));
      }
    }
  }
  if (const QModelIndex now = view_->currentIndex(); now.isValid() && now.row() < model_->rowCount({})) {
    out.current_row = model_->row_of(now.row());
    if (!by_index) out.current = key_of(out.current_row);
    out.column = now.column();
  }
  out.down = view_->verticalScrollBar()->value();
  out.across = view_->horizontalScrollBar()->value();
  return out;
}

void TablePanel::put_back(const Place& was, bool scrolled) {
  if (!was.chosen.empty() || was.current || !was.rows.empty() || (was.by_index && was.current_row >= 0)) {
    const std::set<RowKey> wanted(was.chosen.begin(), was.chosen.end());
    const std::set<int> wanted_rows(was.rows.begin(), was.rows.end());
    // Among many rows, only those at an address of one wanted are looked at any closer.
    std::set<std::optional<program::Address>> places;
    for (const RowKey& key : wanted) places.insert(key.at);
    if (was.current) places.insert(was.current->at);
    const TableRows& rows = model_->rows();
    QItemSelection chosen;
    QModelIndex current;
    const int last = model_->columnCount({}) - 1;
    for (int v = 0; v < model_->rowCount({}) && last >= 0; ++v) {
      const int row = model_->row_of(v);
      bool is_wanted = false, is_current = false;
      if (was.by_index) {
        is_wanted = wanted_rows.contains(row);
        is_current = row == was.current_row;
      } else {
        if (!places.contains(rows.address ? rows.address(row) : std::nullopt)) continue;
        const RowKey key = key_of(row);
        is_wanted = wanted.contains(key);
        is_current = was.current && *was.current == key;
      }
      if (is_wanted) chosen.select(model_->index(v, 0), model_->index(v, last));
      if (!current.isValid() && is_current) current = model_->index(v, std::clamp(was.column, 0, last));
    }
    if (current.isValid()) view_->selectionModel()->setCurrentIndex(current, QItemSelectionModel::NoUpdate);
    if (!chosen.isEmpty()) view_->selectionModel()->select(chosen, QItemSelectionModel::ClearAndSelect);
  }
  if (!scrolled) return;
  view_->doItemsLayout();
  view_->verticalScrollBar()->setValue(was.down);
  view_->horizontalScrollBar()->setValue(was.across);
}

void TablePanel::set_rows(TableRows rows, bool same) {
  const bool showing = same && stack_->currentWidget() == view_;
  // Edited again before the last edit's rows were in their places: those are still the ones wanted.
  std::optional<Place> was = showing && after_pass_ ? std::exchange(after_pass_, std::nullopt) : showing ? std::optional(place()) : std::nullopt;
  const bool many = rows.count > kManyRows && (!filter_->text().isEmpty() || sorted_ || scope_);
  if (was && many && still_ == nullptr && view_->isVisible()) {
    // Their places take a moment to work out: the table as it was is over them until then.
    auto* picture = new QLabel(view_->viewport());
    picture->setObjectName(QStringLiteral("TableStill"));
    picture->setPixmap(view_->viewport()->grab());
    picture->setGeometry(view_->viewport()->rect());
    picture->show();
    still_ = picture;
  }
  drop_pass(was.has_value());
  holding_ = true;
  // What most tables leave unsaid: the location in the code font is the row's own address; a
  // number not in hex is a count.
  for (TableColumn& c : rows.columns) {
    if (c.look != CellLook::Text) continue;
    if (c.id == "location" && c.code) c.look = CellLook::Address;
    if (c.numeric && !c.code) c.look = CellLook::Count;
    if (!c.numeric && (c.id == "label" || c.id == "function")) c.code = true;  // a name of the program's
  }
  model_->reset(std::move(rows));
  stack_->setCurrentWidget(view_);
  apply_columns(was.has_value());
  holding_ = false;
  if (!was) return;
  if (pass_ != nullptr) {
    after_pass_ = std::move(was);
  } else {
    put_back(*was, true);
  }
}

int TablePanel::find_row(program::Address a, bool containing) const {
  const TableRows& rows = model_->rows();
  if (!rows.address) return -1;
  int best = -1;
  std::optional<program::Address> best_at;
  for (int v = 0; v < model_->rowCount({}); ++v) {
    const auto at = rows.address(model_->row_of(v));
    if (!at || at->space != a.space) continue;
    if (*at == a) return v;
    if (containing && at->offset < a.offset && (!best_at || best_at->offset < at->offset)) {
      best = v;
      best_at = at;
    }
  }
  return best;
}

void TablePanel::set_cursor(std::optional<program::Address> a, bool containing) {
  cursor_.reset();
  if (a) cursor_ = std::pair(*a, containing);
  const int v = a ? find_row(*a, containing) : -1;
  model_->set_cursor_row(v >= 0 ? model_->row_of(v) : -1);
}

int TablePanel::cursor_row() const { return model_->cursor_row(); }

QString TablePanel::footer_text() const {
  const TableRows& rows = model_->rows();
  const int shown = model_->rowCount({});
  const QString many = !rows.noun.isEmpty() ? rows.noun : !noun_.isEmpty() ? noun_ : tr("rows");
  const QString one = !rows.noun.isEmpty() ? rows.noun_one : !noun_.isEmpty() ? noun_one_ : tr("row");
  QStringList parts{count_words(shown, rows.count, many, one)};
  if (shown == rows.count && rows.summary) parts += rows.summary();
  return parts.join(QStringLiteral(" \u00b7 "));
}

void TablePanel::set_selection_action(QAction* action, const QString& words) {
  selection_action_ = action;
  selection_button_->setText(words);
  selection_button_->setIcon(action->icon());
  selection_button_->setToolTip(action->toolTip());
  connect(action, &QAction::changed, this, &TablePanel::update_selection);
  update_selection();
}

void TablePanel::update_selection() {
  footer_->set_note(selection_text());
  selection_button_->setVisible(selection_action_ != nullptr && selection_action_->isVisible() && view_->selectionModel()->selectedRows().size() > 1);
  Q_EMIT chosen_changed();
}

QString TablePanel::selection_text() const {
  const auto n = view_->selectionModel()->selectedRows().size();
  return n == 0 ? QString() : tr("%1 selected").arg(QLocale().toString(n));
}

void TablePanel::clear(const QString& text) {
  drop_pass();
  model_->reset({});
  if (text.isEmpty()) {
    empty_->set_empty(picture_, none_.title, none_.text, none_.actions);
  } else {
    empty_->set_empty(picture_, text);
  }
  no_rows_->hide();
  stack_->setCurrentWidget(empty_);
  footer_->clear();  // no rows, no footer
  update_bare();
}

void TablePanel::set_empty(Empty none, Empty no_rows, EmptyPicture picture) {
  none_ = std::move(none);
  rows_none_ = std::move(no_rows);
  picture_ = picture;
  if (stack_->currentWidget() == empty_ && !empty_->working()) clear();
  update_empty();
}

void TablePanel::show_working(const QString& title, const QString& text) {
  drop_pass();
  model_->reset({});
  empty_->set_working(title, text);
  no_rows_->hide();
  stack_->setCurrentWidget(empty_);
  footer_->clear();
  update_bare();
}

void TablePanel::show_loading(const QString& status) {
  drop_pass();
  model_->reset({});
  no_rows_->hide();
  stack_->setCurrentWidget(loading_);
  footer_->clear();
  footer_->set_text(status);
  update_bare();
}

bool TablePanel::loading() const { return stack_->currentWidget() == loading_; }

void TablePanel::update_bare() {
  if (!bare_when_empty_) return;
  // Nothing to filter, sort or count: the room is for what can be done about it.
  const bool rows = stack_->currentWidget() == view_ && model_->rows().count > 0;
  filter_->setVisible(rows);
  view_->setHeaderHidden(!rows);
  footer_->setVisible(rows || !footer_->text().isEmpty());
}

void TablePanel::update_empty() {
  // Rows to show, or a table not shown: nothing over the rows.
  const int all = model_->rows().count;
  if (all == 0 && bare_when_empty_) footer_->clear();
  update_bare();
  if (stack_->currentWidget() != view_ || model_->rowCount({}) > 0 || model_->rows().columns.empty()) {
    no_rows_->hide();
    return;
  }
  if (all == 0) {
    no_rows_->set_empty(picture_, rows_none_.title.isEmpty() ? tr("Nothing here") : rows_none_.title, rows_none_.text, rows_none_.actions);
  } else if (!filter_->text().isEmpty()) {
    const QString noun = all == 1 ? noun_one_ : noun_;
    no_rows_->set_empty(EmptyPicture::Search, tr("Nothing matches \"%1\"").arg(filter_->text()),
                        noun.isEmpty() ? tr("The filter hides all %n row(s).", nullptr, all) : tr("The filter hides all %1 %2.").arg(QLocale().toString(all), noun),
                        {clear_filter_}, false);
  } else {
    no_rows_->set_empty(EmptyPicture::Search, tr("None in the scope"), tr("The scope hides every row."));
  }
  no_rows_->setGeometry(view_->viewport()->rect());
  no_rows_->show();
  no_rows_->raise();
}

int TablePanel::shown_rows() const { return model_->rowCount({}); }

int TablePanel::row_at(int shown) const { return shown >= 0 && shown < model_->rowCount({}) ? model_->row_of(shown) : -1; }

std::vector<program::Address> TablePanel::selected_addresses() const {
  std::vector<program::Address> out;
  const TableRows& rows = model_->rows();
  if (!rows.address) return out;
  for (const QModelIndex& i : view_->selectionModel()->selectedRows()) {
    if (auto a = rows.address(model_->row_of(i.row()))) out.push_back(*a);
  }
  return out;
}

std::vector<int> TablePanel::selected_rows() const {
  std::vector<int> out;
  for (const QModelIndex& i : view_->selectionModel()->selectedRows()) out.push_back(model_->row_of(i.row()));
  if (out.empty() && view_->currentIndex().isValid()) out.push_back(model_->row_of(view_->currentIndex().row()));
  std::ranges::sort(out);
  return out;
}

void TablePanel::select_row(int row) {
  for (int v = 0; v < model_->rowCount({}); ++v) {
    if (model_->row_of(v) != row) continue;
    view_->setCurrentIndex(model_->index(v, 0));
    view_->selectionModel()->select(model_->index(v, 0), QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    return;
  }
}

QString TablePanel::identity_of(int row) const {
  const TableRows& rows = model_->rows();
  return rows.identity && row >= 0 && row < rows.count ? rows.identity(row) : QString();
}

bool TablePanel::select_address(program::Address a, bool containing) {
  const int best = find_row(a, containing);
  if (best < 0) return false;
  const QModelIndex i = model_->index(best, 0);
  if (view_->currentIndex().row() == best && view_->selectionModel()->isRowSelected(best, {})) return true;
  view_->setCurrentIndex(i);
  view_->selectionModel()->select(i, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
  view_->scrollTo(i);
  return true;
}

QString TablePanel::selected_text() const {
  QString out;
  QModelIndexList rows = view_->selectionModel()->selectedRows();
  std::ranges::sort(rows, {}, &QModelIndex::row);
  for (const QModelIndex& i : rows) {
    QStringList cells;
    for (int c = 0; c < model_->columnCount({}); ++c) cells << model_->index(i.row(), c).data().toString();
    out += cells.join(QLatin1Char('\t')) + QLatin1Char('\n');
  }
  return out;
}

void TablePanel::set_filter(const QString& text) {
  filter_->setText(text);
  debounce_->stop();
  refilter();
}

void TablePanel::cells_changed(const std::string& column) {
  const std::string by = model_->sorted_by();
  const bool moves = !filter_->text().isEmpty() || (!by.empty() && (column.empty() ? by.starts_with("ext:") : by == column));
  if (moves) {
    if (!resort_->isActive()) resort_->start();
  }
  model_->column_changed(column);
}

namespace {

/// An extension's column's id in scripting.columns.hidden: its own, without "ext:"; an overlay's
/// in overlays.columns.hidden its layer's, without "layer:".
[[nodiscard]] std::string extension_id(const TableColumn& c) { return c.id.substr(c.layer ? 6 : 4); }
[[nodiscard]] const settings::Key<settings::StringList>& hidden_key(const TableColumn& c) { return c.layer ? keys::overlays_columns_hidden : keys::columns_hidden; }

}  // namespace

void TablePanel::apply_columns(bool same) {
  fitting_ = true;  // what moves and sizes now isn't the user's doing
  settings::StringList ids = store_.get(settings::Key<settings::StringList>{panel_columns_key(id_)});
  if (model_->rows().all_columns) {
    ids.clear();
    for (const TableColumn& c : model_->rows().columns) {
      if (!hidden_here_.contains(c.id)) ids.push_back(c.id);
    }
  }
  // Extensions' and overlays' columns after the panel's own, but those hidden.
  for (const TableColumn& c : model_->rows().columns) {
    if (!c.extension && !c.layer) continue;
    const settings::StringList hidden = store_.get(hidden_key(c));
    const bool is_hidden = std::ranges::find(hidden, extension_id(c)) != hidden.end();
    if (is_hidden) {
      std::erase(ids, c.id);
    } else if (std::ranges::find(ids, c.id) == ids.end()) {
      ids.push_back(c.id);
    }
  }
  model_->show_columns(ids);
  QHeaderView* h = view_->header();
  // The model has them in the order they're shown in: the header's own moves are done with.
  for (int i = 0; i < h->count(); ++i) {
    if (h->visualIndex(i) != i) h->moveSection(h->visualIndex(i), i);
  }
  // Sorted by the same column, wherever it is now.
  int sorts = -1;
  for (int i = 0; sorted_ && i < h->count(); ++i) {
    if (model_->rows().columns[static_cast<std::size_t>(model_->shown()[static_cast<std::size_t>(i)])].id == sorted_->first) sorts = i;
  }
  const Qt::SortOrder order = sorted_ ? sorted_->second : Qt::AscendingOrder;
  {
    const QSignalBlocker quiet(h);
    h->setSortIndicator(sorts, order);
  }
  model_->set_sort(sorts, order);
  if (same && ids == measured_ && fits_.size() == static_cast<std::size_t>(h->count())) {
    // The same table after an edit: as wide as it was.
    for (int i = 0; i < h->count(); ++i) {
      if (i != stretch_column_) h->setSectionResizeMode(i, QHeaderView::Interactive);
    }
    fitting_ = false;
    fit_columns();
    return refilter();
  }
  measured_ = ids;
  // One column takes the room left over (with none named, the last). The others start as wide
  // as their header and their first rows' cells need, a long text cut short;
  // where that leaves the stretching column less than its names need, they give way, down to
  // the least their cells show in (fit_columns). Any can be dragged.
  const int sampled = std::min(model_->rowCount({}), 500);
  // The named stretching column, or the first (the name) when that one isn't shown.
  std::string stretching = model_->rows().stretch;  // "a|b": the first of them that's shown
  const auto shown_id = [this](int i) -> const std::string& { return model_->rows().columns[static_cast<std::size_t>(model_->shown()[static_cast<std::size_t>(i)])].id; };
  bool found = false;
  for (const QString& id : QString::fromStdString(stretching).split(QLatin1Char('|'), Qt::SkipEmptyParts)) {
    for (int i = 0; i < h->count() && !found; ++i) found = shown_id(i) == id.toStdString();
    if (found) stretching = id.toStdString();
    if (found) break;
  }
  if (!found && h->count() > 0) stretching = shown_id(stretching.empty() ? h->count() - 1 : 0);
  // Measured as drawn: the style sheet's padding and fonts, though the view isn't shown yet.
  view_->ensurePolished();
  QStyleOptionViewItem option;
  option.initFrom(view_->viewport());
  option.font = view_->font();
  // What most of the first rows' cells need: a long one is cut short.
  const auto most_of = [](std::vector<int> cells) {
    if (cells.empty()) return 0;
    const auto at = cells.begin() + static_cast<std::ptrdiff_t>((cells.size() - 1) * 9 / 10);
    std::ranges::nth_element(cells, at);
    return *at;
  };
  // What all but one in twenty need: short of room, a rare long one doesn't set the column for the rest.
  const auto nearly_all = [](std::vector<int> cells) {
    if (cells.empty()) return 0;
    const auto at = cells.end() - 1 - static_cast<std::ptrdiff_t>(cells.size() / 20);
    std::ranges::nth_element(cells, at);
    return *at;
  };
  fits_.assign(static_cast<std::size_t>(h->count()), {});
  stretch_column_ = -1;
  fitting_ = true;
  for (int i = 0; i < h->count(); ++i) {
    const TableColumn& c = model_->rows().columns[static_cast<std::size_t>(model_->shown()[static_cast<std::size_t>(i)])];
    const bool stretch = c.id == stretching;
    h->setSectionResizeMode(i, stretch ? QHeaderView::Stretch : QHeaderView::Interactive);
    std::vector<int> cells;
    std::vector<int> leasts;
    cells.reserve(static_cast<std::size_t>(sampled));
    leasts.reserve(static_cast<std::size_t>(sampled));
    // Text may be cut short past so many characters; a number, an address, a date or a chip never is.
    constexpr int kLongText = 40, kShortest = 14, kStretchLeast = 16;
    const bool whole = c.whole || c.numeric || c.look == CellLook::Address || c.look == CellLook::Bar || c.look == CellLook::Count || c.look == CellLook::Chip;
    bool empty = true;
    const int em = QFontMetrics(c.code ? model_->code_font() : option.font).averageCharWidth();
    for (int r = 0; r < sampled; ++r) {
      const QModelIndex at = model_->index(r, i);
      const int wide = delegate_->whole_width(option, at);
      const QString text = at.data().toString();
      empty = empty && text.isEmpty();
      const bool cut = !whole && text.size() > kLongText;
      cells.push_back(cut ? std::min(wide, kLongText * em + 2 * space(Space::M)) : wide);
      leasts.push_back(whole ? delegate_->least_width(option, at) : std::min(wide, kShortest * em));
    }
    const bool any_number = whole && c.look != CellLook::Address;  // a number is never cut
    const int widest = cells.empty() ? 0 : std::ranges::max(cells);
    Fit& fit = fits_[static_cast<std::size_t>(i)];
    if (stretch) {
      stretch_column_ = i;
      fit.least = kStretchLeast * em;
      fit.want = std::clamp(widest, fit.least, kLongText * em);
      continue;
    }
    const QString title = model_->headerData(i, Qt::Horizontal, Qt::DisplayRole).toString();
    const int header = h->fontMetrics().horizontalAdvance(title) + 2 * space(Space::M);
    fit.want = std::max({header, widest, space(Space::XXL)});
    // Nor is the header cut, as the header draws it (its padding the style's).
    QStyleOptionHeader label;
    label.initFrom(h);
    label.orientation = Qt::Horizontal;
    label.section = i;
    label.text = title;
    const int titled = h->style()->sizeFromContents(QStyle::CT_HeaderSection, &label, QSize(), h).width();
    if (empty) {
      fit.least = fit.want = titled;  // with nothing in it, no more than its title
      continue;
    }
    const int least = std::max(titled, leasts.empty() ? 0 : any_number ? std::ranges::max(leasts) : whole ? nearly_all(std::move(leasts)) : most_of(std::move(leasts)));
    fit.least = std::max(least, space(Space::XXL));
    fit.want = std::max(fit.want, fit.least);
  }
  fitting_ = false;
  fit_columns();
  refilter();
}

void TablePanel::fit_columns() {
  QHeaderView* h = view_->header();
  if (fits_.size() != static_cast<std::size_t>(h->count())) return;
  const auto column_at = [this](int i) -> const TableColumn& { return model_->rows().columns[static_cast<std::size_t>(model_->shown()[static_cast<std::size_t>(i)])]; };
  const auto dragged = [this, &column_at](int i) { return std::ranges::find(dragged_, column_at(i).id, &std::pair<std::string, int>::first); };
  int least = 0;
  int fixed = 0;
  for (int i = 0; i < h->count(); ++i) {
    if (i == stretch_column_) continue;
    if (auto d = dragged(i); d != dragged_.end()) {
      fixed += d->second;
      continue;
    }
    least += fits_[static_cast<std::size_t>(i)].least;
  }
  fitting_ = true;
  // Too narrow for the least of each and a name's: the last columns go, until the name has that.
  // They come back with the room.
  std::vector<bool> gone(fits_.size(), false);
  if (stretch_column_ >= 0) {
    const int room = view_->viewport()->width() - fixed - fits_[static_cast<std::size_t>(stretch_column_)].least;
    for (int i = h->count() - 1; i >= 0 && least > room; --i) {
      if (i == stretch_column_ || dragged(i) != dragged_.end()) continue;
      gone[static_cast<std::size_t>(i)] = true;
      least -= fits_[static_cast<std::size_t>(i)].least;
    }
  }
  for (int i = 0; i < h->count(); ++i) {
    if (h->isSectionHidden(i) != gone[static_cast<std::size_t>(i)]) h->setSectionHidden(i, gone[static_cast<std::size_t>(i)]);
  }
  // How far from the least toward the want: all the way with room to spare (or with no
  // stretching column to make room for). The addresses come first, since at their least a rare
  // long one is cut; then the others, alike.
  const auto turn = [&column_at](int i) { return column_at(i).look == CellLook::Address ? std::size_t{0} : std::size_t{1}; };
  std::array<double, 2> share = {1.0, 1.0};
  if (stretch_column_ >= 0) {
    std::array<int, 2> more = {0, 0};
    for (int i = 0; i < h->count(); ++i) {
      if (i == stretch_column_ || gone[static_cast<std::size_t>(i)] || dragged(i) != dragged_.end()) continue;
      more[turn(i)] += fits_[static_cast<std::size_t>(i)].want - fits_[static_cast<std::size_t>(i)].least;
    }
    int spare = std::max(0, view_->viewport()->width() - fixed - fits_[static_cast<std::size_t>(stretch_column_)].want - least);
    for (std::size_t k = 0; k < more.size(); ++k) {
      if (more[k] > spare) share[k] = static_cast<double>(spare) / more[k];
      spare = std::max(0, spare - more[k]);
    }
  }
  for (int i = 0; i < h->count(); ++i) {
    if (i == stretch_column_ || gone[static_cast<std::size_t>(i)]) continue;
    if (auto d = dragged(i); d != dragged_.end()) {
      view_->setColumnWidth(i, d->second);
      continue;
    }
    const Fit& f = fits_[static_cast<std::size_t>(i)];
    view_->setColumnWidth(i, f.least + static_cast<int>((f.want - f.least) * share[turn(i)]));  // down: the name keeps its room
  }
  // The stretching column has the rest, but never less than a name needs: the table scrolls
  // sideways then.
  if (stretch_column_ >= 0) {
    int taken = 0;
    for (int i = 0; i < h->count(); ++i) {
      if (i != stretch_column_) taken += h->sectionSize(i);
    }
    // Only columns the user made wider can leave it less.
    const int least_of_it = std::min(fits_[static_cast<std::size_t>(stretch_column_)].least, view_->viewport()->width());
    const bool narrow = view_->viewport()->width() - taken < least_of_it;
    h->setSectionResizeMode(stretch_column_, narrow ? QHeaderView::Fixed : QHeaderView::Stretch);
    if (narrow) h->resizeSection(stretch_column_, least_of_it);
  }
  fitting_ = false;
}

bool TablePanel::eventFilter(QObject* watched, QEvent* event) {
  if (watched == view_->viewport() && event->type() == QEvent::Resize) {
    fit_columns();
    no_rows_->setGeometry(view_->viewport()->rect());
  }
  // Copy: the rows chosen; with Shift, the cell.
  if (watched == view_ && (event->type() == QEvent::ShortcutOverride || event->type() == QEvent::KeyPress)) {
    auto* key = static_cast<QKeyEvent*>(event);
    const bool cell = key->key() == Qt::Key_C && key->modifiers() == (Qt::ControlModifier | Qt::ShiftModifier);
    if (cell || key->matches(QKeySequence::Copy)) {
      if (event->type() == QEvent::KeyPress) {
        const QString text = cell ? view_->currentIndex().data().toString() : selected_text();
        if (!text.isEmpty()) QGuiApplication::clipboard()->setText(text);
      }
      event->accept();
      return true;
    }
  }
  return QWidget::eventFilter(watched, event);
}

void TablePanel::set_own_scope(std::optional<program::AddressSet> scope) {
  scope_ = std::move(scope);
  scope_chip_->hide();
  refilter();
}

void TablePanel::set_scope(std::optional<program::AddressSet> scope, const QString& label) {
  scope_ = std::move(scope);
  scope_chip_->setVisible(scope_.has_value());
  scope_chip_->setText(label);
  scope_chip_->setToolTip(tr("Only rows in %1; click to show them all").arg(label));
  refilter();
}

QJsonObject TablePanel::arrangement() const {
  QJsonObject out;
  if (sorted_) {
    out.insert(QStringLiteral("sort"), QString::fromStdString(sorted_->first));
    if (sorted_->second == Qt::DescendingOrder) out.insert(QStringLiteral("descending"), true);
  }
  QJsonObject widths;
  for (const auto& [id, width] : dragged_) widths.insert(QString::fromStdString(id), width);
  if (!widths.isEmpty()) out.insert(QStringLiteral("widths"), widths);
  return out;
}

void TablePanel::arrange(const QJsonObject& from) {
  sorted_.reset();
  dragged_.clear();
  if (const QString by = from.value(QLatin1String("sort")).toString(); !by.isEmpty()) {
    sorted_ = {by.toStdString(), from.value(QLatin1String("descending")).toBool() ? Qt::DescendingOrder : Qt::AscendingOrder};
  }
  const QJsonObject widths = from.value(QLatin1String("widths")).toObject();
  for (auto it = widths.begin(); it != widths.end(); ++it) {
    if (const int width = it.value().toInt(); width > 0) dragged_.emplace_back(it.key().toStdString(), width);
  }
  if (!model_->rows().columns.empty()) apply_columns();
}

void TablePanel::refilter() {
  start_pass(model_->begin_filter(TextFilter(filter_->text(), store_.get(keys::panel_filter_mode), store_.get(keys::panel_filter_case)), scope_));
}

void TablePanel::start_pass(std::shared_ptr<TablePass> pass) {
  pass_ = std::move(pass);
  const bool every_row = pass_->filter && pass_->filter->empty() && !pass_->scope && pass_->sort_column < 0;  // nothing to work out
  if (model_->rows().count <= kManyRows || every_row) {
    model_->run(*pass_);
    return end_pass();
  }
  // So many rows take a moment: it says so in place of their count, and the window goes on.
  footer_->set_text(pass_->filter && !pass_->filter->empty() ? tr("Filtering…") : tr("Sorting…"));
  footer_->set_working(true);
  pass_timer_->start(0);
}

void TablePanel::step_pass() {
  if (pass_ == nullptr) return pass_timer_->stop();
  constexpr int kStep = 8;  // ms: less than a frame
  constexpr int kAsk = 4;   // ms between looks at the other thread
  if (!pass_->by_keys) {
    if (!model_->read(*pass_, QDeadlineTimer(kStep))) return;
    if (pass_->by_keys) {
      // Its own copies of what it compares: it goes on whatever happens here, and is let go of.
      QThreadPool::globalInstance()->start([pass = pass_] {
        pass->keyed.run();
        pass->sorted.store(true, std::memory_order_release);
      });
      return pass_timer_->start(kAsk);
    }
  } else if (!pass_->sorted.load(std::memory_order_acquire)) {
    return;
  }
  model_->finish(*pass_);
  end_pass();
}

void TablePanel::end_pass() {
  pass_.reset();
  pass_timer_->stop();
  footer_->set_working(false);
  if (after_pass_) put_back(*std::exchange(after_pass_, std::nullopt), true);
  if (still_ != nullptr) {
    still_->hide();
    still_->deleteLater();
    still_ = nullptr;
  }
  update_count();
  if (std::exchange(resort_after_, false)) resort_->start();
}

void TablePanel::drop_pass(bool keep_picture) {
  pass_.reset();
  pass_timer_->stop();
  footer_->set_working(false);
  after_pass_.reset();
  if (still_ == nullptr || keep_picture) return;
  still_->hide();
  still_->deleteLater();
  still_ = nullptr;
}

void TablePanel::update_count() {
  footer_->set_text(footer_text());
  footer_->setToolTip(model_->rows().summary_tip);
  update_selection();
  update_empty();
  // The cursor's row again: the rows shown changed.
  if (cursor_) {
    const int v = find_row(cursor_->first, cursor_->second);
    model_->set_cursor_row(v >= 0 ? model_->row_of(v) : -1);
  }
}

void TablePanel::show_header_menu(const QPoint& at) {
  ItemMenu menu(this);
  const settings::StringList shown = store_.get(settings::Key<settings::StringList>{panel_columns_key(id_)});
  for (const TableColumn& c : model_->rows().columns) {
    QAction* a = menu.addAction(c.title);
    a->setCheckable(true);
    if (model_->rows().all_columns) {
      // Rows of another's kind: what's hidden is this table's own, for as long as it's there.
      a->setChecked(!hidden_here_.contains(c.id));
      a->setEnabled(!a->isChecked() || model_->shown().size() > 1);
      connect(a, &QAction::toggled, this, [this, id = c.id](bool on) {
        on ? (void)hidden_here_.erase(id) : (void)hidden_here_.insert(id);
        apply_columns();
      });
      continue;
    }
    if (c.extension || c.layer) {
      // An extension's or an overlay's: shown unless it is hidden, wherever it is.
      const settings::Key<settings::StringList>& key = hidden_key(c);
      const settings::StringList hidden = store_.get(key);
      a->setChecked(std::ranges::find(hidden, extension_id(c)) == hidden.end());
      connect(a, &QAction::toggled, this, [this, id = extension_id(c), &key](bool on) {
        settings::StringList now = store_.get(key);
        std::erase(now, id);
        if (!on) now.push_back(id);
        if (store_.set(key.name, now, settings::Scope::User)) {
          (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
        }
      });
      continue;
    }
    a->setChecked(std::ranges::find(shown, c.id) != shown.end());
    connect(a, &QAction::toggled, this, [this, id = c.id](bool on) {
      settings::StringList ids = store_.get(settings::Key<settings::StringList>{panel_columns_key(id_)});
      std::erase(ids, id);
      if (on) ids.push_back(id);
      if (ids.empty()) return;
      if (store_.set(panel_columns_key(id_), ids, settings::Scope::User)) {
        (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
      }
    });
  }
  menu.addSeparator();
  menu.addAction(tr("Reset Columns"), this, [this] {
    hidden_here_.clear();
    if (model_->rows().all_columns) return apply_columns();
    if (store_.reset(panel_columns_key(id_), settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  });
  menu.exec(view_->header()->mapToGlobal(at));
}

}  // namespace geryon::ui
