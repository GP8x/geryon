#include "charset_picker.hh"

#include <QHeaderView>
#include <QLineEdit>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>

#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/symbols.hh"
#include "geryon/search/charsets.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/theme_manager.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

/// A reading with its control characters shown (␀, ␉, ␊ …), as one line.
QString shown(const std::string& utf8) {
  QString out;
  for (const char32_t c : search::charsets::code_points(utf8)) {
    const char32_t v = c < 0x20 ? 0x2400 + c : c == 0x7f ? 0x2421 : c;
    out += QString::fromUcs4(&v, 1);
  }
  return out;
}

QString percent(double share) { return QStringLiteral("%1%").arg(static_cast<int>(share * 100.0 + 0.5)); }

/// Why a reading scores as it does, share by share.
QString score_tip(const search::CharsetReading& c) {
  return QObject::tr("Readable: %1 (no bytes that don't decode, controls or undefined characters)\n"
                     "Plain: %2 (few box-drawing, maths or other symbols)\n"
                     "One script: %3 (its letters' main script)\n"
                     "Words: %4 (no swapped case, symbols or stray marks inside words)\n"
                     "Own bytes: %5 (not ASCII read as UTF-16, nor UTF-8 read a byte at a time)\n"
                     "Common letters: %6 (letters its language uses most)")
      .arg(percent(c.readable), percent(c.plain), percent(c.script), percent(c.words), percent(c.own_bytes), percent(c.common));
}

/// The button's words with `n` charsets ticked.
QString use_words(std::size_t n) { return QObject::tr("Use %n charset(s)", nullptr, static_cast<int>(n)); }

}  // namespace

std::vector<std::uint8_t> charset_preview_bytes(const listing::ListingModel& model, program::Address at, std::optional<int> length, std::int64_t fallback) {
  int n = static_cast<int>(std::clamp<std::int64_t>(fallback, 1, 4096));
  if (length && *length > 0) {
    n = std::min(*length, 4096);
  } else if (const auto unit = model.defined_unit(at); unit && unit->first == at && !unit->instruction) {
    n = static_cast<int>(std::min<std::uint64_t>(unit->last.offset - unit->first.offset + 1, 4096));
  }
  return model.bytes(at, n);
}

std::optional<std::string> pick_charset(QWidget* parent, std::span<const std::uint8_t> bytes, bool big_endian, const QString& title,
                                        const std::string& now) {
  const std::vector<search::CharsetReading> readings = search::rank_charsets(bytes, program::charset_names(), big_endian);
  Pick k;
  k.title = title;
  k.placeholder = QObject::tr("Filter charsets…");
  k.what = QObject::tr("charset(s)");
  for (std::size_t i = 0; i < readings.size(); ++i) {
    const search::CharsetReading& c = readings[i];
    const QString score = percent(c.score);
    k.rows.push_back({qs(c.charset), shown(c.text), c.charset == now ? QObject::tr("in use · %1").arg(score) : score});
    if (c.charset == now) k.current = static_cast<int>(i);
  }
  const std::optional<int> got = pick(parent, k);
  if (!got) return std::nullopt;
  return readings[static_cast<std::size_t>(*got)].charset;
}

std::optional<std::vector<std::string>> pick_charsets(QWidget* parent, std::span<const std::uint8_t> bytes, bool big_endian, program::Address at,
                                                      const std::vector<std::string>& charsets, const std::vector<std::string>& now) {
  const std::vector<search::CharsetReading> readings = search::rank_charsets(bytes, charsets, big_endian);
  // A list to tick, a row a charset: its name, its reading quiet after it, its score at the
  // right (why, share by share, in its tooltip). The filter matches the scripts too, kept in a
  // column that isn't shown.
  auto* box = new QWidget;
  box->setObjectName(QStringLiteral("CharsetChoice"));
  auto* layout = new QVBoxLayout(box);
  layout->setContentsMargins(0, 0, 0, 0);
  auto* list = new QTreeWidget(box);
  list->setObjectName(QStringLiteral("FormList"));
  list->setColumnCount(4);
  list->setHeaderHidden(true);
  list->setRootIsDecorated(false);
  list->setUniformRowHeights(true);
  list->setSelectionMode(QAbstractItemView::SingleSelection);
  list->setColumnHidden(3, true);
  QLineEdit* filter = form_filter(box, QObject::tr("Filter charsets…"), list);
  layout->addWidget(filter);
  const ThemeManager* tm = ThemeManager::instance();
  const QColor quiet = tm != nullptr ? tm->color("ui.secondary_text") : list->palette().color(QPalette::PlaceholderText);
  std::vector<char> ticked(readings.size());
  for (std::size_t i = 0; i < readings.size(); ++i) {
    const search::CharsetReading& c = readings[i];
    QStringList scripts;
    for (const std::string& s : c.scripts) scripts << qs(s).toLower();
    auto* item = new QTreeWidgetItem(list, {qs(c.charset), shown(c.text), percent(c.score), scripts.join(QStringLiteral(", "))});
    item->setData(0, Qt::UserRole, static_cast<qulonglong>(i));
    item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
    ticked[i] = std::ranges::find(now, c.charset) != now.end() ? 1 : 0;
    item->setCheckState(0, ticked[i] != 0 ? Qt::Checked : Qt::Unchecked);
    if (ticked[i] != 0) item->setToolTip(0, QObject::tr("Searched in now"));
    item->setForeground(1, quiet);
    item->setToolTip(1, shown(c.text));
    item->setForeground(2, quiet);
    item->setTextAlignment(2, Qt::AlignRight | Qt::AlignVCenter);
    item->setToolTip(2, score_tip(c));
  }
  list->header()->setStretchLastSection(false);
  list->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
  list->header()->setSectionResizeMode(1, QHeaderView::Stretch);
  list->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
  if (list->topLevelItemCount() > 0) list->setCurrentItem(list->topLevelItem(0));
  list->setMinimumHeight(300);
  layout->addWidget(list, 1);
  QObject::connect(list, &QTreeWidget::itemChanged, list, [&ticked](QTreeWidgetItem* item, int column) {
    if (column != 0) return;
    const auto i = static_cast<std::size_t>(item->data(0, Qt::UserRole).toULongLong());
    if (i < ticked.size()) ticked[i] = item->checkState(0) == Qt::Checked ? 1 : 0;
  });
  const auto count = [&ticked] { return static_cast<std::size_t>(std::ranges::count(ticked, char{1})); };
  const QString where = qs(program::ghidra_address_string(at));
  Ask a;
  a.title = QObject::tr("Search for strings in which charsets?");
  a.body = bytes.size() == 1 ? QObject::tr("The <b>1</b> byte at <b>%1</b>, read in each, the most readable first.").arg(where)
                             : QObject::tr("The <b>%1</b> bytes at <b>%2</b>, read in each, the most readable first.").arg(bytes.size()).arg(where);
  a.accept = use_words(count());
  a.width = AskWidth::Large;
  a.content = box;
  // The button counts the ticks and waits while there are none; the filter takes the typing.
  a.wire = [&count, list, filter](QPushButton* use) {
    if (use == nullptr) return;
    const auto follow = [&count, use] {
      const std::size_t n = count();
      use->setText(use_words(n));
      use->setEnabled(n > 0);
      use->window()->setProperty("enter", use->text());
    };
    QObject::connect(list, &QTreeWidget::itemChanged, use, follow);
    follow();
    filter->setFocus();
  };
  if (!ask(parent, a).accepted()) return std::nullopt;
  std::vector<std::string> out;
  for (std::size_t i = 0; i < readings.size(); ++i) {
    if (ticked[i] != 0) out.push_back(readings[i].charset);
  }
  return out;
}

QString charset_preview_what(std::size_t count, program::Address at) {
  return QObject::tr("The %n byte(s) at %1", nullptr, static_cast<int>(count)).arg(qs(program::ghidra_address_string(at)));
}

}  // namespace geryon::ui
