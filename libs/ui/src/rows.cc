#include "geryon/ui/rows.hh"

#include <QHelpEvent>
#include <QAbstractItemView>
#include <QHeaderView>
#include <QMouseEvent>
#include <QPainter>
#include <QScrollBar>
#include <QTableView>
#include <QTreeView>
#include <algorithm>
#include <cmath>
#include <utility>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

/// Every delegate made, for a change of density.
std::vector<QPointer<RowDelegate>>& delegates() {
  static std::vector<QPointer<RowDelegate>> all;
  return all;
}

/// A selected or hovered row's block is set in from the view's edges by this much.
int inset() { return space(Space::XS); }
/// Between a cell's edge and what's in it; and between a mark and its text.
int padding() { return space(Space::XS) + 2; }
/// A row's buttons: square, a little under the compact row.
int button_side() { return row_height(Density::Compact) - 2; }
/// The bar's longest.
int bar_length() { return space(Space::XXL) + space(Space::S); }
/// How far a row nested in a table (DepthRole) is indented a level.
int nest_indent() { return icon_px(IconSize::Chip) + space(Space::XS); }

const QHeaderView* header_of(const QAbstractItemView* view) {
  if (const auto* tree = qobject_cast<const QTreeView*>(view)) return tree->isHeaderHidden() && tree->model() != nullptr && tree->model()->columnCount() <= 1 ? nullptr : tree->header();
  if (const auto* table = qobject_cast<const QTableView*>(view)) return table->horizontalHeader();
  return nullptr;
}

/// Whether a cell's column is the row's first and last shown, as the header orders them: where the
/// row's block is rounded.
std::pair<bool, bool> ends_of(const QAbstractItemView* view, int column) {
  const QHeaderView* h = header_of(view);
  if (h == nullptr) return {true, true};
  int first = -1;
  int last = -1;
  for (int v = 0; v < h->count(); ++v) {
    const int logical = h->logicalIndex(v);
    if (h->isSectionHidden(logical)) continue;
    if (first < 0) first = logical;
    last = logical;
  }
  return {column == first || first < 0, column == last || last < 0};
}

QColor color_of(std::string_view token, const QColor& fallback) {
  const ThemeManager* t = ThemeManager::instance();
  return t != nullptr ? t->color(token) : fallback;
}

/// A tree's column with the branches: how deep a row is, and the room before it the branches
/// take (each ancestor's guide line, its own chevron).
struct Branches {
  bool tree = false;  ///< this cell is in the tree's column, with branches before it
  int left = 0;       ///< where the branches start
  int slots = 0;      ///< how many indentations: the ancestors' guides, then the chevron
  int indent = 0;
};

Branches branches_of(const QAbstractItemView* view, const QModelIndex& index, const QRect& cell) {
  Branches b;
  const auto* tree = qobject_cast<const QTreeView*>(view);
  if (tree == nullptr || index.column() != tree->treePosition()) return b;
  int depth = 0;
  for (QModelIndex p = index.parent(); p.isValid() && p != tree->rootIndex(); p = p.parent()) ++depth;
  b.indent = tree->indentation();
  b.slots = depth + (tree->rootIsDecorated() ? 1 : 0);
  b.tree = b.slots > 0;  // a flat list in a tree view has none
  b.left = cell.left() - b.slots * b.indent;
  return b;
}

/// Where a cell's content goes and what's in front of it: the room left for its text once the
/// mark or icon, its trail and the row's buttons are placed.
struct Layout {
  QRect content;     ///< the cell less its padding (and the block's inset at the row's ends)
  QRectF mark;       ///< the kind's mark or the icon; empty for none
  QRect trail;       ///< the faint text at the right
  QRect text;        ///< what's left for the text
  QRect go, more;    ///< the row's buttons, where shown
  int depth = -1;    ///< a nesting row's depth (DepthRole); -1 for none
  QRect chevron;     ///< its chevron's slot, after one slot a level
};

}  // namespace

namespace {
/// A list of choices in a dialog (the style sheet's names for them): roomier rows than a table's.
bool offers_choices(const QWidget* view) {
  if (view == nullptr) return false;
  const QString name = view->objectName();
  return name == QLatin1String("FormList") || name == QLatin1String("PickList") || name == QLatin1String("PickerList");
}
}  // namespace

QColor chosen_row_fill(const QWidget* view) { return look(offers_choices(view) ? "ui.accent/18@ui.floating" : "ui.highlight"); }

int design_row_height(const QFont& font) { return std::max(row_height(current_density()), QFontMetrics(font).height() + 4); }

RowDelegate::RowDelegate(QAbstractItemView* view) : QStyledItemDelegate(view), view_(view) {
  delegates().emplace_back(this);
  if (view != nullptr) view->viewport()->installEventFilter(this);
}

RowDelegate::~RowDelegate() {
  auto& all = delegates();
  std::erase_if(all, [this](const QPointer<RowDelegate>& d) { return d.isNull() || d.data() == this; });
}

void RowDelegate::density_changed() {
  for (const QPointer<RowDelegate>& d : delegates()) {
    if (d.isNull() || d->view_.isNull()) continue;
    if (auto* table = qobject_cast<QTableView*>(d->view_.data())) table->verticalHeader()->setDefaultSectionSize(design_row_height(table->font()));
    d->view_->doItemsLayout();
    d->view_->viewport()->update();
  }
}

namespace {

Layout layout_of(const QStyleOptionViewItem& opt, const QModelIndex& index, const QAbstractItemView* view, bool buttons) {
  Layout l;
  const auto [first, last] = ends_of(view, index.column());
  // In a tree's column the branches come before the cell, the block's inset before them.
  const bool lead = first && !branches_of(view, index, opt.rect).tree;
  QRect r = opt.rect;
  r.setLeft(r.left() + padding() + (lead ? inset() : 0));
  r.setRight(r.right() - padding() - (last ? inset() : 0));
  l.content = r;
  // A row nested in a table: a slot a level, then the chevron's.
  if (const QVariant depth = index.data(DepthRole); depth.isValid()) {
    const int indent = nest_indent();
    l.depth = std::max(0, depth.toInt());
    l.chevron = QRect(r.left() + l.depth * indent, opt.rect.top(), indent, opt.rect.height());
    r.setLeft(l.chevron.right() + 1);
  }
  // The row's buttons at its right end, over the last cell, while the mouse is on the row.
  if (buttons && last && (opt.state & QStyle::State_MouseOver)) {
    const int side = button_side();
    const int y = opt.rect.center().y() - side / 2 + 1;
    l.more = QRect(opt.rect.right() - inset() - side, y, side, side);
    l.go = QRect(l.more.left() - side, y, side, side);  // over what's there: nothing in the row makes room
  }
  // The kind's mark (or the icon) in front.
  const bool kind = index.data(KindRole).isValid();
  if (kind || !opt.icon.isNull()) {
    const int side = std::min(icon_px(IconSize::Row), opt.rect.height() - 4);
    l.mark = QRectF(r.left(), opt.rect.top() + (opt.rect.height() - side) / 2.0, side, side);
    r.setLeft(r.left() + side + padding());
  }
  // The trail at the right, where it leaves the words half the cell at least, or all they need.
  if (const QString trail = index.data(TrailRole).toString(); !trail.isEmpty()) {
    const QFontMetrics fm(opt.font);
    const int width = fm.horizontalAdvance(trail), left = r.width() - width - padding();
    if (left >= std::min(r.width() / 2, fm.horizontalAdvance(index.data(Qt::DisplayRole).toString()))) {
      l.trail = QRect(r.right() - width, r.top(), width, r.height());
      r.setRight(l.trail.left() - padding());
    }
  }
  l.text = r;
  return l;
}

}  // namespace

QRect RowDelegate::text_rect(const QStyleOptionViewItem& option, const QModelIndex& index) const {
  QStyleOptionViewItem opt = option;
  initStyleOption(&opt, index);
  const Layout l = layout_of(opt, index, view_, buttons_);
  const QFontMetrics fm(opt.font);
  const QString shown = fm.elidedText(opt.text, opt.textElideMode == Qt::ElideMiddle ? Qt::ElideMiddle : Qt::ElideRight, l.text.width());
  const int width = std::min(fm.horizontalAdvance(shown), l.text.width());
  const int left = (opt.displayAlignment & Qt::AlignRight) ? l.text.right() - width + 1 : l.text.left();
  return {left, l.text.center().y() - fm.height() / 2, width, fm.height()};
}

QStyleOptionViewItem RowDelegate::option_for(const QModelIndex& index) const {
  QStyleOptionViewItem opt;
  if (view_.isNull()) return opt;
  opt.initFrom(view_->viewport());
  opt.widget = view_;
  opt.font = view_->font();
  opt.rect = view_->visualRect(index);
  opt.state |= QStyle::State_Enabled;
  return opt;
}

QRect RowDelegate::link_rect(const QModelIndex& index) const { return text_rect(option_for(index), index); }

QRect RowDelegate::chevron_rect(const QModelIndex& index) const {
  QStyleOptionViewItem opt = option_for(index);
  initStyleOption(&opt, index);
  return layout_of(opt, index, view_, buttons_).chevron;
}

std::pair<QRect, QRect> RowDelegate::button_rects(const QModelIndex& index) const {
  QStyleOptionViewItem opt = option_for(index);
  opt.state |= QStyle::State_MouseOver;
  initStyleOption(&opt, index);
  const Layout l = layout_of(opt, index, view_, true);
  return {l.go, l.more};
}

void RowDelegate::paint(QPainter* p, const QStyleOptionViewItem& given, const QModelIndex& index) const {
  QStyleOptionViewItem opt = given;
  initStyleOption(&opt, index);
  const bool selected = (opt.state & QStyle::State_Selected) != 0;
  bool hovered = (opt.state & QStyle::State_MouseOver) != 0;
  // A table tells of the one cell under the mouse; the row is what's pointed at.
  if (const auto* table = qobject_cast<const QTableView*>(view_.data()); table != nullptr && mouse_y_ >= 0) hovered = table->rowAt(mouse_y_) == index.row();
  const bool enabled = (opt.state & QStyle::State_Enabled) != 0 && (index.flags() & Qt::ItemIsEnabled) != 0;
  const auto [first, last] = ends_of(view_, index.column());
  const QColor panel = color_of("ui.panel", opt.palette.color(QPalette::Base));

  // The row's block: a tint under the mouse, the highlight when selected; rounded at the row's
  // ends, set in from the view's edges. A cell the view marks keeps its color (it says what
  // changed): lighter under the mouse, framed when selected.
  QColor fill;
  const QVariant bg = index.data(Qt::BackgroundRole);
  const bool marked = bg.isValid() && bg.value<QBrush>().style() != Qt::NoBrush;
  if (marked) {
    fill = bg.value<QBrush>().color();
    if (hovered) fill = blend(color_of("ui.text", opt.palette.color(QPalette::Text)), fill, 0.12);
  } else if (selected) {
    fill = chosen_row_fill(view_);
  } else if (hovered) {
    fill = look("hover");
  }
  const Branches branches = branches_of(view_, index, opt.rect);
  QRectF cell = QRectF(opt.rect);  // the full height: rows selected together meet
  if (branches.tree) cell.setLeft(branches.left);  // the row's block takes in its branches
  QRectF block = cell;
  if (first) block.setLeft(block.left() + inset());
  if (last) block.setRight(block.right() - inset());
  if (fill.isValid()) {
    // Rows with a color of their own meet square, so a run of them reads as one block.
    const double r = marked ? 0 : current_radii().small;
    QRectF shape = block;
    if (!first) shape.setLeft(shape.left() - 2 * r);
    if (!last) shape.setRight(shape.right() + 2 * r);
    p->save();
    p->setRenderHint(QPainter::Antialiasing);
    p->setClipRect(block);
    p->setPen(Qt::NoPen);
    p->setBrush(fill);
    p->drawRoundedRect(shape, r, r);
    if (marked && selected) {
      p->setPen(QPen(color_of("ui.accent", opt.palette.color(QPalette::Highlight)), 1));
      p->setBrush(Qt::NoBrush);
      p->drawRoundedRect(shape.adjusted(0.5, 0.5, -0.5, -0.5), r, r);
    }
    p->restore();
  }
  const QColor surface = fill.isValid() ? blend(fill, panel, fill.alphaF()) : panel;
  // The row at the cursor's address: an accent bar at its left.
  if (first && index.data(CursorRole).toBool()) {
    p->save();
    p->setRenderHint(QPainter::Antialiasing);
    p->setPen(Qt::NoPen);
    p->setBrush(color_of("ui.accent", opt.palette.color(QPalette::Highlight)));
    const double width = 3;
    p->drawRoundedRect(QRectF(cell.left() + 0.5, cell.top() + 2, width, cell.height() - 4), width / 2, width / 2);
    p->restore();
  }

  // A tree's branches: a guide line down from each ancestor, the row's chevron if it has rows
  // under it.
  if (branches.tree && branches.slots > 0) {
    const QColor guide = blend(color_of("ui.text", opt.palette.color(QPalette::Text)), surface, 0.16);
    for (int s = 0; s + 1 < branches.slots; ++s) {
      p->fillRect(QRect(branches.left + s * branches.indent + branches.indent / 2, opt.rect.top(), 1, opt.rect.height()), guide);
    }
    if (index.model() != nullptr && index.model()->hasChildren(index)) {
      const auto* tree = static_cast<const QTreeView*>(view_.data());
      const int side = icon_px(IconSize::Chip);
      const QRect slot(branches.left + (branches.slots - 1) * branches.indent, opt.rect.top(), branches.indent, opt.rect.height());
      const QRect at(slot.center().x() - side / 2 + 1, slot.center().y() - side / 2 + 1, side, side);
      icon(tree->isExpanded(index) ? "chevron-down" : "chevron-right", selected ? "ui.highlighted_text" : "ui.icon").paint(p, at, Qt::AlignCenter);
    }
  }

  // A check box (a list of choices): the style draws the cell, over the block.
  if (index.data(Qt::CheckStateRole).isValid()) {
    QStyleOptionViewItem plain = given;
    plain.state &= ~(QStyle::State_Selected | QStyle::State_MouseOver | QStyle::State_HasFocus);
    QStyledItemDelegate::paint(p, plain, index);
    return;
  }

  const Layout l = layout_of(opt, index, view_, buttons_);
  p->save();
  p->setClipRect(opt.rect);
  // A row nested in a table: the tree's guides and chevron, in its cell.
  if (l.depth >= 0) {
    const int indent = nest_indent();
    const QColor guide = blend(color_of("ui.text", opt.palette.color(QPalette::Text)), surface, 0.16);
    for (int s = 0; s < l.depth; ++s) p->fillRect(QRect(l.chevron.left() - (l.depth - s) * indent + indent / 2, opt.rect.top(), 1, opt.rect.height()), guide);
    if (const int open = index.data(ExpandRole).toInt(); open > 0) {
      const int side = icon_px(IconSize::Chip);
      const QRect at(l.chevron.center().x() - side / 2 + 1, l.chevron.center().y() - side / 2 + 1, side, side);
      icon(open == 2 ? "chevron-down" : "chevron-right", selected ? "ui.highlighted_text" : "ui.icon").paint(p, at, Qt::AlignCenter);
    }
  }
  // The kind's mark, faint for a name nobody gave; else the icon.
  if (!l.mark.isEmpty()) {
    if (const QVariant kind = index.data(KindRole); kind.isValid()) {
      p->save();
      if (index.data(GenericRole).toBool() || !enabled) p->setOpacity(0.55);
      paint_kind_mark(*p, l.mark, static_cast<Kind>(kind.toInt()), opt.font, surface);
      p->restore();
      // A state's badge in its corner, on a disc of the row's color.
      if (const QString badge = index.data(BadgeRole).toString(); !badge.isEmpty()) {
        const double d = l.mark.width() * 0.62;
        const QRectF disc(l.mark.right() - d * 0.62, l.mark.bottom() - d * 0.62, d, d);
        p->save();
        p->setRenderHint(QPainter::Antialiasing);
        p->setPen(Qt::NoPen);
        p->setBrush(surface);
        p->drawEllipse(disc);
        QFont small = role_font(TextRole::Strong, opt.font);
        small.setPixelSize(std::max(6, static_cast<int>(d * 0.8)));  // lint:allow(raw-size): the badge to its disc
        p->setFont(small);
        p->setPen(index.data(BadgeColorRole).value<QColor>());
        p->drawText(disc, Qt::AlignCenter, badge);
        p->restore();
      }
    } else {
      opt.icon.paint(p, l.mark.toRect(), Qt::AlignCenter, enabled ? QIcon::Normal : QIcon::Disabled);
    }
  }
  const QColor faint = color_of("ui.placeholder_text", opt.palette.color(QPalette::PlaceholderText));
  if (!l.trail.isEmpty()) {
    p->setFont(opt.font);
    p->setPen(faint);
    p->drawText(l.trail, Qt::AlignRight | Qt::AlignVCenter, index.data(TrailRole).toString());
  }

  const auto look = static_cast<CellLook>(index.data(LookRole).toInt());
  // Rows out of date, with work under way that makes them again, are quieter.
  const bool stale = view_ != nullptr && view_->property("stale").toBool();
  const QColor text = color_of(stale ? "ui.secondary_text" : selected ? "ui.highlighted_text" : "ui.text", opt.palette.color(QPalette::Text));
  QColor ink = text;
  if (const QVariant fg = index.data(Qt::ForegroundRole); fg.isValid()) ink = fg.value<QColor>();
  const bool link = look == CellLook::Address && index.data(LinkRole).toBool();
  // The row's own address and its numbers matter less than its name; another address is a link.
  const QColor secondary = color_of("ui.secondary_text", faint);
  switch (look) {
    case CellLook::Address: ink = link ? color_of("ui.link", ink) : selected ? secondary : faint; break;
    case CellLook::String: ink = color_of("code.string", ink); break;
    case CellLook::Type: ink = color_of("code.type", ink); break;
    case CellLook::Count: ink = selected ? text : secondary; break;
    case CellLook::Bar: ink = selected ? secondary : faint; break;
    default:
      if (index.data(GenericRole).toBool() && !selected) ink = secondary;
      break;
  }
  if (!enabled) ink = color_of("ui.disabled_text", opt.palette.color(QPalette::Disabled, QPalette::Text));
  QRect room = l.text;
  const QFontMetrics fm(opt.font);

  if (look == CellLook::Tags || look == CellLook::Chip) {
    // Chips from the left; those that don't fit counted at the end.
    QStringList chips = look == CellLook::Tags ? index.data(TagsRole).toStringList() : QStringList{opt.text};
    chips.removeAll(QString());
    const auto tone = look == CellLook::Chip ? static_cast<Tone>(index.data(ToneRole).toInt()) : Tone::Neutral;
    const QVariantList tints = index.data(ChipColorsRole).toList();
    int x = room.left();
    for (qsizetype i = 0; i < chips.size(); ++i) {
      const QSize size = chip_size(chips[i], opt.font);
      const QString more = QStringLiteral("+%1").arg(chips.size() - i);
      const int need = size.width() + (i + 1 < chips.size() ? space(Space::XS) + fm.horizontalAdvance(more) : 0);
      if (x + need > room.right() + 1 && i > 0) {
        p->setPen(faint);
        p->setFont(opt.font);
        p->drawText(QRect(x, room.top(), room.right() - x + 1, room.height()), Qt::AlignLeft | Qt::AlignVCenter, more);
        break;
      }
      const QRectF box(x, room.top() + (room.height() - size.height()) / 2.0, std::min(size.width(), room.right() - x + 1), size.height());
      if (i < tints.size() && tints[i].value<QColor>().isValid()) {
        paint_chip(*p, box, chips[i], tints[i].value<QColor>(), opt.font, surface);
      } else {
        paint_chip(*p, box, chips[i], tone, opt.font, surface);
      }
      x += size.width() + space(Space::XS);
    }
  } else {
    if (look == CellLook::Bar) {
      // The bar before the number, as long as the share it's given (the table's own scale).
      const int number = fm.horizontalAdvance(opt.text);
      const int length = std::min(bar_length(), room.width() - number - padding());
      if (length >= space(Space::M)) {
        const double share = std::clamp(index.data(BarRole).toDouble(), 0.0, 1.0);
        const QRectF track(room.left(), room.center().y() - 1.5, length, 3);
        p->setRenderHint(QPainter::Antialiasing);
        p->setPen(Qt::NoPen);
        p->setBrush(blend(text, surface, 0.14));
        p->drawRoundedRect(track, 1.5, 1.5);
        if (share > 0) {
          p->setBrush(blend(text, surface, 0.62));
          p->drawRoundedRect(QRectF(track.left(), track.top(), std::max(3.0, track.width() * share), track.height()), 1.5, 1.5);
        }
      }
      opt.displayAlignment = Qt::AlignRight | Qt::AlignVCenter;
    }
    // One line: a text of several shows its first, and says there's more.
    QString line = opt.text;
    const auto end = std::ranges::find_if(line, [](QChar c) { return c == QLatin1Char('\n') || c == QChar::LineSeparator; });
    if (end != line.end()) line = line.left(end - line.begin()) + QStringLiteral(" …");
    // An address is told from the next by its end.
    const Qt::TextElideMode cut = look == CellLook::Address ? Qt::ElideLeft : opt.textElideMode == Qt::ElideNone ? Qt::ElideRight : opt.textElideMode;
    const QString shown = fm.elidedText(line, cut, room.width());
    const int width = fm.horizontalAdvance(shown);
    const int left = (opt.displayAlignment & Qt::AlignRight) ? room.right() + 1 - width
                     : (opt.displayAlignment & Qt::AlignHCenter) ? room.left() + (room.width() - width) / 2
                                                                  : room.left();
    // The filter's matches, marked behind the text: of one cut short, as much of each as shows.
    if (const QVariant matches = index.data(MatchRole); matches.isValid()) {
      qsizetype head = 0;  // the characters before the cut, and after it
      while (head < shown.size() && head < line.size() && shown[head] == line[head]) ++head;
      const qsizetype tail = shown == line ? 0 : std::max<qsizetype>(0, shown.size() - head - 1);
      const qsizetype gone = line.size() - shown.size();
      p->save();
      p->setRenderHint(QPainter::Antialiasing);
      p->setPen(Qt::NoPen);
      p->setBrush(blend(color_of("ui.accent", ink), surface, 0.32));
      const auto mark = [&](qsizetype from, qsizetype to) {
        if (from < 0 || from >= to) return;
        const int x = left + fm.horizontalAdvance(shown.left(from));
        p->drawRoundedRect(QRectF(x - 1, room.center().y() - fm.height() / 2.0, fm.horizontalAdvance(shown.mid(from, to - from)) + 2, fm.height()), 2, 2);
      };
      for (const QPoint& m : matches.value<QList<QPoint>>()) {
        const qsizetype from = m.x(), to = from + m.y();
        mark(from, std::min(to, head));
        if (tail > 0) mark(std::max(from, line.size() - tail) - gone, std::min(to, line.size()) - gone);
      }
      p->restore();
    }
    QFont font = opt.font;
    if (link && over_link_ == index) font.setUnderline(true);
    p->setFont(font);
    p->setPen(ink);
    p->drawText(QRect(left, room.top(), room.right() + 1 - left, room.height()), Qt::AlignLeft | Qt::AlignVCenter, shown);
  }
  p->restore();

  // The row's buttons: go there, its menu.
  if (!l.go.isEmpty()) {
    const auto button = [&](const QRect& at, const char* name) {
      icon(name, "ui.icon").paint(p, at.adjusted(3, 3, -3, -3), Qt::AlignCenter);
    };
    // The cell fades out under them.
    const QRect under(l.go.left() - space(Space::L), l.go.top(), l.more.right() + 1 - l.go.left() + space(Space::L), l.go.height());
    QColor clear = surface;
    clear.setAlpha(0);
    QLinearGradient fade(under.topLeft(), under.topRight());
    fade.setColorAt(0, clear);
    fade.setColorAt(static_cast<double>(space(Space::L)) / under.width(), surface);
    fade.setColorAt(1, surface);
    p->fillRect(under, fade);
    button(l.go, "arrow-up-right");
    button(l.more, "ellipsis");
  }
}

QSize RowDelegate::sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const {
  QStyleOptionViewItem opt = option;
  initStyleOption(&opt, index);
  // Text widths rounded up: an advance a fraction over a whole pixel would be cut short.
  const QFontMetricsF fm(opt.font);
  const auto advance = [&fm](const QString& s) { return static_cast<int>(std::ceil(fm.horizontalAdvance(s))); };
  int width = 2 * padding() + advance(opt.text);
  if (index.data(KindRole).isValid() || !opt.icon.isNull()) width += icon_px(IconSize::Row) + padding();
  if (const QString trail = index.data(TrailRole).toString(); !trail.isEmpty()) width += advance(trail) + padding();
  if (const QVariant depth = index.data(DepthRole); depth.isValid()) width += (std::max(0, depth.toInt()) + 1) * nest_indent();
  const auto look = static_cast<CellLook>(index.data(LookRole).toInt());
  if (look == CellLook::Bar) width += bar_length() + padding();
  if (look == CellLook::Tags) {
    width = 2 * padding();
    for (const QString& tag : index.data(TagsRole).toStringList()) width += chip_size(tag, opt.font).width() + space(Space::XS);
  }
  if (look == CellLook::Chip) width = 2 * padding() + chip_size(opt.text, opt.font).width();
  if (index.data(Qt::CheckStateRole).isValid()) width = QStyledItemDelegate::sizeHint(option, index).width();
  // Where a view sizes a column by this, its first and last cells need their inset as well.
  const auto [first, last] = ends_of(view_, index.column());
  width += (first ? inset() : 0) + (last ? inset() : 0);
  const int height = design_row_height(opt.font.pointSizeF() > option.font.pointSizeF() ? opt.font : option.font);
  return {width, offers_choices(view_) ? std::max(height, row_height(Density::Comfortable)) : height};
}

int RowDelegate::whole_width(const QStyleOptionViewItem& option, const QModelIndex& index) const {
  return sizeHint(option, index).width();
}

int RowDelegate::least_width(const QStyleOptionViewItem& option, const QModelIndex& index) const {
  const int width = whole_width(option, index);
  if (static_cast<CellLook>(index.data(LookRole).toInt()) == CellLook::Bar) return width - bar_length() + space(Space::L);
  return width;
}

bool RowDelegate::editorEvent(QEvent* event, QAbstractItemModel* model, const QStyleOptionViewItem& option, const QModelIndex& index) {
  const QEvent::Type type = event->type();
  if (type == QEvent::MouseButtonPress || type == QEvent::MouseButtonRelease || type == QEvent::MouseButtonDblClick) {
    const auto* mouse = static_cast<QMouseEvent*>(event);
    if (mouse->button() == Qt::LeftButton && mouse->modifiers() == Qt::NoModifier) {
      const QPoint at = mouse->position().toPoint();
      const bool released = type == QEvent::MouseButtonRelease;
      if (buttons_) {
        QStyleOptionViewItem opt = option;
        opt.state |= QStyle::State_MouseOver;
        initStyleOption(&opt, index);
        const Layout l = layout_of(opt, index, view_, true);
        if (l.go.contains(at)) {
          if (released) Q_EMIT go_clicked(index);
          return true;
        }
        if (l.more.contains(at)) {
          if (released && !view_.isNull()) Q_EMIT more_clicked(index, view_->viewport()->mapToGlobal(l.more.bottomLeft()));
          return true;
        }
      }
      if (static_cast<CellLook>(index.data(LookRole).toInt()) == CellLook::Address && index.data(LinkRole).toBool() && text_rect(option, index).contains(at)) {
        if (released) Q_EMIT link_clicked(index);
        return true;
      }
    }
  }
  return QStyledItemDelegate::editorEvent(event, model, option, index);
}

bool RowDelegate::helpEvent(QHelpEvent* event, QAbstractItemView* view, const QStyleOptionViewItem& option, const QModelIndex& index) {
  if (event == nullptr || view == nullptr || event->type() != QEvent::ToolTip || !index.isValid()) return QStyledItemDelegate::helpEvent(event, view, option, index);
  if (buttons_ && ends_of(view, index.column()).second) {
    const auto [go, more] = button_rects(index);
    if (go.contains(event->pos()) || more.contains(event->pos())) {
      const bool goes = go.contains(event->pos());
      Tips::show(view->viewport(), goes ? tr("Go There") : tr("More Actions"), goes ? go : more);
      return true;
    }
  }
  // The cell's own words again are a tip only where the cell cuts them short.
  const QString tip = index.data(Qt::ToolTipRole).toString();
  if (tip.isEmpty() || (tip == index.data(Qt::DisplayRole).toString() && whole_width(option, index) <= view->visualRect(index).width())) {
    event->ignore();  // the view's own, if it has one
    return false;
  }
  Tips::show(view->viewport(), tip, view->visualRect(index));
  return true;
}

bool RowDelegate::eventFilter(QObject* watched, QEvent* event) {
  const QEvent::Type type = event->type();
  if (type != QEvent::MouseMove && type != QEvent::Leave) return QStyledItemDelegate::eventFilter(watched, event);
  // The view by what it is now: as it goes, its viewport still has events and it's a QWidget
  // only, which view_ can't be read as yet.
  auto* view = qobject_cast<QAbstractItemView*>(watched->parent());
  // An address that goes somewhere: the hand over it, and underlined.
  if (view != nullptr && view == view_ && watched == view->viewport()) {
    if (const auto* table = qobject_cast<const QTableView*>(view); table != nullptr) {
      const int y = type == QEvent::MouseMove ? static_cast<QMouseEvent*>(event)->position().toPoint().y() : -1;
      const int was = std::exchange(mouse_y_, y);
      if ((was < 0 ? -1 : table->rowAt(was)) != (y < 0 ? -1 : table->rowAt(y))) view->viewport()->update();
    }
    QPersistentModelIndex over;
    if (type == QEvent::MouseMove) {
      const QPoint at = static_cast<QMouseEvent*>(event)->position().toPoint();
      const QModelIndex index = view->indexAt(at);
      if (index.isValid() && static_cast<CellLook>(index.data(LookRole).toInt()) == CellLook::Address && index.data(LinkRole).toBool() &&
          link_rect(index).contains(at)) {
        over = index;
      }
    }
    if (over != over_link_) {
      const QPersistentModelIndex was = over_link_;
      over_link_ = over;
      if (over.isValid()) {
        view->viewport()->setCursor(Qt::PointingHandCursor);
      } else {
        view->viewport()->unsetCursor();
      }
      if (was.isValid()) view->viewport()->update(view->visualRect(was));
      if (over.isValid()) view->viewport()->update(view->visualRect(over));
    }
  }
  return QStyledItemDelegate::eventFilter(watched, event);
}

namespace {

/// Over a view's vertical scroll bar, as high as its column titles: the bar begins with the rows,
/// and the line under the titles goes on to the view's edge.
class HeaderEnd final : public QWidget {
 public:
  HeaderEnd(QAbstractItemView& view, QHeaderView& header) : header_(header) {
    setObjectName(QStringLiteral("HeaderEnd"));
    setAttribute(Qt::WA_StyledBackground);
    view.addScrollBarWidget(this, Qt::AlignTop);
    header.installEventFilter(this);
    fit();
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::Resize || event->type() == QEvent::ShowToParent || event->type() == QEvent::HideToParent) fit();
    return QWidget::eventFilter(watched, event);
  }

 private:
  void fit() { setFixedHeight(header_.isHidden() ? 0 : header_.height()); }

  QHeaderView& header_;
};

/// The titles over a view's columns, or none.
QHeaderView* titles_of(QAbstractItemView* view) {
  if (auto* table = qobject_cast<QTableView*>(view)) return table->horizontalHeader();
  auto* tree = qobject_cast<QTreeView*>(view);
  return tree != nullptr ? tree->header() : nullptr;
}

}  // namespace

RowDelegate* use_row_design(QAbstractItemView* view) { return use_row_design(view, new RowDelegate(view)); }

RowDelegate* use_row_design(QAbstractItemView* view, RowDelegate* delegate) {
  view->setItemDelegate(delegate);
  view->setMouseTracking(true);
  view->viewport()->setAttribute(Qt::WA_Hover);
  view->setProperty("rows", true);
  if (auto* table = qobject_cast<QTableView*>(view)) {
    // As a tree: no lines between its cells, and a title that stays as it is when a row's chosen.
    table->setShowGrid(false);
    table->horizontalHeader()->setHighlightSections(false);
    table->verticalHeader()->setDefaultSectionSize(design_row_height(view->font()));
    // Another row comes under a mouse that stays where it is.
    QObject::connect(table->verticalScrollBar(), &QScrollBar::valueChanged, table->viewport(), qOverload<>(&QWidget::update));
  }
  if (QHeaderView* titles = titles_of(view); titles != nullptr && view->findChild<QWidget*>(QStringLiteral("HeaderEnd")) == nullptr) new HeaderEnd(*view, *titles);
  return delegate;
}

}  // namespace geryon::ui
