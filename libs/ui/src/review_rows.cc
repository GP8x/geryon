#include "geryon/ui/review_rows.hh"

#include <QApplication>
#include <QFontMetrics>
#include <QHeaderView>
#include <QMouseEvent>
#include <QPainter>
#include <QTreeWidget>

#include <algorithm>
#include <tuple>

#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/theme_manager.hh"
#include "change_text.hh"

namespace geryon::ui {

namespace {

constexpr int kRowHeight = 26;  ///< a row's, and a group's
constexpr int kPad = 6;         ///< at a row's ends
constexpr int kGap = 8;         ///< between its parts
constexpr int kBox = 14;        ///< the tick box
constexpr int kIcon = 14;
constexpr int kBar = 36;  ///< the confidence bar's length

QColor tok(std::string_view name, const QWidget* w, QPalette::ColorRole fallback = QPalette::Text) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w->palette().color(fallback);
}

/// Empty, its edge is a border's color, or `edge`: over a selection a border's can't be seen.
void paint_box(QPainter* p, const QRect& box, bool on, const QWidget* w, const QColor& edge = {}) {
  const QRectF b = QRectF(box).adjusted(0.5, 0.5, -0.5, -0.5);
  p->setPen(on ? Qt::NoPen : QPen(edge.isValid() ? edge : tok("ui.control_border", w), 1));
  p->setBrush(on ? tok("ui.ai", w) : QBrush(Qt::NoBrush));
  p->drawRoundedRect(b, 4, 4);
  if (on) geryon::ui::icon("check", "ui.window").paint(p, box.adjusted(1, 1, -1, -1));
}

int ticked_in(const QModelIndex& group) {
  int n = 0;
  const QAbstractItemModel* m = group.model();
  for (int r = 0; r < m->rowCount(group); ++r) n += m->index(r, 0, group).data(Qt::CheckStateRole).toInt() == Qt::Checked ? 1 : 0;
  return n;
}

}  // namespace

ReviewTick::ReviewTick(QWidget* parent) : QAbstractButton(parent) {
  setCheckable(true);
  setCursor(Qt::PointingHandCursor);
  setFocusPolicy(Qt::TabFocus);
}

QSize ReviewTick::sizeHint() const { return {kBox, kBox}; }

void ReviewTick::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  paint_box(&p, QRect(QPoint(0, (height() - kBox) / 2), QSize(kBox, kBox)), isChecked(), this);
}

std::string_view confidence_token(int percent) {
  if (percent >= 80) return "ui.success";
  if (percent >= 55) return "ui.warning";
  return "ui.error";
}

QIcon accept_mark(const QWidget* on) {
  const int px = icon_px(IconSize::Row);
  const QPixmap mark = icon("check", "ui.window").pixmap(QSize(px, px), on->devicePixelRatioF());
  QIcon out;
  out.addPixmap(mark, QIcon::Normal);
  out.addPixmap(mark, QIcon::Disabled);
  return out;
}

int confidence_width(const QFont& font) { return kBar + kPad + QFontMetrics(role_font(TextRole::Small, font)).horizontalAdvance(QStringLiteral("100%")); }

void paint_confidence(QPainter* p, const QRect& area, int percent, const QFont& font, const QPalette& palette) {
  const ThemeManager* t = ThemeManager::instance();
  const auto ink = [&](std::string_view token, QPalette::ColorRole fallback) { return t != nullptr ? t->color(token) : palette.color(fallback); };
  p->save();
  p->setRenderHint(QPainter::Antialiasing);
  p->setFont(role_font(TextRole::Small, font));
  p->setPen(ink("ui.secondary_text", QPalette::PlaceholderText));
  p->drawText(area, Qt::AlignVCenter | Qt::AlignRight, QStringLiteral("%1%").arg(percent));
  const QRectF track(area.right() + 1 - confidence_width(font), area.center().y() - 1.5, kBar, 4);
  p->setPen(Qt::NoPen);
  p->setBrush(ink("ui.tab_active", QPalette::Mid));
  p->drawRoundedRect(track, 2, 2);
  p->setBrush(ink(confidence_token(percent), QPalette::Highlight));
  p->drawRoundedRect(QRectF(track.left(), track.top(), track.width() * std::clamp(percent, 0, 100) / 100.0, track.height()), 2, 2);
  p->restore();
}

ConfidenceMark::ConfidenceMark(int percent, QWidget* parent) : QWidget(parent), percent_(percent) {
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Preferred);
  setToolTip(tr("How sure the model says it is"));
  setAccessibleName(tr("%1% sure").arg(percent));
}

QSize ConfidenceMark::sizeHint() const { return {confidence_width(font()), QFontMetrics(role_font(TextRole::Small, font())).height()}; }

void ConfidenceMark::paintEvent(QPaintEvent*) {
  QPainter p(this);
  paint_confidence(&p, rect(), percent_, font(), palette());
}

const char* change_icon(const QString& kind) {
  const QString k = kind.toLower();
  if (k.contains(QLatin1String("comment"))) return "message-square-text";
  if (k.contains(QLatin1String("tag"))) return "tag";
  if (k.contains(QLatin1String("bookmark"))) return "bookmark";
  if (k.contains(QLatin1String("bytes"))) return "binary";
  if (k.contains(QLatin1String("signature")) || k.contains(QLatin1String("function"))) return "square-function";
  if (k.contains(QLatin1String("struct")) || k.contains(QLatin1String("field"))) return "box";
  if (k.contains(QLatin1String("type")) || k.contains(QLatin1String("enum"))) return "braces";
  return "text-cursor-input";
}

ReviewRows::ReviewRows(QTreeWidget* tree) : QStyledItemDelegate(tree), tree_(tree) {
  tree->setItemDelegateForColumn(0, this);
  tree->setHeaderHidden(true);
  tree->setRootIsDecorated(false);
  tree->setIndentation(0);
  // One column, the list's width: a row elides, it doesn't scroll sideways.
  tree->header()->setStretchLastSection(true);
  tree->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  for (int c = 1; c < tree->columnCount(); ++c) tree->setColumnHidden(c, true);
  tree->setAlternatingRowColors(false);
  tree->setUniformRowHeights(true);
  tree->setMouseTracking(true);  // the groups' action lights under the mouse
  code_ = tree->font();
  const auto forget = [this] { any_confidence_.reset(); };
  connect(tree->model(), &QAbstractItemModel::dataChanged, this, forget);
  connect(tree->model(), &QAbstractItemModel::rowsInserted, this, forget);
  connect(tree->model(), &QAbstractItemModel::rowsRemoved, this, forget);
  connect(tree->model(), &QAbstractItemModel::modelReset, this, forget);
}

QFont ReviewRows::code_font(const QFont&) const { return code_; }

QRect ReviewRows::box_rect(const QRect& row) { return {row.left() + kPad, row.center().y() - kBox / 2 + 1, kBox, kBox}; }

QRect ReviewRows::group_box_rect(const QRect& row) {
  const QRect c = chevron_rect(row);
  return {c.right() + 1 + kGap, row.center().y() - kBox / 2 + 1, kBox, kBox};
}

QRect ReviewRows::chevron_rect(const QRect& row) { return {row.left() + kPad + (kBox - 12) / 2, row.center().y() - 6 + 1, 12, 12}; }

QString ReviewRows::action_text(const QModelIndex& group) const { return action_.isEmpty() ? QString() : action_.arg(ticked_in(group)); }

QRect ReviewRows::action_rect(const QRect& row, const QModelIndex& group) const {
  const QString text = action_text(group);
  if (text.isEmpty()) return {};
  const QFontMetrics fm(tree_->font());
  const int w = kPad + 12 + 4 + fm.horizontalAdvance(text) + kPad;
  const int h = std::min(row.height() - 4, fm.height() + 6);
  return {row.right() - kPad - w, row.center().y() - h / 2 + 1, w, h};
}

bool ReviewRows::any_confidence() const {
  if (any_confidence_) return *any_confidence_;
  const QAbstractItemModel* m = tree_->model();
  const auto among = [m](const QModelIndex& parent) {
    for (int r = 0; r < m->rowCount(parent); ++r) {
      const QVariant sure = m->index(r, 0, parent).data(kRowConfidenceRole);
      if (sure.isValid() && sure.toInt() >= 0) return true;
    }
    return false;
  };
  any_confidence_ = among({});
  for (int g = 0; !*any_confidence_ && g < m->rowCount(); ++g) any_confidence_ = among(m->index(g, 0));
  return *any_confidence_;
}

QSize ReviewRows::sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const {
  return {QStyledItemDelegate::sizeHint(option, index).width(), std::max(kRowHeight, option.fontMetrics.height() + 8)};
}

void ReviewRows::paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const {
  p->save();
  p->setRenderHint(QPainter::Antialiasing);
  const QWidget* w = tree_;
  const QRect row = option.rect;
  const QColor surface = tok("ui.panel", w, QPalette::Base);
  const bool selected = (option.state & QStyle::State_Selected) != 0;
  const bool hot = (option.state & QStyle::State_MouseOver) != 0;
  if (selected || hot) {
    p->setPen(Qt::NoPen);
    p->setBrush(selected ? tok("ui.highlight", w, QPalette::Highlight) : blend(tok("ui.text", w), surface, 0.05));
    p->drawRoundedRect(QRectF(row).adjusted(0.5, 0.5, -0.5, -0.5), 6, 6);
  }
  const QColor text = tok(selected ? "ui.highlighted_text" : "ui.bright_text", w);
  const QColor dim = tok("ui.placeholder_text", w);
  const QColor edge = selected ? blend(text, tok("ui.highlight", w, QPalette::Highlight), 0.6) : QColor();
  QFontMetrics ui(option.font);
  const QFont mono = code_font(option.font);
  const QFontMetrics code(mono);

  if (index.data(kRowGroupRole).toBool()) {
    // A group: its chevron, its icon, its name, how many; its action at the right.
    const bool open = tree_->isExpanded(index);
    geryon::ui::icon(open ? "chevron-down" : "chevron-right", "ui.secondary_text").paint(p, chevron_rect(row));
    int x = chevron_rect(row).right() + 1 + kGap;
    if (index.data(Qt::CheckStateRole).isValid()) {
      const QRect box = group_box_rect(row);
      paint_box(p, box, index.data(Qt::CheckStateRole).toInt() == Qt::Checked, w, edge);
      x = box.right() + 1 + kGap;
    }
    const QString icon_name = index.data(kRowIconRole).toString();
    geryon::ui::icon(icon_name.isEmpty() ? std::string_view("square-function") : std::string_view(icon_name.toStdString()), "ui.accent")
        .paint(p, QRect(x, row.center().y() - kIcon / 2 + 1, kIcon, kIcon));
    x += kIcon + kPad;
    const QRect action = action_rect(row, index);
    const int right = action.isValid() ? action.left() - kGap : row.right() - kPad;
    const QString count = QString::number(index.model()->rowCount(index));
    const int count_w = ui.horizontalAdvance(count);
    const QString name = code.elidedText(index.data(Qt::DisplayRole).toString(), Qt::ElideRight, std::max(0, right - x - kPad - count_w));
    p->setFont(mono);
    p->setPen(text);
    p->drawText(QRect(x, row.top(), code.horizontalAdvance(name), row.height()), Qt::AlignVCenter, name);
    x += code.horizontalAdvance(name) + kPad;
    p->setFont(option.font);
    p->setPen(dim);
    p->drawText(QRect(x, row.top(), count_w + 2, row.height()), Qt::AlignVCenter, count);
    if (action.isValid()) {
      const bool can = ticked_in(index) > 0;
      const QPoint mouse = tree_->viewport()->mapFromGlobal(QCursor::pos());
      if (can && action.contains(mouse)) {
        p->setPen(Qt::NoPen);
        p->setBrush(tok("ui.raised", w, QPalette::Button));
        p->drawRoundedRect(QRectF(action), 5, 5);
      }
      const std::string_view ink = can ? "ui.secondary_text" : "ui.disabled_text";
      geryon::ui::icon("check-check", ink).paint(p, QRect(action.left() + kPad, action.center().y() - 6, 12, 12));
      p->setPen(tok(ink, w));
      p->drawText(action.adjusted(kPad + 12 + 4, 0, 0, 0), Qt::AlignVCenter | Qt::AlignLeft, action_text(index));
    }
    p->restore();
    return;
  }

  // A row: its box, its kind, now → proposed, a chip, its confidence.
  const QRect box = box_rect(row);
  const bool checkable = index.data(Qt::CheckStateRole).isValid();
  int x = row.left() + kPad;
  if (checkable) {
    paint_box(p, box, index.data(Qt::CheckStateRole).toInt() == Qt::Checked, w, edge);
    x = box.right() + 1 + kGap;
  }
  const QString icon_name = index.data(kRowIconRole).toString();
  if (!icon_name.isEmpty()) {
    geryon::ui::icon(std::string_view(icon_name.toStdString()), "ui.secondary_text").paint(p, QRect(x, row.center().y() - kIcon / 2 + 1, kIcon, kIcon));
    x += kIcon + kGap;
  }
  // From the right: the percentage, its bar, the chips.
  int right = row.right() - kPad;
  const int confidence = index.data(kRowConfidenceRole).isValid() ? index.data(kRowConfidenceRole).toInt() : -1;
  // Its column is kept where a row has none, so the chips of all of them stand in one line.
  if (confidence >= 0) paint_confidence(p, QRect(row.left(), row.top(), right - row.left(), row.height()), confidence, option.font, w->palette());
  if (any_confidence()) right -= confidence_width(option.font) + kGap;
  const Tone state_tone = index.data(kRowStateToneRole).isValid() ? static_cast<Tone>(index.data(kRowStateToneRole).toInt()) : Tone::Ai;
  for (const auto& [role, tone, mark] : {std::tuple{kRowStateRole, state_tone, std::string_view()}, std::tuple{kRowFlagRole, Tone::Warning, std::string_view("user")}}) {
    const QString chip = index.data(role).toString();
    if (chip.isEmpty()) continue;
    const int with_mark = mark.empty() ? 0 : 12 + 3;
    const QSize s = chip_size(chip, option.font) + QSize(with_mark, 0);
    const QRectF r(right - s.width(), row.center().y() - s.height() / 2.0 + 1, s.width(), s.height());
    paint_chip(*p, r, QString(), tone, option.font, selected ? tok("ui.highlight", w) : surface);
    const QFont cf = chip_font(option.font);
    const int tw = QFontMetrics(cf).horizontalAdvance(chip);
    const int left = static_cast<int>(r.center().x()) - (tw + with_mark) / 2;
    if (!mark.empty()) geryon::ui::icon(mark, tone_token(tone)).paint(p, QRect(left, static_cast<int>(r.center().y()) - 6, 12, 12));
    p->setFont(cf);
    p->setPen(tok(tone_token(tone), w));
    p->drawText(QRectF(left + with_mark, r.top(), tw + 1, r.height()), Qt::AlignVCenter | Qt::AlignLeft, chip);
    right -= s.width() + kGap;
  }
  // What it is now, struck through, then what's proposed, on one line whatever lines they have.
  const QString now = index.siblingAtColumn(before_).data().toString().simplified();
  const QString proposed = index.siblingAtColumn(after_).data().toString().simplified();
  paint_change(*p, QRect(x, row.top(), std::max(0, right - x), row.height()), now, proposed, mono, text, dim);
  p->restore();
}

bool ReviewRows::editorEvent(QEvent* event, QAbstractItemModel* model, const QStyleOptionViewItem& option, const QModelIndex& index) {
  if (event->type() == QEvent::MouseMove) {
    tree_->viewport()->update();  // the action under the mouse
    return false;
  }
  if (event->type() != QEvent::MouseButtonRelease && event->type() != QEvent::MouseButtonPress && event->type() != QEvent::MouseButtonDblClick) {
    return QStyledItemDelegate::editorEvent(event, model, option, index);
  }
  const auto* mouse = static_cast<QMouseEvent*>(event);
  if (mouse->button() != Qt::LeftButton) return false;
  const QPoint at = mouse->position().toPoint();
  if (index.data(kRowGroupRole).toBool()) {
    const QRect action = action_rect(option.rect, index);
    if (chevron_rect(option.rect).adjusted(-6, -6, 3, 6).contains(at)) {
      if (event->type() == QEvent::MouseButtonRelease) tree_->setExpanded(index, !tree_->isExpanded(index));
      return true;
    }
    if (index.data(Qt::CheckStateRole).isValid() && group_box_rect(option.rect).adjusted(-3, -4, 4, 4).contains(at)) {
      if (event->type() == QEvent::MouseButtonRelease) {
        const bool on = index.data(Qt::CheckStateRole).toInt() == Qt::Checked;
        model->setData(index, on ? Qt::Unchecked : Qt::Checked, Qt::CheckStateRole);
      }
      return true;
    }
    if (!action.contains(at)) return false;
    if (event->type() == QEvent::MouseButtonRelease && ticked_in(index) > 0) {
      if (QTreeWidgetItem* group = tree_->itemFromIndex(index)) Q_EMIT group_action(group);
    }
    return true;  // the action takes the click, not the row
  }
  if (!index.data(Qt::CheckStateRole).isValid() || !box_rect(option.rect).adjusted(-4, -4, 4, 4).contains(at)) return false;
  if (event->type() == QEvent::MouseButtonRelease) {
    const bool on = index.data(Qt::CheckStateRole).toInt() == Qt::Checked;
    model->setData(index, on ? Qt::Unchecked : Qt::Checked, Qt::CheckStateRole);
  }
  return true;
}

}  // namespace geryon::ui
