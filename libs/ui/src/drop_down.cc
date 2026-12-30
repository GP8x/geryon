#include "geryon/ui/drop_down.hh"

#include <QAbstractListModel>
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QCursor>
#include <QHash>
#include <QKeyEvent>
#include <QLineEdit>
#include <QListView>
#include <QMenu>
#include <QPainter>
#include <QScreen>
#include <QScrollBar>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <memory>
#include <tuple>

#include "geryon/program/data_types.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "theme/shadow.hh"

namespace geryon::ui {

namespace {

// The rows' measures, in logical pixels.
constexpr int kRowPad = 10;     // a row's mark, and what's at its right, from the row's ends
constexpr int kWordsPad = 5;    // above and below a row's words
constexpr int kArrow = 12;      // a submenu's chevron
constexpr int kCapHeight = 19;  // a key cap
constexpr int kInset = 4;       // the rows from their card's border
constexpr int kGap = 4;         // a list from the field it opens under
constexpr int kMostRows = 10;   // a list shows before it scrolls
constexpr int kMostWidth = 640;

QColor themed(std::string_view token, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return w != nullptr ? w->palette().color(fallback) : QApplication::palette().color(fallback);
}

QFont words_font(const DropRow& row, const QFont& font) {
  if (!row.code) return font;
  QFont f = font;
  if (const ThemeManager* t = ThemeManager::instance()) {
    f = code_font(t->store());
    f.setPointSizeF(font.pointSizeF());  // lint:allow(raw-size): the face only: the rows are the interface's, the code views' zoom isn't theirs
  }
  return f;
}

QFont small_font(const QFont& font) {
  QFont f = role_font(TextRole::Small, font);
  f.setCapitalization(QFont::MixedCase);
  f.setLetterSpacing(QFont::PercentageSpacing, 100);
  return f;
}

int advance(const QFont& font, const QString& text) { return static_cast<int>(std::ceil(QFontMetricsF(font).horizontalAdvance(text))); }

/// A one-color icon in `color`.
QPixmap tinted(const QIcon& icon, int px, const QColor& color, qreal dpr) {
  QPixmap pm = icon.pixmap(QSize(px, px), dpr);
  if (pm.isNull()) return pm;
  QPainter p(&pm);
  p.setCompositionMode(QPainter::CompositionMode_SourceIn);
  p.fillRect(QRect(QPoint(0, 0), pm.size()), color);
  return pm;
}

/// How much room what's at a row's right takes, with the gap before it.
int right_width(const DropRow& row, const QFont& font) {
  int w = 0;
  if (row.opens) w += space(Space::L) + kArrow;
  const QFont small = small_font(font);
  if (!row.caps.isEmpty()) w += space(Space::L) + static_cast<int>(std::ceil(key_caps_size(row.caps, small).width()));
  if (!row.chip.isEmpty()) w += space(Space::M) + advance(small, row.chip) + 2 * space(Space::S);
  if (!row.quiet.isEmpty()) w += space(Space::L) + advance(font, row.quiet);
  return w;
}

int column_width(const DropRow& row) { return row.column ? icon_px(IconSize::Row) + space(Space::S) : 0; }

/// The tile behind the letters that were typed, where the words hold them.
void paint_typed(QPainter& p, const QRectF& words, const QString& shown, const DropRow& row, const QFont& font, const QColor& under, const QWidget* on) {
  if (row.typed.isEmpty()) return;
  // Where it stands at the start of a part of the name, else the first place.
  qsizetype at = shown.indexOf(row.typed, 0, Qt::CaseInsensitive);
  if (row.path) at = std::max(at, shown.lastIndexOf(QLatin1Char('/') + row.typed, -1, Qt::CaseInsensitive) + 1);
  if (at < 0) return;
  const QFontMetricsF fm(font);
  const double left = words.left() + fm.horizontalAdvance(shown.left(at));
  const double width = fm.horizontalAdvance(shown.mid(at, row.typed.size()));
  const QRectF tile(left, words.center().y() - fm.height() / 2, std::min(width, words.right() - left), fm.height());
  p.setPen(Qt::NoPen);
  p.setBrush(blend(themed("ui.accent", on, QPalette::Highlight), under, 0.28));
  p.drawRoundedRect(tile, current_radii().small / 2.0, current_radii().small / 2.0);
}

}  // namespace

int drop_card_inset() { return metrics::hairline + kInset; }

int drop_row_height(const QFont& font) { return std::max(QFontMetrics(font).height() + 2 * kWordsPad, kCapHeight + 2 * metrics::tight); }

int drop_row_width(const DropRow& row, const QFont& font) {
  int w = kRowPad + column_width(row) + advance(words_font(row, font), row.text) + metrics::hairline + right_width(row, font) + kRowPad;
  if (!row.note.isEmpty()) w += space(Space::L) + advance(font, row.note);
  return w;
}

void paint_drop_row(QPainter& p, const QRectF& box, const DropRow& row, const QFont& font, const QWidget* on, int note_at) {
  p.save();
  p.setRenderHint(QPainter::Antialiasing);
  const bool lit = row.lit && row.enabled;
  const QColor surface = lit ? themed("ui.highlight", on, QPalette::Highlight) : themed("ui.floating", on, QPalette::Window);
  if (lit) {
    p.setPen(Qt::NoPen);
    p.setBrush(surface);
    p.drawRoundedRect(box, current_radii().small, current_radii().small);
  }
  const QColor ink = !row.enabled ? themed("ui.disabled_text", on, QPalette::PlaceholderText)
                     : lit        ? themed("ui.highlighted_text", on, QPalette::HighlightedText)
                     : row.dim    ? themed("ui.placeholder_text", on, QPalette::PlaceholderText)
                                  : themed("ui.text", on, QPalette::Text);
  const QColor faint = row.enabled ? themed(lit ? "ui.secondary_text" : "ui.placeholder_text", on, QPalette::PlaceholderText) : ink;
  const qreal dpr = p.device() != nullptr ? p.device()->devicePixelRatioF() : 1.0;
  const int px = icon_px(IconSize::Row);
  const QFont small = small_font(font);

  // The mark, in the column at the left.
  double x = box.left() + kRowPad;
  if (row.column) {
    const QPointF at(x, std::round(box.center().y() - px / 2.0));
    if (row.tick) {
      p.drawPixmap(at, tinted(icon("check"), px, ink, dpr));
    } else if (row.kind) {
      paint_kind_mark(p, QRectF(at, QSizeF(px, px)), *row.kind, small, surface);
    } else if (!row.icon.isNull()) {
      // In its own color, or the words' where the row is lit, off or dim.
      p.drawPixmap(at, lit || !row.enabled || row.dim ? tinted(row.icon, px, ink, dpr) : row.icon.pixmap(QSize(px, px), dpr));
    }
    x += column_width(row);
  }

  // From the right end in: the chevron, the keys, the chip, what tells it apart.
  double end = box.right() - kRowPad;
  if (row.opens) {
    p.drawPixmap(QPointF(end - kArrow, std::round(box.center().y() - kArrow / 2.0)), tinted(icon("chevron-right"), kArrow, lit || !row.enabled ? ink : faint, dpr));
    end -= kArrow + space(Space::L);
  }
  if (!row.caps.isEmpty()) {
    const double width = key_caps_size(row.caps, small).width();
    paint_key_caps(p, QPointF(std::round(end - width), std::round(box.center().y() - kCapHeight / 2.0)), kCapHeight, row.caps, small,
                   themed("ui.raised", on, QPalette::Button), themed("ui.control_border", on, QPalette::Mid),
                   row.enabled ? themed("ui.status_text", on, QPalette::Text) : ink);
    end -= width + space(Space::L);
  }
  if (!row.chip.isEmpty()) {
    const QFontMetrics fm(small);
    const int width = advance(small, row.chip) + 2 * space(Space::S);
    const int height = fm.height() + space(Space::XS);
    const QRectF frame(end - width, box.center().y() - height / 2.0, width, height);
    p.setPen(QPen(themed("ui.control_border", on, QPalette::Mid), metrics::hairline));
    p.setBrush(Qt::NoBrush);
    p.drawRoundedRect(frame.adjusted(0.5, 0.5, -0.5, -0.5), current_radii().small, current_radii().small);
    p.setFont(small);
    p.setPen(faint);
    p.drawText(frame, Qt::AlignCenter, row.chip);
    end -= width + space(Space::M);
  }
  if (!row.quiet.isEmpty()) {
    const int width = advance(font, row.quiet);
    p.setFont(font);
    p.setPen(faint);
    p.drawText(QRectF(end - width, box.top(), width + 1, box.height()), Qt::AlignLeft | Qt::AlignVCenter, row.quiet);
    end -= width + space(Space::L);
  }

  // The words, cut where what's at the right begins; then the note, in the room that's left.
  const Qt::TextElideMode cut = row.path ? Qt::ElideMiddle : Qt::ElideRight;
  const QFont face = words_font(row, font);
  const int room = std::max(0, static_cast<int>(end - x));
  const int full = advance(face, row.text) + metrics::hairline;
  const QRectF words(x, box.top(), std::min(room, full), box.height());
  const QString shown = full <= room ? row.text : QFontMetrics(face).elidedText(row.text, cut, room);
  paint_typed(p, words, shown, row, face, surface, on);
  p.setFont(face);
  p.setPen(ink);
  p.drawText(words, Qt::AlignLeft | Qt::AlignVCenter, shown);
  if (!row.note.isEmpty()) {
    const double from = x + std::max<double>(words.width(), note_at) + space(Space::L);
    const int left = static_cast<int>(end - from);
    if (left > 0) {
      p.setFont(font);
      p.setPen(faint);
      p.drawText(QRectF(from, box.top(), left, box.height()), Qt::AlignLeft | Qt::AlignVCenter, QFontMetrics(font).elidedText(row.note, cut, left));
    }
  }
  p.restore();
}

void paint_drop_rule(QPainter& p, const QRectF& box, const QWidget* on) {
  const double y = std::floor(box.center().y()) + metrics::hairline / 2.0;
  p.setPen(QPen(themed("ui.raised_border", on, QPalette::Mid), metrics::hairline));
  p.drawLine(QPointF(box.left() + space(Space::XS), y), QPointF(box.right() - space(Space::XS), y));
}

// --- A list's rows -----------------------------------------------------------------------------

DropRow DropRows::row_of(const QModelIndex& index) const {
  if (const QVariant held = index.data(RowRole); held.canConvert<DropRow>()) return held.value<DropRow>();
  DropRow row;
  row.text = index.data(Qt::DisplayRole).toString();
  row.icon = index.data(Qt::DecorationRole).value<QIcon>();
  row.column = !row.icon.isNull();
  return row;
}

void DropRows::paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const {
  DropRow row = row_of(index);
  row.enabled = row.enabled && (index.flags() & Qt::ItemIsEnabled) != 0;
  row.lit = (option.state & QStyle::State_Selected) != 0;
  paint_drop_row(*p, QRectF(option.rect), row, option.font, option.widget, note_at_);
}

QSize DropRows::sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const {
  return {drop_row_width(row_of(index), option.font), drop_row_height(option.font)};
}

// --- The cards of menus and combo boxes --------------------------------------------------------

namespace {

/// A combo box's choices: a tick by the one it has; a line where it has a separator.
class ComboRows final : public DropRows {
 public:
  explicit ComboRows(QComboBox* box) : DropRows(box), box_(box) {}

  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    if (separator(index)) {
      paint_drop_rule(*p, QRectF(option.rect), option.widget);
      return;
    }
    DropRows::paint(p, option, index);
  }

  [[nodiscard]] QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    if (separator(index)) return {0, 2 * space(Space::XS) + metrics::hairline};
    return DropRows::sizeHint(option, index);
  }

 protected:
  [[nodiscard]] DropRow row_of(const QModelIndex& index) const override {
    DropRow row = DropRows::row_of(index);
    row.column = true;
    row.tick = index.row() == box_->currentIndex();
    return row;
  }

 private:
  // As QComboBox::insertSeparator marks them.
  [[nodiscard]] static bool separator(const QModelIndex& index) { return index.data(Qt::AccessibleDescriptionRole).toString() == QLatin1String("separator"); }

  QComboBox* box_;
};

QRect card_of(const QWidget& w) { return floats(w) ? w.rect().marginsRemoved(kMenuShadowRoom) : w.rect(); }

QRect screen_room(const QWidget* by) {
  const QScreen* screen = by->screen() != nullptr ? by->screen() : QGuiApplication::primaryScreen();
  return screen != nullptr ? screen->availableGeometry() : QRect(QPoint(0, 0), QSize(1 << 20, 1 << 20));
}

/// The menu a submenu was opened from: the one whose lit row it is.
QMenu* opened_from(const QMenu& menu) {
  for (QObject* o : menu.menuAction()->associatedObjects()) {
    auto* parent = qobject_cast<QMenu*>(o);
    if (parent != nullptr && parent->isVisible() && parent->activeAction() == menu.menuAction()) return parent;
  }
  return nullptr;
}

/// A submenu's card over its menu's edge by a little, at the side with room for it, and its first
/// row level with the row that opened it.
QPoint beside(const QMenu& menu, const QMenu& parent) {
  const QRect over(parent.mapToGlobal(card_of(parent).topLeft()), card_of(parent).size());
  const QRect card = card_of(menu);
  const QRect room = screen_room(&parent);
  const int lap = space(Space::XS);
  int x = over.right() + 1 - lap;
  if (x + card.width() > room.right() + 1 && over.left() + lap - card.width() >= room.left()) x = over.left() + lap - card.width();
  x = std::clamp(x, room.left(), std::max(room.left(), room.right() + 1 - card.width()));
  int y = parent.mapToGlobal(parent.actionGeometry(menu.menuAction()).topLeft()).y() - drop_card_inset();
  y = std::clamp(y, room.top(), std::max(room.top(), room.bottom() + 1 - card.height()));
  return QPoint(x, y) - card.topLeft();
}

/// A combo box's list under its box, or over it where there's no room below: as wide as the box
/// or its longest choice, all its choices up to the most it shows at once.
void place_choices(QComboBox* box, QWidget* list) {
  QAbstractItemView* view = box->view();
  const QMargins around = kMenuShadowRoom + QMargins(drop_card_inset(), drop_card_inset(), drop_card_inset(), drop_card_inset());
  list->setContentsMargins(around);
  int rows = 0, height = 0, width = 0;
  for (int i = 0; i < box->count(); ++i) {
    if (const auto* flat = qobject_cast<const QListView*>(view); flat != nullptr && flat->isRowHidden(i)) continue;
    const QSize size = view->sizeHintForIndex(box->model()->index(i, box->modelColumn(), box->rootModelIndex()));
    width = std::max(width, size.width());
    if (rows++ < box->maxVisibleItems()) height += size.height();
  }
  if (rows > box->maxVisibleItems()) width += view->verticalScrollBar()->sizeHint().width();
  const QRect at(box->mapToGlobal(QPoint(0, 0)), box->size());
  const QRect room = screen_room(box);
  width = std::clamp(width + 2 * drop_card_inset(), std::min(at.width(), room.width()), room.width());
  height += 2 * drop_card_inset();
  const int below = room.bottom() + 1 - (at.bottom() + 1 + kGap), above = at.top() - kGap - room.top();
  const bool under = height <= below || below >= above;
  height = std::min(height, under ? below : above);
  const int x = std::clamp(at.left(), room.left(), std::max(room.left(), room.right() + 1 - width));
  const int y = under ? at.bottom() + 1 + kGap : at.top() - kGap - height;
  list->setGeometry(QRect(x, y, width, height).marginsAdded(kMenuShadowRoom));
}

class DropCards final : public QObject {
 public:
  explicit DropCards(QObject* parent) : QObject(parent) { qApp->installEventFilter(this); }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    const QEvent::Type type = event->type();
    if (type != QEvent::Polish && type != QEvent::Show && type != QEvent::Paint && type != QEvent::ChildAdded) return false;
    if (!watched->isWidgetType()) return false;
    auto* widget = static_cast<QWidget*>(watched);
    if (auto* menu = qobject_cast<QMenu*>(widget)) return menu_event(menu, event);
    if (widget->windowType() != Qt::Popup) return false;
    if (auto* box = qobject_cast<QComboBox*>(widget->parentWidget()); box != nullptr && widget->inherits("QComboBoxPrivateContainer")) return choices_event(box, widget, event);
    return false;
  }

 private:
  static bool menu_event(QMenu* menu, const QEvent* event) {
    if (event->type() == QEvent::Polish) {
      const bool see_through = float_on_shadow(menu);
      const QMargins inside(drop_card_inset(), drop_card_inset(), drop_card_inset(), drop_card_inset());
      menu->setContentsMargins(see_through ? kMenuShadowRoom + inside : inside);
    } else if (event->type() == QEvent::Show) {
      // Before it's on the screen. A menu shown again without being placed again stays.
      static constexpr char kPlacedAt[] = "geryon_placed_at";
      if (const QMenu* parent = opened_from(*menu)) {
        menu->move(beside(*menu, *parent));
      } else if (menu->property(kPlacedAt).toPoint() != menu->pos() || !menu->property(kPlacedAt).isValid()) {
        menu->move(menu->pos() - card_of(*menu).topLeft());
        menu->setProperty(kPlacedAt, menu->pos());
      }
    } else if (event->type() == QEvent::Paint) {
      paint_menu(*menu, static_cast<const QPaintEvent*>(event)->rect());
      return true;
    }
    return false;
  }

  static bool choices_event(QComboBox* box, QWidget* list, const QEvent* event) {
    if (event->type() == QEvent::ChildAdded) {
      float_on_shadow(list);  // as it's made: QComboBox makes its window before showing it
    } else if (event->type() == QEvent::Show) {
      // A box that draws its rows itself (one of fonts) goes on doing so.
      if (const QAbstractItemDelegate* rows = box->itemDelegate(); rows == nullptr || rows->inherits("QComboBoxDelegate") || rows->inherits("QComboMenuDelegate")) {
        box->setItemDelegate(new ComboRows(box));
      }
      static_cast<QFrame*>(list)->setFrameStyle(QFrame::NoFrame);
      place_choices(box, list);
    } else if (event->type() == QEvent::Paint) {
      paint_float_card(list, card_of(*list));
      return true;
    }
    return false;
  }
};

}  // namespace

void install_drop_cards() {
  static QPointer<DropCards> cards;
  if (cards == nullptr) cards = new DropCards(qApp);
}

void open_over(QMenu& menu, const QWidget& by) {
  menu.ensurePolished();
  const int foot = floats(menu) ? kMenuShadowRoom.bottom() + kMenuShadowRoom.top() : 0;
  menu.popup(by.mapToGlobal(QPoint(0, foot - kGap - menu.sizeHint().height())));
}

// --- DropList ----------------------------------------------------------------------------------

namespace {

class DropModel final : public QAbstractListModel {
 public:
  using QAbstractListModel::QAbstractListModel;
  std::vector<DropRow> rows;

  void set(std::vector<DropRow> next) {
    beginResetModel();
    rows = std::move(next);
    endResetModel();
  }
  [[nodiscard]] int rowCount(const QModelIndex& parent) const override { return parent.isValid() ? 0 : static_cast<int>(rows.size()); }
  [[nodiscard]] QVariant data(const QModelIndex& index, int role) const override {
    if (!index.isValid() || index.row() >= static_cast<int>(rows.size())) return {};
    const DropRow& row = rows[static_cast<std::size_t>(index.row())];
    if (role == Qt::DisplayRole) return row.text;
    if (role == DropRows::RowRole) return QVariant::fromValue(row);
    return {};
  }
};

}  // namespace

DropList::DropList(QWidget* owner) : QWidget(owner, Qt::ToolTip | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint), owner_(owner) {
  setObjectName(QStringLiteral("DropList"));
  setAttribute(Qt::WA_ShowWithoutActivating);
  setFocusPolicy(Qt::NoFocus);
  float_on_shadow(this);
  auto* column = new QVBoxLayout(this);
  const int inset = drop_card_inset();
  column->setContentsMargins(kMenuShadowRoom + QMargins(inset, inset, inset, inset));
  view_ = new QListView(this);
  view_->setObjectName(QStringLiteral("DropListRows"));
  view_->setFrameShape(QFrame::NoFrame);
  view_->setFocusPolicy(Qt::NoFocus);
  view_->setModel(new DropModel(view_));
  view_->setItemDelegate(new DropRows(view_));
  view_->setUniformItemSizes(true);
  view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  view_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  view_->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
  view_->setMouseTracking(true);
  column->addWidget(view_);
  connect(view_, &QListView::clicked, this, [this](const QModelIndex& index) { Q_EMIT taken(index.row()); });
  hide();
}

void DropList::set_rows(std::vector<DropRow> rows) { static_cast<DropModel*>(view_->model())->set(std::move(rows)); }

const std::vector<DropRow>& DropList::rows() const { return static_cast<const DropModel*>(view_->model())->rows; }

int DropList::current() const { return view_->currentIndex().isValid() ? view_->currentIndex().row() : -1; }

void DropList::set_current(int row) {
  if (row < 0 || row >= static_cast<int>(rows().size())) {
    view_->selectionModel()->clear();
    return;
  }
  const QModelIndex index = view_->model()->index(row, 0);
  view_->selectionModel()->setCurrentIndex(index, QItemSelectionModel::ClearAndSelect);
  view_->scrollTo(index);
}

void DropList::open(const QRect& at, int least) {
  if (owner_ == nullptr || rows().empty()) {
    hide();
    return;
  }
  setFont(owner_->font());
  view_->setFont(owner_->font());
  const int inset = drop_card_inset();
  const int shown = std::min<int>(kMostRows, static_cast<int>(rows().size()));
  int width = 0;
  for (const DropRow& row : rows()) width = std::max(width, drop_row_width(row, view_->font()));
  if (shown < static_cast<int>(rows().size())) width += view_->verticalScrollBar()->sizeHint().width();
  const QRect room = screen_room(owner_);
  width = std::min({std::max(width + 2 * inset, least), std::max(kMostWidth, least), room.width()});
  int height = shown * drop_row_height(view_->font()) + 2 * inset;
  const int below = room.bottom() + 1 - (at.bottom() + 1 + kGap), above = at.top() - kGap - room.top();
  const bool under = height <= below || below >= above;
  height = std::min(height, under ? below : above);
  const int x = std::clamp(at.left(), room.left(), std::max(room.left(), room.right() + 1 - width));
  setGeometry(QRect(x, under ? at.bottom() + 1 + kGap : at.top() - kGap - height, width, height).marginsAdded(kMenuShadowRoom));
  if (!isVisible()) {
    pointer_ = QCursor::pos();
    show();
  }
  raise();
}

void DropList::open_at_word(const QRect& at) {
  const bool column = !rows().empty() && rows().front().column;
  open(at.translated(-(drop_card_inset() + kRowPad + (column ? icon_px(IconSize::Row) + space(Space::S) : 0)), 0));
}

bool DropList::take_key(const QKeyEvent* key) {
  if (!isVisible() || (key->modifiers() & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier)) != 0) return false;
  const int last = static_cast<int>(rows().size()) - 1;
  const int page = std::max(1, view_->viewport()->height() / std::max(1, drop_row_height(view_->font())) - 1);
  switch (key->key()) {
    case Qt::Key_Down: set_current(current() >= last ? 0 : current() + 1); return true;
    case Qt::Key_Up: set_current(current() <= 0 ? last : current() - 1); return true;
    case Qt::Key_PageDown: set_current(std::min(last, std::max(0, current()) + page)); return true;
    case Qt::Key_PageUp: set_current(std::max(0, current() - page)); return true;
    case Qt::Key_Escape: hide(); return true;
    case Qt::Key_Return:
    case Qt::Key_Enter:
    case Qt::Key_Tab:
      if (current() < 0 || (key->modifiers() & Qt::ShiftModifier) != 0) return false;
      Q_EMIT taken(current());
      return true;
    default: return false;
  }
}

bool DropList::eventFilter(QObject* watched, QEvent* event) {
  if (watched == view_->viewport()) {
    // The row under the pointer is lit once the pointer moves, not as the list opens under it.
    if (event->type() == QEvent::MouseMove) {
      const auto* mouse = static_cast<QMouseEvent*>(event);
      if (mouse->globalPosition().toPoint() == pointer_) return true;
      pointer_ = mouse->globalPosition().toPoint();
      if (const QModelIndex index = view_->indexAt(mouse->position().toPoint()); index.isValid()) {
        view_->selectionModel()->setCurrentIndex(index, QItemSelectionModel::ClearAndSelect);
      }
    }
    return false;
  }
  // It goes with what it's for: a press elsewhere, the field's window moved, resized or left.
  const QEvent::Type type = event->type();
  if (type == QEvent::MouseButtonPress && watched->isWidgetType()) {
    const auto* on = static_cast<QWidget*>(watched);
    if (on != owner_ && on->window() != this) hide();
  } else if ((type == QEvent::Move || type == QEvent::Resize || type == QEvent::WindowDeactivate || type == QEvent::Hide) && owner_ != nullptr &&
             watched == owner_->window()) {
    hide();
  }
  return false;
}

void DropList::paintEvent(QPaintEvent*) { paint_float_card(this, card_of(*this)); }

void DropList::showEvent(QShowEvent* event) {
  qApp->installEventFilter(this);
  QWidget::showEvent(event);
}

void DropList::hideEvent(QHideEvent* event) {
  qApp->removeEventFilter(this);
  QWidget::hideEvent(event);
}

// --- Completions -------------------------------------------------------------------------------

std::vector<int> best_matches(const QString& typed, const QStringList& names, int most) {
  std::vector<int> out;
  if (typed.isEmpty()) {
    for (int i = 0; i < static_cast<int>(names.size()) && i < most; ++i) out.push_back(i);
    return out;
  }
  std::vector<std::tuple<int, qsizetype, int>> found;
  for (int i = 0; i < static_cast<int>(names.size()); ++i) {
    const QStringView name = names[i];
    qsizetype at = name.indexOf(typed, 0, Qt::CaseInsensitive);
    if (at < 0) continue;
    const QStringView last = name.mid(name.lastIndexOf(QLatin1Char('/')) + 1);
    int level = 4;
    if (name == typed || last == typed) {
      level = 0;
    } else if (name.compare(typed, Qt::CaseInsensitive) == 0 || last.compare(typed, Qt::CaseInsensitive) == 0) {
      level = 1;
    } else if (at == 0 || last.startsWith(typed, Qt::CaseInsensitive)) {
      level = 2;
    } else {
      // A word in it that starts so: after a sign, or a capital after a small letter.
      for (; at > 0 && level > 3; at = name.indexOf(typed, at + 1, Qt::CaseInsensitive)) {
        if (!name[at - 1].isLetterOrNumber() || (name[at].isUpper() && name[at - 1].isLower())) level = 3;
      }
    }
    found.emplace_back(level, last.size(), i);
  }
  const auto best = found.begin() + static_cast<std::ptrdiff_t>(std::min<std::size_t>(found.size(), static_cast<std::size_t>(most)));
  std::partial_sort(found.begin(), best, found.end());
  for (auto it = found.begin(); it != best; ++it) out.push_back(std::get<2>(*it));
  return out;
}

Completions::Completions(QLineEdit* field, QStringList names, Takes takes)
    : QObject(field), field_(field), list_(new DropList(field)), names_(std::move(names)), takes_(takes) {
  delete of(field);
  setObjectName(QStringLiteral("Completions"));
  field->setCompleter(nullptr);
  field->installEventFilter(this);
  connect(field, &QLineEdit::textEdited, this, [this] {
    if (!taking_) refresh(false);
  });
  connect(list_, &DropList::taken, this, &Completions::take);
}

Completions::Completions(QComboBox* box) : Completions(box->lineEdit(), {}) {
  box->setCompleter(nullptr);
  const auto read = [this, box] {
    QStringList names;
    for (int i = 0; i < box->count(); ++i) names << box->itemText(i);
    set_names(std::move(names));
  };
  read();
  connect(box->model(), &QAbstractItemModel::rowsInserted, this, read);
  connect(box->model(), &QAbstractItemModel::rowsRemoved, this, read);
  connect(box->model(), &QAbstractItemModel::modelReset, this, read);
  connect(this, &Completions::taken, box, [box](const QString& name) {
    if (const int at = box->findText(name); at >= 0) box->setCurrentIndex(at);
  });
}

Completions* Completions::of(const QLineEdit* field) {
  return field != nullptr ? field->findChild<Completions*>(QStringLiteral("Completions"), Qt::FindDirectChildrenOnly) : nullptr;
}

void Completions::set_names(QStringList names) {
  names_ = std::move(names);
  if (list_->isVisible()) refresh(false);
}

void Completions::close() { list_->hide(); }

void Completions::offer(const QStringList& names) {
  if (!field_->hasFocus() || names.isEmpty()) return close();
  show_rows(names, field_->text(), takes_ == Takes::Listed ? 0 : -1);
}

bool Completions::whole(const QString& name) const {
  const QString typed = field_->text().trimmed();
  if (name.compare(typed, Qt::CaseInsensitive) == 0) return true;
  // A path's last part names it, where it's the only one called that.
  const auto called = [&typed](const QString& path) { return QStringView(path).mid(path.lastIndexOf(QLatin1Char('/')) + 1).compare(typed, Qt::CaseInsensitive) == 0; };
  return called(name) && std::ranges::count_if(names_, called) == 1;
}

void Completions::refresh(bool all) {
  const QString typed = field_->text().trimmed();
  if (typed.isEmpty() && !all) return close();
  // Down in a field that holds one of the names already offers the others with it.
  const bool chosen = all && names_.contains(typed, Qt::CaseInsensitive);
  QStringList shown;
  for (const int i : best_matches(chosen ? QString() : typed, names_)) shown << names_[i];
  // What's typed whole and nothing beside it: there's nothing to choose.
  if (shown.isEmpty() || (!all && shown.size() == 1 && shown.front() == typed)) return close();
  int lit = takes_ == Takes::Listed || all ? 0 : -1;
  if (chosen) {
    const auto same = std::ranges::find_if(shown, [&typed](const QString& name) { return name.compare(typed, Qt::CaseInsensitive) == 0; });
    lit = same != shown.end() ? static_cast<int>(same - shown.begin()) : 0;
  }
  // A name typed in full is the one lit, though its path may come first ("/uint", "uint").
  if (!chosen && lit == 0) lit = static_cast<int>(std::max<qsizetype>(0, shown.indexOf(typed)));
  show_rows(shown, chosen ? QString() : typed, lit);
}

void Completions::show_rows(const QStringList& names, const QString& typed, int lit) {
  std::vector<DropRow> rows;
  rows.reserve(static_cast<std::size_t>(names.size()));
  for (const QString& name : names) {
    DropRow row;
    row.text = name;
    row.column = false;
    row.code = code_;
    row.path = name.contains(QLatin1Char('/'));
    row.typed = typed;
    if (about_) about_(row);
    rows.push_back(std::move(row));
  }
  list_->set_rows(std::move(rows));
  list_->set_current(lit);
  // In an editable combo box, under the box rather than the line in it.
  const QWidget* under = qobject_cast<QComboBox*>(field_->parentWidget()) != nullptr ? field_->parentWidget() : field_;
  list_->open(QRect(under->mapToGlobal(QPoint(0, 0)), under->size()), under->width());
  field_->installEventFilter(this);  // before the field's form, which takes Enter too
}

void Completions::take(int row) {
  if (row < 0 || row >= static_cast<int>(list_->rows().size())) return;
  const QString name = list_->rows()[static_cast<std::size_t>(row)].text;
  taking_ = true;
  field_->selectAll();
  field_->insert(name);
  taking_ = false;
  close();
  Q_EMIT taken(name);
}

bool Completions::eventFilter(QObject* watched, QEvent* event) {
  if (watched != field_) return false;
  switch (event->type()) {
    case QEvent::ShortcutOverride:
    case QEvent::KeyPress: {
      auto* key = static_cast<QKeyEvent*>(event);
      if (!list_->isVisible()) {
        if (event->type() != QEvent::KeyPress || key->key() != Qt::Key_Down || (key->modifiers() & ~Qt::KeypadModifier) != 0) return false;
        refresh(true);
        return list_->isVisible();
      }
      const bool enter = key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter;
      const bool takes = enter || key->key() == Qt::Key_Tab;
      if (event->type() == QEvent::ShortcutOverride) {
        // The list's keys aren't a command's while it shows.
        const bool ours = takes || key->key() == Qt::Key_Escape || key->key() == Qt::Key_Up || key->key() == Qt::Key_Down || key->key() == Qt::Key_PageUp || key->key() == Qt::Key_PageDown;
        if (ours) event->accept();
        return ours;
      }
      if (takes && (list_->current() < 0 || whole(list_->rows()[static_cast<std::size_t>(list_->current())].text))) {
        close();  // nothing to take: the key is the form's
        return false;
      }
      return list_->take_key(key);
    }
    case QEvent::FocusOut:
    case QEvent::Hide: close(); return false;
    default: return false;
  }
}

Completions* complete_types(QLineEdit* field, QStringList names, const program::DataTypeManager* types) {
  struct About {
    Kind kind;
    int bytes;
  };
  auto known = std::make_shared<QHash<QString, About>>();
  if (types != nullptr) {
    for (const program::DataTypeRecord* t : types->listed()) {
      const program::TypeKind kind = program::type_kind(t->id);
      const About about{kind == program::TypeKind::Composite     ? Kind::Struct
                        : kind == program::TypeKind::Enum        ? Kind::Enum
                        : kind == program::TypeKind::FunctionDef ? Kind::Function
                                                                 : Kind::Type,
                        kind == program::TypeKind::FunctionDef ? 0 : types->length(t->id)};
      known->insert(QString::fromStdString(t->name), about);
      known->insert(QString::fromStdString(types->path(t->id)), about);
    }
  }
  auto* list = new Completions(field, std::move(names));
  list->set_code(true);
  list->set_about([known](DropRow& row) {
    row.column = true;
    row.kind = Kind::Type;
    const auto it = known->constFind(row.text);
    if (it == known->constEnd()) return;
    row.kind = it->kind;
    if (it->bytes > 0) row.quiet = it->bytes == 1 ? QObject::tr("1 byte") : QObject::tr("%1 bytes").arg(it->bytes);
  });
  return list;
}

}  // namespace geryon::ui
