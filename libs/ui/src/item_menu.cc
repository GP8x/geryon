#include "geryon/ui_core/keymap.hh"
#include "geryon/ui/item_menu.hh"

#include <QAbstractButton>
#include <QApplication>
#include <QKeyEvent>
#include <QPainter>
#include <QPixmap>
#include <QPaintEvent>
#include <QScreen>
#include <QStyleOptionMenuItem>
#include <QTimer>
#include <QWidgetAction>

#include <algorithm>
#include <cmath>
#include <map>
#include <set>

#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "theme/shadow.hh"

namespace geryon::ui {

namespace {

// The menu's measures, in logical pixels.
constexpr int kCapHeight = 19;   // the one cap of a row's keys
constexpr int kLeastWidth = 160; // of a menu's rows
constexpr int kItemWidth = 260;  // of the rows of a menu on an item, under its row of icons
constexpr int kCellWidth = 36;   // a quick icon's cell
constexpr int kCellHeight = 30;
constexpr int kCellGap = 2;
constexpr int kTipGap = 3;       // between a quick icon's tip and the menu
constexpr int kHeadingPad = 10;  // a heading starts where the icons do

/// A one-color icon in `color`.
QPixmap tinted(const QIcon& icon, int px, const QColor& color, qreal dpr) {
  QPixmap pm = icon.pixmap(QSize(px, px), dpr);
  if (pm.isNull()) return pm;
  QPainter p(&pm);
  p.setCompositionMode(QPainter::CompositionMode_SourceIn);
  p.fillRect(QRect(QPoint(0, 0), pm.size()), color);
  return pm;
}

/// Words without the mnemonic's &.
QString plain(QString t) {
  t.replace(QStringLiteral("&&"), QStringLiteral("\x01"));
  t.remove(QLatin1Char('&'));
  t.replace(QLatin1Char('\x01'), QLatin1Char('&'));
  return t;
}

QColor themed(std::string_view token, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return w->palette().color(fallback);
}

/// The icon a submenu's row has, by the name the lists give it.
QIcon submenu_icon(const QString& name) {
  static const std::map<QString, std::string_view> kIcons = {
      {QStringLiteral("Highlight"), "highlighter"},       {QStringLiteral("Copy"), "copy"},
      {QStringLiteral("Copy As"), "clipboard-copy"},      {QStringLiteral("Select"), "square-dashed-mouse-pointer"},
      {QStringLiteral("Convert"), "binary"},              {QStringLiteral("Define"), "brackets"},
      {QStringLiteral("Translate"), "languages"},         {QStringLiteral("Program Highlight"), "highlighter"},
      {QStringLiteral("Open and Close"), "chevrons-up-down"}, {QStringLiteral("P-code Graphs"), "workflow"},
  };
  const auto it = kIcons.find(name);
  return it != kIcons.end() ? icon(it->second) : QIcon();
}

/// The actions under a menu, its submenus' included.
int count_actions(const QMenu& menu) {
  int n = 0;
  for (const QAction* a : menu.actions()) {
    if (a->isSeparator()) continue;
    n += a->menu() != nullptr ? count_actions(*a->menu()) : 1;
  }
  return n;
}

/// Name and keys of the quick icon pointed at, above the menu: a window of its own, so it can
/// stand outside the menu's frame.
class QuickTip : public QWidget {
 public:
  QuickTip(QString title, QStringList caps) : QWidget(nullptr, Qt::ToolTip | Qt::FramelessWindowHint), title_(std::move(title)), caps_(std::move(caps)) {
    setObjectName(QStringLiteral("QuickTip"));
    setAttribute(Qt::WA_TranslucentBackground);
    setAttribute(Qt::WA_ShowWithoutActivating);
    setAttribute(Qt::WA_TransparentForMouseEvents);
    setAttribute(Qt::WA_DeleteOnClose);
    setFont(role_font(TextRole::Small, font()));
    const QFontMetricsF fm(font());
    double w = fm.horizontalAdvance(title_) + 2 * space(Space::S) + 2 * metrics::hairline;
    if (!caps_.isEmpty()) w += fm.horizontalAdvance(QLatin1Char(' ')) + key_caps_size(caps_, caps_font()).width();
    // 3 above and below the words and the cap, in a hairline border.
    const double inner = std::max(fm.height(), caps_.isEmpty() ? 0.0 : static_cast<double>(kCapHeight));
    resize(static_cast<int>(std::ceil(w)), static_cast<int>(std::ceil(inner)) + 2 * kTipGap + 2 * metrics::hairline);
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const double half = metrics::hairline / 2;
    const double r = current_radii().small;
    p.setPen(QPen(themed("ui.control_border", this, QPalette::Mid), metrics::hairline));
    p.setBrush(themed("ui.floating", this, QPalette::Window));
    p.drawRoundedRect(QRectF(rect()).adjusted(half, half, -half, -half), r, r);
    const QRectF inner = QRectF(rect()).adjusted(space(Space::S) + metrics::hairline, 0, -space(Space::S) - metrics::hairline, 0);
    p.setPen(themed("ui.bright_text", this, QPalette::BrightText));
    p.setFont(font());
    p.drawText(inner, Qt::AlignLeft | Qt::AlignVCenter, title_);
    if (!caps_.isEmpty()) {
      const QSizeF size = key_caps_size(caps_, caps_font());
      paint_key_caps(p, QPointF(std::round(inner.right() - size.width()), std::round(inner.center().y() - kCapHeight / 2.0)), kCapHeight, caps_, caps_font(),
                     themed("ui.raised", this, QPalette::Button), themed("ui.control_border", this, QPalette::Mid), themed("ui.status_text", this, QPalette::Text));
    }
  }

 private:
  [[nodiscard]] QFont caps_font() const { return role_font(TextRole::Small, font()); }
  QString title_;
  QStringList caps_;
};

/// A submenu being filled, and whether a separator waits for its next row.
struct Node {
  ItemMenu* menu = nullptr;
  bool separator = false;
  std::map<QString, Node> children;
};

}  // namespace

std::string_view item_kind_name(ItemKind kind) {
  switch (kind) {
    case ItemKind::None: return "";
    case ItemKind::Function: return "function";
    case ItemKind::Reference: return "reference";
    case ItemKind::Label: return "label";
    case ItemKind::Variable: return "variable";
    case ItemKind::Constant: return "constant";
    case ItemKind::Instruction: return "instruction";
    case ItemKind::Data: return "data";
    case ItemKind::Undefined: return "undefined";
    case ItemKind::Type: return "type";
    case ItemKind::Field: return "field";
    case ItemKind::Comment: return "comment";
    case ItemKind::Selection: return "selection";
  }
  return "";
}

const settings::Key<settings::StringList>& item_menu_key(ItemKind kind) {
  switch (kind) {
    case ItemKind::None: return keys::menu_item_line;
    case ItemKind::Function: return keys::menu_item_function;
    case ItemKind::Reference: return keys::menu_item_reference;
    case ItemKind::Label: return keys::menu_item_label;
    case ItemKind::Variable: return keys::menu_item_variable;
    case ItemKind::Constant: return keys::menu_item_constant;
    case ItemKind::Instruction: return keys::menu_item_instruction;
    case ItemKind::Data: return keys::menu_item_data;
    case ItemKind::Undefined: return keys::menu_item_undefined;
    case ItemKind::Type: return keys::menu_item_type;
    case ItemKind::Field: return keys::menu_item_field;
    case ItemKind::Comment: return keys::menu_item_comment;
    case ItemKind::Selection: return keys::menu_item_selection;
  }
  return keys::menu_item_all;
}

// --- ItemMenu ----------------------------------------------------------------------------------

ItemMenu::ItemMenu(QWidget* parent) : QMenu(parent) {}

ItemMenu::ItemMenu(const QString& title, QWidget* parent) : QMenu(title, parent) {}

ItemMenu* ItemMenu::addMenu(const QString& title) {
  auto* menu = new ItemMenu(title, this);
  addAction(menu->menuAction());
  return menu;
}

ItemMenu* ItemMenu::addMenu(const QIcon& icon, const QString& title) {
  ItemMenu* menu = addMenu(title);
  menu->setIcon(icon);
  return menu;
}

ItemMenu::Icons ItemMenu::icons() const {
  // A submenu goes by the menu it's in.
  for (const QWidget* w = this; w != nullptr; w = w->parentWidget()) {
    if (const auto* menu = qobject_cast<const ItemMenu*>(w); menu != nullptr && menu->icons_ == Icons::OnButtons) return Icons::OnButtons;
  }
  return Icons::All;
}

QStringList ItemMenu::caps_of(const QAction* action) {
  // One cap for the keys pressed together ("Ctrl L").
  const auto one = [](const QKeySequence& keys) { return QStringList{KeyCaps::caps(keys).join(QLatin1Char(' ')).simplified()}; };
  if (!action->shortcut().isEmpty()) return one(action->shortcut());
  const QVariant shown = action->property("shown_keys");
  if (shown.canConvert<QKeySequence>()) {
    const auto keys = shown.value<QKeySequence>();
    if (!keys.isEmpty()) return one(keys);
  }
  return {};
}

int ItemMenu::rows_width() const {
  if (rows_width_ < 0) {
    rows_width_ = kLeastWidth;
    for (const QAction* a : actions()) {
      if (a->isVisible() && !a->isSeparator() && qobject_cast<const QWidgetAction*>(a) == nullptr) rows_width_ = std::max(rows_width_, drop_row_width(menu_row(*this, *a), font()));
    }
  }
  return rows_width_;
}

void ItemMenu::actionEvent(QActionEvent* event) {
  rows_width_ = -1;
  QMenu::actionEvent(event);
}

void ItemMenu::changeEvent(QEvent* event) {
  rows_width_ = -1;
  QMenu::changeEvent(event);
}

// --- Any menu's look ---------------------------------------------------------------------------

namespace {

/// The room QMenu adds to its rows for the keys it would write as text: it can't be asked not to.
/// (Where the desktop hides keys in context menus it may add none; then none is taken off.)
int keys_column(const QMenu& menu) {
  const QFontMetrics fm(menu.font());
  int width = 0;
  for (const QAction* a : menu.actions()) {
    if (a->isSeparator() || !a->isVisible()) continue;
    if (const qsizetype tab = a->text().indexOf(QLatin1Char('\t')); tab >= 0) {
      width = std::max(width, fm.horizontalAdvance(a->text().mid(tab + 1)));
    } else if (!a->shortcut().isEmpty() && a->isShortcutVisibleInContextMenu()) {
      width = std::max(width, fm.horizontalAdvance(a->shortcut().toString(QKeySequence::NativeText)));
    }
  }
  return width;
}

}  // namespace

namespace {

/// Whether an action is a button somewhere too: of a bar, or marked as one.
bool on_button(const QAction& action) {
  if (action.property(ItemMenu::kOnButton).toBool()) return true;
  const QList<QObject*> places = action.associatedObjects();
  return std::ranges::any_of(places, [](const QObject* o) { return qobject_cast<const QAbstractButton*>(o) != nullptr; });
}

/// Whether a menu's rows show their icons. In a submenu all that could have one do, or none does:
/// a list of formats or places with an icon here and there reads as two lists.
bool shows_icons(const QMenu& menu) {
  if (qobject_cast<const QMenu*>(menu.parentWidget()) == nullptr) return true;
  const QList<QAction*> actions = menu.actions();
  return std::ranges::all_of(actions, [](const QAction* a) {
    return a->isSeparator() || !a->isVisible() || a->isCheckable() || !a->icon().isNull() || (a->menu() != nullptr && !a->menu()->icon().isNull());
  });
}

}  // namespace

DropRow menu_row(const QMenu& menu, const QAction& action) {
  DropRow row;
  const auto* ours = qobject_cast<const ItemMenu*>(&menu);
  const QString text = action.text();
  const qsizetype tab = text.indexOf(QLatin1Char('\t'));
  row.text = plain(tab < 0 ? text : text.left(tab));
  row.caps = ItemMenu::caps_of(&action);
  if (tab >= 0) {
    // After a tab the toolkit's own menus have their keys, ours what tells the row apart.
    if (ours != nullptr) row.quiet = text.mid(tab + 1);
    else if (row.caps.isEmpty()) row.caps = {QString(text.mid(tab + 1)).replace(QLatin1Char('+'), QLatin1Char(' '))};
  }
  // Under a submenu of its own word a row needn't say it again: Select, then Function.
  if (const QString title = plain(menu.title()); !title.isEmpty() && qobject_cast<const QMenu*>(menu.parentWidget()) != nullptr && row.text.startsWith(title)) {
    const QString rest = row.text.mid(title.size());
    if (rest.startsWith(QLatin1Char(' ')) || rest.startsWith(QLatin1String(": "))) row.text = rest.mid(rest.indexOf(QLatin1Char(' ')) + 1);
  }
  const bool dim = action.menu() != nullptr && action.menu()->property("quiet").toBool();
  row.tick = action.isCheckable() && action.isChecked();
  if (!action.isCheckable() && action.isIconVisibleInMenu() && (ours == nullptr || (ours->icons() == ItemMenu::Icons::All ? shows_icons(menu) : on_button(action)))) {
    row.icon = action.icon().isNull() && action.menu() != nullptr ? action.menu()->icon() : action.icon();
  }
  row.opens = action.menu() != nullptr && !dim;
  row.dim = dim;
  row.enabled = action.isEnabled() && CommandRegistry::why_off(&action).isEmpty();
  row.lit = menu.activeAction() == &action;
  return row;
}

QSize menu_row_size(const QMenu& menu, const QStyleOptionMenuItem& option) {
  if (option.menuItemType == QStyleOptionMenuItem::Separator) {
    if (option.text.isEmpty()) return {metrics::hairline, 2 * space(Space::XS) + metrics::hairline};
    return {metrics::hairline, QFontMetrics(role_font(TextRole::Small, menu.font())).height() + space(Space::S) + space(Space::XS)};  // a heading
  }
  int width = 0;
  if (const auto* ours = qobject_cast<const ItemMenu*>(&menu)) {
    width = ours->rows_width();
  } else {
    for (const QAction* a : menu.actions()) {
      if (a->isVisible() && !a->isSeparator()) width = std::max(width, drop_row_width(menu_row(menu, *a), menu.font()));
    }
  }
  return {std::max(1, width - keys_column(menu)), drop_row_height(menu.font())};
}

void paint_menu(QMenu& menu, const QRect& dirty) {
  const QRect inside = menu.rect().marginsRemoved(menu.contentsMargins());
  const int inset = drop_card_inset();
  paint_float_card(&menu, inside.adjusted(-inset, -inset, inset, inset));
  // More above or below than the screen has room for: a chevron there, where the pointer scrolls.
  const QList<QAction*> actions = menu.actions();
  int top = inside.bottom(), bottom = inside.top();
  for (QAction* a : actions) {
    const QRect at = a->isVisible() ? menu.actionGeometry(a) : QRect();
    if (at.isEmpty()) continue;
    top = std::min(top, at.top());
    bottom = std::max(bottom, at.bottom());
  }
  const int strip = menu.style()->pixelMetric(QStyle::PM_MenuScrollerHeight, nullptr, &menu);
  const bool above = top < inside.top(), below = bottom > inside.bottom();
  const QRect rows = inside.adjusted(0, above ? strip : 0, 0, below ? -strip : 0);
  QPainter p(&menu);
  p.setRenderHint(QPainter::Antialiasing);
  const qreal dpr = menu.devicePixelRatioF();
  const int px = icon_px(IconSize::Chip);
  const QColor quiet = themed("ui.placeholder_text", &menu, QPalette::PlaceholderText);
  const auto more = [&](const char* glyph, int y) {
    p.drawPixmap(QPointF(inside.center().x() - px / 2.0, y + (strip - px) / 2.0), tinted(icon(glyph), px, quiet, dpr));
  };
  if (above) more("chevron-up", inside.top());
  if (below) more("chevron-down", inside.bottom() + 1 - strip);
  p.setClipRect(rows);
  for (QAction* a : actions) {
    const QRect at = a->isVisible() ? menu.actionGeometry(a) : QRect();
    if (at.isEmpty()) continue;
    if (const auto* held = qobject_cast<const QWidgetAction*>(a)) {
      QWidget* w = held->defaultWidget();
      if (w == nullptr) continue;
      // Scrolled away, it isn't over the chevron or out of the card.
      const QRect seen = rows.intersected(at).translated(-at.topLeft());
      if (seen.size() == at.size()) w->clearMask();
      else w->setMask(seen);
      if (qobject_cast<const QuickRow*>(w) != nullptr) {
        // The quick row's rule, from border to border, its padding under the icons.
        const double y = at.top() + kCellHeight + space(Space::XS) + metrics::hairline / 2.0;
        p.setClipping(false);
        p.setPen(QPen(themed("ui.raised_border", &menu, QPalette::Mid), metrics::hairline));
        if (y > rows.top()) p.drawLine(QPointF(inside.left() - inset + metrics::hairline, y), QPointF(inside.right() + inset, y));
        p.setClipping(true);
      }
      continue;
    }
    if (!at.intersects(dirty)) continue;
    if (a->isSeparator()) {
      if (a->text().isEmpty()) {
        paint_drop_rule(p, QRectF(at), &menu);
      } else {
        p.setFont(role_font(TextRole::Small, menu.font()));
        p.setPen(quiet);
        p.drawText(QRectF(at).adjusted(kHeadingPad, 0, -kHeadingPad, -space(Space::XS) / 2.0), Qt::AlignLeft | Qt::AlignBottom, plain(a->text()));
      }
      continue;
    }
    paint_drop_row(p, QRectF(at), menu_row(menu, *a), menu.font(), &menu);
  }
}

// --- Filling one -------------------------------------------------------------------------------

void fill_item_menu(ItemMenu& menu, const settings::StringList& kind, const settings::StringList& all, const ItemMenuSource& source,
                    const QList<QAction*>& extra) {
  // The first of an entry's alternatives that is the view's command.
  const auto resolve = [&](const QString& entry) -> std::pair<QString, QAction*> {
    for (const QString& written : entry.split(QLatin1Char('|'), Qt::SkipEmptyParts)) {
      // By the id it has now: a list may name it by one it had.
      const std::string named = written.toStdString();
      const std::string_view current = current_command_id(named);
      const QString id = QString::fromUtf8(current.data(), static_cast<qsizetype>(current.size()));
      if (source.ours && !source.ours(id)) continue;
      if (QAction* a = source.commands != nullptr ? source.commands->action(id) : nullptr) return {id, a};
    }
    return {{}, nullptr};
  };
  menu.ensurePolished();  // its card's margins
  const QMargins around = menu.contentsMargins();
  menu.setMinimumWidth(kItemWidth + around.left() + around.right());
  Node top{&menu, false, {}};
  auto* more_menu = new ItemMenu(&menu);
  more_menu->setIcon(icon("ellipsis"));
  more_menu->setProperty("quiet", true);  // the long tail: its row dim, with no chevron
  Node more{more_menu, false, {}};
  std::vector<QString> quick;
  std::set<QString> seen;
  for (const settings::StringList* list : {&kind, &all}) {
    for (const std::string& raw : *list) {
      QStringList parts = QString::fromStdString(raw).split(QLatin1Char('/'));
      if (parts.size() > 1 && parts.front() == QLatin1String("Quick")) {
        quick.push_back(parts.mid(1).join(QLatin1Char('/')));
        continue;
      }
      Node* node = &top;
      if (parts.size() > 1 && parts.front() == QLatin1String("More")) {
        node = &more;
        parts.removeFirst();
      }
      const QString last = parts.takeLast();
      if (last == QLatin1String("-")) {
        // A separator only where something already is, before what comes next there.
        for (const QString& name : parts) {
          const auto it = node->children.find(name);
          if (it == node->children.end()) {
            node = nullptr;
            break;
          }
          node = &it->second;
        }
        if (node != nullptr) node->separator = !node->menu->actions().isEmpty();
        continue;
      }
      const auto [id, action] = resolve(last);
      if (action == nullptr || (source.applies && !source.applies(id)) || !seen.insert(id).second) continue;
      for (const QString& name : parts) {
        Node& child = node->children[name];
        if (child.menu == nullptr) {
          if (node->separator) node->menu->addSeparator();
          node->separator = false;
          child.menu = new ItemMenu(name, node->menu);
          child.menu->setIcon(submenu_icon(name));
          node->menu->addMenu(child.menu);
        }
        node = &child;
      }
      if (node->separator) node->menu->addSeparator();
      node->separator = false;
      node->menu->addAction(action);
    }
  }
  if (!extra.isEmpty()) {
    menu.addSeparator();
    menu.addActions(extra);
  }
  if (const int n = count_actions(*more_menu); n > 0) {
    more_menu->setTitle(QCoreApplication::translate("geryon::ui::ItemMenu", "More Actions (%n)", nullptr, n));
    menu.addSeparator();
    menu.addMenu(more_menu);
  } else {
    delete more_menu;
  }

  // The row of icons, on top.
  std::vector<QuickRow::Item> items;
  for (const QString& entry : quick) {
    QuickRow::Item item;
    if (const auto [id, action] = resolve(entry); action != nullptr) {
      item.action = action;
      item.menu = action->menu();
      item.title = action->text().remove(QLatin1Char('&'));
      item.ai = id == QLatin1String("ai.actions");
      item.icon = item.ai ? icon("sparkles", "ai.unreviewed") : action->icon();
      item.caps = ItemMenu::caps_of(action);
      item.enabled = action->isEnabled() && (!source.applies || source.applies(id)) && CommandRegistry::why_off(action).isEmpty();
    } else if (const auto sub = top.children.find(entry); sub != top.children.end()) {
      // One of this menu's submenus (Copy As, Define): it opens below the icon.
      item.menu = sub->second.menu;
      item.title = entry;
      item.icon = sub->second.menu->icon();
    } else {
      continue;
    }
    items.push_back(std::move(item));
  }
  if (!items.empty()) {
    auto* row = new QWidgetAction(&menu);
    row->setDefaultWidget(new QuickRow(&menu, std::move(items)));
    QAction* first = menu.actions().isEmpty() ? nullptr : menu.actions().front();
    menu.insertAction(first, row);  // the menu draws the rule under it
  }
}

// --- QuickRow ----------------------------------------------------------------------------------

QuickRow::QuickRow(QMenu* menu, std::vector<Item> items) : menu_(menu), items_(std::move(items)) {
  setObjectName(QStringLiteral("QuickRow"));
  setMouseTracking(true);
  setFocusPolicy(Qt::StrongFocus);
  setAttribute(Qt::WA_Hover);
  QStringList names;
  for (const Item& item : items_) names << item.title;
  setAccessibleName(names.join(QStringLiteral(", ")));
}

QuickRow::~QuickRow() {
  if (tip_ != nullptr) tip_->close();
}

QSize QuickRow::sizeHint() const {
  // The icons, the padding under them, the menu's rule (ItemMenu draws it) and the room above the
  // first row.
  const int n = static_cast<int>(items_.size());
  const int keys = menu_ != nullptr ? keys_column(*menu_) : 0;  // the menu adds it to every row
  return {std::max(0, n * (kCellWidth + kCellGap) - kCellGap - keys), kCellHeight + 2 * space(Space::XS) + metrics::hairline};
}

QRect QuickRow::cell(int i) const { return {i * (kCellWidth + kCellGap), 0, kCellWidth, kCellHeight}; }

int QuickRow::item_at(QPoint at) const {
  for (int i = 0; i < static_cast<int>(items_.size()); ++i) {
    if (cell(i).contains(at)) return i;
  }
  return -1;
}

void QuickRow::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  const int px = icon_px(IconSize::Row);
  const double r = current_radii().small;
  for (int i = 0; i < static_cast<int>(items_.size()); ++i) {
    const QRect c = cell(i);
    const QRectF lit(c);
    const bool lit_up = i == hot_ && items_[i].enabled;
    if (lit_up) {
      p.setPen(Qt::NoPen);
      p.setBrush(themed("ui.midlight", this, QPalette::Midlight));
      p.drawRoundedRect(lit, r, r);
    }
    if (i == hot_ && hasFocus()) {
      p.setPen(QPen(themed("ui.accent", this, QPalette::Highlight), metrics::hairline));
      p.setBrush(Qt::NoBrush);
      p.drawRoundedRect(lit.adjusted(0.5, 0.5, -0.5, -0.5), r, r);
    }
    const QRect at(c.left() + (c.width() - px) / 2, c.top() + (c.height() - px) / 2, px, px);
    p.setOpacity(items_[i].enabled ? 1.0 : 0.35);
    // Lit, an icon is as bright as text; the Assistant's keeps its color.
    if (lit_up && !items_[i].ai) {
      p.drawPixmap(at.topLeft(), tinted(items_[i].icon, px, themed("ui.bright_text", this, QPalette::BrightText), devicePixelRatioF()));
    } else {
      items_[i].icon.paint(&p, at);
    }
    p.setOpacity(1.0);
  }
}

void QuickRow::set_hot(int i) {
  if (i == hot_) return;
  hot_ = i;
  update();
  if (tip_ != nullptr) tip_->close();
  if (i < 0 || !isVisible()) return;
  auto* tip = items_[i].enabled ? new QuickTip(items_[i].title, items_[i].caps) : new QuickTip(tr("%1 (not for what's here)").arg(items_[i].title), {});
  tip_ = tip;
  // Just above the menu's panel, in line with the icon's cell and its padding.
  const QPoint top_left = mapToGlobal(QPoint(cell(i).left() - space(Space::XS), 0));
  int top = top_left.y() - space(Space::XS);
  if (menu_ != nullptr) top = menu_->mapToGlobal(QPoint(0, menu_->contentsMargins().top() - drop_card_inset())).y();
  QPoint at(top_left.x() - metrics::hairline, top - tip->height() - kTipGap);
  if (const QScreen* screen = this->screen(); screen != nullptr && at.y() < screen->availableGeometry().top()) {
    at.setY(mapToGlobal(QPoint(0, height())).y());
  }
  tip->move(at);
  tip->show();
}

void QuickRow::mouseMoveEvent(QMouseEvent* event) { set_hot(item_at(event->pos())); }

void QuickRow::leaveEvent(QEvent* event) {
  if (!hasFocus()) set_hot(-1);
  QWidget::leaveEvent(event);
}

void QuickRow::mouseReleaseEvent(QMouseEvent* event) {
  if (event->button() != Qt::LeftButton) return;
  if (const int i = item_at(event->pos()); i >= 0) activate(i);
}

void QuickRow::keyPressEvent(QKeyEvent* event) {
  const int n = static_cast<int>(items_.size());
  switch (event->key()) {
    case Qt::Key_Left: set_hot(hot_ <= 0 ? n - 1 : hot_ - 1); return;
    case Qt::Key_Right: set_hot(hot_ < 0 || hot_ + 1 >= n ? 0 : hot_ + 1); return;
    case Qt::Key_Return:
    case Qt::Key_Enter:
    case Qt::Key_Space:
      if (hot_ >= 0) activate(hot_);
      return;
    default: break;
  }
  // Up, Down, Escape and the rest are the menu's.
  event->ignore();
}

void QuickRow::focusOutEvent(QFocusEvent* event) {
  if (!underMouse()) set_hot(-1);
  QWidget::focusOutEvent(event);
}

void QuickRow::hideEvent(QHideEvent* event) {
  set_hot(-1);
  QWidget::hideEvent(event);
}

void QuickRow::close_menu() {
  // The whole chain, as choosing a row does.
  for (QWidget* w = menu_; w != nullptr;) {
    auto* m = qobject_cast<QMenu*>(w);
    if (m == nullptr) break;
    m->hide();
    w = m->parentWidget();
  }
}

void QuickRow::activate(int i) {
  if (i < 0 || i >= static_cast<int>(items_.size()) || !items_[i].enabled) return;
  const Item item = items_[i];
  set_hot(-1);
  if (item.menu != nullptr) {
    // Its submenu, below the icon: what's chosen there runs, and the menu goes with it. With no
    // row lit it isn't taken for one opened from its row.
    menu_->setActiveAction(nullptr);
    const QPoint at = mapToGlobal(cell(i).bottomLeft());
    if (item.menu->exec(at) != nullptr) close_menu();
    return;
  }
  close_menu();
  // Once the menu has gone and the view has its focus back, as a row's action would.
  if (QAction* a = item.action) QTimer::singleShot(0, a, [a] { a->trigger(); });
}

}  // namespace geryon::ui
