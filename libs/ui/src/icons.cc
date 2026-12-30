#include "geryon/ui/icons.hh"

#include <QAbstractItemView>
#include <QApplication>
#include <QCalendarWidget>
#include <QComboBox>
#include <QFileDialog>
#include <QListView>
#include <QStyledItemDelegate>
#include <QTimer>
#include <QThread>
#include <QPaintEngine>
#include <QFile>
#include <QHash>
#include <QHeaderView>
#include <QIconEngine>
#include <QLineEdit>
#include <QMenu>
#include <QPainter>
#include <QPixmap>
#include <QProxyStyle>
#include <QStyleOption>
#include <QTextEdit>
#include <QPlainTextEdit>
#include <QStyleFactory>
#include <QSvgRenderer>
#include <QToolButton>
#include <QTreeView>

#include <algorithm>
#include <cmath>
#include <memory>
#include <string>
#include <typeinfo>
#include <utility>

#include "geryon/base/log.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {


/// Renders the SVG with currentColor replaced by the color for the mode.
class TintedIconEngine : public QIconEngine {
 public:
  TintedIconEngine(QByteArray svg, std::string token, std::string on_token = {}, std::string hover_token = {})
      : svg_(std::move(svg)), token_(std::move(token)), on_token_(std::move(on_token)), hover_token_(std::move(hover_token)) {}

  void paint(QPainter* painter, const QRect& rect, QIcon::Mode mode, QIcon::State state) override {
    // On the screen, the pixmap made once for the size; a printer or PDF gets the lines themselves.
    if (painter->paintEngine() != nullptr && painter->paintEngine()->type() == QPaintEngine::Raster) {
      // As many pixels as it covers: a painter may be scaled itself (a graph's card, at the zoom).
      const QTransform to_device = painter->deviceTransform();
      const qreal scale = std::hypot(to_device.m11(), to_device.m12());
      if (scale > 0) painter->drawPixmap(rect, scaledPixmap(rect.size(), mode, state, scale));
      return;
    }
    render(painter, rect, mode, state);
  }

  QPixmap pixmap(const QSize& size, QIcon::Mode mode, QIcon::State state) override {
    return scaledPixmap(size, mode, state, 1.0);
  }

  QPixmap scaledPixmap(const QSize& size, QIcon::Mode mode, QIcon::State state, qreal scale) override {
    const ThemeManager* tm = ThemeManager::instance();
    const QString key = QStringLiteral("%1x%2@%3/%4/%5/%6").arg(size.width()).arg(size.height()).arg(scale).arg(int(mode)).arg(
        tm != nullptr ? qulonglong(tm->generation()) : 0).arg(int(state));
    if (auto it = cache_.constFind(key); it != cache_.constEnd()) return *it;
    QPixmap pm(size * scale);
    pm.fill(Qt::transparent);
    {
      QPainter p(&pm);
      p.setRenderHint(QPainter::Antialiasing);
      render(&p, QRect(QPoint(), pm.size()), mode, state);
    }
    pm.setDevicePixelRatio(scale);
    if (cache_.size() > 64) cache_.clear();  // sizes and themes in use are few
    cache_.insert(key, pm);
    return pm;
  }

  QIconEngine* clone() const override { return new TintedIconEngine(*this); }
  QString key() const override { return QStringLiteral("geryon-tinted"); }

 private:
  void render(QPainter* painter, const QRect& rect, QIcon::Mode mode, QIcon::State state) const {
    if (svg_.isEmpty()) return;
    QByteArray tinted = svg_;
    tinted.replace("currentColor", color_for(mode, state).name(QColor::HexRgb).toLatin1());
    tinted.replace("stroke-width=\"2\"", QByteArray("stroke-width=\"") + QByteArray::number(kIconStroke) + '"');
    QSvgRenderer renderer(tinted);
    renderer.render(painter, rect);
  }

  QColor color_for(QIcon::Mode mode, QIcon::State state) const {
    const ThemeManager* tm = ThemeManager::instance();
    if (tm == nullptr) return {};
    switch (mode) {
      case QIcon::Disabled:
        // On a filled button, as faint as its words.
        if (QColor ink = look(*tm, token_); token_.ends_with(":ink")) {
          ink.setAlphaF(0.6F);
          return ink;
        }
        return tm->color("ui.icon_disabled");
      case QIcon::Selected: return tm->color("ui.highlighted_text");
      case QIcon::Active:
        if (!hover_token_.empty()) return look(*tm, hover_token_);
        break;
      default: break;
    }
    if (state != QIcon::On) return look(*tm, token_);
    // On, with no color of its own for it: a button's plain icon is lit in the accent.
    return look(*tm, !on_token_.empty() ? std::string_view(on_token_) : token_ == "ui.icon" ? std::string_view("ui.accent") : std::string_view(token_));
  }

  QByteArray svg_;
  std::string token_, on_token_, hover_token_;
  QHash<QString, QPixmap> cache_;
};

/// Whether Alt+letter keys are underlined in menus, buttons and labels.
bool g_mnemonic_underlines = false;

/// Whether a list, table or tree takes the row design (rows.cc): not one that draws its rows
/// itself (a delegate of its own), a control's popup (a combo box's list, a completer's), a
/// calendar's days, a file dialog's, icons in a grid, rows that wrap, or one that says not to
/// (its "rows" property false; true, it has it).
bool wants_row_design(const QAbstractItemView* view) {
  if (qobject_cast<const QHeaderView*>(view) != nullptr || view->property("rows").isValid()) return false;
  // Only the view's own plain delegate gives way: a delegate of the view's (one without
  // Q_OBJECT has QStyledItemDelegate's meta-object too) draws its rows itself.
  const QAbstractItemDelegate* delegate = view->itemDelegate();
  if (delegate == nullptr || typeid(*delegate) != typeid(QStyledItemDelegate)) return false;
  if (const auto* list = qobject_cast<const QListView*>(view); list != nullptr && (list->viewMode() == QListView::IconMode || list->wordWrap())) return false;
  if (const auto* tree = qobject_cast<const QTreeView*>(view); tree != nullptr && tree->wordWrap()) return false;
  if (view->window()->windowType() == Qt::Popup) return false;
  for (const QWidget* w = view->parentWidget(); w != nullptr; w = w->parentWidget()) {
    if (qobject_cast<const QComboBox*>(w) != nullptr || qobject_cast<const QCalendarWidget*>(w) != nullptr || qobject_cast<const QFileDialog*>(w) != nullptr) return false;
  }
  return true;
}

// A sorted column's arrow: after the title, a word's gap from it.
constexpr int kSortArrow = 12;
constexpr int kSortGap = 4;

/// How a column's title stands: as its model says, else as the column's cells do (a tree's header
/// isn't told), so that numbers and their title end at one line.
Qt::Alignment title_alignment(const QStyleOptionHeader& header, const QWidget* widget) {
  const auto* view = qobject_cast<const QHeaderView*>(widget);
  const QAbstractItemModel* model = view != nullptr ? view->model() : nullptr;
  if (model == nullptr || header.section < 0 || model->headerData(header.section, header.orientation, Qt::TextAlignmentRole).isValid()) return header.textAlignment;
  const QVariant cells = model->index(0, header.section).data(Qt::TextAlignmentRole);
  if (!cells.isValid()) return header.textAlignment;
  const int at = cells.metaType() == QMetaType::fromType<Qt::Alignment>() ? static_cast<int>(cells.value<Qt::Alignment>()) : cells.toInt();
  return (at & Qt::AlignRight) != 0 ? Qt::AlignRight | Qt::AlignVCenter : header.textAlignment;
}

/// A column's title, and the sort arrow right after it: the style's own goes to the column's edge,
/// over the title of a narrow one.
void draw_title(const QStyleOptionHeader& header, QPainter& painter, const QWidget* widget) {
  painter.save();
  if (header.state.testFlag(QStyle::State_On)) {
    QFont strong = painter.font();
    strong.setBold(true);  // lint:allow(raw-size): the toolkit's own mark of a chosen column
    painter.setFont(strong);
  }
  const bool sorted = header.sortIndicator != QStyleOptionHeader::None;
  const int arrow = sorted ? kSortGap + kSortArrow : 0;
  const QFontMetrics fm(painter.font());
  const QString text = fm.elidedText(header.text, Qt::ElideRight, std::max(0, header.rect.width() - arrow), Qt::TextShowMnemonic);
  const int wide = fm.horizontalAdvance(text);
  const Qt::Alignment at = QStyle::visualAlignment(header.direction, title_alignment(header, widget));
  int x = header.rect.left();
  if (at & Qt::AlignRight) x = header.rect.right() + 1 - wide - arrow;
  if (at & Qt::AlignHCenter) x = header.rect.left() + (header.rect.width() - wide - arrow) / 2;
  x = std::max(x, header.rect.left());
  painter.setPen(header.palette.color(QPalette::ButtonText));
  painter.drawText(QRect(x, header.rect.top(), wide + 1, header.rect.height()), Qt::AlignLeft | Qt::AlignVCenter | Qt::TextSingleLine, text);
  if (sorted) {
    const bool up = header.sortIndicator == QStyleOptionHeader::SortUp;
    icon(up ? "chevron-up" : "chevron-down", "ui.placeholder_text")
        .paint(&painter, QRect(x + wide + kSortGap, header.rect.top() + (header.rect.height() - kSortArrow + 1) / 2, kSortArrow, kSortArrow));
  }
  painter.restore();
}

/// Fusion with Lucide's icons in place of the style's and the desktop theme's own.
class GeryonStyle : public QProxyStyle {
 public:
  GeryonStyle() : QProxyStyle(QStyleFactory::create(QStringLiteral("Fusion"))) {}

  int styleHint(StyleHint hint, const QStyleOption* option, const QWidget* widget, QStyleHintReturn* data) const override {
    // Dialog buttons say what they do: no icons beside the words.
    if (hint == SH_DialogButtonBox_ButtonsHaveIcons) return 0;
    // The Alt+letter keys' underlines (appearance.mnemonic_underlines); the keys work either
    // way.
    if (hint == SH_UnderlineShortcut) return g_mnemonic_underlines ? 1 : 0;
    // A menu too long for the screen scrolls: in columns, the second is out of its frame. A combo
    // box's list drops down under it, as a menu does.
    if (hint == SH_Menu_Scrollable) return 1;
    if (hint == SH_ComboBox_Popup) return 0;
    return QProxyStyle::styleHint(hint, option, widget, data);
  }

  int pixelMetric(PixelMetric metric, const QStyleOption* option, const QWidget* widget) const override {
    // A toolbar in a panel, an editor tab or a dialog spaces its items as any bar does;
    // the top bar's and the rail's keep theirs. (A style sheet's spacing is read when the
    // toolbar is made, before it is in its dock, so it can't say this.)
    // A floating panel's window with Geryon's chrome (window_chrome.cc) has no frame of the
    // dock widget's own: its title bar reaches the window's edge, which its edge draws.
    if (metric == PM_DockWidgetFrameWidth && widget != nullptr && widget->property("geryon_chrome").isValid()) return 0;
    // The button a narrow menu bar or toolbar folds the rest into: room for its icon (Fusion's
    // squeezes the chevron to a sliver).
    if (metric == PM_ToolBarExtensionExtent) return metrics::icon + 10;
    if (metric == PM_ToolBarItemSpacing && widget != nullptr) {
      bool top_bar = false;
      for (const QWidget* w = widget; w != nullptr && !top_bar; w = w->parentWidget()) {
        top_bar = w->objectName() == QLatin1String("TopBar") || w->objectName() == QLatin1String("IconRail");
      }
      if (!top_bar) return metrics::bar_spacing;
    }
    // A menu's rows stand where its contents margins put them, inside its card and its shadow's
    // room (drop_down.cc): the style adds nothing of its own.
    if (metric == PM_MenuPanelWidth || metric == PM_MenuHMargin || metric == PM_MenuVMargin || metric == PM_MenuDesktopFrameWidth || metric == PM_SubMenuOverlap) return 0;
    if (metric == PM_MenuScrollerHeight) return space(Space::L) + space(Space::XS);
    return QProxyStyle::pixelMetric(metric, option, widget);
  }

  void polish(QWidget* widget) override {
    QProxyStyle::polish(widget);
    // A text view made frameless is a panel's content, flush with it as a table is; one with
    // a frame is a field. The style sheet tells them apart by this property, which the
    // view can set itself first.
    if (qobject_cast<QPlainTextEdit*>(widget) != nullptr || qobject_cast<QTextEdit*>(widget) != nullptr) {
      if (!widget->property("content").isValid()) widget->setProperty("content", static_cast<QFrame*>(widget)->frameShape() == QFrame::NoFrame);
    }
    // A tree with branches fills their room before a selected row square: its row's first cell
    // starts square to meet it. The style sheet reads this property.
    if (auto* tree = qobject_cast<QTreeView*>(widget)) tree->setProperty("branches", tree->rootIsDecorated());
    // Lists, tables and trees share one row design; the style sheet reads the property it sets,
    // so the view is polished once more after this.
    if (auto* view = qobject_cast<QAbstractItemView*>(widget); view != nullptr && wants_row_design(view)) {
      use_row_design(view);
      QTimer::singleShot(0, view, [view] {
        view->style()->unpolish(view);
        view->style()->polish(view);
      });
    }
    // Column headers read from the left, a table's as a tree's (a table's would be centered).
    if (auto* header = qobject_cast<QHeaderView*>(widget); header != nullptr && header->orientation() == Qt::Horizontal) {
      header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    }
    // An icon button is drawn flat, one with words as a push button: the style sheet
    // tells them apart by this property. A field's own buttons and an item view's editors
    // keep theirs.
    auto* button = qobject_cast<QToolButton*>(widget);
    if (button == nullptr || button->property("iconOnly").isValid()) return;
    for (QWidget* p = widget->parentWidget(); p != nullptr; p = p->parentWidget()) {
      if (qobject_cast<QLineEdit*>(p) != nullptr || qobject_cast<QAbstractItemView*>(p) != nullptr) return;
    }
    button->setProperty("iconOnly", !button->icon().isNull() && (button->text().isEmpty() || button->toolButtonStyle() == Qt::ToolButtonIconOnly));
  }
  using QProxyStyle::polish;

  void drawPrimitive(PrimitiveElement element, const QStyleOption* option, QPainter* painter, const QWidget* widget) const override {
    // What has the keyboard is marked by the ring (theme/focus.hh) or by its panel, never by the
    // style's own box as well.
    if (element == PE_FrameFocusRect) return;
    // Check boxes and radio buttons in the theme's colors: Fusion's outline, the
    // window's color darkened, all but vanished on a dark theme.
    // A view with the row design (rows.cc) draws its rows' blocks, and a tree's guide lines and
    // chevrons, with its rows.
    if ((element == PE_IndicatorBranch || element == PE_PanelItemViewRow) && widget != nullptr && widget->property("rows").toBool()) return;
    // Drawn with the title.
    if (element == PE_IndicatorHeaderArrow && titled_here(option)) return;
    const ThemeManager* tm = ThemeManager::instance();
    if (tm != nullptr && option != nullptr && painter != nullptr &&
        (element == PE_IndicatorCheckBox || element == PE_IndicatorItemViewItemCheck || element == PE_IndicatorRadioButton)) {
      draw_indicator(*tm, element == PE_IndicatorRadioButton, *option, *painter);
      return;
    }
    QProxyStyle::drawPrimitive(element, option, painter, widget);
  }

  void drawControl(ControlElement element, const QStyleOption* option, QPainter* painter, const QWidget* widget) const override {
    if (element == CE_HeaderLabel && painter != nullptr && titled_here(option)) {
      draw_title(*qstyleoption_cast<const QStyleOptionHeader*>(option), *painter, widget);
      return;
    }
    QProxyStyle::drawControl(element, option, painter, widget);
  }

  QSize sizeFromContents(ContentsType type, const QStyleOption* option, const QSize& size, const QWidget* widget) const override {
    if (type == CT_MenuItem) {
      const auto* menu = qobject_cast<const QMenu*>(widget);
      const auto* item = qstyleoption_cast<const QStyleOptionMenuItem*>(option);
      if (menu != nullptr && item != nullptr) return menu_row_size(*menu, *item);
    }
    const auto* header = qstyleoption_cast<const QStyleOptionHeader*>(option);
    if (type != CT_HeaderSection || !titled_here(option) || header->sortIndicator == QStyleOptionHeader::None) {
      return QProxyStyle::sizeFromContents(type, option, size, widget);
    }
    // Room for the arrow drawn here, not the style's own.
    QStyleOptionHeader title(*header);
    title.sortIndicator = QStyleOptionHeader::None;
    return QProxyStyle::sizeFromContents(type, &title, size, widget) + QSize(kSortGap + kSortArrow, 0);
  }

  QIcon standardIcon(StandardPixmap which, const QStyleOption* option, const QWidget* widget) const override {
    const auto [name, token] = lucide_for(which);
    if (name != nullptr) return icon(name, token);
    return QProxyStyle::standardIcon(which, option, widget);
  }

  QPixmap standardPixmap(StandardPixmap which, const QStyleOption* option, const QWidget* widget) const override {
    const auto [name, token] = lucide_for(which);
    if (name == nullptr) return QProxyStyle::standardPixmap(which, option, widget);
    const int size = which >= SP_MessageBoxInformation && which <= SP_MessageBoxQuestion ? pixelMetric(PM_MessageBoxIconSize, option, widget)
                                                                                        : pixelMetric(PM_SmallIconSize, option, widget);
    return icon(name, token).pixmap(QSize(size, size));
  }

 private:
  /// Whether a header's title is drawn here: a column's, of words alone.
  static bool titled_here(const QStyleOption* option) {
    const auto* header = qstyleoption_cast<const QStyleOptionHeader*>(option);
    return header != nullptr && header->orientation == Qt::Horizontal && header->icon.isNull();
  }

  /// A check box's or radio button's mark: a rounded square or a circle with the fields' edge,
  /// filled with the accent when on, its mark in the color of what's written on the accent.
  static void draw_indicator(const ThemeManager& tm, bool radio, const QStyleOption& option, QPainter& painter) {
    const bool enabled = option.state.testFlag(State_Enabled);
    const bool on = option.state.testFlag(State_On);
    const bool partly = option.state.testFlag(State_NoChange);
    const bool hover = enabled && option.state.testFlag(State_MouseOver);
    const qreal side = std::min(option.rect.width(), option.rect.height()) - 1.0;
    const QRectF box(option.rect.x() + (option.rect.width() - side) / 2.0, option.rect.y() + (option.rect.height() - side) / 2.0, side, side);
    const bool marked = on || partly;
    const bool down = enabled && option.state.testFlag(State_Sunken);
    QColor fill = look(tm, !marked ? down ? "ui.text/18@ui.base" : hover ? "ui.text/9@ui.base" : "ui.base" : down ? "ui.accent:press" : hover ? "ui.accent:hover" : "ui.accent");
    const QColor edge = marked && enabled ? fill : tm.color(hover || down ? "ui.mid" : "ui.control_border");
    if (!enabled && marked) fill = tm.color("ui.button");
    const QColor mark = enabled ? look(tm, "ui.accent:ink") : tm.color("ui.disabled_text");
    painter.save();
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(edge, 1.0));
    painter.setBrush(fill);
    if (radio) {
      painter.drawEllipse(box);
      if (on) {
        painter.setPen(Qt::NoPen);
        painter.setBrush(mark);
        painter.drawEllipse(box.center(), side * 0.2, side * 0.2);
      }
    } else {
      painter.drawRoundedRect(box, 3.0, 3.0);
      QPen pen(mark, std::max(1.5, side / 8.0), Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
      painter.setPen(pen);
      painter.setBrush(Qt::NoBrush);
      const auto at = [&box](qreal x, qreal y) { return QPointF(box.x() + x * box.width(), box.y() + y * box.height()); };
      if (partly) {
        painter.drawLine(at(0.28, 0.5), at(0.72, 0.5));
      } else if (on) {
        const QPointF tick[] = {at(0.26, 0.52), at(0.43, 0.69), at(0.75, 0.33)};
        painter.drawPolyline(tick, 3);
      }
    }
    painter.restore();
  }

  /// The Lucide icon, and its color, for a standard picture; none for those Fusion draws well.
  static std::pair<const char*, const char*> lucide_for(StandardPixmap which) {
    switch (which) {
      case SP_MessageBoxInformation: return {"info", "ui.info"};
      case SP_MessageBoxWarning: return {"triangle-alert", "ui.warning"};
      case SP_MessageBoxCritical: return {"circle-x", "ui.error"};
      case SP_MessageBoxQuestion: return {"circle-question-mark", "ui.accent"};
      case SP_DialogOkButton:
      case SP_DialogApplyButton:
      case SP_DialogYesButton:
      case SP_DialogYesToAllButton: return {"check", "ui.icon"};
      case SP_DialogCancelButton:
      case SP_DialogNoButton:
      case SP_DialogNoToAllButton:
      case SP_DialogCloseButton:
      case SP_DialogAbortButton:
      case SP_DialogIgnoreButton:
      case SP_TitleBarCloseButton:
      case SP_DockWidgetCloseButton:
      case SP_TabCloseButton: return {"x", "ui.icon"};
      case SP_LineEditClearButton: return {"x", "ui.placeholder_text"};
      case SP_DialogSaveButton:
      case SP_DialogSaveAllButton: return {"save", "ui.icon"};
      case SP_DialogOpenButton:
      case SP_DirOpenIcon: return {"folder-open", "ui.icon"};
      case SP_DialogDiscardButton:
      case SP_TrashIcon: return {"trash", "ui.icon"};
      case SP_DialogResetButton:
      case SP_RestoreDefaultsButton: return {"rotate-ccw", "ui.icon"};
      case SP_DialogRetryButton:
      case SP_BrowserReload: return {"refresh-cw", "ui.icon"};
      case SP_DialogHelpButton: return {"circle-question-mark", "ui.icon"};
      case SP_BrowserStop: return {"circle-stop", "ui.icon"};
      case SP_TitleBarMinButton: return {"minus", "ui.icon"};
      case SP_TitleBarMaxButton: return {"maximize-2", "ui.icon"};
      case SP_TitleBarNormalButton: return {"minimize-2", "ui.icon"};
      case SP_DirIcon:
      case SP_DirClosedIcon:
      case SP_DirLinkIcon: return {"folder", "ui.icon"};
      case SP_FileIcon:
      case SP_FileLinkIcon: return {"file", "ui.icon"};
      case SP_DirHomeIcon: return {"house", "ui.icon"};
      case SP_DriveHDIcon: return {"hard-drive", "ui.icon"};
      case SP_ComputerIcon: return {"monitor", "ui.icon"};
      case SP_FileDialogToParent: return {"folder-up", "ui.icon"};
      case SP_FileDialogNewFolder: return {"folder-plus", "ui.icon"};
      case SP_FileDialogDetailedView: return {"list", "ui.icon"};
      case SP_FileDialogListView: return {"layout-grid", "ui.icon"};
      case SP_FileDialogBack:
      case SP_ArrowBack:
      case SP_ArrowLeft: return {"arrow-left", "ui.icon"};
      case SP_ArrowForward:
      case SP_ArrowRight: return {"arrow-right", "ui.icon"};
      case SP_ArrowUp: return {"arrow-up", "ui.icon"};
      case SP_ArrowDown: return {"arrow-down", "ui.icon"};
      case SP_ToolBarHorizontalExtensionButton: return {"chevrons-right", "ui.icon"};
      case SP_ToolBarVerticalExtensionButton: return {"chevrons-down", "ui.icon"};
      default: return {nullptr, nullptr};
    }
  }
};

}  // namespace

QIcon icon_with_hover(std::string_view name, std::string_view color, std::string_view hovered) {
  QFile f(icon_resource(name));
  if (!f.open(QIODevice::ReadOnly)) return {};
  return QIcon(new TintedIconEngine(f.readAll(), std::string(color), {}, std::string(hovered)));
}

QStyle* make_style() { return new GeryonStyle; }

void set_mnemonic_underlines(bool shown) {
  if (shown == g_mnemonic_underlines) return;
  g_mnemonic_underlines = shown;
  for (QWidget* w : QApplication::allWidgets()) w->update();
}

QString icon_resource(std::string_view name) {
  constexpr std::string_view kView = "view-";
  if (name.starts_with(kView)) {
    name.remove_prefix(kView.size());
    return QStringLiteral(":/geryon/icons/views/%1.svg").arg(QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size())));
  }
  return QStringLiteral(":/geryon/icons/lucide/%1.svg").arg(QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size())));
}

bool has_icon(std::string_view name) { return QFile::exists(icon_resource(name)); }

QIcon app_icon() {
  QIcon icon;
  for (int size : {16, 22, 24, 32, 48, 64, 128, 256}) icon.addFile(QStringLiteral(":/geryon/icons/geryon-%1.png").arg(size), QSize(size, size));
  return icon;
}

QIcon icon(std::string_view name, std::string_view token) { return icon(name, token, {}); }

QIcon icon(std::string_view name, std::string_view token, std::string_view on_token) {
  // One icon for each name and colors, its pixmaps kept by size and theme: views that paint an
  // icon each frame (the listing's marks, the status bar) would otherwise draw its SVG each time.
  // The window's thread only, as QIcon is.
  const bool shared = QCoreApplication::instance() != nullptr && QThread::currentThread() == QCoreApplication::instance()->thread();
  static QHash<QString, QIcon> made;
  QString key;
  if (shared) {
    key = QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size())) + QLatin1Char('|') +
          QString::fromUtf8(token.data(), static_cast<qsizetype>(token.size())) + QLatin1Char('|') +
          QString::fromUtf8(on_token.data(), static_cast<qsizetype>(on_token.size()));
    if (auto it = made.constFind(key); it != made.constEnd()) return *it;
  }
  QFile f(icon_resource(name));
  QByteArray svg;
  if (f.open(QIODevice::ReadOnly)) {
    svg = f.readAll();
  } else {
    log_warn("ui", "icon {} is not compiled in", name);
  }
  QIcon made_now(new TintedIconEngine(std::move(svg), std::string(token), std::string(on_token)));
  if (shared) made.insert(key, made_now);
  return made_now;
}

}  // namespace geryon::ui
