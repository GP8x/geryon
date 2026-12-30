#include "theme/tips.hh"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QCursor>
#include <QEvent>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHelpEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QRegularExpression>
#include <QScreen>
#include <QTabBar>
#include <QTextLayout>
#include <QToolBar>
#include <QToolButton>
#include <QWidget>

#include <algorithm>
#include <cmath>

#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "theme/shadow.hh"

namespace geryon::ui {

namespace {

Tips* g_tips = nullptr;

constexpr QMargins kTipShadowRoom{8, 4, 8, 10};
constexpr int kTipShadowBlur = 8;
constexpr int kTipShadowDrop = 3;
constexpr int kTipStaysMs = 10000;       // and longer for a long one, as it takes to read
constexpr int kTipLetterMs = 40;         // each letter past the first hundred
constexpr double kTipWidth = 360;        // px a line of words may take
constexpr int kTipCodeColumns = 64;      // columns a line of code may
constexpr int kTipLines = 24;            // the most lines of one part
constexpr int kTipGap = 4;               // px between a tip and what it's about
constexpr int kTallThing = 48;           // px: what's taller has its tip by the pointer
constexpr int kPointerHeight = 20;       // px the pointer covers

constexpr char kKeysProperty[] = "tip_keys";
constexpr char kCommandProperty[] = "tip_command";

/// The tip's own window: see-through round the card, a shadow there.
class TipWindow : public QWidget {
 public:
  TipWindow(QWidget* parent, const Tip& tip)
      : QWidget(parent, Qt::ToolTip | Qt::FramelessWindowHint | Qt::WindowDoesNotAcceptFocus | Qt::WindowTransparentForInput |
                            Qt::BypassGraphicsProxyWidget) {
    setObjectName(QStringLiteral("Tip"));
    setAttribute(Qt::WA_TranslucentBackground);
    setAttribute(Qt::WA_ShowWithoutActivating);
    setAttribute(Qt::WA_TransparentForMouseEvents);
    auto* box = new QHBoxLayout(this);
    box->setContentsMargins(kTipShadowRoom);
    const Tip::Part& first = tip.parts.front();
    card_ = new TipCard(first.text, tip.keys, this);
    auto* grid = static_cast<QGridLayout*>(card_->layout());
    if (first.code) static_cast<TipText*>(grid->itemAtPosition(0, 0)->widget())->set_code(*first.code);
    for (std::size_t i = 1; i < tip.parts.size(); ++i) {
      auto* text = new TipText(tip.parts[i].text, card_);
      if (tip.parts[i].code) text->set_code(*tip.parts[i].code);
      grid->addWidget(text, static_cast<int>(i), 0, 1, 2);
    }
    box->addWidget(card_);
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    const ThemeManager* t = ThemeManager::instance();
    const QColor shade = t != nullptr ? t->color("ui.drop_shadow") : palette().color(QPalette::Shadow);
    p.drawImage(QPoint(0, 0), drop_shadow(size(), card_->geometry(), current_radii().control, kTipShadowBlur, kTipShadowDrop, shade, devicePixelRatioF()));
  }

 private:
  TipCard* card_ = nullptr;
};

/// The keys a tip's words name in brackets ("Stop (Esc)") taken out of them, to draw as caps.
Tip from_words(const QString& words) {
  static const QRegularExpression bracketed(QStringLiteral(R"(\s*\(([^()]+)\))"));
  for (auto it = bracketed.globalMatch(words); it.hasNext();) {
    const QRegularExpressionMatch m = it.next();
    const QKeySequence keys(m.captured(1), QKeySequence::NativeText);
    if (keys.count() != 1 || keys.toString(QKeySequence::NativeText) != m.captured(1)) continue;
    const bool named = keys[0].key() >= Qt::Key_Escape && keys[0].key() != Qt::Key_unknown;
    if (!named && keys[0].keyboardModifiers() == Qt::NoModifier) continue;  // "(x)" is words
    return Tip(QString(words).remove(m.capturedStart(), m.capturedLength()), keys);
  }
  return Tip(words);
}

QKeySequence keys_for(const QWidget* w) {
  if (const QVariant keys = w->property(kKeysProperty); keys.isValid()) return keys.value<QKeySequence>();
  if (const QString id = w->property(kCommandProperty).toString(); !id.isEmpty()) return command_keys(w, id);
  const auto* button = qobject_cast<const QToolButton*>(w);
  return button != nullptr && button->defaultAction() != nullptr ? button->defaultAction()->shortcut() : QKeySequence();
}

/// Whether a tip stands beside `w`: a button of an upright bar, whose next one is under it.
bool stands_beside(const QWidget* w) {
  const auto* bar = qobject_cast<const QToolBar*>(w->parentWidget());
  return bar != nullptr && bar->orientation() == Qt::Vertical;
}

}  // namespace

Tip::Tip(const QString& words, QKeySequence keys_of) : keys(std::move(keys_of)) { add(words); }

Tip& Tip::add(const QString& words) {
  if (!words.isEmpty()) parts.push_back({words, std::nullopt});
  return *this;
}

Tip& Tip::add_code(const QString& text, const QFont& font) {
  if (!text.isEmpty()) parts.push_back({text, font});
  return *this;
}

QString Tip::text() const {
  QStringList out;
  for (const Part& p : parts) out << p.text;
  return out.join(QLatin1Char('\n'));
}

Tips* Tips::install() {
  if (g_tips == nullptr && qApp != nullptr) {
    g_tips = new Tips(qApp);
    connect(g_tips, &QObject::destroyed, [] { g_tips = nullptr; });
  }
  return g_tips;
}

Tips* Tips::instance() { return g_tips; }

Tips::Tips(QObject* parent) : QObject(parent) {
  expire_.setSingleShot(true);
  connect(&expire_, &QTimer::timeout, this, [this] { hide_tip(); });
  qApp->installEventFilter(this);
}

QWidget* Tips::shown() const { return tip_ != nullptr && tip_->isVisible() ? tip_.data() : nullptr; }
QString Tips::text() const { return shown() != nullptr ? says_.text() : QString(); }
QKeySequence Tips::keys() const { return shown() != nullptr ? says_.keys : QKeySequence(); }

void Tips::show(QWidget* over, const Tip& tip, const QRect& part) {
  if (Tips* tips = install(); tips != nullptr) tips->show_tip(over, tip, part, QCursor::pos());
}

void Tips::hide() {
  if (g_tips != nullptr) g_tips->hide_tip();
}

std::pair<Tip, QRect> Tips::tip_at(QWidget* w, QPoint at) {
  if (w == nullptr) return {};
  if (const auto* tabs = qobject_cast<const QTabBar*>(w)) {
    if (const int i = tabs->tabAt(at); i >= 0 && !tabs->tabToolTip(i).isEmpty()) return {from_words(tabs->tabToolTip(i)), tabs->tabRect(i)};
  } else if (const auto* menu = qobject_cast<const QMenu*>(w)) {
    QAction* a = menu->actionAt(at);
    // A command that can't run now: why.
    if (const QString why = a != nullptr ? CommandRegistry::why_off(a) : QString(); !why.isEmpty()) return {Tip(why.left(1).toUpper() + why.mid(1)), menu->actionGeometry(a)};
    if (!menu->toolTipsVisible()) a = nullptr;
    // An action without one gives its own text.
    if (a != nullptr && a->toolTip() != QString(a->text()).remove(QLatin1Char('&'))) return {from_words(a->toolTip()), menu->actionGeometry(a)};
  } else if (auto* view = qobject_cast<QAbstractItemView*>(w->parentWidget()); view != nullptr && view->viewport() == w && view->model() != nullptr) {
    if (const auto* header = qobject_cast<const QHeaderView*>(view)) {
      const int i = header->logicalIndexAt(at);
      const QString words = i >= 0 ? header->model()->headerData(i, header->orientation(), Qt::ToolTipRole).toString() : QString();
      const int from = i >= 0 ? header->sectionViewportPosition(i) : 0;
      const int size = i >= 0 ? header->sectionSize(i) : 0;
      if (!words.isEmpty()) return {from_words(words), header->orientation() == Qt::Horizontal ? QRect(from, 0, size, w->height()) : QRect(0, from, w->width(), size)};
    } else if (const QModelIndex index = view->indexAt(at); index.isValid() && qobject_cast<RowDelegate*>(view->itemDelegateForIndex(index)) == nullptr) {
      // The shared rows say theirs themselves, their buttons' too. The cell's own words again
      // are a tip only where it cuts them short.
      const QString words = index.data(Qt::ToolTipRole).toString();
      const QRect cell = view->visualRect(index);
      const bool cut = view->sizeHintForIndex(index).width() > cell.width();
      if (!words.isEmpty() && (cut || words != index.data(Qt::DisplayRole).toString())) return {Tip(words), cell};
      return {};
    }
  }
  if (w->toolTip().isEmpty()) return {};
  Tip tip = from_words(w->toolTip());
  if (tip.keys.isEmpty()) tip.keys = keys_for(w);
  return {tip, {}};
}

bool Tips::eventFilter(QObject* watched, QEvent* event) {
  if (event->type() == QEvent::ToolTip) {
    auto* w = qobject_cast<QWidget*>(watched);
    const auto* help = static_cast<QHelpEvent*>(event);
    const auto [tip, part] = tip_at(w, help->pos());
    if (tip.empty()) return false;
    show_tip(w, tip, part, help->globalPos());
    event->accept();
    return true;
  }
  if (tip_ == nullptr) return false;
  if (over_ == nullptr) {  // gone from under it
    hide_tip();
    return false;
  }
  switch (event->type()) {
    case QEvent::Leave:
    case QEvent::Hide:
      if (watched == over_) hide_tip();
      break;
    case QEvent::MouseMove:
      if (watched == over_ && !part_.isEmpty() && !part_.contains(static_cast<QMouseEvent*>(event)->position().toPoint())) hide_tip();
      break;
    case QEvent::MouseButtonPress:
    case QEvent::MouseButtonDblClick:
    case QEvent::KeyPress:
    case QEvent::Wheel:
    case QEvent::ApplicationDeactivate:
      hide_tip();
      break;
    default:
      break;
  }
  return false;
}

void Tips::show_tip(QWidget* over, const Tip& tip, const QRect& part, QPoint pointer) {
  if (over == nullptr || tip.empty()) return hide_tip();
  if (shown() != nullptr && over_ == over && part_ == part && says_.text() == tip.text() && says_.keys == tip.keys) return;
  hide_tip();
  over_ = over;
  part_ = part;
  says_ = tip;
  auto* window = new TipWindow(over->window(), tip);
  tip_ = window;
  window->adjustSize();
  const QSize card = window->size().shrunkBy(kTipShadowRoom);
  // What it's about, on the screen; of something large, where the pointer is in it.
  const QRect whole = part.isEmpty() ? over->rect() : part;
  QRect about(over->mapToGlobal(whole.topLeft()), whole.size());
  const bool beside = stands_beside(over);
  if (!beside && about.height() > kTallThing) {
    about.setTop(pointer.y());
    about.setHeight(kPointerHeight);
  }
  if (!beside && about.width() > std::max(card.width(), kTallThing)) about.setLeft(pointer.x() - space(Space::S));
  const QRect room = over->screen() != nullptr ? over->screen()->availableGeometry() : QRect(about.topLeft(), card);
  QPoint at = beside ? QPoint(about.right() + 1 + kTipGap, about.center().y() - card.height() / 2) : QPoint(about.left(), about.bottom() + 1 + kTipGap);
  if (!beside && at.y() + card.height() > room.bottom()) at.setY(about.top() - kTipGap - card.height());
  if (beside && at.x() + card.width() > room.right()) at.setX(about.left() - kTipGap - card.width());
  at.setX(std::clamp(at.x(), room.left(), std::max(room.left(), room.right() + 1 - card.width())));
  at.setY(std::max(at.y(), room.top()));
  window->move(at - QPoint(kTipShadowRoom.left(), kTipShadowRoom.top()));
  window->show();
  expire_.start(kTipStaysMs + kTipLetterMs * std::max(0, static_cast<int>(tip.text().size()) - 100));
}

void Tips::hide_tip() {
  expire_.stop();
  if (tip_ != nullptr) {
    tip_->hide();
    tip_->deleteLater();
  }
  tip_ = nullptr;
  over_ = nullptr;
}

QKeySequence command_keys(const QWidget* from, const QString& id) {
  // Past a floating window or a dialog to the main one it belongs to.
  for (const QWidget* w = from; w != nullptr; w = w->parentWidget()) {
    if (const auto* main = qobject_cast<const MainWindow*>(w)) {
      const QAction* a = const_cast<MainWindow*>(main)->commands().action(id);
      return a != nullptr ? a->shortcut() : QKeySequence();
    }
  }
  return {};
}

void set_tip_command(QWidget* w, const QString& id) { w->setProperty(kCommandProperty, id); }
void set_tip_keys(QWidget* w, const QKeySequence& keys) { w->setProperty(kKeysProperty, QVariant::fromValue(keys)); }

QStringList wrapped_lines(const QString& text, const QFont& font, double width, int most) {
  QStringList out;
  QTextOption option;
  option.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
  for (QString paragraph : text.split(QLatin1Char('\n'))) {
    paragraph.replace(QLatin1Char('\t'), QStringLiteral("    ")).remove(QLatin1Char('\r'));
    QTextLayout layout(paragraph, font);
    layout.setTextOption(option);
    layout.beginLayout();
    for (QTextLine line = layout.createLine(); line.isValid(); line = layout.createLine()) {
      if (static_cast<int>(out.size()) == most) {
        out.back() += QStringLiteral(" …");
        return out;
      }
      line.setLineWidth(width);
      QString words = paragraph.mid(line.textStart(), line.textLength());
      while (words.endsWith(QLatin1Char(' '))) words.chop(1);
      out << words;
    }
    layout.endLayout();
  }
  return out;
}

QString bytes_text(const std::vector<std::uint8_t>& bytes, std::size_t total, int rows) {
  constexpr std::size_t kRow = 16;
  QStringList out;
  for (std::size_t at = 0; at < bytes.size() && static_cast<int>(out.size()) < rows; at += kRow) {
    QStringList row;
    for (std::size_t i = at; i < std::min(at + kRow, bytes.size()); ++i) row << QStringLiteral("%1").arg(bytes[i], 2, 16, QLatin1Char('0'));
    out << (total > kRow ? QStringLiteral("%1  ").arg(at, 4, 16, QLatin1Char('0')) : QString()) + row.join(QLatin1Char(' '));
  }
  if (total > static_cast<std::size_t>(rows) * kRow) out << QCoreApplication::translate("geryon::ui::Tips", "… %1 bytes in all").arg(total);
  return out.join(QLatin1Char('\n'));
}

TipText::TipText(const QString& text, QWidget* parent) : QLabel(parent) {
  setObjectName(QStringLiteral("TipText"));
  setTextFormat(Qt::PlainText);
  setText(text);
}

void TipText::set_code(const QFont& font) {
  code_ = true;
  setFont(font);
}

QStringList TipText::lines() const {
  return wrapped_lines(text(), font(), code_ ? kTipCodeColumns * QFontMetricsF(font()).horizontalAdvance(QLatin1Char('0')) : kTipWidth, kTipLines);
}

QSize TipText::sizeHint() const {
  ensurePolished();
  const QFontMetricsF fm(font());
  double width = 0;
  const QStringList rows = lines();
  for (const QString& row : rows) width = std::max(width, fm.horizontalAdvance(row));
  return {static_cast<int>(std::ceil(width)), static_cast<int>(std::ceil(fm.lineSpacing() * static_cast<double>(rows.size())))};
}

void TipText::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setFont(font());
  p.setPen(palette().color(foregroundRole()));
  const QFontMetricsF fm(font());
  double y = fm.ascent();
  for (const QString& row : lines()) {
    p.drawText(QPointF(0, y), row);
    y += fm.lineSpacing();
  }
}

}  // namespace geryon::ui
