#include "geryon/ui/panel_bar.hh"

#include <QAction>
#include <QActionGroup>
#include <QKeyEvent>
#include <QMenu>
#include <QPainter>
#include <QStringList>
#include <QToolButton>

#include <algorithm>

#include "geryon/ui/fonts.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

constexpr int kLead = space(Space::S);  ///< before it: with the bar's own margin, 12 px in from the tabs
constexpr int kPinGap = space(Space::XS);
constexpr int kLeastName = 8;       ///< characters of a name that stay, however little room there is
constexpr int kLongestChoice = 28;  ///< characters of a choice a chip shows

QColor token(std::string_view name, const QColor& fallback) {
  const ThemeManager* tm = ThemeManager::instance();
  return tm != nullptr ? tm->color(name) : fallback;
}

}  // namespace

QToolButton* bar_icon(std::string_view icon_name, const QString& name, const QString& does, QWidget* parent) {
  QToolButton* button = bar_button(icon_name, does.isEmpty() ? name : name + QStringLiteral(": ") + does, parent);
  button->setAccessibleName(name);
  return button;
}

ChipButton* bar_chip(const QString& text, const QString& tip, bool on, QWidget* parent) {
  auto* chip = new ChipButton(text, {}, parent);
  chip->setToolTip(tip);
  chip->setChecked(on);
  return chip;
}

PanelAbout::PanelAbout(const settings::Store& store, QWidget* parent) : QWidget(parent), store_(store), code_font_(code_font(store)) {
  setObjectName(QStringLiteral("PanelAbout"));
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Preferred);
}

int PanelAbout::Widths::sum() const {
  int all = 0;
  for (const int part : {before, code, after}) {
    if (part > 0) all += part + (all > 0 ? space(Space::XS) : 0);
  }
  return all;
}

PanelAbout::Widths PanelAbout::whole() const {
  const QFontMetrics words = fontMetrics();
  return {words.horizontalAdvance(before_), QFontMetrics(code_font_).horizontalAdvance(code_), words.horizontalAdvance(after_)};
}

PanelAbout::Widths PanelAbout::in(int room) const {
  Widths w = whole();
  for (int* part : {&w.after, &w.before, &w.code}) {
    const int over = w.sum() - room;
    if (over <= 0) break;
    *part = std::max(0, *part - over);
    if (part != &w.code && *part < fontMetrics().averageCharWidth() * 3) *part = 0;  // not a lone "…"
  }
  return w;
}

int PanelAbout::pin_room() const { return pin_ == nullptr || pin_->isHidden() ? 0 : kPinGap + pin_->sizeHint().width(); }

void PanelAbout::set(const QString& before, const QString& code, const QString& after) {
  code_font_ = code_font(store_);  // it may have changed since
  if (before == before_ && code == code_ && after == after_) return;
  before_ = before;
  code_ = code;
  after_ = after;
  setAccessibleName(text());
  updateGeometry();
  place();
  update();
}

QString PanelAbout::text() const {
  QStringList parts{before_, code_, after_};
  parts.removeAll(QString());
  return parts.join(QLatin1Char(' '));
}

QToolButton* PanelAbout::keep(QToolButton* pin) {
  pin_ = pin;
  pin_->show();
  updateGeometry();
  place();
  return pin_;
}

QToolButton* PanelAbout::add_pin(const QString& tip) {
  QToolButton* pin = bar_button("pin", tip, this);
  pin->setCheckable(true);
  return keep(pin);
}

QToolButton* PanelAbout::add_pin(QAction* action) { return keep(bar_button(action, this)); }

QSize PanelAbout::sizeHint() const {
  const int words = whole().sum();
  const int pin = pin_room();
  if (words == 0 && pin == 0) return {0, fontMetrics().height()};
  return {kLead + words + pin, std::max(fontMetrics().height(), pin_ != nullptr ? pin_->sizeHint().height() : 0)};
}

QSize PanelAbout::minimumSizeHint() const {
  const QSize all = sizeHint();
  const QFontMetrics code(code_font_);
  return {std::min(all.width(), kLead + kLeastName * (code_.isEmpty() ? fontMetrics().averageCharWidth() : code.averageCharWidth()) + pin_room()), all.height()};
}

void PanelAbout::place() {
  const int words = in(width() - kLead - pin_room()).sum();
  if (pin_ != nullptr) {
    const QSize s = pin_->sizeHint();
    pin_->setGeometry(QRect(QPoint(kLead + words + (words > 0 ? kPinGap : 0), (height() - s.height()) / 2), s));
  }
  setToolTip(words < whole().sum() ? text() : QString());
}

void PanelAbout::resizeEvent(QResizeEvent* event) {
  QWidget::resizeEvent(event);
  place();
}

void PanelAbout::changeEvent(QEvent* event) {
  QWidget::changeEvent(event);
  if (event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange) {
    updateGeometry();
    place();
  }
}

void PanelAbout::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const Widths w = in(width() - kLead - pin_room());
  const QFontMetrics fm = fontMetrics();
  const int baseline = (height() + fm.ascent() - fm.descent()) / 2;
  int x = kLead;
  const auto say = [&](const QString& text, int width, const QFont& font, const QColor& ink) {
    if (width <= 0) return;
    p.setFont(font);
    p.setPen(ink);
    const QFontMetrics metrics(font);
    p.drawText(x, baseline, metrics.horizontalAdvance(text) <= width ? text : metrics.elidedText(text, Qt::ElideRight, width));
    x += width + space(Space::XS);
  };
  const QColor quiet = token("ui.secondary_text", palette().color(QPalette::PlaceholderText));
  say(before_, w.before, font(), quiet);
  say(code_, w.code, code_font_, token("ui.text", palette().color(QPalette::Text)));
  say(after_, w.after, font(), quiet);
}

ChoiceChip::ChoiceChip(const QString& tip, QWidget* parent) : ChipButton(QString(), {}, parent) {
  setToolTip(tip);
  setAccessibleName(tip);
  list_ = new ItemMenu(this);
  auto* one = new QActionGroup(list_);
  set_menu(list_);
  // Made as it opens: the choices may change, and most lists are never opened.
  connect(list_, &QMenu::aboutToShow, this, [this, one] {
    list_->clear();
    for (int i = 0; i < count(); ++i) {
      QAction* a = list_->addAction(text_of(i));
      a->setCheckable(true);
      a->setChecked(i == current_);
      one->addAction(a);
      connect(a, &QAction::triggered, this, [this, i] {
        set_current(i);
        Q_EMIT picked(i);
      });
      if (i == current_) list_->setActiveAction(a);
    }
  });
}

void ChoiceChip::add(const QString& text, const QVariant& data, const QString& shown) {
  choices_.push_back({text, data, shown.isEmpty() ? text : shown});
  if (current_ < 0) set_current(0);
}

void ChoiceChip::clear() {
  choices_.clear();
  current_ = -1;
  show_current();
}

QString ChoiceChip::text_of(int index) const { return index >= 0 && index < count() ? choices_[static_cast<std::size_t>(index)].text : QString(); }

QVariant ChoiceChip::data_of(int index) const { return index >= 0 && index < count() ? choices_[static_cast<std::size_t>(index)].data : QVariant(); }

int ChoiceChip::find(const QVariant& data) const {
  const auto it = std::ranges::find(choices_, data, &Choice::data);
  return it == choices_.end() ? -1 : static_cast<int>(it - choices_.begin());
}

int ChoiceChip::find_text(const QString& text) const {
  const auto it = std::ranges::find(choices_, text, &Choice::text);
  return it == choices_.end() ? -1 : static_cast<int>(it - choices_.begin());
}

void ChoiceChip::set_current(int index) {
  if (index < 0 || index >= count() || index == current_) return;
  current_ = index;
  show_current();
  Q_EMIT current_changed(index);
}

void ChoiceChip::set_plain(int index) {
  plain_ = index;
  show_current();
}

void ChoiceChip::show_current() {
  const QString whole = current_ < 0 ? QString() : choices_[static_cast<std::size_t>(current_)].shown;
  setText(whole.size() > kLongestChoice ? whole.left(kLongestChoice - 1) + QChar(0x2026) : whole);
  setProperty("on", plain_ >= 0 && current_ >= 0 && current_ != plain_);
  updateGeometry();
  update();
}

void ChoiceChip::keyPressEvent(QKeyEvent* event) {
  // Down opens the list, as it does a field's.
  if (event->key() == Qt::Key_Down) return click();
  ChipButton::keyPressEvent(event);
}

}  // namespace geryon::ui
