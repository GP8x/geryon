#include "settings_rows.hh"

#include <QAbstractButton>
#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDoubleSpinBox>
#include <QFontComboBox>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QKeySequenceEdit>
#include <QLayout>
#include <QLineEdit>
#include <QLocale>
#include <QMouseEvent>
#include <QPushButton>
#include <QPainter>
#include <QPointer>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QSlider>
#include <QSpinBox>
#include <QStyle>
#include <QStyleOptionSpinBox>
#include <QTextLayout>
#include <QTextOption>
#include <QToolButton>
#include <QVBoxLayout>
#include <QVariantAnimation>

#include <algorithm>
#include <array>
#include <climits>
#include <cmath>
#include <functional>
#include <iterator>
#include <utility>

#include "geryon/settings/sections.hh"
#include "geryon/settings/value_words.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "settings_lists.hh"

namespace geryon::ui::settings_window {

namespace {

using settings::Scope;
using settings::Spec;
using settings::Type;
using settings::Value;

/// The changed bar's width, at a row's left edge.
constexpr int kBar = 3;
/// A choice of up to five values, this many characters in all, shows them side by side.
constexpr qsizetype kSegmentedChars = 32;
/// The room a row's words keep, in characters, before the control goes on a line under them.
constexpr int kWordsRoom = 26;
/// What fields have room for, in characters: every one for a time, for a path, for other text, and
/// the least the longer two come down to.
constexpr int kTimeRoom = 11;
constexpr int kPathRoom = 38;
constexpr int kTextRoom = 26;
constexpr int kLeastRoom = 16;
/// A list's items wrap past this many characters.
constexpr int kListRoom = 50;
/// What a list could still hold is a menu of up to this many rows.
constexpr std::size_t kMenuRows = 24;
/// A number whose range is at most this wide gets a slider beside its field.
constexpr double kSliderInts = 200;
constexpr double kSliderFloats = 10;

/// A badge that says where the value comes from; a click shows every layer that sets it.
class OriginBadge final : public Chip {
 public:
  OriginBadge(const QString& text, Tone tone, std::function<void(QWidget*)> open, QWidget* parent)
      : Chip(text, tone, parent), open_(std::move(open)) {
    setObjectName(QStringLiteral("SettingOriginBadge"));
    setCursor(Qt::PointingHandCursor);
  }

 protected:
  void mouseReleaseEvent(QMouseEvent* event) override {
    if (event->button() == Qt::LeftButton && rect().contains(event->position().toPoint())) {
      open_(this);
      return;
    }
    Chip::mouseReleaseEvent(event);
  }

 private:
  std::function<void(QWidget*)> open_;
};

QColor token_color(std::string_view token) {
  const ThemeManager* tm = ThemeManager::instance();
  return tm != nullptr ? tm->color(token) : QColor();
}

/// A list setting's items as chips: × takes one out. Add puts one after them: one of `known`, what
/// they can be, that isn't there yet; what's typed (a comma between several) where that's anything.
class ChipList final : public QWidget {
 public:
  ChipList(const Spec& spec, std::vector<std::string> known, std::function<void(settings::StringList)> changed, QWidget* parent)
      : QWidget(parent), spec_(spec), known_(std::move(known)), changed_(std::move(changed)) {
    setObjectName(QStringLiteral("SettingsList"));
    flow_layout(this);
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
    rebuild();  // Add, while there's nothing in it
  }

  void set_items(settings::StringList items) {
    items_ = std::move(items);
    rebuild();
  }
  [[nodiscard]] const settings::StringList& items() const { return items_; }

  [[nodiscard]] bool hasHeightForWidth() const override { return true; }
  [[nodiscard]] int heightForWidth(int width) const override { return layout()->heightForWidth(width); }
  /// No wider than about half a row: a long list wraps under itself.
  [[nodiscard]] QSize sizeHint() const override {
    const int wide = std::min(layout()->sizeHint().width(), fontMetrics().averageCharWidth() * kListRoom);
    return {wide, layout()->heightForWidth(wide)};
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    // Escape gives up what's being typed, and goes no further: it would close the window.
    if (watched == adding_ && event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape) {
      rebuild();
      return true;
    }
    return QWidget::eventFilter(watched, event);
  }

 private:
  /// Takes an item out, with Undo.
  void remove(std::size_t at) {
    if (at >= items_.size()) return;
    settings::StringList left = items_;
    const std::string item = left[at];
    left.erase(left.begin() + static_cast<std::ptrdiff_t>(at));
    Note back;
    // Back into the list as it is by then, not the list as it was.
    back.undo = [self = QPointer<ChipList>(this), changed = changed_, left, item, at]() mutable {
      if (self != nullptr) left = self->items_;
      left.insert(left.begin() + static_cast<std::ptrdiff_t>(std::min(at, left.size())), item);
      changed(std::move(left));
    };
    // The change can make the page again: nothing of this one's is used after it.
    QWidget* over = window();
    const QString said = tr("Removed %1").arg(words(item));
    changed_(std::move(left));
    notify(over, said, Tone::Neutral, std::move(back));
  }

  [[nodiscard]] QString words(const std::string& item) const { return QString::fromStdString(settings::item_title(spec_, item)); }

  /// What it could still hold.
  [[nodiscard]] std::vector<std::string> left() const {
    std::vector<std::string> out;
    std::ranges::copy_if(known_, std::back_inserter(out), [this](const std::string& one) { return std::ranges::find(items_, one) == items_.end(); });
    return out;
  }

  void put(const std::string& item) {
    settings::StringList next = items_;
    next.push_back(item);
    changed_(std::move(next));
  }

  /// What it could still hold, to choose from: a menu under Add, or a list to search where that
  /// would be a long one.
  void offer(QWidget* add) {
    const std::vector<std::string> more = left();
    if (more.size() > kMenuRows) {
      Pick ask;
      ask.title = tr("Add to \u201c%1\u201d").arg(QString::fromStdString(settings::title(spec_)));
      ask.what = tr("name(s)");
      for (const std::string& item : more) ask.rows.push_back({words(item), {}, {}});
      const QPointer<ChipList> self(this);
      const std::optional<int> picked = pick(this, ask);
      if (self != nullptr && picked && *picked >= 0 && static_cast<std::size_t>(*picked) < more.size()) put(more[static_cast<std::size_t>(*picked)]);
      return;
    }
    auto* menu = new ItemMenu(this);
    menu->setObjectName(QStringLiteral("SettingsListMenu"));
    menu->setAttribute(Qt::WA_DeleteOnClose);
    for (const std::string& item : more) {
      menu->addAction(words(item).replace(QLatin1Char('&'), QLatin1String("&&")), this, [this, item] { put(item); });
    }
    menu->popup(add->mapToGlobal(QPoint(0, add->height())));
  }

  void type_one(QWidget* add) {
    add->hide();
    adding_ = new QLineEdit(this);
    adding_->setObjectName(QStringLiteral("SettingsListField"));
    adding_->setPlaceholderText(tr("Add, a comma between several"));
    adding_->setMinimumWidth(adding_->fontMetrics().averageCharWidth() * kTextRoom);
    adding_->installEventFilter(this);
    layout()->addWidget(adding_);
    adding_->setFocus(Qt::OtherFocusReason);
    connect(adding_, &QLineEdit::returnPressed, this, [this] {
      settings::StringList next = items_;
      for (const QString& part : adding_->text().split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        if (const QString item = part.trimmed(); !item.isEmpty()) next.push_back(item.toStdString());
      }
      if (next.size() == items_.size()) return rebuild();
      changed_(std::move(next));
    });
    updateGeometry();
  }

  void rebuild() {
    const bool typing = adding_ != nullptr && adding_->hasFocus();
    InPlace in_place(this, "item");
    if (typing) in_place.go_to({}, QStringLiteral("SettingsListAdd"));
    QLayout* flow = layout();
    adding_ = nullptr;
    while (QLayoutItem* item = flow->takeAt(0)) {
      if (QWidget* w = item->widget()) {
        w->hide();
        w->deleteLater();  // the button that asked for this may be on it
      }
      delete item;
    }
    if (items_.empty()) {
      auto* none = new QLabel(tr("None"), this);
      none->setObjectName(QStringLiteral("SettingsListNone"));
      none->setProperty("quiet", true);
      flow->addWidget(none);
    }
    for (std::size_t i = 0; i < items_.size(); ++i) {
      auto* chip = new QFrame(this);
      chip->setObjectName(QStringLiteral("SettingsListItem"));
      chip->setProperty("item", QString::fromStdString(items_[i]));
      auto* h = new QHBoxLayout(chip);
      h->setContentsMargins(space(Space::S), 0, 0, 0);
      h->setSpacing(0);
      auto* name = new RowText(words(items_[i]), 1, chip);
      name->setToolTip(name->full());
      h->addWidget(name, 1);
      auto* remove = new QToolButton(chip);
      remove->setObjectName(QStringLiteral("SettingsListRemove"));
      remove->setIcon(icon("x"));
      remove->setIconSize(QSize(icon_px(IconSize::Chip), icon_px(IconSize::Chip)));
      remove->setToolTip(tr("Take %1 out").arg(name->full()));
      remove->setAutoRaise(true);
      h->addWidget(remove);
      connect(remove, &QToolButton::clicked, this, [this, i] { this->remove(i); });
      flow->addWidget(chip);
    }
    auto* add = new QToolButton(this);
    add->setObjectName(QStringLiteral("SettingsListAdd"));
    add->setText(tr("Add"));
    add->setIcon(icon("plus"));
    add->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    add->setAutoRaise(true);
    if (known_.empty()) {
      connect(add, &QToolButton::clicked, this, [this, add] { type_one(add); });
    } else {
      connect(add, &QToolButton::clicked, this, [this, add] { offer(add); });
      add->setEnabled(!left().empty());
      if (!add->isEnabled()) add->setToolTip(tr("All there is to add is in the list"));
    }
    flow->addWidget(add);
    updateGeometry();
  }

  const Spec& spec_;
  std::vector<std::string> known_;
  std::function<void(settings::StringList)> changed_;
  settings::StringList items_;
  QLineEdit* adding_ = nullptr;
};

/// A color's swatch: it shows the color, and picks another.
class Swatch final : public QToolButton {
 public:
  explicit Swatch(QWidget* parent) : QToolButton(parent) {
    setObjectName(QStringLiteral("SettingsSwatch"));
    setToolTip(tr("Choose a color"));
    setCursor(Qt::PointingHandCursor);
  }
  void set_color(const QColor& color) {
    color_ = color;
    update();
  }
  [[nodiscard]] const QColor& color() const { return color_; }
  [[nodiscard]] QSize sizeHint() const override {
    const int side = fontMetrics().height() + space(Space::S);
    return {side, side};
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QRectF box = QRectF(rect()).adjusted(1.5, 1.5, -1.5, -1.5);
    p.setPen(QPen(token_color(underMouse() ? "ui.focus_border" : "ui.control_border"), 1));
    p.setBrush(color_.isValid() ? QBrush(color_) : QBrush(Qt::NoBrush));
    p.drawEllipse(box);
  }

 private:
  QColor color_;
};

/// A number's field: as wide as every other one, whatever its limits are, so a page's line up.
template <class Spin>
class NumberField final : public Spin {
 public:
  using Spin::Spin;
  [[nodiscard]] QSize sizeHint() const override {
    const QSize whole = Spin::sizeHint();
    QStyleOptionSpinBox option;
    this->initStyleOption(&option);
    // Five digits and a unit, a longer number without one, or a word for none; and the cursor.
    const int text = std::max(this->fontMetrics().horizontalAdvance(QStringLiteral("00000 MiB")), this->fontMetrics().horizontalAdvance(QStringLiteral("The system's"))) + 2;
    return {this->style()->sizeFromContents(QStyle::CT_SpinBox, &option, QSize(text, whole.height()), this).width(), whole.height()};
  }
  [[nodiscard]] QSize minimumSizeHint() const override { return sizeHint(); }
};

/// A field for text with room for `chars` digits' width of it, and for `least` where there's less.
class TextField final : public QLineEdit {
 public:
  TextField(int chars, int least, QWidget* parent) : QLineEdit(parent), chars_(chars), least_(least) {}
  [[nodiscard]] QSize sizeHint() const override { return {wide(chars_), QLineEdit::sizeHint().height()}; }
  [[nodiscard]] QSize minimumSizeHint() const override { return {wide(least_), QLineEdit::minimumSizeHint().height()}; }

 private:
  [[nodiscard]] int wide(int chars) const {
    // What Qt asks for is 17 x's and what's round them.
    const int round = QLineEdit::sizeHint().width() - 17 * fontMetrics().horizontalAdvance(QLatin1Char('x'));
    return round + chars * fontMetrics().horizontalAdvance(QLatin1Char('0'));
  }
  int chars_;
  int least_;
};

/// A slider beside its number: all of one length, shorter where a row has no room for it.
class NumberSlider final : public QSlider {
 public:
  explicit NumberSlider(QWidget* parent) : QSlider(Qt::Horizontal, parent) {
    setObjectName(QStringLiteral("SettingSlider"));
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
  }
  [[nodiscard]] QSize sizeHint() const override { return {fontMetrics().averageCharWidth() * 18, QSlider::sizeHint().height()}; }
  [[nodiscard]] QSize minimumSizeHint() const override { return {fontMetrics().averageCharWidth() * 6, QSlider::minimumSizeHint().height()}; }
};

/// A choice's values side by side, or as a menu where there isn't the room.
class ChoiceControl final : public QWidget {
 public:
  ChoiceControl(QWidget* segments, QComboBox* menu, QWidget* parent) : QWidget(parent), segments_(segments), menu_(menu) {
    segments->setParent(this);
    menu->setParent(this);
    menu->hide();
  }
  [[nodiscard]] QSize sizeHint() const override { return segments_->sizeHint(); }
  [[nodiscard]] QSize minimumSizeHint() const override { return {menu_->minimumSizeHint().width(), segments_->sizeHint().height()}; }

 protected:
  bool event(QEvent* event) override {
    if (event->type() == QEvent::LayoutRequest) {
      updateGeometry();
      arrange();
    }
    return QWidget::event(event);
  }
  void resizeEvent(QResizeEvent*) override { arrange(); }

 private:
  void arrange() {
    const bool side_by_side = width() >= segments_->sizeHint().width();
    segments_->setVisible(side_by_side);
    menu_->setVisible(!side_by_side);
    segments_->setGeometry(rect());
    menu_->setGeometry(0, 0, std::min(width(), menu_->sizeHint().width()), height());
  }
  QWidget* segments_;
  QComboBox* menu_;
};

/// The words a scope is called by on a badge.
QString scope_word(Scope scope) {
  switch (scope) {
    case Scope::System: return QObject::tr("System");
    case Scope::User: return QObject::tr("You");
    case Scope::Project: return QObject::tr("Project");
    case Scope::Program: return QObject::tr("Program");
    case Scope::Function: return QObject::tr("Function");
    case Scope::Window: return QObject::tr("Window");
    case Scope::Default: break;
  }
  return QObject::tr("Default");
}

}  // namespace

QString choice_words(std::string_view value) { return QString::fromStdString(settings::choice_title(value)); }

QString in_words(const Spec& spec, const Value& value) { return QString::fromStdString(settings::value_in_words(spec, value)); }

QString first_sentence(std::string_view doc) {
  const QString text = QString::fromUtf8(doc.data(), static_cast<qsizetype>(doc.size())).simplified();
  for (qsizetype at = text.indexOf(QLatin1String(". ")); at >= 0; at = text.indexOf(QLatin1String(". "), at + 1)) {
    // "e.g. " and "i.e. " aren't the end of a sentence.
    const QString before = text.left(at + 1).right(4);
    if (before == QLatin1String("e.g.") || before == QLatin1String("i.e.") || before.endsWith(QLatin1String("etc."))) continue;
    return text.left(at + 1);
  }
  return text;
}

std::string readable(std::string_view doc, const settings::Registry& registry) {
  static const QRegularExpression keyish(QStringLiteral(R"([a-z0-9_]+(?:\.[a-z0-9_]+)+)"));
  const QString text = QString::fromUtf8(doc.data(), static_cast<qsizetype>(doc.size()));
  QString out;
  qsizetype from = 0;
  for (auto it = keyish.globalMatch(text); it.hasNext();) {
    const QRegularExpressionMatch m = it.next();
    const settings::Spec* named = registry.find(m.captured().toStdString());
    if (named == nullptr) continue;
    out += text.mid(from, m.capturedStart() - from);
    out += QStringLiteral("\u201c%1\u201d").arg(QString::fromStdString(settings::title(*named)));
    from = m.capturedEnd();
  }
  out += text.mid(from);
  return out.toStdString();
}

QString marked(const QString& text, const QStringList& words, const QColor& mark) {
  // Where each word is, the overlaps merged.
  std::vector<std::pair<qsizetype, qsizetype>> spans;
  for (const QString& w : words) {
    if (w.isEmpty()) continue;
    for (qsizetype at = text.indexOf(w, 0, Qt::CaseInsensitive); at >= 0; at = text.indexOf(w, at + w.size(), Qt::CaseInsensitive)) {
      spans.emplace_back(at, at + w.size());
    }
  }
  std::ranges::sort(spans);
  QString out;
  qsizetype from = 0;
  for (std::size_t i = 0; i < spans.size();) {
    auto [start, end] = spans[i];
    for (++i; i < spans.size() && spans[i].first <= end; ++i) end = std::max(end, spans[i].second);
    if (start < from) start = from;
    out += text.mid(from, start - from).toHtmlEscaped();
    out += QStringLiteral("<span style=\"background-color:%1\">%2</span>").arg(mark.name(), text.mid(start, end - start).toHtmlEscaped());
    from = end;
  }
  out += text.mid(from).toHtmlEscaped();
  return out;
}

QString plain_reason(const std::string& message) {
  static const QRegularExpression key(QStringLiteral(R"(^[a-z0-9_]+(\.[a-z0-9_]+)+: )"));
  QString text = QString::fromStdString(message).remove(key);
  if (!text.isEmpty()) text[0] = text[0].toUpper();
  return text;
}

std::optional<Held> held(const RowHost& host, const Spec& spec) {
  const Scope here = host.scope();
  if (!spec.scopes.contains(here)) {
    return Held{Scope::Project, QObject::tr("Set in a project"), QObject::tr("It belongs to a project: it can't be set for you.")};
  }
  const auto now = host.store().resolve(spec.key, host.context());
  if (!now) return std::nullopt;
  const QString file = now->origin.source.empty() ? QString() : QStringLiteral(" (%1)").arg(QString::fromStdString(now->origin.source));
  if (now->locked) return Held{Scope::System, QObject::tr("Locked"), QObject::tr("Locked by the system's configuration%1").arg(file)};
  const Scope by = now->origin.scope;
  if (by <= here || by == Scope::Window) return std::nullopt;
  if (by == Scope::Project) {
    return Held{by, QObject::tr("Set by the project"), QObject::tr("The project sets it for everyone who opens it, which wins over what you set.")};
  }
  if (by == Scope::Program) {
    return Held{by, QObject::tr("Set for this program"), QObject::tr("It's set for this program alone, which wins over what's set here.")};
  }
  return Held{by, QObject::tr("Set for this function"), QObject::tr("It's set for this function alone, which wins over what's set here.")};
}

QString change_words(Scope scope) {
  switch (scope) {
    case Scope::Project: return QObject::tr("Change it for the project");
    case Scope::Program: return QObject::tr("Change it for this program");
    case Scope::Function: return QObject::tr("Change it for this function");
    default: return {};
  }
}

// --- Text on a few lines ----------------------------------------------------------------------

namespace {

/// `text` on lines `width` wide, `most` of them at most: how tall they are, and what shows on
/// them, the last cut short where there's more.
struct Fitted {
  int height = 0;
  QString shown;
  bool whole = true;
};

/// How much taller than a line of `font` one of `height` is: by a character the font hasn't, an
/// arrow or a Chinese one, which another font gives.
double over(double height, const QFont& font) { return std::max(0.0, height - QFontMetricsF(font).height()); }

/// How tall `text` is on one line.
int one_line(const QString& text, const QFont& font) {
  return QFontMetrics(font).lineSpacing() + static_cast<int>(std::ceil(over(QFontMetricsF(font).size(Qt::TextSingleLine, text).height(), font)));
}

Fitted fitted(const QString& text, const QFont& font, int width, int most) {
  const QFontMetrics metrics(font);
  const bool fits = metrics.horizontalAdvance(text) <= width;
  if (fits || most <= 1) return {one_line(text, font), fits ? text : metrics.elidedText(text, Qt::ElideRight, std::max(0, width)), fits};
  QTextLayout layout(text, font);
  layout.setTextOption(QTextOption(Qt::AlignLeft));
  layout.beginLayout();
  int lines = 0;
  int last = 0;
  double more = 0;
  bool whole = true;
  while (true) {
    QTextLine line = layout.createLine();
    if (!line.isValid()) break;
    line.setLineWidth(width);
    if (lines == most) {
      whole = false;
      break;
    }
    last = line.textStart();
    more += over(line.height(), font);
    ++lines;
  }
  layout.endLayout();
  const int height = std::max(1, lines) * metrics.lineSpacing() + static_cast<int>(std::ceil(more));
  if (whole) return {height, text, true};
  return {height, text.left(last) + metrics.elidedText(text.mid(last), Qt::ElideRight, std::max(0, width)), false};
}

}  // namespace

namespace {

/// The width a label of `width` has for its words.
int inside(const QWidget& label, int width) {
  const QMargins margins = label.contentsMargins();
  return width - margins.left() - margins.right() - 1;
}

}  // namespace

RowText::RowText(const QString& text, int most, QWidget* parent) : QLabel(parent), full_(text), most_(most) {
  setTextFormat(Qt::PlainText);
  setWordWrap(most > 1);
  setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  shown_ = full_;
  setText(full_);
}

void RowText::set_full(const QString& text) {
  if (text == full_) return;
  full_ = text;
  fit();
  updateGeometry();
}

void RowText::set_marks(QStringList words, const QColor& mark) {
  marks_ = std::move(words);
  mark_ = mark;
  setTextFormat(marks_.isEmpty() ? Qt::PlainText : Qt::RichText);
  setText(marks_.isEmpty() ? shown_ : marked(shown_, marks_, mark_));
}

bool RowText::fits(int width) const { return fitted(full_, font(), inside(*this, width), most_).whole; }

QSize RowText::sizeHint() const {
  ensurePolished();
  const QMargins margins = contentsMargins();
  return {fontMetrics().horizontalAdvance(full_) + 2 + margins.left() + margins.right(), one_line(full_, font())};
}

QSize RowText::minimumSizeHint() const {
  ensurePolished();
  const QSize whole = sizeHint();
  return {std::min(whole.width(), fontMetrics().averageCharWidth() * 12), whole.height()};
}

int RowText::heightForWidth(int width) const {
  ensurePolished();
  return fitted(full_, font(), inside(*this, width), most_).height;
}

void RowText::resizeEvent(QResizeEvent* event) {
  QLabel::resizeEvent(event);
  laid_out_ = true;
  fit();
}

void RowText::changeEvent(QEvent* event) {
  QLabel::changeEvent(event);
  if (event->type() != QEvent::FontChange) return;
  fit();
  updateGeometry();
}

void RowText::fit() {
  // Whole until it has been given a width.
  QString shown = laid_out_ ? fitted(full_, font(), inside(*this, width()), most_).shown : full_;
  if (shown == shown_) return;
  shown_ = std::move(shown);
  setText(marks_.isEmpty() ? shown_ : marked(shown_, marks_, mark_));
}

// --- The row ----------------------------------------------------------------------------------

/// A row's parts in their places. Measured for a width and placed by the same code, so that a row
/// is as tall as what's in it takes.
class RowFrame::Places final : public QLayout {
 public:
  enum Part : std::uint8_t { Title, Badges, Link, Key, Text, Reset, Control, More, Below, Error };
  static constexpr std::size_t kParts = 10;

  explicit Places(QWidget* row) : QLayout(row) { set_compact(false); }
  ~Places() override {
    for (QLayoutItem* item : parts_) delete item;
  }
  Places(const Places&) = delete;
  Places& operator=(const Places&) = delete;

  void put(Part part, QWidget* widget) {
    addChildWidget(widget);
    delete parts_[part];
    parts_[part] = new QWidgetItem(widget);
    invalidate();
  }
  /// The control at the row's top, not its middle.
  void set_on_top(bool on_top) { on_top_ = on_top; }
  void set_compact(bool compact) {
    compact_ = compact;
    const int side = compact ? space(Space::M) : space(Space::L);
    const int edge = compact ? space(Space::XS) : space(Space::S);
    setContentsMargins(side, edge, space(Space::M), edge);
  }

  void addItem(QLayoutItem* item) override { delete item; }  // its parts have places of their own
  [[nodiscard]] int count() const override {
    return static_cast<int>(std::ranges::count_if(parts_, [](const QLayoutItem* item) { return item != nullptr; }));
  }
  [[nodiscard]] QLayoutItem* itemAt(int index) const override {
    const std::size_t part = part_at(index);
    return part < kParts ? parts_[part] : nullptr;
  }
  QLayoutItem* takeAt(int index) override {
    const std::size_t part = part_at(index);
    return part < kParts ? std::exchange(parts_[part], nullptr) : nullptr;
  }
  [[nodiscard]] bool hasHeightForWidth() const override { return true; }
  [[nodiscard]] int heightForWidth(int width) const override {
    if (width != measured_width_) {
      measured_ = arrange(QRect(0, 0, width, 0), false);
      measured_width_ = width;
    }
    return measured_;
  }
  void invalidate() override {
    measured_width_ = -1;
    QLayout::invalidate();
  }
  void setGeometry(const QRect& rect) override {
    QLayout::setGeometry(rect);
    const bool was_under = under_;
    (void)arrange(rect, true);
    if (under_ != was_under) order_tabs(parentWidget());  // Tab goes as the parts stand now
  }
  [[nodiscard]] QSize sizeHint() const override {
    const QMargins m = contentsMargins();
    int words = title_line();
    if (shows(Text)) words = std::max(words, std::min(wants(Text).width(), words_room() * 2));
    const int width = m.left() + words + part_and_gap(Reset) + part_and_gap(Control) + part_and_gap(More) + m.right();
    return {width, heightForWidth(width)};
  }
  /// Narrow, with the control under the words, and the title and what's beside it on lines of their own.
  [[nodiscard]] QSize minimumSize() const override {
    const QMargins m = contentsMargins();
    int words = 0;
    for (const Part part : {Title, Badges, Link, Key, Text}) {
      if (shows(part)) words = std::max(words, parts_[part]->minimumSize().width());
    }
    int width = words + part_and_gap(Reset) + part_and_gap(More);
    for (const Part part : {Control, Below}) {
      if (shows(part)) width = std::max(width, parts_[part]->minimumSize().width());
    }
    width += m.left() + m.right();
    int height = 0;
    for (const Part part : {Title, Reset, Control, More}) {
      if (shows(part)) height = std::max(height, parts_[part]->minimumSize().height());
    }
    return {width, height + m.top() + m.bottom()};
  }

 private:
  /// The part that's the `index`th of those there are, as they stand: ⋯, on the title's line, comes
  /// before a control under it. kParts past the end.
  [[nodiscard]] std::size_t part_at(int index) const {
    for (std::size_t i = 0; i < kParts; ++i) {
      const std::size_t part = !under_ ? i : i == Control ? std::size_t{More} : i == More ? std::size_t{Control} : i;
      if (parts_[part] != nullptr && index-- == 0) return part;
    }
    return kParts;
  }
  [[nodiscard]] bool shows(Part part) const { return parts_[part] != nullptr && !parts_[part]->isEmpty(); }
  [[nodiscard]] QSize wants(Part part) const { return shows(part) ? parts_[part]->sizeHint() : QSize(0, 0); }
  /// A part at the row's right with the gap before it. The reset has its place while it's hidden.
  [[nodiscard]] int part_and_gap(Part part) const {
    const QSize s = part == Reset && parts_[Reset] != nullptr ? parts_[Reset]->widget()->sizeHint() : wants(part);
    return s.width() > 0 ? s.width() + space(Space::M) : 0;
  }
  [[nodiscard]] int words_room() const { return parentWidget()->fontMetrics().averageCharWidth() * kWordsRoom; }
  /// The title with all that's beside it, on one line.
  [[nodiscard]] int title_line() const {
    int width = 0;
    for (const Part part : {Title, Badges, Link, Key}) {
      if (shows(part)) width += (width > 0 ? space(Space::S) : 0) + wants(part).width();
    }
    return width;
  }
  /// How tall a badge is in the font of now: a title's line is that from the start, so that a badge
  /// that comes moves nothing.
  [[nodiscard]] static int badge_height() {
    static QFont font;
    static int height = 0;
    if (height == 0 || font != QApplication::font()) {
      font = QApplication::font();
      height = Chip(QStringLiteral("A")).sizeHint().height();
    }
    return height;
  }
  [[nodiscard]] static int height_of(const QLayoutItem* item, int width) { return item->hasHeightForWidth() ? item->heightForWidth(width) : item->sizeHint().height(); }

  /// The title, the badges, the link and the key from `at` on, going to a line of their own where they
  /// don't fit in `wide`; then the text. As tall as that is.
  int words(QPoint at, int wide, bool apply) const {
    const int gap = space(Space::S);
    const int least = compact_ ? 0 : badge_height();
    std::vector<std::pair<QLayoutItem*, QSize>> line;
    int used = 0;
    int y = at.y();
    const auto flush = [&] {
      int height = least;
      for (const auto& [item, size] : line) height = std::max(height, size.height());
      int x = at.x();
      for (const auto& [item, size] : line) {
        if (apply) item->setGeometry(QRect(QPoint(x, y + (height - size.height()) / 2), size));
        x += size.width() + gap;
      }
      if (!line.empty()) y += height;
      line.clear();
      used = 0;
    };
    for (const Part part : {Title, Badges, Link, Key}) {
      if (!shows(part)) continue;
      const int width = std::min(wants(part).width(), wide);
      if (!line.empty() && used + gap + width > wide) flush();
      used += (line.empty() ? 0 : gap) + width;
      line.emplace_back(parts_[part], QSize(width, height_of(parts_[part], width)));
    }
    flush();
    if (shows(Text)) {
      const int height = height_of(parts_[Text], wide);
      if (apply) parts_[Text]->setGeometry(QRect(at.x(), y, wide, height));
      y += height;
    }
    return y - at.y();
  }

  int arrange(const QRect& rect, bool apply) const {
    const QRect in = rect.marginsRemoved(contentsMargins());
    const int gap = space(Space::M);
    const QSize more = wants(More);
    const QSize reset = parts_[Reset] != nullptr ? parts_[Reset]->widget()->sizeHint() : QSize(0, 0);
    const QSize control = wants(Control);
    // Where controls end: before ⋯, on every row.
    const int end = in.x() + in.width() - part_and_gap(More);
    const int side = part_and_gap(Reset);
    const int room = std::max(wants(Title).width(), shows(Text) ? words_room() : 0);
    const bool beside = shows(Control) && end - in.x() - side - control.width() - gap >= room;
    const int words_end = (beside ? end - control.width() - gap : end) - side;
    const int wide = std::max(1, words_end - in.x());

    const int words_height = words(in.topLeft(), wide, false);
    const int control_height = beside ? height_of(parts_[Control], control.width()) : 0;
    const int line = std::max({words_height, control_height, reset.height(), more.height()});
    const auto level = [&](int height) { return in.y() + (on_top_ && beside ? 0 : (line - height) / 2); };
    if (apply) {
      under_ = shows(Control) && !beside;
      (void)words(QPoint(in.x(), level(words_height)), wide, true);
      if (reset.width() > 0) {
        parts_[Reset]->widget()->setGeometry(QRect(QPoint((beside ? end - control.width() - gap : end) - reset.width(), level(reset.height())), reset));
      }
      if (beside) parts_[Control]->setGeometry(QRect(end - control.width(), level(control_height), control.width(), control_height));
      if (more.width() > 0) parts_[More]->setGeometry(QRect(QPoint(end + gap, level(more.height())), more));
    }
    int y = in.y() + line;
    if (shows(Control) && !beside) {
      const int width = std::min(control.width(), in.width());
      const int height = height_of(parts_[Control], width);
      y += space(Space::S);
      if (apply) parts_[Control]->setGeometry(QRect(in.x(), y, width, height));
      y += height;
    }
    if (shows(Below)) {
      const int height = height_of(parts_[Below], in.width());
      y += space(Space::S);
      if (apply) parts_[Below]->setGeometry(QRect(in.x(), y, in.width(), height));
      y += height;
    }
    if (shows(Error)) {
      const int height = height_of(parts_[Error], in.width());
      y += space(Space::XS);
      if (apply) parts_[Error]->setGeometry(QRect(in.x(), y, in.width(), height));
      y += height;
    }
    return y - rect.y() + contentsMargins().bottom();
  }

  std::array<QLayoutItem*, kParts> parts_{};
  bool on_top_ = false;
  bool compact_ = false;
  mutable bool under_ = false;  ///< the control was given a line of its own, under the words
  mutable int measured_width_ = -1;
  mutable int measured_ = 0;
};

RowFrame::RowFrame(QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("SettingRow"));
  // Tab reaches the row itself; from there the arrows go row to row (keyPressEvent).
  setFocusPolicy(Qt::TabFocus);
  QSizePolicy policy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  policy.setHeightForWidth(true);
  setSizePolicy(policy);
  places_ = new Places(this);
  title_ = new RowText({}, 2, this);
  title_->setObjectName(QStringLiteral("SettingTitle"));
  places_->put(Places::Title, title_);
  badges_ = new QWidget(this);
  auto* chips = new QHBoxLayout(badges_);
  chips->setContentsMargins(0, 0, 0, 0);
  chips->setSpacing(space(Space::XS));
  badges_->hide();
  places_->put(Places::Badges, badges_);
  error_ = new QLabel(this);
  error_->setObjectName(QStringLiteral("SettingError"));
  error_->setProperty("error", true);
  error_->setWordWrap(true);
  error_->setTextFormat(Qt::PlainText);
  set_text_role(error_, TextRole::Small);
  error_->hide();
  places_->put(Places::Error, error_);
  reset_ = new QToolButton(this);
  reset_->setObjectName(QStringLiteral("SettingReset"));
  reset_->setIcon(icon("rotate-ccw"));
  reset_->setAutoRaise(true);
  reset_->hide();
  connect(reset_, &QToolButton::clicked, this, &RowFrame::reset_clicked);
  places_->put(Places::Reset, reset_);
}

void RowFrame::set_title(const QString& title) {
  title_->set_full(title);
  setAccessibleName(title);
}

QString RowFrame::title() const { return title_->full(); }

void RowFrame::set_title_tip(const QString& tip) { title_->setToolTip(tip); }

void RowFrame::set_text(const QString& text, const QString& tip) {
  if (line_ == nullptr) {
    line_ = new RowText({}, 2, this);
    line_->setObjectName(QStringLiteral("SettingLine"));
    line_->setProperty("quiet", true);
    set_text_role(line_, TextRole::Small);
    places_->put(Places::Text, line_);
  }
  line_->set_full(text);
  line_->setToolTip(tip);
  line_->setVisible(!text.isEmpty());
}

void RowFrame::set_badges(std::vector<RowBadge> badges) {
  const bool same = std::ranges::equal(badges, shown_badges_, [](const RowBadge& a, const RowBadge& b) { return a.text == b.text && a.tone == b.tone && a.tip == b.tip; });
  shown_badges_ = std::move(badges);
  if (same) return;
  QLayout* chips = badges_->layout();
  while (QLayoutItem* item = chips->takeAt(0)) {
    if (QWidget* gone = item->widget()) {
      gone->hide();
      gone->deleteLater();  // it may be the one clicked
    }
    delete item;
  }
  for (std::size_t i = 0; i < shown_badges_.size(); ++i) {
    const RowBadge& b = shown_badges_[i];
    Chip* chip = nullptr;
    if (b.open) {
      chip = new OriginBadge(b.text, b.tone, [this, i](QWidget* at) { if (i < shown_badges_.size()) shown_badges_[i].open(at); }, badges_);
    } else {
      chip = new Chip(b.text, b.tone, badges_);
    }
    chip->setToolTip(b.tip);
    chips->addWidget(chip);
  }
  badges_->setVisible(!shown_badges_.empty());
}

void RowFrame::set_link(const QString& text) {
  if (link_ == nullptr) {
    if (text.isEmpty()) return;
    link_ = new QPushButton(this);
    link_->setObjectName(QStringLiteral("SettingLink"));
    link_->setProperty("link", true);
    link_->setAutoDefault(false);
    link_->setCursor(Qt::PointingHandCursor);
    set_text_role(link_, TextRole::Small);
    connect(link_, &QPushButton::clicked, this, &RowFrame::link_clicked);
    places_->put(Places::Link, link_);
  }
  link_->setText(text);
  link_->setVisible(!text.isEmpty());
}

void RowFrame::show_key(const QString& key, const QFont& font) {
  if (key_ == nullptr) {
    if (key.isEmpty()) return;
    key_ = new RowText({}, 1, this);
    key_->setObjectName(QStringLiteral("SettingKey"));
    key_->setProperty("quiet", true);
    key_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    places_->put(Places::Key, key_);
  }
  key_->setFont(font);
  key_->set_full(key);
  key_->setVisible(!key.isEmpty());
}

void RowFrame::set_control(QWidget* control) {
  control_ = control;
  if (control == nullptr) return;
  guard_wheels(control);
  places_->put(Places::Control, control);
}

void RowFrame::set_below(QWidget* below) {
  below_ = below;
  guard_wheels(below);
  places_->put(Places::Below, below);
}

void RowFrame::set_control_on_top() { places_->set_on_top(true); }

void RowFrame::add_menu_button(const QString& tip) {
  more_ = new QToolButton(this);
  more_->setObjectName(QStringLiteral("SettingMore"));
  more_->setIcon(icon("ellipsis"));
  more_->setAutoRaise(true);
  more_->setToolTip(tip);
  connect(more_, &QToolButton::clicked, this, [this] { Q_EMIT menu_asked(more_); });
  places_->put(Places::More, more_);
}

void RowFrame::set_changed(bool changed) {
  if (changed == changed_) return;
  changed_ = changed;
  update();
}

void RowFrame::set_reset(const QString& tip) {
  reset_->setToolTip(tip);
  reset_->setAccessibleName(tip);
  reset_->setVisible(!tip.isEmpty());
}

void RowFrame::set_compact() {
  if (line_ != nullptr) line_->hide();
  if (more_ != nullptr) more_->hide();
  places_->set_compact(true);
}

RowFrame* RowFrame::neighbor(int step) const {
  std::vector<RowFrame*> showing;
  for (RowFrame* r : window()->findChildren<RowFrame*>()) {
    if (r->isVisible()) showing.push_back(r);
  }
  const auto at = std::ranges::find(showing, this);
  if (at == showing.end()) return nullptr;
  const auto i = (at - showing.begin()) + step;
  return i >= 0 && i < static_cast<std::ptrdiff_t>(showing.size()) ? showing[static_cast<std::size_t>(i)] : nullptr;
}

void RowFrame::keyPressEvent(QKeyEvent* event) {
  if (!hasFocus()) {
    // From the control: Escape back to the row; the rest goes on up.
    if (event->key() == Qt::Key_Escape) {
      give_up();
      show_error({});
      setFocus(Qt::OtherFocusReason);
      return;
    }
    QWidget::keyPressEvent(event);
    return;
  }
  auto* button = qobject_cast<QAbstractButton*>(control_);
  const bool turns = button != nullptr && button->isCheckable();
  switch (event->key()) {
    case Qt::Key_Up:
    case Qt::Key_Down:
      if (RowFrame* next = neighbor(event->key() == Qt::Key_Up ? -1 : 1)) {
        next->setFocus(Qt::OtherFocusReason);
        // Its scroll area brings it into view.
        for (QWidget* up = next->parentWidget(); up != nullptr; up = up->parentWidget()) {
          if (auto* area = qobject_cast<QScrollArea*>(up)) {
            area->ensureWidgetVisible(next, 0, space(Space::XL));
            break;
          }
        }
      }
      return;
    case Qt::Key_Space:
      if (turns) {
        if (button->isEnabled()) button->click();
        return;
      }
      break;
    case Qt::Key_Return:
    case Qt::Key_Enter:
      if (control_ != nullptr && control_->isEnabled()) {
        if (turns) {
          button->click();
          return;
        }
        // The control, or the first part of it that takes the keyboard (a segment, a field).
        QWidget* into = control_->focusPolicy() & Qt::TabFocus ? control_ : nullptr;
        for (QWidget* part : control_->findChildren<QWidget*>()) {
          if (into != nullptr) break;
          if ((part->focusPolicy() & Qt::TabFocus) && part->isVisibleTo(control_)) into = part;
        }
        if (into != nullptr) into->setFocus(Qt::TabFocusReason);
      }
      return;
    default:
      break;
  }
  QWidget::keyPressEvent(event);
}

void RowFrame::focusInEvent(QFocusEvent* event) {
  QWidget::focusInEvent(event);
  update();
}

void RowFrame::focusOutEvent(QFocusEvent* event) {
  QWidget::focusOutEvent(event);
  update();
}

void RowFrame::contextMenuEvent(QContextMenuEvent* event) {
  if (more_ == nullptr || more_->isHidden()) return QWidget::contextMenuEvent(event);
  Q_EMIT menu_asked(more_);
}

void RowFrame::show_error(const QString& text) {
  error_->setText(text);
  error_->setVisible(!text.isEmpty());
}

QString RowFrame::error() const { return error_->isHidden() ? QString() : error_->text(); }

void RowFrame::flash() {
  if (current_motion() == MotionLevel::None) return;
  if (flash_ == nullptr) {
    flash_ = new QVariantAnimation(this);
    flash_->setDuration(motion_ms(Motion::Flash) * 3);
    flash_->setKeyValueAt(0, 0.0);
    flash_->setKeyValueAt(0.15, 1.0);
    flash_->setKeyValueAt(0.6, 1.0);
    flash_->setKeyValueAt(1, 0.0);
    connect(flash_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) {
      lit_ = v.toDouble();
      update();
    });
  }
  flash_->stop();
  flash_->start();
}

void RowFrame::paintEvent(QPaintEvent*) {
  QPainter p(this);
  if (hasFocus()) {
    // Reached by the keyboard: a ring inside the row.
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(token_color("ui.focus_border"), 2));
    p.setBrush(Qt::NoBrush);
    p.drawRoundedRect(QRectF(rect()).adjusted(2, 2, -2, -2), current_radii().control, current_radii().control);
  }
  if (lit_ > 0) {
    QColor accent = token_color("ui.accent");
    accent.setAlphaF(0.16 * lit_);
    p.fillRect(rect(), accent);
  }
  if (changed_) paint_changed_bar(p, rect());
}

void paint_changed_bar(QPainter& p, const QRect& row) {
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  p.setBrush(token_color("ui.accent"));
  const int inset = space(Space::S);
  p.drawRoundedRect(QRectF(row.x(), row.y() + inset, kBar, row.height() - 2 * inset), kBar / 2.0, kBar / 2.0);
}

// --- A setting's row --------------------------------------------------------------------------

SettingRow::SettingRow(const Spec& spec, RowHost& host, QWidget* parent) : RowFrame(parent), spec_(spec), host_(host) {
  setProperty("settingKey", QString::fromStdString(spec.key));
  set_title(QString::fromStdString(settings::title(spec)));
  // The key on hover, for people who think in keys; the description whole under it.
  const std::string doc = readable(spec.doc, host_.store().registry());
  set_title_tip(QStringLiteral("%1\n\n%2").arg(QString::fromStdString(spec.key), QString::fromStdString(doc)));
  const std::string_view brief = settings::mapped_line(spec.key);
  if (const QString line = brief.empty() ? first_sentence(doc) : QString::fromUtf8(brief.data(), static_cast<qsizetype>(brief.size())); !line.isEmpty()) {
    set_text(line, QString::fromStdString(doc));
  }
  build_control();
  add_menu_button(tr("Copy, where it comes from, set for the project"));
  connect(this, &RowFrame::menu_asked, this, [this](QWidget* anchor) { host_.row_menu(spec_, anchor); });
  connect(this, &RowFrame::reset_clicked, this, [this] {
    if (host_.resets_with_undo()) {
      host_.reset_all({spec_.key}, {});
      return refresh();
    }
    const Result<void> r = host_.reset(spec_);
    show_error(r ? QString() : plain_reason(r.error().message));
    refresh();
  });
  connect(this, &RowFrame::link_clicked, this, [this] {
    if (const auto by = held(host_, spec_)) host_.edit_at(spec_, by->by);
  });
  refresh();
}

void SettingRow::build_control() {
  // An Undo in a toast can come once the page, and this row, has been left.
  const auto commit_to = [row = QPointer<SettingRow>(this), &host = host_, &spec = spec_](const Value& v) {
    if (row != nullptr) row->commit(v);
    else (void)host.set(spec, v);
  };
  if (RowHost::Editor own = host_.editor(spec_, commit_to, this); own.widget != nullptr) {
    show_ = std::move(own.show);
    says_ = std::move(own.says);
    set_control(own.opener);
    return set_below(own.widget);
  }
  const Choices* known = host_.choices(spec_.key);
  if (known != nullptr && spec_.type != Type::List) return build_choice(known->values);
  switch (spec_.type) {
    case Type::Bool: {
      auto* s = new Switch(this);
      s->setAccessibleName(title());
      connect(s, &Switch::toggled, this, [this](bool on) { commit(on); });
      show_ = [s](const Value& v) {
        const QSignalBlocker quiet(s);
        s->setChecked(std::get<bool>(v));
      };
      return set_control(s);
    }
    case Type::Enum: return build_choice(spec_.enum_values);
    case Type::Int:
    case Type::Float: return build_number();
    case Type::List: {
      auto* list = new ChipList(spec_, known != nullptr ? known->values : spec_.enum_values, commit_to, this);
      show_ = [list](const Value& v) {
        if (list->items() != std::get<settings::StringList>(v)) list->set_items(std::get<settings::StringList>(v));
      };
      set_control(list);
      return set_control_on_top();
    }
    case Type::Font: {
      auto* fonts = new QFontComboBox(this);
      if (spec_.key.find("code_font") != std::string::npos) fonts->setFontFilters(QFontComboBox::MonospacedFonts);
      fonts->setEditable(true);
      fonts->setMinimumContentsLength(kLeastRoom);
      fonts->lineEdit()->setPlaceholderText(tr("Choose a font"));
      fonts->setAccessibleName(title());
      connect(fonts, &QFontComboBox::currentFontChanged, this, [this](const QFont& font) { commit(font.family().toStdString()); });
      show_ = [fonts](const Value& v) {
        const QSignalBlocker quiet(fonts);
        fonts->setCurrentText(QString::fromStdString(std::get<std::string>(v)));
      };
      return set_control(fonts);
    }
    case Type::KeyBinding: {
      auto* keys = new QKeySequenceEdit(this);
      keys->setClearButtonEnabled(true);
      keys->setAccessibleName(title());
      connect(keys, &QKeySequenceEdit::editingFinished, this, [this, keys] {
        commit(keys->keySequence().toString(QKeySequence::PortableText).toStdString());
      });
      show_ = [keys](const Value& v) {
        const QSignalBlocker quiet(keys);
        keys->setKeySequence(QKeySequence(QString::fromStdString(std::get<std::string>(v)), QKeySequence::PortableText));
      };
      return set_control(keys);
    }
    case Type::Color: return build_color();
    default: return build_text();
  }
}

void SettingRow::build_choice(const std::vector<std::string>& values) {
  QStringList labels;
  qsizetype chars = 0;
  for (const std::string& v : values) {
    labels << choice_words(v);
    chars += labels.back().size();
  }
  auto* menu = new QComboBox(this);
  for (qsizetype i = 0; i < labels.size(); ++i) menu->addItem(labels[i], QString::fromStdString(values[static_cast<std::size_t>(i)]));
  menu->setSizeAdjustPolicy(QComboBox::AdjustToContents);
  menu->setAccessibleName(title());
  connect(menu, &QComboBox::activated, this, [this, menu](int i) {
    if (i >= 0) commit(menu->itemData(i).toString().toStdString());
  });
  const auto show_in_menu = [menu](const Value& v) {
    const QSignalBlocker quiet(menu);
    const QString value = QString::fromStdString(std::get<std::string>(v));
    int at = menu->findData(value);
    if (at < 0) {
      // What's set stays visible, whatever it is.
      menu->addItem(choice_words(value.toStdString()), value);
      at = menu->count() - 1;
    }
    menu->setCurrentIndex(at);
  };
  // A value set that isn't one of them (a theme since deleted) shows in a list, which keeps it.
  bool listed = true;
  if (const auto now = host_.store().resolve(spec_.key, host_.context())) {
    if (const auto* text = std::get_if<std::string>(&now->value)) listed = std::ranges::find(values, *text) != values.end();
  }
  if (!listed || labels.size() < 2 || labels.size() > 5 || chars > kSegmentedChars) {
    show_ = show_in_menu;
    return set_control(menu);
  }
  QButtonGroup* group = nullptr;
  QWidget* segments = segmented_switch(labels, this, group);
  segments->setObjectName(QStringLiteral("Segmented"));
  connect(group, &QButtonGroup::idClicked, this, [this, values](int id) {
    if (id >= 0 && static_cast<std::size_t>(id) < values.size()) commit(values[static_cast<std::size_t>(id)]);
  });
  show_ = [group, values, show_in_menu](const Value& v) {
    show_in_menu(v);
    const auto at = std::ranges::find(values, std::get<std::string>(v));
    if (QAbstractButton* b = at != values.end() ? group->button(static_cast<int>(at - values.begin())) : nullptr) {
      const QSignalBlocker quiet(b);
      b->setChecked(true);
      return;
    }
    // A value none of the choices is: none shows as chosen.
    group->setExclusive(false);
    for (QAbstractButton* b : group->buttons()) b->setChecked(false);
    group->setExclusive(true);
  };
  set_control(new ChoiceControl(segments, menu, this));
}

void SettingRow::build_number() {
  const bool whole = spec_.type == Type::Int;
  const double lo = spec_.min.value_or(whole ? double(INT_MIN) : -1e12);
  const double hi = spec_.max.value_or(whole ? double(INT_MAX) : 1e12);
  const QString unit = QString::fromStdString(settings::unit_suffix(spec_.key));
  // What 0 says where it isn't a number of anything ("No limit").
  const std::string_view zero = lo == 0 ? settings::zero_word(spec_.key) : std::string_view();
  const QString none = QString::fromUtf8(zero.data(), static_cast<qsizetype>(zero.size()));
  QAbstractSpinBox* field = nullptr;
  std::function<void(double)> set_field;
  if (whole) {
    auto* spin = new NumberField<QSpinBox>(this);
    spin->setRange(static_cast<int>(std::max(lo, double(INT_MIN))), static_cast<int>(std::min(hi, double(INT_MAX))));
    spin->setSuffix(unit);
    spin->setKeyboardTracking(false);
    connect(spin, &QSpinBox::valueChanged, this, [this](int v) { commit(std::int64_t{v}); });
    set_field = [spin](double v) {
      const QSignalBlocker quiet(spin);
      spin->setValue(static_cast<int>(v));
    };
    field = spin;
  } else {
    auto* spin = new NumberField<QDoubleSpinBox>(this);
    spin->setDecimals(settings::decimals(spec_));
    spin->setRange(lo, hi);
    spin->setSingleStep(hi - lo <= 2 ? 0.05 : hi - lo <= 20 ? 0.1 : 1);
    spin->setSuffix(unit);
    spin->setKeyboardTracking(false);
    connect(spin, &QDoubleSpinBox::valueChanged, this, [this](double v) { commit(v); });
    set_field = [spin](double v) {
      const QSignalBlocker quiet(spin);
      spin->setValue(v);
    };
    field = spin;
  }
  field->setSpecialValueText(none);
  field->setAccessibleName(title());
  const auto read = [whole](const Value& v) { return whole ? static_cast<double>(std::get<std::int64_t>(v)) : std::get<double>(v); };
  if (!spec_.min || !spec_.max || hi <= lo || hi - lo > (whole ? kSliderInts : kSliderFloats)) {
    show_ = [set_field, read](const Value& v) { set_field(read(v)); };
    return set_control(field);
  }
  // A small range: a slider beside the number, committed where it's let go.
  const int steps = whole ? static_cast<int>(hi - lo) : 100;
  auto* box = new QWidget(this);
  auto* row = new QHBoxLayout(box);
  row->setContentsMargins(0, 0, 0, 0);
  row->setSpacing(space(Space::M));
  auto* slider = new NumberSlider(box);
  slider->setRange(0, steps);
  const auto at = [lo, hi, steps](double v) { return static_cast<int>(std::lround((v - lo) / (hi - lo) * steps)); };
  const auto value_at = [lo, hi, steps, whole](int s) {
    const double v = lo + (hi - lo) * s / steps;
    return whole ? std::round(v) : std::round(v * 100) / 100;
  };
  row->addWidget(slider, 1);
  field->setParent(box);
  row->addWidget(field);
  connect(slider, &QSlider::valueChanged, this, [this, slider, set_field, value_at, whole](int s) {
    set_field(value_at(s));
    if (!slider->isSliderDown()) whole ? commit(static_cast<std::int64_t>(value_at(s))) : commit(value_at(s));
  });
  connect(slider, &QSlider::sliderReleased, this, [this, slider, value_at, whole] {
    whole ? commit(static_cast<std::int64_t>(value_at(slider->value()))) : commit(value_at(slider->value()));
  });
  show_ = [slider, set_field, read, at](const Value& v) {
    set_field(read(v));
    const QSignalBlocker quiet(slider);
    slider->setValue(at(read(v)));
  };
  set_control(box);
}

void SettingRow::build_text() {
  // Text: strings, paths, colors and times, read as the CLI reads them.
  const bool time = spec_.type == Type::Duration;
  const bool path = spec_.type == Type::Path;
  auto* field = new TextField(time ? kTimeRoom : path ? kPathRoom : kTextRoom, time ? kTimeRoom : kLeastRoom, this);
  typed_ = field;
  field->setAccessibleName(title());
  connect(field, &QLineEdit::textChanged, field, &QWidget::setToolTip);  // one longer than the field, whole
  const auto words = [this, time](const Value& v) {
    return time ? in_words(spec_, v) : QString::fromStdString(std::get<std::string>(v));
  };
  connect(field, &QLineEdit::editingFinished, this, [this, field, words] {
    const auto now = host_.store().resolve(spec_.key, host_.context());
    if (now && field->text() == words(now->value)) return refuse({});
    const auto parsed = settings::parse_text(spec_, field->text().toStdString());
    if (!parsed) return refuse(plain_reason(parsed.error().message));
    commit(*parsed);
  });
  show_ = [field, words](const Value& v) {
    const QSignalBlocker quiet(field);
    field->setText(words(v));
    field->setToolTip(field->text());
  };
  if (!path) return set_control(field);
  const std::string& key = spec_.key;
  const bool folder = key.find("dir") != std::string::npos || key.find("folder") != std::string::npos || key.ends_with("path") ||
                      key.ends_with("roots") || key.ends_with("home");
  QWidget* box = path_control(field, folder ? PathKind::Folder : PathKind::Open);
  box->setParent(this);
  set_control(box);
}

void SettingRow::build_color() {
  // The color, seen and picked, beside its words; a menu of the words it can be besides a color.
  auto* box = new QWidget(this);
  auto* row = new QHBoxLayout(box);
  row->setContentsMargins(0, 0, 0, 0);
  row->setSpacing(space(Space::S));
  auto* swatch = new Swatch(box);
  row->addWidget(swatch);
  auto* field = new TextField(kTimeRoom + 1, kTimeRoom, box);
  typed_ = field;
  field->setAccessibleName(title());
  QComboBox* menu = nullptr;
  if (!spec_.enum_values.empty()) {
    menu = new QComboBox(box);
    menu->setEditable(true);
    // What's typed is a value to check, never one more item.
    menu->setInsertPolicy(QComboBox::NoInsert);
    menu->setLineEdit(field);
    menu->setAccessibleName(title());
    for (const std::string& word : spec_.enum_values) menu->addItem(choice_words(word), QString::fromStdString(word));
    menu->setCompleter(nullptr);
    menu->setMinimumContentsLength(kTimeRoom - 2);  // #RRGGBBAA
    framed_ = menu;
    connect(menu, &QComboBox::activated, this, [this, menu](int i) {
      if (i >= 0) commit(menu->itemData(i).toString().toStdString());
    });
    row->addWidget(menu, 1);
  } else {
    row->addWidget(field, 1);
  }
  const auto take = [this, field, menu] {
    const QString typed = field->text().trimmed();
    // A choice by its words is that choice; anything else is taken as typed.
    const int named = menu != nullptr ? menu->findText(typed, Qt::MatchFixedString) : -1;
    const std::string value = (named >= 0 ? menu->itemData(named).toString() : typed).toStdString();
    const auto now = host_.store().resolve(spec_.key, host_.context());
    if (now && std::get<std::string>(now->value) == value) return refuse({});
    commit(value);
  };
  connect(field, &QLineEdit::editingFinished, this, take);
  connect(swatch, &Swatch::clicked, this, [this, field, swatch, take] {
    // The theme's tints, or a color of one's own; None leaves it as it is.
    Tint tint;
    tint.title = title();
    if (swatch->color().isValid()) tint.current = swatch->color();
    const TintChoice choice = pick_tint(swatch, swatch->mapToGlobal(QPoint(0, swatch->height())), tint);
    if (!choice.chosen || !choice.color || !choice.color->isValid()) return;
    const QColor& chosen = *choice.color;
    field->setText(chosen.alpha() == 255 ? chosen.name(QColor::HexRgb) : chosen.name(QColor::HexArgb));
    take();
  });
  show_ = [this, field, menu, swatch](const Value& v) {
    const QString text = QString::fromStdString(std::get<std::string>(v));
    const QSignalBlocker quiet(field);
    if (menu != nullptr) {
      const QSignalBlocker still(menu);
      const int named = menu->findData(text);
      menu->setCurrentIndex(named);
      field->setText(named >= 0 ? menu->itemText(named) : text);
    } else {
      field->setText(text);
    }
    // A word it can be besides a color: the color that's in use.
    const bool word = std::ranges::find(spec_.enum_values, text.toStdString()) != spec_.enum_values.end();
    swatch->set_color(text.startsWith(QLatin1Char('#')) ? QColor(text) : token_color(word ? "ui.accent" : std::string_view(text.toStdString())));
  };
  set_control(box);
}

void SettingRow::commit(const Value& value) {
  if (refreshing_) return;
  const Result<void> r = host_.set(spec_, value);
  if (!r && typed_ != nullptr) return refuse(plain_reason(r.error().message));
  show_error(r ? QString() : plain_reason(r.error().message));
  refresh();
}

void SettingRow::refuse(const QString& why) {
  if (QWidget* framed = framed_ != nullptr ? framed_ : typed_; framed != nullptr && framed->property("invalid").toBool() == why.isEmpty()) {
    framed->setProperty("invalid", !why.isEmpty());
    framed->style()->polish(framed);
    refused_ = !why.isEmpty();
  }
  show_error(why);
}

void SettingRow::give_up() { refresh(); }

void SettingRow::set_compact() {
  RowFrame::set_compact();
  set_title_tip(QString::fromStdString(readable(spec_.doc, host_.store().registry())));
}

void SettingRow::refresh() {
  const auto resolved = host_.store().resolve(spec_.key, host_.context());
  if (!resolved) return;
  refreshing_ = true;
  if (show_) show_(resolved->value);
  if (says_) set_text(says_(), QString::fromStdString(readable(spec_.doc, host_.store().registry())));
  if (refused_) refuse({});
  set_changed(resolved->value != spec_.default_value);
  const Scope here = host_.scope();
  set_here_ = resolved->origin.scope == here || std::ranges::any_of(resolved->overridden, [here](const settings::Origin& o) { return o.scope == here; });
  const std::optional<Held> by = held(host_, spec_);
  if (set_here_ && !resolved->locked) {
    // What the value goes back to: the next layer's, or the default.
    const bool under = std::ranges::any_of(resolved->overridden, [here](const settings::Origin& o) { return o.scope != here; });
    set_reset(under ? tr("Reset: what's set for %1 applies again").arg(scope_word(resolved->overridden.back().scope).toLower())
                    : tr("Reset to %1").arg(in_words(spec_, spec_.default_value)));
  } else {
    set_reset({});
  }
  for (QWidget* part : {control(), below()}) {
    if (part == nullptr) continue;
    part->setEnabled(!by);
    part->setToolTip(by ? by->why : QString());
  }
  set_link(by && host_.can_edit_at(by->by) ? change_words(by->by) : QString());
  update_badges(*resolved);
  refreshing_ = false;
}

void SettingRow::update_badges(const settings::Resolved& resolved) {
  std::vector<RowBadge> badges;
  // Where the value comes from: a click on it shows every layer, where the host can.
  const auto origin = [this, &badges](const QString& text, Tone tone, const QString& tip) {
    if (!host_.shows_origin()) return badges.push_back({text, tone, tip, {}});
    badges.push_back({text, tone, tip + QLatin1Char('\n') + tr("Click to see every layer that sets it"),
                      [this](QWidget* at) { host_.show_origin(spec_, at); }});
  };
  const Scope from = resolved.origin.scope;
  if (const auto by = held(host_, spec_)) {
    origin(by->badge, resolved.locked ? Tone::Neutral : Tone::Accent, by->why);
  } else if (from == Scope::System) {
    origin(tr("System"), Tone::Neutral, tr("Set by the system's configuration%1").arg(resolved.origin.source.empty() ? QString() : QStringLiteral(" (%1)").arg(QString::fromStdString(resolved.origin.source))));
  } else if (from == Scope::Default && !resolved.origin.source.empty()) {
    origin(tr("Ghidra"), Tone::Neutral, tr("From Ghidra's preferences (%1) until it's set here").arg(QString::fromStdString(resolved.origin.source)));
  }
  if (spec_.apply == settings::Apply::Restart) badges.push_back({tr("Restart"), Tone::Warning, tr("Takes effect when Geryon starts again"), {}});
  set_badges(std::move(badges));
}

void SettingRow::highlight(const QStringList& words) {
  const ThemeManager* tm = ThemeManager::instance();
  const QColor mark = tm != nullptr ? tm->color("listing.find_match") : palette().color(QPalette::Highlight);
  title_->set_marks(words, mark);
  if (line_ != nullptr) line_->set_marks(words, mark);
  // A word neither says: it's in the key (or the place, the choices), so the key shows.
  const QString said = title() + QLatin1Char(' ') + (line_ != nullptr ? line_->full() : QString());
  const bool by_key = std::ranges::any_of(words, [&said](const QString& w) { return !said.contains(w, Qt::CaseInsensitive); });
  const QString key = QString::fromStdString(spec_.key);
  const bool key_has = std::ranges::any_of(words, [&key](const QString& w) { return key.contains(w, Qt::CaseInsensitive); });
  // In the code font at the small text's size.
  show_key(by_key && key_has ? key : QString(), code_face(role_font(TextRole::Small, font())));
  if (key_ != nullptr) key_->set_marks(words, mark);
}

// --- The card -------------------------------------------------------------------------------

namespace {

/// A card's frame: its rows on the raised surface, a hairline between each two that show.
class CardFrame final : public QFrame {
 public:
  explicit CardFrame(QWidget* parent) : QFrame(parent) { setObjectName(QStringLiteral("SettingsCard")); }

 protected:
  void paintEvent(QPaintEvent* event) override {
    QFrame::paintEvent(event);
    QPainter p(this);
    p.setPen(QPen(token_color("ui.raised_border"), 1));
    bool first = true;
    for (int i = 0; i < layout()->count(); ++i) {
      const QWidget* w = layout()->itemAt(i)->widget();
      if (w == nullptr || w->isHidden()) continue;
      if (!first) p.drawLine(QPointF(space(Space::L), w->y() + 0.5), QPointF(width() - 1, w->y() + 0.5));
      first = false;
    }
  }
};

}  // namespace

SettingsCard::SettingsCard(const QString& title, QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("SettingsCardBox"));
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(0, 0, 0, 0);
  v->setSpacing(space(Space::S));
  heading_ = new RowText(title, 1, this);
  heading_->setObjectName(QStringLiteral("SettingsCardTitle"));
  set_text_role(heading_, TextRole::Strong);
  heading_->setContentsMargins(space(Space::XS), 0, 0, 0);
  head_ = new QHBoxLayout;
  head_->setContentsMargins(0, 0, 0, 0);
  head_->setSpacing(space(Space::S));
  head_->addWidget(heading_);
  count_ = new QLabel(this);
  count_->setObjectName(QStringLiteral("SettingsCardCount"));
  count_->setProperty("quiet", true);
  count_->hide();
  head_->addWidget(count_);
  head_->addStretch(1);
  v->addLayout(head_);
  frame_ = new CardFrame(this);
  rows_layout_ = new QVBoxLayout(frame_);
  rows_layout_->setContentsMargins(1, 1, 1, 1);  // lint:allow(raw-size): the rows inside the card's 1px border
  rows_layout_->setSpacing(0);
  v->addWidget(frame_);
  fold_ = new QToolButton(frame_);
  fold_->setObjectName(QStringLiteral("SettingsFold"));
  fold_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  fold_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
  fold_->setAutoRaise(true);
  connect(fold_, &QToolButton::clicked, this, [this] {
    set_open(!open_);
    Q_EMIT opened(open_);
  });
  rows_layout_->addWidget(fold_);
  fold_->hide();
}

QString SettingsCard::title() const { return heading_->full(); }

void SettingsCard::add(SettingRow* row, bool folded) {
  row->setParent(frame_);
  rows_layout_->insertWidget(rows_layout_->indexOf(fold_), row);
  rows_.push_back(row);
  if (folded) {
    folded_.push_back(row);
    row->setVisible(open_);
  }
}

void SettingsCard::set_icon(std::string_view name) {
  auto* glyph = new QLabel(this);
  glyph->setObjectName(QStringLiteral("SettingsCardIcon"));
  const int px = icon_px(IconSize::Row);
  set_label_icon(glyph, name, px);
  glyph->setFixedSize(px, px);
  head_->insertWidget(head_->indexOf(heading_), glyph);
}

void SettingsCard::set_note(const QString& text) {
  auto* note = new RowText(text, 1, this);
  note->setObjectName(QStringLiteral("SettingsCardNote"));
  set_text_role(note, TextRole::Small);
  note->setProperty("quiet", true);
  note->setToolTip(text);
  head_->insertWidget(head_->indexOf(heading_) + 1, note);
}

void SettingsCard::add_widget(QWidget* widget) {
  widget->setParent(frame_);
  rows_layout_->insertWidget(rows_layout_->indexOf(fold_), widget);
}

void SettingsCard::insert_top(QWidget* widget) {
  widget->setParent(frame_);
  rows_layout_->insertWidget(0, widget);
}

QPushButton* SettingsCard::add_link(const QString& text) {
  auto* link = new QPushButton(text, this);
  link->setProperty("link", true);
  link->setAutoDefault(false);
  link->setCursor(Qt::PointingHandCursor);
  // Its place is kept while it's hidden: the card's heading is as tall with it as without.
  QSizePolicy policy = link->sizePolicy();
  policy.setRetainSizeWhenHidden(true);
  link->setSizePolicy(policy);
  head_->addWidget(link, 0, Qt::AlignRight | Qt::AlignVCenter);
  return link;
}

void SettingsCard::set_count(int n) {
  count_->setText(QLocale().toString(n));
  count_->show();
}

void SettingsCard::fold_as_more(const QString& where) { more_in_ = where; }

void SettingsCard::set_open(bool open) {
  open_ = open;
  for (SettingRow* row : folded_) row->setVisible(open_);
  finish();
}

void SettingsCard::finish() {
  const int n = folded_count();
  fold_->setVisible(n > 0);
  if (n > 0) {
    fold_->setIcon(icon(open_ ? "chevron-down" : "chevron-right"));
    if (!more_in_.isEmpty()) {
      fold_->setText(open_ ? tr("Show fewer") : tr("%1 more in %2").arg(n).arg(more_in_));
    } else {
      fold_->setText(open_ ? (n == 1 ? tr("Hide 1 advanced") : tr("Hide %1 advanced").arg(n))
                           : (n == 1 ? tr("Show 1 advanced") : tr("Show %1 advanced").arg(n)));
    }
  }
  frame_->update();
}

}  // namespace geryon::ui::settings_window
