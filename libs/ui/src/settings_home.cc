#include "settings_home.hh"

#include <QAbstractButton>
#include <QBoxLayout>
#include <QResizeEvent>
#include <QDateTime>
#include <QFrame>
#include <QHBoxLayout>
#include <QKeySequence>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QStyle>
#include <QVBoxLayout>

#include <algorithm>
#include <array>

#include "geryon/settings/sections.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/theme.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "icon_label.hh"

namespace geryon::ui::settings_window {

using settings::Value;

namespace {

QLabel* text_label(const QString& text, TextRole role, QWidget* parent, bool quiet = false) {
  auto* l = new QLabel(text, parent);
  l->setTextFormat(Qt::PlainText);
  l->setWordWrap(true);
  set_text_role(l, role);
  if (quiet) l->setProperty("quiet", true);
  return l;
}

QPushButton* link(const QString& text, QWidget* parent) {
  auto* b = new QPushButton(text, parent);
  b->setProperty("link", true);
  b->setAutoDefault(false);
  b->setCursor(Qt::PointingHandCursor);
  return b;
}

QColor rgba(const TokenColors& colors, std::string_view token, const QColor& fallback) {
  const auto it = colors.find(token);
  return it == colors.end() ? fallback : QColor(it->second.r, it->second.g, it->second.b, it->second.a);
}

/// A theme drawn small: a sidebar, then two panes with a few lines of code in its colors.
void paint_theme(QPainter& p, const QRectF& box, const TokenColors& c) {
  const QColor window = rgba(c, "ui.window", Qt::transparent);
  const QColor muted = rgba(c, "ui.secondary_text", window);
  p.fillRect(box, window);
  const double gap = box.height() * 0.12;
  const QRectF inner = box.adjusted(gap, gap, -gap, -gap);
  const double side_w = inner.width() * 0.16;
  const QColor pane = rgba(c, "code.background", window);
  const QColor edge = rgba(c, "ui.border", muted);
  const auto panel = [&](const QRectF& r) {
    p.setPen(QPen(edge, 1));
    p.setBrush(pane);
    p.drawRoundedRect(r, 2, 2);
  };
  panel(QRectF(inner.left(), inner.top(), side_w, inner.height()));
  const QRectF main(inner.left() + side_w + gap / 2, inner.top(), (inner.width() - side_w - gap) * 0.6, inner.height());
  const QRectF right(main.right() + gap / 2, inner.top(), inner.right() - main.right() - gap / 2, inner.height());
  panel(main);
  panel(right);
  p.setPen(Qt::NoPen);
  const auto bars = [&](const QRectF& r, const std::vector<std::pair<std::string_view, double>>& lines) {
    const double step = r.height() / static_cast<double>(lines.size() + 1);
    const double bar = std::max(2.0, step * 0.45);
    for (std::size_t i = 0; i < lines.size(); ++i) {
      p.setBrush(rgba(c, lines[i].first, muted));
      p.drawRoundedRect(QRectF(r.left() + r.width() * 0.22, r.top() + step * (static_cast<double>(i) + 0.75), r.width() * 0.56 * lines[i].second, bar), bar / 2, bar / 2);
    }
  };
  bars(main, {{"code.keyword", 0.6}, {"code.function", 1.0}, {"code.string", 0.5}, {"code.comment", 0.8}});
  bars(right, {{"code.function", 0.9}, {"code.string", 0.6}});
}

class Thumb final : public QAbstractButton {
 public:
  /// System's `colors` are its light theme's then its dark one's. Each is as wide as the longest of
  /// all their `names` takes.
  Thumb(QString id, QString name, std::vector<TokenColors> colors, QStringList names, QWidget* parent)
      : QAbstractButton(parent), id_(std::move(id)), colors_(std::move(colors)), names_(std::move(names)) {
    setObjectName(QStringLiteral("ThemeThumb"));
    setText(name);
    setCheckable(true);
    setAccessibleName(name);
    setCursor(Qt::PointingHandCursor);
    setFocusPolicy(Qt::StrongFocus);
    setAttribute(Qt::WA_Hover);
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);  // a button's own policy never shrinks it
    setProperty("theme", id_);
  }
  [[nodiscard]] QSize sizeHint() const override {
    const int strip = fontMetrics().height() + 2 * space(Space::S);
    int widest = 0;
    for (const QString& name : names_) widest = std::max(widest, fontMetrics().horizontalAdvance(name));
    return {std::max(88, widest + 3 * space(Space::L)), 46 + strip};
  }
  /// Narrower, its name shortened, so that Home's columns fit side by side.
  [[nodiscard]] QSize minimumSizeHint() const override { return {72, sizeHint().height()}; }
  [[nodiscard]] const QString& id() const { return id_; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const ThemeManager* tm = ThemeManager::instance();
    const QColor accent = tm != nullptr ? tm->color("ui.accent") : palette().color(QPalette::Highlight);
    const QColor border = tm != nullptr ? tm->color("ui.control_border") : palette().color(QPalette::Mid);
    const QRectF box = QRectF(rect()).adjusted(1.5, 1.5, -1.5, -1.5);
    const double strip = fontMetrics().height() + 2.0 * space(Space::S);
    const QRectF top(box.left(), box.top(), box.width(), box.height() - strip);
    QPainterPath round;
    round.addRoundedRect(box, 6, 6);
    p.save();
    p.setClipPath(round);
    const bool system = colors_.size() == 2;
    if (system) {
      // The desktop's choice: its dark theme, and its light one cut in on a slant.
      p.fillRect(box, rgba(colors_[1], "ui.window", palette().color(QPalette::Window)));
      QPainterPath light;
      light.moveTo(top.left() + top.width() * 0.55, top.top());
      light.lineTo(top.topRight());
      light.lineTo(top.bottomRight());
      light.lineTo(top.left() + top.width() * 0.45, top.bottom());
      light.closeSubpath();
      p.fillPath(light, rgba(colors_[0], "ui.window", palette().color(QPalette::Base)));
    } else if (!colors_.empty()) {
      paint_theme(p, top, colors_[0]);
    }
    // The name, on a strip in the theme's own colors (System's in the window's).
    const QRectF band(box.left(), top.bottom(), box.width(), strip);
    const TokenColors* own = system || colors_.empty() ? nullptr : &colors_[0];
    p.fillRect(band, own != nullptr ? rgba(*own, "ui.window", palette().color(QPalette::Window)) : palette().color(QPalette::Window));
    p.restore();
    double x = band.left() + space(Space::M);
    if (isChecked()) {
      // Before the name where both fit; else on the picture's corner, the name whole.
      const int px = icon_px(IconSize::Chip);
      const double room = band.width() - 2.0 * space(Space::M);
      if (px + space(Space::XS) + fontMetrics().horizontalAdvance(text()) <= room) {
        ui::icon("circle-check", "ui.accent").paint(&p, QRect(static_cast<int>(x), static_cast<int>(band.center().y() - px / 2.0), px, px));
        x += px + space(Space::XS);
      } else {
        const QRect corner(static_cast<int>(top.right()) - px - space(Space::XS), static_cast<int>(top.top()) + space(Space::XS), px, px);
        p.setPen(Qt::NoPen);
        p.setBrush(palette().color(QPalette::Window));
        p.drawEllipse(QRectF(corner).adjusted(-1, -1, 1, 1));
        ui::icon("circle-check", "ui.accent").paint(&p, corner);
      }
    }
    p.setPen(own != nullptr ? rgba(*own, "ui.text", palette().color(QPalette::Text)) : palette().color(QPalette::Text));
    const QRectF words(x, band.top(), band.right() - x - space(Space::S), band.height());
    p.drawText(words, Qt::AlignLeft | Qt::AlignVCenter, fontMetrics().elidedText(text(), Qt::ElideRight, static_cast<int>(words.width())));
    QPen pen(isChecked() || hasFocus() ? accent : (underMouse() ? palette().color(QPalette::Text) : border), isChecked() ? 2 : 1);
    if (system && !isChecked()) pen.setStyle(Qt::DashLine);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    p.drawRoundedRect(box, 6, 6);
  }

 private:
  QString id_;
  std::vector<TokenColors> colors_;
  QStringList names_;
};

TokenColors colors_of(const ThemeManager& tm, std::string_view id) {
  for (const Theme* t : tm.themes()) {
    if (t->id() == id) {
      if (auto c = t->resolve()) return *c;
    }
  }
  return {};
}

}  // namespace

// --- HomeColumns --------------------------------------------------------------------------------

namespace {
/// Narrower than this, a column's rows say too little.
constexpr int kColumnAtLeast = 400;
}  // namespace

HomeColumns::HomeColumns(QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("HomeColumns"));
  box_ = new QBoxLayout(QBoxLayout::LeftToRight, this);
  box_->setContentsMargins(0, 0, 0, 0);
  box_->setSpacing(space(Space::L));
  left_ = new QVBoxLayout;
  right_ = new QVBoxLayout;
  for (QVBoxLayout* column : {left_, right_}) {
    column->setSpacing(space(Space::XL));
    box_->addLayout(column, 1);
  }
  // As wide as the page is, never wider: the columns go one above the other instead.
  setMinimumWidth(1);
}

bool HomeColumns::side_by_side() const { return box_->direction() == QBoxLayout::LeftToRight; }

void HomeColumns::settle() {
  for (const auto& [index, column] : {std::pair{0, left_}, std::pair{1, right_}}) {
    const bool filled = !column->isEmpty();
    box_->setStretch(index, filled ? 1 : 0);
    if (filled) column->addStretch(1);
  }
  one_ = left_->isEmpty() || right_->isEmpty();
  arrange();
}

void HomeColumns::resizeEvent(QResizeEvent* event) {
  QWidget::resizeEvent(event);
  arrange();
}

void HomeColumns::arrange() {
  if (one_) return box_->setSpacing(0);
  const int need = std::max(left_->minimumSize().width(), kColumnAtLeast) + std::max(right_->minimumSize().width(), kColumnAtLeast) + box_->spacing();
  const auto direction = width() >= need ? QBoxLayout::LeftToRight : QBoxLayout::TopToBottom;
  if (box_->direction() != direction) {
    box_->setDirection(direction);
    box_->setSpacing(space(direction == QBoxLayout::LeftToRight ? Space::L : Space::XL));
  }
}

// --- ThemeStrip ---------------------------------------------------------------------------------

ThemeStrip::ThemeStrip(RowHost& host, QWidget* parent) : FamilyView(host, parent), keys_{std::string(keys::theme.name)} {
  setObjectName(QStringLiteral("ThemeStrip"));
  auto* h = new QHBoxLayout(this);
  h->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
  h->setSpacing(space(Space::S));
  if (const ThemeManager* tm = ThemeManager::instance()) {
    const auto text = [this](std::string_view key) {
      const Value v = value(key);
      const auto* s = std::get_if<std::string>(&v);
      return s != nullptr ? *s : std::string();
    };
    std::vector<TokenColors> system{colors_of(*tm, text(keys::theme_light.name)), colors_of(*tm, text(keys::theme_dark.name))};
    QStringList names{tr("System")};
    for (const Theme* t : tm->themes()) names << QString::fromStdString(t->name());
    auto* sys = new Thumb(QStringLiteral("system"), names.front(), std::move(system), names, this);
    thumbs_.push_back(sys);
    for (const Theme* t : tm->themes()) {
      auto c = t->resolve();
      thumbs_.push_back(new Thumb(QString::fromStdString(t->id()), QString::fromStdString(t->name()), {c ? *c : TokenColors{}}, names, this));
    }
  }
  for (QAbstractButton* b : thumbs_) {
    connect(b, &QAbstractButton::clicked, this, [this, id = static_cast<Thumb*>(b)->id()] { choose(id); });
    h->addWidget(b);
  }
  h->addStretch(1);
  refresh({});
}

QStringList ThemeStrip::themes() const {
  QStringList out;
  for (QAbstractButton* b : thumbs_) out << static_cast<Thumb*>(b)->id();
  return out;
}

void ThemeStrip::choose(const QString& id) { put(keys::theme.name, id.toStdString()); }

void ThemeStrip::refresh(const std::vector<std::string>&) {
  const Value v = value(keys::theme.name);
  const auto* now = std::get_if<std::string>(&v);
  for (QAbstractButton* b : thumbs_) {
    const QSignalBlocker quiet(b);
    b->setChecked(now != nullptr && static_cast<Thumb*>(b)->id().toStdString() == *now);
    hold(b, keys::theme.name, b == thumbs_.front() ? tr("Follows the desktop's light or dark preference") : QString());
    b->update();
  }
}

QWidget* ThemeStrip::show_key(std::string_view key) {
  if (key != keys::theme.name) return nullptr;
  light(this);
  return this;
}

// --- PresetCards --------------------------------------------------------------------------------

namespace {

struct Everyday {
  const char* command;
  const char* title;
};
constexpr std::array<Everyday, 3> kEveryday{{{"app.go_to", QT_TRANSLATE_NOOP("PresetCards", "Go To")},
                                             {"edit.label", QT_TRANSLATE_NOOP("PresetCards", "Rename")},
                                             {"edit.comment", QT_TRANSLATE_NOOP("PresetCards", "Comment")}}};

/// A preset's first keys for a command; none when it has none.
QKeySequence first_keys(const Bindings& bindings, std::string_view command) {
  const auto it = bindings.find(command);
  if (it == bindings.end() || it->second.empty()) return {};
  return {QString::fromStdString(it->second.front()), QKeySequence::PortableText};
}

}  // namespace

PresetCards::PresetCards(RowHost& host, const KeymapManager& keymaps, QWidget* parent)
    : FamilyView(host, parent), keymaps_(keymaps), keys_{std::string(keys::keymap.name)} {
  setObjectName(QStringLiteral("PresetCards"));
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(0, 0, 0, 0);
  v->setSpacing(0);
  auto* row = new QHBoxLayout;
  row->setContentsMargins(space(Space::L), space(Space::L), space(Space::L), space(Space::L));
  row->setSpacing(space(Space::M));
  for (const Keymap* preset : keymaps_.presets()) {
    auto* card = new QPushButton(this);
    card->setObjectName(QStringLiteral("PresetCard"));
    card->setCheckable(true);
    card->setAutoDefault(false);
    card->setCursor(Qt::PointingHandCursor);
    card->setAccessibleName(QString::fromStdString(preset->name()));
    card->setProperty("preset", QString::fromStdString(preset->id()));
    card->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Minimum);
    auto* cv = new QVBoxLayout(card);
    cv->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
    cv->setSpacing(space(Space::S));
    auto* head = new QHBoxLayout;
    head->setSpacing(space(Space::S));
    QLabel* name = text_label(QString::fromStdString(preset->name()), TextRole::Strong, card);
    name->setObjectName(QStringLiteral("PresetName"));
    name->setWordWrap(false);
    head->addWidget(name);
    auto* chosen = new QLabel(card);
    chosen->setObjectName(QStringLiteral("PresetChosen"));
    const int px = icon_px(IconSize::Row);
    set_label_icon(chosen, "circle-check", px, "ui.accent");
    chosen->hide();
    head->addWidget(chosen);
    head->addStretch(1);
    cv->addLayout(head);
    QStringList said;
    for (const Everyday& e : kEveryday) {
      auto* line = new QHBoxLayout;
      line->setSpacing(space(Space::M));
      line->addWidget(text_label(tr(e.title), TextRole::Body, card, true));
      line->addStretch(1);
      const QKeySequence keys = first_keys(preset->bindings(), e.command);
      if (keys.isEmpty()) {
        line->addWidget(text_label(QStringLiteral("—"), TextRole::Body, card, true));
      } else {
        auto* caps = new KeyCaps(keys, card);
        caps->setObjectName(QStringLiteral("PresetKeys"));
        line->addWidget(caps);
      }
      said << QStringLiteral("%1 %2").arg(tr(e.title), keys.isEmpty() ? tr("none") : keys.toString(QKeySequence::NativeText));
      cv->addLayout(line);
    }
    card->setAccessibleDescription(said.join(QStringLiteral(", ")));
    for (QWidget* w : card->findChildren<QWidget*>()) w->setAttribute(Qt::WA_TransparentForMouseEvents);
    connect(card, &QPushButton::clicked, this, [this, id = QString::fromStdString(preset->id())] { choose(id); });
    row->addWidget(card, 1);
    cards_.push_back(card);
  }
  v->addLayout(row);
  auto* foot = new QFrame(this);
  foot->setObjectName(QStringLiteral("PresetFoot"));
  auto* fh = new QHBoxLayout(foot);
  fh->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
  fh->setSpacing(space(Space::M));
  auto* words = new QVBoxLayout;
  words->setSpacing(0);
  words->addWidget(text_label(tr("Your own bindings"), TextRole::Body, foot));
  yours_ = text_label({}, TextRole::Small, foot, true);
  yours_->setObjectName(QStringLiteral("PresetYours"));
  words->addWidget(yours_);
  fh->addLayout(words, 1);
  auto* edit = new QPushButton(tr("Edit keymap…"), foot);
  edit->setObjectName(QStringLiteral("PresetEditKeymap"));
  edit->setAutoDefault(false);
  connect(edit, &QPushButton::clicked, this, &PresetCards::edit_keymap);
  fh->addWidget(edit, 0, Qt::AlignVCenter);
  v->addWidget(foot);
  foot_ = foot;
  refresh({});
}

void PresetCards::choose(const QString& id) { put(keys::keymap.name, id.toStdString()); }

void PresetCards::set_foot_shown(bool shown) { foot_->setVisible(shown); }

QString PresetCards::yours() const { return yours_->text(); }

void PresetCards::refresh(const std::vector<std::string>&) {
  const Value v = value(keys::keymap.name);
  const auto* now = std::get_if<std::string>(&v);
  for (QAbstractButton* c : cards_) {
    const QSignalBlocker quiet(c);
    const bool on = now != nullptr && c->property("preset").toString().toStdString() == *now;
    c->setChecked(on);
    if (QWidget* chosen = c->findChild<QWidget*>(QStringLiteral("PresetChosen"))) chosen->setVisible(on);
    hold(c, keys::keymap.name);
  }
  const auto n = static_cast<int>(keymaps_.user_bindings().size());
  const Keymap* preset = keymaps_.preset();
  const QString on = preset != nullptr ? QString::fromStdString(preset->name()) : tr("the chosen");
  yours_->setText(n == 0 ? tr("None: the %1 preset's keys as they are.").arg(on)
                         : (n == 1 ? tr("1 changed on top of the %1 preset.").arg(on) : tr("%1 changed on top of the %2 preset.").arg(n).arg(on)));
}

QWidget* PresetCards::show_key(std::string_view key) {
  if (key != keys::keymap.name) return nullptr;
  light(this);
  return this;
}

// --- RecentList ---------------------------------------------------------------------------------

namespace {

QString ago(std::int64_t when) { return ago_text(QDateTime::fromSecsSinceEpoch(when)); }

}  // namespace

RecentList::RecentList(RowHost& host, const settings::History* history,
                       std::function<QString(const settings::Spec&, const std::optional<Value>&)> words, int shown, const QFont& code,
                       QWidget* parent)
    : FamilyView(host, parent), history_(history), words_(std::move(words)), shown_(shown), code_(code) {
  setObjectName(QStringLiteral("RecentList"));
  v_ = new QVBoxLayout(this);
  v_->setContentsMargins(0, 0, 0, 0);
  v_->setSpacing(0);
  refresh({});
}

void RecentList::refresh(const std::vector<std::string>&) {
  std::vector<settings::History::Entry> entries;
  if (history_ != nullptr) {
    for (settings::History::Entry& e : history_->entries()) {
      if (static_cast<int>(entries.size()) >= shown_) break;
      const settings::Spec* spec = host_.store().registry().find(e.key);
      // One put back later on: no change by now.
      if (spec == nullptr || e.was.value_or(spec->default_value) == e.now.value_or(spec->default_value)) continue;
      entries.push_back(std::move(e));
    }
  }
  std::vector<std::pair<std::string, std::int64_t>> now;
  for (const auto& e : entries) now.emplace_back(e.key, e.when);
  if (now == was_ && v_->count() > 0) return;
  was_ = std::move(now);
  while (QLayoutItem* item = v_->takeAt(0)) {
    if (QWidget* w = item->widget()) {
      w->hide();
      w->deleteLater();
    }
    delete item;
  }
  if (entries.empty()) {
    QLabel* none = text_label(tr("No recent changes. What you change next, here or anywhere else, shows here."), TextRole::Body, this, true);
    none->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
    v_->addWidget(none);
    return;
  }
  bool first = true;
  for (const auto& e : entries) {
    const settings::Spec* spec = host_.store().registry().find(e.key);
    auto* line = new QFrame(this);
    line->setObjectName(QStringLiteral("RecentChange"));
    line->setProperty("key", QString::fromStdString(e.key));
    line->setProperty("first", first);
    first = false;
    auto* h = new QHBoxLayout(line);
    h->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
    h->setSpacing(space(Space::S));
    QPushButton* title = link(QString::fromStdString(settings::title(*spec)), line);
    title->setObjectName(QStringLiteral("RecentTitle"));
    title->setToolTip(QString::fromStdString(e.key));
    connect(title, &QPushButton::clicked, this, [this, key = QString::fromStdString(e.key)] { Q_EMIT open(key); });
    h->addWidget(title);
    // Its card says what it's of ("Size · Code font"), else its page.
    const settings::Place place = settings::place(*spec);
    QString card = QString::fromStdString(place.group);
    if (card.isEmpty() && place.page != nullptr) card = QString::fromUtf8(place.page->title.data(), static_cast<qsizetype>(place.page->title.size()));
    if (!card.isEmpty()) {
      auto* where = new RowText(QStringLiteral("· %1").arg(card), 1, line);
      where->setObjectName(QStringLiteral("RecentWhere"));
      where->setProperty("quiet", true);
      where->setToolTip(card);
      h->addWidget(where);
    }
    h->addStretch(1);
    auto* change = new RowText(QStringLiteral("%1 → %2").arg(words_(*spec, e.was), words_(*spec, e.now)), 1, line);
    change->setObjectName(QStringLiteral("RecentValues"));
    change->setFont(code_);
    change->setToolTip(change->full());
    h->addWidget(change);
    QLabel* when = text_label(ago(e.when), TextRole::Small, line, true);
    when->setObjectName(QStringLiteral("RecentWhen"));
    when->setWordWrap(false);
    when->setMinimumWidth(when->fontMetrics().horizontalAdvance(tr("3 days ago")));
    when->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    h->addWidget(when);
    v_->addWidget(line);
  }
}

QStringList RecentList::lines() const {
  QStringList out;
  for (const QFrame* line : findChildren<QFrame*>(QStringLiteral("RecentChange"))) {
    if (line->isHidden()) continue;
    out << QStringLiteral("%1: %2").arg(line->findChild<QPushButton*>(QStringLiteral("RecentTitle"))->text(),
                                         line->findChild<QLabel*>(QStringLiteral("RecentValues"))->text());
  }
  return out;
}

QWidget* RecentList::show_key(std::string_view) { return nullptr; }

}  // namespace geryon::ui::settings_window
