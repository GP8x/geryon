#include "settings_families.hh"

#include <QAbstractButton>
#include <QApplication>
#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QGridLayout>
#include <QDrag>
#include <QDropEvent>
#include <QFrame>
#include <QKeyEvent>
#include <QMimeData>
#include <QPainter>
#include <QToolButton>
#include <QFontInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QMenu>
#include <QPointer>
#include <QPushButton>
#include <QResizeEvent>
#include <QStyle>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <iterator>
#include <memory>
#include <utility>

#include "geryon/settings/sections.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/analysis_commands.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/overlay_settings.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "settings_lists.hh"

namespace geryon::ui::settings_window {

using settings::Scope;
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

QPushButton* chip(const QString& text, QWidget* parent) {
  auto* b = new QPushButton(text, parent);
  b->setObjectName(QStringLiteral("SettingsFilter"));
  b->setCheckable(true);
  b->setAutoDefault(false);
  b->setCursor(Qt::PointingHandCursor);
  return b;
}

/// `code` with room to go on to the next line after its signs: a rewrite is one long word otherwise,
/// and its column as wide as that.
QString breakable(const QString& code) {
  QString out;
  for (qsizetype i = 0; i < code.size(); ++i) {
    out += code[i];
    const bool sign = (code[i].isPunct() || code[i].isSymbol()) && code[i] != QLatin1Char('_');
    if (sign && i + 1 < code.size() && (code[i + 1].isLetterOrNumber() || code[i + 1] == QLatin1Char('('))) out += QChar(0x200B);
  }
  return out;
}

/// `text` with its long names of several parts (TypePartialStruct) able to go on to the next line
/// between two of them.
QString breakable_names(const QString& text) {
  constexpr qsizetype kLong = 12;
  QStringList words = text.split(QLatin1Char(' '));
  for (QString& word : words) {
    if (word.size() <= kLong) continue;
    for (qsizetype i = word.size() - 1; i > 0; --i) {
      if (word[i - 1] == QLatin1Char('_') || (word[i - 1].isLower() && word[i].isUpper())) word.insert(i, QChar(0x200B));
    }
  }
  return words.join(QLatin1Char(' '));
}

/// A description's `code` in the code font (the family it really resolves to, so a missing one
/// still reads as code), the rest as it is.
QString with_code(const QString& text, const QFont& code) {
  const QString family = QFontInfo(code).family();
  QString out;
  bool in = false;
  for (const QString& part : text.split(QLatin1Char('`'))) {
    out += in ? QStringLiteral("<span style=\"font-family:'%1'\">%2</span>").arg(family, breakable(part).toHtmlEscaped()) : breakable_names(part).toHtmlEscaped();
    in = !in;
  }
  return out;
}

}  // namespace

// --- FamilyView ---------------------------------------------------------------------------------

FamilyView::FamilyView(RowHost& host, QWidget* parent) : QWidget(parent), host_(host) {}

bool FamilyView::owns(std::string_view key) const { return std::ranges::find(keys(), key) != keys().end(); }

bool FamilyView::set_here(std::string_view key) const {
  const auto resolved = host_.store().resolve(std::string(key), host_.context());
  if (!resolved) return false;
  const Scope here = host_.scope();
  return resolved->origin.scope == here || std::ranges::any_of(resolved->overridden, [here](const settings::Origin& o) { return o.scope == here; });
}

std::vector<std::string> FamilyView::keys_set_here() const {
  std::vector<std::string> out;
  for (const std::string& key : keys()) {
    if (set_here(key)) out.push_back(key);
  }
  return out;
}

Value FamilyView::value(std::string_view key) const {
  if (const auto resolved = host_.store().resolve(std::string(key), host_.context())) return resolved->value;
  const settings::Spec* spec = host_.store().registry().find(std::string(key));
  return spec != nullptr ? spec->default_value : Value{};
}

bool FamilyView::changed(std::string_view key) const {
  const settings::Spec* spec = host_.store().registry().find(std::string(key));
  return spec != nullptr && value(key) != spec->default_value;
}

void FamilyView::put(std::string_view key, const Value& v) {
  const settings::Spec* spec = host_.store().registry().find(std::string(key));
  if (spec == nullptr) return;
  Result<void> r;
  if (v == spec->default_value && set_here(key)) {
    r = host_.reset(*spec);
  } else if (v != value(key)) {
    r = host_.set(*spec, v);
  }
  if (!r) ui::notify_error(this, tr("Couldn't set “%1”").arg(QString::fromStdString(settings::title(*spec))), plain_reason(r.error().message));
  refresh({std::string(key)});
}

void FamilyView::hold(QWidget* control, std::string_view key, const QString& tip) const {
  const settings::Spec* spec = host_.store().registry().find(std::string(key));
  const std::optional<Held> by = spec != nullptr ? held(host_, *spec) : std::nullopt;
  control->setEnabled(!by);
  control->setToolTip(by ? by->why : tip);
}

void FamilyView::light(QWidget* row) {
  if (row == nullptr) return;
  row->setProperty("lit", true);
  repolish(row);
  QTimer::singleShot(1500, row, [row] {
    row->setProperty("lit", false);
    repolish(row);
  });
}

// --- RulesTable ---------------------------------------------------------------------------------

namespace {

constexpr std::array<std::string_view, 3> kStates{"default", "on", "off"};

}  // namespace

RulesTable::RulesTable(RowHost& host, std::string prefix, const QFont& code, QWidget* parent)
    : FamilyView(host, parent), prefix_(std::move(prefix)), groups_(prefix_.ends_with(".group.")) {
  setObjectName(QStringLiteral("RulesTable"));
  for (const settings::Spec* spec : host_.store().registry().all()) {
    if (!spec->key.starts_with(prefix_)) continue;
    Rule r;
    r.key = spec->key;
    r.name = QString::fromStdString(spec->key.substr(prefix_.size()));
    QString doc = QString::fromStdString(spec->doc);
    if (groups_) {
      // "… together. This one has a, b, 12 rules."
      const auto at = doc.indexOf(QLatin1String("This one has "));
      r.what = at >= 0 ? doc.mid(at + 13).trimmed() : first_sentence(spec->doc);
      if (r.what.endsWith(QLatin1Char('.'))) r.what.chop(1);
    } else {
      // "[group] What it does", sometimes its group said again ("Cleanup: …").
      if (doc.startsWith(QLatin1Char('['))) {
        const auto close = doc.indexOf(QLatin1Char(']'));
        r.group = doc.mid(1, close - 1);
        doc = doc.mid(close + 1).trimmed();
      }
      if (!r.group.isEmpty() && doc.startsWith(r.group + QLatin1Char(':'), Qt::CaseInsensitive)) doc = doc.mid(r.group.size() + 1).trimmed();
      r.what = first_sentence(doc.toStdString());
      if (r.what.endsWith(QLatin1Char('.')) && !r.what.endsWith(QLatin1String(".."))) r.what.chop(1);
    }
    keys_.push_back(r.key);
    rules_.push_back(std::move(r));
  }
  std::ranges::sort(rules_, {}, &Rule::name);

  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(0, 0, 0, 0);
  v->setSpacing(space(Space::M));
  // A filter and what's changed; then the groups, on as many lines as they need.
  auto* bar = new QHBoxLayout;
  bar->setSpacing(space(Space::S));
  filter_ = new QLineEdit(this);
  filter_->setObjectName(QStringLiteral("RulesFilter"));
  filter_->setPlaceholderText(groups_ ? tr("Filter %1 action groups").arg(rules_.size()) : tr("Filter %1 rules").arg(rules_.size()));
  filter_->addAction(icon("search"), QLineEdit::LeadingPosition);
  filter_->setClearButtonEnabled(true);
  filter_->setMinimumWidth(220);
  filter_->setMaximumWidth(320);
  connect(filter_, &QLineEdit::textChanged, this, &RulesTable::set_filter);
  bar->addWidget(filter_);
  if (!groups_) {
    chips_ = new QWidget(this);
    QLayout* chips = flow_layout(chips_);
    std::map<QString, int> counts;
    for (const Rule& r : rules_) ++counts[r.group];
    std::vector<std::pair<QString, int>> by_count(counts.begin(), counts.end());
    std::ranges::stable_sort(by_count, [](const auto& a, const auto& b) { return a.second > b.second; });
    QPushButton* all = chip(tr("All %1").arg(rules_.size()), chips_);
    all->setProperty("kind", QStringLiteral("all"));
    all->setChecked(true);
    connect(all, &QPushButton::clicked, this, [this] { set_group({}); });
    group_chips_[QString()] = all;
    chips->addWidget(all);
    constexpr std::size_t kChips = 6;
    for (std::size_t i = 0; i < by_count.size() && i < kChips; ++i) {
      const auto& [group, n] = by_count[i];
      QPushButton* c = chip(QStringLiteral("%1  %2").arg(group).arg(n), chips_);
      c->setProperty("group", group);
      connect(c, &QPushButton::clicked, this, [this, group] { set_group(group_ == group ? QString() : group); });
      group_chips_[group] = c;
      chips->addWidget(c);
    }
    if (by_count.size() > kChips) {
      more_ = chip(tr("%1 more").arg(by_count.size() - kChips), chips_);
      more_->setProperty("kind", QStringLiteral("more"));
      auto* menu = new ItemMenu(more_);
      for (std::size_t i = kChips; i < by_count.size(); ++i) {
        const auto& [group, n] = by_count[i];
        menu->addAction(QStringLiteral("%1  %2").arg(group).arg(n), this, [this, group] { set_group(group); });
      }
      connect(more_, &QPushButton::clicked, this, [this, menu] {
        more_->setChecked(!group_.isEmpty() && !group_chips_.contains(group_));
        menu->popup(more_->mapToGlobal(QPoint(0, more_->height())));
      });
      chips->addWidget(more_);
    }
  }
  bar->addStretch(1);
  changed_ = chip({}, this);
  changed_->setProperty("kind", QStringLiteral("changed"));
  changed_->setIcon(icon("pencil", "ui.icon", "ui.accent_text"));
  connect(changed_, &QPushButton::clicked, this, &RulesTable::set_changed_only);
  bar->addWidget(changed_);
  reset_ = link(tr("Reset All"), this);
  reset_->setObjectName(QStringLiteral("RulesReset"));
  connect(reset_, &QPushButton::clicked, this, [this] { host_.reset_all(keys_set_here(), groups_ ? tr("Action groups") : tr("Decompiler rules")); });
  bar->addWidget(reset_);
  v->addLayout(bar);
  if (chips_ != nullptr) v->addWidget(chips_);

  // The table: a head, then a row each.
  auto* table = new QWidget(this);
  table->setObjectName(QStringLiteral("RulesRows"));
  table->setAttribute(Qt::WA_StyledBackground);
  auto* rows = new QVBoxLayout(table);
  rows->setContentsMargins(0, space(Space::XS), 0, space(Space::XS));
  rows->setSpacing(0);
  // Each column as wide as the widest it holds.
  const QFontMetrics names(code);
  const auto wider = [&names](const QString& a, const QString& b) { return names.horizontalAdvance(a) < names.horizontalAdvance(b); };
  int name_width = 0;
  for (const Rule& r : rules_) name_width = std::max(name_width, names.horizontalAdvance(r.name));
  const auto group_label = [&code](const QString& group, QWidget* in) {
    auto* label = new QLabel(group, in);
    label->setObjectName(QStringLiteral("RuleGroup"));
    label->setFont(code);
    label->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
    return label;
  };
  const int group_width = [&] {
    const auto longest = std::ranges::max_element(rules_, wider, &Rule::group);
    if (groups_ || longest == rules_.end()) return 0;
    const std::unique_ptr<QLabel> one(group_label(longest->group, table));
    return one->sizeHint().width();
  }();
  group_room_ = group_width + space(Space::S);
  const QStringList labels{tr("Default"), tr("On"), tr("Off")};
  const int state_width = [&] {
    QButtonGroup* of_it = nullptr;
    const std::unique_ptr<QWidget> one(segmented_switch(labels, table, of_it));
    return one->sizeHint().width();
  }();
  const auto columns = [&](QHBoxLayout* h, QWidget* name, QWidget* group, QWidget* what, QWidget* state) {
    h->setContentsMargins(space(Space::L), space(Space::XS), space(Space::S), space(Space::XS));
    h->setSpacing(space(Space::S));
    name->setFixedWidth(name_width);
    h->addWidget(name);
    if (group != nullptr) {
      group->setFixedWidth(group_width);
      group_cells_.push_back(group);
      h->addWidget(group);
    }
    h->addWidget(what, 1);
    state->setFixedWidth(state_width);
    h->addWidget(state);
  };
  {
    auto* head = new QWidget(table);
    head->setObjectName(QStringLiteral("RulesHead"));
    auto* h = new QHBoxLayout(head);
    columns(h, text_label(groups_ ? tr("Group") : tr("Rule"), TextRole::Small, head, true), groups_ ? nullptr : text_label(tr("Group"), TextRole::Small, head, true),
            text_label(groups_ ? tr("What it has") : tr("What it does"), TextRole::Small, head, true), text_label(tr("State"), TextRole::Small, head, true));
    rows->addWidget(head);
  }
  for (Rule& r : rules_) {
    auto* row = new QWidget(table);
    row->setObjectName(QStringLiteral("RuleRow"));
    row->setProperty("key", QString::fromStdString(r.key));
    row->setAttribute(Qt::WA_StyledBackground);
    auto* outer = new QHBoxLayout(row);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->setSpacing(0);
    auto* bar_mark = new QWidget(row);
    bar_mark->setObjectName(QStringLiteral("RuleChanged"));
    bar_mark->setAttribute(Qt::WA_StyledBackground);
    bar_mark->setFixedWidth(3);
    outer->addWidget(bar_mark);
    auto* h = new QHBoxLayout;
    auto* name = new QLabel(r.name, row);
    name->setObjectName(QStringLiteral("RuleName"));
    name->setFont(code);
    QLabel* group = groups_ ? nullptr : group_label(r.group, row);
    auto* what = new QLabel(with_code(r.what, code), row);
    what->setObjectName(QStringLiteral("RuleWhat"));
    what->setTextFormat(Qt::RichText);
    what->setWordWrap(true);  // a long rewrite on two lines, not cut
    what->setToolTip(QString::fromStdString(host_.store().registry().find(r.key)->doc));
    set_text_role(what, TextRole::Body);
    QButtonGroup* buttons = nullptr;
    QWidget* state = segmented_switch(labels, row, buttons);
    state->setObjectName(QStringLiteral("Segmented"));
    for (QAbstractButton* b : buttons->buttons()) r.states.push_back(b);
    connect(buttons, &QButtonGroup::idClicked, this, [this, key = r.key](int id) {
      if (id >= 0 && id < static_cast<int>(kStates.size())) put(key, std::string(kStates[static_cast<std::size_t>(id)]));
    });
    auto* group_box = new QWidget(row);
    if (group != nullptr) {
      auto* gb = new QHBoxLayout(group_box);
      gb->setContentsMargins(0, 0, 0, 0);
      gb->addWidget(group);
      gb->addStretch(1);
    }
    columns(h, name, groups_ ? nullptr : group_box, what, state);
    outer->addLayout(h, 1);
    r.row = row;
    r.bar = bar_mark;
    rows->addWidget(row);
  }
  none_ = text_label(groups_ ? tr("No action group matches.") : tr("No rule matches."), TextRole::Body, table, true);
  none_->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
  none_->hide();
  rows->addWidget(none_);
  v->addWidget(table);
  refresh({});
}

QSize RulesTable::minimumSizeHint() const {
  const QSize least = FamilyView::minimumSizeHint();
  const bool groups = !group_cells_.empty() && !group_cells_.front()->isHidden();
  return {least.width() - (groups ? group_room_ : 0), least.height()};
}

void RulesTable::resizeEvent(QResizeEvent* event) {
  FamilyView::resizeEvent(event);
  const bool room = width() >= minimumSizeHint().width() + group_room_;
  for (QWidget* cell : group_cells_) {
    if (cell->isHidden() == room) cell->setVisible(room);
  }
}

void RulesTable::refresh(const std::vector<std::string>& keys) {
  for (Rule& r : rules_) {
    if (!keys.empty() && std::ranges::find(keys, r.key) == keys.end()) continue;
    const Value now = value(r.key);
    const auto* text = std::get_if<std::string>(&now);
    for (std::size_t i = 0; i < kStates.size(); ++i) {
      auto* b = static_cast<QAbstractButton*>(r.states[i]);
      const QSignalBlocker quiet(b);
      b->setChecked(text != nullptr && *text == kStates[i]);
    }
    if (!r.states.empty()) hold(static_cast<QWidget*>(r.states.front())->parentWidget(), r.key);
    const bool is_changed = changed(r.key);
    r.bar->setProperty("on", is_changed);
    repolish(r.bar);
    r.row->setProperty("changed", is_changed);
  }
  update_counts();
  if (changed_only_) apply_filter();
}

void RulesTable::update_counts() {
  const auto n = std::ranges::count_if(rules_, [this](const Rule& r) { return changed(r.key); });
  changed_->setText(n == 1 ? tr("1 changed") : tr("%1 changed").arg(n));
  changed_->setVisible(n > 0 || changed_only_);
  bool any = false;
  for (const Rule& r : rules_) any = any || set_here(r.key);
  reset_->setVisible(any);
}

void RulesTable::set_filter(const QString& words) {
  words_ = words.trimmed();
  if (filter_->text() != words) {
    const QSignalBlocker quiet(filter_);
    filter_->setText(words);
  }
  apply_filter();
}

void RulesTable::set_group(const QString& group) {
  group_ = group;
  for (auto& [g, c] : group_chips_) c->setChecked(g == group);
  if (more_ != nullptr) {
    more_->setChecked(!group.isEmpty() && !group_chips_.contains(group));
    if (more_->isChecked()) more_->setText(group);
  }
  apply_filter();
}

void RulesTable::set_changed_only(bool on) {
  changed_only_ = on;
  changed_->setChecked(on);
  update_counts();
  apply_filter();
}

void RulesTable::apply_filter() {
  int shown = 0;
  for (const Rule& r : rules_) {
    const bool words = words_.isEmpty() || r.name.contains(words_, Qt::CaseInsensitive) || r.what.contains(words_, Qt::CaseInsensitive);
    const bool group = group_.isEmpty() || r.group == group_;
    const bool show = words && group && (!changed_only_ || changed(r.key));
    r.row->setVisible(show);
    shown += show ? 1 : 0;
  }
  none_->setVisible(shown == 0);
}

int RulesTable::shown() const {
  return static_cast<int>(std::ranges::count_if(rules_, [this](const Rule& r) { return !r.row->isHidden(); }));
}

QWidget* RulesTable::show_key(std::string_view key) {
  const auto it = std::ranges::find(rules_, key, &Rule::key);
  if (it == rules_.end()) return nullptr;
  set_filter({});
  set_group({});
  if (changed_only_) set_changed_only(false);
  light(it->row);
  return it->row;
}

// --- FieldList ----------------------------------------------------------------------------------

FieldList::FieldList(QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("FieldList"));
  setAttribute(Qt::WA_StyledBackground);
  v_ = new QVBoxLayout(this);
  v_->setContentsMargins(space(Space::XS), space(Space::XS), space(Space::XS), space(Space::XS));
  v_->setSpacing(0);
  v_->addStretch(1);
  setMinimumWidth(200);
}

void FieldList::add(SettingsCard* card) {
  Entry e;
  e.name = card->title();
  e.card = card;
  e.button = new QPushButton(this);
  e.button->setObjectName(QStringLiteral("FieldEntry"));
  e.button->setCheckable(true);
  e.button->setAutoDefault(false);
  e.button->setCursor(Qt::PointingHandCursor);
  e.button->setAccessibleName(e.name);
  e.button->installEventFilter(this);
  auto* h = new QHBoxLayout(e.button);
  h->setContentsMargins(space(Space::M), 0, space(Space::M), 0);
  h->setSpacing(space(Space::S));
  auto* name = new QLabel(e.name, e.button);
  name->setObjectName(QStringLiteral("FieldEntryName"));
  name->setAttribute(Qt::WA_TransparentForMouseEvents);
  h->addWidget(name, 1);
  e.mark = new QWidget(e.button);
  e.mark->setObjectName(QStringLiteral("FieldChanged"));
  e.mark->setFixedSize(6, 6);
  e.mark->setAttribute(Qt::WA_TransparentForMouseEvents);
  e.mark->setToolTip(tr("Changed"));
  h->addWidget(e.mark);
  auto* count = new QLabel(QString::number(card->rows().size()), e.button);
  count->setObjectName(QStringLiteral("FieldEntryCount"));
  count->setProperty("quiet", true);
  set_text_role(count, TextRole::Small);
  count->setAttribute(Qt::WA_TransparentForMouseEvents);
  h->addWidget(count);
  connect(e.button, &QPushButton::clicked, this, [this, name = e.name] {
    select(name);
    Q_EMIT chosen(name);
  });
  v_->insertWidget(v_->count() - 1, e.button);
  entries_.push_back(std::move(e));
  refresh();
}

void FieldList::select(const QString& name) {
  const auto it = std::ranges::find(entries_, name, &Entry::name);
  selected_ = it != entries_.end() ? name : (entries_.empty() ? QString() : entries_.front().name);
  for (const Entry& e : entries_) {
    const bool on = e.name == selected_;
    e.button->setChecked(on);
    e.card->setVisible(on);
  }
}

void FieldList::refresh() {
  for (const Entry& e : entries_) {
    const bool changed = std::ranges::any_of(e.card->rows(), &SettingRow::changed);
    e.mark->setVisible(changed);
    e.button->setToolTip(changed ? tr("%1: changed").arg(e.name) : e.name);
  }
}

bool FieldList::eventFilter(QObject* watched, QEvent* event) {
  if (event->type() == QEvent::KeyPress) {
    const auto* key = static_cast<QKeyEvent*>(event);
    const bool up = key->key() == Qt::Key_Up, down = key->key() == Qt::Key_Down;
    if ((up || down) && key->modifiers() == Qt::NoModifier) {
      const auto it = std::ranges::find(entries_, watched, [](const Entry& e) -> QObject* { return e.button; });
      if (it == entries_.end()) return false;
      const auto at = (it - entries_.begin()) + (up ? -1 : 1);
      if (at >= 0 && at < static_cast<std::ptrdiff_t>(entries_.size())) {
        const Entry& next = entries_[static_cast<std::size_t>(at)];
        next.button->setFocus();
        next.button->click();
      }
      return true;
    }
  }
  return QWidget::eventFilter(watched, event);
}

QString ghidra_groups(const SettingsCard& card) {
  QStringList fields, others;
  for (const SettingRow* row : card.rows()) {
    const std::string& option = row->spec().ghidra_option;
    if (option.empty()) continue;
    const QString group = QString::fromStdString(option.substr(0, option.find('.')));
    QStringList& into = group.endsWith(QLatin1String(" Field")) ? fields : others;
    if (!into.contains(group)) into << group;
  }
  return (fields + others).join(QStringLiteral(", "));
}

// --- IndicatorMatrix ----------------------------------------------------------------------------

namespace {

struct Kind {
  std::string_view id;
  program::Provenance state;
  std::string_view token;
};
constexpr std::array<Kind, 3> kKinds{{{"ai_unreviewed", program::Provenance::AiUnreviewed, "ai.unreviewed"},
                                      {"ai_reviewed", program::Provenance::AiReviewed, "ai.reviewed"},
                                      {"guess", program::Provenance::Guess, "provenance.guess"}}};

struct Channel {
  std::string_view id;
  const char* title;
};
constexpr std::array<Channel, 9> kChannels{{{"margin", QT_TRANSLATE_NOOP("IndicatorMatrix", "Code margins")},
                                            {"glyph", QT_TRANSLATE_NOOP("IndicatorMatrix", "Character after the name")},
                                            {"underline", QT_TRANSLATE_NOOP("IndicatorMatrix", "Underline")},
                                            {"tint", QT_TRANSLATE_NOOP("IndicatorMatrix", "Name in its color")},
                                            {"background", QT_TRANSLATE_NOOP("IndicatorMatrix", "Tinted background")},
                                            {"overview", QT_TRANSLATE_NOOP("IndicatorMatrix", "Overview bar")},
                                            {"tree_badge", QT_TRANSLATE_NOOP("IndicatorMatrix", "Symbol tree badge")},
                                            {"status_count", QT_TRANSLATE_NOOP("IndicatorMatrix", "Count in the status bar")},
                                            {"symbol", QT_TRANSLATE_NOOP("IndicatorMatrix", "Its character")}}};

std::string indicator_key(std::string_view kind, std::string_view channel) { return "indicators." + std::string(kind) + "." + std::string(channel); }

/// A name drawn as one kind of indicator marks it, from the values being edited.
class Sample final : public QWidget {
 public:
  Sample(std::function<Indicator()> read, QString name, const QFont& code, QWidget* parent)
      : QWidget(parent), read_(std::move(read)), name_(std::move(name)), code_(code) {
    setObjectName(QStringLiteral("IndicatorSample"));
    setMinimumHeight(QFontMetrics(code_).height() * 2);
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    const Indicator ind = read_();
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    p.setFont(code_);
    const QFontMetricsF fm(code_);
    const double width = fm.horizontalAdvance(name_);
    const double x = space(Space::M);
    const double top = (height() - fm.height()) / 2;
    const double baseline = top + fm.ascent();
    if (ind.background) p.fillRect(QRectF(x - 2, top, width + 4, fm.height()), Indicators::background(ind));
    p.setPen(ind.tint ? ind.color : palette().color(QPalette::Text));
    p.drawText(QPointF(x, baseline), name_);
    Indicators::underline(p, ind, x, baseline + std::max(2.0, fm.descent() / 2), width);
    if (Indicators::has_symbol(ind)) Indicators::symbol(p, ind, code_, x + width, top, baseline);
  }

 private:
  std::function<Indicator()> read_;
  QString name_;
  QFont code_;
};

/// A changed cell's mark: a dot, and a reset while it's pointed at or has the keyboard.
class DotReset final : public QToolButton {
 public:
  explicit DotReset(QWidget* parent) : QToolButton(parent) {
    setObjectName(QStringLiteral("IndicatorReset"));
    setAttribute(Qt::WA_Hover);
    setCursor(Qt::PointingHandCursor);
    const int side = icon_px(IconSize::Row) + space(Space::XS);
    setFixedSize(side, side);
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    if (underMouse() || hasFocus()) {
      const int px = icon_px(IconSize::Chip);
      ui::icon("rotate-ccw").paint(&p, QRect((width() - px) / 2, (height() - px) / 2, px, px));
      return;
    }
    const ThemeManager* tm = ThemeManager::instance();
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(tm != nullptr ? tm->color("ui.accent") : palette().color(QPalette::Highlight));
    p.drawEllipse(QRectF(rect()).center() + QPointF(0.5, 0.5), 3, 3);
  }
};

}  // namespace

IndicatorMatrix::IndicatorMatrix(RowHost& host, const QFont& code, QWidget* parent) : FamilyView(host, parent) {
  setObjectName(QStringLiteral("IndicatorMatrix"));
  for (const Kind& k : kKinds) {
    for (const Channel& ch : kChannels) keys_.push_back(indicator_key(k.id, ch.id));
  }
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(0, 0, 0, 0);
  v->setSpacing(space(Space::S));
  QLabel* title = text_label(tr("Where each shows"), TextRole::Strong, this);
  title->setObjectName(QStringLiteral("SettingsCardTitle"));
  title->setContentsMargins(space(Space::XS), 0, 0, 0);
  v->addWidget(title);
  auto* box = new QWidget(this);
  box->setObjectName(QStringLiteral("IndicatorGrid"));
  box->setAttribute(Qt::WA_StyledBackground);
  auto* grid = new QGridLayout(box);
  constexpr int kEdge = 2 * metrics::hairline;  // a card's own, that its rows start after
  grid->setContentsMargins(space(Space::L) + kEdge, space(Space::M), space(Space::M), space(Space::M));
  grid->setHorizontalSpacing(space(Space::S));  // the cells have room of their own round them
  grid->setVerticalSpacing(space(Space::XS));
  grid->setColumnStretch(0, 3);
  // The head: each kind, and a name drawn as it marks it.
  const QStringList names{QStringLiteral("decode_header"), QStringLiteral("parse_args"), QStringLiteral("init_tables")};
  for (std::size_t c = 0; c < kKinds.size(); ++c) {
    const Kind& k = kKinds[c];
    grid->setColumnStretch(static_cast<int>(c) + 1, 2);
    auto* head = new QWidget(box);
    auto* hv = new QVBoxLayout(head);
    hv->setContentsMargins(0, 0, 0, 0);
    hv->setSpacing(0);
    QLabel* name = text_label(Indicators::label(k.state), TextRole::Strong, head);
    name->setObjectName(QStringLiteral("IndicatorKind"));
    hv->addWidget(name);
    auto* sample = new Sample(
        [this, k] {
          Indicator ind;
          const auto text = [&](std::string_view ch) {
            const Value got = value(indicator_key(k.id, ch));
            const auto* s = std::get_if<std::string>(&got);
            return s != nullptr ? *s : std::string();
          };
          const auto on = [&](std::string_view ch) {
            const Value got = value(indicator_key(k.id, ch));
            return std::holds_alternative<bool>(got) && std::get<bool>(got);
          };
          const std::string line = text("underline"), glyph = text("glyph");
          ind.underline = line == "dotted"   ? Indicator::Line::Dotted
                          : line == "dashed" ? Indicator::Line::Dashed
                          : line == "solid"  ? Indicator::Line::Solid
                          : line == "wavy"   ? Indicator::Line::Wavy
                                             : Indicator::Line::None;
          ind.glyph = glyph == "superscript" ? Indicator::Glyph::Superscript : glyph == "inline" ? Indicator::Glyph::Inline : Indicator::Glyph::None;
          ind.symbol = QString::fromStdString(text("symbol"));
          ind.tint = on("tint");
          ind.background = on("background");
          const ThemeManager* tm = ThemeManager::instance();
          ind.color = tm != nullptr ? tm->color(k.token) : palette().color(QPalette::Text);
          return ind;
        },
        names[static_cast<int>(c)], code, head);
    hv->addWidget(sample);
    samples_.push_back(sample);
    grid->addWidget(head, 0, static_cast<int>(c) + 1);
  }
  // A row for each place, a cell for each kind.
  for (std::size_t r = 0; r < kChannels.size(); ++r) {
    const Channel& ch = kChannels[r];
    QLabel* label = text_label(tr(ch.title), TextRole::Body, box);
    label->setObjectName(QStringLiteral("IndicatorChannel"));
    if (const settings::Spec* first = host_.store().registry().find(indicator_key(kKinds[0].id, ch.id))) {
      QString doc = QString::fromStdString(first->doc);
      label->setToolTip(doc.replace(QLatin1String("unreviewed AI work"), tr("each kind")));
    }
    grid->addWidget(label, static_cast<int>(r) + 1, 0);
    for (std::size_t c = 0; c < kKinds.size(); ++c) {
      Cell cell;
      cell.key = indicator_key(kKinds[c].id, ch.id);
      const settings::Spec* spec = host_.store().registry().find(cell.key);
      if (spec == nullptr) continue;
      cell.box = new QWidget(box);
      cell.box->setObjectName(QStringLiteral("IndicatorCell"));
      cell.box->setProperty("key", QString::fromStdString(cell.key));
      cell.box->setAttribute(Qt::WA_StyledBackground);
      cell.box->setToolTip(QString::fromStdString(spec->doc));
      auto* ch_layout = new QHBoxLayout(cell.box);
      ch_layout->setContentsMargins(space(Space::XS), space(Space::XS), space(Space::XS), space(Space::XS));
      ch_layout->setSpacing(space(Space::S));
      const QString accessible = QStringLiteral("%1, %2").arg(tr(ch.title), Indicators::label(kKinds[c].state));
      if (spec->type == settings::Type::Bool) {
        auto* sw = new Switch(cell.box);
        connect(sw, &QAbstractButton::toggled, this, [this, key = cell.key](bool on) { put(key, on); });
        cell.control = sw;
      } else if (spec->type == settings::Type::Enum) {
        auto* combo = new QComboBox(cell.box);
        for (const std::string& choice : spec->enum_values) {
          combo->addItem(choice_words(choice), QString::fromStdString(choice));
        }
        connect(combo, &QComboBox::activated, this, [this, combo, key = cell.key](int i) {
          if (i >= 0) put(key, combo->itemData(i).toString().toStdString());
        });
        guard_wheels(combo);
        cell.control = combo;
      } else {
        auto* edit = new QLineEdit(cell.box);
        edit->setFont(code);
        edit->setMaxLength(4);
        edit->setAlignment(Qt::AlignCenter);
        edit->setFixedWidth(QFontMetrics(code).horizontalAdvance(QStringLiteral("MMMM")) + space(Space::L) * 2);
        connect(edit, &QLineEdit::editingFinished, this, [this, edit, key = cell.key] { put(key, edit->text().toStdString()); });
        cell.control = edit;
      }
      cell.control->setAccessibleName(accessible);
      ch_layout->addWidget(cell.control);
      auto* mark = new DotReset(cell.box);
      mark->setToolTip(tr("Changed: reset to %1").arg(in_words(*spec, spec->default_value)));
      mark->setAccessibleName(tr("Reset %1").arg(accessible));
      connect(mark, &QToolButton::clicked, this, [this, key = cell.key] { host_.reset_all({key}, {}); });
      cell.mark = mark;
      ch_layout->addWidget(mark);
      cell.box->setContextMenuPolicy(Qt::CustomContextMenu);
      connect(cell.box, &QWidget::customContextMenuRequested, this, [this, spec, at = cell.box] { host_.row_menu(*spec, at); });
      ch_layout->addStretch(1);
      grid->addWidget(cell.box, static_cast<int>(r) + 1, static_cast<int>(c) + 1);
      cells_.push_back(std::move(cell));
    }
  }
  v->addWidget(box);
  refresh({});
}

void IndicatorMatrix::refresh(const std::vector<std::string>& keys) {
  for (Cell& cell : cells_) {
    if (!keys.empty() && std::ranges::find(keys, cell.key) == keys.end()) continue;
    const Value now = value(cell.key);
    if (auto* sw = qobject_cast<QAbstractButton*>(cell.control)) {
      const QSignalBlocker quiet(sw);
      sw->setChecked(std::holds_alternative<bool>(now) && std::get<bool>(now));
    } else if (auto* combo = qobject_cast<QComboBox*>(cell.control)) {
      const QSignalBlocker quiet(combo);
      const auto* text = std::get_if<std::string>(&now);
      combo->setCurrentIndex(text != nullptr ? combo->findData(QString::fromStdString(*text)) : -1);
    } else if (auto* edit = qobject_cast<QLineEdit*>(cell.control)) {
      const QSignalBlocker quiet(edit);
      const auto* text = std::get_if<std::string>(&now);
      if (text != nullptr && edit->text() != QString::fromStdString(*text)) edit->setText(QString::fromStdString(*text));
    }
    hold(cell.control, cell.key);
    cell.mark->setVisible(changed(cell.key) && set_here(cell.key));
  }
  for (QWidget* s : samples_) s->update();
}

QWidget* IndicatorMatrix::cell(std::string_view key) const {
  const auto it = std::ranges::find(cells_, key, &Cell::key);
  return it != cells_.end() ? it->control : nullptr;
}

QWidget* IndicatorMatrix::show_key(std::string_view key) {
  const auto it = std::ranges::find(cells_, key, &Cell::key);
  if (it == cells_.end()) return nullptr;
  light(it->box);
  it->control->setFocus();
  return it->box;
}

// --- OverwriteGrid ------------------------------------------------------------------------------

namespace {

constexpr std::array<std::string_view, 6> kStatesThere{"default", "analysis", "imported", "ai_unreviewed", "ai_reviewed", "human"};
const QString kWriterAnalysis = QStringLiteral("analysis"), kWriterDebug = QStringLiteral("debug_info"), kWriterAi = QStringLiteral("ai");

std::string writer_key(const QString& writer) { return "analysis.overwrite." + writer.toStdString(); }

/// "Name: state, state" → the name and its states.
std::pair<QString, QStringList> analyzer_row(const std::string& text) {
  const QString t = QString::fromStdString(text);
  const auto colon = t.lastIndexOf(QLatin1Char(':'));
  if (colon < 0) return {t.trimmed(), {}};
  QStringList states;
  for (const QString& part : t.mid(colon + 1).split(QLatin1Char(','), Qt::SkipEmptyParts)) states << part.trimmed();
  return {t.left(colon).trimmed(), states};
}

}  // namespace

OverwriteGrid::OverwriteGrid(RowHost& host, QWidget* parent) : FamilyView(host, parent) {
  setObjectName(QStringLiteral("OverwriteGrid"));
  keys_ = {"analysis.overwrite.analysis", "analysis.overwrite.debug_info", "analysis.overwrite.ai", "analysis.overwrite.analyzers"};
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(space(Space::L), space(Space::M), space(Space::S), space(Space::M));
  v->setSpacing(space(Space::S));
  v->addWidget(text_label(tr("What runs unwatched may replace what's already there only where it's ticked. People can replace anything."),
                          TextRole::Body, this, true));
  grid_box_ = new QWidget(this);
  grid_box_->setObjectName(QStringLiteral("OverwriteCells"));
  grid_box_->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);  // its rows even: room to spare goes below
  v->addWidget(grid_box_);
  said_ = text_label({}, TextRole::Body, this);
  said_->setObjectName(QStringLiteral("OverwriteSaid"));
  v->addWidget(said_);
  build();
}

QString OverwriteGrid::in_card() const { return tr("Overwrite policy"); }

QStringList OverwriteGrid::analyzers() const {
  QStringList out;
  const Value v = value("analysis.overwrite.analyzers");
  if (const auto* list = std::get_if<settings::StringList>(&v)) {
    for (const std::string& text : *list) out << analyzer_row(text).first;
  }
  return out;
}

void OverwriteGrid::build() {
  InPlace in_place(grid_box_, "row");
  if (!go_to_.isEmpty()) in_place.go_to(std::exchange(go_to_, QString()), QStringLiteral("OverwriteRemove"));
  read_tick(nullptr);
  // Built again when analyzers come and go: its widgets first, then its layout.
  for (QWidget* w : grid_box_->findChildren<QWidget*>(Qt::FindDirectChildrenOnly)) {
    w->hide();
    w->deleteLater();
  }
  delete grid_box_->layout();
  ticks_.clear();
  row_heads_.clear();
  auto* grid = new QGridLayout(grid_box_);
  grid->setContentsMargins(0, space(Space::S), 0, space(Space::S));
  grid->setHorizontalSpacing(space(Space::S));
  grid->setVerticalSpacing(space(Space::S));
  const QStringList heads{tr("Default"), tr("Analysis"), tr("Imported"), tr("AI ·\nunreviewed"), tr("AI ·\nreviewed"), tr("Human")};
  grid->addWidget(text_label(tr("Who writes"), TextRole::Small, grid_box_, true), 0, 0, Qt::AlignBottom);
  for (int c = 0; c < static_cast<int>(heads.size()); ++c) {
    QLabel* head = text_label(heads[c], TextRole::Small, grid_box_, true);
    head->setWordWrap(false);
    head->setAlignment(Qt::AlignHCenter | Qt::AlignBottom);
    grid->addWidget(head, 0, c + 1, Qt::AlignHCenter | Qt::AlignBottom);
    grid->setColumnStretch(c + 1, 2);
  }
  grid->setColumnStretch(static_cast<int>(heads.size()) + 1, 5);  // the ticks near the names, the rest of the room after them
  struct Writer {
    QString id;
    QString title;
    bool analyzer = false;
  };
  std::vector<Writer> writers{{kWriterAnalysis, tr("Analysis")}, {kWriterDebug, tr("Debug information")}, {kWriterAi, tr("AI auto-apply")}};
  for (const QString& name : analyzers()) writers.push_back({name, name, true});
  int r = 1;
  for (const Writer& wr : writers) {
    auto* head = new QWidget(grid_box_);
    head->setObjectName(QStringLiteral("OverwriteWriter"));
    head->setProperty("writer", wr.id);
    head->setProperty("row", wr.id);
    head->setAttribute(Qt::WA_StyledBackground);
    auto* hh = new QHBoxLayout(head);
    hh->setContentsMargins(0, 0, 0, 0);
    hh->setSpacing(space(Space::S));
    QLabel* title = text_label(wr.title, TextRole::Body, head);
    title->setWordWrap(true);  // only where there's no room for it on one line
    hh->addWidget(title);
    if (wr.analyzer) {
      auto* remove = new QToolButton(head);
      remove->setObjectName(QStringLiteral("OverwriteRemove"));
      remove->setIcon(icon("x", "ui.icon"));
      remove->setAutoRaise(true);
      const int px = icon_px(IconSize::Chip);
      remove->setIconSize(QSize(px, px));
      remove->setFixedSize(QSize(px, px) + QSize(space(Space::XS), space(Space::XS)));  // no taller than the row's words
      remove->setToolTip(tr("Remove %1's own row: it goes by Analysis again").arg(wr.title));
      remove->setAccessibleName(tr("Remove %1").arg(wr.title));
      connect(remove, &QToolButton::clicked, this, [this, name = wr.id] { remove_analyzer(name); });
      hh->addWidget(remove);
    } else {
      auto* mark = new QWidget(head);
      mark->setObjectName(QStringLiteral("FieldChanged"));
      mark->setFixedSize(6, 6);
      mark->setToolTip(tr("Changed"));
      hh->addWidget(mark);
    }
    hh->addStretch(1);
    grid->addWidget(head, r, 0);
    // Every row as tall as one that can be removed.
    grid->setRowMinimumHeight(r, icon_px(IconSize::Chip) + space(Space::XS));
    row_heads_[wr.id] = head;
    std::vector<QAbstractButton*>& ticks = ticks_[wr.id];
    for (std::size_t c = 0; c < kStatesThere.size(); ++c) {
      auto* tick = new QCheckBox(grid_box_);
      tick->setProperty("writer", wr.id);
      tick->setProperty("state", QString::fromUtf8(kStatesThere[c].data(), static_cast<qsizetype>(kStatesThere[c].size())));
      tick->installEventFilter(this);
      if (c == 0) {
        // What's default can always be replaced.
        tick->setChecked(true);
        tick->setEnabled(false);
      } else {
        connect(tick, &QCheckBox::toggled, this, [this, writer = wr.id, state = kStatesThere[c]](bool on) { write(writer, state, on); });
      }
      grid->addWidget(tick, r, static_cast<int>(c) + 1, Qt::AlignHCenter);
      ticks.push_back(tick);
    }
    ++r;
  }
  auto* add = new QPushButton(icon("plus"), tr("Add Analyzer…"), grid_box_);
  add->setObjectName(QStringLiteral("OverwriteAdd"));
  add->setProperty("link", true);
  add->setAutoDefault(false);
  add->setCursor(Qt::PointingHandCursor);
  add->setToolTip(tr("An analyzer with rules of its own, ahead of the rows above"));
  connect(add, &QPushButton::clicked, this, &OverwriteGrid::ask_analyzer);
  grid->addWidget(add, r, 0, 1, -1, Qt::AlignLeft);
  refresh({});
}

void OverwriteGrid::ask_analyzer() {
  Pick k;
  k.title = tr("Give an analyzer rules of its own");
  k.what = tr("analyzer(s)");
  QStringList names = known_analyzers();
  for (const QString& have : analyzers()) names.removeAll(have);
  for (const QString& name : names) k.rows.push_back({name, {}, {}});
  const std::optional<int> picked = pick(this, k);
  if (picked && *picked >= 0 && *picked < static_cast<int>(names.size())) add_analyzer(names[*picked]);
}

void OverwriteGrid::read_tick(const QWidget* tick) {
  // Quiet while it's only how to.
  said_->setText(tick != nullptr ? sentence(tick->property("writer").toString(), tick->property("state").toString().toStdString()) : tr("Point at a tick to read it."));
  if (const bool quiet = tick == nullptr; said_->property("quiet").toBool() != quiet) {
    said_->setProperty("quiet", quiet);
    repolish(said_);
  }
}

QString OverwriteGrid::sentence(const QString& writer, std::string_view state) const {
  QString who;
  if (writer == kWriterAnalysis) {
    who = tr("Analyzers");
  } else if (writer == kWriterDebug) {
    who = tr("Debug information");
  } else if (writer == kWriterAi) {
    who = tr("The AI, applying without review,");
  } else {
    who = writer;
  }
  QString what;
  if (state == "default") what = tr("a default (FUN_00401000, DAT_…)");
  if (state == "analysis") what = tr("what analysis put there");
  if (state == "imported") what = tr("what came with the file");
  if (state == "ai_unreviewed") what = tr("what the AI changed and nobody has reviewed");
  if (state == "ai_reviewed") what = tr("what the AI changed that has been reviewed");
  if (state == "human") what = tr("what a person put there");
  const QAbstractButton* t = tick(writer, state);
  const bool may = t != nullptr ? t->isChecked() : state == "default";
  return may ? tr("%1 may replace %2.").arg(who, what) : tr("%1 may not replace %2.").arg(who, what);
}

QString OverwriteGrid::said() const { return said_->text(); }

QAbstractButton* OverwriteGrid::tick(const QString& writer, std::string_view state) const {
  const auto it = ticks_.find(writer);
  const auto at = std::ranges::find(kStatesThere, state);
  const auto i = static_cast<std::size_t>(at - kStatesThere.begin());
  if (it == ticks_.end() || i >= it->second.size()) return nullptr;
  return it->second[i];
}

void OverwriteGrid::write(const QString& writer, std::string_view state, bool on) {
  if (writer == kWriterAnalysis || writer == kWriterDebug || writer == kWriterAi) {
    settings::StringList states;
    for (std::size_t c = 1; c < kStatesThere.size(); ++c) {
      const bool ticked = kStatesThere[c] == state ? on : ticks_[writer][c]->isChecked();
      if (ticked) states.emplace_back(kStatesThere[c]);
    }
    put(writer_key(writer), states);
  } else {
    settings::StringList rows;
    const Value v = value("analysis.overwrite.analyzers");
    if (const auto* list = std::get_if<settings::StringList>(&v)) {
      for (const std::string& text : *list) {
        if (analyzer_row(text).first != writer) {
          rows.push_back(text);
          continue;
        }
        QStringList states;
        for (std::size_t c = 1; c < kStatesThere.size(); ++c) {
          const bool ticked = kStatesThere[c] == state ? on : ticks_[writer][c]->isChecked();
          if (ticked) states << QString::fromUtf8(kStatesThere[c].data(), static_cast<qsizetype>(kStatesThere[c].size()));
        }
        rows.push_back(QStringLiteral("%1: %2").arg(writer, states.join(QStringLiteral(", "))).toStdString());
      }
    }
    put("analysis.overwrite.analyzers", rows);
  }
  read_tick(tick(writer, state));
}

void OverwriteGrid::add_analyzer(const QString& name) {
  if (name.isEmpty() || analyzers().contains(name)) return;
  settings::StringList rows;
  if (const Value v = value("analysis.overwrite.analyzers"); const auto* list = std::get_if<settings::StringList>(&v)) rows = *list;
  QStringList states;
  if (const Value v = value(writer_key(kWriterAnalysis)); const auto* list = std::get_if<settings::StringList>(&v)) {
    for (const std::string& s : *list) states << QString::fromStdString(s);
  }
  rows.push_back(QStringLiteral("%1: %2").arg(name, states.join(QStringLiteral(", "))).toStdString());
  go_to_ = name;
  put("analysis.overwrite.analyzers", rows);
}

void OverwriteGrid::remove_analyzer(const QString& name) {
  settings::StringList rows;
  std::string gone;
  std::size_t at = 0;
  if (const Value v = value("analysis.overwrite.analyzers"); const auto* list = std::get_if<settings::StringList>(&v)) {
    for (const std::string& text : *list) {
      if (analyzer_row(text).first != name) {
        rows.push_back(text);
      } else {
        gone = text;
        at = rows.size();
      }
    }
  }
  if (gone.empty()) return;
  // Back among the rows there are by then.
  const settings::Spec* spec = host_.store().registry().find("analysis.overwrite.analyzers");
  Note back;
  back.undo = [self = QPointer<OverwriteGrid>(this), &host = host_, spec, name, gone, at] {
    const auto now = host.store().resolve(spec->key, host.context());
    const auto* list = now ? std::get_if<settings::StringList>(&now->value) : nullptr;
    settings::StringList back_in = list != nullptr ? *list : settings::StringList{};
    if (std::ranges::any_of(back_in, [&name](const std::string& text) { return analyzer_row(text).first == name; })) return;
    back_in.insert(back_in.begin() + static_cast<std::ptrdiff_t>(std::min(at, back_in.size())), gone);
    if (self == nullptr) return (void)host.set(*spec, back_in);
    self->go_to_ = name;
    self->put("analysis.overwrite.analyzers", back_in);
  };
  QWidget* over = window();  // the page can be made again by the change
  put("analysis.overwrite.analyzers", rows);
  ui::notify(over, tr("%1 goes by Analysis again").arg(name), Tone::Neutral, std::move(back));
}

void OverwriteGrid::refresh(const std::vector<std::string>& keys) {
  const auto wanted = [&](const std::string& key) { return keys.empty() || std::ranges::find(keys, key) != keys.end(); };
  // Analyzers come and go: the grid again, after what asked has returned.
  QStringList now = analyzers();
  QStringList shown;
  for (const auto& [writer, ticks] : ticks_) {
    if (writer != kWriterAnalysis && writer != kWriterDebug && writer != kWriterAi) shown << writer;
  }
  QStringList sorted_now = now;
  sorted_now.sort();
  shown.sort();
  if (!ticks_.empty() && sorted_now != shown) {
    QTimer::singleShot(0, this, [this] { build(); });
    return;
  }
  for (const QString& writer : {kWriterAnalysis, kWriterDebug, kWriterAi}) {
    if (!wanted(writer_key(writer)) || !ticks_.contains(writer)) continue;
    const Value v = value(writer_key(writer));
    const auto* list = std::get_if<settings::StringList>(&v);
    for (std::size_t c = 1; c < kStatesThere.size(); ++c) {
      QAbstractButton* t = ticks_[writer][c];
      const QSignalBlocker quiet(t);
      t->setChecked(list != nullptr && std::ranges::find(*list, kStatesThere[c]) != list->end());
      hold(t, writer_key(writer));
    }
    if (auto* mark = row_heads_[writer]->findChild<QWidget*>(QStringLiteral("FieldChanged"))) mark->setVisible(changed(writer_key(writer)));
  }
  if (wanted("analysis.overwrite.analyzers")) {
    const Value v = value("analysis.overwrite.analyzers");
    if (const auto* list = std::get_if<settings::StringList>(&v)) {
      for (const std::string& text : *list) {
        const auto [name, states] = analyzer_row(text);
        const auto it = ticks_.find(name);
        if (it == ticks_.end()) continue;
        for (std::size_t c = 1; c < kStatesThere.size(); ++c) {
          const QSignalBlocker quiet(it->second[c]);
          it->second[c]->setChecked(states.contains(QString::fromUtf8(kStatesThere[c].data(), static_cast<qsizetype>(kStatesThere[c].size()))));
          hold(it->second[c], "analysis.overwrite.analyzers");
        }
      }
    }
  }
  for (auto& [writer, ticks] : ticks_) {
    for (std::size_t c = 0; c < ticks.size(); ++c) ticks[c]->setAccessibleName(sentence(writer, kStatesThere[c]));
  }
}

QWidget* OverwriteGrid::show_key(std::string_view key) {
  for (const QString& writer : {kWriterAnalysis, kWriterDebug, kWriterAi}) {
    if (writer_key(writer) == key && row_heads_.contains(writer)) {
      light(row_heads_[writer]);
      return row_heads_[writer];
    }
  }
  if (key == "analysis.overwrite.analyzers") {
    auto* add = grid_box_->findChild<QWidget*>(QStringLiteral("OverwriteAdd"));
    light(add);
    return add;
  }
  return nullptr;
}

bool OverwriteGrid::eventFilter(QObject* watched, QEvent* event) {
  if (auto* t = qobject_cast<QAbstractButton*>(watched); t != nullptr && t->property("writer").isValid()) {
    if (event->type() == QEvent::Enter || event->type() == QEvent::FocusIn) read_tick(t);
    // Left by the pointer: the one with the keyboard, if any.
    if (event->type() == QEvent::Leave || event->type() == QEvent::FocusOut) {
      const QWidget* on = event->type() == QEvent::Leave ? QApplication::focusWidget() : nullptr;
      read_tick(on != nullptr && grid_box_->isAncestorOf(on) && on->property("state").isValid() ? on : nullptr);
    }
  }
  return FamilyView::eventFilter(watched, event);
}

// --- OverlayList --------------------------------------------------------------------------------

namespace {

constexpr int kOrderMax = 1000;
constexpr int kOrderStep = 10;
constexpr const char* kLayerMime = "application/x-geryon-overlay-layer";

/// The settings of a layer's own, behind its gear.
std::vector<std::string> layer_options(std::string_view id) {
  if (id == "bookmarks") return {"overlays.bookmarks.types"};
  if (id == "coverage") return {"overlays.coverage.frontier", "overlays.coverage.measure", "overlays.coverage.import_format", "overlays.coverage.max_file_mb"};
  if (id == "entropy") return {"overlays.entropy.chunk"};
  if (id.starts_with("heat_")) return {"overlays.heat.by", "overlays.heat.log_scale"};
  return {};
}

QPixmap swatch(std::string_view token, int px, qreal dpr) {
  QPixmap pm(QSize(px, px) * dpr);
  pm.setDevicePixelRatio(dpr);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  p.setRenderHint(QPainter::Antialiasing);
  const ThemeManager* tm = ThemeManager::instance();
  const QColor fill = tm != nullptr ? tm->color(token) : QColor();
  p.setPen(QPen(tm != nullptr ? tm->color("ui.border") : fill, 1));
  p.setBrush(fill);
  p.drawRoundedRect(QRectF(0.5, 0.5, px - 1, px - 1), 3, 3);
  return pm;
}

/// A layer's row, with the bar at its left while something of the layer's is changed.
class LayerRow final : public QWidget {
 public:
  using QWidget::QWidget;

 protected:
  void paintEvent(QPaintEvent* event) override {
    QWidget::paintEvent(event);
    if (!property("changed").toBool()) return;
    QPainter p(this);
    paint_changed_bar(p, rect());
  }
};

}  // namespace

OverlayList::OverlayList(RowHost& host, QWidget* parent) : FamilyView(host, parent) {
  setObjectName(QStringLiteral("OverlayList"));
  const auto& builtin = builtin_layers();
  for (std::size_t i = 0; i < builtin.size(); ++i) {
    Layer l;
    l.id = std::string(builtin[i].id);
    l.show = overlay_show_key(l.id);
    l.order = overlay_order_key(l.id);
    l.at = static_cast<int>(i);
    keys_.push_back(l.show);
    keys_.push_back(l.order);
    for (std::string& key : layer_options(l.id)) {
      if (std::ranges::find(keys_, key) == keys_.end()) keys_.push_back(std::move(key));
    }
    layers_.push_back(std::move(l));
  }

  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(0, 0, 0, 0);
  v->setSpacing(space(Space::S));
  auto* head = new QHBoxLayout;
  // Headed as a card is.
  QLabel* title = text_label(tr("Layers"), TextRole::Strong, this);
  title->setObjectName(QStringLiteral("SettingsCardTitle"));
  title->setWordWrap(false);
  title->setContentsMargins(space(Space::XS), 0, 0, 0);
  head->addWidget(title);
  head->addStretch(1);
  QLabel* how = text_label(tr("Topmost first: drag by the grip, or Alt+Up and Alt+Down"), TextRole::Small, this, true);
  how->setWordWrap(false);
  head->addWidget(how);
  v->addLayout(head);

  list_ = new QWidget(this);
  list_->setObjectName(QStringLiteral("OverlayLayers"));
  list_->setAttribute(Qt::WA_StyledBackground);
  list_->setAcceptDrops(true);
  list_->installEventFilter(this);
  items_ = new QVBoxLayout(list_);
  items_->setContentsMargins(0, space(Space::XS), 0, space(Space::XS));
  items_->setSpacing(0);
  drop_line_ = new QFrame(list_);
  drop_line_->setObjectName(QStringLiteral("OverlayDrop"));
  drop_line_->setFixedHeight(2);
  drop_line_->setAutoFillBackground(true);
  QPalette accent = drop_line_->palette();
  const ThemeManager* tm = ThemeManager::instance();
  accent.setColor(QPalette::Window, tm != nullptr ? tm->color("ui.accent") : palette().color(QPalette::Highlight));
  drop_line_->setPalette(accent);
  drop_line_->hide();

  const int px = icon_px(IconSize::Row);
  for (std::size_t i = 0; i < layers_.size(); ++i) {
    Layer& l = layers_[i];
    const BuiltinLayer& b = builtin[i];
    l.item = new QWidget(list_);
    l.item->setObjectName(QStringLiteral("OverlayLayer"));
    l.item->setProperty("layer", QString::fromStdString(l.id));
    l.item->setAttribute(Qt::WA_StyledBackground);
    auto* iv = new QVBoxLayout(l.item);
    iv->setContentsMargins(0, 0, 0, 0);
    iv->setSpacing(0);
    l.row = new LayerRow(l.item);
    l.row->setObjectName(QStringLiteral("OverlayLayerRow"));
    l.row->setFocusPolicy(Qt::StrongFocus);
    l.row->setAccessibleName(QString::fromUtf8(b.name.data(), static_cast<qsizetype>(b.name.size())));
    l.row->installEventFilter(this);
    auto* h = new QHBoxLayout(l.row);
    h->setContentsMargins(space(Space::M), space(Space::S), space(Space::L), space(Space::S));
    h->setSpacing(space(Space::M));
    auto* grip = new QLabel(l.row);
    grip->setObjectName(QStringLiteral("OverlayGrip"));
    set_label_icon(grip, "grip-vertical", px, "ui.secondary_text");
    grip->setCursor(Qt::OpenHandCursor);
    grip->setToolTip(tr("Drag to move"));
    grip->setProperty("layer", QString::fromStdString(l.id));
    grip->installEventFilter(this);
    h->addWidget(grip);
    auto* chip_mark = new QLabel(l.row);
    chip_mark->setObjectName(QStringLiteral("OverlaySwatch"));
    const auto fill = [this, chip_mark, token = b.token, px] { chip_mark->setPixmap(swatch(token, px, devicePixelRatioF())); };
    fill();
    if (tm != nullptr) connect(tm, &ThemeManager::changed, chip_mark, fill);
    h->addWidget(chip_mark);
    auto* words = new QVBoxLayout;
    words->setSpacing(0);
    QLabel* name = text_label(QString::fromUtf8(b.name.data(), static_cast<qsizetype>(b.name.size())), TextRole::Body, l.row);
    name->setObjectName(QStringLiteral("OverlayName"));
    words->addWidget(name);
    const QString doc = QString::fromStdString(readable(b.doc, host_.store().registry()));
    QLabel* what = text_label(first_sentence(doc.toStdString()), TextRole::Small, l.row, true);
    what->setToolTip(doc);
    words->addWidget(what);
    h->addLayout(words, 1);
    if (const auto options = layer_options(l.id); !options.empty()) {
      l.gear = new QToolButton(l.row);
      l.gear->setObjectName(QStringLiteral("OverlayGear"));
      l.gear->setIcon(icon("settings"));
      l.gear->setCheckable(true);
      l.gear->setAutoRaise(true);
      l.gear->setToolTip(tr("%1's own settings").arg(name->text()));
      l.gear->setAccessibleName(l.gear->toolTip());
      connect(l.gear, &QToolButton::toggled, this, [this, id = l.id](bool open) { open_options(id, open); });
      h->addWidget(l.gear);
      l.options = new QWidget(l.item);
      l.options->setObjectName(QStringLiteral("OverlayOptions"));
      l.options->setAttribute(Qt::WA_StyledBackground);
      auto* ov = new QVBoxLayout(l.options);
      ov->setContentsMargins(space(Space::XXL) + space(Space::L), 0, 0, space(Space::S));  // under the name, past the grip and swatch
      ov->setSpacing(0);
      if (l.id.starts_with("heat_")) {
        QLabel* shared = text_label(tr("Shared by the three heat maps."), TextRole::Small, l.options, true);
        shared->setContentsMargins(space(Space::L), space(Space::XS), 0, 0);
        ov->addWidget(shared);
      }
      for (const std::string& key : options) {
        const settings::Spec* spec = host_.store().registry().find(key);
        if (spec == nullptr) continue;
        auto* row = new SettingRow(*spec, host_, l.options);
        ov->addWidget(row);
        l.rows.push_back(row);
      }
      l.options->hide();
      iv->addWidget(l.row);
      iv->addWidget(l.options);
    } else {
      iv->addWidget(l.row);
    }
    // Its switch, its place and its own settings, taken out together; those the heat maps share have
    // resets of their own.
    l.own = {l.show, l.order};
    if (!l.id.starts_with("heat_")) {
      for (const SettingRow* row : l.rows) l.own.push_back(row->spec().key);
    }
    l.reset = new QToolButton(l.row);
    l.reset->setObjectName(QStringLiteral("SettingReset"));
    l.reset->setIcon(icon("rotate-ccw"));
    l.reset->setAutoRaise(true);
    l.reset->setToolTip(tr("Reset %1: whether it shows, its place and its settings").arg(name->text()));
    l.reset->setAccessibleName(tr("Reset %1").arg(name->text()));
    QSizePolicy kept = l.reset->sizePolicy();
    kept.setRetainSizeWhenHidden(true);
    l.reset->setSizePolicy(kept);
    connect(l.reset, &QToolButton::clicked, this, [this, own = l.own, layer = name->text()] {
      std::vector<std::string> mine;
      std::ranges::copy_if(own, std::back_inserter(mine), [this](const std::string& key) { return set_here(key); });
      host_.reset_all(mine, layer);
    });
    h->addWidget(l.reset);
    auto* on = new Switch(l.row);
    on->setObjectName(QStringLiteral("OverlayShow"));
    on->setAccessibleName(tr("Show %1").arg(name->text()));
    connect(on, &QAbstractButton::toggled, this, [this, key = l.show](bool shown) { put(key, shown); });
    l.on = on;
    h->addWidget(on);
  }
  v->addWidget(list_);
  refresh({});
}

int OverlayList::order_of(const Layer& l) const {
  const Value v = value(l.order);
  const auto* n = std::get_if<std::int64_t>(&v);
  return n != nullptr ? static_cast<int>(*n) : 0;
}

std::vector<OverlayList::Layer*> OverlayList::ordered() {
  std::vector<Layer*> out;
  for (Layer& l : layers_) out.push_back(&l);
  // As they draw (lowest order first, equal ones in their built-in order), reversed: topmost first.
  std::ranges::stable_sort(out, [this](const Layer* a, const Layer* b) { return order_of(*a) != order_of(*b) ? order_of(*a) > order_of(*b) : a->at > b->at; });
  return out;
}

std::vector<std::string> OverlayList::order() const {
  std::vector<std::string> out;
  for (const Layer* l : const_cast<OverlayList*>(this)->ordered()) out.push_back(l->id);
  return out;
}

void OverlayList::lay_out() {
  InPlace in_place(list_, "layer");
  const std::vector<Layer*> now = ordered();
  for (std::size_t i = 0; i < now.size(); ++i) {
    if (items_->indexOf(now[i]->item) != static_cast<int>(i)) {
      items_->removeWidget(now[i]->item);
      items_->insertWidget(static_cast<int>(i), now[i]->item);
    }
    now[i]->item->setProperty("first", i == 0);
  }
}

void OverlayList::refresh(const std::vector<std::string>& keys) {
  const auto wanted = [&](const std::string& key) { return keys.empty() || std::ranges::find(keys, key) != keys.end(); };
  bool reorder = keys.empty();
  for (Layer& l : layers_) {
    if (wanted(l.show)) {
      const Value v = value(l.show);
      const QSignalBlocker quiet(l.on);
      l.on->setChecked(std::holds_alternative<bool>(v) && std::get<bool>(v));
      l.row->setProperty("off", !l.on->isChecked());
      repolish(l.row);
      if (auto* name = l.row->findChild<QWidget*>(QStringLiteral("OverlayName"))) repolish(name);  // styled by its row
    }
    reorder = reorder || wanted(l.order);
    for (SettingRow* row : l.rows) {
      if (wanted(row->spec().key)) row->refresh();
    }
    hold(l.on, l.show);
    l.reset->setVisible(std::ranges::any_of(l.own, [this](const std::string& key) { return set_here(key); }));
    if (const bool is_changed = std::ranges::any_of(l.own, [this](const std::string& key) { return changed(key); }); is_changed != l.row->property("changed").toBool()) {
      l.row->setProperty("changed", is_changed);
      l.row->update();
    }
  }
  if (reorder) lay_out();
}

void OverlayList::move_to(std::string_view id, int to) {
  std::vector<Layer*> now = ordered();
  const auto it = std::ranges::find(now, id, &Layer::id);
  if (it == now.end()) return;
  Layer* moving = *it;
  const auto from = static_cast<int>(it - now.begin());
  to = std::clamp(to, 0, static_cast<int>(now.size()) - 1);
  if (to == from) return;
  now.erase(it);
  now.insert(now.begin() + to, moving);
  // Between its new neighbors: the one above draws over it, the one below under it.
  const int above = to > 0 ? order_of(*now[static_cast<std::size_t>(to - 1)]) : std::min(kOrderMax + 1, order_of(*now[1]) + 2 * kOrderStep);
  const int below = to + 1 < static_cast<int>(now.size()) ? order_of(*now[static_cast<std::size_t>(to + 1)]) : std::max(-1, order_of(*now[now.size() - 2]) - 2 * kOrderStep);
  // Equal orders draw in the built-in order, so a tie with a neighbor only works the right way round.
  const auto draws_between = [&](int n) {
    const auto over = [](int n_a, int at_a, int n_b, int at_b) { return n_a != n_b ? n_a > n_b : at_a > at_b; };
    const bool under_above = to == 0 || over(order_of(*now[static_cast<std::size_t>(to - 1)]), now[static_cast<std::size_t>(to - 1)]->at, n, moving->at);
    const bool over_below = to + 1 >= static_cast<int>(now.size()) || over(n, moving->at, order_of(*now[static_cast<std::size_t>(to + 1)]), now[static_cast<std::size_t>(to + 1)]->at);
    return n >= 0 && n <= kOrderMax && under_above && over_below;
  };
  const int mid = below + (above - below) / 2;
  if (draws_between(mid)) {
    put(moving->order, std::int64_t{mid});
    return;
  }
  // No room: every layer numbered again from the bottom, a step apart, each written only if it changes.
  const auto n = static_cast<int>(now.size());
  for (int i = 0; i < n; ++i) {
    Layer* l = now[static_cast<std::size_t>(i)];
    const int want = (n - i) * kOrderStep;
    if (order_of(*l) != want) put(l->order, std::int64_t{want});
  }
}

void OverlayList::open_options(std::string_view id, bool open) {
  const auto it = std::ranges::find(layers_, id, &Layer::id);
  if (it == layers_.end() || it->options == nullptr) return;
  it->options->setVisible(open);
  if (it->gear->isChecked() != open) {
    const QSignalBlocker quiet(it->gear);
    it->gear->setChecked(open);
  }
}

QWidget* OverlayList::show_key(std::string_view key) {
  for (const Layer* l : ordered()) {
    if (key == l->show || key == l->order) {
      light(l->row);
      l->row->setFocus();
      return l->row;
    }
    for (SettingRow* row : l->rows) {
      if (row->spec().key != key) continue;
      open_options(l->id, true);
      row->flash();
      return row;
    }
  }
  return nullptr;
}

int OverlayList::drop_index(int y) const {
  const auto n = items_->count();
  for (int k = 0; k < n; ++k) {
    if (QWidget* w = items_->itemAt(k)->widget(); w != nullptr && y < w->geometry().center().y()) return k;
  }
  return static_cast<int>(n);
}

bool OverlayList::eventFilter(QObject* watched, QEvent* event) {
  auto* w = qobject_cast<QWidget*>(watched);
  // A row: Alt+Up and Alt+Down move it, Up and Down go to the next.
  if (w != nullptr && w->objectName() == QLatin1String("OverlayLayerRow") && event->type() == QEvent::KeyPress) {
    const auto* key = static_cast<QKeyEvent*>(event);
    const std::string id = w->parentWidget()->property("layer").toString().toStdString();
    const std::vector<std::string> now = order();
    const auto at = static_cast<int>(std::ranges::find(now, id) - now.begin());
    const bool up = key->key() == Qt::Key_Up, down = key->key() == Qt::Key_Down;
    if ((up || down) && key->modifiers() == Qt::AltModifier) {
      move_to(id, at + (up ? -1 : 1));
      return true;
    }
    if ((up || down) && key->modifiers() == Qt::NoModifier) {
      const int next = at + (up ? -1 : 1);
      if (next >= 0 && next < static_cast<int>(now.size())) {
        const auto it = std::ranges::find(layers_, now[static_cast<std::size_t>(next)], &Layer::id);
        it->row->setFocus();
      }
      return true;
    }
    return false;
  }
  // The grip: a drag.
  if (w != nullptr && w->objectName() == QLatin1String("OverlayGrip") && event->type() == QEvent::MouseButtonPress &&
      static_cast<QMouseEvent*>(event)->button() == Qt::LeftButton) {
    const QString id = w->property("layer").toString();
    auto* mime = new QMimeData;
    mime->setData(QString::fromLatin1(kLayerMime), id.toUtf8());
    auto* drag = new QDrag(w);
    drag->setMimeData(mime);
    drag->setPixmap(w->parentWidget()->grab());
    drag->exec(Qt::MoveAction);
    return true;
  }
  // The list: where a drag would put it, and the drop.
  if (watched == list_) {
    const auto ours = [this](const QDropEvent* e) {
      const auto* from = qobject_cast<const QWidget*>(e->source());
      return e->mimeData()->hasFormat(QString::fromLatin1(kLayerMime)) && from != nullptr && isAncestorOf(from);
    };
    switch (event->type()) {
      case QEvent::DragEnter:
      case QEvent::DragMove: {
        auto* e = static_cast<QDropEvent*>(event);
        if (!ours(e)) return false;
        e->acceptProposedAction();
        const int k = drop_index(e->position().toPoint().y());
        const int n = items_->count();
        const int y = k < n ? items_->itemAt(k)->widget()->geometry().top() : items_->itemAt(n - 1)->widget()->geometry().bottom();
        drop_line_->setGeometry(0, std::max(0, y - 1), list_->width(), 2);
        drop_line_->raise();
        drop_line_->show();
        return true;
      }
      case QEvent::DragLeave:
        drop_line_->hide();
        return true;
      case QEvent::Drop: {
        auto* e = static_cast<QDropEvent*>(event);
        drop_line_->hide();
        if (!ours(e)) return false;
        e->acceptProposedAction();
        const std::string id = QString::fromUtf8(e->mimeData()->data(QString::fromLatin1(kLayerMime))).toStdString();
        const std::vector<std::string> now = order();
        const auto from = static_cast<int>(std::ranges::find(now, id) - now.begin());
        int k = drop_index(e->position().toPoint().y());
        if (k > from) --k;
        // After the drag has let go of the grip it started from.
        QTimer::singleShot(0, this, [this, id, k] { move_to(id, k); });
        return true;
      }
      default:
        return false;
    }
  }
  return FamilyView::eventFilter(watched, event);
}

}  // namespace geryon::ui::settings_window
