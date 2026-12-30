#include "context_chips.hh"

#include <QButtonGroup>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/finder_rows.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"

namespace geryon::ui {

namespace {
constexpr int kMostShown = 200;  ///< rows made for a filter: more than anyone reads
constexpr int kPickerWidth = 420;
constexpr int kPickerRows = 9;
}  // namespace

QString form_word(ai::FunctionForm form) {
  switch (form) {
    case ai::FunctionForm::Both: return QObject::tr("Listing + C");
    case ai::FunctionForm::Listing: return QObject::tr("Listing");
    case ai::FunctionForm::Decompilation: return QObject::tr("C");
  }
  return {};
}

QString form_words(ai::FunctionForm form) {
  switch (form) {
    case ai::FunctionForm::Both: return QObject::tr("Listing + decompilation");
    case ai::FunctionForm::Listing: return QObject::tr("Listing only");
    case ai::FunctionForm::Decompilation: return QObject::tr("Decompilation only");
  }
  return {};
}

ContextChip::ContextChip(const char* glyph, const QString& removes, QWidget* parent) : QFrame(parent) {
  setProperty("chip", QStringLiteral("ai"));
  row_ = new QHBoxLayout(this);
  row_->setContentsMargins(space(Space::XS), 0, 0, 0);
  row_->setSpacing(metrics::tight);
  const int px = icon_px(IconSize::Chip);
  auto* mark = new QLabel(this);
  set_label_icon(mark, glyph, px, "ui.ai");
  row_->addWidget(mark);
  words_ = new QLabel(this);
  words_->setObjectName(QStringLiteral("AiChatChipText"));
  words_->setFont(chip_font(font()));
  row_->addWidget(words_);
  rule_ = new QFrame(this);
  rule_->setObjectName(QStringLiteral("AiChatChipRule"));
  rule_->setFrameShape(QFrame::VLine);
  rule_->hide();
  row_->addWidget(rule_);
  form_ = new QToolButton(this);
  form_->setObjectName(QStringLiteral("AiChatChipForm"));
  form_->setFont(chip_font(font()));
  form_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  form_->setLayoutDirection(Qt::RightToLeft);  // the arrow after the words
  form_->setIcon(icon("chevron-down", "ui.ai"));
  form_->setIconSize(QSize(px, px));
  form_->setAutoRaise(true);
  form_->setCursor(Qt::PointingHandCursor);
  form_->setToolTip(tr("How the function is sent, and whether it follows the cursor"));
  form_->hide();
  connect(form_, &QToolButton::clicked, this, [this] { Q_EMIT menu_wanted(mapToGlobal(QPoint(0, height()))); });
  row_->addWidget(form_);
  target_ = new QLabel(this);
  target_->setObjectName(QStringLiteral("AiChatChipFollows"));
  set_label_icon(target_, "crosshair", px, "ui.ai");
  target_->setToolTip(tr("It follows the cursor: the function you're in goes with the message"));
  target_->hide();
  row_->addWidget(target_);
  auto* x = new QToolButton(this);
  x->setObjectName(QStringLiteral("AiChatChipRemove"));
  x->setIcon(icon("x", "ui.ai"));
  x->setIconSize(QSize(px, px));
  x->setAutoRaise(true);
  x->setToolTip(removes);
  row_->addWidget(x);
  connect(x, &QToolButton::clicked, this, &ContextChip::removed);
}

void ContextChip::set_text(const QString& text) {
  // Cut in its middle: two names of one namespace differ at the end.
  constexpr qsizetype kMost = 40;
  words_->setText(text.size() > kMost ? text.left(kMost / 2) + QChar(0x2026) + text.right(kMost / 2 - 1) : text);
}

QString ContextChip::text() const { return words_->text(); }

void ContextChip::set_form(ai::FunctionForm form) {
  form_->setText(form_word(form));
  form_->show();
  rule_->show();
}

QString ContextChip::form() const { return form_->text(); }

void ContextChip::set_following(bool on) { target_->setVisible(on); }

ContextPicker::ContextPicker(const QString& filter, std::vector<ContextRow> rows, std::optional<ai::FunctionForm> form, QWidget* anchor) : Popover(anchor), rows_(std::move(rows)), form_(form) {
  setObjectName(QStringLiteral("AiContextPicker"));
  QVBoxLayout* column = padded();
  spaces_ = std::ranges::any_of(rows_, [](const ContextRow& r) { return r.kind == Kind::String; });
  filter_ = form_filter(this, filter);
  filter_->setObjectName(QStringLiteral("AiContextPickerFilter"));
  filter_->installEventFilter(this);
  filter_->setMinimumWidth(kPickerWidth);
  filter_->setClearButtonEnabled(false);  // how many are picked goes there
  count_ = field_suffix(filter_, {}, true);
  column->addWidget(filter_);
  list_ = finder_list(this);
  list_->setObjectName(QStringLiteral("AiContextPickerList"));
  connect(list_, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) { toggle(list_->row(item)); });
  column->addWidget(list_);
  auto* foot = new QHBoxLayout;
  foot->setSpacing(space(Space::S));
  if (form_) {
    foot->addWidget(new QLabel(tr("Send as"), this));
    QButtonGroup* group = nullptr;
    QWidget* forms = segmented_switch({form_word(ai::FunctionForm::Both), form_word(ai::FunctionForm::Listing), form_word(ai::FunctionForm::Decompilation)}, this, group);
    if (QAbstractButton* b = group->button(static_cast<int>(*form_))) b->setChecked(true);
    connect(group, &QButtonGroup::idClicked, this, [this](int id) {
      form_ = static_cast<ai::FunctionForm>(id);
      filter_->setFocus();
    });
    foot->addWidget(forms);
  }
  foot->addStretch(1);
  add_ = new QPushButton(this);
  add_->setObjectName(QStringLiteral("AiContextPickerAdd"));
  set_kind(add_, ButtonKind::Ai);
  connect(add_, &QPushButton::clicked, this, &ContextPicker::add);
  foot->addWidget(add_);
  column->addLayout(foot);
  connect(filter_, &QLineEdit::textChanged, this, &ContextPicker::refill);
  refill();
  list_->setFixedHeight(std::min(kPickerRows, std::max(1, list_->count())) * std::max(1, list_->sizeHintForRow(0)) + 2 * list_->frameWidth());
  setFocusProxy(filter_);
}

void ContextPicker::refill() {
  const QString typed = filter_->text().trimmed();
  std::vector<std::pair<RowFit, int>> found;
  for (int k = 0; k < static_cast<int>(rows_.size()); ++k) {
    if (typed.isEmpty()) found.emplace_back(RowFit{}, k);
    else if (auto fit = fit_row(typed, rows_[static_cast<std::size_t>(k)].item.name)) found.emplace_back(*std::move(fit), k);
  }
  // Strewn letters only where nothing fits better.
  if (std::ranges::any_of(found, [](const auto& f) { return !f.first.loose; })) std::erase_if(found, [](const auto& f) { return f.first.loose; });
  std::ranges::stable_sort(found, std::greater<>{}, [](const auto& f) { return f.first.score; });
  if (found.size() > static_cast<std::size_t>(kMostShown)) found.resize(kMostShown);
  list_->clear();
  for (const auto& [fit, k] : found) {
    const ContextRow& r = rows_[static_cast<std::size_t>(k)];
    FinderRow row;
    row.title = r.item.name;
    row.text = r.kind == Kind::String;
    row.tail = row.text ? -1 : name_tail(row.title);
    row.trail = r.trail;
    row.kind = r.kind;
    row.code = !row.text;
    row.code_trail = r.item.type == 0;  // an address
    row.matched = fit.matched;
    QListWidgetItem* item = add_finder_row(*list_, row);
    item->setData(Qt::UserRole, k);
    item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
    item->setCheckState(std::ranges::find(ticked_, k) != ticked_.end() ? Qt::Checked : Qt::Unchecked);
    item->setToolTip(r.tip);
  }
  if (list_->count() > 0) list_->setCurrentRow(0);
  update_words();
}

void ContextPicker::update_words() {
  count_->setText(ticked_.empty() ? QString() : tr("%1 picked").arg(ticked_.size()));
  add_->setText(ticked_.size() > 1 ? tr("Add %1").arg(ticked_.size()) : tr("Add"));
  add_->setEnabled(!ticked_.empty() || list_->count() > 0);
}

void ContextPicker::toggle(int row) {
  QListWidgetItem* item = list_->item(row);
  if (item == nullptr) return;
  const int k = item->data(Qt::UserRole).toInt();
  const bool on = std::erase(ticked_, k) == 0;
  if (on) ticked_.push_back(k);
  item->setCheckState(on ? Qt::Checked : Qt::Unchecked);
  list_->setCurrentRow(row);
  update_words();
}

void ContextPicker::add() {
  if (ticked_.empty() && list_->currentItem() != nullptr) ticked_.push_back(list_->currentItem()->data(Qt::UserRole).toInt());
  std::vector<ContextItem> chosen;
  for (const int k : ticked_) {
    chosen.push_back(rows_[static_cast<std::size_t>(k)].item);
    if (form_) chosen.back().form = *form_;
  }
  if (!chosen.empty()) Q_EMIT picked(chosen);
  close();
}

bool ContextPicker::eventFilter(QObject* watched, QEvent* event) {
  if (watched != filter_ || event->type() != QEvent::KeyPress) return Popover::eventFilter(watched, event);
  const auto* key = static_cast<QKeyEvent*>(event);
  if (move_in_finder_list(*list_, key->key())) return true;
  switch (key->key()) {
    case Qt::Key_Space:
      if (spaces_ && !(key->modifiers() & Qt::ControlModifier)) return false;
      toggle(list_->currentRow());
      return true;
    case Qt::Key_Return:
    case Qt::Key_Enter: add(); return true;
    default: return false;
  }
}

}  // namespace geryon::ui
