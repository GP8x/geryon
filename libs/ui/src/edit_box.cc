#include "geryon/ui/edit_box.hh"

#include <QAbstractButton>
#include <QAbstractTextDocumentLayout>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QFocusEvent>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStyle>
#include <QTabBar>
#include <QTextBlock>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <tuple>

#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "key_hints.hh"

namespace geryon::ui {

namespace {

constexpr int kEdge = space(Space::XS);  // between the box and the view's edges
constexpr int kGap = 2;                  // between the box and the row it's about
constexpr int kTextHeight = 96;          // a field of several lines, to start with
constexpr int kTextMost = 320;           // and at the most, in a dialog

QColor token(std::string_view name, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w->palette().color(fallback);
}

void repolish(QWidget* w) {
  w->style()->unpolish(w);
  w->style()->polish(w);
}

/// The dot of what isn't saved, as on a tab.
class Dot final : public QWidget {
 public:
  explicit Dot(QWidget* parent) : QWidget(parent) { setFixedSize(space(Space::M), space(Space::M)); }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(token("ui.warning", this, QPalette::Highlight));
    p.drawEllipse(QRectF(rect()).center(), 3.5, 3.5);
  }
};

/// `words` with each %1, %2 … as `part` gives it.
QString filled(const QString& words, const std::function<QString(qsizetype)>& part, const std::function<QString(const QString&)>& rest) {
  QString out, plain;
  for (qsizetype i = 0; i < words.size(); ++i) {
    if (words[i] == QLatin1Char('%') && i + 1 < words.size() && words[i + 1].isDigit() && words[i + 1] != QLatin1Char('0')) {
      out += rest(plain) + part(words[++i].digitValue() - 1);
      plain.clear();
    } else {
      plain += words[i];
    }
  }
  return out + rest(plain);
}

}  // namespace

QString EditBox::Title::plain() const {
  return filled(words, [this](qsizetype i) { return code.value(i); }, [](const QString& text) { return text; });
}

EditBox::EditBox(QWidget* parent, const Title& title, const QString& act) : QFrame(parent), title_(title), act_words_(act) {
  setObjectName(QStringLiteral("EditBox"));
  setFrameShape(QFrame::NoFrame);
  setAccessibleName(title.plain());
  // A click on what can't take focus (a tab, a label) offers it to the parents in turn, which
  // would end at the view beneath and read as leaving the box. It stops here instead, and
  // goes to the field in use.
  setFocusPolicy(Qt::ClickFocus);
  auto* column = new QVBoxLayout(this);
  column->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
  column->setSpacing(space(Space::M));

  // The title, and a dot after it while the box waits.
  heading_ = new QWidget(this);
  auto* head = new QHBoxLayout(heading_);
  head->setContentsMargins(0, 0, 0, 0);
  head->setSpacing(space(Space::S));
  auto* words = new QLabel(heading_);
  words->setObjectName(QStringLiteral("EditBoxTitle"));
  words->setTextFormat(Qt::RichText);
  words->setWordWrap(true);
  words->setAccessibleName(title.plain());
  title_text_ = words;
  head->addWidget(words, 1);
  waiting_ = new Dot(heading_);
  waiting_->setObjectName(QStringLiteral("EditBoxWaiting"));
  waiting_->setToolTip(tr("Not applied yet"));
  waiting_->hide();
  head->addWidget(waiting_, 0, Qt::AlignVCenter);
  column->addWidget(heading_);
  set_width(width_);

  // The rows: a pixel grid of 4, with a row left empty between one field and the next.
  grid_ = new QGridLayout;
  grid_->setHorizontalSpacing(space(Space::M));
  grid_->setVerticalSpacing(space(Space::XS));
  grid_->setColumnStretch(1, 1);
  column->addLayout(grid_);

  // What's refused, moved under the field it's about; over the foot when it's about them all.
  error_ = new QWidget(this);
  auto* said = new QHBoxLayout(error_);
  said->setContentsMargins(0, 0, 0, 0);
  said->setSpacing(space(Space::XS));
  error_mark_ = new QLabel(error_);
  said->addWidget(error_mark_, 0, Qt::AlignTop);
  error_text_ = new QLabel(error_);
  error_text_->setObjectName(QStringLiteral("EditBoxError"));
  error_text_->setProperty("error", true);
  error_text_->setTextFormat(Qt::PlainText);
  error_text_->setWordWrap(true);
  error_text_->setMinimumWidth(1);  // a long word in it doesn't widen the box
  set_text_role(error_text_, TextRole::Small);
  said->addWidget(error_text_, 1);
  error_->hide();
  column->addWidget(error_);

  notice_ = new QLabel(tr("Finish or cancel this first"), this);
  notice_->setObjectName(QStringLiteral("EditBoxNotice"));
  notice_->setWordWrap(true);
  notice_->hide();
  column->addWidget(notice_);

  // The foot: the keys that do more on the left, Cancel and the act on the right.
  foot_ = new QWidget(this);
  foot_grid_ = new QGridLayout(foot_);
  foot_grid_->setContentsMargins(0, 0, 0, 0);
  foot_grid_->setHorizontalSpacing(space(Space::L));
  foot_grid_->setVerticalSpacing(space(Space::M));
  foot_grid_->setColumnStretch(0, 1);
  hint_ = new KeyHints(foot_);
  hint_->setObjectName(QStringLiteral("EditBoxHint"));
  buttons_ = new QWidget(foot_);
  auto* pair = new QHBoxLayout(buttons_);
  pair->setContentsMargins(0, 0, 0, 0);
  pair->setSpacing(space(Space::S));
  for (const auto& [text, name, primary] : {std::tuple{tr("Cancel"), "EditBoxCancel", false}, std::tuple{act, "EditBoxAct", true}}) {
    QPushButton* b = card_button(text, buttons_);
    b->setObjectName(QLatin1String(name));
    b->setFocusPolicy(Qt::NoFocus);  // the keys stay in the field
    if (primary) {
      b->setProperty("primary", true);
      set_enter_cap(b, true);
      act_ = b;
    } else {
      b->setToolTip(tr("Cancel (Esc)"));
    }
    connect(b, &QPushButton::clicked, this, [this, primary = primary] { primary ? accept() : cancel(); });
    pair->addWidget(b);
  }
  foot_grid_->addWidget(hint_, 0, 0, Qt::AlignLeft | Qt::AlignVCenter);
  foot_grid_->addWidget(buttons_, 0, 1, Qt::AlignRight | Qt::AlignVCenter);
  column->addWidget(foot_);
  update_hint();
  hide();
}

void EditBox::set_width(int width) {
  width_ = width;
  // A long name in the title is cut to leave room for the words around it.
  const QFont code = code_face(font());
  const QFontMetrics fm(code);
  bool cut = false;
  const auto part = [&](qsizetype i) {
    const QString whole = title_.code.value(i);
    const QString shown = fm.elidedText(whole, Qt::ElideMiddle, width_ * 2 / 3);
    cut = cut || shown != whole;
    return QStringLiteral("<span style=\"font-family:'%1'\">%2</span>").arg(code.families().value(0), shown.toHtmlEscaped());
  };
  title_text_->setText(filled(title_.words, part, [](const QString& text) { return text.toHtmlEscaped(); }));
  title_text_->setToolTip(cut ? title_.plain() : QString());
}

// --- Rows ---------------------------------------------------------------------------------------

void EditBox::add_row(QWidget* widget, const QString& label, bool takes_focus) {
  checks_ = nullptr;
  if (next_ > 0) grid_->setRowMinimumHeight(next_++, space(Space::XS));
  Row row;
  row.field = widget;
  row.across = label.isNull();
  if (row.across) {
    grid_->addWidget(widget, next_, 0, 1, 2);
  } else {
    if (!label.isEmpty()) {
      auto* name = new QLabel(label, this);
      name->setProperty("quiet", true);
      name->setBuddy(widget);
      grid_->addWidget(name, next_, 0, Qt::AlignVCenter);
    }
    grid_->addWidget(widget, next_, 1, qobject_cast<QAbstractButton*>(widget) != nullptr ? Qt::AlignLeft : Qt::Alignment());
  }
  row.below = ++next_;
  ++next_;
  rows_.push_back(row);
  if (!takes_focus) return;
  widget->installEventFilter(this);
  for (QWidget* w : widget->findChildren<QWidget*>()) {
    if (w->focusPolicy() != Qt::NoFocus) w->installEventFilter(this);
  }
  if (first_ == nullptr) first_ = widget;
}

QLineEdit* EditBox::add_field(const QString& label, const QString& text, bool code) {
  auto* field = new QLineEdit(text, this);
  if (code) field->setFont(code_face(font()));
  add_row(field, label.isEmpty() ? QString() : label, true);
  connect(field, &QLineEdit::textChanged, this, [this, field] { typed(field); });
  return field;
}

QLineEdit* EditBox::add_line(const QString& label, const QString& text) { return add_field(label, text, true); }

QLineEdit* EditBox::add_words(const QString& label, const QString& text) { return add_field(label, text, false); }

void EditBox::add_widget(QWidget* widget, const QString& label) {
  widget->setParent(this);
  QWidget* first = first_;
  add_row(widget, label, true);
  if (rows_.size() > 1 || widget->focusPolicy() == Qt::NoFocus) first_ = first;  // a field takes the keys first
  if (auto* combo = qobject_cast<QComboBox*>(widget)) connect(combo, &QComboBox::currentIndexChanged, this, [this, combo] { typed(combo); });
}

QCheckBox* EditBox::add_check(const QString& label, bool on) {
  auto* box = new QCheckBox(label, this);
  box->setChecked(on);
  box->installEventFilter(this);
  connect(box, &QCheckBox::toggled, this, [this, box] { typed(box); });
  if (checks_ == nullptr) {
    auto* held = new QWidget(this);
    auto* columns = new QGridLayout(held);
    columns->setContentsMargins(0, 0, 0, 0);
    columns->setHorizontalSpacing(space(Space::L));
    columns->setVerticalSpacing(space(Space::S));
    columns->setColumnStretch(check_columns_, 1);
    add_row(held, QStringLiteral(""), false);  // under the fields, not under their labels
    checks_ = held;
  }
  auto* columns = static_cast<QGridLayout*>(checks_->layout());
  const int n = columns->count();
  columns->addWidget(box, n / check_columns_, n % check_columns_);
  if (first_ == nullptr) first_ = box;
  return box;
}

QPlainTextEdit* EditBox::add_text(const QString& text) {
  text_ = new QPlainTextEdit(text, this);
  text_->setTabChangesFocus(true);
  text_->setFixedHeight(kTextHeight);
  if (width_ < kText) set_width(kText);
  add_row(text_, {}, true);
  connect(text_, &QPlainTextEdit::textChanged, this, [this] {
    typed(text_);
    const int before = text_->height();
    grow_text();
    if (text_->height() != before) fit();
  });
  update_hint();
  return text_;
}

QTabBar* EditBox::add_tabs(const std::vector<QString>& names) {
  auto* tabs = new QTabBar(this);
  tabs->setDrawBase(false);
  tabs->setExpanding(false);
  tabs->setFocusPolicy(Qt::NoFocus);
  for (const QString& name : names) tabs->addTab(name);
  add_row(tabs, {}, false);
  return tabs;
}

EditBox::Row* EditBox::row_of(const QWidget* field) {
  for (Row& row : rows_) {
    if (row.field == field || (row.field != nullptr && row.field->isAncestorOf(field))) return &row;
  }
  return nullptr;
}

void EditBox::set_note(const QWidget* field, const QString& note) {
  Row* row = row_of(field);
  if (row == nullptr) return;
  if (row->note == nullptr) {
    if (note.isEmpty()) return;
    row->note = new QLabel(this);
    row->note->setObjectName(QStringLiteral("EditBoxNote"));
    row->note->setProperty("quiet", true);
    row->note->setTextFormat(Qt::PlainText);
    row->note->setWordWrap(true);
    row->note->setMinimumWidth(1);
    set_text_role(row->note, TextRole::Small);
    grid_->addWidget(row->note, row->below, row->across ? 0 : 1, 1, row->across ? 2 : 1);
  }
  if (row->note->text() == note && row->note->isHidden() == note.isEmpty()) return;
  row->note->setText(note);
  row->note->setVisible(!note.isEmpty() && (error_->isHidden() || row_of(refused_) != row));
  fit();
}

// --- What's refused -----------------------------------------------------------------------------

void EditBox::refuse(const Refusal& refusal) {
  if (refusal.why.isEmpty()) return allow();
  QWidget* at = refusal.field;
  // A box with one field: that one.
  const auto typed_in = [](const Row& r) { return qobject_cast<QLineEdit*>(r.field) != nullptr || qobject_cast<QPlainTextEdit*>(r.field) != nullptr; };
  if (at == nullptr && std::ranges::count_if(rows_, typed_in) == 1) at = std::ranges::find_if(rows_, typed_in)->field;
  if (refused_ != at) {
    mark(refused_, false);
    if (Row* before = row_of(refused_); before != nullptr && before->note != nullptr) before->note->setVisible(!before->note->text().isEmpty());
  }
  refused_ = at;
  // Under the field, in place of its note.
  grid_->removeWidget(error_);
  auto* column = static_cast<QVBoxLayout*>(layout());
  column->removeWidget(error_);
  if (const Row* row = row_of(at)) {
    if (row->note != nullptr) row->note->hide();
    grid_->addWidget(error_, row->below, row->across ? 0 : 1, 1, row->across ? 2 : 1);
  } else {
    column->insertWidget(column->indexOf(notice_), error_);
  }
  set_label_icon(error_mark_, "triangle-alert", icon_px(IconSize::Chip), "ui.error");
  error_text_->setText(refusal.why);
  error_text_->setToolTip(refusal.details);
  error_->show();
  notice_->hide();
  mark(at, true);
  hold(true);
  fit();
}

void EditBox::allow() {
  if (error_->isHidden()) return;
  error_->hide();
  mark(refused_, false);
  if (Row* row = row_of(refused_); row != nullptr && row->note != nullptr) row->note->setVisible(!row->note->text().isEmpty());
  refused_ = nullptr;
  hold(false);
  fit();
}

void EditBox::mark(QWidget* field, bool refused) {
  if (field == nullptr || field->property("error").toBool() == refused) return;
  field->setProperty("error", refused);
  repolish(field);
}

void EditBox::hold(bool on) {
  act_->setEnabled(!on);
  if (dialog_ != nullptr && dialog_->accept_button() != nullptr) dialog_->accept_button()->setEnabled(!on);
}

void EditBox::typed(const QWidget* field) {
  if (!notice_->isHidden()) {
    notice_->hide();
    fit();
  }
  // Its own check says so once the typing rests.
  if (field == refused_ && std::ranges::any_of(checks_as_typed_, [&](const Check& c) { return c.field == field; })) return;
  allow();
}

void EditBox::check_as_typed(QLineEdit* field, std::function<Refusal(const QString& text)> check, int rest) {
  checks_as_typed_.push_back({field, std::move(check)});
  auto* timer = new QTimer(field);
  timer->setSingleShot(true);
  timer->setInterval(rest);
  connect(field, &QLineEdit::textChanged, timer, qOverload<>(&QTimer::start));
  connect(timer, &QTimer::timeout, this, [this, field] { check_now(field); });
}

void EditBox::check_now(QLineEdit* field) {
  const auto found = std::ranges::find(checks_as_typed_, field, &Check::field);
  if (finishing_ || found == checks_as_typed_.end()) return;
  Refusal refusal = found->check(field->text().trimmed());
  if (refusal.why.isEmpty()) {
    if (refused_ == field) allow();
    return;
  }
  if (refusal.field == nullptr) refusal.field = field;
  refuse(refusal);
}

// --- Its keys -----------------------------------------------------------------------------------

void EditBox::update_hint() {
  KeyHints::Hints keys;
  if (text_ != nullptr) keys.push_back({{tr("Shift"), tr("Enter")}, tr("new line")});
  if (apply_guess_ && text_ == nullptr) keys.push_back({{tr("Shift"), tr("Enter")}, tr("as a guess")});
  if (!more_words_.isEmpty()) keys.push_back({{tr("Ctrl"), tr("Enter")}, more_words_});
  hint_->setVisible(!keys.empty());
  hint_->set_hints(std::move(keys));
}

void EditBox::set_apply_guess(Apply apply) {
  apply_guess_ = std::move(apply);
  update_hint();
}

void EditBox::set_more(const QString& what, std::function<void()> more) {
  more_ = std::move(more);
  more_words_ = what;
  update_hint();
}

QStringList EditBox::held() const {
  QStringList out;
  for (const QWidget* w : findChildren<QWidget*>()) {
    if (const auto* line = qobject_cast<const QLineEdit*>(w)) out << line->text();
    if (const auto* text = qobject_cast<const QPlainTextEdit*>(w)) out << text->toPlainText();
    if (const auto* choice = qobject_cast<const QComboBox*>(w)) out << choice->currentText();
    if (const auto* button = qobject_cast<const QAbstractButton*>(w); button != nullptr && button->isCheckable()) out << (button->isChecked() ? QStringLiteral("on") : QStringLiteral("off"));
  }
  return out;
}

bool EditBox::changed() const { return changed_ ? changed_() : held() != opened_; }

// --- Where it is --------------------------------------------------------------------------------

void EditBox::open_at(QPoint at) {
  row_ = QRect(at.x(), at.y() - kGap, 1, 0);
  open();
}

void EditBox::open() {
  opened_ = held();
  if (window_ != nullptr) return open_window();
  if (parentWidget() == nullptr) return;
  parentWidget()->installEventFilter(this);  // as it scrolls, and as it's resized
  fit();
  show();
  raise();
  fit();  // what wraps and what grows is known once it's shown
  scroll_clear();
  take_focus();
}

void EditBox::open_window() {
  // Its rows in the frame every dialog has: the title in the head, the buttons in the foot.
  dialog_ = new FormDialog(window_, QStringLiteral("edit_box_%1").arg(width_), QSize(width_ + 2 * space(Space::XL), 0));
  dialog_->set_beside();
  dialog_->set_title(title_.plain());
  dialog_->set_icon("pencil");
  dialog_->set_accept(act_words_);
  dialog_->set_accept_check([this] {
    accept();
    return false;  // it closes the dialog itself, once it's done
  });
  setProperty("bare", true);
  layout()->setContentsMargins(0, 0, 0, 0);
  heading_->hide();
  buttons_->hide();
  foot_->setVisible(!hint_->isHidden());
  for (QPushButton* button : findChildren<QPushButton*>()) button->setAutoDefault(false);
  dialog_->body()->addWidget(this);
  grow_text();
  show();
  dialog_->show();
  take_focus();
}

void EditBox::take_focus() {
  if (first_ == nullptr) return;
  first_->setFocus();
  if (auto* line = qobject_cast<QLineEdit*>(first_)) line->selectAll();
}

QRect EditBox::room() const { return parentWidget()->rect().adjusted(kEdge, kEdge, -kEdge, -kEdge); }

void EditBox::fit() {
  if (parentWidget() == nullptr || finishing_ || dialog_ != nullptr || window_ != nullptr) return;
  const QRect area = room();
  const QMargins in = layout()->contentsMargins();
  // The keys on a line of their own where they and the buttons don't fit on one.
  const auto lay_foot = [&](int wide) {
    const int both = hint_->sizeHint().width() + foot_grid_->horizontalSpacing() + buttons_->sizeHint().width();
    const bool apart = !hint_->isHidden() && both > wide - in.left() - in.right();
    foot_grid_->removeWidget(hint_);
    foot_grid_->removeWidget(buttons_);
    foot_grid_->addWidget(hint_, 0, 0, 1, apart ? 2 : 1, Qt::AlignLeft | Qt::AlignVCenter);
    foot_grid_->addWidget(buttons_, apart ? 1 : 0, 1, Qt::AlignRight | Qt::AlignVCenter);
  };
  int wide = std::min(width_, area.width());
  lay_foot(wide);
  layout()->activate();
  wide = std::clamp(layout()->totalMinimumSize().width(), wide, std::max(wide, area.width()));
  const auto tall = [&] { return layout()->hasHeightForWidth() ? layout()->totalHeightForWidth(wide) : layout()->totalSizeHint().height(); };
  resize(wide, std::min(tall(), std::max(1, area.height())));
  if (text_ != nullptr) {
    layout()->activate();
    grow_text();
    resize(wide, std::min(tall(), std::max(1, area.height())));
  }
  follow();
}

void EditBox::grow_text() {
  if (text_ == nullptr) return;
  // At most what the rest of the box leaves on its side of the row.
  int most = kTextMost;
  if (dialog_ == nullptr && window_ == nullptr && parentWidget() != nullptr) {
    const QRect area = room();
    const int side = under_ ? area.bottom() - row_.bottom() - kGap : row_.top() - kGap - area.top();
    most = std::clamp(side - (height() - text_->height()), kTextHeight, std::max(kTextHeight, area.height() / 2));
  }
  const QAbstractTextDocumentLayout* lines = text_->document()->documentLayout();
  double tall = 0;  // in lines, as they wrap
  const int line = text_->fontMetrics().lineSpacing();
  for (QTextBlock b = text_->document()->begin(); b.isValid() && tall * line < most; b = b.next()) tall += std::max(1.0, lines->blockBoundingRect(b).height() / line);
  const int frame = std::clamp(text_->height() - text_->viewport()->height(), 0, space(Space::XL));
  const int wanted = static_cast<int>(std::ceil(tall * line + 2 * text_->document()->documentMargin())) + frame;
  text_->setFixedHeight(std::clamp(wanted, kTextHeight, most));
}

QPoint EditBox::beside(const QRect& row) {
  const QRect area = room();
  const int below = row.bottom() + 1 + kGap;
  const int over = row.top() - kGap - height();
  const bool fits_below = below + height() <= area.bottom() + 1;
  const bool fits_over = over >= area.top();
  // On the side it's on while there's room, so that it stays put as it's typed in.
  if (under_ ? !fits_below && fits_over : !fits_over && fits_below) under_ = !under_;
  if (!fits_below && !fits_over) under_ = true;
  const auto within = [](int at, int size, int from, int to) { return std::clamp(at, from, std::max(from, to + 1 - size)); };
  return {within(row.left(), width(), area.left(), area.right()), within(under_ ? below : over, height(), area.top(), area.bottom())};
}

void EditBox::follow() {
  following_ = false;
  if (finishing_ || parentWidget() == nullptr || dialog_ != nullptr || window_ != nullptr) return;
  if (anchor_) {
    if (const std::optional<QRect> now = anchor_()) row_ = *now;  // else it can't be said where it is: here will do
  }
  if (const QPoint to = beside(row_); to != pos()) move(to);
}

void EditBox::scroll_clear() {
  if (!scroll_ || !anchor_ || row_.height() <= 0 || !geometry().intersects(row_.adjusted(0, 0, width(), 0))) return;
  // Up by as much as the box needs under the row, which stays in view.
  const QRect area = room();
  const int up = std::min(row_.bottom() + 1 + kGap + height() - (area.bottom() + 1), row_.top() - area.top());
  if (up <= 0) return;
  scroll_((up + row_.height() - 1) / row_.height());
  follow();
}

// --- What it does -------------------------------------------------------------------------------

void EditBox::accept() { run(apply_); }

void EditBox::accept_guess() { run(apply_guess_); }

void EditBox::run(const Apply& apply) {
  if (finishing_) return;
  const QPointer<EditBox> self(this);
  const Refusal refusal = apply ? apply() : Refusal();
  if (self == nullptr || finishing_) return;
  if (refusal.why.isEmpty()) return finish();
  refuse(refusal);
  if (refused_ != nullptr && !refused_->hasFocus()) refused_->setFocus();
}

void EditBox::cancel() { finish(); }

void EditBox::finish() {
  if (finishing_) return;
  finishing_ = true;
  if (dialog_ != nullptr) {
    dialog_->close();
    return;
  }
  // The keys back to the view, unless they've gone elsewhere already.
  const QWidget* focus = window()->focusWidget();
  const bool here = focus == nullptr || focus == this || isAncestorOf(focus);
  hide();
  if (here && parentWidget() != nullptr) parentWidget()->setFocus();
  deleteLater();
}

EditBox* EditBox::over(const QWidget* host) {
  if (host == nullptr) return nullptr;
  for (EditBox* box : host->findChildren<EditBox*>(Qt::FindDirectChildrenOnly)) {
    if (!box->finishing_ && !box->isHidden()) return box;
  }
  return nullptr;
}

bool EditBox::bring_back(QWidget* window) {
  if (window == nullptr) return false;
  EditBox* kept = nullptr;
  for (EditBox* box : window->findChildren<EditBox*>()) {
    if (box->finishing_ || box->isHidden() || !box->isVisibleTo(box->window())) continue;  // in a tab at the back
    if (!box->changed()) box->finish();
    else if (kept == nullptr) kept = box;
  }
  if (kept == nullptr) return false;
  kept->come_back();
  kept->notice_->setVisible(kept->error_->isHidden());
  kept->fit();
  return true;
}

void EditBox::come_back() {
  if (dialog_ != nullptr) {
    dialog_->raise();
    dialog_->activateWindow();
  }
  raise();
  follow();
  QWidget* field = focusProxy() != nullptr ? focusProxy() : first_;
  if (field == nullptr) return;
  field->setFocus();
  if (auto* line = qobject_cast<QLineEdit*>(field)) line->selectAll();
  if (auto* text = qobject_cast<QPlainTextEdit*>(field)) text->selectAll();
}

void EditBox::show_waiting(bool on) {
  if (waiting_->isHidden() != on) return;
  waiting_->setVisible(on);
  // Esc in the view goes back to it.
  if (on && parentWidget() != nullptr) keys_ = parentWidget()->focusProxy() != nullptr ? parentWidget()->focusProxy() : parentWidget();
  if (keys_ == nullptr || keys_ == parentWidget()) return;
  if (on) keys_->installEventFilter(this);
  else keys_->removeEventFilter(this);
}

bool EditBox::event(QEvent* event) {
  // What lands on the box stops here, rather than going on to the view beneath.
  switch (event->type()) {
    case QEvent::MouseButtonPress:
    case QEvent::MouseButtonRelease:
    case QEvent::MouseButtonDblClick:
    case QEvent::Wheel:
    case QEvent::ContextMenu:
      event->accept();
      return true;
    default:
      return QFrame::event(event);
  }
}

bool EditBox::eventFilter(QObject* watched, QEvent* event) {
  if (watched == parentWidget() || watched == keys_) {
    // The view drawn again (it scrolled) or resized: beside what it's about, once that's done.
    if (event->type() == QEvent::Paint && !std::exchange(following_, true)) QMetaObject::invokeMethod(this, &EditBox::follow, Qt::QueuedConnection);
    if (event->type() == QEvent::Resize) QMetaObject::invokeMethod(this, &EditBox::fit, Qt::QueuedConnection);
    const bool key = event->type() == QEvent::KeyPress || event->type() == QEvent::ShortcutOverride;
    if (key && !waiting_->isHidden() && !finishing_ && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape) {
      event->accept();
      if (event->type() == QEvent::KeyPress) come_back();
      return true;
    }
    return QFrame::eventFilter(watched, event);
  }
  if (event->type() == QEvent::FocusIn) {
    setFocusProxy(static_cast<QWidget*>(watched));
    show_waiting(false);
  }
  if (event->type() == QEvent::KeyPress) {
    auto* key = static_cast<QKeyEvent*>(event);
    if (key->key() == Qt::Key_Escape) {
      cancel();
      return true;
    }
    const bool enter = key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter;
    const bool shift = key->modifiers().testFlag(Qt::ShiftModifier);
    if (enter && more_ && key->modifiers().testFlag(Qt::ControlModifier)) {
      const auto more = more_;
      finish();
      more();
      return true;
    }
    // In a text box Shift+Enter makes a new line.
    if (enter && !(qobject_cast<QPlainTextEdit*>(watched) != nullptr && shift)) {
      if (shift && apply_guess_) {
        accept_guess();
      } else {
        accept();
      }
      return true;
    }
  }
  if (event->type() == QEvent::FocusOut && !finishing_ && dialog_ == nullptr) {
    // Going to another field of the box isn't leaving it.
    // Nor is the window going to the back, a menu, or a question this box asked; and what was
    // typed isn't dropped by a look elsewhere: the box waits, and a click in it goes on.
    const Qt::FocusReason why = static_cast<QFocusEvent*>(event)->reason();
    const QWidget* now = QApplication::focusWidget();
    const bool away = why != Qt::ActiveWindowFocusReason && why != Qt::PopupFocusReason && QApplication::activeModalWidget() == nullptr;
    if (away && now != nullptr && now != this && !isAncestorOf(now)) {
      if (!changed()) {
        cancel();
      } else {
        notice_->hide();
        show_waiting(true);
        fit();
      }
    }
  }
  return QFrame::eventFilter(watched, event);
}

}  // namespace geryon::ui
