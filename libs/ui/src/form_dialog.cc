#include "geryon/ui/form_dialog.hh"

#include <QAbstractButton>
#include <QAbstractSpinBox>
#include <QAction>
#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSaveFile>
#include <QScopedValueRollback>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QSpinBox>
#include <QStyle>
#include <QStyleOptionFrame>
#include <QTextLayout>
#include <QToolButton>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QVBoxLayout>

#include <algorithm>
#include <filesystem>
#include <system_error>
#include <utility>
#include <vector>

#include "geryon/base/paths.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/window_chrome.hh"
#include "geryon/ui_core/design.hh"
#include "card_frame.hh"
#include "form_split.hh"

#include "flow_layout.hh"
#include "icon_label.hh"

namespace geryon::ui {

namespace {

/// Room round the card for its shadow.
constexpr QMargins kRoom = kCardShadowRoom;
/// Two to five choices this short in all are a segmented choice; longer ones a combo box.
constexpr int kSegmentedChars = 32;
/// The width of an option's field, list or number, in average characters.
constexpr int kOptionFieldChars = 24;

QColor token(std::string_view name, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w->palette().color(fallback);
}

void repolish(QWidget* w) {
  w->style()->unpolish(w);
  w->style()->polish(w);
  w->update();
}

/// Where each dialog's size is kept: the user's, across projects.
std::filesystem::path sizes_file() { return paths::user_state_dir() / "dialog_sizes.json"; }

QJsonObject read_sizes() {
  QFile f(QString::fromStdString(sizes_file().string()));
  if (!f.open(QIODevice::ReadOnly)) return {};
  return QJsonDocument::fromJson(f.readAll()).object();
}

/// A line of text that is never more than one: cut short with an ellipsis to the room it's
/// given, whole in its tooltip when cut.
class OneLine final : public QLabel {
 public:
  OneLine(const QString& text, QWidget* parent) : QLabel(parent) {
    setTextFormat(Qt::PlainText);
    setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    set_full(text);
  }

  void set_full(const QString& text) {
    full_ = text.simplified();
    updateGeometry();
    fit();
  }
  [[nodiscard]] const QString& full() const { return full_; }

  [[nodiscard]] QSize sizeHint() const override { return {fontMetrics().horizontalAdvance(full_) + 1, QLabel::sizeHint().height()}; }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, QLabel::minimumSizeHint().height()}; }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QLabel::resizeEvent(event);
    fit();
  }
  void changeEvent(QEvent* event) override {
    QLabel::changeEvent(event);
    if (event->type() == QEvent::FontChange) fit();
  }

 private:
  void fit() {
    const QString shown = fontMetrics().elidedText(full_, Qt::ElideRight, std::max(0, width()));
    if (shown != text()) setText(shown);
    setToolTip(shown != full_ ? full_ : QString());
  }

  QString full_;
};

/// Text that wraps to `lines` lines at most, the last cut short with an ellipsis when there's more:
/// it's whole in the tooltip then.
class FewLines final : public QLabel {
 public:
  FewLines(const QString& text, int lines, QWidget* parent) : QLabel(parent), full_(text.simplified()), lines_(lines) {
    setTextFormat(Qt::PlainText);
    setAlignment(Qt::AlignLeft | Qt::AlignTop);
    // Without it QLabel forgets, at every text, that its height goes by its width.
    setWordWrap(true);
    setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    setText(full_);
  }

  [[nodiscard]] int heightForWidth(int width) const override { return fontMetrics().size(0, broken(width).join(QLatin1Char('\n'))).height(); }
  [[nodiscard]] QSize sizeHint() const override { return fontMetrics().size(Qt::TextSingleLine, full_); }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, fontMetrics().height()}; }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QLabel::resizeEvent(event);
    fit();
  }
  void changeEvent(QEvent* event) override {
    QLabel::changeEvent(event);
    if (event->type() == QEvent::FontChange) fit();
  }

 private:
  void fit() {
    const QStringList lines = broken(width());
    if (const QString shown = lines.join(QLatin1Char('\n')); shown != text()) setText(shown);
    setToolTip(lines.join(QLatin1Char(' ')) != full_ ? full_ : QString());
  }

  /// The text as it's broken over the lines of this width.
  [[nodiscard]] QStringList broken(int width) const {
    QTextLayout layout(full_, font());
    QStringList out;
    layout.beginLayout();
    while (out.size() < lines_) {
      QTextLine line = layout.createLine();
      if (!line.isValid()) break;
      line.setLineWidth(std::max(1, width));
      const bool last = out.size() + 1 == lines_;
      out << (last ? fontMetrics().elidedText(full_.mid(line.textStart()), Qt::ElideRight, width) : full_.mid(line.textStart(), line.textLength()).trimmed());
    }
    layout.endLayout();
    return out;
  }

  QString full_;
  int lines_;
};

}  // namespace

// --- The header: dragging it moves the window ----------------------------------------------

class FormDialog::Header final : public CardHeader {
 public:
  explicit Header(QWidget* parent) : CardHeader(parent) { setObjectName(QStringLiteral("FormHeader")); }
};

// --- The edge: a ring astride the card's border that resizes the window --------------------

class FormDialog::Edge final : public CardEdge {
 public:
  using CardEdge::CardEdge;
};

// --- The grip in the card's bottom right corner ---------------------------------------------

class FormDialog::Grip final : public QWidget {
 public:
  explicit Grip(QWidget* parent) : QWidget(parent) {
    setObjectName(QStringLiteral("FormGrip"));
    setCursor(Qt::SizeFDiagCursor);
    setFixedSize(space(Space::M), space(Space::M));
    setToolTip(tr("Drag to resize"));
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    // Six dots in a triangle along the corner.
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(token("ui.placeholder_text", this, QPalette::Mid));
    const double step = width() / 3.0;
    const double r = std::max(1.0, step / 4);
    for (int row = 0; row < 3; ++row) {
      for (int col = 2 - row; col < 3; ++col) p.drawEllipse(QPointF((col + 0.5) * step, (row + 0.5) * step), r, r);
    }
  }
  void mousePressEvent(QMouseEvent* event) override {
    if (event->button() != Qt::LeftButton) return QWidget::mousePressEvent(event);
    start_window_resize(this, drag_, event->globalPosition().toPoint(), Qt::RightEdge | Qt::BottomEdge);
  }
  void mouseMoveEvent(QMouseEvent* event) override { drag_.move(event->globalPosition().toPoint()); }
  void mouseReleaseEvent(QMouseEvent* event) override {
    drag_.release();
    QWidget::mouseReleaseEvent(event);
  }

 private:
  WindowDrag drag_;
};

// --- FormDialog -----------------------------------------------------------------------------

FormDialog::FormDialog(QWidget* parent, QString name, QSize size)
    : QDialog(parent != nullptr ? seen_from(parent)->window() : nullptr, Qt::Dialog | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint),
      name_(std::move(name)),
      first_size_(size) {
  setObjectName(QStringLiteral("FormDialog"));
  setProperty("form", name_);  // which form it is, whatever it's called after
  setAttribute(Qt::WA_TranslucentBackground);
  setModal(true);
  set_card_room(this, kRoom);
  auto* outer = new QVBoxLayout(this);
  outer->setContentsMargins(kRoom);
  outer->setSpacing(0);
  card_ = new QWidget(this);
  card_->setObjectName(QStringLiteral("FormCard"));
  outer->addWidget(card_);
  auto* stack = new QVBoxLayout(card_);
  stack->setContentsMargins(0, 0, 0, 0);
  stack->setSpacing(0);

  // The header: the tile, the title and its state under it, Close.
  header_ = new Header(card_);
  head_row_ = new QHBoxLayout(header_);
  head_row_->setContentsMargins(space(Space::XL), space(Space::L), space(Space::XL), space(Space::L));
  head_row_->setSpacing(space(Space::M));
  tile_ = card_tile(AskKind::Question, nullptr, header_);
  head_row_->addWidget(tile_, 0, Qt::AlignVCenter);
  auto* text = new QVBoxLayout;
  text->setSpacing(metrics::tight);
  auto* title = new OneLine(QString(), header_);
  title->setObjectName(QStringLiteral("CardTitle"));
  set_text_role(title, TextRole::Heading);
  title_ = title;
  text->addWidget(title_);
  auto* state = new OneLine(QString(), header_);
  state->setObjectName(QStringLiteral("FormState"));
  state->setProperty("quiet", true);
  set_text_role(state, TextRole::Small);
  state->hide();
  state_ = state;
  text->addWidget(state_);
  head_row_->addLayout(text, 1);
  head_row_->setAlignment(text, Qt::AlignVCenter);
  QToolButton* close = card_close(header_, tr("Close"));
  connect(close, &QToolButton::clicked, this, &QDialog::reject);
  head_row_->addWidget(close, 0, Qt::AlignVCenter);
  stack->addWidget(header_);

  // The body.
  auto* body = new QWidget(card_);
  body->setObjectName(QStringLiteral("FormBody"));
  body_ = new QVBoxLayout(body);
  body_->setContentsMargins(body_margins());
  body_->setSpacing(space(Space::M));
  stack->addWidget(body, 1);

  // The footer: the secondary acts and the note on the left; Cancel, more and the accent right.
  footer_ = new QWidget(card_);
  footer_->setObjectName(QStringLiteral("FormFooter"));
  foot_rows_ = new QVBoxLayout(footer_);
  foot_rows_->setContentsMargins(0, 0, 0, 0);
  foot_rows_->setSpacing(0);
  foot_ = new QHBoxLayout;
  foot_rows_->addLayout(foot_);
  foot_->setSpacing(space(Space::S));
  line_up_footer(foot_, nullptr);
  left_ = new QHBoxLayout;
  left_->setSpacing(space(Space::S));
  foot_->addLayout(left_);
  note_ = new QLabel(footer_);
  note_->setObjectName(QStringLiteral("FormNote"));
  note_->setProperty("quiet", true);
  note_->setWordWrap(true);
  note_->hide();
  foot_->addWidget(note_, 1);
  foot_->addStretch();
  right_ = new QHBoxLayout;
  right_->setSpacing(space(Space::S));
  foot_->addLayout(right_);
  cancel_ = card_button(tr("Close"), footer_);
  right_->addWidget(cancel_);
  connect(cancel_, &QPushButton::clicked, this, &QDialog::reject);
  stack->addWidget(footer_);

  edge_ = new Edge(this);
  grip_ = new Grip(this);
  resize(first_size_.grownBy(kRoom));
  mark_enter();
}

FormDialog::~FormDialog() = default;

void FormDialog::set_beside() {
  setModal(false);
  setAttribute(Qt::WA_DeleteOnClose);
}

void FormDialog::grow_to(QSize card) {
  first_size_ = QSize(std::max(first_size_.width(), card.width()), first_size_.height() > 0 ? std::max(first_size_.height(), card.height()) : 0);
  if (!placed_) return;
  const bool as_opened = card_rect().size() - QSize(0, grown_) == shown_size_;
  QSize want = card_rect().size().expandedTo(card).grownBy(kRoom);
  if (const QScreen* on = screen()) want = want.boundedTo(on->availableGeometry().size());
  if (want == size()) return;
  resize(want);
  text_height_ = text_height();
  if (as_opened) {
    shown_size_ = card_rect().size();
    grown_ = 0;
  }
  place();
}

void FormDialog::set_title(const QString& title) {
  setWindowTitle(title);
  static_cast<OneLine*>(title_)->set_full(title);
}

void FormDialog::set_state(const QString& state) {
  static_cast<OneLine*>(state_)->set_full(state);
  state_->setVisible(!state.isEmpty());
}

QString FormDialog::state() const { return static_cast<const OneLine*>(state_)->full(); }

void FormDialog::set_icon(const char* glyph, AskKind kind) {
  QWidget* tile = card_tile(kind, glyph, header_);
  delete head_row_->replaceWidget(tile_, tile);
  delete tile_;
  tile_ = tile;
}

QMargins FormDialog::body_margins() { return {space(Space::XL), space(Space::L), space(Space::XL), space(Space::L)}; }

void FormDialog::set_body_flush(bool flush) {
  body_->setContentsMargins(flush ? QMargins() : body_margins());
  body_->setSpacing(flush ? 0 : space(Space::M));
}

QPushButton* FormDialog::set_accept(const QString& text, bool red) {
  if (accept_ == nullptr) {
    accept_ = card_button(text, footer_);
    accept_->setObjectName(QStringLiteral("FormAccept"));
    right_->addWidget(accept_);
    connect(accept_, &QPushButton::clicked, this, &FormDialog::take_accept);
  }
  accept_->setText(text);
  red_ = red;
  accept_->setProperty("tone", red ? QVariant(QStringLiteral("danger")) : QVariant());
  accept_->setProperty("primary", !red);
  repolish(accept_);
  cancel_->setText(tr("Cancel"));
  mark_enter();
  return accept_;
}

QPushButton* FormDialog::add_button(const QString& text) {
  QPushButton* button = card_button(text, footer_);
  if (accept_ != nullptr) {
    right_->insertWidget(right_->indexOf(accept_), button);
  } else {
    right_->addWidget(button);
  }
  return button;
}

QPushButton* FormDialog::add_secondary(const QString& text, bool lose, const char* glyph) {
  QPushButton* button = card_button(text, footer_);
  if (lose) {
    button->setProperty("tone", QStringLiteral("lose"));
  } else {
    button->setProperty("quiet", true);
  }
  if (glyph != nullptr) button->setIcon(icon(glyph, lose ? "ui.error" : "ui.status_text"));
  left_->addWidget(button);
  return button;
}

void FormDialog::set_note(const QString& note) {
  note_->setText(note);
  note_->setVisible(!note.isEmpty());
}

void FormDialog::set_check(const QString& text, bool hold) { show_check(text, hold, hold); }

void FormDialog::set_waiting(const QString& text) { show_check(text, false, true); }

void FormDialog::set_problem(const QString& text) { show_check(text, true, false); }

void FormDialog::show_check(const QString& text, bool red, bool hold) {
  if (check_line_ == nullptr) {
    check_line_ = new QWidget(footer_);
    check_line_->setObjectName(QStringLiteral("FormCheck"));
    auto* row = new QHBoxLayout(check_line_);
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(space(Space::XS));
    check_mark_ = new QLabel(check_line_);
    row->addWidget(check_mark_, 0, Qt::AlignTop);
    check_text_ = new QLabel(check_line_);
    check_text_->setObjectName(QStringLiteral("FormCheckText"));
    check_text_->setTextFormat(Qt::PlainText);
    check_text_->setWordWrap(true);
    row->addWidget(check_text_, 1);
    check_act_ = new QPushButton(check_line_);
    check_act_->setObjectName(QStringLiteral("FormCheckAct"));
    check_act_->setProperty("link", true);
    check_act_->setCursor(Qt::PointingHandCursor);
    check_act_->setAutoDefault(false);
    connect(check_act_, &QPushButton::clicked, this, [this] {
      if (check_does_) check_does_();
    });
    row->addWidget(check_act_, 0, Qt::AlignVCenter);
    // Where the note is, which it stands in for while it says something.
    foot_->insertWidget(foot_->indexOf(note_) + 1, check_line_, 1, Qt::AlignVCenter);
  }
  const bool says = !text.isEmpty();
  const bool held = says && hold;
  const bool wrong = says && red;
  check_text_->setText(text);
  check_text_->setProperty("error", wrong);
  check_text_->setProperty("quiet", !wrong);
  repolish(check_text_);
  check_line_->setToolTip(QString());
  check_act_->hide();
  seat_mark(check_mark_, check_text_);
  set_label_icon(check_mark_, wrong ? "triangle-alert" : "info", icon_px(IconSize::Chip), wrong ? "ui.error" : "ui.secondary_text");
  check_line_->setVisible(says);
  note_->setVisible(!says && !note_->text().isEmpty());
  if (accept_ != nullptr) accept_->setEnabled(!held);
  seat_check();
}

void FormDialog::seat_check() {
  if (check_line_ == nullptr || check_line_->isHidden()) return;
  const QMargins margins = foot_->contentsMargins();
  const int gap = space(Space::XS);
  int room = card_rect().width() - margins.left() - margins.right() - left_->sizeHint().width() - right_->sizeHint().width() - 2 * foot_->spacing();
  room -= check_mark_->sizeHint().width() + gap;
  if (!check_act_->isHidden()) room -= check_act_->sizeHint().width() + gap;
  const bool over = check_text_->fontMetrics().horizontalAdvance(check_text_->text()) > 2 * room;
  if (over == (foot_rows_->indexOf(check_line_) >= 0)) return;
  if (over) {
    foot_->removeWidget(check_line_);
    foot_rows_->insertWidget(0, check_line_);
  } else {
    foot_rows_->removeWidget(check_line_);
    foot_->insertWidget(foot_->indexOf(note_) + 1, check_line_, 1, Qt::AlignVCenter);
  }
  check_line_->layout()->setContentsMargins(over ? QMargins(space(Space::XL), space(Space::M), space(Space::XL), 0) : QMargins());
}

void FormDialog::set_check_tip(const QString& tip) {
  if (check_line_ != nullptr) check_line_->setToolTip(tip);
}

void FormDialog::set_check_act(const QString& words, std::function<void()> act) {
  if (check_line_ == nullptr) return;
  check_does_ = std::move(act);
  check_act_->setText(words);
  check_act_->show();
  seat_check();
}

QString FormDialog::check() const { return check_text_ != nullptr ? check_text_->text() : QString(); }

void FormDialog::mark_enter() {
  const bool cancels = accept_ == nullptr || red_;
  set_enter_cap(cancel_, cancels);
  if (accept_ != nullptr) set_enter_cap(accept_, !cancels);
  setProperty("enter", cancels ? cancel_->text() : accept_->text());
}

void FormDialog::take_accept() {
  if (accept_ == nullptr || !accept_->isEnabled()) return;
  if (check_ && !check_()) return;
  accept();
}

QRect FormDialog::card_rect() const { return rect().marginsRemoved(kRoom); }

void FormDialog::setVisible(bool visible) {
  if (visible && !placed_) {
    placed_ = true;
    // In the body Enter is the accent button's: no button there becomes a default one (it would
    // be drawn as the accent, and take Enter while it has the focus).
    for (QPushButton* button : findChildren<QPushButton*>()) {
      button->setAutoDefault(false);
      button->setDefault(false);
    }
    if (focusWidget() == nullptr) focus_first();
    restore_size();
    place();
    motion_in(this, Motion::Quick);
  }
  QDialog::setVisible(visible);
}

bool FormDialog::event(QEvent* event) {
  const bool done = QDialog::event(event);
  if (event->type() == QEvent::LayoutRequest) follow_text();
  return done;
}

int FormDialog::text_height() const {
  const int wide = card_rect().width();
  const auto tall = [wide](const QWidget* w) { return w->hasHeightForWidth() ? w->heightForWidth(wide) : w->sizeHint().height(); };
  const int ends = tall(header_) + tall(footer_);
  return first_size_.height() > 0 ? ends : ends + tall(body_->parentWidget());
}

int FormDialog::least_height() const {
  const int wide = card_rect().width();
  const auto tall = [wide](const QWidget* w) { return w->hasHeightForWidth() ? w->heightForWidth(wide) : w->sizeHint().height(); };
  const int rows = body_->hasHeightForWidth() ? body_->minimumHeightForWidth(wide) : body_->minimumSize().height();
  return kRoom.top() + tall(header_) + rows + tall(footer_) + kRoom.bottom();
}

void FormDialog::follow_text() {
  if (!placed_ || following_) return;
  const QScopedValueRollback busy(following_, true);
  // The first act shown on the left may have changed.
  const QWidget* first = nullptr;
  for (int i = 0; i < left_->count() && first == nullptr; ++i) {
    if (const QWidget* w = left_->itemAt(i)->widget(); w != nullptr && w->isVisibleTo(footer_)) first = w;
  }
  line_up_footer(foot_, first);
  seat_check();
  const int now = text_height();
  const int least = least_height();
  const int was = height();
  const int tall = std::max(was + now - text_height_, least);
  text_height_ = now;
  if (minimumHeight() != least) setMinimumHeight(least);
  if (tall != height()) resize(width(), tall);
  grown_ += tall - was;
}

void FormDialog::focus_first() {
  // Qt would take the first control made, which is Cancel.
  const QWidget* body = body_->parentWidget();
  QWidget* first = nullptr;
  for (QWidget* w = nextInFocusChain(); w != this; w = w->nextInFocusChain()) {
    if ((w->focusPolicy() & Qt::TabFocus) == 0 || !body->isAncestorOf(w) || !w->isVisibleTo(this) || !w->isEnabledTo(this)) continue;
    const auto* line = qobject_cast<QLineEdit*>(w);
    if ((line != nullptr && !line->isReadOnly()) || qobject_cast<QAbstractSpinBox*>(w) != nullptr) {
      first = w;
      break;
    }
    // Not a button or a tick, which Enter presses on some desktops. A scroll area only holds the controls.
    if (first == nullptr && qobject_cast<QAbstractButton*>(w) == nullptr && qobject_cast<QScrollArea*>(w) == nullptr) first = w;
  }
  if (first == nullptr) first = accept_ != nullptr && accept_->isEnabled() && !red_ ? accept_ : cancel_;
  first->setFocus(Qt::TabFocusReason);
}

bool FormDialog::focusNextPrevChild(bool next) {
  const QWidget* from = focusWidget();
  const bool moved = QDialog::focusNextPrevChild(next);
  if (moved) key_moved_focus(from, focusWidget());
  return moved;
}

void FormDialog::done(int result) {
  save_size();
  QDialog::done(result);
}

void FormDialog::restore_size() {
  QSize card = first_size_;
  const QJsonArray kept = read_sizes()[name_].toArray();
  if (kept.size() == 2 && kept[0].toInt() > 0 && kept[1].toInt() > 0) card = QSize(kept[0].toInt(), kept[1].toInt());
  if (first_size_.height() <= 0) {
    // A form of rows: as tall as its rows come to at its width, with no room left under them.
    ensurePolished();
    const QLayout* outer = layout();
    const int wide = card.width() + kRoom.left() + kRoom.right();
    const int tall = outer->hasHeightForWidth() ? outer->totalHeightForWidth(wide) : outer->totalSizeHint().height();
    card.setHeight(std::max(0, tall - kRoom.top() - kRoom.bottom()));
  }
  QSize want = card.grownBy(kRoom).expandedTo(minimumSizeHint());
  const QWidget* over = parentWidget() != nullptr ? parentWidget()->window() : nullptr;
  if (const QScreen* screen = over != nullptr && over->screen() != nullptr ? over->screen() : QGuiApplication::primaryScreen()) {
    want = want.boundedTo(screen->availableGeometry().size());
  }
  resize(want);
  text_height_ = text_height();
  follow_text();
  shown_size_ = card_rect().size();
  grown_ = 0;
}

void FormDialog::save_size() const {
  if (!placed_ || name_.isEmpty()) return;
  const QSize now = card_rect().size() - QSize(0, grown_);
  if (now == shown_size_ || now.isEmpty()) return;
  QJsonObject all = read_sizes();
  all[name_] = QJsonArray{now.width(), now.height()};
  std::error_code ec;
  std::filesystem::create_directories(sizes_file().parent_path(), ec);
  QSaveFile f(QString::fromStdString(sizes_file().string()));
  if (f.open(QIODevice::WriteOnly)) {
    f.write(QJsonDocument(all).toJson());
    (void)f.commit();
  }
}

void FormDialog::place() {
  // Centered on its window; on the screen where the window isn't shown.
  const QWidget* over = parentWidget() != nullptr ? parentWidget()->window() : nullptr;
  QRect room = over != nullptr && over->isVisible() ? over->frameGeometry() : QRect();
  if (room.isEmpty()) {
    const QScreen* screen = over != nullptr && over->screen() != nullptr ? over->screen() : QGuiApplication::primaryScreen();
    if (screen != nullptr) room = screen->availableGeometry();
  }
  if (!room.isEmpty()) move(room.center() - rect().center());
}

void FormDialog::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const QRect frame = card_rect();
  paint_card(p, *this, frame, "ui.floating", shadow_, shadow_color_);
  // The rules under the header and over the footer.
  p.setPen(token("ui.raised_border", this, QPalette::Mid));
  const int head = card_->mapTo(this, QPoint(0, header_->geometry().bottom() + 1)).y();
  const int foot = card_->mapTo(this, footer_->geometry().topLeft()).y();
  p.drawLine(QPointF(frame.left() + 1, head + 0.5), QPointF(frame.right() - 1, head + 0.5));
  p.drawLine(QPointF(frame.left() + 1, foot + 0.5), QPointF(frame.right() - 1, foot + 0.5));
}

void FormDialog::showEvent(QShowEvent* event) {
  guard_wheels(this);
  QDialog::showEvent(event);
}

void FormDialog::keyPressEvent(QKeyEvent* event) {
  // Enter the focus didn't take (a field of several lines takes it as a new line, and a footer
  // button the keyboard went to is pressed by it).
  if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) {
    if (accept_ == nullptr || red_) {
      reject();
    } else {
      take_accept();
    }
    return;
  }
  QDialog::keyPressEvent(event);
}

void FormDialog::resizeEvent(QResizeEvent* event) {
  QDialog::resizeEvent(event);
  seat_check();
  if (placed_ && !following_ && event->size().width() != event->oldSize().width()) {
    // Its lines break elsewhere at another width; the height is the user's.
    text_height_ = text_height();
    if (const int least = least_height(); minimumHeight() != least) setMinimumHeight(least);
  }
  const QRect card = card_rect();
  edge_->fit(card);
  // Inside the rounded corner, in the footer's margin.
  const int in = std::max(space(Space::XS), current_radii().dialog / 3);
  grip_->move(card.right() + 1 - in - grip_->width(), card.bottom() + 1 - in - grip_->height());
  grip_->raise();
}

// --- What recurs in a body -----------------------------------------------------------------

namespace {

/// The first row shown that can be chosen (not a heading).
QTreeWidgetItem* first_shown(QTreeWidget* list) {
  for (QTreeWidgetItemIterator it(list); *it != nullptr; ++it) {
    QTreeWidgetItem* item = *it;
    if (item->childCount() > 0 || item->isHidden() || (item->parent() != nullptr && item->parent()->isHidden())) continue;
    if ((item->flags() & Qt::ItemIsSelectable) != 0) return item;
  }
  return nullptr;
}

bool shown(const QTreeWidgetItem* item) { return item != nullptr && !item->isHidden() && (item->parent() == nullptr || !item->parent()->isHidden()); }

/// Calls `down` for Down in the field it watches.
class DownKey final : public QObject {
 public:
  DownKey(QObject* parent, std::function<void()> down) : QObject(parent), down_(std::move(down)) {}

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::KeyPress) {
      // While there's text in it, Enter is for the list it filters, not for the form, and Escape
      // is the filter's own.
      const int key = static_cast<QKeyEvent*>(event)->key();
      auto* field = qobject_cast<QLineEdit*>(watched);
      const bool typed = field != nullptr && !field->text().isEmpty();
      if (key == Qt::Key_Down || (typed && (key == Qt::Key_Return || key == Qt::Key_Enter))) {
        down_();
        return true;
      }
      if (key == Qt::Key_Escape && typed) {
        field->clear();
        return true;
      }
    }
    return QObject::eventFilter(watched, event);
  }

 private:
  std::function<void()> down_;
};

}  // namespace

QLineEdit* form_filter(QWidget* parent, const QString& placeholder, QTreeWidget* list) {
  QLineEdit* field = panel_filter(parent, placeholder);
  field->setObjectName(QStringLiteral("FormFilter"));
  if (list == nullptr) return field;
  // In the list's place when nothing matches, with the way back.
  auto* none = new EmptyState(list->viewport());
  none->setObjectName(QStringLiteral("FormFilterNone"));
  none->hide();
  auto* clear = new QAction(QObject::tr("Clear the Filter"), none);
  QObject::connect(clear, &QAction::triggered, field, &QLineEdit::clear);
  const auto follow = [list, none, clear](const QString& typed) {
    const QStringList words = typed.split(QLatin1Char(' '), Qt::SkipEmptyParts);
    const auto matches = [&](const QTreeWidgetItem* item) {
      QStringList cells;
      for (int c = 0; c < list->columnCount(); ++c) cells << item->text(c);
      const QString hay = cells.join(QLatin1Char(' '));
      return std::ranges::all_of(words, [&](const QString& w) { return hay.contains(w, Qt::CaseInsensitive); });
    };
    for (int i = 0; i < list->topLevelItemCount(); ++i) {
      QTreeWidgetItem* top = list->topLevelItem(i);
      if (top->childCount() == 0) {
        top->setHidden(!matches(top));
        continue;
      }
      const bool whole = !words.isEmpty() && matches(top);
      bool any = false;
      for (int k = 0; k < top->childCount(); ++k) {
        QTreeWidgetItem* row = top->child(k);
        const bool on = whole || matches(row);
        row->setHidden(!on);
        any = any || on;
      }
      top->setHidden(!any);
    }
    const bool empty = !words.isEmpty() && first_shown(list) == nullptr;
    if (empty) {
      none->set_empty(EmptyPicture::Table, QObject::tr("Nothing matches “%1”").arg(typed.trimmed()), {}, {clear}, false);
      none->setGeometry(list->viewport()->rect());
    }
    none->setVisible(empty);
    // The row chosen gives way to the first shown once it's filtered out.
    if (!shown(list->currentItem())) {
      if (QTreeWidgetItem* first = first_shown(list)) list->setCurrentItem(first);
    }
  };
  QObject::connect(field, &QLineEdit::textChanged, list, follow);
  field->installEventFilter(new DownKey(field, [list] {
    if (!shown(list->currentItem())) {
      if (QTreeWidgetItem* first = first_shown(list)) list->setCurrentItem(first);
    }
    list->setFocus(Qt::TabFocusReason);
  }));
  return field;
}

namespace {

constexpr const char* kProblemProperty = "fieldProblem";

/// What a control holds, as text.
QString text_in(const QWidget* field) {
  if (const auto* line = qobject_cast<const QLineEdit*>(field)) return line->text();
  if (const auto* box = qobject_cast<const QComboBox*>(field)) return box->currentText();
  if (const auto* spin = qobject_cast<const QAbstractSpinBox*>(field)) return spin->text();
  if (const auto* lines = qobject_cast<const QPlainTextEdit*>(field)) return lines->toPlainText();
  return {};
}

/// The line under a field that says what's wrong with it.
class FieldProblem final : public QWidget {
 public:
  explicit FieldProblem(QWidget* field) : QWidget(field->parentWidget()), field_(field) {
    setObjectName(QStringLiteral("FieldProblem"));
    row_ = new QHBoxLayout(this);
    row_->setContentsMargins(0, 0, 0, 0);
    row_->setSpacing(space(Space::XS));
    mark_ = new QLabel(this);
    row_->addWidget(mark_, 0, Qt::AlignTop);
    words_ = new QLabel(this);
    words_->setObjectName(QStringLiteral("FieldProblemText"));
    words_->setTextFormat(Qt::PlainText);
    words_->setWordWrap(true);
    words_->setProperty("error", true);
    set_text_role(words_, TextRole::Small);
    words_->setAlignment(Qt::AlignLeft | Qt::AlignTop);  // beside the mark, in a row that's given more room than it takes
    row_->addWidget(words_, 1);
    const auto changed = [this] {
      if (text_in(field_) != said_for_) say({});
    };
    if (auto* line = qobject_cast<QLineEdit*>(field)) connect(line, &QLineEdit::textChanged, this, changed);
    if (auto* box = qobject_cast<QComboBox*>(field)) connect(box, &QComboBox::currentTextChanged, this, changed);
    if (auto* spin = qobject_cast<QSpinBox*>(field)) connect(spin, &QSpinBox::textChanged, this, changed);
    if (auto* lines = qobject_cast<QPlainTextEdit*>(field)) connect(lines, &QPlainTextEdit::textChanged, this, changed);
  }

  void say(const QString& why) {
    said_for_ = text_in(field_);
    if (why != words_->text() || isHidden() != why.isEmpty()) {
      words_->setText(why);
      seat_mark(mark_, words_);
      set_label_icon(mark_, "triangle-alert", icon_px(IconSize::Chip), "ui.error");
      setVisible(!why.isEmpty());
    }
    if (field_->property("error").toBool() != !why.isEmpty()) {
      field_->setProperty("error", !why.isEmpty());
      repolish(field_);
    }
  }
  [[nodiscard]] QString said() const { return words_->text(); }
  /// One line high: a form's row is as high as this at least, and gives it the lines its words take in its width.
  [[nodiscard]] QSize sizeHint() const override { return {QWidget::sizeHint().width(), minimumSizeHint().height()}; }

  /// Under the field's right edge: the control of a row that has its words at the left.
  void keep_right() {
    row_->insertStretch(0, 1);
    row_->setStretchFactor(words_, 0);
    words_->setWordWrap(false);
  }

 private:
  QWidget* field_;
  QHBoxLayout* row_ = nullptr;
  QLabel* mark_ = nullptr;
  QLabel* words_ = nullptr;
  QString said_for_;  ///< the text it was said about: another one takes it away
};

/// The layout `w` is an item of: `top`, or one inside it.
QLayout* layout_with(QLayout* top, QWidget* w) {
  if (top == nullptr || top->indexOf(w) >= 0) return top;
  for (int i = 0; i < top->count(); ++i) {
    QLayout* inner = top->itemAt(i)->layout();
    if (QLayout* found = inner != nullptr ? layout_with(inner, w) : nullptr) return found;
  }
  return nullptr;
}

/// Puts `line` right under `field`: in a row of its own after the field's in a form, or after it
/// (or what it's in) in a column.
void put_under(QWidget* field, FieldProblem* line) {
  bool in_row = false;  // its words are beside it: what's said goes under the whole row, at its right
  QWidget* w = field;
  QLayout* held = nullptr;  // the layout that holds `w`, once its own has no place under it
  while (w != nullptr && !w->isWindow() && w->parentWidget() != nullptr) {
    QLayout* in = held != nullptr ? qobject_cast<QLayout*>(held->parent()) : layout_with(w->parentWidget()->layout(), w);
    if (in == nullptr) {
      w = w->parentWidget();
      held = nullptr;
      continue;
    }
    if (auto* form = qobject_cast<QFormLayout*>(in)) {
      int at = -1;
      QFormLayout::ItemRole role = QFormLayout::FieldRole;
      if (held != nullptr) form->getLayoutPosition(held, &at, &role);
      else form->getWidgetPosition(w, &at, &role);
      if (at >= 0) {
        if (role == QFormLayout::SpanningRole) form->insertRow(at + 1, line);
        else form->insertRow(at + 1, QString(), line);
        return;
      }
    }
    if (auto* column = qobject_cast<QBoxLayout*>(in); column != nullptr && (column->direction() == QBoxLayout::TopToBottom || column->direction() == QBoxLayout::BottomToTop)) {
      if (in_row) line->keep_right();
      column->insertWidget((held != nullptr ? column->indexOf(held) : column->indexOf(w)) + 1, line);
      return;
    }
    in_row = in_row || w->objectName() == QLatin1String("OptionRow") || (w->parentWidget()->objectName() == QLatin1String("OptionRow"));
    held = in;
  }
}

}  // namespace

void set_field_problem(QWidget* field, const QString& why) {
  auto* line = static_cast<FieldProblem*>(field->property(kProblemProperty).value<QPointer<QWidget>>().data());
  if (line == nullptr) {
    if (why.isEmpty()) return;
    line = new FieldProblem(field);
    line->hide();
    put_under(field, line);
    field->setProperty(kProblemProperty, QVariant::fromValue(QPointer<QWidget>(line)));
  }
  line->say(why);
}

QString field_problem(const QWidget* field) {
  const auto* line = static_cast<const FieldProblem*>(field->property(kProblemProperty).value<QPointer<QWidget>>().data());
  return line != nullptr ? line->said() : QString();
}

namespace {

/// Keeps a list as high as its rows, and its words for none in its middle.
class RowsHeight final : public QObject {
 public:
  RowsHeight(QTreeWidget* list, int least, int most, const QString& empty) : QObject(list), least_(least), most_(most) {
    if (!empty.isEmpty()) {
      words_ = new QLabel(empty, list->viewport());
      words_->setObjectName(QStringLiteral("ListEmpty"));
      words_->setTextFormat(Qt::PlainText);
      words_->setProperty("quiet", true);
      words_->setAlignment(Qt::AlignCenter);
      words_->setAttribute(Qt::WA_TransparentForMouseEvents);
    }
    list->installEventFilter(this);
    list->viewport()->installEventFilter(this);
    connect(list->model(), &QAbstractItemModel::rowsInserted, this, [this] { fit(); });
    connect(list->model(), &QAbstractItemModel::rowsRemoved, this, [this] { fit(); });
    connect(list->model(), &QAbstractItemModel::modelReset, this, [this] { fit(); });
    fit();
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    const QEvent::Type type = event->type();
    if (watched == parent() && (type == QEvent::Show || type == QEvent::FontChange || type == QEvent::StyleChange)) fit();
    if (watched != parent() && type == QEvent::Resize && words_ != nullptr) words_->setGeometry(static_cast<QWidget*>(watched)->rect());
    return QObject::eventFilter(watched, event);
  }

 private:
  void fit() {
    // As the list goes its model says so once more: it isn't a tree by then.
    auto* list = qobject_cast<QTreeWidget*>(parent());
    if (list == nullptr) return;
    const int rows = list->topLevelItemCount();
    const int row = std::max(rows > 0 ? list->sizeHintForRow(0) : 0, design_row_height(list->font()));
    const int titles = list->isHeaderHidden() ? 0 : list->header()->sizeHint().height();
    list->setFixedHeight(titles + std::clamp(rows, least_, most_) * row + 2 * list->frameWidth());
    if (words_ != nullptr) words_->setVisible(rows == 0);
  }

  int least_;
  int most_;
  QPointer<QLabel> words_;
};

}  // namespace

void fit_to_rows(QTreeWidget* list, int least, int most, const QString& empty) { new RowsHeight(list, least, most, empty); }

QLabel* form_heading(const QString& text, QWidget* parent) {
  auto* label = new QLabel(text, parent);
  label->setObjectName(QStringLiteral("FormHeading"));
  label->setTextFormat(Qt::PlainText);
  label->setProperty("quiet", true);
  set_text_role(label, TextRole::Label);
  return label;
}

namespace {

/// A described option's row: a list to choose from gets what its title leaves, so that long choices
/// aren't cut while there's room, and the title is never pushed out.
class OptionRow final : public QWidget {
 public:
  explicit OptionRow(QWidget* parent) : QWidget(parent) { setObjectName(QStringLiteral("OptionRow")); }

  void hold(QWidget* control, const QLabel* title) {
    if (qobject_cast<QComboBox*>(control) == nullptr) return;
    list_ = control;
    title_ = title;
    list_->setMaximumWidth(kFirst);
  }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QWidget::resizeEvent(event);
    if (list_ == nullptr || title_ == nullptr) return;
    list_->setMaximumWidth(std::max(kFirst, width() - title_->fontMetrics().horizontalAdvance(title_->text()) - 1 - space(Space::L)));
  }

 private:
  static constexpr int kFirst = 240;  ///< the least a list is cut to
  QPointer<QWidget> list_;
  QPointer<const QLabel> title_;
};

}  // namespace

QWidget* option_row(const QString& title, const QString& description, QWidget* control, QWidget* parent) {
  auto* row = new OptionRow(parent);
  auto* column = new QVBoxLayout(row);
  column->setContentsMargins(0, space(Space::XS), 0, space(Space::XS));
  column->setSpacing(metrics::tight);
  auto* head = new QHBoxLayout;
  head->setSpacing(space(Space::L));
  column->addLayout(head);
  auto* name = new QLabel(title, row);
  name->setObjectName(QStringLiteral("OptionTitle"));
  name->setTextFormat(Qt::PlainText);
  name->setWordWrap(true);
  head->addWidget(name, 1);
  if (!description.trimmed().isEmpty()) {
    auto* about = new FewLines(description, 2, row);
    about->setObjectName(QStringLiteral("OptionDescription"));
    about->setProperty("quiet", true);
    set_text_role(about, TextRole::Small);
    column->addWidget(about);
  }
  if (control == nullptr) return row;
  control->setParent(row);
  if (control->objectName() == QLatin1String("PathControl")) {
    // A path needs the room: a line of its own.
    column->addSpacing(space(Space::XS));
    column->addWidget(control);
    return row;
  }
  // Fields, lists and numbers are one width, so they begin at one edge. A list of long names, which
  // has set how it's sized, may be wider.
  const int wide = std::max(control->minimumWidth(), kOptionFieldChars * row->fontMetrics().averageCharWidth());
  const auto* list = qobject_cast<QComboBox*>(control);
  if (list != nullptr && list->sizeAdjustPolicy() != QComboBox::AdjustToContentsOnFirstShow) {
    control->setMinimumWidth(wide);
    row->hold(control, name);
  } else if (list != nullptr || qobject_cast<QLineEdit*>(control) != nullptr || qobject_cast<QAbstractSpinBox*>(control) != nullptr) {
    control->setFixedWidth(wide);
  }
  head->addWidget(control, 0, Qt::AlignRight | Qt::AlignVCenter);
  return row;
}

namespace {

/// Keeps a split's list as wide as its widest row, up to a limit, and what's beside it as wide as an
/// option's words and field, so that neither a larger text nor a small form cuts them.
class SplitWidths final : public QObject {
 public:
  SplitWidths(QTreeWidget* list, QWidget* details) : QObject(list), details_(details) { list->installEventFilter(this); }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::Show || event->type() == QEvent::FontChange) {
      auto* list = static_cast<QAbstractItemView*>(watched);
      constexpr int kMostChars = 40, kDetailsChars = 48;
      const int letter = list->fontMetrics().averageCharWidth();
      const int rows = list->sizeHintForColumn(0) + list->verticalScrollBar()->sizeHint().width() + 2 * list->frameWidth();
      list->setMinimumWidth(std::min(rows, kMostChars * letter));
      details_->setMinimumWidth(kDetailsChars * letter);
    }
    return QObject::eventFilter(watched, event);
  }

 private:
  QWidget* details_;
};

}  // namespace

int split_row_pad() { return space(Space::XS); }  // after the block's reach and the row's own padding

void form_split(QBoxLayout* into, QTreeWidget* list, QLineEdit* filter, QWidget* details, int left, int right, int stretch) {
  auto* split = new QHBoxLayout;
  split->setSpacing(0);
  into->addLayout(split, stretch);
  auto* column = new QVBoxLayout;
  column->setContentsMargins(space(Space::L), space(Space::M), space(Space::S), space(Space::XS));
  column->setSpacing(space(Space::S));
  if (filter != nullptr) {
    auto* over = new QHBoxLayout;
    over->setContentsMargins(space(Space::S), 0, 0, 0);
    over->addWidget(filter);
    column->addLayout(over);
  }
  column->addWidget(list, 1);
  new SplitWidths(list, details);
  split->addLayout(column, left);
  auto* rule = new QFrame(into->parentWidget());
  rule->setObjectName(QStringLiteral("FormRule"));
  rule->setFixedWidth(metrics::hairline);
  split->addWidget(rule);
  split->addWidget(details, right);
}

void form_rule(QBoxLayout* into) {
  auto* rule = new QFrame(into->parentWidget());
  rule->setObjectName(QStringLiteral("FormRule"));
  rule->setFixedHeight(metrics::hairline);
  into->addWidget(rule);
}

QFormLayout* form_rows(QBoxLayout* into) {
  auto* form = new QFormLayout;
  form->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);
  form->setFormAlignment(Qt::AlignLeft | Qt::AlignTop);
  form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
  form->setRowWrapPolicy(QFormLayout::DontWrapRows);
  form->setHorizontalSpacing(space(Space::L));
  form->setVerticalSpacing(space(Space::S));
  into->addLayout(form);
  return form;
}

QWidget* choice_control(const QStringList& labels, int current, QWidget* parent, std::function<void(int)> changed) {
  qsizetype chars = 0;
  for (const QString& label : labels) chars += label.size();
  if (labels.size() >= 2 && labels.size() <= 5 && chars <= kSegmentedChars) {
    QButtonGroup* group = nullptr;
    QWidget* segments = segmented_switch(labels, parent, group);
    if (QAbstractButton* chosen = group->button(current)) chosen->setChecked(true);
    QObject::connect(group, &QButtonGroup::idClicked, segments, [changed = std::move(changed)](int id) {
      if (changed) changed(id);
    });
    return segments;
  }
  auto* box = new QComboBox(parent);
  box->addItems(labels);
  box->setCurrentIndex(std::clamp(current, 0, std::max(0, static_cast<int>(labels.size()) - 1)));
  QObject::connect(box, &QComboBox::currentIndexChanged, box, [changed = std::move(changed)](int i) {
    if (changed && i >= 0) changed(i);
  });
  return box;
}

QWidget* path_control(QLineEdit* field, PathKind kind, const QString& filter) {
  auto* box = new QWidget(field->parentWidget());
  box->setObjectName(QStringLiteral("PathControl"));
  auto* h = new QHBoxLayout(box);
  h->setContentsMargins(0, 0, 0, 0);
  h->setSpacing(space(Space::S));
  field->setParent(box);
  h->addWidget(field, 1);
  auto* choose = new QPushButton(QObject::tr("Choose…"), box);
  choose->setObjectName(QStringLiteral("PathChoose"));
  choose->setAutoDefault(false);
  h->addWidget(choose);
  QObject::connect(choose, &QPushButton::clicked, box, [field, kind, filter] {
    const QString now = field->text();
    QString chosen;
    switch (kind) {
      case PathKind::Open: chosen = QFileDialog::getOpenFileName(field->window(), QObject::tr("Choose a file"), now, filter); break;
      case PathKind::Save: chosen = QFileDialog::getSaveFileName(field->window(), QObject::tr("Choose where to save"), now, filter); break;
      case PathKind::SaveNew: chosen = QFileDialog::getSaveFileName(field->window(), QObject::tr("Choose where to save"), now, filter, nullptr, QFileDialog::DontConfirmOverwrite); break;
      case PathKind::Folder: chosen = QFileDialog::getExistingDirectory(field->window(), QObject::tr("Choose a folder"), now); break;
    }
    if (chosen.isEmpty()) return;
    field->setText(chosen);
    Q_EMIT field->editingFinished();  // as if typed: what keeps the field's text hears of it
  });
  return box;
}

namespace {

/// How far in from its margins a QLineEdit draws its text (QLineEditPrivate::horizontalMargin).
constexpr int kLineEditInset = 2;

/// Quiet words kept inside a line edit, after its text or at its right edge; the text's room
/// ends before them.
class FieldSuffix final : public QLabel {
 public:
  FieldSuffix(const QString& text, QLineEdit* field, bool at_end) : QLabel(text, field), field_(field), at_end_(at_end) {
    setObjectName(QStringLiteral("FieldSuffix"));
    setTextFormat(Qt::PlainText);
    setProperty("quiet", true);
    setAttribute(Qt::WA_TransparentForMouseEvents);
    field->installEventFilter(this);
    QObject::connect(field, &QLineEdit::textChanged, this, [this] { place(); });
    place();
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (watched == field_) {
      switch (event->type()) {
        case QEvent::Resize:
        case QEvent::Show:
        case QEvent::FontChange:
        case QEvent::StyleChange:
        case QEvent::LayoutRequest:  // the words were changed, and with them their size
          place();
          break;
        default: break;
      }
    }
    return QLabel::eventFilter(watched, event);
  }

 private:
  void place() {
    const QSize words = sizeHint();
    const int gap = space(Space::XS);
    QMargins margins = field_->textMargins();
    if (margins.right() != words.width() + gap) {
      margins.setRight(words.width() + gap);
      field_->setTextMargins(margins);
    }
    // The field's inside, as its style draws it (the theme's border and padding taken off).
    QStyleOptionFrame option;
    option.initFrom(field_);
    option.rect = field_->rect();
    option.lineWidth = field_->hasFrame() ? field_->style()->pixelMetric(QStyle::PM_DefaultFrameWidth, &option, field_) : 0;
    const QRect inside = field_->style()->subElementRect(QStyle::SE_LineEditContents, &option, field_);
    const int last = inside.right() + 1 - kLineEditInset - words.width();
    int x = last;
    if (!at_end_) {
      const int text_end = inside.left() + margins.left() + kLineEditInset + field_->fontMetrics().horizontalAdvance(field_->text());
      x = std::min(text_end + gap, last);
    }
    resize(words);
    move(x, inside.top() + (inside.height() - words.height()) / 2);
  }

  QLineEdit* field_;
  bool at_end_;
};

}  // namespace

QLabel* field_suffix(QLineEdit* field, const QString& text, bool at_end) { return new FieldSuffix(text, field, at_end); }

QLayout* flow_layout(QWidget* parent) { return new FlowLayout(parent); }

QWidget* form_chips(const QStringList& chips, const QString& trail, QWidget* parent, const QStringList& tips) {
  auto* row = new QWidget(parent);
  row->setObjectName(QStringLiteral("FormChips"));
  new FlowLayout(row);
  set_form_chips(row, chips, trail, tips);
  return row;
}

void set_form_chips(QWidget* row, const QStringList& chips, const QString& trail, const QStringList& tips) {
  QLayout* flow = row->layout();
  if (flow == nullptr) return;
  while (QLayoutItem* item = flow->takeAt(0)) {
    delete item->widget();
    delete item;
  }
  for (qsizetype i = 0; i < chips.size(); ++i) {
    auto* chip = new Chip(chips[i], Tone::Neutral, row);
    if (i < tips.size()) chip->setToolTip(tips[i]);
    flow->addWidget(chip);
  }
  if (!trail.isEmpty()) {
    auto* words = new QLabel(trail, row);
    words->setObjectName(QStringLiteral("ChipsTrail"));
    words->setTextFormat(Qt::PlainText);
    words->setProperty("quiet", true);
    flow->addWidget(words);
  }
}

}  // namespace geryon::ui
