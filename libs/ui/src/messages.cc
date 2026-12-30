#include "geryon/ui/messages.hh"

#include <QUrl>
#include <QDesktopServices>
#include <QApplication>
#include <QEnterEvent>
#include <QAbstractButton>
#include <QEventLoop>
#include <QFileInfo>
#include <QStorageInfo>
#include <QButtonGroup>
#include <QCheckBox>
#include <QClipboard>
#include <QDialog>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QPainter>
#include <QPlainTextEdit>
#include <QElapsedTimer>
#include <QProgressBar>
#include <QPointer>
#include <QPushButton>
#include <QRadioButton>
#include <QRegularExpression>
#include <QScreen>
#include <QSpinBox>
#include <QStyleOptionButton>
#include <QStyledItemDelegate>
#include <QTextBlock>
#include <QTextDocumentFragment>
#include <QTextLayout>
#include <QTextOption>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>
#include <QHeaderView>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <string>

#include "geryon/settings/registry.hh"
#include "geryon/settings/sections.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/finder_rows.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/tasks.hh"
#include "icon_label.hh"
#include "card_frame.hh"
#include "theme/shadow.hh"

namespace geryon::ui {

namespace {

TaskRegistry* g_kept = nullptr;

/// Room round the card for its shadow.
constexpr QMargins kCardRoom = kCardShadowRoom;
constexpr int kCardBlur = 20;
constexpr int kCardDrop = 8;
constexpr int kTile = 36;

QColor token(std::string_view name, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(name);
  return w->palette().color(fallback);
}

/// The font of key caps for a widget's font.
QFont caps_font(const QFont& base) {
  QFont f = role_font(TextRole::Small, base);
  f.setCapitalization(QFont::MixedCase);
  f.setLetterSpacing(QFont::PercentageSpacing, 100);
  return f;
}

int card_width(AskWidth width) {
  switch (width) {
    case AskWidth::Small: return 400;  // lint:allow(raw-size): the frame's three widths
    case AskWidth::Medium: return 520;  // lint:allow(raw-size): the frame's three widths
    case AskWidth::Large: return 680;  // lint:allow(raw-size): the frame's three widths
  }
  return 400;  // lint:allow(raw-size): the frame's three widths
}

std::string_view kind_token(AskKind kind) {
  switch (kind) {
    case AskKind::Question: return "ui.accent";
    case AskKind::Warning: return "ui.warning";
    case AskKind::Destructive:
    case AskKind::Error: return "ui.error";
    case AskKind::Assistant: return "ui.ai";
  }
  return "ui.accent";
}

const char* kind_icon(AskKind kind) {
  switch (kind) {
    case AskKind::Question: return "circle-question-mark";
    case AskKind::Warning: return "triangle-alert";
    case AskKind::Destructive: return "trash";
    case AskKind::Error: return "circle-x";
    case AskKind::Assistant: return "sparkles";
  }
  return "circle-question-mark";
}

/// The kind's tile: its glyph on a square of its color, faint.
class Tile final : public QWidget {
 public:
  Tile(AskKind kind, const char* glyph, QWidget* parent) : QWidget(parent), kind_(kind), glyph_(glyph != nullptr ? glyph : kind_icon(kind)) {
    setFixedSize(kTile, kTile);
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    QColor tint = token(kind_token(kind_), this, QPalette::Highlight);
    tint.setAlphaF(0.16F);
    p.setPen(Qt::NoPen);
    p.setBrush(tint);
    const double r = current_radii().control;
    p.drawRoundedRect(QRectF(rect()), r, r);
    const int px = icon_px(IconSize::Rail);
    icon(glyph_, kind_token(kind_)).paint(&p, QRect((width() - px) / 2, (height() - px) / 2, px, px));
  }

 private:
  AskKind kind_;
  std::string glyph_;
};

/// A footer button with the key that takes it after its words ("Rename  Enter"). One that Tab or
/// an arrow key went to (key_moved_focus) is the one Enter presses, and shows the cap in place of
/// the footer's others, until the focus leaves it.
class CapButton final : public QPushButton {
 public:
  CapButton(const QString& words, QWidget* parent) : QPushButton(words, parent) {
    setAutoDefault(false);
    setCursor(Qt::PointingHandCursor);
  }

  /// The keys that take it while the keyboard is on none of the footer's buttons.
  void set_caps(const QStringList& caps) {
    own_ = caps;
    show_caps();
  }

  /// Whether the keyboard went to it.
  void set_reached(bool on) {
    if (on == reached_) return;
    const std::vector<CapButton*> all = footer();
    if (on) {
      for (CapButton* b : all) b->reached_ = false;
    }
    reached_ = on;
    show_caps();
    for (CapButton* b : all) b->show_caps();
  }

  [[nodiscard]] QSize sizeHint() const override {
    QSize size = QPushButton::sizeHint();
    if (!caps_.isEmpty()) size.rwidth() += static_cast<int>(std::ceil(key_caps_size(caps_, caps_font(font())).width())) + space(Space::S);
    return size;
  }

 protected:
  void keyPressEvent(QKeyEvent* event) override {
    if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) {
      if (reached_) {
        if (!event->isAutoRepeat()) click();
        return;
      }
      // With GNOME's theme Qt has Enter press whichever button has the focus: a click on this one
      // leaves it to the one that says Enter, as the dialog does it.
      if (std::ranges::any_of(footer(), [](const CapButton* b) { return b->caps_.contains(QObject::tr("Enter")); })) return event->ignore();
    }
    QPushButton::keyPressEvent(event);
  }

  void focusOutEvent(QFocusEvent* event) override {
    // Another window or a menu in front: the focus comes back to it.
    if (event->reason() != Qt::ActiveWindowFocusReason && event->reason() != Qt::PopupFocusReason) set_reached(false);
    QPushButton::focusOutEvent(event);
  }

  void paintEvent(QPaintEvent* event) override {
    if (caps_.isEmpty()) return QPushButton::paintEvent(event);
    // The style's button with nothing on it; its icon, its words and the caps, centered together.
    QPainter p(this);
    QStyleOptionButton opt;
    initStyleOption(&opt);
    const QString words = opt.text;
    const QIcon glyph = opt.icon;
    opt.text.clear();
    opt.icon = {};
    style()->drawControl(QStyle::CE_PushButton, &opt, &p, this);
    const QFontMetrics fm(font());
    const QFont small = caps_font(font());
    const QSizeF caps = key_caps_size(caps_, small);
    const double gap = space(Space::S);
    const QSize drawn = glyph.isNull() ? QSize() : glyph.actualSize(opt.iconSize);
    const double lead = glyph.isNull() ? 0 : drawn.width() + space(Space::XS);
    const double total = lead + fm.horizontalAdvance(words) + gap + caps.width();
    double x = (width() - total) / 2;
    if (!glyph.isNull()) {
      const QRect at(QPoint(static_cast<int>(std::lround(x)), (height() - drawn.height()) / 2), drawn);
      glyph.paint(&p, at, Qt::AlignCenter, isEnabled() ? QIcon::Normal : QIcon::Disabled);
      x += lead;
    }
    const QColor ink = button_ink(this);
    p.setFont(font());
    p.setPen(ink);
    p.drawText(QRectF(x, 0, fm.horizontalAdvance(words) + 1, height()), Qt::AlignVCenter | Qt::AlignLeft, words);
    x += fm.horizontalAdvance(words) + gap;
    const CapColors c = cap_colors(this);
    paint_key_caps(p, QPointF(x, (height() - caps.height()) / 2), caps.height() - 1, caps_, small, c.face, c.edge, c.ink);
  }

 private:
  /// The footer's buttons, itself among them.
  [[nodiscard]] std::vector<CapButton*> footer() const {
    std::vector<CapButton*> out;
    if (parentWidget() == nullptr) return out;
    for (QPushButton* b : parentWidget()->findChildren<QPushButton*>(Qt::FindDirectChildrenOnly)) {
      if (auto* cap = dynamic_cast<CapButton*>(b)) out.push_back(cap);
    }
    return out;
  }

  void show_caps() {
    const QString enter = QObject::tr("Enter");
    QStringList now = own_;
    if (reached_) {
      now = {enter};
    } else if (own_.contains(enter) && std::ranges::any_of(footer(), [](const CapButton* b) { return b->reached_; })) {
      now.clear();  // Enter is the other's
    }
    if (now == caps_) return;
    caps_ = now;
    updateGeometry();
    update();
  }

  QStringList own_;   ///< the dialog's choice
  QStringList caps_;  ///< those shown
  bool reached_ = false;
};

QLabel* text_label(const QString& text, TextRole role, QWidget* parent, bool rich = false) {
  auto* label = new QLabel(text, parent);
  label->setWordWrap(true);
  label->setTextFormat(rich ? Qt::RichText : Qt::PlainText);
  label->setTextInteractionFlags(Qt::TextSelectableByMouse);
  set_text_role(label, role);
  return label;
}

QLabel* quiet_label(const QString& text, QWidget* parent) {
  QLabel* label = text_label(text, TextRole::Small, parent);
  label->setProperty("quiet", true);
  return label;
}

void repolish(QWidget* w) {
  w->style()->unpolish(w);
  w->style()->polish(w);
  w->update();
}

/// The frame: a rounded card with a shadow, no title bar, the window behind it dimmed (the
/// dialog scrim does that for every modal dialog). A head (tile, title, close), what goes under
/// it, and a footer under a rule.
class Card : public QDialog {
 public:
  /// Over `over`'s window: asked_over() what it's for.
  Card(QWidget* over, AskKind kind, AskWidth width, const QString& title)
      : QDialog(over != nullptr ? over->window() : nullptr, Qt::Dialog | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint), kind_(kind) {
    setObjectName(QStringLiteral("MessageCard"));
    setAttribute(Qt::WA_TranslucentBackground);
    setWindowTitle(title);
    setModal(true);
    set_card_room(this, kCardRoom);
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(kCardRoom);
    outer->setSpacing(0);
    outer->setSizeConstraint(QLayout::SetFixedSize);
    main_ = new QWidget(this);
    main_->setFixedWidth(card_width(width));
    outer->addWidget(main_);
    auto* stack = new QVBoxLayout(main_);
    stack->setContentsMargins(0, 0, 0, 0);
    stack->setSpacing(0);
    auto* top = new QWidget(main_);
    column_ = new QVBoxLayout(top);
    column_->setContentsMargins(space(Space::XL), space(Space::L), space(Space::XL), space(Space::L));
    column_->setSpacing(space(Space::M));
    stack->addWidget(top);
    footer_ = new QWidget(main_);
    stack->addWidget(footer_);
    foot_ = new QHBoxLayout(footer_);
    foot_->setSpacing(space(Space::S));
    line_up_footer(foot_, nullptr);
  }

  /// The head: the tile (if any), the title and what's under it in a column beside it, as wide
  /// as the card has room, and the close button (if any) at the title's end.
  QVBoxLayout* head(bool tile, const char* glyph, bool closes = true) {
    auto* row = new QHBoxLayout;
    row->setSpacing(space(Space::M));
    if (tile) row->addWidget(new Tile(kind_, glyph, main_), 0, Qt::AlignTop);
    auto* text = new QVBoxLayout;
    text->setSpacing(space(Space::XS));
    if (tile) text->setContentsMargins(0, space(Space::XS), 0, 0);  // the title on the tile's middle
    title_ = text_label(windowTitle(), TextRole::Heading, main_);
    title_->setObjectName(QStringLiteral("CardTitle"));
    text->addWidget(title_);
    row->addLayout(text, 1);
    if (closes) {
      // Taller than a line of the title, so it's put there by place_close(), not by the layout.
      close_ = card_close(main_, tr("Close"));
      connect(close_, &QToolButton::clicked, this, &QDialog::reject);
      title_->setContentsMargins(0, 0, close_->sizeHint().width() + space(Space::S), 0);
    }
    column_->addLayout(row);
    return text;
  }

  /// Where the rest goes, under the head and indented to its text when it has a tile.
  QVBoxLayout* under(bool indent) {
    auto* box = new QVBoxLayout;
    box->setSpacing(space(Space::S));
    box->setContentsMargins(indent ? kTile + space(Space::M) : 0, 0, 0, 0);
    column_->addLayout(box);
    return box;
  }

  [[nodiscard]] QHBoxLayout* foot() const { return foot_; }
  [[nodiscard]] QWidget* main() const { return main_; }
  /// A card with nothing in its footer drops it, and the rule over it.
  void show_footer(bool on) {
    footer_->setVisible(on);
    update();
  }

  void set_enter(std::function<void()> enter) { enter_ = std::move(enter); }

  /// Shows it centered on its window and waits.
  int run() {
    place();
    motion_in(this, Motion::Quick);
    return exec();
  }

  /// Centered on its window.
  void place() {
    const QWidget* first = nullptr;
    for (int i = 0; i < foot_->count() && first == nullptr; ++i) {
      if (const QWidget* w = foot_->itemAt(i)->widget(); w != nullptr && w->isVisibleTo(footer_)) first = w;
    }
    line_up_footer(foot_, first);
    // As wide as its kind, or as its buttons at a larger text size, so that none is cut.
    main_->setFixedWidth(std::max(main_->minimumWidth(), foot_->minimumSize().width()));
    adjustSize();
    QWidget* over = parentWidget() != nullptr ? parentWidget()->window() : nullptr;
    QRect room = over != nullptr && over->isVisible() ? over->frameGeometry() : QRect();
    if (room.isEmpty()) {
      const QScreen* screen = over != nullptr && over->screen() != nullptr ? over->screen() : QGuiApplication::primaryScreen();
      if (screen != nullptr) room = screen->availableGeometry();
    }
    if (!room.isEmpty()) move(room.center() - rect().center());
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    const QRect frame = rect().marginsRemoved(kCardRoom);
    const double r = current_radii().dialog;
    p.drawImage(QPoint(0, 0), drop_shadow(size(), frame, r, kCardBlur, kCardDrop, token("ui.drop_shadow", this, QPalette::Shadow), devicePixelRatioF()));
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(token("ui.control_border", this, QPalette::Mid));
    p.setBrush(token("ui.floating", this, QPalette::Window));
    p.drawRoundedRect(QRectF(frame).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
    // The footer's rule.
    if (footer_->isVisibleTo(this)) {
      const int y = main_->mapTo(this, footer_->geometry().topLeft()).y();
      p.setPen(token("ui.raised_border", this, QPalette::Mid));
      p.drawLine(QPointF(frame.left() + 1, y + 0.5), QPointF(frame.right() - 1, y + 0.5));
    }
  }

  void resizeEvent(QResizeEvent* event) override {
    QDialog::resizeEvent(event);
    place_close();
  }

  bool event(QEvent* event) override {
    const bool done = QDialog::event(event);
    if (event->type() == QEvent::LayoutRequest) place_close();
    return done;
  }

  void keyPressEvent(QKeyEvent* event) override {
    // Enter the focus didn't take (a field of several lines takes it as a new line, and a footer
    // button the keyboard went to is pressed by it).
    if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) {
      if (enter_) enter_();
      return;
    }
    QDialog::keyPressEvent(event);
  }

  bool focusNextPrevChild(bool next) override {
    const QWidget* from = focusWidget();
    const bool moved = QDialog::focusNextPrevChild(next);
    if (moved) key_moved_focus(from, focusWidget());
    return moved;
  }

 private:
  /// The × at the card's right line, on the middle of the title's first line.
  void place_close() {
    if (close_ == nullptr) return;
    close_->resize(close_->sizeHint());
    const QPoint title = title_->mapTo(main_, QPoint(0, 0));
    close_->move(main_->width() - space(Space::XL) - close_->width(), title.y() + (title_->fontMetrics().height() - close_->height()) / 2);
  }

  AskKind kind_;
  QWidget* main_ = nullptr;
  QLabel* title_ = nullptr;
  QToolButton* close_ = nullptr;
  QVBoxLayout* column_ = nullptr;
  QWidget* footer_ = nullptr;
  QHBoxLayout* foot_ = nullptr;
  std::function<void()> enter_;
};

/// The text behind a fold: whole lines, broken where the card ends, eight at the most before it
/// scrolls.
class DetailsText final : public QPlainTextEdit {
 public:
  DetailsText(const QString& text, QWidget* parent) : QPlainTextEdit(text, parent) {
    setObjectName(QStringLiteral("CardDetailsText"));
    setReadOnly(true);
    setFrameShape(QFrame::NoFrame);
    setWordWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setFont(code_font());
    setViewportMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::XS));
    QSizePolicy policy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    policy.setHeightForWidth(true);
    setSizePolicy(policy);
  }

  [[nodiscard]] bool hasHeightForWidth() const override { return true; }
  [[nodiscard]] int heightForWidth(int width) const override {
    const QMargins round = viewportMargins();
    const int margin = static_cast<int>(std::ceil(document()->documentMargin()));
    QTextOption option;
    option.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
    int lines = 0;
    for (QTextBlock block = document()->begin(); block.isValid() && lines < kMost; block = block.next()) {
      QTextLayout layout(block.text(), font());
      layout.setTextOption(option);
      layout.beginLayout();
      for (QTextLine line = layout.createLine(); line.isValid(); line = layout.createLine()) {
        line.setLineWidth(std::max(1, width - round.left() - round.right() - 2 * margin));
        ++lines;
      }
      layout.endLayout();
    }
    return std::clamp(lines, 1, kMost) * fontMetrics().lineSpacing() + 2 * margin + round.top() + round.bottom() + metrics::hairline;
  }
  [[nodiscard]] QSize sizeHint() const override { return {QPlainTextEdit::sizeHint().width(), heightForWidth(width())}; }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, fontMetrics().lineSpacing()}; }

 private:
  static constexpr int kMost = 8;
};

/// Where a setting is turned back, as the settings window has it: "Settings ▸ General ▸ Editing
/// and selection ▸ “Ask before deleting or clearing”", from its key.
QString setting_place(const QString& key) {
  if (key.contains(QChar(0x203a)) || key.contains(QChar(0x25b8))) return key;  // already a place
  const QString settings_word = QObject::tr("Settings");
  if (ThemeManager* themes = ThemeManager::instance()) {
    if (const settings::Spec* spec = themes->store().registry().find(key.toStdString())) {
      const settings::Place where = settings::place(*spec);
      return QStringLiteral("%1 \u25b8 %2 \u25b8 %3 \u25b8 \u201c%4\u201d")
          .arg(settings_word, QString::fromUtf8(where.section->title.data(), static_cast<qsizetype>(where.section->title.size())),
               QString::fromUtf8(where.page->title.data(), static_cast<qsizetype>(where.page->title.size())),
               QString::fromStdString(settings::title(*spec)));
    }
  }
  return settings_word + QStringLiteral(" \u25b8 ") + key;
}

/// The tick and, under it, where to turn it back.
QCheckBox* add_tick(QWidget* parent, QBoxLayout* into, const QString& tick, const QString& setting, bool ticked) {
  auto* column = new QVBoxLayout;
  column->setSpacing(0);
  auto* box = new QCheckBox(tick, parent);
  box->setChecked(ticked);
  column->addWidget(box);
  if (!setting.isEmpty()) {
    QLabel* where = quiet_label(setting_place(setting), parent);
    where->setObjectName(QStringLiteral("TickSetting"));
    // Under the tick's words, past its box.
    QStyleOptionButton opt;
    opt.initFrom(box);
    where->setIndent(box->style()->subElementRect(QStyle::SE_CheckBoxContents, &opt, box).left());
    column->addWidget(where);
  }
  into->addLayout(column);
  return box;
}

}  // namespace

// --- Toasts -------------------------------------------------------------------------------

void keep_notifications(TaskRegistry* tasks) { g_kept = tasks; }

TaskRegistry* kept_notifications() { return g_kept; }

void notify(QWidget* where, const QString& text, Tone tone, Note note) {
  const QString what = text.section(QLatin1Char('\n'), 0, 0);  // the toast has why on the line under it
  QWidget* seen = seen_from(where);
  QPointer<QWidget> window = seen != nullptr ? seen->window() : QApplication::activeWindow();
  QString action = note.action;
  std::function<void()> act = note.act;
  if (note.undo) {
    action = QObject::tr("Undo");
    act = note.undo;
  } else if (action.isEmpty() && !note.details.isEmpty()) {
    action = QObject::tr("Details");
    act = [window, what, details = note.details, tone] {
      Ask a;
      a.kind = tone == Tone::Error ? AskKind::Error : AskKind::Warning;
      a.title = what;
      a.details = details;
      a.details_open = true;
      a.cancel = QObject::tr("Close");
      a.width = AskWidth::Medium;
      (void)ask(window, a);
    };
  }
  if (window != nullptr) {
    Toast* up = Toast::pop(window, text, tone, action, act);
    if (up != nullptr && !note.also.isEmpty() && note.also_act) up->add_action(note.also, note.also_act);
  }
  if (g_kept != nullptr && (tone == Tone::Error || tone == Tone::Warning)) {
    Task task;
    task.kind = TaskKind::Other;
    task.title = what.toStdString();
    task.state = TaskState::Running;
    // The same once more: one row that says how often, not a row each.
    const std::string details = note.details.toStdString();
    for (const Task* t : g_kept->tasks()) {
      if (t->kind != TaskKind::Other || !is_over(t->state) || t->title != task.title || t->result != details) continue;
      task.times = t->times + 1;
      g_kept->dismiss(t->id);
      break;
    }
    task.warned = tone == Tone::Warning;
    task.action = note.undo ? std::string() : action.toStdString();
    TaskRegistry::Controls controls;
    if (!note.undo) controls.act = act;
    const TaskRegistry::Id id = g_kept->add(std::move(task), std::move(controls));
    g_kept->finish(id, tone == Tone::Error ? TaskState::Failed : TaskState::Succeeded, details);
  }
}

void notify_error(QWidget* where, const QString& text, const QString& details, Note note) {
  if (note.details.isEmpty()) note.details = details;
  notify(where, text, Tone::Error, std::move(note));
}

void notify_refusal(QWidget* where, const QString& text) {
  if (QWidget* window = where != nullptr ? where->window() : QApplication::activeWindow()) Toast::pop(window, text, Tone::Warning, {}, {});
}

// --- Why it failed ------------------------------------------------------------------------

QString plain_cause(const QString& raw) {
  const auto has = [&raw](const char* words) { return raw.contains(QLatin1String(words), Qt::CaseInsensitive); };
  // The project's files held while an archive of it is written ("Tiny is being archived").
  static const QRegularExpression archived(QStringLiteral(R"(^(.+) is being archived$)"));
  if (const QRegularExpressionMatch m = archived.match(raw); m.hasMatch()) return QObject::tr("%1 is being archived: try again when it's done.").arg(m.captured(1));
  // Open elsewhere: in another window of this Geryon, or in Ghidra, whose lock says who.
  if (has("already open for writing in Geryon")) return QObject::tr("It's open in another Geryon window.");
  static const QRegularExpression locked(QStringLiteral(R"(locked by ([^@\s]+)@(\S+))"));
  if (const QRegularExpressionMatch m = locked.match(raw); m.hasMatch()) return QObject::tr("Ghidra has it open (%1 on %2).").arg(m.captured(1), m.captured(2));
  static const QRegularExpression in_use(QStringLiteral(R"(in use by (\S+))"));
  if (const QRegularExpressionMatch m = in_use.match(raw); m.hasMatch()) {
    if (m.captured(1) == QLatin1String("<Unknown>")) return QObject::tr("It's open for editing in Ghidra or another Geryon window.");
    return QObject::tr("%1 has it open for editing, in Ghidra or another Geryon window.").arg(m.captured(1));
  }
  if (has("lock is held by another process") || has("open for writing elsewhere")) return QObject::tr("Ghidra or another Geryon window has it open.");
  // The disk, and what the system allows.
  if (has("No space left on device") || has("Disk quota exceeded") || has("disk full")) return QObject::tr("The disk is full.");
  if (has("Read-only file system")) return QObject::tr("The disk is read-only.");
  if (has("the project is open read-only")) return QObject::tr("The project is open read-only.");
  if (has("Permission denied") || has("Operation not permitted")) {
    if (has("cannot open ") || has("can't read") || has("cannot read")) return QObject::tr("You don't have permission to read it.");
    return QObject::tr("You don't have permission to write there.");
  }
  if (has("Too many open files")) return QObject::tr("Too many files are open at once: closing some programs may help.");
  if (has("Cannot allocate memory") || has("bad_alloc") || has("out of memory")) return QObject::tr("There isn't enough memory.");
  // The Ghidra install the languages are read from.
  if (has("no supported Ghidra install found") || has("no Ghidra install")) return QObject::tr("No Ghidra install was found, and Geryon reads processor languages from one.");
  if (has("install_dir points at") || has("GHIDRA_INSTALL_DIR points at")) return QObject::tr("The Ghidra install Geryon is set to use isn't there, or isn't a Ghidra install.");
  if (has("is older than the minimum supported")) return QObject::tr("That Ghidra is older than the oldest release Geryon supports.");
  if (has("no compatibility profile")) return QObject::tr("Geryon doesn't support that Ghidra release yet.");
  // What a file holds.
  if (has("saved by a newer Ghidra")) return QObject::tr("A newer Ghidra saved it, so this Geryon only reads it.");
  if (has("a newer Ghidra wrote it") || has("newer Geryon") || has("newer ChangeSet")) return QObject::tr("A newer version wrote it, in a format this Geryon can't read.");
  if (has("not a Ghidra buffer file") || has("not a packed database") || has("bad packed-item magic") || has("too small to be a buffer file") ||
      has("isn't a Ghidra project archive")) {
    return QObject::tr("It isn't a Ghidra file, or it's damaged.");
  }
  if (has("corrupt") || has("CRC mismatch")) return QObject::tr("The file is damaged.");
  // Gone, or a name that's taken.
  if (has("No such file or directory") || has("no Ghidra project at") || has("Item not found") || has("folder not found")) {
    return QObject::tr("It isn't there any more: it was moved or deleted.");
  }
  if (has("already exists") || has("File exists") || has("is in the project already") || has("There is already a project")) return QObject::tr("That name is taken.");
  return {};
}

QString plain_cause(const Error& error) {
  const QString raw = QString::fromStdString(error.message);
  if (QString why = plain_cause(raw); !why.isEmpty()) return why;
  // Words that say little alone: a file read cut short; a refusal to change what's read-only,
  // whose message is the reason it's read-only.
  if (error.code == Errc::Parse && raw.contains(QLatin1String("truncated"))) return QObject::tr("The file is damaged.");
  if (error.code == Errc::PermissionDenied && !raw.isEmpty()) return QObject::tr("It's read-only here.");
  return {};
}

bool about_ghidra_install(const QString& raw) {
  for (const char* words : {"no supported Ghidra install found", "no Ghidra install", "install_dir points at", "GHIDRA_INSTALL_DIR points at", "is older than the minimum supported",
                            "no compatibility profile"}) {
    if (raw.contains(QLatin1String(words), Qt::CaseInsensitive)) return true;
  }
  return false;
}

QString unwritable_cause(const QString& path) {
  const QFileInfo file(path);
  const QFileInfo folder(file.absolutePath());
  if (!folder.isDir()) return QObject::tr("There's no such folder.");
  const QStorageInfo disk(folder.absoluteFilePath());
  if (disk.isValid() && disk.isReadOnly()) return QObject::tr("The disk is read-only.");
  if (!folder.isWritable() || (file.exists() && !file.isWritable())) return QObject::tr("You don't have permission to write there.");
  if (disk.isValid() && disk.bytesAvailable() == 0) return QObject::tr("The disk is full.");
  return {};
}

QString write_cause(const QString& raw, const QString& path) {
  QString why = plain_cause(raw);
  if (why.isEmpty()) why = unwritable_cause(path);
  return why;
}

Note folder_note(const QString& file) {
  Note note;
  note.action = QObject::tr("Show in Folder");
  note.act = [folder = QFileInfo(file).absolutePath()] { QDesktopServices::openUrl(QUrl::fromLocalFile(folder)); };
  return note;
}

Note retry_note(QObject* owner, std::function<void()> again) {
  Note note;
  note.action = QObject::tr("Retry");
  note.act = [guard = QPointer<QObject>(owner), again = std::move(again)] {
    if (guard != nullptr && again) again();
  };
  return note;
}

void notify_failure(QWidget* where, const QString& what, const QString& why, const QString& raw, Note note, bool keep) {
  where = seen_from(where);
  if (why.isEmpty() && keep) return notify_error(where, what, raw, std::move(note));
  QPointer<QWidget> window = where != nullptr ? where->window() : QApplication::activeWindow();
  const QString kept = why.isEmpty() ? raw : raw.isEmpty() ? why : why + QStringLiteral("\n\n") + raw;
  if (note.action.isEmpty() && !note.undo) {
    // Details: the error card, the why as its body and the raw message folded open under it.
    note.action = QObject::tr("Details");
    note.act = [window, what, why, raw] {
      Ask a;
      a.kind = AskKind::Error;
      a.title = what;
      a.body = why.toHtmlEscaped();
      a.details = raw;
      a.details_open = true;
      a.cancel = QObject::tr("Close");
      a.width = raw.isEmpty() ? AskWidth::Small : AskWidth::Medium;
      (void)ask(window, a);
    };
  }
  note.details = kept;
  const QString said = why.isEmpty() ? what : what + QLatin1Char('\n') + why;
  if (keep) return notify(where, said, Tone::Error, std::move(note));
  if (window != nullptr) Toast::pop(window, said, Tone::Error, note.action, note.act);
}

// --- The card -----------------------------------------------------------------------------

Answered ask(QWidget* parent, const Ask& a) {
  // With Details it's as wide folded as open, so the words over them stay where they are.
  Card card(asked_over(parent), a.kind, a.details.isEmpty() ? a.width : std::max(a.width, AskWidth::Medium), a.title);
  QVBoxLayout* text = card.head(true, a.icon);
  if (!a.body.isEmpty()) text->addWidget(text_label(a.body, TextRole::Body, card.main(), true));
  QVBoxLayout* under = nullptr;
  const auto below = [&] { return under != nullptr ? under : under = card.under(true); };
  if (!a.chips.isEmpty()) {
    auto* chips = new QHBoxLayout;
    chips->setSpacing(space(Space::XS));
    for (const QString& c : a.chips) chips->addWidget(new Chip(c, Tone::Neutral, card.main()));
    chips->addStretch();
    below()->addLayout(chips);
  }
  if (!a.details.isEmpty()) {
    QWidget* fold = details_fold(a.details_title, a.details, a.details_open, card.main());
    below()->addWidget(fold);
    QObject::connect(fold->findChild<QPushButton*>(QStringLiteral("CardDetailsToggle")), &QPushButton::toggled, &card, [&card] { card.adjustSize(); });
  }
  if (a.content != nullptr) {
    a.content->setParent(card.main());
    below()->addWidget(a.content);
  }
  // Choices as rows.
  auto* group = new QButtonGroup(&card);
  std::vector<QFrame*> frames;
  for (std::size_t i = 0; i < a.rows.size(); ++i) {
    auto* frame = new QFrame(card.main());
    frame->setObjectName(QStringLiteral("AskRow"));
    auto* lay = new QVBoxLayout(frame);
    lay->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
    lay->setSpacing(0);
    auto* radio = new QRadioButton(a.rows[i].title, frame);
    set_text_role(radio, TextRole::Strong);
    group->addButton(radio, static_cast<int>(i));
    lay->addWidget(radio);
    if (!a.rows[i].consequence.isEmpty()) {
      QLabel* consequence = quiet_label(a.rows[i].consequence, frame);
      QStyleOptionButton opt;
      opt.initFrom(radio);
      consequence->setIndent(radio->style()->subElementRect(QStyle::SE_RadioButtonContents, &opt, radio).left());
      lay->addWidget(consequence);
    }
    below()->addWidget(frame);
    frames.push_back(frame);
  }
  // The tick: in the body with where to turn it back, else on the footer's left.
  QCheckBox* tick = nullptr;
  if (!a.tick.isEmpty()) {
    tick = !a.tick_setting.isEmpty() ? add_tick(card.main(), below(), a.tick, a.tick_setting, a.ticked)
                                     : add_tick(card.main(), card.foot(), a.tick, {}, a.ticked);
  }
  Answered out;
  QPushButton* lose = nullptr;
  if (!a.lose.isEmpty()) {
    lose = new CapButton(a.lose, card.main());
    set_kind(lose, ButtonKind::Lose);
    card.foot()->addWidget(lose);
  }
  QPushButton* other = nullptr;
  if (!a.other.isEmpty()) {
    other = new CapButton(a.other, card.main());
    other->setProperty("quiet", true);
    card.foot()->addWidget(other);
  }
  card.foot()->addStretch();
  auto* cancel = new CapButton(!a.cancel.isEmpty() ? a.cancel : a.accept.isEmpty() ? QObject::tr("Close") : QObject::tr("Cancel"), card.main());
  card.foot()->addWidget(cancel);
  CapButton* accept = nullptr;
  if (!a.accept.isEmpty()) {
    accept = new CapButton(a.accept, card.main());
    card.foot()->addWidget(accept);
  }
  bool enter_cancels = a.enter_cancels || a.kind == AskKind::Destructive || accept == nullptr;
  // The button Enter takes shows it, and has the focus.
  const auto mark_enter = [&] {
    cancel->set_caps(enter_cancels ? QStringList{QObject::tr("Enter")} : QStringList());
    if (accept != nullptr) accept->set_caps(enter_cancels ? QStringList() : QStringList{QObject::tr("Enter")});
    QPushButton* taker = enter_cancels ? static_cast<QPushButton*>(cancel) : accept;
    taker->setFocus();
    card.setProperty("enter", taker->text());
  };
  const auto style_accept = [&](bool red) {
    if (accept == nullptr) return;
    if (red) set_kind(accept, ButtonKind::Danger);
    else if (a.kind == AskKind::Assistant) set_kind(accept, ButtonKind::Ai);
    else set_primary(accept);
  };
  const auto chosen = [&](int i) {
    for (std::size_t n = 0; n < frames.size(); ++n) {
      frames[n]->setProperty("chosen", static_cast<int>(n) == i);
      repolish(frames[n]);
    }
    const bool in = i >= 0 && static_cast<std::size_t>(i) < a.rows.size();
    const bool red_row = in && a.rows[static_cast<std::size_t>(i)].red;
    if (accept != nullptr) accept->setText(in && !a.rows[static_cast<std::size_t>(i)].accept.isEmpty() ? a.rows[static_cast<std::size_t>(i)].accept : a.accept);
    style_accept(a.kind == AskKind::Destructive || red_row);
    enter_cancels = a.enter_cancels || a.kind == AskKind::Destructive || red_row || accept == nullptr;
    mark_enter();
  };
  if (!a.rows.empty()) {
    const int first = std::clamp(a.row, 0, static_cast<int>(a.rows.size()) - 1);
    group->button(first)->setChecked(true);
    QObject::connect(group, &QButtonGroup::idClicked, &card, chosen);
    chosen(first);
  } else {
    style_accept(a.kind == AskKind::Destructive);
    mark_enter();
  }
  QObject::connect(cancel, &QPushButton::clicked, &card, &QDialog::reject);
  if (accept != nullptr) {
    QObject::connect(accept, &QPushButton::clicked, &card, [&] {
      out.answer = Answer::Accept;
      card.accept();
    });
  }
  if (lose != nullptr) {
    QObject::connect(lose, &QPushButton::clicked, &card, [&] {
      out.answer = Answer::Lose;
      card.accept();
    });
  }
  if (other != nullptr) {
    QObject::connect(other, &QPushButton::clicked, &card, [&] {
      out.answer = Answer::Other;
      card.accept();
    });
  }
  card.set_enter([&] {
    if (enter_cancels) return card.reject();
    if (accept->isEnabled()) accept->click();
  });
  if (a.wire) a.wire(accept);
  if (card.run() != QDialog::Accepted) out.answer = Answer::Cancel;
  out.row = group->checkedId();
  out.ticked = tick != nullptr && tick->isChecked();
  return out;
}

void show_error_card(QWidget* parent, const QString& title, const QString& why, const QString& details) {
  Ask a;
  a.kind = AskKind::Error;
  a.title = title;
  a.body = why.toHtmlEscaped();
  a.details = details;
  a.cancel = QObject::tr("Close");
  a.width = details.isEmpty() ? AskWidth::Small : AskWidth::Medium;
  (void)ask(parent, a);
}

// --- One value ----------------------------------------------------------------------------

namespace {

/// Ctrl+Enter in a field of several lines, where Enter is a new one.
class CtrlEnter final : public QObject {
 public:
  CtrlEnter(QObject* parent, std::function<void()> take) : QObject(parent), take_(std::move(take)) {}

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() != QEvent::KeyPress) return QObject::eventFilter(watched, event);
    const auto* key = static_cast<QKeyEvent*>(event);
    if ((key->key() != Qt::Key_Return && key->key() != Qt::Key_Enter) || (key->modifiers() & Qt::ControlModifier) == 0) return QObject::eventFilter(watched, event);
    take_();
    return true;
  }

 private:
  std::function<void()> take_;
};

/// The prompt's card around a field: title, the subject quiet under it, the field, the hint
/// (or why the value won't do, red, with a mark), Cancel and the act.
struct PromptCard {
  Card card;
  QWidget* field = nullptr;
  QLabel* mark = nullptr;
  QLabel* hint = nullptr;
  CapButton* accept = nullptr;
  QString hint_text;
  QString accept_text;
  bool enter_waits = false;
  QStringList caps{QObject::tr("Enter")};  ///< what takes it

  PromptCard(QWidget* parent, const Prompt& p) : card(asked_over(parent), p.kind, p.width, p.title) {
    QVBoxLayout* text = card.head(false, nullptr);
    if (!p.subject.isEmpty()) text->addWidget(quiet_label(p.subject, card.main()));
  }

  QVBoxLayout* field_box() { return card.under(false); }

  void finish(QVBoxLayout* box, QWidget* input, const Prompt& p) {
    field = input;
    hint_text = p.hint;
    auto* row = new QHBoxLayout;
    row->setSpacing(space(Space::XS));
    mark = new QLabel(card.main());
    set_label_icon(mark, "triangle-alert", icon_px(IconSize::Chip), "ui.error");
    mark->setVisible(false);
    row->addWidget(mark, 0, Qt::AlignTop);
    hint = text_label(p.hint, TextRole::Small, card.main());
    hint->setObjectName(QStringLiteral("PromptHint"));
    hint->setAlignment(Qt::AlignLeft | Qt::AlignTop);
    seat_mark(mark, hint);
    row->addWidget(hint, 1);
    box->addLayout(row);
    if (p.check || p.live) {
      // Its line is there before it has something to say: the card stays the size it is.
      QSizePolicy kept = hint->sizePolicy();
      kept.setRetainSizeWhenHidden(true);
      hint->setSizePolicy(kept);
      keep_room();
    }
    hint->setVisible(!p.hint.isEmpty());
    if (p.multiline) caps = {QObject::tr("Ctrl"), QObject::tr("Enter")};  // Enter alone is a new line
    card.foot()->addStretch();
    auto* cancel = new CapButton(QObject::tr("Cancel"), card.main());
    card.foot()->addWidget(cancel);
    accept_text = !p.accept.isEmpty() ? p.accept : QObject::tr("OK");
    accept = new CapButton(accept_text, card.main());
    set_primary(accept);
    accept->set_caps(caps);
    card.foot()->addWidget(accept);
    QObject::connect(cancel, &QPushButton::clicked, &card, &QDialog::reject);
    QObject::connect(accept, &QPushButton::clicked, &card, &QDialog::accept);
    card.set_enter([this] {
      if (accept->isEnabled() && !enter_waits) card.accept();
    });
    card.setProperty("enter", accept->text());
  }

  /// Shows why the value won't do in place of the hint, and holds the button. `held` holds it
  /// with nothing to say (an empty field); `live` is what follows a good value.
  void judge(const QString& why, bool held = false, const PromptLive& live = {}) {
    const bool bad = !why.isEmpty();
    accept->setEnabled(!bad && !held && !live.hold);
    hint->setProperty("error", bad);
    field->setProperty("error", bad);
    hint->setText(bad ? why : !live.note.isEmpty() ? live.note : hint_text);
    hint->setVisible(!hint->text().isEmpty());
    mark->setVisible(bad);
    keep_room();
    repolish(hint);
    repolish(field);
    accept->setText(!bad && !live.accept.isEmpty() ? live.accept : accept_text);
    enter_waits = !bad && live.red;
    set_kind(accept, enter_waits ? ButtonKind::Danger : ButtonKind::Primary);
    accept->set_caps(enter_waits ? QStringList() : caps);
    card.setProperty("enter", enter_waits ? QString() : accept->text());
  }

  /// The hint's line keeps the most room it has needed: the card, and the buttons under the
  /// pointer, stay where they are as what it says changes.
  void keep_room() {
    const int wide = card.main()->width() - 2 * space(Space::XL) - (mark->isHidden() ? 0 : mark->sizeHint().width() + space(Space::XS));
    hint->setMinimumHeight(std::max(hint->minimumHeight(), hint->heightForWidth(wide)));
  }

  /// Judges `v`: empty, the check, then what follows it.
  void judge_value(const Prompt& p, const QString& v, bool empty) {
    const QString why = !empty && p.check ? p.check(v) : QString();
    judge(why, empty, why.isEmpty() && !empty && p.live ? p.live(v) : PromptLive{});
  }
};

}  // namespace

std::optional<QString> prompt(QWidget* parent, const Prompt& p) {
  PromptCard pc(parent, p);
  QVBoxLayout* box = pc.field_box();
  QLineEdit* line = nullptr;
  QPlainTextEdit* lines = nullptr;
  if (p.multiline) {
    lines = new QPlainTextEdit(p.value, pc.card.main());
    lines->setObjectName(QStringLiteral("PromptField"));
    lines->setPlaceholderText(p.placeholder);
    lines->setMinimumHeight(5 * lines->fontMetrics().lineSpacing());
    box->addWidget(lines);
  } else {
    line = new QLineEdit(p.value, pc.card.main());
    line->setObjectName(QStringLiteral("PromptField"));
    line->setPlaceholderText(p.placeholder);
    if (p.password) line->setEchoMode(QLineEdit::Password);
    if (!p.completions.isEmpty()) new Completions(line, p.completions, p.suggestions ? Completions::Takes::Anything : Completions::Takes::Listed);
    box->addWidget(line);
  }
  pc.finish(box, line != nullptr ? static_cast<QWidget*>(line) : lines, p);
  if (lines != nullptr) {
    lines->installEventFilter(new CtrlEnter(lines, [&pc] {
      if (pc.accept->isEnabled() && !pc.enter_waits) pc.card.accept();
    }));
  }
  const auto value = [&] { return line != nullptr ? line->text() : lines->toPlainText(); };
  const auto recheck = [&] {
    const QString v = value();
    pc.judge_value(p, v, !p.allow_empty && v.trimmed().isEmpty());
  };
  if (line != nullptr) {
    QObject::connect(line, &QLineEdit::textChanged, &pc.card, recheck);
    if (p.select_all) line->selectAll();
    else line->deselect();
    line->setFocus();
  } else {
    QObject::connect(lines, &QPlainTextEdit::textChanged, &pc.card, recheck);
    if (p.select_all) lines->selectAll();
    lines->setFocus();
  }
  recheck();
  if (pc.card.run() != QDialog::Accepted) return std::nullopt;
  return value();
}

std::optional<std::int64_t> prompt_number(QWidget* parent, const Prompt& p, std::int64_t value, std::int64_t min, std::int64_t max, std::int64_t step) {
  constexpr std::int64_t kLow = std::numeric_limits<int>::min();
  constexpr std::int64_t kHigh = std::numeric_limits<int>::max();
  PromptCard pc(parent, p);
  QVBoxLayout* box = pc.field_box();
  auto* spin = new QSpinBox(pc.card.main());
  spin->setObjectName(QStringLiteral("PromptField"));
  spin->setRange(static_cast<int>(std::clamp(min, kLow, kHigh)), static_cast<int>(std::clamp(max, kLow, kHigh)));
  spin->setSingleStep(static_cast<int>(std::clamp<std::int64_t>(step, 1, kHigh)));
  spin->setValue(static_cast<int>(std::clamp(value, kLow, kHigh)));
  box->addWidget(spin);
  pc.finish(box, spin, p);
  if (p.check || p.live) {
    const auto recheck = [&] { pc.judge_value(p, QString::number(spin->value()), false); };
    QObject::connect(spin, &QSpinBox::valueChanged, &pc.card, recheck);
    recheck();
  }
  spin->selectAll();
  spin->setFocus();
  if (pc.card.run() != QDialog::Accepted) return std::nullopt;
  return spin->value();
}

std::optional<std::pair<QString, QString>> prompt_pair(QWidget* parent, const Prompt& p, const PromptField& first, const PromptField& second) {
  PromptCard pc(parent, p);
  QVBoxLayout* box = pc.field_box();
  const std::array<const PromptField*, 2> fields{&first, &second};
  std::array<QLineEdit*, 2> lines{};
  for (std::size_t i = 0; i < fields.size(); ++i) {
    const PromptField& f = *fields[i];
    auto* line = new QLineEdit(f.value, pc.card.main());
    line->setObjectName(QStringLiteral("PromptField"));
    line->setPlaceholderText(f.placeholder);
    if (!f.completions.isEmpty()) new Completions(line, f.completions);
    if (!f.label.isEmpty()) {
      QLabel* label = quiet_label(f.label, pc.card.main());
      label->setBuddy(line);
      box->addWidget(label);
    }
    box->addWidget(line);
    lines[i] = line;
  }
  pc.finish(box, lines[0], p);
  // Each field by its own check; the first refusal is said under both, and only the field it's
  // about is marked.
  const auto recheck = [&] {
    QString why;
    bool held = false;
    std::array<bool, 2> bad{};
    for (std::size_t i = 0; i < lines.size(); ++i) {
      const QString v = lines[i]->text();
      const bool blank = v.trimmed().isEmpty();
      const QString own = !blank && fields[i]->check ? fields[i]->check(v) : QString();
      held = held || (blank && !p.allow_empty);
      bad[i] = !own.isEmpty();
      if (why.isEmpty()) why = own;
    }
    pc.judge(why, held);
    for (std::size_t i = 0; i < lines.size(); ++i) {
      lines[i]->setProperty("error", bad[i]);
      repolish(lines[i]);
    }
  };
  for (QLineEdit* line : lines) QObject::connect(line, &QLineEdit::textChanged, &pc.card, recheck);
  if (p.select_all) lines[0]->selectAll();
  else lines[0]->deselect();
  lines[0]->setFocus();
  recheck();
  if (pc.card.run() != QDialog::Accepted) return std::nullopt;
  return std::pair{lines[0]->text(), lines[1]->text()};
}

// --- One of a list ------------------------------------------------------------------------

namespace {

constexpr int kIndexRole = Qt::UserRole + 4;

/// Keys and what they do, as the bottom of a pick says them ("↑ ↓ move  Enter go").
class KeyHints final : public QWidget {
 public:
  KeyHints(std::vector<std::pair<QStringList, QString>> hints, QWidget* parent) : QWidget(parent), hints_(std::move(hints)) {}

  [[nodiscard]] QSize sizeHint() const override {
    const QFont small = caps_font(font());
    const QFontMetrics fm(small);
    double w = 0;
    for (const auto& [caps, words] : hints_) w += key_caps_size(caps, small).width() + space(Space::XS) + fm.horizontalAdvance(words) + space(Space::M);
    return {static_cast<int>(std::ceil(w)), fm.height() + space(Space::S)};
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QFont small = caps_font(font());
    const QFontMetrics fm(small);
    double x = width() - sizeHint().width() + space(Space::M);
    for (const auto& [caps, words] : hints_) {
      const QSizeF size = key_caps_size(caps, small);
      paint_key_caps(p, QPointF(x, (height() - size.height()) / 2), size.height() - 1, caps, small, token("ui.raised", this, QPalette::Button),
                     token("ui.control_border", this, QPalette::Mid), token("ui.status_text", this, QPalette::Text));
      x += size.width() + space(Space::XS);
      p.setFont(small);
      p.setPen(token("ui.secondary_text", this, QPalette::Text));
      p.drawText(QRectF(x, 0, fm.horizontalAdvance(words) + 1, height()), Qt::AlignVCenter | Qt::AlignLeft, words);
      x += fm.horizontalAdvance(words) + space(Space::M);
    }
  }

 private:
  std::vector<std::pair<QStringList, QString>> hints_;
};

}  // namespace

std::optional<int> pick(QWidget* parent, const Pick& spec) {
  Card card(asked_over(parent), AskKind::Question, AskWidth::Medium, spec.title);
  // A bar, not a question: the title small and quiet beside its icon, no close button.
  auto* head = new QHBoxLayout;
  head->setSpacing(space(Space::S));
  QVBoxLayout* box = card.under(false);
  auto* glyph = new QLabel(card.main());
  set_label_icon(glyph, spec.icon != nullptr ? spec.icon : "list", icon_px(IconSize::Row), "ui.secondary_text");
  head->addWidget(glyph);
  QLabel* title = text_label(spec.title, TextRole::Body, card.main());
  title->setObjectName(QStringLiteral("PickTitle"));
  title->setProperty("quiet", true);
  head->addWidget(title, 1);
  box->addLayout(head);
  auto* field = new QLineEdit(card.main());
  field->setObjectName(QStringLiteral("PickField"));
  field->setPlaceholderText(!spec.placeholder.isEmpty() ? spec.placeholder : QObject::tr("Filter…"));
  field->addAction(icon("search", "ui.placeholder_text"), QLineEdit::LeadingPosition);
  box->addWidget(field);
  QListWidget* list = finder_list(card.main());
  list->setObjectName(QStringLiteral("PickList"));
  box->addWidget(list);
  QCheckBox* tick = nullptr;
  if (!spec.tick.isEmpty()) {
    tick = new QCheckBox(spec.tick, card.main());
    tick->setObjectName(QStringLiteral("PickTick"));
    tick->setChecked(spec.ticked != nullptr && *spec.ticked);
    box->addWidget(tick);
  }
  auto* count = quiet_label(QString(), card.main());
  count->setObjectName(QStringLiteral("PickCount"));
  card.foot()->addWidget(count, 1);
  card.foot()->addWidget(new KeyHints({{{QStringLiteral("↑"), QStringLiteral("↓")}, QObject::tr("move")}, {{QObject::tr("Enter")}, !spec.go.isEmpty() ? spec.go : QObject::tr("go")}},
                                      card.main()));
  const int total = static_cast<int>(spec.rows.size());
  int row_h = 0;  // of a row, once there's been one
  std::optional<int> out;
  const auto refill = [&] {
    const QString typed = field->text().trimmed();
    list->clear();
    const auto add = [&](const PickRow& from, int index, const QList<int>& matched) {
      FinderRow row;
      row.title = from.title;
      row.quiet = from.quiet;
      if (from.path || from.quiet.contains(QLatin1Char('/'))) row.quiet_cut = Qt::ElideMiddle;  // a path's end is what tells two rows apart
      row.trail = from.trail;
      row.kind = from.kind;
      row.code = spec.code;
      if (spec.code) row.tail = name_tail(row.title);
      row.matched = matched;
      if (typed.isEmpty() && list->count() < 9) row.keys = {QString::number(list->count() + 1)};  // its key, while nothing's typed
      add_finder_row(*list, row)->setData(kIndexRole, index);
    };
    // The row made from the typed text, first or last.
    const PickRow offered = spec.offer ? spec.offer(typed) : PickRow{};
    const auto add_offered = [&] {
      if (!offered.title.isEmpty()) add(offered, total, {});
    };
    if (!spec.offer_last) add_offered();
    const int before = list->count();
    // What fits, in the rows' order, or the best first once something is typed.
    std::vector<std::pair<int, RowFit>> fits;
    for (int i = 0; i < total; ++i) {
      const PickRow& row = spec.rows[static_cast<std::size_t>(i)];
      if (typed.isEmpty()) fits.emplace_back(i, RowFit{});
      else if (auto fit = fit_row(typed, row.title, row.quiet + QLatin1Char(' ') + row.trail); fit && !fit->loose) fits.emplace_back(i, *std::move(fit));
    }
    std::ranges::stable_sort(fits, std::greater<>{}, [](const auto& f) { return f.second.score; });
    for (const auto& [i, fit] : fits) add(spec.rows[static_cast<std::size_t>(i)], i, fit.matched);
    const int matched = list->count() - before;
    if (spec.offer_last) add_offered();
    line_up_quiet(*list);
    int lit = 0;
    for (int n = 0; n < list->count(); ++n) {
      if (list->item(n)->data(kIndexRole).toInt() == spec.current) lit = n;
    }
    if (list->count() > 0) list->setCurrentRow(typed.isEmpty() ? lit : 0);
    if (!spec.footer.isEmpty() && typed.isEmpty()) count->setText(spec.footer);
    else {
      const QString all = spec.what.isEmpty() ? number_text(total) : count_text(total, spec.what.toUtf8().constData());
      count->setText(matched == static_cast<int>(total) ? all : QObject::tr("%1 of %2").arg(number_text(matched), all));
    }
    if (list->count() > 0) row_h = std::max(row_h, list->sizeHintForRow(0));
    list->setFixedHeight(std::clamp(list->count(), 1, 10) * std::max(row_h, row_height(Density::Comfortable)) + 2 * list->frameWidth());
    card.adjustSize();
  };
  const auto take = [&](QListWidgetItem* item) {
    if (item == nullptr) return;
    out = item->data(kIndexRole).toInt();
    if (tick != nullptr && spec.ticked != nullptr) *spec.ticked = tick->isChecked();
    card.accept();
  };
  QObject::connect(field, &QLineEdit::textChanged, &card, refill);
  QObject::connect(list, &QListWidget::itemClicked, &card, take);
  card.set_enter([&] { take(list->currentItem()); });
  card.setProperty("enter", QString());
  // The field keeps the keys: arrows move in the list, digits pick while nothing's typed.
  struct Keys final : QObject {
    std::function<bool(QKeyEvent*)> handle;
    bool eventFilter(QObject*, QEvent* e) override { return e->type() == QEvent::KeyPress && handle(static_cast<QKeyEvent*>(e)); }
  };
  auto* keys = new Keys;
  keys->setParent(&card);
  keys->handle = [&](QKeyEvent* e) {
    if (move_in_finder_list(*list, e->key())) return true;
    if (field->text().isEmpty() && e->key() >= Qt::Key_1 && e->key() <= Qt::Key_9 && e->modifiers() == Qt::NoModifier) {
      take(list->item(e->key() - Qt::Key_1));
      return true;
    }
    return false;
  };
  field->installEventFilter(keys);
  card.installEventFilter(keys);  // keys sent to the card itself
  field->setText(spec.text);  // refills
  if (spec.text.isEmpty()) refill();
  field->setFocus();
  if (card.run() != QDialog::Accepted) return std::nullopt;
  return out;
}

// --- A picker dialog ----------------------------------------------------------------------

namespace {

constexpr int kChoicesRole = Qt::UserRole + 6;
constexpr int kChoiceRole = Qt::UserRole + 7;
constexpr int kNowRole = Qt::UserRole + 8;
constexpr int kFaintRole = Qt::UserRole + 9;

/// A picker's cells: the first column in the accent, code columns in the code face, the last
/// column's choices as chips (the chosen one outlined, the one in use marked "now"). A row that
/// can't be taken is quiet.
class PickerDelegate final : public QStyledItemDelegate {
 public:
  PickerDelegate(std::vector<PickerColumn> columns, QObject* parent) : QStyledItemDelegate(parent), columns_(std::move(columns)) {}

  /// The chips' boxes in a cell, for painting and for clicks.
  [[nodiscard]] std::vector<QRectF> chip_boxes(const QStyleOptionViewItem& opt, const QStringList& chips, int now) const {
    const QFont small = caps_font(opt.font);
    const QFontMetrics fm(small);
    std::vector<QRectF> boxes;
    double x = opt.rect.left() + space(Space::S);
    const double h = fm.height() + space(Space::XS) * 1.5;
    for (int i = 0; i < chips.size(); ++i) {
      const double w = fm.horizontalAdvance(chip_text(chips[i], i == now)) + 2 * space(Space::S);
      boxes.emplace_back(x, opt.rect.top() + (opt.rect.height() - h) / 2, w, h);
      x += w + space(Space::XS);
    }
    return boxes;
  }

  [[nodiscard]] static QString chip_text(const QString& chip, bool now) { return now ? QObject::tr("%1 · now").arg(chip) : chip; }

  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    QStyleOptionViewItem opt = option;
    initStyleOption(&opt, index);
    const QString text = opt.text;
    opt.text.clear();
    const QWidget* w = opt.widget;
    w->style()->drawControl(QStyle::CE_ItemViewItem, &opt, p, w);
    p->save();
    p->setRenderHint(QPainter::Antialiasing);
    const QStringList chips = index.data(kChoicesRole).toStringList();
    if (!chips.isEmpty()) {
      const int chosen = index.data(kChoiceRole).toInt();
      const int now = index.data(kNowRole).toInt();
      const QFont small = caps_font(opt.font);
      const std::vector<QRectF> boxes = chip_boxes(opt, chips, now);
      const double r = current_radii().small;
      for (int i = 0; i < chips.size(); ++i) {
        const QRectF& b = boxes[static_cast<std::size_t>(i)];
        if (b.right() > opt.rect.right()) break;
        const bool here = (opt.state & QStyle::State_Selected) != 0;
        const bool lit = i == chosen && here;  // the choice on the row chosen
        p->setPen(lit ? token("ui.accent", w, QPalette::Highlight) : look(here ? "ui.text/40" : "ui.control_border"));
        p->setBrush(lit ? token("ui.accent_tint", w, QPalette::Base) : QBrush(Qt::NoBrush));
        p->drawRoundedRect(b.adjusted(0.5, 0.5, -0.5, -0.5), r, r);
        p->setFont(small);
        p->setPen(lit ? token("ui.accent", w, QPalette::Highlight) : token("ui.text", w, QPalette::Text));
        p->drawText(b, Qt::AlignCenter, chip_text(chips[i], i == now));
      }
    } else {
      const std::size_t col = static_cast<std::size_t>(index.column());
      const bool code = col < columns_.size() && columns_[col].code;
      const QFont face = code ? code_font() : opt.font;
      const QFontMetrics fm(face);
      const QRect r = opt.rect.adjusted(space(Space::S), 0, -space(Space::S), 0);
      p->setFont(face);
      const bool faint = index.siblingAtColumn(0).data(kFaintRole).toBool();
      p->setPen(faint                 ? token("ui.secondary_text", w, QPalette::PlaceholderText)
                : index.column() == 0 ? token("ui.accent", w, QPalette::Highlight)
                                      : token("ui.text", w, QPalette::Text));
      p->drawText(r, Qt::AlignVCenter | Qt::AlignLeft, fm.elidedText(text, Qt::ElideRight, r.width()));
    }
    p->restore();
  }

  [[nodiscard]] QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    QSize s = QStyledItemDelegate::sizeHint(option, index);
    const QStringList chips = index.data(kChoicesRole).toStringList();
    if (!chips.isEmpty()) {
      QStyleOptionViewItem opt = option;
      opt.rect = QRect(0, 0, 4000, s.height());  // lint:allow(raw-size): room to measure in
      const std::vector<QRectF> boxes = chip_boxes(opt, chips, index.data(kNowRole).toInt());
      s.setWidth(static_cast<int>(std::ceil(boxes.back().right())) + space(Space::S));
    } else {
      // The words in their face, with the room paint() keeps either side.
      const std::size_t col = static_cast<std::size_t>(index.column());
      const QFontMetrics fm(col < columns_.size() && columns_[col].code ? code_font() : option.font);
      s.setWidth(fm.horizontalAdvance(index.data().toString()) + 2 * space(Space::S) + 1);
    }
    s.setHeight(std::max(s.height(), row_height(current_density()) + space(Space::S)));
    return s;
  }

 private:
  std::vector<PickerColumn> columns_;
};

}  // namespace

std::optional<PickedRow> pick_in_dialog(QWidget* parent, const Picker& spec) {
  Card card(asked_over(parent), spec.kind, AskWidth::Large, spec.title);
  card.setObjectName(QStringLiteral("PickerCard"));
  QVBoxLayout* text = card.head(true, spec.icon);
  if (!spec.body.isEmpty()) {
    QLabel* body = text_label(spec.body, TextRole::Body, card.main(), true);
    body->setProperty("quiet", true);
    text->addWidget(body);
  }
  QVBoxLayout* box = card.under(false);
  // The field, its count inside it on the right, and the scope switch beside it.
  auto* top = new QHBoxLayout;
  top->setSpacing(space(Space::S));
  auto* field = new QLineEdit(card.main());
  field->setObjectName(QStringLiteral("PickField"));
  field->setPlaceholderText(!spec.placeholder.isEmpty() ? spec.placeholder : QObject::tr("Filter…"));
  field->addAction(icon("search", "ui.placeholder_text"), QLineEdit::LeadingPosition);
  auto* count = quiet_label(QString(), field);
  count->setObjectName(QStringLiteral("PickerCount"));
  top->addWidget(field, 1);
  QButtonGroup* scopes = nullptr;
  if (spec.scopes.size() > 1) top->addWidget(segmented_switch(spec.scopes, card.main(), scopes));
  box->addLayout(top);
  auto* list = new QTreeWidget(card.main());
  list->setObjectName(QStringLiteral("PickerList"));
  list->setColumnCount(static_cast<int>(spec.columns.size()));
  QStringList heads;
  for (const PickerColumn& c : spec.columns) heads << c.title;
  list->setHeaderLabels(heads);
  list->setRootIsDecorated(false);
  list->setUniformRowHeights(true);
  list->setFocusPolicy(Qt::NoFocus);
  list->setSelectionMode(QAbstractItemView::SingleSelection);
  list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
  list->header()->setStretchLastSection(true);
  list->header()->setSectionsMovable(false);
  auto* delegate = new PickerDelegate(spec.columns, list);
  list->setItemDelegate(delegate);
  box->addWidget(list);
  // The footer: the chosen row's consequence beside the button that causes it.
  auto* info = new QLabel(card.main());
  set_label_icon(info, "info", icon_px(IconSize::Row), "ui.secondary_text");
  card.foot()->addWidget(info, 0, Qt::AlignTop);
  QLabel* note = text_label(QString(), TextRole::Body, card.main(), true);
  note->setObjectName(QStringLiteral("PickerNote"));
  note->setProperty("quiet", true);
  note->setWordWrap(true);
  // Two lines whatever the row chosen has to say, and never less than it has had: the buttons
  // beside it stay where they are from row to row. What's past two is in its tooltip.
  note->setAlignment(Qt::AlignLeft | Qt::AlignTop);
  int note_height = 2 * note->fontMetrics().lineSpacing();
  note->setMinimumHeight(note_height);
  card.foot()->addWidget(note, 1);
  // The act the chosen row offers (PickerLive::action), quiet beside the note; hidden without one.
  auto* row_act = new CapButton(QString(), card.main());
  row_act->setObjectName(QStringLiteral("PickerAction"));
  row_act->setProperty("quiet", true);
  row_act->setFocusPolicy(Qt::TabFocus);  // a click leaves the field its keys
  row_act->setVisible(false);
  card.foot()->addWidget(row_act, 0, Qt::AlignTop);
  std::function<QStringList()> act_now;
  // Each row's cells as they are now: an act may have changed them.
  std::vector<QStringList> cells_now(spec.rows.size());
  auto* cancel = new CapButton(QObject::tr("Cancel"), card.main());
  card.foot()->addWidget(cancel);
  auto* accept = new CapButton(spec.accept, card.main());
  accept->setObjectName(QStringLiteral("PickerAccept"));
  card.foot()->addWidget(accept);
  // Rows and their chips, as they are now (a chip chosen stays chosen while the filter changes).
  std::vector<int> choice(spec.rows.size());
  for (std::size_t i = 0; i < spec.rows.size(); ++i) choice[i] = std::clamp(spec.rows[i].choice, 0, std::max(0, static_cast<int>(spec.rows[i].choices.size()) - 1));
  const int total = static_cast<int>(spec.rows.size());
  const int last = std::max(0, static_cast<int>(spec.columns.size()) - 1);
  bool enter_cancels = spec.kind == AskKind::Destructive;
  bool held = false;
  const auto chosen_row = [&]() -> int {
    const QTreeWidgetItem* item = list->currentItem();
    return item != nullptr ? item->data(0, kIndexRole).toInt() : -1;
  };
  const auto mark_enter = [&] {
    cancel->set_caps(enter_cancels ? QStringList{QObject::tr("Enter")} : QStringList());
    accept->set_caps(enter_cancels ? QStringList() : QStringList{QObject::tr("Enter")});
    card.setProperty("enter", enter_cancels ? cancel->text() : accept->text());
  };
  // The footer for the row chosen, from `live`.
  const auto judge = [&] {
    const int row = chosen_row();
    PickerLive said;
    if (row < 0) said.hold = true;
    else if (spec.live) said = spec.live(row, choice[static_cast<std::size_t>(row)]);
    const QString words = !said.note.isEmpty() ? said.note : spec.note;
    const QStringList lines = words.split(QStringLiteral("<br>"));
    note->setText(QStringList(lines.mid(0, 2)).join(QStringLiteral("<br>")));
    note->setToolTip(lines.size() > 2 ? QTextDocumentFragment::fromHtml(words).toPlainText() : QString());
    if (note->isVisible()) note_height = std::max(note_height, note->heightForWidth(note->width()));
    note->setMinimumHeight(note_height);
    info->setVisible(!note->text().isEmpty());
    accept->setText(!said.accept.isEmpty() ? said.accept : spec.accept);
    const bool red = said.red || spec.kind == AskKind::Destructive;
    if (red) set_kind(accept, ButtonKind::Danger);
    else set_primary(accept);
    held = said.hold;
    accept->setEnabled(!held);
    enter_cancels = red;
    mark_enter();
    act_now = !said.action.isEmpty() ? said.act : std::function<QStringList()>();
    row_act->setText(said.action);
    row_act->setVisible(static_cast<bool>(act_now));
  };
  auto* settle = new QTimer(&card);
  settle->setSingleShot(true);
  settle->setInterval(std::max(0, spec.settle_ms));
  QObject::connect(settle, &QTimer::timeout, &card, judge);
  const auto rejudge = [&] {
    if (spec.settle_ms <= 0) return judge();
    accept->setEnabled(false);  // until it's worked out
    settle->start();
  };
  // Every column in sight: where they'd take more than the list has, the widest give way alike.
  const auto fit_columns = [&] {
    std::vector<int> widths;
    for (int c = 0; c < last; ++c) {
      list->resizeColumnToContents(c);
      widths.push_back(list->columnWidth(c));
    }
    std::vector<int> sorted = widths;
    sorted.push_back(static_cast<const QAbstractItemView*>(list)->sizeHintForColumn(last));
    std::ranges::sort(sorted);
    int room = list->viewport()->width(), most = sorted.back();
    for (std::size_t i = 0; i < sorted.size(); ++i) {
      const int share = room / static_cast<int>(sorted.size() - i);
      if (sorted[i] > share) {
        most = share;
        break;
      }
      room -= sorted[i];
    }
    for (int c = 0; c < last; ++c) list->setColumnWidth(c, std::min(widths[static_cast<std::size_t>(c)], most));
  };
  QTimer::singleShot(0, list, fit_columns);  // once the list has its width
  int row_h = 0;
  int rows_high = 5;  // the list as tall as it opened, however few the filter leaves
  const auto refill = [&] {
    const QString typed = field->text().trimmed();
    const QStringList words = typed.split(QLatin1Char(' '), Qt::SkipEmptyParts);
    const bool fitting = scopes != nullptr && scopes->checkedId() == 0;
    const int was = chosen_row();
    const QSignalBlocker quiet(list);
    list->clear();
    int shown = 0, in_scope = 0;
    QTreeWidgetItem* lit = nullptr;
    for (int i = 0; i < total; ++i) {
      const PickerRow& row = spec.rows[static_cast<std::size_t>(i)];
      if (fitting && !row.fits) continue;
      ++in_scope;
      const QStringList& row_cells = cells_now[static_cast<std::size_t>(i)].isEmpty() ? row.cells : cells_now[static_cast<std::size_t>(i)];
      const QString hay = row_cells.join(QLatin1Char(' ')) + QLatin1Char(' ') + row.choices.join(QLatin1Char(' ')) + QLatin1Char(' ') + row.search;
      if (!std::ranges::all_of(words, [&](const QString& w) { return hay.contains(w, Qt::CaseInsensitive); })) continue;
      auto* item = new QTreeWidgetItem(list, row_cells);
      item->setData(0, kIndexRole, i);
      item->setData(0, kFaintRole, scopes == nullptr && !row.fits);
      if (!row.choices.isEmpty()) {
        item->setText(last, QString());
        item->setData(last, kChoicesRole, row.choices);
        item->setData(last, kChoiceRole, choice[static_cast<std::size_t>(i)]);
        item->setData(last, kNowRole, row.now);
      }
      ++shown;
      if (i == (was >= 0 ? was : spec.current)) lit = item;
    }
    // The row chosen while it's shown, else the first; none before one is chosen or typed for,
    // where the caller has none to start on.
    if (lit == nullptr && (spec.current >= 0 || was >= 0 || !typed.isEmpty())) lit = list->topLevelItem(0);
    if (lit != nullptr) list->setCurrentItem(lit);
    count->setText(QObject::tr("%1 of %2").arg(shown).arg(in_scope));
    if (shown > 0) row_h = std::max(row_h, list->sizeHintForRow(0));
    if (row_h <= 0) row_h = row_height(Density::Comfortable);
    rows_high = std::max(rows_high, std::min(shown, 9));
    list->setFixedHeight(rows_high * row_h + list->header()->sizeHint().height() + 2 * list->frameWidth());
    fit_columns();
    list->scrollToItem(list->currentItem());
    rejudge();
  };
  // The count sits inside the field, at its right.
  struct Place final : QObject {
    std::function<void()> place;
    bool eventFilter(QObject*, QEvent* e) override {
      if (e->type() == QEvent::Resize || e->type() == QEvent::Show) place();
      return false;
    }
  };
  auto* place = new Place;
  place->setParent(&card);
  place->place = [field, count] {
    count->adjustSize();
    count->move(field->width() - count->width() - space(Space::M), (field->height() - count->height()) / 2);
    field->setTextMargins(0, 0, count->width() + space(Space::M), 0);
  };
  field->installEventFilter(place);
  QObject::connect(field, &QLineEdit::textChanged, &card, [&] {
    refill();
    place->place();
  });
  if (scopes != nullptr) QObject::connect(scopes, &QButtonGroup::idClicked, &card, [&] { refill(); place->place(); });
  QObject::connect(list, &QTreeWidget::currentItemChanged, &card, [&] { rejudge(); });
  std::optional<PickedRow> out;
  const auto take = [&] {
    const int row = chosen_row();
    if (row < 0 || held || !accept->isEnabled()) return;
    out = PickedRow{row, choice[static_cast<std::size_t>(row)]};
    card.accept();
  };
  // A chip: a click on it, or Tab and Shift+Tab along the chosen row's.
  const auto set_choice = [&](QTreeWidgetItem* item, int c) {
    if (item == nullptr) return;
    const int row = item->data(0, kIndexRole).toInt();
    const int n = static_cast<int>(spec.rows[static_cast<std::size_t>(row)].choices.size());
    if (n == 0) return;
    choice[static_cast<std::size_t>(row)] = (c % n + n) % n;
    item->setData(last, kChoiceRole, choice[static_cast<std::size_t>(row)]);
    rejudge();
  };
  // The chosen row's act: done, its cells drawn as they are after it, and its footer asked again.
  QObject::connect(row_act, &QPushButton::clicked, &card, [&] {
    const int row = chosen_row();
    if (row < 0 || !act_now) return;
    const std::function<QStringList()> act = act_now;  // the footer asked again may replace it
    const QStringList now = act();
    QTreeWidgetItem* item = list->currentItem();
    if (!now.isEmpty() && item != nullptr) {
      cells_now[static_cast<std::size_t>(row)] = now;
      const bool chips = !spec.rows[static_cast<std::size_t>(row)].choices.isEmpty();
      for (int c = 0; c < std::min(static_cast<int>(now.size()), list->columnCount()); ++c) {
        if (!(chips && c == last)) item->setText(c, now[c]);
      }
    }
    rejudge();
    field->setFocus();
  });
  struct Clicks final : QObject {
    std::function<bool(QMouseEvent*)> handle;
    bool eventFilter(QObject*, QEvent* e) override { return e->type() == QEvent::MouseButtonPress && handle(static_cast<QMouseEvent*>(e)); }
  };
  auto* clicks = new Clicks;
  clicks->setParent(&card);
  clicks->handle = [&](QMouseEvent* e) {
    const QModelIndex at = list->indexAt(e->position().toPoint());
    if (!at.isValid()) return false;
    QTreeWidgetItem* item = list->itemAt(e->position().toPoint());
    list->setCurrentItem(item);
    if (at.column() == last) {
      QStyleOptionViewItem opt;
      opt.initFrom(list);
      opt.font = list->font();
      opt.rect = list->visualRect(at);
      const std::vector<QRectF> boxes = delegate->chip_boxes(opt, at.data(kChoicesRole).toStringList(), at.data(kNowRole).toInt());
      for (std::size_t i = 0; i < boxes.size(); ++i) {
        if (boxes[i].contains(e->position())) set_choice(item, static_cast<int>(i));
      }
    }
    field->setFocus();
    return true;
  };
  list->viewport()->installEventFilter(clicks);
  QObject::connect(list, &QTreeWidget::itemDoubleClicked, &card, [&] { take(); });
  QObject::connect(cancel, &QPushButton::clicked, &card, &QDialog::reject);
  QObject::connect(accept, &QPushButton::clicked, &card, take);
  card.set_enter([&] {
    if (enter_cancels) return card.reject();
    take();
  });
  struct Keys final : QObject {
    std::function<bool(QKeyEvent*)> handle;
    bool eventFilter(QObject*, QEvent* e) override { return e->type() == QEvent::KeyPress && handle(static_cast<QKeyEvent*>(e)); }
  };
  auto* keys = new Keys;
  keys->setParent(&card);
  keys->handle = [&](QKeyEvent* e) {
    const int at = list->currentIndex().row();
    const int rows = list->topLevelItemCount();
    QTreeWidgetItem* item = list->currentItem();
    switch (e->key()) {
      case Qt::Key_Down: list->setCurrentItem(list->topLevelItem(std::min(at + 1, rows - 1))); return true;
      case Qt::Key_Up: list->setCurrentItem(list->topLevelItem(std::max(at - 1, 0))); return true;
      case Qt::Key_PageDown: list->setCurrentItem(list->topLevelItem(std::min(at + 8, rows - 1))); return true;
      case Qt::Key_PageUp: list->setCurrentItem(list->topLevelItem(std::max(at - 8, 0))); return true;
      case Qt::Key_Tab:
      case Qt::Key_Backtab:
        if (item == nullptr || spec.rows[static_cast<std::size_t>(item->data(0, kIndexRole).toInt())].choices.isEmpty()) return false;
        set_choice(item, choice[static_cast<std::size_t>(item->data(0, kIndexRole).toInt())] + (e->key() == Qt::Key_Tab ? 1 : -1));
        return true;
      default: return false;
    }
  };
  field->installEventFilter(keys);
  card.installEventFilter(keys);
  if (spec.wire) spec.wire(card.under(false), [&] { rejudge(); });
  refill();
  settle->stop();
  judge();  // the first footer at once
  field->setFocus();
  if (card.run() != QDialog::Accepted) return std::nullopt;
  return out;
}

// --- A wait -------------------------------------------------------------------------------

class ProgressCard::Dialog final : public Card {
 public:
  Dialog(QWidget* parent, const Progress& p) : Card(parent, AskKind::Question, AskWidth::Medium, p.title), what_(p.what) {
    setObjectName(QStringLiteral("ProgressCard"));
    QVBoxLayout* text = head(true, p.icon != nullptr ? p.icon : "package", false);
    if (!p.subject.isEmpty()) text->addWidget(quiet_label(p.subject, main()));
    QVBoxLayout* box = under(false);
    auto* line = new QHBoxLayout;
    doing_ = text_label(QString(), TextRole::Strong, main());
    doing_->setObjectName(QStringLiteral("ProgressDoing"));
    doing_->setTextFormat(Qt::PlainText);
    line->addWidget(doing_, 1);
    count_ = quiet_label(QString(), main());
    count_->setObjectName(QStringLiteral("ProgressCount"));
    line->addWidget(count_);
    box->addLayout(line);
    bar_ = new QProgressBar(main());
    bar_->setObjectName(QStringLiteral("ProgressBar"));
    bar_->setTextVisible(false);
    bar_->setRange(0, 0);  // moving until there's a count
    box->addWidget(bar_);
    // How long is left, once the steps so far say: the row is there from the start, so the
    // card doesn't grow under the pointer.
    left_ = quiet_label(QString(), main());
    left_->setObjectName(QStringLiteral("ProgressLeft"));
    left_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    left_->setMinimumHeight(left_->fontMetrics().height());
    box->addWidget(left_);
    // Stop is quiet and takes no focus, so Enter can't stop the work; Escape does.
    auto* stop = new QPushButton(icon("circle-stop", "ui.secondary_text"), tr("Stop"), main());
    stop->setObjectName(QStringLiteral("ProgressStop"));
    stop->setProperty("quiet", true);
    stop->setAutoDefault(false);
    stop->setFocusPolicy(Qt::NoFocus);
    stop->setCursor(Qt::PointingHandCursor);
    foot()->addWidget(stop);
    foot()->addStretch();
    connect(stop, &QPushButton::clicked, this, &Dialog::reject);
    setProperty("enter", QString());
    clock_.start();
  }

  /// Stop, Escape and the close all ask the work to stop; the card stays until it has.
  void reject() override {
    if (stopped_.exchange(true)) return;
    doing_->setText(tr("Stopping…"));
    left_->clear();
  }

  void show_step(const QString& doing, std::int64_t done, std::int64_t total) {
    if (!stopped_) doing_->setText(doing);
    if (total > 0) {
      bar_->setRange(0, 1000);
      bar_->setValue(static_cast<int>(std::clamp<std::int64_t>(done * 1000 / total, 0, 1000)));
      count_->setText(what_.isEmpty() ? tr("%1 of %2").arg(done).arg(total) : tr("%1 of %2 %3").arg(done).arg(total).arg(what_));
      left_->setText(stopped_ ? QString() : time_left(done, total));
    }
  }

  std::atomic<bool> stopped_ = false;
  bool finished_ = false;

 private:
  /// The rest at the pace so far, once there's 2 s of it to go by; rounded, as it's a guess.
  [[nodiscard]] QString time_left(std::int64_t done, std::int64_t total) const {
    const qint64 spent = clock_.elapsed();
    if (spent < 2000 || done <= 0 || done >= total) return {};
    const double rest = static_cast<double>(spent) * static_cast<double>(total - done) / static_cast<double>(done) / 1000.0;
    if (rest < 10) return tr("a few seconds left");
    if (rest < 60) return tr("about %1 s left").arg(static_cast<int>(std::lround(rest / 5) * 5));
    return tr("about %n min left", nullptr, static_cast<int>(std::ceil(rest / 60)));
  }

  QString what_;
  QLabel* doing_ = nullptr;
  QLabel* count_ = nullptr;
  QLabel* left_ = nullptr;
  QProgressBar* bar_ = nullptr;
  QElapsedTimer clock_;
};

ProgressCard::ProgressCard(QWidget* parent, const Progress& progress) : dialog_(std::make_unique<Dialog>(seen_from(parent), progress)) {}

ProgressCard::~ProgressCard() = default;

void ProgressCard::step(const QString& doing, std::int64_t done, std::int64_t total) {
  QMetaObject::invokeMethod(dialog_.get(), [d = dialog_.get(), doing, done, total] { d->show_step(doing, done, total); }, Qt::QueuedConnection);
}

void ProgressCard::finish() {
  QMetaObject::invokeMethod(
      dialog_.get(),
      [d = dialog_.get()] {
        d->finished_ = true;
        d->done(QDialog::Accepted);
      },
      Qt::QueuedConnection);
}

void ProgressCard::wait() {
  Dialog& d = *dialog_;
  if (d.finished_) return;
  // Modal from the start, so nothing changes under the work; seen only once it's taking a while.
  d.place();
  d.setWindowOpacity(0.0);
  QTimer::singleShot(300, &d, [&d] {
    d.setWindowOpacity(1.0);
    motion_in(&d, Motion::Quick);
  });
  d.exec();
}

const std::atomic<bool>& ProgressCard::stopped() const { return dialog_->stopped_; }

void ProgressCard::stop() {
  QMetaObject::invokeMethod(dialog_.get(), [d = dialog_.get()] { d->reject(); }, Qt::QueuedConnection);
}

namespace {

/// Keeps Escape and closing the window from asking work that can't stop to stop (the card's
/// reject()); the card's own done() closes it as ever.
class StopHold final : public QObject {
 public:
  explicit StopHold(QObject* parent) : QObject(parent) { setObjectName(QStringLiteral("ProgressStopHold")); }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape) return true;
    if (event->type() == QEvent::Close && watched == parent()) {
      event->ignore();
      return true;
    }
    return QObject::eventFilter(watched, event);
  }
};

}  // namespace

void ProgressCard::set_stoppable(bool stoppable) {
  Dialog& d = *dialog_;
  if (auto* button = d.findChild<QPushButton*>(QStringLiteral("ProgressStop"))) button->setVisible(stoppable);
  d.show_footer(stoppable);  // Stop is all the footer holds
  QObject* hold = d.findChild<QObject*>(QStringLiteral("ProgressStopHold"), Qt::FindDirectChildrenOnly);
  if (!stoppable && hold == nullptr) d.installEventFilter(new StopHold(&d));
  if (stoppable) delete hold;  // its filter goes with it
}

// --- A wait that can be hidden ------------------------------------------------------------

ProgressJob::ProgressJob(QWidget* parent, TaskRegistry* tasks, TaskKind kind, const Progress& progress, bool stoppable)
    : QObject(parent != nullptr ? parent->window() : nullptr),
      card_(parent, progress),
      window_(parent != nullptr ? parent->window() : nullptr),
      tasks_(tasks),
      kind_(kind),
      progress_(progress),
      stoppable_(stoppable) {}

ProgressJob* ProgressJob::start(QWidget* parent, TaskRegistry* tasks, TaskKind kind, const Progress& progress, Work work, Done done, bool stoppable) {
  parent = seen_from(parent);  // the job goes with the window its card is on
  auto* job = new ProgressJob(parent, tasks, kind, progress, stoppable);
  job->done_ = std::move(done);
  ProgressCard::Dialog& d = *job->card_.dialog_;
  // Stop stays quiet on the left; Hide is the accent, Escape's, so nothing that closes the card
  // loses the work.
  if (!stoppable) {
    if (auto* stop = d.findChild<QPushButton*>(QStringLiteral("ProgressStop"))) stop->setVisible(false);
  }
  auto* hide = new CapButton(QObject::tr("Hide"), d.main());
  hide->setObjectName(QStringLiteral("ProgressHide"));
  hide->setFocusPolicy(Qt::NoFocus);
  set_primary(hide);
  hide->set_caps({QObject::tr("Esc")});
  d.foot()->addWidget(hide);
  QObject::connect(hide, &QPushButton::clicked, job, &ProgressJob::hide);
  // Closed by anything else (the window manager): hidden, not lost.
  QObject::connect(&d, &QDialog::finished, job, [job] { job->hide(); });
  d.installEventFilter(job);
  // Modal from the start, so nothing is done in the window until it's hidden; seen only once
  // it's taking a while.
  d.place();
  d.setWindowOpacity(0.0);
  QTimer::singleShot(300, &d, [&d] {
    if (!d.isVisible()) return;
    d.setWindowOpacity(1.0);
    motion_in(&d, Motion::Quick);
  });
  d.open();
  job->worker_ = std::thread([job, work = std::move(work)] {
    work(*job);
    QMetaObject::invokeMethod(job, [job] { job->end(); }, Qt::QueuedConnection);
  });
  return job;
}

ProgressJob::~ProgressJob() {
  ProgressCard::Dialog& d = *card_.dialog_;
  d.removeEventFilter(this);
  QObject::disconnect(&d, nullptr, this, nullptr);
  // Gone before the work is over (its window closed): asked to stop, and waited for.
  if (stoppable_) d.stopped_ = true;
  if (worker_.joinable()) worker_.join();
}

void ProgressJob::step(const QString& doing, std::int64_t done, std::int64_t total) {
  card_.step(doing, done, total);
  QMetaObject::invokeMethod(this, [this, doing, done, total] { take_step(doing, done, total); }, Qt::QueuedConnection);
}

const std::atomic<bool>& ProgressJob::stopped() const { return card_.stopped(); }

void ProgressJob::take_step(const QString& doing, std::int64_t done, std::int64_t total) {
  doing_ = doing;
  done_count_ = done;
  total_ = total;
  if (row_ != 0 && tasks_ != nullptr && !card_.stopped()) tasks_->progress(row_, done, total, row_status().toStdString());
}

QString ProgressJob::row_status() const {
  if (card_.stopped()) return QObject::tr("Stopping…");
  if (total_ <= 0) return doing_;
  const QString count = progress_.what.isEmpty() ? QObject::tr("%1 of %2").arg(done_count_).arg(total_)
                                                 : QObject::tr("%1 of %2 %3").arg(done_count_).arg(total_).arg(progress_.what);
  return doing_.isEmpty() ? count : doing_ + QStringLiteral(" · ") + count;
}

void ProgressJob::stop() {
  if (ended_ || !stoppable_) return;
  card_.dialog_->reject();  // says it's stopping on the card, hidden or not
  if (row_ != 0 && tasks_ != nullptr) {
    tasks_->update(row_, [](Task& t) {
      t.status = QObject::tr("Stopping…").toStdString();
      t.can_cancel = false;
    });
  }
}

void ProgressJob::hide() {
  if (hidden_ || ended_) return;
  hidden_ = true;
  card_.dialog_->hide();
  if (tasks_ != nullptr) {
    Task t;
    t.kind = kind_;
    t.title = progress_.title.toStdString();
    t.state = TaskState::Running;
    t.status = row_status().toStdString();
    t.done = done_count_;
    t.total = total_;
    TaskRegistry::Controls controls;
    if (stoppable_ && !card_.stopped()) {
      controls.cancel = [self = QPointer<ProgressJob>(this)] {
        if (self != nullptr) self->stop();
      };
    }
    controls.act = [act = act_] {
      if (*act) (*act)();
    };
    row_ = tasks_->add(std::move(t), std::move(controls));
  }
  if (window_ != nullptr) window_->activateWindow();
}

void ProgressJob::stop_and_wait() {
  if (ended_) return;
  if (stoppable_) card_.dialog_->stopped_ = true;
  if (worker_.joinable()) {
    QApplication::setOverrideCursor(Qt::WaitCursor);
    worker_.join();
    QApplication::restoreOverrideCursor();
  }
  end();
}

void ProgressJob::end() {
  if (ended_) return;
  ended_ = true;
  if (worker_.joinable()) worker_.join();
  ProgressCard::Dialog& d = *card_.dialog_;
  d.finished_ = true;
  QObject::disconnect(&d, &QDialog::finished, this, nullptr);
  d.hide();
  const ProgressEnd e = done_ ? done_() : ProgressEnd{};
  if (row_ != 0 && tasks_ != nullptr) {
    if (!e.note.action.isEmpty() && e.note.act) {
      *act_ = e.note.act;
      tasks_->update(row_, [&e](Task& t) { t.action = e.note.action.toStdString(); });
    }
    const QString result = e.state == TaskState::Failed && !e.why.isEmpty() ? e.why : e.text;
    tasks_->finish(row_, e.state, result.toStdString());
  }
  // Said in a toast when the card was up to the end, or the window is in front; the row keeps it
  // either way once hidden. A stop that was asked for needs no word.
  QWidget* where = window_;
  const bool in_front = where != nullptr && (!hidden_ || (where->isVisible() && !where->isMinimized() && where->isActiveWindow()));
  if (e.toast && in_front) {
    if (e.state == TaskState::Succeeded) notify(where, e.text, Tone::Success, e.note);
    if (e.state == TaskState::Failed) notify_failure(where, e.text, e.why, e.raw, e.note, row_ == 0);
  }
  deleteLater();
}

bool ProgressJob::eventFilter(QObject* watched, QEvent* event) {
  ProgressCard::Dialog* d = card_.dialog_.get();
  if (watched != d) return QObject::eventFilter(watched, event);
  switch (event->type()) {
    case QEvent::KeyPress:
      if (static_cast<QKeyEvent*>(event)->key() != Qt::Key_Escape) break;
      hide();
      return true;
    case QEvent::Close:
      event->ignore();
      hide();
      return true;
    default: break;
  }
  return QObject::eventFilter(watched, event);
}

// --- A tint -------------------------------------------------------------------------------

namespace {

/// A tint's swatch, its number key under it; a ring round the one in use.
class Swatch final : public QAbstractButton {
 public:
  Swatch(QColor color, int key, QWidget* parent) : QAbstractButton(parent), color_(std::move(color)), key_(QString::number(key)) {
    setCheckable(true);
    setCursor(Qt::PointingHandCursor);
    const QSizeF caps = key_caps_size({key_}, caps_font(font()));
    setFixedSize(kSide, kSide + space(Space::XS) + static_cast<int>(std::ceil(caps.height())));
  }
  [[nodiscard]] const QColor& color() const { return color_; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QRectF box(2, 2, kSide - 4, kSide - 4);
    const double r = current_radii().control;
    p.setPen(Qt::NoPen);
    p.setBrush(color_);
    p.drawRoundedRect(box, r, r);
    if (isChecked() || underMouse() || hasFocus()) {
      p.setPen(QPen(token(isChecked() ? "ui.text" : "ui.control_border", this, QPalette::Text), isChecked() ? 2.0 : 1.0));
      p.setBrush(Qt::NoBrush);
      p.drawRoundedRect(QRectF(0.5, 0.5, kSide - 1, kSide - 1), r + 1.5, r + 1.5);
    }
    const QFont small = caps_font(font());
    const QSizeF caps = key_caps_size({key_}, small);
    paint_key_caps(p, QPointF((width() - caps.width()) / 2, kSide + space(Space::XS)), caps.height() - 1, {key_}, small,
                   token("ui.raised", this, QPalette::Button), token("ui.control_border", this, QPalette::Mid), token("ui.status_text", this, QPalette::Text));
  }
  void enterEvent(QEnterEvent* event) override {
    QAbstractButton::enterEvent(event);
    update();
  }
  void leaveEvent(QEvent* event) override {
    QAbstractButton::leaveEvent(event);
    update();
  }

 private:
  static constexpr int kSide = 32;
  QColor color_;
  QString key_;
};

QString tint_name(std::size_t i) {
  switch (i) {
    case 0: return QObject::tr("Amber");
    case 1: return QObject::tr("Orange");
    case 2: return QObject::tr("Red");
    case 3: return QObject::tr("Green");
    case 4: return QObject::tr("Cyan");
    case 5: return QObject::tr("Blue");
    case 6: return QObject::tr("Violet");
    default: return QObject::tr("Gray");
  }
}

}  // namespace

TintChoice pick_tint(QWidget* anchor, QPoint at, const Tint& spec) {
  auto* pop = new Popover(anchor);
  pop->setObjectName(QStringLiteral("TintPopover"));
  pop->setWindowTitle(spec.title);
  auto* inside = new QWidget(pop);
  auto* lay = new QVBoxLayout(inside);
  lay->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
  lay->setSpacing(space(Space::M));
  pop->body()->addWidget(inside);
  auto* head = new QHBoxLayout;
  head->addWidget(text_label(spec.title, TextRole::Strong, inside), 1);
  if (!spec.subject.isEmpty()) head->addWidget(quiet_label(spec.subject, inside));
  lay->addLayout(head);
  // The tints as this theme has them; the one in use (as any theme had it) ringed.
  const ThemeManager* themes = ThemeManager::instance();
  auto* row = new QHBoxLayout;
  row->setSpacing(space(Space::S));
  std::vector<Swatch*> swatches;
  int in_use = -1;
  const std::vector<std::string_view>& names = ThemeManager::tints();
  for (std::size_t i = 0; i < names.size(); ++i) {
    const QColor c = themes != nullptr ? themes->color(names[i]) : QColor::fromHsv(static_cast<int>(i) * 45, 160, 220);
    auto* swatch = new Swatch(c, static_cast<int>(i) + 1, inside);
    swatch->setToolTip(tint_name(i));
    if (spec.current && themes != nullptr) {
      const QColor drawn = themes->drawn_background(spec.current->rgba());
      if (drawn.rgb() == c.rgb()) in_use = static_cast<int>(i);
    }
    row->addWidget(swatch);
    swatches.push_back(swatch);
  }
  lay->addLayout(row);
  auto* name_row = new QHBoxLayout;
  name_row->setSpacing(space(Space::S));
  auto* name = new Chip(QString(), Tone::Accent, inside);
  name_row->addWidget(name);
  name_row->addStretch();
  lay->addLayout(name_row);
  auto* foot = new QHBoxLayout;
  foot->setSpacing(space(Space::S));
  auto* none = new CapButton(QObject::tr("None"), inside);
  none->setIcon(icon("eraser", "ui.icon"));
  none->set_caps({QStringLiteral("0")});
  foot->addWidget(none);
  foot->addStretch();
  foot->addWidget(quiet_label(QObject::tr("Custom"), inside));
  auto* custom = new QLineEdit(inside);
  custom->setObjectName(QStringLiteral("TintCustom"));
  custom->setPlaceholderText(QObject::tr("#rrggbb"));
  custom->setText(spec.current && in_use < 0 ? spec.current->name(QColor::HexRgb) : QString());
  custom->setMaxLength(9);
  custom->setFixedWidth(custom->fontMetrics().horizontalAdvance(QStringLiteral("#mmmmmmm")) + 2 * space(Space::M));
  foot->addWidget(custom);
  lay->addLayout(foot);

  TintChoice out;
  QPointer<Popover> guard(pop);
  const auto choose = [&](std::optional<QColor> color) {
    out.chosen = true;
    out.color = std::move(color);
    if (guard != nullptr) guard->close();
  };
  const auto show_name = [&](int i) {
    name->set_text(i >= 0 ? tint_name(static_cast<std::size_t>(i)) : QObject::tr("No tint"));
    name->setVisible(i >= 0);
  };
  for (std::size_t i = 0; i < swatches.size(); ++i) {
    Swatch* s = swatches[i];
    s->setChecked(static_cast<int>(i) == in_use);
    QObject::connect(s, &QAbstractButton::clicked, pop, [&, s] { choose(s->color()); });
    // Moving over a swatch shows it on the lines; leaving it shows them as they are.
    struct Hover final : QObject {
      std::function<void(bool)> on;
      bool eventFilter(QObject*, QEvent* e) override {
        if (e->type() == QEvent::Enter) on(true);
        else if (e->type() == QEvent::Leave) on(false);
        return false;
      }
    };
    auto* hover = new Hover;
    hover->setParent(s);
    hover->on = [&, s, i](bool in) {
      show_name(in ? static_cast<int>(i) : in_use);
      if (spec.preview) spec.preview(in ? std::optional<QColor>(s->color()) : spec.current);
    };
    s->installEventFilter(hover);
  }
  show_name(in_use);
  QObject::connect(none, &QPushButton::clicked, pop, [&] { choose(std::nullopt); });
  QObject::connect(custom, &QLineEdit::returnPressed, pop, [&] {
    const QColor c = QColor::fromString(custom->text().trimmed());
    if (c.isValid()) return choose(c);
    custom->setProperty("error", true);
    repolish(custom);
  });
  QObject::connect(custom, &QLineEdit::textChanged, pop, [&] {
    custom->setProperty("error", false);
    repolish(custom);
  });
  // Number keys choose, while the custom field isn't being typed in.
  struct Keys final : QObject {
    std::function<bool(QKeyEvent*)> handle;
    bool eventFilter(QObject*, QEvent* e) override { return e->type() == QEvent::KeyPress && handle(static_cast<QKeyEvent*>(e)); }
  };
  auto* keys = new Keys;
  keys->setParent(pop);
  keys->handle = [&](QKeyEvent* e) {
    if (custom->hasFocus() || e->modifiers() != Qt::NoModifier) return false;
    if (e->key() == Qt::Key_0) {
      choose(std::nullopt);
      return true;
    }
    if (e->key() >= Qt::Key_1 && e->key() <= Qt::Key_8) {
      choose(swatches[static_cast<std::size_t>(e->key() - Qt::Key_1)]->color());
      return true;
    }
    return false;
  };
  pop->installEventFilter(keys);
  pop->adjustSize();
  // Its card's corner at `at`, kept on the screen.
  QPoint place = at - QPoint(kMenuShadowRoom.left(), kMenuShadowRoom.top());
  if (const QScreen* screen = QGuiApplication::screenAt(at) != nullptr ? QGuiApplication::screenAt(at) : QGuiApplication::primaryScreen()) {
    const QRect room = screen->availableGeometry();
    place.setX(std::clamp(place.x(), room.left(), std::max(room.left(), room.right() - pop->width())));
    place.setY(std::clamp(place.y(), room.top(), std::max(room.top(), room.bottom() - pop->height())));
  }
  pop->move(place);
  QEventLoop loop;
  QObject::connect(pop, &QObject::destroyed, &loop, &QEventLoop::quit);
  pop->show();
  motion_in(pop, Motion::Quick);
  (in_use >= 0 ? static_cast<QWidget*>(swatches[static_cast<std::size_t>(in_use)]) : swatches.front())->setFocus();
  loop.exec();
  if (spec.preview && !out.chosen) spec.preview(spec.current);
  return out;
}

// --- The card's parts ---------------------------------------------------------------------

QWidget* card_tile(AskKind kind, const char* glyph, QWidget* parent) { return new Tile(kind, glyph, parent); }

QWidget* details_fold(const QString& title, const QString& text, bool open, QWidget* parent) {
  auto* box = new QFrame(parent);
  box->setObjectName(QStringLiteral("CardDetails"));
  auto* lay = new QVBoxLayout(box);
  lay->setContentsMargins(0, 0, 0, 0);
  lay->setSpacing(0);
  auto* row = new QHBoxLayout;
  row->setSpacing(space(Space::S));
  auto* toggle = new QPushButton(!title.isEmpty() ? title : QObject::tr("Details"), box);
  toggle->setObjectName(QStringLiteral("CardDetailsToggle"));
  toggle->setProperty("link", true);
  toggle->setAutoDefault(false);
  toggle->setCheckable(true);
  toggle->setChecked(open);
  toggle->setCursor(Qt::PointingHandCursor);
  auto* copy = new QToolButton(box);
  copy->setObjectName(QStringLiteral("CardDetailsCopy"));
  copy->setText(QObject::tr("Copy"));
  copy->setIcon(icon("copy", "ui.secondary_text"));
  copy->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  copy->setAutoRaise(true);
  copy->setFocusPolicy(Qt::NoFocus);
  row->addWidget(toggle);
  row->addStretch();
  row->addWidget(copy);
  lay->addLayout(row);
  auto* lines = new DetailsText(text, box);
  lay->addWidget(lines);
  const auto shown = [box, toggle, lines, copy](bool on) {
    toggle->setIcon(icon(on ? "chevron-down" : "chevron-right", on ? "ui.secondary_text" : "ui.link"));
    box->setProperty("open", on);
    toggle->setProperty("open", on);
    repolish(box);
    repolish(toggle);
    lines->setVisible(on);
    copy->setVisible(on);
  };
  shown(open);
  QObject::connect(toggle, &QPushButton::toggled, box, shown);
  QObject::connect(copy, &QToolButton::clicked, box, [lines] { QApplication::clipboard()->setText(lines->toPlainText()); });
  return box;
}

QPushButton* card_button(const QString& words, QWidget* parent) { return new CapButton(words, parent); }

void set_enter_cap(QPushButton* button, bool on) {
  if (auto* caps = dynamic_cast<CapButton*>(button)) caps->set_caps(on ? QStringList{QObject::tr("Enter")} : QStringList());
}

void key_moved_focus(const QWidget* from, QWidget* to) {
  if (from != nullptr && (!from->isVisible() || !from->isEnabled())) return;
  if (auto* button = dynamic_cast<CapButton*>(to)) button->set_reached(true);
}

}  // namespace geryon::ui
