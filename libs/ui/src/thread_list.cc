#include "geryon/ui/thread_list.hh"
#include "geryon/ui/item_menu.hh"

#include <utility>
#include <memory>
#include <QScrollBar>
#include <QMouseEvent>
#include <QLineEdit>
#include <QKeyEvent>
#include <QCursor>
#include <QDateTime>
#include <QHBoxLayout>
#include <QLocale>
#include <QMenu>
#include <QApplication>
#include <QPainter>
#include <QStyledItemDelegate>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <set>

#include "geryon/ai/transcript.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/runs.hh"
#include "answer_parts.hh"
#include "name_chip.hh"
#include "rows_filter.hh"

namespace geryon::ui {

namespace {

constexpr int kChatRole = Qt::UserRole + 3;       ///< a thread's id
/// As many of `text`'s fields ("hello · 1 message · 1 change") as fit in `width`, whole; the first
/// is cut short if it alone doesn't.
QString whole_fields(const QFontMetrics& fm, const QString& text, int width) {
  const QString between = QStringLiteral(" · ");
  QStringList fields = text.split(between);
  while (fields.size() > 1 && fm.horizontalAdvance(fields.join(between)) > width) fields.removeLast();
  return fm.elidedText(fields.join(between), Qt::ElideRight, width);
}

constexpr int kMetaRole = Qt::UserRole + 30;      ///< its second line
constexpr int kIconRole = Qt::UserRole + 31;      ///< its icon's name
constexpr int kFunctionRole = Qt::UserRole + 32;  ///< the function it was started on, as a chip
constexpr int kPinnedRole = Qt::UserRole + 33;
constexpr int kRunRole = Qt::UserRole + 34;       ///< running work's: "turn:<run>", "batch:<id>"

QString q(const std::string& s) { return QString::fromStdString(s); }

/// About how long, for what's left: "~40 s", "~6 min", "~2 h".
QString about(std::chrono::seconds d) {
  const auto s = d.count();
  if (s < 60) return QObject::tr("~%1 s").arg(std::max<std::int64_t>(s, 1));
  if (s < 3600) return QObject::tr("~%1 min").arg((s + 30) / 60);
  return QObject::tr("~%1 h").arg((s + 1800) / 3600);
}

/// Where a row's buttons go while the mouse is on it, over its right end: the pin, then ⋯.
std::pair<QRect, QRect> row_buttons(const QRect& row) {
  constexpr int kSide = 22;
  const QRect more(row.right() - 10 - kSide, row.top() + 5, kSide, kSide);
  return {more.translated(-kSide - 2, 0), more};
}

/// The rows: a heading in small capitals; a thread, its icon, its title, and under it the
/// function it was started on as a chip and how long it is and when; running work, its icon in
/// the AI's tone and how far it is.
class ThreadRows : public QStyledItemDelegate {
 public:
  using QStyledItemDelegate::QStyledItemDelegate;

  /// The function's chip is in the code font.
  void set_code_font(const QFont& font) { code_ = font; }

  [[nodiscard]] QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    const QFontMetrics fm(option.font);
    if (heading(index)) return {0, fm.height() + 14};
    return {0, fm.height() + second_line(option, index) + 16};
  }

  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    p->save();
    p->setRenderHint(QPainter::Antialiasing);
    const QRect r = option.rect.adjusted(4, 1, -4, -1);
    const auto* w = option.widget;
    const auto tok = [w](std::string_view name) {
      const ThemeManager* t = ThemeManager::instance();
      return t != nullptr ? t->color(name) : w->palette().color(QPalette::Text);
    };
    if (heading(index)) {
      // A function's name in it is as it is, in the code font: capitals could be another's.
      const QFont label = role_font(TextRole::Label, option.font);
      const QRect line = r.adjusted(6, 0, -6, -3);
      const QString text = index.data().toString(), name = index.data(kFunctionRole).toString();
      const qsizetype at = name.isEmpty() ? text.size() : std::max<qsizetype>(0, text.indexOf(name));
      int x = line.left();
      p->setPen(tok("ui.placeholder_text"));
      for (const auto& [part, font] : {std::pair{text.left(at), label}, std::pair{text.mid(at, name.size()), code_}, std::pair{text.mid(at + name.size()), label}}) {
        if (part.isEmpty()) continue;
        const QFontMetrics fm(font);
        p->setFont(font);
        p->drawText(QPoint(x, line.bottom() - QFontMetrics(label).descent()), fm.elidedText(part, Qt::ElideMiddle, line.right() - x));
        x += fm.horizontalAdvance(part);
      }
      p->restore();
      return;
    }
    const bool selected = (option.state & QStyle::State_Selected) != 0;
    if (selected || (option.state & QStyle::State_MouseOver) != 0) {
      p->setPen(Qt::NoPen);
      p->setBrush(selected ? tok("ui.raised") : blend(tok("ui.text"), tok("ui.panel"), 0.05));
      p->drawRoundedRect(QRectF(r), 6, 6);
    }
    const QFontMetrics fm(option.font);
    const QFont sf = small(option.font);
    const QFontMetrics sm(sf);
    const int top = r.top() + 7;
    const QString mark = index.data(kIconRole).toString();
    const bool running = !index.data(kRunRole).toString().isEmpty();
    icon(mark.isEmpty() ? std::string_view("message-square") : std::string_view(mark.toStdString()), running ? "ui.ai" : "ui.secondary_text")
        .paint(p, QRect(r.left() + 8, top + (fm.height() - 16) / 2, 16, 16));
    const int x = r.left() + 8 + 16 + 10;
    const int width = r.right() - 8 - x;
    p->setFont(option.font);
    p->setPen(tok("ui.bright_text"));
    p->drawText(QRect(x, top, width, fm.height()), Qt::AlignLeft | Qt::AlignVCenter, fm.elidedText(index.data().toString(), Qt::ElideRight, width));
    // Under it the function it was started on, as a chip, then the rest.
    const int line = top + fm.height() + 2;
    const int tall = second_line(option, index);
    int at = x;
    if (const QString function = index.data(kFunctionRole).toString(); !function.isEmpty()) {
      const NameLook look = name_look(answer::Entity::Function);
      const QFont font = name_chip_font(code_, option.font);
      const QString shown = QFontMetrics(font).elidedText(function, Qt::ElideMiddle, width / 2);
      const QSizeF chip = name_chip_size(shown, look, font);
      paint_name_chip(*p, QRectF(at, line + (tall - chip.height()) / 2.0, chip.width(), chip.height()), shown, look, font);
      at += static_cast<int>(std::ceil(chip.width())) + space(Space::S);
    }
    p->setFont(sf);
    p->setPen(tok("ui.placeholder_text"));
    p->drawText(QRect(at, line, std::max(0, r.right() - 8 - at), tall), Qt::AlignLeft | Qt::AlignVCenter,
                whole_fields(sm, index.data(kMetaRole).toString(), std::max(0, r.right() - 8 - at)));
    // Under the mouse, its pin and ⋯, over the title's end: nothing in the row moves for them.
    if ((option.state & QStyle::State_MouseOver) != 0 && !index.data(kChatRole).toString().isEmpty()) {
      const auto [pin, more] = row_buttons(option.rect);
      const QRect back = pin.united(more).adjusted(-4, 0, 2, 0);
      p->setPen(Qt::NoPen);
      p->setBrush(selected ? tok("ui.raised") : blend(tok("ui.text"), tok("ui.panel"), 0.05));
      p->drawRoundedRect(back, 4, 4);
      const QPoint mouse = w->mapFromGlobal(QCursor::pos());
      for (const auto& [box, name] : {std::pair{pin, index.data(kPinnedRole).toBool() ? "pin-off" : "pin"}, std::pair{more, "ellipsis"}}) {
        if (box.contains(mouse)) {
          p->setBrush(blend(tok("ui.text"), tok("ui.panel"), 0.12));
          p->drawRoundedRect(box, 4, 4);
        }
        icon(name, "ui.icon").paint(p, QRect(box.center().x() - 7, box.center().y() - 7, 15, 15));
      }
    }
    p->restore();
  }

 private:
  [[nodiscard]] int second_line(const QStyleOptionViewItem& option, const QModelIndex& index) const {
    const int text = QFontMetrics(small(option.font)).height();
    if (index.data(kFunctionRole).toString().isEmpty()) return text;
    return std::max(text, static_cast<int>(std::ceil(name_chip_size(QStringLiteral("x"), name_look(answer::Entity::Function), name_chip_font(code_, option.font)).height())));
  }
  QFont code_;

  static bool heading(const QModelIndex& index) { return (index.flags() & Qt::ItemIsSelectable) == 0; }
  static QFont small(const QFont& base) { return role_font(TextRole::Small, base); }
};

}  // namespace

ThreadList::ThreadList(AiWork& work, MainWindow& window, QWidget* parent) : QListWidget(parent), work_(work), window_(window) {
  setObjectName(QStringLiteral("AssistantThreadList"));
  auto* rows = new ThreadRows(this);
  rows->set_code_font(code_font(window_.workspace().store()));
  setItemDelegateForColumn(0, rows);
  setContextMenuPolicy(Qt::CustomContextMenu);
  setMouseTracking(true);  // a row lights under the mouse
  setFrameShape(QFrame::NoFrame);
  connect(this, &QListWidget::itemActivated, this, &ThreadList::activate);
  // A click opens one, as it goes to a row in the tables; work under way always opens on one.
  connect(this, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) {
    if (std::exchange(on_button_, false)) return;  // its pin or ⋯, not the row
    const bool plain = QApplication::keyboardModifiers() == Qt::NoModifier && window_.workspace().store().get(keys::panel_single_click);
    if (!plain && item->data(kRunRole).toString().isEmpty()) return;
    by_mouse_ = true;
    activate(item);
    by_mouse_ = false;
  });
  connect(this, &QWidget::customContextMenuRequested, this, [this](const QPoint& at) {
    QListWidgetItem* item = itemAt(at);
    if (const int row = thread_row(item); row >= 0) open_menu(row, viewport()->mapToGlobal(at));
  });
  // The work's events come thick while it runs: drawn again once they settle.
  later_ = new QTimer(this);
  later_->setSingleShot(true);
  later_->setInterval(150);
  connect(later_, &QTimer::timeout, this, [this] {
    if ((watched_ != nullptr ? watched_ : this)->isVisible()) refresh();
  });
  connect(&work_, &AiWork::chat_changed, this, &ThreadList::refresh_soon);
  connect(&work_, &AiWork::runs_changed, this, &ThreadList::refresh_soon);
  connect(&work_, &AiWork::batch_changed, this, &ThreadList::refresh_soon);
  connect(&work_, &AiWork::all_paused_changed, this, &ThreadList::refresh_soon);
}

void ThreadList::refresh_soon() { later_->start(); }

void ThreadList::set_filter(TextFilter filter) {
  filter_ = std::move(filter);
  refresh();
}

void ThreadList::refresh() {
  std::vector<std::unique_ptr<QListWidgetItem>> made;
  std::set<const QListWidgetItem*> chosen;
  const auto make = [&made](const QString& text) {
    made.push_back(std::make_unique<QListWidgetItem>(text));
    return made.back().get();
  };
  const std::vector<ai::ChatSummary> chats = work_.threads();
  total_ = static_cast<int>(chats.size());
  const QDate today = QDate::currentDate();
  const QString front_chat = work_.chat().id;
  QString heading;
  const auto head = [&](const QString& group, const QString& function = {}) {
    if (group == heading) return;
    heading = group;
    auto* item = make(group);
    item->setFlags(Qt::NoItemFlags);
    item->setData(kFunctionRole, function);
  };

  // The work running: agent turns (their threads aren't listed again below) and batches.
  std::set<QString> running_threads;
  for (const AiWork::AgentTurn& turn : work_.agent_turns()) {
    head(tr("Running"));
    running_threads.insert(turn.chat);
    auto* item = make(tr("Agent: %1").arg(turn.title));
    const QString steps = turn.waiting ? tr("waiting") : turn.max_steps > 0 ? tr("step %1 of %2").arg(turn.steps).arg(turn.max_steps) : tr("step %1").arg(turn.steps);
    item->setData(kMetaRole, tr("%1 · %2 tokens").arg(steps, short_count(turn.tokens)));
    item->setData(kIconRole, QStringLiteral("bot"));
    item->setData(kRunRole, QStringLiteral("turn:") + turn.run);
    item->setToolTip(tr("An agent turn, under way: a click opens its thread"));
    if (turn.chat == front_chat) chosen.insert(item);
  }
  for (const ai::BatchState& b : work_.batches()) {
    const bool going = b.state == ai::BatchState::State::Running || b.state == ai::BatchState::State::Paused;
    if (!going) continue;
    head(tr("Running"));
    auto* item = make(tr("Batch: %1").arg(q(b.title)));
    const auto done = static_cast<std::int64_t>(b.done.size());
    const auto left = static_cast<std::int64_t>(b.functions.size()) - done;
    QString meta = tr("%1 done").arg(done);
    if (b.state == ai::BatchState::State::Paused) {
      meta += tr(" · paused");
    } else if (const auto speed = work_.batch_speed(q(b.id))) {
      if (const BatchPace pace = batch_pace(speed->done, speed->elapsed, left); pace.left) meta += tr(" · %1 left").arg(about(*pace.left));
    }
    item->setData(kMetaRole, meta);
    item->setData(kIconRole, QStringLiteral("layers"));
    item->setData(kRunRole, QStringLiteral("batch:") + q(b.id));
    item->setToolTip(tr("A batch, under way: a click shows it in Runs"));
  }

  // The threads: pinned first; then those about the function in front; then by the day last
  // talked in. A running agent turn's is above.
  const std::string here = here_ ? here_().toStdString() : std::string();
  const auto about_here = [&](const ai::ChatSummary& c) { return !here.empty() && std::ranges::find(c.functions, here) != c.functions.end(); };
  const auto title_of = [](const ai::ChatSummary& c) { return without_ticks((c.title.empty() ? q(c.first) : q(c.title)).simplified()); };
  const auto matches = [&](const ai::ChatSummary& c) {
    if (running_threads.contains(q(c.chat))) return false;
    if (filter_.matches(title_of(c)) || filter_.matches(q(c.program).section(QLatin1Char('/'), -1)) || filter_.matches(q(c.first))) return true;
    return std::ranges::any_of(c.functions, [&](const std::string& f) { return filter_.matches(q(f)); });
  };
  const auto row = [&](const ai::ChatSummary& c) {
    // What it's called; under it the function it was started on, the program, how long, what it
    // changed, and when.
    const QString title = title_of(c);
    const QString program = q(c.program).section(QLatin1Char('/'), -1);
    const QDateTime when = QDateTime::fromString(q(c.time), Qt::ISODate).toLocalTime();
    QStringList meta;
    if (!program.isEmpty()) meta << program;
    meta << (tr("%n message(s)", nullptr, static_cast<int>(c.turns)));
    if (c.changes > 0) meta << (tr("%n change(s)", nullptr, static_cast<int>(c.changes)));
    if (c.tokens > 0) meta << tr("%1 tokens").arg(short_count(c.tokens));  // the thread's total
    if (when.isValid()) meta << (when.date() == today ? QLocale().toString(when.time(), QLocale::ShortFormat) : day_text(when.date()));
    auto* item = make(title.isEmpty() ? tr("(nothing said)") : title);
    item->setData(kMetaRole, meta.join(QStringLiteral(" · ")));
    item->setData(kIconRole, c.changes > 0 ? QStringLiteral("bot") : QStringLiteral("message-square"));
    item->setData(kChatRole, q(c.chat));
    item->setData(kFunctionRole, c.functions.empty() ? QString() : q(c.functions.front()));
    item->setData(kPinnedRole, c.pinned);
    item->setToolTip(tr("%1 · %n message(s)", nullptr, static_cast<int>(c.turns)).arg(date_text(when)));
    if (q(c.chat) == front_chat) chosen.insert(item);
  };
  for (const ai::ChatSummary& c : chats) {
    if (!c.pinned || !matches(c)) continue;
    head(tr("Pinned"));
    row(c);
  }
  for (const ai::ChatSummary& c : chats) {
    if (c.pinned || !about_here(c) || !matches(c)) continue;
    head(tr("About %1").arg(q(here)), q(here));
    row(c);
  }
  for (const ai::ChatSummary& c : chats) {
    if (c.pinned || about_here(c) || !matches(c)) continue;
    const QDate day = QDateTime::fromString(q(c.time), Qt::ISODate).toLocalTime().date();
    head(!day.isValid()                ? tr("Earlier")
         : day == today                ? tr("Today")
         : day == today.addDays(-1)    ? tr("Yesterday")
                                       : QLocale().toString(day, QLocale::LongFormat));
    row(c);
  }
  settle(std::move(made), chosen);
  Q_EMIT filled(total_, count() > 0);
}

void ThreadList::settle(std::vector<std::unique_ptr<QListWidgetItem>> made, const std::set<const QListWidgetItem*>& chosen) {
  // What a row is, whatever it says now: a heading, a thread, work under way.
  const auto key = [](const QListWidgetItem& i) {
    const QString run = i.data(kRunRole).toString(), chat = i.data(kChatRole).toString();
    return !run.isEmpty() ? run : !chat.isEmpty() ? QStringLiteral("chat:") + chat : QStringLiteral("head:") + i.text();
  };
  bool same = static_cast<int>(made.size()) == count();
  for (std::size_t i = 0; same && i < made.size(); ++i) same = key(*made[i]) == key(*item(static_cast<int>(i)));
  if (same) {
    // The same rows: only what they say changes, and nothing moves under the mouse.
    for (std::size_t i = 0; i < made.size(); ++i) {
      QListWidgetItem* there = item(static_cast<int>(i));
      const QListWidgetItem& now = *made[i];
      if (there->text() != now.text()) there->setText(now.text());
      for (const int role : {kMetaRole, kIconRole, kFunctionRole, kPinnedRole, static_cast<int>(Qt::ToolTipRole)}) {
        if (there->data(role) != now.data(role)) there->setData(role, now.data(role));
      }
      if (const bool on = chosen.contains(&now); there->isSelected() != on) there->setSelected(on);
    }
    return;
  }
  // Others: the one the keyboard was on stays in front, and the list where it was scrolled to.
  const QString front = currentItem() != nullptr ? key(*currentItem()) : QString();
  const int scrolled = verticalScrollBar()->value();
  setUpdatesEnabled(false);
  clear();
  for (std::unique_ptr<QListWidgetItem>& one : made) {
    const bool on = chosen.contains(one.get());
    const bool was_front = !front.isEmpty() && key(*one) == front;
    QListWidgetItem* put = one.release();
    addItem(put);
    if (was_front) setCurrentItem(put, QItemSelectionModel::NoUpdate);
    put->setSelected(on);
  }
  verticalScrollBar()->setValue(scrolled);
  setUpdatesEnabled(true);
}

int ThreadList::thread_count() const {
  int n = 0;
  for (int i = 0; i < count(); ++i) n += item(i)->data(kChatRole).toString().isEmpty() ? 0 : 1;
  return n;
}

QListWidgetItem* ThreadList::thread_item(int row) const {
  for (int i = 0; i < count(); ++i) {
    QListWidgetItem* it = item(i);
    if (!it->data(kChatRole).toString().isEmpty() && row-- == 0) return it;
  }
  return nullptr;
}

int ThreadList::thread_row(const QListWidgetItem* item) const {
  if (item == nullptr || item->data(kChatRole).toString().isEmpty()) return -1;
  int row = 0;
  for (int i = 0; i < count() && this->item(i) != item; ++i) row += this->item(i)->data(kChatRole).toString().isEmpty() ? 0 : 1;
  return row;
}

void ThreadList::open_menu(int row, QPoint global) {
  ItemMenu menu(this);
  // Held to its thread: the list may be made again while the menu is open.
  const QListWidgetItem* item = thread_item(row);
  if (item == nullptr) return;
  fill_menu(menu, row);
  menu.exec(global);
}

void ThreadList::mousePressEvent(QMouseEvent* event) {
  QListWidgetItem* item = itemAt(event->pos());
  if (event->button() == Qt::LeftButton && thread_row(item) >= 0) {
    const auto [pin, more] = row_buttons(visualItemRect(item));
    if (pin.contains(event->pos()) || more.contains(event->pos())) {
      on_button_ = true;
      const int row = thread_row(item);
      if (pin.contains(event->pos())) {
        this->pin(row);
      } else {
        open_menu(row, viewport()->mapToGlobal(more.bottomLeft()));
      }
      on_button_ = false;
      return;
    }
  }
  QListWidget::mousePressEvent(event);
}

void ThreadList::mouseMoveEvent(QMouseEvent* event) {
  QListWidget::mouseMoveEvent(event);
  if (const QListWidgetItem* item = itemAt(event->pos())) viewport()->update(visualItemRect(item));  // its buttons light
}

void ThreadList::keyPressEvent(QKeyEvent* event) {
  if (const int row = thread_row(currentItem()); row >= 0 && event->modifiers() == Qt::NoModifier) {
    if (event->key() == Qt::Key_F2) return edit_title(row);
    if (event->key() == Qt::Key_Delete) return void(remove(row));
  }
  QListWidget::keyPressEvent(event);
}

void ThreadList::edit_title(int row) {
  QListWidgetItem* item = thread_item(row);
  if (item == nullptr) return;
  delete edit_;
  // Over its title, as the row draws it: Enter keeps it, Escape (or going elsewhere) doesn't.
  const QRect box = visualItemRect(item);
  edit_ = new QLineEdit(item->text(), viewport());
  edit_->setObjectName(QStringLiteral("ThreadTitleEdit"));
  edit_->setPlaceholderText(tr("Empty: called by what was said first"));
  const int left = box.left() + 36;
  edit_->setGeometry(left, box.top() + 3, box.right() - left - 8, edit_->sizeHint().height());
  edit_->selectAll();
  edit_->show();
  edit_->setFocus();
  QLineEdit* edit = edit_;
  connect(edit, &QLineEdit::returnPressed, this, [this, edit, id = item->data(kChatRole).toString()] {
    const QString title = edit->text().trimmed();
    edit->deleteLater();
    setFocus();
    if (auto renamed = work_.rename_thread(id, title); !renamed) notify_error(this, tr("Couldn't rename the thread"), q(renamed.error().message));
  });
  connect(edit, &QLineEdit::editingFinished, edit, &QObject::deleteLater);
}

QStringList ThreadList::rows() const {
  QStringList out;
  for (int i = 0; i < count(); ++i) out << item(i)->text();
  return out;
}

QStringList ThreadList::running_rows() const {
  QStringList out;
  for (int i = 0; i < count(); ++i) {
    if (!item(i)->data(kRunRole).toString().isEmpty()) out << item(i)->text() + QStringLiteral(" · ") + item(i)->data(kMetaRole).toString();
  }
  return out;
}

void ThreadList::activate(QListWidgetItem* item) {
  if (item == nullptr) return;
  QString id = item->data(kChatRole).toString();
  if (const QString run = item->data(kRunRole).toString(); !run.isEmpty()) {
    if (run.startsWith(QStringLiteral("batch:"))) return Q_EMIT runs_asked();
    if (const auto turn = work_.agent_turn(run.mid(5))) id = turn->chat;
  }
  if (id.isEmpty()) return;
  if (auto opened = work_.open_chat(id); !opened) return notify_error(this, tr("Couldn't open the thread"), q(opened.error().message));
  Q_EMIT thread_opened();
}

void ThreadList::fill_menu(ItemMenu& menu, int row) {
  const QListWidgetItem* item = thread_item(row);
  if (item == nullptr) return;
  QAction* rename = menu.addAction(icon("pencil"), tr("Rename…"));
  rename->setObjectName(QStringLiteral("AssistantRenameThread"));
  connect(rename, &QAction::triggered, this, [this, row] { this->rename(row); });
  const bool pinned = item->data(kPinnedRole).toBool();
  QAction* pin = menu.addAction(icon(pinned ? "pin-off" : "pin"), pinned ? tr("Unpin") : tr("Pin"));
  pin->setObjectName(QStringLiteral("AssistantPinThread"));
  connect(pin, &QAction::triggered, this, [this, row] { this->pin(row); });
  menu.addSeparator();
  QAction* gone = menu.addAction(icon("trash"), tr("Delete…"));
  gone->setObjectName(QStringLiteral("AssistantDeleteThread"));
  connect(gone, &QAction::triggered, this, [this, row] { remove(row); });
}

bool ThreadList::rename(int row) {
  const QListWidgetItem* item = thread_item(row);
  if (item == nullptr) return false;
  const QString id = item->data(kChatRole).toString();
  Prompt p;
  p.title = tr("Rename the thread?");
  p.value = item->text();
  p.accept = tr("Rename");
  p.allow_empty = true;
  p.hint = tr("Left empty, it's called by what was said first.");
  const std::optional<QString> title = prompt(this, p);
  if (!title) return false;
  if (auto renamed = work_.rename_thread(id, *title); !renamed) {
    notify_error(this, tr("Couldn't rename the thread"), q(renamed.error().message));
    return false;
  }
  return true;
}

bool ThreadList::pin(int row) {
  const QListWidgetItem* item = thread_item(row);
  if (item == nullptr) return false;
  if (auto pinned = work_.pin_thread(item->data(kChatRole).toString(), !item->data(kPinnedRole).toBool()); !pinned) {
    notify_error(this, tr("Couldn't pin the thread"), q(pinned.error().message));
    return false;
  }
  return true;
}

bool ThreadList::remove(int row) {
  const QListWidgetItem* item = thread_item(row);
  if (item == nullptr) return false;
  const QString id = item->data(kChatRole).toString();
  Ask a;
  a.kind = AskKind::Destructive;
  a.title = tr("Delete “%1”?").arg(item->text());
  a.body = tr("Its messages go from the project, and the changes kept with it to review again. What it changed in the program stays.");
  a.accept = tr("Delete thread");
  if (ask(this, a).answer != Answer::Accept) return false;
  if (auto gone = work_.delete_thread(id); !gone) {
    notify_error(this, tr("Couldn't delete the thread"), q(gone.error().message));
    return false;
  }
  return true;
}

bool ThreadList::open(int row) {
  QListWidgetItem* item = thread_item(row);
  if (item == nullptr) return false;
  activate(item);
  return true;
}

ThreadsPanel::ThreadsPanel(AiWork& work, MainWindow& window, QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("AiThreads"));
  setBackgroundRole(QPalette::Base);
  setAutoFillBackground(true);
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  // Its bar, riding beside its tab: + for a new thread.
  QHBoxLayout* bar = bar_layout();
  bar->addStretch(1);
  QToolButton* add = bar_button("plus", tr("New thread"), this);
  add->setObjectName(QStringLiteral("AiThreadsNew"));
  bar->addWidget(add);
  layout->addLayout(bar);
  QHBoxLayout* find = bar_layout();
  find->setObjectName(QString());  // its own row: only the panel's first rides beside the tab
  QLineEdit* filter = panel_filter(this, tr("Filter threads…"));
  filter->setObjectName(QStringLiteral("AiThreadsFilter"));
  find->addWidget(filter, 1);
  layout->addLayout(find);
  list_ = new ThreadList(work, window, this);
  list_->set_watched(this);
  stack_ = new EmptyStack(list_, this);
  layout->addWidget(stack_, 1);
  connect(list_, &ThreadList::filled, this, [this](int, bool shown) {
    if (shown) return stack_->show_content();
    if (!filter_->text().trimmed().isEmpty()) return stack_->show_empty(EmptyPicture::Search, tr("No thread matches “%1”").arg(filter_->text().trimmed()));
    stack_->show_empty(EmptyPicture::Search, tr("No threads yet"), tr("Conversations with the Assistant are kept in the project and listed here, the AI's work under way first."));
  });
  filter_ = filter;
  new RowsFilter(window.workspace().store(), filter, nullptr, [this](const TextFilter& f) {
    list_->set_filter(f);
    return 0;
  });
  connect(add, &QToolButton::clicked, this, [this, &work] {
    work.new_chat();
    Q_EMIT thread_opened();
  });
  connect(list_, &ThreadList::thread_opened, this, &ThreadsPanel::thread_opened);
  connect(list_, &ThreadList::runs_asked, this, &ThreadsPanel::runs_asked);
}

void ThreadsPanel::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  list_->refresh();
}

}  // namespace geryon::ui
