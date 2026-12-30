#pragma once

#include <QAbstractItemView>
#include <QAction>
#include <QEvent>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPainter>
#include <QPersistentModelIndex>
#include <QPointer>
#include <QTableView>
#include <QTimer>
#include <QToolButton>

#include <algorithm>
#include <functional>
#include <initializer_list>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui_core/design.hh"
#include "theme/tips.hh"

namespace geryon::ui {

/// Asked of a cell whose setData() returned false: why what was typed was refused; empty where it
/// wasn't (it was the same, or was let go of at a question).
constexpr int kRefusedRole = Qt::UserRole + 900;

/// What's wrong with what's typed in a view's cell: its frame red, and the words right under it (over
/// it where there's no room) until it's typed in again or closes. None takes them away.
inline void set_cell_problem(QAbstractItemView* view, QLineEdit* line, const QString& why) {
  QWidget* page = view->viewport();
  auto* note = page->findChild<QLabel*>(QStringLiteral("CellProblem"), Qt::FindDirectChildrenOnly);
  if (line->property("error").toBool() != !why.isEmpty()) {
    line->setProperty("error", !why.isEmpty());
    restyle(line);
  }
  if (why.isEmpty()) {
    if (note != nullptr) note->hide();
    return;
  }
  if (note == nullptr) {
    note = new QLabel(page);
    note->setObjectName(QStringLiteral("CellProblem"));
    note->setTextFormat(Qt::PlainText);
    note->setWordWrap(true);
  }
  // It goes with its cell's editor, unless it has been said of another since: the one refused is
  // deleted after the cell is opened again.
  const auto whose = [](const QObject* editor) { return QVariant::fromValue(reinterpret_cast<quintptr>(editor)); };
  if (note->property("editor") != whose(line)) {
    note->setProperty("editor", whose(line));
    QObject::connect(line, &QObject::destroyed, note, [note, whose](const QObject* gone) {
      if (note->property("editor") == whose(gone)) note->hide();
    });
  }
  note->setText(why);
  note->ensurePolished();
  const QRect cell = line->geometry();
  const int room = page->width() - 2 * space(Space::S);
  const int whole = note->fontMetrics().horizontalAdvance(why) + 4 * space(Space::S);
  const int width = std::min(room, std::clamp(whole, cell.width(), std::max(cell.width(), 420)));
  const int height = note->heightForWidth(width);
  const int left = std::clamp(cell.left(), space(Space::S), std::max(space(Space::S), page->width() - space(Space::S) - width));
  const bool over = cell.bottom() + 2 + height > page->height() && cell.top() - 2 - height >= 0;
  note->setGeometry(left, over ? cell.top() - 2 - height : cell.bottom() + 2, width, height);
  note->show();
  note->raise();
}

/// An editor's cells: what Enter or Tab leaves in one and is refused opens there again, saying why
/// under it, to be put right rather than typed again. Left with a click elsewhere, the cell goes back
/// to what it had.
class CellDelegate : public RowDelegate {
 public:
  explicit CellDelegate(QAbstractItemView* view) : RowDelegate(view), view_(view) {}

  std::function<void()> opened;      ///< a cell's editor opened
  std::function<void()> said_there;  ///< why a cell's text was refused is said at the cell

  QWidget* createEditor(QWidget* parent, const QStyleOptionViewItem& option, const QModelIndex& index) const final {
    QWidget* w = make_editor(parent, option, index);
    if (auto* line = qobject_cast<QLineEdit*>(w)) {
      const QPersistentModelIndex at(index);
      QObject::connect(line, &QLineEdit::textEdited, line, [this, line, at](const QString& text) { set_cell_problem(view_, line, at.isValid() ? wrong_with(at, text) : QString()); });
    }
    if (opened) opened();
    return w;
  }

  void setModelData(QWidget* editor, QAbstractItemModel* model, const QModelIndex& index) const override {
    auto* line = qobject_cast<QLineEdit*>(editor);
    if (line == nullptr) return RowDelegate::setModelData(editor, model, index);
    const bool here = line->hasFocus();
    const QPersistentModelIndex at(index);
    const QString text = line->text();
    if (model->setData(index, text, Qt::EditRole) || !here || !at.isValid()) return;
    const QString why = at.data(kRefusedRole).toString();
    if (why.isEmpty()) return;
    QTimer::singleShot(0, view_, [this, at, text, why] { open_again(at, text, why); });
  }

 protected:
  virtual QWidget* make_editor(QWidget* parent, const QStyleOptionViewItem& option, const QModelIndex& index) const {
    return RowDelegate::createEditor(parent, option, index);
  }
  /// What's wrong with a cell's text as it's typed; empty where that's told once it's entered.
  [[nodiscard]] virtual QString wrong_with(const QModelIndex& /*index*/, const QString& /*text*/) const { return {}; }

 private:
  void open_again(const QPersistentModelIndex& at, const QString& text, const QString& why) const {
    if (!at.isValid() || at.model() != view_->model()) return;
    // Tab went on to the next cell.
    if (QWidget* next = view_->indexWidget(view_->currentIndex())) Q_EMIT const_cast<CellDelegate*>(this)->closeEditor(next, NoHint);
    view_->setCurrentIndex(at);
    view_->edit(at);
    auto* line = qobject_cast<QLineEdit*>(view_->indexWidget(at));
    if (line == nullptr) return;
    line->setText(text);
    line->setFocus(Qt::OtherFocusReason);
    line->selectAll();
    set_cell_problem(view_, line, why);
    if (said_there) said_there();
  }

  QAbstractItemView* view_;
};

/// Gives `table` the keyboard back once what it shows is read again, where it had it: itself, in a cell
/// that closes with its rows, or on one of `buttons`, which go off as they're used.
class KeepKeyboard {
 public:
  KeepKeyboard(QAbstractItemView* table, std::initializer_list<const QWidget*> buttons) {
    const QWidget* now = table->window()->focusWidget();
    if (now != nullptr && (now == table || table->isAncestorOf(now) || std::ranges::find(buttons, now) != buttons.end())) table_ = table;
  }
  ~KeepKeyboard() {
    if (table_ != nullptr) table_->setFocus();
  }
  KeepKeyboard(const KeepKeyboard&) = delete;
  KeepKeyboard& operator=(const KeepKeyboard&) = delete;

 private:
  QPointer<QAbstractItemView> table_;
};

/// A command by its id.
using FindCommand = std::function<QAction*(const char* id)>;
/// Why a command can't be used on what's in the editor now; empty where it can.
using WhyNot = std::function<QString(std::string_view id)>;

/// An editor's buttons on or off as their commands can be used now, saying why where they can't.
inline void update_editor_tools(const QWidget* host, const WhyNot& why_not) {
  for (auto* b : host->findChildren<QToolButton*>(QStringLiteral("EditorTool"))) {
    const QString why = why_not(b->property("command").toByteArray().toStdString());
    b->setEnabled(why.isEmpty());
    b->setToolTip(why.isEmpty() ? b->accessibleName() : why);
  }
}

/// Those of a row's buttons that fit its width, in their order; the rest are hidden.
class FittingTools final : public QObject {
 public:
  FittingTools(QWidget* host, std::vector<QToolButton*> buttons, const QToolButton* last) : QObject(host), buttons_(std::move(buttons)), last_(last) {
    host->installEventFilter(this);
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::Resize) {
      const auto* host = static_cast<QWidget*>(watched);
      const int gap = host->layout()->spacing();
      int room = host->width() - last_->sizeHint().width() - 2 * space(Space::S);  // the gaps between its groups
      for (QToolButton* b : buttons_) {
        room -= b->sizeHint().width() + gap;
        b->setVisible(room >= 0);
      }
    }
    return QObject::eventFilter(watched, event);
  }

 private:
  std::vector<QToolButton*> buttons_;
  const QToolButton* last_;
};

/// A type editor's acts where they can be seen: `buttons` as a row of icons (their names and keys
/// in their tooltips) with `more`, and those that don't fit, under its ···; and the two together as
/// `table`'s context menu.
/// "-" separates. The commands act in the editor with the keyboard, so the table takes it first.
inline void add_editor_tools(QHBoxLayout* row, QAbstractItemView* table, const std::vector<const char*>& buttons, const std::vector<const char*>& more, const FindCommand& find,
                             const WhyNot& why_not = {}) {
  QWidget* host = row->parentWidget();
  const auto run = [table](QAction* command) {
    table->setFocus(Qt::OtherFocusReason);
    command->trigger();
  };
  const auto fill = [find, run, why_not](ItemMenu& menu, const std::vector<const char*>& ids) {
    for (const char* id : ids) {
      if (std::string_view(id) == "-") {
        menu.addSeparator();
        continue;
      }
      QAction* command = find(id);
      if (command == nullptr || !command->isVisible()) continue;
      QAction* a = menu.addAction(command->icon(), command->text());
      a->setShortcut(command->shortcut());
      a->setShortcutVisibleInContextMenu(true);
      a->setEnabled(!why_not || why_not(id).isEmpty());
      QObject::connect(a, &QAction::triggered, command, [run, command] { run(command); });
    }
  };
  std::vector<QToolButton*> shown;
  std::vector<const char*> shown_ids;
  for (const char* id : buttons) {
    if (std::string_view(id) == "-") {
      row->addSpacing(space(Space::S));
      continue;
    }
    QAction* command = find(id);
    if (command == nullptr) continue;
    auto* b = new QToolButton(host);
    b->setObjectName(QStringLiteral("EditorTool"));
    b->setProperty("command", QByteArray(id));
    b->setIcon(command->icon());
    b->setAutoRaise(true);
    b->setFocusPolicy(Qt::NoFocus);
    b->setAccessibleName(command->text());
    b->setToolTip(command->text());
    set_tip_keys(b, command->shortcut());
    QObject::connect(b, &QToolButton::clicked, command, [run, command] { run(command); });
    row->addWidget(b);
    shown.push_back(b);
    shown_ids.push_back(id);
  }
  auto* rest = new QToolButton(host);
  rest->setObjectName(QStringLiteral("EditorToolsMore"));
  rest->setIcon(icon("ellipsis"));
  rest->setAutoRaise(true);
  rest->setToolTip(QObject::tr("More"));
  rest->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(rest);
  QObject::connect(menu, &QMenu::aboutToShow, rest, [menu, fill, more, shown, shown_ids] {
    menu->clear();
    std::vector<const char*> hidden;
    for (std::size_t i = 0; i < shown.size(); ++i) {
      if (shown[i]->isHidden()) hidden.push_back(shown_ids[i]);
    }
    if (!hidden.empty()) {
      fill(*menu, hidden);
      menu->addSeparator();
    }
    fill(*menu, more);
  });
  rest->setMenu(menu);
  row->addWidget(rest);
  row->addStretch(1);
  host->setMinimumWidth(rest->sizeHint().width());
  new FittingTools(host, shown, rest);
  table->setContextMenuPolicy(Qt::CustomContextMenu);
  QObject::connect(table, &QWidget::customContextMenuRequested, table, [table, fill, buttons, more](const QPoint& at) {
    ItemMenu all(table);
    fill(all, buttons);
    all.addSeparator();
    fill(all, more);
    if (!all.actions().isEmpty()) all.exec(table->viewport()->mapToGlobal(at));
  });
}

/// Escape in `field` puts back what it was (`stored`) and says it's been undone.
class EscapeRestores final : public QObject {
 public:
  EscapeRestores(QLineEdit* field, std::function<QString()> stored, std::function<void()> undone)
      : QObject(field), field_(field), stored_(std::move(stored)), undone_(std::move(undone)) {
    field->installEventFilter(this);
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if ((event->type() != QEvent::KeyPress && event->type() != QEvent::ShortcutOverride) || static_cast<QKeyEvent*>(event)->key() != Qt::Key_Escape) return QObject::eventFilter(watched, event);
    if (event->type() == QEvent::KeyPress) {
      field_->setText(stored_());
      if (undone_) undone_();
    }
    event->accept();
    return true;
  }

 private:
  QLineEdit* field_;
  std::function<QString()> stored_;
  std::function<void()> undone_;
};

/// An EmptyState over a view's rows, as large as they are.
class OverRows final : public EmptyState {
 public:
  explicit OverRows(QAbstractItemView* view) : EmptyState(view->viewport()) {
    view->viewport()->installEventFilter(this);
    hide();
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::Resize && watched == parentWidget()) setGeometry(parentWidget()->rect());
    return EmptyState::eventFilter(watched, event);
  }
};

/// A table's columns as wide as they're meant to be, or, where they don't all fit, narrower together,
/// each as far as its least width: none is out of sight in a narrow tab. One dragged to a width stays.
class FittingColumns final : public QObject {
 public:
  struct Column {
    int index = 0, wanted = 0, least = 0;
  };
  FittingColumns(QTableView* table, std::vector<Column> columns) : QObject(table), header_(table->horizontalHeader()), columns_(std::move(columns)) {
    table->viewport()->installEventFilter(this);
    connect(header_, &QHeaderView::sectionResized, this, [this](int section) {
      if (!fitting_) std::erase_if(columns_, [section](const Column& c) { return c.index == section; });
    });
    fit(table->viewport()->width());
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::Resize) fit(static_cast<QWidget*>(watched)->width());
    return QObject::eventFilter(watched, event);
  }

 private:
  void fit(int room) {
    int wanted = 0, least = 0;
    for (const Column& c : columns_) {
      wanted += c.wanted;
      least += c.least;
    }
    for (int i = 0; i < header_->count(); ++i) {
      if (header_->isSectionHidden(i) || std::ranges::find(columns_, i, &Column::index) != columns_.end()) continue;
      const bool rest = header_->sectionResizeMode(i) == QHeaderView::Stretch || (header_->stretchLastSection() && i == header_->count() - 1);
      room -= rest ? header_->minimumSectionSize() : header_->sectionSize(i);
    }
    fitting_ = true;
    for (const Column& c : columns_) {
      header_->resizeSection(c.index, room >= wanted ? c.wanted : room <= least ? c.least : c.least + (c.wanted - c.least) * (room - least) / (wanted - least));
    }
    fitting_ = false;
  }

  QHeaderView* header_;
  std::vector<Column> columns_;
  bool fitting_ = false;
};

/// One line of words, cut in the middle where they don't fit and whole in its tooltip.
class CutLabel final : public QLabel {
 public:
  explicit CutLabel(QWidget* parent) : QLabel(parent) { setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, QLabel::minimumSizeHint().height()}; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setPen(palette().color(foregroundRole()));
    p.drawText(contentsRect(), Qt::AlignLeft | Qt::AlignVCenter, fontMetrics().elidedText(text(), Qt::ElideMiddle, contentsRect().width()));
  }
};

}  // namespace geryon::ui
