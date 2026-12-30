#include "geryon/ui/python_panel.hh"

#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QRegularExpression>
#include <QLabel>
#include <QPlainTextEdit>
#include <QLineEdit>
#include <QScrollBar>
#include <QTextBlock>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

#include "geryon/ui/drop_down.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/script_editor.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

constexpr int kMostInputLines = 10;

/// What a line starts with, to start the next one the same.
[[nodiscard]] QString indent_of(const QString& line) {
  int n = 0;
  while (n < line.size() && (line[n] == QLatin1Char(' ') || line[n] == QLatin1Char('\t'))) ++n;
  return line.left(n);
}

[[nodiscard]] QString common_prefix(const QStringList& names) {
  if (names.isEmpty()) return {};
  QString prefix = names.front();
  for (const QString& name : names) {
    int n = 0;
    while (n < prefix.size() && n < name.size() && prefix[n] == name[n]) ++n;
    prefix.truncate(n);
  }
  return prefix;
}

/// The line typed in, its prompt before it in the field, on the text's own line.
class PromptEdit final : public QPlainTextEdit {
 public:
  explicit PromptEdit(QWidget* parent) : QPlainTextEdit(parent), prompt_(new QLabel(QStringLiteral(">>>"), this)) { prompt_->setAttribute(Qt::WA_TransparentForMouseEvents); }
  [[nodiscard]] QLabel* prompt() const { return prompt_; }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QPlainTextEdit::resizeEvent(event);
    place();
  }
  void changeEvent(QEvent* event) override {
    QPlainTextEdit::changeEvent(event);
    if (event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange) place();
  }

 private:
  void place() {
    if (prompt_ == nullptr) return;
    prompt_->setFont(font());
    const int width = prompt_->fontMetrics().horizontalAdvance(QStringLiteral(">>>"));
    setViewportMargins(width + space(Space::XS), 0, 0, 0);
    const QPoint text = viewport()->geometry().topLeft() + QPoint(0, static_cast<int>(document()->documentMargin()));
    prompt_->setGeometry(text.x() - width - space(Space::XS) + static_cast<int>(document()->documentMargin()), text.y(), width, prompt_->fontMetrics().height());
  }
  QLabel* prompt_;
};

}  // namespace

PythonPanel::PythonPanel(settings::Store& store, ScriptHost& host, QWidget* parent) : QWidget(parent), store_(store), host_(host) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);

  QHBoxLayout* bar = bar_layout();
  status_ = new PanelAbout(store_, this);
  bar->addWidget(status_);
  const auto button = [&](const char* icon_name, const QString& tip, auto pressed) {
    QToolButton* b = bar_button(icon_name, tip, this);
    connect(b, &QToolButton::clicked, this, pressed);
    bar->addWidget(b);
    return b;
  };
  interrupt_ = button("circle-stop", tr("Interrupt (Ctrl+C)"), [this] { host_.interrupt(); });
  button("eraser", tr("Clear (Ctrl+L)"), [this] { clear(); });
  // Find and Scroll Lock.
  find_ = panel_filter(this, tr("Find…"));
  find_->setObjectName(QStringLiteral("PythonFind"));
  connect(find_, &QLineEdit::returnPressed, this, [this] { (void)find_next(find_->text()); });
  bar->addWidget(find_);
  lock_ = bar_button("pin", tr("Scroll Lock: the output stays where it is as more comes"), this);
  lock_->setObjectName(QStringLiteral("PythonScrollLock"));
  lock_->setCheckable(true);
  connect(lock_, &QToolButton::toggled, this, [this](bool on) { locked_ = on; });
  bar->addWidget(lock_);
  button("rotate-ccw", tr("Forget what the console defined"), [this] {
    host_.reset();
    append(tr("# The console's names are forgotten.\n"), Kind::Prompt);
  });
  layout->addLayout(bar);

  output_ = new QPlainTextEdit(this);
  output_->setObjectName(QStringLiteral("PythonOutput"));
  output_->setReadOnly(true);
  output_->setFrameShape(QFrame::NoFrame);
  output_->setLineWrapMode(QPlainTextEdit::WidgetWidth);
  layout->addWidget(output_, 1);
  // What's shown stays at its end as more comes and as the panel changes size, until it's
  // scrolled away from there; scrolled back to its end, it stays there again.
  QScrollBar* scroll = output_->verticalScrollBar();
  connect(scroll, &QScrollBar::rangeChanged, this, [this, scroll] {
    if (follow_ && !locked_) scroll->setValue(scroll->maximum());
  });
  connect(scroll, &QScrollBar::valueChanged, this, [this, scroll](int value) { follow_ = value >= scroll->maximum() - 2; });

  QHBoxLayout* entry = bar_layout();
  auto* input = new PromptEdit(this);
  input_ = input;
  prompt_ = input->prompt();
  prompt_->setObjectName(QStringLiteral("PythonPrompt"));
  input_->setObjectName(QStringLiteral("PythonInput"));
  input_->setProperty("content", false);  // a field to type in, not the panel's content
  input_->setFrameShape(QFrame::NoFrame);
  input_->setLineWrapMode(QPlainTextEdit::WidgetWidth);
  input_->setTabChangesFocus(false);
  input_->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
  input_->installEventFilter(this);
  entry->addWidget(input_, 1);
  layout->addLayout(entry);
  setFocusProxy(input_);
  connect(input_, &QPlainTextEdit::textChanged, this, [this] {
    resize_input();
    hide_candidates();
  });

  names_ = new DropList(input_);
  names_->setObjectName(QStringLiteral("PythonCompletions"));
  connect(names_, &DropList::taken, this, [this](int row) { accept_candidate(names_->rows()[static_cast<std::size_t>(row)].text); });

  connect(&host_, &ScriptHost::started, this, [this] { update_state(); });
  connect(&host_, &ScriptHost::failed, this, [this](const QString& why) {
    append(tr("Python didn't start: %1\n").arg(why), Kind::Error);
    update_state();
  });
  connect(&host_, &ScriptHost::busy_changed, this, [this] { update_state(); });
  connect(&host_, &ScriptHost::output, this, [this](const QString& text, bool error) { append(text, error ? Kind::Error : Kind::Out); });
  connect(&host_, &ScriptHost::console_shown, this, &PythonPanel::show);
  // A link in what's shown is followed with a click; the pointer says it is one.
  output_->viewport()->setMouseTracking(true);
  output_->viewport()->installEventFilter(this);
  connect(&host_, &ScriptHost::accepted, this, [this] {
    if (!waiting_) return;  // another window's input
    // It's whole: it goes up with its prompts, and into the history, before what it prints.
    const QStringList lines = submitted_.split(QLatin1Char('\n'));
    for (int i = 0; i < lines.size(); ++i) {
      if (i == lines.size() - 1 && lines.size() > 1 && lines[i].trimmed().isEmpty()) break;  // the blank line that ended a block
      append(i == 0 ? QStringLiteral(">>> ") : QStringLiteral("... "), Kind::Prompt);
      append(lines[i] + QLatin1Char('\n'), Kind::Echo);
    }
    QString kept = submitted_;
    while (kept.endsWith(QLatin1Char('\n')) || kept.endsWith(QLatin1Char(' '))) kept.chop(1);
    if (!kept.isEmpty() && (history_.empty() || history_.back() != kept)) history_.push_back(kept);
    const auto most = static_cast<std::size_t>(std::max<std::int64_t>(0, store_.get(keys::console_history_size)));
    if (history_.size() > most) history_.erase(history_.begin(), history_.end() - static_cast<std::ptrdiff_t>(most));
    history_at_ = -1;
    typed_.clear();
    continuing_ = false;
    input_->clear();
  });
  connect(&host_, &ScriptHost::finished, this, [this](bool incomplete, bool) {
    if (!waiting_) return;
    waiting_ = false;
    if (incomplete) {
      // It wants more: the next line starts where a block's would.
      continuing_ = true;
      const QString last = submitted_.section(QLatin1Char('\n'), -1);
      QString next = indent_of(last);
      if (last.trimmed().endsWith(QLatin1Char(':'))) next += QStringLiteral("    ");
      input_->setPlainText(submitted_ + QLatin1Char('\n') + next);
      input_->moveCursor(QTextCursor::End);
    }
    update_state();
    Q_EMIT finished();
  });
  connect(&host_, &ScriptHost::completed, this, &PythonPanel::take_completions);

  subscription_ = store_.subscribe([this](const std::vector<std::string>&) { apply_settings(); });
  if (auto* themes = ThemeManager::instance()) connect(themes, &ThemeManager::changed, this, [this] { apply_settings(); });
  apply_settings();
  update_state();
}

void PythonPanel::apply_settings() {
  const QFont font = code_font(store_);
  output_->setFont(font);
  input_->setFont(font);
  prompt_->setFont(font);
  output_->setMaximumBlockCount(static_cast<int>(store_.get(keys::console_scrollback)));
  if (const ThemeManager* themes = ThemeManager::instance()) {
    prompt_->setStyleSheet(QStringLiteral("color:%1").arg(themes->color("ui.placeholder_text").name()));
  }
  resize_input();
}

void PythonPanel::update_state() {
  const bool busy = host_.busy();
  interrupt_->setEnabled(busy);
  prompt_->setText(continuing_ ? QStringLiteral("...") : QStringLiteral(">>>"));
  // Which Python it is, as long as nothing's typed.
  const QString version = host_.python_version();
  input_->setPlaceholderText(tr("%1: gy.program is the program in front, gy.here the cursor").arg(version.isEmpty() ? tr("Python") : tr("Python %1").arg(version)));
  status_->set(!host_.failure().isEmpty() ? tr("Python didn't start") : busy ? tr("Running…") : QString());
}

void PythonPanel::resize_input() {
  const int lines = std::clamp(input_->document()->blockCount(), 1, kMostInputLines);
  const QFontMetrics metrics(input_->font());
  // What the style puts around the text (its border and padding): the widget less its viewport,
  // once it has been laid out.
  const int around = input_->isVisible() && input_->viewport()->height() > 0 ? std::max(0, input_->height() - input_->viewport()->height()) : 12;
  input_->setFixedHeight(lines * metrics.lineSpacing() + 2 * static_cast<int>(input_->document()->documentMargin()) + around + 2);
}

namespace {

/// A link's look: the theme's link color, underlined.
[[nodiscard]] QTextCharFormat link_format(const QString& href) {
  QTextCharFormat format;
  format.setAnchor(true);
  format.setAnchorHref(href);
  format.setFontUnderline(true);
  if (const ThemeManager* themes = ThemeManager::instance()) format.setForeground(themes->color("ui.link"));
  return format;
}

}  // namespace

bool PythonPanel::find_next(const QString& text) {
  if (text.isEmpty()) return false;
  if (output_->find(text)) return true;
  output_->moveCursor(QTextCursor::Start);
  return output_->find(text);
}

void PythonPanel::focus_find() {
  find_->setFocus();
  find_->selectAll();
}

void PythonPanel::set_scroll_lock(bool on) {
  locked_ = on;
  if (lock_ != nullptr && lock_->isChecked() != on) lock_->setChecked(on);
}

void PythonPanel::append(const QString& text, Kind kind) {
  if (text.isEmpty()) return;
  QTextCharFormat format;
  if (const ThemeManager* themes = ThemeManager::instance()) {
    if (kind == Kind::Error) format.setForeground(themes->color("ui.error"));
    if (kind == Kind::Prompt) format.setForeground(themes->color("ui.placeholder_text"));
  }
  QTextCursor cursor(output_->document());
  cursor.movePosition(QTextCursor::End);
  if (kind == Kind::Error) {
    // A traceback's `File "…", line N` is a link to the file at that line.
    static const QRegularExpression traceback(QStringLiteral(R"re(File "([^"]+)", line (\d+))re"));
    qsizetype at = 0;
    for (auto it = traceback.globalMatch(text); it.hasNext();) {
      const QRegularExpressionMatch m = it.next();
      cursor.insertText(text.mid(at, m.capturedStart() - at), format);
      cursor.insertText(m.captured(), link_format(edit_link(m.captured(1), m.captured(2).toInt())));
      at = m.capturedEnd();
    }
    cursor.insertText(text.mid(at), format);
  } else if (kind == Kind::Out) {
    // What reads as an address (eight or more hex digits, 0x or not) is a link: a value's repr,
    // what a script prints.
    static const QRegularExpression address(QStringLiteral(R"(\b(?:0x)?[0-9A-Fa-f]{8,16}\b)"));
    qsizetype at = 0;
    for (auto it = address.globalMatch(text); it.hasNext();) {
      const QRegularExpressionMatch m = it.next();
      cursor.insertText(text.mid(at, m.capturedStart() - at), format);
      cursor.insertText(m.captured(), link_format(QStringLiteral("text:") + m.captured()));
      at = m.capturedEnd();
    }
    cursor.insertText(text.mid(at), format);
  } else {
    cursor.insertText(text, format);
  }
  if (follow_) output_->verticalScrollBar()->setValue(output_->verticalScrollBar()->maximum());
}

void PythonPanel::show(const QString& kind, const QString& payload) {
  const QJsonObject shown = QJsonDocument::fromJson(payload.toUtf8()).object();
  QTextCursor cursor(output_->document());
  cursor.movePosition(QTextCursor::End);
  const QTextCharFormat plain;
  const QString title = shown.value(QStringLiteral("title")).toString();
  if (!title.isEmpty()) cursor.insertText(title + QLatin1Char('\n'), plain);
  if (kind == QLatin1String("table")) {
    // Aligned columns, as outside the application, a number to the right, an address a link.
    const QJsonArray columns = shown.value(QStringLiteral("columns")).toArray();
    const QJsonArray rows = shown.value(QStringLiteral("rows")).toArray();
    std::vector<int> widths;
    std::vector<bool> numeric;
    for (const QJsonValue& c : columns) {
      widths.push_back(static_cast<int>(c.toString().size()));
      numeric.push_back(!rows.isEmpty());
    }
    for (const QJsonValue& r : rows) {
      const QJsonArray row = r.toArray();
      for (int i = 0; i < row.size() && i < static_cast<int>(widths.size()); ++i) {
        const QJsonObject cell = row[i].toObject();
        widths[i] = std::max(widths[i], static_cast<int>(cell.value(QStringLiteral("text")).toString().size()));
        if (!cell.value(QStringLiteral("number")).toBool() && !cell.value(QStringLiteral("text")).toString().isEmpty()) numeric[i] = false;
      }
    }
    const auto cell_text = [&](const QString& text, int i) { return numeric[i] ? text.rightJustified(widths[i]) : text.leftJustified(widths[i]); };
    QStringList header, rule;
    for (int i = 0; i < columns.size(); ++i) {
      header << cell_text(columns[i].toString(), i);
      rule << QString(widths[i], QLatin1Char('-'));
    }
    cursor.insertText(header.join(QStringLiteral("  ")).trimmed() + QLatin1Char('\n') + rule.join(QStringLiteral("  ")) + QLatin1Char('\n'), plain);
    for (const QJsonValue& r : rows) {
      const QJsonArray row = r.toArray();
      for (int i = 0; i < row.size() && i < columns.size(); ++i) {
        const QJsonObject cell = row[i].toObject();
        const QString text = cell_text(cell.value(QStringLiteral("text")).toString(), i);
        const QString where = cell.value(QStringLiteral("address")).toString();
        if (i > 0) cursor.insertText(QStringLiteral("  "), plain);
        if (where.isEmpty()) {
          cursor.insertText(i + 1 == row.size() ? text.trimmed() : text, plain);
        } else {
          const QString trimmed = text.trimmed();
          cursor.insertText(trimmed, link_format(where));
          if (i + 1 < row.size()) cursor.insertText(QString(text.size() - trimmed.size(), QLatin1Char(' ')), plain);
        }
      }
      cursor.insertText(QStringLiteral("\n"), plain);
    }
  } else if (kind == QLatin1String("addresses")) {
    for (const QJsonValue& value : shown.value(QStringLiteral("items")).toArray()) {
      const QJsonObject place = value.toObject();
      const QString where = place.value(QStringLiteral("address")).toString();
      const QString shown_as = place.value(QStringLiteral("shown")).toString();
      cursor.insertText(shown_as, link_format(where.isEmpty() ? QStringLiteral("text:") + shown_as : where));
      const QString text = place.value(QStringLiteral("text")).toString();
      cursor.insertText((text.isEmpty() ? QString() : QStringLiteral("  ") + text) + QLatin1Char('\n'), plain);
    }
  } else {
    cursor.insertText(shown.value(QStringLiteral("text")).toString() + QLatin1Char('\n'), plain);
  }
  if (follow_) output_->verticalScrollBar()->setValue(output_->verticalScrollBar()->maximum());
}

QStringList PythonPanel::links() const {
  QStringList out;
  for (QTextBlock block = output_->document()->begin(); block.isValid(); block = block.next()) {
    for (auto it = block.begin(); !it.atEnd(); ++it) {
      const QTextFragment fragment = it.fragment();
      if (fragment.isValid() && fragment.charFormat().isAnchor()) out << fragment.charFormat().anchorHref();
    }
  }
  return out;
}

void PythonPanel::follow(const QString& link) { Q_EMIT link_followed(link); }

void PythonPanel::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  resize_input();  // the style's border and padding are known now
}

void PythonPanel::clear() { output_->clear(); }

void PythonPanel::focus_input() { input_->setFocus(); }

QString PythonPanel::output_text() const { return output_->toPlainText(); }

QString PythonPanel::input_text() const { return input_->toPlainText(); }

void PythonPanel::set_input_text(const QString& text) {
  input_->setPlainText(text);
  input_->moveCursor(QTextCursor::End);
}

QString PythonPanel::prompt() const { return prompt_->text(); }

QStringList PythonPanel::candidates() const {
  QStringList out;
  if (!names_->isVisible()) return out;
  for (const DropRow& row : names_->rows()) out.push_back(row.text);
  return out;
}

void PythonPanel::run(const QString& source) {
  set_input_text(source);
  enter();
}

void PythonPanel::enter() {
  if (waiting_) return;  // one at a time, as at Python's own prompt
  hide_candidates();
  QString source = input_->toPlainText();
  if (source.trimmed().isEmpty()) {
    // Nothing to run: an empty prompt goes up, as it does at Python's.
    append(QStringLiteral(">>> \n"), Kind::Prompt);
    input_->clear();
    continuing_ = false;
    update_state();
    Q_EMIT finished();
    return;
  }
  // Enter on a line of nothing but its indentation ends a block, as a blank line does.
  if (const qsizetype last = source.lastIndexOf(QLatin1Char('\n')); last >= 0 && source.mid(last + 1).trimmed().isEmpty()) source.truncate(last + 1);
  submitted_ = source;
  waiting_ = true;
  host_.submit(source);
  update_state();
}

void PythonPanel::history_step(int by) {
  if (history_.empty()) return;
  const int size = static_cast<int>(history_.size());
  if (history_at_ == -1) {
    if (by > 0) return;
    typed_ = input_->toPlainText();
    history_at_ = size - 1;
  } else {
    history_at_ += by;
    if (history_at_ < 0) history_at_ = 0;
    if (history_at_ >= size) {
      history_at_ = -1;
      set_input_text(typed_);
      return;
    }
  }
  set_input_text(history_[static_cast<std::size_t>(history_at_)]);
}

void PythonPanel::complete() {
  const QTextCursor cursor = input_->textCursor();
  const QString before = input_->toPlainText().left(cursor.position());
  completing_ = host_.complete(before);
}

void PythonPanel::take_completions(int ticket, int replaces, const QStringList& candidates) {
  if (ticket != completing_) return;  // an earlier asking, or another window's
  completing_ = 0;
  replaces_ = replaces;
  if (candidates.isEmpty()) {
    hide_candidates();
  } else if (candidates.size() == 1) {
    accept_candidate(candidates.front());
  } else {
    // As far as they agree goes in; the rest are on offer under the cursor.
    QTextCursor cursor = input_->textCursor();
    const QString typed = input_->toPlainText().mid(cursor.position() - replaces, replaces);
    const QString prefix = common_prefix(candidates);
    if (prefix.size() > typed.size()) {
      cursor.insertText(prefix.mid(typed.size()));
      replaces_ = static_cast<int>(prefix.size());
    }
    std::vector<DropRow> rows;
    for (const QString& c : candidates) {
      DropRow row;
      row.text = c;
      row.column = false;
      row.code = true;
      row.typed = c.left(replaces_);
      rows.push_back(std::move(row));
    }
    names_->set_rows(std::move(rows));
    names_->set_current(0);
    QTextCursor word = input_->textCursor();
    word.setPosition(word.position() - replaces_);
    const QRect at = input_->cursorRect(word);
    names_->open_at_word(QRect(input_->viewport()->mapToGlobal(at.topLeft()), at.size()));
  }
  Q_EMIT completed();
}

void PythonPanel::accept_candidate(const QString& candidate) {
  QTextCursor cursor = input_->textCursor();
  cursor.setPosition(cursor.position() - replaces_, QTextCursor::KeepAnchor);
  // insertText changes the input, which closes the list: the cursor is ready before it does.
  const QString chosen = candidate;
  cursor.insertText(chosen);
  input_->setTextCursor(cursor);
  hide_candidates();
}

void PythonPanel::hide_candidates() {
  names_->hide();
}

bool PythonPanel::eventFilter(QObject* watched, QEvent* event) {
  if (output_ != nullptr && watched == output_->viewport()) {
    if (event->type() == QEvent::MouseMove) {
      const QString link = output_->anchorAt(static_cast<QMouseEvent*>(event)->position().toPoint());
      output_->viewport()->setCursor(link.isEmpty() ? Qt::IBeamCursor : Qt::PointingHandCursor);
    } else if (event->type() == QEvent::MouseButtonRelease && static_cast<QMouseEvent*>(event)->button() == Qt::LeftButton &&
               !output_->textCursor().hasSelection()) {
      if (const QString link = output_->anchorAt(static_cast<QMouseEvent*>(event)->position().toPoint()); !link.isEmpty()) follow(link);
    }
    return QWidget::eventFilter(watched, event);
  }
  if (watched != input_ || event->type() != QEvent::KeyPress) return QWidget::eventFilter(watched, event);
  auto* key = static_cast<QKeyEvent*>(event);
  const Qt::KeyboardModifiers modifiers = key->modifiers() & ~Qt::KeypadModifier;
  // The completions on offer take the keys that choose among them.
  if (names_->take_key(key)) return true;
  switch (key->key()) {
    case Qt::Key_Return:
    case Qt::Key_Enter:
      if (modifiers == Qt::ShiftModifier) {
        // A new line, as the last one was indented, without running anything.
        const QString line = input_->textCursor().block().text();
        input_->insertPlainText(QLatin1Char('\n') + indent_of(line));
        return true;
      }
      if (modifiers == Qt::NoModifier) {
        enter();
        return true;
      }
      break;
    case Qt::Key_Up:
      if (modifiers == Qt::NoModifier && input_->textCursor().blockNumber() == 0) {
        history_step(-1);
        return true;
      }
      break;
    case Qt::Key_Down:
      if (modifiers == Qt::NoModifier && input_->textCursor().blockNumber() == input_->document()->blockCount() - 1) {
        history_step(1);
        return true;
      }
      break;
    case Qt::Key_Tab: {
      if (modifiers != Qt::NoModifier) break;
      const QTextCursor cursor = input_->textCursor();
      const QString before = cursor.block().text().left(cursor.positionInBlock());
      if (before.trimmed().isEmpty()) {
        input_->insertPlainText(QStringLiteral("    "));  // at a line's start, Tab indents
      } else {
        complete();
      }
      return true;
    }
    case Qt::Key_C:
      if (modifiers == Qt::ControlModifier && !input_->textCursor().hasSelection() && host_.busy()) {
        host_.interrupt();
        return true;
      }
      break;
    case Qt::Key_L:
      if (modifiers == Qt::ControlModifier) {
        clear();
        return true;
      }
      break;
    default: break;
  }
  return QWidget::eventFilter(watched, event);
}

}  // namespace geryon::ui
