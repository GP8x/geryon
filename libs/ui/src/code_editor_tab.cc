#include "geryon/ui/code_editor_tab.hh"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QGuiApplication>
#include <QPointer>
#include <QFile>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStyle>
#include <QTextBlock>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <limits>

#include "c_highlighter.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "folding_row.hh"
#include "python_highlighter.hh"

namespace geryon::ui {

namespace {

QColor theme_color(std::string_view token, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  const QColor c = themes != nullptr ? themes->color(token) : QColor();
  return c.isValid() ? c : fallback;
}

constexpr int kIndent = 4;

}  // namespace

/// The text: line numbers and the syntax check's marks in a gutter, the cursor's line marked,
/// indenting with spaces, Return keeping the line's indent (and adding one after a Python ':').
class CodeEdit : public QPlainTextEdit {
 public:
  CodeEdit(CodeEditorTab::Language language, QWidget* parent) : QPlainTextEdit(parent), language_(language), gutter_(new Gutter(this)) {
    setLineWrapMode(QPlainTextEdit::NoWrap);
    setTabChangesFocus(false);
    connect(this, &QPlainTextEdit::blockCountChanged, this, [this] { setViewportMargins(gutter_width(), 0, 0, 0); });
    connect(this, &QPlainTextEdit::updateRequest, this, [this](const QRect& rect, int dy) {
      if (dy != 0) {
        gutter_->scroll(0, dy);
      } else {
        gutter_->update(0, rect.y(), gutter_->width(), rect.height());
      }
    });
    connect(this, &QPlainTextEdit::cursorPositionChanged, this, [this] { mark_line(); });
    setViewportMargins(gutter_width(), 0, 0, 0);
  }

  std::function<void()> on_complete;    ///< a dot typed (code_editor.complete asks too)

  /// Over the text's upper right corner, wherever that moves and whatever the bar says.
  void set_find_bar(FindBar* bar) {
    find_bar_ = bar;
    bar->installEventFilter(this);
  }
  std::vector<int> problem_lines;       ///< 1-based, marked in the gutter

  /// Offers `names` for the word that begins at `start`, under it, narrowed as the word grows.
  void offer(QStringList names, int start) {
    if (list_ == nullptr) {
      list_ = new DropList(this);
      connect(list_, &DropList::taken, this, [this](int row) {
        const QString name = list_->rows()[static_cast<std::size_t>(row)].text;
        list_->hide();
        QTextCursor word = word_typed();
        word.insertText(name);
        setTextCursor(word);
      });
    }
    names_ = std::move(names);
    word_at_ = start;
    narrow();
  }

  /// What's looked for, as a pattern; an empty one marks nothing.
  void look_for(const QRegularExpression& what) {
    looked_for_ = what;
    find_all();
  }
  void find_all() {
    matches_.clear();
    if (!looked_for_.pattern().isEmpty() && looked_for_.isValid()) {
      for (QTextBlock b = document()->begin(); b.isValid(); b = b.next()) {
        const QString text = b.text();
        QRegularExpressionMatchIterator all = looked_for_.globalMatch(text);
        while (all.hasNext()) {
          const QRegularExpressionMatch m = all.next();
          if (m.capturedLength() > 0) matches_.emplace_back(b.position() + static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength()));
        }
      }
    }
    mark_line();
  }
  /// Where the matches are, in the text's order: each one's start and length.
  [[nodiscard]] const std::vector<std::pair<int, int>>& matches() const { return matches_; }
  void mark_line() {
    QTextEdit::ExtraSelection line;
    line.format.setBackground(theme_color("code.current_line", palette().color(QPalette::AlternateBase)));
    line.format.setProperty(QTextFormat::FullWidthSelection, true);
    line.cursor = textCursor();
    line.cursor.clearSelection();
    QList<QTextEdit::ExtraSelection> all{line};
    // The matches round the cursor: in a long file there can be more than are worth marking.
    constexpr std::ptrdiff_t kMarked = 500;
    const auto here = std::ranges::lower_bound(matches_, textCursor().selectionStart(), {}, &std::pair<int, int>::first) - matches_.begin();
    const auto last = std::min(here + kMarked, std::ssize(matches_));
    for (auto i = std::max<std::ptrdiff_t>(0, here - kMarked); i < last; ++i) {
      const auto& [start, length] = matches_[static_cast<std::size_t>(i)];
      QTextEdit::ExtraSelection found;
      found.format.setBackground(theme_color("listing.find_match", palette().color(QPalette::Highlight)));
      found.cursor = QTextCursor(document());
      found.cursor.setPosition(start);
      found.cursor.setPosition(start + length, QTextCursor::KeepAnchor);
      all << found;
    }
    // The syntax check's lines, underlined.
    for (int n : problem_lines) {
      QTextBlock b = document()->findBlockByNumber(n - 1);
      if (!b.isValid()) continue;
      QTextEdit::ExtraSelection bad;
      bad.format.setUnderlineStyle(QTextCharFormat::WaveUnderline);
      bad.format.setUnderlineColor(theme_color("ui.error", QGuiApplication::palette().color(QPalette::Text)));
      bad.cursor = QTextCursor(b);
      bad.cursor.movePosition(QTextCursor::EndOfBlock, QTextCursor::KeepAnchor);
      all << bad;
    }
    setExtraSelections(all);
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* e) override {
    if (watched == find_bar_ && (e->type() == QEvent::Show || e->type() == QEvent::LayoutRequest)) place_find_bar();
    return QPlainTextEdit::eventFilter(watched, e);
  }

  bool event(QEvent* e) override {
    // While names are on offer, the keys that choose among them are no command's.
    if (e->type() == QEvent::ShortcutOverride && list_ != nullptr && list_->isVisible()) {
      const int key = static_cast<QKeyEvent*>(e)->key();
      if (key == Qt::Key_Escape || key == Qt::Key_Return || key == Qt::Key_Enter || key == Qt::Key_Tab || key == Qt::Key_Up || key == Qt::Key_Down) {
        e->accept();
        return true;
      }
    }
    return QPlainTextEdit::event(e);
  }

  void resizeEvent(QResizeEvent* e) override {
    QPlainTextEdit::resizeEvent(e);
    const QRect r = contentsRect();
    gutter_->setGeometry(QRect(r.left(), r.top(), gutter_width(), r.height()));
    if (find_bar_ != nullptr) place_find_bar();
  }

  void keyPressEvent(QKeyEvent* e) override {
    // A key the find bar has no use for isn't typed into the text.
    if (find_bar_ != nullptr && find_bar_->isAncestorOf(QApplication::focusWidget())) return e->accept();
    if (list_ != nullptr && list_->isVisible()) {
      const int row = list_->current();
      // With the whole name typed there's nothing to take: Enter is the text's.
      if (row >= 0 && list_->rows()[static_cast<std::size_t>(row)].text == word_typed().selectedText() && e->key() != Qt::Key_Up && e->key() != Qt::Key_Down) {
        list_->hide();
      } else if (list_->take_key(e)) {
        return;
      }
    }
    if (isReadOnly()) {
      QPlainTextEdit::keyPressEvent(e);
      return;
    }
    if (e->key() == Qt::Key_Tab && (e->modifiers() & ~Qt::KeypadModifier) == Qt::NoModifier) {
      if (textCursor().hasSelection()) {
        indent(true);
      } else {
        // To the next stop, in spaces.
        const int column = textCursor().positionInBlock();
        insertPlainText(QString(kIndent - column % kIndent, QLatin1Char(' ')));
      }
      return;
    }
    if (e->key() == Qt::Key_Backtab) {
      indent(false);
      return;
    }
    if (e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter) {
      const QString line = textCursor().block().text().left(textCursor().positionInBlock());
      qsizetype spaces = 0;
      while (spaces < line.size() && line[spaces] == QLatin1Char(' ')) ++spaces;
      int more = 0;
      if (language_ == CodeEditorTab::Language::Python && line.trimmed().endsWith(QLatin1Char(':'))) more = kIndent;
      if (language_ == CodeEditorTab::Language::C && line.trimmed().endsWith(QLatin1Char('{'))) more = kIndent;
      QPlainTextEdit::keyPressEvent(e);
      insertPlainText(QString(static_cast<int>(spaces) + more, QLatin1Char(' ')));
      return;
    }
    QPlainTextEdit::keyPressEvent(e);
    if (language_ == CodeEditorTab::Language::Python && e->text() == QLatin1String(".") && on_complete) on_complete();
    if (list_ != nullptr && list_->isVisible()) narrow();
  }

 private:
  class Gutter : public QWidget {
   public:
    explicit Gutter(CodeEdit* text) : QWidget(text), text_(text) {}
    [[nodiscard]] QSize sizeHint() const override { return {text_->gutter_width(), 0}; }

   protected:
    void paintEvent(QPaintEvent* e) override { text_->paint_gutter(e); }

   private:
    CodeEdit* text_;
  };

  /// The word names are on offer for, as far as it's typed: selected.
  [[nodiscard]] QTextCursor word_typed() const {
    QTextCursor word = textCursor();
    const int end = word.position();
    word.setPosition(std::min(word_at_, end));
    word.setPosition(end, QTextCursor::KeepAnchor);
    return word;
  }

  void narrow() {
    QTextCursor word = word_typed();
    const QString typed = word.selectedText();
    const bool in_word = textCursor().position() >= word_at_ && std::ranges::all_of(typed, [](QChar c) { return c.isLetterOrNumber() || c == QLatin1Char('_'); });
    std::vector<DropRow> rows;
    if (in_word) {
      for (const int i : best_matches(typed, names_)) {
        DropRow row;
        row.text = names_[i];
        row.column = false;
        row.code = true;
        row.typed = typed;
        rows.push_back(std::move(row));
      }
    }
    if (rows.size() == 1 && rows.front().text == typed) rows.clear();
    list_->set_rows(std::move(rows));
    list_->set_current(0);
    word.setPosition(std::min(word_at_, word.position()));
    const QRect at = cursorRect(word);
    list_->open_at_word(QRect(viewport()->mapToGlobal(at.topLeft()), at.size()));
  }

  /// The selection's lines indented by a stop, or brought back by one.
  void indent(bool in) {
    QTextCursor c = textCursor();
    const int first = document()->findBlock(c.selectionStart()).blockNumber();
    const int last = document()->findBlock(c.selectionEnd() - (c.hasSelection() ? 1 : 0)).blockNumber();
    c.beginEditBlock();
    for (int n = first; n <= last; ++n) {
      QTextCursor at(document()->findBlockByNumber(n));
      if (in) {
        at.insertText(QString(kIndent, QLatin1Char(' ')));
        continue;
      }
      const QString text = at.block().text();
      int spaces = 0;
      while (spaces < kIndent && spaces < text.size() && text[spaces] == QLatin1Char(' ')) ++spaces;
      at.movePosition(QTextCursor::Right, QTextCursor::KeepAnchor, spaces);
      at.removeSelectedText();
    }
    c.endEditBlock();
  }

  [[nodiscard]] int gutter_width() const {
    const int digits = static_cast<int>(QString::number(std::max(1, blockCount())).size());
    return 18 + fontMetrics().horizontalAdvance(QLatin1Char('9')) * digits;
  }

  void paint_gutter(QPaintEvent* e) {
    QPainter p(gutter_);
    p.fillRect(e->rect(), theme_color("code.background", palette().color(QPalette::Base)));
    p.setFont(font());
    QTextBlock block = firstVisibleBlock();
    int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
    const QColor number = theme_color("code.address", palette().color(QPalette::PlaceholderText));
    const QColor bad = theme_color("ui.error", QGuiApplication::palette().color(QPalette::Text));
    while (block.isValid() && top <= e->rect().bottom()) {
      const int bottom = top + qRound(blockBoundingRect(block).height());
      if (block.isVisible() && bottom >= e->rect().top()) {
        const int line = block.blockNumber() + 1;
        if (std::ranges::find(problem_lines, line) != problem_lines.end()) {
          // The syntax check's mark: a dot before the number.
          p.setPen(Qt::NoPen);
          p.setBrush(bad);
          const int d = std::max(4, fontMetrics().height() / 3);
          p.drawEllipse(QRect(3, top + (fontMetrics().height() - d) / 2, d, d));
        }
        p.setPen(number);
        p.drawText(0, top, gutter_->width() - 6, fontMetrics().height(), Qt::AlignRight, QString::number(line));
      }
      block = block.next();
      top = bottom;
    }
  }

  CodeEditorTab::Language language_;
  void place_find_bar() {
    const QRect page = viewport()->geometry();
    const QSize size = find_bar_->sizeHint();
    const int width = std::min(size.width(), page.width() - 2 * space(Space::S));
    find_bar_->setGeometry(page.right() - width - space(Space::S), page.top() + space(Space::S), width, size.height());
  }

  FindBar* find_bar_ = nullptr;
  Gutter* gutter_;
  DropList* list_ = nullptr;  ///< the names offered, once there have been any
  QStringList names_;         ///< all of them
  int word_at_ = 0;           ///< where the word they're for begins
  QRegularExpression looked_for_;
  std::vector<std::pair<int, int>> matches_;
};

CodeEditorTab::Language CodeEditorTab::language_of(const std::filesystem::path& file) {
  const std::string ext = file.extension().string();
  if (ext == ".py" || ext == ".pyi") return Language::Python;
  if (ext == ".c" || ext == ".h" || ext == ".cc" || ext == ".cpp" || ext == ".hh" || ext == ".hpp" || ext == ".hxx") return Language::C;
  return Language::Plain;
}

CodeEditorTab::CodeEditorTab(const settings::Store& store, std::filesystem::path file, int line, QWidget* parent)
    : EditorTab(parent), store_(store), file_(std::move(file)), language_(language_of(file_)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);

  // What can be done with the file, at its top.
  auto* bar = new FoldingRow(this);
  bar->layout()->setContentsMargins(metrics::bar_margin, metrics::tight, metrics::bar_margin, metrics::tight);
  std::vector<QToolButton*> buttons;
  const auto button = [&](std::string_view glyph, const QString& text, const QString& tip) {
    auto* b = new QToolButton(bar);
    b->setText(text);
    b->setIcon(icon(glyph));
    b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    b->setToolTip(tip);
    b->setAutoRaise(true);
    bar->add(b);
    buttons.push_back(b);
    return b;
  };
  QToolButton* save = button("save", tr("Save"), tr("Save the file"));
  connect(save, &QToolButton::clicked, this, [this] {
    if (auto r = save_file(); !r) show_banner(QString::fromStdString(r.error().message), true);
  });
  run_ = button("play", tr("Run"), tr("Save the script and run it"));
  connect(run_, &QToolButton::clicked, this, [this] {
    if (!runner_) return;
    if (modified()) {
      if (auto r = save_file(); !r) return show_banner(QString::fromStdString(r.error().message), true);
    }
    runner_(file_);
  });
  debug_ = button("bug", tr("Debug"), tr("Save the script and run it under debugpy, for a debugger (VS Code's Attach to Geryon) to attach"));
  connect(debug_, &QToolButton::clicked, this, [this] {
    if (!debugger_) return;
    if (modified()) {
      if (auto r = save_file(); !r) return show_banner(QString::fromStdString(r.error().message), true);
    }
    debugger_(file_);
  });
  parse_ = button("refresh-cw", tr("Save and Parse Again"), tr("Save the header and parse the C source again"));
  connect(parse_, &QToolButton::clicked, this, [this] {
    if (auto r = save_file(); !r) return show_banner(QString::fromStdString(r.error().message), true);
    if (parse_again_) parse_again_();
  });
  copy_ = button("copy-plus", tr("Copy to My Scripts"), tr("A copy of the script in your own scripts folder, to edit"));
  connect(copy_, &QToolButton::clicked, this, [this] {
    if (!copy_mine_) return;
    auto copied = copy_mine_();
    if (!copied) return show_banner(QString::fromStdString(copied.error().message), true);
    file_ = *copied;
    language_ = language_of(file_);
    read_only_ = false;
    read_only_why_.clear();
    edit_->setReadOnly(false);
    load();  // as copied: a Java script's class renamed for its new file
    watch();
    banner_->hide();
    update_buttons();
    Q_EMIT title_changed();
  });
  external_ = button("external-link", tr("Open in External Editor"), tr("scripting.editor.command's editor"));
  connect(external_, &QToolButton::clicked, this, [this] {
    if (external_open_) external_open_(file_, current_line());
  });
  bar->add_step([buttons](bool given_up) {
    for (QToolButton* b : buttons) b->setToolButtonStyle(given_up ? Qt::ToolButtonIconOnly : Qt::ToolButtonTextBesideIcon);
  });
  layout->addWidget(bar);

  banner_ = new QLabel(this);
  banner_->setWordWrap(true);
  banner_->setContentsMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, metrics::bar_margin);
  banner_->hide();
  layout->addWidget(banner_);

  edit_ = new CodeEdit(language_, this);
  edit_->setFont(code_font(store_));
  QPalette pal = edit_->palette();
  pal.setColor(QPalette::Base, theme_color("code.background", pal.color(QPalette::Base)));
  pal.setColor(QPalette::Text, theme_color("code.text", pal.color(QPalette::Text)));
  edit_->setPalette(pal);
  if (language_ == Language::Python) {
    auto* h = new PythonHighlighter(edit_->document());
    if (auto* themes = ThemeManager::instance()) connect(themes, &ThemeManager::changed, this, [h] {
        h->refresh_colors();
        h->rehighlight();
      });
  } else if (language_ == Language::C) {
    auto* h = new CHighlighter(edit_->document());
    if (auto* themes = ThemeManager::instance()) connect(themes, &ThemeManager::changed, this, [h] {
        h->refresh_colors();
        h->rehighlight();
      });
  }
  layout->addWidget(edit_, 1);

  // What the check found, on a line that's always there: the text never moves for it.
  problem_ = new QLabel(this);
  problem_->setObjectName(QStringLiteral("CodeProblem"));
  problem_->setContentsMargins(metrics::bar_margin, metrics::tight, metrics::bar_margin, metrics::tight);
  problem_->setTextFormat(Qt::PlainText);
  problem_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
  problem_->setText(QStringLiteral(" "));
  problem_->setVisible(language_ == Language::Python);
  layout->addWidget(problem_);
  connect(edit_, &QPlainTextEdit::cursorPositionChanged, this, &CodeEditorTab::show_problem);

  // Find and replace, over the text's corner as in the code views.
  FindBar::Target target;
  target.placeholder = tr("Find in the file");
  target.set = [this](const QString& text, bool case_sensitive, bool regex) {
    const QRegularExpression what(regex ? text : QRegularExpression::escape(text),
                                  case_sensitive ? QRegularExpression::NoPatternOption : QRegularExpression::CaseInsensitiveOption);
    edit_->look_for(what);
    return what.isValid() ? QString() : what.errorString();
  };
  target.next = [this](bool forward, bool typing) { go_to_match(forward, typing); };
  target.cancel = [] {};
  target.replace = [this](const QString& with, bool all) { return replace(with, all); };
  find_bar_ = new FindBar(std::move(target), edit_);
  edit_->set_find_bar(find_bar_);
  connect(find_bar_, &FindBar::opened, this, [this](bool open) {
    if (open) searched_from_ = edit_->textCursor().selectionStart();
  });

  edit_->on_complete = [this] { complete_now(); };

  check_timer_ = new QTimer(this);
  check_timer_->setSingleShot(true);
  check_timer_->setInterval(600);
  connect(check_timer_, &QTimer::timeout, this, [this] {
    if (!checker_) return;
    const int generation = ++check_generation_;
    QPointer<CodeEditorTab> self(this);
    checker_(edit_->toPlainText(), file_, [self, generation](std::vector<Problem> found) {
      if (self == nullptr || generation != self->check_generation_) return;  // a later check is coming
      self->problems_ = std::move(found);
      self->edit_->problem_lines.clear();
      for (const Problem& p : self->problems_) self->edit_->problem_lines.push_back(p.line);
      self->edit_->mark_line();
      self->edit_->viewport()->update();
      self->typing_line_ = self->modified() ? self->current_line() : 0;
      self->show_problem();
    });
  });
  connect(edit_->document(), &QTextDocument::modificationChanged, this, [this](bool on) {
    Q_EMIT modified_changed(on);
    Q_EMIT title_changed();
  });
  connect(edit_->document(), &QTextDocument::contentsChanged, this, [this] {
    schedule_check();
    if (find_bar_->isVisible()) edit_->find_all();
  });
  connect(&watcher_, &QFileSystemWatcher::fileChanged, this, [this] { outside_change(); });

  load();
  watch();
  update_buttons();
  go_to_line(line);
}

CodeEditorTab::~CodeEditorTab() = default;

QString CodeEditorTab::title() const { return QString::fromStdString(file_.filename().string()); }

QString CodeEditorTab::tip() const { return QString::fromStdString(file_.string()) + (read_only_ ? tr(" (read-only)") : QString()); }

QJsonObject CodeEditorTab::save() const {
  QJsonObject out;
  out[QStringLiteral("kind")] = QStringLiteral("code");
  out[QStringLiteral("file")] = QString::fromStdString(file_.string());
  out[QStringLiteral("line")] = current_line();
  return out;
}

QString CodeEditorTab::text() const { return edit_->toPlainText(); }

void CodeEditorTab::set_text(const QString& text) {
  QTextCursor c(edit_->document());
  c.select(QTextCursor::Document);
  c.insertText(text);
}

bool CodeEditorTab::modified() const { return edit_ != nullptr && edit_->document()->isModified(); }

int CodeEditorTab::current_line() const { return edit_->textCursor().blockNumber() + 1; }

void CodeEditorTab::go_to_line(int line) {
  QTextCursor c(edit_->document()->findBlockByNumber(std::clamp(line - 1, 0, std::max(0, edit_->blockCount() - 1))));
  edit_->setTextCursor(c);
  edit_->centerCursor();
  edit_->mark_line();
}

void CodeEditorTab::load() {
  QFile f(QString::fromStdString(file_.string()));
  if (!f.open(QIODevice::ReadOnly)) {
    show_banner(tr("Can't read %1: %2").arg(QString::fromStdString(file_.string()), f.errorString()), true);
    return;
  }
  drop_changed_bar();  // read as it is on disk now
  const int line = current_line();
  edit_->setPlainText(QString::fromUtf8(f.readAll()));
  edit_->document()->setModified(false);
  go_to_line(line);
  schedule_check();
}

void CodeEditorTab::watch() {
  if (!watcher_.files().isEmpty()) watcher_.removePaths(watcher_.files());
  watcher_.addPath(QString::fromStdString(file_.string()));
}

void CodeEditorTab::outside_change() {
  if (saving_) return;
  // An editor that saves by replacing the file ends the watch: start it again.
  QTimer::singleShot(50, this, [this] {
    watch();
    if (!modified()) {
      load();
      show_banner(tr("Read again: the file changed outside Geryon."), false);
      return;
    }
    show_changed_bar();
  });
}

void CodeEditorTab::show_changed_bar() {
  // It comes from outside, not from anything done here: a bar over the text, not a question.
  if (changed_bar_ != nullptr) return;
  auto* keep = new QAction(tr("Keep my edits"));
  auto* reload = new QAction(tr("Reload and lose edits"));
  auto* bar = new NoticeBar("triangle-alert", tr("%1 changed outside Geryon, and your edits here aren't saved").arg(QString::fromStdString(file_.filename().string())), {},
                            {keep, reload}, false, this);
  bar->setObjectName(QStringLiteral("CodeEditorChanged"));
  keep->setParent(bar);
  reload->setParent(bar);
  // Keeping is the quiet way; reloading loses the edits (and their undo), so it's red.
  for (ActionButton* b : bar->buttons()) {
    b->setProperty("primary", false);
    if (b->action() == reload) b->setProperty("tone", QStringLiteral("danger"));
    b->style()->unpolish(b);
    b->style()->polish(b);
  }
  connect(keep, &QAction::triggered, this, &CodeEditorTab::drop_changed_bar);
  connect(reload, &QAction::triggered, this, &CodeEditorTab::load);
  if (auto* column = qobject_cast<QVBoxLayout*>(layout())) column->insertWidget(column->indexOf(banner_), bar);
  changed_bar_ = bar;
}

void CodeEditorTab::drop_changed_bar() {
  if (changed_bar_ == nullptr) return;
  changed_bar_->hide();
  changed_bar_->deleteLater();
  changed_bar_ = nullptr;
}

Result<void> CodeEditorTab::save_file() {
  if (read_only_) return fail(Errc::Locked, "this file is read-only here: " + read_only_why_.toStdString());
  saving_ = true;
  QSaveFile out(QString::fromStdString(file_.string()));
  const bool ok = out.open(QIODevice::WriteOnly) && out.write(edit_->toPlainText().toUtf8()) >= 0 && out.commit();
  // The watcher sees the save after this returns: it's ours, not someone else's.
  QTimer::singleShot(200, this, [this] {
    saving_ = false;
    watch();
  });
  if (!ok) return fail(Errc::Io, "can't save " + file_.string() + ": " + out.errorString().toStdString());
  edit_->document()->setModified(false);
  drop_changed_bar();  // what's here is what's on disk now
  Q_EMIT saved(QString::fromStdString(file_.string()));
  return {};
}

Result<void> CodeEditorTab::save_as(const std::filesystem::path& to) {
  const std::filesystem::path was = file_;
  const bool was_read_only = read_only_;
  file_ = to;
  read_only_ = false;
  if (auto r = save_file(); !r) {
    file_ = was;
    read_only_ = was_read_only;
    return r;
  }
  edit_->setReadOnly(false);
  watch();
  update_buttons();
  Q_EMIT title_changed();
  return {};
}

void CodeEditorTab::revert() { load(); }

bool CodeEditorTab::settle() {
  if (!modified()) return true;
  Ask a;
  a.title = tr("Save your edits to %1?").arg(QString::fromStdString(file_.filename().string()));
  a.accept = tr("Save");
  a.lose = tr("Don't save");
  const Answered answered = ui::ask(this, a);
  if (answered.answer == Answer::Lose) return true;
  if (!answered.accepted()) return false;
  if (auto r = save_file(); !r) {
    show_banner(QString::fromStdString(r.error().message), true);
    return false;
  }
  return true;
}

void CodeEditorTab::set_read_only(const QString& why, std::function<Result<std::filesystem::path>()> copy) {
  read_only_ = true;
  read_only_why_ = why;
  copy_mine_ = std::move(copy);
  edit_->setReadOnly(true);
  show_banner(tr("Read-only: %1").arg(why), false);
  update_buttons();
  Q_EMIT title_changed();
}

bool CodeEditorTab::read_only() const { return read_only_; }

void CodeEditorTab::set_runner(std::function<void(const std::filesystem::path&)> run) {
  runner_ = std::move(run);
  update_buttons();
}

void CodeEditorTab::set_debugger(std::function<void(const std::filesystem::path&)> debug) {
  debugger_ = std::move(debug);
  update_buttons();
}

void CodeEditorTab::set_parse_again(std::function<void()> parse) {
  parse_again_ = std::move(parse);
  update_buttons();
}

void CodeEditorTab::set_external(std::function<void(const std::filesystem::path&, int)> open) {
  external_open_ = std::move(open);
  update_buttons();
}

void CodeEditorTab::set_checker(Checker check) {
  checker_ = std::move(check);
  schedule_check();
}

void CodeEditorTab::set_completer(Completer complete) { completer_ = std::move(complete); }

void CodeEditorTab::update_buttons() {
  run_->setVisible(static_cast<bool>(runner_) && language_ == Language::Python);
  debug_->setVisible(static_cast<bool>(debugger_) && language_ == Language::Python);
  parse_->setVisible(static_cast<bool>(parse_again_) && !read_only_);
  external_->setVisible(static_cast<bool>(external_open_));
  copy_->setVisible(read_only_ && static_cast<bool>(copy_mine_));
}

void CodeEditorTab::show_banner(const QString& text, bool warning) {
  banner_->setText(text);
  banner_->setStyleSheet(warning ? QStringLiteral("color: %1").arg(theme_color("ui.error", QGuiApplication::palette().color(QPalette::Text)).name()) : QString());
  banner_->show();
}

void CodeEditorTab::show_problem() {
  // None for the line being typed: until it's whole it's always wrong, and its mark is there.
  const int line = current_line();
  if (line != typing_line_) typing_line_ = 0;
  const auto told = std::ranges::find_if(problems_, [&](const Problem& p) { return p.line != typing_line_; });
  problem_->setText(told == problems_.end() ? QStringLiteral(" ") : tr("Line %1: %2").arg(told->line).arg(told->message));
  const bool wrong = told != problems_.end();
  if (problem_->property("error").toBool() == wrong) return;
  problem_->setProperty("error", wrong);
  problem_->style()->unpolish(problem_);
  problem_->style()->polish(problem_);
}

void CodeEditorTab::schedule_check() {
  if (checker_ && language_ == Language::Python) check_timer_->start();
}

void CodeEditorTab::save_now() {
  if (auto r = save_file(); !r) show_banner(QString::fromStdString(r.error().message), true);
}

void CodeEditorTab::save_as_asked() {
  Prompt p;
  p.title = tr("Save %1 as another file?").arg(QString::fromStdString(file_.filename().string()));
  p.value = QString::fromStdString(file_.string());
  p.hint = tr("The full path; the tab goes on editing the new file");
  p.accept = tr("Save");
  // Another file there: the button reads Replace, red, and only a click takes it.
  p.live = [this](const QString& typed) {
    PromptLive live;
    const std::filesystem::path target = typed.trimmed().toStdString();
    std::error_code ec;
    if (!target.empty() && std::filesystem::exists(target, ec) && !std::filesystem::equivalent(target, file_, ec)) {
      live.note = tr("%1 is on disk already: saving replaces it, and that can't be undone").arg(QString::fromStdString(target.filename().string()));
      live.accept = tr("Replace");
      live.red = true;
    }
    return live;
  };
  const std::optional<QString> to = ui::prompt(this, p);
  if (!to || to->trimmed().isEmpty()) return;
  if (auto r = save_as(to->trimmed().toStdString()); !r) show_banner(QString::fromStdString(r.error().message), true);
}

void CodeEditorTab::show_find(bool replace) {
  const QString chosen = edit_->textCursor().selectedText();
  find_bar_->open(chosen.contains(QChar::ParagraphSeparator) ? QString() : chosen, replace && !read_only_);
}

FindBar* CodeEditorTab::find_bar() { return find_bar_; }

void CodeEditorTab::go_to_match(bool forward, bool typing) {
  // As it's typed the first one from where the search began, else the next from the cursor.
  const auto& matches = edit_->matches();
  QTextCursor c = edit_->textCursor();
  if (matches.empty()) {
    if (typing) {
      c.setPosition(std::min(searched_from_, std::max(0, edit_->document()->characterCount() - 1)));
      edit_->setTextCursor(c);
    }
    find_bar_->finished(false, false);
    return;
  }
  const auto first_from = [&](int position) { return std::ranges::lower_bound(matches, position, {}, &std::pair<int, int>::first) - matches.begin(); };
  auto at = typing ? first_from(searched_from_) : forward ? first_from(c.selectionEnd()) : first_from(c.selectionStart()) - 1;
  const bool wrapped = at < 0 || at >= std::ssize(matches);
  if (wrapped) at = at < 0 ? std::ssize(matches) - 1 : 0;
  const auto [start, length] = matches[static_cast<std::size_t>(at)];
  if (!typing) searched_from_ = start;
  c.setPosition(start);
  c.setPosition(start + length, QTextCursor::KeepAnchor);
  edit_->setTextCursor(c);
  // In view, and not under the bar.
  const QRect at_cursor = edit_->cursorRect();
  if (!edit_->viewport()->rect().contains(at_cursor) || find_bar_->geometry().contains(edit_->viewport()->mapToParent(at_cursor.center()))) edit_->centerCursor();
  edit_->ensureCursorVisible();
  find_bar_->finished(true, wrapped, tr("%1 of %2").arg(number_text(static_cast<qint64>(at) + 1), number_text(std::ssize(matches))));
}

int CodeEditorTab::replace(const QString& with, bool all) {
  if (read_only_) return 0;
  QTextCursor c = edit_->textCursor();
  const auto matches = edit_->matches();
  if (all) {
    // From the last to the first, whose places stay; one step of undo.
    c.beginEditBlock();
    for (auto m = matches.rbegin(); m != matches.rend(); ++m) {
      c.setPosition(m->first);
      c.setPosition(m->first + m->second, QTextCursor::KeepAnchor);
      c.insertText(with);
    }
    c.endEditBlock();
    return static_cast<int>(matches.size());
  }
  const bool on_one = std::ranges::find(matches, std::pair{c.selectionStart(), c.selectionEnd() - c.selectionStart()}) != matches.end();
  if (on_one) c.insertText(with);
  go_to_match(true, false);
  return on_one ? 1 : 0;
}

void CodeEditorTab::go_to_line_asked() {
  // Any number can be typed; one past either end is refused under the field.
  const int lines = std::max(1, edit_->blockCount());
  Prompt p;
  p.title = tr("Go to which line of %1?").arg(QString::fromStdString(file_.filename().string()));
  p.hint = lines == 1 ? tr("It has 1 line") : tr("1 to %1").arg(lines);
  p.accept = tr("Go");
  p.check = [lines](const QString& text) -> QString {
    const qlonglong n = text.toLongLong();
    if (n < 1) return tr("Lines start at 1");
    if (n > lines) return tr("It has %n line(s)", nullptr, static_cast<int>(lines));
    return {};
  };
  const std::optional<std::int64_t> line = ui::prompt_number(this, p, current_line(), 0, std::numeric_limits<int>::max());
  if (line) go_to_line(static_cast<int>(std::clamp<std::int64_t>(*line, 1, lines)));
}

void CodeEditorTab::run() {
  if (!run_->isHidden()) run_->click();  // shown or not: a command's
}

void CodeEditorTab::copy_to_mine() {
  if (!copy_->isHidden()) copy_->click();  // shown or not: a command's
}

void CodeEditorTab::debug() {
  if (!debug_->isHidden()) debug_->click();  // shown or not: a command's
}

bool CodeEditorTab::find_next(const QString& text, bool backward, bool case_sensitive) {
  if (text.isEmpty()) return false;
  QTextDocument::FindFlags flags;
  if (backward) flags |= QTextDocument::FindBackward;
  if (case_sensitive) flags |= QTextDocument::FindCaseSensitively;
  if (edit_->find(text, flags)) return true;
  // Round from the other end; back where it was with none there either.
  const QTextCursor was = edit_->textCursor();
  QTextCursor c = was;
  c.movePosition(backward ? QTextCursor::End : QTextCursor::Start);
  edit_->setTextCursor(c);
  if (edit_->find(text, flags)) return true;
  edit_->setTextCursor(was);
  return false;
}

int CodeEditorTab::replace_all(const QString& text, const QString& with, bool case_sensitive) {
  if (text.isEmpty() || edit_->isReadOnly()) return 0;
  QTextDocument::FindFlags flags;
  if (case_sensitive) flags |= QTextDocument::FindCaseSensitively;
  QTextCursor edit(edit_->document());
  edit.beginEditBlock();
  int n = 0;
  QTextCursor at(edit_->document());
  while (true) {
    at = edit_->document()->find(text, at, flags);
    if (at.isNull()) break;
    at.insertText(with);
    ++n;
  }
  edit.endEditBlock();
  return n;
}

void CodeEditorTab::toggle_comment() {
  if (edit_->isReadOnly()) return;
  const QString mark = language_ == Language::C ? QStringLiteral("//") : QStringLiteral("#");
  QTextCursor c = edit_->textCursor();
  const int first = edit_->document()->findBlock(c.selectionStart()).blockNumber();
  const int last = edit_->document()->findBlock(c.selectionEnd() - (c.hasSelection() && c.selectionEnd() > c.selectionStart() ? 1 : 0)).blockNumber();
  // Uncommented only when every line (but blank ones) is commented.
  bool all = true;
  for (int n = first; n <= last; ++n) {
    const QString line = edit_->document()->findBlockByNumber(n).text().trimmed();
    if (!line.isEmpty() && !line.startsWith(mark)) all = false;
  }
  c.beginEditBlock();
  for (int n = first; n <= last; ++n) {
    QTextBlock b = edit_->document()->findBlockByNumber(n);
    const QString line = b.text();
    if (line.trimmed().isEmpty()) continue;
    const int indent = static_cast<int>(line.size() - QString(line).remove(0, line.indexOf(line.trimmed().at(0))).size());
    QTextCursor at(b);
    at.movePosition(QTextCursor::Right, QTextCursor::MoveAnchor, indent);
    if (all) {
      const int width = line.mid(indent).startsWith(mark + QLatin1Char(' ')) ? static_cast<int>(mark.size()) + 1 : static_cast<int>(mark.size());
      at.movePosition(QTextCursor::Right, QTextCursor::KeepAnchor, width);
      at.removeSelectedText();
    } else {
      at.insertText(mark + QLatin1Char(' '));
    }
  }
  c.endEditBlock();
}

void CodeEditorTab::complete_now() {
  if (!completer_ || language_ != Language::Python || edit_->isReadOnly()) return;
  const QTextCursor c = edit_->textCursor();
  const int line = c.blockNumber() + 1;
  const int column = c.positionInBlock();
  QPointer<CodeEditorTab> self(this);
  const int position = c.position();
  completer_(edit_->toPlainText(), line, column, file_, [self, position](int replaces, const QStringList& names) {
    if (self != nullptr && !names.isEmpty()) self->edit_->offer(names, position - replaces);
  });
}

}  // namespace geryon::ui
