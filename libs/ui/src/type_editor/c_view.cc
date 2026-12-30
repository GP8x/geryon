// The type editors' C view: a code editor with a gutter of offsets and sizes.

#include "type_editor/c_view.hh"

#include <QKeyEvent>
#include <QLabel>
#include <QPainter>
#include <QPlainTextEdit>
#include <QTextBlock>
#include <QTimer>
#include <QVBoxLayout>

#include "c_highlighter.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

/// The editor, its gutter on the left: each member's offset and size, and the undefined bytes
/// before it where there are some.
class CEdit : public QPlainTextEdit {
 public:
  explicit CEdit(QWidget* parent) : QPlainTextEdit(parent), gutter_(new Gutter(this)) {
    setObjectName(QStringLiteral("TypeEditorC"));
    setFont(code_font());
    setLineWrapMode(QPlainTextEdit::NoWrap);
    connect(this, &QPlainTextEdit::updateRequest, this, [this](const QRect& r, int dy) {
      if (dy != 0) {
        gutter_->scroll(0, dy);
      } else {
        gutter_->update(0, r.y(), gutter_->width(), r.height());
      }
    });
    setViewportMargins(gutter_width(), 0, 0, 0);
  }
  void set_lines(std::vector<changeset::EditableC::Line> lines, bool hex) {
    lines_ = std::move(lines);
    hex_ = hex;
    // Each line's words, and the room the longest of them takes.
    notes_.clear();
    int end = 0;
    for (const auto& l : lines_) {
      QString text;
      if (l.offset >= 0) {
        text = num(l.offset) + QStringLiteral(" · ") + num(l.length);
        if (l.offset > end) text += QStringLiteral(" +%1").arg(l.offset - end);
        end = std::max(end, l.offset + l.length);
      }
      notes_.push_back(text);
    }
    setViewportMargins(gutter_width(), 0, 0, 0);
    gutter_->update();
  }
  std::function<void()> on_leave, on_take;
  int problem_line = 0;
  void set_gutter(bool on) {
    gutter_on_ = on;
    gutter_->setVisible(on);
    setViewportMargins(gutter_width(), 0, 0, 0);
  }
  void set_problem(int line) {
    problem_line = line;
    gutter_->update();
  }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QPlainTextEdit::resizeEvent(event);
    if (viewportMargins().left() != gutter_width()) setViewportMargins(gutter_width(), 0, 0, 0);
    const QRect r = contentsRect();
    gutter_->setGeometry(r.left(), r.top(), gutter_width(), r.height());
  }
  void focusOutEvent(QFocusEvent* event) override {
    QPlainTextEdit::focusOutEvent(event);
    if (on_leave) on_leave();
  }
  void keyPressEvent(QKeyEvent* event) override {
    if ((event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) && (event->modifiers() & Qt::ControlModifier)) {
      if (on_take) on_take();
      return;
    }
    QPlainTextEdit::keyPressEvent(event);
  }

 private:
  class Gutter : public QWidget {
   public:
    explicit Gutter(CEdit* edit) : QWidget(edit), edit_(edit) {}

   protected:
    void paintEvent(QPaintEvent* event) override { edit_->paint_gutter(event); }

   private:
    CEdit* edit_;
  };

  [[nodiscard]] QString num(int n) const { return hex_ ? QStringLiteral("0x%1").arg(n, 0, 16) : QString::number(n); }

  int gutter_width() const {
    int widest = 0;
    for (const QString& note : notes_) widest = std::max(widest, fontMetrics().horizontalAdvance(note));
    // In a narrow pane the code comes first: the table has the offsets too.
    const int wide = widest + 2 * space(Space::S);
    return gutter_on_ && widest > 0 && 5 * wide <= 2 * width() ? wide : 0;
  }

  void paint_gutter(QPaintEvent* event) {
    QPainter p(gutter_);
    p.setFont(font());
    p.fillRect(event->rect(), highlight_detail::theme_color("code.background", palette().color(QPalette::Base)));
    const QColor muted = highlight_detail::theme_color("code.address", palette().color(QPalette::PlaceholderText));
    const QColor wrong = highlight_detail::theme_color("ui.error", palette().color(QPalette::Text));
    QTextBlock block = firstVisibleBlock();
    int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
    while (block.isValid() && top <= event->rect().bottom()) {
      const int height = qRound(blockBoundingRect(block).height());
      const int n = block.blockNumber();
      if (n + 1 == problem_line) {
        p.fillRect(QRect(0, top, gutter_->width(), height), QColor(wrong.red(), wrong.green(), wrong.blue(), 50));
      }
      if (n < static_cast<int>(notes_.size()) && !notes_[static_cast<std::size_t>(n)].isEmpty()) {
        p.setPen(muted);
        p.drawText(QRect(0, top, gutter_->width() - space(Space::S), height), Qt::AlignRight | Qt::AlignVCenter, notes_[static_cast<std::size_t>(n)]);
      }
      block = block.next();
      top += height;
    }
  }

  Gutter* gutter_;
  std::vector<changeset::EditableC::Line> lines_;
  std::vector<QString> notes_;  ///< the lines' offsets and sizes, as the gutter shows them
  bool hex_ = true;
  bool gutter_on_ = true;
};

CView::CView(QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("TypeEditorCView"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  edit_ = new CEdit(this);
  new CHighlighter(edit_->document());
  layout->addWidget(edit_, 1);
  problem_ = new QLabel(this);
  problem_->setObjectName(QStringLiteral("TypeEditorCProblem"));
  problem_->setProperty("error", true);
  problem_->setTextFormat(Qt::PlainText);
  problem_->setWordWrap(true);
  problem_->hide();
  layout->addWidget(problem_);
  pause_ = new QTimer(this);
  pause_->setSingleShot(true);
  pause_->setInterval(350);
  connect(pause_, &QTimer::timeout, this, &CView::typed);
  connect(edit_, &QPlainTextEdit::textChanged, this, [this] {
    if (showing_) return;
    dirty_ = true;
    pause_->start();
  });
  edit_->on_leave = [this] {
    if (dirty_) Q_EMIT take_wanted();
  };
  edit_->on_take = [this] {
    if (dirty_) Q_EMIT take_wanted();
  };
}

void CView::show_c(const changeset::EditableC& c, bool hex) {
  if (dirty_) return;
  showing_ = true;
  const int at = edit_->textCursor().position();
  edit_->setPlainText(QString::fromStdString(c.text));
  QTextCursor cursor = edit_->textCursor();
  cursor.setPosition(std::min(at, static_cast<int>(edit_->document()->characterCount()) - 1));
  edit_->setTextCursor(cursor);
  edit_->set_lines(c.lines, hex);
  showing_ = false;
  show_problem(std::nullopt);
}

QString CView::text() const { return edit_->toPlainText(); }

void CView::set_gutter(bool on) { edit_->set_gutter(on); }

void CView::show_problem(const std::optional<changeset::CProblem>& problem) {
  edit_->set_problem(problem ? problem->line : 0);
  if (!problem) {
    problem_->hide();
    return;
  }
  problem_->setText(tr("Line %1: %2").arg(problem->line).arg(QString::fromStdString(problem->message)));
  problem_->show();
}

}  // namespace geryon::ui
