#include "geryon/ui/text_file_tab.hh"

#include <QFile>
#include <QGuiApplication>
#include <QLabel>
#include <QPainter>
#include <QRegularExpression>
#include <QSyntaxHighlighter>

#include "c_highlighter.hh"
#include <QTextBlock>
#include <QVBoxLayout>
#include <algorithm>
#include <vector>

#include "geryon/ui/fonts.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

QColor theme_color(std::string_view token, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  const QColor c = themes != nullptr ? themes->color(token) : QColor();
  return c.isValid() ? c : fallback;
}


/// A read-only code view with the file's line numbers in a gutter.
class CodeText : public QPlainTextEdit {
 public:
  explicit CodeText(QWidget* parent) : QPlainTextEdit(parent), gutter_(new Gutter(this)) {
    setReadOnly(true);
    setLineWrapMode(QPlainTextEdit::NoWrap);
    setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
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
  void set_first_line(int line) {
    first_line_ = line;
    setViewportMargins(gutter_width(), 0, 0, 0);
  }
  [[nodiscard]] int first_line() const { return first_line_; }
  void mark_line() {
    QTextEdit::ExtraSelection line;
    line.format.setBackground(theme_color("code.current_line", palette().color(QPalette::AlternateBase)));
    line.format.setProperty(QTextFormat::FullWidthSelection, true);
    line.cursor = textCursor();
    line.cursor.clearSelection();
    setExtraSelections({line});
  }

 protected:
  void resizeEvent(QResizeEvent* e) override {
    QPlainTextEdit::resizeEvent(e);
    const QRect r = contentsRect();
    gutter_->setGeometry(QRect(r.left(), r.top(), gutter_width(), r.height()));
  }

 private:
  class Gutter : public QWidget {
   public:
    explicit Gutter(CodeText* text) : QWidget(text), text_(text) {}
    [[nodiscard]] QSize sizeHint() const override { return {text_->gutter_width(), 0}; }

   protected:
    void paintEvent(QPaintEvent* e) override { text_->paint_gutter(e); }

   private:
    CodeText* text_;
  };

  [[nodiscard]] int gutter_width() const {
    const int last = first_line_ + std::max(1, blockCount()) - 1;
    const int digits = static_cast<int>(QString::number(last).size());
    return 12 + fontMetrics().horizontalAdvance(QLatin1Char('9')) * digits;
  }
  void paint_gutter(QPaintEvent* e) {
    QPainter p(gutter_);
    p.fillRect(e->rect(), theme_color("code.background", palette().color(QPalette::Base)));
    p.setPen(theme_color("code.address", palette().color(QPalette::PlaceholderText)));
    p.setFont(font());
    QTextBlock block = firstVisibleBlock();
    int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
    while (block.isValid() && top <= e->rect().bottom()) {
      const int bottom = top + qRound(blockBoundingRect(block).height());
      if (block.isVisible() && bottom >= e->rect().top()) {
        p.drawText(0, top, gutter_->width() - 6, fontMetrics().height(), Qt::AlignRight, QString::number(first_line_ + block.blockNumber()));
      }
      block = block.next();
      top = bottom;
    }
  }

  Gutter* gutter_;
  int first_line_ = 1;
};

}  // namespace

TextFileTab::TextFileTab(const settings::Store& store, std::filesystem::path file, int line, QWidget* parent)
    : EditorTab(parent), store_(store), file_(std::move(file)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  banner_ = new QLabel(this);
  banner_->setWordWrap(true);
  banner_->setContentsMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, metrics::bar_margin);
  banner_->hide();
  auto* text = new CodeText(this);
  view_ = text;
  view_->setFont(code_font(store_));
  QPalette pal = view_->palette();
  pal.setColor(QPalette::Base, theme_color("code.background", pal.color(QPalette::Base)));
  pal.setColor(QPalette::Text, theme_color("code.text", pal.color(QPalette::Text)));
  view_->setPalette(pal);
  auto* highlighter = new CHighlighter(view_->document());
  if (auto* themes = ThemeManager::instance()) {
    connect(themes, &ThemeManager::changed, this, [this, highlighter] {
      highlighter->refresh_colors();
      highlighter->rehighlight();
    });
  }
  layout->addWidget(banner_);
  layout->addWidget(view_, 1);
  load(line);
  go_to_line(line);
}

QString TextFileTab::title() const { return QString::fromStdString(file_.filename().string()); }

QString TextFileTab::tip() const { return QString::fromStdString(file_.string()) + tr(" (read-only)"); }

QJsonObject TextFileTab::save() const {
  QJsonObject out;
  out[QStringLiteral("kind")] = QStringLiteral("text");
  out[QStringLiteral("file")] = QString::fromStdString(file_.string());
  out[QStringLiteral("line")] = current_line();
  return out;
}

QString TextFileTab::text() const { return view_->toPlainText(); }

void TextFileTab::load(int around) {
  QFile f(QString::fromStdString(file_.string()));
  if (!f.open(QIODevice::ReadOnly)) {
    banner_->setText(tr("Can't read %1: %2").arg(QString::fromStdString(file_.string()), f.errorString()));
    banner_->show();
    return;
  }
  const qint64 limit = static_cast<qint64>(store_.get(keys::text_view_whole_mb)) * 1024 * 1024;
  if (f.size() <= limit) {
    view_->setPlainText(QString::fromUtf8(f.readAll()));
    return;
  }
  // Too big to read whole (a parse's _CParser.out): the lines around the one asked for.
  constexpr int kAround = 3000;
  const int from = std::max(1, around - kAround), to = around + kAround;
  QStringList lines;
  int line = 0;
  while (!f.atEnd() && line < to) {
    const QByteArray bytes = f.readLine();
    ++line;
    if (line >= from) lines << QString::fromUtf8(bytes).chopped(bytes.endsWith('\n') ? 1 : 0);
  }
  first_line_ = from;
  partial_ = true;
  static_cast<CodeText*>(view_)->set_first_line(from);
  view_->setPlainText(lines.join(QLatin1Char('\n')));
  banner_->setText(tr("Lines %1 to %2 of a file too big to show whole (%3 MB).").arg(from).arg(from + static_cast<int>(lines.size()) - 1).arg(f.size() / (1024 * 1024)));
  banner_->show();
}

int TextFileTab::to_block(int line) const { return std::clamp(line - first_line_, 0, std::max(0, view_->blockCount() - 1)); }

void TextFileTab::go_to_line(int line) {
  moving_ = true;
  if (partial_ && (line < first_line_ || line >= first_line_ + view_->blockCount())) load(line);
  QTextCursor c(view_->document()->findBlockByNumber(to_block(line)));
  view_->setTextCursor(c);
  view_->centerCursor();
  static_cast<CodeText*>(view_)->mark_line();
  moving_ = false;
}

void TextFileTab::link_source(const QString& program, const std::string& source_path) {
  linked_program_ = program;
  linked_source_ = source_path;
  // A line the user puts the cursor on is wanted in the listing (connected once).
  if (linked_) return;
  linked_ = true;
  connect(view_, &QPlainTextEdit::cursorPositionChanged, this, [this] {
    if (!moving_ && view_->hasFocus()) Q_EMIT line_chosen(current_line());
  });
}

void TextFileTab::follow_line(int line) {
  if (line == current_line()) return;
  go_to_line(line);
}

int TextFileTab::current_line() const { return first_line_ + view_->textCursor().blockNumber(); }

}  // namespace geryon::ui
