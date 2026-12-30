#include "geryon/ui/answer_view.hh"

#include <QAbstractTextDocumentLayout>
#include <QApplication>
#include <QBoxLayout>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QFontMetricsF>
#include <QFrame>
#include <QGridLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QWheelEvent>
#include <QRegularExpression>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QToolButton>
#include <QScrollBar>
#include <QStyle>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextDocument>
#include <QTextLayout>
#include <QTextOption>
#include <QTimer>
#include <QCursor>

#include <algorithm>
#include <cmath>
#include <optional>
#include <functional>
#include <string>

#include "answer_objects.hh"
#include "answer_parts.hh"
#include "c_highlighter.hh"
#include "icon_label.hh"
#include "name_chip.hh"
#include "geryon/ui/chat_transcript.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

using answer::Block;
using answer::Run;
using answer_detail::InlineObjects;

namespace {

QColor themed(std::string_view token, const QWidget* w, QPalette::ColorRole fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return w->palette().color(fallback);
}

/// Inline code longer than this goes as words in the code font, so a line can still break in it.
constexpr qsizetype kBoxedCode = 40;

}  // namespace

// --- Inline boxes --------------------------------------------------------------------------------

namespace {

/// How far a box goes over and under its words' baseline.
struct Extent {
  double above = 0, below = 0;
};
Extent extent(const QTextFormat& format) {
  const QFontMetricsF fm(format.property(InlineObjects::kFont).value<QFont>());
  const bool chip = format.objectType() == InlineObjects::kChip && static_cast<answer::Entity>(format.property(InlineObjects::kEntity).toInt()) != answer::Entity::Citation;
  const double pad = chip ? metrics::tight : metrics::hairline;
  return {fm.ascent() + pad, fm.descent() + pad};
}

/// Qt sets a box in its line by its height and half the x-height of its format's font (AlignMiddle):
/// the font of `base`'s family that leaves `e.above` of it over the baseline and `e.below` under.
QFont strut(const QFont& base, Extent e) {
  QFont f = base;
  const double high = QFontMetricsF(f).xHeight();
  const double size = f.pixelSize() > 0 ? f.pixelSize() : f.pointSizeF();
  if (high <= 0 || size <= 0) return f;
  const double wanted = std::max(1.0, size * 2 * (e.above - e.below) / high);
  if (f.pixelSize() > 0) {
    f.setPixelSize(static_cast<int>(std::lround(wanted)));  // lint:allow(raw-size): a measure, never drawn
  } else {
    f.setPointSizeF(wanted);  // lint:allow(raw-size): a measure, never drawn
  }
  return f;
}

/// The baseline of the line a box is in.
double baseline_of(const QTextDocument* document, int position, const QRectF& box) {
  const QTextBlock block = document->findBlock(position);
  const QTextLayout* layout = block.layout();
  const QTextLine line = layout != nullptr ? layout->lineForTextPosition(position - block.position()) : QTextLine();
  return line.isValid() ? layout->position().y() + line.y() + line.ascent() : box.center().y();
}

}  // namespace

QSizeF InlineObjects::intrinsicSize(QTextDocument*, int, const QTextFormat& format) {
  const QFont font = format.property(kFont).value<QFont>();
  const QFontMetricsF fm(font);
  const QString text = format.property(kText).toString();
  const auto entity = static_cast<answer::Entity>(format.property(kEntity).toInt());
  const Extent e = extent(format);
  const double height = e.above + e.below;
  if (format.objectType() == kChip && entity == answer::Entity::Citation) return {std::max(height, fm.horizontalAdvance(text) + 2 * metrics::tight + metrics::hairline), height};
  if (format.objectType() == kChip) return {name_chip_size(text, name_look(entity), font).width(), height};
  return {fm.horizontalAdvance(text) + 2 * space(Space::XS), height};
}

void InlineObjects::drawObject(QPainter* painter, const QRectF& rect, QTextDocument* document, int position, const QTextFormat& format) {
  const ThemeManager* tm = ThemeManager::instance();
  const QFont font = format.property(kFont).value<QFont>();
  const QString text = format.property(kText).toString();
  const auto entity = static_cast<answer::Entity>(format.property(kEntity).toInt());
  // Its words on the line's own baseline, its box round them.
  const double baseline = baseline_of(document, position, rect);
  const Extent e = extent(format);
  const QRectF box(rect.left(), baseline - e.above, rect.width(), e.above + e.below);
  if (format.objectType() == kChip && entity != answer::Entity::Citation) {
    paint_name_chip(*painter, box, text, name_look(entity), font, baseline);
    return;
  }
  painter->save();
  painter->setRenderHint(QPainter::Antialiasing);
  painter->setPen(Qt::NoPen);
  painter->setFont(font);
  const double radius = current_radii().small;
  if (format.objectType() == kChip) {
    // A citation: its number on the AI's tint, a little off the words before it.
    QColor fill = tm != nullptr ? tm->color("ui.ai") : painter->pen().color();
    fill.setAlphaF(0.22);
    painter->setBrush(fill);
    const QRectF mark = box.adjusted(metrics::hairline, 0, 0, 0);
    painter->drawRoundedRect(mark, radius, radius);
    if (tm != nullptr) painter->setPen(tm->color("ui.ai"));
    painter->drawText(QPointF(mark.center().x() - QFontMetricsF(font).horizontalAdvance(text) / 2, baseline), text);
  } else {
    if (tm != nullptr) painter->setBrush(tm->color("ui.raised"));
    painter->drawRoundedRect(box, radius, radius);
    if (tm != nullptr) painter->setPen(tm->color(format.toCharFormat().isAnchor() ? "ui.accent" : "ui.bright_text"));
    painter->drawText(QPointF(box.left() + space(Space::XS), baseline), text);
  }
  painter->restore();
}

namespace {

/// A block's words, laid out by a text document and painted: wrapped to the width, inline code in
/// its boxes, links that tell where they go; selected with the mouse and copied with Ctrl+C or the
/// menu. A list item has its marker (bullet, number or box) in a column of its own at the left.
class TextFlow : public QWidget {
 public:
  using Linked = std::function<void(const QUrl&)>;
  /// The mouse rests on a chip (where it goes, where the mouse is), or left it (an empty URL).
  using Peeked = std::function<void(const QUrl&, QPoint)>;

  TextFlow(Linked linked, QWidget* parent, Peeked peeked = {}) : QWidget(parent), linked_(std::move(linked)), peeked_(std::move(peeked)) {
    objects_ = new InlineObjects(this);
    doc_.setDocumentMargin(0);
    doc_.setUndoRedoEnabled(false);
    doc_.documentLayout()->registerHandler(InlineObjects::kCode, objects_);
    doc_.documentLayout()->registerHandler(InlineObjects::kChip, objects_);
    QSizePolicy policy(QSizePolicy::Preferred, QSizePolicy::Preferred);
    policy.setHeightForWidth(true);
    setSizePolicy(policy);
    setMouseTracking(true);
    setFocusPolicy(Qt::ClickFocus);
    setCursor(Qt::IBeamCursor);
  }

  /// Its words, in `font` (inline code in `code`), in the color of `token`.
  void set_runs(const std::vector<Run>& runs, const QFont& font, const QFont& code, std::string_view token) {
    runs_ = runs;
    font_ = font;
    code_ = code;
    token_ = std::string(token);
    rebuild();
  }
  /// A list item's marker: depth (1 the outermost), its number's text ("1.") or none for a
  /// bullet, and a task's state (-1 none).
  void set_item(int depth, const QString& number, int task) {
    depth_ = depth;
    number_ = number;
    task_ = task;
    updateGeometry();
    update();
  }
  [[nodiscard]] QString text() const { return doc_.toPlainText(); }
  /// The side its lines are set to.
  void set_align(answer::Align align) {
    QTextOption o = doc_.defaultTextOption();
    o.setAlignment(align == answer::Align::Right ? Qt::AlignRight : align == answer::Align::Center ? Qt::AlignHCenter : Qt::AlignLeft);
    doc_.setDefaultTextOption(o);
    update();
  }
  /// Its first line's baseline, from its top (once it's laid out to its width).
  [[nodiscard]] double first_baseline() const {
    const QTextLayout* layout = doc_.firstBlock().layout();
    if (layout == nullptr || layout->lineCount() == 0) return QFontMetricsF(font_).ascent();
    return layout->position().y() + layout->lineAt(0).y() + layout->lineAt(0).ascent();
  }

  [[nodiscard]] bool hasHeightForWidth() const override { return true; }
  [[nodiscard]] int heightForWidth(int width) const override {
    doc_.setTextWidth(std::max(1, width - indent()));
    return static_cast<int>(std::ceil(doc_.size().height()));
  }
  [[nodiscard]] QSize sizeHint() const override {
    const int w = unwrapped_width();
    return {w, heightForWidth(std::max(w, width()))};
  }
  [[nodiscard]] QSize minimumSizeHint() const override { return {indent() + QFontMetrics(font_).averageCharWidth() * 4, QFontMetrics(font_).height()}; }
  /// As wide as its words are with no line broken.
  [[nodiscard]] int unwrapped_width() const {
    if (unwrapped_ < 0) {
      const double was = doc_.textWidth();
      doc_.setTextWidth(-1);
      unwrapped_ = static_cast<int>(std::ceil(doc_.idealWidth())) + indent();
      doc_.setTextWidth(was);
    }
    return unwrapped_;
  }
  /// As narrow as it can be with nothing cut: its widest chip, code or word (a very long word
  /// breaks, so it counts for no more than kLongWord of its letters).
  [[nodiscard]] int narrowest_width() const {
    if (narrowest_ >= 0) return narrowest_;
    double most = 0;
    for (QTextBlock b = doc_.begin(); b.isValid(); b = b.next()) {
      for (auto it = b.begin(); !it.atEnd(); ++it) {
        const QTextFragment fr = it.fragment();
        const QTextCharFormat f = fr.charFormat();
        if (f.objectType() == InlineObjects::kCode || f.objectType() == InlineObjects::kChip) {
          most = std::max(most, objects_->intrinsicSize(nullptr, 0, f).width());
          continue;
        }
        const QFontMetricsF fm(f.font());
        static const QRegularExpression breaks(QStringLiteral("\\s+"));
        for (const QString& word : fr.text().split(breaks, Qt::SkipEmptyParts)) most = std::max(most, fm.horizontalAdvance(word.left(kLongWord)));
      }
    }
    narrowest_ = static_cast<int>(std::ceil(most)) + indent();
    return narrowest_;
  }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    doc_.setTextWidth(std::max(1, width() - indent()));
    QWidget::resizeEvent(event);
  }

  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    doc_.setTextWidth(std::max(1, width() - indent()));
    if (depth_ > 0) paint_marker(p);
    p.translate(indent(), 0);
    QAbstractTextDocumentLayout::PaintContext context;
    context.palette = palette();
    context.palette.setColor(QPalette::Text, themed(token_, this, QPalette::Text));
    if (selection_.hasSelection()) {
      QAbstractTextDocumentLayout::Selection s;
      s.cursor = selection_;
      s.format.setBackground(themed("ui.highlight", this, QPalette::Highlight));
      s.format.setForeground(themed("ui.highlighted_text", this, QPalette::HighlightedText));
      context.selections.append(s);
    }
    doc_.documentLayout()->draw(&p, context);
  }

  void mousePressEvent(QMouseEvent* event) override {
    if (event->button() != Qt::LeftButton) return QWidget::mousePressEvent(event);
    pressed_link_ = anchor_at(event->position());
    selection_ = QTextCursor(&doc_);
    selection_.setPosition(position_at(event->position()));
    dragged_ = false;
    update();
  }
  void mouseMoveEvent(QMouseEvent* event) override {
    if (event->buttons() & Qt::LeftButton) {
      selection_.setPosition(position_at(event->position()), QTextCursor::KeepAnchor);
      dragged_ = dragged_ || selection_.hasSelection();
      update();
      return;
    }
    setCursor(anchor_at(event->position()).isEmpty() ? Qt::IBeamCursor : Qt::PointingHandCursor);
    hover(chip_at(event->position()));
  }
  void leaveEvent(QEvent* event) override {
    hover(QString());
    QWidget::leaveEvent(event);
  }
  void mouseReleaseEvent(QMouseEvent* event) override {
    if (event->button() == Qt::LeftButton && !dragged_ && !pressed_link_.isEmpty() && pressed_link_ == anchor_at(event->position())) {
      selection_ = QTextCursor();
      update();
      if (linked_) linked_(QUrl(pressed_link_));
    }
    pressed_link_.clear();
  }
  void mouseDoubleClickEvent(QMouseEvent* event) override {
    selection_ = QTextCursor(&doc_);
    selection_.setPosition(position_at(event->position()));
    selection_.select(QTextCursor::WordUnderCursor);
    update();
  }
  void keyPressEvent(QKeyEvent* event) override {
    if (event->matches(QKeySequence::Copy)) return copy();
    if (event->matches(QKeySequence::SelectAll)) {
      selection_ = QTextCursor(&doc_);
      selection_.select(QTextCursor::Document);
      update();
      return;
    }
    QWidget::keyPressEvent(event);
  }
  void focusOutEvent(QFocusEvent* event) override {
    // Another block's words are being picked: this one lets go of its selection.
    if (event->reason() == Qt::MouseFocusReason) {
      selection_ = QTextCursor();
      update();
    }
    QWidget::focusOutEvent(event);
  }
  void contextMenuEvent(QContextMenuEvent* event) override {
    ItemMenu menu(this);
    // A chip: go where it names, or copy its words.
    if (const QString chip = chip_at(event->pos()); !chip.isEmpty()) {
      const QString words = chip_words(event->pos());
      menu.addAction(icon("corner-up-right"), QCoreApplication::translate("AnswerView", "Go to %1").arg(words), this, [this, chip] {
        if (linked_) linked_(QUrl(chip));
      });
      menu.addAction(QCoreApplication::translate("AnswerView", "Copy %1").arg(words), this, [words] { QApplication::clipboard()->setText(words); });
      menu.exec(event->globalPos());
      return;
    }
    QAction* copy_action = menu.addAction(QCoreApplication::translate("AnswerView", "Copy"), this, [this] { copy(); });
    copy_action->setEnabled(selection_.hasSelection());
    const QString href = anchor_at(event->pos());
    if (!href.isEmpty()) menu.addAction(QCoreApplication::translate("AnswerView", "Copy Link"), this, [href] { QApplication::clipboard()->setText(href); });
    menu.addAction(QCoreApplication::translate("AnswerView", "Select All"), this, [this] {
      selection_ = QTextCursor(&doc_);
      selection_.select(QTextCursor::Document);
      update();
    });
    menu.exec(event->globalPos());
  }

 private:
  /// The marker's column: room for the deepest bullets' indent and a number.
  [[nodiscard]] int indent() const {
    if (depth_ <= 0) return 0;
    const QFontMetrics fm(font_);
    const int column = std::max(fm.horizontalAdvance(QStringLiteral("00.")), icon_px(IconSize::Chip)) + space(Space::XS);
    return (depth_ - 1) * space(Space::L) + column + space(Space::XS);
  }
  void paint_marker(QPainter& p) {
    const QTextBlock first = doc_.firstBlock();
    const QTextLayout* layout = first.layout();
    if (layout == nullptr || layout->lineCount() == 0) return;
    const QTextLine line = layout->lineAt(0);
    const double baseline = layout->position().y() + line.y() + line.ascent();
    const double right = indent() - space(Space::XS);
    p.save();
    p.setRenderHint(QPainter::Antialiasing);
    p.setFont(font_);
    const QFontMetricsF fm(font_);
    if (task_ >= 0) {
      const double side = icon_px(IconSize::Chip) - metrics::tight;
      const QRectF box(right - side, layout->position().y() + line.y() + (line.height() - side) / 2, side, side);  // on the first line's middle
      const double r = current_radii().small;
      p.setPen(QPen(themed(task_ == 1 ? "ui.accent" : "ui.control_border", this, QPalette::Mid), 1));
      p.setBrush(task_ == 1 ? themed("ui.accent", this, QPalette::Highlight) : Qt::transparent);
      p.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), r, r);
      if (task_ == 1) icon("check", "ui.accent_text").paint(&p, box.adjusted(metrics::tight, metrics::tight, -metrics::tight, -metrics::tight).toRect());
    } else {
      p.setPen(themed("ui.secondary_text", this, QPalette::PlaceholderText));
      const QString mark = !number_.isEmpty() ? number_ : depth_ == 1 ? QStringLiteral("•") : depth_ == 2 ? QStringLiteral("◦") : QStringLiteral("▪");
      p.drawText(QPointF(right - fm.horizontalAdvance(mark), baseline), mark);
    }
    p.restore();
  }

  void rebuild() {
    unwrapped_ = narrowest_ = -1;
    selection_ = QTextCursor();
    doc_.clear();
    doc_.setDefaultFont(font_);
    QTextCursor c(&doc_);
    const QFont small_code = name_chip_font(code_, font_);
    for (const Run& run : runs_) {
      QString words = run.text;
      words.replace(QLatin1Char('\n'), QChar::LineSeparator);
      if (run.entity != answer::Entity::None || (run.code && !words.contains(QChar::LineSeparator) && words.size() <= kBoxedCode)) {
        QTextCharFormat f;
        f.setObjectType(run.entity != answer::Entity::None ? InlineObjects::kChip : InlineObjects::kCode);
        f.setProperty(InlineObjects::kEntity, static_cast<int>(run.entity));
        f.setProperty(InlineObjects::kText, words);
        f.setProperty(InlineObjects::kFont, run.entity == answer::Entity::Citation ? role_font(TextRole::Strong, role_font(TextRole::Small, font_)) : small_code);
        f.setFont(strut(font_, extent(f)));
        f.setVerticalAlignment(QTextCharFormat::AlignMiddle);
        if (!run.link.isEmpty()) {
          f.setAnchor(true);
          f.setAnchorHref(run.link);
        }
        c.insertText(QString(QChar::ObjectReplacementCharacter), f);
        continue;
      }
      QTextCharFormat f;
      QFont font = run.code ? small_code : font_;
      if (run.strong) font = role_font(TextRole::Strong, font);  // the size as it is, the weight strong
      font.setItalic(run.emphasis);
      font.setStrikeOut(run.struck);
      f.setFont(font);
      if (!run.link.isEmpty()) {
        f.setAnchor(true);
        f.setAnchorHref(run.link);
        f.setForeground(themed("ui.accent", this, QPalette::Link));
      } else if (run.code || run.strong) {
        f.setForeground(themed("ui.bright_text", this, QPalette::Text));
      }
      c.insertText(words, f);
    }
    updateGeometry();
    update();
  }

  [[nodiscard]] QPointF in_doc(QPointF at) const { return at - QPointF(indent(), 0); }
  /// The chip at a point: where it goes; empty where there's none.
  [[nodiscard]] QString chip_at(QPointF at) const {
    const std::optional<QTextFragment> f = chip_fragment(at);
    return f ? f->charFormat().anchorHref() : QString();
  }
  [[nodiscard]] QString chip_words(QPointF at) const {
    const std::optional<QTextFragment> f = chip_fragment(at);
    return f ? f->charFormat().property(InlineObjects::kText).toString() : QString();
  }
  [[nodiscard]] std::optional<QTextFragment> chip_fragment(QPointF at) const {
    const QPointF p = in_doc(at);
    for (QTextBlock b = doc_.begin(); b.isValid(); b = b.next()) {
      const QTextLayout* layout = b.layout();
      if (layout == nullptr) continue;
      for (auto it = b.begin(); !it.atEnd(); ++it) {
        const QTextFragment fr = it.fragment();
        if (fr.charFormat().objectType() != InlineObjects::kChip) continue;
        const int in_block = fr.position() - b.position();
        const QTextLine line = layout->lineForTextPosition(in_block);
        if (!line.isValid()) continue;
        const double x1 = line.cursorToX(in_block), x2 = line.cursorToX(in_block + 1);
        const QRectF box(layout->position().x() + std::min(x1, x2), layout->position().y() + line.y(), std::abs(x2 - x1), line.height());
        if (box.contains(p)) return fr;
      }
    }
    return std::nullopt;
  }
  /// The mouse onto a chip, or off it (the hover's delay is the peek's taker's).
  void hover(const QString& chip) {
    if (chip == over_) return;
    over_ = chip;
    if (peeked_) peeked_(QUrl(chip), chip.isEmpty() ? QPoint() : QCursor::pos());
  }
  [[nodiscard]] int position_at(QPointF at) const { return std::max(0, doc_.documentLayout()->hitTest(in_doc(at), Qt::FuzzyHit)); }
  [[nodiscard]] QString anchor_at(QPointF at) const { return doc_.documentLayout()->anchorAt(in_doc(at)); }

  void copy() {
    if (!selection_.hasSelection()) return;
    // A box's words, not its placeholder.
    QString out;
    const int from = selection_.selectionStart(), to = selection_.selectionEnd();
    for (QTextBlock b = doc_.findBlock(from); b.isValid() && b.position() <= to; b = b.next()) {
      if (b.position() > from && !out.isEmpty()) out += QLatin1Char('\n');
      for (auto it = b.begin(); !it.atEnd(); ++it) {
        const QTextFragment fr = it.fragment();
        const int start = std::max(from, fr.position()), end = std::min(to, fr.position() + fr.length());
        if (start >= end) continue;
        if (fr.charFormat().objectType() == InlineObjects::kCode || fr.charFormat().objectType() == InlineObjects::kChip) {
          out += fr.charFormat().property(InlineObjects::kText).toString();
        } else {
          out += fr.text().mid(start - fr.position(), end - start);
        }
      }
    }
    out.replace(QChar::LineSeparator, QLatin1Char('\n'));
    QApplication::clipboard()->setText(out);
  }

  Linked linked_;
  Peeked peeked_;
  QString over_;  ///< the chip the mouse is on
  static constexpr int kLongWord = 24;
  mutable QTextDocument doc_;
  mutable int unwrapped_ = -1, narrowest_ = -1;  ///< measured when asked, until its words change
  InlineObjects* objects_ = nullptr;
  std::vector<Run> runs_;
  QFont font_, code_;
  std::string token_ = "ui.text";
  int depth_ = 0;
  QString number_;
  int task_ = -1;
  QTextCursor selection_;
  QString pressed_link_;
  bool dragged_ = false;
};

/// A stretch of a code's line that's drawn apart from its C: text to come, a note.
struct CodeMark {
  int line = 0, from = 0, length = 0;
  std::string_view token;
  bool italic = false;
};

/// C, its marks over it.
class MarkedC final : public CHighlighter {
 public:
  using CHighlighter::CHighlighter;
  void set_marks(std::vector<CodeMark> marks) { marks_ = std::move(marks); }

 protected:
  void highlightBlock(const QString& text) override {
    CHighlighter::highlightBlock(text);
    for (const CodeMark& m : marks_) {
      if (m.line != currentBlock().blockNumber()) continue;
      QTextCharFormat f;
      f.setForeground(highlight_detail::theme_color(m.token, QGuiApplication::palette().color(QPalette::Text)));
      f.setFontItalic(m.italic);
      setFormat(m.from, m.length, f);
    }
  }

 private:
  std::vector<CodeMark> marks_;
};

/// The code's lines, numbered in a gutter, highlighted as C where it's C; selectable; as tall as
/// its lines, scrolled sideways when they're wider than the answer.
class CodeLines : public QPlainTextEdit {
 public:
  explicit CodeLines(QWidget* parent, bool numbered = true) : QPlainTextEdit(parent), gutter_(new Gutter(this)), numbered_(numbered) {
    setReadOnly(true);
    setFrameShape(QFrame::NoFrame);
    setLineWrapMode(QPlainTextEdit::NoWrap);
    setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    document()->setDocumentMargin(space(Space::XS));
    connect(horizontalScrollBar(), &QScrollBar::rangeChanged, this, [this] { fit(); });
  }
  /// Its lines' numbers: the function's own where the code is the program's (0: none), else 1, 2 ….
  void set_numbers(std::vector<int> numbers) {
    numbers_ = std::move(numbers);
    gutter_->update();
  }
  [[nodiscard]] int number(int line) const {
    if (numbers_.empty()) return line + 1;
    return line < static_cast<int>(numbers_.size()) ? numbers_[static_cast<std::size_t>(line)] : 0;
  }
  /// `names` tells the color of the program's own names; `marks`, what's drawn over the C.
  void set_code(const QString& code, const QString& language, const QFont& font, CHighlighter::Names names = {}, std::vector<CodeMark> marks = {}) {
    setFont(font);
    if (code == toPlainText() && language == language_) return;
    language_ = language;
    static const QStringList c_like{QString(), QStringLiteral("c"), QStringLiteral("cpp"), QStringLiteral("c++"), QStringLiteral("h"), QStringLiteral("cc")};
    const bool c = c_like.contains(language.toLower());
    if (c && highlighter_ == nullptr) highlighter_ = new MarkedC(document());
    if (!c && highlighter_ != nullptr) {
      delete highlighter_;
      highlighter_ = nullptr;
    }
    if (highlighter_ != nullptr) {
      highlighter_->set_names(std::move(names));
      highlighter_->set_marks(std::move(marks));
    }
    setPlainText(code);
    if (numbered_) {
      const QFontMetrics fm(font);
      int widest = std::max(1, blockCount());
      for (int n : numbers_) widest = std::max(widest, n);
      gutter_width_ = fm.horizontalAdvance(QString::number(widest)) + 2 * space(Space::S);
    }
    setViewportMargins(gutter_width_, 0, 0, 0);
    fit();
  }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QPlainTextEdit::resizeEvent(event);
    const QRect r = contentsRect();
    gutter_->setGeometry(r.left(), r.top(), gutter_width_, r.height());
    fit();
  }
  void paintEvent(QPaintEvent* event) override {
    QPlainTextEdit::paintEvent(event);
    gutter_->update();
  }

 private:
  class Gutter : public QWidget {
   public:
    explicit Gutter(CodeLines* lines) : QWidget(lines), lines_(lines) {}

   protected:
    void paintEvent(QPaintEvent*) override {
      QPainter p(this);
      p.setFont(lines_->font());
      p.setPen(themed("ui.placeholder_text", this, QPalette::PlaceholderText));
      const int high = p.fontMetrics().height();  // the last line's block has the page's margin too
      for (QTextBlock b = lines_->firstVisibleBlock(); b.isValid(); b = b.next()) {
        const QRectF at = lines_->blockBoundingGeometry(b).translated(lines_->contentOffset());
        if (at.top() > height()) break;
        if (const int n = lines_->number(b.blockNumber()); n > 0) {
          p.drawText(QRectF(0, at.top(), width() - space(Space::S), high), Qt::AlignRight | Qt::AlignTop, QString::number(n));
        }
      }
    }

   private:
    CodeLines* lines_;
  };

  /// As tall as its lines (and the sideways bar while it shows).
  void fit() {
    const QFontMetrics fm(font());
    const int lines = std::max(1, blockCount());
    const int bar = horizontalScrollBar()->maximum() > 0 ? horizontalScrollBar()->sizeHint().height() : 0;
    setFixedHeight(lines * fm.lineSpacing() + 2 * static_cast<int>(document()->documentMargin()) + frameWidth() * 2 + bar);
  }

  Gutter* gutter_;
  bool numbered_;
  std::vector<int> numbers_;
  MarkedC* highlighter_ = nullptr;
  QString language_;
  int gutter_width_ = 0;
};

/// The color of a name of the program's in C, by what it names.
CHighlighter::Names name_colors(answer::Resolve resolve) {
  if (!resolve) return {};
  return [resolve = std::move(resolve)](const QString& name) -> std::string_view {
    const answer::Named n = resolve(name, false);
    switch (n.entity) {
      case answer::Entity::Function:
      case answer::Entity::Type: return name_look(n.entity).token;
      case answer::Entity::Label: return "code.global";
      case answer::Entity::Variable: return n.parameter ? "code.parameter" : "code.variable";
      default: return {};
    }
  };
}

/// A code block: a head with its language (or, from the program, the function and its lines, and
/// Go to) and Copy, then its lines.
class CodeBlock : public QFrame {
 public:
  CodeBlock(std::function<void(const QUrl&)> linked, answer::Resolve resolve, QWidget* parent) : QFrame(parent), linked_(std::move(linked)), resolve_(std::move(resolve)) {
    setObjectName(QStringLiteral("AnswerCode"));
    auto* col = new QVBoxLayout(this);
    col->setContentsMargins(0, 0, 0, 0);
    col->setSpacing(0);
    auto* head = new QFrame(this);
    head->setObjectName(QStringLiteral("AnswerCodeHead"));
    auto* row = new QHBoxLayout(head);
    row->setContentsMargins(space(Space::S), metrics::tight, metrics::tight, metrics::tight);
    row->setSpacing(space(Space::S));
    mark_ = new QLabel(head);
    set_label_icon(mark_, "braces", icon_px(IconSize::Chip), "ui.placeholder_text");
    mark_->hide();
    row->addWidget(mark_);
    language_ = new QLabel(head);
    language_->setObjectName(QStringLiteral("AnswerCodeLanguage"));
    set_text_role(language_, TextRole::Small);
    language_->setForegroundRole(QPalette::PlaceholderText);
    row->addWidget(language_);
    row->addStretch(1);
    go_ = new QToolButton(head);
    go_->setObjectName(QStringLiteral("AnswerCodeGoTo"));
    go_->setIcon(icon("corner-up-right"));
    go_->setText(QCoreApplication::translate("AnswerView", "Go to"));
    go_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    go_->setAutoRaise(true);
    go_->setIconSize(QSize(icon_px(IconSize::Chip), icon_px(IconSize::Chip)));
    go_->setFont(role_font(TextRole::Small, go_->font()));
    go_->setToolTip(QCoreApplication::translate("AnswerView", "Go to these lines in the program"));
    go_->hide();
    connect(go_, &QToolButton::clicked, this, [this] {
      if (linked_ && !target_.isEmpty()) linked_(QUrl(target_));
    });
    row->addWidget(go_);
    auto* copy = new QToolButton(head);
    copy->setObjectName(QStringLiteral("AnswerCodeCopy"));
    copy->setIcon(icon("copy"));
    copy->setText(QCoreApplication::translate("AnswerView", "Copy"));
    copy->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    copy->setAutoRaise(true);
    copy->setIconSize(QSize(icon_px(IconSize::Chip), icon_px(IconSize::Chip)));
    copy->setFont(role_font(TextRole::Small, copy->font()));
    copy->setToolTip(QCoreApplication::translate("AnswerView", "Copy the code"));
    connect(copy, &QToolButton::clicked, this, [this, copy] {
      QApplication::clipboard()->setText(lines_->toPlainText());
      show_copied(copy);
    });
    row->addWidget(copy);
    col->addWidget(head);
    lines_ = new CodeLines(this);
    lines_->setObjectName(QStringLiteral("AnswerCodeLines"));
    col->addWidget(lines_);
  }
  void set_block(const Block& b, const QFont& code, const std::optional<answer::CodeFrom>& from) {
    // From the program: "parse_record · lines 17–22", in the code font, and Go to.
    if (from) {
      int first = 0, last = 0;
      for (int n : from->lines) {
        if (n <= 0) continue;
        first = first == 0 ? n : std::min(first, n);
        last = std::max(last, n);
      }
      const QString lines = first == last ? QCoreApplication::translate("AnswerView", "line %1").arg(first)
                                          : QCoreApplication::translate("AnswerView", "lines %1–%2").arg(first).arg(last);
      language_->setFont(role_font(TextRole::Small, code));
      language_->setText(from->function + QStringLiteral(" · ") + lines);
      target_ = from->target;
    } else {
      language_->setFont(role_font(TextRole::Small, font()));
      language_->setText(b.language.isEmpty() ? QCoreApplication::translate("AnswerView", "code") : b.language);
      target_.clear();
    }
    mark_->setVisible(from.has_value());
    go_->setVisible(from.has_value() && !target_.isEmpty());
    lines_->set_numbers(from ? from->lines : std::vector<int>{});
    lines_->set_code(b.runs.empty() ? QString() : b.runs.front().text, b.language, role_font(TextRole::Small, code), name_colors(resolve_));
  }

 private:
  std::function<void(const QUrl&)> linked_;
  answer::Resolve resolve_;
  QString target_;
  QLabel* mark_ = nullptr;
  QToolButton* go_ = nullptr;
  QLabel* language_ = nullptr;
  CodeLines* lines_ = nullptr;
};

/// A table: its head row's words strong and quieter, a line under each row, its columns set as the
/// Markdown says, numbers at the right. Its columns share the width by what's in them: a chip or a
/// word is never cut, long text wraps in what's left; where not even that fits, it scrolls
/// sideways in its own room.
class TableBlock : public QWidget {
 public:
  TableBlock(TextFlow::Linked linked, TextFlow::Peeked peeked, QWidget* parent) : QWidget(parent), linked_(std::move(linked)), peeked_(std::move(peeked)) {
    setObjectName(QStringLiteral("AnswerTable"));
    bar_ = new QScrollBar(Qt::Horizontal, this);
    bar_->hide();
    connect(bar_, &QScrollBar::valueChanged, this, [this] { place(); });
    QSizePolicy policy(QSizePolicy::Preferred, QSizePolicy::Preferred);
    policy.setHeightForWidth(true);
    setSizePolicy(policy);
  }

  void set_block(const Block& b, const QFont& font, const QFont& code) {
    std::size_t columns = 0;
    for (const auto& row : b.cells) columns = std::max(columns, row.size());
    // The cells there are, set in place; those of a row or a column more, made.
    for (std::size_t r = 0; r < std::max(rows_.size(), b.cells.size()); ++r) {
      if (r == rows_.size()) rows_.emplace_back();
      const std::size_t want = r < b.cells.size() ? columns : 0;
      while (rows_[r].size() > want) {
        rows_[r].back()->hide();
        rows_[r].back()->deleteLater();
        rows_[r].pop_back();
      }
      for (std::size_t c = 0; c < want; ++c) {
        if (c == rows_[r].size()) {
          auto* cell = new TextFlow(linked_, this, peeked_);
          cell->setObjectName(QStringLiteral("AnswerTableCell"));
          rows_[r].push_back(cell);
          if (isVisible()) cell->show();
        }
        rows_[r][c]->set_runs(c < b.cells[r].size() ? b.cells[r][c] : std::vector<Run>{}, r == 0 ? role_font(TextRole::Strong, font) : font, code, r == 0 ? "ui.secondary_text" : "ui.text");
        rows_[r][c]->set_align(c < b.aligned.size() ? b.aligned[c] : answer::Align::Left);
      }
    }
    rows_.resize(b.cells.size());
    narrowest_.assign(columns, 0);
    unwrapped_.assign(columns, 0);
    for (const auto& row : rows_) {
      for (std::size_t c = 0; c < row.size(); ++c) {
        narrowest_[c] = std::max(narrowest_[c], row[c]->narrowest_width());
        unwrapped_[c] = std::max(unwrapped_[c], row[c]->unwrapped_width());
      }
    }
    updateGeometry();
    place();
    update();
  }

  [[nodiscard]] bool hasHeightForWidth() const override { return true; }
  [[nodiscard]] int heightForWidth(int width) const override {
    const std::vector<int> widths = answer::column_widths(narrowest_, unwrapped_, width, space(Space::M));
    int height = 0;
    for (std::size_t r = 0; r < rows_.size(); ++r) height += row_height(r, widths) + (r > 0 ? space(Space::S) : 0);
    return height + (total(widths) > width ? bar_->sizeHint().height() : 0);
  }
  [[nodiscard]] QSize sizeHint() const override {
    const int w = total(unwrapped_);
    return {w, heightForWidth(std::max(w, width()))};
  }
  [[nodiscard]] QSize minimumSizeHint() const override { return {space(Space::XXL), fontMetrics().height()}; }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QWidget::resizeEvent(event);
    place();
  }
  void wheelEvent(QWheelEvent* event) override {
    // Sideways, it's the table's; else the conversation's.
    const QPoint by = event->pixelDelta().isNull() ? event->angleDelta() : event->pixelDelta();
    if (!bar_->isVisible() || std::abs(by.x()) <= std::abs(by.y())) return event->ignore();
    bar_->setValue(bar_->value() - by.x());
    event->accept();
  }
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setPen(themed("ui.border", this, QPalette::Mid));
    for (const int y : lines_) p.drawLine(0, y, width(), y);
  }

 private:
  [[nodiscard]] static int total(const std::vector<int>& widths) {
    int sum = widths.empty() ? 0 : space(Space::M) * static_cast<int>(widths.size() - 1);
    for (const int w : widths) sum += w;
    return sum;
  }
  /// How far down each cell of a row stands, for their first lines to share a baseline.
  [[nodiscard]] std::vector<int> drops(std::size_t r, const std::vector<int>& widths) const {
    std::vector<double> at;
    for (std::size_t c = 0; c < rows_[r].size(); ++c) {
      (void)rows_[r][c]->heightForWidth(widths[c]);
      at.push_back(rows_[r][c]->first_baseline());
    }
    const double lowest = at.empty() ? 0 : *std::ranges::max_element(at);
    std::vector<int> out;
    for (const double b : at) out.push_back(static_cast<int>(std::lround(lowest - b)));
    return out;
  }
  [[nodiscard]] int row_height(std::size_t r, const std::vector<int>& widths) const {
    const std::vector<int> down = drops(r, widths);
    int most = 0;
    for (std::size_t c = 0; c < rows_[r].size(); ++c) most = std::max(most, down[c] + rows_[r][c]->heightForWidth(widths[c]));
    return most;
  }
  /// Each cell in its column, each row as high as its highest; the bar where it's too wide.
  void place() {
    const std::vector<int> widths = answer::column_widths(narrowest_, unwrapped_, width(), space(Space::M));
    const int over = std::max(0, total(widths) - width());
    bar_->setVisible(over > 0);
    bar_->setRange(0, over);
    bar_->setPageStep(width());
    const int bar_height = bar_->sizeHint().height();
    bar_->setGeometry(0, height() - bar_height, width(), bar_height);
    lines_.clear();
    int y = 0;
    for (std::size_t r = 0; r < rows_.size(); ++r) {
      const int h = row_height(r, widths);
      const std::vector<int> down = drops(r, widths);
      int x = over > 0 ? -bar_->value() : 0;
      for (std::size_t c = 0; c < rows_[r].size(); ++c) {
        rows_[r][c]->setGeometry(x, y + down[c], widths[c], rows_[r][c]->heightForWidth(widths[c]));
        x += widths[c] + space(Space::M);
      }
      y += h;
      if (r + 1 < rows_.size()) lines_.push_back(y + space(Space::S) / 2);
      y += space(Space::S);
    }
    update();
  }

  TextFlow::Linked linked_;
  TextFlow::Peeked peeked_;
  std::vector<std::vector<TextFlow*>> rows_;
  std::vector<int> narrowest_, unwrapped_;
  std::vector<int> lines_;  ///< the rules under its rows
  QScrollBar* bar_ = nullptr;
};

/// A rule across the answer.
class RuleBlock : public QWidget {
 public:
  explicit RuleBlock(QWidget* parent) : QWidget(parent) { setFixedHeight(space(Space::S)); }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setPen(themed("ui.border", this, QPalette::Mid));
    p.drawLine(0, height() / 2, width(), height() / 2);
  }
};

const char* tone_name(answer::Tone t) {
  switch (t) {
    case answer::Tone::Note: return "note";
    case answer::Tone::Warning: return "warning";
    case answer::Tone::Caution: return "caution";
    case answer::Tone::None: break;
  }
  return "";
}

/// The text's role for a block: headings by level, the rest as body.
QFont block_font(const Block& b, const QFont& base) {
  if (b.kind != Block::Kind::Heading) return base;
  return role_font(b.level <= 2 ? TextRole::Heading : TextRole::Strong, base);
}

}  // namespace

QFrame* code_card(const std::vector<ChatCodeLine>& lines, const QFont& code, const answer::Resolve& resolve, QWidget* parent) {
  QStringList text;
  std::vector<CodeMark> marks;
  for (const ChatCodeLine& l : lines) {
    const int at = static_cast<int>(text.size());
    QString line = l.text;
    if (l.ghost) marks.push_back({at, 0, static_cast<int>(line.size()), "ui.ai", true});
    if (!l.after.isEmpty()) {
      line += QStringLiteral("  ");
      marks.push_back({at, static_cast<int>(line.size()), static_cast<int>(l.after.size()), "ui.ai", true});
      line += l.after;
    }
    if (!l.note.isEmpty()) {
      line += QStringLiteral("  ");
      marks.push_back({at, static_cast<int>(line.size()), static_cast<int>(l.note.size()), "ui.placeholder_text", false});
      line += l.note;
    }
    text << line;
  }
  auto* frame = new QFrame(parent);
  frame->setObjectName(QStringLiteral("AnswerCode"));
  auto* in = new QVBoxLayout(frame);
  in->setContentsMargins(space(Space::XS), metrics::tight, space(Space::XS), metrics::tight);
  auto* shown = new CodeLines(frame, false);
  shown->setObjectName(QStringLiteral("AiChatCardCode"));
  shown->set_code(text.join(QLatin1Char('\n')), QStringLiteral("c"), role_font(TextRole::Small, code), name_colors(resolve), std::move(marks));
  in->addWidget(shown);
  return frame;
}

QString without_ticks(const QString& words) {
  static const QRegularExpression ticked(QStringLiteral("(?<!`)`([^`\\n]+)`(?!`)"));
  QString out = words;
  return out.replace(ticked, QStringLiteral("\\1"));
}

void show_copied(QToolButton* copy) {
  constexpr int kCopiedMs = 1500;
  copy->setIcon(icon("check", "ui.success"));
  QTimer::singleShot(kCopiedMs, copy, [copy] { copy->setIcon(icon("copy")); });
}

// --- The answer ----------------------------------------------------------------------------------

AnswerView::AnswerView(QWidget* parent) : QWidget(parent) {
  layout_ = new QVBoxLayout(this);
  layout_->setContentsMargins(0, 0, 0, 0);
  layout_->setSpacing(0);
  QSizePolicy policy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  policy.setHeightForWidth(true);
  setSizePolicy(policy);
}

void AnswerView::set_code_font(const QFont& font) { code_ = font; }

std::optional<answer::CodeFrom> AnswerView::located(const answer::Block& b) const {
  if (!locate_ || b.runs.empty()) return std::nullopt;
  return locate_(b.runs.front().text);
}

void AnswerView::set_resolver(answer::Resolve resolve) {
  resolve_ = std::move(resolve);
  named_.clear();
}

answer::Named AnswerView::named(const QString& words, bool quoted) {
  const QString key = (quoted ? QStringLiteral("\"") : QStringLiteral("`")) + words;
  if (const auto it = named_.find(key); it != named_.end()) return *it;
  const answer::Named n = resolve_ ? resolve_(words, quoted) : answer::Named{};
  named_.insert(key, n);
  return n;
}

std::vector<QWidget*> AnswerView::unit_widgets() const {
  std::vector<QWidget*> out;
  for (const Unit& u : units_) out.push_back(u.widget);
  return out;
}

QWidget* AnswerView::make(std::size_t first, std::size_t count) {
  const Block& b = blocks_[first];
  const TextFlow::Linked linked = [this](const QUrl& url) { Q_EMIT link(url); };
  const TextFlow::Peeked peeked = [this](const QUrl& url, QPoint global) { Q_EMIT peek(url, global); };
  switch (b.kind) {
    case Block::Kind::Code: {
      auto* code = new CodeBlock(linked, [this](const QString& words, bool quoted) { return named(words, quoted); }, this);
      code->set_block(b, code_, located(b));
      return code;
    }
    case Block::Kind::Table: {
      auto* table = new TableBlock(linked, peeked, this);
      table->set_block(b, font(), code_);
      return table;
    }
    case Block::Kind::Rule: return new RuleBlock(this);
    case Block::Kind::Quote: {
      // A quote's paragraphs together; a call-out with its tone's mark and name above them.
      auto* frame = new QFrame(this);
      frame->setObjectName(b.tone == answer::Tone::None ? QStringLiteral("AnswerQuote") : QStringLiteral("AnswerCallout"));
      if (b.tone != answer::Tone::None) frame->setProperty("tone", QString::fromLatin1(tone_name(b.tone)));
      auto* col = new QVBoxLayout(frame);
      col->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
      col->setSpacing(space(Space::XS));
      if (b.tone != answer::Tone::None) {
        auto* head = new QHBoxLayout;
        head->setSpacing(space(Space::S));
        const char* token = b.tone == answer::Tone::Caution ? "ui.error" : b.tone == answer::Tone::Warning ? "ui.warning" : "ui.accent";
        auto* mark = new QLabel(frame);
        const int px = icon_px(IconSize::Row);
        set_label_icon(mark, b.tone == answer::Tone::Caution ? "octagon-alert" : b.tone == answer::Tone::Warning ? "triangle-alert" : "info", px, token);
        head->addWidget(mark);
        auto* title = new QLabel(b.tone == answer::Tone::Caution ? tr("Caution") : b.tone == answer::Tone::Warning ? tr("Warning") : tr("Note"), frame);
        title->setObjectName(QStringLiteral("AnswerCalloutTitle"));
        set_text_role(title, TextRole::Strong);  // in its tone (the style sheet)
        head->addWidget(title);
        head->addStretch(1);
        col->addLayout(head);
      }
      for (std::size_t i = first; i < first + count; ++i) {
        auto* words = new TextFlow(linked, frame, peeked);
        words->set_runs(blocks_[i].runs, font(), code_, b.tone == answer::Tone::None ? "ui.secondary_text" : "ui.text");
        col->addWidget(words);
      }
      return frame;
    }
    case Block::Kind::Paragraph:
    case Block::Kind::Heading:
    case Block::Kind::Item: {
      auto* words = new TextFlow(linked, this, peeked);
      words->set_runs(b.runs, block_font(b, font()), code_, b.kind == Block::Kind::Heading ? "ui.bright_text" : "ui.text");
      if (b.kind == Block::Kind::Item) words->set_item(b.level, b.marker, b.task);
      return words;
    }
  }
  return new QWidget(this);
}

bool AnswerView::refresh_unit(const Unit& unit, std::size_t first, std::size_t count) {
  const Block& was = blocks_[first];  // the new answer's block, for the unit as it was
  if (unit.count != 1 || count != 1) return false;
  if (auto* words = dynamic_cast<TextFlow*>(unit.widget)) {
    if (was.kind != Block::Kind::Paragraph && was.kind != Block::Kind::Heading && was.kind != Block::Kind::Item) return false;
    words->set_runs(was.runs, block_font(was, font()), code_, was.kind == Block::Kind::Heading ? "ui.bright_text" : "ui.text");
    if (was.kind == Block::Kind::Item) words->set_item(was.level, was.marker, was.task);
    return true;
  }
  if (auto* table = dynamic_cast<TableBlock*>(unit.widget)) {
    if (was.kind != Block::Kind::Table) return false;
    table->set_block(was, font(), code_);
    return true;
  }
  if (auto* code = dynamic_cast<CodeBlock*>(unit.widget)) {
    if (was.kind != Block::Kind::Code) return false;
    code->set_block(was, code_, located(was));
    return true;
  }
  return false;
}

void AnswerView::set_markdown(const QString& markdown) {
  if (markdown == markdown_ && !units_.empty()) return;
  markdown_ = markdown;
  const std::vector<Block> old = std::move(blocks_);
  blocks_ = answer::parse(markdown);
  // What its words name, each asked once while the answer streams.
  answer::find_chips(blocks_, [this](const QString& words, bool quoted) { return named(words, quoted); });
  // The units: a block each, a quote's paragraphs together.
  std::vector<std::pair<std::size_t, std::size_t>> shape;
  for (std::size_t i = 0; i < blocks_.size(); ++i) {
    if (blocks_[i].kind == Block::Kind::Quote && !blocks_[i].opens && !shape.empty() && blocks_[shape.back().first].kind == Block::Kind::Quote) {
      ++shape.back().second;
    } else {
      shape.emplace_back(i, 1);
    }
  }
  // What didn't change stays as it is; a unit of the same shape is set in place; the rest made.
  std::vector<Unit> next;
  for (std::size_t u = 0; u < shape.size(); ++u) {
    const auto [first, count] = shape[u];
    if (u < units_.size()) {
      const Unit& was = units_[u];
      const bool same = was.count == count && std::equal(old.begin() + static_cast<std::ptrdiff_t>(was.first), old.begin() + static_cast<std::ptrdiff_t>(was.first + was.count),
                                                          blocks_.begin() + static_cast<std::ptrdiff_t>(first), blocks_.begin() + static_cast<std::ptrdiff_t>(first + count));
      const bool same_kind = was.count == count && old[was.first].kind == blocks_[first].kind && old[was.first].level == blocks_[first].level;
      if (same || (same_kind && refresh_unit(was, first, count))) {
        next.push_back({first, count, was.widget});
        continue;
      }
      was.widget->hide();
      was.widget->deleteLater();
    }
    next.push_back({first, count, make(first, count)});
  }
  for (std::size_t u = shape.size(); u < units_.size(); ++u) {
    units_[u].widget->hide();
    units_[u].widget->deleteLater();
  }
  units_ = std::move(next);
  lay_out();
}

void AnswerView::lay_out() {
  // The gaps between blocks: a list's items close, a heading set off above, the rest a line apart.
  while (layout_->count() > 0) delete layout_->takeAt(0);
  for (std::size_t u = 0; u < units_.size(); ++u) {
    if (u > 0) {
      const Block& prev = blocks_[units_[u - 1].first];
      const Block& b = blocks_[units_[u].first];
      const int gap = prev.kind == Block::Kind::Item && b.kind == Block::Kind::Item ? metrics::tight
                      : b.kind == Block::Kind::Heading                              ? space(Space::M)
                                                                                    : space(Space::S);
      layout_->addSpacing(gap);
    }
    layout_->addWidget(units_[u].widget);
    units_[u].widget->show();
  }
  updateGeometry();
}

}  // namespace geryon::ui
