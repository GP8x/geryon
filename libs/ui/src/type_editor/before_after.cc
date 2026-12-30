#include "type_editor/before_after.hh"

#include <QBoxLayout>
#include <QCoreApplication>
#include <QLabel>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QTextBlock>

#include <array>
#include <string>
#include <vector>

#include "c_highlighter.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/ui/fonts.hh"

namespace geryon::ui {

namespace {

/// The lines of C, without the comments that say where a member is and how large.
std::vector<std::string> bare_lines(const QString& c) {
  static const QRegularExpression kComment(QStringLiteral("/\\*.*?\\*/"));
  std::vector<std::string> out;
  for (QString line : c.split(QLatin1Char('\n'))) out.push_back(line.remove(kComment).simplified().toStdString());
  return out;
}

}  // namespace

void add_before_after(QBoxLayout* into, const QString& before, const QString& after, const QSize& least, bool headed, QWidget* parent) {
  std::array<std::vector<int>, 2> only;  // the lines of each that the other doesn't have
  std::array<int, 2> at{};
  for (const decomp::DiffLine& line : decomp::diff_lines(bare_lines(before), bare_lines(after))) {
    if (line.kind == decomp::DiffLine::Kind::Removed) only[0].push_back(at[0]);
    if (line.kind == decomp::DiffLine::Kind::Added) only[1].push_back(at[1]);
    if (line.kind != decomp::DiffLine::Kind::Added) ++at[0];
    if (line.kind != decomp::DiffLine::Kind::Removed) ++at[1];
  }
  static constexpr std::array<std::string_view, 2> kMarks{"ai.diff_removed", "ai.diff_added"};
  for (std::size_t side = 0; side < 2; ++side) {
    auto* column = new QVBoxLayout;
    if (headed) column->addWidget(new QLabel(side == 0 ? QCoreApplication::translate("BeforeAfter", "Before") : QCoreApplication::translate("BeforeAfter", "After"), parent));
    auto* view = new QPlainTextEdit(side == 0 ? before : after, parent);
    view->setReadOnly(true);
    view->setLineWrapMode(QPlainTextEdit::NoWrap);
    view->setFont(code_font());
    view->setMinimumSize(least);
    new CHighlighter(view->document());
    QList<QTextEdit::ExtraSelection> marks;
    for (const int line : only[side]) {
      QTextEdit::ExtraSelection mark;
      mark.cursor = QTextCursor(view->document()->findBlockByNumber(line));
      mark.format.setBackground(highlight_detail::theme_color(kMarks[side], view->palette().color(QPalette::AlternateBase)));
      mark.format.setProperty(QTextFormat::FullWidthSelection, true);
      marks << mark;
    }
    view->setExtraSelections(marks);
    // The first change in view, where the type is long.
    if (!only[side].empty()) {
      view->setTextCursor(QTextCursor(view->document()->findBlockByNumber(only[side].front())));
      view->centerCursor();
    }
    column->addWidget(view);
    into->addLayout(column);
  }
}

}  // namespace geryon::ui
