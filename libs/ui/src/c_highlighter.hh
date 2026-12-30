#pragma once

// C colored in the theme's code colors: the Parse C Source results' header view and the type
// editors' C view.

#include <QGuiApplication>
#include <QPalette>
#include <QRegularExpression>
#include <QSyntaxHighlighter>
#include <QTextCharFormat>
#include <functional>
#include <string_view>

#include "geryon/ui/theme_manager.hh"

namespace geryon::ui {

namespace highlight_detail {
inline QColor theme_color(std::string_view token, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  const QColor c = themes != nullptr ? themes->color(token) : QColor();
  return c.isValid() ? c : fallback;
}
/// The slant and weight the theme gives a token's text ([styles]), as the listing and the C have them.
inline void apply_style(QTextCharFormat& format, std::string_view token) {
  const auto* themes = ThemeManager::instance();
  const Theme::Style style = themes != nullptr ? themes->active().style(token) : Theme::Style{};
  format.setFontItalic(style.italic);
  if (style.bold) format.setFontWeight(QFont::Bold);  // lint:allow(raw-size): a syntax style's weight, from the theme
}
}  // namespace highlight_detail

/// C as the code views color it: keywords, types, preprocessor lines, comments, strings and
/// numbers, in the theme's code colors; the program's own names too, where it can ask for them.
class CHighlighter : public QSyntaxHighlighter {
 public:
  /// The color of a name that isn't C's ("code.function"); "" for one that isn't the program's.
  using Names = std::function<std::string_view(const QString& name)>;

  explicit CHighlighter(QTextDocument* document) : QSyntaxHighlighter(document) {
    static const char* const kKeywords[] = {"auto", "break", "case", "const", "continue", "default", "do", "else", "enum", "extern", "for",
                                            "goto", "if", "inline", "register", "restrict", "return", "sizeof", "static", "struct", "switch",
                                            "typedef", "union", "volatile", "while", "_Alignas", "_Alignof", "_Atomic", "_Generic", "_Noreturn",
                                            "_Static_assert", "_Thread_local", "__attribute__", "__declspec", "__extension__", "__inline",
                                            "__inline__", "__restrict", "__restrict__", "__volatile__", "__asm__", "asm", "__cdecl",
                                            "__stdcall", "__fastcall", "__thiscall", "__vectorcall", "__ptr32", "__ptr64", "__unaligned"};
    static const char* const kTypes[] = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool",
                                         "_Complex", "__int8", "__int16", "__int32", "__int64", "__int128", "wchar_t", "size_t", "bool"};
    QStringList words;
    for (const char* k : kKeywords) words << QRegularExpression::escape(QString::fromLatin1(k));
    keywords_ = QRegularExpression(QStringLiteral("\\b(?:%1)\\b").arg(words.join(QLatin1Char('|'))));
    words.clear();
    for (const char* t : kTypes) words << QRegularExpression::escape(QString::fromLatin1(t));
    // Ghidra's own, as its C has them, and the standard library's.
    words << QStringLiteral("undefined[1-8]?|byte|sbyte|word|sword|dword|sdword|qword|sqword|uchar|schar|ushort|uint|ulong|longlong|ulonglong|"
                            "u?int(?:3|5|6|7|16)|u?int(?:8|16|32|64|ptr|max)_t|float(?:2|4|8|10|16)|longdouble|wchar(?:16|32)|ssize_t|ptrdiff_t|FILE");
    types_ = QRegularExpression(QStringLiteral("\\b(?:%1)\\b").arg(words.join(QLatin1Char('|'))));
    refresh_colors();
  }

  void set_names(Names names) { names_ = std::move(names); }

  void refresh_colors() {
    // The theme's code colors; without a theme, the palette's text.
    const QColor text = QGuiApplication::palette().color(QPalette::Text);
    const auto fmt = [&](std::string_view token) {
      QTextCharFormat f;
      f.setForeground(highlight_detail::theme_color(token, text));
      highlight_detail::apply_style(f, token);
      return f;
    };
    keyword_ = fmt("code.keyword");
    type_ = fmt("code.type");
    directive_ = fmt("code.function");
    comment_ = fmt("code.comment");
    string_ = fmt("code.string");
    number_ = fmt("code.constant");
  }

 protected:
  void highlightBlock(const QString& text) override {
    static const QRegularExpression kDirective(QStringLiteral("^\\s*#\\s*[A-Za-z_]+"));
    static const QRegularExpression kString(QStringLiteral("\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*'"));
    static const QRegularExpression kNumber(QStringLiteral("\\b(?:0[xX][0-9A-Fa-f]+|[0-9]+\\.?[0-9]*(?:[eE][+-]?[0-9]+)?)[uUlLfF]*\\b"));
    const auto apply = [&](const QRegularExpression& re, const QTextCharFormat& f) {
      for (auto it = re.globalMatch(text); it.hasNext();) {
        const auto m = it.next();
        setFormat(static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength()), f);
      }
    };
    if (names_) {
      // Not a field's: what it's called says nothing of the program's own.
      static const QRegularExpression kName(QStringLiteral("(?<![\\w.:]|->)[A-Za-z_]\\w*(?:::~?\\w+)*"));
      const QColor plain = QGuiApplication::palette().color(QPalette::Text);
      for (auto it = kName.globalMatch(text); it.hasNext();) {
        const auto m = it.next();
        const std::string_view token = names_(m.captured());
        if (!token.empty()) setFormat(static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength()), highlight_detail::theme_color(token, plain));
      }
    }
    apply(types_, type_);
    apply(keywords_, keyword_);
    apply(kNumber, number_);
    apply(kDirective, directive_);
    apply(kString, string_);
    // Comments last, over whatever they hold; a /* … */ may run on to later lines.
    setCurrentBlockState(0);
    qsizetype at = 0;
    if (previousBlockState() == 1) {
      const qsizetype end = text.indexOf(QStringLiteral("*/"));
      if (end < 0) {
        setFormat(0, static_cast<int>(text.size()), comment_);
        setCurrentBlockState(1);
        return;
      }
      setFormat(0, static_cast<int>(end + 2), comment_);
      at = end + 2;
    }
    while (at < text.size()) {
      const qsizetype line = text.indexOf(QStringLiteral("//"), at);
      const qsizetype block = text.indexOf(QStringLiteral("/*"), at);
      if (line < 0 && block < 0) break;
      if (line >= 0 && (block < 0 || line < block)) {
        setFormat(static_cast<int>(line), static_cast<int>(text.size() - line), comment_);
        break;
      }
      const qsizetype end = text.indexOf(QStringLiteral("*/"), block + 2);
      if (end < 0) {
        setFormat(static_cast<int>(block), static_cast<int>(text.size() - block), comment_);
        setCurrentBlockState(1);
        break;
      }
      setFormat(static_cast<int>(block), static_cast<int>(end + 2 - block), comment_);
      at = end + 2;
    }
  }

 private:
  Names names_;
  QRegularExpression keywords_, types_;
  QTextCharFormat keyword_, type_, directive_, comment_, string_, number_;
};

}  // namespace geryon::ui
