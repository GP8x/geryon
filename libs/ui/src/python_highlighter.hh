#pragma once

// Python colored in the theme's code colors: the built-in editor's scripts.

#include <QGuiApplication>
#include <QPalette>
#include <QRegularExpression>
#include <QSyntaxHighlighter>
#include <QTextCharFormat>
#include <string_view>

#include "c_highlighter.hh"

namespace geryon::ui {

/// Python as the code views color it: keywords, builtins, decorators, comments, numbers and
/// strings, triple-quoted ones carried on from line to line (each kind of quote its own state),
/// f-strings' fields left in the string's color.
class PythonHighlighter : public QSyntaxHighlighter {
 public:
  explicit PythonHighlighter(QTextDocument* document) : QSyntaxHighlighter(document) {
    static const char* const kKeywords[] = {"False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
                                            "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import", "in",
                                            "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while", "with", "yield",
                                            "match", "case"};
    static const char* const kBuiltins[] = {"abs", "all", "any", "bin", "bool", "bytearray", "bytes", "callable", "chr", "dict", "dir",
                                            "divmod", "enumerate", "filter", "float", "format", "frozenset", "getattr", "hasattr", "hash", "hex",
                                            "id", "input", "int", "isinstance", "issubclass", "iter", "len", "list", "map", "max", "min", "next",
                                            "object", "oct", "open", "ord", "pow", "print", "range", "repr", "reversed", "round", "set", "setattr",
                                            "slice", "sorted", "str", "sum", "super", "tuple", "type", "vars", "zip", "self", "cls"};
    QStringList words;
    for (const char* k : kKeywords) words << QString::fromLatin1(k);
    keywords_ = QRegularExpression(QStringLiteral("\\b(?:%1)\\b").arg(words.join(QLatin1Char('|'))));
    words.clear();
    for (const char* b : kBuiltins) words << QString::fromLatin1(b);
    builtins_ = QRegularExpression(QStringLiteral("\\b(?:%1)\\b").arg(words.join(QLatin1Char('|'))));
    refresh_colors();
  }

  void refresh_colors() {
    const QColor text = QGuiApplication::palette().color(QPalette::Text);
    const auto fmt = [&](std::string_view token) {
      QTextCharFormat f;
      f.setForeground(highlight_detail::theme_color(token, text));
      highlight_detail::apply_style(f, token);
      return f;
    };
    keyword_ = fmt("code.keyword");
    builtin_ = fmt("code.type");
    decorator_ = fmt("code.function");
    definition_ = fmt("code.function");
    comment_ = fmt("code.comment");
    string_ = fmt("code.string");
    number_ = fmt("code.constant");
  }

 protected:
  void highlightBlock(const QString& text) override {
    static const QRegularExpression kNumber(QStringLiteral("\\b(?:0[xX][0-9A-Fa-f_]+|0[bB][01_]+|0[oO][0-7_]+|[0-9][0-9_]*\\.?[0-9_]*(?:[eE][+-]?[0-9]+)?j?)\\b"));
    static const QRegularExpression kDecorator(QStringLiteral("^\\s*@[A-Za-z_][A-Za-z0-9_.]*"));
    static const QRegularExpression kDefinition(QStringLiteral("\\b(?:def|class)\\s+([A-Za-z_][A-Za-z0-9_]*)"));
    const auto apply = [&](const QRegularExpression& re, const QTextCharFormat& f, int group = 0) {
      for (auto it = re.globalMatch(text); it.hasNext();) {
        const auto m = it.next();
        setFormat(static_cast<int>(m.capturedStart(group)), static_cast<int>(m.capturedLength(group)), f);
      }
    };
    apply(builtins_, builtin_);
    apply(keywords_, keyword_);
    apply(kNumber, number_);
    apply(kDecorator, decorator_);
    apply(kDefinition, definition_, 1);
    // Strings and comments, left to right: a # in a string isn't a comment, a quote in a comment
    // isn't a string. A triple-quoted string open at the end of the line carries on (state 1 for
    // """, 2 for ''').
    int i = 0;
    const int n = static_cast<int>(text.size());
    if (previousBlockState() == 1 || previousBlockState() == 2) {
      const QString close = previousBlockState() == 1 ? QStringLiteral("\"\"\"") : QStringLiteral("'''");
      const int end = static_cast<int>(text.indexOf(close));
      if (end < 0) {
        setFormat(0, n, string_);
        setCurrentBlockState(previousBlockState());
        return;
      }
      setFormat(0, end + 3, string_);
      i = end + 3;
    }
    setCurrentBlockState(0);
    while (i < n) {
      const QChar c = text[i];
      if (c == QLatin1Char('#')) {
        setFormat(i, n - i, comment_);
        return;
      }
      if (c != QLatin1Char('"') && c != QLatin1Char('\'')) {
        ++i;
        continue;
      }
      const QString triple(3, c);
      if (text.mid(i, 3) == triple) {
        const int end = static_cast<int>(text.indexOf(triple, i + 3));
        if (end < 0) {
          setFormat(i, n - i, string_);
          setCurrentBlockState(c == QLatin1Char('"') ? 1 : 2);
          return;
        }
        setFormat(i, end + 3 - i, string_);
        i = end + 3;
        continue;
      }
      int j = i + 1;
      while (j < n && text[j] != c) j += text[j] == QLatin1Char('\\') ? 2 : 1;
      setFormat(i, std::min(j + 1, n) - i, string_);
      i = j + 1;
    }
  }

 private:
  QRegularExpression keywords_, builtins_;
  QTextCharFormat keyword_, builtin_, decorator_, definition_, comment_, string_, number_;
};

}  // namespace geryon::ui
