#pragma once

// The decompiler's function as it shows, written out: its C, a self-contained HTML page,
// or PDF pages.

#include <QColor>
#include <QFont>
#include <QString>

#include <array>
#include <span>
#include <string_view>
#include <vector>

#include "geryon/decomp/markup.hh"

namespace geryon::ui {

/// The theme tokens the decompiler's syntax colors (decomp::syntax) are drawn in, by color, then a
/// string literal's, which the decompiler has among the constants.
inline constexpr std::array<std::string_view, 12> kSyntaxColorTokens = {
    "decompiler.keyword",  "decompiler.comment",  "decompiler.type",      "decompiler.function",
    "decompiler.variable", "decompiler.constant", "decompiler.parameter", "decompiler.global",
    "decompiler.text",     "decompiler.error",    "decompiler.special",   "decompiler.string"};
inline constexpr int kStringColor = 11;
static_assert(kSyntaxColorTokens[decomp::syntax::kComment] == "decompiler.comment" && kSyntaxColorTokens[decomp::syntax::kType] == "decompiler.type" &&
              kSyntaxColorTokens[decomp::syntax::kFunction] == "decompiler.function" && kSyntaxColorTokens[decomp::syntax::kPlain] == "decompiler.text");
/// A token's color in these (plain text's for one out of range).
[[nodiscard]] int syntax_color(const decomp::CToken& t);
/// The theme token it's drawn in.
[[nodiscard]] inline std::string_view syntax_color_token(const decomp::CToken& t) { return kSyntaxColorTokens[static_cast<std::size_t>(syntax_color(t))]; }

/// The colors: the page's, and a token's by its syntax color (ClangToken's *_COLOR).
struct CodeColors {
  QColor background, text;
  std::vector<QColor> by_color;
  /// The window's theme, by the decompiler's color tokens in syntax-color order.
  [[nodiscard]] static CodeColors theme(std::span<const std::string_view> tokens);
  /// Dark text on white, as the listing's print colors.
  [[nodiscard]] static CodeColors print();
  [[nodiscard]] QColor of(const decomp::CToken& t) const;
  /// The token's place in `by_color`, or -1 where it's in the text's color.
  [[nodiscard]] int index_of(const decomp::CToken& t) const;
};

struct CodeExport {
  QString title;
  std::vector<decomp::CLine> lines;
  CodeColors colors;
  QFont font;  ///< PDF: the family; the size fits the longest line between 5 and 10 points
  QString page = QStringLiteral("A4");
  bool landscape = false;
};

[[nodiscard]] QString write_code_c(const CodeExport& e, const QString& path);
[[nodiscard]] QString write_code_html(const CodeExport& e, const QString& path);
[[nodiscard]] QString write_code_pdf(const CodeExport& e, const QString& path);

}  // namespace geryon::ui
