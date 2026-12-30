#pragma once

// The standards mode's lexer: C17's preprocessing tokens, as translation phases 1 to 3 make
// them, with the spellings the GNU and MSVC headers use.

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::cparse::c17 {

enum class Tok : std::uint8_t {
  Ident,
  Number,  ///< a pp-number
  Char,    ///< a character constant, its prefix included
  String,  ///< a string literal, its prefix included
  Punct,   ///< a punctuator, digraphs spelled as what they stand for
  Other,   ///< a character no token starts with ('@', '`', a stray '\')
  Pragma,  ///< made by the preprocessor: a #pragma, _Pragma or __pragma the parser acts on, its text
  Eof,
};

/// The macro names a token mustn't be expanded by again (Prosser's hide set), sorted.
using HideSet = std::shared_ptr<const std::vector<std::string>>;

/// A preprocessing token. `file` and `line` are where it's presumed to be (after #line).
struct Token {
  Tok kind = Tok::Eof;
  std::string text;
  int file = 0;  ///< an index into the preprocessor's files
  int line = 0;
  int column = 0;
  bool space = false;  ///< white space or a comment before it
  bool bol = false;    ///< the first on its line
  HideSet hide;
  /// It came out of a macro's expansion: a '#' that did never begins a directive.
  bool from_macro = false;
  /// Where a macro argument's token was written (0: it wasn't one): what a message about it names,
  /// as GCC's and clang's do, while `file` and `line` are where the macro was used.
  int spell_file = -1;
  int spell_line = 0;
  int spell_column = 0;

  [[nodiscard]] bool is(std::string_view punct) const { return (kind == Tok::Punct || kind == Tok::Ident) && text == punct; }
  [[nodiscard]] bool hidden(std::string_view name) const;
};

/// A file's tokens, ending with Eof. Each newline is the next token's `bol`. Unterminated
/// literals and comments are what `problems` says, with their lines.
struct Lexed {
  std::vector<Token> tokens;
  std::vector<std::pair<int, std::string>> problems;
};
[[nodiscard]] Lexed lex(std::string_view text, int file);

/// One token from text (a ## paste's result, a header name): none, or more than one, says so.
[[nodiscard]] std::vector<Token> lex_fragment(std::string_view text, int file, int line);

/// A hide set with `name` added, and the union and intersection of two.
[[nodiscard]] HideSet hide_add(const HideSet& set, const std::string& name);
[[nodiscard]] HideSet hide_union(const HideSet& a, const HideSet& b);
[[nodiscard]] HideSet hide_intersection(const HideSet& a, const HideSet& b);

}  // namespace geryon::cparse::c17
