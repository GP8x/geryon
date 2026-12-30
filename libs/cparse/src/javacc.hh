#pragma once

// JavaCC's runtime classes as Ghidra's generated parsers use them: Token,
// SimpleCharStream, TokenMgrError and ParseException, the same for the preprocessor and the C
// parser. Text is Java's: UTF-16 units, read from files as InputStreamReader reads them with
// Java's default charset (UTF-8, a malformed sequence replaced as Java's decoder replaces it).

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace geryon::cparse {

/// java.io.IOException as SimpleCharStream throws it: the end of the input.
struct IOException {};

struct Token;

/// A counted reference to a Token: Java's reference, with the chain behind the parser freed as
/// Java's collector would free it (iteratively, so a long chain doesn't recurse).
class TokenRef {
 public:
  TokenRef() = default;
  TokenRef(std::nullptr_t) {}  // NOLINT(google-explicit-constructor): Java's null
  explicit TokenRef(Token* t);
  TokenRef(const TokenRef& o);
  TokenRef(TokenRef&& o) noexcept : p_(std::exchange(o.p_, nullptr)) {}
  TokenRef& operator=(const TokenRef& o);
  TokenRef& operator=(TokenRef&& o) noexcept;
  ~TokenRef();
  Token* operator->() const { return p_; }
  Token& operator*() const { return *p_; }
  [[nodiscard]] Token* get() const { return p_; }
  explicit operator bool() const { return p_ != nullptr; }
  friend bool operator==(const TokenRef& a, const TokenRef& b) { return a.p_ == b.p_; }
  friend bool operator==(const TokenRef& a, const Token* b) { return a.p_ == b; }

 private:
  friend void release_token(Token* t);
  Token* p_ = nullptr;
};

/// Token: what the token manager makes, linked to the next as the parser reads ahead.
struct Token {
  int kind = 0;
  int beginLine = 0;
  int beginColumn = 0;
  int endLine = 0;
  int endColumn = 0;
  std::u16string image;
  TokenRef next;
  std::uint32_t refs = 0;
};

/// Token.newToken(kind, image).
[[nodiscard]] TokenRef make_token(int kind, std::u16string image);

/// Integer.toString(v): the decimal digits Java writes.
[[nodiscard]] std::u16string jdec(std::int64_t v);

/// JJCalls: a lookahead routine's memo, chained per generation.
struct JJCalls {
  int gen = 0;
  TokenRef first;
  int arg = 0;
  std::unique_ptr<JJCalls> next;
};

/// TokenMgrError: a lexical error. Its message is getMessage().
struct TokenMgrError {
  static constexpr int LEXICAL_ERROR = 0;
  static constexpr int STATIC_LEXER_ERROR = 1;
  static constexpr int INVALID_LEXICAL_STATE = 2;
  static constexpr int LOOP_DETECTED = 3;
  TokenMgrError(std::u16string text, int reason) : message(std::move(text)), errorCode(reason) {}
  TokenMgrError(bool EOFSeen, int lexState, int errorLine, int errorColumn, const std::u16string& errorAfter,
                char16_t curChar, int reason);
  std::u16string message;
  int errorCode;
};

/// ParseException. A ParseException() made without a message has none: getMessage() is null,
/// which Java writes as "null".
struct ParseException {
  ParseException() = default;
  explicit ParseException(std::u16string m) : message(std::move(m)) {}
  /// ParseException(currentToken, expectedTokenSequences, tokenImage): the "Encountered ... Was
  /// expecting" message, made at once (the token isn't kept).
  ParseException(const Token& currentToken, const std::vector<std::vector<int>>& expected,
                 const char16_t* const* tokenImage);
  std::optional<std::u16string> message;
  /// currentToken, where the generated parser made it: its endLine and toString() (its image).
  bool has_token = false;
  int token_end_line = 0;
  std::u16string token_image;
  /// getMessage() as string concatenation writes it.
  [[nodiscard]] std::u16string text() const { return message.value_or(u"null"); }
};

/// JavaCC's escape of a token image in its messages (add_escapes / addEscapes).
[[nodiscard]] std::u16string add_escapes(std::u16string_view str);

/// Bytes decoded as InputStreamReader decodes them with UTF-8: a malformed or unmappable sequence
/// becomes U+FFFD, the bytes it covers as Java's UTF_8.Decoder measures them.
[[nodiscard]] std::u16string java_decode_utf8(std::string_view bytes);
/// A String written by a PrintStream with UTF-8: an unpaired surrogate as '?'.
[[nodiscard]] std::string java_encode_utf8(std::u16string_view text);

/// SimpleCharStream over a Reader that returns, as InputStreamReader over a file does, as many
/// chars as asked for until the end.
class SimpleCharStream {
 public:
  explicit SimpleCharStream(std::u16string text, int startline = 1, int startcolumn = 1, int buffersize = 4096);
  char16_t BeginToken();
  char16_t readChar();
  [[nodiscard]] int getEndColumn() const { return bufcolumn[static_cast<std::size_t>(bufpos)]; }
  [[nodiscard]] int getEndLine() const { return bufline[static_cast<std::size_t>(bufpos)]; }
  [[nodiscard]] int getBeginColumn() const { return bufcolumn[static_cast<std::size_t>(tokenBegin)]; }
  [[nodiscard]] int getBeginLine() const { return bufline[static_cast<std::size_t>(tokenBegin)]; }
  /// The `line` field: where reading has got to.
  [[nodiscard]] int current_line() const { return line; }
  void backup(int amount);
  [[nodiscard]] std::u16string GetImage() const;
  [[nodiscard]] std::u16string GetSuffix(int len) const;

 private:
  void ExpandBuff(bool wrapAround);
  void FillBuff();
  void UpdateLineColumn(char16_t c);
  int read(std::size_t off, int len);

  std::u16string input_;
  std::size_t input_pos_ = 0;
  bool closed_ = false;

  int bufsize;
  int available;
  int tokenBegin = 0;
  int bufpos = -1;
  std::vector<int> bufline;
  std::vector<int> bufcolumn;
  int column = 0;
  int line = 1;
  bool prevCharIsCR = false;
  bool prevCharIsLF = false;
  std::vector<char16_t> buffer;
  int maxNextCharInd = 0;
  int inBuf = 0;
  int tabSize = 8;
};

}  // namespace geryon::cparse
