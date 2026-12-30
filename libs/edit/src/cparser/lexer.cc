// CParserTokenManager's DEFAULT state (C.jj's SKIP and TOKEN blocks): at each position the longest
// match of any skip or token, the lower kind on a tie.

#include "lexer.hh"

#include <algorithm>
#include <array>
#include <cstdint>

namespace geryon::edit::cparser {

namespace {

bool is_letter(char c) { return c == '$' || c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
bool is_digit(char c) { return c >= '0' && c <= '9'; }
bool is_octal(char c) { return c >= '0' && c <= '7'; }
bool is_hex(char c) { return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

/// A match: how long, and of what kind (skips below 10).
struct Match {
  std::size_t length = 0;
  int kind = 0;
};

void consider(Match& best, std::size_t length, int kind) {
  if (length > best.length || (length == best.length && length > 0 && kind < best.kind)) best = {length, kind};
}

std::size_t run(std::string_view s, std::size_t i, bool (*accept)(char)) {
  std::size_t j = i;
  while (j < s.size() && accept(s[j])) ++j;
  return j;
}

bool at(std::string_view s, std::size_t i, std::string_view word) { return s.substr(i, word.size()) == word; }

/// "//" to a line's end, which it needs; "/*" to the first "*/".
std::size_t comment_length(std::string_view s, std::size_t i) {
  if (at(s, i, "//")) {
    const std::size_t end = s.find_first_of("\n\r", i + 2);
    if (end == std::string_view::npos) return 0;
    return end + (s[end] == '\r' && end + 1 < s.size() && s[end + 1] == '\n' ? 2 : 1) - i;
  }
  if (at(s, i, "/*")) {
    const std::size_t end = s.find("*/", i + 2);
    return end == std::string_view::npos ? 0 : end + 2 - i;
  }
  return 0;
}

/// INTEGER_LITERAL: a decimal, hex or octal number, then [uU]? (ll|LL|l|L)? ([iI](8|16|32|64|128))?.
std::size_t integer_length(std::string_view s, std::size_t i) {
  std::vector<std::size_t> bases;
  if (i < s.size() && s[i] >= '1' && s[i] <= '9') bases.push_back(run(s, i + 1, is_digit));
  if (i < s.size() && s[i] == '0') {
    bases.push_back(run(s, i + 1, is_octal));
    if (i + 2 < s.size() && (s[i + 1] == 'x' || s[i + 1] == 'X') && is_hex(s[i + 2])) bases.push_back(run(s, i + 2, is_hex));
  }
  std::size_t best = 0;
  for (const std::size_t base : bases) {
    std::vector<std::size_t> u{base};
    if (base < s.size() && (s[base] == 'u' || s[base] == 'U')) u.push_back(base + 1);
    for (const std::size_t p : u) {
      std::vector<std::size_t> l{p};
      if (at(s, p, "ll") || at(s, p, "LL")) l.push_back(p + 2);
      if (p < s.size() && (s[p] == 'l' || s[p] == 'L')) l.push_back(p + 1);
      for (const std::size_t q : l) {
        best = std::max(best, q - i);
        if (q >= s.size() || (s[q] != 'i' && s[q] != 'I')) continue;
        for (const std::string_view bits : {"8", "16", "32", "64", "128"}) {
          if (at(s, q + 1, bits)) best = std::max(best, q + 1 + bits.size() - i);
        }
      }
    }
  }
  return best;
}

/// EXPONENT: [eE] [+-]? [0-9]+, or nothing there.
std::size_t exponent_end(std::string_view s, std::size_t p) {
  if (p >= s.size() || (s[p] != 'e' && s[p] != 'E')) return 0;
  std::size_t q = p + 1;
  if (q < s.size() && (s[q] == '+' || s[q] == '-')) ++q;
  const std::size_t end = run(s, q, is_digit);
  return end > q ? end : 0;
}

/// FLOATING_POINT_LITERAL's four forms.
std::size_t floating_length(std::string_view s, std::size_t i) {
  const auto suffixed = [&](std::size_t p) { return p < s.size() && (s[p] == 'f' || s[p] == 'F' || s[p] == 'd' || s[p] == 'D') ? p + 1 : p; };
  const auto with_exponent = [&](std::size_t p) {
    const std::size_t e = exponent_end(s, p);
    return e != 0 ? e : p;
  };
  std::size_t best = 0;
  const std::size_t digits = run(s, i, is_digit);
  if (digits > i) {
    if (digits < s.size() && s[digits] == '.') best = std::max(best, suffixed(with_exponent(run(s, digits + 1, is_digit))) - i);
    if (const std::size_t e = exponent_end(s, digits); e != 0) best = std::max(best, suffixed(e) - i);
    const std::size_t p = with_exponent(digits);
    if (suffixed(p) > p) best = std::max(best, p + 1 - i);
  }
  if (i < s.size() && s[i] == '.') {
    const std::size_t fraction = run(s, i + 1, is_digit);
    if (fraction > i + 1) best = std::max(best, suffixed(with_exponent(fraction)) - i);
  }
  return best;
}

/// Where one character of a literal's body, starting at `i`, can end: anything but the quote, a
/// backslash or a line end, or an escape (\n \t \b \r \f \\ \' \", or one to three octal digits).
void item_ends(std::string_view s, std::size_t i, char quote, std::vector<std::size_t>& out) {
  if (i >= s.size()) return;
  const char c = s[i];
  if (c != quote && c != '\\' && c != '\n' && c != '\r') {
    out.push_back(i + 1);
    return;
  }
  if (c != '\\' || i + 1 >= s.size()) return;
  const char e = s[i + 1];
  if (std::string_view("ntbrf\\'\"").find(e) != std::string_view::npos) out.push_back(i + 2);
  if (!is_octal(e)) return;
  out.push_back(i + 2);
  if (i + 2 < s.size() && is_octal(s[i + 2])) {
    out.push_back(i + 3);
    if (e <= '3' && i + 3 < s.size() && is_octal(s[i + 3])) out.push_back(i + 4);
  }
}

/// CHARACTER_LITERAL (one or more characters) or STRING_LITERAL (any number), with an optional L.
std::size_t literal_length(std::string_view s, std::size_t i, char quote) {
  std::size_t open = i;
  if (open < s.size() && s[open] == 'L') ++open;
  if (open >= s.size() || s[open] != quote) return 0;
  // Every end lies past the quote: a bit for each, as far as the literal reaches.
  std::vector<bool> reached;
  std::vector<std::size_t> todo;
  if (quote == '"') {
    todo.push_back(open + 1);
  } else {
    item_ends(s, open + 1, quote, todo);
  }
  std::size_t best = 0;
  while (!todo.empty()) {
    const std::size_t p = todo.back();
    todo.pop_back();
    const std::size_t bit = p - open - 1;
    if (bit >= reached.size()) reached.resize(std::max(bit + 1, reached.size() * 2));
    if (reached[bit]) continue;
    reached[bit] = true;
    if (p < s.size() && s[p] == quote) best = std::max(best, p + 1 - i);
    item_ends(s, p, quote, todo);
  }
  return best;
}

/// A keyword's spelling: its word, with any (or at least one) underscore before it and any after.
struct Keyword {
  Kind kind;
  std::string_view word;
  enum Lead : std::uint8_t { kNone, kAny, kSome } lead = kNone;
  bool trailing = false;
};

constexpr std::array kKeywords = {
    Keyword{kContinue, "continue"}, Keyword{kVolatile, "volatile", Keyword::kAny, true}, Keyword{kRegister, "register"},
    Keyword{kUnsigned, "unsigned"}, Keyword{kTypedef, "typedef"}, Keyword{kDefault, "default"}, Keyword{kDouble, "double"},
    Keyword{kSizeof, "sizeof"}, Keyword{kSwitch, "switch"}, Keyword{kReturn, "return"}, Keyword{kExtern, "extern"},
    Keyword{kStruct, "struct"}, Keyword{kStatic, "static"}, Keyword{kThreadLocal, "_Thread_local"},
    Keyword{kSigned, "signed", Keyword::kAny}, Keyword{kWhile, "while"}, Keyword{kBreak, "break"}, Keyword{kUnion, "union"},
    Keyword{kConst, "const", Keyword::kAny}, Keyword{kDeclspec, "__declspec"}, Keyword{kPragma, "#pragma"},
    Keyword{kPragmaFunc, "__pragma"}, Keyword{kPragmaFunc, "_Pragma"}, Keyword{kReadableTo, "__readableTo"},
    Keyword{kCdecl, "cdecl", Keyword::kSome}, Keyword{kStdcall, "stdcall", Keyword::kSome},
    Keyword{kFastcall, "fastcall", Keyword::kSome}, Keyword{kVectorcall, "vectorcall", Keyword::kSome},
    Keyword{kRustcall, "rustcall", Keyword::kSome}, Keyword{kPascalcall, "pascal", Keyword::kSome},
    Keyword{kNoreturn, "_Noreturn"}, Keyword{kAlignas, "_Alignas"}, Keyword{kAlignof, "_Alignof"},
    Keyword{kUnaligned, "__unaligned"}, Keyword{kPacked, "__packed"}, Keyword{kPacked, "__packed__"}, Keyword{kPacked, "packed"},
    Keyword{kAttribute, "__attribute", Keyword::kNone, true}, Keyword{kExtension, "extension", Keyword::kSome, true},
    Keyword{kRestrict, "restrict", Keyword::kSome}, Keyword{kAsm, "asm", Keyword::kAny, true},
    Keyword{kInline, "inline", Keyword::kAny, true}, Keyword{kInline, "forceinline", Keyword::kAny, true},
    Keyword{kStaticAssert, "_Static_assert"}, Keyword{kStaticAssert, "static_assert"}, Keyword{kFloat, "float"},
    Keyword{kShort, "short"}, Keyword{kElse, "else"}, Keyword{kCase, "case"}, Keyword{kLong, "long"}, Keyword{kInt8, "__int8"},
    Keyword{kInt16, "__int16"}, Keyword{kInt32, "__int32"}, Keyword{kInt64, "__int64"}, Keyword{kPtr64, "__ptr64"},
    Keyword{kPtr32, "__ptr32"}, Keyword{kBool, "_Bool"}, Keyword{kW64, "__w64"}, Keyword{kEnum, "enum"}, Keyword{kAuto, "auto"},
    Keyword{kVoid, "void"}, Keyword{kChar, "char"}, Keyword{kGoto, "goto"}, Keyword{kNear, "__near"}, Keyword{kFar, "__far"},
    Keyword{kFor, "for"}, Keyword{kInt, "int"}, Keyword{kIf, "if"}, Keyword{kDo, "do"}, Keyword{kProtocol, "@protocol"},
    Keyword{kInterface, "@interface"}, Keyword{kLine, "#line"},
};

std::size_t keyword_length(std::string_view s, std::size_t i, const Keyword& k) {
  std::size_t p = i;
  if (k.lead != Keyword::kNone) p = run(s, i, [](char c) { return c == '_'; });
  if (k.lead == Keyword::kSome && p == i) return 0;
  if (!at(s, p, k.word)) return 0;
  p += k.word.size();
  if (k.trailing) p = run(s, p, [](char c) { return c == '_'; });
  return p - i;
}

struct Punctuator {
  std::string_view image;
  Kind kind;
};

constexpr std::array kPunctuators = {
    Punctuator{"{", kLBrace},        Punctuator{"}", kRBrace},        Punctuator{";", kSemicolon},       Punctuator{"(", kLParen},
    Punctuator{")", kRParen},        Punctuator{"[", kLBracket},      Punctuator{"]", kRBracket},        Punctuator{",", kComma},
    Punctuator{":", kColon},         Punctuator{"=", kAssign},        Punctuator{"#", kHash},            Punctuator{"*", kStar},
    Punctuator{"&", kAmp},           Punctuator{"...", kEllipsis},    Punctuator{".", kDot},             Punctuator{"+", kPlus},
    Punctuator{"-", kMinus},         Punctuator{"*=", kStarAssign},   Punctuator{"/=", kSlashAssign},    Punctuator{"%=", kPercentAssign},
    Punctuator{"+=", kPlusAssign},   Punctuator{"-=", kMinusAssign},  Punctuator{"<<=", kShiftLeftAssign}, Punctuator{">>=", kShiftRightAssign},
    Punctuator{"&=", kAmpAssign},    Punctuator{"^=", kCaretAssign},  Punctuator{"|=", kBarAssign},      Punctuator{"?", kQuestion},
    Punctuator{"||", kOrOr},         Punctuator{"&&", kAndAnd},       Punctuator{"|", kBar},             Punctuator{"^", kCaret},
    Punctuator{"==", kEqual},        Punctuator{"!=", kNotEqual},     Punctuator{"<", kLess},            Punctuator{">", kGreater},
    Punctuator{"<=", kLessEqual},    Punctuator{">=", kGreaterEqual}, Punctuator{"<<", kShiftLeft},      Punctuator{">>", kShiftRight},
    Punctuator{"/", kSlash},         Punctuator{"%", kPercent},       Punctuator{"++", kPlusPlus},       Punctuator{"--", kMinusMinus},
    Punctuator{"~", kTilde},         Punctuator{"!", kBang},          Punctuator{"->", kArrow},
};

}  // namespace

Result<std::vector<Token>> tokenize(std::string_view s) {
  std::vector<Token> out;
  std::size_t i = 0;
  while (i < s.size()) {
    Match best;
    // The skips, kinds 1 to 9.
    if (at(s, i, "\xEF\xBB\xBF")) consider(best, 3, 1);
    if (const auto skip = std::string_view(" \f\t\n\r\\").find(s[i]); skip != std::string_view::npos) consider(best, 1, 2 + static_cast<int>(skip));
    if (const std::size_t n = comment_length(s, i); n != 0) consider(best, n, s[i + 1] == '/' ? 8 : 9);
    consider(best, integer_length(s, i), kInteger);
    consider(best, floating_length(s, i), kFloating);
    consider(best, literal_length(s, i, '\''), kCharacter);
    consider(best, literal_length(s, i, '"'), kString);
    for (const Keyword& k : kKeywords) consider(best, keyword_length(s, i, k), k.kind);
    if (s[i] == '#') {
      const std::size_t blank = run(s, i + 1, [](char c) { return c == ' ' || c == '\t'; });
      if (blank > i + 1) consider(best, blank - i, kLineAlt);
    }
    if (is_letter(s[i])) consider(best, run(s, i + 1, [](char c) { return is_letter(c) || is_digit(c); }) - i, kIdentifier);
    for (const Punctuator& p : kPunctuators) {
      if (at(s, i, p.image)) consider(best, p.image.size(), p.kind);
    }
    if (best.length == 0) {
      return fail(Errc::Parse, "Lexical error at column " + std::to_string(i + 1) + ": unexpected character");
    }
    if (best.kind >= kInteger) {
      const auto kind = static_cast<Kind>(best.kind);
      switch (kind) {
        case kPragma:
        case kPragmaFunc:
        case kProtocol:
        case kInterface:
        case kLine:
        case kLineAlt:
        case kStaticAssert:
        case kLBrace:
          return fail(Errc::Unsupported, "outside the prototype subset: " + std::string(s.substr(i, best.length)));
        default: break;
      }
      out.push_back({kind, std::string(s.substr(i, best.length))});
    }
    i += best.length;
  }
  out.push_back({kEof, ""});
  return out;
}

}  // namespace geryon::edit::cparser
