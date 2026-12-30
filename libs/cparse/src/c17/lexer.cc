#include "lexer.hh"

#include <algorithm>
#include <array>
#include <cctype>
#include <iterator>

namespace geryon::cparse::c17 {

bool Token::hidden(std::string_view name) const { return hide != nullptr && std::ranges::binary_search(*hide, name, std::less<>{}); }

HideSet hide_add(const HideSet& set, const std::string& name) {
  auto out = std::make_shared<std::vector<std::string>>();
  if (set != nullptr) *out = *set;
  const auto at = std::ranges::lower_bound(*out, name);
  if (at != out->end() && *at == name) return set;
  out->insert(at, name);
  return out;
}

HideSet hide_union(const HideSet& a, const HideSet& b) {
  if (a == nullptr || a->empty()) return b;
  if (b == nullptr || b->empty()) return a;
  auto out = std::make_shared<std::vector<std::string>>();
  std::ranges::set_union(*a, *b, std::back_inserter(*out));
  return out;
}

HideSet hide_intersection(const HideSet& a, const HideSet& b) {
  if (a == nullptr || b == nullptr) return nullptr;
  auto out = std::make_shared<std::vector<std::string>>();
  std::ranges::set_intersection(*a, *b, std::back_inserter(*out));
  return out->empty() ? nullptr : HideSet(out);
}

namespace {

/// Phases 1 and 2: line ends made "\n", a BOM dropped, and each backslash-newline taken out, the
/// newlines it took put back after the line it joined, so the lines after keep their numbers.
std::string spliced(std::string_view in) {
  std::string out;
  out.reserve(in.size());
  std::size_t at = in.starts_with("\xEF\xBB\xBF") ? 3 : 0;
  int owed = 0;
  while (at < in.size()) {
    const char c = in[at];
    if (c == '\\') {
      std::size_t next = at + 1;
      // GCC lets white space come between the backslash and the newline.
      while (next < in.size() && (in[next] == ' ' || in[next] == '\t')) ++next;
      if (next < in.size() && (in[next] == '\n' || in[next] == '\r')) {
        if (in[next] == '\r' && next + 1 < in.size() && in[next + 1] == '\n') ++next;
        at = next + 1;
        ++owed;
        continue;
      }
    }
    if (c == '\r') {
      out += '\n';
      at += at + 1 < in.size() && in[at + 1] == '\n' ? 2 : 1;
    } else {
      out += c;
      ++at;
    }
    if (out.back() == '\n') {
      out.append(static_cast<std::size_t>(owed), '\n');
      owed = 0;
    }
  }
  if (!out.empty() && out.back() != '\n') out += '\n';
  out.append(static_cast<std::size_t>(owed), '\n');
  return out;
}

bool ident_start(unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' || c >= 0x80; }
bool ident_char(unsigned char c) { return ident_start(c) || (c >= '0' && c <= '9'); }
bool digit(unsigned char c) { return c >= '0' && c <= '9'; }

/// The punctuators, longest first; a digraph's spelling and what it stands for.
struct Punct {
  std::string_view spelling, canonical;
};
constexpr std::array kPuncts = {
    Punct{"%:%:", "##"}, Punct{"...", "..."}, Punct{"<<=", "<<="}, Punct{">>=", ">>="}, Punct{"->", "->"}, Punct{"++", "++"},
    Punct{"--", "--"},   Punct{"<<", "<<"},   Punct{">>", ">>"},   Punct{"<=", "<="},   Punct{">=", ">="}, Punct{"==", "=="},
    Punct{"!=", "!="},   Punct{"&&", "&&"},   Punct{"||", "||"},   Punct{"*=", "*="},   Punct{"/=", "/="}, Punct{"%=", "%="},
    Punct{"+=", "+="},   Punct{"-=", "-="},   Punct{"&=", "&="},   Punct{"^=", "^="},   Punct{"|=", "|="}, Punct{"##", "##"},
    Punct{"<:", "["},    Punct{":>", "]"},    Punct{"<%", "{"},    Punct{"%>", "}"},    Punct{"%:", "#"},  Punct{"::", "::"},
};
constexpr std::string_view kSingles = "[](){}.&*+-~!/%<>^|?:;=,#";

class Lexer {
 public:
  Lexer(std::string_view text, int file) : s_(text), file_(file) {}

  Lexed run() {
    Lexed out;
    bool bol = true, space = false;
    while (at_ < s_.size()) {
      const char c = s_[at_];
      if (c == '\n') {
        ++at_;
        ++line_;
        line_start_ = at_;
        bol = true;
        space = false;
        continue;
      }
      if (c == ' ' || c == '\t' || c == '\v' || c == '\f') {
        ++at_;
        space = true;
        continue;
      }
      if (c == '/' && peek(1) == '/') {
        while (at_ < s_.size() && s_[at_] != '\n') ++at_;
        space = true;
        continue;
      }
      if (c == '/' && peek(1) == '*') {
        const int started = line_;
        at_ += 2;
        bool closed = false;
        while (at_ < s_.size()) {
          if (s_[at_] == '*' && peek(1) == '/') {
            at_ += 2;
            closed = true;
            break;
          }
          if (s_[at_] == '\n') {
            ++line_;
            line_start_ = at_ + 1;
          }
          ++at_;
        }
        if (!closed) out.problems.emplace_back(started, "unterminated comment");
        space = true;
        continue;
      }
      Token t;
      t.file = file_;
      t.line = line_;
      t.column = static_cast<int>(at_ - line_start_) + 1;
      t.bol = bol;
      t.space = space;
      bol = false;
      space = false;
      lex_one(t, out);
      out.tokens.push_back(std::move(t));
    }
    Token eof;
    eof.kind = Tok::Eof;
    eof.file = file_;
    eof.line = line_;
    eof.bol = true;
    out.tokens.push_back(std::move(eof));
    return out;
  }

 private:
  [[nodiscard]] char peek(std::size_t ahead) const { return at_ + ahead < s_.size() ? s_[at_ + ahead] : '\0'; }

  void lex_one(Token& t, Lexed& out) {
    const std::size_t start = at_;
    const auto u = [&](std::size_t i) { return static_cast<unsigned char>(i < s_.size() ? s_[i] : '\0'); };
    // A literal's prefix: L, u, U or u8, then ' or ".
    std::size_t prefix = 0;
    if (s_[at_] == 'L' || s_[at_] == 'U') prefix = 1;
    if (s_[at_] == 'u') prefix = peek(1) == '8' ? 2 : 1;
    if (prefix != 0 && (peek(prefix) == '"' || peek(prefix) == '\'')) {
      at_ += prefix;
      literal(t, out, start);
      return;
    }
    if (s_[at_] == '"' || s_[at_] == '\'') {
      literal(t, out, start);
      return;
    }
    if (ident_start(u(at_)) || (s_[at_] == '\\' && (peek(1) == 'u' || peek(1) == 'U'))) {
      while (at_ < s_.size()) {
        if (ident_char(u(at_))) {
          ++at_;
        } else if (s_[at_] == '\\' && (peek(1) == 'u' || peek(1) == 'U')) {
          at_ += 2;
          while (at_ < s_.size() && std::isxdigit(u(at_)) != 0) ++at_;
        } else {
          break;
        }
      }
      t.kind = Tok::Ident;
      t.text = std::string(s_.substr(start, at_ - start));
      return;
    }
    if (digit(u(at_)) || (s_[at_] == '.' && digit(u(at_ + 1)))) {
      ++at_;
      while (at_ < s_.size()) {
        const char c = s_[at_];
        if ((c == 'e' || c == 'E' || c == 'p' || c == 'P') && (peek(1) == '+' || peek(1) == '-')) {
          at_ += 2;
        } else if (ident_char(u(at_)) || c == '.') {
          ++at_;
        } else {
          break;
        }
      }
      t.kind = Tok::Number;
      t.text = std::string(s_.substr(start, at_ - start));
      return;
    }
    for (const Punct& p : kPuncts) {
      if (s_.substr(at_).starts_with(p.spelling)) {
        at_ += p.spelling.size();
        t.kind = Tok::Punct;
        t.text = std::string(p.canonical);
        return;
      }
    }
    if (kSingles.find(s_[at_]) != std::string_view::npos) {
      t.kind = Tok::Punct;
      t.text = std::string(1, s_[at_++]);
      return;
    }
    t.kind = Tok::Other;
    t.text = std::string(1, s_[at_++]);
  }

  void literal(Token& t, Lexed& out, std::size_t start) {
    const char quote = s_[at_++];
    while (at_ < s_.size() && s_[at_] != quote && s_[at_] != '\n') {
      if (s_[at_] == '\\' && at_ + 1 < s_.size() && s_[at_ + 1] != '\n') ++at_;
      ++at_;
    }
    if (at_ < s_.size() && s_[at_] == quote) {
      ++at_;
    } else {
      out.problems.emplace_back(line_, std::string("missing terminating ") + quote + " character");
    }
    t.kind = quote == '"' ? Tok::String : Tok::Char;
    t.text = std::string(s_.substr(start, at_ - start));
  }

  std::string_view s_;
  int file_;
  std::size_t at_ = 0;
  std::size_t line_start_ = 0;
  int line_ = 1;
};

}  // namespace

Lexed lex(std::string_view text, int file) {
  const std::string joined = spliced(text);
  return Lexer(joined, file).run();
}

std::vector<Token> lex_fragment(std::string_view text, int file, int line) {
  Lexed l = Lexer(text, file).run();
  l.tokens.pop_back();  // its Eof
  for (Token& t : l.tokens) {
    t.line = line;
    t.bol = false;
  }
  return std::move(l.tokens);
}

}  // namespace geryon::cparse::c17
