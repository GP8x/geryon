#include <set>
#include <string>

#include "geryon/formats/coverage.hh"

namespace geryon::formats::coverage {

namespace {

bool name_char(char c) {
  const auto u = static_cast<unsigned char>(c);
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || u >= 0x80;
}

/// A recursive descent over Python's levels for the set operators: `|` lowest, then `^`, `&` and
/// `-`. Nodes are appended as they're finished, so they come after their operands. Each
/// parenthesis goes a level deeper, at most kMaxExpressionDepth; each level is a loop, so a long
/// run of operators adds no depth.
class Parser {
 public:
  explicit Parser(std::string_view text) : text_(text) {}

  Result<Expression> parse() {
    if (text_.size() > kMaxExpressionLength) {
      return fail(Errc::InvalidArgument, "the expression is longer than " + std::to_string(kMaxExpressionLength) + " characters");
    }
    skip();
    if (at_ == text_.size()) return fail(Errc::Parse, "the expression is empty");
    if (auto r = level(0); !r) return std::unexpected(r.error());
    skip();
    if (at_ != text_.size()) return error(std::string("expected an operator (| & - ^) or the end, not '") + text_[at_] + "'");
    return std::move(e_);
  }

 private:
  static constexpr char kOps[] = {'|', '^', '&', '-'};
  static constexpr Expression::Op kKinds[] = {Expression::Op::Union, Expression::Op::SymmetricDifference, Expression::Op::Intersection,
                                              Expression::Op::Difference};

  std::unexpected<Error> error(const std::string& what) const { return fail(Errc::Parse, "at " + std::to_string(at_ + 1) + ": " + what); }

  void skip() {
    while (at_ < text_.size() && (text_[at_] == ' ' || text_[at_] == '\t' || text_[at_] == '\r' || text_[at_] == '\n')) ++at_;
  }

  /// An operand, then `op operand` as long as the operator is this level's: left to right.
  Result<void> level(std::size_t which) {
    const auto operand = [&]() -> Result<void> { return which + 1 < std::size(kOps) ? level(which + 1) : primary(); };
    if (auto r = operand(); !r) return r;
    for (;;) {
      skip();
      if (at_ == text_.size() || text_[at_] != kOps[which]) return {};
      ++at_;
      // The left operand was the last node finished.
      const auto left = static_cast<std::int32_t>(e_.nodes.size()) - 1;
      if (auto r = operand(); !r) return r;
      Expression::Node n;
      n.op = kKinds[which];
      n.left = left;
      n.right = static_cast<std::int32_t>(e_.nodes.size()) - 1;
      e_.nodes.push_back(std::move(n));
    }
  }

  Result<void> primary() {
    skip();
    if (at_ == text_.size()) return error("expected a name, * or '(' at the end");
    const char c = text_[at_];
    if (c == '(') {
      if (++depth_ > kMaxExpressionDepth) return error("the parentheses nest more than " + std::to_string(kMaxExpressionDepth) + " deep");
      ++at_;
      if (auto r = level(0); !r) return r;
      skip();
      if (at_ == text_.size() || text_[at_] != ')') return error("expected ')'");
      ++at_;
      --depth_;
      return {};
    }
    if (c == '*') {
      ++at_;
      Expression::Node n;
      n.op = Expression::Op::All;
      e_.nodes.push_back(std::move(n));
      return {};
    }
    Expression::Node n;
    if (c == '"' || c == '\'') {
      const std::size_t close = text_.find(c, at_ + 1);
      if (close == std::string_view::npos) return error(std::string("a name opened with ") + c + " isn't closed");
      if (close == at_ + 1) return error("a quoted name is empty");
      n.name = std::string(text_.substr(at_ + 1, close - at_ - 1));
      at_ = close + 1;
    } else if (name_char(c)) {
      const std::size_t start = at_;
      while (at_ < text_.size() && name_char(text_[at_])) ++at_;
      n.name = std::string(text_.substr(start, at_ - start));
    } else if (c == ')') {
      return error("expected a name, * or '(' before ')'");
    } else {
      return error(std::string("expected a name, * or '(', not '") + c + "'");
    }
    e_.nodes.push_back(std::move(n));
    return {};
  }

  std::string_view text_;
  std::size_t at_ = 0;
  int depth_ = 0;
  Expression e_;
};

/// How tightly an operator binds, as the parser's levels: a name or * tightest of all.
int binding(Expression::Op op) {
  switch (op) {
    case Expression::Op::Union: return 0;
    case Expression::Op::SymmetricDifference: return 1;
    case Expression::Op::Intersection: return 2;
    case Expression::Op::Difference: return 3;
    default: return 4;
  }
}

std::string_view op_text(Expression::Op op) {
  switch (op) {
    case Expression::Op::Union: return " | ";
    case Expression::Op::Intersection: return " & ";
    case Expression::Op::Difference: return " - ";
    case Expression::Op::SymmetricDifference: return " ^ ";
    default: return {};
  }
}

}  // namespace

Result<Expression> parse_expression(std::string_view text) { return Parser(text).parse(); }

bool plain_name(std::string_view name) {
  if (name.empty()) return false;
  for (char c : name) {
    if (!name_char(c)) return false;
  }
  return true;
}

std::string quoted_name(std::string_view name) {
  if (plain_name(name)) return std::string(name);
  const char quote = name.find('"') == std::string_view::npos ? '"' : '\'';
  return quote + std::string(name) + quote;
}

std::vector<std::string> Expression::names() const {
  std::vector<std::string> out;
  std::set<std::string, std::less<>> seen;
  for (const Node& n : nodes) {
    if (n.op == Op::Name && seen.insert(n.name).second) out.push_back(n.name);
  }
  return out;
}

std::string Expression::text() const {
  // Each node's text, in order: its operands' are there before it.
  std::vector<std::string> texts(nodes.size());
  for (std::size_t i = 0; i < nodes.size(); ++i) {
    const Node& n = nodes[i];
    if (n.op == Op::Name) {
      texts[i] = quoted_name(n.name);
    } else if (n.op == Op::All) {
      texts[i] = "*";
    } else if (n.left >= 0 && n.right >= 0 && static_cast<std::size_t>(n.left) < i && static_cast<std::size_t>(n.right) < i) {
      // Parentheses only where the operators' binding wouldn't group it so: a looser operand on
      // the left, one as loose or looser on the right (they go from left to right).
      const auto operand = [&](std::int32_t at, bool right) {
        const Node& o = nodes[static_cast<std::size_t>(at)];
        const bool bare = right ? binding(o.op) > binding(n.op) : binding(o.op) >= binding(n.op);
        return bare ? std::move(texts[static_cast<std::size_t>(at)]) : "(" + std::move(texts[static_cast<std::size_t>(at)]) + ")";
      };
      std::string left = operand(n.left, false);
      texts[i] = std::move(left) + std::string(op_text(n.op)) + operand(n.right, true);
    }
  }
  return nodes.empty() ? std::string() : std::move(texts.back());
}

}  // namespace geryon::formats::coverage
