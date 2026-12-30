// generic.expressions.ExpressionEvaluator.evaluateToLong without symbols, as the preprocessor's
// #if (through AddressEvaluator's inherited static) and DefineTable.populateDefineEquates call it.

#include "expression_evaluator.hh"

#include <array>
#include <variant>

namespace geryon::cparse {

using jlang::BigInteger;
using jlang::jstring;
using jlang::jview;

namespace {

enum class Op : std::uint8_t {
  BITWISE_NOT, LOGICAL_NOT, UNARY_PLUS, UNARY_MINUS, MULTIPLY, DIVIDE, ADD, SUBTRACT, SHIFT_LEFT, SHIFT_RIGHT,
  LESS_THAN, GREATER_THAN, LESS_THAN_OR_EQUAL, GREATER_THAN_OR_EQUAL, EQUALS, NOT_EQUALS, BITWISE_AND, BITWISE_XOR,
  BITWISE_OR, LOGICAL_AND, LOGICAL_OR,
};
struct OpInfo {
  std::u16string_view name;
  bool unary;
  int precedence;
};
// ExpressionOperator.values(), in declaration order.
constexpr std::array<OpInfo, 21> kOps = {{
    {u"~", true, 1}, {u"!", true, 1}, {u"+", true, 1}, {u"-", true, 1}, {u"*", false, 2}, {u"/", false, 2},
    {u"+", false, 3}, {u"-", false, 3}, {u"<<", false, 4}, {u">>", false, 4}, {u"<", false, 5}, {u">", false, 5},
    {u"<=", false, 5}, {u">=", false, 5}, {u"==", false, 6}, {u"!=", false, 6}, {u"&", false, 7}, {u"^", false, 8},
    {u"|", false, 9}, {u"&&", false, 10}, {u"||", false, 11},
}};
const OpInfo& info(Op op) { return kOps[static_cast<std::size_t>(op)]; }

enum class Group : std::uint8_t { LEFT_PAREN, RIGHT_PAREN };
using Element = std::variant<BigInteger, Op, Group>;

struct ExpressionException {};

bool is_value(const Element& e) { return std::holds_alternative<BigInteger>(e); }

std::optional<Op> find_operator(jview tokens, bool expect_binary) {
  for (std::size_t i = 0; i < kOps.size(); ++i) {
    if (kOps[i].name == tokens && !kOps[i].unary == expect_binary) return static_cast<Op>(i);
  }
  return std::nullopt;
}

std::optional<Op> get_operator(const jstring& token, const std::optional<jstring>& lookahead1, bool prefer_binary) {
  if (lookahead1) {
    if (auto op = find_operator(token + *lookahead1, prefer_binary)) return op;
  }
  return find_operator(token, prefer_binary);
}

BigInteger one_or_zero(bool b) { return BigInteger::of(b ? 1 : 0); }

BigInteger apply_unary(Op op, const BigInteger& v) {
  switch (op) {
    case Op::BITWISE_NOT: return v.not_();
    case Op::LOGICAL_NOT: return one_or_zero(v.is_zero());
    case Op::UNARY_MINUS: return v.negate();
    case Op::UNARY_PLUS: return v;
    default: throw ExpressionException{};
  }
}

BigInteger apply_binary(Op op, const BigInteger& value, const BigInteger& other) {
  switch (op) {
    case Op::BITWISE_AND: return value.and_(other);
    case Op::BITWISE_OR: return value.or_(other);
    case Op::BITWISE_XOR: return value.xor_(other);
    case Op::DIVIDE: return value.divide(other);
    case Op::EQUALS: return one_or_zero(value == other);
    case Op::GREATER_THAN: return one_or_zero(value.compare_to(other) > 0);
    case Op::GREATER_THAN_OR_EQUAL: return one_or_zero(value.compare_to(other) >= 0);
    case Op::SHIFT_LEFT: return value.shift_left(other.int_value());
    case Op::LESS_THAN: return one_or_zero(value.compare_to(other) < 0);
    case Op::LESS_THAN_OR_EQUAL: return one_or_zero(value.compare_to(other) <= 0);
    case Op::LOGICAL_AND: return one_or_zero(!value.is_zero() && !other.is_zero());
    case Op::LOGICAL_OR: return one_or_zero(!value.is_zero() || !other.is_zero());
    case Op::SUBTRACT: return value.subtract(other);
    case Op::NOT_EQUALS: return one_or_zero(value == other);  // as Java has it: 1 when equal
    case Op::ADD: return value.add(other);
    case Op::SHIFT_RIGHT: return value.shift_right(other.int_value());
    case Op::MULTIPLY: return value.multiply(other);
    default: throw ExpressionException{};
  }
}

/// StringTokenizer(input, "+-*/()<>|^&~ =!", true).
std::vector<jstring> tokenize(jview input) {
  static constexpr std::u16string_view kDelims = u"+-*/()<>|^&~ =!";
  std::vector<jstring> out;
  std::size_t i = 0;
  while (i < input.size()) {
    if (kDelims.find(input[i]) != jview::npos) {
      out.emplace_back(1, input[i]);
      ++i;
      continue;
    }
    std::size_t j = i;
    while (j < input.size() && kDelims.find(input[j]) == jview::npos) ++j;
    out.emplace_back(input.substr(i, j - i));
    i = j;
  }
  return out;
}

bool is_blank(jview s) {
  for (const char16_t c : s) {
    if (!jlang::is_whitespace(c)) return false;
  }
  return true;
}

std::optional<BigInteger> number(jstring token) {
  token = jlang::to_lower(token);
  if (token.ends_with(u"ull") || token.ends_with(u"llu")) {
    token.resize(token.size() - 3);
  } else if (token.ends_with(u"ul") || token.ends_with(u"lu") || token.ends_with(u"ll")) {
    token.resize(token.size() - 2);
  } else if (token.ends_with(u"l") || token.ends_with(u"u")) {
    token.resize(token.size() - 1);
  }
  int radix = 10;
  if (token.starts_with(u"0x")) {
    radix = 16;
    token = token.substr(2);
  }
  return BigInteger::parse(token, radix);
}

BigInteger eval(std::vector<Element>& list);

void process_groups(std::vector<Element>& list) {
  auto find_start = [&]() -> std::ptrdiff_t {
    for (std::size_t i = 0; i < list.size(); ++i) {
      if (const auto* g = std::get_if<Group>(&list[i]); g != nullptr && *g == Group::LEFT_PAREN) {
        return static_cast<std::ptrdiff_t>(i);
      }
    }
    return -1;
  };
  for (auto start = find_start(); start >= 0; start = find_start()) {
    std::ptrdiff_t end = -1;
    int depth = 1;
    for (auto i = static_cast<std::size_t>(start) + 1; i < list.size(); ++i) {
      if (const auto* g = std::get_if<Group>(&list[i])) {
        if (*g == Group::LEFT_PAREN) {
          depth++;
        } else if (--depth == 0) {
          end = static_cast<std::ptrdiff_t>(i);
          break;
        }
      }
    }
    if (end < 0) throw ExpressionException{};
    // eval(list.subList(start + 1, end)) works on the sublist in place: what's left of it stays.
    std::vector<Element> sub(list.begin() + start + 1, list.begin() + end);
    const BigInteger value = eval(sub);
    // The sublist is now [value]; the list is (start)( value )...: replace the paren with the
    // value and clear the next two.
    list.erase(list.begin() + start + 1, list.begin() + end);
    list.insert(list.begin() + start + 1, sub.begin(), sub.end());
    list[static_cast<std::size_t>(start)] = value;
    list.erase(list.begin() + start + 1, list.begin() + start + 3);
  }
}

void process_unary(std::vector<Element>& list) {
  for (;;) {
    std::ptrdiff_t idx = -1;
    for (std::size_t i = 0; i + 1 < list.size(); ++i) {
      if (const auto* op = std::get_if<Op>(&list[i]); op != nullptr && info(*op).unary && is_value(list[i + 1])) {
        idx = static_cast<std::ptrdiff_t>(i);
        break;
      }
    }
    if (idx < 0) return;
    const Op op = std::get<Op>(list[static_cast<std::size_t>(idx)]);
    const BigInteger v = apply_unary(op, std::get<BigInteger>(list[static_cast<std::size_t>(idx) + 1]));
    list.erase(list.begin() + idx);
    list[static_cast<std::size_t>(idx)] = v;
  }
}

void process_binary(std::vector<Element>& list) {
  for (int prec = 2; prec <= 11; ++prec) {
    auto find = [&](std::size_t from) -> std::ptrdiff_t {
      for (std::size_t i = from; i + 1 < list.size(); ++i) {
        const auto* op = std::get_if<Op>(&list[i]);
        if (op != nullptr && !info(*op).unary && info(*op).precedence == prec && is_value(list[i - 1]) &&
            is_value(list[i + 1])) {
          return static_cast<std::ptrdiff_t>(i);
        }
      }
      return -1;
    };
    for (auto i = find(1); i >= 0; i = find(static_cast<std::size_t>(i))) {
      const auto at = static_cast<std::size_t>(i);
      const BigInteger v = apply_binary(std::get<Op>(list[at]), std::get<BigInteger>(list[at - 1]),
                                        std::get<BigInteger>(list[at + 1]));
      list[at - 1] = v;
      list.erase(list.begin() + i, list.begin() + i + 2);
    }
  }
}

BigInteger eval(std::vector<Element>& list) {
  process_groups(list);
  process_unary(list);
  process_binary(list);
  if (list.size() != 1 || !is_value(list[0])) throw ExpressionException{};
  return std::get<BigInteger>(list[0]);
}

}  // namespace

std::optional<std::int64_t> evaluate_to_long(jview input) {
  try {
    std::vector<Element> list;
    const auto tokens = tokenize(input);
    std::size_t at = 0;
    auto cur = [&]() -> const jstring& { return tokens[at]; };
    while (at < tokens.size()) {
      const jstring& token = cur();
      if (is_blank(token)) {
        at += 1;
      } else if (token == u"(" || token == u")") {
        list.emplace_back(token == u"(" ? Group::LEFT_PAREN : Group::RIGHT_PAREN);
        at += 1;
      } else {
        bool prefer_binary = false;
        if (!list.empty()) {
          const auto& last = list.back();
          prefer_binary = is_value(last) ||
                          (std::holds_alternative<Group>(last) && std::get<Group>(last) == Group::RIGHT_PAREN);
        }
        const std::optional<jstring> next = at + 1 < tokens.size() ? std::optional<jstring>(tokens[at + 1]) : std::nullopt;
        if (const auto op = get_operator(token, next, prefer_binary)) {
          list.emplace_back(*op);
          at += info(*op).name.size();
        } else if (auto v = number(token)) {
          list.emplace_back(std::move(*v));
          at += 1;
        } else {
          return std::nullopt;  // no symbols: "Could not evaluate token"
        }
      }
    }
    if (list.empty()) return std::nullopt;
    return eval(list).long_value();
  } catch (const ExpressionException&) {
    return std::nullopt;
  }
}

}  // namespace geryon::cparse
