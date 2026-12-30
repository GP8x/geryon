// GnuDemanglerParser: from what demangler_gnu prints to the objects that are applied. Java's
// regular expressions are small matchers here, as std::regex recurses on every character
// and the text can be tens of thousands of them long. Each says which pattern it stands for.

#include <algorithm>
#include <array>
#include <cctype>

#include "geryon/demangle/gnu.hh"

namespace geryon::demangle {

namespace {

constexpr std::string_view kConstructionVtableFor = "construction vtable for ";
constexpr std::string_view kVttFor = "VTT for ";
constexpr std::string_view kVtableFor = "vtable for ";
constexpr std::string_view kTypeinfoNameFor = "typeinfo name for ";
constexpr std::string_view kTypeinfoFnFor = "typeinfo fn for ";
constexpr std::string_view kTypeinfoFor = "typeinfo for ";
constexpr std::string_view kTlsInitFor = "TLS init function for ";
constexpr std::string_view kOperator = "operator";
constexpr std::string_view kLambdaStart = "{lambda";
constexpr std::string_view kConst = " const";
constexpr std::string_view kPlaceholder = "REPLACEDSTRINGTEMPNAMEPLACEHOLDERVALUE";
constexpr std::size_t npos = std::string::npos;

bool space(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
bool word(char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_'; }
bool digit(char c) { return c >= '0' && c <= '9'; }
bool letter_or_digit(char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0 || static_cast<unsigned char>(c) >= 0x80; }

std::string trim(std::string_view s) {
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= ' ') s.remove_prefix(1);
  while (!s.empty() && static_cast<unsigned char>(s.back()) <= ' ') s.remove_suffix(1);
  return std::string(s);
}

bool blank(std::string_view s) { return std::ranges::all_of(s, space); }

std::string replace_all(std::string_view text, std::string_view find, std::string_view with) {
  if (find.empty()) return std::string(text);
  std::string out;
  std::size_t from = 0;
  for (std::size_t at = text.find(find); at != std::string_view::npos; at = text.find(find, from)) {
    out.append(text.substr(from, at - from)).append(with);
    from = at + find.size();
  }
  return out.append(text.substr(from));
}

/// String.substring: out of range throws.
std::string_view sub(std::string_view s, std::size_t from, std::size_t to = npos) {
  if (to == npos) to = s.size();
  if (from > to || to > s.size()) throw ParseError("index out of range");
  return s.substr(from, to - from);
}

char at(std::string_view s, std::size_t i) {
  if (i >= s.size()) throw ParseError("index out of range");
  return s[i];
}

// \s*(?:const){0,1}\((.*)\)\s*
std::optional<std::string> unnecessary_parens(std::string_view s) {
  std::size_t i = 0;
  while (i < s.size() && space(s[i])) ++i;
  if (s.substr(i).starts_with("const")) i += 5;
  if (i >= s.size() || s[i] != '(') return std::nullopt;
  const std::size_t end = s.rfind(')');
  if (end == npos || end <= i || !blank(s.substr(end + 1))) return std::nullopt;
  return std::string(s.substr(i + 1, end - i - 1));
}

// \((.*)\)\.\.\.
std::optional<std::string> varargs_in_parens(std::string_view s) {
  if (s.size() < 5 || s.front() != '(' || !s.ends_with(")...")) return std::nullopt;
  return std::string(s.substr(1, s.size() - 5));
}

struct ArrayMatch {
  std::size_t start = 0, group1 = 0;
  char type = 0;
  std::string subscripts;
};

// \s(?:const[\[\]\d\*&]{0,4}\s)*\(([&*])\)\s*((?:\[.*?\])+), found
std::optional<ArrayMatch> find_array_pointer_reference(std::string_view s) {
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (!space(s[i])) continue;
    std::size_t p = i + 1;
    while (s.substr(p).starts_with("const")) {
      std::size_t q = p + 5;
      int taken = 0;
      while (q < s.size() && taken < 4 && (s[q] == '[' || s[q] == ']' || digit(s[q]) || s[q] == '*' || s[q] == '&')) ++q, ++taken;
      if (q >= s.size() || !space(s[q])) break;
      p = q + 1;
    }
    if (p + 2 >= s.size() || s[p] != '(' || (s[p + 1] != '&' && s[p + 1] != '*') || s[p + 2] != ')') continue;
    std::size_t q = p + 3;
    while (q < s.size() && space(s[q])) ++q;
    const std::size_t subscripts = q;
    while (q < s.size() && s[q] == '[') {
      const std::size_t close = s.find(']', q + 1);
      if (close == npos) break;
      q = close + 1;
    }
    if (q == subscripts) continue;
    return ArrayMatch{i, p + 1, s[p + 1], std::string(s.substr(subscripts, q - subscripts))};
  }
  return std::nullopt;
}

// \([&*]\)\s*\[.*?\], at the start. The end of it, or npos.
std::size_t array_pointer_reference_piece(std::string_view s) {
  if (s.size() < 3 || s[0] != '(' || (s[1] != '&' && s[1] != '*') || s[2] != ')') return npos;
  std::size_t q = 3;
  while (q < s.size() && space(s[q])) ++q;
  if (q >= s.size() || s[q] != '[') return npos;
  const std::size_t close = s.find(']', q + 1);
  return close == npos ? npos : close + 1;
}

// \((?:\w+\s)*\w+[*]*(?:::\w+[*]*)*\)\s*-{0,1}\w+, at the start. The end of it, or npos.
std::size_t cast_end(std::string_view s) {
  if (s.empty() || s[0] != '(') return npos;
  std::size_t p = 1;
  for (;;) {
    std::size_t q = p;
    while (q < s.size() && word(s[q])) ++q;
    if (q == p) return npos;
    if (q < s.size() && space(s[q])) {
      p = q + 1;
      continue;
    }
    p = q;
    break;
  }
  const auto stars = [&] {
    while (p < s.size() && s[p] == '*') ++p;
  };
  stars();
  while (s.substr(p).starts_with("::")) {
    std::size_t q = p + 2;
    while (q < s.size() && word(s[q])) ++q;
    if (q == p + 2) return npos;
    p = q;
    stars();
  }
  if (p >= s.size() || s[p] != ')') return npos;
  ++p;
  while (p < s.size() && space(s[p])) ++p;
  if (p < s.size() && s[p] == '-') ++p;
  const std::size_t first = p;
  while (p < s.size() && word(s[p])) ++p;
  return p == first ? npos : p;
}

// (.*operator) (.*)\(\).*
struct Conversion {
  std::string name, type;
};
std::optional<Conversion> conversion_operator(std::string_view s) {
  const std::string key = std::string(kOperator) + ' ';
  for (std::size_t p = s.rfind(key); p != npos; p = p == 0 ? npos : s.rfind(key, p - 1)) {
    const std::size_t after = p + key.size();
    const std::size_t parens = s.rfind("()");
    if (parens == npos || parens < after) continue;
    return Conversion{std::string(s.substr(0, p + kOperator.size())), std::string(s.substr(after, parens - after))};
  }
  return std::nullopt;
}

// (.*operator) (new|delete)(\[\])?\((.*)\).*
struct NewOrDelete {
  std::string text, name, parameters;
  bool array = false;
};
std::optional<NewOrDelete> new_delete_operator(std::string_view s) {
  const std::string key = std::string(kOperator) + ' ';
  for (std::size_t p = s.rfind(key); p != npos; p = p == 0 ? npos : s.rfind(key, p - 1)) {
    std::size_t q = p + key.size();
    std::string_view name;
    if (s.substr(q).starts_with("new")) {
      name = "new";
    } else if (s.substr(q).starts_with("delete")) {
      name = "delete";
    } else {
      continue;
    }
    q += name.size();
    const bool array = s.substr(q).starts_with("[]");
    if (array) q += 2;
    if (q >= s.size() || s[q] != '(') continue;
    const std::size_t close = s.rfind(')');
    if (close == npos || close <= q) continue;
    return NewOrDelete{std::string(s.substr(0, p + kOperator.size())), std::string(name), std::string(s.substr(q + 1, close - q - 1)), array};
  }
  return std::nullopt;
}

// .*(\{lambda\((.*)\)(#\d+)\})(.*)
struct LambdaMatch {
  std::string full, params, id, trailing;
};
std::optional<LambdaMatch> lambda_pattern(std::string_view s) {
  constexpr std::string_view open = "{lambda(";
  for (std::size_t p = s.rfind(open); p != npos; p = p == 0 ? npos : s.rfind(open, p - 1)) {
    for (std::size_t q = s.rfind(')'); q != npos && q >= p + open.size(); q = q == 0 ? npos : s.rfind(')', q - 1)) {
      std::size_t r = q + 1;
      if (r >= s.size() || s[r] != '#') continue;
      ++r;
      const std::size_t first = r;
      while (r < s.size() && digit(s[r])) ++r;
      if (r == first || r >= s.size() || s[r] != '}') continue;
      return LambdaMatch{std::string(s.substr(p, r + 1 - p)), std::string(s.substr(p + open.size(), q - p - open.size())),
                         std::string(s.substr(q + 1, r - q - 1)), std::string(s.substr(r + 1))};
    }
  }
  return std::nullopt;
}

// (.+)\{(.+)\[\d*\]\{.*\}\}
struct ArrayData {
  std::string type, array_type;
};
std::optional<ArrayData> array_data(std::string_view s) {
  if (s.size() < 8 || !s.ends_with("}}")) return std::nullopt;
  for (std::size_t a = s.rfind('{', s.size() - 3); a != npos && a >= 1; a = s.rfind('{', a - 1)) {
    for (std::size_t b = s.rfind('[', s.size() - 3); b != npos && b >= a + 2; b = s.rfind('[', b - 1)) {
      std::size_t q = b + 1;
      while (q < s.size() && digit(s[q])) ++q;
      if (q + 1 >= s.size() || s[q] != ']' || s[q + 1] != '{' || q + 2 > s.size() - 2) continue;
      return ArrayData{std::string(s.substr(0, a)), std::string(s.substr(a + 1, b - a - 1))};
    }
  }
  return std::nullopt;
}

// ((.+ )(for|to) )(.+)
struct Descriptive {
  std::string prefix, type;
};
std::optional<Descriptive> descriptive_prefix(std::string_view s) {
  for (std::size_t i = s.rfind(' '); i != npos && i >= 1; i = s.rfind(' ', i - 1)) {
    for (const std::string_view word_after : {std::string_view("for "), std::string_view("to ")}) {
      const std::string_view rest = s.substr(i + 1);
      if (rest.starts_with(word_after) && rest.size() > word_after.size()) {
        return Descriptive{std::string(s.substr(0, i + 1 + word_after.size())), std::string(rest.substr(word_after.size()))};
      }
    }
  }
  return std::nullopt;
}

// -*\d+[ul]{0,1}
bool literal_number(std::string_view s) {
  std::size_t i = 0;
  while (i < s.size() && s[i] == '-') ++i;
  const std::size_t first = i;
  while (i < s.size() && digit(s[i])) ++i;
  if (i == first) return false;
  if (i < s.size() && (s[i] == 'u' || s[i] == 'l')) ++i;
  return i == s.size();
}

// const|\*|&|\s, removed.
bool only_qualifiers(std::string_view s) {
  for (std::size_t i = 0; i < s.size();) {
    if (s.substr(i).starts_with("const")) {
      i += 5;
    } else if (s[i] == '*' || s[i] == '&' || space(s[i])) {
      ++i;
    } else {
      return false;
    }
  }
  return true;
}

// (\{unnamed type#\d+}), each with its space made an underscore.
std::string fix_unnamed_types(std::string_view text) {
  constexpr std::string_view open = "{unnamed type#";
  std::string fixed(text);
  for (std::size_t p = text.find(open); p != npos; p = text.find(open, p + 1)) {
    std::size_t q = p + open.size();
    const std::size_t first = q;
    while (q < text.size() && digit(text[q])) ++q;
    if (q == first || q >= text.size() || text[q] != '}') continue;
    const std::string_view found = text.substr(p, q + 1 - p);
    fixed = replace_all(fixed, found, replace_all(found, " ", "_"));
  }
  return fixed;
}

/// CondensedString: spaces inside templates and parameter lists go.
std::string remove_bad_spaces(std::string_view input) {
  const std::string name = fix_unnamed_types(input);
  std::string out;
  out.reserve(name.size());
  int depth = 0;
  char last = 0;
  for (std::size_t i = 0; i < name.size(); ++i) {
    const char ch = name[i];
    if (ch == '<' || ch == '(') {
      ++depth;
    } else if ((ch == '>' || ch == ')') && depth != 0) {
      --depth;
    }
    if (depth > 0 && ch == ' ') {
      const char next = i + 1 < name.size() ? name[i + 1] : 0;
      if (last != 0 && next != 0 && letter_or_digit(last) && letter_or_digit(next)) out += '_';
    } else {
      out += ch;
    }
    last = ch;
  }
  return trim(out);
}

std::string strip_templates(std::string_view text) {
  std::string out;
  int depth = 0;
  for (const char c : text) {
    if (c == '<') {
      ++depth;
    } else if (c == '>') {
      --depth;
    } else if (depth == 0) {
      out += c;
    }
  }
  return out;
}

std::string remove_trailing_dereferences(std::string_view text) {
  while (!text.empty() && (text.back() == '*' || text.back() == '&')) text.remove_suffix(1);
  return std::string(text);
}

std::size_t find_balanced_end(std::string_view s, std::size_t start, char open, char close) {
  bool found = false;
  int depth = 0;
  for (std::size_t i = start; i < s.size(); ++i) {
    if (s[i] == open) {
      ++depth;
      found = true;
    } else if (s[i] == close) {
      --depth;
    }
    if (found && depth == 0) return i;
  }
  return npos;
}

std::size_t find_balanced_start(std::string_view s, std::size_t start, char open, char close) {
  bool found = false;
  int depth = 0;
  for (std::size_t i = start + 1; i-- > 0;) {
    if (s[i] == open) {
      --depth;
    } else if (s[i] == close) {
      ++depth;
      found = true;
    }
    if (found && depth == 0) return i;
  }
  return npos;
}

std::size_t find_namespace_start(std::string_view text, std::size_t start, std::size_t stop) {
  if (text.find("::") == npos) return npos;
  int colons = 0, parens = 0, templates = 0, braces = 0;
  bool nested = false;
  for (std::size_t i = start + 1; i-- > stop;) {
    switch (text[i]) {
      case ':':
        if (++colons == 2) {
          if (!nested) return i + 2;
          colons = 0;
        }
        break;
      case ' ':
        if (!nested) return npos;
        break;
      case '(': nested = --parens > 0 || templates > 0 || braces > 0; break;
      case ')': nested = ++parens > 0 || templates > 0 || braces > 0; break;
      case '<': nested = parens > 0 || --templates > 0 || braces > 0; break;
      case '>': nested = parens > 0 || ++templates > 0 || braces > 0; break;
      case '{': nested = parens > 0 || templates > 0 || --braces > 0; break;
      case '}': nested = parens > 0 || templates > 0 || ++braces > 0; break;
      default: break;
    }
  }
  return npos;
}

// What follows an operator's characters: \s*(<.+>){0,1}\s*(\(.*\))(.*)
bool operator_tail(std::string_view s, std::size_t p) {
  while (p < s.size() && space(s[p])) ++p;
  const auto parameters_at = [&](std::size_t q) {
    while (q < s.size() && space(s[q])) ++q;
    if (q >= s.size() || s[q] != '(') return false;
    const std::size_t close = s.rfind(')');
    return close != npos && close > q;
  };
  if (p < s.size() && s[p] == '<') {
    for (std::size_t k = s.rfind('>'); k != npos && k > p + 1; k = s.rfind('>', k - 1)) {
      if (parameters_at(k + 1)) return true;
    }
  }
  return parameters_at(p);
}

// (.*operator(alternatives)\s*(<.+>){0,1})\s*(\(.*\))(.*): the operator characters' span.
std::optional<std::pair<std::size_t, std::size_t>> overload_operator(std::string_view s) {
  static constexpr std::array<std::string_view, 37> kOperators = {
      "++", "--", ">>=", "<<=", "->*", "->", "==", "!=", ">=", "<=", "&&", "||", ">>", "<<", "+=", "-=", "*=", "/=", "%=",
      "&=", "|=", "^=",  "+",   "-",   "*",  "/",  "%",  "~",  "^",  "&",  "|",  "!",  "<",  ">",  "=",  ",",  "()"};
  for (std::size_t p = s.rfind(kOperator); p != npos; p = p == 0 ? npos : s.rfind(kOperator, p - 1)) {
    const std::size_t start = p + kOperator.size();
    const std::string_view rest = s.substr(start);
    for (const std::string_view op : kOperators) {
      if (rest.starts_with(op) && operator_tail(s, start + op.size())) return std::pair{start, start + op.size()};
    }
    // A user defined literal: ""\s_.+
    if (rest.size() >= 5 && rest.starts_with("\"\"") && space(rest[2]) && rest[3] == '_') {
      for (std::size_t end = s.size(); end > start + 4; --end) {
        if (operator_tail(s, end)) return std::pair{start, end};
      }
    }
  }
  return std::nullopt;
}

// .+\.cold((\.[0-9]+)?)
bool cold_symbol_name(std::string_view name) {
  const std::size_t p = name.rfind(".cold");
  if (p == npos || p == 0) return false;
  const std::string_view tail = name.substr(p + 5);
  if (tail.empty()) return true;
  return tail.size() > 1 && tail[0] == '.' && std::ranges::all_of(tail.substr(1), digit);
}

/// The ReplacedString classes: text hidden behind a placeholder while a pattern looks at the rest.
struct Replaced {
  std::string placeholder, replaced, modified;
  [[nodiscard]] std::string restore(std::string_view text) const { return replace_all(text, placeholder, replaced); }
};

Replaced custom_replaced(std::string_view input, std::string_view hide) {
  Replaced r;
  r.placeholder = "CUSTOMREPLACEDSTRING" + std::string(kPlaceholder);
  r.replaced = std::string(hide);
  r.modified = replace_all(input, hide, r.placeholder);
  return r;
}

Replaced templated_string(std::string_view input) {
  Replaced r;
  r.placeholder = "TEMPLATEDSTRING" + std::string(kPlaceholder);
  int depth = 0;
  for (const char c : input) {
    if (c == '<') {
      if (depth == 0) r.modified += r.placeholder;
      r.replaced += c;
      ++depth;
    } else if (c == '>') {
      r.replaced += c;
      --depth;
    } else if (depth == 0) {
      r.modified += c;
    } else {
      r.replaced += c;
    }
  }
  return r;
}

Replaced lambda_replaced(std::string_view input) {
  Replaced r;
  r.placeholder = "LAMBDAREPLACEDSTRING" + std::string(kPlaceholder);
  r.replaced = "lambda";
  const std::size_t first = input.find(r.replaced);
  if (first == npos) {
    r.modified = std::string(input);
  } else {
    r.modified = std::string(input.substr(0, first + r.replaced.size()));
    r.modified += replace_all(input.substr(first + r.replaced.size()), r.replaced, r.placeholder);
  }
  return r;
}

struct LambdaName {
  std::string full;
};

constexpr int kMostDataTypes = 1000000;

class Parser {
 public:
  Parser(std::string_view mangled, std::string demangled) : mangled_(mangled), demangled_(std::move(demangled)) {}

  NodePtr parse() {
    if (cold_symbol_name(mangled_)) return make_node(Kind::Label, mangled_, demangled_, demangled_);
    if (auto special = parse_special_prefix(demangled_); special) return *special;
    if (auto op = parse_operator(demangled_); op) return *op;
    if (mangled_.starts_with("_ZZ") || mangled_.starts_with("__ZZ")) return item_in_namespace_handler(demangled_);
    return parse_function_or_variable(demangled_);
  }

 private:
  std::optional<NodePtr> parse_special_prefix(const std::string& demangled) {
    auto found = descriptive_prefix(demangled);
    if (!found) return std::nullopt;
    const std::string& prefix = found->prefix;
    const std::string& type = found->type;
    if (prefix.find("thunk") != npos) return thunk_handler(prefix, type);
    if (prefix == kConstructionVtableFor || prefix == kVttFor || prefix == kVtableFor || prefix == kTypeinfoFnFor || prefix == kTypeinfoFor) {
      return address_table_handler(demangled, prefix, type);
    }
    if (prefix.starts_with(kTypeinfoNameFor)) return typeinfo_name_handler(demangled);
    if (prefix.starts_with(kTlsInitFor)) {
      NodePtr dobj = parse_function_or_variable(type);
      NodePtr function = make_node(Kind::Function, mangled_, demangled_, "__tls_init");
      function->original = demangled;
      function->ns = dobj;
      return function;
    }
    if (auto array = array_data(type); array) return array_handler(demangled, prefix, *array);
    constexpr std::string_view constructors = "global constructors keyed to ", destructors = "global destructors keyed to ";
    for (const std::string_view keyed : {constructors, destructors}) {
      if (demangled.starts_with(keyed) && demangled.size() > keyed.size()) {
        return global_ctor_dtor_handler(demangled, std::string(keyed), demangled.substr(keyed.size()));
      }
    }
    return item_in_namespace_handler(type);
  }

  NodePtr item_in_namespace_handler(const std::string& type) {
    NodePtr dobj = parse_function_or_variable(type);
    NodePtr item = parse_item_in_namespace(type);
    // The item is global and not in a namespace: what was parsed is it.
    return item != nullptr ? item : dobj;
  }

  NodePtr global_ctor_dtor_handler(const std::string& demangled, const std::string& prefix, const std::string& type) {
    parse_function_or_variable(type);
    std::string function_name = type;
    if (function_name.find('(') == npos) function_name += "()";
    NodePtr function = parse_function_or_variable(function_name);
    function->original = demangled;
    std::string full = prefix;
    std::ranges::replace_if(full, space, '.');
    function->set_name(full + function->name());
    function->backup_comment = demangled;
    return function;
  }

  NodePtr array_handler(const std::string& demangled, const std::string& prefix, const ArrayData& array) {
    const std::string& kept = array.type;
    const std::string array_type = trim(array.array_type);
    parse_function_or_variable(kept);
    NodePtr item = parse_item_in_namespace(kept);
    if (item != nullptr && item->kind == Kind::Variable && array_type == "char" && kept.find("StringLiteral") != npos) {
      NodePtr string = make_node(Kind::String, item->mangled, demangled, kept);
      string->text = kept;
      string->special_prefix = prefix;
      return string;
    }
    if (item == nullptr) throw ParseError("no array item");
    return item;
  }

  NodePtr thunk_handler(const std::string& prefix, const std::string& type) {
    NodePtr function = parse_function_or_variable(type);
    if (!function->is_function()) throw ParseError("not a function");
    function->convention = "__thiscall";
    NodePtr thunk = make_node(Kind::Thunk, mangled_, demangled_, std::nullopt);
    thunk->thunked = function;
    thunk->ns = function->ns;
    thunk->set_name(function->name());
    thunk->covariant_return = prefix.find("covariant return thunk") != npos;
    thunk->signature_prefix = prefix;
    return thunk;
  }

  NodePtr typeinfo_name_handler(const std::string& demangled) {
    const std::string type = trim(sub(demangled, kTypeinfoNameFor.size()));
    parse_function_or_variable(type);
    NodePtr string = make_node(Kind::String, mangled_, demangled_, "typeinfo-name");
    string->text = type;
    string->special_prefix = std::string(kTypeinfoNameFor);
    string->ns = convert_to_namespaces(parse_symbol_path(remove_bad_spaces(type)));
    return string;
  }

  NodePtr address_table_handler(const std::string& demangled, const std::string& prefix, const std::string& type) {
    const std::string trimmed_prefix = trim(prefix);
    const std::size_t pos = trimmed_prefix.rfind(' ');
    if (pos == npos) throw ParseError("no space");
    std::string name(sub(prefix, 0, pos));
    std::ranges::replace(name, ' ', '-');
    NodePtr parent = parse_function_or_variable(type);
    NodePtr table = make_node(Kind::AddressTable, mangled_, demangled, name);
    table->calculate_length = true;
    table->ns = namespace_type(parent);
    return table;
  }

  // createNamespaceDemangledType
  NodePtr namespace_type(const NodePtr& ns) {
    NodePtr type = make_node(Kind::Type, mangled_, demangled_, remove_bad_spaces(ns->namespace_name()));
    type->ns = ns->ns;
    return type;
  }

  std::optional<NodePtr> parse_operator(const std::string& demangled) {
    if (auto span = overload_operator(demangled); span && overload_matches(demangled, span->first)) return overload_operator_handler(demangled, *span);
    if (auto conversion = conversion_operator(demangled); conversion) return conversion_handler(*conversion);
    if (auto found = new_delete_operator(demangled); found) return new_delete_handler(*found);
    return std::nullopt;
  }

  static bool overload_matches(std::string_view text, std::size_t start) {
    const std::size_t leaf = find_namespace_start(text, text.size() - 1, start);
    return leaf == npos || leaf <= start;
  }

  NodePtr overload_operator_handler(const std::string& demangled, std::pair<std::size_t, std::size_t> span) {
    const auto [start, chars_end] = span;
    std::string characters(demangled.substr(start, chars_end - start));
    std::size_t end = chars_end;
    const std::string templates = operator_templates(demangled, end);
    end += templates.size();
    const std::string base = std::string(kOperator) + std::string(sub(demangled, start, end));
    const std::string fixed = replace_all(demangled, base, "TEMPNAMEPLACEHOLDERVALUE");
    NodePtr function = parse_function_or_variable(fixed);
    if (!function->is_function()) throw ParseError("not a function");
    function->overloaded_operator = true;
    if (!blank(templates)) {
      function->has_template = true;
      function->template_parameters = parse_template(remove_bad_spaces(templates));
    }
    function->set_name(std::string(kOperator) + characters);
    return function;
  }

  std::string operator_templates(const std::string& demangled, std::size_t start) {
    std::size_t i = start;
    while (at(demangled, i) == ' ') ++i;
    if (demangled[i] != '<') return {};
    const std::size_t end = find_balanced_end(demangled, start, '<', '>');
    return end == npos ? std::string() : demangled.substr(start, end + 1 - start);
  }

  NodePtr conversion_handler(Conversion c) {
    bool is_const = false;
    if (c.type.find(kConst) != npos) {
      c.type = replace_all(c.type, kConst, "");
      is_const = true;
    }
    NodePtr method = make_node(Kind::Function, mangled_, demangled_, std::nullopt);
    NodePtr return_type = parse_data_type(c.type);
    if (is_const) return_type->is_const = true;
    method->return_type = return_type;
    const std::size_t at_operator = c.name.rfind("::operator");
    if (at_operator == npos) throw ParseError("no ::operator");
    method->ns = convert_to_namespaces(parse_symbol_path(strip_templates(c.name.substr(0, at_operator))));
    const auto path = parse_symbol_path(strip_templates(c.type));
    std::string short_type = path.back();
    if (short_type.find('(') != npos) short_type = "function.pointer";
    method->set_name("operator.cast.to." + short_type);
    method->backup_comment = c.name + " " + c.type + "()";
    method->overloaded_operator = true;
    return method;
  }

  NodePtr new_delete_handler(const NewOrDelete& found) {
    NodePtr function = make_node(Kind::Function, mangled_, demangled_, std::nullopt);
    function->overloaded_operator = true;
    NodePtr return_type = make_node(Kind::DataType, mangled_, demangled_, "void");
    if (found.name.starts_with("new")) ++return_type->pointer_levels;
    function->return_type = return_type;
    set_name_and_namespace(*function, found.text);
    for (NodePtr& parameter : parse_parameters(found.parameters)) function->parameters.push_back(std::move(parameter));
    std::string name = found.name;
    if (found.array) name += "[]";
    function->set_name("operator." + name);
    function->backup_comment = found.text + " " + found.name;
    return function;
  }

  NodePtr parse_function_or_variable(const std::string& demangled) {
    // ParameterLocator and FunctionSignatureParts.
    std::size_t param_end = demangled.rfind(')');
    std::size_t param_start = npos;
    if (param_end != npos) {
      if (param_end < demangled.size() - 1 && demangled[param_end + 1] == ':') {
        param_end = npos;  // the list of a namespace
      } else {
        param_start = find_parameter_start(demangled, param_end);
        const std::size_t template_end = find_balanced_end(demangled, 0, '<', '>');
        const std::ptrdiff_t template_start = template_end != npos ? signed_or(find_balanced_start(demangled, template_end, '<', '>')) : -1;
        const std::ptrdiff_t end_at = signed_or(template_end);
        if (signed_or(param_start) > template_start && signed_or(param_start) < end_at) param_start = param_end = npos;
      }
    }
    if (param_start == npos || param_end == npos) return parse_variable(demangled);
    std::vector<NodePtr> parameters = parse_parameters(trim(sub(demangled, param_start + 1, param_end)));
    const std::string raw_prefix = trim(sub(demangled, 0, param_start));
    const std::string prefix = remove_bad_spaces(raw_prefix);
    const std::size_t last_space = prefix.rfind(' ');
    const std::size_t name_start = last_space == npos ? 0 : last_space;
    std::string simple_name = trim(prefix.substr(name_start));
    std::optional<std::string> return_text;
    if (name_start > 0) return_text = prefix.substr(0, name_start);

    NodePtr function = make_node(Kind::Function, mangled_, demangled, std::nullopt);
    if (simple_name.ends_with(kLambdaStart)) {
      const std::size_t lambda_start = raw_prefix.size() - kLambdaStart.size();
      const auto lambda = lambda_name(sub(demangled, lambda_start));
      if (!lambda) throw ParseError("no lambda");
      simple_name = replace_all(simple_name, kLambdaStart, remove_bad_spaces(lambda->full));
      function = make_node(Kind::Lambda, mangled_, demangled, std::nullopt);
      function->backup_comment = lambda->full;
    }
    set_name_and_namespace(*function, simple_name);
    function->parameters = std::move(parameters);
    set_return_type(demangled, *function, return_text);
    if (demangled.ends_with(kConst)) function->is_const = true;
    return function;
  }

  static std::ptrdiff_t signed_or(std::size_t i) { return i == npos ? -1 : static_cast<std::ptrdiff_t>(i); }

  static std::size_t find_parameter_start(std::string_view text, std::size_t end) {
    int depth = 0;
    for (std::size_t i = end; i-- > 0;) {
      const char ch = text[i];
      if (ch == '(' && depth == 0) return i;
      if (ch == '>' || ch == ')') {
        ++depth;
      } else if (ch == '<' || ch == '(') {
        --depth;
      }
    }
    return npos;
  }

  void set_return_type(const std::string& demangled, Node& function, const std::optional<std::string>& text) {
    if (text && !(text->starts_with("decltype (") && text->ends_with(')'))) {
      function.return_type = parse_data_type(*text);
      return;
    }
    // For GNU the return can't be left empty, as the applying side would make it a class pointer.
    function.return_type = make_node(Kind::DataType, mangled_, demangled, "undefined");
  }

  static std::optional<LambdaName> lambda_name(std::string_view name) {
    if (!name.starts_with('{')) return std::nullopt;
    const Replaced replaced = lambda_replaced(name);
    const auto match = lambda_pattern(replaced.modified);
    if (!match) return std::nullopt;
    return LambdaName{replaced.restore(match->full)};
  }

  NodePtr parse_item_in_namespace(const std::string& text) {
    const std::size_t pos = text.rfind("::");
    if (pos == npos) return nullptr;
    NodePtr parent = parse_function_or_variable(text.substr(0, pos));
    NodePtr item = parse_function_or_variable(text.substr(pos + 2));
    item->ns = namespace_type(parent);
    return item;
  }

  std::vector<NodePtr> parse_parameters(const std::string& text) {
    std::vector<NodePtr> out;
    for (const std::string& parameter : tokenize_parameters(text)) out.push_back(parse_parameter(parameter));
    return out;
  }

  static std::vector<std::string> tokenize_parameters(std::string text) {
    std::vector<std::string> out;
    if (text.empty()) return out;
    if (auto inner = unnecessary_parens(text); inner) text = *inner;
    if (blank(text)) return out;
    int depth = 0;
    std::size_t start = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
      const char ch = text[i];
      if (ch == ',' && depth == 0) {
        out.push_back(trim(std::string_view(text).substr(start, i - start)));
        start = i + 1;
      } else if (ch == '<') {
        ++depth;
      } else if (ch == '>') {
        --depth;
      } else if (ch == '(') {
        const std::string_view rest = std::string_view(text).substr(i);
        if (const std::size_t end = array_pointer_reference_piece(rest); end != npos) {
          i += end - 1;
          continue;
        }
        if (const std::size_t end = cast_end(rest); end != npos) {
          i += end - 1;
          continue;
        }
        // Past both sets of parens for function pointers, or the one set of a function type.
        const std::size_t end = find_balanced_end(text, i, '(', ')');
        i = end == npos ? text.size() : end;
      }
    }
    if (start < text.size()) out.push_back(trim(std::string_view(text).substr(start)));
    return out;
  }

  NodePtr parse_parameter(const std::string& parameter) {
    if (cast_end(parameter) == parameter.size() && !parameter.empty()) return make_node(Kind::DataType, mangled_, demangled_, parameter);
    if (auto inside = varargs_in_parens(parameter); inside) {
      NodePtr dt = parse_data_type(*inside);
      dt->is_var_args = true;
      return dt;
    }
    if (trim(parameter).empty()) return make_node(Kind::DataType, mangled_, demangled_, "missing_argument");
    return parse_data_type(parameter);
  }

  static bool data_type_name_character(char ch) {
    return std::isalnum(static_cast<unsigned char>(ch)) != 0 || static_cast<unsigned char>(ch) >= 0x80 || ch == ':' || ch == '_' || ch == '{' || ch == '$';
  }

  NodePtr parse_data_type(const std::string& full) {
    // Function pointers inside function pointers multiply: forty characters can take for ever.
    if (++data_types_ > kMostDataTypes) throw ParseError("Too much to parse in: " + demangled_.substr(0, 200));
    NodePtr dt = create_type_in_namespace(full);
    const std::string datatype = *dt->demangled_name;
    if (only_qualifiers(datatype) && full.ends_with("::" + datatype)) return create_member_pointer(full);
    if (literal_number(full)) return make_node(Kind::DataType, mangled_, demangled_, full.back() == 'l' ? "long" : "int");
    bool finished_name = false;
    for (std::size_t i = 0; i < datatype.size(); ++i) {
      const char ch = datatype[i];
      if (ch == '&' && i == 0) continue;
      if (!finished_name && data_type_name_character(ch)) continue;
      if (!finished_name) {
        finished_name = true;
        if (datatype == "...") {
          dt->is_var_args = true;
        } else {
          dt->set_name(trim(std::string_view(datatype).substr(0, i)));
        }
      }
      if (ch == ' ') continue;
      if (ch == '<') {
        const std::size_t end = find_balanced_end(datatype, i, '<', '>');
        if (end == npos) throw ParseError("Did not find ending to template");
        dt->has_template = true;
        dt->template_parameters = parse_template(datatype.substr(i + 1, end - i - 1));
        i = end;
      } else if (ch == '(') {
        const auto lambda = lambda_name(datatype);
        if (NodePtr array = try_array_pointer_or_reference(*dt, datatype); array != nullptr) {
          dt = array;
          i = datatype.size();
        } else if (lambda) {
          if (NodePtr lambda_array = try_lambda_array(*lambda, *dt, datatype); lambda_array != nullptr) {
            dt = lambda_array;
            i = datatype.size();
          } else {
            dt->set_name(lambda->full);
            const std::size_t offset = lambda->full.find('(');
            const std::size_t remaining = lambda->full.size() - offset;
            i = i + remaining - 1;
          }
        } else if (consecutive_parens(std::string_view(datatype).substr(i))) {
          NodePtr ns = dt->ns;
          NodePtr pointer = parse_function_pointer(datatype);
          const std::size_t end = datatype.rfind(')');
          if (end == npos) throw ParseError("Did not find ending to closure");
          pointer->return_type->ns = ns;
          dt = pointer;
          i = end + 1;
        } else {
          NodePtr ns = dt->ns;
          NodePtr pointer = parse_function(datatype, i);
          const std::size_t end = datatype.find(')', i + 1);
          if (end == npos) throw ParseError("Did not find ending to closure");
          pointer->return_type->ns = ns;
          dt = pointer;
          i = end + 1;
        }
      } else if (ch == '*') {
        ++dt->pointer_levels;
        continue;
      } else if (ch == '&') {
        if (!dt->is_reference()) {
          dt->lvalue_ref = true;
        } else {
          dt->rvalue_ref = true;
          dt->lvalue_ref = false;
        }
        continue;
      } else if (ch == '[') {
        ++dt->array_dimensions;
        const std::size_t close = datatype.find(']', i + 1);
        if (close == npos) throw ParseError("no end to the array");
        i = close;
        continue;
      }
      const std::string_view rest = i <= datatype.size() ? std::string_view(datatype).substr(i) : throw ParseError("index out of range");
      if (rest.starts_with("const")) {
        dt->is_const = true;
        i += 4;
      } else if (rest.starts_with("struct")) {
        dt->is_struct = true;
        i += 5;
      } else if (rest.starts_with("class")) {
        dt->is_class = true;
        i += 4;
      } else if (rest.starts_with("enum")) {
        dt->is_enum = true;
        i += 3;
      } else if (dt->name() == "long") {
        if (rest.starts_with("long")) {
          dt->set_name("long long");
          i += 3;
        } else if (rest.starts_with("double")) {
          dt->set_name("long double");
          i += 5;
        }
      } else if (dt->name() == "unsigned") {
        dt->is_unsigned = true;
        if (rest.starts_with("long")) {
          dt->set_name("long");
          i += 3;
        } else if (rest.starts_with("int")) {
          dt->set_name("int");
          i += 2;
        } else if (rest.starts_with("short")) {
          dt->set_name("short");
          i += 4;
        } else if (rest.starts_with("char")) {
          dt->set_name("char");
          i += 3;
        }
      }
    }
    return dt;
  }

  NodePtr try_lambda_array(const LambdaName& lambda, Node& dt, const std::string& datatype) {
    const Replaced replaced = custom_replaced(datatype, lambda.full);
    const auto match = find_array_pointer_reference(replaced.modified);
    if (!match) return nullptr;
    const std::string leading = remove_trailing_dereferences(std::string_view(replaced.modified).substr(0, match->start));
    NodePtr made = parse_array_pointer_or_reference(leading, replaced, *match);
    made->ns = dt.ns;
    return made;
  }

  NodePtr try_array_pointer_or_reference(Node& dt, const std::string& datatype) {
    const Replaced replaced = templated_string(datatype);
    const auto match = find_array_pointer_reference(replaced.modified);
    if (!match) return nullptr;
    const std::string leading = remove_trailing_dereferences(std::string_view(replaced.modified).substr(0, match->start));
    NodePtr made = parse_array_pointer_or_reference(leading, replaced, *match);
    made->ns = dt.ns;
    return made;
  }

  NodePtr parse_array_pointer_or_reference(const std::string& name, const Replaced& replaced, const ArrayMatch& match) {
    NodePtr dt = make_node(Kind::DataType, mangled_, demangled_, replaced.restore(name));
    if (match.type == '*') {
      ++dt->pointer_levels;
    } else {
      dt->lvalue_ref = true;
    }
    const std::string& safe = replaced.modified;
    const std::size_t found = safe.find(name);
    const std::size_t mid_start = (found == npos ? static_cast<std::size_t>(-1) : found) + name.size();
    const std::string mid(sub(safe, mid_start, match.group1 - 1));
    if (mid.find(kConst) != npos) dt->is_const = true;
    dt->pointer_levels += static_cast<int>(std::ranges::count(mid, '*'));
    dt->array_dimensions = static_cast<int>(std::ranges::count(match.subscripts, '['));
    return dt;
  }

  static bool consecutive_parens(std::string_view text) {
    const std::size_t end = find_balanced_end(text, 0, '(', ')');
    // Java only stops on an end below -1, so with none it looks at all of the text.
    const std::string remaining = trim(text.substr(end == npos ? 0 : end + 1));
    return remaining.starts_with('(');
  }

  NodePtr create_member_pointer(const std::string& datatype) {
    const std::string without_pointer = datatype.substr(0, datatype.rfind("::"));
    const std::size_t at_space = without_pointer.find(' ');
    NodePtr dt;
    if (at_space != npos) {
      dt = create_type_in_namespace(without_pointer.substr(0, at_space));
      dt->ns = create_type_in_namespace(without_pointer.substr(at_space + 1));
    } else {
      dt = create_type_in_namespace(without_pointer);
    }
    ++dt->pointer_levels;
    return dt;
  }

  NodePtr create_type_in_namespace(const std::string& name) {
    const std::vector<std::string> names = parse_symbol_path(name);
    NodePtr ns;
    if (names.size() > 1) ns = convert_to_namespaces({names.begin(), names.end() - 1});
    NodePtr dt = make_node(Kind::DataType, mangled_, demangled_, names.back());
    dt->ns = ns;
    return dt;
  }

  void set_name_and_namespace(Node& object, const std::string& name) {
    const std::vector<std::string> names = parse_symbol_path(name);
    NodePtr ns;
    if (names.size() > 1) ns = convert_to_namespaces({names.begin(), names.end() - 1});
    object.set_name(names.back());
    object.ns = ns;
  }

  std::vector<NodePtr> parse_template(std::string_view text) {
    std::string contents(text);
    if (text.starts_with('<') && text.ends_with('>')) contents = std::string(text.substr(1, text.size() - 2));
    return parse_parameters(contents);
  }

  NodePtr parse_function_pointer(const std::string& text) {
    const std::size_t paren_start = text.find('(');
    const std::size_t paren_end = find_balanced_end(text, paren_start, '(', ')');
    const std::string return_type = trim(sub(text, 0, paren_start));
    const std::size_t param_start = text.find('(', paren_end == npos ? 0 : paren_end + 1);
    const std::size_t param_end = text.rfind(')');
    if (param_end == npos) throw ParseError("no parameters");
    return create_function_pointer(std::string(sub(text, param_start == npos ? 0 : param_start + 1, param_end)), return_type);
  }

  NodePtr parse_function(const std::string& text, std::size_t offset) {
    const std::size_t paren_start = text.find('(', offset);
    const std::size_t paren_end = find_balanced_end(text, paren_start, '(', ')');
    if (paren_end == npos) throw ParseError("no end to the parameters");
    NodePtr pointer = create_function_pointer(std::string(sub(text, paren_start + 1, paren_end)), trim(sub(text, 0, paren_start)));
    pointer->shows_as_pointer = false;
    return pointer;
  }

  NodePtr create_function_pointer(const std::string& parameters, const std::string& return_type) {
    std::vector<NodePtr> list = parse_parameters(parameters);
    NodePtr pointer = make_node(Kind::FunctionPointer, mangled_, demangled_, std::nullopt);
    pointer->return_type = parse_data_type(return_type);
    pointer->parameters = std::move(list);
    return pointer;
  }

  NodePtr parse_variable(const std::string& demangled) {
    NodePtr variable = make_node(Kind::Variable, mangled_, demangled_, std::nullopt);
    set_name_and_namespace(*variable, remove_bad_spaces(demangled));
    return variable;
  }

  NodePtr convert_to_namespaces(const std::vector<std::string>& names) {
    if (names.empty()) return nullptr;
    NodePtr mine = make_node(Kind::Type, mangled_, demangled_, remove_bad_spaces(names.back()));
    NodePtr current = mine;
    for (std::size_t i = names.size() - 1; i-- > 0;) {
      NodePtr parent = make_node(Kind::Type, mangled_, demangled_, remove_bad_spaces(names[i]));
      current->ns = parent;
      current = parent;
    }
    return mine;
  }

  std::string mangled_, demangled_;
  int data_types_ = 0;
};

// (.*)::h[0-9a-f]{16}
std::string cleanup_rust_legacy(const std::string& demangled) {
  if (demangled.size() < 19) return demangled;
  const std::string_view tail = std::string_view(demangled).substr(demangled.size() - 19);
  if (!tail.starts_with("::h")) return demangled;
  const bool hex = std::ranges::all_of(tail.substr(3), [](char c) { return digit(c) || (c >= 'a' && c <= 'f'); });
  return hex ? demangled.substr(0, demangled.size() - 19) : demangled;
}

}  // namespace

NodePtr parse_gnu(std::string_view mangled, const std::string& demangled, bool simplify, const Replacements& replacements) {
  const std::string cleaned = cleanup_rust_legacy(demangled);
  std::string text = cleaned;
  if (simplify) {
    for (const auto& [find, with] : replacements) text = replace_all(text, find, with);
  }
  Parser parser(mangled, text);
  NodePtr object = parser.parse();
  object->raw_demangled = cleaned;
  return object;
}

}  // namespace geryon::demangle
