#include "geryon/formats/golang/symbol_name.hh"

#include <cstddef>

namespace geryon::formats::golang {

namespace {

constexpr std::string_view kMiddleDot = "\xc2\xb7";        // U+00B7
constexpr std::string_view kDivisionSlash = "\xe2\x88\x95";  // U+2215

/// indexOfAny(s, chars, start, charsMatch): the first index whose character is (or isn't) one of
/// `chars`, all ASCII; -1 for none.
std::ptrdiff_t index_of_any(std::string_view s, std::string_view chars, bool chars_match) {
  for (std::size_t i = 0; i < s.size(); ++i) {
    const bool matches = chars.find(s[i]) != std::string_view::npos;
    if (matches == chars_match) return static_cast<std::ptrdiff_t>(i);
  }
  return -1;
}

/// String.lastIndexOf(ch, fromIndex): none for a negative fromIndex.
std::ptrdiff_t last_index_of(std::string_view s, char ch, std::ptrdiff_t from) {
  if (from < 0) return -1;
  const std::size_t at = s.rfind(ch, static_cast<std::size_t>(from));
  return at == std::string_view::npos ? -1 : static_cast<std::ptrdiff_t>(at);
}

std::string extract_package_name(std::string_view package) {
  const std::size_t slash = package.rfind('/');
  return std::string(slash == std::string_view::npos ? package : package.substr(slash + 1));
}

/// splitGenerics: "name[generics]" into its two parts, the second none without brackets.
std::pair<std::string, std::optional<std::string>> split_generics(std::string_view s) {
  const std::size_t open = s.find('[');
  if (open != std::string_view::npos && s.ends_with(']')) return {std::string(s.substr(0, open)), std::string(s.substr(open + 1, s.size() - open - 2))};
  return {std::string(s), std::nullopt};
}

bool all_digits(std::string_view s) {
  if (s.empty()) return false;
  for (const char c : s) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

bool lower(char c) { return c >= 'a' && c <= 'z'; }

/// TYPE_PREFIX_PATTERN, "^(type[:.]\.([a-z]+)\.)(.*?[^·]+)(·[0-9]+)?$": the prefix and group 3.
/// Group 3 ends at the first run of characters other than '·' that either ends the name or is
/// followed by '·' and digits to its end.
std::optional<std::pair<std::string, std::string>> match_type_prefix(std::string_view s) {
  if (!s.starts_with("type") || s.size() < 6 || (s[4] != ':' && s[4] != '.') || s[5] != '.') return std::nullopt;
  std::size_t i = 6;
  const std::size_t keyword = i;
  while (i < s.size() && lower(s[i])) ++i;
  if (i == keyword || i >= s.size() || s[i] != '.') return std::nullopt;
  const std::size_t rest_start = i + 1;
  const std::string_view rest = s.substr(rest_start);
  // The runs of non-'·' characters, in order.
  std::size_t pos = 0;
  while (pos < rest.size()) {
    if (rest.substr(pos).starts_with(kMiddleDot)) {
      pos += kMiddleDot.size();
      continue;
    }
    std::size_t end = pos;
    while (end < rest.size() && !rest.substr(end).starts_with(kMiddleDot)) ++end;
    const std::string_view after = rest.substr(end);
    if (after.empty() || (after.starts_with(kMiddleDot) && all_digits(after.substr(kMiddleDot.size())))) {
      return std::pair{std::string(s.substr(0, rest_start)), std::string(rest.substr(0, end))};
    }
    pos = end;
  }
  return std::nullopt;
}

void replace_all(std::string& s, std::string_view from, std::string_view to) {
  for (std::size_t at = s.find(from); at != std::string::npos; at = s.find(from, at + to.size())) s.replace(at, from.size(), to);
}

}  // namespace

bool is_closure(SymbolNameType t) { return t == SymbolNameType::AnonFunc || t == SymbolNameType::DeferWrapper || t == SymbolNameType::GoWrapper; }

SymbolNameType name_type_from_dash_suffix(std::string_view name) { return name.ends_with("-fm") ? SymbolNameType::MethodWrapper : SymbolNameType::Func; }

SymbolNameType name_type_from_suffix(std::optional<std::string_view> suffix) {
  if (!suffix) return SymbolNameType::Func;
  // P = ".*?([a-z]+)[0-9]+(\.[0-9]+)?$": the earliest run of letters followed by digits, and an
  // optional ".digits", to the end.
  const std::string_view s = *suffix;
  for (std::size_t start = 0; start < s.size(); ++start) {
    if (!lower(s[start])) continue;
    std::size_t letters = start;
    while (letters < s.size() && lower(s[letters])) ++letters;
    std::size_t digits = letters;
    while (digits < s.size() && s[digits] >= '0' && s[digits] <= '9') ++digits;
    if (digits == letters) continue;  // the letters' run must be followed by digits
    const std::string_view tail = s.substr(digits);
    if (!(tail.empty() || (tail[0] == '.' && all_digits(tail.substr(1))))) continue;
    const std::string_view word = s.substr(start, letters - start);
    if (word == "func") return SymbolNameType::AnonFunc;
    if (word == "deferwrap") return SymbolNameType::DeferWrapper;
    if (word == "gowrap") return SymbolNameType::GoWrapper;
    return SymbolNameType::Unknown;
  }
  return SymbolNameType::Unknown;
}

std::vector<std::string> split_nested(std::string_view s, char split) {
  std::vector<std::string> parts;
  std::string stack;
  std::size_t part_start = 0;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    switch (c) {
      case '{': stack.push_back('}'); break;
      case '(': stack.push_back(')'); break;
      case '[': stack.push_back(']'); break;
      case '}':
      case ')':
      case ']':
        if (stack.empty() || stack.back() != c) return {std::string(s)};
        stack.pop_back();
        break;
      default:
        if (c == split && stack.empty()) {
          parts.emplace_back(s.substr(part_start, i - part_start));
          part_start = i + 1;
        }
    }
  }
  parts.emplace_back(s.substr(part_start));
  return parts;
}

std::string SymbolName::fix_special_chars(std::string s) {
  if (s.find(kMiddleDot) != std::string::npos || s.find(kDivisionSlash) != std::string::npos) {
    replace_all(s, kMiddleDot, ".");
    replace_all(s, kDivisionSlash, "/");
  }
  return s;
}

SymbolName SymbolName::parse_type_name(std::string_view s, const std::optional<std::string>& package_path) {
  std::ptrdiff_t end_of_prefix = index_of_any(s, "*[]0123456789.", false);
  if (end_of_prefix == -1) end_of_prefix = 0;
  const std::string prefix(s.substr(0, static_cast<std::size_t>(end_of_prefix)));
  s = s.substr(static_cast<std::size_t>(end_of_prefix));
  std::ptrdiff_t limit = index_of_any(s, " {([", true);
  if (limit == -1) limit = static_cast<std::ptrdiff_t>(s.size());
  const std::ptrdiff_t path_end = last_index_of(s, '/', limit - 1);
  const bool found_abs_path = path_end >= 0;
  std::string package;
  if (found_abs_path) {
    package = std::string(s.substr(0, static_cast<std::size_t>(path_end + 1)));
    s = s.substr(static_cast<std::size_t>(path_end + 1));
    limit -= path_end + 1;
  }
  const std::ptrdiff_t name_start = last_index_of(s, '.', limit - 1);
  if (name_start >= 0) {
    package += s.substr(0, static_cast<std::size_t>(name_start));
    s = s.substr(static_cast<std::size_t>(name_start + 1));
  }
  const std::string type_name(s);
  if (!found_abs_path && package_path && !package_path->empty() && package_path->ends_with(package)) package = *package_path;
  SymbolName out;
  out.symbol_name = prefix + package + (!package.empty() && !package.ends_with('/') ? "." : "") + type_name;
  out.package_name = extract_package_name(package);
  out.package_path = std::move(package);
  out.base_name = type_name;
  out.prefix = prefix;
  out.type = SymbolNameType::DataType;
  return out;
}

SymbolName SymbolName::parse(std::string_view text) {
  SymbolName unparsed;
  unparsed.symbol_name = std::string(text);
  unparsed.type = SymbolNameType::Unknown;
  if (text.starts_with("go:")) return unparsed;
  if (auto m = match_type_prefix(text)) {
    const SymbolName type = parse_type_name(m->second, std::string());
    SymbolName out;
    out.symbol_name = std::string(text);
    out.package_path = type.package_path;
    out.package_name = type.package_name;
    out.base_name = m->second;
    out.prefix = m->first;
    out.type = SymbolNameType::Func;
    return out;
  }
  const std::string s = fix_special_chars(std::string(text));
  std::ptrdiff_t limit = index_of_any(s, "([", true);
  if (limit == -1) limit = static_cast<std::ptrdiff_t>(s.size());
  const std::ptrdiff_t last_slash = last_index_of(s, '/', limit);
  const std::size_t dot = s.find('.', static_cast<std::size_t>(last_slash + 1));
  if (dot == std::string::npos) return unparsed;
  const std::string package = s.substr(0, dot);
  const std::vector<std::string> parts = split_nested(std::string_view(s).substr(dot + 1), '.');
  const std::string& first = parts.front();
  std::size_t base_index = 0;
  SymbolName out;
  if (first.starts_with('(') && first.ends_with(')') && first.size() >= 2) {
    auto [recv, generics] = split_generics(std::string_view(first).substr(1, first.size() - 2));
    out.receiver = std::move(recv);
    out.generics = std::move(generics);
    ++base_index;
  }
  if (base_index == 0 && parts.size() == 1) {
    auto [name, generics] = split_generics(first);
    out.base_name = std::move(name);
    out.generics = std::move(generics);
  } else {
    std::string joined;
    for (std::size_t i = base_index; i < parts.size(); ++i) {
      if (i != base_index) joined += '.';
      joined += parts[i];
    }
    out.base_name = std::move(joined);
  }
  out.type = parts.size() == base_index + 1 ? name_type_from_dash_suffix(parts.back()) : name_type_from_suffix(std::string_view(parts.back()));
  out.symbol_name = std::string(text);
  out.package_name = extract_package_name(package);
  out.package_path = package;
  return out;
}

SymbolName SymbolName::from_package_path(std::string_view package_path) {
  const SymbolName tmp = parse(std::string(package_path) + ".TMP");
  SymbolName out;
  out.package_path = tmp.package_path;
  out.package_name = tmp.package_name;
  return out;
}

std::optional<std::string> SymbolName::receiver_string() const {
  if (!receiver || !generics || generics->empty()) return receiver;
  return *receiver + "[" + *generics + "]";
}

std::optional<std::string> SymbolName::receiver_string(const std::optional<std::string>& modified) const {
  if (!receiver || !modified || modified->empty()) return receiver;
  return *receiver + "[" + *modified + "]";
}

SymbolName SymbolName::receiver_type_name() const { return parse_type_name(receiver_string().value_or("null"), package_path); }

SymbolName SymbolName::receiver_type_name(const std::optional<std::string>& modified) const {
  return parse_type_name(receiver_string(modified).value_or("null"), package_path);
}

std::optional<std::string> SymbolName::shapeless_generics() const {
  if (!generics) return std::nullopt;
  std::string out;
  bool first = true;
  for (const std::string& part : generic_parts()) {
    if (!first) out += ',';
    first = false;
    out += part.starts_with("go.shape.") ? part.substr(9) : part;
  }
  return out;
}

std::vector<std::string> SymbolName::generic_parts() const { return split_nested(generics.value_or(""), ','); }

std::string SymbolName::stripped_symbol_string() const {
  if (!package_path) return symbol_name.value_or("null");
  if (is_method()) return *package_path + ".(" + receiver.value_or("null") + ")." + base_name.value_or("null");
  return *package_path + "." + base_name.value_or("null");
}

std::optional<SymbolName> SymbolName::as_non_ptr_receiver() const {
  const std::size_t dot = base_name ? base_name->find('.') : std::string::npos;
  if (dot == std::string::npos) return std::nullopt;
  SymbolName out = *this;
  out.receiver = base_name->substr(0, dot);
  out.base_name = base_name->substr(dot + 1);
  if (out.base_name->ends_with("-fm")) out.type = SymbolNameType::MethodWrapper;
  return out;
}

bool SymbolName::is_non_ptr_receiver_candidate() const {
  const std::size_t dot = base_name ? base_name->find('.') : std::string::npos;
  return dot != std::string::npos && base_name->rfind('.') == dot;
}

const std::string& SymbolName::str() const {
  static const std::string kNull = "null";
  return symbol_name ? *symbol_name : kNull;
}

std::string SymbolName::base_type_name() const { return prefix.value_or("") + base_name.value_or("null"); }

std::optional<std::string> SymbolName::type_prefix_sub_keyword() const {
  // TYPE_PREFIX_SUB_PATTERN, "^type[:.]\.([a-z]+)\.$".
  const std::string_view p = prefix ? std::string_view(*prefix) : std::string_view();
  if (!p.starts_with("type") || p.size() < 8 || (p[4] != ':' && p[4] != '.') || p[5] != '.' || p.back() != '.') return std::nullopt;
  const std::string_view word = p.substr(6, p.size() - 7);
  if (word.empty()) return std::nullopt;
  for (const char c : word) {
    if (!lower(c)) return std::nullopt;
  }
  return std::string(word);
}

std::optional<std::string> SymbolName::truncated_package_path() const {
  if (package_path && package_name && package_path->size() > package_name->size()) return package_path->substr(0, package_path->size() - package_name->size());
  return std::nullopt;
}

}  // namespace geryon::formats::golang
