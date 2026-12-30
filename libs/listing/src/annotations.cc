// Comment annotations (CommentUtils, Annotation and the AnnotatedStringHandlers): how a
// comment line shows "{@symbol …}", "{@address …}", "{@url …}", "{@program …}" and
// "{@variable …}".

#include <algorithm>
#include <array>
#include <charconv>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "fields.hh"
#include "geryon/demangle/demangled.hh"

namespace geryon::listing {

namespace {

using program::Address;

constexpr std::array<std::string_view, 11> kNames = {"address", "addr", "symbol", "sym", "url", "hyperlink",
                                                     "href", "link", "program", "variable", "var"};

bool is_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }

/// Annotation.parseText: parts split on whitespace, quoted parts kept whole, escapes removed.
std::vector<std::string> parse_parts(std::string_view text) {
  constexpr std::string_view kEscapable = "{}\"\\";
  std::vector<std::string> raw;
  std::string buf;
  bool escape = false, quote = false;
  const auto split = [&](const std::string& s) {
    std::string cur;
    for (char c : s) {
      if (is_space(c)) {
        raw.push_back(cur);
        cur.clear();
      } else {
        cur += c;
      }
    }
    raw.push_back(cur);
  };
  for (char c : text) {
    if (escape) {
      escape = false;
      buf += '\\';
      buf += c;
      continue;
    }
    if (c == '\\') {
      escape = true;
      continue;
    }
    if (c == '"') {
      if (quote) {
        raw.push_back(buf);
      } else {
        split(buf);
      }
      buf.clear();
      quote = !quote;
    } else {
      buf += c;
    }
  }
  split(buf);
  std::vector<std::string> out;
  for (const std::string& t : raw) {
    if (t.empty()) continue;
    std::string clean;
    bool esc = false;
    for (char c : t) {
      if (esc) {
        esc = false;
        if (kEscapable.find(c) == std::string_view::npos) clean += '\\';
        clean += c;
        continue;
      }
      if (c == '\\') {
        esc = true;
        continue;
      }
      clean += c;
    }
    out.push_back(std::move(clean));
  }
  return out;
}

std::string join_from(const std::vector<std::string>& parts, std::size_t from) {
  std::string out;
  for (std::size_t i = from; i < parts.size(); ++i) out += (i > from ? " " : "") + parts[i];
  return out;
}

/// AddressFactory.getAddress(String): "[space:]hex" (a leading 0x allowed).
std::optional<Address> parse_address(const Context& c, std::string_view text) {
  const program::AddressSpace* space = c.program->addresses().default_space();
  if (auto colon = text.rfind(':'); colon != std::string_view::npos) {
    std::string_view name = text.substr(0, colon);
    if (name.ends_with(':')) name.remove_suffix(1);
    space = c.program->addresses().find(name);
    if (space == nullptr) return std::nullopt;
    text = text.substr(colon + 1);
  }
  if (text.starts_with("0x") || text.starts_with("0X")) text.remove_prefix(2);
  if (text.empty()) return std::nullopt;
  std::uint64_t v = 0;
  auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), v, 16);
  if (ec != std::errc{} || p != text.data() + text.size() || v > space->max_offset()) return std::nullopt;
  return Address{space, v * std::max(1u, space->word_size)};
}

/// What an annotation shows, and where clicking it goes (the handlers' handleMouseClick).
struct Shown {
  std::string text;
  Address link;
  std::string target;
};

/// CommentUtils.getSymbols: by name (with its namespace path), else the address's primary symbol.
std::vector<const program::Symbol*> symbols_named(const Context& c, const std::string& text) {
  // CommentUtils.getSymbols: NamespaceUtils.getSymbols first. The text is a SymbolPath
  // (SymbolPathParser): its namespaces are found by name from the global one down (any symbol that
  // is a namespace, a function too), then the symbols of its last part's name in any of them. A
  // label whose own name holds "::" isn't found by that name, as in Ghidra.
  std::vector<const program::Symbol*> out;
  std::vector<std::string> parts;
  try {
    parts = demangle::parse_symbol_path(text, true);
  } catch (const demangle::ParseError&) {
    // SymbolPath refuses a blank path: no symbols by it.
  }
  if (!parts.empty()) {
    const std::string name = parts.back();
    parts.pop_back();
    const program::SymbolTable& t = *c.symbols;
    const auto is_namespace = [&](const program::Symbol& s) {
      return s.type == t.namespace_type || s.type == t.class_type || s.type == t.library_type || s.type == t.function_type;
    };
    std::vector<std::int64_t> parents{0};
    for (const std::string& ns : parts) {
      std::vector<std::int64_t> found;
      for (const program::Symbol& s : t.all()) {
        if (is_namespace(s) && std::ranges::find(parents, s.parent) != parents.end() && t.name(s) == ns) found.push_back(s.id);
      }
      parents = std::move(found);
    }
    // SymbolManager.getSymbols(name, namespace): by stored name, and a default symbol by the name
    // getSymbolForDynamicName parses ("FUN_<address>": its last '_' part an address of four digits or
    // more, where it's the primary symbol). A thunk's name, taken from what it thunks, is neither.
    const auto dynamic_at = [&](const program::Symbol& s) {
      if (name.starts_with('_')) return false;
      const std::size_t last = name.rfind('_');
      if (last == std::string::npos || name.size() - last - 1 < 4 || !s.address.valid()) return false;
      std::uint64_t offset = 0;
      const char* digits = name.data() + last + 1;
      const auto [end, ec] = std::from_chars(digits, name.data() + name.size(), offset, 16);
      return ec == std::errc() && end == name.data() + name.size() && offset == s.address.offset && c.primary_symbol(s.address) == &s;
    };
    for (const program::Symbol& s : t.all()) {
      if (std::ranges::find(parents, s.parent) == parents.end()) continue;
      const bool named = s.source != t.default_source ? s.stored_name == name : t.name(s) == name && dynamic_at(s);
      if (named) out.push_back(&s);
    }
  }
  if (out.empty()) {
    if (auto a = parse_address(c, text)) {
      if (const program::Symbol* s = c.primary_symbol(*a)) out.push_back(s);
    }
  }
  return out;
}

/// Function.getAllVariables, its parameters then its locals.
std::vector<program::Variable> all_variables(const Context& c, const program::Function& fn) {
  std::vector<program::Variable> out = c.functions->parameters(fn);
  for (program::Variable& v : c.functions->local_variables(fn)) out.push_back(std::move(v));
  return out;
}

std::optional<Address> variable_address(const program::Variable& v) {
  if (v.storage.kind != program::VariableStorage::Kind::Varnodes || v.storage.varnodes.empty()) return std::nullopt;
  return v.storage.varnodes.front().address;
}

/// VariableAnnotatedStringHandler.toAddress: an address that isn't in memory (stack, register,
/// hash), else none.
std::optional<Address> local_address(const Context& c, const std::string& text) {
  auto a = parse_address(c, text);
  if (!a || a->space->is_memory()) return std::nullopt;
  return a;
}

std::optional<program::Variable> find_variable(const Context& c, const program::Function& fn, const std::string& value) {
  const std::optional<Address> at = local_address(c, value);
  for (program::Variable& v : all_variables(c, fn)) {
    if (at ? variable_address(v) == at : v.name == value) return std::move(v);
  }
  return std::nullopt;
}

Shown annotation_shown(const Context& c, const std::vector<std::string>& parts) {
  if (parts.size() <= 1) return {"Invalid annotation format. Expected at least two strings.", {}, {}};
  const std::string& kind = parts[0];
  if (kind == "address" || kind == "addr") {
    auto a = parse_address(c, parts[1]);
    if (!a) return {"No address: " + parts[1], {}, {}};
    if (parts.size() > 2) return {join_from(parts, 2), *a, {}};
    std::optional<std::uint32_t> seg;
    if (a->space->segmented) {
      if (const program::MemoryBlock* b = c.block_at(*a)) seg = b->segment;
    }
    return {program::ghidra_address_string(*a, seg, true), *a, {}};
  }
  if (kind == "symbol" || kind == "sym") {
    const std::vector<const program::Symbol*> found = symbols_named(c, parts[1]);
    if (found.empty()) return {"No symbol: " + parts[1], {}, {}};
    return {c.symbols->shown_name(*found.front()), found.front()->address, {}};
  }
  if (kind == "url" || kind == "hyperlink" || kind == "href" || kind == "link") {
    const std::string& u = parts[1];
    const auto colon = u.find(':');
    if (colon == std::string::npos) return {"Invalid URL annotation - not a valid URL: " + u, {}, {}};
    const std::string protocol = u.substr(0, colon);
    if (protocol != "ghidra" && protocol != "http" && protocol != "https") {
      return {"Unsupported URL annotation protocol - ghidra, http, https required:\n" + u, {}, {}};
    }
    return {parts.size() > 2 ? join_from(parts, 2) : u, {}, "url:" + u};
  }
  if (kind == "program") {
    const std::string target = "program:" + parts[1];
    if (parts.size() > 2) return {join_from(parts, 2), {}, target};
    const std::string& raw = parts[1];
    const auto at = raw.find('@');
    if (at == std::string::npos) return {raw, {}, target};
    // SymbolPath(raw after '@').getName(): the last "::" part.
    std::string symbol = raw.substr(at + 1);
    if (auto sep = symbol.rfind("::"); sep != std::string::npos) symbol = symbol.substr(sep + 2);
    return {raw.substr(0, at) + "@" + symbol, {}, target};
  }
  // variable / var: {@variable <variable address or name> <function entry>}, and clicked, its
  // function (where its variables are listed).
  if (parts.size() != 3) return {"Annotation Exception: @variable annotation must have a variable address and a function name", {}, {}};
  auto entry = parse_address(c, parts[2]);
  const program::Function* fn = entry ? c.function_at_address(*entry) : nullptr;
  if (fn == nullptr) return {"Annotation Exception: Could not find function '" + parts[2] + "'", {}, {}};
  if (auto v = find_variable(c, *fn, parts[1])) return {v->name, fn->entry, {}};
  return {"Annotation Exception: Could not find variable by address or name '" + parts[1] + "' in function '" + c.symbols->name(*fn->symbol) + "'", {}, {}};
}

/// Annotation.maybeQuote: a part with whitespace or one of {}"\ in quotes, those escaped.
std::string maybe_quote(const std::string& part) {
  constexpr std::string_view kEscapable = "{}\"\\";
  if (!std::ranges::any_of(part, [&](char ch) { return is_space(ch) || kEscapable.find(ch) != std::string_view::npos; })) return part;
  std::string out = "\"";
  for (char ch : part) {
    if (kEscapable.find(ch) != std::string_view::npos) out += '\\';
    out += ch;
  }
  return out + "\"";
}

/// The handlers' modify(): the parts to write instead, or none to leave the annotation as it is.
std::optional<std::vector<std::string>> modified(const Context& c, std::vector<std::string> parts, Address at) {
  if (parts.empty()) return std::nullopt;
  const std::string& kind = parts[0];
  if (kind == "symbol" || kind == "sym") {
    // SymbolAnnotatedStringHandler: a name of one symbol becomes its address.
    if (parts.size() <= 1 || parse_address(c, parts[1])) return std::nullopt;
    const std::vector<const program::Symbol*> found = symbols_named(c, parts[1]);
    if (found.size() != 1) return std::nullopt;
    const Address a = found.front()->address;
    if (a.space == nullptr) {
      // A namespace's: Address.NO_ADDRESS, which Ghidra writes as it prints it.
      parts[1] = "NO ADDRESS";
      return parts;
    }
    if (a.space->type == program::SpaceType::Variable) return std::nullopt;
    std::optional<std::uint32_t> seg;
    if (a.space->segmented) {
      if (const program::MemoryBlock* b = c.block_at(a)) seg = b->segment;
    }
    parts[1] = program::ghidra_address_string(a, seg, true);
    return parts;
  }
  if (kind == "variable" || kind == "var") {
    const program::Function* fn = nullptr;
    if (parts.size() == 3) {
      // getFunction: a symbol of that name at a function, else an address.
      for (const program::Symbol* s : symbols_named(c, parts[2])) {
        if ((fn = c.function_at_address(s->address)) != nullptr) break;
      }
      if (fn == nullptr) {
        if (auto a = parse_address(c, parts[2])) fn = c.function_at_address(*a);
      }
    } else if (parts.size() == 2) {
      fn = c.function_containing(at);
    } else {
      return std::nullopt;
    }
    if (fn == nullptr) return std::nullopt;
    const std::string entry = program::ghidra_address_string(fn->entry, {}, true);
    const std::optional<program::Variable> v = find_variable(c, *fn, parts[1]);
    const std::optional<Address> where = v ? variable_address(*v) : std::nullopt;
    if (v && !where) return std::nullopt;  // unassigned storage: Ghidra's getMinAddress() is null
    return std::vector<std::string>{"variable", where ? program::ghidra_address_string(*where, {}, true) : parts[1], entry};
  }
  return std::nullopt;
}

/// CommentUtils.getCommentAnnotations: where each annotation starts and ends ("{@name", a
/// whitespace character, not after a backslash; to its first '}' outside quotes and escapes).
std::vector<std::pair<std::size_t, std::size_t>> annotations_in(std::string_view text) {
  std::vector<std::pair<std::size_t, std::size_t>> out;
  for (std::size_t i = 0; i + 1 < text.size(); ++i) {
    if (text[i] != '{' || text[i + 1] != '@' || (i > 0 && text[i - 1] == '\\')) continue;
    std::size_t name_end = i + 2;
    while (name_end < text.size() && !is_space(text[name_end]) && text[name_end] != '}') ++name_end;
    const std::string_view name = text.substr(i + 2, name_end - i - 2);
    if (name_end >= text.size() || !is_space(text[name_end]) || std::ranges::find(kNames, name) == kNames.end()) continue;
    bool escape = false, quote = false;
    for (std::size_t j = name_end + 1; j < text.size(); ++j) {
      const char ch = text[j];
      if (escape) {
        escape = false;
        continue;
      }
      if (ch == '\\') {
        escape = true;
      } else if (ch == '"') {
        quote = !quote;
      } else if (ch == '}' && !quote) {
        out.emplace_back(i, j + 1);
        break;
      }
    }
  }
  return out;
}

}  // namespace

std::string expand_tabs(const std::string& s) {
  // StringUtilities.convertTabsToSpaces, tab size 8.
  std::string out;
  int pos = 0;
  for (char ch : s) {
    if (ch == '\t') {
      const int n = 8 - pos % 8;
      out.append(static_cast<std::size_t>(n), ' ');
      pos += n;
    } else {
      out += ch;
      ++pos;
      if (ch == '\n') pos = 0;
    }
  }
  return out;
}

Element comment_element(const Context& c, const std::string& line, Style style) {
  const std::string text = expand_tabs(line);
  Element e;
  std::size_t at = 0;
  std::size_t i = 0;
  while (i < text.size()) {
    // "{@name" and a whitespace character, not after a backslash.
    if (text[i] != '{' || i + 1 >= text.size() || text[i + 1] != '@' || (i > 0 && text[i - 1] == '\\')) {
      ++i;
      continue;
    }
    std::size_t name_end = i + 2;
    while (name_end < text.size() && !is_space(text[name_end]) && text[name_end] != '}') ++name_end;
    const std::string_view name(text.data() + i + 2, name_end - i - 2);
    if (name_end >= text.size() || !is_space(text[name_end]) || std::ranges::find(kNames, name) == kNames.end()) {
      ++i;
      continue;
    }
    // findAnnotationEnd: the first '}' outside quotes and escapes.
    std::size_t end = std::string::npos;
    bool escape = false, quote = false;
    for (std::size_t j = name_end + 1; j < text.size(); ++j) {
      const char ch = text[j];
      if (escape) {
        escape = false;
        continue;
      }
      if (ch == '\\') {
        escape = true;
      } else if (ch == '"') {
        quote = !quote;
      } else if (ch == '}' && !quote) {
        end = j + 1;
        break;
      }
    }
    if (end == std::string::npos) {
      ++i;
      continue;
    }
    if (i > at) e.runs.push_back({text.substr(at, i - at), style});
    const std::string body = text.substr(i + 2, end - i - 3);
    Shown shown = annotation_shown(c, parse_parts(body));
    Run run(std::move(shown.text), Style::Label, shown.link);
    run.target = std::move(shown.target);
    e.runs.push_back(std::move(run));
    at = end;
    i = end;
  }
  if (at < text.size() || e.runs.empty()) e.runs.push_back({text.substr(at), style});
  return e;
}

std::string fixup_annotations(const Context& c, std::string_view raw, Address at) {
  // CommentUtils.fixupAnnotations: the text between annotations as it is, each annotation its
  // handler's rewrite or as it was; then sanitize(), which drops NULs.
  std::string out;
  std::size_t from = 0;
  for (const auto& [start, end] : annotations_in(raw)) {
    if (start < from) continue;  // one within another's text
    out.append(raw.substr(from, start - from));
    const std::string_view annotation = raw.substr(start, end - start);
    if (auto parts = modified(c, parse_parts(annotation.substr(2, annotation.size() - 3)), at)) {
      out += "{@";
      for (std::size_t i = 0; i < parts->size(); ++i) out += (i > 0 ? " " : "") + maybe_quote((*parts)[i]);
      out += '}';
    } else {
      out.append(annotation);
    }
    from = end;
  }
  out.append(raw.substr(from));
  std::erase(out, '\0');
  return out;
}

}  // namespace geryon::listing
