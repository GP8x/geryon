// The type editors' C view: written from the copy, read back into type ops.

#include "geryon/changeset/type_c.hh"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <optional>
#include <regex>

#include "geryon/changeset/type_session.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_view.hh"
#include "geryon/program/data_types.hh"

namespace geryon::changeset {

using program::TypeKind;

namespace {

std::string num(int n, bool hex) {
  if (!hex) return std::to_string(n);
  char buf[24];
  std::snprintf(buf, sizeof buf, "0x%x", n);
  return buf;
}

/// A type as the C view writes it: its name where that's read back as the same type and no other of
/// the target's has it, else its path; a pointer its target's and " *"; DEFAULT "undefined".
std::string written(TypeSession& s, std::int64_t id) {
  const program::DataTypeManager& t = s.types();
  if (id == 0) return "undefined";
  const program::DataTypeRecord* r = t.find(id);
  if (r == nullptr) return t.display_name(id);
  if (r->kind == TypeKind::Pointer && r->target > 0) return written(s, r->target) + " *";
  if (r->kind == TypeKind::Array) return written(s, r->target) + "[" + std::to_string(r->count) + "]";
  if (r->kind == TypeKind::Builtin || r->kind == TypeKind::Pointer) return t.display_name(id);
  const std::string name = t.name(id);
  if (t.type_category(id) == "/") return name;
  if (s.view().target().types().named_like(name).size() > 1) return t.path(id);
  const auto back = s.type_of(name);
  return back && *back == id ? name : t.path(id);
}

std::string trim(std::string_view s) {
  std::size_t a = 0, b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a])) != 0) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1])) != 0) --b;
  return std::string(s.substr(a, b - a));
}

Item make(std::string op, Value::Object fields) {
  Item item;
  item.op = std::move(op);
  item.fields = std::move(fields);
  return item;
}

/// An attribute list's entries: a name, and its value as written (a number or a string), if any.
struct Attribute {
  std::string name;
  std::optional<std::string> value;
};

std::expected<std::vector<Attribute>, std::string> attributes(std::string_view inside) {
  std::vector<Attribute> out;
  std::size_t at = 0;
  while (at < inside.size()) {
    // One entry up to a comma not in parentheses or a string.
    int depth = 0;
    bool quoted = false;
    std::size_t end = at;
    for (; end < inside.size(); ++end) {
      const char c = inside[end];
      if (quoted) {
        if (c == '\\') ++end;
        else if (c == '"') quoted = false;
        continue;
      }
      if (c == '"') quoted = true;
      else if (c == '(') ++depth;
      else if (c == ')') --depth;
      else if (c == ',' && depth == 0) break;
    }
    const std::string entry = trim(inside.substr(at, end - at));
    at = end + 1;
    if (entry.empty()) continue;
    Attribute a;
    const std::size_t open = entry.find('(');
    a.name = trim(std::string_view(entry).substr(0, open));
    if (open != std::string::npos) {
      if (entry.back() != ')') return std::unexpected("an attribute's value isn't closed: " + entry);
      std::string v = trim(std::string_view(entry).substr(open + 1, entry.size() - open - 2));
      if (v.size() >= 2 && v.front() == '"' && v.back() == '"') {
        std::string unescaped;
        for (std::size_t i = 1; i + 1 < v.size(); ++i) {
          if (v[i] == '\\' && i + 2 < v.size()) ++i;
          unescaped += v[i];
        }
        v = unescaped;
      }
      a.value = v;
    }
    out.push_back(std::move(a));
  }
  return out;
}

std::optional<int> number_of(const std::string& s) {
  try {
    std::size_t used = 0;
    int v = 0;
    if (s.starts_with("0x") || s.starts_with("0X")) {
      v = std::stoi(s.substr(2), &used, 16);
      used += 2;
    } else {
      v = std::stoi(s, &used, 10);
    }
    if (used != s.size()) return std::nullopt;
    return v;
  } catch (...) {
    return std::nullopt;
  }
}

/// Takes `__attribute__((...))` off the end of `text` (or anywhere in it), giving what's in it.
std::optional<std::string> take_attributes(std::string& text) {
  const std::size_t at = text.rfind("__attribute__");
  if (at == std::string::npos) return std::nullopt;
  const std::size_t open = text.find("((", at);
  const std::size_t close = text.rfind("))");
  if (open == std::string::npos || close == std::string::npos || close < open) return std::nullopt;
  std::string inside = text.substr(open + 2, close - open - 2);
  text = trim(text.substr(0, at) + text.substr(close + 2));
  return inside;
}

}  // namespace

EditableC editable_c(TypeSession& s, bool hex) {
  EditableC out;
  const program::DataTypeManager& t = s.types();
  const program::DataTypeRecord* rec = t.find(s.composite());
  if (rec == nullptr) return out;
  std::vector<std::string> lines;
  const auto add = [&](std::string line, int offset = -1, int length = -1) {
    lines.push_back(std::move(line));
    out.lines.push_back({offset, length});
  };
  const bool unioned = rec->is_union;
  const bool unpacked = !unioned && rec->packing < 0;
  if (rec->packing > 0) add("#pragma pack(" + std::to_string(rec->packing) + ")");
  add((unioned ? "union " : "struct ") + s.name() + " {");
  int end = 0;
  for (const EditorRow& r : s.rows()) {
    if (r.blank || r.undefined) continue;
    std::string type, dims;
    std::vector<std::string> attrs;
    if (r.bitfield) {
      type = written(s, r.bitfield_base);
    } else {
      // An array's dimensions go after its name, as C has them.
      std::int64_t at = r.type;
      for (const program::DataTypeRecord* a = t.find(at); a != nullptr && a->kind == TypeKind::Array; a = t.find(at)) {
        dims += "[" + std::to_string(a->count) + "]";
        at = a->target;
      }
      type = written(s, at);
      if (r.type_length < 0 || (r.type_length > 0 && r.type_length != r.length && !r.too_big && dims.empty())) attrs.push_back("length(" + num(r.length, hex) + ")");
    }
    if (unpacked) {
      if (r.bitfield) {
        attrs.insert(attrs.begin(), {"offset(" + num(r.offset, hex) + ")", "storage(" + std::to_string(r.length) + ")", "bit_offset(" + std::to_string(r.bit_offset) + ")"});
      } else if (r.offset != end) {
        attrs.insert(attrs.begin(), "offset(" + num(r.offset, hex) + ")");
      }
    }
    std::string line = "    " + type + " " + r.name.value_or(r.default_name.empty() ? "field" : r.default_name) + dims;
    if (r.bitfield) line += " : " + std::to_string(r.bit_size);
    if (!attrs.empty()) {
      line += " __attribute__((";
      for (std::size_t i = 0; i < attrs.size(); ++i) line += (i ? ", " : "") + attrs[i];
      line += "))";
    }
    line += ";";
    if (r.comment) {
      std::string c = *r.comment;
      std::ranges::replace(c, '\n', ' ');
      line += " // " + c;
    }
    add(std::move(line), r.offset, r.length);
    end = std::max(end, r.offset + r.length);
  }
  std::vector<std::string> tail;
  if (unpacked) tail.push_back("packed");
  if (rec->min_alignment < 0) tail.push_back("aligned");
  if (rec->min_alignment > 0) tail.push_back("aligned(" + std::to_string(rec->min_alignment) + ")");
  if (unpacked && s.length() > end) tail.push_back("size(" + num(s.length(), hex) + ")");
  std::string close = "}";
  if (!tail.empty()) {
    close += " __attribute__((";
    for (std::size_t i = 0; i < tail.size(); ++i) close += (i ? ", " : "") + tail[i];
    close += "))";
  }
  add(close + ";" + written_category(s.category()));
  for (const std::string& l : lines) out.text += l + "\n";
  return out;
}

std::string written_category(const std::string& category) { return category == "/" ? std::string() : " // in " + category; }

std::size_t closing_brace(std::string_view text) {
  std::size_t last = std::string_view::npos;
  for (std::size_t at = 0; at < text.size();) {
    const std::size_t eol = std::min(text.find('\n', at), text.size());
    const std::string_view line = text.substr(at, eol - at);
    if (const std::size_t brace = line.substr(0, line.find("//")).rfind('}'); brace != std::string_view::npos) last = at + brace;
    at = eol + 1;
  }
  return last;
}

std::expected<std::string, CProblem> after_the_brace(std::string_view text, std::size_t close, std::optional<std::string>& category) {
  // Its lines without their comments, of which "in /a/b" is the type's category.
  std::string tail;
  for (std::size_t at = close + 1; at <= text.size();) {
    const std::size_t eol = std::min(text.find('\n', at), text.size());
    const std::string_view line = text.substr(at, eol - at);
    at = eol + 1;
    const std::size_t slashes = line.find("//");
    if (slashes != std::string_view::npos) {
      if (const std::string said = trim(line.substr(slashes + 2)); said.starts_with("in /")) category = said.substr(3);
    }
    tail += std::string(line.substr(0, slashes)) + "\n";
  }
  // What's neither its attributes nor the ; that ends it is told at its own line.
  constexpr std::string_view kBlank = " \t\r\n";
  std::string other = tail;
  const std::size_t from = other.find("__attribute__"), to = other.rfind("))");
  if (from != std::string::npos && to != std::string::npos && to > from) {
    for (std::size_t i = from; i < to + 2; ++i) {
      if (other[i] != '\n') other[i] = ' ';
    }
  }
  if (const std::size_t end = other.find_first_not_of(kBlank); end != std::string::npos && other[end] == ';') other[end] = ' ';
  if (const std::size_t stray = other.find_first_not_of(kBlank); stray != std::string::npos) {
    const auto lines = std::count(text.begin(), text.begin() + static_cast<std::ptrdiff_t>(close), '\n') +
                       std::count(other.begin(), other.begin() + static_cast<std::ptrdiff_t>(stray), '\n');
    return std::unexpected(CProblem{1 + static_cast<int>(lines), "after the end of the type: " + trim(std::string_view(other).substr(stray, other.find('\n', stray) - stray))});
  }
  tail = trim(tail);
  if (!tail.empty() && tail.back() == ';') tail.pop_back();
  return tail;
}

std::expected<std::vector<Item>, CProblem> items_from_c(TypeSession& s, std::string_view text) {
  const auto problem = [](int line, std::string message) { return std::unexpected(CProblem{line, std::move(message)}); };
  const auto line_of = [&](std::size_t at) { return 1 + static_cast<int>(std::count(text.begin(), text.begin() + static_cast<std::ptrdiff_t>(std::min(at, text.size())), '\n')); };
  // #pragma pack(N) before it.
  int packing = -2;  // not said
  std::size_t at = 0;
  for (;;) {
    while (at < text.size() && std::isspace(static_cast<unsigned char>(text[at])) != 0) ++at;
    if (text.substr(at).starts_with("//")) {
      at = text.find('\n', at);
      if (at == std::string_view::npos) at = text.size();
      continue;
    }
    if (!text.substr(at).starts_with("#")) break;
    const std::size_t eol = std::min(text.find('\n', at), text.size());
    const std::string pragma = trim(text.substr(at, eol - at));
    static const std::regex pack(R"(#\s*pragma\s+pack\s*\(\s*(\d*)\s*\))");
    std::smatch m;
    if (!std::regex_match(pragma, m, pack)) return problem(line_of(at), "only #pragma pack(N) is taken here");
    packing = m[1].str().empty() ? 0 : std::stoi(m[1].str());
    at = eol;
  }
  // struct or union, its attributes, its name, then its members in braces.
  const std::size_t open = text.find('{', at);
  const std::size_t close = closing_brace(text);
  if (open == std::string_view::npos || close == std::string_view::npos || close < open) return problem(line_of(at), "a structure is struct NAME { ... };");
  std::string head = trim(text.substr(at, open - at));
  std::optional<std::string> category;
  if (auto inside = take_attributes(head)) {
    auto list = attributes(*inside);
    if (!list) return problem(line_of(at), list.error());
    for (const Attribute& a : *list) {
      if (a.name == "category" && a.value) category = *a.value;
      else return problem(line_of(at), "no attribute " + a.name + " for a structure's name");
    }
  }
  static const std::regex header(R"((struct|union)\s+(\S+))");
  std::smatch hm;
  if (!std::regex_match(head, hm, header)) return problem(line_of(at), "a structure is struct NAME { ... };");
  const bool unioned = hm[1].str() == "union";
  if (unioned != s.is_union()) return problem(line_of(at), unioned ? "a structure can't become a union here" : "a union can't become a structure here");
  const std::string name = hm[2].str();
  // After the closing brace: packed, aligned, size.
  const auto after = after_the_brace(text, close, category);
  if (!after) return std::unexpected(after.error());
  std::string tail = *after;
  bool unpacked = false;
  int alignment = 0;
  std::optional<int> size;
  if (auto inside = take_attributes(tail)) {
    auto list = attributes(*inside);
    if (!list) return problem(line_of(close), list.error());
    for (const Attribute& a : *list) {
      if (a.name == "packed") {
        unpacked = true;
      } else if (a.name == "aligned") {
        alignment = a.value ? number_of(*a.value).value_or(0) : -1;
        if (a.value && alignment <= 0) return problem(line_of(close), "aligned takes a positive number");
      } else if (a.name == "size" && a.value) {
        size = number_of(*a.value);
        if (!size || *size < 0) return problem(line_of(close), "size takes a number");
      } else {
        return problem(line_of(close), "no attribute " + a.name + " after a structure");
      }
    }
  }
  if (unpacked && packing >= 0) return problem(line_of(close), "packed and #pragma pack together");
  if (unioned && unpacked) unpacked = false;
  const int packing_now = unpacked ? -1 : packing == -2 ? (unioned ? s.packing() : 0) : packing;

  // The members: up to each ';', a comment after it on its line its own.
  struct Member {
    int line = 0;
    std::string type, name;
    std::optional<int> bits, offset, storage, bit_offset, length;
    std::optional<std::string> comment;
  };
  std::vector<Member> members;
  std::size_t p = open + 1;
  while (p < close) {
    while (p < close && std::isspace(static_cast<unsigned char>(text[p])) != 0) ++p;
    if (p >= close) break;
    if (text.substr(p).starts_with("//")) {
      p = std::min(text.find('\n', p), close);
      continue;
    }
    std::size_t semi = p;
    int depth = 0;
    bool quoted = false;
    for (; semi < close; ++semi) {
      const char c = text[semi];
      if (quoted) {
        if (c == '\\') ++semi;
        else if (c == '"') quoted = false;
        continue;
      }
      if (c == '"') quoted = true;
      else if (c == '(') ++depth;
      else if (c == ')') --depth;
      else if (c == ';' && depth == 0) break;
    }
    if (semi >= close) return problem(line_of(p), "a member ends with ;");
    Member m;
    m.line = line_of(p);
    std::string decl = trim(text.substr(p, semi - p));
    p = semi + 1;
    // A comment after it on the same line.
    std::size_t q = p;
    while (q < close && (text[q] == ' ' || text[q] == '\t')) ++q;
    if (text.substr(q).starts_with("//")) {
      const std::size_t eol = std::min(text.find('\n', q), close);
      const std::string c = trim(text.substr(q + 2, eol - q - 2));
      if (!c.empty()) m.comment = c;
      p = eol;
    }
    if (auto inside = take_attributes(decl)) {
      auto list = attributes(*inside);
      if (!list) return problem(m.line, list.error());
      for (const Attribute& a : *list) {
        const std::optional<int> v = a.value ? number_of(*a.value) : std::nullopt;
        if (!v) return problem(m.line, a.name + " takes a number");
        if (a.name == "offset") m.offset = v;
        else if (a.name == "storage") m.storage = v;
        else if (a.name == "bit_offset") m.bit_offset = v;
        else if (a.name == "length") m.length = v;
        else return problem(m.line, "no attribute " + a.name + " for a member");
      }
    }
    static const std::regex bits(R"(^(.*?)\s*:\s*(\d+)$)");
    std::smatch bm;
    if (std::regex_match(decl, bm, bits)) {
      m.bits = std::stoi(bm[2].str());
      decl = trim(bm[1].str());
    }
    std::string dims;
    static const std::regex dim(R"(^(.*?)\s*\[\s*(\d+)\s*\]$)");
    for (std::smatch dm; std::regex_match(decl, dm, dim);) {
      dims = "[" + dm[2].str() + "]" + dims;
      decl = trim(dm[1].str());
    }
    static const std::regex named(R"(^(.*?)\s*([A-Za-z_$][A-Za-z0-9_$]*)$)");
    std::smatch nm;
    if (!std::regex_match(decl, nm, named) || trim(nm[1].str()).empty()) return problem(m.line, "a member is TYPE NAME;");
    m.type = trim(nm[1].str()) + dims;
    m.name = nm[2].str();
    // Its default name (fieldN_0xM, or a union's fieldN) is none.
    static const std::regex default_name(R"(field\d+(_0x[0-9a-f]+)?)");
    if (std::regex_match(m.name, default_name)) m.name.clear();
    if (m.bits && !dims.empty()) return problem(m.line, "a bit-field isn't an array");
    // The type has to be one there is.
    const auto length = s.length_of(m.bits ? trim(nm[1].str()) : m.type);
    if (!length) return problem(m.line, "no data type called " + (m.bits ? trim(nm[1].str()) : m.type));
    members.push_back(std::move(m));
  }

  // The type ops: packing and alignment as said, every member taken out and put back in order,
  // then its size, name and category.
  const std::string me = s.path();
  std::vector<Item> items;
  if (packing_now != s.packing()) {
    items.push_back(make("type_packing", {{"type", Value::text(me)}, {"packing", packing_now < 0 ? Value::text("disabled") : packing_now == 0 ? Value::text("default") : Value::integer(packing_now)}}));
  }
  if (alignment != s.min_alignment()) {
    items.push_back(make("type_alignment", {{"type", Value::text(me)}, {"alignment", alignment == 0 ? Value::text("default") : alignment < 0 ? Value::text("machine") : Value::integer(alignment)}}));
  }
  Value::List all;
  for (const EditorRow& r : s.rows()) {
    if (!r.blank) all.push_back(Value::integer(r.ordinal));
  }
  if (!all.empty()) items.push_back(make("type_member_delete", {{"type", Value::text(me)}, {"ordinals", Value::list(all)}}));
  // A bit-field's bytes stay as undefined ones when it goes: emptied, to be laid out from the start.
  if (unpacked) items.push_back(make("type_length", {{"type", Value::text(me)}, {"length", Value::integer(0)}}));
  int end = 0;
  for (const Member& m : members) {
    Value::Object f{{"type", Value::text(me)}};
    if (!m.name.empty()) f.emplace_back("name", Value::text(m.name));
    if (m.comment) f.emplace_back("comment", Value::text(*m.comment));
    if (m.bits) {
      const std::string base = m.type;
      const int base_length = s.length_of(base).value_or(1);
      f.emplace_back("base", Value::text(base));
      f.emplace_back("bits", Value::integer(*m.bits));
      if (unpacked) {
        const int offset = m.offset.value_or(end);
        const int storage = m.storage.value_or(std::max(1, base_length));
        if (offset > end) {
          items.push_back(make("type_length", {{"type", Value::text(me)}, {"length", Value::integer(offset)}}));
          end = offset;
        }
        f.emplace_back("offset", Value::integer(offset));
        f.emplace_back("byte_width", Value::integer(storage));
        f.emplace_back("bit_offset", Value::integer(m.bit_offset.value_or(0)));
        end = std::max(end, offset + storage);
      }
      items.push_back(make("type_bitfield_insert", std::move(f)));
      continue;
    }
    const int length = m.length.value_or(s.length_of(m.type).value_or(0));
    if (unpacked) {
      const int offset = m.offset.value_or(end);
      if (offset < end) return problem(m.line, "it starts at " + std::to_string(offset) + ", inside the member before it");
      if (offset > end) items.push_back(make("type_length", {{"type", Value::text(me)}, {"length", Value::integer(offset)}}));
      end = offset + std::max(length, 0);
    }
    f.emplace_back("member", Value::text(m.type));
    if (m.length) f.emplace_back("length", Value::integer(*m.length));
    items.push_back(make("type_member_add", std::move(f)));
  }
  if (unpacked && size && *size != end) {
    if (*size < end) return problem(line_of(close), "size(" + std::to_string(*size) + ") is less than its members take");
    items.push_back(make("type_length", {{"type", Value::text(me)}, {"length", Value::integer(*size)}}));
  }
  std::string path = me;
  if (name != s.name()) {
    items.push_back(make("type_rename", {{"type", Value::text(path)}, {"name", Value::text(name)}}));
    const std::string where = s.category();
    path = (where == "/" ? std::string() : where) + "/" + name;
  }
  const std::string wanted = category.value_or(s.category());
  if (wanted != s.category()) items.push_back(make("type_move", {{"type", Value::text(path)}, {"category", Value::text(wanted)}}));
  return items;
}

}  // namespace geryon::changeset
