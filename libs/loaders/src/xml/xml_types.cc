#include "xml_types.hh"

#include <algorithm>
#include <array>
#include <variant>

#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

/// DataTypeParser's InvalidDataTypeException: the type isn't there or isn't one.
struct Invalid {};

TypeRef from_info(const ProgramSink::TypeInfo& info) {
  TypeRef t;
  t.kind = info.kind;
  t.text = info.path;
  t.name = info.name;
  t.display_name = info.display_name;
  t.path_name = info.path_name;
  t.length = info.length;
  t.aligned_length = info.aligned_length;
  t.program_length = info.program_length;
  t.program_aligned_length = info.program_aligned_length;
  t.zero_length = info.zero_length;
  t.dynamic = info.dynamic;
  t.factory = info.factory;
  t.java_class = info.java_class;
  return t;
}

/// new PointerDataType(dt, size, dtm): `bytes` 0 or less for the data organization's size.
TypeRef pointer_to(Context& ctx, const TypeRef& target, int bytes) {
  TypeRef p;
  p.kind = TypeRef::Kind::Pointer;
  p.target = std::make_shared<const TypeRef>(target);
  // An explicit size stays explicit (stored, and named), the program's own or not.
  const int fallback = ctx.sink.pointer_size();
  p.pointer_bytes = bytes > 0 ? bytes : 0;
  p.length = p.aligned_length = p.program_length = p.program_aligned_length = bytes > 0 ? bytes : fallback;
  const std::string bits = p.pointer_bytes != 0 ? std::to_string(p.pointer_bytes * 8) : "";
  p.text = target.text + " *" + bits;
  p.name = target.name + " *" + bits;
  p.display_name = target.display_name + " *";
  p.path_name = (target.path_name.empty() ? "/" : target.path_name) + " *" + bits;
  return p;
}

/// The name of an array of `n` of `element`: the new dimension before the element's own.
std::string with_dimension(const std::string& element, bool element_is_array, int n) {
  const std::string dim = "[" + std::to_string(n) + "]";
  if (!element_is_array) return element + dim;
  const std::size_t at = element.find('[');
  return at == std::string::npos ? element + dim : element.substr(0, at) + dim + element.substr(at);
}

/// new ArrayDataType(dt, n, elementLength, dtm), or Invalid for what its constructor refuses.
TypeRef array_of(const TypeRef& element, int n, int element_length) {
  if (element.factory || n < 0) throw Invalid{};
  const int each = element.dynamic ? element_length : element.program_aligned_length;
  if (each < 1 && !element.zero_length) throw Invalid{};
  TypeRef a;
  a.kind = TypeRef::Kind::Array;
  a.target = std::make_shared<const TypeRef>(element);
  a.count = n;
  const bool nested = element.kind == TypeRef::Kind::Array;
  a.base_text = nested ? element.base_text : element.text;
  a.dims = "[" + std::to_string(n) + "]" + (nested ? element.dims : "");
  a.text = a.base_text + a.dims;
  a.name = with_dimension(element.name, nested, n);
  a.display_name = with_dimension(element.display_name, nested, n);
  a.path_name = with_dimension(element.path_name, nested, n);
  a.zero_length = n == 0;
  a.length = a.aligned_length = a.program_length = a.program_aligned_length = n == 0 ? 1 : n * std::max(each, 1);
  return a;
}

/// Integer.parseInt(s, radix): an optional sign, then digits, within an int.
std::optional<std::int32_t> parse_int_radix(std::string_view s, int radix) {
  bool negative = false;
  if (!s.empty() && (s.front() == '-' || s.front() == '+')) {
    negative = s.front() == '-';
    s.remove_prefix(1);
  }
  if (s.empty()) return std::nullopt;
  std::int64_t v = 0;
  for (const char c : s) {
    int d = -1;
    if (c >= '0' && c <= '9') d = c - '0';
    if (c >= 'a' && c <= 'z') d = c - 'a' + 10;
    if (c >= 'A' && c <= 'Z') d = c - 'A' + 10;
    if (d < 0 || d >= radix) return std::nullopt;
    v = v * radix + d;
    if (v > 2147483648LL) return std::nullopt;
  }
  if (negative) v = -v;
  if (v > 2147483647LL) return std::nullopt;
  return static_cast<std::int32_t>(v);
}

std::string trimmed(std::string_view s) {
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= 0x20) s.remove_prefix(1);
  while (!s.empty() && static_cast<unsigned char>(s.back()) <= 0x20) s.remove_suffix(1);
  return std::string(s);
}

/// DataTypeParser.parseSize: hex after 0x (either case), else decimal; blank is an error.
int parse_size(std::string_view s) {
  const std::string t = trimmed(s);
  if (t.empty()) throw Invalid{};
  std::optional<std::int32_t> v;
  if (t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
    v = parse_int_radix(std::string_view(t).substr(2), 16);
  } else {
    v = parse_int_radix(t, 10);
  }
  if (!v) throw Invalid{};
  return *v;
}

/// getBaseString: up to the first *, [, : or { outside <>, a "::" passed over.
std::string base_of(const std::string& s) {
  int depth = 0;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    if (c == '<') {
      ++depth;
      continue;
    }
    if (c == '>') {
      --depth;
      continue;
    }
    if (depth != 0) continue;
    if (c == ':' && i + 1 < s.size() && s[i + 1] == ':') {
      ++i;
      continue;
    }
    if (c == '*' || c == '[' || c == ':' || c == '{') return trimmed(std::string_view(s).substr(0, i));
  }
  return s;
}

struct PointerSpec {
  int bytes = -1;
};
struct ArraySpec {
  int count = 0;
};
struct SizeSpec {
  int size = 0;
};
using Spec = std::variant<PointerSpec, ArraySpec, SizeSpec>;

/// parseModifiers: the pieces after the base, a run of dimensions applied innermost first.
std::vector<Spec> modifiers(std::string m) {
  // replaceAll(":[ \t]", "").
  std::string cleaned;
  for (std::size_t i = 0; i < m.size(); ++i) {
    if (m[i] == ':' && i + 1 < m.size() && (m[i + 1] == ' ' || m[i + 1] == '\t')) {
      ++i;
      continue;
    }
    cleaned += m[i];
  }
  std::vector<std::string> pieces;
  if (!cleaned.empty()) {
    std::size_t from = 0;
    for (std::size_t i = 1; i < cleaned.size(); ++i) {
      if (cleaned[i] == '*' || cleaned[i] == '[' || cleaned[i] == ':' || cleaned[i] == '{') {
        pieces.push_back(cleaned.substr(from, i - from));
        from = i;
      }
    }
    pieces.push_back(cleaned.substr(from));
  }
  std::vector<Spec> out;
  std::vector<Spec> run;
  const auto flush = [&] {
    out.insert(out.end(), run.rbegin(), run.rend());
    run.clear();
  };
  for (const std::string& raw : pieces) {
    const std::string piece = trimmed(raw);
    if (piece.empty()) continue;
    switch (piece.front()) {
      case '*': {
        flush();
        PointerSpec p;
        if (piece.size() > 1) {
          const auto bits = parse_int_radix(std::string_view(piece).substr(1), 10);
          if (!bits || *bits % 8 != 0 || *bits / 8 <= 0 || *bits / 8 > 8) throw Invalid{};
          p.bytes = *bits / 8;
        }
        out.emplace_back(p);
        break;
      }
      case '[': {
        if (piece.back() != ']') throw Invalid{};
        const std::string inside = piece.substr(1, piece.size() - 2);
        run.emplace_back(ArraySpec{trimmed(inside).empty() ? 0 : parse_size(inside)});
        break;
      }
      case '{': {
        flush();
        if (piece.back() != '}') throw Invalid{};
        out.emplace_back(SizeSpec{parse_size(piece.substr(1, piece.size() - 2))});
        break;
      }
      case ':':
        // A bit-field, which this mode doesn't allow.
        throw Invalid{};
      default: break;
    }
  }
  flush();
  return out;
}

/// DataTypeParser.parse(s, category).
TypeRef parse(Context& ctx, const std::string& given, const std::string& category) {
  // replaceAll("\\s+", " ").trim().
  std::string s;
  for (const char c : given) {
    const bool space = c == ' ' || c == '\t' || c == '\n' || c == '\x0b' || c == '\f' || c == '\r';
    if (space) {
      if (s.empty() || s.back() != ' ') s += ' ';
    } else {
      s += c;
    }
  }
  s = trimmed(s);
  const std::string base = base_of(s);
  std::optional<ProgramSink::TypeInfo> named = ctx.sink.data_type(category, base);
  if (!named && base == "undefined") named = ctx.sink.data_type("/", "undefined");
  if (!named) throw Invalid{};
  TypeRef dt = from_info(*named);
  int element_length = dt.length;
  for (const Spec& spec : modifiers(s.substr(base.size()))) {
    if (const auto* p = std::get_if<PointerSpec>(&spec)) {
      dt = pointer_to(ctx, dt, p->bytes);
      element_length = dt.length;
    } else if (const auto* z = std::get_if<SizeSpec>(&spec)) {
      if (element_length <= 0) element_length = z->size;
    } else {
      if (element_length <= 0) throw Invalid{};
      dt = array_of(dt, std::get<ArraySpec>(spec).count, element_length);
      element_length = dt.length;
    }
  }
  if (dt.factory) throw Invalid{};
  return dt;
}

}  // namespace

std::string category_path(const std::string* p) {
  if (p == nullptr || p->empty() || *p == "/") return "/";
  if (p->front() != '/') throw JavaError("java.lang.IllegalArgumentException", "Paths must start with /");
  if (p->back() == '/' && !(p->size() >= 2 && (*p)[p->size() - 2] == '\\')) throw JavaError("java.lang.IllegalArgumentException", "Paths must not end with /");
  if (p->find("//") != std::string::npos) throw JavaError("java.lang.IllegalArgumentException", "Paths must have non-empty elements");
  return *p;
}

std::string type_path(const std::string& category, const std::string& name) { return (category == "/" ? "/" : category + "/") + name; }

std::optional<TypeRef> parse_data_type(Context& ctx, const std::string* name, const std::string& category, int size) {
  if (name == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"String.replaceAll(String, String)\" because \"dataTypeString\" is null");
  TypeRef dt;
  try {
    dt = parse(ctx, *name, category);
  } catch (const Invalid&) {
    return std::nullopt;
  }
  if (size > 0 && size != dt.length) {
    // adjustPointerDataTypes: a pointer, or an array of them, made that size.
    if (dt.kind == TypeRef::Kind::Pointer && dt.target) {
      dt = pointer_to(ctx, *dt.target, size);
    } else if (dt.kind == TypeRef::Kind::Pointer) {
      // new PointerDataType(null, size, dtm): the built-in "pointer" of that size.
      const std::string named = "pointer" + std::to_string(size * 8);
      dt.text = dt.name = dt.display_name = named;
      dt.path_name = "/" + named;
      dt.pointer_bytes = size;
      dt.length = dt.aligned_length = dt.program_length = dt.program_aligned_length = size;
    } else if (dt.kind == TypeRef::Kind::Array && dt.target && dt.target->kind == TypeRef::Kind::Pointer && dt.target->target) {
      if (dt.count == 0) throw JavaError("java.lang.ArithmeticException", "/ by zero");
      const int each = size / dt.count;
      const TypeRef p = pointer_to(ctx, *dt.target->target, each);
      try {
        dt = array_of(p, dt.count, each);
      } catch (const Invalid&) {
        return std::nullopt;
      }
    }
  }
  return dt;
}

TypeRef builtin_ref(Context& ctx, const std::string& name) {
  const auto info = ctx.sink.data_type("/", name);
  if (!info) throw JavaError("java.lang.IllegalStateException", "no built-in data type " + name);
  return from_info(*info);
}

std::optional<TypeRef> find_data_type(Context& ctx, const Event& e) {
  const std::string* name = e.attribute("DATATYPE");
  if (name == nullptr) name = e.attribute("DATATYPE_NAME");
  const std::string category = category_path(e.attribute("DATATYPE_NAMESPACE"));
  const int size = e.has("SIZE") ? parse_int(e.attribute("SIZE")) : -1;
  auto dt = parse_data_type(ctx, name, category, size);
  if (dt || name == nullptr) return dt;
  // addForeignTypedefIfNeeded: another tool's names, as typedefs in the root.
  const std::string& n = *name;
  const std::size_t star = n.find('*');
  std::size_t bracket = n.find('[');
  std::string base = trimmed(n);
  if (bracket == std::string::npos || (star != std::string::npos && bracket > star)) bracket = star;
  if (bracket != std::string::npos && bracket > 0) base = trimmed(std::string_view(n).substr(0, bracket));
  static constexpr std::array<std::pair<std::string_view, std::string_view>, 6> kForeign{{{"ascii", "char"},
                                                                                         {"string1", "PascalString255"},
                                                                                         {"string2", "PascalString"},
                                                                                         {"unicode2", "PascalUnicode"},
                                                                                         {"tbyte", "longdouble"},
                                                                                         {"3byte", "uint3"}}};
  const auto it = std::ranges::find(kForeign, std::string_view(base), &std::pair<std::string_view, std::string_view>::first);
  if (it == kForeign.end()) return std::nullopt;
  if (const auto there = ctx.sink.data_type("/", base); there && there->kind != TypeRef::Kind::Builtin) return std::nullopt;
  const TypeRef ours = builtin_ref(ctx, std::string(it->second));
  if (ours.dynamic) throw JavaError("java.lang.IllegalArgumentException", "TypeDef data type may not be a Dynamic data type: " + ours.name);
  ctx.apply("type_define", {{"kind", Value::text("typedef")}, {"path", Value::text("/" + base)}, {"type", Value::text(ours.text)}});
  return parse_data_type(ctx, name, category, size);
}

}  // namespace geryon::loaders::xml
