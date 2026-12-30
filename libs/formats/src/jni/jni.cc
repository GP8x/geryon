// JNI names and descriptors, and the native methods of DEX and class files: see
// geryon/formats/jni.hh.

#include "geryon/formats/jni.hh"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <map>
#include <string>
#include <utility>

namespace geryon::formats::jni {

namespace {

/// A UTF-16 unit as modified UTF-8 (a surrogate on its own, as class files and DEX hold one).
void append_unit(std::string& out, unsigned unit) {
  if (unit != 0 && unit < 0x80) {
    out += static_cast<char>(unit);
  } else if (unit < 0x800) {
    out += static_cast<char>(0xc0 | (unit >> 6));
    out += static_cast<char>(0x80 | (unit & 0x3f));
  } else {
    out += static_cast<char>(0xe0 | (unit >> 12));
    out += static_cast<char>(0x80 | ((unit >> 6) & 0x3f));
    out += static_cast<char>(0x80 | (unit & 0x3f));
  }
}

bool is_hex(char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; }

}  // namespace

std::optional<NativeName> demangle(std::string_view symbol) {
  if (!symbol.starts_with("Java_")) return std::nullopt;
  const std::string_view s = symbol.substr(5);
  // The pieces between bare underscores; two bare ones in a row start an overload's arguments.
  std::vector<std::string> pieces(1);
  std::optional<std::size_t> overload;  ///< the piece the arguments start at
  bool after_separator = false;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    if (c != '_') {
      pieces.back() += c;
      after_separator = false;
      continue;
    }
    const char next = i + 1 < s.size() ? s[i + 1] : '\0';
    if (next == '1' || next == '2' || next == '3') {
      pieces.back() += next == '1' ? '_' : next == '2' ? ';' : '[';
      ++i;
      after_separator = false;
      continue;
    }
    if (next == '0') {
      if (i + 6 > s.size()) return std::nullopt;
      const std::string_view hex = s.substr(i + 2, 4);
      if (!std::ranges::all_of(hex, is_hex)) return std::nullopt;
      append_unit(pieces.back(), static_cast<unsigned>(std::stoul(std::string(hex), nullptr, 16)));
      i += 5;
      after_separator = false;
      continue;
    }
    if (after_separator && !overload) {
      overload = pieces.size() - 1;  // the empty piece the first of the two opened
      after_separator = false;
      continue;
    }
    pieces.emplace_back();
    after_separator = true;
  }
  const std::size_t name_end = overload ? *overload : pieces.size();
  if (name_end < 2) return std::nullopt;  // a class and a method at least
  NativeName out;
  for (std::size_t i = 0; i + 1 < name_end; ++i) {
    if (pieces[i].empty()) return std::nullopt;
    out.class_name += (i == 0 ? "" : ".") + pieces[i];
  }
  out.method = pieces[name_end - 1];
  if (out.method.empty()) return std::nullopt;
  if (overload) {
    std::string args;
    for (std::size_t i = *overload; i < pieces.size(); ++i) args += (i == *overload ? "" : "/") + pieces[i];
    out.arguments = std::move(args);
  }
  return out;
}

namespace {

std::optional<Type> one_type(std::string_view d, std::size_t& at) {
  if (at >= d.size()) return std::nullopt;
  switch (d[at++]) {
    case 'Z': return Type{"jboolean", "boolean"};
    case 'B': return Type{"jbyte", "byte"};
    case 'C': return Type{"jchar", "char"};
    case 'S': return Type{"jshort", "short"};
    case 'I': return Type{"jint", "int"};
    case 'J': return Type{"jlong", "long"};
    case 'F': return Type{"jfloat", "float"};
    case 'D': return Type{"jdouble", "double"};
    case 'V': return Type{"void", "void"};
    case 'L': {
      const std::size_t end = d.find(';', at);
      if (end == std::string_view::npos || end == at) return std::nullopt;
      std::string java(d.substr(at, end - at));
      at = end + 1;
      std::ranges::replace(java, '/', '.');
      const char* jni = java == "java.lang.String" ? "jstring" : java == "java.lang.Class" ? "jclass" : java == "java.lang.Throwable" ? "jthrowable" : "jobject";
      return Type{jni, java};
    }
    case '[': {
      auto element = one_type(d, at);
      if (!element || element->jni == "void") return std::nullopt;
      // A primitive's array has a type of its own; an array of anything else is jobjectArray.
      static const std::map<std::string, std::string, std::less<>> arrays = {{"jboolean", "jbooleanArray"}, {"jbyte", "jbyteArray"}, {"jchar", "jcharArray"},
                                                                             {"jshort", "jshortArray"},     {"jint", "jintArray"},   {"jlong", "jlongArray"},
                                                                             {"jfloat", "jfloatArray"},     {"jdouble", "jdoubleArray"}};
      const auto it = arrays.find(element->jni);
      return Type{it != arrays.end() ? it->second : std::string("jobjectArray"), element->java + "[]"};
    }
    default: return std::nullopt;
  }
}

}  // namespace

std::optional<Method> parse_descriptor(std::string_view d, bool arguments_only) {
  Method out;
  std::size_t at = 0;
  if (!arguments_only) {
    if (d.empty() || d[0] != '(') return std::nullopt;
    at = 1;
  }
  while (at < d.size() && d[at] != ')') {
    auto t = one_type(d, at);
    if (!t || t->jni == "void") return std::nullopt;
    out.parameters.push_back(std::move(*t));
  }
  if (arguments_only) {
    if (at != d.size()) return std::nullopt;
    return out;
  }
  if (at >= d.size()) return std::nullopt;
  ++at;
  auto r = one_type(d, at);
  if (!r || at != d.size()) return std::nullopt;
  out.result = std::move(*r);
  return out;
}

// ---- Class and DEX files: their native methods ----

namespace {

constexpr std::uint32_t kAccStatic = 0x8;
constexpr std::uint32_t kAccNative = 0x100;

/// Reading past the end.
struct Cut {};

class Bytes {
 public:
  explicit Bytes(std::span<const std::byte> b) : b_(b) {}
  [[nodiscard]] std::size_t size() const { return b_.size(); }
  [[nodiscard]] std::uint8_t u8(std::size_t at) const {
    if (at >= b_.size()) throw Cut{};
    return static_cast<std::uint8_t>(b_[at]);
  }
  [[nodiscard]] std::uint32_t le(std::size_t at, int n) const {
    std::uint32_t v = 0;
    for (int i = 0; i < n; ++i) v |= static_cast<std::uint32_t>(u8(at + static_cast<std::size_t>(i))) << (8 * i);
    return v;
  }
  [[nodiscard]] std::uint32_t be(std::size_t at, int n) const {
    std::uint32_t v = 0;
    for (int i = 0; i < n; ++i) v = (v << 8) | u8(at + static_cast<std::size_t>(i));
    return v;
  }
  [[nodiscard]] std::uint32_t uleb(std::size_t& at) const {
    std::uint32_t v = 0;
    for (int shift = 0; shift < 35; shift += 7) {
      const std::uint8_t b = u8(at++);
      v |= static_cast<std::uint32_t>(b & 0x7f) << shift;
      if ((b & 0x80) == 0) return v;
    }
    throw Cut{};
  }
  [[nodiscard]] std::string text(std::size_t at, std::size_t n) const {
    if (at > b_.size() || n > b_.size() - at) throw Cut{};
    return {reinterpret_cast<const char*>(b_.data() + at), n};
  }
  [[nodiscard]] std::string c_string(std::size_t at) const {
    std::size_t end = at;
    while (u8(end) != 0) ++end;
    return text(at, end - at);
  }

 private:
  std::span<const std::byte> b_;
};

/// "Lcom/example/Foo;" as "com.example.Foo".
std::optional<std::string> class_of(const std::string& descriptor) {
  if (descriptor.size() < 3 || descriptor.front() != 'L' || descriptor.back() != ';') return std::nullopt;
  std::string out = descriptor.substr(1, descriptor.size() - 2);
  std::ranges::replace(out, '/', '.');
  return out;
}

}  // namespace

Result<std::vector<Declared>> dex_natives(std::span<const std::byte> bytes) {
  const Bytes b(bytes);
  try {
    if (b.size() < 0x70 || b.text(0, 4) != std::string("dex\n", 4) || b.u8(7) != 0) return fail(Errc::Parse, "not a DEX file");
    if (b.le(0x28, 4) != 0x12345678) return fail(Errc::Unsupported, "a big-endian DEX file");
    const std::uint32_t string_ids = b.le(0x3c, 4), type_ids = b.le(0x44, 4), proto_ids = b.le(0x4c, 4), method_ids = b.le(0x5c, 4);
    const std::uint32_t type_count = b.le(0x40, 4), class_count = b.le(0x60, 4), class_defs = b.le(0x64, 4);
    const auto string_at = [&](std::uint32_t index) {
      std::size_t at = b.le(string_ids + 4 * static_cast<std::size_t>(index), 4);
      (void)b.uleb(at);  // its length in UTF-16 units
      return b.c_string(at);
    };
    const auto type_at = [&](std::uint32_t index) {
      if (index >= type_count) throw Cut{};
      return string_at(b.le(type_ids + 4 * static_cast<std::size_t>(index), 4));
    };
    std::vector<Declared> out;
    for (std::uint32_t c = 0; c < class_count; ++c) {
      const std::size_t def = class_defs + 32 * static_cast<std::size_t>(c);
      std::size_t at = b.le(def + 24, 4);  // class_data_off
      if (at == 0) continue;
      const auto class_name = class_of(type_at(b.le(def, 4)));
      if (!class_name) continue;
      const std::uint32_t static_fields = b.uleb(at), instance_fields = b.uleb(at), direct = b.uleb(at), virtuals = b.uleb(at);
      for (std::uint64_t f = 0; f < static_cast<std::uint64_t>(static_fields) + instance_fields; ++f) {
        (void)b.uleb(at);
        (void)b.uleb(at);
      }
      for (const std::uint32_t count : {direct, virtuals}) {
        std::uint32_t index = 0;
        for (std::uint32_t m = 0; m < count; ++m) {
          index += b.uleb(at);
          const std::uint32_t flags = b.uleb(at);
          (void)b.uleb(at);  // code_off
          if ((flags & kAccNative) == 0) continue;
          const std::size_t method = method_ids + 8 * static_cast<std::size_t>(index);
          const std::size_t proto = proto_ids + 12 * static_cast<std::size_t>(b.le(method + 2, 2));
          std::string descriptor = "(";
          if (const std::uint32_t list = b.le(proto + 8, 4); list != 0) {
            const std::uint32_t n = b.le(list, 4);
            for (std::uint32_t p = 0; p < n; ++p) descriptor += type_at(b.le(list + 4 + 2 * static_cast<std::size_t>(p), 2));
          }
          descriptor += ")" + type_at(b.le(proto + 4, 4));
          out.push_back({*class_name, string_at(b.le(method + 4, 4)), std::move(descriptor), (flags & kAccStatic) != 0});
        }
      }
    }
    return out;
  } catch (const Cut&) {
    return fail(Errc::Parse, "a DEX file cut short");
  }
}

Result<std::vector<Declared>> class_natives(std::span<const std::byte> bytes) {
  const Bytes b(bytes);
  try {
    if (b.be(0, 4) != 0xcafebabe) return fail(Errc::Parse, "not a class file");
    const std::uint32_t count = b.be(8, 2);
    std::vector<std::optional<std::string>> utf8(count);
    std::vector<std::uint32_t> class_names(count, 0);
    std::size_t at = 10;
    for (std::uint32_t i = 1; i < count; ++i) {
      const std::uint8_t tag = b.u8(at++);
      switch (tag) {
        case 1: {
          const std::uint32_t n = b.be(at, 2);
          utf8[i] = b.text(at + 2, n);
          at += 2 + n;
          break;
        }
        case 7: class_names[i] = b.be(at, 2), at += 2; break;
        case 8: case 16: case 19: case 20: at += 2; break;
        case 15: at += 3; break;
        case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18: at += 4; break;
        case 5: case 6: at += 8, ++i; break;  // two entries
        default: return fail(Errc::Parse, "a class file's constant " + std::to_string(tag));
      }
    }
    const auto utf8_at = [&](std::uint32_t index) -> const std::string& {
      if (index >= count || !utf8[index]) throw Cut{};
      return *utf8[index];
    };
    const std::uint32_t this_class = b.be(at + 2, 2);
    if (this_class >= count) throw Cut{};
    std::string class_name = utf8_at(class_names[this_class]);
    std::ranges::replace(class_name, '/', '.');
    at += 6;
    at += 2 + 2 * static_cast<std::size_t>(b.be(at, 2));  // interfaces
    const auto skip_attributes = [&] {
      const std::uint32_t n = b.be(at, 2);
      at += 2;
      for (std::uint32_t a = 0; a < n; ++a) at += 6 + static_cast<std::size_t>(b.be(at + 2, 4));
    };
    const std::uint32_t fields = b.be(at, 2);
    at += 2;
    for (std::uint32_t f = 0; f < fields; ++f) {
      at += 6;
      skip_attributes();
    }
    std::vector<Declared> out;
    const std::uint32_t methods = b.be(at, 2);
    at += 2;
    for (std::uint32_t m = 0; m < methods; ++m) {
      const std::uint32_t flags = b.be(at, 2), name = b.be(at + 2, 2), descriptor = b.be(at + 4, 2);
      at += 6;
      skip_attributes();
      if ((flags & kAccNative) != 0) out.push_back({class_name, utf8_at(name), utf8_at(descriptor), (flags & kAccStatic) != 0});
    }
    return out;
  } catch (const Cut&) {
    return fail(Errc::Parse, "a class file cut short");
  }
}

}  // namespace geryon::formats::jni
