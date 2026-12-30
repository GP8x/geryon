#include "geryon/export/c_helpers.hh"

#include <algorithm>
#include <cstdio>
#include <vector>

namespace geryon::exporting {

namespace {

using Kind = CHelper::Kind;

/// Ghidra's built-in types by name, as C: what a types header written from the program's own
/// built-ins may not have (the decompiler names core types the program never used).
struct Builtin {
  std::string_view name, c;
};
constexpr Builtin kBuiltins[] = {
    {"undefined", "unsigned char"},     {"undefined1", "unsigned char"},     {"undefined2", "unsigned short"},
    {"undefined3", "unsigned int"},     {"undefined4", "unsigned int"},      {"undefined5", "unsigned long long"},
    {"undefined6", "unsigned long long"}, {"undefined7", "unsigned long long"}, {"undefined8", "unsigned long long"},
    {"byte", "unsigned char"},          {"sbyte", "signed char"},            {"word", "unsigned short"},
    {"sword", "short"},                 {"dword", "unsigned int"},           {"sdword", "int"},
    {"qword", "unsigned long long"},    {"sqword", "long long"},             {"uchar", "unsigned char"},
    {"schar", "signed char"},           {"ushort", "unsigned short"},        {"uint", "unsigned int"},
    {"ulong", "unsigned long"},         {"ulonglong", "unsigned long long"}, {"longlong", "long long"},
    {"uint3", "unsigned int"},          {"uint5", "unsigned long long"},     {"uint6", "unsigned long long"},
    {"uint7", "unsigned long long"},    {"int3", "int"},                     {"int5", "long long"},
    {"int6", "long long"},              {"int7", "long long"},               {"float4", "float"},
    {"float8", "double"},               {"float10", "long double"},          {"float16", "long double"},
    {"longdouble", "long double"},      {"wchar16", "unsigned short"},       {"wchar32", "unsigned int"},
    {"pointer", "void *"},
};

const Builtin* builtin(std::string_view name) {
  for (const Builtin& b : kBuiltins) {
    if (b.name == name) return &b;
  }
  return nullptr;
}

/// The digits after `prefix` in `name`, or none.
std::optional<std::string_view> digits_after(std::string_view name, std::string_view prefix) {
  if (!name.starts_with(prefix) || name.size() == prefix.size()) return std::nullopt;
  const std::string_view d = name.substr(prefix.size());
  if (!std::ranges::all_of(d, [](char c) { return c >= '0' && c <= '9'; })) return std::nullopt;
  return d;
}

int number(std::string_view d) {
  int n = 0;
  for (const char c : d) n = n * 10 + (c - '0');
  return n;
}

/// A pair of sizes from the op where it's known, else from two digits.
std::optional<std::pair<int, int>> two_sizes(std::string_view d, int a, int b) {
  if (a > 0 && b > 0) {
    if (std::to_string(a) + std::to_string(b) != d) return std::nullopt;
    return std::pair{a, b};
  }
  if (d.size() != 2) return std::nullopt;  // CONCAT106: 10 and 6, or 1 and 06
  return std::pair{d[0] - '0', d[1] - '0'};
}

std::string_view unsigned_type(int n) {
  if (n <= 1) return "gy_u8";
  if (n <= 2) return "gy_u16";
  if (n <= 4) return "gy_u32";
  if (n <= 8) return "gy_u64";
  return "gy_u128";
}

std::string_view signed_type(int n) {
  if (n <= 1) return "gy_s8";
  if (n <= 2) return "gy_s16";
  if (n <= 4) return "gy_s32";
  if (n <= 8) return "gy_s64";
  return "gy_s128";
}

int bits_of(int n) {
  if (n <= 1) return 8;
  if (n <= 2) return 16;
  if (n <= 4) return 32;
  if (n <= 8) return 64;
  return 128;
}

/// The mask of an n-byte value in its type, or nothing where the type is n bytes.
std::string mask_of(int n) {
  if (8 * n == bits_of(n)) return {};
  if (n < 8) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "0x%llxULL", static_cast<unsigned long long>((1ULL << (8 * n)) - 1));
    return buf;
  }
  return "(((gy_u128)1 << " + std::to_string(8 * n) + ") - 1)";
}

/// `x` as an n-byte unsigned value.
std::string value_of(int n, std::string_view x) {
  std::string v = "(" + std::string(unsigned_type(n)) + ")(" + std::string(x) + ")";
  const std::string mask = mask_of(n);
  return mask.empty() ? v : "(" + v + " & " + mask + ")";
}

bool sized(int n) { return n >= 1 && n <= 16; }

struct Writer {
  bool cpp = false;
  std::string out;

  void line(std::string_view s = {}) {
    out += s;
    out += '\n';
  }
  void comment(std::string_view s) {
    if (cpp) {
      line("// " + std::string(s));
    } else {
      line("/* " + std::string(s) + " */");
    }
  }
};

}  // namespace

std::optional<CHelper> c_helper(std::string_view name, std::array<int, 3> sizes) {
  const auto [in0, in1, out] = sizes;
  const auto make = [&](Kind k, int a = 0, int b = 0) { return CHelper{k, std::string(name), a, b}; };
  if (auto d = digits_after(name, "CONCAT")) {
    if (auto ab = two_sizes(*d, in0, in1)) return make(Kind::Concat, ab->first, ab->second);
    return std::nullopt;
  }
  // SUB, SEXT and the rest before the shorter names they start like (SCARRY, SBORROW).
  for (const auto& [prefix, kind] : {std::pair{std::string_view("SUB"), Kind::Sub}, {"ZEXT", Kind::Zext}, {"SEXT", Kind::Sext}}) {
    if (auto d = digits_after(name, prefix)) {
      if (auto ab = two_sizes(*d, in0, out)) return make(kind, ab->first, ab->second);
      return std::nullopt;
    }
  }
  for (const auto& [prefix, kind] : {std::pair{std::string_view("CARRY"), Kind::Carry}, {"SCARRY", Kind::Scarry}, {"SBORROW", Kind::Sborrow}}) {
    if (auto d = digits_after(name, prefix)) {
      const int n = in0 > 0 ? in0 : number(*d);
      if (std::to_string(n) != *d) return std::nullopt;
      return make(kind, n);
    }
  }
  static constexpr std::pair<std::string_view, Kind> kNamed[] = {
      {"POPCOUNT", Kind::Popcount}, {"LZCOUNT", Kind::Lzcount},   {"ABS", Kind::FloatAbs},     {"SQRT", Kind::FloatSqrt},
      {"CEIL", Kind::FloatCeil},    {"FLOOR", Kind::FloatFloor}, {"ROUND", Kind::FloatRound}, {"TRUNC", Kind::FloatTrunc},
      {"halt_baddata", Kind::HaltBaddata}, {"INFINITY", Kind::Infinity},
  };
  for (const auto& [n, kind] : kNamed) {
    if (name == n) return make(kind);
  }
  // NAN is the test of a float when it's an op's, the value otherwise.
  if (name == "NAN") return make(in0 > 0 ? Kind::FloatNan : Kind::NanValue);
  for (const std::string_view prefix : {"unkbyte", "unkuint", "unkint", "unkfloat"}) {
    if (auto d = digits_after(name, prefix)) {
      if ((*d)[0] == '0') return std::nullopt;
      return make(Kind::MadeType, number(*d));
    }
  }
  if (name == "BADSPACEBASE") return make(Kind::MadeType);
  if (builtin(name) != nullptr || name == "bool" || name == "code") return make(Kind::Builtin);
  return std::nullopt;
}

std::string c_helper_definitions(const std::set<CHelper>& used, const std::set<std::string, std::less<>>& defined, bool cpp_comments) {
  std::vector<const CHelper*> wanted;
  for (const CHelper& h : used) {
    if (!defined.contains(h.name)) wanted.push_back(&h);
  }
  if (wanted.empty()) return {};
  const auto has = [&](auto pred) { return std::ranges::any_of(wanted, [&](const CHelper* h) { return pred(*h); }); };
  // Whatever goes past 8 bytes needs the compiler's 128-bit integers.
  const auto wide = [](const CHelper& h) {
    switch (h.kind) {
      case Kind::Concat: return h.a + h.b > 8;
      case Kind::Sub:
      case Kind::Zext:
      case Kind::Sext: return h.a > 8 || h.b > 8;
      case Kind::Carry:
      case Kind::Scarry:
      case Kind::Sborrow: return h.a > 8;
      case Kind::MadeType: return h.a > 8 && !h.name.starts_with("unkfloat");
      default: return false;
    }
  };
  const auto integers = [](const CHelper& h) {
    switch (h.kind) {
      case Kind::Builtin:
      case Kind::FloatNan:
      case Kind::FloatAbs:
      case Kind::FloatSqrt:
      case Kind::FloatCeil:
      case Kind::FloatFloor:
      case Kind::FloatRound:
      case Kind::Infinity:
      case Kind::NanValue:
      case Kind::HaltBaddata:
      case Kind::Convention: return false;
      case Kind::MadeType: return !h.name.starts_with("unkfloat") && h.name != "BADSPACEBASE";
      default: return true;
    }
  };

  Writer w{cpp_comments, {}};
  w.comment("What the decompiler writes that C doesn't define (Geryon). The helpers take integers:");
  w.comment("a float's or a structure's bits aren't reinterpreted.");
  if (has(integers) || has(wide)) {
    w.line("typedef unsigned char gy_u8;");
    w.line("typedef signed char gy_s8;");
    w.line("typedef unsigned short gy_u16;");
    w.line("typedef short gy_s16;");
    w.line("typedef unsigned int gy_u32;");
    w.line("typedef int gy_s32;");
    w.line("typedef unsigned long long gy_u64;");
    w.line("typedef long long gy_s64;");
  }
  if (has(wide)) {
    w.line("#if defined(__SIZEOF_INT128__)");
    w.line("#define GY_INT128 1");
    w.line("typedef unsigned __int128 gy_u128;");
    w.line("typedef __int128 gy_s128;");
    w.line("#endif");
  }
  w.line();

  // Types first: the helpers and the prototypes after them use them.
  for (const CHelper* h : wanted) {
    if (h->kind == Kind::Builtin) {
      if (h->name == "bool") {
        w.line("#if !defined(__cplusplus) && (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L)");
        w.line("#include <stdbool.h>");
        w.line("#endif");
      } else if (h->name == "code") {
        w.line("typedef void code();");
      } else if (const Builtin* b = builtin(h->name)) {
        w.line("typedef " + std::string(b->c) + " " + h->name + ";");
      }
    } else if (h->kind == Kind::MadeType) {
      const int n = h->a;
      if (h->name == "BADSPACEBASE") {
        w.line("typedef void BADSPACEBASE;");
      } else if (h->name.starts_with("unkfloat")) {
        w.line(std::string("typedef ") + (n <= 4 ? "float " : n <= 8 ? "double " : "long double ") + h->name + ";");
      } else {
        const bool is_signed = h->name.starts_with("unkint");
        const std::string bytes = "typedef struct { unsigned char bytes[" + std::to_string(n) + "]; } " + h->name + ";";
        if (n <= 8) {
          w.line("typedef " + std::string(is_signed ? signed_type(n) : unsigned_type(n)) + " " + h->name + ";");
        } else if (n <= 16) {
          w.line("#ifdef GY_INT128");
          w.line("typedef " + std::string(is_signed ? "gy_s128 " : "gy_u128 ") + h->name + ";");
          w.line("#else");
          w.line(bytes);
          w.line("#endif");
        } else {
          w.line(bytes);
        }
      }
    }
  }

  std::vector<std::string> unwritten;
  std::vector<std::string> math;  // the C library's functions the float helpers call
  bool in_wide = false;  // inside an #ifdef GY_INT128
  const bool nan_value = has([](const CHelper& h) { return h.kind == Kind::NanValue; });
  for (const CHelper* h : wanted) {
    const int a = h->a, b = h->b;
    std::string text;
    switch (h->kind) {
      case Kind::Concat: {
        const int t = a + b;
        if (!sized(a) || !sized(b) || t > 16) {
          unwritten.push_back(h->name);
          break;
        }
        const std::string to(unsigned_type(t));
        text = "#define " + h->name + "(x, y) (((" + to + ")" + value_of(a, "x") + " << " + std::to_string(8 * b) + ") | (" + to + ")" + value_of(b, "y") + ")";
        break;
      }
      case Kind::Sub: {
        if (!sized(a) || !sized(b)) {
          unwritten.push_back(h->name);
          break;
        }
        text = "#define " + h->name + "(x, o) (" + value_of(b, "(" + std::string(unsigned_type(a)) + ")(x) >> (8 * (o))") + ")";
        break;
      }
      case Kind::Zext:
        if (!sized(a) || !sized(b)) {
          unwritten.push_back(h->name);
          break;
        }
        text = "#define " + h->name + "(x) ((" + std::string(unsigned_type(b)) + ")" + value_of(a, "x") + ")";
        break;
      case Kind::Sext: {
        if (!sized(a) || !sized(b)) {
          unwritten.push_back(h->name);
          break;
        }
        const std::string to(signed_type(b));
        if (8 * a == bits_of(a)) {
          text = "#define " + h->name + "(x) ((" + to + ")(" + std::string(signed_type(a)) + ")(x))";
        } else {
          const std::string shift = std::to_string(bits_of(a) - 8 * a);
          text = "#define " + h->name + "(x) ((" + to + ")((" + std::string(signed_type(a)) + ")((" + std::string(unsigned_type(a)) + ")(x) << " + shift + ") >> " + shift + "))";
        }
        break;
      }
      case Kind::Carry:
      case Kind::Scarry:
      case Kind::Sborrow: {
        if (!sized(a)) {
          unwritten.push_back(h->name);
          break;
        }
        const std::string u(unsigned_type(a));
        const std::string head = "static inline int " + h->name + "(" + u + " x, " + u + " y) { ";
        const std::string top = "((" + u + ")1 << " + std::to_string(8 * a - 1) + ")";
        if (h->kind == Kind::Carry) {
          const std::string mask = mask_of(a);
          if (mask.empty()) {
            text = head + "return (" + u + ")(x + y) < x; }";
          } else {
            text = head + "return (int)((((x & " + mask + ") + (y & " + mask + ")) >> " + std::to_string(8 * a) + ") & 1); }";
          }
        } else if (h->kind == Kind::Scarry) {
          text = head + u + " r = (" + u + ")(x + y); return ((x ^ r) & (y ^ r) & " + top + ") != 0; }";
        } else {
          text = head + u + " r = (" + u + ")(x - y); return ((x ^ y) & (x ^ r) & " + top + ") != 0; }";
        }
        break;
      }
      case Kind::Popcount:
        text = "static inline int gy_popcount(gy_u64 x) { int n = 0; for (; x != 0; x &= x - 1) ++n; return n; }\n#define POPCOUNT(x) gy_popcount((gy_u64)(x))";
        break;
      case Kind::Lzcount:
        text = "static inline int gy_lzcount(gy_u64 x, int bits) { int n = 0; while (n < bits && ((x >> (bits - 1 - n)) & 1) == 0) ++n; return n; }\n"
               "#define LZCOUNT(x) gy_lzcount((gy_u64)(x), (int)(8 * sizeof(x)))";
        break;
      case Kind::FloatNan:
        if (nan_value) {
          unwritten.push_back("NAN(x), as the value NAN is used too");
          break;
        }
        text = "#ifndef NAN\n#define NAN(x) ((x) != (x))\n#endif";
        break;
      case Kind::NanValue: text = "#ifndef NAN\n#define NAN (0.0 / 0.0)\n#endif"; break;
      case Kind::Infinity: text = "#ifndef INFINITY\n#define INFINITY (1.0 / 0.0)\n#endif"; break;
      case Kind::FloatAbs: text = "#define ABS(x) ((x) < 0 ? -(x) : (x))"; break;
      case Kind::FloatSqrt:
      case Kind::FloatCeil:
      case Kind::FloatFloor:
      case Kind::FloatRound: {
        std::string lower = h->name;
        for (char& c : lower) c = static_cast<char>(c - 'A' + 'a');
        math.push_back(lower);
        text = "#define " + h->name + "(x) " + lower + "(x)";
        break;
      }
      case Kind::FloatTrunc: text = "#define TRUNC(x) ((gy_s64)(x))"; break;
      case Kind::HaltBaddata: text = "void halt_baddata(void);"; break;
      case Kind::Convention: text = "#ifndef " + h->name + "\n#define " + h->name + "\n#endif"; break;
      case Kind::MadeType:
      case Kind::Builtin: break;
    }
    if (text.empty()) continue;
    if (wide(*h) != in_wide) {
      w.line(in_wide ? "#endif" : "#ifdef GY_INT128");
      in_wide = !in_wide;
    }
    w.line(text);
  }
  if (in_wide) w.line("#endif");
  // The C library's, declared rather than included: <math.h> would define NAN and INFINITY too.
  for (const std::string& f : math) w.line("double " + f + "(double);");
  for (const std::string& name : unwritten) w.comment("Not defined, as C has no integer that wide or the sizes aren't known: " + name);
  w.line();
  return std::move(w.out);
}

}  // namespace geryon::exporting
