#include "parser.hh"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <initializer_list>
#include <limits>
#include <map>
#include <set>
#include <unordered_map>
#include <utility>

namespace geryon::cparse::c17 {

namespace {

/// Thrown once an error is reported: the declaration (or statement) it's in is skipped.
struct SyntaxError {};

enum Storage : unsigned { kTypedef = 1, kExtern = 2, kStatic = 4, kAuto = 8, kRegister = 16, kThread = 32 };

/// What attributes say of a declaration or type (GNU's __attribute__, MSVC's __declspec, C2x's
/// [[…]], _Alignas).
struct Attrs {
  int aligned = 0;
  bool packed = false;
  std::string mode;
  int vector_size = 0;
  bool noreturn = false;
  std::string convention;
  int ms_struct = 0;  ///< 1 ms_struct, -1 gcc_struct

  void merge(const Attrs& o) {
    aligned = std::max(aligned, o.aligned);
    packed = packed || o.packed;
    if (!o.mode.empty()) mode = o.mode;
    if (o.vector_size != 0) vector_size = o.vector_size;
    noreturn = noreturn || o.noreturn;
    if (!o.convention.empty()) convention = o.convention;
    if (o.ms_struct != 0) ms_struct = o.ms_struct;
  }
};

/// A constant's value: an integer as its type's bits (sign- or zero-extended), or a float.
struct Value {
  bool is_float = false;
  std::int64_t i = 0;
  double f = 0;
};

/// An expression as far as the parse needs it: its type, and its value where it's a constant.
struct Operand {
  CTypePtr type;
  std::optional<Value> value;
  bool lvalue = false;
  /// An lvalue's address where it's a constant: offsetof's idiom, &((T *)0)->m.
  std::optional<std::int64_t> address;
  bool string = false;
};

struct Symbol {
  enum class Kind : std::uint8_t { Typedef, Object, Function, EnumConst };
  Kind kind = Kind::Object;
  CTypePtr type;
  std::int64_t value = 0;
  /// Its declaration had an error: declaring it again isn't one too (clang's invalid declarations).
  bool invalid = false;
};

struct Scope {
  std::unordered_map<std::string, Symbol> names;
  std::unordered_map<std::string, CTypePtr> tags;
  bool prototype = false;  ///< a function prototype's parameters
};

/// A declarator's suffix, applied innermost first: "[n]" or "(params)".
struct Suffix {
  bool function = false;
  std::int64_t count = -1;
  std::vector<Param> params;
  bool variadic = false;
  bool prototype = true;
  int number = 0;  ///< the function's _func_N
  int file = -1;
  std::vector<std::string> identifiers;  ///< a K&R identifier list
};

struct Declared {
  std::string name;
  Token at;
  CTypePtr type;
  Attrs attrs;
  std::vector<std::string> identifiers;  ///< a K&R definition's parameter names
  bool kr = false;
};

enum class DeclKind : std::uint8_t { Normal, Member, Param, Abstract };

const std::set<std::string, std::less<>>& type_keywords() {
  static const std::set<std::string, std::less<>> k = {
      "void", "char", "short", "int", "long", "float", "double", "signed", "__signed", "__signed__", "unsigned", "_Bool",
      "_Complex", "__complex", "__complex__", "_Imaginary", "__int128", "_Float16",
      "_Float32", "_Float64", "_Float128", "_Float32x", "_Float64x", "__float128", "__float80", "__ibm128", "__fp16", "__bf16",
      "struct", "union", "enum", "typeof", "__typeof", "__typeof__", "typeof_unqual", "__typeof_unqual__", "_BitInt",
      "__auto_type", "_Decimal32", "_Decimal64", "_Decimal128"};
  return k;
}

const std::set<std::string, std::less<>>& qualifier_keywords() {
  static const std::set<std::string, std::less<>> k = {
      "const", "__const", "__const__", "volatile", "__volatile", "__volatile__", "restrict", "__restrict", "__restrict__",
      "_Nonnull", "_Nullable", "_Null_unspecified", "_Nullable_result", "__kindof", "__strong", "__weak", "__autoreleasing",
      "__unsafe_unretained", "__single", "__indexable", "__bidi_indexable", "__unsafe_indexable"};
  return k;
}

/// MSVC's keywords, which are only where its rules are (under MSVC's predefined sets).
const std::set<std::string, std::less<>>& ms_qualifier_keywords() {
  static const std::set<std::string, std::less<>> k = {"__unaligned", "__ptr32", "__ptr64", "__sptr", "__uptr", "__w64", "__near", "__far", "_near", "_far"};
  return k;
}
const std::set<std::string, std::less<>>& ms_type_keywords() {
  static const std::set<std::string, std::less<>> k = {"__int64", "__int32", "__int16", "__int8"};
  return k;
}

const std::set<std::string, std::less<>>& function_keywords() {
  static const std::set<std::string, std::less<>> k = {"inline", "__inline", "__inline__", "_Noreturn"};
  return k;
}

const std::map<std::string, std::string, std::less<>>& convention_keywords() {
  static const std::map<std::string, std::string, std::less<>> k = {
      {"__cdecl", "__cdecl"},       {"_cdecl", "__cdecl"},       {"__stdcall", "__stdcall"}, {"_stdcall", "__stdcall"},
      {"__fastcall", "__fastcall"}, {"_fastcall", "__fastcall"}, {"__thiscall", "__thiscall"}, {"__vectorcall", "__vectorcall"},
      {"__pascal", "__pascal"},     {"_pascal", "__pascal"},     {"__clrcall", ""},          {"__regcall", ""},
      {"__syscall", ""}};
  return k;
}

const std::set<std::string, std::less<>>& storage_keywords() {
  static const std::set<std::string, std::less<>> k = {"typedef", "extern", "static", "auto", "register", "_Thread_local", "__thread",
                                                        "__private_extern__"};
  return k;
}

/// The names GCC and Clang know as types without a declaration.
const std::map<std::string, CK, std::less<>>& builtin_typedefs() {
  static const std::map<std::string, CK, std::less<>> k = {
      {"__builtin_va_list", CK::VaList}, {"__int128_t", CK::Int128}, {"__uint128_t", CK::UInt128}, {"__builtin_ms_va_list", CK::VaList}};
  return k;
}

/// Prefixes of the compilers' built-in functions, which need no declaration.
bool builtin_function(std::string_view name) {
  static constexpr std::string_view kPrefixes[] = {"__builtin_", "__sync_", "__atomic_", "__c11_atomic_", "__arm_", "__aarch64_",
                                                   "__nvvm_", "__opencl_", "__hip_", "__scoped_atomic_"};
  return std::ranges::any_of(kPrefixes, [&](std::string_view p) { return name.starts_with(p); });
}

/// MSVC's intrinsics, which its compiler (and clang for it) knows without a declaration.
bool ms_intrinsic(std::string_view name) {
  static const std::set<std::string, std::less<>> kNames = {
      "__noop", "__debugbreak", "__assume", "__annotation", "_ReturnAddress", "_AddressOfReturnAddress", "__fastfail", "__cpuid",
      "__cpuidex", "__rdtsc", "__rdtscp", "__halt", "__nop", "__int2c", "__getcallerseflags", "_rotl", "_rotr", "_rotl64", "_rotr64",
      "_lrotl", "_lrotr", "_byteswap_ushort", "_byteswap_ulong", "_byteswap_uint64", "__lzcnt", "__lzcnt16", "__lzcnt64", "__popcnt",
      "__popcnt16", "__popcnt64", "_mul128", "_umul128", "__mulh", "__umulh", "__shiftleft128", "__shiftright128", "_abs64",
      "__emul", "__emulu", "__ll_lshift", "__ll_rshift", "__ull_rshift", "_disable", "_enable", "__invlpg", "__wbinvd", "__ud2",
      "__faststorefence", "_mm_pause", "_mm_lfence", "_mm_mfence", "_mm_sfence", "_ReadWriteBarrier", "_ReadBarrier", "_WriteBarrier",
      "__segmentlimit", "__svm_vmrun", "_xgetbv", "_xsetbv", "__vmx_vmread", "__vmx_vmwrite"};
  static constexpr std::string_view kPrefixes[] = {"_Interlocked", "_interlocked", "__read", "__write", "_BitScan", "_bittest", "__stos",
                                                   "__movs", "__inbyte", "__inword", "__indword", "__outbyte", "__outword", "__outdword",
                                                   "__incfs", "__incgs", "__addfs", "__addgs", "__iso_volatile_", "__prefetch", "_InterlockedCompare"};
  return kNames.contains(name) || std::ranges::any_of(kPrefixes, [&](std::string_view p) { return name.starts_with(p); });
}

std::string quoted(const Token& t) { return t.kind == Tok::Eof ? std::string("end of input") : "'" + t.text + "'"; }

/// An attribute's name without GNU's underscores: __packed__ is packed.
std::string attribute_name(std::string name) {
  if (name.size() > 4 && name.starts_with("__") && name.ends_with("__")) return name.substr(2, name.size() - 4);
  return name;
}

std::int64_t normalize(std::int64_t v, int bits, bool is_signed) {
  if (bits <= 0 || bits >= 64) return v;
  const std::uint64_t mask = (std::uint64_t{1} << bits) - 1;
  std::uint64_t u = static_cast<std::uint64_t>(v) & mask;
  if (is_signed && ((u >> (bits - 1)) & 1) != 0) u |= ~mask;
  return static_cast<std::int64_t>(u);
}

}  // namespace

struct Parser::Impl {
  Preprocessor& pp;
  ParserOptions o;
  const Target& t;
  Unit unit;

  std::deque<Token> buf;
  bool eof_seen = false;
  Token eof_token;
  const std::vector<Token>* alt = nullptr;  ///< tokens read instead of the preprocessor's (evaluate())
  std::size_t alt_at = 0;
  Token alt_eof;
  std::uint64_t taken = 0;
  bool quiet = false;
  Token last;
  int brace_depth = 0;
  bool in_body = false;  ///< the external declaration is a function definition's body

  std::vector<Scope> scopes;
  int anon_count = 1;
  int func_count = 1;
  std::array<CTypePtr, static_cast<std::size_t>(CK::Error) + 1> basics{};

  // #pragma pack and its kin.
  int pack = 0;
  std::vector<std::pair<std::string, int>> pack_stack;
  bool ms_struct = false;
  std::set<int> objc_noted;
  std::set<std::string, std::less<>> defined_functions;
  /// GERYON_PARSE_TRACE: what's declared, on stderr.
  const bool trace = std::getenv("GERYON_PARSE_TRACE") != nullptr;

  Impl(Preprocessor& p, ParserOptions options) : pp(p), o(std::move(options)), t(o.target) {
    scopes.emplace_back();
    for (std::size_t i = 0; i < basics.size(); ++i) basics[i] = CType::make(static_cast<CK>(i));
  }

  // --- Tokens -------------------------------------------------------------------------------

  std::deque<Token> split;  ///< the rest of a number split as MSVC lexes it

  Token fetch() {
    if (alt != nullptr) return alt_at < alt->size() ? (*alt)[alt_at++] : alt_eof;
    if (!split.empty()) {
      Token tk = std::move(split.front());
      split.pop_front();
      return tk;
    }
    if (eof_seen) return eof_token;
    Token tk = pp.next();
    if (o.ms_extensions && tk.kind == Tok::Number) ms_hex_split(tk);
    if (tk.kind == Tok::Eof) {
      eof_seen = true;
      // Messages at the end of input are at the last token's end.
      if (!last.text.empty()) {
        tk.file = last.file;
        tk.line = last.line;
        tk.column = last.column + static_cast<int>(last.text.size());
      }
      eof_token = tk;
    }
    return tk;
  }

  /// 0x1e+2 is one pp-number in C; MSVC (and clang for it) reads 0x1e, +, 2.
  void ms_hex_split(Token& tk) {
    const std::string& s = tk.text;
    if (s.size() < 3 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X') || s.find_first_of("pP") != std::string::npos) return;
    for (std::size_t i = 2; i + 1 < s.size(); ++i) {
      if ((s[i] == 'e' || s[i] == 'E') && (s[i + 1] == '+' || s[i + 1] == '-')) {
        Token sign = tk;
        sign.kind = Tok::Punct;
        sign.text = s.substr(i + 1, 1);
        sign.column = tk.column + static_cast<int>(i) + 1;
        sign.space = false;
        Token rest = tk;
        rest.text = s.substr(i + 2);
        rest.column = sign.column + 1;
        rest.space = false;
        tk.text = s.substr(0, i + 1);
        if (!rest.text.empty()) {
          rest.kind = std::isdigit(static_cast<unsigned char>(rest.text[0])) != 0 ? Tok::Number : Tok::Ident;
          if (rest.kind == Tok::Number) ms_hex_split(rest);
          split.push_front(rest);
        }
        split.push_front(sign);
        return;
      }
    }
  }

  const Token& peek(std::size_t n = 0) {
    std::size_t count = 0;
    for (std::size_t i = 0;; ++i) {
      if (i == buf.size()) buf.push_back(fetch());
      if (buf[i].kind == Tok::Pragma) continue;
      if (buf[i].kind == Tok::Eof || count == n) return buf[i];
      ++count;
    }
  }

  Token take() {
    for (;;) {
      if (buf.empty()) buf.push_back(fetch());
      Token tk = std::move(buf.front());
      buf.pop_front();
      if (tk.kind == Tok::Pragma) {
        pragma(tk);
        continue;
      }
      if (tk.kind == Tok::Punct) {
        if (tk.text == "{") ++brace_depth;
        if (tk.text == "}") --brace_depth;
      }
      if (tk.kind != Tok::Eof) {
        last = tk;
        ++taken;
      }
      return tk;
    }
  }

  [[nodiscard]] bool at(std::string_view punct) { return peek().is(punct) && peek().kind != Tok::String; }
  [[nodiscard]] bool at_eof() { return peek().kind == Tok::Eof; }
  bool accept(std::string_view punct) {
    if (!at(punct)) return false;
    (void)take();
    return true;
  }
  Token expect(std::string_view punct) {
    if (!at(punct)) fail(peek(), "expected '" + std::string(punct) + "' before " + quoted(peek()));
    return take();
  }
  Token expect_ident() {
    if (peek().kind != Tok::Ident) fail(peek(), "expected identifier before " + quoted(peek()));
    return take();
  }

  // --- Messages -----------------------------------------------------------------------------

  [[noreturn]] void fail(const Token& where, const std::string& message) {
    error(where, message);
    throw SyntaxError{};
  }
  void error(const Token& where, const std::string& message) {
    if (!quiet) pp.report(Diagnostic::Level::Error, where, message);
  }
  void warning(const Token& where, const std::string& message) {
    if (!quiet) pp.report(Diagnostic::Level::Warning, where, message);
  }
  void note(const Token& where, const std::string& message) {
    if (!quiet) pp.report(Diagnostic::Level::Note, where, message);
  }

  // --- Pragmas (passed on by the preprocessor) ----------------------------------------------

  void pragma(const Token& p) {
    std::vector<Token> toks = lex(p.text, p.file).tokens;
    if (!toks.empty() && toks.back().kind == Tok::Eof) toks.pop_back();
    if (toks.empty()) return;
    const std::string& first = toks[0].text;
    const auto number = [&](const Token& tk) -> std::optional<int> {
      if (tk.kind != Tok::Number) return std::nullopt;
      return static_cast<int>(std::strtol(tk.text.c_str(), nullptr, 0));
    };
    const auto valid_pack = [&](int n) { return n == 0 || n == 1 || n == 2 || n == 4 || n == 8 || n == 16 || n == 32 || n == 64; };
    if (first == "pack") {
      // pack(N), pack(), pack(push[, id][, N]), pack(pop[, id][, N]), pack(show).
      std::vector<Token> args;
      for (std::size_t i = 1; i < toks.size(); ++i) {
        if (toks[i].is("(") || toks[i].is(")") || toks[i].is(",")) continue;
        args.push_back(toks[i]);
      }
      if (args.empty()) {
        pack = 0;
        return;
      }
      if (const auto n = number(args[0])) {
        if (!valid_pack(*n)) {
          warning(p, "alignment must be a small power of two, not " + args[0].text);
          return;
        }
        pack = *n;
        return;
      }
      const std::string& op = args[0].text;
      std::string id;
      std::optional<int> value;
      for (std::size_t i = 1; i < args.size(); ++i) {
        if (const auto n = number(args[i])) {
          value = *n;
        } else if (args[i].kind == Tok::Ident) {
          id = args[i].text;
        }
      }
      if (op == "push") {
        pack_stack.emplace_back(id, pack);
        if (value) pack = valid_pack(*value) ? *value : pack;
      } else if (op == "pop") {
        if (!id.empty()) {
          const auto it = std::find_if(pack_stack.rbegin(), pack_stack.rend(), [&](const auto& e) { return e.first == id; });
          if (it == pack_stack.rend()) {
            warning(p, "#pragma pack(pop, " + id + ") encountered without matching #pragma pack(push, " + id + ")");
            return;
          }
          pack = it->second;
          pack_stack.erase(std::next(it).base(), pack_stack.end());
        } else if (pack_stack.empty()) {
          warning(p, "#pragma pack(pop, ...) encountered without matching #pragma pack(push, ...)");
        } else {
          pack = pack_stack.back().second;
          pack_stack.pop_back();
        }
        if (value) pack = *value;
      } else if (op == "show") {
        warning(p, "value of #pragma pack(show) == " + std::to_string(pack));
      }
      return;
    }
    if (first == "ms_struct" && toks.size() > 1) {
      ms_struct = toks[1].text == "on";
      return;
    }
    if ((first == "options" || first == "align") && toks.size() > 1) {
      // #pragma options align=mac68k|power|natural|packed|reset (Apple's).
      std::string kind;
      for (std::size_t i = 1; i + 1 < toks.size(); ++i) {
        if (toks[i].is("=")) kind = toks[i + 1].text;
      }
      if (kind == "reset") {
        if (!pack_stack.empty()) {
          pack = pack_stack.back().second;
          pack_stack.pop_back();
        }
      } else if (!kind.empty()) {
        pack_stack.emplace_back("", pack);
        pack = kind == "mac68k" ? 2 : kind == "packed" ? 1 : 0;
      }
    }
  }

  // --- Types --------------------------------------------------------------------------------

  CTypePtr basic(CK k) { return basics[static_cast<std::size_t>(k)]; }
  CTypePtr pointer_to(CTypePtr base) { return CType::make(CK::Pointer, std::move(base)); }
  CTypePtr array_of(CTypePtr element, std::int64_t count) {
    auto a = CType::make(CK::Array, std::move(element));
    a->count = count;
    return a;
  }
  CTypePtr size_type() {
    if (t.ptr.size == t.long_.size) return basic(CK::ULong);
    if (t.ptr.size == t.int_.size) return basic(CK::UInt);
    return basic(CK::ULLong);
  }
  CTypePtr ptrdiff_type() {
    if (t.ptr.size == t.long_.size) return basic(CK::Long);
    if (t.ptr.size == t.int_.size) return basic(CK::Int);
    return basic(CK::LLong);
  }
  CTypePtr wchar_type() {
    if (t.wchar.size == 2) return basic(CK::UShort);
    return t.wchar.size == t.int_.size ? basic(CK::Int) : basic(CK::Long);
  }

  [[nodiscard]] bool is_unsigned(const CType& type) const {
    const CType& r = type.real();
    switch (r.kind) {
      case CK::Bool:
      case CK::UChar:
      case CK::UShort:
      case CK::UInt:
      case CK::ULong:
      case CK::ULLong:
      case CK::UInt128:
      case CK::Pointer: return true;
      case CK::Char: return t.char_unsigned;
      case CK::Enum: return r.enumdef != nullptr && !r.enumdef->is_signed();
      default: return false;
    }
  }
  [[nodiscard]] bool is_float(const CType& type) const {
    const CK k = type.real().kind;
    return k == CK::Float || k == CK::Double || k == CK::LDouble || k == CK::Float16 || k == CK::Float128 || k == CK::Complex;
  }
  [[nodiscard]] int bits_of(const CType& type) const { return static_cast<int>(size_of(type, t) * 8); }

  /// The integer type of an enum's or another integer's size and sign, for arithmetic.
  CTypePtr arithmetic_type(const CTypePtr& type) {
    const CType& r = type->real();
    if (r.kind == CK::Enum) {
      const int size = r.enumdef != nullptr ? r.enumdef->size(t) : t.int_.size;
      const bool uns = r.enumdef != nullptr && !r.enumdef->is_signed();
      if (size <= t.int_.size) return basic(uns ? CK::UInt : CK::Int);
      return basic(uns ? CK::ULLong : CK::LLong);
    }
    if (r.kind == CK::Typedef || &r != type.get()) {
      for (std::size_t i = 0; i < basics.size(); ++i) {
        if (basics[i]->kind == r.kind) return basics[i];
      }
    }
    return type;
  }

  static int rank(CK k) {
    switch (k) {
      case CK::Bool: return 0;
      case CK::Char:
      case CK::SChar:
      case CK::UChar: return 1;
      case CK::Short:
      case CK::UShort: return 2;
      case CK::Int:
      case CK::UInt: return 3;
      case CK::Long:
      case CK::ULong: return 4;
      case CK::LLong:
      case CK::ULLong: return 5;
      case CK::Int128:
      case CK::UInt128: return 6;
      default: return 3;
    }
  }
  static CK unsigned_of(CK k) {
    switch (k) {
      case CK::Char:
      case CK::SChar: return CK::UChar;
      case CK::Short: return CK::UShort;
      case CK::Int: return CK::UInt;
      case CK::Long: return CK::ULong;
      case CK::LLong: return CK::ULLong;
      case CK::Int128: return CK::UInt128;
      default: return k;
    }
  }

  /// The integer promotions.
  CTypePtr promoted(const CTypePtr& type) {
    CTypePtr a = arithmetic_type(type);
    const CType& r = a->real();
    if (!r.is_integer() || rank(r.kind) >= 3) return a;
    const int size = static_cast<int>(size_of(r, t));
    if (size < t.int_.size || !is_unsigned(r)) return basic(CK::Int);
    return basic(CK::UInt);
  }

  /// The usual arithmetic conversions' common type.
  CTypePtr common_type(const CTypePtr& a0, const CTypePtr& b0) {
    const CType& ra = a0->real();
    const CType& rb = b0->real();
    if (is_float(ra) || is_float(rb)) {
      const auto order = [](CK k) {
        switch (k) {
          case CK::Float16: return 1;
          case CK::Float: return 2;
          case CK::Double: return 3;
          case CK::LDouble: return 4;
          case CK::Float128: return 5;
          case CK::Complex: return 6;
          default: return 0;
        }
      };
      const CTypePtr& best = order(ra.kind) >= order(rb.kind) ? a0 : b0;
      const CK k = best->real().kind;
      return k == CK::Complex ? best : basic(k);
    }
    const CTypePtr a = promoted(a0);
    const CTypePtr b = promoted(b0);
    const CK ka = a->real().kind, kb = b->real().kind;
    if (ka == kb) return a;
    const bool ua = is_unsigned(*a), ub = is_unsigned(*b);
    if (ua == ub) return rank(ka) >= rank(kb) ? a : b;
    const CTypePtr& u = ua ? a : b;
    const CTypePtr& s = ua ? b : a;
    if (rank(u->real().kind) >= rank(s->real().kind)) return u;
    if (size_of(*s, t) > size_of(*u, t)) return s;
    return basic(unsigned_of(s->real().kind));
  }

  /// A value converted to a type, as C converts it.
  std::optional<Value> convert(const std::optional<Value>& v, const CType& from, const CType& to) {
    if (!v) return std::nullopt;
    const CType& r = to.real();
    if (r.kind == CK::Void) return std::nullopt;
    if (is_float(r)) {
      Value out;
      out.is_float = true;
      if (v->is_float) {
        out.f = v->f;
      } else {
        out.f = is_unsigned(from) ? static_cast<double>(static_cast<std::uint64_t>(v->i)) : static_cast<double>(v->i);
      }
      if (r.kind == CK::Float) out.f = static_cast<float>(out.f);
      return out;
    }
    if (!r.is_integer() && r.kind != CK::Pointer) return std::nullopt;
    Value out;
    if (v->is_float) {
      if (!std::isfinite(v->f)) return std::nullopt;
      if (r.kind == CK::Bool) {
        out.i = v->f != 0 ? 1 : 0;
        return out;
      }
      out.i = v->f >= 9.2233720368547758e18 ? static_cast<std::int64_t>(static_cast<std::uint64_t>(v->f)) : static_cast<std::int64_t>(v->f);
    } else {
      out.i = v->i;
    }
    if (r.kind == CK::Bool) {
      out.i = out.i != 0 ? 1 : 0;
      return out;
    }
    out.i = normalize(out.i, bits_of(r), !is_unsigned(r));
    return out;
  }

  [[nodiscard]] bool same_type(const CType& a0, const CType& b0) const {
    const CType& a = a0.real();
    const CType& b = b0.real();
    if (a.kind != b.kind) return false;
    switch (a.kind) {
      case CK::Pointer:
      case CK::Complex: return a.base != nullptr && b.base != nullptr && same_type(*a.base, *b.base);
      case CK::Array: return a.base != nullptr && b.base != nullptr && same_type(*a.base, *b.base) && (a.count == b.count || a.count < 0 || b.count < 0);
      case CK::Vector: return a.vector_bytes == b.vector_bytes && a.base != nullptr && b.base != nullptr && same_type(*a.base, *b.base);
      case CK::Record: return a.record == b.record;
      case CK::Enum: return a.enumdef == b.enumdef;
      case CK::Function:
        if (a.base == nullptr || b.base == nullptr || !same_type(*a.base, *b.base)) return false;
        if (!a.prototype || !b.prototype) return true;
        if (a.params.size() != b.params.size() || a.variadic != b.variadic) return false;
        for (std::size_t i = 0; i < a.params.size(); ++i) {
          if (!same_type(*a.params[i].type, *b.params[i].type)) return false;
        }
        return true;
      default: return true;
    }
  }

  /// Arrays and functions as values: pointers.
  Operand rvalue(Operand op) {
    const CType& r = op.type->real();
    if (r.kind == CK::Array) {
      Operand out;
      out.type = pointer_to(r.base != nullptr ? r.base : basic(CK::Char));
      if (op.address) out.value = Value{false, *op.address, 0};
      return out;
    }
    if (r.kind == CK::Function) {
      Operand out;
      out.type = pointer_to(op.type);
      return out;
    }
    op.lvalue = false;
    op.address.reset();
    return op;
  }

  // --- Scopes -------------------------------------------------------------------------------

  const Symbol* lookup(const std::string& name) {
    for (auto it = scopes.rbegin(); it != scopes.rend(); ++it) {
      if (const auto f = it->names.find(name); f != it->names.end()) return &f->second;
    }
    return nullptr;
  }
  CTypePtr lookup_tag(const std::string& name, bool current_only = false) {
    for (auto it = scopes.rbegin(); it != scopes.rend(); ++it) {
      if (const auto f = it->tags.find(name); f != it->tags.end()) return f->second;
      if (current_only) break;
    }
    return nullptr;
  }
  [[nodiscard]] bool is_typedef_name(const Token& tk) {
    if (tk.kind != Tok::Ident) return false;
    if (const Symbol* s = lookup(tk.text)) return s->kind == Symbol::Kind::Typedef;
    return builtin_typedefs().contains(tk.text);
  }
  void declare(const std::string& name, Symbol s) {
    if (name.empty()) return;
    scopes.back().names[name] = std::move(s);
  }
  /// A tag first met in a prototype's parameters goes to the scope around it: C would keep it
  /// apart (GCC warns), but it's the same type to anyone reading the header.
  void declare_tag(const std::string& tag, const CTypePtr& type) {
    auto it = scopes.rbegin();
    while (it->prototype && std::next(it) != scopes.rend()) ++it;
    it->tags[tag] = type;
  }

  // --- Keywords -----------------------------------------------------------------------------

  [[nodiscard]] bool is_type_keyword(std::string_view w) const { return type_keywords().contains(w) || (o.ms_extensions && ms_type_keywords().contains(w)); }
  [[nodiscard]] bool is_qualifier(std::string_view w) const { return qualifier_keywords().contains(w) || (o.ms_extensions && ms_qualifier_keywords().contains(w)); }
  [[nodiscard]] bool is_function_keyword(std::string_view w) const { return function_keywords().contains(w) || (o.ms_extensions && w == "__forceinline"); }
  /// A calling convention keyword's Ghidra name ("" for one Ghidra hasn't); none for no keyword.
  [[nodiscard]] std::optional<std::string> convention_keyword(std::string_view w) const {
    if (!o.ms_extensions) return std::nullopt;
    const auto it = convention_keywords().find(w);
    if (it == convention_keywords().end()) return std::nullopt;
    return it->second;
  }
  [[nodiscard]] bool is_static_assert(const Token& tk) const { return tk.kind == Tok::Ident && tk.text == "_Static_assert"; }

  // --- Where declarations start -------------------------------------------------------------

  [[nodiscard]] bool is_attribute_start(std::size_t n = 0) {
    const Token& tk = peek(n);
    if (tk.kind == Tok::Ident) {
      return tk.text == "__attribute__" || tk.text == "__attribute" || (tk.text == "__declspec" && o.ms_extensions) || tk.text == "_Alignas";
    }
    return tk.kind == Tok::Punct && tk.text == "[" && peek(n + 1).kind == Tok::Punct && peek(n + 1).text == "[";
  }
  /// Whether the token can start declaration specifiers (and so a declaration or a type name).
  [[nodiscard]] bool starts_specifiers(std::size_t n = 0, bool storage = true) {
    const Token& tk = peek(n);
    if (tk.kind != Tok::Ident) return is_attribute_start(n);
    const std::string& s = tk.text;
    if (is_type_keyword(s) || is_qualifier(s) || is_function_keyword(s)) return true;
    if (convention_keyword(s) || s == "_Atomic" || s == "__extension__" || is_attribute_start(n)) return true;
    if (storage && storage_keywords().contains(s)) return true;
    return is_typedef_name(tk);
  }

  // --- Attributes ---------------------------------------------------------------------------

  /// Balanced tokens up to the closing ")" (taken).
  std::vector<Token> balanced_until_close() {
    std::vector<Token> out;
    int depth = 0;
    for (;;) {
      const Token& tk = peek();
      if (tk.kind == Tok::Eof) fail(tk, "expected ')' before end of input");
      if (tk.kind == Tok::Punct && (tk.text == "(" || tk.text == "[" || tk.text == "{")) ++depth;
      if (tk.kind == Tok::Punct && (tk.text == ")" || tk.text == "]" || tk.text == "}")) {
        if (depth == 0) {
          (void)take();
          return out;
        }
        --depth;
      }
      out.push_back(take());
    }
  }

  /// Arguments split at top-level commas.
  static std::vector<std::vector<Token>> split_args(const std::vector<Token>& toks) {
    std::vector<std::vector<Token>> out(1);
    int depth = 0;
    for (const Token& tk : toks) {
      if (tk.kind == Tok::Punct && (tk.text == "(" || tk.text == "[" || tk.text == "{")) ++depth;
      if (tk.kind == Tok::Punct && (tk.text == ")" || tk.text == "]" || tk.text == "}")) --depth;
      if (depth == 0 && tk.kind == Tok::Punct && tk.text == ",") {
        out.emplace_back();
        continue;
      }
      out.back().push_back(tk);
    }
    if (out.size() == 1 && out[0].empty()) out.clear();
    return out;
  }

  /// GCC's BIGGEST_ALIGNMENT, what a bare aligned attribute gives.
  [[nodiscard]] int biggest_alignment() const {
    if (t.ptr.size <= 2) return 1;
    return t.ptr.size >= 8 || t.ldouble.size >= 12 ? 16 : 8;
  }

  void one_attribute(const std::string& raw, const std::vector<Token>& args, bool has_args, Attrs& a, const Token& where) {
    const std::string name = attribute_name(raw);
    const auto arg_value = [&](std::size_t i) -> std::optional<std::int64_t> {
      const auto list = split_args(args);
      if (i >= list.size()) return std::nullopt;
      return evaluate(list[i], where);
    };
    if (name == "aligned" || name == "align") {
      if (!has_args || args.empty()) {
        a.aligned = std::max(a.aligned, biggest_alignment());
      } else if (const auto v = arg_value(0)) {
        if (*v <= 0 || !std::has_single_bit(static_cast<std::uint64_t>(*v))) {
          error(where, "requested alignment is not a positive power of two");
        } else {
          a.aligned = std::max(a.aligned, static_cast<int>(*v));
        }
      } else {
        error(where, "requested alignment is not an integer constant");
      }
    } else if (name == "packed") {
      a.packed = true;
    } else if (name == "mode") {
      if (!args.empty()) a.mode = attribute_name(args[0].text);
    } else if (name == "vector_size") {
      if (const auto v = arg_value(0)) a.vector_size = static_cast<int>(*v);
    } else if (name == "noreturn") {
      a.noreturn = true;
    } else if (name == "stdcall" || name == "cdecl" || name == "fastcall" || name == "thiscall" || name == "vectorcall") {
      a.convention = "__" + name;
    } else if (name == "ms_struct") {
      a.ms_struct = 1;
    } else if (name == "gcc_struct") {
      a.ms_struct = -1;
    }
  }

  /// Any attributes here, as many as there are; `declspec` false after a declarator, where MSVC
  /// takes none.
  Attrs attributes(bool declspec = true) {
    Attrs a;
    for (;;) {
      const Token& tk = peek();
      if (tk.kind == Tok::Ident && (tk.text == "__attribute__" || tk.text == "__attribute")) {
        const Token where = take();
        expect("(");
        expect("(");
        // attribute-list: (name [ (args) ])?, …
        for (;;) {
          if (at(")")) break;
          if (accept(",")) continue;
          const Token name = take();
          if (name.kind != Tok::Ident) fail(name, "expected identifier before " + quoted(name));
          std::vector<Token> args;
          bool has_args = false;
          if (accept("(")) {
            has_args = true;
            args = balanced_until_close();
          }
          one_attribute(name.text, args, has_args, a, where);
        }
        expect(")");
        expect(")");
        continue;
      }
      if (tk.kind == Tok::Ident && tk.text == "__declspec" && declspec) {
        const Token where = take();
        expect("(");
        while (!at(")")) {
          if (accept(",")) continue;
          const Token name = take();
          if (name.kind == Tok::Eof) fail(name, "expected ')' before end of input");
          std::vector<Token> args;
          bool has_args = false;
          if (accept("(")) {
            has_args = true;
            args = balanced_until_close();
          }
          if (name.text == "align") {
            one_attribute("aligned", args, has_args, a, where);
          } else if (name.text == "noreturn") {
            a.noreturn = true;
          }
        }
        expect(")");
        continue;
      }
      if (tk.kind == Tok::Ident && tk.text == "_Alignas") {
        const Token where = take();
        expect("(");
        if (starts_specifiers(0, false)) {
          const CTypePtr ty = type_name();
          a.aligned = std::max(a.aligned, align_of(*ty, t, true));
          expect(")");
        } else {
          const std::vector<Token> args = balanced_until_close();
          if (const auto v = evaluate(args, where)) {
            if (*v != 0) a.aligned = std::max(a.aligned, static_cast<int>(*v));
          } else {
            error(where, "_Alignas requires an integer constant expression");
          }
        }
        continue;
      }
      if (tk.kind == Tok::Punct && tk.text == "[" && peek(1).kind == Tok::Punct && peek(1).text == "[") {
        const Token where = take();
        (void)take();
        while (!(at("]") && peek(1).is("]"))) {
          if (at_eof()) fail(peek(), "expected ']]' before end of input");
          if (accept(",")) continue;
          Token name = take();
          if (accept("::")) name = take();  // gnu::packed
          std::vector<Token> args;
          bool has_args = false;
          if (accept("(")) {
            has_args = true;
            args = balanced_until_close();
          }
          one_attribute(name.text, args, has_args, a, where);
        }
        (void)take();
        (void)take();
        continue;
      }
      return a;
    }
  }

  /// Tokens as an integer constant expression in the current scope (attributes' arguments).
  std::optional<std::int64_t> evaluate(const std::vector<Token>& tokens, const Token& where) {
    if (tokens.empty()) return std::nullopt;
    std::deque<Token> saved_buf;
    saved_buf.swap(buf);
    const auto* saved_alt = alt;
    const auto saved_at = alt_at;
    const Token saved_eof = alt_eof;
    const int saved_depth = brace_depth;
    alt = &tokens;
    alt_at = 0;
    alt_eof = tokens.back();
    alt_eof.kind = Tok::Eof;
    alt_eof.text.clear();
    alt_eof.column += static_cast<int>(tokens.back().text.size());
    (void)where;
    std::optional<std::int64_t> out;
    try {
      const Operand op = conditional();
      if (!at_eof()) fail(peek(), "expected ')' before " + quoted(peek()));
      if (op.value && !op.value->is_float && op.type->real().is_integer()) out = op.value->i;
    } catch (const SyntaxError&) {
    }
    buf.swap(saved_buf);
    alt = saved_alt;
    alt_at = saved_at;
    alt_eof = saved_eof;
    brace_depth = saved_depth;
    return out;
  }

  // --- Declaration specifiers ---------------------------------------------------------------

  struct Specs {
    unsigned storage = 0;
    CTypePtr type;
    Attrs attrs;
    bool inline_ = false;
    bool noreturn = false;
    bool any = false;
    Token at;
  };

  Specs specifiers(bool storage_allowed, bool ms_brackets = false) {
    Specs s;
    s.at = peek();
    int n_void = 0, n_char = 0, n_short = 0, n_int = 0, n_long = 0, n_float = 0, n_double = 0, n_signed = 0, n_unsigned = 0;
    int n_bool = 0, n_complex = 0, n_int128 = 0, n_float16 = 0, n_float128 = 0, n_int64 = 0, n_int32 = 0, n_int16 = 0, n_int8 = 0;
    int n_float32 = 0, n_float64 = 0, n_float64x = 0;
    CTypePtr named;  // a typedef name, struct, union, enum, typeof, _Atomic(…)
    int kinds = 0;
    for (;;) {
      const Token& tk = peek();
      if (is_attribute_start()) {
        s.attrs.merge(attributes());
        s.any = true;
        continue;
      }
      // MSVC's bracketed attributes before a declaration ([SA_Pre(…)], attributed SAL).
      if (ms_brackets && o.ms_extensions && !s.any && tk.kind == Tok::Punct && tk.text == "[" && !peek(1).is("[")) {
        (void)take();
        int depth = 1;
        while (depth > 0) {
          const Token b = take();
          if (b.kind == Tok::Eof) fail(b, "expected ']' before end of input");
          if (b.kind == Tok::Punct && b.text == "[") ++depth;
          if (b.kind == Tok::Punct && b.text == "]") --depth;
        }
        continue;
      }
      if (tk.kind != Tok::Ident) break;
      const std::string w = tk.text;
      if (w == "__extension__") {
        (void)take();
        continue;
      }
      if (storage_keywords().contains(w)) {
        const Token kw = take();
        if (!storage_allowed) fail(kw, "storage class specified for a type name or member");
        s.storage |= w == "typedef"                                   ? kTypedef
                     : w == "extern" || w == "__private_extern__"           ? kExtern
                     : w == "static"                                        ? kStatic
                     : w == "auto"                                          ? kAuto
                     : w == "register"                                      ? kRegister
                                                                            : kThread;
        s.any = true;
        continue;
      }
      if (is_qualifier(w)) {
        (void)take();
        s.any = true;
        continue;
      }
      if (is_function_keyword(w)) {
        (void)take();
        if (w == "_Noreturn") s.noreturn = true; else s.inline_ = true;
        s.any = true;
        continue;
      }
      if (const auto c = convention_keyword(w)) {
        (void)take();
        if (!c->empty()) s.attrs.convention = *c;
        s.any = true;
        continue;
      }
      if (w == "_Atomic") {
        const Token kw = take();
        s.any = true;
        if (accept("(")) {
          if (named != nullptr || kinds != 0) fail(kw, "two or more data types in declaration specifiers");
          named = type_name();
          expect(")");
          ++kinds;
        }
        continue;
      }
      if (is_type_keyword(w)) {
        const Token kw = take();
        s.any = true;
        if (w == "struct" || w == "union" || w == "enum" || w.find("typeof") != std::string::npos || w == "_BitInt" || w == "__auto_type") {
          if (named != nullptr || kinds != 0) fail(kw, "two or more data types in declaration specifiers");
          if (w == "struct" || w == "union") {
            named = record_specifier(w == "union", kw, s);
          } else if (w == "enum") {
            named = enum_specifier(kw);
          } else if (w == "_BitInt") {
            expect("(");
            const std::vector<Token> args = balanced_until_close();
            const auto bits = evaluate(args, kw);
            named = basic(!bits || *bits <= 32 ? CK::Int : *bits <= 64 ? CK::LLong : CK::Int128);
          } else if (w == "__auto_type") {
            named = basic(CK::Int);
          } else {
            named = typeof_specifier(kw);
          }
          ++kinds;
          continue;
        }
        if (w == "void") ++n_void;
        else if (w == "char") ++n_char;
        else if (w == "short") ++n_short;
        else if (w == "int") ++n_int;
        else if (w == "long") ++n_long;
        else if (w == "float") ++n_float;
        else if (w == "double") ++n_double;
        else if (w == "signed" || w == "__signed" || w == "__signed__") ++n_signed;
        else if (w == "unsigned") ++n_unsigned;
        else if (w == "_Bool") ++n_bool;
        else if (w == "_Complex" || w == "__complex" || w == "__complex__" || w == "_Imaginary") ++n_complex;
        else if (w == "__int128") ++n_int128;
        else if (w == "__int64") ++n_int64;
        else if (w == "__int32") ++n_int32;
        else if (w == "__int16") ++n_int16;
        else if (w == "__int8") ++n_int8;
        else if (w == "_Float16" || w == "__fp16" || w == "__bf16") ++n_float16;
        else if (w == "_Float128" || w == "__float128" || w == "__ibm128") ++n_float128;
        else if (w == "_Float32") ++n_float32;
        else if (w == "_Float64" || w == "_Float32x") ++n_float64;
        else if (w == "_Float64x" || w == "__float80") ++n_float64x;
        else if (w.starts_with("_Decimal")) ++n_double;
        continue;
      }
      // An identifier where a type is wanted, followed by what a declarator starts with: a type
      // the compilers don't know, reported and taken as int so the rest is read.
      if (named == nullptr && !is_typedef_name(tk) && !is_qualifier(w) && (peek(1).kind == Tok::Ident || peek(1).is("*")) &&
          !peek(1).is("__attribute__") && !peek(1).is("__asm__") && !peek(1).is("asm") && !is_attribute_start(1) &&
          n_void + n_char + n_short + n_int + n_long + n_float + n_double + n_signed + n_unsigned + n_bool + n_complex + n_int128 + n_int64 +
                  n_int32 + n_int16 + n_int8 + n_float16 + n_float128 + n_float32 + n_float64 + n_float64x ==
              0 &&
          !(peek(1).kind == Tok::Ident && (is_qualifier(peek(1).text) || storage_keywords().contains(peek(1).text) || convention_keyword(peek(1).text)))) {
        const Token name = take();
        error(name, "unknown type name '" + name.text + "'");
        named = basic(CK::Error);
        s.any = true;
        ++kinds;
        continue;
      }
      // A typedef name, where no other type is given yet.
      const bool basic_given = n_void + n_char + n_short + n_int + n_long + n_float + n_double + n_signed + n_unsigned + n_bool + n_complex +
                                   n_int128 + n_int64 + n_int32 + n_int16 + n_int8 + n_float16 + n_float128 + n_float32 + n_float64 + n_float64x >
                               0;
      if (named == nullptr && !basic_given && is_typedef_name(tk)) {
        const Token name = take();
        if (const Symbol* sym = lookup(name.text)) {
          named = sym->type;
        } else {
          named = basic(builtin_typedefs().at(name.text));
        }
        s.any = true;
        ++kinds;
        continue;
      }
      break;
    }
    // Put the type together.
    const int basics_given = n_void + n_char + n_short + n_int + n_long + n_float + n_double + n_signed + n_unsigned + n_bool + n_complex +
                             n_int128 + n_int64 + n_int32 + n_int16 + n_int8 + n_float16 + n_float128 + n_float32 + n_float64 + n_float64x;
    if (named != nullptr) {
      if (basics_given > 0) fail(s.at, "two or more data types in declaration specifiers");
      s.type = named;
      return s;
    }
    if (basics_given == 0) {
      if (s.any) {
        error(s.at, "type defaults to 'int' in declaration");
        s.type = basic(CK::Int);
      }
      return s;
    }
    const bool uns = n_unsigned > 0;
    const auto bad = [&]() { fail(s.at, "two or more data types in declaration specifiers"); };
    if (n_signed > 0 && n_unsigned > 0) fail(s.at, "both 'signed' and 'unsigned' in declaration specifiers");
    CK k = CK::Int;
    if (n_void > 0) {
      if (basics_given != 1) bad();
      k = CK::Void;
    } else if (n_bool > 0) {
      if (basics_given != 1) bad();
      k = CK::Bool;
    } else if (n_char > 0 || n_int8 > 0) {
      if (n_short + n_long + n_int + n_float + n_double > 0) bad();
      k = uns ? CK::UChar : n_signed > 0 ? CK::SChar : CK::Char;
    } else if (n_short > 0 || n_int16 > 0) {
      if (n_long + n_float + n_double > 0) bad();
      k = uns ? CK::UShort : CK::Short;
    } else if (n_int128 > 0) {
      k = uns ? CK::UInt128 : CK::Int128;
    } else if (n_int64 > 0 || n_long >= 2) {
      if (n_long > 2 || n_float + n_double > 0) bad();
      k = uns ? CK::ULLong : CK::LLong;
    } else if (n_double > 0 || n_float > 0 || n_float16 + n_float128 + n_float32 + n_float64 + n_float64x > 0) {
      if (n_signed + n_unsigned + n_int > 0) bad();
      if (n_long > 0 && n_double == 0) fail(s.at, "both 'long' and 'float' in declaration specifiers");
      if (n_float16 > 0) k = CK::Float16;
      else if (n_float128 > 0) k = CK::Float128;
      else if (n_float32 > 0 || n_float > 0) k = CK::Float;
      else if (n_float64x > 0 || (n_double > 0 && n_long == 1)) k = CK::LDouble;
      else k = CK::Double;
    } else if (n_long == 1) {
      k = uns ? CK::ULong : CK::Long;
    } else if (n_complex > 0) {
      k = CK::Double;
    } else {
      k = uns ? CK::UInt : CK::Int;
    }
    if (n_complex > 0) {
      s.type = CType::make(CK::Complex, basic(k == CK::Int ? CK::Double : k));
    } else {
      s.type = basic(k);
    }
    return s;
  }

  CTypePtr typeof_specifier(const Token& kw) {
    expect("(");
    CTypePtr out;
    if (starts_specifiers(0, false)) {
      out = type_name();
    } else {
      const Operand op = expression();
      out = op.type;
    }
    expect(")");
    (void)kw;
    return out;
  }

  // --- Structures and unions ----------------------------------------------------------------

  CTypePtr record_specifier(bool is_union, const Token& kw, Specs& specs) {
    const int number = anon_count++;
    Attrs ra = attributes();
    std::string tag;
    Token tag_at = kw;
    if (peek().kind == Tok::Ident && !is_attribute_start()) {
      tag_at = take();
      tag = tag_at.text;
    }
    ra.merge(attributes());
    if (!at("{")) {
      if (tag.empty()) fail(peek(), "expected '{' before " + quoted(peek()));
      // A reference, or a declaration of the tag where only ';' follows.
      const bool declaration_only = at(";") && specs.storage == 0;
      CTypePtr found = lookup_tag(tag, declaration_only);
      if (found != nullptr) {
        if (found->kind != CK::Record || found->record->is_union != is_union) fail(tag_at, "'" + tag + "' defined as wrong kind of tag");
        return found;
      }
      CTypePtr made = new_record(is_union, tag, number, kw);
      declare_tag(tag, made);
      unit.entities.push_back({Entity::Kind::Record, made->record->name, made, kw.file, kw.line, false});
      return made;
    }
    // A definition.
    CTypePtr type;
    CTypePtr kept;  ///< what a redefinition leaves the tag as: its first definition
    if (!tag.empty()) {
      type = lookup_tag(tag, true);
      if (type != nullptr && (type->kind != CK::Record || type->record->is_union != is_union)) {
        error(tag_at, "'" + tag + "' defined as wrong kind of tag");
        type = nullptr;
      } else if (type != nullptr && type->record->complete) {
        error(tag_at, std::string("redefinition of '") + (is_union ? "union " : "struct ") + tag + "'");
        kept = type;
        type = nullptr;
      }
    }
    if (type == nullptr) {
      type = new_record(is_union, tag, number, kw);
      if (!tag.empty() && kept == nullptr) declare_tag(tag, type);
    }
    // One declared before keeps the header it was first named in, as Ghidra's category for it.
    Record& r = *type->record;
    expect("{");
    std::vector<Member> members;
    while (!at("}")) {
      if (at_eof()) fail(peek(), "expected '}' at end of input");
      const int d0 = brace_depth;
      try {
        member_declaration(members, is_union);
      } catch (const SyntaxError&) {
        ++unit.skipped;
        recover(d0, true);
      }
    }
    expect("}");
    ra.merge(attributes());
    r.members = std::move(members);
    r.complete = true;
    r.laid = false;
    r.pack = pack;
    r.packed = ra.packed;
    r.align = ra.aligned;
    r.ms_layout = ra.ms_struct == 1 || (ra.ms_struct == 0 && ms_struct);
    ++r.version;
    // A flexible array member is the last of a structure's, and not its only one.
    for (std::size_t i = 0; i < r.members.size(); ++i) {
      const Member& m = r.members[i];
      const CType& mr = m.type->real();
      if (mr.kind == CK::Array && mr.count < 0 && m.bits < 0) {
        if (is_union) {
          if (!o.ms_extensions) error(kw, "flexible array member in union");
        } else if (i + 1 != r.members.size()) {
          error(kw, "flexible array member '" + m.name + "' not at end of struct");
        }
      }
    }
    // A redefinition is a type of its own that the tag doesn't name and nothing is made of (as the
    // compilers have it: a typedef of it conflicts with one of the first).
    if (kept == nullptr) unit.entities.push_back({Entity::Kind::Record, r.name, type, kw.file, kw.line, true});
    return type;
  }

  CTypePtr new_record(bool is_union, const std::string& tag, int number, const Token& kw) {
    auto r = std::make_shared<Record>();
    unit.records.push_back(r);  // the unit takes the cycles apart
    r->tag = tag;
    r->is_union = is_union;
    r->name = !tag.empty() ? tag : (is_union ? "_union_" : "_struct_") + std::to_string(number);
    r->file = kw.file;
    r->line = kw.line;
    auto type = CType::make(CK::Record);
    type->record = std::move(r);
    return type;
  }

  void member_declaration(std::vector<Member>& members, bool is_union) {
    if (accept(";")) return;
    if (is_static_assert(peek())) {
      static_assertion();
      return;
    }
    Specs s = specifiers(false);
    if (s.type == nullptr) fail(peek(), "expected specifier-qualifier-list before " + quoted(peek()));
    if (at(";")) {
      // An anonymous structure or union (C11); a tagged one under MSVC's rules.
      const CType& r = s.type->real();
      const bool anonymous = r.kind == CK::Record && r.record->tag.empty() && s.type->kind == CK::Record;
      if (r.kind == CK::Record && (anonymous || o.ms_extensions)) {
        Member m;
        m.type = s.type;
        m.align = s.attrs.aligned;
        m.packed = s.attrs.packed;
        m.file = s.at.file;
        m.line = s.at.line;
        members.push_back(std::move(m));
      } else {
        warning(s.at, "declaration does not declare anything");
      }
      (void)take();
      return;
    }
    for (;;) {
      Declared d;
      if (at(":")) {
        d.at = peek();
        d.type = s.type;
      } else {
        d = declarator(s.type, DeclKind::Member);
      }
      Member m;
      m.name = d.name;
      m.file = d.at.file;
      m.line = d.at.line;
      if (accept(":")) {
        const Token w = peek();
        const Operand width = conditional();
        if (!width.value || width.value->is_float) {
          error(w, "bit-field '" + d.name + "' width not an integer constant");
        } else {
          m.bits = static_cast<int>(width.value->i);
          const std::int64_t max = size_of(*d.type, t) * 8;
          if (width.value->i < 0) {
            error(w, "negative width in bit-field '" + d.name + "'");
            m.bits = -1;
          } else if (width.value->i > max) {
            error(w, "width of '" + d.name + "' exceeds its type");
            m.bits = static_cast<int>(max);
          } else if (width.value->i == 0 && !d.name.empty()) {
            error(w, "zero width for bit-field '" + d.name + "'");
          }
        }
        if (!d.type->is_integer()) error(w, "bit-field '" + d.name + "' has invalid type");
      }
      Attrs after = attributes();
      Attrs all = s.attrs;
      all.merge(d.attrs);
      all.merge(after);
      m.type = apply_type_attributes(d.type, all, d.at);
      m.align = all.aligned;
      m.packed = all.packed;
      const CType& mr = m.type->real();
      if (mr.kind == CK::Function) {
        error(d.at, "field '" + d.name + "' declared as a function");
      } else if (mr.kind == CK::Void || (mr.kind == CK::Record && !mr.record->complete) || (mr.kind == CK::Enum && !mr.enumdef->complete)) {
        error(d.at, "field '" + d.name + "' has incomplete type");
      } else {
        members.push_back(std::move(m));
      }
      (void)is_union;
      if (accept(",")) continue;
      expect(";");
      return;
    }
  }

  /// The mode and vector_size attributes, which change the type itself.
  CTypePtr apply_type_attributes(CTypePtr type, const Attrs& a, const Token& where) {
    if (!a.mode.empty()) {
      const std::string& m = a.mode;
      const CType& r = type->real();
      const bool uns = is_unsigned(r);
      int bytes = 0;
      bool flt = false;
      if (m == "QI" || m == "byte") bytes = 1;
      else if (m == "HI") bytes = 2;
      else if (m == "SI") bytes = 4;
      else if (m == "DI") bytes = 8;
      else if (m == "TI") bytes = 16;
      else if (m == "word" || m == "pointer" || m == "unwind_word") bytes = t.ptr.size;
      else if (m == "SF" || m == "DF" || m == "XF" || m == "TF" || m == "HF") {
        flt = true;
        bytes = m == "SF" ? 4 : m == "DF" ? 8 : m == "HF" ? 2 : 16;
      }
      if (bytes == 0) {
        warning(where, "unknown machine mode '" + m + "'");
      } else if (flt && bytes == 2) {
        type = basic(CK::Float16);
      } else if (flt) {
        type = basic(bytes == 4 ? CK::Float : bytes == 8 ? CK::Double : bytes == 2 ? CK::Float16 : CK::LDouble);
      } else if (r.is_integer()) {
        CK k = CK::Int;
        if (bytes == 1) k = uns ? CK::UChar : CK::SChar;
        else if (bytes == t.short_.size) k = uns ? CK::UShort : CK::Short;
        else if (bytes == t.int_.size) k = uns ? CK::UInt : CK::Int;
        else if (bytes == t.long_.size) k = uns ? CK::ULong : CK::Long;
        else if (bytes == t.llong.size) k = uns ? CK::ULLong : CK::LLong;
        else k = uns ? CK::UInt128 : CK::Int128;
        type = basic(k);
      }
    }
    if (a.vector_size > 0) {
      auto v = CType::make(CK::Vector, type);
      v->vector_bytes = a.vector_size;
      v->align = a.vector_size;
      type = v;
    }
    return type;
  }

  // --- Enums --------------------------------------------------------------------------------

  CTypePtr enum_specifier(const Token& kw) {
    Attrs ea = attributes();
    std::string tag;
    Token tag_at = kw;
    if (peek().kind == Tok::Ident && !is_attribute_start()) {
      tag_at = take();
      tag = tag_at.text;
    }
    ea.merge(attributes());
    int fixed = 0;
    if (at(":")) {
      (void)take();
      const CTypePtr under = type_name_specifiers_only();
      fixed = static_cast<int>(size_of(*under, t));
    }
    if (!at("{")) {
      if (tag.empty()) fail(peek(), "expected '{' before " + quoted(peek()));
      if (CTypePtr found = lookup_tag(tag)) {
        if (found->kind != CK::Enum) fail(tag_at, "'" + tag + "' defined as wrong kind of tag");
        return found;
      }
      // A forward reference to an enum (GNU): incomplete until defined.
      auto e = std::make_shared<EnumDef>();
      e->tag = tag;
      e->name = tag;
      e->file = kw.file;
      e->fixed_size = fixed;
      e->complete = fixed > 0;
      auto type = CType::make(CK::Enum);
      type->enumdef = e;
      declare_tag(tag, type);
      return type;
    }
    CTypePtr type;
    if (!tag.empty()) {
      type = lookup_tag(tag, true);
      if (type != nullptr && (type->kind != CK::Enum || (type->enumdef->complete && !type->enumdef->values.empty()))) {
        error(tag_at, "redeclaration of 'enum " + tag + "'");
        type = nullptr;
      }
    }
    if (type == nullptr) {
      auto e = std::make_shared<EnumDef>();
      e->tag = tag;
      type = CType::make(CK::Enum);
      type->enumdef = e;
      if (!tag.empty()) declare_tag(tag, type);
    }
    EnumDef& e = *type->enumdef;
    if (e.file < 0) e.file = kw.file;  // one declared before keeps its first header
    if (fixed > 0) e.fixed_size = fixed;
    expect("{");
    std::int64_t next = 0;
    bool big_unsigned = false;  ///< the value is past INT64_MAX, held as a negative
    while (!at("}")) {
      Token name;
      std::int64_t value = next;
      try {
        name = expect_ident();
        (void)attributes();
        if (accept("=")) {
          const Token w = peek();
          const Operand v = conditional();
          if (!v.value || v.value->is_float) {
            error(w, "enumerator value for '" + name.text + "' is not an integer constant");
          } else {
            value = v.value->i;
            big_unsigned = is_unsigned(*v.type) && value < 0;
          }
        }
        // MSVC's (an enum without an underlying type given): each enumerator an int, a value
        // past its range converted to it.
        if (!t.enum_widens && e.fixed_size == 0) {
          value = normalize(value, t.int_.size * 8, true);
          big_unsigned = false;
        }
      } catch (const SyntaxError&) {
        // On to the next enumerator (clang's), or the end of the enum (GCC's).
        if (!skip_to_any(o.gcc_recovery ? std::initializer_list<std::string_view>{"}"} : std::initializer_list<std::string_view>{",", "}"})) throw;
        if (!accept(",")) break;
        continue;
      }
      e.values.emplace_back(name.text, value);
      if (scopes.back().names.contains(name.text)) error(name, "redefinition of enumerator '" + name.text + "'");
      Symbol sym;
      sym.kind = Symbol::Kind::EnumConst;
      sym.value = value;
      const bool fits_int = !big_unsigned && value >= std::numeric_limits<std::int32_t>::min() && value <= std::numeric_limits<std::int32_t>::max();
      if (fits_int) {
        sym.type = basic(CK::Int);
      } else if (!big_unsigned && value >= 0 && value <= 0xffffffffLL) {
        sym.type = basic(CK::UInt);
      } else {
        sym.type = basic(big_unsigned ? CK::ULLong : CK::LLong);
      }
      declare(name.text, sym);
      next = value + 1;
      if (!accept(",")) break;
    }
    expect("}");
    ea.merge(attributes());
    e.packed = ea.packed;
    e.complete = true;
    if (e.name.empty()) e.name = !tag.empty() ? tag : "enum_" + std::to_string(anon_count++);
    unit.entities.push_back({Entity::Kind::Enum, e.name, type, kw.file, kw.line, true});
    return type;
  }

  /// A type name of specifiers alone (an enum's underlying type).
  CTypePtr type_name_specifiers_only() {
    Specs s = specifiers(false);
    if (s.type == nullptr) fail(peek(), "expected a type before " + quoted(peek()));
    return s.type;
  }

  // --- Declarators --------------------------------------------------------------------------

  /// Whether "(" at peek(n) starts a nested declarator rather than a function's parameters.
  [[nodiscard]] bool nested_declarator(std::size_t n, DeclKind kind) {
    const Token& next = peek(n + 1);
    if (next.kind == Tok::Punct) return next.text == "*" || next.text == "^" || next.text == "(" || (next.text == "[" && peek(n + 2).is("["));
    if (next.kind != Tok::Ident) return false;
    if (convention_keyword(next.text) || is_attribute_start(n + 1)) return true;
    if (kind == DeclKind::Abstract) return false;
    if (kind == DeclKind::Param) return !starts_specifiers(n + 1);
    return !is_typedef_name(next);
  }

  Declared declarator(CTypePtr base, DeclKind kind) {
    Declared d;
    d.at = peek();
    // Pointers, with their qualifiers, attributes and calling conventions.
    const CTypePtr base_type = base;
    CTypePtr type = std::move(base);
    for (;;) {
      if (is_attribute_start()) {
        d.attrs.merge(attributes());
        continue;
      }
      const Token& tk = peek();
      if (tk.kind == Tok::Ident && (is_qualifier(tk.text) || tk.text == "_Atomic")) {
        // MSVC's __ptr32 and __ptr64 give the pointer before them its size.
        if ((tk.text == "__ptr32" || tk.text == "__ptr64") && type->kind == CK::Pointer && type != base_type) {
          auto sized = std::make_shared<CType>(*type);
          sized->pointer_size = tk.text == "__ptr32" ? 4 : 8;
          type = sized;
        }
        (void)take();
        continue;
      }
      if (tk.kind == Tok::Ident) {
        if (const auto c = convention_keyword(tk.text)) {
          (void)take();
          if (!c->empty()) d.attrs.convention = *c;
          continue;
        }
      }
      if (tk.kind == Tok::Punct && (tk.text == "*" || tk.text == "^")) {
        (void)take();
        type = pointer_to(type);
        continue;
      }
      break;
    }
    // The direct declarator.
    std::shared_ptr<CType> hole;
    Declared inner;
    int pending_number = 0;
    if (at("(") && nested_declarator(0, kind)) {
      (void)take();
      pending_number = func_count++;
      hole = std::make_shared<CType>();
      inner = declarator(hole, kind);
      expect(")");
      d.name = inner.name;
      d.at = inner.at;
      d.attrs.merge(inner.attrs);
    } else if (peek().kind == Tok::Ident && kind != DeclKind::Abstract && !is_attribute_start()) {
      d.at = take();
      d.name = d.at.text;
    } else if (kind == DeclKind::Normal || kind == DeclKind::Member) {
      fail(peek(), "expected identifier or '(' before " + quoted(peek()));
    }
    // Suffixes.
    std::vector<Suffix> suffixes;
    for (;;) {
      if (at("[") && !peek(1).is("[")) {
        const Token open = take();
        Suffix sx;
        while (peek().is("static") || (peek().kind == Tok::Ident && is_qualifier(peek().text))) (void)take();
        if (at("*") && peek(1).is("]")) {
          (void)take();
        } else if (!at("]")) {
          const int errors_before = pp.errors();
          const Operand n = assignment();
          if (n.value && !n.value->is_float) {
            if (n.value->i < 0) error(open, "size of array '" + d.name + "' is negative");
            sx.count = n.value->i;
          } else {
            // A variable length array, or a size in error: not a flexible array either way.
            if (scopes.size() == 1 && kind != DeclKind::Param && pp.errors() == errors_before && n.type->real().kind != CK::Error) {
              error(open, "variably modified '" + d.name + "' at file scope");
            }
            sx.count = 0;
          }
        }
        expect("]");
        suffixes.push_back(std::move(sx));
        continue;
      }
      if (at("(")) {
        const Token open = take();
        Suffix sx;
        sx.function = true;
        sx.number = pending_number != 0 ? pending_number : func_count++;
        pending_number = 0;
        sx.file = open.file;
        parameters(sx);
        suffixes.push_back(std::move(sx));
        continue;
      }
      break;
    }
    // Innermost first: x[2](int) is an array of functions, x(int)[2] a function returning an array.
    for (auto it = suffixes.rbegin(); it != suffixes.rend(); ++it) {
      if (it->function) {
        const CType& rr = type->real();
        if (rr.kind == CK::Function) error(d.at, "'" + d.name + "' declared as function returning a function");
        if (rr.kind == CK::Array) error(d.at, "'" + d.name + "' declared as function returning an array");
        auto f = CType::make(CK::Function, type);
        f->params = std::move(it->params);
        f->variadic = it->variadic;
        f->prototype = it->prototype;
        f->file = it->file;
        f->name = "_func_" + std::to_string(it->number);
        if (!it->identifiers.empty() || !it->prototype) {
          d.identifiers = it->identifiers;
          d.kr = true;
        }
        type = f;
      } else {
        if (type->real().kind == CK::Function) error(d.at, "declaration of '" + d.name + "' as array of functions");
        type = array_of(type, it->count);
      }
    }
    if (hole != nullptr) {
      *hole = *type;
      type = inner.type;
      if (!inner.identifiers.empty() || inner.kr) {
        d.identifiers = inner.identifiers;
        d.kr = inner.kr;
      }
    }
    d.attrs.merge(attributes(false));
    d.type = type;
    return d;
  }

  /// The function type a declarator declares (the first through its pointers and arrays) is named
  /// after it; others in it (a function's returned function pointer's) keep their _func_N.
  void name_functions(const CTypePtr& type, const std::string& name) {
    if (name.empty()) return;  // an abstract declarator's keeps its _func_N
    CType* at = type.get();
    for (int i = 0; at != nullptr && i < 64; ++i) {
      if (at->kind == CK::Function) {
        at->name = name;
        return;
      }
      if (at->kind != CK::Pointer && at->kind != CK::Array) return;
      at = at->base.get();
    }
  }

  void parameters(Suffix& sx) {
    if (accept(")")) {
      sx.prototype = false;
      return;
    }
    // A K&R identifier list.
    if (peek().kind == Tok::Ident && !starts_specifiers() && (peek(1).is(",") || peek(1).is(")"))) {
      sx.prototype = false;
      for (;;) {
        sx.identifiers.push_back(expect_ident().text);
        if (!accept(",")) break;
      }
      expect(")");
      return;
    }
    scopes.emplace_back();
    scopes.back().prototype = true;
    try {
      for (;;) {
        if (accept("...")) {
          sx.variadic = true;
          break;
        }
        const Token at_param = peek();
        Specs s;
        Declared d;
        try {
          s = specifiers(true, true);
          if (s.type == nullptr) fail(at_param, "expected declaration specifiers or '...' before " + quoted(at_param));
          d = declarator(s.type, DeclKind::Param);
        } catch (const SyntaxError&) {
          // On to the next parameter, as the compilers go on.
          if (!skip_to_any({",", ")"})) throw;
          sx.params.push_back({"", basic(CK::Error)});
          if (!accept(",")) break;
          continue;
        }
        Attrs all = s.attrs;
        all.merge(d.attrs);
        CTypePtr type = apply_type_attributes(d.type, all, d.at);
        if (o.name_function_objects) name_functions(type, d.name);
        const CType& r = type->real();
        // (void) is no parameters.
        if (r.kind == CK::Void && d.name.empty() && sx.params.empty() && at(")")) break;
        if (r.kind == CK::Void) error(at_param, "parameter " + std::to_string(sx.params.size() + 1) + " has void type");
        // Arrays and functions as parameters are pointers.
        if (r.kind == CK::Array) type = pointer_to(r.base != nullptr ? r.base : basic(CK::Char));
        if (r.kind == CK::Function) type = pointer_to(type);
        sx.params.push_back({d.name, type});
        Symbol sym;
        sym.kind = Symbol::Kind::Object;
        sym.type = type;
        declare(d.name, sym);
        if (!accept(",")) break;
      }
    } catch (const SyntaxError&) {
      scopes.pop_back();
      throw;
    }
    scopes.pop_back();
    expect(")");
  }

  /// A type name: specifiers and an abstract declarator.
  CTypePtr type_name() {
    Specs s = specifiers(false);
    if (s.type == nullptr) fail(peek(), "expected a type name before " + quoted(peek()));
    Declared d = declarator(s.type, DeclKind::Abstract);
    Attrs all = s.attrs;
    all.merge(d.attrs);
    return apply_type_attributes(d.type, all, d.at);
  }

  /// Where a declarator gives a calling convention or noreturn, its function takes it.
  static void apply_function_attributes(const CTypePtr& type, const Attrs& a, bool noreturn) {
    CType* at = type.get();
    for (int i = 0; at != nullptr && i < 64; ++i) {
      if (at->kind == CK::Function) {
        if (!a.convention.empty()) at->convention = a.convention;
        if (a.noreturn || noreturn) at->noreturn = true;
        return;
      }
      if (at->kind != CK::Pointer) return;
      at = at->base.get();
    }
  }

  // --- Declarations -------------------------------------------------------------------------

  void static_assertion() {
    const Token kw = take();
    expect("(");
    const Token w = peek();
    const Operand v = conditional();
    std::string message;
    if (accept(",")) {
      while (peek().kind == Tok::String) message += take().text;
    }
    expect(")");
    expect(";");
    if (!v.value) {
      error(w, "expression in static assertion is not an integer constant expression");
    } else if ((v.value->is_float ? v.value->f : static_cast<double>(v.value->i)) == 0) {
      error(kw, message.empty() ? std::string("static assertion failed") : "static assertion failed: " + message);
    }
  }

  /// Objective-C's @interface … @end and its kin.
  void objc_block() {
    const Token at_sign = take();
    const Token kw = take();
    ++unit.objc_skipped;
    if (objc_noted.insert(at_sign.file).second) note(at_sign, "Objective-C declarations are skipped (from @" + kw.text + " on)");
    if (kw.text == "class" || (kw.text == "protocol" && (peek(1).is(";") || peek(1).is(",")))) {
      while (!at_eof() && !at(";")) (void)take();
      accept(";");
      return;
    }
    if (kw.text == "interface" || kw.text == "protocol" || kw.text == "implementation") {
      while (!at_eof()) {
        const Token tk = take();
        if (tk.kind == Tok::Other && tk.text == "@" && peek().is("end")) {
          (void)take();
          return;
        }
      }
      return;
    }
    // @compatibility_alias and the rest: to the end of the declaration.
    while (!at_eof() && !at(";")) (void)take();
    accept(";");
  }

  void external_declaration() {
    in_body = false;
    const int d0 = brace_depth;
    try {
      declaration(true);
    } catch (const SyntaxError&) {
      ++unit.skipped;
      recover(d0, false);
    }
  }

  /// After an error in a list: on to the next of `stops` at this nesting (not taken). False where a
  /// ';' or an unmatched closer comes first: the error is the declaration's.
  bool skip_to_any(std::initializer_list<std::string_view> stops) {
    int depth = 0;
    for (;;) {
      const Token& tk = peek();
      if (tk.kind == Tok::Eof) return false;
      if (tk.kind == Tok::Punct) {
        if (depth == 0 && std::ranges::find(stops, std::string_view(tk.text)) != stops.end()) return true;
        if (depth == 0 && (tk.text == ";" || tk.text == "{")) return false;
        if (tk.text == "(" || tk.text == "[" || tk.text == "{") ++depth;
        if (tk.text == ")" || tk.text == "]" || tk.text == "}") {
          if (depth == 0) return false;
          --depth;
        }
      }
      (void)take();
    }
  }

  /// After an error: on to the end of the declaration or statement, its ';' taken, or (where
  /// `in_block`) to the '}' that closes the block it's in, not taken.
  void recover(int d0, bool in_block) {
    const bool body = in_body;
    for (;;) {
      const Token& tk = peek();
      if (tk.kind == Tok::Eof) return;
      if (brace_depth == d0 && tk.kind == Tok::Punct) {
        if (tk.text == ";") {
          (void)take();
          return;
        }
        if (tk.text == "}") {
          if (in_block) return;
          (void)take();  // a stray '}'
          return;
        }
      }
      const bool closing = tk.kind == Tok::Punct && tk.text == "}";
      (void)take();
      if (closing && brace_depth == d0 && body) return;
      if (brace_depth < d0) return;
    }
  }

  void declaration(bool file_scope) {
    if (accept(";")) return;
    const Token& first = peek();
    if (is_static_assert(first)) {
      static_assertion();
      return;
    }
    if (first.kind == Tok::Other && first.text == "@") {
      objc_block();
      return;
    }
    if (first.is("extern") && peek(1).kind == Tok::String) {
      const Token kw = take();
      const Token lang = take();
      if (lang.text != "\"C\"" && lang.text != "\"C++\"") warning(lang, "unknown linkage " + lang.text);
      if (accept("{")) {
        while (!at("}") && !at_eof()) external_declaration();
        expect("}");
        return;
      }
      (void)kw;
      declaration(file_scope);
      return;
    }
    if ((first.is("__asm__") || first.is("asm") || first.is("__asm")) && peek(1).is("(")) {
      // Top-level asm.
      (void)take();
      expect("(");
      (void)balanced_until_close();
      expect(";");
      return;
    }
    if (first.kind == Tok::Ident && first.text == "namespace" && !is_typedef_name(first)) {
      // C++: a namespace's block, whole.
      const Token kw = take();
      error(kw, "unknown type name 'namespace' (C++ isn't read)");
      while (!at_eof() && !at("{") && !at(";")) (void)take();
      if (accept("{")) {
        int depth = 1;
        while (depth > 0 && !at_eof()) {
          const Token b = take();
          if (b.kind == Tok::Punct && b.text == "{") ++depth;
          if (b.kind == Tok::Punct && b.text == "}") --depth;
        }
      } else {
        accept(";");
      }
      ++unit.skipped;
      return;
    }
    if (first.kind == Tok::Ident && (first.text == "class" || first.text == "template" || first.text == "using") && !is_typedef_name(first)) {
      fail(first, "unknown type name '" + first.text + "' (C++ isn't read)");
    }
    const Token start = peek();
    const int errors_at_start = pp.errors();
    Specs s = specifiers(true, file_scope);
    if (s.type == nullptr) {
      if (start.kind == Tok::Ident && peek(1).kind == Tok::Ident) fail(start, "unknown type name '" + start.text + "'");
      if (start.kind == Tok::Ident && file_scope && !s.any) {
        // An old-style definition or declaration without a type (implicit int).
        error(start, "data definition has no type or storage class");
        s.type = basic(CK::Int);
      } else {
        fail(start, "expected declaration specifiers before " + quoted(start));
      }
    }
    if (accept(";")) return;  // struct S; or enum E {…};
    // An error in the specifiers is every declarator's.
    const bool specifier_errors = pp.errors() != errors_at_start;
    bool first_declarator = true;
    for (;;) {
      const int errors_before = specifier_errors ? -1 : pp.errors();
      Declared d = declarator(s.type, DeclKind::Normal);
      Attrs all = s.attrs;
      all.merge(d.attrs);
      // An asm label, and attributes after it.
      if (peek().is("__asm__") || peek().is("asm") || peek().is("__asm")) {
        (void)take();
        expect("(");
        (void)balanced_until_close();
        all.merge(attributes());
      }
      CTypePtr type = apply_type_attributes(d.type, all, d.at);
      apply_function_attributes(type, all, s.noreturn);
      const CType& r = type->real();
      const bool is_function = type->kind == CK::Function || (r.kind == CK::Function && (s.storage & kTypedef) == 0);
      // A function's and a typedef's function declarator is named after it; an object's as the
      // setting says.
      if (type->kind == CK::Function || (s.storage & kTypedef) != 0 || o.name_function_objects) name_functions(type, d.name);
      // A function definition.
      if (first_declarator && type->kind == CK::Function && (s.storage & kTypedef) == 0 && (at("{") || (d.kr && starts_specifiers()))) {
        if (!file_scope) error(d.at, "nested function '" + d.name + "' (a GNU extension) isn't read");
        function_definition(d, type, s);
        return;
      }
      first_declarator = false;
      if ((s.storage & kTypedef) != 0) {
        typedef_declared(d, type, all, pp.errors() != errors_before);
      } else {
        Symbol sym;
        sym.kind = is_function ? Symbol::Kind::Function : Symbol::Kind::Object;
        sym.type = type;
        if (accept("=")) {
          const Token init = peek();
          const std::int64_t n = initializer(type);
          // int a[] = {…}: its size from what initializes it.
          if (type->kind == CK::Array && type->count < 0 && n >= 0) {
            auto sized = array_of(type->base, n);
            sym.type = sized;
            type = sized;
          }
          if (is_function) error(init, "function '" + d.name + "' is initialized like a variable");
        }
        sym.invalid = pp.errors() != errors_before;
        if (redeclared(d, sym)) declare(d.name, sym);
        if (file_scope) {
          unit.entities.push_back({is_function ? Entity::Kind::Function : Entity::Kind::Object, d.name, type, d.at.file, d.at.line, false});
          unit.entities.back().invalid = sym.invalid;
        }
      }
      if (accept(",")) continue;
      if (!at(";")) {
        if (at("{")) fail(peek(), "expected ';', ',' or '=' before '{' (a function definition isn't allowed here)");
        fail(peek(), "expected ';', ',' or '=' before " + quoted(peek()));
      }
      (void)take();
      return;
    }
  }

  /// An object or function declared again in the same scope: of a compatible type, and a symbol of
  /// the same kind. False where it's another kind of symbol: the first stays.
  bool redeclared(const Declared& d, const Symbol& now) {
    const auto prior = scopes.back().names.find(d.name);
    if (prior == scopes.back().names.end()) return true;
    const Symbol& was = prior->second;
    if (was.kind == Symbol::Kind::Typedef || was.kind == Symbol::Kind::EnumConst) {
      if (!was.invalid) error(d.at, "'" + d.name + "' redeclared as different kind of symbol");
      return was.invalid;
    }
    if (scopes.size() == 1 && !was.invalid && !compatible(*was.type, *now.type)) {
      error(d.at, "conflicting types for '" + d.name + "'; have '" + spelled(*now.type) + "'");
    }
    return true;
  }

  /// C's compatible types, as far as redeclarations need: an array of unknown size is compatible
  /// with a sized one, a function without a prototype with one that has it.
  [[nodiscard]] bool compatible(const CType& a0, const CType& b0) const {
    const CType& a = a0.real();
    const CType& b = b0.real();
    if (a.kind == CK::Function && b.kind == CK::Function) {
      if (a.base == nullptr || b.base == nullptr || !compatible(*a.base, *b.base)) return false;
      if (!a.prototype || !b.prototype) return true;
      if (a.params.size() != b.params.size() || a.variadic != b.variadic) return false;
      for (std::size_t i = 0; i < a.params.size(); ++i) {
        if (!compatible(*a.params[i].type, *b.params[i].type)) return false;
      }
      return true;
    }
    if (a.kind == CK::Enum && b.real().is_integer() && b.kind != CK::Enum) return a.enumdef != nullptr && size_of(a, t) == size_of(b, t);
    if (b.kind == CK::Enum && a.is_integer() && a.kind != CK::Enum) return compatible(b, a);
    return same_type(a, b);
  }

  void typedef_declared(const Declared& d, const CTypePtr& type, const Attrs& a, bool had_errors) {
    if (d.name.empty()) return;
    if (const auto prior = scopes.back().names.find(d.name); prior != scopes.back().names.end() && !prior->second.invalid) {
      // A redefinition: allowed of the same type (C11), else an error and the first stays.
      if (prior->second.kind != Symbol::Kind::Typedef) {
        error(d.at, "'" + d.name + "' redeclared as different kind of symbol");
        return;
      }
      if (!same_type(*prior->second.type, *type)) {
        error(d.at, "conflicting types for '" + d.name + "'; have '" + spelled(*type) + "'");
        if (!o.gcc_recovery) return;
        had_errors = true;
      } else if (prior->second.type->kind == CK::Typedef && same_type(*prior->second.type->base, *type)) {
        return;  // the same again: the first stays, as Ghidra keeps it
      }
    }
    // A typedef of an anonymous structure or union names it (Ghidra's), and its aligned attribute is
    // the structure's alignment (GCC doesn't pad its size for it).
    if (type->kind == CK::Record && type->record->tag.empty() && (type->record->name.starts_with("_struct_") || type->record->name.starts_with("_union_"))) {
      type->record->name = d.name;
      if (a.aligned > 0) {
        type->record->typedef_align = std::max(type->record->typedef_align, a.aligned);
        type->record->laid = false;
      }
    }
    // One of an anonymous enum too, where the setting says.
    if (o.rename_typedef_enums && type->kind == CK::Enum && type->enumdef->tag.empty() && type->enumdef->name.starts_with("enum_")) {
      type->enumdef->name = d.name;
    }
    auto td = CType::make(CK::Typedef, type);
    td->name = d.name;
    td->file = d.at.file;
    td->align = a.aligned;
    Symbol sym;
    sym.kind = Symbol::Kind::Typedef;
    sym.type = td;
    sym.invalid = had_errors;
    declare(d.name, sym);
    if (trace) std::fprintf(stderr, "typedef %s at %d:%d scope %zu%s\n", d.name.c_str(), d.at.file, d.at.line, scopes.size(), had_errors ? " (invalid)" : "");
    unit.entities.push_back({Entity::Kind::Typedef, d.name, td, d.at.file, d.at.line, false});
    unit.entities.back().invalid = had_errors;
  }

  void function_definition(const Declared& d, const CTypePtr& type, const Specs& s) {
    in_body = true;
    Symbol sym;
    sym.kind = Symbol::Kind::Function;
    sym.type = type;
    if (scopes.size() == 1 && !defined_functions.insert(d.name).second) error(d.at, "redefinition of '" + d.name + "'");
    if (redeclared(d, sym)) declare(d.name, sym);
    scopes.emplace_back();
    // K&R: the parameters' declarations before the body.
    if (d.kr) {
      std::map<std::string, CTypePtr, std::less<>> given;
      while (!at("{") && !at_eof()) {
        Specs ps = specifiers(true);
        if (ps.type == nullptr) fail(peek(), "expected declaration specifiers before " + quoted(peek()));
        for (;;) {
          Declared pd = declarator(ps.type, DeclKind::Normal);
          if (o.name_function_objects) name_functions(pd.type, pd.name);
          CTypePtr pt = pd.type;
          if (pt->real().kind == CK::Array) pt = pointer_to(pt->real().base);
          given[pd.name] = pt;
          if (!accept(",")) break;
        }
        expect(";");
      }
      type->params.clear();
      for (const std::string& name : d.identifiers) {
        const auto it = given.find(name);
        type->params.push_back({name, it != given.end() ? it->second : basic(CK::Int)});
      }
    }
    for (const Param& p : type->params) {
      Symbol ps;
      ps.kind = Symbol::Kind::Object;
      ps.type = p.type;
      declare(p.name, ps);
    }
    Symbol func_name;
    func_name.kind = Symbol::Kind::Object;
    func_name.type = array_of(basic(CK::Char), static_cast<std::int64_t>(d.name.size() + 1));
    for (const char* n : {"__func__", "__FUNCTION__", "__PRETTY_FUNCTION__"}) declare(n, func_name);
    unit.entities.push_back({Entity::Kind::Function, d.name, type, d.at.file, d.at.line, true});
    (void)s;
    try {
      compound_statement(false);
    } catch (const SyntaxError&) {
      scopes.pop_back();
      throw;
    }
    scopes.pop_back();
  }

  /// An initializer; how many elements a braced one has at its top (an array's size where none is
  /// given), -1 for an expression, or a string's length for a char array.
  std::int64_t initializer(const CTypePtr& type) {
    if (!at("{")) {
      const Operand v = assignment();
      if (v.string && type->real().kind == CK::Array) return size_of(*v.type, t) / std::max<std::int64_t>(1, size_of(*type->real().base, t));
      return -1;
    }
    expect("{");
    std::int64_t count = 0, index = 0;
    while (!at("}")) {
      if (at_eof()) fail(peek(), "expected '}' before end of input");
      // Designators: .member, [index], [first ... last], and GNU's "member:".
      bool designated = false;
      for (;;) {
        if (accept(".")) {
          (void)expect_ident();
          designated = true;
          continue;
        }
        if (at("[")) {
          (void)take();
          const Operand i = conditional();
          if (accept("...")) {
            const Operand j = conditional();
            if (j.value && !j.value->is_float) index = j.value->i;
          } else if (i.value && !i.value->is_float) {
            index = i.value->i;
          }
          expect("]");
          designated = true;
          continue;
        }
        break;
      }
      if (designated) {
        accept("=");
      } else if (peek().kind == Tok::Ident && peek(1).is(":")) {
        (void)take();
        (void)take();
      }
      const CType& r = type->real();
      (void)initializer(r.kind == CK::Array && r.base != nullptr ? r.base : basic(CK::Int));
      ++index;
      count = std::max(count, index);
      if (!accept(",")) break;
    }
    expect("}");
    return count;
  }

  // --- Statements ---------------------------------------------------------------------------

  void compound_statement(bool new_scope = true) {
    expect("{");
    if (new_scope) scopes.emplace_back();
    while (!at("}")) {
      if (at_eof()) {
        if (new_scope) scopes.pop_back();
        fail(peek(), "expected '}' at end of input");
      }
      const int d0 = brace_depth;
      try {
        block_item();
      } catch (const SyntaxError&) {
        recover(d0, true);
      }
    }
    if (new_scope) scopes.pop_back();
    expect("}");
  }

  [[nodiscard]] bool starts_declaration() {
    const Token& tk = peek();
    if (tk.kind != Tok::Ident && !is_attribute_start()) return false;
    if (is_static_assert(tk)) return true;
    if (tk.is("__extension__")) return starts_declaration_after(1);
    if (tk.kind == Tok::Ident && peek(1).is(":") && !is_typedef_name(tk)) return false;  // a label
    if (is_typedef_name(tk) && peek(1).is(":")) return false;
    return starts_specifiers();
  }
  [[nodiscard]] bool starts_declaration_after(std::size_t n) { return starts_specifiers(n); }

  void block_item() {
    if (starts_declaration()) {
      if (is_attribute_start() && !starts_specifiers_past_attributes()) {
        (void)attributes();
        statement();
        return;
      }
      declaration(false);
      return;
    }
    statement();
  }

  /// Attributes followed by ';' are a statement's (fallthrough), not a declaration's.
  [[nodiscard]] bool starts_specifiers_past_attributes() {
    std::size_t n = 0;
    while (is_attribute_start(n)) {
      // Skip "__attribute__ ( ( … ) )" or "[[ … ]]" or "__declspec ( … )".
      std::size_t depth = 0;
      ++n;
      if (peek(n - 1).is("[")) {
        ++n;
        while (!(peek(n).is("]") && peek(n + 1).is("]")) && peek(n).kind != Tok::Eof) ++n;
        n += 2;
        continue;
      }
      do {
        const Token& tk = peek(n);
        if (tk.kind == Tok::Eof) return false;
        if (tk.is("(")) ++depth;
        if (tk.is(")")) --depth;
        ++n;
      } while (depth > 0);
    }
    return starts_specifiers(n);
  }

  void statement() {
    const Token tk = peek();
    if (tk.kind == Tok::Punct) {
      if (tk.text == "{") {
        compound_statement();
        return;
      }
      if (tk.text == ";") {
        (void)take();
        return;
      }
    }
    if (tk.kind == Tok::Ident) {
      const std::string& w = tk.text;
      if (w == "if") {
        (void)take();
        expect("(");
        (void)expression();
        expect(")");
        statement();
        if (accept("else")) statement();
        return;
      }
      if (w == "switch" || w == "while") {
        (void)take();
        expect("(");
        (void)expression();
        expect(")");
        statement();
        return;
      }
      if (w == "do") {
        (void)take();
        statement();
        if (!accept("while")) fail(peek(), "expected 'while' before " + quoted(peek()));
        expect("(");
        (void)expression();
        expect(")");
        expect(";");
        return;
      }
      if (w == "for") {
        (void)take();
        expect("(");
        scopes.emplace_back();
        try {
          if (starts_declaration()) {
            declaration(false);
          } else {
            if (!at(";")) (void)expression();
            expect(";");
          }
          if (!at(";")) (void)expression();
          expect(";");
          if (!at(")")) (void)expression();
          expect(")");
          statement();
        } catch (const SyntaxError&) {
          scopes.pop_back();
          throw;
        }
        scopes.pop_back();
        return;
      }
      if (w == "goto") {
        (void)take();
        if (accept("*")) {
          (void)expression();
        } else {
          (void)expect_ident();
        }
        expect(";");
        return;
      }
      if (w == "continue" || w == "break" || (w == "__leave" && o.ms_extensions)) {
        (void)take();
        expect(";");
        return;
      }
      if (w == "return") {
        (void)take();
        if (!at(";")) (void)expression();
        expect(";");
        return;
      }
      if (w == "case") {
        (void)take();
        const Token v = peek();
        const Operand c = conditional();
        if (!c.value) error(v, "case label does not reduce to an integer constant");
        if (accept("...")) (void)conditional();
        expect(":");
        if (!at("}")) statement();
        return;
      }
      if (w == "default" && peek(1).is(":")) {
        (void)take();
        (void)take();
        if (!at("}")) statement();
        return;
      }
      if (w == "__label__") {
        (void)take();
        for (;;) {
          (void)expect_ident();
          if (!accept(",")) break;
        }
        expect(";");
        return;
      }
      if (w == "__try" && o.ms_extensions) {
        (void)take();
        compound_statement();
        if (accept("__except")) {
          expect("(");
          (void)expression();
          expect(")");
          compound_statement();
        } else if (accept("__finally")) {
          compound_statement();
        }
        return;
      }
      if (w == "asm" || w == "__asm__" || w == "__asm") {
        (void)take();
        if (at("{") && o.ms_extensions) {
          // MSVC's __asm { … }.
          int depth = 0;
          do {
            const Token a = take();
            if (a.is("{")) ++depth;
            if (a.is("}")) --depth;
            if (a.kind == Tok::Eof) return;
          } while (depth > 0);
          return;
        }
        while (peek().kind == Tok::Ident && (peek().text == "volatile" || peek().text == "__volatile__" || peek().text == "inline" || peek().text == "goto")) (void)take();
        if (at("(")) {
          (void)take();
          (void)balanced_until_close();
          expect(";");
          return;
        }
        // MSVC's one-line __asm: to the end of its line.
        if (!o.ms_extensions) fail(peek(), "expected '(' before " + quoted(peek()));
        const int line = tk.line;
        while (!at_eof() && peek().line == line && !at("}")) (void)take();
        accept(";");
        return;
      }
      if (peek(1).is(":") && !is_typedef_name(tk) && peek(1).kind == Tok::Punct) {
        (void)take();
        (void)take();
        (void)attributes();
        if (!at("}")) statement();
        return;
      }
    }
    (void)expression();
    expect(";");
  }

  // --- Expressions --------------------------------------------------------------------------

  Operand error_operand() {
    Operand op;
    op.type = basic(CK::Error);
    return op;
  }

  Operand expression() {
    Operand op = assignment();
    while (at(",")) {
      (void)take();
      Operand rhs = assignment();
      op = rvalue(rhs);
      op.value.reset();  // a comma operator isn't a constant expression
    }
    return op;
  }

  Operand assignment() {
    Operand lhs = conditional();
    const Token& tk = peek();
    if (tk.kind == Tok::Punct) {
      static const std::set<std::string, std::less<>> kOps = {"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|="};
      if (kOps.contains(tk.text)) {
        (void)take();
        (void)assignment();
        Operand out;
        out.type = lhs.type;
        return out;
      }
    }
    return lhs;
  }

  Operand conditional() {
    Operand c = binary(1);
    if (!at("?")) return c;
    (void)take();
    const Operand cond = rvalue(c);
    Operand a;
    const bool elvis = at(":");
    if (elvis) {
      a = cond;
    } else {
      a = rvalue(expression());
    }
    expect(":");
    const Operand b = rvalue(conditional());
    Operand out;
    const CType& ra = a.type->real();
    const CType& rb = b.type->real();
    if (ra.is_arithmetic() && rb.is_arithmetic()) {
      out.type = common_type(a.type, b.type);
    } else if (ra.kind == CK::Pointer) {
      out.type = a.type;
    } else {
      out.type = b.type;
    }
    if (cond.value) {
      const bool truth = cond.value->is_float ? cond.value->f != 0 : cond.value->i != 0;
      const Operand& chosen = truth ? a : b;
      out.value = convert(chosen.value, *chosen.type, *out.type);
    }
    return out;
  }

  static int precedence(const Token& tk) {
    if (tk.kind != Tok::Punct) return 0;
    const std::string& s = tk.text;
    if (s == "||") return 1;
    if (s == "&&") return 2;
    if (s == "|") return 3;
    if (s == "^") return 4;
    if (s == "&") return 5;
    if (s == "==" || s == "!=") return 6;
    if (s == "<" || s == ">" || s == "<=" || s == ">=") return 7;
    if (s == "<<" || s == ">>") return 8;
    if (s == "+" || s == "-") return 9;
    if (s == "*" || s == "/" || s == "%") return 10;
    return 0;
  }

  Operand binary(int min) {
    Operand lhs = cast_expression();
    for (;;) {
      const int p = precedence(peek());
      if (p < min || p == 0) return lhs;
      const Token op = take();
      Operand rhs = binary(p + 1);
      lhs = apply_binary(op, rvalue(lhs), rvalue(rhs));
    }
  }

  static bool truth(const Value& v) { return v.is_float ? v.f != 0 : v.i != 0; }

  Operand apply_binary(const Token& op_tok, const Operand& a, const Operand& b) {
    const std::string& op = op_tok.text;
    Operand out;
    const CType& ra = a.type->real();
    const CType& rb = b.type->real();
    if (op == "&&" || op == "||") {
      out.type = basic(CK::Int);
      if (a.value) {
        const bool ta = truth(*a.value);
        if (op == "&&" && !ta) out.value = Value{false, 0, 0};
        else if (op == "||" && ta) out.value = Value{false, 1, 0};
        else if (b.value) out.value = Value{false, truth(*b.value) ? 1 : 0, 0};
      }
      return out;
    }
    const bool compare = op == "==" || op == "!=" || op == "<" || op == ">" || op == "<=" || op == ">=";
    // Pointer arithmetic.
    if (ra.kind == CK::Pointer || rb.kind == CK::Pointer) {
      if (compare) {
        out.type = basic(CK::Int);
        if (a.value && b.value && !a.value->is_float && !b.value->is_float) {
          const auto x = static_cast<std::uint64_t>(a.value->i), y = static_cast<std::uint64_t>(b.value->i);
          const bool r = op == "==" ? x == y : op == "!=" ? x != y : op == "<" ? x < y : op == ">" ? x > y : op == "<=" ? x <= y : x >= y;
          out.value = Value{false, r ? 1 : 0, 0};
        }
        return out;
      }
      if (ra.kind == CK::Pointer && rb.kind == CK::Pointer && op == "-") {
        out.type = ptrdiff_type();
        const std::int64_t elem = ra.base != nullptr ? std::max<std::int64_t>(1, size_of(*ra.base, t)) : 1;
        if (a.value && b.value) out.value = Value{false, (a.value->i - b.value->i) / elem, 0};
        return out;
      }
      const Operand& p = ra.kind == CK::Pointer ? a : b;
      const Operand& n = ra.kind == CK::Pointer ? b : a;
      out.type = p.type;
      if ((op == "+" || op == "-") && p.value && n.value && !n.value->is_float) {
        const CType& pr = p.type->real();
        const std::int64_t elem = pr.base != nullptr ? std::max<std::int64_t>(1, size_of(*pr.base, t)) : 1;
        out.value = Value{false, op == "+" ? p.value->i + n.value->i * elem : p.value->i - n.value->i * elem, 0};
      }
      return out;
    }
    if (!ra.is_arithmetic() || !rb.is_arithmetic()) {
      if (ra.kind != CK::Error && rb.kind != CK::Error && ra.kind != CK::Vector && rb.kind != CK::Vector) {
        error(op_tok, "invalid operands to binary " + op + " (have '" + spelled(*a.type) + "' and '" + spelled(*b.type) + "')");
      }
      out.type = ra.kind == CK::Vector ? a.type : rb.kind == CK::Vector ? b.type : basic(CK::Int);
      return out;
    }
    if (op == "<<" || op == ">>") {
      out.type = promoted(a.type);
      const auto x = convert(a.value, *a.type, *out.type);
      if (x && b.value && !b.value->is_float && !x->is_float) {
        const int bits = bits_of(*out.type);
        const std::int64_t n = b.value->i;
        if (n >= 0 && n < bits) {
          std::int64_t v = 0;
          if (op == "<<") {
            v = static_cast<std::int64_t>(static_cast<std::uint64_t>(x->i) << n);
          } else if (is_unsigned(*out.type)) {
            const std::uint64_t mask = bits >= 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << bits) - 1;
            v = static_cast<std::int64_t>((static_cast<std::uint64_t>(x->i) & mask) >> n);
          } else {
            v = x->i >> n;
          }
          out.value = convert(Value{false, v, 0}, *out.type, *out.type);
        }
      }
      return out;
    }
    const CTypePtr common = common_type(a.type, b.type);
    out.type = compare ? basic(CK::Int) : common;
    const auto x = convert(a.value, *a.type, *common);
    const auto y = convert(b.value, *b.type, *common);
    if (!x || !y) return out;
    if (x->is_float || y->is_float) {
      if (op == "%" || op == "&" || op == "|" || op == "^") {
        error(op_tok, "invalid operands to binary " + op);
        return out;
      }
      const double p = x->f, q = y->f;
      if (compare) {
        const bool r = op == "==" ? p == q : op == "!=" ? p != q : op == "<" ? p < q : op == ">" ? p > q : op == "<=" ? p <= q : p >= q;
        out.value = Value{false, r ? 1 : 0, 0};
        return out;
      }
      double v = 0;
      if (op == "+") v = p + q;
      else if (op == "-") v = p - q;
      else if (op == "*") v = p * q;
      else if (op == "/") v = p / q;
      out.value = Value{true, 0, v};
      return out;
    }
    const bool uns = is_unsigned(*common);
    const std::uint64_t ux = static_cast<std::uint64_t>(x->i), uy = static_cast<std::uint64_t>(y->i);
    const std::int64_t sx = x->i, sy = y->i;
    if (compare) {
      bool r = false;
      if (op == "==") r = ux == uy;
      else if (op == "!=") r = ux != uy;
      else if (uns) r = op == "<" ? ux < uy : op == ">" ? ux > uy : op == "<=" ? ux <= uy : ux >= uy;
      else r = op == "<" ? sx < sy : op == ">" ? sx > sy : op == "<=" ? sx <= sy : sx >= sy;
      out.value = Value{false, r ? 1 : 0, 0};
      return out;
    }
    std::int64_t v = 0;
    if (op == "+") v = static_cast<std::int64_t>(ux + uy);
    else if (op == "-") v = static_cast<std::int64_t>(ux - uy);
    else if (op == "*") v = static_cast<std::int64_t>(ux * uy);
    else if (op == "&") v = static_cast<std::int64_t>(ux & uy);
    else if (op == "|") v = static_cast<std::int64_t>(ux | uy);
    else if (op == "^") v = static_cast<std::int64_t>(ux ^ uy);
    else if (op == "/" || op == "%") {
      if (uy == 0) return out;  // not a constant (an error only where a constant is needed)
      if (uns) {
        const int bits = bits_of(*common);
        const std::uint64_t mask = bits >= 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << bits) - 1;
        v = static_cast<std::int64_t>(op == "/" ? (ux & mask) / (uy & mask) : (ux & mask) % (uy & mask));
      } else {
        if (sx == std::numeric_limits<std::int64_t>::min() && sy == -1) return out;
        v = op == "/" ? sx / sy : sx % sy;
      }
    }
    out.value = convert(Value{false, v, 0}, *common, *common);
    return out;
  }

  /// Whether "(" at peek(0) starts a cast or compound literal.
  [[nodiscard]] bool paren_type_name() { return at("(") && starts_specifiers(1, false) && !peek(1).is("__extension__"); }

  Operand cast_expression() {
    if (paren_type_name()) {
      const Token open = take();
      const CTypePtr type = type_name();
      expect(")");
      if (at("{")) return postfix(compound_literal(type));
      const Operand v = rvalue(cast_expression());
      Operand out;
      out.type = type;
      const CType& r = type->real();
      if (r.kind == CK::Void) return out;
      if (r.kind == CK::Record || r.kind == CK::Array || r.kind == CK::Function) {
        // GNU's cast to a union is a value of it.
        if (!(r.kind == CK::Record && r.record->is_union)) error(open, "conversion to non-scalar type requested");
        return out;
      }
      out.value = convert(v.value, *v.type, *type);
      return out;
    }
    return unary();
  }

  Operand compound_literal(const CTypePtr& type) {
    CTypePtr ty = type;
    const std::int64_t n = initializer(type);
    if (type->kind == CK::Array && type->count < 0 && n >= 0) ty = array_of(type->base, n);
    Operand out;
    out.type = ty;
    out.lvalue = true;
    return out;
  }

  Operand size_or_align(bool size, const Token& kw) {
    CTypePtr type;
    if (paren_type_name()) {
      (void)take();
      type = type_name();
      expect(")");
      if (at("{")) {
        type = postfix(compound_literal(type)).type;
      }
    } else {
      const Operand op = unary();
      type = op.type;
    }
    Operand out;
    out.type = size_type();
    const CType& r = type->real();
    if (r.kind == CK::Error) return out;
    if (size && (r.kind == CK::Function || r.kind == CK::Void)) {
      out.value = Value{false, 1, 0};  // GNU's
      return out;
    }
    if ((r.kind == CK::Record && !r.record->complete) || (r.kind == CK::Enum && !r.enumdef->complete) || (r.kind == CK::Array && r.count < 0 && size)) {
      error(kw, std::string("invalid application of '") + (size ? "sizeof" : "_Alignof") + "' to incomplete type '" + spelled(*type) + "'");
      return out;
    }
    out.value = Value{false, size ? size_of(*type, t) : align_of(*type, t, false), 0};
    return out;
  }

  Operand unary() {
    const Token tk = peek();
    if (tk.kind == Tok::Punct) {
      const std::string& s = tk.text;
      if (s == "++" || s == "--") {
        (void)take();
        Operand op = unary();
        op.value.reset();
        op.lvalue = false;
        return op;
      }
      if (s == "&&") {
        // GNU's address of a label.
        (void)take();
        (void)expect_ident();
        Operand out;
        out.type = pointer_to(basic(CK::Void));
        return out;
      }
      if (s == "&") {
        (void)take();
        const Operand op = cast_expression();
        Operand out;
        out.type = pointer_to(op.type);
        if (op.address) out.value = Value{false, *op.address, 0};
        return out;
      }
      if (s == "*") {
        (void)take();
        const Operand op = rvalue(cast_expression());
        const CType& r = op.type->real();
        Operand out;
        out.lvalue = true;
        if (r.kind == CK::Pointer && r.base != nullptr) {
          out.type = r.base;
          if (op.value) out.address = op.value->i;
        } else {
          if (r.kind != CK::Error) error(tk, "invalid type argument of unary '*' (have '" + spelled(*op.type) + "')");
          out.type = basic(CK::Error);
        }
        if (out.type->real().kind == CK::Function) out.lvalue = false;
        return out;
      }
      if (s == "+" || s == "-" || s == "~" || s == "!") {
        (void)take();
        const Operand op = rvalue(cast_expression());
        Operand out;
        const CType& r = op.type->real();
        if (s == "!") {
          out.type = basic(CK::Int);
          if (op.value) out.value = Value{false, truth(*op.value) ? 0 : 1, 0};
          return out;
        }
        if (!r.is_arithmetic()) {
          if (r.kind != CK::Error && r.kind != CK::Vector) error(tk, "wrong type argument to unary " + std::string(s == "~" ? "complement" : s == "-" ? "minus" : "plus"));
          out.type = r.kind == CK::Vector ? op.type : basic(CK::Int);
          return out;
        }
        out.type = is_float(r) ? op.type : promoted(op.type);
        const auto v = convert(op.value, *op.type, *out.type);
        if (!v) return out;
        if (v->is_float) {
          if (s == "~") {
            error(tk, "wrong type argument to bit-complement");
            return out;
          }
          out.value = Value{true, 0, s == "-" ? -v->f : v->f};
          return out;
        }
        std::int64_t n = v->i;
        if (s == "-") n = static_cast<std::int64_t>(0 - static_cast<std::uint64_t>(n));
        if (s == "~") n = ~n;
        out.value = convert(Value{false, n, 0}, *out.type, *out.type);
        return out;
      }
    }
    if (tk.kind == Tok::Ident) {
      const std::string& w = tk.text;
      if (w == "sizeof") {
        const Token kw = take();
        return size_or_align(true, kw);
      }
      if (w == "_Alignof" || w == "__alignof__" || w == "__alignof" || w == "alignof") {
        const Token kw = take();
        return size_or_align(false, kw);
      }
      if (w == "__extension__") {
        (void)take();
        return cast_expression();
      }
      if (w == "__real__" || w == "__imag__" || w == "__real" || w == "__imag") {
        (void)take();
        Operand op = cast_expression();
        const CType& r = op.type->real();
        if (r.kind == CK::Complex && r.base != nullptr) op.type = r.base;
        op.value.reset();
        return op;
      }
    }
    return postfix(primary());
  }

  /// A member of a structure or union, through its anonymous members: its type and offset.
  struct Found {
    CTypePtr type;
    std::int64_t offset = 0;
    int bits = -1;
  };
  std::optional<Found> find_member(const Record& r, const std::string& name) {
    if (!r.laid) lay_out(const_cast<Record&>(r), t);
    for (const Member& m : r.members) {
      if (m.name == name) return Found{m.type, m.offset, m.bits};
      if (m.name.empty() && m.bits < 0) {
        const CType& mr = m.type->real();
        if (mr.kind == CK::Record && mr.record != nullptr) {
          if (auto inner = find_member(*mr.record, name)) {
            inner->offset += m.offset;
            return inner;
          }
        }
      }
    }
    return std::nullopt;
  }

  Operand postfix(Operand op) {
    for (;;) {
      const Token tk = peek();
      if (tk.kind != Tok::Punct) return op;
      if (tk.text == "[") {
        (void)take();
        const Operand index = rvalue(expression());
        expect("]");
        Operand base = rvalue(op);
        const Operand* ptr = &base;
        const Operand* idx = &index;
        if (base.type->real().kind != CK::Pointer && index.type->real().kind == CK::Pointer) std::swap(ptr, idx);
        const CType& pr = ptr->type->real();
        Operand out;
        out.lvalue = true;
        if (pr.kind == CK::Pointer && pr.base != nullptr) {
          out.type = pr.base;
          if (ptr->value && idx->value && !idx->value->is_float) out.address = ptr->value->i + idx->value->i * std::max<std::int64_t>(1, size_of(*pr.base, t));
        } else if (pr.kind == CK::Vector && pr.base != nullptr) {
          out.type = pr.base;
        } else {
          if (pr.kind != CK::Error) error(tk, "subscripted value is neither array nor pointer");
          out.type = basic(CK::Error);
        }
        op = out;
        continue;
      }
      if (tk.text == "(") {
        (void)take();
        std::vector<Operand> args;
        if (!at(")")) {
          for (;;) {
            args.push_back(assignment());
            if (!accept(",")) break;
          }
        }
        expect(")");
        const CType& r = op.type->real();
        const CType* f = r.kind == CK::Function ? &r : (r.kind == CK::Pointer && r.base != nullptr && r.base->real().kind == CK::Function) ? &r.base->real() : nullptr;
        Operand out;
        if (f != nullptr) {
          out.type = f->base != nullptr ? f->base : basic(CK::Int);
        } else {
          if (r.kind != CK::Error) error(tk, "called object is not a function or function pointer");
          out.type = basic(CK::Int);
        }
        op = out;
        continue;
      }
      if (tk.text == "." || tk.text == "->") {
        (void)take();
        const Token name = expect_ident();
        Operand base = tk.text == "->" ? rvalue(op) : op;
        const CType* rec = nullptr;
        std::optional<std::int64_t> addr;
        if (tk.text == "->") {
          const CType& pr = base.type->real();
          if (pr.kind == CK::Pointer && pr.base != nullptr) rec = &pr.base->real();
          if (base.value) addr = base.value->i;
        } else {
          rec = &base.type->real();
          addr = base.address;
        }
        Operand out;
        out.lvalue = true;
        if (rec == nullptr || rec->kind != CK::Record || rec->record == nullptr) {
          if (rec == nullptr || rec->kind != CK::Error) error(name, "request for member '" + name.text + "' in something not a structure or union");
          out.type = basic(CK::Error);
        } else if (!rec->record->complete) {
          error(name, "invalid use of incomplete type '" + spelled(*rec) + "'");
          out.type = basic(CK::Error);
        } else if (auto found = find_member(*rec->record, name.text)) {
          out.type = found->type;
          if (addr && found->bits < 0) out.address = *addr + found->offset;
        } else {
          error(name, "'" + spelled(*rec) + "' has no member named '" + name.text + "'");
          out.type = basic(CK::Error);
        }
        op = out;
        continue;
      }
      if (tk.text == "++" || tk.text == "--") {
        (void)take();
        op = rvalue(op);
        op.value.reset();
        continue;
      }
      return op;
    }
  }

  Operand integer_literal(const Token& tk) {
    std::string s = tk.text;
    std::erase(s, '\'');
    // Suffixes: u, l, ll, MSVC's i8 to i64, and their mixes.
    std::size_t end = s.size();
    bool u = false;
    int longs = 0;
    int msvc_bits = 0;
    const auto lower = [](char c) { return static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c); };
    for (;;) {
      if (end >= 3 && lower(s[end - 3]) == 'i' && s.compare(end - 2, 2, "64") == 0) {
        msvc_bits = 64;
        end -= 3;
        continue;
      }
      if (end >= 3 && lower(s[end - 3]) == 'i' && (s.compare(end - 2, 2, "32") == 0 || s.compare(end - 2, 2, "16") == 0)) {
        msvc_bits = s[end - 2] == '3' ? 32 : 16;
        end -= 3;
        continue;
      }
      if (end >= 2 && lower(s[end - 2]) == 'i' && s[end - 1] == '8') {
        msvc_bits = 8;
        end -= 2;
        continue;
      }
      if (end > 0 && lower(s[end - 1]) == 'u') {
        u = true;
        --end;
        continue;
      }
      if (end > 0 && lower(s[end - 1]) == 'l') {
        ++longs;
        --end;
        continue;
      }
      break;
    }
    if (msvc_bits != 0 && !o.ms_extensions) fail(tk, "invalid suffix on integer constant '" + tk.text + "'");
    const std::string digits = s.substr(0, end);
    int base = 10;
    std::size_t at = 0;
    if (digits.size() > 1 && digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X')) {
      base = 16;
      at = 2;
    } else if (digits.size() > 1 && digits[0] == '0' && (digits[1] == 'b' || digits[1] == 'B')) {
      base = 2;
      at = 2;
    } else if (digits.size() > 1 && digits[0] == '0') {
      base = 8;
      at = 1;
    }
    std::uint64_t v = 0;
    bool overflow = false;
    if (at >= digits.size() && base != 8) fail(tk, "invalid integer constant '" + tk.text + "'");
    for (std::size_t i = at; i < digits.size(); ++i) {
      const char c = lower(digits[i]);
      int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : 99;
      if (d >= base) fail(tk, "invalid digit in integer constant '" + tk.text + "'");
      const std::uint64_t next = v * static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(d);
      if (v > (std::numeric_limits<std::uint64_t>::max() - static_cast<std::uint64_t>(d)) / static_cast<std::uint64_t>(base)) overflow = true;
      v = next;
    }
    if (overflow) warning(tk, "integer constant is too large for its type");
    // The first type of the list for its form that holds it.
    std::vector<CK> list;
    const bool decimal = base == 10;
    if (msvc_bits == 64) {
      list = u ? std::vector<CK>{CK::ULLong} : std::vector<CK>{CK::LLong, CK::ULLong};
    } else if (longs >= 2) {
      list = u ? std::vector<CK>{CK::ULLong} : decimal ? std::vector<CK>{CK::LLong} : std::vector<CK>{CK::LLong, CK::ULLong};
    } else if (longs == 1) {
      list = u ? std::vector<CK>{CK::ULong, CK::ULLong} : decimal ? std::vector<CK>{CK::Long, CK::LLong} : std::vector<CK>{CK::Long, CK::ULong, CK::LLong, CK::ULLong};
    } else {
      list = u ? std::vector<CK>{CK::UInt, CK::ULong, CK::ULLong}
                : decimal ? std::vector<CK>{CK::Int, CK::Long, CK::LLong}
                          : std::vector<CK>{CK::Int, CK::UInt, CK::Long, CK::ULong, CK::LLong, CK::ULLong};
    }
    CK chosen = list.back();
    for (const CK k : list) {
      const int bits = bits_of(*basic(k));
      const bool uns = is_unsigned(*basic(k));
      const std::uint64_t max = bits >= 64 ? (uns ? std::numeric_limits<std::uint64_t>::max() : static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
                                           : (uns ? (std::uint64_t{1} << bits) - 1 : (std::uint64_t{1} << (bits - 1)) - 1);
      if (v <= max) {
        chosen = k;
        break;
      }
    }
    if (decimal && !u && v > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      warning(tk, "integer constant is so large that it is unsigned");
      chosen = CK::ULLong;
    }
    Operand out;
    out.type = basic(chosen);
    out.value = Value{false, static_cast<std::int64_t>(v), 0};
    return out;
  }

  Operand float_literal(const Token& tk) {
    std::string s = tk.text;
    std::erase(s, '\'');
    CK k = CK::Double;
    const auto ends = [&](std::string_view suffix) {
      if (s.size() <= suffix.size()) return false;
      for (std::size_t i = 0; i < suffix.size(); ++i) {
        char c = s[s.size() - suffix.size() + i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        if (c != suffix[i]) return false;
      }
      return true;
    };
    const bool hex = s.size() > 1 && (s[1] == 'x' || s[1] == 'X');
    const auto suffix = [&](CK kind, std::size_t n) {
      k = kind;
      s.resize(s.size() - n);
    };
    if (ends("f128")) {
      suffix(CK::Float128, 4);
    } else if (ends("bf16")) {
      suffix(CK::Float16, 4);
    } else if (ends("f16")) {
      suffix(CK::Float16, 3);
    } else if (ends("f32")) {
      suffix(CK::Float, 3);
    } else if (ends("f64")) {
      suffix(CK::Double, 3);
    } else if (ends("dd") || ends("df") || ends("dl")) {
      suffix(CK::Double, 2);
    } else if (ends("q") || ends("w")) {
      suffix(CK::Float128, 1);
    } else if (ends("f") && (!hex || s.find_first_of("pP") != std::string::npos)) {
      suffix(CK::Float, 1);
    } else if (ends("l")) {
      suffix(CK::LDouble, 1);
    }
    char* end = nullptr;
    const double v = std::strtod(s.c_str(), &end);
    if (end == nullptr || *end != '\0') fail(tk, "invalid floating constant '" + tk.text + "'");
    Operand out;
    out.type = basic(k);
    out.value = Value{true, 0, v};
    return out;
  }

  /// A character or string literal's code units, escapes done; `unit` bytes each.
  std::vector<std::uint32_t> literal_units(const Token& tk, std::size_t open, int width) {
    std::vector<std::uint32_t> out;
    const std::string& s = tk.text;
    const char quote = s[open];
    std::size_t i = open + 1;
    const auto push_code = [&](std::uint32_t c) {
      if (width == 1) {
        if (c < 0x80) {
          out.push_back(c);
        } else if (c < 0x800) {
          out.push_back(0xC0 | (c >> 6));
          out.push_back(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
          out.push_back(0xE0 | (c >> 12));
          out.push_back(0x80 | ((c >> 6) & 0x3F));
          out.push_back(0x80 | (c & 0x3F));
        } else {
          out.push_back(0xF0 | (c >> 18));
          out.push_back(0x80 | ((c >> 12) & 0x3F));
          out.push_back(0x80 | ((c >> 6) & 0x3F));
          out.push_back(0x80 | (c & 0x3F));
        }
      } else if (width == 2 && c >= 0x10000) {
        c -= 0x10000;
        out.push_back(0xD800 | (c >> 10));
        out.push_back(0xDC00 | (c & 0x3FF));
      } else {
        out.push_back(c);
      }
    };
    while (i < s.size() && s[i] != quote) {
      const auto c = static_cast<unsigned char>(s[i]);
      if (c != '\\') {
        ++i;
        if (width == 1) {
          out.push_back(c);  // a byte of UTF-8 is a char
          continue;
        }
        // UTF-8 in the source, as a wide literal's code points.
        std::uint32_t code = c;
        int more = 0;
        if (c >= 0xF0) {
          code = c & 0x07;
          more = 3;
        } else if (c >= 0xE0) {
          code = c & 0x0F;
          more = 2;
        } else if (c >= 0xC0) {
          code = c & 0x1F;
          more = 1;
        }
        for (int k = 0; k < more && i < s.size(); ++k, ++i) code = (code << 6) | (static_cast<unsigned char>(s[i]) & 0x3F);
        push_code(code);
        continue;
      }
      ++i;
      if (i >= s.size()) break;
      const char e = s[i++];
      switch (e) {
        case 'n': out.push_back('\n'); break;
        case 't': out.push_back('\t'); break;
        case 'r': out.push_back('\r'); break;
        case 'a': out.push_back('\a'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'v': out.push_back('\v'); break;
        case 'e':
        case 'E': out.push_back(27); break;
        case 'x': {
          std::uint64_t v = 0;
          while (i < s.size() && std::isxdigit(static_cast<unsigned char>(s[i])) != 0) {
            const char h = s[i++];
            v = v * 16 + static_cast<std::uint64_t>(h <= '9' ? h - '0' : (h | 0x20) - 'a' + 10);
          }
          out.push_back(static_cast<std::uint32_t>(v));
          break;
        }
        case 'u':
        case 'U': {
          const int n = e == 'u' ? 4 : 8;
          std::uint32_t v = 0;
          for (int k = 0; k < n && i < s.size(); ++k) {
            const char h = s[i++];
            v = v * 16 + static_cast<std::uint32_t>(h <= '9' ? h - '0' : (h | 0x20) - 'a' + 10);
          }
          push_code(v);
          break;
        }
        default:
          if (e >= '0' && e <= '7') {
            std::uint32_t v = static_cast<std::uint32_t>(e - '0');
            for (int k = 0; k < 2 && i < s.size() && s[i] >= '0' && s[i] <= '7'; ++k) v = v * 8 + static_cast<std::uint32_t>(s[i++] - '0');
            out.push_back(v);
          } else {
            out.push_back(static_cast<unsigned char>(e));
          }
      }
    }
    return out;
  }

  Operand char_literal(const Token& tk) {
    const std::size_t open = tk.text.find('\'');
    const std::string prefix = tk.text.substr(0, open);
    Operand out;
    if (prefix.empty() || prefix == "u8") {
      const auto units = literal_units(tk, open, 1);
      std::int64_t v = 0;
      if (units.size() == 1) {
        // A char, signed or not, as an int.
        v = static_cast<std::int64_t>(units[0] & 0xFF);
        if (prefix.empty() && !t.char_unsigned && v >= 0x80) v -= 0x100;
      } else {
        if (units.size() > 1) warning(tk, "multi-character character constant");
        for (const std::uint32_t u : units) v = (v << 8) | (u & 0xFF);
        v = normalize(v, t.int_.size * 8, true);
      }
      out.type = prefix == "u8" ? basic(CK::UChar) : basic(CK::Int);
      out.value = Value{false, v, 0};
      return out;
    }
    const auto units = literal_units(tk, open, prefix == "u" ? 2 : prefix == "U" ? 4 : t.wchar.size);
    out.type = prefix == "u" ? basic(CK::UShort) : prefix == "U" ? basic(CK::UInt) : wchar_type();
    out.value = convert(Value{false, units.empty() ? 0 : static_cast<std::int64_t>(units.back()), 0}, *basic(CK::ULLong), *out.type);
    return out;
  }

  Operand string_literal() {
    std::size_t total = 0;
    CTypePtr element = basic(CK::Char);
    while (peek().kind == Tok::String) {
      const Token tk = take();
      const std::size_t open = tk.text.find('"');
      const std::string prefix = tk.text.substr(0, open);
      if (prefix == "L") {
        element = wchar_type();
      } else if (prefix == "u") {
        element = basic(CK::UShort);
      } else if (prefix == "U") {
        element = basic(CK::UInt);
      }
      total += literal_units(tk, open, prefix.empty() || prefix == "u8" ? 1 : prefix == "L" ? t.wchar.size : prefix == "u" ? 2 : 4).size();
    }
    Operand out;
    out.type = array_of(element, static_cast<std::int64_t>(total + 1));
    out.lvalue = true;
    out.string = true;
    return out;
  }

  /// A __builtin_offsetof's member designator: a.b[2].c.
  std::optional<std::int64_t> offset_of(const CTypePtr& type, const Token& kw) {
    CTypePtr at = type;
    std::int64_t offset = 0;
    bool first = true;
    for (;;) {
      if (first || accept(".")) {
        first = false;
        const Token name = expect_ident();
        const CType& r = at->real();
        if (r.kind != CK::Record || r.record == nullptr || !r.record->complete) {
          error(name, "'" + spelled(*at) + "' is not a structure or union");
          return std::nullopt;
        }
        const auto found = find_member(*r.record, name.text);
        if (!found) {
          error(name, "'" + spelled(*at) + "' has no member named '" + name.text + "'");
          return std::nullopt;
        }
        if (found->bits >= 0) {
          error(name, "cannot apply 'offsetof' to a bit-field");
          return std::nullopt;
        }
        offset += found->offset;
        at = found->type;
        continue;
      }
      if (at_bracket()) {
        (void)take();
        const Operand i = expression();
        expect("]");
        const CType& r = at->real();
        if (r.kind != CK::Array || r.base == nullptr) {
          error(kw, "subscripted value is not an array");
          return std::nullopt;
        }
        if (!i.value || i.value->is_float) return std::nullopt;
        offset += i.value->i * size_of(*r.base, t);
        at = r.base;
        continue;
      }
      return offset;
    }
  }
  [[nodiscard]] bool at_bracket() { return at("["); }

  Operand primary() {
    const Token tk = peek();
    switch (tk.kind) {
      case Tok::Number: {
        (void)take();
        const std::string& s = tk.text;
        const bool hex = s.size() > 1 && (s[1] == 'x' || s[1] == 'X');
        const bool flt = hex ? s.find_first_of("pP") != std::string::npos : s.find_first_of(".eE") != std::string::npos;
        return flt ? float_literal(tk) : integer_literal(tk);
      }
      case Tok::Char: (void)take(); return char_literal(tk);
      case Tok::String: return string_literal();
      case Tok::Punct:
        if (tk.text == "(") {
          (void)take();
          if (at("{")) {
            // GNU's statement expression: the type of its last statement's expression.
            scopes.emplace_back();
            expect("{");
            Operand last_value = error_operand();
            last_value.type = basic(CK::Void);
            try {
              while (!at("}")) {
                if (at_eof()) fail(peek(), "expected '}' before end of input");
                if (starts_declaration()) {
                  declaration(false);
                  last_value.type = basic(CK::Void);
                  continue;
                }
                if (peek().kind == Tok::Punct && peek().text != "(" && peek().text != "*" && peek().text != "&" && peek().text != "-" &&
                    peek().text != "+" && peek().text != "!" && peek().text != "~" && peek().text != "++" && peek().text != "--") {
                  statement();
                  last_value.type = basic(CK::Void);
                  continue;
                }
                const Token& w = peek();
                if (w.kind == Tok::Ident && (w.text == "if" || w.text == "for" || w.text == "while" || w.text == "do" || w.text == "switch" ||
                                             w.text == "return" || w.text == "goto" || w.text == "break" || w.text == "continue" ||
                                             w.text == "__asm__" || w.text == "asm" || w.text == "case" || w.text == "default" ||
                                             (peek(1).is(":") && !is_typedef_name(w)))) {
                  statement();
                  last_value.type = basic(CK::Void);
                  continue;
                }
                last_value = expression();
                expect(";");
              }
            } catch (const SyntaxError&) {
              scopes.pop_back();
              throw;
            }
            scopes.pop_back();
            expect("}");
            expect(")");
            Operand out;
            out.type = last_value.type;
            return out;
          }
          Operand op = expression();
          expect(")");
          return op;
        }
        break;
      case Tok::Ident: {
        const std::string& w = tk.text;
        if (w == "_Generic") return generic_selection();
        if (w == "__builtin_offsetof" || w == "offsetof") {
          const Token kw = take();
          expect("(");
          const CTypePtr type = type_name();
          expect(",");
          const auto off = offset_of(type, kw);
          expect(")");
          Operand out;
          out.type = size_type();
          if (off) out.value = Value{false, *off, 0};
          return out;
        }
        if (w == "__builtin_va_arg") {
          (void)take();
          expect("(");
          (void)assignment();
          expect(",");
          Operand out;
          out.type = type_name();
          expect(")");
          return out;
        }
        if (w == "__builtin_types_compatible_p") {
          (void)take();
          expect("(");
          const CTypePtr a = type_name();
          expect(",");
          const CTypePtr b = type_name();
          expect(")");
          Operand out;
          out.type = basic(CK::Int);
          out.value = Value{false, same_type(*a, *b) ? 1 : 0, 0};
          return out;
        }
        if (w == "__builtin_choose_expr") {
          const Token kw = take();
          expect("(");
          const Operand c = conditional();
          expect(",");
          const Operand a = assignment();
          expect(",");
          const Operand b = assignment();
          expect(")");
          if (!c.value) {
            error(kw, "first argument to '__builtin_choose_expr' not a constant");
            return a;
          }
          return truth(*c.value) ? a : b;
        }
        if (w == "__builtin_convertvector" || w == "__builtin_bit_cast") {
          (void)take();
          expect("(");
          Operand out;
          if (w == "__builtin_bit_cast") {
            out.type = type_name();
            expect(",");
            (void)assignment();
          } else {
            (void)assignment();
            expect(",");
            out.type = type_name();
          }
          expect(")");
          return out;
        }
        if (w == "__builtin_constant_p") {
          (void)take();
          expect("(");
          const Operand e = expression();
          expect(")");
          Operand out;
          out.type = basic(CK::Int);
          out.value = Value{false, e.value ? 1 : 0, 0};
          return out;
        }
        (void)take();
        if (const Symbol* s = lookup(w)) {
          Operand out;
          out.type = s->type;
          switch (s->kind) {
            case Symbol::Kind::EnumConst: out.value = Value{false, s->value, 0}; return out;
            case Symbol::Kind::Typedef: fail(tk, "expected expression before '" + w + "'");
            case Symbol::Kind::Function: return out;
            case Symbol::Kind::Object: out.lvalue = true; return out;
          }
        }
        const bool known = builtin_function(w) || (o.ms_extensions && ms_intrinsic(w));
        if (known || at("(")) {
          if (!known) error(tk, "implicit declaration of function '" + w + "'");
          return builtin_call(w);
        }
        error(tk, "'" + w + "' undeclared");
        return error_operand();
      }
      default: break;
    }
    fail(tk, "expected expression before " + quoted(tk));
  }

  /// A built-in function called: what GCC folds to a constant where it can.
  Operand builtin_call(const std::string& name) {
    Operand out;
    out.type = basic(CK::Int);
    if (!at("(")) {
      // A built-in's name as a value.
      auto f = CType::make(CK::Function, basic(CK::Int));
      f->prototype = false;
      out.type = f;
      return out;
    }
    (void)take();
    std::vector<Operand> args;
    if (!at(")")) {
      for (;;) {
        args.push_back(rvalue(assignment()));
        if (!accept(",")) break;
      }
    }
    expect(")");
    const auto arg = [&](std::size_t i) -> std::optional<std::uint64_t> {
      if (i >= args.size() || !args[i].value || args[i].value->is_float) return std::nullopt;
      return static_cast<std::uint64_t>(args[i].value->i);
    };
    const auto set = [&](CK k, std::optional<std::int64_t> v) {
      out.type = basic(k);
      if (v) out.value = Value{false, *v, 0};
    };
    if (name == "__builtin_expect" || name == "__builtin_expect_with_probability") {
      out.type = basic(CK::Long);
      if (!args.empty()) out.value = convert(args[0].value, *args[0].type, *out.type);
    } else if (name == "__builtin_bswap16") {
      set(CK::UShort, arg(0) ? std::optional<std::int64_t>(static_cast<std::int64_t>(((*arg(0) & 0xFF) << 8) | ((*arg(0) >> 8) & 0xFF))) : std::nullopt);
    } else if (name == "__builtin_bswap32") {
      set(CK::UInt, arg(0) ? std::optional<std::int64_t>(static_cast<std::int64_t>(std::byteswap(static_cast<std::uint32_t>(*arg(0))))) : std::nullopt);
    } else if (name == "__builtin_bswap64") {
      set(CK::ULLong, arg(0) ? std::optional<std::int64_t>(static_cast<std::int64_t>(std::byteswap(*arg(0)))) : std::nullopt);
    } else if (name == "__builtin_clz" || name == "__builtin_clzl" || name == "__builtin_clzll" || name == "__builtin_ctz" || name == "__builtin_ctzl" ||
               name == "__builtin_ctzll" || name == "__builtin_popcount" || name == "__builtin_popcountl" || name == "__builtin_popcountll") {
      const int bits = name.ends_with("ll") ? t.llong.size * 8 : name.ends_with("l") ? t.long_.size * 8 : t.int_.size * 8;
      std::optional<std::int64_t> v;
      if (const auto a = arg(0)) {
        const std::uint64_t x = bits >= 64 ? *a : (*a & ((std::uint64_t{1} << bits) - 1));
        if (name.find("popcount") != std::string::npos) v = std::popcount(x);
        else if (x != 0 && name.find("clz") != std::string::npos) v = std::countl_zero(x) - (64 - bits);
        else if (x != 0) v = std::countr_zero(x);
      }
      set(CK::Int, v);
    } else if (name == "__builtin_inf" || name == "__builtin_huge_val" || name == "__builtin_inff" || name == "__builtin_huge_valf" ||
               name == "__builtin_infl" || name == "__builtin_huge_vall") {
      out.type = basic(name.ends_with("f") ? CK::Float : name.ends_with("l") ? CK::LDouble : CK::Double);
      out.value = Value{true, 0, std::numeric_limits<double>::infinity()};
    } else if (name == "__builtin_nan" || name == "__builtin_nanf" || name == "__builtin_nanl") {
      out.type = basic(name.ends_with("f") ? CK::Float : name.ends_with("l") ? CK::LDouble : CK::Double);
      out.value = Value{true, 0, std::numeric_limits<double>::quiet_NaN()};
    } else if (name == "__builtin_classify_type") {
      set(CK::Int, std::nullopt);
    }
    return out;
  }

  Operand generic_selection() {
    const Token kw = take();
    expect("(");
    const Operand control = rvalue(assignment());
    std::optional<Operand> chosen, fallback;
    while (accept(",")) {
      if (accept("default")) {
        expect(":");
        fallback = assignment();
        continue;
      }
      const CTypePtr type = type_name();
      expect(":");
      Operand e = assignment();
      if (!chosen && same_type(*type, *control.type)) chosen = std::move(e);
    }
    expect(")");
    if (chosen) return *chosen;
    if (fallback) return *fallback;
    error(kw, "'_Generic' selector of type '" + spelled(*control.type) + "' is not compatible with any association");
    return error_operand();
  }

  // --- The unit -----------------------------------------------------------------------------

  Unit parse() {
    while (!at_eof()) {
      const std::uint64_t before = taken;
      external_declaration();
      // Whatever happens, the parse moves on.
      if (taken == before && !at_eof()) (void)take();
    }
    // Pragmas at the end.
    while (!buf.empty()) {
      if (buf.front().kind == Tok::Pragma) pragma(buf.front());
      buf.pop_front();
    }
    return std::move(unit);
  }
};

Parser::Parser(Preprocessor& pp, ParserOptions options) : impl_(std::make_unique<Impl>(pp, std::move(options))) {}
Parser::~Parser() = default;

Unit Parser::parse() { return impl_->parse(); }

std::optional<std::int64_t> Parser::constant(const std::vector<Token>& tokens) {
  Impl& p = *impl_;
  const bool was_quiet = p.quiet;
  p.quiet = true;
  const Token where = tokens.empty() ? Token{} : tokens.front();
  auto out = p.evaluate(tokens, where);
  p.quiet = was_quiet;
  return out;
}

}  // namespace geryon::cparse::c17
