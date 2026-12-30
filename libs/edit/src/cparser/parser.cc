// CParser (C.jj) for one declaration: each choice made as the generated parser
// makes it, by the next token or by a trial scan, and each scan an ordered-choice match of the
// grammar that stops with success after its token limit. A typedef, an initializer, a body or a
// pragma is outside the subset, as are #line and Objective-C.

#include "parser.hh"

#include <algorithm>
#include <bit>
#include <initializer_list>
#include <map>

#include "lexer.hh"

namespace geryon::edit::cparser {

namespace {

constexpr int kUnlimited = 2147483647;

struct ParseError {};
struct Unsupported {
  std::string what;
};
struct LookaheadSuccess {};

/// CParser's Declaration: a type, a name, and qualifier tokens in the order met.
struct Decl {
  TypeRef type;
  std::optional<std::string> name;
  std::vector<int> qualifiers;
  [[nodiscard]] std::string get_name() const { return name.value_or(""); }
  [[nodiscard]] bool has(int q) const { return std::ranges::find(qualifiers, q) != qualifiers.end(); }
};
using DeclRef = std::shared_ptr<Decl>;

DeclRef decl() { return std::make_shared<Decl>(); }
/// new Declaration(Declaration): its type and qualifiers.
DeclRef copy_of(const DeclRef& d) {
  auto out = decl();
  out->type = d->type;
  out->qualifiers = d->qualifiers;
  return out;
}
DeclRef decl_of(TypeRef t, std::optional<std::string> name = std::nullopt) {
  auto out = decl();
  out->type = std::move(t);
  out->name = std::move(name);
  return out;
}

/// What a constant expression's Java object is.
struct Value {
  enum class Kind : std::uint8_t { Null, Long, Integer, Double, Character, String, Token } kind = Kind::Null;
  std::int64_t number = 0;
  std::string text;
};
Value long_value(std::int64_t v) { return {Value::Kind::Long, v, {}}; }
Value integer_value(bool v) { return {Value::Kind::Integer, v ? 1 : 0, {}}; }

/// Java's String.length: UTF-16 units.
std::size_t utf16_length(std::string_view s) {
  std::size_t n = 0;
  for (std::size_t i = 0; i < s.size();) {
    const auto c = static_cast<unsigned char>(s[i]);
    const int bytes = c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4;
    n += bytes == 4 ? 2 : 1;
    i += static_cast<std::size_t>(bytes);
  }
  return n;
}

std::vector<char16_t> utf16(std::string_view s) {
  std::vector<char16_t> out;
  for (std::size_t i = 0; i < s.size();) {
    const auto c = static_cast<unsigned char>(s[i]);
    std::uint32_t cp = c;
    int extra = 0;
    if (c >= 0xF0) {
      cp = c & 0x07, extra = 3;
    } else if (c >= 0xE0) {
      cp = c & 0x0F, extra = 2;
    } else if (c >= 0xC0) {
      cp = c & 0x1F, extra = 1;
    }
    for (int k = 1; k <= extra && i + static_cast<std::size_t>(k) < s.size(); ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + static_cast<std::size_t>(k)]) & 0x3F);
    i += static_cast<std::size_t>(extra) + 1;
    if (cp >= 0x10000) {
      cp -= 0x10000;
      out.push_back(static_cast<char16_t>(0xD800 + (cp >> 10)));
      out.push_back(static_cast<char16_t>(0xDC00 + (cp & 0x3FF)));
    } else {
      out.push_back(static_cast<char16_t>(cp));
    }
  }
  return out;
}

class Parser {
 public:
  Parser(const Environment& env, std::vector<Token> tokens) : env_(env), tokens_(std::move(tokens)) {}
  Parser(const Parser&) = delete;
  Parser& operator=(const Parser&) = delete;
  /// What the parse made that holds itself is let go: every function definition the result
  /// doesn't hold drops its return and parameters.
  ~Parser() {
    const std::set<const Type*> kept = reachable(result_);
    for (const std::weak_ptr<Type>& made : made_) {
      const TypeRef f = made.lock();
      if (!f || kept.contains(f.get())) continue;
      f->function->result.reset();
      f->function->arguments.clear();
    }
  }

  /// CParser.parse: the TranslationUnit, then lastDataType cloned into the program's manager, and
  /// whether it nests past the limit or holds a definition pointing to itself, which isn't kept
  /// (the parse lets go of it). Both are refused after the checks Java makes first.
  struct Parsed {
    TypeRef type;
    bool too_deep = false;
    bool holds_itself = false;
  };
  Parsed run() {
    translation_unit();
    TypeRef out = clone(env_, last_);
    const Nesting n = nesting(out);
    if (n.holds_itself) return {out, false, true};
    result_ = out;
    return {out, n.depth > kMaxDepth, false};
  }

 private:
  const Environment& env_;
  std::vector<Token> tokens_;
  std::size_t pos_ = 0;
  std::map<std::string, TypeRef> composites_, functions_, enums_, internal_;
  TypeRef last_ = default_type();  // lastDataType: DefaultDataType.dataType to start
  TypeRef result_;
  std::vector<std::weak_ptr<Type>> made_;  // every function definition made
  int cnt_ = 1;
  int func_cnt_ = 1;
  std::vector<bool> typedef_stack_;
  std::map<std::string, std::vector<std::int64_t>, std::less<>> found_;
  std::optional<SortedTypes> sorted_;  // made at the first lookup: the program's types don't change during a parse
  // A trial scan: the next token to look at, how far tokens have been fetched, and how many more
  // the limit allows.
  std::size_t scan_ = 0;
  std::size_t fetched_ = 0;
  int la_ = 0;
  // Java gives up with a StackOverflowError, or backtracks for as long as it takes: past these,
  // the declaration is refused.
  static constexpr int kMaxDepth = 400;
  static constexpr std::int64_t kMaxScans = 4'000'000;
  int depth_ = 0;
  std::int64_t scans_ = 0;
  struct Deeper {
    Parser& p;
    explicit Deeper(Parser& parser) : p(parser) {
      if (++p.depth_ > kMaxDepth) throw Unsupported{"nested too deeply"};
    }
    ~Deeper() { --p.depth_; }
    Deeper(const Deeper&) = delete;
    Deeper& operator=(const Deeper&) = delete;
  };

  // ---- tokens

  [[nodiscard]] const Token& at(std::size_t i) const { return tokens_[std::min(i, tokens_.size() - 1)]; }
  [[nodiscard]] Kind ntk() const { return at(pos_).kind; }
  [[nodiscard]] bool next_in(std::initializer_list<Kind> kinds) const { return std::ranges::find(kinds, ntk()) != kinds.end(); }
  Token consume(Kind k) {
    if (ntk() != k) throw ParseError{};
    return at(pos_++);
  }
  [[noreturn]] static void error() { throw ParseError{}; }
  [[noreturn]] static void unsupported(std::string what) { throw Unsupported{std::move(what)}; }
  /// What walks a type (and Java's) recurses as deep as it nests: past the limit, however it was
  /// made, it's refused. A definition may point to itself, as Java's may (a pointer pointed back
  /// at its function until what follows points it on, or for good).
  static void within_depth(const TypeRef& t) {
    if (nesting(t).depth > kMaxDepth) unsupported("nested too deeply");
  }
  /// isEquivalent, where nesting too deep to follow, or a comparison too costly, is refused.
  bool equivalent_types(const TypeRef& a, const TypeRef& b) {
    const auto same = equivalent_within_depth(env_, a, b);
    if (!same) unsupported(same.error());
    return *same;
  }

  // ---- trial scans (jj_2_n and the jj_3R routines)

  template <class F>
  bool lookahead(int limit, F&& body) {
    la_ = limit;
    scan_ = fetched_ = pos_;
    try {
      return body();
    } catch (const LookaheadSuccess&) {
      return true;
    }
  }
  /// jj_scan_token: one token of the kind, and success once the limit's last one has matched.
  bool st(Kind k) { return st_any({k}); }
  bool st_any(std::initializer_list<Kind> kinds) {
    if (++scans_ > kMaxScans) throw Unsupported{"too costly to scan"};
    if (scan_ == fetched_) {
      --la_;
      ++fetched_;
    }
    const Kind got = at(scan_).kind;
    ++scan_;
    if (std::ranges::find(kinds, got) == kinds.end()) return false;
    if (la_ == 0 && scan_ == fetched_) throw LookaheadSuccess{};
    return true;
  }
  template <class... F>
  bool choice(F&&... alternatives) {
    const std::size_t xsp = scan_;
    return ((scan_ = xsp, alternatives()) || ...);
  }
  template <class F>
  bool opt(F&& f) {
    const std::size_t xsp = scan_;
    if (!f()) scan_ = xsp;
    return true;
  }
  template <class F>
  bool star(F&& f) {
    while (true) {
      const std::size_t xsp = scan_;
      if (!f()) {
        scan_ = xsp;
        return true;
      }
    }
  }
  template <class F>
  bool plus(F&& f) {
    return f() && star(f);
  }

  // ---- types

  /// getType: the parse's own, then the program's (no function definition outside a typedef),
  /// then a built-in.
  TypeRef get_type(const std::string& n) {
    if (auto it = composites_.find(n); it != composites_.end()) return it->second;
    if (auto it = enums_.find(n); it != enums_.end()) return it->second;
    const bool functions_ok = !typedef_stack_.empty();
    if (functions_ok) {
      if (auto it = functions_.find(n); it != functions_.end()) return it->second;
    }
    const std::vector<std::int64_t>& found = find(n);
    if (!found.empty()) {
      TypeRef dt = stored(found.front());
      if (functions_ok || !is_function(env_, dt)) return dt;
    }
    return find_builtin(env_, n);
  }
  bool is_type(const std::string& n) { return get_type(n) != nullptr; }
  const std::vector<std::int64_t>& find(std::string_view n) {
    auto it = found_.find(n);
    if (it == found_.end()) {
      if (!sorted_) sorted_.emplace(env_);
      it = found_.emplace(std::string(n), sorted_->find(n)).first;
    }
    return it->second;
  }

  /// resolveInternal: one clone per built-in name.
  TypeRef internal(std::string_view simple) {
    const compat::BuiltinType* b = builtin_class(env_, simple);
    if (b == nullptr) error();
    const std::string key(b->name);
    auto it = internal_.find(key);
    if (it == internal_.end()) it = internal_.emplace(key, builtin(*b, true)).first;
    return it->second;
  }

  /// Declaration.setDataType: a signed type after an unsigned one becomes unsigned.
  void set_type(Decl& d, TypeRef t) {
    if (is_integer(d.type) && is_integer(t) && !is_signed(env_, d.type) && is_signed(env_, t)) t = opposite_signedness(env_, t);
    d.type = std::move(t);
  }

  TypeRef new_function(TypeRef current) {
    if (current) return current;
    TypeRef f = make(Type::Kind::Function);
    made_.push_back(f);
    f->function = std::make_shared<Function>();
    f->function->name = "_func_" + std::to_string(func_cnt_++);
    f->function->result = default_type();
    return f;
  }

  /// FunctionDefinitionDataType.setReturnType: validated, void allowed.
  void set_return(const TypeRef& f, const TypeRef& r) {
    std::string why;
    auto checked = check_type(env_, r, true, why);
    if (!checked) error();
    f->function->result = *checked;
  }
  /// new ParameterDefinitionImpl(name, type, null): validated, void refused.
  Argument parameter(std::string name, const TypeRef& t) {
    std::string why;
    auto checked = check_type(env_, t, false, why);
    if (!checked) error();
    return {std::move(name), *checked};
  }
  /// setArguments: each cloned and validated again.
  void set_arguments(const TypeRef& f, std::vector<Argument> args) {
    for (Argument& a : args) a = parameter(a.name, clone(env_, a.type));
    f->function->arguments = std::move(args);
  }

  void check_return(const TypeRef& r) {
    if (!r) return;
    TypeRef dt = r;
    const int len = length(env_, dt);
    if (len == 0 && is_typedef(env_, dt)) dt = typedef_base(env_, dt);
    if (len <= 0 && !is_void(env_, dt)) error();
  }

  /// FunctionDefinitionDataType.setCallingConvention: a generic name, or one the program knows.
  void set_convention(const TypeRef& f, const std::string& name) {
    static constexpr std::string_view kGeneric[] = {"__stdcall", "__cdecl", "__fastcall", "__thiscall", "__vectorcall", "stdcall", "cdecl", "fastcall", "thiscall", "vectorcall"};
    const auto lower = [](std::string s) {
      for (char& c : s) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
      return s;
    };
    if (name.empty() || name == "unknown") {
      f->function->convention = "unknown";
      return;
    }
    if (name == "default" || std::ranges::any_of(kGeneric, [&](std::string_view g) { return lower(std::string(g)) == lower(name); }) ||
        (env_.knows_convention && env_.knows_convention(name))) {
      f->function->convention = name;
    }
  }

  void apply_qualifiers(const Decl& d, const TypeRef& f) {
    if (d.has(kNoreturn)) f->function->noreturn = true;
    std::optional<std::string> convention;
    for (const int q : d.qualifiers) {
      switch (q) {
        case kCdecl: convention = "__cdecl"; break;
        case kStdcall: convention = "__stdcall"; break;
        case kFastcall: convention = "__fastcall"; break;
        case kVectorcall: convention = "__vectorcall"; break;
        case kRustcall: convention = "__rustcall"; break;
        case kPascalcall: convention = "__pascal"; break;
        default: break;
      }
    }
    if (convention) set_convention(f, *convention);
  }

  /// addDef: the table's equivalent one, else the program's equivalent of that name, else this.
  TypeRef add_def(std::map<std::string, TypeRef>& table, const std::string& name, TypeRef dt) {
    within_depth(dt);
    last_ = dt;
    if (auto it = table.find(name); it != table.end() && equivalent_types(dt, it->second)) return it->second;
    for (const std::int64_t id : find(name)) {
      TypeRef there = stored(id);
      if (equivalent_types(there, dt)) {
        dt = there;
        break;
      }
    }
    dt = clone(env_, dt);
    table[name] = dt;
    last_ = dt;
    return dt;
  }

  void define_and_replace(Decl& dec, const TypeRef& f) {
    TypeRef made = add_def(functions_, dec.get_name(), f);
    TypeRef result = made;
    TypeRef at = dec.type;
    while (at) {
      if (at->kind == Type::Kind::Pointer || at->kind == Type::Kind::Array) {
        if (is_function(env_, at->target)) {
          at->target = made;  // dataTypeReplaced
          result = dec.type;
          break;
        }
        at = at->target;
      } else if (is_pointer(env_, at)) {
        error();  // a stored or built-in manager's pointer is a PointerDB: (PointerDataType) throws
      } else {
        break;
      }
    }
    set_type(dec, result);
  }

  TypeRef array_of(const TypeRef& of, int count) {
    // new ArrayDataType(dt, n, dt.getLength()): its element length is the element's aligned one.
    // validate (on a typedef's base): no dynamic element, as CParser gives none a length, and
    // none shorter than 1 (void, a function).
    if (!of || count < 0) error();
    const TypeRef base = is_typedef(env_, of) ? typedef_base(env_, of) : of;
    if (is_dynamic(env_, base) || length(env_, base) < 1) error();
    TypeRef a = make(Type::Kind::Array);
    a->target = of;
    a->count = count;
    a->element_length = aligned_length(env_, of);
    return a;
  }

  // ---- the grammar, parsed

  void translation_unit() {
    do {
      external_declaration();
    } while (lookahead(1, [&] { return s_external_declaration(); }));
    consume(kEof);
  }

  void external_declaration() {
    if (lookahead(kUnlimited, [&] { return s_function_definition() && st(kLBrace); })) unsupported("a function body");
    if (lookahead(1, [&] { return s_declaration(); })) {
      declaration();
    } else if (next_in({kPragma, kPragmaFunc, kStaticAssert, kLine, kLineAlt})) {
      unsupported(at(pos_).image);
    } else {
      consume(kSemicolon);
    }
    typedef_stack_.clear();
  }

  void declaration() {
    DeclRef dec = decl();
    if (lookahead(1, [&] { return s_declaration_specifiers() && opt([&] { return s_init_declarator_list(); }) && st(kSemicolon); })) {
      dec = declaration_specifiers(dec);
      if (next_in({kVolatile, kStatic, kConst, kDeclspec, kPragma, kPragmaFunc, kReadableTo, kCdecl, kStdcall, kFastcall, kVectorcall, kRustcall, kPascalcall,
                   kNoreturn, kAlignas, kUnaligned, kPacked, kAttribute, kExtension, kRestrict, kAsm, kInline, kPtr64, kPtr32, kW64, kNear, kFar, kIdentifier,
                   kLParen, kLBracket, kStar, kAmp})) {
        init_declarator_list(dec);
      }
      consume(kSemicolon);
    } else if (next_in({kProtocol, kInterface})) {
      unsupported(at(pos_).image);
    } else {
      error();
    }
  }

  static bool type_qualifier_start(Kind k) {
    switch (k) {
      case kVolatile: case kStatic: case kConst: case kDeclspec: case kReadableTo: case kCdecl: case kStdcall: case kFastcall: case kVectorcall:
      case kRustcall: case kPascalcall: case kNoreturn: case kAlignas: case kUnaligned: case kPacked: case kAttribute: case kExtension: case kRestrict:
      case kAsm: case kInline: case kPtr64: case kPtr32: case kW64: case kNear: case kFar: case kLBracket:
        return true;
      default: return false;
    }
  }
  static bool expression_start(Kind k) {
    switch (k) {
      case kInteger: case kFloating: case kCharacter: case kString: case kSizeof: case kAlignof: case kIdentifier: case kLParen: case kStar: case kAmp:
      case kPlus: case kMinus: case kPlusPlus: case kMinusMinus: case kTilde: case kBang:
        return true;
      default: return false;
    }
  }

  DeclRef declaration_specifiers(DeclRef spec) {
    const Deeper deeper(*this);
    switch (ntk()) {
      case kRegister: case kTypedef: case kExtern: case kStatic: case kThreadLocal: case kConst: case kAuto:
        storage_class_specifier(*spec);
        if (lookahead(1, [&] { return s_declaration_specifiers(); })) spec = declaration_specifiers(spec);
        break;
      case kUnsigned: case kDouble: case kSigned: case kFloat: case kShort: case kLong: case kInt8: case kInt16: case kInt32: case kInt64: case kBool:
      case kVoid: case kChar: case kInt:
        builtin_type_specifier(*spec);
        if (lookahead(kUnlimited, [&] { return s_type_qualifier_list(); })) type_qualifier_list(*spec);
        break;
      default:
        if (lookahead(1, [&] { return s_type_specifier() && opt([&] { return s_declaration_specifiers(); }); })) {
          type_specifier(*spec);
          if (lookahead(kUnlimited, [&] { return s_declaration_specifiers(); }) && !spec->type) spec = declaration_specifiers(spec);
        } else if (type_qualifier_start(ntk())) {
          type_qualifier(*spec);
          if (lookahead(kUnlimited, [&] { return s_declaration_specifiers(); })) spec = declaration_specifiers(spec);
        } else {
          error();
        }
    }
    if (lookahead(kUnlimited, [&] { return s_type_qualifier(); })) type_qualifier(*spec);
    return spec;
  }

  void storage_class_specifier(Decl&) {
    switch (ntk()) {
      case kAuto: case kRegister: case kStatic: case kConst: case kThreadLocal: consume(ntk()); break;
      case kExtern:
        consume(kExtern);
        if (ntk() == kString) multi_line_string();
        break;
      case kTypedef: unsupported("typedef");
      default: error();
    }
  }

  void builtin_type_specifier(Decl& dec) {
    const Deeper deeper(*this);
    const auto more = [&] {
      if (lookahead(kUnlimited, [&] { return s_builtin_type_specifier(); })) builtin_type_specifier(dec);
    };
    TypeRef dt = dec.type;
    switch (ntk()) {
      case kVoid: consume(kVoid); set_type(dec, internal("VoidDataType")); break;
      case kChar:
        consume(kChar);
        if (!dt) {
          dt = internal("CharDataType");
        } else if (dt == internal("UnsignedIntegerDataType")) {
          dt = internal("UnsignedCharDataType");
        } else if (dt == internal("IntegerDataType")) {
          dt = internal("CharDataType");
        } else {
          error();
        }
        set_type(dec, dt);
        break;
      case kShort:
        consume(kShort);
        if (!dt) {
          dt = internal("ShortDataType");
        } else if (dt == internal("UnsignedIntegerDataType")) {
          dt = internal("UnsignedShortDataType");
        } else if (dt == internal("IntegerDataType")) {
          dt = internal("ShortDataType");
        } else {
          error();
        }
        set_type(dec, dt);
        more();
        break;
      case kInt:
        consume(kInt);
        if (!dt) set_type(dec, internal("IntegerDataType"));
        break;
      case kLong:
        consume(kLong);
        if (!dt) {
          dt = internal("LongDataType");
        } else if (dt == internal("UnsignedIntegerDataType")) {
          dt = internal("UnsignedLongDataType");
        } else if (dt == internal("IntegerDataType")) {
          dt = internal("LongDataType");
        } else if (dt == internal("LongDataType")) {
          dt = internal("LongLongDataType");
        } else if (dt == internal("UnsignedLongDataType")) {
          dt = internal("UnsignedLongLongDataType");
        } else {
          error();
        }
        set_type(dec, dt);
        more();
        break;
      case kFloat:
        consume(kFloat);
        if (!dt) {
          dt = internal("FloatDataType");
        } else if (dt == internal("LongDataType")) {
          dt = internal("DoubleDataType");
        } else {
          error();
        }
        set_type(dec, dt);
        break;
      case kDouble: consume(kDouble); set_type(dec, internal("DoubleDataType")); break;
      case kSigned:
        consume(kSigned);
        set_type(dec, dt ? dt : internal("IntegerDataType"));
        more();
        break;
      case kUnsigned:
        consume(kUnsigned);
        if (!dt) {
          dt = internal("UnsignedIntegerDataType");
        } else if (dt == internal("ShortDataType")) {
          dt = internal("UnsignedShortDataType");
        } else if (dt == internal("LongDataType")) {
          dt = internal("UnsignedLongDataType");
        } else if (dt == internal("LongLongDataType")) {
          dt = internal("UnsignedLongLongDataType");
        } else {
          error();
        }
        set_type(dec, dt);
        more();
        break;
      case kInt8: consume(kInt8); set_type(dec, internal("SignedByteDataType")); break;
      case kInt16: consume(kInt16); set_type(dec, internal("ShortDataType")); break;
      case kInt32: consume(kInt32); set_type(dec, internal("IntegerDataType")); break;
      case kInt64: consume(kInt64); set_type(dec, internal("LongLongDataType")); break;
      case kBool: consume(kBool); set_type(dec, internal("BooleanDataType")); break;
      default: error();
    }
  }

  void type_specifier(Decl& dec) {
    TypeRef dt;
    switch (ntk()) {
      case kStruct: case kUnion: dt = struct_or_union_specifier(); break;
      case kEnum: dt = enum_specifier(); break;
      default:
        if (!is_type(at(pos_).image)) error();
        dt = get_type(consume(kIdentifier).image);
    }
    set_type(dec, dt);
  }

  void type_qualifier(Decl& dec) {
    const Deeper deeper(*this);
    const Kind k = ntk();
    switch (k) {
      case kConst: case kCdecl: case kStdcall: case kFastcall: case kVectorcall: case kRustcall: case kPascalcall: case kNoreturn: case kPacked:
        consume(k);
        dec.qualifiers.push_back(k);
        break;
      case kVolatile: case kNear: case kFar: case kW64: case kPtr64: case kPtr32: case kInline: case kRestrict: case kExtension: case kStatic:
      case kUnaligned:
        consume(k);
        break;
      case kDeclspec: case kReadableTo: case kAlignas: case kAttribute: case kAsm: case kLBracket: decl_spec(dec); break;
      default: error();
    }
  }

  void type_qualifier_list(Decl& dec) {
    do {
      type_qualifier(dec);
    } while (type_qualifier_start(ntk()));
  }

  void attribute_spec(Decl& dec) {
    switch (ntk()) {
      case kAttribute:
        consume(kAttribute);
        consume(kLParen);
        sub_ident(dec);
        consume(kRParen);
        break;
      case kAsm: asm_statement(); break;
      case kLBracket:
        consume(kLBracket);
        consume(kLBracket);
        attribute_list(dec);
        consume(kRBracket);
        consume(kRBracket);
        break;
      case kAlignas: alignment_specifier(); break;
      default: error();
    }
  }

  void alignment_specifier() {
    Decl dt;
    consume(kAlignas);
    consume(kLParen);
    if (type_qualifier_start(ntk())) {
      type_qualifier(dt);
    } else if (expression_start(ntk())) {
      (void)assignment_expression();
    } else {
      error();
    }
    consume(kRParen);
  }

  void attribute_list(Decl& dec) {
    attribute_token(dec);
    while (ntk() == kComma) {
      consume(kComma);
      attribute_token(dec);
    }
  }

  void attribute_token(Decl& dec) {
    const auto word = [&] {
      if (ntk() == kIdentifier) {
        consume(kIdentifier);
      } else if (type_qualifier_start(ntk())) {
        type_qualifier(dec);
      } else {
        error();
      }
    };
    const auto argument = [&] {
      if (ntk() == kIdentifier) {
        consume(kIdentifier);
      } else if (next_in({kInteger, kFloating, kCharacter, kString})) {
        (void)constant();
      } else {
        error();
      }
    };
    word();
    if (ntk() == kColon) {
      consume(kColon);
      consume(kColon);
      word();
    }
    if (ntk() == kLParen) {
      consume(kLParen);
      argument();
      while (ntk() == kComma) {
        consume(kComma);
        argument();
      }
      consume(kRParen);
    }
  }

  void attribute_spec_list(Decl& dec) {
    do {
      attribute_spec(dec);
    } while (next_in({kAlignas, kAttribute, kAsm, kLBracket}));
  }

  static bool sub_ident_start(Kind k) { return k == kInteger || k == kFloating || k == kCharacter || k == kString || k == kIdentifier || k == kLParen || type_qualifier_start(k); }

  void sub_ident(Decl& dec) {
    const Deeper deeper(*this);
    Decl dt;
    std::optional<Token> id;
    switch (ntk()) {
      case kLParen:
        consume(kLParen);
        if (sub_ident_start(ntk())) sub_ident(dec);
        consume(kRParen);
        break;
      case kInteger: case kFloating: case kCharacter: case kString:
        (void)constant();
        if (ntk() == kComma) {
          consume(kComma);
          sub_ident(dt);
        }
        break;
      default:
        if (ntk() == kIdentifier) {
          id = consume(kIdentifier);
        } else if (type_qualifier_start(ntk())) {
          type_qualifier(dec);
        } else {
          error();
        }
        if (ntk() == kLParen) {
          consume(kLParen);
          if (sub_ident_start(ntk())) sub_ident(dt);
          consume(kRParen);
        } else if (ntk() == kAssign) {
          consume(kAssign);
          sub_ident(dt);
        }
        if (ntk() == kComma) {
          consume(kComma);
          sub_ident(dt);
        }
    }
    if (id) {
      std::string plain;
      for (const char c : id->image) {
        if (c != '_') plain += c;
      }
      if (plain == "noreturn") {
        dec.qualifiers.push_back(kNoreturn);
        if (dec.type && dec.type->kind == Type::Kind::Function) apply_qualifiers(dec, dec.type);
      }
    }
  }

  void decl_spec(Decl& dec) {
    if (next_in({kDeclspec, kReadableTo})) {
      consume(ntk());
      consume(kLParen);
      decl_specifier(dec);
      consume(kRParen);
    } else if (next_in({kAlignas, kAttribute, kAsm, kLBracket})) {
      attribute_spec_list(dec);
    } else {
      error();
    }
  }

  void decl_specifier(Decl& dec) {
    const Deeper deeper(*this);
    if (ntk() == kLParen) {
      consume(kLParen);
      decl_specifier(dec);
      consume(kRParen);
      return;
    }
    if (ntk() != kIdentifier) error();
    while (ntk() == kIdentifier) {
      if (consume(kIdentifier).image == "noreturn") dec.qualifiers.push_back(kNoreturn);
    }
    if (ntk() == kLParen) {
      consume(kLParen);
      decl_constant();
      while (next_in({kInteger, kString, kIdentifier, kLParen, kColon, kHash})) decl_constant();
      consume(kRParen);
    }
  }

  void decl_constant() {
    switch (ntk()) {
      case kInteger: consume(kInteger); break;
      case kIdentifier:
        consume(kIdentifier);
        if (ntk() == kColon) {
          consume(kColon);
          consume(kInteger);
        }
        break;
      case kHash: consume(kHash); break;
      case kColon: consume(kColon); break;
      case kLParen:
        consume(kLParen);
        consume(kRParen);
        break;
      case kString: multi_line_string(); break;
      default: error();
    }
  }

  std::string multi_line_string() {
    std::string r = consume(kString).image;
    while (ntk() == kString) r += consume(kString).image.substr(1);
    return r;
  }

  TypeRef struct_or_union_specifier() {
    typedef_stack_.push_back(false);
    TypeRef comp = struct_or_union();
    if (lookahead(3, [&] {
          opt([&] { return st(kIdentifier) && opt([&] { return st(kColon) && st(kIdentifier); }); });
          return st(kLBrace);
        })) {
      error();  // a body: "{" can't come
    }
    const Token sname = consume(kIdentifier);
    // defineForwardDeclaredComposite: the parse's, else the first of the program's of the name.
    TypeRef found;
    if (auto it = composites_.find(sname.image); it != composites_.end()) {
      found = it->second;
    } else {
      for (const std::int64_t id : find(sname.image)) {
        if (TypeRef t = stored(id); is_composite(env_, t)) {
          found = t;
          break;
        }
      }
    }
    if (found) {
      comp = found;
    } else {
      comp->name = sname.image;
      comp = add_def(composites_, sname.image, comp);
    }
    typedef_stack_.pop_back();
    return comp;
  }

  TypeRef struct_or_union() {
    Decl dec;
    if (ntk() == kStruct) {
      consume(kStruct);
      while (next_in({kDeclspec, kReadableTo, kAlignas, kAttribute, kAsm, kLBracket, kPragma, kPragmaFunc})) {
        if (next_in({kPragma, kPragmaFunc})) unsupported("a pragma");
        decl_spec(dec);
      }
      TypeRef comp = make(Type::Kind::Structure);
      comp->name = "_struct_" + std::to_string(cnt_++);
      return comp;
    }
    consume(kUnion);
    while (next_in({kDeclspec, kReadableTo, kAlignas, kAttribute, kAsm, kLBracket})) decl_spec(dec);
    TypeRef comp = make(Type::Kind::Union);
    comp->name = "_union_" + std::to_string(cnt_++);
    return comp;
  }

  TypeRef enum_specifier() {
    Decl attributes;
    DeclRef underlying;
    consume(kEnum);
    if (lookahead(2, [&] { return s_attribute_spec_list(); })) attribute_spec_list(attributes);
    if (lookahead(4, [&] {
          opt([&] { return st(kIdentifier); });
          opt([&] { return st(kColon) && s_type_name(); });
          return st(kLBrace);
        })) {
      error();  // a body: "{" can't come
    }
    const Token t = consume(kIdentifier);
    if (lookahead(2, [&] { return st(kColon) && s_type_name(); })) {
      consume(kColon);
      underlying = type_name();
    }
    if (lookahead(2, [&] { return s_attribute_spec_list(); })) attribute_spec_list(attributes);
    // getEnumDef: the parse's, else the first of the program's enums of the name.
    if (auto it = enums_.find(t.image); it != enums_.end()) return it->second;
    for (const std::int64_t id : find(t.image)) {
      if (TypeRef e = stored(id); is_enum(env_, e)) return e;
    }
    // allocateEnumDT with no values.
    int size = env_.types->organization().int_size;
    if (underlying) {
      const TypeRef u = underlying->type;
      if (u) {
        const int n = length(env_, u);
        if (n == 1 || n == 2 || n == 4 || n == 8) size = n;
      }
    }
    TypeRef e = make(Type::Kind::Enum);
    e->name = t.image;
    // An empty enum's minimum possible length is 1.
    e->length = !underlying && attributes.has(kPacked) ? 1 : std::max(1, size);
    return add_def(enums_, t.image, e);
  }

  void init_declarator_list(DeclRef dt) {
    const DeclRef initial = copy_of(dt);
    init_declarator(dt);
    while (ntk() == kComma) {
      consume(kComma);
      dt = copy_of(initial);
      init_declarator(dt);
    }
    if (!typedef_stack_.empty() && typedef_stack_.back()) typedef_stack_.pop_back();
  }

  void init_declarator(const DeclRef& dt) {
    DeclRef dec = declarator(dt, false);
    if (ntk() == kAssign) unsupported("an initializer");
    if (dt->type && is_function(env_, dt->type)) (void)add_def(functions_, dec->get_name(), dec->type);
  }

  DeclRef declarator(DeclRef dt, bool in_container) {
    const Deeper deeper(*this);
    if (type_qualifier_start(ntk())) type_qualifier_list(*dt);
    if (next_in({kStar, kAmp})) dt = pointer(dt);
    DeclRef dec = direct_declarator(dt, in_container);
    if (next_in({kAlignas, kAttribute, kAsm, kLBracket})) attribute_spec_list(*dec);
    return dec;
  }

  DeclRef direct_declarator(const DeclRef& dt, bool in_container) {
    const Deeper deeper(*this);
    DeclRef dec, func_dec;
    TypeRef func;
    Value obj;
    std::vector<int> sizes;
    if (next_in({kPragma, kPragmaFunc})) unsupported("a pragma");
    if (ntk() == kIdentifier) {
      dec = decl_of(dt->type, consume(kIdentifier).image);
    } else if (ntk() == kLParen) {
      consume(kLParen);
      func = new_function(func);
      dec = declarator(decl_of(func), false);
      consume(kRParen);
    } else {
      error();
    }
    last_ = dec->type;
    while (ntk() == kLBracket) {
      consume(kLBracket);
      if (expression_start(ntk())) obj = conditional_expression();
      consume(kRBracket);
      sizes.insert(sizes.begin(), constant_value(obj, 0));
      if (sizes.size() > kMaxDepth) unsupported("nested too deeply");
    }
    if (!sizes.empty()) {
      set_type(*dec, dt->type);
      for (const int n : sizes) set_type(*dec, array_of(dec->type, n));
    }
    while (ntk() == kLParen) {
      if (lookahead(3, [&] { return st(kLParen) && s_parameter_type_list() && st(kRParen); })) {
        consume(kLParen);
        func = new_function(func);
        func_dec = parameter_type_list(func, dt->type);
        consume(kRParen);
      } else {
        consume(kLParen);
        if (ntk() == kIdentifier) {
          func = new_function(func);
          identifier_list(func, dt->type);
        }
        consume(kRParen);
        func = new_function(func);
        func_dec = decl_of(func, "__paramIDList__");
      }
    }
    if (func_dec) {
      const std::string name = dec->get_name();
      // FunctionDefinitionDataType.setName: a valid data type name.
      if (!in_container) {
        if (!valid_name(name)) error();
        func->function->name = name;
      }
      func_dec->name = name;
      if (dec->type) set_type(*func_dec, dec->type);
      const TypeRef ret = dt->type;
      check_return(ret);
      set_return(func, ret);
      apply_qualifiers(*dt, func);
      dec = func_dec;
      define_and_replace(*dec, func);
    }
    return dec;
  }

  DeclRef pointer(DeclRef dec) {
    const Deeper deeper(*this);
    if (!next_in({kStar, kAmp})) error();
    consume(ntk());
    if (type_qualifier_start(ntk())) type_qualifier_list(*dec);
    if (next_in({kStar, kAmp})) dec = pointer(dec);
    set_type(*dec, pointer_to(dec->type));
    return dec;
  }

  DeclRef parameter_type_list(TypeRef func, const TypeRef& ret) {
    const Deeper deeper(*this);
    const std::vector<DeclRef> list = parameter_list();
    bool varargs = false;
    if (ntk() == kComma) {
      consume(kComma);
      consume(kEllipsis);
      varargs = true;
    }
    check_return(ret);
    if (!func) {
      func = make(Type::Kind::Function);
      made_.push_back(func);
      func->function = std::make_shared<Function>();
      func->function->name = "_func_";
      func->function->result = default_type();
    }
    func->function->varargs = varargs;
    std::vector<Argument> args;
    for (const DeclRef& d : list) {
      if (list.size() == 1 && is_void(env_, d->type) && d->type->kind == Type::Kind::Builtin) {
        args.clear();
        break;
      }
      args.push_back(parameter(d->get_name(), d->type));
    }
    set_return(func, ret);
    set_arguments(func, std::move(args));
    DeclRef dec = decl_of(func);
    if (list.size() == 1) dec->qualifiers.insert(dec->qualifiers.end(), list[0]->qualifiers.begin(), list[0]->qualifiers.end());
    return dec;
  }

  std::vector<DeclRef> parameter_list() {
    std::vector<DeclRef> list;
    parameter_declaration(list);
    while (lookahead(2, [&] { return st(kComma) && s_parameter_declaration(); })) {
      consume(kComma);
      parameter_declaration(list);
    }
    return list;
  }

  void parameter_declaration(std::vector<DeclRef>& list) {
    DeclRef dec = decl();
    const DeclRef dt = declaration_specifiers(dec);
    dec = dt;
    if (lookahead(kUnlimited, [&] { return s_declarator(); })) {
      dec = declarator(dt, false);
    } else if (next_in({kLParen, kLBracket, kStar, kAmp})) {
      dec = abstract_declarator(dt);
    }
    if (ntk() == kAssign) {
      consume(kAssign);
      consume(kInteger);
    }
    if (next_in({kPragma, kPragmaFunc})) unsupported("a pragma");
    if (!dec) dec = copy_of(dt);
    const TypeRef t = dec->type;
    if (!t) return;  // a parameter with no type is left out
    if (length(env_, t) < 0 && !is_function(env_, t) && !(is_typedef(env_, t) && is_function(env_, typedef_target(env_, t)))) error();
    list.push_back(dec);
  }

  void identifier_list(const TypeRef& func, const TypeRef& ret) {
    std::vector<std::string> names{consume(kIdentifier).image};
    while (ntk() == kComma) {
      consume(kComma);
      names.push_back(consume(kIdentifier).image);
    }
    check_return(ret);
    std::vector<Argument> args;
    for (std::string& n : names) args.push_back(parameter(std::move(n), nullptr));
    set_return(func, ret);
    set_arguments(func, std::move(args));
  }

  DeclRef type_name() {
    const Deeper deeper(*this);
    DeclRef dec = specifier_qualifier_list();
    if (next_in({kLParen, kLBracket, kStar, kAmp})) dec = abstract_declarator(copy_of(dec));
    return dec;
  }

  DeclRef specifier_qualifier_list() {
    const Deeper deeper(*this);
    DeclRef dt = decl();
    DeclRef sdt;
    switch (ntk()) {
      case kUnsigned: case kDouble: case kSigned: case kFloat: case kShort: case kLong: case kInt8: case kInt16: case kInt32: case kInt64: case kBool:
      case kVoid: case kChar: case kInt:
        builtin_type_specifier(*dt);
        if (lookahead(kUnlimited, [&] { return s_type_qualifier_list(); })) type_qualifier_list(*dt);
        break;
      default:
        if (lookahead(1, [&] { return s_type_specifier() && opt([&] { return s_specifier_qualifier_list(); }) && opt([&] { return s_type_qualifier(); }); })) {
          type_specifier(*dt);
          if (lookahead(kUnlimited, [&] { return s_specifier_qualifier_list(); }) && !dt->type) sdt = specifier_qualifier_list();
          if (type_qualifier_start(ntk())) type_qualifier(sdt ? *sdt : *dt);
        } else if (type_qualifier_start(ntk())) {
          type_qualifier(*dt);
          if (lookahead(kUnlimited, [&] { return s_specifier_qualifier_list(); })) sdt = specifier_qualifier_list();
        } else {
          error();
        }
    }
    return sdt ? sdt : dt;
  }

  DeclRef abstract_declarator(DeclRef dt) {
    const Deeper deeper(*this);
    if (lookahead(3, [&] { return s_direct_abstract_declarator(); })) return direct_abstract_declarator(dt);
    if (!next_in({kStar, kAmp})) error();
    dt = pointer(dt);
    if (next_in({kLParen, kLBracket})) return direct_abstract_declarator(dt);
    return copy_of(dt);
  }

  DeclRef direct_abstract_declarator(DeclRef dt) {
    const Deeper deeper(*this);
    DeclRef dec = dt, param_dec;
    TypeRef func;
    Value obj;
    std::vector<int> sizes;
    if (lookahead(2, [&] { return st(kLParen) && s_abstract_declarator() && st(kRParen); })) {
      consume(kLParen);
      func = new_function(nullptr);
      dec = abstract_declarator(decl_of(func));
      consume(kRParen);
    } else if (ntk() == kLBracket) {
      consume(kLBracket);
      if (expression_start(ntk())) obj = conditional_expression();
      consume(kRBracket);
      sizes.insert(sizes.begin(), constant_value(obj, 0));
      if (sizes.size() > kMaxDepth) unsupported("nested too deeply");
    } else if (ntk() == kLParen) {
      consume(kLParen);
      if (lookahead(1, [&] { return s_parameter_type_list(); })) {
        func = new_function(nullptr);
        dec = parameter_type_list(func, dt->type);
      }
      consume(kRParen);
      // (FunctionDefinitionDataType) dec.getDataType(), then a pointer to it.
      if (dec->type && dec->type->kind != Type::Kind::Function) error();
      func = dec->type;
      set_type(*dec, pointer_to(func));
    } else {
      error();
    }
    while (ntk() == kLBracket) {
      consume(kLBracket);
      if (expression_start(ntk())) obj = conditional_expression();
      consume(kRBracket);
      sizes.insert(sizes.begin(), constant_value(obj, 0));
      if (sizes.size() > kMaxDepth) unsupported("nested too deeply");
    }
    for (const int n : sizes) {
      if (!dec) error();  // a NullPointerException
      set_type(*dec, array_of(dec->type, n));
    }
    while (ntk() == kLParen) {
      consume(kLParen);
      if (lookahead(1, [&] { return s_parameter_type_list(); })) param_dec = parameter_type_list(func, dt->type);
      consume(kRParen);
      // None after an empty "()" with no function: ParameterDeclaration makes one of dt.
      dec = func ? dec : param_dec;
    }
    if (func) {
      if (!dec) error();  // a NullPointerException
      DeclRef q = dt->qualifiers.empty() ? dec : dt;
      apply_qualifiers(*q, func);
      define_and_replace(*dec, func);
    }
    return dec;
  }

  void asm_statement() {
    Decl dec;
    consume(kAsm);
    if (type_qualifier_start(ntk())) type_qualifier(dec);
    asm_line();
  }

  void asm_line() {
    const Deeper deeper(*this);
    Decl dec;
    bool any = false;
    while (true) {
      switch (ntk()) {
        case kIdentifier: case kString: case kInteger: case kAttribute: case kHash: case kPlus: case kMinus: case kComma: case kColon: case kStar:
          consume(ntk());
          break;
        case kUnsigned: case kDouble: case kSigned: case kFloat: case kShort: case kLong: case kInt8: case kInt16: case kInt32: case kInt64: case kBool:
        case kVoid: case kChar: case kInt:
          builtin_type_specifier(dec);
          break;
        case kLBracket:
          consume(kLBracket);
          asm_line();
          consume(kRBracket);
          break;
        case kLParen:
          consume(kLParen);
          asm_line();
          consume(kRParen);
          break;
        default:
          if (!any) error();
          return;
      }
      any = true;
    }
  }

  // ---- constant expressions

  static int constant_value(const Value& v, int fallback) {
    switch (v.kind) {
      case Value::Kind::Integer:
      case Value::Kind::Long:
      case Value::Kind::Character: return static_cast<int>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v.number)));
      default: return fallback;
    }
  }

  static Value binary(const Value& a, Kind op, const Value& b) {
    if (a.kind != Value::Kind::Long || b.kind != Value::Kind::Long) return {};
    const std::int64_t x = a.number, y = b.number;
    const auto ux = static_cast<std::uint64_t>(x), uy = static_cast<std::uint64_t>(y);
    // Long == Long compares the boxes: only Long.valueOf's cached -128..127 are the same object.
    const bool same_box = x == y && x >= -128 && x <= 127;
    switch (op) {
      case kShiftLeft: return long_value(static_cast<std::int64_t>(ux << (uy & 63)));
      case kShiftRight: return long_value(x >> (uy & 63));
      case kPlus: return long_value(static_cast<std::int64_t>(ux + uy));
      case kMinus: return long_value(static_cast<std::int64_t>(ux - uy));
      case kStar: return long_value(static_cast<std::int64_t>(ux * uy));
      case kSlash:
        if (y == 0) error();  // ArithmeticException
        return long_value(x == INT64_MIN && y == -1 ? x : x / y);
      case kPercent:
        if (y == 0) error();
        return long_value(x == INT64_MIN && y == -1 ? 0 : x % y);
      case kBar: return long_value(x | y);
      case kAmp: return long_value(x & y);
      case kCaret: return long_value(x ^ y);
      case kEqual: return integer_value(same_box);
      case kNotEqual: return integer_value(!same_box);
      case kLess: return integer_value(x < y);
      case kGreater: return integer_value(x > y);
      case kLessEqual: return integer_value(x <= y);
      case kGreaterEqual: return integer_value(x >= y);
      case kAndAnd: return integer_value(x != 0 && y != 0);
      case kOrOr: return integer_value(x != 0 || y != 0);
      default: return {};
    }
  }

  static Value unary(const Value& v, Kind op) {
    if (v.kind != Value::Kind::Long) return {};
    switch (op) {
      case kMinus: return long_value(static_cast<std::int64_t>(0 - static_cast<std::uint64_t>(v.number)));
      case kTilde: return long_value(~v.number);
      case kBang: return integer_value(v.number == 0);
      default: return {};
    }
  }

  Value expression() {
    Value v = assignment_expression();
    while (ntk() == kComma) {
      consume(kComma);
      v = assignment_expression();
    }
    return v;
  }

  Value assignment_expression() {
    const Deeper deeper(*this);
    Value v;
    if (lookahead(kUnlimited, [&] { return s_unary_expression() && s_assignment_operator(); })) {
      (void)unary_expression();
      consume(ntk());
      v = assignment_expression();
    } else if (lookahead(3, [&] { return s_conditional_expression(); })) {
      v = conditional_expression();
    } else {
      error();
    }
    if (next_in({kPragma, kPragmaFunc})) unsupported("a pragma");
    return v;
  }

  Value conditional_expression() {
    const Deeper deeper(*this);
    Value v = logical_or();
    if (ntk() == kQuestion) {
      consume(kQuestion);
      const Value t = expression();
      consume(kColon);
      const Value f = conditional_expression();
      v = v.kind == Value::Kind::Long ? (v.number != 0 ? t : f) : Value{};
    }
    return v;
  }

  template <class Next>
  Value chain(std::initializer_list<Kind> ops, Next next) {
    Value v = next();
    while (next_in(ops)) {
      const Kind op = consume(ntk()).kind;
      v = binary(v, op, next());
    }
    return v;
  }
  Value logical_or() { return chain({kOrOr}, [&] { return logical_and(); }); }
  Value logical_and() { return chain({kAndAnd}, [&] { return inclusive_or(); }); }
  Value inclusive_or() { return chain({kBar}, [&] { return exclusive_or(); }); }
  Value exclusive_or() { return chain({kCaret}, [&] { return and_expression(); }); }
  Value and_expression() { return chain({kAmp}, [&] { return equality(); }); }
  Value equality() { return chain({kEqual, kNotEqual}, [&] { return relational(); }); }
  Value relational() { return chain({kLess, kGreater, kLessEqual, kGreaterEqual}, [&] { return shift(); }); }
  Value shift() { return chain({kShiftLeft, kShiftRight}, [&] { return additive(); }); }
  Value additive() { return chain({kPlus, kMinus}, [&] { return multiplicative(); }); }
  Value multiplicative() { return chain({kStar, kSlash, kPercent}, [&] { return cast_expression(); }); }

  Value cast_expression() {
    const Deeper deeper(*this);
    if (lookahead(kUnlimited, [&] { return st(kLParen) && s_type_name() && st(kRParen); })) {
      consume(kLParen);
      (void)type_name();
      consume(kRParen);
      if (!expression_start(ntk())) error();
      return cast_expression();
    }
    if (!expression_start(ntk())) error();
    return unary_expression();
  }

  Value unary_expression() {
    const Deeper deeper(*this);
    if (lookahead(3, [&] { return s_postfix_expression(); })) return postfix_expression();
    switch (ntk()) {
      case kAmp: case kStar:
        consume(ntk());
        (void)cast_expression();
        return {};
      case kPlusPlus: case kMinusMinus:
        consume(ntk());
        (void)unary_expression();
        return {};
      case kPlus: consume(kPlus); return cast_expression();
      case kMinus: case kTilde: case kBang: {
        const Kind op = consume(ntk()).kind;
        return unary(cast_expression(), op);
      }
      case kSizeof: {
        consume(kSizeof);
        consume(kLParen);
        DeclRef dec;
        Value v;
        if (lookahead(1, [&] { return s_type_name(); })) {
          dec = type_name();
        } else if (expression_start(ntk())) {
          v = unary_expression();
        } else {
          error();
        }
        consume(kRParen);
        if (v.kind == Value::Kind::String) return long_value(static_cast<std::int64_t>(utf16_length(v.text)) - 1);
        // A type name that comes to no declaration leaves the value null.
        if (dec) {
          if (!dec->type) error();
          return long_value(length(env_, clone(env_, dec->type)));
        }
        return v;
      }
      case kAlignof:
        consume(kAlignof);
        consume(kLParen);
        (void)type_name();
        consume(kRParen);
        return {};
      default: error();
    }
  }

  Value postfix_expression() {
    Value v = primary_expression();
    while (next_in({kLParen, kLBracket, kDot, kPlusPlus, kMinusMinus, kArrow})) {
      switch (ntk()) {
        case kLBracket:
          consume(kLBracket);
          (void)expression();
          consume(kRBracket);
          break;
        case kLParen:
          consume(kLParen);
          if (lookahead(kUnlimited, [&] { return s_argument_expression_list(); })) argument_expression_list();
          consume(kRParen);
          break;
        case kDot: case kArrow:
          consume(ntk());
          consume(kIdentifier);
          break;
        default: consume(ntk());
      }
    }
    return v;
  }

  Value primary_expression() {
    const Deeper deeper(*this);
    switch (ntk()) {
      case kIdentifier: return {Value::Kind::Token, 0, consume(kIdentifier).image};
      case kInteger: case kFloating: case kCharacter: case kString: return constant();
      case kLParen: {
        consume(kLParen);
        Value v = expression();
        consume(kRParen);
        return v;
      }
      default: error();
    }
  }

  void argument_expression_list() {
    if (next_in({kPragma, kPragmaFunc})) unsupported("a pragma");
    (void)assignment_expression();
    while (ntk() == kComma) {
      consume(kComma);
      if (next_in({kPragma, kPragmaFunc})) unsupported("a pragma");
      (void)assignment_expression();
    }
    if (next_in({kPragma, kPragmaFunc})) unsupported("a pragma");
  }

  Value constant() {
    switch (ntk()) {
      case kInteger: {
        std::string s = consume(kInteger).image;
        for (char& c : s) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
        for (const std::string_view suffix : {"i8", "i16", "i32", "i64", "i128"}) {
          if (s.ends_with(suffix)) {
            s.resize(s.size() - suffix.size());
            break;
          }
        }
        for (const std::string_view suffix : {"ull", "ll", "ul", "l", "u"}) {
          if (s.ends_with(suffix)) {
            s.resize(s.size() - suffix.size());
            break;
          }
        }
        // BigInteger.longValue: the low 64 bits.
        int radix = 10;
        std::string_view digits = s;
        if (s.starts_with("0x")) {
          radix = 16;
          digits.remove_prefix(2);
        } else if (s.starts_with("0")) {
          radix = 8;
        }
        std::uint64_t value = 0;
        for (const char c : digits) {
          const int d = c <= '9' ? c - '0' : c - 'a' + 10;
          value = value * static_cast<std::uint64_t>(radix) + static_cast<std::uint64_t>(d);
        }
        return long_value(static_cast<std::int64_t>(value));
      }
      case kFloating: consume(kFloating); return {Value::Kind::Double, 0, {}};
      case kCharacter: {
        const std::vector<char16_t> units = utf16(consume(kCharacter).image);
        if (units.size() == 4) return long_value((static_cast<std::int64_t>(units[0]) << 24) + (static_cast<std::int64_t>(units[1]) << 16) + (static_cast<std::int64_t>(units[2]) << 8) + units[3]);
        return {};
      }
      case kString: return {Value::Kind::String, 0, multi_line_string()};
      default: error();
    }
  }

  // ---- the grammar, scanned (no actions; "{" never comes)

  bool s_external_declaration() {
    return choice([&] { return s_function_definition() && st(kLBrace); }, [&] { return s_declaration(); }, [&] { return s_pragma_spec(); },
                  [&] { return st(kStaticAssert); }, [&] { return st_any({kLine, kLineAlt}); }, [&] { return st(kSemicolon); });
  }
  bool s_function_definition() {
    opt([&] { return s_declaration_specifiers(); });
    return s_declarator() && opt([&] { return plus([&] { return s_declaration(); }); });
  }
  bool s_declaration() {
    return choice([&] { return s_declaration_specifiers() && opt([&] { return s_init_declarator_list(); }) && st(kSemicolon); },
                  [&] { return st_any({kProtocol, kInterface}) && false; });
  }
  bool s_declaration_specifiers() {
    const Deeper deeper(*this);
    const bool ok = choice([&] { return s_storage_class_specifier() && opt([&] { return s_declaration_specifiers(); }); },
                           [&] { return s_builtin_type_specifier() && opt([&] { return s_type_qualifier_list(); }); },
                           [&] { return s_type_specifier() && opt([&] { return s_declaration_specifiers(); }); },
                           [&] { return s_type_qualifier() && opt([&] { return s_declaration_specifiers(); }); });
    return ok && opt([&] { return s_type_qualifier(); });
  }
  bool s_storage_class_specifier() {
    return choice([&] { return st_any({kAuto, kRegister, kStatic, kConst, kThreadLocal}); },
                  [&] { return st(kExtern) && opt([&] { return s_multi_line_string(); }); }, [&] { return st(kTypedef); });
  }
  bool s_builtin_type_specifier() {
    const Deeper deeper(*this);
    return choice([&] { return st_any({kVoid, kChar}); }, [&] { return st(kShort) && opt([&] { return s_builtin_type_specifier(); }); },
                  [&] { return st(kInt); }, [&] { return st(kLong) && opt([&] { return s_builtin_type_specifier(); }); },
                  [&] { return st_any({kFloat, kDouble}); }, [&] { return st(kSigned) && opt([&] { return s_builtin_type_specifier(); }); },
                  [&] { return st(kUnsigned) && opt([&] { return s_builtin_type_specifier(); }); },
                  [&] { return st_any({kInt8, kInt16, kInt32, kInt64, kBool}); });
  }
  bool s_type_specifier() {
    return choice([&] { return s_struct_or_union_specifier(); }, [&] { return s_enum_specifier(); },
                  [&] { return is_type(at(scan_).image) && st(kIdentifier); });
  }
  bool s_struct_or_union_specifier() {
    if (!s_struct_or_union()) return false;
    return choice(
        [&] {
          opt([&] { return st(kIdentifier) && opt([&] { return st(kColon) && st(kIdentifier); }); });
          return st(kLBrace);
        },
        [&] { return st(kIdentifier); });
  }
  bool s_struct_or_union() {
    return choice([&] { return st(kStruct) && star([&] { return choice([&] { return s_decl_spec(); }, [&] { return s_pragma_spec(); }); }); },
                  [&] { return st(kUnion) && star([&] { return s_decl_spec(); }); });
  }
  bool s_enum_specifier() {
    if (!st(kEnum)) return false;
    opt([&] { return s_attribute_spec_list(); });
    return choice(
        [&] {
          opt([&] { return st(kIdentifier); });
          opt([&] { return st(kColon) && s_type_name(); });
          return st(kLBrace);
        },
        [&] { return st(kIdentifier) && opt([&] { return st(kColon) && s_type_name(); }) && opt([&] { return s_attribute_spec_list(); }); });
  }
  bool s_type_qualifier() {
    const Deeper deeper(*this);
    return choice(
        [&] {
          return st_any({kConst, kVolatile, kCdecl, kNear, kFar, kStdcall, kFastcall, kVectorcall, kRustcall, kPascalcall, kNoreturn, kW64, kPtr64, kPtr32,
                         kInline, kRestrict, kExtension, kStatic, kPacked, kUnaligned});
        },
        [&] { return s_decl_spec(); });
  }
  bool s_type_qualifier_list() { return plus([&] { return s_type_qualifier(); }); }
  bool s_decl_spec() {
    return choice([&] { return st_any({kDeclspec, kReadableTo}) && st(kLParen) && s_decl_specifier() && st(kRParen); },
                  [&] { return s_attribute_spec_list(); });
  }
  bool s_decl_specifier() {
    const Deeper deeper(*this);
    return choice([&] { return st(kLParen) && s_decl_specifier() && st(kRParen); },
                  [&] {
                    return plus([&] { return st(kIdentifier); }) &&
                           opt([&] { return st(kLParen) && s_decl_constant() && star([&] { return s_decl_constant(); }) && st(kRParen); });
                  });
  }
  bool s_decl_constant() {
    return choice([&] { return st(kInteger); }, [&] { return st(kIdentifier) && opt([&] { return st(kColon) && st(kInteger); }); },
                  [&] { return st_any({kHash, kColon, kIdentifier}); }, [&] { return st(kLParen) && st(kRParen); }, [&] { return s_multi_line_string(); });
  }
  bool s_multi_line_string() { return plus([&] { return st(kString); }); }
  bool s_attribute_spec_list() { return plus([&] { return s_attribute_spec(); }); }
  bool s_attribute_spec() {
    return choice([&] { return st(kAttribute) && st(kLParen) && s_sub_ident() && st(kRParen); }, [&] { return s_asm_statement(); },
                  [&] { return st(kLBracket) && st(kLBracket) && s_attribute_list() && st(kRBracket) && st(kRBracket); },
                  [&] { return st(kAlignas) && st(kLParen) && choice([&] { return s_type_qualifier(); }, [&] { return s_assignment_expression(); }) && st(kRParen); });
  }
  bool s_attribute_list() {
    return s_attribute_token() && opt([&] { return plus([&] { return st(kComma) && s_attribute_token(); }); });
  }
  bool s_attribute_token() {
    const auto word = [&] { return choice([&] { return st(kIdentifier); }, [&] { return s_type_qualifier(); }); };
    const auto argument = [&] { return choice([&] { return st(kIdentifier); }, [&] { return s_constant(); }); };
    return word() && opt([&] { return st(kColon) && st(kColon) && word(); }) &&
           opt([&] { return st(kLParen) && argument() && opt([&] { return plus([&] { return st(kComma) && argument(); }); }) && st(kRParen); });
  }
  bool s_sub_ident() {
    const Deeper deeper(*this);
    return choice([&] { return st(kLParen) && opt([&] { return s_sub_ident(); }) && st(kRParen); },
                  [&] {
                    return choice([&] { return st(kIdentifier); }, [&] { return s_type_qualifier(); }) &&
                           opt([&] {
                             return choice([&] { return st(kLParen) && opt([&] { return s_sub_ident(); }) && st(kRParen); },
                                           [&] { return st(kAssign) && s_sub_ident(); });
                           }) &&
                           opt([&] { return st(kComma) && s_sub_ident(); });
                  },
                  [&] { return s_constant() && opt([&] { return st(kComma) && s_sub_ident(); }); });
  }
  bool s_asm_statement() { return st(kAsm) && opt([&] { return s_type_qualifier(); }) && s_asm_line(); }
  bool s_asm_line() {
    const Deeper deeper(*this);
    return plus([&] {
      return choice([&] { return st_any({kIdentifier, kString, kInteger, kAttribute}); }, [&] { return s_builtin_type_specifier(); },
                    [&] { return st_any({kHash, kPlus, kMinus, kComma, kColon, kStar}); }, [&] { return st(kLBracket) && s_asm_line() && st(kRBracket); },
                    [&] { return st(kLParen) && s_asm_line() && st(kRParen); }, [&] { return st(kLBrace) && s_asm_line() && st(kRBrace); });
    });
  }
  bool s_init_declarator_list() {
    return s_init_declarator() && star([&] { return st(kComma) && s_init_declarator(); });
  }
  bool s_init_declarator() {
    return s_declarator() && opt([&] { return st(kAssign) && choice([&] { return s_assignment_expression(); }, [&] { return st(kLBrace); }); });
  }
  bool s_declarator() {
    const Deeper deeper(*this);
    opt([&] { return s_type_qualifier_list(); });
    opt([&] { return s_pointer(); });
    return s_direct_declarator() && opt([&] { return s_attribute_spec_list(); });
  }
  bool s_direct_declarator() {
    const Deeper deeper(*this);
    opt([&] { return s_pragma_spec(); });
    if (!choice([&] { return st(kIdentifier); }, [&] { return st(kLParen) && s_declarator() && st(kRParen); })) return false;
    star([&] { return st(kLBracket) && opt([&] { return s_conditional_expression(); }) && st(kRBracket); });
    return star([&] {
      return choice([&] { return st(kLParen) && s_parameter_type_list() && st(kRParen); },
                    [&] { return st(kLParen) && opt([&] { return s_identifier_list(); }) && st(kRParen); });
    });
  }
  bool s_pointer() {
    const Deeper deeper(*this);
    return st_any({kStar, kAmp}) && opt([&] { return s_type_qualifier_list(); }) && opt([&] { return s_pointer(); });
  }
  bool s_parameter_type_list() { return s_parameter_list() && opt([&] { return st(kComma) && st(kEllipsis); }); }
  bool s_parameter_list() {
    return s_parameter_declaration() && star([&] { return st(kComma) && s_parameter_declaration(); });
  }
  bool s_parameter_declaration() {
    return s_declaration_specifiers() && choice([&] { return s_declarator(); }, [&] { return opt([&] { return s_abstract_declarator(); }); }) &&
           opt([&] { return st(kAssign) && st(kInteger); }) && opt([&] { return s_pragma_spec(); });
  }
  bool s_identifier_list() { return st(kIdentifier) && star([&] { return st(kComma) && st(kIdentifier); }); }
  bool s_type_name() { return s_specifier_qualifier_list() && opt([&] { return s_abstract_declarator(); }); }
  bool s_specifier_qualifier_list() {
    const Deeper deeper(*this);
    return choice([&] { return s_builtin_type_specifier() && opt([&] { return s_type_qualifier_list(); }); },
                  [&] { return s_type_specifier() && opt([&] { return s_specifier_qualifier_list(); }) && opt([&] { return s_type_qualifier(); }); },
                  [&] { return s_type_qualifier() && opt([&] { return s_specifier_qualifier_list(); }); });
  }
  bool s_abstract_declarator() {
    const Deeper deeper(*this);
    return choice([&] { return s_direct_abstract_declarator(); }, [&] { return s_pointer() && opt([&] { return s_direct_abstract_declarator(); }); });
  }
  bool s_direct_abstract_declarator() {
    const Deeper deeper(*this);
    const bool first = choice([&] { return st(kLParen) && s_abstract_declarator() && st(kRParen); },
                              [&] { return st(kLBracket) && opt([&] { return s_constant_expression(); }) && st(kRBracket); },
                              [&] { return st(kLParen) && opt([&] { return s_parameter_type_list(); }) && st(kRParen); });
    return first && star([&] { return st(kLBracket) && opt([&] { return s_constant_expression(); }) && st(kRBracket); }) &&
           star([&] { return st(kLParen) && opt([&] { return s_parameter_type_list(); }) && st(kRParen); });
  }
  bool s_pragma_spec() { return st_any({kPragma, kPragmaFunc}); }

  bool s_expression() { return s_assignment_expression() && star([&] { return st(kComma) && s_assignment_expression(); }); }
  bool s_assignment_expression() {
    const Deeper deeper(*this);
    return choice([&] { return s_unary_expression() && s_assignment_operator() && s_assignment_expression(); }, [&] { return s_conditional_expression(); }) &&
           opt([&] { return s_pragma_spec(); });
  }
  bool s_assignment_operator() {
    return st_any({kAssign, kStarAssign, kSlashAssign, kPercentAssign, kPlusAssign, kMinusAssign, kShiftLeftAssign, kShiftRightAssign, kAmpAssign, kCaretAssign,
                   kBarAssign});
  }
  bool s_conditional_expression() {
    const Deeper deeper(*this);
    return s_logical_or() && opt([&] { return st(kQuestion) && s_expression() && st(kColon) && s_conditional_expression(); });
  }
  bool s_constant_expression() { return s_conditional_expression(); }
  template <class Next>
  bool s_chain(std::initializer_list<Kind> ops, Next next) {
    return next() && star([&] { return st_any(ops) && next(); });
  }
  bool s_logical_or() { return s_chain({kOrOr}, [&] { return s_logical_and(); }); }
  bool s_logical_and() { return s_chain({kAndAnd}, [&] { return s_inclusive_or(); }); }
  bool s_inclusive_or() { return s_chain({kBar}, [&] { return s_exclusive_or(); }); }
  bool s_exclusive_or() { return s_chain({kCaret}, [&] { return s_and(); }); }
  bool s_and() { return s_chain({kAmp}, [&] { return s_equality(); }); }
  bool s_equality() { return s_chain({kEqual, kNotEqual}, [&] { return s_relational(); }); }
  bool s_relational() { return s_chain({kLess, kGreater, kLessEqual, kGreaterEqual}, [&] { return s_shift(); }); }
  bool s_shift() { return s_chain({kShiftLeft, kShiftRight}, [&] { return s_additive(); }); }
  bool s_additive() { return s_chain({kPlus, kMinus}, [&] { return s_multiplicative(); }); }
  bool s_multiplicative() { return s_chain({kStar, kSlash, kPercent}, [&] { return s_cast_expression(); }); }
  bool s_cast_expression() {
    const Deeper deeper(*this);
    return choice([&] { return st(kLParen) && s_type_name() && st(kRParen) && choice([&] { return s_cast_expression(); }, [&] { return st(kLBrace); }); },
                  [&] { return s_unary_expression(); });
  }
  bool s_unary_expression() {
    const Deeper deeper(*this);
    return choice([&] { return s_postfix_expression(); }, [&] { return st_any({kAmp, kStar}) && s_cast_expression(); },
                  [&] { return st_any({kPlusPlus, kMinusMinus}) && s_unary_expression(); },
                  [&] { return st_any({kPlus, kMinus, kTilde, kBang}) && s_cast_expression(); },
                  [&] { return st(kSizeof) && st(kLParen) && choice([&] { return s_type_name(); }, [&] { return s_unary_expression(); }) && st(kRParen); },
                  [&] { return st(kAlignof) && st(kLParen) && s_type_name() && st(kRParen); });
  }
  bool s_postfix_expression() {
    return s_primary_expression() && star([&] {
             return choice([&] { return st(kLBracket) && s_expression() && st(kRBracket); },
                           [&] { return st(kLParen) && opt([&] { return s_argument_expression_list(); }) && st(kRParen); },
                           [&] { return st_any({kDot, kArrow}) && st(kIdentifier); }, [&] { return st_any({kPlusPlus, kMinusMinus}); });
           });
  }
  bool s_primary_expression() {
    const Deeper deeper(*this);
    return choice([&] { return st(kIdentifier); }, [&] { return s_constant(); }, [&] { return st(kLParen) && s_expression() && st(kRParen); });
  }
  bool s_argument_expression_list() {
    opt([&] { return s_pragma_spec(); });
    return s_assignment_expression() && star([&] { return st(kComma) && opt([&] { return s_pragma_spec(); }) && s_assignment_expression(); }) &&
           opt([&] { return s_pragma_spec(); });
  }
  bool s_constant() {
    return choice([&] { return st_any({kInteger, kFloating, kCharacter}); }, [&] { return s_multi_line_string(); });
  }

 public:
  /// DataUtilities.isValidDataTypeName: not blank, and no ISO control character.
  static bool valid_name(std::string_view name) {
    bool blank = true;
    for (const char16_t c : utf16(name)) {
      if (c < 0x20 || (c >= 0x7F && c <= 0x9F)) return false;
      if (c != ' ' && !(c >= 0x09 && c <= 0x0D) && !(c >= 0x1C && c <= 0x1F)) blank = false;
    }
    return !blank;
  }
};

/// CParserUtils.splitFunctionSignature: what comes before the name, the name, and the rest.
std::optional<std::array<std::string, 3>> split(std::string_view s) {
  std::size_t close = s.rfind(')');
  if (close == std::string_view::npos) return std::nullopt;
  std::ptrdiff_t i = static_cast<std::ptrdiff_t>(close);
  int closure = 1;
  while (--i > 0) {
    const char c = s[static_cast<std::size_t>(i)];
    if (c == ' ') continue;
    if (c == ')') {
      ++closure;
    } else if (c == '(') {
      --closure;
    } else if (closure <= 0) {
      break;
    }
  }
  if (closure != 0) return std::nullopt;
  const auto cut = static_cast<std::size_t>(i + 1);
  const std::string_view head = s.substr(0, cut);
  const std::size_t space = head.rfind(' ');
  if (space == std::string_view::npos || space == 0) return std::nullopt;
  return std::array<std::string, 3>{std::string(head.substr(0, space)), std::string(head.substr(space + 1)), std::string(s.substr(cut))};
}

}  // namespace

std::expected<Function, Rejected> parse_signature(const Environment& env, std::string_view text) {
  const auto parts = split(text);
  if (!parts) return std::unexpected(Rejected{false, "Invalid signature: unable to isolate function name : " + std::string(text)});
  const std::string replaced = (*parts)[0] + " " + std::string(utf16_length((*parts)[1]), 't') + (*parts)[2] + ";";
  auto tokens = tokenize(replaced);
  if (!tokens) return std::unexpected(Rejected{tokens.error().code == Errc::Unsupported, tokens.error().message});
  Parser::Parsed parsed;
  try {
    Parser parser(env, std::move(*tokens));
    parsed = parser.run();
  } catch (const ParseError&) {
    return std::unexpected(Rejected{false, "not a declaration CParser accepts"});
  } catch (const Unsupported& u) {
    return std::unexpected(Rejected{true, "outside the prototype subset: " + u.what});
  }
  const TypeRef& dt = parsed.type;
  if (!dt || dt->kind != Type::Kind::Function) return std::unexpected(Rejected{false, "not a function definition"});
  Function out = *dt->function;
  if (out.name != (*parts)[1]) {
    if (!Parser::valid_name((*parts)[1])) return std::unexpected(Rejected{false, "not a valid name: " + (*parts)[1]});
    out.name = (*parts)[1];
  }
  // What walks the result recurses as deep as it nests; Java's resolve takes in a definition that
  // points to itself by its cache, which the port's types can't hold.
  if (parsed.too_deep) return std::unexpected(Rejected{true, "outside the prototype subset: nested too deeply"});
  if (parsed.holds_itself) return std::unexpected(Rejected{true, "outside the prototype subset: a function definition that points to itself"});
  return out;
}

}  // namespace geryon::edit::cparser
