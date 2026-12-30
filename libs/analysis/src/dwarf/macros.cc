#include "macros.hh"

#include <algorithm>
#include <cctype>
#include <map>
#include <regex>
#include <set>
#include <variant>
#include <vector>

#include "dies.hh"
#include "geryon/formats/bytes.hh"

namespace geryon::analysis::dwarf {

namespace fd = formats::dwarf;

namespace {

// --- generic.expressions -------------------------------------------------------------------------

/// BigIntegerExpressionValue, held in 128 bits; parseAsLong takes the low 64.
using Big = __int128;

/// ExpressionException: the macro is skipped.
struct ExpressionError {};

enum class Op { BitNot, LogicalNot, UnaryPlus, UnaryMinus, Mul, Div, Add, Sub, Shl, Shr, Lt, Gt, Le, Ge, Eq, Ne, And, Xor, Or, LogicalAnd, LogicalOr };

struct OpInfo {
  Op op;
  const char* name;
  bool unary;
  int precedence;
};

// ExpressionOperator, in its declaration order.
constexpr OpInfo kOps[] = {
    {Op::BitNot, "~", true, 1},  {Op::LogicalNot, "!", true, 1}, {Op::UnaryPlus, "+", true, 1}, {Op::UnaryMinus, "-", true, 1},
    {Op::Mul, "*", false, 2},    {Op::Div, "/", false, 2},       {Op::Add, "+", false, 3},      {Op::Sub, "-", false, 3},
    {Op::Shl, "<<", false, 4},   {Op::Shr, ">>", false, 4},      {Op::Lt, "<", false, 5},       {Op::Gt, ">", false, 5},
    {Op::Le, "<=", false, 5},    {Op::Ge, ">=", false, 5},       {Op::Eq, "==", false, 6},      {Op::Ne, "!=", false, 6},
    {Op::And, "&", false, 7},    {Op::Xor, "^", false, 8},       {Op::Or, "|", false, 9},       {Op::LogicalAnd, "&&", false, 10},
    {Op::LogicalOr, "||", false, 11},
};

/// An ExpressionElement: a value, an operator or a parenthesis.
struct Element {
  enum class Kind { Value, Operator, Left, Right } kind;
  Big value = 0;
  const OpInfo* op = nullptr;
};

const OpInfo* find_operator(const std::string& name, bool binary) {
  for (const OpInfo& o : kOps) {
    if (name == o.name && o.unary != binary) return &o;
  }
  return nullptr;
}

Big shift_left(Big v, Big n) {
  // BigInteger.shiftLeft(int): a negative count shifts right.
  const auto count = static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(n)));
  if (count < 0) return count <= -127 ? (v < 0 ? -1 : 0) : v >> -count;
  return count >= 127 ? 0 : static_cast<Big>(static_cast<unsigned __int128>(v) << count);
}

Big apply(const OpInfo& o, Big a, Big b) {
  switch (o.op) {
    case Op::Mul: return static_cast<Big>(static_cast<unsigned __int128>(a) * static_cast<unsigned __int128>(b));
    case Op::Div:
      if (b == 0) throw JavaRuntimeError("java.lang.ArithmeticException", "BigInteger divide by zero");
      return a / b;
    case Op::Add: return static_cast<Big>(static_cast<unsigned __int128>(a) + static_cast<unsigned __int128>(b));
    case Op::Sub: return static_cast<Big>(static_cast<unsigned __int128>(a) - static_cast<unsigned __int128>(b));
    case Op::Shl: return shift_left(a, b);
    case Op::Shr: return shift_left(a, -b);
    case Op::Lt: return a < b ? 1 : 0;
    case Op::Gt: return a > b ? 1 : 0;
    case Op::Le: return a <= b ? 1 : 0;
    case Op::Ge: return a >= b ? 1 : 0;
    case Op::Eq: return a == b ? 1 : 0;
    case Op::Ne: return a == b ? 1 : 0;  // BigIntegerExpressionValue's NOT_EQUALS, as Java has it
    case Op::And: return a & b;
    case Op::Xor: return a ^ b;
    case Op::Or: return a | b;
    case Op::LogicalAnd: return (a != 0 && b != 0) ? 1 : 0;
    case Op::LogicalOr: return (a != 0 || b != 0) ? 1 : 0;
    default: throw ExpressionError{};
  }
}

Big apply_unary(const OpInfo& o, Big v) {
  switch (o.op) {
    case Op::BitNot: return ~v;
    case Op::LogicalNot: return v == 0 ? 1 : 0;
    case Op::UnaryMinus: return static_cast<Big>(-static_cast<unsigned __int128>(v));
    case Op::UnaryPlus: return v;
    default: throw ExpressionError{};
  }
}

/// ExpressionEvaluator.eval: groups, then unary operators, then binary ones by precedence, in
/// place; one value must be left.
Big eval(std::vector<Element>& list) {
  // processGroups
  while (true) {
    const auto start = std::ranges::find_if(list, [](const Element& e) { return e.kind == Element::Kind::Left; });
    if (start == list.end()) break;
    int depth = 1;
    auto end = std::next(start);
    for (; end != list.end(); ++end) {
      if (end->kind == Element::Kind::Left) ++depth;
      if (end->kind == Element::Kind::Right && --depth == 0) break;
    }
    if (end == list.end()) throw ExpressionError{};  // Missing end parenthesis!
    std::vector<Element> inner(std::next(start), end);
    const Big value = eval(inner);
    const auto at = start - list.begin();
    list.erase(std::next(start), std::next(end));
    list[static_cast<std::size_t>(at)] = Element{Element::Kind::Value, value, nullptr};
  }
  // processUnaryOperators: the first unary operator before a value, each time.
  while (true) {
    std::size_t i = 0;
    for (; i + 1 < list.size(); ++i) {
      if (list[i].kind == Element::Kind::Operator && list[i].op->unary && list[i + 1].kind == Element::Kind::Value) break;
    }
    if (i + 1 >= list.size()) break;
    const Big v = apply_unary(*list[i].op, list[i + 1].value);
    list.erase(list.begin() + static_cast<std::ptrdiff_t>(i));
    list[i] = Element{Element::Kind::Value, v, nullptr};
  }
  // processBinaryOperators, a precedence at a time, left to right.
  for (int precedence = 2; precedence <= 11; ++precedence) {
    std::size_t i = 1;
    while (true) {
      for (; i + 1 < list.size(); ++i) {
        if (list[i].kind == Element::Kind::Operator && !list[i].op->unary && list[i].op->precedence == precedence &&
            list[i - 1].kind == Element::Kind::Value && list[i + 1].kind == Element::Kind::Value) {
          break;
        }
      }
      if (i + 1 >= list.size()) break;
      const Big v = apply(*list[i].op, list[i - 1].value, list[i + 1].value);
      list[i - 1] = Element{Element::Kind::Value, v, nullptr};
      list.erase(list.begin() + static_cast<std::ptrdiff_t>(i), list.begin() + static_cast<std::ptrdiff_t>(i) + 2);
    }
  }
  if (list.size() != 1 || list[0].kind != Element::Kind::Value) throw ExpressionError{};
  return list[0].value;
}

/// java.util.StringTokenizer over TOKEN_CHARS, the delimiters returned as tokens.
std::vector<std::string> tokenize(const std::string& input) {
  static const std::string kDelimiters = "+-*/()<>|^&~ =!";
  std::vector<std::string> out;
  std::string run;
  for (const char c : input) {
    if (kDelimiters.find(c) != std::string::npos) {
      if (!run.empty()) out.push_back(std::move(run));
      run.clear();
      out.emplace_back(1, c);
    } else {
      run.push_back(c);
    }
  }
  if (!run.empty()) out.push_back(std::move(run));
  return out;
}

/// processNumber: lowercased, C's suffixes dropped, 0x hex, else decimal (BigInteger's digits).
std::optional<Big> number(std::string token) {
  std::ranges::transform(token, token.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  for (const std::string_view suffix : {"ull", "llu"}) {
    if (token.ends_with(suffix)) {
      token.resize(token.size() - 3);
      goto stripped;
    }
  }
  for (const std::string_view suffix : {"ul", "lu", "ll"}) {
    if (token.ends_with(suffix)) {
      token.resize(token.size() - 2);
      goto stripped;
    }
  }
  if (token.ends_with('l') || token.ends_with('u')) token.pop_back();
stripped:
  int radix = 10;
  if (token.starts_with("0x")) {
    radix = 16;
    token.erase(0, 2);
  }
  // new BigInteger(token, radix): an optional sign, then one digit or more.
  std::size_t i = 0;
  bool negative = false;
  if (i < token.size() && (token[i] == '-' || token[i] == '+')) negative = token[i++] == '-';
  if (i >= token.size()) return std::nullopt;
  Big v = 0;
  for (; i < token.size(); ++i) {
    const char c = token[i];
    int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'z' ? c - 'a' + 10 : 99;
    if (d >= radix) return std::nullopt;
    v = static_cast<Big>(static_cast<unsigned __int128>(v) * static_cast<unsigned>(radix) + static_cast<unsigned>(d));
  }
  return negative ? -v : v;
}

}  // namespace

std::optional<std::int64_t> evaluate_expression(const std::string& text, const std::function<std::optional<std::int64_t>(const std::string&)>& symbol) {
  try {
    const std::vector<std::string> tokens = tokenize(text);
    std::vector<Element> list;
    for (std::size_t t = 0; t < tokens.size();) {
      const std::string& token = tokens[t];
      const std::string next = t + 1 < tokens.size() ? tokens[t + 1] : std::string();
      if (token.find_first_not_of(" \t\n\r\f\v") == std::string::npos) {
        ++t;
        continue;
      }
      if (token == "(" || token == ")") {
        list.push_back(Element{token == "(" ? Element::Kind::Left : Element::Kind::Right, 0, nullptr});
        ++t;
        continue;
      }
      // shouldPreferBinaryOp: after a value or a closing parenthesis.
      const bool binary = !list.empty() && (list.back().kind == Element::Kind::Value || list.back().kind == Element::Kind::Right);
      const OpInfo* op = t + 1 < tokens.size() ? find_operator(token + next, binary) : nullptr;
      if (op == nullptr) op = find_operator(token, binary);
      if (op != nullptr) {
        list.push_back(Element{Element::Kind::Operator, 0, op});
        t += std::string_view(op->name).size();
        continue;
      }
      if (const auto n = number(token)) {
        list.push_back(Element{Element::Kind::Value, *n, nullptr});
        ++t;
        continue;
      }
      if (const auto v = symbol(token)) {
        list.push_back(Element{Element::Kind::Value, *v, nullptr});
        ++t;
        continue;
      }
      return std::nullopt;  // Could not evaluate token
    }
    if (list.empty()) return std::nullopt;  // Expression is empty
    return static_cast<std::int64_t>(static_cast<std::uint64_t>(static_cast<unsigned __int128>(eval(list))));
  } catch (const ExpressionError&) {
    return std::nullopt;
  }
}

namespace {

// --- DWARFMacroHeader and its entries ------------------------------------------------------------

/// DWARFMacroDefine.MacroInfo, from parseMacro.
struct MacroInfo {
  std::string symbol, definition;
  bool function_like = false;
};

MacroInfo parse_macro(const std::string& text) {
  static const std::regex kParse(R"(([^( ]+)|([^( ]+) (.+)|([^( ]+)\(([^)]+)\) (.*))");
  std::smatch m;
  if (!std::regex_match(text, m, kParse) || m[1].matched) return {text, "", false};
  if (m[2].matched) return {m[2].str(), m[3].str(), false};
  return {m[4].str(), m[6].str(), true};
}

/// The default operands of each DW_MACRO opcode (DWARFMacroOpcode), 0 the terminator.
std::map<int, std::vector<fd::Form>> default_opcodes() {
  using F = fd::Form;
  return {{0x0, {}},
          {0x1, {F::DW_FORM_udata, F::DW_FORM_string}},
          {0x2, {F::DW_FORM_udata, F::DW_FORM_string}},
          {0x3, {F::DW_FORM_udata, F::DW_FORM_udata}},
          {0x4, {}},
          {0x5, {F::DW_FORM_udata, F::DW_FORM_strp}},
          {0x6, {F::DW_FORM_udata, F::DW_FORM_strp}},
          {0x7, {F::DW_FORM_sec_offset}},
          {0x8, {F::DW_FORM_udata, F::DW_FORM_strp_sup}},
          {0x9, {F::DW_FORM_udata, F::DW_FORM_strp_sup}},
          {0xa, {F::DW_FORM_sec_offset}},
          {0xb, {F::DW_FORM_udata, F::DW_FORM_strx}},
          {0xc, {F::DW_FORM_udata, F::DW_FORM_strx}}};
}

struct Header {
  std::uint64_t entries = 0;
  int int_size = 4;
  std::map<int, std::vector<fd::Form>> opcodes;
};

struct Entry {
  int opcode = 0;
  std::vector<fd::AttributeValue> operands;
};

class Macros {
 public:
  Macros(DwarfProgram& program, edit::TypeMaker& maker, const std::function<void(const std::function<Result<void>()>&)>& step)
      : program_(program), dies_(program.dies()), maker_(maker), step_(step) {}

  void create(bool include_command_line) {
    const formats::ByteProvider* section = dies_.debug_macro();
    for (const CompUnit& unit : dies_.units()) {
      Aggregate root = dies_.root_of(unit);
      // getMacros: DW_AT_macros only (DWARF 5's), else none.
      const std::int64_t offset = root.get_unsigned_long(fd::Attribute::DW_AT_macros, -1);
      if (offset == -1 || section == nullptr) continue;
      const std::optional<Header> header = read_header(*section, static_cast<std::uint64_t>(offset));
      if (!header) continue;
      std::map<std::string, std::int64_t> values;
      std::set<std::uint64_t> visited;
      enums(*section, *header, unit, root.name(), values, include_command_line, visited);
    }
  }

 private:
  /// DIEContainer.getMacroHeader (readV5): none where it can't be read; a version other than 5 is
  /// the IllegalArgumentException Java lets out.
  std::optional<Header> read_header(const formats::ByteProvider& section, std::uint64_t offset) {
    try {
      formats::BinaryReader r(section, dies_.options().little_endian, offset);
      const int version = r.next_u16();
      if (version != 5) throw JavaRuntimeError("java.lang.IllegalArgumentException", "Unsupported DWARF Macro version: " + std::to_string(version));
      const int flags = r.next_u8();
      Header h;
      h.int_size = (flags & 0x1) != 0 ? 8 : 4;
      if ((flags & 0x2) != 0) (void)r.next_value(h.int_size);  // the line table's offset
      h.opcodes = default_opcodes();
      if ((flags & 0x4) != 0) {
        const int count = r.next_u8();
        for (int i = 0; i < count; ++i) {
          const int opcode = r.next_u8();
          const int operands = r.next_unsigned_var_int_exact(false);
          std::vector<fd::Form> forms;
          for (int f = 0; f < operands; ++f) {
            const auto form = fd::form_of(r.next_u8());
            if (!form) throw JavaRuntimeError("java.lang.NullPointerException", "an unknown DW_FORM in the macro opcode table");
            forms.push_back(*form);
          }
          h.opcodes[opcode] = std::move(forms);
        }
      }
      h.entries = r.index();
      return h;
    } catch (const formats::IoError&) {
      return std::nullopt;
    }
  }

  /// DWARFMacroHeader.readMacroEntries: up to the terminator. An opcode it has no operands for is
  /// an IOException; one it has no name for, the NullPointerException toSpecializedForm's switch is.
  std::vector<Entry> read_entries(const formats::ByteProvider& section, const Header& h, const CompUnit& unit) {
    formats::BinaryReader r(section, dies_.options().little_endian, h.entries);
    std::vector<Entry> out;
    while (true) {
      const std::uint64_t at = r.index();
      const int opcode = r.next_u8();
      const auto forms = h.opcodes.find(opcode);
      if (forms == h.opcodes.end()) {
        char buf[96];
        std::snprintf(buf, sizeof buf, "Unknown DW_MACRO opcode %x at position %llu [0x%llx]", opcode, static_cast<unsigned long long>(at),
                      static_cast<unsigned long long>(at));
        throw formats::IoError(buf);
      }
      Entry e;
      e.opcode = opcode;
      for (const fd::Form form : forms->second) {
        fd::AttributeDef def;
        def.form = form;
        const fd::FormContext context{r, unit.pointer_size, h.int_size, def, dies_.options().charset,
                                      [this, &unit](fd::Form f, std::int64_t o) { return dies_.string_of(f, o, unit); }};
        e.operands.push_back(fd::read_value(form, context));
      }
      if (opcode == 0) return out;
      if (opcode > 0xc) throw JavaRuntimeError("java.lang.NullPointerException", "a DW_MACRO opcode with no name");
      out.push_back(std::move(e));
    }
  }

  static const fd::NumericValue& numeric(const Entry& e, std::size_t i) {
    if (const auto* n = std::get_if<fd::NumericValue>(&e.operands.at(i))) return *n;
    throw formats::IoError("Incompatible operand type DWARFNumericAttribute");
  }
  static const std::string& text(const Entry& e, std::size_t i) {
    if (const auto* s = std::get_if<fd::StringValue>(&e.operands.at(i))) return s->value;
    throw formats::IoError("Incompatible operand type DWARFStringAttribute");
  }

  /// DWARFMacroEnumCreator.createEnums.
  void enums(const formats::ByteProvider& section, const Header& h, const CompUnit& unit, const std::optional<std::string>& unit_name,
             std::map<std::string, std::int64_t>& values, bool include_command_line, std::set<std::uint64_t>& visited) {
    if (!visited.insert(h.entries).second) return;
    for (const Entry& e : read_entries(section, h, unit)) {
      switch (e.opcode) {
        case 0x2:
        case 0x6:
        case 0x9:
        case 0xc: values.erase(parse_macro(text(e, 1)).symbol); break;
        case 0x1:
        case 0x5:
        case 0x8:
        case 0xb: {
          const MacroInfo info = parse_macro(text(e, 1));
          if (info.function_like) break;
          const auto line = numeric(e, 0).unsigned_int_exact();
          if (!include_command_line && line == 0) break;
          if (!processed_.insert(info.symbol).second) break;
          const auto value = evaluate_expression(info.definition, [&](const std::string& s) -> std::optional<std::int64_t> {
            const auto it = values.find(s);
            return it != values.end() ? std::optional(it->second) : std::nullopt;
          });
          if (!value) break;
          values[info.symbol] = *value;
          make_enum(info.symbol, *value, unit_name);
          break;
        }
        case 0x7:
        case 0xa: {
          const auto header = read_header(section, static_cast<std::uint64_t>(numeric(e, 0).unsigned_value()));
          if (header) enums(section, *header, unit, unit_name, values, include_command_line, visited);
          break;
        }
        default: break;
      }
    }
  }

  /// An EnumDataType of the one value, at its smallest length, added with KEEP_HANDLER.
  void make_enum(const std::string& symbol, std::int64_t value, const std::optional<std::string>& comment) {
    int length = 8;
    for (int size = 1; size < 8; size *= 2) {
      const int bits = size * 8 - (value < 0 ? 1 : 0);
      const std::int64_t max = (std::int64_t{1} << bits) - 1;
      const std::int64_t min = value < 0 ? -(std::int64_t{1} << bits) : 0;
      if (value >= min && value <= max) {
        length = size;
        break;
      }
    }
    step_([&]() -> Result<void> {
      edit::DataTypePtr e = maker_.enumeration({"DWARF", "_DEFINES_"}, "define_" + symbol, length);
      if (auto r = maker_.add_value(*e, symbol, value, comment); !r) return r;
      auto made = maker_.resolve(e, edit::ConflictHandler::Keep);
      if (!made) return std::unexpected(made.error());
      return {};
    });
  }

  DwarfProgram& program_;
  Dies& dies_;
  edit::TypeMaker& maker_;
  const std::function<void(const std::function<Result<void>()>&)>& step_;
  std::set<std::string> processed_;
};

}  // namespace

void create_macro_enums(DwarfProgram& program, edit::TypeMaker& maker, bool include_command_line,
                        const std::function<void(const std::function<Result<void>()>&)>& step) {
  Macros(program, maker, step).create(include_command_line);
}

}  // namespace geryon::analysis::dwarf
