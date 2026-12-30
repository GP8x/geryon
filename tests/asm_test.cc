// The assembler port, step 1: Java's arithmetic, MaskedLong, AssemblyPatternBlock
// and HashSet order, against vectors Ghidra 12.2's own classes gave (tools/oracle/asm/AsmVectors.java).

#include <doctest/doctest.h>

#include <algorithm>
#include <fstream>
#include <functional>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "geryon/asm/java.hh"
#include "geryon/asm/masked_long.hh"
#include "geryon/asm/assembler.hh"
#include "geryon/asm/grammar.hh"
#include "geryon/asm/model.hh"
#include "geryon/asm/parser.hh"
#include "geryon/asm/pattern_block.hh"
#include "geryon/asm/records.hh"
#include "geryon/asm/resolver.hh"
#include "geryon/asm/solver.hh"
#include "geryon/lang/language.hh"
#include "ghidra_fixture.hh"

using namespace geryon::assembler;

namespace {

std::int64_t hx(const std::string& s) { return static_cast<std::int64_t>(std::stoull(s, nullptr, 16)); }

std::vector<std::int8_t> bytes(const std::string& s) {
  std::vector<std::int8_t> out;
  if (s == "-") return out;
  for (std::size_t i = 0; i + 1 < s.size(); i += 2) out.push_back(static_cast<std::int8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
  return out;
}

std::string hex(const std::vector<std::int8_t>& a) {
  if (a.empty()) return "-";
  std::string out;
  char buf[3];
  for (const std::int8_t b : a) {
    std::snprintf(buf, sizeof buf, "%02x", static_cast<unsigned>(static_cast<std::uint8_t>(b)));
    out += buf;
  }
  return out;
}

std::string block(const PatternBlock& b) { return std::to_string(b.offset()) + " " + hex(b.mask()) + " " + hex(b.vals()); }

std::string h(std::int64_t v) {
  std::ostringstream o;
  o << std::hex << static_cast<std::uint64_t>(v);
  return o.str();
}

/// What a call gave, in AsmVectors' notation.
template <typename F>
std::string result(F&& f) {
  try {
    return f();
  } catch (const JavaThrowable& t) {
    return "E " + t.java_class;
  }
}
std::string R(const MaskedLong& m) { return "R " + h(m.mask()) + " " + h(m.value()); }
std::string B(bool b) { return b ? "B 1" : "B 0"; }
std::string I(int i) { return "I " + std::to_string(i); }
std::string P(const PatternBlock& b) { return "P " + block(b); }

std::vector<std::string> split(const std::string& line) {
  std::vector<std::string> out;
  std::istringstream in(line);
  for (std::string w; in >> w;) out.push_back(w);
  return out;
}

std::vector<std::string> vector_lines(const char* kind) {
  std::ifstream in(std::string(GERYON_TESTS_DIR) + "/data/asm/vectors.txt");
  std::vector<std::string> out;
  for (std::string line; std::getline(in, line);) {
    if (line.starts_with(kind)) out.push_back(line);
  }
  return out;
}

}  // namespace

TEST_CASE("Java's shifts take their count modulo the width") {
  CHECK(jshl(1, 0) == 1);
  CHECK(jshl(1, 63) == INT64_MIN);
  CHECK(jshl(1, 64) == 1);
  CHECK(jshl(1, 65) == 2);
  CHECK(jshl(1, -1) == INT64_MIN);
  CHECK(jsar(INT64_MIN, 64) == INT64_MIN);
  CHECK(jshr(-1, 63) == 1);
  CHECK(jshr(-1, 64) == -1);
  CHECK(jishl(1, 32) == 1);
  CHECK(java_hash(std::string_view("instruction")) == 301526158);  // "instruction".hashCode()
  CHECK(java_hash(std::int64_t{-1}) == 0);
  CHECK(java_compare(std::string_view("S10"), std::string_view("S2")) < 0);
  CHECK(java_compare(std::string_view("ab"), std::string_view("abc")) < 0);
}

TEST_CASE("MaskedLong equals Ghidra's over its vectors") {
  const std::vector<std::string> lines = vector_lines("ML ");
  REQUIRE(lines.size() > 1000);
  std::map<std::string, int> checked;
  for (const std::string& line : lines) {
    const auto w = split(line);
    const std::string& op = w[1];
    const MaskedLong a{hx(w[2]), hx(w[3])}, b{hx(w[4]), hx(w[5])};
    const int n = std::stoi(w[6]), k = std::stoi(w[7]);
    const std::string want = line.substr(line.find(" = ") + 3);
    const std::string got = result([&]() -> std::string {
      if (op == "mask") return R(a.mask(b.mask()));
      if (op == "signExtend") return R(a.sign_extend());
      if (op == "zeroExtend") return R(a.zero_extend());
      if (op == "unknownExtendN") return R(a.unknown_extend(n));
      if (op == "signExtendN") return R(a.sign_extend(n));
      if (op == "zeroExtendN") return R(a.zero_extend(n));
      if (op == "combine") return R(a.combine(b));
      if (op == "shiftCircular") return R(a.shift_circular(n, k, (n + k) % 2));
      if (op == "shiftLeft") return R(a.shift_left(std::int64_t{n}));
      if (op == "invShiftLeft") return R(a.inv_shift_left(std::int64_t{n}));
      if (op == "shiftRight") return R(a.shift_right(std::int64_t{n}));
      if (op == "invShiftRight") return R(a.inv_shift_right(std::int64_t{n}));
      if (op == "shiftRightLogical") return R(a.shift_right_logical(std::int64_t{n}));
      if (op == "shiftRightPositional") return R(a.shift_right_positional(n));
      if (op == "invShiftRightLogical") return R(a.inv_shift_right_logical(std::int64_t{n}));
      if (op == "byteSwap") return R(a.byte_swap(n));
      if (op == "and") return R(a.and_(b));
      if (op == "invAnd") return R(a.inv_and(b));
      if (op == "or") return R(a.or_(b));
      if (op == "invOr") return R(a.inv_or(b));
      if (op == "xor") return R(a.xor_(b));
      if (op == "negate") return R(a.negate());
      if (op == "not") return R(a.not_());
      if (op == "add") return R(a.add(b));
      if (op == "subtract") return R(a.subtract(b));
      if (op == "multiply") return R(a.multiply(b));
      if (op == "divideSigned") return R(a.divide_signed(b));
      if (op == "divideUnsigned") return R(a.divide_unsigned(b));
      if (op == "invMultiplyUnsigned") return R(a.inv_multiply_unsigned(b));
      if (op == "agrees") return B(a.agrees(b));
      if (op == "agreesLong") return B(a.agrees(b.value()));
      if (op == "isInRange") return B(a.is_in_range(b.value(), k == 1));
      if (op == "compareTo") return I(a.compare(b));
      if (op == "hashCode") return I(a.hash());
      if (op == "toString") return "S " + a.str();
      if (op == "shiftLeftM") return R(a.shift_left(b));
      if (op == "fillMask") return R(a.fill_mask());
      return "unknown op";
    });
    CHECK_MESSAGE(got == want, line);
    ++checked[op];
  }
  CHECK(checked.size() == 37);
}

TEST_CASE("AssemblyPatternBlock equals Ghidra's over its vectors") {
  const std::vector<std::string> lines = vector_lines("PB ");
  REQUIRE(lines.size() > 1000);
  for (const std::string& line : lines) {
    const auto w = split(line);
    const std::string& op = w[1];
    const PatternBlock a{std::stoi(w[2]), bytes(w[3]), bytes(w[4])}, b{std::stoi(w[5]), bytes(w[6]), bytes(w[7])};
    const ContextOpPlace cop{std::stoi(w[8]), static_cast<std::int32_t>(std::stoul(w[9], nullptr, 16)), std::stoi(w[10])};
    const MaskedLong v{hx(w[11]), hx(w[12])};
    const int n = std::stoi(w[13]), len = std::stoi(w[14]);
    const std::string want = line.substr(line.find(" = ") + 3);
    const std::string got = result([&]() -> std::string {
      if (op == "shift") return P(a.shift(n));
      if (op == "truncate") return P(a.truncate(n));
      if (op == "combine") {
        const auto c = a.combine(b);
        return c ? P(*c) : "N";
      }
      if (op == "assign") return P(a.assign(b));
      if (op == "fillMask") return P(a.fill_mask());
      if (op == "isFullMask") return B(a.is_full_mask());
      if (op == "equals") return B(a.equals(b));
      if (op == "hashCode") return I(a.hash());
      if (op == "compareTo") {
        const int c = a.compare(b);
        return I(c < 0 ? -1 : c > 0 ? 1 : 0);
      }
      if (op == "toString") return "S " + a.str();
      if (op == "readBytes") return R(a.read_bytes(n, len));
      if (op == "writeContextOp") return P(a.write_context_op(cop, v));
      if (op == "readContextOp") return R(a.read_context_op(cop));
      if (op == "maskOut") return P(a.mask_out(cop));
      if (op == "getSpecificity") return I(a.specificity());
      if (op == "countPossibleVals") return I(a.count_possible_vals());
      if (op == "toBigInteger") {
        const std::vector<std::uint8_t> out = a.to_bytes(n);
        return "X " + hex(std::vector<std::int8_t>(out.begin(), out.end()));
      }
      if (op == "invertMask") return P(a.invert_mask());
      return "unknown op";
    });
    CHECK_MESSAGE(got == want, line);
  }
}

TEST_CASE("HashSet iteration order is emulated from the hashes") {
  const std::vector<std::string> lines = vector_lines("HO ");
  REQUIRE(lines.size() >= 100);
  for (const std::string& line : lines) {
    const auto w = split(line);
    const int cap = std::stoi(w[1]);
    const auto count = static_cast<std::size_t>(std::stoi(w[2]));
    std::vector<std::int32_t> hashes;
    for (std::size_t i = 0; i < count; ++i) hashes.push_back(static_cast<std::int32_t>(std::stol(w[3 + i])));
    std::vector<std::size_t> want;
    for (std::size_t i = 4 + count; i < w.size(); ++i) want.push_back(static_cast<std::size_t>(std::stoul(w[i])));
    CHECK_MESSAGE(java_hash_order(hashes, cap) == want, line);
  }
}

TEST_CASE("a linked set keeps the first of equal elements, by hash and equality") {
  const auto hash = [](const PatternBlock& b) { return b.hash(); };
  const auto equal = [](const PatternBlock& a, const PatternBlock& b) { return a.equals(b); };
  JavaLinkedSet<PatternBlock, decltype(hash), decltype(equal)> set(hash, equal);
  CHECK(set.add(PatternBlock(0, {-1}, {1})));
  CHECK_FALSE(set.add(PatternBlock(0, {-1}, {1})));
  // Semantically equal, but a different representation: another hash, so both are kept.
  CHECK(set.add(PatternBlock(1, {}, {})));
  CHECK(PatternBlock(1, {}, {}).equals(PatternBlock(0, {0}, {0})));
  CHECK(set.size() == 2);
}

TEST_CASE("the model reads a language as Ghidra's assembler does") {
  const auto& install = geryon::test::real_ghidra();
  if (!install) return;
  auto registry = geryon::lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
  REQUIRE(registry);
  const geryon::lang::LanguageDescription* x86 = registry->find("x86:LE:64:default");
  REQUIRE(x86 != nullptr);
  auto language = Language::open(*x86);
  REQUIRE_MESSAGE(language, (language ? "" : language.error().message));
  CHECK((*language)->context_bytes() == 8);
  const Table* instruction = (*language)->table("instruction");
  REQUIRE(instruction != nullptr);
  CHECK(instruction->constructors.size() > 1000);
  CHECK_FALSE(instruction->traversal.empty());
  // The default context is the .pspec's (64-bit mode set).
  const std::optional<PatternBlock> ctx = (*language)->default_context();
  REQUIRE(ctx);
  CHECK(ctx->length() == 8);
  CHECK(ctx->specificity() > 0);
  // Expressions print as Java's do.
  bool shown = false;
  for (const Table* t : (*language)->tables()) {
    for (const Constructor* c : t->constructors) {
      for (const Operand& op : c->operands) {
        if (op.expression != nullptr && op.expression->kind == Expr::Kind::Plus) shown = shown || op.expression->str().starts_with("(");
      }
    }
  }
  CHECK(shown);
}

namespace {

Expr token(int bit_start, int bit_end, int byte, bool big_endian = true) {
  Expr e;
  e.kind = Expr::Kind::TokenField;
  e.bit_start = bit_start;
  e.bit_end = bit_end;
  e.byte_start = byte;
  e.byte_end = byte;
  e.shift = bit_start % 8;
  e.big_endian = big_endian;
  return e;
}

Expr binary(Expr::Kind k, const Expr* l, const Expr* r) {
  Expr e;
  e.kind = k;
  e.left = l;
  e.right = r;
  return e;
}

Expr constant(std::int64_t v) {
  Expr e;
  e.kind = Expr::Kind::Constant;
  e.value = v;
  return e;
}

}  // namespace

TEST_CASE("the solver encodes fields, catenations and products, and defers what it can't know") {
  const Vals vals{{"inst_start", 0x1000}};
  const Expr byte0 = token(0, 7, 0);
  // A field: its bits; a value too wide for it: an error naming the field as Java does.
  Res r = solve(&byte0, MaskedLong::from_long(0x41), vals, nullptr, 0, "S");
  REQUIRE(r->is_patterns());
  CHECK(r->ins.str() == "41");
  r = solve(&byte0, MaskedLong::from_long(0x141), vals, nullptr, 0, "S");
  REQUIRE(r->is_error());
  CHECK(r->error == "Value 00:00:00:00:00:00:01:41 is not valid for [ins(0,7), bigendian, bytes 0-0, shift=0]");
  // (A << 4) | B over two nibbles: each field gets its part.
  const Expr a = token(0, 3, 0), b = token(0, 3, 1), four = constant(4);
  const Expr shifted = binary(Expr::Kind::LeftShift, &a, &four);
  const Expr both = binary(Expr::Kind::Or, &shifted, &b);
  r = solve(&both, MaskedLong::from_long(0x5a), vals, nullptr, 0, "S");
  REQUIRE(r->is_patterns());
  CHECK(r->ins.str() == "X5:XA");
  CHECK(r->line().find("with shift") == std::string::npos);  // the result is the nop's description
  // x * 4 = 0x10: x is 4.
  const Expr product = binary(Expr::Kind::Mult, &byte0, &four);
  r = solve(&product, MaskedLong::from_long(0x10), vals, nullptr, 0, "S");
  REQUIRE(r->is_patterns());
  CHECK(r->ins.str() == "04");
  // A sum of two unknowns is deferred: thrown, or a backfill from solve_or_backfill.
  const Expr sum = binary(Expr::Kind::Plus, &a, &b);
  CHECK_THROWS_AS((void)solve(&sum, MaskedLong::from_long(3), vals, nullptr, 0, "S"), NeedsBackfill);
  r = solve_or_backfill(&sum, 3, 8, vals, nullptr, "S");
  REQUIRE(r->is_backfill());
  CHECK(r->instruction_length() == 2);
  // Negating a goal with unknown bits is what Java gives up on (an abort).
  Expr neg;
  neg.kind = Expr::Kind::Minus;
  neg.left = &byte0;
  CHECK_THROWS_AS((void)solve(&neg, MaskedLong::from_mask_and_value(0xff, 1), vals, nullptr, 0, "S"), UnsupportedOp);
  // inst_start can't be solved for: Java's AssertionError.
  Expr start;
  start.kind = Expr::Kind::StartInstruction;
  CHECK_THROWS_AS((void)solve(&start, MaskedLong::from_long(0), vals, nullptr, 0, "S"), AssertionFailed);
  CHECK(expr_value(&start, vals, nullptr) == MaskedLong::from_long(0x1000));
}

TEST_CASE("records combine, shift and merge as Java's do") {
  Res x = rec::instr_only(PatternBlock(0, {static_cast<std::int8_t>(0xf0)}, {0x50}), "x");
  Res y = rec::instr_only(PatternBlock(0, {0x0f}, {0x0a}), "y");
  Res xy = rec::combine(x, y);
  REQUIRE(xy != nullptr);
  CHECK(xy->ins.str() == "5A");
  CHECK(xy->description == "x");
  CHECK(rec::combine(x, rec::instr_only(PatternBlock(0, {static_cast<std::int8_t>(0xf0)}, {0x60}), "z")) == nullptr);
  // Shifted: an offset of one; equal records merge in a result set, errors by their text.
  Res shifted = rec::shift(xy, 1);
  CHECK(shifted->ins.offset() == 1);
  Results results;
  CHECK(results.add(xy));
  CHECK_FALSE(results.add(rec::with_description(xy, "other")));
  CHECK(results.add(rec::error("bad", "one")));
  CHECK_FALSE(results.add(rec::error("bad", "two")));
  CHECK(results.size() == 2);
  // parent: the chain of rights becomes the children.
  Res chain = rec::with_right(xy, rec::with_right(x, y));
  Res p = rec::parent(chain, "P", 2);
  CHECK(p->children.size() == 2);
  CHECK(p->right == y);
  CHECK_THROWS_AS((void)rec::parent(chain, "P", 5), JavaException);
}

TEST_CASE("the grammar and parser read a line as Ghidra's do") {
  const auto& install = geryon::test::real_ghidra();
  if (!install) return;
  auto registry = geryon::lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
  REQUIRE(registry);
  auto language = Language::open(*registry->find("x86:LE:64:default"));
  REQUIRE(language);
  auto grammar = Grammar::build(**language);
  REQUIRE_MESSAGE(grammar, (grammar ? "" : grammar.error().message));
  auto parser = Parser::build(**grammar);
  REQUIRE_MESSAGE(parser, (parser ? "" : parser.error().message));
  CHECK((*parser)->states() > 10000);
  const NumericSymbols symbols(**language);
  // An accepted tree for RET, and syntax errors alongside it as Java gives them.
  auto results = (*parser)->parse(utf16("RET"), symbols);
  REQUIRE(results);
  const auto accepted = std::ranges::count_if(*results, [](const ParseResult& r) { return r.accepted; });
  CHECK(accepted >= 1);
  // A typo: errors only, each naming what could have come.
  results = (*parser)->parse(utf16("REX.W"), symbols);
  REQUIRE(results);
  CHECK(std::ranges::none_of(*results, [](const ParseResult& r) { return r.accepted; }));
  REQUIRE_FALSE(results->empty());
  CHECK(results->front().describe().starts_with("Syntax Error: Expected ["));
  // Literals: hex, octal, decimal and their limits (Q10).
  const GSymbol* imm = nullptr;
  for (const auto& [name, t] : (*grammar)->terminals()) {
    if (t->kind == GSymbol::Kind::Numeric && t->bits == 0) imm = t;
  }
  REQUIRE(imm != nullptr);
  const auto value = [&](std::string_view text) -> std::optional<std::int64_t> {
    const std::vector<Token> toks = match_terminal(*imm, utf16(text), 0, NumericSymbols{});
    if (toks.empty()) return std::nullopt;
    return toks.front().value;
  };
  CHECK(value("0x1F") == 0x1f);
  CHECK(value("017") == 017);
  CHECK(value("-5") == -5);
  CHECK(match_terminal(*imm, utf16("0X1F"), 0, NumericSymbols{}).front().str == u"0");  // only a lower-case 0x
  CHECK_FALSE(value("0x"));
  CHECK_FALSE(value("18446744073709551616"));  // past 2^64 - 1
  CHECK(value("18446744073709551615") == -1);
}

TEST_CASE("a line resolves to Ghidra's encodings, its syntax errors alongside") {
  const auto& install = geryon::test::real_ghidra();
  if (!install) return;
  auto registry = geryon::lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
  REQUIRE(registry);
  auto language = Language::open(*registry->find("PowerPC:BE:32:e500"));
  REQUIRE(language);
  auto grammar = Grammar::build(**language);
  REQUIRE(grammar);
  auto parser = Parser::build(**grammar);
  REQUIRE(parser);
  const NumericSymbols symbols(**language);
  ResolveSetup setup;
  setup.language = language->get();
  setup.grammar = grammar->get();
  setup.at = 0x10004;
  setup.context = (*language)->default_context((*language)->default_space(), setup.at)->fill_mask();
  const Results results = resolve_line(setup, **parser, symbols, utf16("mfspr r0,LR"));
  const auto encoded = std::ranges::find_if(results, [](const Res& r) { return r->is_patterns(); });
  REQUIRE(encoded != results.end());
  CHECK((*encoded)->ins.str() == "7C:08:02:A6");
  CHECK(std::ranges::any_of(results, [](const Res& r) { return r->is_error() && r->description == "Parsing"; }));
  // No accepted parse: Java's AssemblySyntaxException.
  CHECK_THROWS_AS((void)resolve_line(setup, **parser, symbols, utf16("mfspr r0,")), JavaException);
}

TEST_CASE("the assembler gives Ghidra's bytes, prefixes included, and Java's refusals") {
  const auto& install = geryon::test::real_ghidra();
  if (!install) return;
  auto registry = geryon::lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
  REQUIRE(registry);
  auto opened = Language::open(*registry->find("x86:LE:64:default"));
  REQUIRE(opened);
  std::shared_ptr<const Language> language(std::move(*opened));
  auto built = Assembler::build(language);
  REQUIRE_MESSAGE(built, (built ? "" : built.error().message));
  const Assembler& a = **built;
  const NumericSymbols symbols(*language);
  const std::uint64_t at = 0x101000;
  const PatternBlock ctx = *a.default_context(at);
  const auto bytes = [&](std::string_view line) -> std::vector<std::uint8_t> {
    auto e = a.assemble(at, line, ctx, symbols);
    REQUIRE_MESSAGE(e, (e ? "" : e.error().kind + ": " + e.error().message));
    return e->bytes;
  };
  CHECK(bytes("RET") == std::vector<std::uint8_t>{0xc3});
  CHECK(bytes("PUSH RBP") == std::vector<std::uint8_t>{0x55});
  CHECK(bytes("MOV EAX,0x1") == std::vector<std::uint8_t>{0xb8, 0x01, 0x00, 0x00, 0x00});
  // An operand-size prefix, found through the context graph.
  CHECK(bytes("MOV AX,0x1") == std::vector<std::uint8_t>{0x66, 0xb8, 0x01, 0x00});
  // inst_next: a relative jump encodes the distance from the next instruction, in the shortest form.
  CHECK(bytes("JMP 0x00101010") == std::vector<std::uint8_t>{0xeb, 0x0e});
  // A syntax error: each parse's error, sorted.
  auto bad = a.assemble(at, "MOVE EAX,1", ctx, symbols);
  REQUIRE_FALSE(bad);
  CHECK(bad.error().kind == "AssemblySyntaxException");
  CHECK_FALSE(bad.error().errors.empty());
  // Suggestions where a partial line stops.
  const std::vector<std::string> next = a.suggestions("PUS", symbols);
  CHECK(std::ranges::find(next, std::string("PUSH")) != next.end());
}

TEST_CASE("a wildcard's operand infos are equal as Java's records are: expressions by value (Ghidra's WildcardAssembler)") {
  // Two operands bound to patternless symbols each have a ConstantValue 0 of their own; Java's
  // PatternExpression.equals takes them for one, so a record keeps one info (x86-64's
  // "TEST `!Q2`,RAX" had two where Ghidra has one).
  Expr zero, other_zero, one;
  zero.kind = other_zero.kind = one.kind = Expr::Kind::Constant;
  one.value = 1;
  WildInfo a;
  a.wildcard = "!Q2";
  a.expression = &zero;
  WildInfo b = a;
  b.expression = &other_zero;
  CHECK(a == b);
  WildInfo c = a;
  c.expression = &one;
  CHECK_FALSE(a == c);
  WildInfo none = a;
  none.expression = nullptr;
  CHECK_FALSE(a == none);
  CHECK(none == none);
  const Res both = rec::with_wild_info(rec::with_wild_info(rec::nop("hidden"), a), b);
  CHECK(both->op_info.size() == 1);
  CHECK(rec::with_wild_info(both, c)->op_info.size() == 2);
}

TEST_CASE("the wildcard assembler gives each encoding and where its wildcards' bits are (Ghidra's WildcardAssembler)") {
  const auto& install = geryon::test::real_ghidra();
  if (!install) return;
  auto registry = geryon::lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
  REQUIRE(registry);
  auto opened = Language::open(*registry->find("x86:LE:64:default"));
  REQUIRE(opened);
  std::shared_ptr<const Language> language(std::move(*opened));
  auto built = Assembler::build(language, true);
  REQUIRE_MESSAGE(built, (built ? "" : built.error().message));
  const Assembler& a = **built;
  CHECK(a.wild());
  const NumericSymbols symbols(*language);
  const std::uint64_t at = 0x101000;
  // Each encoding of a line, by its instruction bits; its one wildcard's info.
  const auto encodings = [&](std::string_view line) {
    auto got = a.resolve_wild(at, line, std::nullopt, symbols);
    REQUIRE_MESSAGE(got, (got ? "" : got.error().kind + ": " + got.error().message));
    std::map<std::string, WildInfo> out;
    for (const Res& r : *got) {
      if (!r->is_patterns()) continue;
      REQUIRE(r->op_info.size() == 1);
      out.emplace(r->ins.str(), r->op_info.front());
    }
    return out;
  };
  const auto choice = [](const WildInfo& i) -> std::string {
    if (!i.choice) return "none";
    return std::holds_alternative<std::int64_t>(*i.choice) ? std::to_string(std::get<std::int64_t>(*i.choice)) : std::get<std::string>(*i.choice);
  };
  // A register wildcard: each register the table has, its bits where the register goes.
  const auto push = encodings("PUSH `Q1`");
  REQUIRE(push.contains("55"));
  CHECK(push.at("55").wildcard == "Q1");
  CHECK(choice(push.at("55")) == "RBP");
  CHECK(push.at("55").location.str() == "X[x111]");
  REQUIRE(push.contains("50"));
  CHECK(choice(push.at("50")) == "RAX");
  // A number wildcard: the immediate's bytes left open, no choice made.
  REQUIRE(push.contains("6A:XX"));
  CHECK(choice(push.at("6A:XX")) == "none");
  CHECK(push.at("6A:XX").location.str() == "SS:FF");
  // A range: each value in it, encoded.
  const auto ranged = encodings("PUSH `Q1[0x10..0x11]`");
  REQUIRE(ranged.contains("6A:10"));
  CHECK(choice(ranged.at("6A:10")) == "16");
  CHECK(choice(ranged.at("6A:11")) == "17");
  CHECK_FALSE(ranged.contains("6A:12"));
  // A regular expression: the registers whose names it matches.
  const auto matched = encodings("PUSH `Q1/R.P`");
  CHECK(choice(matched.at("55")) == "RBP");
  CHECK(choice(matched.at("54")) == "RSP");
  CHECK_FALSE(matched.contains("50"));
  // No wildcard is a line as the plain assembler reads it.
  CHECK(a.resolve_wild(at, "PUSH RBP", std::nullopt, symbols).has_value());
  // The plain assembler has no wildcards.
  auto plain = Assembler::build(language);
  REQUIRE(plain);
  auto refused = (*plain)->resolve_wild(at, "PUSH `Q1`", std::nullopt, symbols);
  REQUIRE_FALSE(refused);
  CHECK(refused.error().kind == "AssemblyError");
}
