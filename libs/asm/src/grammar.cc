#include "geryon/asm/grammar.hh"

#include <algorithm>
#include <regex>
#include <sstream>

#include "geryon/program/address.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::assembler {

namespace {

std::u16string u16(std::string_view s) { return utf16(s); }

bool starts_with_at(std::u16string_view buffer, std::size_t pos, std::u16string_view s) {
  return pos <= buffer.size() && buffer.size() - pos >= s.size() && buffer.compare(pos, s.size(), s) == 0;
}

/// Long.parseUnsignedLong: nothing past 2^64 - 1.
std::optional<std::int64_t> parse_unsigned(std::u16string_view digits, int radix) {
  if (digits.empty()) return std::nullopt;
  std::uint64_t v = 0;
  const auto r = static_cast<std::uint64_t>(radix);
  for (const char16_t c : digits) {
    int d = -1;
    if (c >= u'0' && c <= u'9') d = c - u'0';
    if (c >= u'a' && c <= u'z') d = c - u'a' + 10;
    if (c >= u'A' && c <= u'Z') d = c - u'A' + 10;
    if (d < 0 || d >= radix) return std::nullopt;
    const auto digit = static_cast<std::uint64_t>(d);
    if (v > (~std::uint64_t{0} - digit) / r) return std::nullopt;  // past 2^64 - 1
    v = v * r + digit;
  }
  return static_cast<std::int64_t>(v);
}

std::string long_hex(std::int64_t v) {
  std::ostringstream o;
  o << std::hex << static_cast<std::uint64_t>(v);
  return o.str();
}

}  // namespace

// --- Java's Character ---------------------------------------------------------------------

bool java_is_whitespace(char16_t c) {
  if (c == u' ' || (c >= 0x09 && c <= 0x0d) || (c >= 0x1c && c <= 0x1f)) return true;
  return c == 0x1680 || (c >= 0x2000 && c <= 0x2006) || (c >= 0x2008 && c <= 0x200a) || c == 0x2028 || c == 0x2029 || c == 0x205f || c == 0x3000;
}

bool java_is_letter_or_digit(char16_t c) {
  if (c < 0x80) return (c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z');
  // Beyond ASCII, approximately: letters and digits, not punctuation, symbols or spaces.
  if (c == 0xaa || c == 0xb5 || c == 0xba) return true;
  if (c < 0xc0 || c == 0xd7 || c == 0xf7) return false;
  if ((c >= 0x2000 && c <= 0x2bff) || (c >= 0x3000 && c <= 0x303f) || (c >= 0xd800 && c <= 0xdfff) || (c >= 0xe000 && c <= 0xf8ff) || (c >= 0xfe30 && c <= 0xfe4f) ||
      (c >= 0xff00 && c <= 0xff0f) || (c >= 0xff1a && c <= 0xff20) || c >= 0xfff0) {
    return false;
  }
  return true;
}

bool java_is_identifier_part(char16_t c) {
  if (c < 0x80) {
    return (c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') || c == u'_' || c == u'$' || c <= 0x08 || (c >= 0x0e && c <= 0x1b) || c == 0x7f;
  }
  return java_is_letter_or_digit(c);
}

// --- tokens and terminals ---------------------------------------------------------------------

std::int32_t Token::hash() const {
  std::int32_t h = java_hash(std::string_view(term->key));
  h = jfold(h, java_hash(std::u16string_view(str)));
  if (numeric()) h = jfold(h, java_hash(value));
  return h;
}

namespace {

std::vector<Token> numeric_token(const GSymbol& term, std::u16string str, std::u16string_view num, int radix, bool neg) {
  const std::optional<std::int64_t> parsed = parse_unsigned(num, radix);
  if (!parsed) return {};
  std::int64_t val = *parsed;
  if (neg) val = jneg(val);
  if (term.bits != 0 && term.bits != 64) {
    if (val < jshl(-1, term.bits - 1)) return {};
    if (val >= jshl(1, term.bits)) return {};
  }
  return {Token{Token::Kind::Numeric, &term, std::move(str), val}};
}

/// matchLiteral: hex after "0x", octal after "0", else decimal.
std::vector<Token> match_literal(const GSymbol& term, std::u16string_view buffer, std::size_t s, std::size_t pos, bool neg) {
  if (starts_with_at(buffer, s, u"0x")) {
    std::size_t b = s + 2;
    while (b < buffer.size() && ((buffer[b] >= u'0' && buffer[b] <= u'9') || (buffer[b] >= u'A' && buffer[b] <= u'F') || (buffer[b] >= u'a' && buffer[b] <= u'f'))) ++b;
    return numeric_token(term, std::u16string(buffer.substr(pos, b - pos)), buffer.substr(s + 2, b - s - 2), 16, neg);
  }
  if (starts_with_at(buffer, s, u"0")) {
    std::size_t b = s + 1;
    while (b < buffer.size() && buffer[b] >= u'0' && buffer[b] <= u'7') ++b;
    if (b == s + 1) return numeric_token(term, std::u16string(buffer.substr(pos, b - pos)), u"0", 8, neg);
    return numeric_token(term, std::u16string(buffer.substr(pos, b - pos)), buffer.substr(s + 1, b - s - 1), 8, neg);
  }
  std::size_t b = s;
  while (b < buffer.size() && buffer[b] >= u'0' && buffer[b] <= u'9') ++b;
  return numeric_token(term, std::u16string(buffer.substr(pos, b - pos)), buffer.substr(s, b - s), 10, neg);
}

std::vector<Token> match_numeric(const GSymbol& term, std::u16string_view buffer, std::size_t pos, const NumericSymbols& symbols) {
  if (pos >= buffer.size()) return {};
  if (buffer[pos] == u'+') return match_literal(term, buffer, pos + 1, pos, false);
  if (buffer[pos] == u'-') return match_literal(term, buffer, pos + 1, pos, true);
  if (buffer[pos] >= u'0' && buffer[pos] <= u'9') return match_literal(term, buffer, pos, pos, false);
  std::size_t b = pos;
  while (b < buffer.size() && java_is_identifier_part(buffer[b])) ++b;
  const std::u16string label(buffer.substr(pos, b - pos));
  std::vector<Token> out;
  for (const std::int64_t v : symbols.choose(label, term.space)) out.push_back(Token{Token::Kind::Label, &term, label, v});
  return out;
}

}  // namespace

namespace {

/// Long.decode: an optional sign, then 0x, 0X or # for hex, a leading 0 for octal, else decimal.
std::int64_t long_decode(const std::string& text) {
  const auto bad = [&] { return JavaException("NumberFormatException", text.empty() ? std::string("Zero length string") : "For input string: \"" + text + "\""); };
  if (text.empty()) throw bad();
  std::size_t i = 0;
  bool negative = false;
  if (text[0] == '-' || text[0] == '+') {
    negative = text[0] == '-';
    ++i;
  }
  int radix = 10;
  if (text.compare(i, 2, "0x") == 0 || text.compare(i, 2, "0X") == 0) {
    radix = 16;
    i += 2;
  } else if (text.compare(i, 1, "#") == 0) {
    radix = 16;
    i += 1;
  } else if (text.compare(i, 1, "0") == 0 && i + 1 < text.size()) {
    radix = 8;
    i += 1;
  }
  if (i >= text.size() || text[i] == '-' || text[i] == '+') throw bad();
  const std::optional<std::int64_t> v = parse_unsigned(u16(std::string_view(text).substr(i)), radix);
  if (!v) throw bad();
  // Long.valueOf(digits, radix) with the sign: within a signed long.
  const auto u = static_cast<std::uint64_t>(*v);
  if (negative ? u > (std::uint64_t{1} << 63) : u > static_cast<std::uint64_t>(INT64_MAX)) throw bad();
  return negative ? static_cast<std::int64_t>(~u + 1) : static_cast<std::int64_t>(u);
}

/// String.split(regex): the pieces, the trailing empty ones dropped.
std::vector<std::string> java_split(const std::string& s, const std::string& by) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (true) {
    const std::size_t at = s.find(by, start);
    out.push_back(s.substr(start, at == std::string::npos ? std::string::npos : at - start));
    if (at == std::string::npos) break;
    start = at + by.size();
  }
  while (out.size() > 1 && out.back().empty()) out.pop_back();
  return out;
}

}  // namespace

Wildcard Wildcard::parse(const std::string& spec) {
  Wildcard w;
  // RegexWildcard: (?<name>[^/]*)/(?<regex>.*)
  if (const std::size_t slash = spec.find('/'); slash != std::string::npos && spec.find_first_of("\n\r", slash) == std::string::npos) {
    w.kind = Kind::Regex;
    w.name = spec.substr(0, slash);
    w.regex = spec.substr(slash + 1);
    try {
      (void)std::regex(w.regex, std::regex::ECMAScript);
    } catch (const std::regex_error& e) {
      throw JavaException("PatternSyntaxException", std::string(e.what()) + " near index 0\n" + w.regex);
    }
    return w;
  }
  // NumericWildcard: (?<name>.*)\[\.\.\]
  if (spec.size() >= 4 && spec.ends_with("[..]")) {
    w.kind = Kind::Numeric;
    w.name = spec.substr(0, spec.size() - 4);
    return w;
  }
  // RangesWildcard: (?<name>[^\[]*)\[(?<ranges>[^\]]*)\]
  if (const std::size_t open = spec.find('['); open != std::string::npos && spec.ends_with("]") && spec.find(']') == spec.size() - 1) {
    w.kind = Kind::Ranges;
    w.name = spec.substr(0, open);
    for (const std::string& part : java_split(spec.substr(open + 1, spec.size() - open - 2), ",")) {
      const std::vector<std::string> ends = java_split(part, "..");
      std::int64_t lo = 0, hi = 0;
      if (ends.size() == 1) {
        lo = hi = long_decode(ends[0]);
      } else if (ends.size() == 2) {
        lo = long_decode(ends[0]);
        hi = long_decode(ends[1]);
      } else {
        throw JavaException("IllegalArgumentException", "Invalid range specification in wildcard: " + part);
      }
      if (lo > hi) throw AssertionFailed("min > max");
      w.ranges.emplace_back(lo, hi);
    }
    std::ranges::stable_sort(w.ranges, {}, &std::pair<std::int64_t, std::int64_t>::first);
    return w;
  }
  w.name = spec;
  return w;
}

bool Wildcard::test(std::optional<std::int64_t> number, const std::string* text) const {
  switch (kind) {
    case Kind::Free: return true;
    case Kind::Regex: return text != nullptr && std::regex_match(*text, std::regex(regex, std::regex::ECMAScript));
    case Kind::Numeric: return number.has_value();
    case Kind::Ranges: {
      if (!number) return false;
      const std::int64_t v = *number;
      // Collections.binarySearch on the lows: a low hit, else the floor's high.
      if (std::ranges::any_of(ranges, [&](const auto& r) { return r.first == v; })) return true;
      const auto floor = std::ranges::lower_bound(ranges, v, {}, &std::pair<std::int64_t, std::int64_t>::first);
      if (floor == ranges.begin()) return false;
      return v <= std::prev(floor)->second;
    }
  }
  return false;
}

std::vector<std::int64_t> Wildcard::values(std::size_t limit) const {
  std::vector<std::int64_t> out;
  for (const auto& [lo, hi] : ranges) {
    for (std::int64_t v = lo;; ++v) {
      if (out.size() >= limit) throw JavaError("LimitExceeded", "The wildcard's ranges have too many values to try");
      out.push_back(v);
      if (v == hi) break;
    }
  }
  return out;
}

std::vector<Token> match_terminal(const GSymbol& term, std::u16string_view buffer, std::size_t pos, const NumericSymbols& symbols) {
  if (term.wild()) {
    // WildAssemblyTerminal.match: `spec` (a wild table's: `!spec`), one token, whatever follows.
    if (pos >= buffer.size() || buffer[pos] != u'`') return {};
    const std::size_t end = buffer.find(u'`', pos + 1);
    if (end == std::u16string_view::npos) return {};
    if (term.kind == GSymbol::Kind::WildSubtable && (end == pos + 1 || buffer[pos + 1] != u'!')) return {};
    Token t{Token::Kind::Wild, &term, std::u16string(buffer.substr(pos, end - pos + 1))};
    t.wildcard = std::make_shared<const Wildcard>(Wildcard::parse(utf8(buffer.substr(pos + 1, end - pos - 1))));
    return {std::move(t)};
  }
  switch (term.kind) {
    case GSymbol::Kind::Eoi:
      if (pos == buffer.size()) return {Token{Token::Kind::Plain, &term, u""}};
      return {};
    case GSymbol::Kind::String: {
      const std::u16string s = u16(term.str);
      if (starts_with_at(buffer, pos, s)) return {Token{Token::Kind::Plain, &term, s}};
      return {};
    }
    case GSymbol::Kind::WhiteSpace: {
      if (buffer.empty()) return {Token{Token::Kind::WhiteSpace, &term, u""}};
      std::size_t b = pos;
      while (b < buffer.size() && java_is_whitespace(buffer[b])) ++b;
      if (b == pos) {
        if (pos == buffer.size()) {
          if (java_is_letter_or_digit(buffer[b - 1])) return {Token{Token::Kind::TruncatedWhiteSpace, &term, u""}};
          return {Token{Token::Kind::WhiteSpace, &term, u""}};
        }
        if (java_is_letter_or_digit(buffer[b]) && (b == 0 || java_is_letter_or_digit(buffer[b - 1]))) return {};
      }
      return {Token{Token::Kind::WhiteSpace, &term, std::u16string(buffer.substr(pos, b - pos))}};
    }
    case GSymbol::Kind::Numeric: return match_numeric(term, buffer, pos, symbols);
    case GSymbol::Kind::NumericMap: {
      // The literal (no labels, no range check), mapped to its index.
      GSymbol unbounded = term;
      unbounded.bits = 0;
      std::vector<Token> out;
      for (Token& t : match_numeric(unbounded, buffer, pos, NumericSymbols{})) {
        const auto it = term.number_map.find(t.value);
        if (it == term.number_map.end()) continue;
        out.push_back(Token{Token::Kind::Numeric, &term, t.str, it->second});
      }
      return out;
    }
    case GSymbol::Kind::StringMap: {
      std::vector<Token> out;
      for (const auto& [text, index] : term.string_map) {
        const std::u16string s = u16(text);
        if (starts_with_at(buffer, pos, s)) out.push_back(Token{Token::Kind::Numeric, &term, s, index});
      }
      return out;
    }
    default: return {};
  }
}

std::vector<std::string> terminal_suggestions(const GSymbol& term, std::u16string_view got, const NumericSymbols& symbols) {
  if (term.kind == GSymbol::Kind::WildSubtable) return {"`!Q1`"};
  if (term.wild()) return {"`Q1`"};
  switch (term.kind) {
    case GSymbol::Kind::Eoi: return {""};
    case GSymbol::Kind::String: return {term.str};
    case GSymbol::Kind::WhiteSpace: return {" "};
    case GSymbol::Kind::Numeric: {
      std::set<std::string> s{"0", "1", "0x0", "+0x0", "-0x0", "01"};
      for (std::string& l : symbols.suggestions(got, term.space, 10)) s.insert(std::move(l));
      return {s.begin(), s.end()};
    }
    case GSymbol::Kind::NumericMap: {
      std::vector<std::string> out;
      for (const auto& [k, v] : term.number_map) {
        out.push_back(std::to_string(k));
        out.push_back(long_hex(k));
      }
      return out;
    }
    case GSymbol::Kind::StringMap: return term.string_keys;
    default: return {};
  }
}

// --- productions -----------------------------------------------------------------------------

std::string Production::str() const {
  std::string s = std::to_string(idx) + ". " + lhs->key + " => ";
  if (rhs.empty()) return s + "e";
  for (std::size_t i = 0; i < rhs.size(); ++i) {
    if (i != 0) s += ' ';
    s += rhs[i]->key;
  }
  return s;
}

std::string Production::identity() const {
  std::string s = lhs->key;
  for (const GSymbol* r : rhs) {
    s += '\0';
    s += r->key;
  }
  return s;
}

std::int32_t Production::hash() const {
  std::int32_t r = 0;
  for (const GSymbol* sym : rhs) r = jfold(r, java_hash(std::string_view(sym->key)));
  return jfold(java_hash(std::string_view(lhs->key)), r);
}

int compare_productions(const Production& a, const Production& b) {
  if (const int r = java_compare(std::string_view(a.lhs->key), std::string_view(b.lhs->key)); r != 0) return r;
  const std::size_t n = std::min(a.rhs.size(), b.rhs.size());
  for (std::size_t i = 0; i < n; ++i) {
    if (const int r = java_compare(std::string_view(a.rhs[i]->key), std::string_view(b.rhs[i]->key)); r != 0) return r;
  }
  if (b.rhs.size() > n) return -1;
  if (a.rhs.size() > n) return 1;
  return 0;
}

// --- semantics ---------------------------------------------------------------------------------

void Semantic::add_pattern(const DisjointPattern& pattern) {
  const Res p = rec::from_pattern(pattern, cons_->min_length, "Generated constructor pattern " + location(), cons_);
  for (const Res& q : patterns_) {
    if (q->hash() == p->hash() && resolution_equals(q, p)) return;
  }
  patterns_.push_back(p);
}

std::vector<Res> Semantic::patterns() const {
  std::vector<std::int32_t> hashes;
  for (const Res& p : patterns_) hashes.push_back(p->hash());
  std::vector<Res> out;
  for (const std::size_t i : java_hash_order(hashes)) out.push_back(patterns_[i]);
  return out;
}

const std::vector<Res>& Semantic::upatterns() const {
  if (upatterns_) return *upatterns_;
  const rec::WildScope wild_records(grammar_->wild());
  const Table& parent = *cons_->table;
  const std::vector<Res>& siblings = grammar_->siblings(parent);
  std::vector<Res> result;
  for (const Res& pat : patterns()) {
    // withComputedForbids: the siblings SLEIGH would choose instead.
    std::vector<Res> forbids;
    for (std::size_t k = 0; k < parent.traversal.size(); ++k) {
      const Table::Pair& sib = parent.traversal[k];
      if (sib.constructor == cons_) continue;
      const Res& sibpat = siblings[k];
      // pat.combine(sibpat), on the blocks alone, nothing built (most siblings don't combine).
      const PatternBlock::Relation ins = pat->ins.relate(sibpat->ins);
      if (!ins.combines) continue;
      const PatternBlock::Relation ctx = pat->ctx.relate(sibpat->ctx);
      if (!ctx.combines) continue;
      std::string why;
      if (ins.equals_that && ctx.equals_that) {
        why = "by pattern specificity";
      } else if (ins.equals_this && ctx.equals_this) {
        continue;
      } else if (!ctx.equals_this) {
        continue;
      } else if (sib.constructor->id < cons_->id) {
        why = "by rule position";
      } else {
        continue;
      }
      const Res f = rec::with_description(sibpat, sib.constructor->loc() + " forbids " + location() + " " + why);
      if (std::ranges::none_of(forbids, [&](const Res& x) { return x->hash() == f->hash() && resolution_equals(x, f); })) forbids.push_back(f);
    }
    // pat.withForbids(forbids): the HashSet's elements in its order.
    std::vector<std::int32_t> fh;
    for (const Res& f : forbids) fh.push_back(f->hash());
    std::vector<Res> ordered_forbids;
    for (const std::size_t i : java_hash_order(fh)) ordered_forbids.push_back(forbids[i]);
    const Res fpat = rec::with_forbids(pat, ordered_forbids);
    if (std::ranges::none_of(result, [&](const Res& x) { return x->hash() == fpat->hash() && resolution_equals(x, fpat); })) result.push_back(fpat);
  }
  std::vector<std::int32_t> hashes;
  for (const Res& p : result) hashes.push_back(p->hash());
  std::vector<Res> ordered;
  for (const std::size_t i : java_hash_order(hashes)) ordered.push_back(result[i]);
  upatterns_ = std::move(ordered);
  return *upatterns_;
}

// --- the grammar ---------------------------------------------------------------------------------

const GSymbol* Grammar::add_symbol(GSymbol s) { return &symbol_store_.emplace_back(std::move(s)); }

const GSymbol* Grammar::non_terminal(std::string_view name) const {
  const auto it = non_terminals_.find(name);
  return it == non_terminals_.end() ? nullptr : it->second;
}

void Grammar::add_production(Production* p) {
  // AbstractAssemblyGrammar.addProduction.
  auto& of = productions_[p->lhs->name];
  if (of.emplace(p->identity(), p).second) {
    p->idx = static_cast<int>(prod_list_.size());
    prod_list_.push_back(p);
  }
  if (start_name_.empty()) start_name_ = p->lhs->name;
  symbols_by_name_[p->lhs->name] = p->lhs;
  non_terminals_[p->lhs->name] = p->lhs;
  for (const GSymbol* s : p->rhs) {
    symbols_by_name_[s->name] = s;
    (s->terminal() ? terminals_ : non_terminals_)[s->name] = s;
  }
}

void Grammar::add_production(const GSymbol* lhs, std::vector<const GSymbol*> rhs) {
  Production& p = production_store_.emplace_back();
  p.lhs = lhs;
  p.rhs = std::move(rhs);
  add_production(&p);
}

std::vector<const Production*> Grammar::productions_of(std::string_view name) const {
  std::vector<const Production*> out;
  const auto it = productions_.find(name);
  if (it == productions_.end()) return out;
  for (const auto& [id, p] : it->second) out.push_back(p);
  std::ranges::sort(out, [](const Production* a, const Production* b) { return compare_productions(*a, *b) < 0; });
  return out;
}

std::vector<const Semantic*> Grammar::semantics(const Production& p) const {
  std::vector<const Semantic*> out;
  const auto it = semantics_by_production_.find(p.identity());
  if (it == semantics_by_production_.end()) return out;
  std::vector<Semantic*> sems;
  for (const auto& [k, s] : it->second) sems.push_back(s);
  std::ranges::sort(sems, [](const Semantic* a, const Semantic* b) { return a->constructor()->compare(*b->constructor()) < 0; });
  return {sems.begin(), sems.end()};
}

const Semantic* Grammar::semantic(const Constructor* c) const {
  const auto it = semantics_by_constructor_.find(c);
  return it == semantics_by_constructor_.end() ? nullptr : it->second;
}

const std::vector<Res>& Grammar::siblings(const Table& table) const {
  auto it = siblings_.find(&table);
  if (it != siblings_.end()) return it->second;
  const rec::WildScope wild_records(wild_);  // the grammar's factory's records, whoever asks
  std::vector<Res> made;
  made.reserve(table.traversal.size());
  for (const Table::Pair& sib : table.traversal) made.push_back(rec::from_pattern(sib.pattern, sib.constructor->min_length, "For specialization check", sib.constructor));
  return siblings_.emplace(&table, std::move(made)).first->second;
}

const Production* Grammar::pure_recursion(std::string_view lhs) const {
  const auto it = pure_recursive_.find(lhs);
  return it == pure_recursive_.end() ? nullptr : it->second;
}

Result<std::unique_ptr<Grammar>> Grammar::build(const Language& language, bool wild) {
  // The semantics' patterns are records of the factory's kind.
  const rec::WildScope wild_records(wild);
  auto g = std::make_unique<Grammar>();
  g->wild_ = wild;
  {
    GSymbol eoi;
    eoi.kind = GSymbol::Kind::Eoi;
    eoi.name = "$";
    eoi.key = "$";
    g->eoi_ = g->add_symbol(eoi);
    GSymbol ws;
    ws.kind = GSymbol::Kind::WhiteSpace;
    ws.name = "\" \"";
    ws.key = "_";
    ws.str = " ";
    g->white_space_ = g->add_symbol(ws);
  }
  std::map<std::string, const GSymbol*> built;  // builtSymbols: by name, over the whole grammar
  std::string problem;
  const auto symbol_for = [&](const Constructor& cons, const Operand& op) -> const GSymbol* {
    const Symbol* def = op.defining;
    const std::string name = def == nullptr ? cons.table->name + ":" + op.name : op.name;
    if (const auto it = built.find(name); it != built.end()) return it->second;
    GSymbol s;
    s.name = name;
    if (def == nullptr) {
      s.kind = GSymbol::Kind::Numeric;
      // getHandleTpl: the export, if it's of this operand.
      if (cons.exported && cons.exported->handle_index == op.index) {
        s.bits = cons.exported->size_bits;
        s.space = cons.exported->space;
      }
      s.key = s.bits == 0 ? "[num:" + name + "]" : "[num" + std::to_string(s.bits) + ":" + name + "]";
    } else if (def->kind == Symbol::Kind::Subtable) {
      s.kind = GSymbol::Kind::NonTerminal;
      s.key = "[" + name + "]";
    } else if (def->kind == Symbol::Kind::VarnodeList || def->kind == Symbol::Kind::Name) {
      // invVarnodeList / invNameSymbol: a HashSetValuedHashMap (map 16, value sets of 3).
      s.kind = GSymbol::Kind::StringMap;
      s.key = "[list:" + name + "]";
      std::vector<std::string> keys;
      std::map<std::string, std::vector<int>> values;
      const auto put = [&](const std::string& k, int i) {
        auto [it, fresh] = values.try_emplace(k);
        if (fresh) keys.push_back(k);
        if (std::ranges::find(it->second, i) == it->second.end()) it->second.push_back(i);
      };
      if (def->kind == Symbol::Kind::VarnodeList) {
        for (std::size_t i = 0; i < def->varnodes.size(); ++i) {
          if (def->varnodes[i]) put(*def->varnodes[i], static_cast<int>(i));
        }
      } else {
        for (std::size_t i = 0; i < def->names.size(); ++i) {
          if (def->names[i] != "\t") put(def->names[i], static_cast<int>(i));
        }
      }
      std::vector<std::int32_t> key_hashes;
      for (const std::string& k : keys) key_hashes.push_back(java_hash(std::string_view(k)));
      for (const std::size_t ki : java_hash_order(key_hashes, 16)) {
        const std::string& k = keys[ki];
        s.string_keys.push_back(k);
        const std::vector<int>& vs = values[k];
        std::vector<std::int32_t> value_hashes(vs.begin(), vs.end());
        for (const std::size_t vi : java_hash_order(value_hashes, 3)) s.string_map.emplace_back(k, vs[vi]);
      }
    } else if (def->kind == Symbol::Kind::Varnode) {
      s.kind = GSymbol::Kind::String;
      s.str = name;
      s.varnode = def;
      s.name = "\"" + name + "\"";
      s.key = "\"" + name + "\"";
    } else if (def->kind == Symbol::Kind::ValueMap) {
      s.kind = GSymbol::Kind::NumericMap;
      s.key = "[num:" + name + "]";
      for (std::size_t i = 0; i < def->values.size(); ++i) {
        if (!s.number_map.contains(def->values[i])) s.number_keys.push_back(def->values[i]);
        s.number_map[def->values[i]] = static_cast<int>(i);
      }
    } else {
      problem = "Unknown symbol for " + name;
      return nullptr;
    }
    const GSymbol* made = g->add_symbol(std::move(s));
    built.emplace(name, made);
    return made;
  };

  // WildSleighAssemblerBuilder: each symbol a production would have, its wild non-terminal
  // "w`<name>", either the symbol or a wildcard terminal (generateWildTerminal); made the first
  // time it's met, its two productions in the grammar itself.
  std::map<const GSymbol*, const GSymbol*> wild_nts;
  const auto wild_terminal = [&](const GSymbol* s) -> const GSymbol* {
    GSymbol t;
    t.name = s->name;
    switch (s->kind) {
      case GSymbol::Kind::NonTerminal:
        if (s->name == "instruction") return nullptr;  // never the whole instruction
        t.kind = GSymbol::Kind::WildSubtable;
        t.name = "`WILD`-" + s->name;
        t.key = "[" + t.name + "]";
        break;
      case GSymbol::Kind::NumericMap: {
        t.kind = GSymbol::Kind::WildNumericMap;
        t.key = "[wildnum:" + t.name + "]";
        t.number_map = s->number_map;
        // The map's HashMap order: its keys as first put, by Long.hashCode.
        std::vector<std::int32_t> hashes;
        for (const std::int64_t k : s->number_keys) hashes.push_back(java_hash(k));
        for (const std::size_t i : java_hash_order(hashes)) t.number_keys.push_back(s->number_keys[i]);
        break;
      }
      case GSymbol::Kind::Numeric:
        t.kind = GSymbol::Kind::WildNumeric;
        t.bits = s->bits;
        t.space = s->space;
        t.key = s->bits == 0 ? "[wildnum:" + t.name + "]" : "[wildnum" + std::to_string(s->bits) + ":" + t.name + "]";
        break;
      case GSymbol::Kind::StringMap:
        t.kind = GSymbol::Kind::WildStringMap;
        t.key = "[wildlist:" + t.name + "]";
        t.string_map = s->string_map;
        t.string_keys = s->string_keys;
        break;
      case GSymbol::Kind::String:
        if (s->varnode == nullptr) return nullptr;  // a separator: purely syntax
        t.kind = GSymbol::Kind::WildString;
        t.str = s->str;
        t.name = "\"" + s->str + "\"";
        t.key = "[wildstr:" + t.name + "]";
        break;
      default: return nullptr;
    }
    return g->add_symbol(std::move(t));
  };
  const auto wild_nt = [&](const GSymbol* s) -> const GSymbol* {
    if (const auto it = wild_nts.find(s); it != wild_nts.end()) return it->second;
    const GSymbol* wt = wild_terminal(s);
    const GSymbol* nt = nullptr;
    if (wt != nullptr) {
      GSymbol n;
      n.kind = GSymbol::Kind::NonTerminal;
      n.name = "w`" + s->name;
      n.key = "[" + n.name + "]";
      nt = g->add_symbol(std::move(n));
      for (const GSymbol* one : {s, wt}) {
        Production& p = g->production_store_.emplace_back();
        p.lhs = nt;
        p.rhs = {one};
        p.wild = true;
        g->add_production(&p);
      }
    }
    wild_nts.emplace(s, nt);
    return nt;
  };

  for (const Symbol* sym : language.symbols()) {
    switch (sym->kind) {
      case Symbol::Kind::Subtable: break;
      case Symbol::Kind::Varnode:
      case Symbol::Kind::Start:
      case Symbol::Kind::End:
      case Symbol::Kind::Next2:
      case Symbol::Kind::UserOp:
      case Symbol::Kind::Operand:
      case Symbol::Kind::Value:
      case Symbol::Kind::ValueMap:
      case Symbol::Kind::Name:
      case Symbol::Kind::VarnodeList:
      case Symbol::Kind::Context: continue;
      case Symbol::Kind::Other: return fail(Errc::Unsupported, "The assembler can't read the language: unexpected symbol " + sym->name);
    }
    // buildSubGrammar.
    const Table& table = *sym->table;
    GSymbol lhs_sym;
    lhs_sym.kind = GSymbol::Kind::NonTerminal;
    lhs_sym.name = table.name;
    lhs_sym.key = "[" + table.name + "]";
    const GSymbol* lhs = g->add_symbol(lhs_sym);
    Pending pending;  // the subgrammar's, combined once the table is done (wild)
    for (const Table::Pair& pair : table.traversal) {
      const Constructor& cons = *pair.constructor;
      std::vector<const GSymbol*> rhs;
      std::vector<int> indices;
      const auto add_ws = [&] {
        if (!rhs.empty() && rhs.back() == g->white_space_) return;
        rhs.push_back(g->white_space_);
      };
      const auto string_terminal = [&](const std::string& text) {
        GSymbol t;
        t.kind = GSymbol::Kind::String;
        t.str = text;
        t.name = "\"" + text + "\"";
        t.key = t.name;
        return g->add_symbol(std::move(t));
      };
      const auto separator_part = [&](const std::string& str) {
        // Java's trim: characters up to U+0020 off both ends.
        std::size_t a = 0, b = str.size();
        while (a < b && static_cast<unsigned char>(str[a]) <= 0x20) ++a;
        while (b > a && static_cast<unsigned char>(str[b - 1]) <= 0x20) --b;
        const std::string t = str.substr(a, b - a);
        if (t.empty()) {
          add_ws();
          return;
        }
        if (a != 0) add_ws();
        if (!java_is_letter_or_digit(static_cast<unsigned char>(t.front()))) add_ws();
        rhs.push_back(string_terminal(t));
        if (b != str.size()) add_ws();
        if (!java_is_letter_or_digit(static_cast<unsigned char>(t.back()))) add_ws();
      };
      const auto separators = [&](const std::string& str) {
        // Split on ",\s+" (\s: space, \t, \n, \x0B, \f, \r).
        const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\x0b' || c == '\f' || c == '\r'; };
        std::size_t start = 0, i = 0;
        while (i < str.size()) {
          if (str[i] == ',' && i + 1 < str.size() && space(str[i + 1])) {
            std::size_t j = i + 1;
            while (j < str.size() && space(str[j])) ++j;
            if (start < i) separator_part(str.substr(start, i - start));
            rhs.push_back(string_terminal(","));
            add_ws();
            start = i = j;
            continue;
          }
          ++i;
        }
        if (start < str.size()) separator_part(str.substr(start));
      };
      for (const std::string& piece : cons.pieces) {
        if (piece.empty()) continue;
        if (piece[0] == '\n') {
          const int index = piece[1] - 'A';
          const GSymbol* s = symbol_for(cons, cons.operands[static_cast<std::size_t>(index)]);
          if (s == nullptr) return fail(Errc::Unsupported, "The assembler can't read the language: " + problem);
          if (s->takes_operand_index()) indices.push_back(index);
          rhs.push_back(s);
        } else {
          separators(piece);
        }
      }
      if (wild) {
        // addProduction: each symbol replaced by its wild non-terminal, where it has one.
        for (const GSymbol*& r : rhs) {
          if (const GSymbol* w = wild_nt(r)) r = w;
        }
        g->add_production(lhs, std::move(rhs), pair.pattern, &cons, std::move(indices), &pending);
      } else {
        g->add_production(lhs, std::move(rhs), pair.pattern, &cons, std::move(indices));
      }
      if (!problem.empty()) return fail(Errc::Unsupported, "The assembler can't read the language: " + problem);
    }
    for (Production* p : pending.list) g->add_production(p);
  }
  g->start_name_ = "instruction";
  // verify.
  if (!g->productions_.contains(g->start_name_)) return fail(Errc::Unsupported, "Start symbol has no defining production");
  for (const Production* p : g->prod_list_) {
    for (const GSymbol* s : p->rhs) {
      if (!s->terminal() && !g->productions_.contains(s->name)) {
        return fail(Errc::Unsupported, "Grammar has non-terminal '" + s->name + "' without a defining production");
      }
    }
  }
  return g;
}

void Grammar::add_production(const GSymbol* lhs, std::vector<const GSymbol*> rhs, const DisjointPattern& pattern, const Constructor* cons, std::vector<int> indices,
                             Pending* pending) {
  Production& p = production_store_.emplace_back();
  p.lhs = lhs;
  p.rhs = std::move(rhs);
  const std::string identity = p.identity();
  if (p.rhs.size() == 1 && p.rhs[0]->key == lhs->key) {
    pure_recursive_[lhs->name] = &p;
  } else if (pending != nullptr) {
    if (pending->seen.insert(identity).second) pending->list.push_back(&p);
  } else {
    add_production(&p);
  }
  auto& by_cons = semantics_by_production_[identity];
  const int order = cons->id * 65536 + cons->table->id;  // Constructor.compareTo: id, then table
  auto it = by_cons.find(order);
  if (it == by_cons.end()) {
    Semantic* made = &semantic_store_.emplace_back(this, cons, indices);
    it = by_cons.emplace(order, made).first;
  }
  semantics_by_constructor_[cons] = it->second;
  it->second->add_pattern(pattern);
}

std::string Grammar::dump() const {
  std::ostringstream o;
  const auto escaped = [](const std::string& s) {
    std::string out;
    for (const char c : s) {
      if (c == '\\') {
        out += "\\\\";
      } else if (c == '\n') {
        out += "\\n";
      } else {
        out += c;
      }
    }
    return out;
  };
  const auto sems = [&](const Production& p) {
    for (const Semantic* s : semantics(p)) {
      o << "  semantic " << s->constructor()->id << " [";
      for (std::size_t i = 0; i < s->indices().size(); ++i) o << (i ? ", " : "") << s->indices()[i];
      o << "]\n";
      for (const Res& r : s->patterns()) o << "    pattern " << escaped(r->str()) << "\n";
      for (const Res& r : s->upatterns()) o << "    upattern " << escaped(r->str()) << "\n";
    }
  };
  o << "start " << start_name_ << "\n";
  for (const Production* p : prod_list_) {
    o << "production " << p->str() << "\n";
    sems(*p);
  }
  for (const auto& [name, p] : pure_recursive_) {
    o << "pure " << name << " " << p->str() << "\n";
    sems(*p);
  }
  for (const auto& [name, t] : terminals_) {
    o << "terminal " << name << " " << t->key;
    if (t->kind == GSymbol::Kind::Numeric) o << " bits=" << t->bits << " space=" << (t->space != nullptr ? t->space->name : std::string("-"));
    if (t->kind == GSymbol::Kind::StringMap) {
      for (const auto& [k, v] : t->string_map) o << " " << k << "=" << v;
    }
    o << "\n";
  }
  return o.str();
}

// --- numeric symbols ------------------------------------------------------------------------------

NumericSymbols::NumericSymbols(const Language& language) {
  for (const LanguageLabel& l : language.labels()) labels[l.name].emplace_back(l.space, l.offset);
}

NumericSymbols NumericSymbols::from_program(const Language& language, const program::SymbolTable& table, const std::vector<program::Equate>& equates) {
  NumericSymbols s(language);
  s.program = true;
  for (const program::Equate& e : equates) s.equates[e.name].insert(e.value);
  for (const program::Symbol& sym : table.all()) {
    const std::string type = table.type_name(sym);
    if (type != "Label" && type != "Function") continue;
    std::vector<Place>& places = s.program_symbols[table.name(sym)];
    const auto add = [&](const program::Symbol& at) {
      if (!at.address.valid()) return;
      places.push_back({at.address.space, at.address.offset, table.external(at)});
    };
    add(sym);
    if (type == "Function") {
      // getFunctionThunkAddresses(true): the thunks that go to it, and theirs.
      std::vector<std::int64_t> todo{sym.id};
      std::set<std::int64_t> seen{sym.id};
      while (!todo.empty()) {
        const std::int64_t id = todo.back();
        todo.pop_back();
        if (const std::vector<std::int64_t>* thunks = table.thunks_to(id)) {
          for (const std::int64_t t : *thunks) {
            if (!seen.insert(t).second) continue;
            if (const program::Symbol* ts = table.find(t)) add(*ts);
            todo.push_back(t);
          }
        }
      }
    }
  }
  return s;
}

std::vector<std::int64_t> NumericSymbols::choose(std::u16string_view name16, const program::AddressSpace* space) const {
  const std::string name = utf8(name16);
  std::set<std::int64_t> result;
  const auto word = [](const program::AddressSpace* s, std::uint64_t offset) { return static_cast<std::int64_t>(offset / std::max(1U, s->word_size)); };
  const bool any = space == nullptr || space->type == program::SpaceType::Constant;
  if (any) {
    if (const auto it = equates.find(name); it != equates.end()) result.insert(it->second.begin(), it->second.end());
  }
  if (const auto it = program_symbols.find(name); it != program_symbols.end()) {
    for (const Place& p : it->second) {
      // chooseAll leaves external addresses out; chooseBySpace takes those in the space.
      // The program's spaces aren't the assembler's own objects: the same space by name.
      if (any ? !p.external : (p.space != nullptr && p.space->name == space->name)) result.insert(word(p.space, p.offset));
    }
  }
  if (const auto it = labels.find(name); it != labels.end()) {
    for (const auto& [s, offset] : it->second) {
      if (any || s == space) result.insert(word(s, offset));
    }
  }
  return {result.begin(), result.end()};
}

std::vector<std::string> NumericSymbols::suggestions(std::u16string_view got16, const program::AddressSpace* space, int max) const {
  const std::string got = utf8(got16);
  std::vector<std::string> result;
  if (space == nullptr || space->type == program::SpaceType::Constant) {
    // suggestAny: from got on, while they start with it; a program's equates and symbols too, each
    // source at most `max`, then sorted and cut to `max`.
    const auto from = [&](const auto& keys, const auto& keep) {
      int count = 0;
      for (auto it = keys.lower_bound(got); it != keys.end(); ++it) {
        if (count >= max || !it->first.starts_with(got)) break;
        if (!keep(it->second)) continue;
        result.push_back(it->first);
        ++count;
      }
    };
    from(labels, [](const auto&) { return true; });
    if (!program) return result;
    from(equates, [](const auto&) { return true; });
    from(program_symbols, [](const std::vector<Place>& places) { return std::ranges::any_of(places, [](const Place& p) { return !p.external; }); });
    std::ranges::sort(result, [](const std::string& a, const std::string& b) { return java_compare(std::string_view(a), std::string_view(b)) < 0; });
    if (result.size() > static_cast<std::size_t>(max)) result.resize(static_cast<std::size_t>(max));
    return result;
  }
  // suggestBySpace: from the first label (Q8), while they start with got; a program's symbols
  // from got on.
  int count = 0;
  for (const auto& [name, where] : labels) {
    if (count >= max || !name.starts_with(got)) break;
    if (std::ranges::none_of(where, [&](const auto& w) { return w.first == space; })) continue;
    result.push_back(name);
    ++count;
  }
  if (!program) return result;
  count = 0;
  for (auto it = program_symbols.lower_bound(got); it != program_symbols.end(); ++it) {
    if (count >= max || !it->first.starts_with(got)) break;
    if (std::ranges::none_of(it->second, [&](const Place& p) { return p.space != nullptr && p.space->name == space->name; })) continue;
    result.push_back(it->first);
    ++count;
  }
  std::ranges::sort(result, [](const std::string& a, const std::string& b) { return java_compare(std::string_view(a), std::string_view(b)) < 0; });
  if (result.size() > static_cast<std::size_t>(max)) result.resize(static_cast<std::size_t>(max));
  return result;
}

}  // namespace geryon::assembler
